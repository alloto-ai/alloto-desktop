//! First bounded macOS product updater slice.
//!
//! This module attaches the product-owned [`UpdateBackend`] to the ordinary
//! session. It wires the existing library pieces only: the immutable accepted
//! catalog record, the bounded HTTPS transport, the trusted Ed25519 key entry
//! point, the exact selected [`UpdatePlan`], bounded artifact progress, the
//! guarded [`VerifiedUpdate`] handoff, and the scoped [`InstallTrial`] staging
//! seam.
//!
//! # What this slice does
//!
//! * `check` verifies the signed catalog against the build-time trusted key,
//!   records the accepted catalog identity, and reports the offered version.
//!   It never requests an artifact. The exact immutable [`UpdatePlan`] and the
//!   accepted [`CatalogState`] are retained in private backend state only.
//! * `download` accepts only the release named by the retained private offer.
//!   Before any artifact request, and again immediately before staging, it
//!   re-reads the durable accepted catalog under the store's existing lock and
//!   refuses an offer whose accepted generation or manifest identity moved.
//!   It then fetches the exact plan, verifies the exact bytes, and stages them
//!   into a dedicated owner-only updater root. A 404 from both trusted hosts,
//!   altered bytes, a stale offer, or missing trust fails closed; nothing is
//!   staged and the installed application is never touched.
//! * `restart` is the explicit app-owned in-place trial for a staged
//!   `.app.tar.gz` candidate. It re-verifies the staged bytes, extracts beside
//!   the exact installed bundle, runs the strict candidate preflight, copies
//!   the helper out of the current signed bundle, and arms one helper under a
//!   per-install lock. The helper owns the atomic swap, child launch, 30-second
//!   first-window acknowledgment, and verified rollback; uncertain states keep
//!   both bundles and a durable manual-recovery record. Production builds still
//!   ship no trusted update key, so this path stays disabled there.
//!
//! # Production behavior
//!
//! The repository ships no production public key yet, so
//! [`alloto_updater::trusted_update_key`] reports updates as unavailable. In
//! that case the ordinary launch attaches no backend at all, so no OS probe,
//! network request, state file, staging root, or settings write can happen.
//! When the packaging slice provisions the key, this module uses the existing
//! `dl.alloto.ai` primary and GitHub fallback sources, the real macOS version
//! and native hardware architecture, the exact supported installed
//! `Alloto.app`, and the effective account's private updater root under
//! `Library/Application Support/Alloto`.
//!
//! # Hosted acceptance seam
//!
//! The nondefault `update-test` feature is independent of `test-endpoint` and
//! never touches the model, settings, or credential paths. It compiles a
//! test-only fixture public key and a literal `http://127.0.0.1:<port>`
//! transport used only by the separate hosted observer. It fails closed with no
//! backend (and therefore no production fallback) unless the process is a
//! positively marked GitHub-hosted macOS ARM64 runner, the explicit port is
//! nonzero, and the explicit scratch parent is a canonical strict child of the
//! runner's own `RUNNER_TEMP`. All writes go to a fresh atomically created
//! owner-only child of that parent, and the loopback transport only ever maps
//! the two trusted URL shapes to `127.0.0.1`; a GitHub fallback URL is refused
//! rather than resolved. The observer is proof-only and never claims to be the
//! installed application.
//!
//! # Known limits
//!
//! * The host target is the real `sw_vers` macOS version and the native
//!   hardware architecture; an emulated or mismatched process is refused.
//! * There is no scheduler, elevation, DMG handling, or copy/delete fallback.
//!   Catalog fetches and downloads happen only on explicit user actions; the
//!   saved automatic-update opt-in is not honored by this backend.
//! * The nondefault `inplace-update-test` feature adds the hosted Intel
//!   fixture route (strict ad-hoc fixture bundles, inert local trust, literal
//!   loopback, in-memory ordinary session, no preferences/credentials/Keychain).
//!   `update-test` keeps the earlier proof-only ABI.

#[cfg(target_os = "macos")]
use std::fs;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::{
    ffi::OsStr,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[cfg(any(target_os = "macos", feature = "update-test"))]
use alloto_updater::Os;
#[cfg(target_os = "macos")]
use alloto_updater::StagedInstall;
#[cfg(any(test, target_os = "macos", feature = "update-test"))]
use alloto_updater::{Arch, MACOS_MINIMUM};
use alloto_updater::{
    ArtifactDownload, ArtifactProgress, ArtifactProgressObserver, CatalogState, CatalogStateLock,
    CatalogStateStore, CheckError, CheckStatus, DownloadError, HttpTransport, ReleaseSources,
    StageOutcome, StateError, Target, TransportConfig, TrialError, UpdateKey, UpdatePlan,
    VerifiedUpdate, check_update_persisted_with_acceptance, fetch_verified_artifact_with_progress,
};

#[cfg(target_os = "macos")]
mod inplace;
#[cfg(target_os = "macos")]
mod mac_candidate_preflight;

#[cfg(target_os = "macos")]
pub use inplace::helper_main;

#[cfg(target_os = "macos")]
#[doc(hidden)]
pub fn accept_inplace_child_handoff() -> bool {
    inplace::accept_child_handoff().is_ok()
}

/// Opaque handle for an eligible swapped transaction that an ordinary new
/// startup may finish only after its first ordinary window readiness.
#[cfg(target_os = "macos")]
pub struct InplaceStartupRecovery(inplace::StartupRecovery);

#[cfg(target_os = "macos")]
impl InplaceStartupRecovery {
    /// Emit the exact new process/txn bound second-frame event once before
    /// any commit initiation. Returns false without committing if it cannot.
    pub fn mark_second_frame(&self) -> bool {
        self.0.mark_second_frame().is_ok()
    }

    /// Write the durable terminal record for this exact startup PID/start and
    /// emit the post-flush success receipt only after checked persistence.
    /// Returns false (and leaves the journal and both bundles untouched) on
    /// any verification or flush failure.
    pub fn finish(self) -> bool {
        self.0.finish().is_ok()
    }
}

/// Prepare ordinary startup recovery before any window or update trigger.
/// Returns `(armed, state_seen)`: `state_seen` is true when an activation
/// directory already exists (including active-helper or unverifiable state),
/// so the fixture zero-argument launch does not auto-trigger a second trial.
#[cfg(target_os = "macos")]
pub fn prepare_inplace_startup_recovery() -> (Option<InplaceStartupRecovery>, bool) {
    let (recovery, state_seen) = inplace::prepare_startup_recovery();
    (recovery.map(InplaceStartupRecovery), state_seen)
}

#[cfg(not(target_os = "macos"))]
pub fn helper_main() -> i32 {
    2
}

#[cfg(all(target_os = "macos", not(feature = "inplace-update-test")))]
use mac_candidate_preflight::ApplePlatformVerifier;
#[cfg(target_os = "macos")]
use mac_candidate_preflight::{Architecture, OfferedRelease, Platform};

/// The exact staged install retained for the explicit restart action. It is
/// rebuilt from the ordinary download path only; the UI never sees its paths.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug)]
struct StagedActivation {
    install: StagedInstall,
    architecture: Architecture,
}

use crate::ui::contract::{
    AvailableUpdate, ErrorCode, Issue, StagedUpdate, UpdateAvailability as UiUpdateAvailability,
    UpdateBackend, UpdateCheck, UpdateProgress,
};
use crate::ui::model::UiSession;

/// Durable catalog acceptance record inside the updater-owned root.
#[cfg(any(target_os = "macos", feature = "update-test"))]
const STATE_FILE: &str = "catalog-state.json";
/// Scoped staging root. It is a child of the updater-owned root, never the
/// installed application bundle or a user configuration directory.
const STAGE_DIR: &str = "stage";

/// The real GitHub repository used for the trusted fallback mirror. The
/// formal production path only; the hosted test feature never uses it.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
const PRODUCTION_GITHUB_OWNER: &str = "alloto-ai";
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
const PRODUCTION_GITHUB_REPO: &str = "alloto-desktop";

type SharedTransport = Arc<dyn HttpTransport + Send + Sync>;

/// The exact private offer retained between an explicit check and its explicit
/// download. It is never exposed through the UI, which sees only the version
/// string.
#[derive(Clone, Debug)]
struct UpdateOffer {
    plan: UpdatePlan,
    acceptance: CatalogState,
}

/// The product updater backend.
pub struct MacUpdateBackend {
    key: UpdateKey,
    sources: ReleaseSources,
    target: Target,
    store: CatalogStateStore,
    #[cfg(target_os = "macos")]
    state_root: PathBuf,
    transport: SharedTransport,
    config: TransportConfig,
    offer: Mutex<Option<UpdateOffer>>,
    /// The stage (`check` or `download`) of a typed signed-delivery integrity
    /// failure from the most recent failed operation. Only the hosted
    /// observation seam reads it; state, network, missing-artifact, IO, and
    /// acceptance conflicts never set it.
    integrity_rejection: Mutex<Option<&'static str>>,
    /// The exact verified staged install this process may activate. Set only by
    /// a successful ordinary download and consumed by an explicit restart.
    #[cfg(target_os = "macos")]
    staged: Mutex<Option<StagedActivation>>,
    /// The live control socket and per-install lock that must survive after the
    /// restart request returns and the app exits.
    #[cfg(target_os = "macos")]
    activation: Mutex<Option<inplace::ActivationGuard>>,
    /// The exact installed executable this backend was attached from. `None`
    /// marks the proof-only hosted seam, which never claims to be the installed
    /// application. Every action re-checks this path when it is present.
    installed_executable: Option<PathBuf>,
}

impl MacUpdateBackend {
    #[cfg(any(target_os = "macos", feature = "update-test"))]
    fn new_with(
        key: UpdateKey,
        sources: ReleaseSources,
        target: Target,
        state_root: PathBuf,
        transport: SharedTransport,
        installed_executable: Option<PathBuf>,
    ) -> Self {
        let store = CatalogStateStore::new_private(state_root.join(STATE_FILE));
        Self {
            key,
            sources,
            target,
            store,
            #[cfg(target_os = "macos")]
            state_root,
            transport,
            config: TransportConfig::default(),
            offer: Mutex::new(None),
            integrity_rejection: Mutex::new(None),
            #[cfg(target_os = "macos")]
            staged: Mutex::new(None),
            #[cfg(target_os = "macos")]
            activation: Mutex::new(None),
            installed_executable,
        }
    }

    fn lock_offer(&self) -> std::sync::MutexGuard<'_, Option<UpdateOffer>> {
        self.offer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn current_offer(&self) -> Result<UpdateOffer, Issue> {
        self.lock_offer()
            .clone()
            .ok_or_else(|| Issue::new(ErrorCode::Conflict))
    }

    fn clear_offer(&self) {
        *self.lock_offer() = None;
    }

    fn clear_integrity_rejection(&self) {
        *self
            .integrity_rejection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    fn note_integrity_rejection(&self, stage: &'static str) {
        *self
            .integrity_rejection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(stage);
    }

    #[cfg(target_os = "macos")]
    fn lock_staged(&self) -> std::sync::MutexGuard<'_, Option<StagedActivation>> {
        self.staged
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(target_os = "macos")]
    fn lock_activation(&self) -> std::sync::MutexGuard<'_, Option<inplace::ActivationGuard>> {
        self.activation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether a previous in-place attempt left a durable uncertain record. The
    /// session shows this as manual recovery; it never starts another swap.
    #[cfg(target_os = "macos")]
    fn recovery_pending_inner(&self) -> bool {
        inplace::recovery_required_at(&self.state_root)
    }

    #[cfg(not(target_os = "macos"))]
    fn recovery_pending_inner(&self) -> bool {
        false
    }

    /// Prepare the private updater root before the catalog request. The store
    /// checks the descriptors it actually uses again after the request.
    fn ensure_root(&self) -> Result<(), Issue> {
        self.store.prepare_private_root().map_err(map_state_error)
    }

    /// Re-check that this process is still the exact supported installed
    /// Alloto.app whose bundle metadata matches the running product version.
    ///
    /// The proof-only hosted seam has no installed path and skips this check;
    /// it never labels itself the installed app.
    fn verify_installed(&self) -> Result<(), Issue> {
        let Some(expected) = self.installed_executable.as_deref() else {
            return Ok(());
        };
        #[cfg(all(target_os = "macos", not(feature = "update-test")))]
        {
            if !installed_app_matches(expected, env!("CARGO_PKG_VERSION")) {
                return Err(Issue::new(ErrorCode::UnsafePath));
            }
        }
        #[cfg(all(target_os = "macos", feature = "inplace-update-test"))]
        {
            if !fixture_installed_app_matches(expected) {
                return Err(Issue::new(ErrorCode::UnsafePath));
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = expected;
        }
        Ok(())
    }

    /// Refuse an offer that is no longer the catalog identity the durable store
    /// accepted. This runs without holding the store lock; the final staged
    /// commit re-checks the same identity while holding it.
    fn validate_offer(&self, offer: &UpdateOffer) -> Result<(), Issue> {
        let accepted = self.store.load().map_err(map_state_error)?;
        if !acceptance_is_current(accepted, &offer.acceptance) {
            // A moved or missing acceptance record makes this offer permanently
            // stale. Drop it so a later retry cannot adopt it by accident.
            self.clear_offer();
            return Err(Issue::new(ErrorCode::Conflict));
        }
        Ok(())
    }
}

/// Load the accepted identity under the held store lock and compare it with the
/// offer. A missing record is a stale offer.
fn acceptance_matches_locked(
    guard: &CatalogStateLock,
    offer: &CatalogState,
) -> Result<bool, Issue> {
    let accepted = guard.load().map_err(map_state_error)?;
    Ok(acceptance_is_current(accepted, offer))
}

/// Whether the durable record still names exactly the accepted identity.
fn acceptance_is_current(accepted: Option<CatalogState>, offer: &CatalogState) -> bool {
    accepted.is_some_and(|state| {
        state.generation() == offer.generation() && state.payload_sha256() == offer.payload_sha256()
    })
}

impl UpdateBackend for MacUpdateBackend {
    fn availability(&self) -> UiUpdateAvailability {
        UiUpdateAvailability::Supported
    }

    fn recovery_pending(&self) -> bool {
        self.recovery_pending_inner()
    }

    fn take_integrity_rejection(&self) -> Option<&'static str> {
        self.integrity_rejection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    fn check(&self) -> Result<UpdateCheck, Issue> {
        self.clear_integrity_rejection();
        self.verify_installed()?;
        self.ensure_root()?;
        let installed_version = env!("CARGO_PKG_VERSION")
            .parse()
            .expect("workspace package version is stable SemVer");

        // Check-only: verifies the catalog, advances the durable acceptance
        // record, and requests no artifact. The returned acceptance is the
        // exact identity written for this catalog, not a later store read.
        let checked = match check_update_persisted_with_acceptance(
            self.transport.as_ref(),
            &self.config,
            &self.key,
            self.target,
            installed_version,
            &self.store,
        ) {
            Ok(checked) => checked,
            Err(error) => {
                if let CheckError::Verify(verify) = &error
                    && is_catalog_integrity_error(verify)
                {
                    self.note_integrity_rejection("check");
                }
                return Err(map_check_error(error));
            }
        };

        match checked.status {
            CheckStatus::UpToDate => {
                self.clear_offer();
                Ok(UpdateCheck::UpToDate)
            }
            CheckStatus::NoCompatibleRelease => {
                self.clear_offer();
                Ok(UpdateCheck::NoCompatibleRelease)
            }
            CheckStatus::Available(plan) => {
                let acceptance = checked.acceptance;
                // The plan and the acceptance must describe the same verified
                // catalog, and the plan's generation must match it.
                if acceptance.generation() != plan.generation() {
                    self.clear_offer();
                    return Err(Issue::new(ErrorCode::Conflict));
                }
                let version = plan.version().to_string();
                *self.lock_offer() = Some(UpdateOffer {
                    plan: *plan,
                    acceptance,
                });
                Ok(UpdateCheck::Available(AvailableUpdate { version }))
            }
        }
    }

    fn download(
        &self,
        update: &AvailableUpdate,
        progress: &mut dyn FnMut(UpdateProgress),
    ) -> Result<StagedUpdate, Issue> {
        self.clear_integrity_rejection();
        self.verify_installed()?;
        let offer = self.current_offer()?;
        if offer.plan.version().to_string() != update.version {
            self.clear_offer();
            return Err(Issue::new(ErrorCode::Conflict));
        }

        // Validate before any artifact request, then again while holding the
        // store lock immediately before the commit.
        self.validate_offer(&offer)?;

        let mut sink = ProgressSink(progress);
        let downloaded = match fetch_verified_artifact_with_progress(
            &offer.plan,
            &self.sources,
            self.transport.as_ref(),
            &self.config,
            &self.key,
            &mut sink,
        ) {
            Ok(downloaded) => downloaded,
            Err(error) => {
                if let CheckError::Verify(verify) = &error
                    && is_artifact_integrity_error(verify)
                {
                    self.note_integrity_rejection("download");
                }
                return Err(map_check_error(error));
            }
        };

        let bytes = match downloaded {
            ArtifactDownload::Verified(bytes) => bytes,
            ArtifactDownload::MissingFromBoth => return Err(Issue::new(ErrorCode::Network)),
        };

        // Re-verify against the exact immutable plan before the guarded handoff.
        let verified = match VerifiedUpdate::new(offer.plan.clone(), bytes, &self.key) {
            Ok(verified) => verified,
            Err(error) => {
                if is_artifact_integrity_error(&error) {
                    self.note_integrity_rejection("download");
                }
                self.clear_offer();
                return Err(Issue::new(ErrorCode::Conflict));
            }
        };

        self.verify_installed()?;

        // Final identity check and the staging commit share the store's
        // cross-process lock. The store lock is always acquired before the
        // install-trial lock; the network work above is already complete.
        let guard = self.store.lock().map_err(map_state_error)?;
        if !acceptance_matches_locked(&guard, &offer.acceptance)? {
            drop(guard);
            self.clear_offer();
            return Err(Issue::new(ErrorCode::Conflict));
        }
        let staged = guard
            .stage_private_trial(OsStr::new(STAGE_DIR), &verified)
            .map_err(map_trial_error);
        drop(guard);
        match staged? {
            StageOutcome::Staged(staged) => {
                #[cfg(target_os = "macos")]
                {
                    let architecture = preflight_arch(offer.plan.artifact().arch);
                    *self.lock_staged() = Some(StagedActivation {
                        install: staged.clone(),
                        architecture,
                    });
                }
                self.clear_offer();
                Ok(StagedUpdate {
                    version: staged.version.to_string(),
                })
            }
            // The product slice is macOS-only; a Windows handoff is not a
            // supported result here. Fail closed rather than claim an install.
            StageOutcome::HandoffOnly(_) => {
                self.clear_offer();
                Err(Issue::new(ErrorCode::UnsupportedReplace))
            }
        }
    }

    fn restart(&self, staged: &StagedUpdate) -> Result<(), Issue> {
        #[cfg(target_os = "macos")]
        {
            self.restart_in_place(staged)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = staged;
            Err(Issue::new(ErrorCode::UnsupportedReplace))
        }
    }
}

#[cfg(target_os = "macos")]
impl MacUpdateBackend {
    fn restart_in_place(&self, staged: &StagedUpdate) -> Result<(), Issue> {
        self.verify_installed()?;
        if self.lock_activation().is_some() {
            return Err(Issue::new(ErrorCode::FileBusy));
        }
        let installed_executable = self
            .installed_executable
            .as_deref()
            .ok_or_else(|| Issue::new(ErrorCode::UnsupportedReplace))?;
        let activation = {
            let guard = self.lock_staged();
            let Some(activation) = guard.as_ref() else {
                return Err(Issue::new(ErrorCode::Conflict));
            };
            if activation.install.version.to_string() != staged.version {
                return Err(Issue::new(ErrorCode::Conflict));
            }
            activation.clone()
        };
        let installed_app = installed_app_from_executable(installed_executable)
            .ok_or_else(|| Issue::new(ErrorCode::UnsafePath))?;
        let offered = OfferedRelease {
            version: staged.version.clone(),
            architecture: activation.architecture,
            platform: Platform::Macos,
        };
        #[cfg(feature = "inplace-update-test")]
        let verifier = inplace::FixturePlatformVerifier;
        #[cfg(not(feature = "inplace-update-test"))]
        let verifier = ApplePlatformVerifier::new();
        let guard = inplace::begin_activation(inplace::ActivationRequest {
            state_root: &self.state_root,
            installed_app: &installed_app,
            staged: &activation.install,
            offered: &offered,
            verifier: &verifier,
        })
        .map_err(map_activation_error)?;
        *self.lock_activation() = Some(guard);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn installed_app_from_executable(executable: &Path) -> Option<PathBuf> {
    let macos = executable.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && app.file_name()? == "Alloto.app")
        .then(|| app.to_path_buf())
}

#[cfg(target_os = "macos")]
fn preflight_arch(arch: Arch) -> Architecture {
    match arch {
        Arch::Aarch64 => Architecture::Aarch64,
        Arch::X86_64 => Architecture::X86_64,
    }
}

#[cfg(target_os = "macos")]
fn map_activation_error(error: inplace::ActivationError) -> Issue {
    use inplace::ActivationError;
    let code = match &error {
        ActivationError::Unsupported(_) => ErrorCode::UnsupportedReplace,
        ActivationError::UnsafePath => ErrorCode::UnsafePath,
        ActivationError::PermissionDenied => ErrorCode::PermissionDenied,
        ActivationError::Locked => ErrorCode::FileBusy,
        ActivationError::RecoveryRequired => ErrorCode::RecoveryRequired,
        ActivationError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            ErrorCode::PermissionDenied
        }
        ActivationError::Preflight(_)
        | ActivationError::StagedMismatch
        | ActivationError::Archive(_) => ErrorCode::Conflict,
        ActivationError::Helper(_) => ErrorCode::UnsupportedReplace,
        ActivationError::Io(_) => ErrorCode::Unknown,
    };
    let issue = Issue::new(code);
    #[cfg(feature = "inplace-update-test")]
    let issue = match error {
        ActivationError::Preflight(reason) => issue.with_detail(format!("preflight-{reason:?}")),
        ActivationError::StagedMismatch => issue.with_detail("staged-mismatch"),
        ActivationError::Archive(reason) => issue.with_detail(format!("archive-{reason}")),
        _ => issue,
    };
    issue
}

/// Convert the transport's bounded artifact progress into the UI's clamped
/// progress value. A mirror retry restarts at zero, exactly as reported.
struct ProgressSink<'a>(&'a mut dyn FnMut(UpdateProgress));

impl ArtifactProgressObserver for ProgressSink<'_> {
    fn attempt_started(&mut self, progress: ArtifactProgress) {
        (self.0)(UpdateProgress::new(0, progress.total()));
    }

    fn bytes_downloaded(&mut self, progress: ArtifactProgress) {
        (self.0)(UpdateProgress::new(progress.downloaded(), progress.total()));
    }
}

fn map_state_error(error: StateError) -> Issue {
    let code = match error {
        StateError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            ErrorCode::PermissionDenied
        }
        StateError::Io(error) if error.kind() == io::ErrorKind::InvalidInput => {
            ErrorCode::UnsafePath
        }
        StateError::Locked => ErrorCode::FileBusy,
        StateError::Stale { .. } | StateError::Conflict { .. } | StateError::Corrupt { .. } => {
            ErrorCode::Conflict
        }
        StateError::Io(_) | StateError::InvalidGeneration => ErrorCode::Unknown,
    };
    Issue::new(code)
}

/// The exact signed-delivery artifact verification failures. No state,
/// network, acceptance, IO, or staging error belongs here.
fn is_artifact_integrity_error(error: &alloto_updater::Error) -> bool {
    matches!(
        error,
        alloto_updater::Error::ArtifactSizeMismatch { .. }
            | alloto_updater::Error::ArtifactDigestMismatch
            | alloto_updater::Error::ArtifactSignatureInvalid
    )
}

/// Catalog signature/envelope verification failures, excluding replay/state
/// conflicts. Only these are catalog integrity rejections.
fn is_catalog_integrity_error(error: &alloto_updater::Error) -> bool {
    !matches!(
        error,
        alloto_updater::Error::Replay { .. } | alloto_updater::Error::ReplayConflict { .. }
    )
}

fn map_check_error(error: CheckError) -> Issue {
    let code = match error {
        CheckError::Download(download) => match download {
            DownloadError::InvalidUrl { .. } | DownloadError::Redirect { .. } => {
                ErrorCode::UnsafePath
            }
            DownloadError::NotFound
            | DownloadError::Transport(_)
            | DownloadError::UnavailableStatus { .. }
            | DownloadError::UnexpectedStatus { .. }
            | DownloadError::TooManyRedirects { .. }
            | DownloadError::BodyTooLarge { .. }
            | DownloadError::InMemoryBudgetExceeded { .. }
            | DownloadError::BufferAllocation { .. }
            | DownloadError::BodyRead(_) => ErrorCode::Network,
        },
        CheckError::Verify(_) => ErrorCode::Conflict,
        CheckError::Persist(_) => ErrorCode::Unknown,
        CheckError::State(state) => return map_state_error(state),
    };
    Issue::new(code)
}

fn map_trial_error(error: TrialError) -> Issue {
    let code = match error {
        TrialError::Locked { .. } => ErrorCode::FileBusy,
        TrialError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            ErrorCode::PermissionDenied
        }
        TrialError::PlatformTransactionsUnproven { .. } => ErrorCode::UnsupportedReplace,
        TrialError::NotNewer { .. }
        | TrialError::PendingConflict { .. }
        | TrialError::PayloadMismatch { .. }
        | TrialError::ScopeViolation { .. }
        | TrialError::Corrupt { .. } => ErrorCode::Conflict,
        TrialError::InvalidRoot { .. } => ErrorCode::UnsafePath,
        TrialError::Io(_)
        | TrialError::RootExists { .. }
        | TrialError::MissingRoot { .. }
        | TrialError::ReopenRequired
        | TrialError::NoPendingInstall => ErrorCode::Unknown,
    };
    Issue::new(code)
}

#[cfg(any(target_os = "macos", feature = "update-test"))]
fn compiled_arch() -> Arch {
    #[cfg(target_arch = "aarch64")]
    {
        Arch::Aarch64
    }
    #[cfg(target_arch = "x86_64")]
    {
        Arch::X86_64
    }
}

/// The fixed fixture target used by tests and the proof-only hosted seam.
///
/// It is deliberately not the production host target: production probes the
/// real macOS version, the real hardware architecture, and the installed app.
#[cfg(any(all(test, target_os = "macos"), feature = "update-test"))]
fn fixture_target() -> Target {
    Target::new(Os::Macos, compiled_arch(), MACOS_MINIMUM)
}

/// Parse an ordinary `sw_vers -productVersion` value such as `14.5` or
/// `14.5.1`.
///
/// One to three decimal components are accepted and assembled as
/// `(major, minor, patch, 0)`. Empty, non-numeric, overlong, or below the
/// supported macOS floor is refused; there is no guessed fallback.
#[cfg(any(test, all(target_os = "macos", not(feature = "update-test"))))]
fn parse_macos_product_version(raw: &str) -> Option<alloto_updater::OsVersion> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut components = [0_u32; 3];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        components[index] = part.parse().ok()?;
    }
    if components[0] == 0 {
        return None;
    }
    let version = alloto_updater::OsVersion::new(components[0], components[1], components[2], 0);
    (version >= MACOS_MINIMUM).then_some(version)
}

/// Decide the native hardware architecture from the two established sysctl
/// probes.
///
/// `hw.optional.arm64` describes the hardware, not the process: `1` is Apple
/// Silicon, `0`/empty is Intel. `sysctl.proc_translated` is `1` only under
/// Rosetta and is absent on Intel. An emulated process, a process/hardware
/// mismatch, or any unknown probe value is refused instead of guessing.
#[cfg(any(test, all(target_os = "macos", not(feature = "update-test"))))]
fn parse_hardware_arch(
    arm64: Option<&str>,
    translated: Option<&str>,
    process: Arch,
) -> Option<Arch> {
    let hardware = match arm64.map(str::trim) {
        Some("1") => Arch::Aarch64,
        Some("0") | Some("") => Arch::X86_64,
        // Intel Macs do not expose the Apple Silicon feature OID at all. Treat
        // that absence as Intel only for an x86_64 process; any other missing
        // or unknown value is refused.
        None if process == Arch::X86_64 => Arch::X86_64,
        _ => return None,
    };
    let translated = match translated.map(str::trim) {
        Some("1") => true,
        Some("0") | Some("") => false,
        // Intel has no translation sysctl at all.
        None if hardware == Arch::X86_64 => false,
        _ => return None,
    };
    (!translated && hardware == process).then_some(hardware)
}

/// The exact installed application bundle this product supports.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
const INSTALLED_APP_BUNDLE: &str = "/Applications/Alloto.app";
/// The exact ordinary executable inside that bundle.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
const INSTALLED_EXECUTABLE: &str = "/Applications/Alloto.app/Contents/MacOS/alloto-desktop";
/// The bundle metadata key that must equal the running product version.
#[cfg(target_os = "macos")]
const BUNDLE_VERSION_KEY: &str = "CFBundleShortVersionString";

#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// The real supported macOS version from `sw_vers`, or `None` when the probe is
/// missing, unparseable, or below the platform floor.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn supported_macos_version() -> Option<alloto_updater::OsVersion> {
    parse_macos_product_version(&command_stdout("/usr/bin/sw_vers", &["-productVersion"])?)
}

/// The native hardware architecture, refusing Rosetta and any mismatch with
/// the compiled process architecture.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn native_hardware_arch() -> Option<Arch> {
    let arm64 = command_stdout("/usr/sbin/sysctl", &["-in", "hw.optional.arm64"]);
    let translated = command_stdout("/usr/sbin/sysctl", &["-in", "sysctl.proc_translated"]);
    parse_hardware_arch(arm64.as_deref(), translated.as_deref(), compiled_arch())
}

/// The production host target: the real OS version and native hardware
/// architecture. There is no floor-only fallback.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn production_target() -> Option<Target> {
    Some(Target::new(
        Os::Macos,
        native_hardware_arch()?,
        supported_macos_version()?,
    ))
}

/// Whether `running` is exactly the expected regular executable, with no
/// symlinked app bundle, executable, or mismatch.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn installed_executable_is_exact(running: &Path, expected: &Path) -> bool {
    installed_regular_file_is_exact(expected)
        && fs::canonicalize(running).is_ok_and(|canonical| canonical == expected)
}

#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn installed_regular_file_is_exact(expected: &Path) -> bool {
    fs::canonicalize(expected).is_ok_and(|canonical| canonical == expected)
        && fs::symlink_metadata(expected).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Whether the installed app bundle is the exact supported location and not a
/// redirect.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn installed_bundle_is_exact() -> bool {
    let bundle = Path::new(INSTALLED_APP_BUNDLE);
    fs::canonicalize(bundle).is_ok_and(|canonical| canonical == bundle)
}

/// Compare the installed bundle metadata with the running product version.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn bundle_version_matches(metadata_version: Option<&str>, product_version: &str) -> bool {
    metadata_version
        .map(str::trim)
        .is_some_and(|version| !version.is_empty() && version == product_version)
}

/// Read `CFBundleShortVersionString` from the installed bundle with the
/// established `plutil` extractor. A missing, non-regular, or unreadable
/// metadata file is `None`.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn installed_bundle_version() -> Option<String> {
    let plist = Path::new(INSTALLED_APP_BUNDLE)
        .join("Contents")
        .join("Info.plist");
    if !installed_regular_file_is_exact(&plist) {
        return None;
    }
    let plist = plist.to_str()?;
    let version = command_stdout(
        "/usr/bin/plutil",
        &["-extract", BUNDLE_VERSION_KEY, "raw", "-o", "-", plist],
    )?;
    let version = version.trim().to_owned();
    (!version.is_empty()).then_some(version)
}

/// The full installed-application check used before attachment and every
/// action.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn installed_app_matches(expected: &Path, product_version: &str) -> bool {
    if !installed_bundle_is_exact() {
        return false;
    }
    if !installed_executable_is_exact(&std::env::current_exe().unwrap_or_default(), expected) {
        return false;
    }
    bundle_version_matches(installed_bundle_version().as_deref(), product_version)
}

/// The explicit hosted fixture variant: the running executable must be the
/// canonical executable below the owner-only RUNNER_TEMP case root, and its
/// bundle version must equal this binary's version. It never reads a home
/// directory, preference, credential, or Keychain item.
#[cfg(all(target_os = "macos", feature = "inplace-update-test"))]
fn fixture_installed_app_matches(expected: &Path) -> bool {
    if !hosted::fixture_installed_matches(expected) {
        return false;
    }
    let Some(app) = installed_app_from_executable(expected) else {
        return false;
    };
    let plist = app.join("Contents").join("Info.plist");
    let canonical = fs::canonicalize(&plist).ok();
    if canonical.as_deref() != Some(plist.as_path()) {
        return false;
    }
    let Some(plist) = plist.to_str() else {
        return false;
    };
    let output = mac_candidate_preflight::fixed_command(Path::new("/usr/bin/plutil"))
        .args(["-extract", BUNDLE_VERSION_KEY, "raw", "-o", "-", plist])
        .output();
    let Ok(output) = output else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let version = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    version == env!("CARGO_PKG_VERSION")
}

/// The effective account's private updater root.
///
/// The home directory comes from Darwin's account database, exactly like the
/// durable preferences path, so an inherited `HOME` or a launching wrapper
/// cannot redirect update storage. The formal build cannot reach this until a
/// production key is provisioned.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
pub(super) fn production_state_root() -> Option<PathBuf> {
    let home = crate::ui::preferences::platform_path::current_account_home().ok()?;
    Some(
        home.join("Library")
            .join("Application Support")
            .join("Alloto")
            .join("updater"),
    )
}

#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn production_backend() -> Option<Arc<dyn UpdateBackend>> {
    // Trust first: with no build-time key this returns before probing the OS,
    // reading the proxy environment, opening a socket, or touching the updater
    // root.
    let alloto_updater::UpdateAvailability::Available(key) = alloto_updater::trusted_update_key()
    else {
        return None;
    };
    // Then the exact installed app and the real native host, then the private
    // storage root.
    let target = production_target()?;
    let executable = PathBuf::from(INSTALLED_EXECUTABLE);
    if !installed_app_matches(&executable, env!("CARGO_PKG_VERSION")) {
        return None;
    }
    let state_root = production_state_root()?;
    let sources = ReleaseSources::new(PRODUCTION_GITHUB_OWNER, PRODUCTION_GITHUB_REPO).ok()?;
    let transport = alloto_updater::ReqwestTransport::new(&TransportConfig::default()).ok()?;
    Some(Arc::new(MacUpdateBackend::new_with(
        key,
        sources,
        target,
        state_root,
        Arc::new(transport),
        Some(executable),
    )))
}

#[cfg(all(not(target_os = "macos"), not(feature = "update-test")))]
fn production_backend() -> Option<Arc<dyn UpdateBackend>> {
    None
}

#[cfg(feature = "update-test")]
fn backend_for_build() -> Option<Arc<dyn UpdateBackend>> {
    hosted::backend_from_env()
}

#[cfg(not(feature = "update-test"))]
fn backend_for_build() -> Option<Arc<dyn UpdateBackend>> {
    production_backend()
}

/// Attach the product updater backend to the ordinary session when this build
/// has one. With no trusted key (the formal build) the session is returned
/// unchanged, so every update control stays unavailable.
///
/// Production without a trusted key attaches nothing. The explicit hosted
/// fixture route may attach the loopback backend and its ordinary restart.
pub fn attach_ordinary(session: UiSession) -> UiSession {
    match backend_for_build() {
        Some(backend) => {
            // The freshly spawned child is still inside its supervised attempt
            // (phase `spawned`); its inherited ready descriptor marks that case,
            // so it must not paint a manual-recovery notice before the helper's
            // terminal phase is written.
            let recovery =
                backend.recovery_pending() && std::env::var_os("ALLOTO_UPDATE_READY_FD").is_none();
            let mut session = session.with_update_backend(backend);
            if recovery {
                session = session.with_update_recovery_notice();
            }
            if std::env::var_os("ALLOTO_UPDATE_FAILED").is_some() {
                session = session.with_update_failure_notice();
            }
            session
        }
        None => session,
    }
}

/// The exact interface for the separate hosted observer: an optional
/// loopback-only backend, compiled only with `update-test`.
///
/// This can be driven directly (check, then download) without constructing an
/// ordinary session, so the observer never attaches settings or the credential
/// store. It never falls back to production trust or source.
#[cfg(feature = "update-test")]
pub fn hosted_backend_from_env() -> Option<Arc<dyn UpdateBackend>> {
    hosted::backend_from_env()
}

/// Run the ordinary local update trial from the hosted env. Compiled only for
/// the explicit `inplace-update-test` feature and gated by the same fail-closed
/// markers as [`hosted_backend_from_env`].
#[cfg(feature = "inplace-update-test")]
pub fn run_update_trial_from_env() -> i32 {
    hosted::run_trial_from_env()
}

/// True only when this `inplace-update-test` build is in the positively marked
/// GitHub-hosted native Intel fixture route and the running executable is the
/// exact fixture install under the owner-only RUNNER_TEMP case root. The
/// ordinary window and `--inplace-test` refuse to start without this proof.
#[cfg(feature = "inplace-update-test")]
pub fn update_test_route_available() -> bool {
    hosted::route_guard_ok()
}

/// Explicitly compile-gated hosted acceptance seam.
///
/// The separate hosted observer enables `--features update-test` and sets:
///
/// | variable | meaning |
/// | --- | --- |
/// | `GITHUB_ACTIONS`, `RUNNER_ENVIRONMENT`, `RUNNER_OS`, `RUNNER_ARCH`, `GITHUB_REPOSITORY` | positive GitHub-hosted macOS ARM64 proof; all must match |
/// | `ALLOTO_UPDATE_TEST_PORT` | nonzero loopback port |
/// | `ALLOTO_UPDATE_TEST_ROOT` | existing owner-owned strict child of the canonical `RUNNER_TEMP`; a fresh atomically created `0700` child is used for storage |
///
/// The observer serves the checked-in inert fixture envelope at
/// `/desktop/latest.json` and the checked-in inert fixture artifact at
/// `/v0.3.0/macos/<arch>/Alloto-macos-<arch>.dmg`. The fixture key is the
/// existing library test key, never a production key. Invalid input yields no
/// backend and no production fallback.
#[cfg(feature = "update-test")]
pub mod hosted {
    use std::{
        env,
        ffi::OsStr,
        fs, io,
        net::{Ipv4Addr, SocketAddr, TcpStream},
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };

    use alloto_updater::{
        CATALOG_URL, HttpRequest, HttpResponse, HttpTransport, PRIMARY_BASE, ReleaseSources,
        TransportFailure, UpdateKey,
    };

    use super::{MacUpdateBackend, fixture_target};
    use crate::ui::contract::UpdateBackend;

    /// The existing inert library fixture public key. Test-only.
    pub const FIXTURE_PUBLIC_KEY: &str =
        include_str!("../../../alloto-updater/fixtures/test-public-key.txt");
    /// The only loopback host this seam ever connects to.
    pub const LOOPBACK_HOST: &str = "127.0.0.1";
    pub const PORT_ENV: &str = "ALLOTO_UPDATE_TEST_PORT";
    pub const ROOT_ENV: &str = "ALLOTO_UPDATE_TEST_ROOT";
    pub const CASE_ENV: &str = "ALLOTO_UPDATE_TEST_CASE";
    const HOSTED_REPOSITORY: &str = "alloto-ai/alloto-desktop";
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    const IO_TIMEOUT: Duration = Duration::from_secs(20);
    const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum FixtureCase {
        Ready,
        NoReady,
        Tampered,
        StartupRecovery,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct HostedLaunch {
        port: u16,
        case_root: PathBuf,
        case: Option<FixtureCase>,
    }

    fn fixture_key() -> Option<UpdateKey> {
        UpdateKey::from_base64(FIXTURE_PUBLIC_KEY.trim()).ok()
    }

    /// All five hosted markers must match exactly. The in-place trial is
    /// native Intel only; the older `update-test` proof keeps its ARM64 marker
    /// so the #118 stage smoke ABI still resolves. Any other process fails
    /// closed.
    fn hosted_markers(mut value: impl FnMut(&str) -> Option<String>) -> bool {
        let expected_arch = if cfg!(feature = "inplace-update-test") {
            "X64"
        } else {
            "ARM64"
        };
        value("GITHUB_ACTIONS").as_deref() == Some("true")
            && value("RUNNER_ENVIRONMENT").as_deref() == Some("github-hosted")
            && value("RUNNER_OS").as_deref() == Some("macOS")
            && value("RUNNER_ARCH").as_deref() == Some(expected_arch)
            && value("GITHUB_REPOSITORY").as_deref() == Some(HOSTED_REPOSITORY)
    }

    fn parse_port(value: Option<&OsStr>) -> Option<u16> {
        value?
            .to_str()?
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
    }

    #[cfg(feature = "inplace-update-test")]
    fn parse_case(value: Option<&OsStr>) -> Option<FixtureCase> {
        match value?.to_str()? {
            "ready" => Some(FixtureCase::Ready),
            "no-ready" => Some(FixtureCase::NoReady),
            "tampered" => Some(FixtureCase::Tampered),
            "startup-recovery" => Some(FixtureCase::StartupRecovery),
            _ => None,
        }
    }

    /// The one trusted hosted scratch root: the canonical, existing
    /// `RUNNER_TEMP` directory. There is deliberately no `TMPDIR`,
    /// `env::temp_dir`, or other global temporary fallback.
    fn runner_temp_root() -> Option<PathBuf> {
        let path = PathBuf::from(env::var_os("RUNNER_TEMP")?);
        if !path.is_absolute() {
            return None;
        }
        let canonical = fs::canonicalize(path).ok()?;
        if !canonical.is_dir() {
            return None;
        }
        let metadata = fs::symlink_metadata(&canonical).ok()?;
        owned_by_current_user(&metadata).then_some(canonical)
    }

    fn owned_by_current_user(metadata: &fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            // SAFETY: geteuid takes no arguments and has no preconditions.
            metadata.uid() == unsafe { libc::geteuid() }
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            true
        }
    }

    /// The scratch parent must already exist, be a directory owned by the
    /// effective user, and canonicalize to a strict child of the canonical
    /// `RUNNER_TEMP` root. The in-place trial additionally requires the case
    /// root to have no group/world access. The seam never creates the parent or
    /// writes to it directly.
    fn scratch_parent(value: Option<&OsStr>, runner_temp: &Path, private: bool) -> Option<PathBuf> {
        let path = PathBuf::from(value?);
        if !path.is_absolute() {
            return None;
        }
        let canonical = fs::canonicalize(path).ok()?;
        if canonical == runner_temp || !canonical.starts_with(runner_temp) || !canonical.is_dir() {
            return None;
        }
        let metadata = fs::symlink_metadata(&canonical).ok()?;
        use std::os::unix::fs::MetadataExt as _;
        if metadata.file_type().is_symlink() || !owned_by_current_user(&metadata) {
            return None;
        }
        if private && metadata.mode() & 0o077 != 0 {
            return None;
        }
        Some(canonical)
    }

    /// Create the fixture subtree atomically owner-only and verify it was not
    /// adopted from a preexisting unsafe entry.
    #[cfg(any(test, not(feature = "inplace-update-test")))]
    fn create_scratch_child(parent: &Path) -> Option<PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = parent.join(format!("alloto-update-test-{}-{nonce}", std::process::id()));
        super::CatalogStateStore::new_private(path.join(super::STATE_FILE))
            .create_private_root()
            .ok()?;
        Some(path)
    }

    fn hosted_launch_from(
        mut value: impl FnMut(&str) -> Option<String>,
        runner_temp: &Path,
    ) -> Option<HostedLaunch> {
        if !hosted_markers(&mut value) {
            return None;
        }
        let port = parse_port(value(PORT_ENV).as_deref().map(OsStr::new))?;
        #[cfg(feature = "inplace-update-test")]
        let case = Some(parse_case(value(CASE_ENV).as_deref().map(OsStr::new))?);
        #[cfg(not(feature = "inplace-update-test"))]
        let case = None;
        let case_root = scratch_parent(
            value(ROOT_ENV).as_deref().map(OsStr::new),
            runner_temp,
            cfg!(feature = "inplace-update-test"),
        )?;
        Some(HostedLaunch {
            port,
            case_root,
            case,
        })
    }

    /// The exact fixture-installed executable. The case root is an
    /// owner-only directory under RUNNER_TEMP; the running executable must be
    /// the canonical `.../Alloto.app/Contents/MacOS/alloto-desktop` below it.
    #[cfg(feature = "inplace-update-test")]
    fn fixture_installed_executable(case_root: &Path) -> Option<PathBuf> {
        let executable = fs::canonicalize(env::current_exe().ok()?).ok()?;
        if !executable.starts_with(case_root)
            || executable.file_name()?.to_str()? != "alloto-desktop"
        {
            return None;
        }
        let app = executable.parent()?.parent()?.parent()?;
        (app.file_name()?.to_str()? == "Alloto.app").then_some(executable)
    }

    /// The same positive hosted Intel fixture context used by the app, exposed
    /// to the in-place helper and transaction setup. It validates every hosted
    /// marker, the canonical owner-only case root strictly below RUNNER_TEMP,
    /// the nonzero port, and exactly one valid case value; it reads no
    /// preference, credential, Keychain item, or user inventory.
    #[cfg(feature = "inplace-update-test")]
    pub(super) fn fixture_case_context() -> Option<(PathBuf, FixtureCase, u16)> {
        if !cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            return None;
        }
        let runner_temp = runner_temp_root()?;
        let launch = hosted_launch_from(|name| env::var(name).ok(), &runner_temp)?;
        let case = launch.case?;
        Some((launch.case_root, case, launch.port))
    }

    /// Re-check the running fixture install before every ordinary update action.
    #[cfg(feature = "inplace-update-test")]
    pub(super) fn fixture_installed_matches(expected: &Path) -> bool {
        let Some(root) =
            env::var_os(ROOT_ENV).and_then(|value| fs::canonicalize(PathBuf::from(value)).ok())
        else {
            return false;
        };
        let Some(executable) = fixture_installed_executable(&root) else {
            return false;
        };
        executable == expected
    }

    /// Read-only confinement proof used before any ordinary proof entry point.
    #[cfg(feature = "inplace-update-test")]
    pub(super) fn route_guard_ok() -> bool {
        if !cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            return false;
        }
        let Some(runner_temp) = runner_temp_root() else {
            return false;
        };
        let Some(launch) = hosted_launch_from(|name| env::var(name).ok(), &runner_temp) else {
            return false;
        };
        fixture_installed_executable(&launch.case_root).is_some()
    }

    /// Optional loopback-only backend for the hosted observer. The feature never
    /// falls back to production trust or source, on any input.
    pub(super) fn backend_from_env() -> Option<Arc<dyn UpdateBackend>> {
        let runner_temp = runner_temp_root()?;
        let launch = hosted_launch_from(|name| env::var(name).ok(), &runner_temp)?;
        let key = fixture_key()?;
        let sources = ReleaseSources::new("alloto-ai", "alloto-desktop").ok()?;
        let transport = Arc::new(LoopbackTransport::new(launch.port));
        #[cfg(feature = "inplace-update-test")]
        {
            if !cfg!(all(target_os = "macos", target_arch = "x86_64")) {
                return None;
            }
            let _ = launch.case;
            let state_root = launch.case_root.join("updater");
            super::CatalogStateStore::new_private(state_root.join(super::STATE_FILE))
                .prepare_private_root()
                .ok()?;
            let installed = fixture_installed_executable(&launch.case_root)?;
            Some(Arc::new(MacUpdateBackend::new_with(
                key,
                sources,
                fixture_target(),
                state_root,
                transport,
                Some(installed),
            )))
        }
        #[cfg(not(feature = "inplace-update-test"))]
        {
            if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                return None;
            }
            let _ = launch.case;
            // The #118 proof-only seam keeps its fresh scratch child and never
            // claims to be the installed application.
            let state_root = create_scratch_child(&launch.case_root)?;
            Some(Arc::new(MacUpdateBackend::new_with(
                key,
                sources,
                fixture_target(),
                state_root,
                transport,
                None,
            )))
        }
    }

    /// Drive the same ordinary check → download → restart sequence from the
    /// hosted fixture env. It returns fixed, sanitized marks only; it never
    /// names a path, key, signature, process or raw tool output and it never
    /// swaps a bundle or starts the helper by itself. The restart path is the
    /// ordinary product backend.
    #[cfg(feature = "inplace-update-test")]
    pub(super) fn run_trial_from_env() -> i32 {
        use crate::ui::contract::{UpdateCheck, UpdateProgress};
        let Some(backend) = backend_from_env() else {
            eprintln!("ALLOTO_UPDATE_TEST_REFUSED stage=guard reason=Guard");
            return 2;
        };
        let available = match backend.check() {
            Ok(UpdateCheck::Available(available)) => {
                eprintln!(
                    "ALLOTO_UPDATE_TEST_CHECK available version={}",
                    available.version
                );
                available
            }
            Ok(UpdateCheck::UpToDate) => {
                eprintln!("ALLOTO_UPDATE_TEST_CHECK current");
                return 0;
            }
            Ok(UpdateCheck::NoCompatibleRelease) => {
                eprintln!("ALLOTO_UPDATE_TEST_CHECK no-compatible");
                return 0;
            }
            Err(issue) => {
                if backend.take_integrity_rejection() == Some("check") {
                    eprintln!("ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=check");
                }
                eprintln!(
                    "ALLOTO_UPDATE_TEST_REFUSED stage=check reason={:?}",
                    issue.code
                );
                return 1;
            }
        };
        let mut progress = |_: UpdateProgress| {};
        let staged = match backend.download(&available, &mut progress) {
            Ok(staged) => {
                eprintln!("ALLOTO_UPDATE_TEST_STAGED version={}", staged.version);
                staged
            }
            Err(issue) => {
                if backend.take_integrity_rejection() == Some("download") {
                    eprintln!(
                        "ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=download reason=artifact-integrity"
                    );
                }
                eprintln!(
                    "ALLOTO_UPDATE_TEST_REFUSED stage=download reason={:?}",
                    issue.code
                );
                return 1;
            }
        };
        match backend.restart(&staged) {
            Ok(()) => {
                eprintln!(
                    "ALLOTO_UPDATE_TEST_RESTART_ARMED version={}",
                    staged.version
                );
                0
            }
            Err(issue) => {
                // Restart only supplies detail for fixed activation refusal tags.
                if let Some(detail) = issue.detail {
                    eprintln!(
                        "ALLOTO_UPDATE_TEST_REFUSED stage=restart reason={:?} detail={detail}",
                        issue.code
                    );
                } else {
                    eprintln!(
                        "ALLOTO_UPDATE_TEST_REFUSED stage=restart reason={:?}",
                        issue.code
                    );
                }
                1
            }
        }
    }

    fn loopback_destination(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    /// Map exactly one of the two trusted URL shapes to a literal loopback HTTP
    /// path. Any other URL, including the GitHub fallback, is refused. This is
    /// the same-host safety boundary: the test transport cannot reach a
    /// non-loopback destination.
    fn loopback_path(original: &str, port: u16) -> Result<String, TransportFailure> {
        if port == 0 {
            return Err(TransportFailure::new("loopback port is zero"));
        }
        let relative = if original == CATALOG_URL {
            "desktop/latest.json".to_owned()
        } else if let Some(relative) = original.strip_prefix(PRIMARY_BASE) {
            relative.to_owned()
        } else {
            return Err(TransportFailure::new(
                "loopback test transport refused a non-trusted URL",
            ));
        };
        let valid = !relative.is_empty()
            && !relative.contains('\\')
            && !relative.contains('?')
            && !relative.contains('#')
            && relative
                .split('/')
                .all(|component| !component.is_empty() && component != "." && component != "..");
        if !valid {
            return Err(TransportFailure::new(
                "loopback test transport refused an unsafe path",
            ));
        }
        Ok(format!("/{relative}"))
    }

    /// Inert single-hop HTTP transport for the loopback observer. It resolves
    /// only the two trusted URL shapes and always connects to `127.0.0.1`.
    struct LoopbackTransport {
        port: u16,
    }

    impl LoopbackTransport {
        fn new(port: u16) -> Self {
            Self { port }
        }
    }

    impl HttpTransport for LoopbackTransport {
        fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure> {
            let path = loopback_path(&request.url, self.port)?;
            let accept = request
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("accept"))
                .map(|(_, value)| value.as_str())
                .unwrap_or("application/octet-stream");
            let user_agent = request
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                .map(|(_, value)| value.as_str())
                .unwrap_or("alloto-desktop-update-test");

            let mut stream =
                TcpStream::connect_timeout(&loopback_destination(self.port), CONNECT_TIMEOUT)
                    .map_err(|_| TransportFailure::new("loopback connect failed"))?;
            stream
                .set_read_timeout(Some(IO_TIMEOUT))
                .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
                .map_err(|_| TransportFailure::new("loopback timeout setup failed"))?;

            let request_bytes = format!(
                "GET {path} HTTP/1.1\r\nHost: {LOOPBACK_HOST}:{}\r\nAccept: {accept}\r\n\
                 User-Agent: {user_agent}\r\nConnection: close\r\n\r\n",
                self.port
            );
            use io::Write as _;
            stream
                .write_all(request_bytes.as_bytes())
                .and_then(|()| stream.flush())
                .map_err(|_| TransportFailure::new("loopback request write failed"))?;

            let mut response = Vec::new();
            let mut chunk = [0_u8; 8 * 1024];
            use io::Read as _;
            loop {
                let read = stream
                    .read(&mut chunk)
                    .map_err(|_| TransportFailure::new("loopback response read failed"))?;
                if read == 0 {
                    break;
                }
                if response.len() + read > MAX_RESPONSE_BYTES {
                    return Err(TransportFailure::new(
                        "loopback response exceeded the test budget",
                    ));
                }
                response.extend_from_slice(&chunk[..read]);
            }

            parse_loopback_response(response)
        }
    }

    fn parse_loopback_response(response: Vec<u8>) -> Result<HttpResponse, TransportFailure> {
        let header_end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| TransportFailure::new("loopback response had no header terminator"))?;
        let head = std::str::from_utf8(&response[..header_end])
            .map_err(|_| TransportFailure::new("loopback response headers were not UTF-8"))?;
        let mut lines = head.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| TransportFailure::new("loopback response had no status line"))?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| TransportFailure::new("loopback response status was invalid"))?;

        let mut location = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                return Err(TransportFailure::new(
                    "loopback response must not use chunked encoding",
                ));
            }
            if name.eq_ignore_ascii_case("location") {
                location = Some(value.to_owned());
            }
        }

        Ok(HttpResponse {
            status,
            location,
            body: Box::new(io::Cursor::new(response[header_end + 4..].to_vec())),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use alloto_updater::{CATALOG_URL, PRIMARY_BASE};

        #[cfg(target_os = "macos")]
        fn temp_root(label: &str) -> crate::updater::tests::TempRoot {
            crate::updater::tests::TempRoot::new(label)
        }

        #[test]
        fn fixture_key_is_the_existing_library_test_key() {
            let key = fixture_key().expect("fixture public key decodes");
            assert_eq!(
                key.to_base64(),
                include_str!("../../../alloto-updater/fixtures/test-public-key.txt").trim()
            );
        }

        #[test]
        fn loopback_path_accepts_only_the_two_trusted_shapes() {
            assert_eq!(
                loopback_path(CATALOG_URL, 8080).expect("catalog maps"),
                "/desktop/latest.json"
            );
            let artifact =
                "https://dl.alloto.ai/desktop/v0.3.0/macos/aarch64/Alloto-macos-aarch64.dmg";
            assert_eq!(
                loopback_path(artifact, 8080).expect("artifact maps"),
                "/v0.3.0/macos/aarch64/Alloto-macos-aarch64.dmg"
            );

            for refused in [
                "https://github.com/alloto-ai/alloto-desktop/releases/download/v0.3.0/a.dmg",
                "https://evil.example/desktop/latest.json",
                "https://dl.alloto.ai.evil/desktop/latest.json",
                "https://dl.alloto.ai/desktop/../secret",
                "https://dl.alloto.ai/desktop/",
                "http://dl.alloto.ai/desktop/latest.json",
            ] {
                assert!(
                    loopback_path(refused, 8080).is_err(),
                    "must refuse {refused}"
                );
                assert!(loopback_path(PRIMARY_BASE, 8080).is_err());
            }
            assert!(loopback_path(CATALOG_URL, 0).is_err());
        }

        #[test]
        fn loopback_destination_is_literal_loopback() {
            let destination = loopback_destination(9123);
            assert!(destination.ip().is_loopback());
            assert_eq!(destination.port(), 9123);
        }

        #[test]
        fn hosted_markers_must_all_match() {
            let valid = |name: &str| match name {
                "GITHUB_ACTIONS" => Some("true".to_owned()),
                "RUNNER_ENVIRONMENT" => Some("github-hosted".to_owned()),
                "RUNNER_OS" => Some("macOS".to_owned()),
                "RUNNER_ARCH" => Some(
                    if cfg!(feature = "inplace-update-test") {
                        "X64"
                    } else {
                        "ARM64"
                    }
                    .to_owned(),
                ),
                "GITHUB_REPOSITORY" => Some("alloto-ai/alloto-desktop".to_owned()),
                _ => None,
            };
            assert!(hosted_markers(valid));
            assert!(!hosted_markers(|_| None));
            assert!(!hosted_markers(|name| {
                if name == "RUNNER_ARCH" {
                    Some(
                        if cfg!(feature = "inplace-update-test") {
                            "ARM64"
                        } else {
                            "X64"
                        }
                        .to_owned(),
                    )
                } else {
                    valid(name)
                }
            }));
            assert!(!hosted_markers(|name| {
                if name == "GITHUB_REPOSITORY" {
                    Some("someone/fork".to_owned())
                } else {
                    valid(name)
                }
            }));
        }

        #[test]
        #[cfg(target_os = "macos")]
        fn hosted_launch_requires_a_scratch_parent_under_runner_temp() {
            let runner_temp = temp_root("hosted-runner-temp");
            let scratch = create_scratch_child(runner_temp.path()).expect("private scratch child");
            let env = |port: &str, root: &Path| {
                let root = root.to_string_lossy().into_owned();
                let port = port.to_owned();
                move |name: &str| match name {
                    "GITHUB_ACTIONS" => Some("true".to_owned()),
                    "RUNNER_ENVIRONMENT" => Some("github-hosted".to_owned()),
                    "RUNNER_OS" => Some("macOS".to_owned()),
                    "RUNNER_ARCH" => Some(
                        if cfg!(feature = "inplace-update-test") {
                            "X64"
                        } else {
                            "ARM64"
                        }
                        .to_owned(),
                    ),
                    "GITHUB_REPOSITORY" => Some("alloto-ai/alloto-desktop".to_owned()),
                    PORT_ENV => Some(port.clone()),
                    ROOT_ENV => Some(root.clone()),
                    CASE_ENV => Some("ready".to_owned()),
                    _ => None,
                }
            };

            let launch = hosted_launch_from(env("8080", &scratch), runner_temp.path())
                .expect("valid hosted launch");
            assert_eq!(launch.port, 8080);
            assert_eq!(launch.case_root, fs::canonicalize(&scratch).unwrap());
            #[cfg(feature = "inplace-update-test")]
            assert_eq!(launch.case, Some(FixtureCase::Ready));
            #[cfg(not(feature = "inplace-update-test"))]
            assert_eq!(launch.case, None);

            assert!(hosted_launch_from(env("0", &scratch), runner_temp.path()).is_none());
            assert!(hosted_launch_from(env("not-a-port", &scratch), runner_temp.path()).is_none());
            let file = runner_temp.path().join("not-a-directory");
            fs::write(&file, b"x").unwrap();
            assert!(hosted_launch_from(env("8080", &file), runner_temp.path()).is_none());
            assert!(hosted_launch_from(env("8080", Path::new("/")), runner_temp.path()).is_none());
            // RUNNER_TEMP itself is not a child of itself.
            assert!(
                hosted_launch_from(env("8080", runner_temp.path()), runner_temp.path()).is_none()
            );
            // A valid private directory outside RUNNER_TEMP is refused, even if
            // it is otherwise the same shape.
            let other = temp_root("hosted-other");
            assert!(hosted_launch_from(env("8080", other.path()), runner_temp.path()).is_none());
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    use alloto_updater::{
        CATALOG_URL, GITHUB_BASE, HttpRequest, HttpResponse, InstallTrial, PRIMARY_BASE,
        Sha256Digest, TransportFailure,
    };
    #[cfg(target_os = "macos")]
    use std::{
        io::Cursor,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
        },
        time::{SystemTime, UNIX_EPOCH},
    };

    #[cfg(target_os = "macos")]
    const ENVELOPE: &[u8] = include_bytes!("../../../alloto-updater/fixtures/sample-envelope.json");
    #[cfg(target_os = "macos")]
    const ARTIFACT: &[u8] = include_bytes!("../../../alloto-updater/fixtures/sample-artifact.bin");
    #[cfg(target_os = "macos")]
    const FIXTURE_KEY: &str = include_str!("../../../alloto-updater/fixtures/test-public-key.txt");
    #[cfg(target_os = "macos")]
    const FIXTURE_VERSION: &str = "0.3.0";

    #[cfg(target_os = "macos")]
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    /// A unique owner-only directory under the platform temporary directory. It
    /// is removed on drop; no test reads or writes host application data.
    #[cfg(target_os = "macos")]
    pub(crate) struct TempRoot {
        path: PathBuf,
    }

    #[cfg(target_os = "macos")]
    impl TempRoot {
        pub(crate) fn new(label: &str) -> Self {
            let nonce = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock is after the Unix epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "alloto-desktop-updater-{label}-{}-{nanos}-{nonce}",
                std::process::id()
            ));
            use std::os::unix::fs::DirBuilderExt as _;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create unique owner-only temporary directory");
            // The updater's scoped storage refuses symlinked path components;
            // macOS `/var` is a symlink to `/private/var`. Use the real path.
            let path = fs::canonicalize(&path).expect("canonicalize temporary directory");
            Self { path }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(target_os = "macos")]
    type Reply = (u16, Vec<u8>);

    /// Scripted inert transport. It records every request URL, returns the
    /// scripted reply for the catalog and the primary/fallback artifact URLs,
    /// and never opens a socket.
    #[cfg(target_os = "macos")]
    struct ScriptedTransport {
        catalog: Mutex<Option<Vec<u8>>>,
        primary: Mutex<Option<Reply>>,
        fallback: Mutex<Option<Reply>>,
        requests: Mutex<Vec<String>>,
        advance_before_artifact: Mutex<Option<CatalogStateStore>>,
    }

    #[cfg(target_os = "macos")]
    impl ScriptedTransport {
        fn new() -> Self {
            Self {
                catalog: Mutex::new(None),
                primary: Mutex::new(None),
                fallback: Mutex::new(None),
                requests: Mutex::new(Vec::new()),
                advance_before_artifact: Mutex::new(None),
            }
        }

        /// Simulate a legitimate concurrent acceptance write that lands after
        /// the offer was made but before the artifact bytes are returned.
        fn advance_acceptance_before_artifact(&self, store: CatalogStateStore) {
            *self.advance_before_artifact.lock().unwrap() = Some(store);
        }

        fn set_catalog(&self, bytes: impl Into<Vec<u8>>) {
            *self.catalog.lock().unwrap() = Some(bytes.into());
        }

        fn set_primary(&self, status: u16, bytes: impl Into<Vec<u8>>) {
            *self.primary.lock().unwrap() = Some((status, bytes.into()));
        }

        fn set_fallback(&self, status: u16, bytes: impl Into<Vec<u8>>) {
            *self.fallback.lock().unwrap() = Some((status, bytes.into()));
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn catalog_requests(&self) -> usize {
            self.requests()
                .iter()
                .filter(|url| url.as_str() == CATALOG_URL)
                .count()
        }

        fn artifact_requests(&self) -> usize {
            self.requests()
                .iter()
                .filter(|url| {
                    url.as_str() != CATALOG_URL
                        && (url.starts_with(PRIMARY_BASE) || url.starts_with(GITHUB_BASE))
                })
                .count()
        }
    }

    #[cfg(target_os = "macos")]
    impl HttpTransport for ScriptedTransport {
        fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure> {
            self.requests.lock().unwrap().push(request.url.clone());
            if request.url != CATALOG_URL
                && let Some(store) = self.advance_before_artifact.lock().unwrap().take()
            {
                // A legitimate other process advances the accepted record while
                // this one is fetching. The final locked check must see it.
                store
                    .record(CatalogState::new(4, Sha256Digest::of(b"concurrent")).into())
                    .expect("concurrent acceptance advances the record");
            }
            let (status, body) = if request.url == CATALOG_URL {
                match self.catalog.lock().unwrap().clone() {
                    Some(body) => (200, body),
                    None => (404, Vec::new()),
                }
            } else if request.url.starts_with(PRIMARY_BASE) {
                self.primary
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or((404, Vec::new()))
            } else if request.url.starts_with(GITHUB_BASE) {
                self.fallback
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or((404, Vec::new()))
            } else {
                return Err(TransportFailure::new("scripted transport refused a URL"));
            };
            Ok(HttpResponse {
                status,
                location: None,
                body: Box::new(Cursor::new(body)),
            })
        }
    }

    #[cfg(target_os = "macos")]
    fn fixture_key() -> UpdateKey {
        UpdateKey::from_base64(FIXTURE_KEY.trim()).expect("valid inert fixture key")
    }

    #[cfg(target_os = "macos")]
    fn sources() -> ReleaseSources {
        ReleaseSources::new("alloto-ai", "alloto-desktop").expect("valid fixture repository")
    }

    #[cfg(target_os = "macos")]
    fn backend(root: &Path) -> (MacUpdateBackend, Arc<ScriptedTransport>) {
        let transport = Arc::new(ScriptedTransport::new());
        let shared: SharedTransport = transport.clone();
        let backend = MacUpdateBackend::new_with(
            fixture_key(),
            sources(),
            fixture_target(),
            root.to_path_buf(),
            shared,
            None,
        );
        (backend, transport)
    }

    #[cfg(target_os = "macos")]
    fn available(backend: &MacUpdateBackend, transport: &ScriptedTransport) -> AvailableUpdate {
        transport.set_catalog(ENVELOPE.to_vec());
        match backend.check().expect("check succeeds") {
            UpdateCheck::Available(update) => update,
            other => panic!("expected an available update, got {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    fn no_progress(_: UpdateProgress) {}

    #[cfg(target_os = "macos")]
    #[test]
    fn check_is_catalog_only_and_records_the_accepted_identity() {
        let root = TempRoot::new("check-only");
        let (backend, transport) = backend(root.path());

        let update = available(&backend, &transport);
        assert_eq!(update.version, FIXTURE_VERSION);
        assert_eq!(transport.catalog_requests(), 1);
        assert_eq!(
            transport.artifact_requests(),
            0,
            "a check must never request the artifact"
        );

        let state = CatalogStateStore::new(root.path().join(STATE_FILE))
            .load()
            .expect("state loads")
            .expect("accepted catalog recorded");
        assert_eq!(state.generation(), 3);
    }

    #[test]
    fn absent_production_trust_attaches_no_backend_and_does_no_work() {
        #[cfg(all(target_os = "macos", not(feature = "update-test")))]
        {
            if alloto_updater::trusted_update_key().is_available() {
                // The packaging slice has provisioned a key; this slice's
                // formal-build assertion no longer applies.
                return;
            }
            assert!(super::production_backend().is_none());
        }
        #[cfg(all(not(target_os = "macos"), not(feature = "update-test")))]
        assert!(super::production_backend().is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn download_404_from_both_hosts_stages_nothing() {
        let root = TempRoot::new("download-404");
        let (backend, transport) = backend(root.path());
        let update = available(&backend, &transport);

        transport.set_primary(404, Vec::new());
        transport.set_fallback(404, Vec::new());
        let error = backend
            .download(&update, &mut no_progress)
            .expect_err("both hosts missing must fail");
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(transport.catalog_requests(), 1);
        assert_eq!(transport.artifact_requests(), 2);
        assert!(
            !root.path().join(STAGE_DIR).exists(),
            "a failed download must not create the staging root"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn altered_synthetic_bytes_are_refused_before_staging() {
        let root = TempRoot::new("altered-bytes");
        let (backend, transport) = backend(root.path());
        let update = available(&backend, &transport);

        let mut altered = ARTIFACT.to_vec();
        altered[0] ^= 0xff;
        transport.set_primary(200, altered);
        let error = backend
            .download(&update, &mut no_progress)
            .expect_err("altered bytes must fail verification");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            transport.artifact_requests(),
            1,
            "a corrupt body is terminal"
        );
        assert!(!root.path().join(STAGE_DIR).exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn stale_offer_is_refused_before_any_artifact_request() {
        let root = TempRoot::new("stale-offer");
        let (backend, transport) = backend(root.path());
        let update = available(&backend, &transport);
        assert_eq!(transport.catalog_requests(), 1);

        // Another accepted catalog advanced the durable record after the offer.
        let store = CatalogStateStore::new(root.path().join(STATE_FILE));
        store
            .record(CatalogState::new(4, Sha256Digest::of(b"newer manifest")).into())
            .expect("advances the accepted generation");

        let error = backend
            .download(&update, &mut no_progress)
            .expect_err("a stale offer must be refused");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            transport.artifact_requests(),
            0,
            "a stale offer must be refused before any artifact request"
        );
        assert!(!root.path().join(STAGE_DIR).exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn superseded_offer_fails_closed_under_the_final_locked_check() {
        let root = TempRoot::new("superseded-during-fetch");
        let (backend, transport) = backend(root.path());
        let update = available(&backend, &transport);
        transport.set_primary(200, ARTIFACT.to_vec());

        // The durable record legitimately advances while the exact artifact is
        // being fetched. The final lock-held identity check must still refuse
        // the older offer, and nothing may be staged.
        let store = CatalogStateStore::new(root.path().join(STATE_FILE));
        transport.advance_acceptance_before_artifact(store);
        let error = backend
            .download(&update, &mut no_progress)
            .expect_err("a superseded offer must fail closed");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(transport.artifact_requests(), 1);
        assert!(!root.path().join(STAGE_DIR).exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn download_refuses_a_version_other_than_the_private_offer() {
        let root = TempRoot::new("wrong-offer");
        let (backend, transport) = backend(root.path());
        available(&backend, &transport);

        let error = backend
            .download(
                &AvailableUpdate {
                    version: "9.9.9".to_owned(),
                },
                &mut no_progress,
            )
            .expect_err("a different version must not consume the offer");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(transport.artifact_requests(), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn restart_is_refused_and_launches_nothing() {
        let root = TempRoot::new("restart");
        let (backend, _transport) = backend(root.path());
        let error = backend
            .restart(&StagedUpdate {
                version: FIXTURE_VERSION.to_owned(),
            })
            .expect_err("restart is not implemented in this slice");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verified_download_stages_only_inside_the_private_root() {
        let root = TempRoot::new("staged");
        let (backend, transport) = backend(root.path());
        let update = available(&backend, &transport);
        transport.set_primary(200, ARTIFACT.to_vec());

        let mut events = Vec::new();
        let staged = backend
            .download(&update, &mut |progress| {
                events.push((progress.downloaded(), progress.total()));
            })
            .expect("verified fixture stages");

        assert_eq!(staged.version, FIXTURE_VERSION);
        assert_eq!(
            transport.catalog_requests(),
            1,
            "download never re-fetches the catalog"
        );
        assert_eq!(transport.artifact_requests(), 1);
        assert!(
            events
                .iter()
                .any(|(downloaded, total)| *downloaded == 40 && *total == 40),
            "bounded progress must reach the exact signed total: {events:?}"
        );

        let trial = InstallTrial::open(&root.path().join(STAGE_DIR)).expect("staging root opens");
        let pending = trial
            .state()
            .pending
            .as_ref()
            .expect("pending install recorded");
        assert_eq!(pending.version.to_string(), FIXTURE_VERSION);
        assert_eq!(pending.size, ARTIFACT.len() as u64);
        let payload = root
            .path()
            .join(STAGE_DIR)
            .join("payloads")
            .join(FIXTURE_VERSION)
            .join(&pending.file_name);
        assert_eq!(fs::read(payload).expect("staged payload reads"), ARTIFACT);
    }

    #[test]
    fn macos_product_version_parses_only_real_supported_values() {
        assert_eq!(
            parse_macos_product_version("14.5\n"),
            Some(alloto_updater::OsVersion::new(14, 5, 0, 0))
        );
        assert_eq!(
            parse_macos_product_version("14.5.1"),
            Some(alloto_updater::OsVersion::new(14, 5, 1, 0))
        );
        assert_eq!(
            parse_macos_product_version("12"),
            Some(alloto_updater::OsVersion::new(12, 0, 0, 0))
        );
        for refused in [
            "",
            "11.7",
            "14.5.1.2",
            "14.x",
            "14..1",
            "not-a-version",
            "0.9",
        ] {
            assert_eq!(
                parse_macos_product_version(refused),
                None,
                "must refuse {refused:?}"
            );
        }
    }

    #[test]
    fn native_arch_probe_refuses_emulation_and_unknowns() {
        use alloto_updater::Arch;
        assert_eq!(
            parse_hardware_arch(Some("1"), Some("0"), Arch::Aarch64),
            Some(Arch::Aarch64)
        );
        // Intel has no translation sysctl at all.
        assert_eq!(
            parse_hardware_arch(Some("0"), None, Arch::X86_64),
            Some(Arch::X86_64)
        );
        // Intel Macs may also omit the Apple Silicon feature OID entirely.
        assert_eq!(
            parse_hardware_arch(None, None, Arch::X86_64),
            Some(Arch::X86_64)
        );
        // Rosetta, a mismatch, or an unknown probe is refused.
        assert_eq!(
            parse_hardware_arch(Some("1"), Some("1"), Arch::X86_64),
            None
        );
        assert_eq!(
            parse_hardware_arch(Some("1"), Some("0"), Arch::X86_64),
            None
        );
        assert_eq!(
            parse_hardware_arch(Some("0"), Some("0"), Arch::Aarch64),
            None
        );
        assert_eq!(
            parse_hardware_arch(Some("2"), Some("0"), Arch::X86_64),
            None
        );
        assert_eq!(
            parse_hardware_arch(Some("1"), Some("2"), Arch::Aarch64),
            None
        );
        assert_eq!(parse_hardware_arch(None, Some("0"), Arch::Aarch64), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn existing_private_root_is_verified_not_adopted() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = TempRoot::new("private-root");
        let safe = base.path().join("safe");
        let ensure_private_root = |path| backend(path).0.ensure_root();
        ensure_private_root(&safe).expect("a missing root is created owner-only");
        let metadata = fs::symlink_metadata(&safe).expect("created root");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        ensure_private_root(&safe).expect("an already private root is accepted");

        let loose = base.path().join("loose");
        fs::create_dir(&loose).expect("loose root");
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).expect("loosen mode");
        assert_eq!(
            ensure_private_root(&loose).expect_err("group/other access is refused"),
            Issue::new(ErrorCode::UnsafePath)
        );

        let link = base.path().join("link");
        std::os::unix::fs::symlink(&safe, &link).expect("root symlink");
        assert_eq!(
            ensure_private_root(&link).expect_err("a symlinked root is refused"),
            Issue::new(ErrorCode::UnsafePath)
        );

        let file = base.path().join("file");
        fs::write(&file, b"x").expect("root file");
        assert_eq!(
            ensure_private_root(&file).expect_err("a non-directory root is refused"),
            Issue::new(ErrorCode::UnsafePath)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn existing_private_root_requires_safe_ancestors() {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        let base = TempRoot::new("ancestor-metadata");
        let parent = base.path().join("parent");
        let root = parent.join("updater");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(
            backend(&root).0.ensure_root(),
            Err(Issue::new(ErrorCode::UnsafePath))
        );
        let absent = parent.join("absent/updater");
        assert_eq!(
            backend(&absent).0.ensure_root(),
            Err(Issue::new(ErrorCode::UnsafePath))
        );
        assert!(!parent.join("absent").exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn catalog_store_rechecks_the_directory_before_opening_its_lock() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = TempRoot::new("store-directory-metadata");
        let root = base.path().join("updater");
        let (backend, _) = backend(&root);
        backend.ensure_root().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(backend.store.lock(), Err(StateError::Io(error))
            if error.kind() == io::ErrorKind::InvalidInput));
        assert!(!backend.store.lock_path().exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn owner_only_storage_mode_does_not_override_acl_grants() {
        let base = TempRoot::new("storage-acl-metadata");
        let root = base.path().join("updater");
        let (backend, _) = backend(&root);
        backend.ensure_root().unwrap();

        let chmod = |op, entry| {
            assert!(
                std::process::Command::new("/bin/chmod")
                    .args([op, entry])
                    .arg(&root)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        chmod("+a", "everyone deny delete");
        backend
            .ensure_root()
            .expect("a deny-only ACL grants no access");
        chmod("+a", "everyone allow list");
        let err = backend.ensure_root();
        // Remove the deny entry as well so the private fixture can be removed.
        assert!(
            std::process::Command::new("/bin/chmod")
                .arg("-N")
                .arg(&root)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(err, Err(Issue::new(ErrorCode::UnsafePath)));
    }

    #[cfg(all(target_os = "macos", not(feature = "update-test")))]
    #[test]
    fn installed_executable_requires_exact_inner_bundle_path() {
        let base = TempRoot::new("inner-bundle-path");
        let bundle = base.path().join("Alloto.app");
        let real = bundle.join("RealContents/MacOS");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("alloto-desktop"), b"inert").unwrap();
        fs::write(bundle.join("RealContents/Info.plist"), b"inert").unwrap();
        std::os::unix::fs::symlink("RealContents", bundle.join("Contents")).unwrap();
        let expected = bundle.join("Contents/MacOS/alloto-desktop");
        let running = fs::canonicalize(&expected).unwrap();
        assert!(!installed_executable_is_exact(&running, &expected));
        assert!(!installed_regular_file_is_exact(
            &bundle.join("Contents/Info.plist")
        ));
    }

    #[cfg(all(target_os = "macos", not(feature = "update-test")))]
    #[test]
    fn installed_executable_identity_rejects_links_and_version_mismatch() {
        let base = TempRoot::new("installed-layout");
        let bundle = base.path().join("Alloto.app");
        let macos = bundle.join("Contents").join("MacOS");
        fs::create_dir_all(&macos).expect("bundle tree");
        let executable = macos.join("alloto-desktop");
        fs::write(&executable, b"inert").expect("inert executable");
        let plist = bundle.join("Contents/Info.plist");
        fs::write(&plist, b"inert").unwrap();
        assert!(installed_regular_file_is_exact(&plist));

        // The production constant points at /Applications; use the fixture's
        // exact executable path in this layout-only check.
        let running = fs::canonicalize(&executable).expect("canonical executable");
        assert!(installed_executable_is_exact(&running, &executable));
        assert!(bundle_version_matches(Some("0.1.0"), "0.1.0"));
        assert!(!bundle_version_matches(Some("0.1.0"), "0.1.1"));
        assert!(!bundle_version_matches(None, "0.1.0"));

        let link = macos.join("linked");
        std::os::unix::fs::symlink(&executable, &link).expect("executable link");
        assert!(!installed_executable_is_exact(&executable, &link));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unsafe_preexisting_stage_root_is_refused_not_adopted() {
        let root = TempRoot::new("unsafe-stage");
        let (backend, transport) = backend(root.path());
        let update = available(&backend, &transport);
        transport.set_primary(200, ARTIFACT.to_vec());

        let outside = root.path().join("outside");
        fs::create_dir(&outside).expect("outside directory");
        std::os::unix::fs::symlink(&outside, root.path().join(STAGE_DIR)).expect("staging symlink");
        let error = backend
            .download(&update, &mut no_progress)
            .expect_err("a symlinked staging root must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert!(
            !outside.join("payloads").exists(),
            "nothing may be written through the rejected root"
        );
    }
}
