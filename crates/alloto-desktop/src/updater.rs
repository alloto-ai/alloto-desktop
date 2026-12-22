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
//! * `restart` is deliberately refused. This slice makes no install, restart,
//!   activation, or "applies later" claim: product-owned handoff is a later
//!   slice. A successfully staged update is reported only as a safe scoped
//!   staged state.
//!
//! # Production behavior
//!
//! The repository ships no production public key yet, so
//! [`alloto_updater::trusted_update_key`] reports updates as unavailable. In
//! that case the ordinary launch attaches no backend at all, so no network
//! request, state file, staging root, or settings write can happen. When the
//! packaging slice provisions the key, this module uses the existing
//! `dl.alloto.ai` primary and GitHub fallback sources and the effective
//! account's private updater root under `Library/Application Support/Alloto`.
//!
//! # Hosted acceptance seam
//!
//! The nondefault `update-test` feature is independent of `test-endpoint` and
//! never touches the model, settings, or credential paths. It compiles a
//! test-only fixture public key and a literal `http://127.0.0.1:<port>`
//! transport used only by the separate hosted observer. It fails closed with no
//! backend (and therefore no production fallback) unless the process is a
//! positively marked GitHub-hosted macOS ARM64 runner, the explicit port is
//! nonzero, and the explicit scratch parent is an existing directory under a
//! disposable temporary root. All writes go to a fresh owner-only child of that
//! parent, and the loopback transport only ever maps the two trusted URL shapes
//! to `127.0.0.1`; a GitHub fallback URL is refused rather than resolved.
//!
//! # Known limits
//!
//! * The host target uses the compiled architecture, the real running package
//!   version, and the platform floor (`macOS 12`) as the OS version. This slice
//!   adds no native OS-version probe or architecturally inferred version.
//! * There is no scheduler, installer, replacement, rollback helper, or
//!   restart. Catalog fetches and downloads happen only on explicit user
//!   actions.
//! * The staged state is diagnostic; it is not an installer capability and it
//!   is never activated here.

use std::{
    fs, io,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[cfg(any(test, target_os = "macos", feature = "update-test"))]
use alloto_updater::{Arch, MACOS_MINIMUM, Os, Target};
use alloto_updater::{
    ArtifactDownload, ArtifactProgress, ArtifactProgressObserver, CatalogState, CatalogStateStore,
    CheckError, CheckStatus, DownloadError, HttpTransport, InstallTrial, ReleaseSources,
    StageOutcome, StateError, TransportConfig, TrialError, UpdateKey, UpdatePlan, VerifiedUpdate,
    check_update_persisted, fetch_verified_artifact_with_progress,
};

use crate::ui::contract::{
    AvailableUpdate, ErrorCode, Issue, StagedUpdate, UpdateAvailability as UiUpdateAvailability,
    UpdateBackend, UpdateCheck, UpdateProgress,
};
use crate::ui::model::UiSession;

/// Durable catalog acceptance record inside the updater-owned root.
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
    state_root: PathBuf,
    store: CatalogStateStore,
    transport: SharedTransport,
    config: TransportConfig,
    offer: Mutex<Option<UpdateOffer>>,
}

impl MacUpdateBackend {
    #[cfg(any(test, target_os = "macos", feature = "update-test"))]
    fn new_with(
        key: UpdateKey,
        sources: ReleaseSources,
        target: Target,
        state_root: PathBuf,
        transport: SharedTransport,
    ) -> Self {
        let store = CatalogStateStore::new(state_root.join(STATE_FILE));
        Self {
            key,
            sources,
            target,
            state_root,
            store,
            transport,
            config: TransportConfig::default(),
            offer: Mutex::new(None),
        }
    }

    fn stage_root(&self) -> PathBuf {
        self.state_root.join(STAGE_DIR)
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

    /// Create the private updater root if needed with owner-only permissions on
    /// Unix. An existing path is left alone: the scoped storage backend refuses
    /// a symlink or non-directory, so this helper never chmods a link target.
    fn ensure_root(&self) -> Result<(), Issue> {
        match fs::symlink_metadata(&self.state_root) {
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_issue(error)),
        }
        if let Some(parent) = self.state_root.parent() {
            fs::create_dir_all(parent).map_err(io_issue)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&self.state_root) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                Err(error) => Err(io_issue(error)),
            }
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&self.state_root).map_err(io_issue)
        }
    }

    /// Refuse an offer that is no longer the catalog identity the durable store
    /// accepted. This runs under the store's existing advisory lock and never
    /// fetches anything.
    fn validate_offer(&self, offer: &UpdateOffer) -> Result<(), Issue> {
        let accepted = self.store.load().map_err(map_state_error)?;
        let current = matches!(
            accepted,
            Some(state)
                if state.generation() == offer.acceptance.generation()
                    && state.payload_sha256() == offer.acceptance.payload_sha256()
        );
        if !current {
            // A moved or missing acceptance record makes this offer permanently
            // stale. Drop it so a later retry cannot adopt it by accident.
            self.clear_offer();
            return Err(Issue::new(ErrorCode::Conflict));
        }
        Ok(())
    }

    fn open_or_create_trial(&self) -> Result<InstallTrial, TrialError> {
        let root = self.stage_root();
        match InstallTrial::open(&root) {
            Err(TrialError::MissingRoot { .. }) => match InstallTrial::create(&root) {
                Err(TrialError::RootExists { .. }) => InstallTrial::open(&root),
                other => other,
            },
            other => other,
        }
    }
}

impl UpdateBackend for MacUpdateBackend {
    fn availability(&self) -> UiUpdateAvailability {
        UiUpdateAvailability::Supported
    }

    fn check(&self) -> Result<UpdateCheck, Issue> {
        self.ensure_root()?;
        let installed_version = env!("CARGO_PKG_VERSION")
            .parse()
            .expect("workspace package version is stable SemVer");

        // Check-only: verifies the catalog, advances the durable acceptance
        // record, and requests no artifact.
        let status = check_update_persisted(
            self.transport.as_ref(),
            &self.config,
            &self.key,
            self.target,
            installed_version,
            &self.store,
        )
        .map_err(map_check_error)?;

        match status {
            CheckStatus::UpToDate => {
                self.clear_offer();
                Ok(UpdateCheck::UpToDate)
            }
            CheckStatus::NoCompatibleRelease => {
                self.clear_offer();
                Ok(UpdateCheck::NoCompatibleRelease)
            }
            CheckStatus::Available(plan) => {
                let acceptance = self
                    .store
                    .load()
                    .map_err(map_state_error)?
                    .ok_or_else(|| Issue::new(ErrorCode::Conflict))?;
                // A concurrent writer may have advanced the record after this
                // catalog was recorded. Never pair a later accepted identity
                // with an earlier plan.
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
        let offer = self.current_offer()?;
        if offer.plan.version().to_string() != update.version {
            self.clear_offer();
            return Err(Issue::new(ErrorCode::Conflict));
        }

        self.ensure_root()?;
        // Validate before any artifact request, then again before staging.
        self.validate_offer(&offer)?;

        let mut sink = ProgressSink(progress);
        let downloaded = fetch_verified_artifact_with_progress(
            &offer.plan,
            &self.sources,
            self.transport.as_ref(),
            &self.config,
            &self.key,
            &mut sink,
        )
        .map_err(map_check_error)?;

        let bytes = match downloaded {
            ArtifactDownload::Verified(bytes) => bytes,
            ArtifactDownload::MissingFromBoth => return Err(Issue::new(ErrorCode::Network)),
        };

        // Re-verify against the exact immutable plan before the guarded handoff.
        let verified = match VerifiedUpdate::new(offer.plan.clone(), bytes, &self.key) {
            Ok(verified) => verified,
            Err(_) => {
                self.clear_offer();
                return Err(Issue::new(ErrorCode::Conflict));
            }
        };

        // A concurrent catalog evolution cannot make a stale plan stageable.
        self.validate_offer(&offer)?;

        let mut trial = self.open_or_create_trial().map_err(map_trial_error)?;
        match trial.stage(&verified).map_err(map_trial_error)? {
            StageOutcome::Staged(staged) => {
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

    fn restart(&self, _staged: &StagedUpdate) -> Result<(), Issue> {
        // Product-owned handoff is not implemented in this slice. Never launch
        // a process, replace the bundle, or claim the update will apply.
        Err(Issue::new(ErrorCode::UnsupportedReplace))
    }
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

fn io_issue(error: io::Error) -> Issue {
    if error.kind() == io::ErrorKind::PermissionDenied {
        Issue::new(ErrorCode::PermissionDenied)
    } else {
        Issue::new(ErrorCode::Unknown)
    }
}

fn map_state_error(error: StateError) -> Issue {
    let code = match error {
        StateError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            ErrorCode::PermissionDenied
        }
        StateError::Locked => ErrorCode::FileBusy,
        StateError::Stale { .. } | StateError::Conflict { .. } | StateError::Corrupt { .. } => {
            ErrorCode::Conflict
        }
        StateError::Io(_) | StateError::InvalidGeneration => ErrorCode::Unknown,
    };
    Issue::new(code)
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
        TrialError::Io(_)
        | TrialError::RootExists { .. }
        | TrialError::MissingRoot { .. }
        | TrialError::InvalidRoot { .. }
        | TrialError::ReopenRequired
        | TrialError::NoPendingInstall => ErrorCode::Unknown,
    };
    Issue::new(code)
}

#[cfg(any(test, target_os = "macos", feature = "update-test"))]
fn native_arch() -> Arch {
    #[cfg(target_arch = "aarch64")]
    {
        Arch::Aarch64
    }
    #[cfg(target_arch = "x86_64")]
    {
        Arch::X86_64
    }
}

/// Compiled architecture, real running package version, and the platform floor.
/// There is intentionally no native OS-version probe in this slice.
#[cfg(any(test, target_os = "macos", feature = "update-test"))]
fn native_target() -> Target {
    Target::new(Os::Macos, native_arch(), MACOS_MINIMUM)
}

/// The effective account's private updater root. The formal build cannot reach
/// this until a production key is provisioned.
#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn production_state_root() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Alloto")
            .join("updater"),
    )
}

#[cfg(all(target_os = "macos", not(feature = "update-test")))]
fn production_backend() -> Option<Arc<dyn UpdateBackend>> {
    // Trust first: with no build-time key this returns before reading the proxy
    // environment, opening a socket, or touching the updater root.
    let alloto_updater::UpdateAvailability::Available(key) = alloto_updater::trusted_update_key()
    else {
        return None;
    };
    let state_root = production_state_root()?;
    let sources = ReleaseSources::new(PRODUCTION_GITHUB_OWNER, PRODUCTION_GITHUB_REPO).ok()?;
    let transport = alloto_updater::ReqwestTransport::new(&TransportConfig::default()).ok()?;
    Some(Arc::new(MacUpdateBackend::new_with(
        key,
        sources,
        native_target(),
        state_root,
        Arc::new(transport),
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
/// The restart action is deferred until the product-owned handoff exists. A
/// successfully verified and staged download therefore reports only a scoped
/// staged state; it never offers or claims a restart.
pub fn attach_ordinary(session: UiSession) -> UiSession {
    match backend_for_build() {
        Some(backend) => session
            .with_update_backend(backend)
            .with_update_restart_deferred(),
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

/// Explicitly compile-gated hosted acceptance seam.
///
/// The separate hosted observer enables `--features update-test` and sets:
///
/// | variable | meaning |
/// | --- | --- |
/// | `GITHUB_ACTIONS`, `RUNNER_ENVIRONMENT`, `RUNNER_OS`, `RUNNER_ARCH`, `GITHUB_REPOSITORY` | positive GitHub-hosted macOS ARM64 proof; all must match |
/// | `ALLOTO_UPDATE_TEST_PORT` | nonzero loopback port |
/// | `ALLOTO_UPDATE_TEST_ROOT` | existing approved scratch parent under a disposable temporary root; a fresh `0700` child is created |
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

    use super::{MacUpdateBackend, native_target};
    use crate::ui::contract::UpdateBackend;

    /// The existing inert library fixture public key. Test-only.
    pub const FIXTURE_PUBLIC_KEY: &str =
        include_str!("../../alloto-updater/fixtures/test-public-key.txt");
    /// The only loopback host this seam ever connects to.
    pub const LOOPBACK_HOST: &str = "127.0.0.1";
    pub const PORT_ENV: &str = "ALLOTO_UPDATE_TEST_PORT";
    pub const ROOT_ENV: &str = "ALLOTO_UPDATE_TEST_ROOT";
    const HOSTED_REPOSITORY: &str = "alloto-ai/alloto-desktop";
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    const IO_TIMEOUT: Duration = Duration::from_secs(20);
    const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct HostedLaunch {
        port: u16,
        scratch_parent: PathBuf,
    }

    fn fixture_key() -> Option<UpdateKey> {
        UpdateKey::from_base64(FIXTURE_PUBLIC_KEY.trim()).ok()
    }

    /// All five hosted markers must match exactly. These are environment
    /// values, not proof that the process is disposable; they only gate the
    /// test seam and never enable production trust.
    fn hosted_markers(mut value: impl FnMut(&str) -> Option<String>) -> bool {
        value("GITHUB_ACTIONS").as_deref() == Some("true")
            && value("RUNNER_ENVIRONMENT").as_deref() == Some("github-hosted")
            && value("RUNNER_OS").as_deref() == Some("macOS")
            && value("RUNNER_ARCH").as_deref() == Some("ARM64")
            && value("GITHUB_REPOSITORY").as_deref() == Some(HOSTED_REPOSITORY)
    }

    fn parse_port(value: Option<&OsStr>) -> Option<u16> {
        value?
            .to_str()?
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
    }

    /// The scratch parent must already exist, be a directory, and canonicalize
    /// under one of the allowed disposable roots. The seam never creates the
    /// parent or writes to it directly; a fresh child is created instead.
    fn scratch_parent(value: Option<&OsStr>, allowed_roots: &[PathBuf]) -> Option<PathBuf> {
        let path = PathBuf::from(value?);
        if !path.is_absolute() {
            return None;
        }
        let canonical = fs::canonicalize(path).ok()?;
        if !canonical.is_dir() {
            return None;
        }
        let under_scratch = allowed_roots
            .iter()
            .filter_map(|root| fs::canonicalize(root).ok())
            .any(|root| canonical.starts_with(root));
        under_scratch.then_some(canonical)
    }

    fn allowed_roots() -> Vec<PathBuf> {
        let mut roots = Vec::new();
        if let Some(path) = env::var_os("RUNNER_TEMP") {
            roots.push(PathBuf::from(path));
        }
        if let Some(path) = env::var_os("TMPDIR") {
            roots.push(PathBuf::from(path));
        }
        roots.push(env::temp_dir());
        roots
    }

    fn create_scratch_child(parent: &Path) -> Option<PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = parent.join(format!("alloto-update-test-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).ok()?;
        }
        Some(path)
    }

    fn hosted_launch_from(
        mut value: impl FnMut(&str) -> Option<String>,
        allowed_roots: &[PathBuf],
    ) -> Option<HostedLaunch> {
        if !hosted_markers(&mut value) {
            return None;
        }
        let port = parse_port(value(PORT_ENV).as_deref().map(OsStr::new))?;
        let scratch_parent =
            scratch_parent(value(ROOT_ENV).as_deref().map(OsStr::new), allowed_roots)?;
        Some(HostedLaunch {
            port,
            scratch_parent,
        })
    }

    /// Optional loopback-only backend for the hosted observer. The feature never
    /// falls back to production trust or source, on any input.
    pub(super) fn backend_from_env() -> Option<Arc<dyn UpdateBackend>> {
        if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            return None;
        }
        let launch = hosted_launch_from(|name| env::var(name).ok(), &allowed_roots())?;
        let key = fixture_key()?;
        let sources = ReleaseSources::new("alloto-ai", "alloto-desktop").ok()?;
        let state_root = create_scratch_child(&launch.scratch_parent)?;
        let transport = Arc::new(LoopbackTransport::new(launch.port));
        Some(Arc::new(MacUpdateBackend::new_with(
            key,
            sources,
            native_target(),
            state_root,
            transport,
        )))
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

        fn temp_root(label: &str) -> crate::updater::tests::TempRoot {
            crate::updater::tests::TempRoot::new(label)
        }

        #[test]
        fn fixture_key_is_the_existing_library_test_key() {
            let key = fixture_key().expect("fixture public key decodes");
            assert_eq!(
                key.to_base64(),
                include_str!("../../alloto-updater/fixtures/test-public-key.txt").trim()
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
                "RUNNER_ARCH" => Some("ARM64".to_owned()),
                "GITHUB_REPOSITORY" => Some("alloto-ai/alloto-desktop".to_owned()),
                _ => None,
            };
            assert!(hosted_markers(valid));
            assert!(!hosted_markers(|_| None));
            assert!(!hosted_markers(|name| {
                if name == "RUNNER_ARCH" {
                    Some("X64".to_owned())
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
        fn hosted_launch_requires_a_scratch_parent_and_nonzero_port() {
            let scratch = temp_root("hosted-launch");
            let allowed = [scratch.path().to_path_buf()];
            let env = |port: &str, root: &Path| {
                let root = root.to_string_lossy().into_owned();
                let port = port.to_owned();
                move |name: &str| match name {
                    "GITHUB_ACTIONS" => Some("true".to_owned()),
                    "RUNNER_ENVIRONMENT" => Some("github-hosted".to_owned()),
                    "RUNNER_OS" => Some("macOS".to_owned()),
                    "RUNNER_ARCH" => Some("ARM64".to_owned()),
                    "GITHUB_REPOSITORY" => Some("alloto-ai/alloto-desktop".to_owned()),
                    PORT_ENV => Some(port.clone()),
                    ROOT_ENV => Some(root.clone()),
                    _ => None,
                }
            };

            let launch = hosted_launch_from(env("8080", scratch.path()), &allowed)
                .expect("valid hosted launch");
            assert_eq!(launch.port, 8080);
            assert_eq!(
                launch.scratch_parent,
                fs::canonicalize(scratch.path()).unwrap()
            );

            assert!(hosted_launch_from(env("0", scratch.path()), &allowed).is_none());
            assert!(hosted_launch_from(env("not-a-port", scratch.path()), &allowed).is_none());
            let file = scratch.path().join("not-a-directory");
            fs::write(&file, b"x").unwrap();
            assert!(hosted_launch_from(env("8080", &file), &allowed).is_none());
            assert!(hosted_launch_from(env("8080", Path::new("/")), &allowed).is_none());
            // A valid directory outside the approved roots is refused.
            let other = temp_root("hosted-other");
            assert!(hosted_launch_from(env("8080", other.path()), &allowed).is_none());
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        io::Cursor,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
        },
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;
    use alloto_updater::{
        CATALOG_URL, GITHUB_BASE, HttpRequest, HttpResponse, PRIMARY_BASE, Sha256Digest,
        TransportFailure,
    };

    const ENVELOPE: &[u8] = include_bytes!("../../alloto-updater/fixtures/sample-envelope.json");
    const ARTIFACT: &[u8] = include_bytes!("../../alloto-updater/fixtures/sample-artifact.bin");
    const FIXTURE_KEY: &str = include_str!("../../alloto-updater/fixtures/test-public-key.txt");
    const FIXTURE_VERSION: &str = "0.3.0";

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    /// A unique owner-only directory under the platform temporary directory. It
    /// is removed on drop; no test reads or writes host application data.
    pub(crate) struct TempRoot {
        path: PathBuf,
    }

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
            fs::create_dir(&path).expect("create unique temporary directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .expect("temporary directory is owner-only");
            }
            // The updater's scoped storage refuses symlinked path components;
            // macOS `/var` is a symlink to `/private/var`. Use the real path.
            let path = fs::canonicalize(&path).expect("canonicalize temporary directory");
            Self { path }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    type Reply = (u16, Vec<u8>);

    /// Scripted inert transport. It records every request URL, returns the
    /// scripted reply for the catalog and the primary/fallback artifact URLs,
    /// and never opens a socket.
    struct ScriptedTransport {
        catalog: Mutex<Option<Vec<u8>>>,
        primary: Mutex<Option<Reply>>,
        fallback: Mutex<Option<Reply>>,
        requests: Mutex<Vec<String>>,
    }

    impl ScriptedTransport {
        fn new() -> Self {
            Self {
                catalog: Mutex::new(None),
                primary: Mutex::new(None),
                fallback: Mutex::new(None),
                requests: Mutex::new(Vec::new()),
            }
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

    impl HttpTransport for ScriptedTransport {
        fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure> {
            self.requests.lock().unwrap().push(request.url.clone());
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

    fn fixture_key() -> UpdateKey {
        UpdateKey::from_base64(FIXTURE_KEY.trim()).expect("valid inert fixture key")
    }

    fn sources() -> ReleaseSources {
        ReleaseSources::new("alloto-ai", "alloto-desktop").expect("valid fixture repository")
    }

    fn backend(root: &Path) -> (MacUpdateBackend, Arc<ScriptedTransport>) {
        let transport = Arc::new(ScriptedTransport::new());
        let shared: SharedTransport = transport.clone();
        let backend = MacUpdateBackend::new_with(
            fixture_key(),
            sources(),
            native_target(),
            root.to_path_buf(),
            shared,
        );
        (backend, transport)
    }

    #[cfg(unix)]
    fn available(backend: &MacUpdateBackend, transport: &ScriptedTransport) -> AvailableUpdate {
        transport.set_catalog(ENVELOPE.to_vec());
        match backend.check().expect("check succeeds") {
            UpdateCheck::Available(update) => update,
            other => panic!("expected an available update, got {other:?}"),
        }
    }

    #[cfg(unix)]
    fn no_progress(_: UpdateProgress) {}

    #[cfg(unix)]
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
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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
}
