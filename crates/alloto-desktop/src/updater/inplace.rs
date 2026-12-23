//! App-owned in-place update trial for macOS.
//!
//! This module owns the one product-controlled activation path added by the
//! reviewed Intel trial branch. It is deliberately narrower than a general
//! installer:
//!
//! 1. The caller supplies the exact staged install returned by the ordinary
//!    download path and the exact accepted release facts. The staged payload is
//!    opened read-only without following links, bounded while it is read, and
//!    its bytes are re-hashed against the staged SHA-256 before anything is
//!    extracted.
//! 2. The payload must be a normal bounded `Alloto.app.tar.gz`: one `Alloto.app`
//!    top-level directory, regular files and directories only, no links, no
//!    traversal, no duplicates, and fixed member/header/expanded/path/decoded
//!    stream bounds. Unsupported tar extensions are rejected; a bounded PAX
//!    local header carrying only ignored metadata keys is accounted explicitly.
//!    It is extracted with create-new/no-follow directory-relative operations
//!    into an owner-only directory beside the exact installed bundle on the
//!    same volume, never over it.
//! 3. The extracted candidate is re-validated by the reviewed read-only
//!    candidate preflight (strict Developer ID or strict fixture ad-hoc
//!    identity/Team, product identifier, exact offered version, native thin
//!    architecture, minimum OS).
//! 4. The helper is copied out of the already verified current bundle into the
//!    private transaction root, hash-compared with its source, signature-
//!    checked, architecture-checked, and only then started. The helper
//!    re-derives the trust context and root paths, verifies the inherited lock
//!    descriptor's identity and held lock, authenticates the live parent over
//!    the private inherited socket, verifies its own running image, and
//!    re-runs the strict bundle pair preflight before arming and again at the
//!    actual swap and reversal.
//! 5. The old app arms the helper over a private inherited socket while holding
//!    one per-install advisory lock that the helper and the replacement child
//!    inherit without descriptor clobbering. The helper arms a kqueue NOTE_EXIT
//!    watch on the validated live old PID/start before acknowledging, requires
//!    a positive exit event, performs one directory-relative `renameatx_np(RENAME_SWAP)`, spawns the
//!    exact new executable, and waits up to 30 monotonic absolute seconds for
//!    the child's strict first-window readiness mark while tracking one
//!    authoritative exact-child waitpid/reap state.
//! 6. A verified failure asks only the exact unreaped child to stop, confirms
//!    it with `waitpid`, re-validates both identities, swaps the old bundle
//!    back, re-validates again, and launches the old executable with a fixed
//!    visible failure mark. Any lost supervisor, uncertain process identity,
//!    failed old relaunch, or uncertain path leaves both bundles and a durable
//!    record intact and reports manual recovery; it never signals after reap,
//!    never guesses a PID, and never copies or deletes a bundle as a fallback.
//!
//! This module never elevates privileges, never uses a DMG, never treats a
//! translocated/read-only/unsupported install as updatable, and never copies or
//! deletes a bundle as a fallback for the atomic swap. The production backend
//! and helper remain unreachable until the build has a trusted update key.

use std::{
    cell::Cell,
    collections::HashSet,
    ffi::{CString, OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    ptr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloto_updater::{Sha256Digest, StagedInstall};
use flate2::read::MultiGzDecoder;

#[cfg(feature = "inplace-update-test")]
use super::mac_candidate_preflight::{ApplePlatformVerifier, BundleMetadata, VerifiedIdentity};
use super::mac_candidate_preflight::{
    Architecture, NativeVerificationError, OfferedRelease, Platform, PlatformVerifier,
    PreflightError, VerifiedTeam, verify_native_architecture, verify_prepared_candidate,
};

const ACTIVATION_DIR: &str = "activation";
const CURRENT_LOCK: &str = "current.lock";
const STATE_FILE: &str = "state.json";
const TXN_SCHEMA: &str = "alloto-desktop-in-place-trial/v1";
const APP_BUNDLE_NAME: &str = "Alloto.app";
const APP_EXECUTABLE: &str = "Contents/MacOS/alloto-desktop";
const HELPER_IN_BUNDLE: &str = "Contents/MacOS/alloto-update-helper";
const HELPER_FILE: &str = "alloto-update-helper";
#[cfg(not(feature = "inplace-update-test"))]
const HELPER_IDENTIFIER: &str = "ai.alloto.desktop.update-helper";
const APP_IDENTIFIER: &str = "ai.alloto.desktop";
#[cfg(not(feature = "inplace-update-test"))]
const PRODUCTION_APP_BUNDLE: &str = "/Applications/Alloto.app";
const CONTROL_FD: RawFd = 3;
const LOCK_FD: RawFd = 4;
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const ARM_TIMEOUT: Duration = Duration::from_secs(15);
const EXIT_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_GRACE: Duration = Duration::from_secs(3);
const STOP_KILL_WAIT: Duration = Duration::from_secs(5);
const MARKER_STARTUP_FRAME: &str = "ALLOTO_INPLACE_STARTUP_FRAME";
const MARKER_STARTUP_COMMITTED: &str = "ALLOTO_INPLACE_STARTUP_COMMITTED";
#[cfg(feature = "inplace-update-test")]
const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "inplace-update-test")]
const RENDEZVOUS_ENV: &str = "ALLOTO_UPDATE_TEST_RENDEZVOUS";
#[cfg(feature = "inplace-update-test")]
const RENDEZVOUS_SWAPPED: &str = "swapped";
#[cfg(feature = "inplace-update-test")]
const RENDEZVOUS_COMMAND: &str = "command";
#[cfg(feature = "inplace-update-test")]
const RENDEZVOUS_REAP: &str = "reap.json";
#[cfg(feature = "inplace-update-test")]
const SUPERVISOR_FD: RawFd = 5;
#[cfg(feature = "inplace-update-test")]
const HELPER_SIGKILL_DEADLINE: Duration = Duration::from_secs(10);
const ARM_LINE_LIMIT: usize = 8192;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EXPANDED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_DECODED_STREAM_BYTES: u64 = MAX_EXPANDED_BYTES + 4 * 1024 * 1024;
const MAX_EXTENSION_BYTES: u64 = 64 * 1024;
const MAX_MEMBERS: usize = 128;
const MAX_HEADERS: usize = MAX_MEMBERS * 2;
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 1024;
const MAX_DEPTH: usize = 8;
const MAX_HELPER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PLIST_BYTES: u64 = 1024 * 1024;
#[cfg(not(feature = "inplace-update-test"))]
const DEV_ID_REQUIREMENT: &str = "anchor apple generic and \
certificate 1[field.1.2.840.113635.100.6.2.6] exists and \
certificate leaf[field.1.2.840.113635.100.6.1.13] exists";

/// The failure surface. Every variant is a fixed category; raw paths, process
/// details, signatures and tool output never reach the UI.
#[derive(Debug)]
pub(crate) enum ActivationError {
    Unsupported(&'static str),
    UnsafePath,
    PermissionDenied,
    Locked,
    StagedMismatch,
    Archive(&'static str),
    Preflight(PreflightError),
    Helper(NativeVerificationError),
    RecoveryRequired,
    Io(io::Error),
}

impl std::fmt::Display for ActivationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(reason) => formatter.write_str(reason),
            Self::UnsafePath => formatter.write_str("an in-place activation path is unsafe"),
            Self::PermissionDenied => {
                formatter.write_str("the install location cannot be updated by this user")
            }
            Self::Locked => {
                formatter.write_str("another in-place activation already owns this install")
            }
            Self::StagedMismatch => {
                formatter.write_str("the staged payload does not match the accepted offer")
            }
            Self::Archive(reason) => write!(
                formatter,
                "the staged payload is not a supported signed app archive ({reason})"
            ),
            Self::Preflight(error) => {
                write!(
                    formatter,
                    "the candidate preflight refused the update: {error}"
                )
            }
            Self::Helper(error) => {
                write!(
                    formatter,
                    "the update helper could not be verified: {error}"
                )
            }
            Self::RecoveryRequired => {
                formatter.write_str("a prior in-place activation needs manual recovery")
            }
            Self::Io(_) => formatter.write_str("in-place activation I/O failed"),
        }
    }
}

impl std::error::Error for ActivationError {}

impl From<io::Error> for ActivationError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<PreflightError> for ActivationError {
    fn from(error: PreflightError) -> Self {
        Self::Preflight(error)
    }
}

/// The live parent-side descriptors that must stay open until the exact old
/// process exits: the helper's control socket and the inherited per-install
/// lock. They are intentionally raw (no `Drop`) so returning from the restart
/// call, dropping the backend, or `process::exit` cannot close them early.
#[derive(Debug)]
pub(crate) struct ActivationGuard {
    _control: RawFd,
    _lock: RawFd,
}

/// Exact inputs assembled by the ordinary updater backend.
pub(crate) struct ActivationRequest<'a> {
    pub state_root: &'a Path,
    pub installed_app: &'a Path,
    pub staged: &'a StagedInstall,
    pub offered: &'a OfferedRelease,
    pub verifier: &'a dyn PlatformVerifier,
}

/// Resolve the compile-time/runtime trust context exactly like the app:
///
/// * production builds require the compiled trusted update key (absent today,
///   so the helper and activation stay disabled) and the fixed supported
///   install root;
/// * the hosted fixture feature requires the positive GitHub-hosted native
///   Intel markers, the canonical owner-only case root strictly below the
///   owner-only `RUNNER_TEMP`, the nonzero loopback port, and one valid case
///   value. It reads no preference, credential, Keychain item, or inventory.
fn trusted_state_root() -> Result<PathBuf, ActivationError> {
    #[cfg(feature = "inplace-update-test")]
    {
        if !cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            return Err(ActivationError::Unsupported(
                "not the hosted Intel fixture target",
            ));
        }
        let (case_root, _case, _port) = super::hosted::fixture_case_context()
            .ok_or(ActivationError::Unsupported("hosted fixture context"))?;
        Ok(case_root.join("updater"))
    }
    #[cfg(all(not(feature = "inplace-update-test"), not(feature = "update-test")))]
    {
        if !alloto_updater::trusted_update_key().is_available() {
            return Err(ActivationError::Unsupported(
                "production update trust is absent",
            ));
        }
        super::production_state_root().ok_or(ActivationError::UnsafePath)
    }
    #[cfg(all(not(feature = "inplace-update-test"), feature = "update-test"))]
    {
        Err(ActivationError::Unsupported(
            "the legacy proof build has no in-place activation context",
        ))
    }
}

/// Validate the installed bundle placement for the active trust context.
fn validated_installed_app(path: &Path) -> Result<PathBuf, ActivationError> {
    let canonical = canonical_app(path)?;
    #[cfg(feature = "inplace-update-test")]
    {
        let state_root = trusted_state_root()?;
        let case_root = state_root.parent().ok_or(ActivationError::UnsafePath)?;
        let expected = case_root.join("Applications").join(APP_BUNDLE_NAME);
        if canonical != expected {
            return Err(ActivationError::UnsafePath);
        }
    }
    #[cfg(not(feature = "inplace-update-test"))]
    {
        if canonical != Path::new(PRODUCTION_APP_BUNDLE) {
            return Err(ActivationError::Unsupported(
                "the install is not the supported application location",
            ));
        }
    }
    Ok(canonical)
}

fn verifier_for_build() -> Box<dyn PlatformVerifier> {
    #[cfg(feature = "inplace-update-test")]
    {
        Box::new(FixturePlatformVerifier)
    }
    #[cfg(not(feature = "inplace-update-test"))]
    {
        Box::new(super::mac_candidate_preflight::ApplePlatformVerifier::new())
    }
}

fn architecture_text(architecture: Architecture) -> &'static str {
    match architecture {
        Architecture::X86_64 => "x86_64",
        Architecture::Aarch64 => "aarch64",
    }
}

fn parse_architecture(text: &str) -> Result<Architecture, ActivationError> {
    match text {
        "x86_64" => Ok(Architecture::X86_64),
        "aarch64" => Ok(Architecture::Aarch64),
        _ => Err(ActivationError::UnsafePath),
    }
}

fn validate_offer_facts(offered: &OfferedRelease) -> Result<(), ActivationError> {
    match offered.platform {
        Platform::Macos => {}
        Platform::Windows => {
            return Err(ActivationError::Unsupported("not a macOS offer"));
        }
    }
    if offered.version.is_empty()
        || offered.version.len() > 64
        || !offered
            .version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return Err(ActivationError::Unsupported("offered version"));
    }
    Ok(())
}

/// Start one explicit activation. Nothing is swapped here: this verifies the
/// compile-time trust context, the exact staged payload and candidate, takes
/// the per-install lock before creating the transaction record, copies and
/// verifies the helper out of the current bundle, starts it with private
/// inherited descriptors, verifies its exact live identity and acknowledgment,
/// and returns the handles that must survive until the app exits.
pub(crate) fn begin_activation(
    request: ActivationRequest<'_>,
) -> Result<ActivationGuard, ActivationError> {
    validate_offer_facts(request.offered)?;
    if !request.staged.file_name.ends_with(".app.tar.gz") {
        return Err(ActivationError::Unsupported(
            "the offered artifact is not an app tar archive",
        ));
    }

    let expected_state_root = trusted_state_root()?;
    let state_root = private_directory(request.state_root)?;
    if state_root != expected_state_root {
        return Err(ActivationError::UnsafePath);
    }
    let installed_app = validated_installed_app(request.installed_app)?;
    let installed_executable = installed_app.join(APP_EXECUTABLE);
    let current_exe = fs::canonicalize(std::env::current_exe().map_err(ActivationError::Io)?)
        .map_err(|_| ActivationError::UnsafePath)?;
    if current_exe != installed_executable {
        return Err(ActivationError::UnsafePath);
    }

    let payload = read_verified_payload(request.staged)?;

    let activation = ensure_activation_dir(&state_root)?;
    let lock_path = activation.join(CURRENT_LOCK);
    let lock_file = open_current_lock(&lock_path)?;
    lock_exclusive(&lock_file)?;
    verify_inherited_lock(lock_file.as_raw_fd(), &lock_path)?;
    if recovery_required_at_held(&state_root, &lock_file, &lock_path, request.verifier) {
        return Err(ActivationError::RecoveryRequired);
    }

    let (txn, txn_root) = create_transaction(&activation)?;
    if let Err(error) = sync_directory(&activation) {
        let _ = fs::remove_dir_all(&txn_root);
        return Err(error);
    }
    let installed_parent = installed_app.parent().ok_or(ActivationError::UnsafePath)?;
    let candidate_root = match create_candidate_root(installed_parent, &txn) {
        Ok(root) => root,
        Err(error) => {
            let _ = fs::remove_dir_all(&txn_root);
            return Err(error);
        }
    };
    if let Err(error) = sync_directory(installed_parent) {
        remove_private_tree(&candidate_root);
        let _ = fs::remove_dir_all(&txn_root);
        return Err(error);
    }
    let prepared = (|| {
        let candidate_app = extract_app(&payload, &candidate_root)?;
        let pair = PinnedSwap::open(&installed_app, &candidate_root)?;
        verify_forward_bundles(
            &installed_app,
            &candidate_root,
            &candidate_app,
            request.offered,
            request.verifier,
        )?;
        pair.check(false)?;
        if !process_image_matches(std::process::id(), main_image_address(), pair.old.stamp.0) {
            return Err(ActivationError::UnsafePath);
        }
        let (helper_path, helper_sha, helper_stamp, helper_file) =
            copy_helper(&installed_app, &txn_root, request.offered.architecture)?;
        pair.check(false)?;
        Ok((
            candidate_app,
            pair,
            helper_path,
            helper_sha,
            helper_stamp,
            helper_file,
        ))
    })();
    let (candidate_app, pair, helper_path, helper_sha, helper_stamp, helper_file) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            remove_private_tree(&candidate_root);
            let _ = fs::remove_dir_all(&txn_root);
            return Err(error);
        }
    };
    let old_identity = match process_identity(std::process::id()) {
        Some(identity) => identity,
        None => {
            remove_private_tree(&candidate_root);
            let _ = fs::remove_dir_all(&txn_root);
            return Err(ActivationError::UnsafePath);
        }
    };
    let installed_text = match absolute_text(&installed_app) {
        Ok(text) => text,
        Err(error) => {
            remove_private_tree(&candidate_root);
            let _ = fs::remove_dir_all(&txn_root);
            return Err(error);
        }
    };
    let candidate_text = match absolute_text(&candidate_app) {
        Ok(text) => text,
        Err(error) => {
            remove_private_tree(&candidate_root);
            let _ = fs::remove_dir_all(&txn_root);
            return Err(error);
        }
    };
    let bundle_token = match pair.token() {
        Ok(token) => token,
        Err(error) => {
            remove_private_tree(&candidate_root);
            let _ = fs::remove_dir_all(&txn_root);
            return Err(error);
        }
    };
    let arm_arch = architecture_text(request.offered.architecture);
    let mut record = TrialRecord {
        schema: TXN_SCHEMA.to_owned(),
        txn: txn.clone(),
        phase: "prepared".to_owned(),
        version: request.offered.version.clone(),
        architecture: arm_arch.to_owned(),
        bundle_token: bundle_token.clone(),
        installed_app: installed_text,
        candidate_app: candidate_text,
        payload_sha256: request.staged.sha256.to_hex(),
        payload_size: request.staged.size,
        helper_sha256: helper_sha.to_hex(),
        old_pid: std::process::id(),
        old_start_sec: old_identity.0,
        old_start_usec: old_identity.1,
        child_pid: None,
        child_start_sec: None,
        child_start_usec: None,
        helper_pid: None,
        helper_start_sec: None,
        helper_start_usec: None,
        failure: None,
    };
    if let Err(error) = persist_record(&txn_root, &record) {
        remove_private_tree(&candidate_root);
        let _ = fs::remove_dir_all(&txn_root);
        return Err(error);
    }

    let (control, child_control) = match socket_pair() {
        Ok(pair) => pair,
        Err(error) => {
            remove_private_tree(&candidate_root);
            let _ = fs::remove_dir_all(&txn_root);
            return Err(error);
        }
    };
    let arm = format!(
        "ARM {} {} {} {} {} {} {} {} {} {} {} {}\n",
        txn,
        std::process::id(),
        old_identity.0,
        old_identity.1,
        request.offered.version,
        arm_arch,
        helper_sha.to_hex(),
        hex_encode(record.installed_app.as_bytes()),
        hex_encode(record.candidate_app.as_bytes()),
        bundle_token,
        helper_stamp.0.token(),
        main_image_address(),
    );
    let arguments = [
        helper_path.as_os_str().to_owned(),
        txn_root.as_os_str().to_owned(),
    ];
    let descriptors = [
        (child_control.as_raw_fd(), CONTROL_FD),
        (lock_file.as_raw_fd(), LOCK_FD),
    ];
    #[cfg(feature = "inplace-update-test")]
    let mut supervisor_ready = None;
    let spawn = (|| {
        #[cfg(feature = "inplace-update-test")]
        if fixture_rendezvous_directory(&state_root)?.is_some() {
            let (ready, sender) = socket_pair()?;
            let pid = spawn_exact(
                &helper_path,
                &[
                    arguments[0].clone(),
                    arguments[1].clone(),
                    "--fixture-supervisor".into(),
                ],
                &helper_environment(),
                &[
                    descriptors[0],
                    descriptors[1],
                    (sender.as_raw_fd(), SUPERVISOR_FD),
                ],
            )?;
            supervisor_ready = Some(ready);
            return Ok(pid);
        }
        spawn_exact(
            &helper_path,
            &arguments,
            &helper_environment(),
            &descriptors,
        )
    })();
    drop(child_control);
    let spawned_pid = match spawn {
        Ok(pid) => pid,
        Err(error) => {
            remove_private_tree(&candidate_root);
            let _ = fs::remove_dir_all(&txn_root);
            return Err(error);
        }
    };
    let mut child = ChildProcess::new(spawned_pid);
    let handoff = (|| {
        #[cfg(feature = "inplace-update-test")]
        let helper_pid = if let Some(ready) = supervisor_ready {
            read_line_timeout(&ready, Instant::now() + ARM_TIMEOUT, 32)?
                .and_then(|pid| pid.parse::<u32>().ok())
                .filter(|pid| {
                    process_bsd_info(*pid).is_some_and(|info| info.pbi_ppid == spawned_pid)
                })
                .ok_or(ActivationError::UnsafePath)?
        } else {
            spawned_pid
        };
        #[cfg(not(feature = "inplace-update-test"))]
        let helper_pid = spawned_pid;
        write_all(&control, arm.as_bytes())?;
        let reply = read_line_timeout(&control, Instant::now() + ARM_TIMEOUT, 256)?
            .ok_or(ActivationError::UnsafePath)?;
        let (sec, usec) = process_identity(helper_pid).ok_or(ActivationError::UnsafePath)?;
        let expected = format!("ARMED {txn} {helper_pid} {sec} {usec} ");
        let header = reply
            .strip_prefix(&expected)
            .and_then(|value| value.parse().ok())
            .ok_or(ActivationError::UnsafePath)?;
        let helper = open_bounded_regular(&helper_path, MAX_HELPER_BYTES)?;
        pair.check(false)?;
        verify_inherited_lock(lock_file.as_raw_fd(), &lock_path)?;
        if child.poll_reap() != ChildWait::Pending
            || ExecutableStamp::of(&helper)? != helper_stamp
            || ExecutableStamp::of(&helper_file)? != helper_stamp
            || !process_image_matches(helper_pid, header, helper_stamp.0)
            || process_identity(helper_pid) != Some((sec, usec))
        {
            return Err(ActivationError::UnsafePath);
        }
        write_all(&control, format!("GO {txn}\n").as_bytes())?;
        Ok::<_, ActivationError>(())
    })();
    if handoff.is_err() {
        // No GO: the helper may not exchange. Don't signal from the GUI process.
        drop(control);
        mark_recovery(&mut record, &txn_root, "helper-handoff");
        return Err(ActivationError::RecoveryRequired);
    }

    Ok(ActivationGuard {
        _control: control.into_raw_fd(),
        _lock: lock_file.into_raw_fd(),
    })
}

/// Environment names the explicit hosted fixture route needs to survive an
/// old -> helper -> new / old-failure relaunch. No other parent environment is
/// inherited by the helper or its children.
#[cfg(feature = "inplace-update-test")]
const UPDATE_TEST_ENV: [&str; 11] = [
    "GITHUB_ACTIONS",
    "RUNNER_ENVIRONMENT",
    "RUNNER_OS",
    "RUNNER_ARCH",
    "GITHUB_REPOSITORY",
    "RUNNER_TEMP",
    "ALLOTO_UPDATE_TEST_ROOT",
    "ALLOTO_UPDATE_TEST_PORT",
    "ALLOTO_UPDATE_TEST_CASE",
    "ALLOTO_UPDATE_TEST_TXN",
    "ALLOTO_UPDATE_TEST_RENDEZVOUS",
];

fn helper_environment() -> Vec<(OsString, OsString)> {
    let mut env = vec![(
        OsString::from("PATH"),
        OsString::from("/usr/bin:/bin:/usr/sbin:/sbin"),
    )];
    for name in ["HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            env.push((OsString::from(name), value));
        }
    }
    #[cfg(feature = "inplace-update-test")]
    for name in UPDATE_TEST_ENV {
        if let Some(value) = std::env::var_os(name) {
            env.push((OsString::from(name), value));
        }
    }
    env
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Vnode(u64, u64);

impl Vnode {
    fn of(file: &File) -> io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self(meta.dev(), meta.ino()))
    }

    fn token(self) -> String {
        format!("{:x}:{:x}", self.0, self.1)
    }
}

/// The exact pre-swap `PinnedSwap` identity evidence recorded in the durable
/// transaction before the exchange. It names the pinned installed parent, the
/// pinned candidate root, and the old/new bundle directory, executable vnode
/// and executable digest of both slots.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BundleToken {
    bundle: Vnode,
    executable: Vnode,
    digest: String,
}

impl BundleToken {
    fn text(&self) -> String {
        format!(
            "{}:{}:{}",
            self.bundle.token(),
            self.executable.token(),
            self.digest
        )
    }

    fn parse(fields: &[&str]) -> Result<Self, ActivationError> {
        if fields.len() != 5 {
            return Err(ActivationError::UnsafePath);
        }
        let digest = fields[4];
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ActivationError::UnsafePath);
        }
        Ok(Self {
            bundle: parse_vnode(fields[0], fields[1])?,
            executable: parse_vnode(fields[2], fields[3])?,
            digest: digest.to_owned(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SwapToken {
    parent: Vnode,
    candidate: Vnode,
    old: BundleToken,
    new: BundleToken,
}

impl SwapToken {
    fn parse(text: &str) -> Result<Self, ActivationError> {
        let fields: Vec<&str> = text.split(':').collect();
        if fields.len() != 14 {
            return Err(ActivationError::UnsafePath);
        }
        Ok(Self {
            parent: parse_vnode(fields[0], fields[1])?,
            candidate: parse_vnode(fields[2], fields[3])?,
            old: BundleToken::parse(&fields[4..9])?,
            new: BundleToken::parse(&fields[9..14])?,
        })
    }
}

fn parse_vnode(dev: &str, ino: &str) -> Result<Vnode, ActivationError> {
    let parse = |value: &str| {
        (!value.is_empty() && value.len() <= 16)
            .then(|| u64::from_str_radix(value, 16).ok())
            .flatten()
            .ok_or(ActivationError::UnsafePath)
    };
    Ok(Vnode(parse(dev)?, parse(ino)?))
}

fn directory_at(parent: RawFd, name: &OsStr) -> Result<File, ActivationError> {
    open_at(parent, name, libc::O_DIRECTORY)
}

fn open_at(parent: RawFd, name: &OsStr, flags: libc::c_int) -> Result<File, ActivationError> {
    let name = CString::new(name.as_bytes()).map_err(|_| ActivationError::UnsafePath)?;
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[derive(PartialEq, Eq)]
struct ExecutableStamp(Vnode, u64, i64, i64, i64, i64);

impl ExecutableStamp {
    fn of(file: &File) -> Result<Self, ActivationError> {
        let m = file.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.len() == 0 || m.len() > MAX_FILE_BYTES {
            return Err(ActivationError::UnsafePath);
        }
        Ok(Self(
            Vnode(m.dev(), m.ino()),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ))
    }
}

struct BundleFiles {
    bundle: File,
    executable: File,
    stamp: ExecutableStamp,
    digest: Sha256Digest,
}

impl BundleFiles {
    fn open(parent: &File) -> Result<Self, ActivationError> {
        let (bundle, mut executable) = Self::open_slot(parent)?;
        let stamp = ExecutableStamp::of(&executable)?;
        let digest = Sha256Digest::of(&read_file_bounded(&mut executable, MAX_FILE_BYTES)?);
        if ExecutableStamp::of(&executable)? != stamp {
            return Err(ActivationError::UnsafePath);
        }
        Ok(Self {
            bundle,
            executable,
            stamp,
            digest,
        })
    }

    fn open_slot(parent: &File) -> Result<(File, File), ActivationError> {
        let bundle = directory_at(parent.as_raw_fd(), OsStr::new(APP_BUNDLE_NAME))?;
        let contents = directory_at(bundle.as_raw_fd(), OsStr::new("Contents"))?;
        let macos = directory_at(contents.as_raw_fd(), OsStr::new("MacOS"))?;
        let executable = open_at(macos.as_raw_fd(), OsStr::new("alloto-desktop"), 0)?;
        Ok((bundle, executable))
    }

    fn check(&self, parent: &File) -> Result<(), ActivationError> {
        let (bundle, executable) = Self::open_slot(parent)?;
        if Vnode::of(&bundle)? != Vnode::of(&self.bundle)?
            || ExecutableStamp::of(&executable)? != self.stamp
            || ExecutableStamp::of(&self.executable)? != self.stamp
        {
            return Err(ActivationError::UnsafePath);
        }
        Ok(())
    }

    fn bundle_token(&self) -> Result<BundleToken, ActivationError> {
        Ok(BundleToken {
            bundle: Vnode::of(&self.bundle)?,
            executable: self.stamp.0,
            digest: self.digest.to_hex(),
        })
    }
}

struct PinnedSwap {
    parent_path: PathBuf,
    candidate_name: OsString,
    parent: File,
    candidate: File,
    old: BundleFiles,
    new: BundleFiles,
}

impl PinnedSwap {
    fn open(installed_app: &Path, candidate_root: &Path) -> Result<Self, ActivationError> {
        let parent_path =
            canonical_parent_directory(installed_app.parent().ok_or(ActivationError::UnsafePath)?)?;
        let candidate_name = candidate_root
            .file_name()
            .ok_or(ActivationError::UnsafePath)?
            .to_owned();
        if candidate_root != parent_path.join(&candidate_name)
            || private_directory(candidate_root)? != candidate_root
        {
            return Err(ActivationError::UnsafePath);
        }
        let parent = directory_at(libc::AT_FDCWD, parent_path.as_os_str())?;
        let candidate = directory_at(parent.as_raw_fd(), &candidate_name)?;
        let old = BundleFiles::open(&parent)?;
        let new = BundleFiles::open(&candidate)?;
        let device = Vnode::of(&parent)?.0;
        if [
            Vnode::of(&candidate)?,
            Vnode::of(&old.bundle)?,
            Vnode::of(&new.bundle)?,
            old.stamp.0,
            new.stamp.0,
        ]
        .iter()
        .any(|node| node.0 != device)
            || Vnode::of(&old.bundle)? == Vnode::of(&new.bundle)?
        {
            return Err(ActivationError::UnsafePath);
        }
        let pair = Self {
            parent_path,
            candidate_name,
            parent,
            candidate,
            old,
            new,
        };
        pair.check(false)?;
        Ok(pair)
    }

    fn swap_token(&self) -> Result<SwapToken, ActivationError> {
        Ok(SwapToken {
            parent: Vnode::of(&self.parent)?,
            candidate: Vnode::of(&self.candidate)?,
            old: self.old.bundle_token()?,
            new: self.new.bundle_token()?,
        })
    }

    fn token(&self) -> Result<String, ActivationError> {
        let token = self.swap_token()?;
        Ok(format!(
            "{}:{}:{}:{}",
            token.parent.token(),
            token.candidate.token(),
            token.old.text(),
            token.new.text()
        ))
    }

    /// Flush both pinned parent directories: the installed parent (whose
    /// `Alloto.app` entry changes on exchange) and the candidate root (whose
    /// `Alloto.app` entry changes on exchange). Directory durability uses the
    /// documented `fsync` directory flush and never ignores an error.
    fn sync_pinned_parents(&self) -> Result<(), ActivationError> {
        sync_directory_handle(&self.parent)?;
        sync_directory_handle(&self.candidate)
    }

    fn check(&self, reversed: bool) -> Result<(), ActivationError> {
        canonical_parent_directory(&self.parent_path)?;
        private_directory(&self.parent_path.join(&self.candidate_name))?;
        if Vnode::of(&directory_at(libc::AT_FDCWD, self.parent_path.as_os_str())?)?
            != Vnode::of(&self.parent)?
            || Vnode::of(&directory_at(
                self.parent.as_raw_fd(),
                &self.candidate_name,
            )?)? != Vnode::of(&self.candidate)?
        {
            return Err(ActivationError::UnsafePath);
        }
        let (installed, candidate) = if reversed {
            (&self.new, &self.old)
        } else {
            (&self.old, &self.new)
        };
        installed.check(&self.parent)?;
        candidate.check(&self.candidate)
    }

    fn exchange(&self, reversed: bool, lock_path: &Path) -> Result<(), ActivationError> {
        verify_inherited_lock(LOCK_FD, lock_path)?;
        self.check(reversed)?;
        // Darwin's swap is atomic but does not compare the slot vnodes. Check
        // both sides again afterward; any discrepancy leaves both for recovery.
        let name = c"Alloto.app";
        if unsafe {
            libc::renameatx_np(
                self.parent.as_raw_fd(),
                name.as_ptr(),
                self.candidate.as_raw_fd(),
                name.as_ptr(),
                libc::RENAME_SWAP,
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        // Persist the exchanged directory entries in both pinned parents before
        // claiming the exchange durable. A failure here leaves both bundles in
        // place and the caller records recovery-required; it never claims
        // durable success and never removes either bundle.
        self.sync_pinned_parents()?;
        self.check(!reversed)
    }
}

/// The single helper entry point. The helper is a separate executable inside
/// the signed bundle; it is copied out for one activation and checks the same
/// compile-time trust context as the app before any write or swap.
pub fn helper_main() -> i32 {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    #[cfg(feature = "inplace-update-test")]
    if arguments.len() == 2 && arguments[1] == "--fixture-supervisor" {
        return match fixture_supervisor_main(Path::new(&arguments[0])) {
            Ok(()) => 0,
            Err(error) => {
                mark(&format!("ALLOTO_INPLACE_ERROR reason={error}"));
                2
            }
        };
    }
    if arguments.len() != 1 {
        mark("ALLOTO_INPLACE_ERROR reason=arguments");
        return 2;
    }
    let txn_root = PathBuf::from(&arguments[0]);
    match run_helper(&txn_root) {
        Ok(outcome) => outcome,
        Err(error) => {
            mark(&format!("ALLOTO_INPLACE_ERROR reason={error}"));
            2
        }
    }
}

struct HelperLayout {
    installed_app: PathBuf,
    candidate_root: PathBuf,
    candidate_app: PathBuf,
    offered: OfferedRelease,
    pair: PinnedSwap,
    lock_path: PathBuf,
    helper_stamp: ExecutableStamp,
}

fn run_helper(txn_root: &Path) -> Result<i32, ActivationError> {
    let expected_state_root = trusted_state_root()?;
    if !valid_fd(CONTROL_FD) || !valid_fd(LOCK_FD) || !fd_is_socket(CONTROL_FD) {
        return Err(ActivationError::UnsafePath);
    }
    set_cloexec(CONTROL_FD)?;
    set_cloexec(LOCK_FD)?;

    let txn_root = private_directory(txn_root)?;
    let activation = txn_root.parent().ok_or(ActivationError::UnsafePath)?;
    let state_root = private_directory(activation.parent().ok_or(ActivationError::UnsafePath)?)?;
    if state_root != expected_state_root {
        return Err(ActivationError::UnsafePath);
    }
    let activation = private_directory(activation)?;
    if activation != state_root.join(ACTIVATION_DIR) {
        return Err(ActivationError::UnsafePath);
    }
    let txn = txn_root
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|value| valid_txn_name(value))
        .ok_or(ActivationError::UnsafePath)?
        .to_owned();
    let lock_path = activation.join(CURRENT_LOCK);
    verify_inherited_lock(LOCK_FD, &lock_path)?;

    let mut record = read_record(&txn_root)?;
    validate_prepared_record(&record, &txn)?;

    let control = unsafe { File::from_raw_fd(CONTROL_FD) };
    let arm_line = read_line_timeout(&control, Instant::now() + ARM_TIMEOUT, ARM_LINE_LIMIT)?
        .ok_or(ActivationError::UnsafePath)?;
    let arm = parse_arm(&arm_line)?;
    if arm.txn != record.txn
        || arm.old_pid != record.old_pid
        || arm.old_start != (record.old_start_sec, record.old_start_usec)
        || arm.version != record.version
        || architecture_text(arm.architecture) != record.architecture
        || arm.helper_sha256 != record.helper_sha256
        || arm.installed_app.as_os_str().as_bytes() != record.installed_app.as_bytes()
        || arm.candidate_app.as_os_str().as_bytes() != record.candidate_app.as_bytes()
        || arm.bundle_token != record.bundle_token
    {
        return Err(ActivationError::UnsafePath);
    }

    let installed_app = validated_installed_app(&arm.installed_app)?;
    if installed_app != arm.installed_app {
        return Err(ActivationError::UnsafePath);
    }
    let installed_parent = installed_app
        .parent()
        .ok_or(ActivationError::UnsafePath)?
        .to_path_buf();
    let candidate_root_path = installed_parent.join(format!(".alloto-inplace-{txn}"));
    let candidate_root = private_directory(&candidate_root_path)?;
    if candidate_root != candidate_root_path {
        return Err(ActivationError::UnsafePath);
    }
    let candidate_app = canonical_app(&arm.candidate_app)?;
    if candidate_app != arm.candidate_app
        || candidate_app != candidate_root.join(APP_BUNDLE_NAME)
        || candidate_root.parent() != Some(installed_parent.as_path())
        || installed_app.parent() != Some(installed_parent.as_path())
        || installed_app == candidate_app
        || !same_volume_strict(&installed_app, &candidate_root)
        || !same_volume_strict(&installed_app, &candidate_app)
    {
        return Err(ActivationError::UnsafePath);
    }
    let pair = PinnedSwap::open(&installed_app, &candidate_root)?;
    if pair.token()? != arm.bundle_token
        || pair.swap_token()? != SwapToken::parse(&record.bundle_token)?
    {
        return Err(ActivationError::UnsafePath);
    }

    #[cfg(feature = "inplace-update-test")]
    let rendezvous = fixture_rendezvous_directory(&state_root)?;
    let installed_executable = installed_app.join(APP_EXECUTABLE);
    let old_live = || {
        let parent_pid = unsafe { libc::getppid() } as u32;
        #[cfg(feature = "inplace-update-test")]
        let parent_matches = if rendezvous.is_some() {
            process_bsd_info(parent_pid).is_some_and(|info| info.pbi_ppid == arm.old_pid)
                && process_executable_matches(parent_pid, &txn_root.join(HELPER_FILE))
        } else {
            parent_pid == arm.old_pid
        };
        #[cfg(not(feature = "inplace-update-test"))]
        let parent_matches = parent_pid == arm.old_pid;
        parent_matches
            && process_identity(arm.old_pid) == Some(arm.old_start)
            && process_executable_matches(arm.old_pid, &installed_executable)
            && process_image_matches(arm.old_pid, arm.old_header, pair.old.stamp.0)
    };
    if !old_live() {
        return Err(ActivationError::UnsafePath);
    }

    let offered = OfferedRelease {
        version: arm.version.clone(),
        architecture: arm.architecture,
        platform: Platform::Macos,
    };
    validate_offer_facts(&offered)?;
    let helper_stamp = verify_helper_running(
        &txn_root,
        &installed_app,
        offered.architecture,
        &record.helper_sha256,
    )?;
    if helper_stamp.0.token() != arm.helper_token {
        return Err(ActivationError::UnsafePath);
    }
    let verifier = verifier_for_build();
    verify_forward_bundles(
        &installed_app,
        &candidate_root,
        &candidate_app,
        &offered,
        verifier.as_ref(),
    )?;
    pair.check(false)?;
    verify_inherited_lock(LOCK_FD, &lock_path)?;

    // Arm the authoritative parent-exit watch on the validated live old
    // PID/start before any acknowledgment or write.
    let kq = arm_parent_exit(arm.old_pid)?;
    let kq_file = unsafe { File::from_raw_fd(kq) };
    if !old_live() {
        return Err(ActivationError::UnsafePath);
    }

    let helper_identity =
        process_identity(std::process::id()).ok_or(ActivationError::UnsafePath)?;
    record.helper_pid = Some(std::process::id());
    record.helper_start_sec = Some(helper_identity.0);
    record.helper_start_usec = Some(helper_identity.1);
    mark_phase(&mut record, "armed", &txn_root)?;
    write_all(
        &control,
        format!(
            "ARMED {} {} {} {} {}\n",
            txn,
            std::process::id(),
            helper_identity.0,
            helper_identity.1,
            main_image_address(),
        )
        .as_bytes(),
    )?;
    if read_line_timeout(&control, Instant::now() + ARM_TIMEOUT, 128)?.as_deref()
        != Some(format!("GO {txn}").as_str())
    {
        return Ok(mark_recovery(&mut record, &txn_root, "helper-handoff"));
    }

    if !wait_parent_exit(
        kq_file.as_raw_fd(),
        arm.old_pid,
        Instant::now() + EXIT_TIMEOUT,
    ) {
        return Ok(mark_recovery(&mut record, &txn_root, "parent-exit"));
    }
    drop(kq_file);
    #[cfg(feature = "inplace-update-test")]
    if rendezvous.is_some() {
        mark(&format!(
            "ALLOTO_INPLACE_OLD_EXIT txn={txn} pid={} start_sec={} start_usec={}",
            arm.old_pid, arm.old_start.0, arm.old_start.1
        ));
    }

    if read_record(&txn_root).ok().as_ref() != Some(&record) {
        return Ok(mark_recovery(&mut record, &txn_root, "record"));
    }
    let layout = HelperLayout {
        installed_app,
        candidate_root,
        candidate_app,
        offered,
        pair,
        lock_path,
        helper_stamp,
    };
    // Own the replacement's wait status; never inherit SIGCHLD auto-reap.
    if unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == libc::SIG_ERR {
        return Ok(mark_recovery(&mut record, &txn_root, "child-state"));
    }
    if mark_phase(&mut record, "swapping", &txn_root).is_err() {
        return Ok(mark_recovery(&mut record, &txn_root, "record"));
    }
    if !layout.helper_verified(&txn_root, &record, false) {
        return Ok(mark_recovery(&mut record, &txn_root, "helper"));
    }
    if verify_forward_bundles(
        &layout.installed_app,
        &layout.candidate_root,
        &layout.candidate_app,
        &layout.offered,
        verifier.as_ref(),
    )
    .is_err()
    {
        return Ok(mark_recovery(&mut record, &txn_root, "identity"));
    }
    // Persist the transaction-directory and candidate-root parent entries
    // before any exchange. A flush error stops here, before the swap.
    if sync_directory(&activation).is_err() || layout.pair.sync_pinned_parents().is_err() {
        return Ok(mark_recovery(&mut record, &txn_root, "durable"));
    }

    if layout.pair.exchange(false, &layout.lock_path).is_err() {
        return Ok(mark_recovery(&mut record, &txn_root, "swap"));
    }
    if mark_phase(&mut record, "swapped", &txn_root).is_err() {
        return Ok(mark_recovery(&mut record, &txn_root, "record"));
    }
    #[cfg(feature = "inplace-update-test")]
    if let Some(directory) = rendezvous.as_deref()
        && let Err(reason) = fixture_swapped_rendezvous(directory, &record)
    {
        return Ok(mark_recovery(&mut record, &txn_root, reason));
    }

    let (ready_parent, ready_child) = match socket_pair() {
        Ok(pair) => pair,
        Err(_) => return Ok(mark_recovery(&mut record, &txn_root, "child-channel")),
    };
    let new_executable = layout.installed_app.join(APP_EXECUTABLE);
    let new_env = child_environment(&record, true);
    let ready_started = Instant::now();
    let ready_deadline = ready_started + READY_TIMEOUT;
    if layout.check_exclusion(true).is_err() {
        return Ok(mark_recovery(&mut record, &txn_root, "identity"));
    }
    let spawn = spawn_exact(
        &new_executable,
        &[new_executable.as_os_str().to_owned()],
        &new_env,
        &[(ready_child.as_raw_fd(), CONTROL_FD), (LOCK_FD, LOCK_FD)],
    );
    drop(ready_child);
    let child_pid = match spawn {
        Ok(pid) => pid,
        Err(_) => {
            record.failure = Some("spawn-failed".to_owned());
            return Ok(rollback(&mut record, &txn_root, &layout, verifier.as_ref()));
        }
    };
    let mut child = ChildProcess::new(child_pid);
    record.child_pid = Some(child_pid);
    if let Some((sec, usec)) = child.identity {
        record.child_start_sec = Some(sec);
        record.child_start_usec = Some(usec);
    }
    if mark_phase(&mut record, "spawned", &txn_root).is_err() {
        return Ok(mark_recovery(&mut record, &txn_root, "record"));
    }

    let image = layout.pair.new.stamp.0;
    let loaded = prove_child_loaded(
        &ready_parent,
        &record,
        &mut child,
        &new_executable,
        image,
        ready_deadline.min(Instant::now() + ARM_TIMEOUT),
    );
    let outcome = match loaded {
        Ok(header) => wait_for_ready(
            &ready_parent,
            &record,
            &mut child,
            ready_deadline,
            header,
            image,
        ),
        Err(outcome) => outcome,
    };
    match outcome {
        ReadyOutcome::Ready => {
            if layout.check_exclusion(true).is_err()
                || !layout.helper_verified(&txn_root, &record, true)
            {
                return Ok(mark_recovery(&mut record, &txn_root, "identity"));
            }
            if mark_phase(&mut record, "committed", &txn_root).is_err() {
                return Ok(mark_recovery(&mut record, &txn_root, "record"));
            }
            let _ = send_terminal(&ready_parent, &record);
            mark("ALLOTO_INPLACE_COMMITTED");
            Ok(0)
        }
        ReadyOutcome::Uncertain => Ok(mark_recovery(&mut record, &txn_root, "child-state")),
        outcome => {
            record.failure = Some(
                match outcome {
                    ReadyOutcome::Timeout => {
                        // Bounded to u64 milliseconds so the fixture-only mark has
                        // a fixed numeric width. Elapsed is measured from the same
                        // Instant that produced `ready_deadline`, so reaching this
                        // outcome proves the full READY_TIMEOUT elapsed.
                        #[cfg(feature = "inplace-update-test")]
                        {
                            let elapsed_ms =
                                u64::try_from(ready_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            mark(&format!(
                                "ALLOTO_INPLACE_READY_TIMEOUT txn={} child_pid={} elapsed_ms={elapsed_ms}",
                                record.txn, child_pid
                            ));
                        }
                        "window-timeout"
                    }
                    ReadyOutcome::ChildExited => "child-exited",
                    ReadyOutcome::InvalidAck => "invalid-ack",
                    ReadyOutcome::Ready | ReadyOutcome::Uncertain => unreachable!(),
                }
                .to_owned(),
            );
            let stopped = child.wait == ChildWait::Reaped
                || matches!(loaded, Ok(header)
                if child.terminate(header, image) == StopResult::Stopped);
            if !stopped {
                return Ok(mark_recovery(&mut record, &txn_root, "child-stop"));
            }
            if mark_phase(&mut record, "child-stopped", &txn_root).is_err() {
                return Ok(mark_recovery(&mut record, &txn_root, "record"));
            }
            Ok(rollback(&mut record, &txn_root, &layout, verifier.as_ref()))
        }
    }
}

#[cfg(feature = "inplace-update-test")]
fn fixture_rendezvous_directory(state_root: &Path) -> Result<Option<PathBuf>, ActivationError> {
    let Some(value) = std::env::var_os(RENDEZVOUS_ENV) else {
        return Ok(None);
    };
    let (case_root, case, _) =
        super::hosted::fixture_case_context().ok_or(ActivationError::UnsafePath)?;
    let directory = private_directory(Path::new(&value))?;
    if case != super::hosted::FixtureCase::StartupRecovery
        || state_root != case_root.join("updater")
        || directory != case_root.join("rendezvous")
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(Some(directory))
}

#[cfg(feature = "inplace-update-test")]
fn fixture_publish(
    directory: &Path,
    name: &str,
    bytes: &[u8],
) -> Result<(Instant, Vnode), ActivationError> {
    let temporary = directory.join(format!(".{name}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    file.write_all(bytes)?;
    sync_file(&file)?;
    let vnode = Vnode::of(&file)?;
    drop(file);
    let source =
        CString::new(temporary.as_os_str().as_bytes()).map_err(|_| ActivationError::UnsafePath)?;
    let destination = CString::new(directory.join(name).as_os_str().as_bytes())
        .map_err(|_| ActivationError::UnsafePath)?;
    // Count time within rename as well, so publication cannot extend the deadline.
    let publishing = Instant::now();
    if unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((publishing, vnode))
}

#[cfg(feature = "inplace-update-test")]
fn fixture_message(path: &Path, expected: &[u8]) -> Result<bool, ActivationError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || read_bounded(path, expected.len() as u64)? != expected
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(true)
}

/// After the real exchange, stop before spawning any replacement. Only the
/// supervisor's private command releases this rendezvous, by self-SIGKILL.
#[cfg(feature = "inplace-update-test")]
fn fixture_swapped_rendezvous(directory: &Path, record: &TrialRecord) -> Result<(), &'static str> {
    if record.phase != "swapped" || record.failure.is_some() || record.child_pid.is_some() {
        return Err("rendezvous");
    }
    fixture_publish(
        directory,
        RENDEZVOUS_SWAPPED,
        format!("{}\n", record.txn).as_bytes(),
    )
    .map_err(|_| "rendezvous")?;
    sync_directory(directory).map_err(|_| "rendezvous")?;
    let command_path = directory.join(RENDEZVOUS_COMMAND);
    let deadline = Instant::now() + RENDEZVOUS_TIMEOUT;
    while Instant::now() < deadline {
        if fixture_message(&command_path, b"SIGKILL\n").map_err(|_| "rendezvous-command")? {
            // SAFETY: the fixture command addresses only this helper itself.
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
            return Err("rendezvous-command");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err("rendezvous-timeout")
}

#[cfg(feature = "inplace-update-test")]
#[derive(serde::Serialize)]
struct FixtureReapEvidence {
    schema: &'static str,
    txn: String,
    parent_pid: u32,
    parent_start_sec: u64,
    parent_start_usec: u64,
    helper_pid: u32,
    helper_start_sec: u64,
    helper_start_usec: u64,
    reaped: bool,
    exited: bool,
    exit_code: Option<i32>,
    signaled: bool,
    termsig: Option<i32>,
    waitpid_error: Option<i32>,
    command_published_before_reap: bool,
    command_dev: u64,
    command_ino: u64,
    command_sha256: String,
    command_to_reap_ms: u64,
    deadline_ms: u64,
    within_deadline: bool,
}

/// The app starts this second invocation of its pinned helper copy solely to
/// own waitpid. It transfers the original fds, then closes them before GO.
#[cfg(feature = "inplace-update-test")]
fn fixture_supervisor_main(txn_root: &Path) -> Result<(), ActivationError> {
    let state_root = trusted_state_root()?;
    let directory =
        fixture_rendezvous_directory(&state_root)?.ok_or(ActivationError::UnsafePath)?;
    let activation = private_directory(&state_root.join(ACTIVATION_DIR))?;
    let txn_root = private_directory(txn_root)?;
    let txn = txn_root
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(ActivationError::UnsafePath)?;
    if txn_root.parent() != Some(&activation)
        || !valid_txn_name(txn)
        || !fd_is_socket(CONTROL_FD)
        || !fd_is_socket(SUPERVISOR_FD)
    {
        return Err(ActivationError::UnsafePath);
    }
    for fd in [CONTROL_FD, LOCK_FD, SUPERVISOR_FD] {
        set_cloexec(fd)?;
    }
    let control = unsafe { File::from_raw_fd(CONTROL_FD) };
    let ready = unsafe { File::from_raw_fd(SUPERVISOR_FD) };
    verify_inherited_lock(LOCK_FD, &activation.join(CURRENT_LOCK))?;
    let lock = unsafe { File::from_raw_fd(LOCK_FD) };
    let record = read_record(&txn_root)?;
    validate_prepared_record(&record, txn)?;
    if (unsafe { libc::getppid() } as u32) != record.old_pid
        || process_identity(record.old_pid) != Some((record.old_start_sec, record.old_start_usec))
    {
        return Err(ActivationError::UnsafePath);
    }
    let helper = txn_root.join(HELPER_FILE);
    verify_helper_running(
        &txn_root,
        Path::new(&record.installed_app),
        parse_architecture(&record.architecture)?,
        &record.helper_sha256,
    )?;
    // Do not inherit an auto-reap disposition from the launcher.
    if unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error().into());
    }
    let helper_pid = spawn_exact(
        &helper,
        &[
            helper.as_os_str().to_owned(),
            txn_root.as_os_str().to_owned(),
        ],
        &helper_environment(),
        &[
            (control.as_raw_fd(), CONTROL_FD),
            (lock.as_raw_fd(), LOCK_FD),
        ],
    )?;
    drop(control);
    drop(lock);
    let helper_identity = process_identity(helper_pid).ok_or(ActivationError::UnsafePath)?;
    let parent_identity =
        process_identity(std::process::id()).ok_or(ActivationError::UnsafePath)?;
    write_all(&ready, format!("{helper_pid}\n").as_bytes())?;
    drop(ready);

    let request = directory.join("kill-request");
    let expected = format!(
        "{txn} {helper_pid} {} {}\n",
        helper_identity.0, helper_identity.1
    );
    let request_deadline = Instant::now() + ARM_TIMEOUT + EXIT_TIMEOUT + RENDEZVOUS_TIMEOUT;
    loop {
        if Instant::now() >= request_deadline || fixture_waitpid(helper_pid)?.is_some() {
            return Err(ActivationError::UnsafePath);
        }
        if fixture_message(&request, expected.as_bytes())? {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if process_identity(helper_pid) != Some(helper_identity)
        || fixture_waitpid(helper_pid)?.is_some()
    {
        return Err(ActivationError::UnsafePath);
    }
    let command = b"SIGKILL\n";
    let (published, vnode) = fixture_publish(&directory, RENDEZVOUS_COMMAND, command)?;
    let (status, elapsed) = loop {
        let status = fixture_waitpid(helper_pid)?;
        let elapsed = published.elapsed();
        if elapsed >= HELPER_SIGKILL_DEADLINE {
            return Err(ActivationError::UnsafePath);
        }
        if let Some(status) = status {
            break (status, elapsed);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if !libc::WIFSIGNALED(status) || libc::WTERMSIG(status) != libc::SIGKILL || elapsed.is_zero() {
        return Err(ActivationError::UnsafePath);
    }
    let evidence = FixtureReapEvidence {
        schema: "alloto-fixture-helper-reap/v2",
        txn: txn.to_owned(),
        parent_pid: std::process::id(),
        parent_start_sec: parent_identity.0,
        parent_start_usec: parent_identity.1,
        helper_pid,
        helper_start_sec: helper_identity.0,
        helper_start_usec: helper_identity.1,
        reaped: true,
        exited: libc::WIFEXITED(status),
        exit_code: None,
        signaled: libc::WIFSIGNALED(status),
        termsig: Some(libc::WTERMSIG(status)),
        waitpid_error: None,
        command_published_before_reap: true,
        command_dev: vnode.0,
        command_ino: vnode.1,
        command_sha256: Sha256Digest::of(command).to_hex(),
        command_to_reap_ms: elapsed.as_nanos().div_ceil(1_000_000) as u64,
        deadline_ms: HELPER_SIGKILL_DEADLINE.as_millis() as u64,
        within_deadline: true,
    };
    let bytes = serde_json::to_vec(&evidence).map_err(|_| ActivationError::UnsafePath)?;
    fixture_publish(&directory, RENDEZVOUS_REAP, &bytes)?;
    sync_directory(&directory)
}

#[cfg(feature = "inplace-update-test")]
fn fixture_waitpid(pid: u32) -> Result<Option<libc::c_int>, ActivationError> {
    let mut status = 0;
    let result = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    if result == pid as libc::pid_t {
        return Ok(Some(status));
    }
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    }
    Ok(None)
}

impl HelperLayout {
    fn check_exclusion(&self, reversed: bool) -> Result<(), ActivationError> {
        verify_inherited_lock(LOCK_FD, &self.lock_path)?;
        self.pair.check(reversed)
    }

    fn helper_verified(&self, txn_root: &Path, record: &TrialRecord, reversed: bool) -> bool {
        let old = if reversed {
            &self.candidate_app
        } else {
            &self.installed_app
        };
        verify_helper_running(
            txn_root,
            old,
            self.offered.architecture,
            &record.helper_sha256,
        )
        .is_ok_and(|stamp| stamp == self.helper_stamp)
    }
}

fn mark_recovery(record: &mut TrialRecord, txn_root: &Path, reason: &'static str) -> i32 {
    match mark_phase(record, "recovery-required", txn_root) {
        Ok(()) => {
            mark(&format!("ALLOTO_INPLACE_RECOVERY_REQUIRED reason={reason}"));
            6
        }
        Err(_) => {
            mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=record");
            6
        }
    }
}

fn rollback(
    record: &mut TrialRecord,
    txn_root: &Path,
    layout: &HelperLayout,
    verifier: &dyn PlatformVerifier,
) -> i32 {
    if mark_phase(record, "rolling-back", txn_root).is_err() {
        return mark_recovery(record, txn_root, "record");
    }
    // Re-bind both installation identities and the running helper again at the
    // actual reversal. The old bundle now lives in the candidate slot and the
    // new bundle is at the installed slot.
    if !layout.helper_verified(txn_root, record, true) {
        return mark_recovery(record, txn_root, "helper");
    }
    if !same_volume_strict(&layout.installed_app, &layout.candidate_root)
        || verify_reversal_bundles(
            &layout.candidate_app,
            &layout.installed_app,
            layout
                .installed_app
                .parent()
                .unwrap_or(Path::new("/nonexistent")),
            &layout.offered,
            verifier,
        )
        .is_err()
    {
        return mark_recovery(record, txn_root, "swap-back-identity");
    }
    if layout.pair.exchange(true, &layout.lock_path).is_err() {
        return mark_recovery(record, txn_root, "swap-back");
    }
    let restored = (|| {
        let (parent, child) = socket_pair()?;
        let executable = layout.installed_app.join(APP_EXECUTABLE);
        layout.check_exclusion(false)?;
        let pid = spawn_exact(
            &executable,
            &[executable.as_os_str().to_owned()],
            &child_environment(record, false),
            &[(child.as_raw_fd(), CONTROL_FD), (LOCK_FD, LOCK_FD)],
        )?;
        drop(child);
        let mut child = ChildProcess::new(pid);
        prove_child_loaded(
            &parent,
            record,
            &mut child,
            &executable,
            layout.pair.old.stamp.0,
            Instant::now() + ARM_TIMEOUT,
        )
        .map_err(|_| ActivationError::RecoveryRequired)?;
        layout.check_exclusion(false)?;
        Ok::<_, ActivationError>(parent)
    })();
    let Ok(restored) = restored else {
        return mark_recovery(record, txn_root, "old-launch");
    };
    if mark_phase(record, "rolled-back", txn_root).is_err() {
        return mark_recovery(record, txn_root, "record");
    }
    let _ = send_terminal(&restored, record);
    mark("ALLOTO_INPLACE_ROLLED_BACK");
    0
}

fn child_environment(record: &TrialRecord, ready: bool) -> Vec<(OsString, OsString)> {
    let mut env = vec![
        (
            OsString::from("PATH"),
            OsString::from("/usr/bin:/bin:/usr/sbin:/sbin"),
        ),
        (
            OsString::from("ALLOTO_UPDATE_TXN"),
            OsString::from(&record.txn),
        ),
        (
            OsString::from("ALLOTO_UPDATE_LOCK_FD"),
            OsString::from(LOCK_FD.to_string()),
        ),
        (
            OsString::from("ALLOTO_UPDATE_CONTROL_FD"),
            OsString::from(CONTROL_FD.to_string()),
        ),
    ];
    for name in ["HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            env.push((OsString::from(name), value));
        }
    }
    if ready {
        env.push((
            OsString::from("ALLOTO_UPDATE_READY_FD"),
            OsString::from(CONTROL_FD.to_string()),
        ));
    } else {
        env.push((OsString::from("ALLOTO_UPDATE_FAILED"), OsString::from("1")));
    }
    #[cfg(feature = "inplace-update-test")]
    for name in UPDATE_TEST_ENV {
        if name == "ALLOTO_UPDATE_TEST_TXN" {
            continue;
        }
        if let Some(value) = std::env::var_os(name) {
            env.push((OsString::from(name), value));
        }
    }
    env
}

#[derive(Clone, Copy)]
enum ReadyOutcome {
    Ready,
    Timeout,
    ChildExited,
    InvalidAck,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildWait {
    Pending,
    Reaped,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildLiveness {
    Live,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopResult {
    Stopped,
    Uncertain,
}

/// One authoritative exact-child waitpid/reap state. Every waitpid and every
/// signal for the spawned new child goes through this value; once `reaped` is
/// set no signal can ever be sent, and no PID is signaled unless the exact
/// captured start identity still matches.
struct ChildProcess {
    pid: u32,
    identity: Option<(u64, u64)>,
    wait: ChildWait,
}

impl ChildProcess {
    fn new(pid: u32) -> Self {
        Self {
            pid,
            identity: process_identity(pid),
            wait: ChildWait::Pending,
        }
    }

    fn poll_reap(&mut self) -> ChildWait {
        if self.wait != ChildWait::Pending {
            return self.wait;
        }
        loop {
            let mut status = 0;
            // SAFETY: waitpid is called only for this direct child PID.
            let result =
                unsafe { libc::waitpid(self.pid as libc::pid_t, &mut status, libc::WNOHANG) };
            if result == self.pid as libc::pid_t
                && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status))
            {
                self.wait = ChildWait::Reaped;
                return self.wait;
            }
            if result == 0 {
                return ChildWait::Pending;
            }
            if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Including ECHILD: only a terminal wait status is positive proof.
            self.wait = ChildWait::Uncertain;
            return self.wait;
        }
    }

    fn liveness(&self) -> ChildLiveness {
        if self.wait == ChildWait::Pending
            && self.identity.is_some()
            && process_identity(self.pid) == self.identity
        {
            ChildLiveness::Live
        } else {
            ChildLiveness::Uncertain
        }
    }

    fn wait_reap(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            match self.poll_reap() {
                ChildWait::Reaped => return true,
                ChildWait::Uncertain => return false,
                ChildWait::Pending => {}
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Stop only the exact unreaped child: SIGTERM, bounded grace, SIGKILL,
    /// bounded reap. A reaped child is never signaled, and an identity
    /// mismatch is never guessed at.
    fn terminate(&mut self, header: u64, image: Vnode) -> StopResult {
        match self.poll_reap() {
            ChildWait::Reaped => return StopResult::Stopped,
            ChildWait::Uncertain => return StopResult::Uncertain,
            ChildWait::Pending => {}
        }
        let Some(identity) = self.identity else {
            return StopResult::Uncertain;
        };
        if process_identity(self.pid) != Some(identity)
            || !process_image_matches(self.pid, header, image)
        {
            return match self.poll_reap() {
                ChildWait::Reaped => StopResult::Stopped,
                _ => StopResult::Uncertain,
            };
        }
        // SAFETY: the exact direct child PID is unreaped and its captured start
        // identity was just re-verified.
        let sent = unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGTERM) };
        if sent != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return StopResult::Uncertain;
            }
            return match self.poll_reap() {
                ChildWait::Reaped => StopResult::Stopped,
                _ => StopResult::Uncertain,
            };
        }
        if self.wait_reap(STOP_GRACE) {
            return StopResult::Stopped;
        }
        match self.poll_reap() {
            ChildWait::Reaped => return StopResult::Stopped,
            ChildWait::Uncertain => return StopResult::Uncertain,
            ChildWait::Pending => {}
        }
        if process_identity(self.pid) != Some(identity)
            || !process_image_matches(self.pid, header, image)
        {
            return match self.poll_reap() {
                ChildWait::Reaped => StopResult::Stopped,
                _ => StopResult::Uncertain,
            };
        }
        // SAFETY: same exact unreaped child identity; SIGKILL is the final
        // bounded stop.
        let _ = unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGKILL) };
        if self.wait_reap(STOP_KILL_WAIT) {
            StopResult::Stopped
        } else {
            match self.poll_reap() {
                ChildWait::Reaped => StopResult::Stopped,
                _ => StopResult::Uncertain,
            }
        }
    }
}

fn wait_for_ready(
    control: &File,
    record: &TrialRecord,
    child: &mut ChildProcess,
    deadline: Instant,
    header: u64,
    image: Vnode,
) -> ReadyOutcome {
    loop {
        match child.poll_reap() {
            ChildWait::Reaped => return ReadyOutcome::ChildExited,
            ChildWait::Uncertain => return ReadyOutcome::Uncertain,
            ChildWait::Pending => {}
        }
        match child.liveness() {
            ChildLiveness::Live => {}
            ChildLiveness::Uncertain => {
                return if child.wait_reap(Duration::from_secs(1)) {
                    ReadyOutcome::ChildExited
                } else {
                    ReadyOutcome::Uncertain
                };
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return ReadyOutcome::Timeout;
        }
        let step = deadline.min(now + Duration::from_millis(100));
        match read_line_timeout(control, step, 64) {
            Ok(Some(line)) => {
                // A complete line is accepted only strictly inside the
                // monotonic absolute deadline.
                if Instant::now() >= deadline {
                    return ReadyOutcome::Timeout;
                }
                match child.poll_reap() {
                    ChildWait::Reaped => return ReadyOutcome::ChildExited,
                    ChildWait::Uncertain => return ReadyOutcome::Uncertain,
                    ChildWait::Pending => {}
                }
                if child.liveness() != ChildLiveness::Live
                    || !process_image_matches(child.pid, header, image)
                {
                    return ReadyOutcome::Uncertain;
                }
                let fields: Vec<&str> = line.split(' ').collect();
                let valid = fields.len() == 3
                    && !fields.iter().any(|field| field.is_empty())
                    && fields[0] == "READY"
                    && fields[1] == record.txn
                    && fields[2].parse::<u32>().ok() == record.child_pid;
                if valid {
                    return ReadyOutcome::Ready;
                }
                return ReadyOutcome::InvalidAck;
            }
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(_) => return ReadyOutcome::InvalidAck,
        }
    }
}

fn prove_child_loaded(
    control: &File,
    record: &TrialRecord,
    child: &mut ChildProcess,
    executable: &Path,
    image: Vnode,
    deadline: Instant,
) -> Result<u64, ReadyOutcome> {
    let line = read_line_timeout(control, deadline, 128);
    match child.poll_reap() {
        ChildWait::Reaped => return Err(ReadyOutcome::ChildExited),
        ChildWait::Uncertain => return Err(ReadyOutcome::Uncertain),
        ChildWait::Pending => {}
    }
    let prefix = format!("LOADED {} {} ", record.txn, child.pid);
    let header = line
        .ok()
        .flatten()
        .and_then(|line| line.strip_prefix(&prefix)?.parse().ok())
        .ok_or(ReadyOutcome::Uncertain)?;
    if child.liveness() != ChildLiveness::Live
        || !process_executable_matches(child.pid, executable)
        || !process_image_matches(child.pid, header, image)
        || child.poll_reap() != ChildWait::Pending
    {
        return Err(ReadyOutcome::Uncertain);
    }
    Ok(header)
}

fn send_terminal(control: &File, record: &TrialRecord) -> Result<(), ActivationError> {
    write_all(
        control,
        format!("TERMINAL {} {}\n", record.txn, record.phase).as_bytes(),
    )
}

/// The ordinary app calls this after validating the hosted fixture context, if
/// applicable, and before creating any window or starting any subprocess.
#[doc(hidden)]
pub fn accept_child_handoff() -> Result<(), ActivationError> {
    if std::env::var_os("ALLOTO_UPDATE_CONTROL_FD").is_none()
        && std::env::var_os("ALLOTO_UPDATE_READY_FD").is_none()
        && std::env::var_os("ALLOTO_UPDATE_LOCK_FD").is_none()
    {
        return Ok(());
    }
    let state_root = trusted_state_root()?;
    let activation = private_directory(&state_root.join(ACTIVATION_DIR))?;
    let txn = std::env::var("ALLOTO_UPDATE_TXN").map_err(|_| ActivationError::UnsafePath)?;
    if !valid_txn_name(&txn)
        || std::env::var("ALLOTO_UPDATE_CONTROL_FD").as_deref() != Ok("3")
        || std::env::var("ALLOTO_UPDATE_LOCK_FD").as_deref() != Ok("4")
        || !fd_is_socket(CONTROL_FD)
    {
        return Err(ActivationError::UnsafePath);
    }
    set_cloexec(CONTROL_FD)?;
    set_cloexec(LOCK_FD)?;
    verify_inherited_lock(LOCK_FD, &activation.join(CURRENT_LOCK))?;
    let restored = std::env::var_os("ALLOTO_UPDATE_FAILED").is_some();
    let phase = if restored { "rolled-back" } else { "committed" };
    let mut control = unsafe { File::from_raw_fd(CONTROL_FD) };
    let lock = unsafe { File::from_raw_fd(LOCK_FD) };
    write_all(
        &control,
        format!(
            "LOADED {txn} {} {}\n",
            std::process::id(),
            main_image_address()
        )
        .as_bytes(),
    )?;
    std::thread::Builder::new().spawn(move || {
        let terminal = format!("TERMINAL {txn} {phase}\n");
        let mut received = vec![0; terminal.len()];
        if control.read_exact(&mut received).is_err() || received != terminal.as_bytes() {
            // Broken handoff: close only this process's reference to the
            // shared OFD lock (dropping `lock` below); never explicitly unlock
            // the shared open file description. Keep the inherited control
            // descriptor reserved so a later open cannot reuse fd 3 while the
            // ordinary window may still attempt its READY write.
            let _ = control.into_raw_fd();
        }
        drop(lock);
    })?;
    Ok(())
}

/// One verified, still-unmodified eligible transaction discovered by an
/// ordinary new startup under the independently opened per-install OFD lock.
/// Finishing is deferred until the ordinary window reaches its first-frame
/// readiness point; nothing is exchanged, signaled, promoted from stale state,
/// or removed here.
pub(crate) struct StartupRecovery {
    lock_file: File,
    txn_root: PathBuf,
    record: TrialRecord,
    pair: PinnedSwap,
    second_frame: Cell<bool>,
}

struct RecoveryCandidate {
    txn: String,
    txn_root: PathBuf,
    record: TrialRecord,
}

/// Ordinary new startup recovery entry point. Helper-supervised children carry
/// the inherited handoff descriptors and are never startup recovery writers.
/// Any absent, active, or unverifiable state produces no mutation.
pub(crate) fn prepare_startup_recovery() -> (Option<StartupRecovery>, bool) {
    if [
        "ALLOTO_UPDATE_CONTROL_FD",
        "ALLOTO_UPDATE_READY_FD",
        "ALLOTO_UPDATE_LOCK_FD",
        "ALLOTO_UPDATE_FAILED",
        "ALLOTO_UPDATE_TXN",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
    {
        return (None, false);
    }
    let Ok(expected_state_root) = trusted_state_root() else {
        return (None, false);
    };
    let Ok(current_exe) = std::env::current_exe().and_then(fs::canonicalize) else {
        return (None, false);
    };
    let Some(installed_app) = super::installed_app_from_executable(&current_exe) else {
        return (None, false);
    };
    let Ok(installed_app) = validated_installed_app(&installed_app) else {
        return (None, false);
    };
    if current_exe != installed_app.join(APP_EXECUTABLE) {
        return (None, false);
    }
    let verifier = verifier_for_build();
    prepare_startup_recovery_at(
        &expected_state_root,
        &installed_app,
        verifier.as_ref(),
        &|vnode| process_image_matches(std::process::id(), main_image_address(), vnode),
    )
}

fn prepare_startup_recovery_at(
    state_root: &Path,
    installed_app: &Path,
    verifier: &dyn PlatformVerifier,
    loaded_image_matches: &dyn Fn(Vnode) -> bool,
) -> (Option<StartupRecovery>, bool) {
    if !state_root.exists() && !state_root.is_symlink() {
        return (None, false);
    }
    let Ok(state_root) = private_directory(state_root) else {
        return (None, true);
    };
    let activation = state_root.join(ACTIVATION_DIR);
    if !activation.exists() && !activation.is_symlink() {
        return (None, false);
    }
    let Ok(activation) = private_directory(&activation) else {
        return (None, true);
    };
    if activation != state_root.join(ACTIVATION_DIR) {
        return (None, true);
    }
    let lock_path = activation.join(CURRENT_LOCK);
    let Ok(lock_file) = open_existing_lock(&lock_path) else {
        return (None, true);
    };
    if lock_exclusive(&lock_file).is_err() {
        return (None, true);
    }
    if verify_inherited_lock(lock_file.as_raw_fd(), &lock_path).is_err() {
        return (None, true);
    }
    let Ok(Some(candidate)) =
        scan_recovery_records(&activation, installed_app, &lock_file, verifier)
    else {
        return (None, true);
    };
    match verify_recovery_candidate(
        &activation,
        installed_app,
        &candidate,
        lock_file,
        verifier,
        loaded_image_matches,
    ) {
        Ok(recovery) => (Some(recovery), true),
        Err(_) => (None, true),
    }
}

fn scan_recovery_records(
    activation: &Path,
    installed_app: &Path,
    lock_file: &File,
    verifier: &dyn PlatformVerifier,
) -> Result<Option<RecoveryCandidate>, ActivationError> {
    let entries = fs::read_dir(activation).map_err(ActivationError::Io)?;
    let mut eligible: Option<RecoveryCandidate> = None;
    let mut blocking = false;
    for entry in entries {
        let entry = entry.map_err(ActivationError::Io)?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(ActivationError::Io)?;
        if metadata.file_type().is_symlink() {
            return Err(ActivationError::UnsafePath);
        }
        if metadata.file_type().is_file() {
            if entry.file_name() == OsStr::new(CURRENT_LOCK) {
                continue;
            }
            return Err(ActivationError::UnsafePath);
        }
        if !metadata.file_type().is_dir() {
            return Err(ActivationError::UnsafePath);
        }
        let Some(txn) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(ActivationError::UnsafePath);
        };
        if !valid_txn_name(&txn) {
            return Err(ActivationError::UnsafePath);
        }
        let state_path = path.join(STATE_FILE);
        if !state_path.exists() && !state_path.is_symlink() {
            // A transaction directory created before its prepared record is
            // residue only and can never be promoted.
            continue;
        }
        let record = read_record(&path)?;
        validate_record_shape(&record, &txn)?;
        match record.phase.as_str() {
            "committed" | "rolled-back" => {
                // A visible terminal record is only tentative: its rename may
                // have been exposed before the parent directory flush. Certify
                // it now under the held independent install lock before relying
                // on it; a mismatch or flush failure keeps both bundles and the
                // evidence and leaves the ordinary window usable.
                certify_terminal_record(
                    activation,
                    installed_app,
                    &path,
                    &record,
                    lock_file,
                    verifier,
                )?;
            }
            "swapping" | "swapped" | "spawned" => {
                validate_eligible_record(&record)?;
                if eligible.is_some() {
                    return Err(ActivationError::UnsafePath);
                }
                eligible = Some(RecoveryCandidate {
                    txn: txn.clone(),
                    txn_root: path,
                    record,
                });
            }
            _ => blocking = true,
        }
    }
    if blocking {
        return Err(ActivationError::UnsafePath);
    }
    Ok(eligible)
}

fn verify_terminal_slots(
    installed_app: &Path,
    candidate_root: &Path,
    candidate_app: &Path,
    record: &TrialRecord,
) -> Result<(), ActivationError> {
    let old_bundle = canonical_app(candidate_app)?;
    let new_bundle = canonical_app(installed_app)?;
    let parent =
        canonical_parent_directory(installed_app.parent().ok_or(ActivationError::UnsafePath)?)?;
    let root = private_directory(candidate_root)?;
    if old_bundle != candidate_app
        || new_bundle != installed_app
        || new_bundle != parent.join(APP_BUNDLE_NAME)
        || root != candidate_root
        || old_bundle.parent() != Some(root.as_path())
        || old_bundle == new_bundle
        || !same_volume_strict(&old_bundle, &new_bundle)
        || !same_volume_strict(&old_bundle, &parent)
    {
        return Err(ActivationError::UnsafePath);
    }
    let pair = PinnedSwap::open(installed_app, candidate_root)?;
    let recorded = SwapToken::parse(&record.bundle_token)?;
    let observed = pair.swap_token()?;
    if observed.parent != recorded.parent || observed.candidate != recorded.candidate {
        return Err(ActivationError::UnsafePath);
    }
    match record.phase.as_str() {
        "committed" => {
            if observed.old != recorded.new || observed.new != recorded.old {
                return Err(ActivationError::UnsafePath);
            }
        }
        "rolled-back" => {
            if observed.old != recorded.old || observed.new != recorded.new {
                return Err(ActivationError::UnsafePath);
            }
        }
        _ => return Err(ActivationError::UnsafePath),
    }
    pair.check(false)?;
    Ok(())
}

/// Checked re-flush of the exact visible terminal record and its parent
/// directory, followed by a re-read of the same vnode and record. This
/// certifies durability now, not that the original writer's fsync succeeded.
fn reflush_exact_record(
    txn_root: &Path,
    name: &str,
    expected: &TrialRecord,
) -> Result<(), ActivationError> {
    let state_path = txn_root.join(name);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&state_path)
        .map_err(|_| ActivationError::UnsafePath)?;
    let metadata = file.metadata().map_err(ActivationError::Io)?;
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(ActivationError::UnsafePath);
    }
    let vnode = Vnode::of(&file).map_err(ActivationError::Io)?;
    let path_metadata =
        fs::symlink_metadata(&state_path).map_err(|_| ActivationError::UnsafePath)?;
    if !path_metadata.file_type().is_file()
        || path_metadata.uid() != effective_uid()
        || path_metadata.mode() & 0o077 != 0
        || Vnode(path_metadata.dev(), path_metadata.ino()) != vnode
    {
        return Err(ActivationError::UnsafePath);
    }
    let bytes = read_file_bounded(&mut file, 16 * 1024)?;
    let parsed: TrialRecord =
        serde_json::from_slice(&bytes).map_err(|_| ActivationError::UnsafePath)?;
    if parsed != *expected {
        return Err(ActivationError::UnsafePath);
    }
    sync_file(&file)?;
    if private_directory(txn_root)? != txn_root {
        return Err(ActivationError::UnsafePath);
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(txn_root)
        .map_err(ActivationError::Io)?;
    sync_directory_handle(&directory)?;
    let mut again = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&state_path)
        .map_err(|_| ActivationError::UnsafePath)?;
    if Vnode::of(&again).map_err(ActivationError::Io)? != vnode {
        return Err(ActivationError::UnsafePath);
    }
    let reread = read_file_bounded(&mut again, 16 * 1024)?;
    let reparsed: TrialRecord =
        serde_json::from_slice(&reread).map_err(|_| ActivationError::UnsafePath)?;
    if reparsed != *expected {
        return Err(ActivationError::UnsafePath);
    }
    let path_again = fs::symlink_metadata(&state_path).map_err(|_| ActivationError::UnsafePath)?;
    if !path_again.file_type().is_file()
        || path_again.uid() != effective_uid()
        || path_again.mode() & 0o077 != 0
        || Vnode(path_again.dev(), path_again.ino()) != vnode
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(())
}

fn certify_terminal_record(
    activation: &Path,
    installed_app: &Path,
    txn_root: &Path,
    record: &TrialRecord,
    lock_file: &File,
    verifier: &dyn PlatformVerifier,
) -> Result<(), ActivationError> {
    let txn = &record.txn;
    if txn_root != activation.join(txn) || txn_root.parent() != Some(activation) {
        return Err(ActivationError::UnsafePath);
    }
    validate_record_shape(record, txn)?;
    if !matches!(record.phase.as_str(), "committed" | "rolled-back")
        || (record.phase == "committed" && record.failure.is_some())
    {
        return Err(ActivationError::UnsafePath);
    }
    let lock_path = activation.join(CURRENT_LOCK);
    verify_inherited_lock(lock_file.as_raw_fd(), &lock_path)?;
    if private_directory(txn_root)? != txn_root {
        return Err(ActivationError::UnsafePath);
    }
    if absolute_text(installed_app)? != record.installed_app {
        return Err(ActivationError::UnsafePath);
    }
    let installed_parent = installed_app.parent().ok_or(ActivationError::UnsafePath)?;
    let candidate_root = installed_parent.join(format!(".alloto-inplace-{txn}"));
    let candidate_app = PathBuf::from(&record.candidate_app);
    if candidate_app != candidate_root.join(APP_BUNDLE_NAME) || installed_app == candidate_app {
        return Err(ActivationError::UnsafePath);
    }
    verify_copied_helper_file(txn_root, &record.helper_sha256)?;
    match fs::symlink_metadata(txn_root.join(TERMINAL_CERTIFICATE)) {
        Ok(_) => {
            // The certificate was only published after checking the exact
            // terminal and its slots. Later swaps may change those slots.
            reflush_exact_record(txn_root, TERMINAL_CERTIFICATE, record)?;
            reflush_exact_record(txn_root, STATE_FILE, record)?;
            return Ok(());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    verify_terminal_slots(installed_app, &candidate_root, &candidate_app, record)?;
    // The offered version belongs to the pinned *new* bundle, not the
    // running binary (which is the old version after a rollback).
    let offered_app = if record.phase == "committed" {
        installed_app
    } else {
        &candidate_app
    };
    let metadata = verifier
        .read_metadata(&offered_app.join("Contents/Info.plist"))
        .map_err(|error| ActivationError::Preflight(PreflightError::Signature(error)))?;
    if metadata.short_version != record.version {
        return Err(ActivationError::UnsafePath);
    }
    reflush_exact_record(txn_root, STATE_FILE, record)?;
    verify_terminal_slots(installed_app, &candidate_root, &candidate_app, record)?;
    if read_record(txn_root)? != *record {
        return Err(ActivationError::UnsafePath);
    }
    persist_named_record(txn_root, TERMINAL_CERTIFICATE, record)
}

fn validate_record_shape(record: &TrialRecord, txn: &str) -> Result<(), ActivationError> {
    if record.schema != TXN_SCHEMA || record.txn != txn || !valid_txn_name(txn) {
        return Err(ActivationError::UnsafePath);
    }
    if !matches!(
        record.phase.as_str(),
        "prepared"
            | "armed"
            | "swapping"
            | "swapped"
            | "spawned"
            | "child-stopped"
            | "rolling-back"
            | "rolled-back"
            | "committed"
            | "recovery-required"
            | "swap-failed"
    ) {
        return Err(ActivationError::UnsafePath);
    }
    let architecture = parse_architecture(&record.architecture)?;
    let offered = OfferedRelease {
        version: record.version.clone(),
        architecture,
        platform: Platform::Macos,
    };
    validate_offer_facts(&offered)?;
    SwapToken::parse(&record.bundle_token)?;
    if record.payload_size == 0
        || record.payload_size > MAX_ARCHIVE_BYTES
        || !is_lower_hex64(&record.payload_sha256)
        || !is_lower_hex64(&record.helper_sha256)
        || record.old_pid == 0
        || record.old_start_usec >= 1_000_000
        || !record.installed_app.starts_with('/')
        || !record.candidate_app.starts_with('/')
    {
        return Err(ActivationError::UnsafePath);
    }
    if let Some(failure) = &record.failure
        && !matches!(
            failure.as_str(),
            "spawn-failed" | "window-timeout" | "child-exited" | "invalid-ack"
        )
    {
        return Err(ActivationError::UnsafePath);
    }
    match (
        record.child_pid,
        record.child_start_sec,
        record.child_start_usec,
    ) {
        (None, None, None) => {}
        (Some(pid), Some(sec), Some(usec))
            if pid > 0 && sec > 0 && usec < 1_000_000 && pid != record.old_pid => {}
        _ => return Err(ActivationError::UnsafePath),
    }
    match (
        record.helper_pid,
        record.helper_start_sec,
        record.helper_start_usec,
    ) {
        (None, None, None) if record.phase == "prepared" => {}
        (Some(pid), Some(sec), Some(usec))
            if pid > 0
                && sec > 0
                && usec < 1_000_000
                && (pid, sec, usec)
                    != (record.old_pid, record.old_start_sec, record.old_start_usec)
                && record.child_pid != Some(pid) => {}
        _ => return Err(ActivationError::UnsafePath),
    }
    Ok(())
}

fn validate_eligible_record(record: &TrialRecord) -> Result<(), ActivationError> {
    if record.failure.is_some()
        || record.helper_pid.is_none()
        || record.helper_start_sec.is_none()
        || record.helper_start_usec.is_none()
    {
        return Err(ActivationError::UnsafePath);
    }
    match record.phase.as_str() {
        "swapping" | "swapped" => {
            if record.child_pid.is_some()
                || record.child_start_sec.is_some()
                || record.child_start_usec.is_some()
            {
                return Err(ActivationError::UnsafePath);
            }
        }
        "spawned" => {
            if record.child_pid.is_none()
                || record.child_start_sec.is_none()
                || record.child_start_usec.is_none()
            {
                return Err(ActivationError::UnsafePath);
            }
        }
        _ => return Err(ActivationError::UnsafePath),
    }
    Ok(())
}

fn verify_recovery_candidate(
    activation: &Path,
    installed_app: &Path,
    candidate: &RecoveryCandidate,
    lock_file: File,
    verifier: &dyn PlatformVerifier,
    loaded_image_matches: &dyn Fn(Vnode) -> bool,
) -> Result<StartupRecovery, ActivationError> {
    let record = &candidate.record;
    let txn = &candidate.txn;
    if candidate.txn_root != activation.join(txn)
        || candidate.txn_root.parent() != Some(activation)
        || private_directory(&candidate.txn_root)? != candidate.txn_root
    {
        return Err(ActivationError::UnsafePath);
    }
    validate_eligible_record(record)?;
    if record.version != env!("CARGO_PKG_VERSION") {
        return Err(ActivationError::UnsafePath);
    }
    let architecture = parse_architecture(&record.architecture)?;
    let offered = OfferedRelease {
        version: record.version.clone(),
        architecture,
        platform: Platform::Macos,
    };
    validate_offer_facts(&offered)?;
    let installed_app = canonical_app(installed_app)?;
    if absolute_text(&installed_app)? != record.installed_app {
        return Err(ActivationError::UnsafePath);
    }
    let installed_parent = installed_app.parent().ok_or(ActivationError::UnsafePath)?;
    let candidate_root = installed_parent.join(format!(".alloto-inplace-{txn}"));
    if private_directory(&candidate_root)? != candidate_root {
        return Err(ActivationError::UnsafePath);
    }
    let candidate_app = PathBuf::from(&record.candidate_app);
    let candidate_app = canonical_app(&candidate_app)?;
    if absolute_text(&candidate_app)? != record.candidate_app
        || candidate_app != candidate_root.join(APP_BUNDLE_NAME)
        || candidate_root.parent() != Some(installed_parent)
        || installed_app.parent() != Some(installed_parent)
        || installed_app == candidate_app
        || !same_volume_strict(&installed_app, &candidate_root)
        || !same_volume_strict(&installed_app, &candidate_app)
    {
        return Err(ActivationError::UnsafePath);
    }
    verify_copied_helper_file(&candidate.txn_root, &record.helper_sha256)?;
    let pair = PinnedSwap::open(&installed_app, &candidate_root)?;
    let recorded = SwapToken::parse(&record.bundle_token)?;
    let observed = pair.swap_token()?;
    if observed.parent != recorded.parent
        || observed.candidate != recorded.candidate
        || observed.old != recorded.new
        || observed.new != recorded.old
    {
        return Err(ActivationError::UnsafePath);
    }
    pair.check(false)?;
    verify_recovered_bundles(
        &installed_app,
        &candidate_root,
        &candidate_app,
        &offered,
        verifier,
    )?;
    pair.check(false)?;
    if !loaded_image_matches(pair.old.stamp.0) {
        return Err(ActivationError::UnsafePath);
    }
    verify_native_architecture(&installed_app.join(APP_EXECUTABLE), architecture)?;
    let lock_path = activation.join(CURRENT_LOCK);
    verify_inherited_lock(lock_file.as_raw_fd(), &lock_path)?;
    Ok(StartupRecovery {
        lock_file,
        txn_root: candidate.txn_root.clone(),
        record: record.clone(),
        pair,
        second_frame: Cell::new(false),
    })
}

/// Reuse the reviewed prepared-candidate trust checks for the swapped state:
/// the old bundle now sits in the candidate slot and the new bundle is
/// installed. Both signatures, their common Team, both metadata contracts,
/// the exact offered version, minimum OS and native Mach-O architecture are
/// checked by `verify_prepared_candidate` without any new trust path.
fn verify_recovered_bundles(
    installed_app: &Path,
    candidate_root: &Path,
    candidate_app: &Path,
    offered: &OfferedRelease,
    verifier: &dyn PlatformVerifier,
) -> Result<(), ActivationError> {
    let old_bundle = canonical_app(candidate_app)?;
    let new_bundle = canonical_app(installed_app)?;
    let parent =
        canonical_parent_directory(installed_app.parent().ok_or(ActivationError::UnsafePath)?)?;
    let root = private_directory(candidate_root)?;
    if old_bundle != candidate_app
        || new_bundle != installed_app
        || new_bundle != parent.join(APP_BUNDLE_NAME)
        || root != candidate_root
        || old_bundle.parent() != Some(root.as_path())
        || old_bundle == new_bundle
        || !same_volume_strict(&old_bundle, &new_bundle)
        || !same_volume_strict(&old_bundle, &parent)
    {
        return Err(ActivationError::UnsafePath);
    }
    let verified = verify_prepared_candidate(&old_bundle, &parent, &new_bundle, offered, verifier)?;
    if verified.app() != new_bundle
        || verified.executable() != new_bundle.join(APP_EXECUTABLE)
        || verified.info_plist() != new_bundle.join("Contents/Info.plist")
        || verified.version() != offered.version
        || verified.architecture() != offered.architecture
    {
        return Err(ActivationError::StagedMismatch);
    }
    Ok(())
}

impl StartupRecovery {
    /// The exact new process/txn bound second-frame event. It must be emitted
    /// once before any commit initiation; without it `finish` refuses.
    pub(crate) fn mark_second_frame(&self) -> Result<(), ActivationError> {
        if self.second_frame.get() {
            return Err(ActivationError::UnsafePath);
        }
        let identity = process_identity(std::process::id()).ok_or(ActivationError::UnsafePath)?;
        eprintln!(
            "{MARKER_STARTUP_FRAME} txn={} pid={} start_sec={} start_usec={}",
            self.record.txn,
            std::process::id(),
            identity.0,
            identity.1
        );
        #[cfg(feature = "inplace-update-test")]
        if std::env::var_os(RENDEZVOUS_ENV).is_some() {
            let directory = fixture_rendezvous_directory(&trusted_state_root()?)?
                .ok_or(ActivationError::UnsafePath)?;
            let ack = directory.join("frame-ack");
            let expected = format!(
                "{} {} {} {}\n",
                self.record.txn,
                std::process::id(),
                identity.0,
                identity.1
            );
            let deadline = Instant::now() + RENDEZVOUS_TIMEOUT;
            loop {
                if Instant::now() >= deadline {
                    return Err(ActivationError::UnsafePath);
                }
                if fixture_message(&ack, expected.as_bytes())? {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.second_frame.set(true);
        Ok(())
    }

    /// Finish only at the ordinary window's second-frame event after the
    /// exact process/txn marker was emitted. Both pinned parent directories
    /// are flushed before the durable terminal `committed` record naming this
    /// exact startup PID/start is written. The post-flush success receipt is
    /// emitted only after the checked record and parent flush and revalidation
    /// succeeded. On any error nothing is exchanged, removed, or claimed
    /// durable, and no success receipt is emitted.
    pub(crate) fn finish(self) -> Result<(), ActivationError> {
        if !self.second_frame.get() {
            return Err(ActivationError::UnsafePath);
        }
        let activation = self.txn_root.parent().ok_or(ActivationError::UnsafePath)?;
        let lock_path = activation.join(CURRENT_LOCK);
        verify_inherited_lock(self.lock_file.as_raw_fd(), &lock_path)?;
        let current = read_record(&self.txn_root)?;
        if current != self.record {
            return Err(ActivationError::UnsafePath);
        }
        validate_eligible_record(&current)?;
        self.pair.check(false)?;
        let recorded = SwapToken::parse(&self.record.bundle_token)?;
        let observed = self.pair.swap_token()?;
        if observed.parent != recorded.parent
            || observed.candidate != recorded.candidate
            || observed.old != recorded.new
            || observed.new != recorded.old
        {
            return Err(ActivationError::UnsafePath);
        }
        let identity = process_identity(std::process::id()).ok_or(ActivationError::UnsafePath)?;
        self.pair.sync_pinned_parents()?;
        let mut terminal = self.record.clone();
        terminal.phase = "committed".to_owned();
        terminal.failure = None;
        terminal.child_pid = Some(std::process::id());
        terminal.child_start_sec = Some(identity.0);
        terminal.child_start_usec = Some(identity.1);
        persist_record(&self.txn_root, &terminal)?;
        verify_inherited_lock(self.lock_file.as_raw_fd(), &lock_path)?;
        if read_record(&self.txn_root)? != terminal {
            return Err(ActivationError::UnsafePath);
        }
        self.pair.check(false)?;
        eprintln!(
            "{MARKER_STARTUP_COMMITTED} txn={} pid={} start_sec={} start_usec={}",
            terminal.txn,
            std::process::id(),
            identity.0,
            identity.1
        );
        Ok(())
    }
}

fn verify_copied_helper_file(
    txn_root: &Path,
    expected_sha256: &str,
) -> Result<(), ActivationError> {
    let path = txn_root.join(HELPER_FILE);
    let metadata = fs::symlink_metadata(&path).map_err(|_| ActivationError::UnsafePath)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o100 == 0
        || metadata.nlink() != 1
        || metadata.len() == 0
        || metadata.len() > MAX_HELPER_BYTES
    {
        return Err(ActivationError::UnsafePath);
    }
    let mut file = open_bounded_regular(&path, MAX_HELPER_BYTES)?;
    let bytes = read_file_bounded(&mut file, MAX_HELPER_BYTES)?;
    if Sha256Digest::of(&bytes).to_hex() != expected_sha256 {
        return Err(ActivationError::UnsafePath);
    }
    Ok(())
}

fn is_lower_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn arm_parent_exit(pid: u32) -> Result<RawFd, ActivationError> {
    // SAFETY: kqueue takes no arguments and returns a fresh descriptor.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return Err(ActivationError::Io(io::Error::last_os_error()));
    }
    if let Err(error) = set_cloexec(kq) {
        // SAFETY: kq was just created and is owned here.
        unsafe { libc::close(kq) };
        return Err(error);
    }
    let change = libc::kevent {
        ident: pid as usize,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ENABLE,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: ptr::null_mut(),
    };
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: change is one valid kevent; no event list is requested.
    let result = unsafe { libc::kevent(kq, &change, 1, ptr::null_mut(), 0, &timeout) };
    if result != 0 {
        let error = ActivationError::Io(io::Error::last_os_error());
        // SAFETY: kq is owned here.
        unsafe { libc::close(kq) };
        return Err(error);
    }
    Ok(kq)
}

fn wait_parent_exit(kq: RawFd, pid: u32, deadline: Instant) -> bool {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline.saturating_duration_since(now);
        let timeout = libc::timespec {
            tv_sec: remaining.as_secs() as libc::time_t,
            tv_nsec: remaining.subsec_nanos() as libc::c_long,
        };
        let mut event: libc::kevent = unsafe { std::mem::zeroed() };
        // SAFETY: one valid output kevent slot with a bounded timeout.
        let result = unsafe { libc::kevent(kq, ptr::null(), 0, &mut event, 1, &timeout) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if result == 0 {
            return false;
        }
        return event.filter == libc::EVFILT_PROC
            && event.ident == pid as usize
            && (event.flags & libc::EV_ERROR) == 0
            && (event.fflags & libc::NOTE_EXIT) != 0;
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let value = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((value(pair[0])? << 4) | value(pair[1])?);
    }
    Some(out)
}

fn decode_arm_path(text: &str) -> Option<PathBuf> {
    let bytes = hex_decode(text)?;
    let text = String::from_utf8(bytes).ok()?;
    if text.is_empty() || !text.starts_with('/') || text.contains('\0') {
        return None;
    }
    Some(PathBuf::from(text))
}

fn valid_txn_name(txn: &str) -> bool {
    !txn.is_empty()
        && txn.len() <= 64
        && txn
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

struct ArmMessage {
    txn: String,
    old_pid: u32,
    old_start: (u64, u64),
    version: String,
    architecture: Architecture,
    helper_sha256: String,
    installed_app: PathBuf,
    candidate_app: PathBuf,
    bundle_token: String,
    helper_token: String,
    old_header: u64,
}

fn parse_arm(line: &str) -> Result<ArmMessage, ActivationError> {
    let fields: Vec<&str> = line.split(' ').collect();
    if fields.len() != 13 || fields[0] != "ARM" || fields.iter().any(|field| field.is_empty()) {
        return Err(ActivationError::UnsafePath);
    }
    let txn = fields[1];
    if !valid_txn_name(txn) {
        return Err(ActivationError::UnsafePath);
    }
    let old_pid = fields[2]
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or(ActivationError::UnsafePath)?;
    let old_sec = fields[3]
        .parse::<u64>()
        .map_err(|_| ActivationError::UnsafePath)?;
    let old_usec = fields[4]
        .parse::<u64>()
        .map_err(|_| ActivationError::UnsafePath)?;
    let version = fields[5];
    if version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return Err(ActivationError::UnsafePath);
    }
    let architecture = match fields[6] {
        "x86_64" => Architecture::X86_64,
        "aarch64" => Architecture::Aarch64,
        _ => return Err(ActivationError::UnsafePath),
    };
    if fields[7].len() != 64
        || !fields[7]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ActivationError::UnsafePath);
    }
    let installed_app = decode_arm_path(fields[8]).ok_or(ActivationError::UnsafePath)?;
    let candidate_app = decode_arm_path(fields[9]).ok_or(ActivationError::UnsafePath)?;
    Ok(ArmMessage {
        txn: txn.to_owned(),
        old_pid,
        old_start: (old_sec, old_usec),
        version: version.to_owned(),
        architecture,
        helper_sha256: fields[7].to_owned(),
        installed_app,
        candidate_app,
        bundle_token: fields[10].to_owned(),
        helper_token: fields[11].to_owned(),
        old_header: fields[12]
            .parse()
            .map_err(|_| ActivationError::UnsafePath)?,
    })
}

fn validate_prepared_record(record: &TrialRecord, txn: &str) -> Result<(), ActivationError> {
    if record.schema != TXN_SCHEMA
        || record.txn != txn
        || record.phase != "prepared"
        || record.helper_pid.is_some()
        || record.helper_start_sec.is_some()
        || record.helper_start_usec.is_some()
        || record.failure.is_some()
        || record.child_pid.is_some()
        || record.child_start_sec.is_some()
        || record.child_start_usec.is_some()
        || record.old_pid == 0
        || record.payload_size == 0
        || record.payload_size > MAX_ARCHIVE_BYTES
        || record.payload_sha256.len() != 64
        || record.helper_sha256.len() != 64
        || parse_architecture(&record.architecture).is_err()
        || SwapToken::parse(&record.bundle_token).is_err()
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(())
}

fn process_identity(pid: u32) -> Option<(u64, u64)> {
    let info = process_bsd_info(pid)?;
    Some((info.pbi_start_tvsec, info.pbi_start_tvusec))
}

fn process_bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
    if pid == 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer has exactly the size passed to proc_pidinfo.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (written == size && info.pbi_pid == pid && info.pbi_uid == effective_uid()).then_some(info)
}

fn main_image_address() -> u64 {
    // macOS crt_externs.h supplies this process's main Mach-O header.
    unsafe extern "C" {
        fn _NSGetMachExecuteHeader() -> *const libc::c_void;
    }
    unsafe { _NSGetMachExecuteHeader() as u64 }
}

fn process_image_matches(pid: u32, header: u64, expected: Vnode) -> bool {
    // sys/proc_info.h: PROC_PIDREGIONPATHINFO and proc_regionwithpathinfo.
    // The locked libc release exposes vnode_info_path but not this wrapper.
    #[repr(C)]
    struct Region {
        protection: u32,
        _max_protection_inheritance_flags: [u32; 3],
        offset: u64,
        _behavior_through_depth: [u32; 14],
        address: u64,
        size: u64,
        vnode: libc::vnode_info_path,
    }
    const _: () = assert!(std::mem::offset_of!(Region, vnode) == 96);
    if header == 0 {
        return false;
    }
    let mut region: Region = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<Region>() as libc::c_int;
    let count = unsafe {
        libc::proc_pidinfo(
            pid as libc::pid_t,
            8,
            header,
            (&mut region as *mut Region).cast(),
            size,
        )
    };
    let stat = &region.vnode.vip_vi.vi_stat;
    count == size
        && region.address == header
        && region.offset == 0
        && (region.protection & libc::VM_PROT_EXECUTE as u32) != 0
        && (stat.vst_mode & libc::S_IFMT) == libc::S_IFREG
        && Vnode(stat.vst_dev as libc::dev_t as u64, stat.vst_ino) == expected
}

fn process_executable_matches(pid: u32, expected: &Path) -> bool {
    let mut buffer = vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: buffer has the exact capacity passed to proc_pidpath.
    let length = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
        )
    };
    if length <= 0 {
        return false;
    }
    let length = length as usize;
    if length > buffer.len() {
        return false;
    }
    let bytes = &buffer[..length];
    let bytes = match bytes.iter().position(|byte| *byte == 0) {
        Some(end) => &bytes[..end],
        None => bytes,
    };
    let path = PathBuf::from(OsString::from_vec(bytes.to_vec()));
    path.as_os_str().as_bytes() == expected.as_os_str().as_bytes()
}

struct OwnedFds {
    fds: Vec<RawFd>,
}

impl OwnedFds {
    fn new() -> Self {
        Self { fds: Vec::new() }
    }

    fn duplicate_high(&mut self, fd: RawFd) -> Result<RawFd, ActivationError> {
        // SAFETY: F_DUPFD_CLOEXEC only duplicates the supplied live fd to a
        // fresh close-on-exec descriptor at or above 32.
        let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 32) };
        if duplicated < 0 {
            return Err(ActivationError::Io(io::Error::last_os_error()));
        }
        self.fds.push(duplicated);
        Ok(duplicated)
    }
}

impl Drop for OwnedFds {
    fn drop(&mut self) {
        for fd in self.fds.drain(..) {
            // SAFETY: each fd was created by duplicate_high and is owned here.
            unsafe { libc::close(fd) };
        }
    }
}

/// Spawn exactly one program with exactly the named descriptors. Every source
/// descriptor is first moved to a fresh high close-on-exec descriptor, so no
/// source can be clobbered by an earlier dup2 destination and same-fd passes
/// still work under POSIX_SPAWN_CLOEXEC_DEFAULT. Temp descriptors are closed in
/// the child after their dup2 and in the parent after spawn.
fn spawn_exact(
    program: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    descriptors: &[(RawFd, RawFd)],
) -> Result<u32, ActivationError> {
    let program =
        CString::new(program.as_os_str().as_bytes()).map_err(|_| ActivationError::UnsafePath)?;
    let mut argument_strings = Vec::new();
    for argument in arguments {
        argument_strings.push(
            CString::new(argument.as_os_str().as_bytes())
                .map_err(|_| ActivationError::UnsafePath)?,
        );
    }
    let mut argument_pointers: Vec<*mut libc::c_char> = argument_strings
        .iter()
        .map(|value| value.as_ptr() as *mut libc::c_char)
        .collect();
    argument_pointers.push(ptr::null_mut());
    let mut environment_strings = Vec::new();
    for (name, value) in environment {
        let mut joined = name.as_os_str().as_bytes().to_vec();
        joined.push(b'=');
        joined.extend_from_slice(value.as_os_str().as_bytes());
        environment_strings.push(CString::new(joined).map_err(|_| ActivationError::UnsafePath)?);
    }
    let mut environment_pointers: Vec<*mut libc::c_char> = environment_strings
        .iter()
        .map(|value| value.as_ptr() as *mut libc::c_char)
        .collect();
    environment_pointers.push(ptr::null_mut());

    let mut owned = OwnedFds::new();
    let mut pass: Vec<(RawFd, RawFd)> = Vec::new();
    for fd in 0..=2 {
        if valid_fd(fd) {
            pass.push((owned.duplicate_high(fd)?, fd));
        }
    }
    let mut targets = HashSet::new();
    for (source, target) in descriptors {
        if *target < 0 || !valid_fd(*source) || !targets.insert(*target) {
            return Err(ActivationError::UnsafePath);
        }
        pass.push((owned.duplicate_high(*source)?, *target));
    }

    let mut actions: libc::posix_spawn_file_actions_t = ptr::null_mut();
    let mut attributes: libc::posix_spawnattr_t = ptr::null_mut();
    // SAFETY: both allocation calls are paired with destroy calls below.
    let initialized = unsafe {
        libc::posix_spawn_file_actions_init(&mut actions) == 0
            && libc::posix_spawnattr_init(&mut attributes) == 0
    };
    if !initialized {
        return Err(ActivationError::Io(io::Error::last_os_error()));
    }
    let mut result = Ok(());
    for (source, target) in &pass {
        // SAFETY: descriptors are live in this process and targets are fixed.
        if unsafe { libc::posix_spawn_file_actions_adddup2(&mut actions, *source, *target) } != 0
            || unsafe { libc::posix_spawn_file_actions_addclose(&mut actions, *source) } != 0
        {
            result = Err(ActivationError::Io(io::Error::last_os_error()));
            break;
        }
    }
    if result.is_ok() {
        // SAFETY: attributes were initialized above.
        if unsafe {
            libc::posix_spawnattr_setflags(
                &mut attributes,
                libc::POSIX_SPAWN_CLOEXEC_DEFAULT as i16,
            )
        } != 0
        {
            result = Err(ActivationError::Io(io::Error::last_os_error()));
        }
    }
    let mut pid: libc::pid_t = 0;
    if result.is_ok() {
        // SAFETY: program and both pointer arrays are NUL-terminated and live
        // until the call returns.
        let code = unsafe {
            libc::posix_spawn(
                &mut pid,
                program.as_ptr(),
                &actions,
                &attributes,
                argument_pointers.as_ptr(),
                environment_pointers.as_ptr(),
            )
        };
        if code != 0 {
            result = Err(ActivationError::Io(io::Error::from_raw_os_error(code)));
        }
    }
    // SAFETY: paired with the successful initialisation above.
    unsafe {
        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::posix_spawnattr_destroy(&mut attributes);
    }
    result?;
    u32::try_from(pid).map_err(|_| ActivationError::UnsafePath)
}

fn socket_pair() -> Result<(File, File), ActivationError> {
    let mut descriptors = [0; 2];
    // SAFETY: descriptors is a two-element buffer owned by this frame.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM,
            0,
            descriptors.as_mut_ptr(),
        )
    } != 0
    {
        return Err(ActivationError::Io(io::Error::last_os_error()));
    }
    // SAFETY: both descriptors were just created and are now owned by Files.
    let parent = unsafe { File::from_raw_fd(descriptors[0]) };
    let child = unsafe { File::from_raw_fd(descriptors[1]) };
    set_cloexec(parent.as_raw_fd())?;
    set_cloexec(child.as_raw_fd())?;
    Ok((parent, child))
}

fn fd_is_socket(fd: RawFd) -> bool {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat only writes into the owned stat buffer for the live fd.
    let result = unsafe { libc::fstat(fd, &mut stat) };
    result == 0 && (stat.st_mode & libc::S_IFMT) == libc::S_IFSOCK
}

fn set_cloexec(fd: RawFd) -> Result<(), ActivationError> {
    // SAFETY: fcntl only reads or changes flags on the supplied live fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(ActivationError::Io(io::Error::last_os_error()));
    }
    // SAFETY: same live fd.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
        return Err(ActivationError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn write_all(file: &File, bytes: &[u8]) -> Result<(), ActivationError> {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        // SAFETY: the buffer and live fd are valid for the requested length.
        let written = unsafe {
            libc::send(
                file.as_raw_fd(),
                remaining.as_ptr().cast(),
                remaining.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ActivationError::Io(error));
        }
        if written == 0 {
            return Err(ActivationError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write",
            )));
        }
        remaining = &remaining[written as usize..];
    }
    Ok(())
}

fn read_line_timeout(
    file: &File,
    deadline: Instant,
    limit: usize,
) -> Result<Option<String>, ActivationError> {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        if !poll_readable(file.as_raw_fd(), deadline.saturating_duration_since(now))? {
            return Ok(None);
        }
        // SAFETY: one byte, live fd, checked readable.
        let read = unsafe { libc::read(file.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
        if read == 0 {
            return Ok(None);
        }
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ActivationError::Io(error));
        }
        if byte[0] == b'\n' {
            return String::from_utf8(line)
                .map(Some)
                .map_err(|_| ActivationError::UnsafePath);
        }
        line.push(byte[0]);
        if line.len() > limit {
            return Err(ActivationError::UnsafePath);
        }
    }
}

fn poll_readable(fd: RawFd, timeout: Duration) -> Result<bool, ActivationError> {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let milliseconds = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: one valid pollfd for the duration of the call.
    let result = unsafe { libc::poll(&mut descriptor, 1, milliseconds) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(ActivationError::Io(error));
    }
    Ok(result > 0 && descriptor.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0)
}

fn valid_fd(fd: RawFd) -> bool {
    // SAFETY: fcntl only reads flags on the supplied fd.
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

fn lock_exclusive(file: &File) -> Result<(), ActivationError> {
    match query_lock(file.as_raw_fd(), libc::F_OFD_SETLK) {
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::EAGAIN) | Some(libc::EACCES)
            ) =>
        {
            Err(ActivationError::Locked)
        }
        Err(error) => Err(error.into()),
    }
}

fn query_lock(fd: RawFd, command: libc::c_int) -> io::Result<libc::flock> {
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    // Zero length means the entire file, including future growth.
    if unsafe { libc::fcntl(fd, command, &mut lock) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(lock)
}

fn ensure_activation_dir(state_root: &Path) -> Result<PathBuf, ActivationError> {
    let activation = state_root.join(ACTIVATION_DIR);
    match fs::DirBuilder::new().mode(0o700).create(&activation) {
        Ok(()) => sync_directory(state_root)?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return Err(ActivationError::PermissionDenied);
        }
        Err(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem => {
            return Err(ActivationError::PermissionDenied);
        }
        Err(error) => return Err(ActivationError::Io(error)),
    }
    let activation = private_directory(&activation)?;
    if activation != state_root.join(ACTIVATION_DIR) {
        return Err(ActivationError::UnsafePath);
    }
    Ok(activation)
}

fn open_current_lock(path: &Path) -> Result<File, ActivationError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::EMLINK) => ActivationError::UnsafePath,
            _ => ActivationError::Io(error),
        })?;
    verify_lock_descriptor(file.as_raw_fd(), path)?;
    Ok(file)
}

/// Open the existing per-install lock without creating it. Startup recovery
/// must never mutate an absent or unverifiable activation state.
fn open_existing_lock(path: &Path) -> Result<File, ActivationError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::EMLINK) => ActivationError::UnsafePath,
            _ => ActivationError::Io(error),
        })?;
    verify_lock_descriptor(file.as_raw_fd(), path)?;
    Ok(file)
}

fn verify_lock_descriptor(fd: RawFd, path: &Path) -> Result<Vnode, ActivationError> {
    if !valid_fd(fd) {
        return Err(ActivationError::UnsafePath);
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat only fills the supplied stat buffer for the live fd.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(ActivationError::UnsafePath);
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG
        || stat.st_uid != effective_uid()
        || stat.st_nlink != 1
        || (stat.st_mode & 0o077) != 0
    {
        return Err(ActivationError::UnsafePath);
    }
    let path_meta = fs::symlink_metadata(path).map_err(|_| ActivationError::UnsafePath)?;
    if !path_meta.file_type().is_file()
        || path_meta.uid() != effective_uid()
        || path_meta.mode() & 0o077 != 0
        || path_meta.dev() != stat.st_dev as u64
        || path_meta.ino() != stat.st_ino as u64
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(Vnode(stat.st_dev as u64, stat.st_ino))
}

/// The OFD owner sees no conflicting lock; an independent open must see the
/// whole-file exclusive lock. Neither query can acquire or release the lock.
fn verify_inherited_lock(fd: RawFd, lock_path: &Path) -> Result<(), ActivationError> {
    let vnode = verify_lock_descriptor(fd, lock_path)?;
    // SAFETY: fcntl only reads access mode flags on the live fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || (flags & libc::O_ACCMODE) != libc::O_RDWR {
        return Err(ActivationError::UnsafePath);
    }
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|_| ActivationError::UnsafePath)?;
    if verify_lock_descriptor(probe.as_raw_fd(), lock_path)? != vnode {
        return Err(ActivationError::UnsafePath);
    }
    let held = || -> Result<bool, ActivationError> {
        let conflict = query_lock(probe.as_raw_fd(), libc::F_OFD_GETLK)?;
        Ok(conflict.l_type == libc::F_WRLCK
            && conflict.l_start == 0
            && conflict.l_len == 0
            && conflict.l_pid == -1)
    };
    if held()?
        && query_lock(fd, libc::F_OFD_GETLK)?.l_type == libc::F_UNLCK
        && held()?
        && verify_lock_descriptor(fd, lock_path)? == vnode
    {
        Ok(())
    } else {
        Err(ActivationError::UnsafePath)
    }
}

fn create_transaction(activation: &Path) -> Result<(String, PathBuf), ActivationError> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let txn = format!("{}-{nonce}", std::process::id());
    let root = activation.join(&txn);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => ActivationError::Locked,
            io::ErrorKind::PermissionDenied => ActivationError::PermissionDenied,
            _ => ActivationError::Io(error),
        })?;
    private_directory(&root)?;
    Ok((txn, root))
}

fn create_candidate_root(parent: &Path, txn: &str) -> Result<PathBuf, ActivationError> {
    let candidate = parent.join(format!(".alloto-inplace-{txn}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&candidate)
        .map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => ActivationError::UnsafePath,
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
                ActivationError::PermissionDenied
            }
            _ => ActivationError::Io(error),
        })?;
    let metadata = fs::symlink_metadata(&candidate).map_err(ActivationError::Io)?;
    if metadata.uid() != effective_uid() || metadata.mode() & 0o077 != 0 {
        return Err(ActivationError::UnsafePath);
    }
    if !same_volume(parent, &candidate) {
        return Err(ActivationError::UnsafePath);
    }
    Ok(candidate)
}

fn read_verified_payload(staged: &StagedInstall) -> Result<Vec<u8>, ActivationError> {
    if staged.size == 0 || staged.size > MAX_ARCHIVE_BYTES {
        return Err(ActivationError::Unsupported("payload size"));
    }
    let bytes = read_bounded(&staged.payload_path, MAX_ARCHIVE_BYTES)?;
    if bytes.len() as u64 != staged.size || Sha256Digest::of(&bytes) != staged.sha256 {
        return Err(ActivationError::StagedMismatch);
    }
    Ok(bytes)
}

/// Open one regular file read-only without following a final symlink,
/// nonblocking, close-on-exec, and verify the open descriptor still names the
/// exact path entry. The caller reads through the returned descriptor.
fn open_bounded_regular(path: &Path, limit: u64) -> Result<File, ActivationError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::EMLINK) => ActivationError::UnsafePath,
            _ => ActivationError::Io(error),
        })?;
    let metadata = file.metadata().map_err(ActivationError::Io)?;
    if !metadata.file_type().is_file() || metadata.len() > limit {
        return Err(ActivationError::UnsafePath);
    }
    let path_metadata = fs::symlink_metadata(path).map_err(ActivationError::Io)?;
    if !path_metadata.file_type().is_file()
        || path_metadata.dev() != metadata.dev()
        || path_metadata.ino() != metadata.ino()
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(file)
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, ActivationError> {
    let mut file = open_bounded_regular(path, limit)?;
    read_file_bounded(&mut file, limit)
}

fn read_file_bounded(file: &mut File, limit: u64) -> Result<Vec<u8>, ActivationError> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        let read = file.read(&mut chunk).map_err(ActivationError::Io)?;
        if read == 0 {
            break;
        }
        if bytes.len() as u64 + read as u64 > limit {
            return Err(ActivationError::UnsafePath);
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    Ok(bytes)
}

fn copy_helper(
    installed_app: &Path,
    txn_root: &Path,
    expected_arch: Architecture,
) -> Result<(PathBuf, Sha256Digest, ExecutableStamp, File), ActivationError> {
    let source = installed_app.join(HELPER_IN_BUNDLE);
    let source_metadata = fs::symlink_metadata(&source)
        .map_err(|_| ActivationError::Helper(NativeVerificationError::Unavailable))?;
    if !source_metadata.file_type().is_file() || source_metadata.len() == 0 {
        return Err(ActivationError::Helper(
            NativeVerificationError::Unavailable,
        ));
    }
    let canonical = fs::canonicalize(&source).map_err(|_| ActivationError::UnsafePath)?;
    if canonical != source || !canonical.starts_with(installed_app) {
        return Err(ActivationError::UnsafePath);
    }
    let bytes = read_bounded(&source, MAX_HELPER_BYTES)?;
    let digest = Sha256Digest::of(&bytes);
    let destination = txn_root.join(HELPER_FILE);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&destination)
        .map_err(ActivationError::Io)?;
    file.write_all(&bytes).map_err(ActivationError::Io)?;
    sync_full(&file)?;
    drop(file);
    let destination_metadata = fs::symlink_metadata(&destination).map_err(ActivationError::Io)?;
    if !destination_metadata.file_type().is_file()
        || destination_metadata.uid() != effective_uid()
        || destination_metadata.mode() & 0o077 != 0
        || destination_metadata.mode() & 0o100 == 0
        || destination_metadata.len() != bytes.len() as u64
    {
        return Err(ActivationError::UnsafePath);
    }
    let mut copied_file = open_bounded_regular(&destination, MAX_HELPER_BYTES)?;
    let stamp = ExecutableStamp::of(&copied_file)?;
    let copied = read_file_bounded(&mut copied_file, MAX_HELPER_BYTES)?;
    if Sha256Digest::of(&copied) != digest {
        return Err(ActivationError::UnsafePath);
    }
    verify_native_architecture(&destination, expected_arch)?;
    #[cfg(feature = "inplace-update-test")]
    fixture_adhoc_verify(&destination, None).map_err(ActivationError::Helper)?;
    #[cfg(not(feature = "inplace-update-test"))]
    verify_production_helper(&destination, installed_app)?;
    if ExecutableStamp::of(&open_bounded_regular(&destination, MAX_HELPER_BYTES)?)? != stamp {
        return Err(ActivationError::UnsafePath);
    }
    Ok((destination, digest, stamp, copied_file))
}

fn verify_helper_running(
    txn_root: &Path,
    installed_app: &Path,
    expected_arch: Architecture,
    expected_sha256: &str,
) -> Result<ExecutableStamp, ActivationError> {
    #[cfg(feature = "inplace-update-test")]
    let _ = installed_app;
    let path = txn_root.join(HELPER_FILE);
    let metadata = fs::symlink_metadata(&path).map_err(|_| ActivationError::UnsafePath)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o100 == 0
        || metadata.nlink() != 1
        || metadata.len() == 0
        || metadata.len() > MAX_HELPER_BYTES
    {
        return Err(ActivationError::UnsafePath);
    }
    let current = fs::canonicalize(std::env::current_exe().map_err(ActivationError::Io)?)
        .map_err(|_| ActivationError::UnsafePath)?;
    if current != path {
        return Err(ActivationError::UnsafePath);
    }
    let mut image_file = open_bounded_regular(&path, MAX_HELPER_BYTES)?;
    let stamp = ExecutableStamp::of(&image_file)?;
    if !process_image_matches(std::process::id(), main_image_address(), stamp.0) {
        return Err(ActivationError::UnsafePath);
    }
    let bytes = read_file_bounded(&mut image_file, MAX_HELPER_BYTES)?;
    if Sha256Digest::of(&bytes).to_hex() != expected_sha256 {
        return Err(ActivationError::UnsafePath);
    }
    verify_native_architecture(&path, expected_arch)?;
    #[cfg(feature = "inplace-update-test")]
    fixture_adhoc_verify(&path, None).map_err(ActivationError::Helper)?;
    #[cfg(not(feature = "inplace-update-test"))]
    verify_production_helper(&path, installed_app)?;
    if ExecutableStamp::of(&open_bounded_regular(&path, MAX_HELPER_BYTES)?)? != stamp
        || !process_image_matches(std::process::id(), main_image_address(), stamp.0)
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(stamp)
}

fn verify_forward_bundles(
    installed_app: &Path,
    candidate_root: &Path,
    candidate_app: &Path,
    offered: &OfferedRelease,
    verifier: &dyn PlatformVerifier,
) -> Result<(), ActivationError> {
    let installed = canonical_app(installed_app)?;
    let candidate = canonical_app(candidate_app)?;
    let root = private_directory(candidate_root)?;
    if installed != installed_app
        || candidate != candidate_app
        || root != candidate_root
        || candidate.parent() != Some(root.as_path())
        || installed.parent() != root.parent()
        || installed == candidate
        || !same_volume_strict(&installed, &root)
        || !same_volume_strict(&installed, &candidate)
    {
        return Err(ActivationError::UnsafePath);
    }
    let verified = verify_prepared_candidate(&installed, &root, &candidate, offered, verifier)?;
    if verified.app() != candidate_app
        || verified.executable() != candidate_app.join(APP_EXECUTABLE)
        || verified.info_plist() != candidate_app.join("Contents/Info.plist")
        || verified.version() != offered.version
        || verified.architecture() != offered.architecture
    {
        return Err(ActivationError::StagedMismatch);
    }
    let old_metadata = verifier
        .read_metadata(&installed.join("Contents").join("Info.plist"))
        .map_err(|error| ActivationError::Preflight(PreflightError::Signature(error)))?;
    if old_metadata.short_version != env!("CARGO_PKG_VERSION") {
        return Err(ActivationError::Preflight(PreflightError::WrongVersion));
    }
    Ok(())
}

fn verify_reversal_bundles(
    old_slot: &Path,
    new_installed: &Path,
    installed_parent: &Path,
    offered: &OfferedRelease,
    verifier: &dyn PlatformVerifier,
) -> Result<(), ActivationError> {
    let old_bundle = canonical_app(old_slot)?;
    let new_bundle = canonical_app(new_installed)?;
    let parent = canonical_parent_directory(installed_parent)?;
    if old_bundle != old_slot
        || new_bundle != new_installed
        || new_bundle != parent.join(APP_BUNDLE_NAME)
        || old_bundle == new_bundle
        || !same_volume_strict(&old_bundle, &new_bundle)
        || !same_volume_strict(&old_bundle, &parent)
    {
        return Err(ActivationError::UnsafePath);
    }
    let verified = verify_prepared_candidate(&old_bundle, &parent, &new_bundle, offered, verifier)?;
    if verified.version() != offered.version || verified.architecture() != offered.architecture {
        return Err(ActivationError::StagedMismatch);
    }
    let old_metadata = verifier
        .read_metadata(&old_bundle.join("Contents").join("Info.plist"))
        .map_err(|error| ActivationError::Preflight(PreflightError::Signature(error)))?;
    if old_metadata.short_version != env!("CARGO_PKG_VERSION") {
        return Err(ActivationError::Preflight(PreflightError::WrongVersion));
    }
    Ok(())
}

fn canonical_parent_directory(path: &Path) -> Result<PathBuf, ActivationError> {
    let canonical = fs::canonicalize(path).map_err(|_| ActivationError::UnsafePath)?;
    if canonical != path {
        return Err(ActivationError::UnsafePath);
    }
    let metadata = fs::symlink_metadata(&canonical).map_err(ActivationError::Io)?;
    if !metadata.file_type().is_dir() {
        return Err(ActivationError::UnsafePath);
    }
    Ok(canonical)
}

#[cfg(not(feature = "inplace-update-test"))]
fn verify_production_helper(helper: &Path, current_app: &Path) -> Result<(), ActivationError> {
    let current = codesign_identity(current_app)?;
    if current.0 != APP_IDENTIFIER || current.1.is_none() {
        return Err(ActivationError::Helper(
            NativeVerificationError::IdentityUnreadable,
        ));
    }
    let helper_identity = codesign_identity(helper)?;
    if helper_identity.0 != HELPER_IDENTIFIER || helper_identity.1 != current.1 {
        return Err(ActivationError::Helper(
            NativeVerificationError::TeamMismatch,
        ));
    }
    let team = current
        .1
        .filter(|team| VerifiedTeam::from_verified_text(team).is_some())
        .ok_or(ActivationError::Helper(
            NativeVerificationError::IdentityUnreadable,
        ))?;
    let requirement = format!(
        "identifier \"{HELPER_IDENTIFIER}\" and {DEV_ID_REQUIREMENT} and certificate leaf[subject.OU] = \"{team}\""
    );
    let output = super::mac_candidate_preflight::fixed_command(Path::new("/usr/bin/codesign"))
        .args(["--verify", "--strict"])
        .arg(format!("-R={requirement}"))
        .arg(helper)
        .output()
        .map_err(|_| ActivationError::Helper(NativeVerificationError::Unavailable))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(ActivationError::Helper(NativeVerificationError::Rejected))
    }
}

/// `(identifier, team)` from one short `codesign -d` display. A Developer ID
/// signature need not print a `Signature=` line; the strict requirement check
/// is performed separately.
#[cfg(not(feature = "inplace-update-test"))]
fn codesign_identity(path: &Path) -> Result<(String, Option<String>), ActivationError> {
    let output = super::mac_candidate_preflight::fixed_command(Path::new("/usr/bin/codesign"))
        .args(["-d", "--verbose=4"])
        .arg(path)
        .output()
        .map_err(|_| ActivationError::Helper(NativeVerificationError::Unavailable))?;
    if !output.status.success() {
        return Err(ActivationError::Helper(
            NativeVerificationError::IdentityUnreadable,
        ));
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    let mut identifier = None;
    let mut team = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Identifier=") {
            if identifier.replace(value.to_owned()).is_some() {
                return Err(ActivationError::Helper(
                    NativeVerificationError::IdentityUnreadable,
                ));
            }
        } else if let Some(value) = line.strip_prefix("TeamIdentifier=")
            && team.replace(value.to_owned()).is_some()
        {
            return Err(ActivationError::Helper(
                NativeVerificationError::IdentityUnreadable,
            ));
        }
    }
    let identifier = identifier.ok_or(ActivationError::Helper(
        NativeVerificationError::IdentityUnreadable,
    ))?;
    let team = team.filter(|value| !value.is_empty() && value != "not set");
    Ok((identifier, team))
}

/// Counts every decoded byte from the gzip stream, including tar headers,
/// extension data, file data, padding and trailing zero blocks.
struct BoundedReader<R> {
    inner: R,
    consumed: u64,
    limit: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            consumed: 0,
            limit,
        }
    }

    fn read_block(&mut self, buf: &mut [u8]) -> Result<bool, ActivationError> {
        let mut filled = 0;
        while filled < buf.len() {
            let read = self
                .inner
                .read(&mut buf[filled..])
                .map_err(|_| ActivationError::Archive("gzip"))?;
            if read == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(ActivationError::Archive("truncated"));
            }
            filled += read;
            self.consumed = self.consumed.saturating_add(read as u64);
            if self.consumed > self.limit {
                return Err(ActivationError::Archive("decoded"));
            }
        }
        Ok(true)
    }

    fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<(), ActivationError> {
        let mut filled = 0;
        while filled < buf.len() {
            let read = self
                .inner
                .read(&mut buf[filled..])
                .map_err(|_| ActivationError::Archive("gzip"))?;
            if read == 0 {
                return Err(ActivationError::Archive("truncated"));
            }
            filled += read;
            self.consumed = self.consumed.saturating_add(read as u64);
            if self.consumed > self.limit {
                return Err(ActivationError::Archive("decoded"));
            }
        }
        Ok(())
    }

    fn skip_padding(&mut self, size: u64) -> Result<(), ActivationError> {
        let padding = (512 - (size % 512)) % 512;
        let mut buffer = [0_u8; 512];
        if padding > 0 {
            self.read_exact_bytes(&mut buffer[..padding as usize])?;
        }
        Ok(())
    }

    fn drain_zero_tail(&mut self) -> Result<(), ActivationError> {
        let mut buffer = [0_u8; 4096];
        loop {
            let mut filled = 0;
            let mut eof = false;
            while filled < buffer.len() {
                let read = self
                    .inner
                    .read(&mut buffer[filled..])
                    .map_err(|_| ActivationError::Archive("gzip"))?;
                if read == 0 {
                    eof = true;
                    break;
                }
                filled += read;
                self.consumed = self.consumed.saturating_add(read as u64);
                if self.consumed > self.limit {
                    return Err(ActivationError::Archive("decoded"));
                }
            }
            if buffer[..filled].iter().any(|byte| *byte != 0) {
                return Err(ActivationError::Archive("trailing"));
            }
            if eof {
                return Ok(());
            }
        }
    }
}

fn validate_pax_records(data: &[u8]) -> Result<(), ActivationError> {
    let mut offset = 0_usize;
    while offset < data.len() {
        let rest = &data[offset..];
        let space = rest
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or(ActivationError::Archive("extension"))?;
        if space == 0 || space > 8 {
            return Err(ActivationError::Archive("extension"));
        }
        let length_text = std::str::from_utf8(&rest[..space])
            .map_err(|_| ActivationError::Archive("extension"))?;
        let length = length_text
            .parse::<usize>()
            .ok()
            .filter(|length| *length > space + 2 && *length <= rest.len())
            .ok_or(ActivationError::Archive("extension"))?;
        let record = &rest[..length];
        if record.last() != Some(&b'\n') {
            return Err(ActivationError::Archive("extension"));
        }
        let body = &record[space + 1..length - 1];
        let equals = body
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or(ActivationError::Archive("extension"))?;
        let key = &body[..equals];
        let allowed = matches!(
            key,
            b"mtime"
                | b"atime"
                | b"ctime"
                | b"uid"
                | b"gid"
                | b"uname"
                | b"gname"
                | b"LIBARCHIVE.creationtime"
                | b"SCHILY.dev"
                | b"SCHILY.ino"
                | b"SCHILY.nlink"
                | b"SCHILY.filetype"
                | b"SCHILY.fflags"
        ) || key.starts_with(b"LIBARCHIVE.xattr.")
            || key.starts_with(b"SCHILY.xattr.")
            || key.starts_with(b"SCHILY.acl.");
        if !allowed {
            return Err(ActivationError::Archive("extension"));
        }
        offset += length;
    }
    Ok(())
}

fn normalize_member_path(
    raw: &[u8],
    is_dir: bool,
) -> Result<(String, Vec<String>), ActivationError> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return Err(ActivationError::Archive("path"));
    }
    if raw
        .iter()
        .any(|byte| *byte < 0x20 || *byte >= 0x7f || *byte == b'\\')
    {
        return Err(ActivationError::Archive("path"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| ActivationError::Archive("path"))?;
    let trimmed = if is_dir {
        text.strip_suffix('/').unwrap_or(text)
    } else {
        if text.ends_with('/') {
            return Err(ActivationError::Archive("path"));
        }
        text
    };
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.len() > MAX_PATH_BYTES {
        return Err(ActivationError::Archive("path"));
    }
    let components: Vec<String> = trimmed.split('/').map(str::to_owned).collect();
    if components.len() > MAX_DEPTH
        || components.is_empty()
        || components.first().map(String::as_str) != Some(APP_BUNDLE_NAME)
        || components
            .iter()
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(ActivationError::Archive("shape"));
    }
    Ok((components.join("/"), components))
}

fn c_string_component(component: &str) -> Result<CString, ActivationError> {
    CString::new(component.as_bytes()).map_err(|_| ActivationError::Archive("path"))
}

fn open_or_create_directory(
    parent: RawFd,
    component: &str,
    create: bool,
) -> Result<File, ActivationError> {
    let name = c_string_component(component)?;
    // SAFETY: parent is an owned directory fd and name is a valid C string.
    let mut fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 && create {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            // SAFETY: mkdirat only creates one new directory entry below the
            // owned parent directory fd.
            let created = unsafe { libc::mkdirat(parent, name.as_ptr(), 0o700) };
            if created != 0 {
                let create_error = io::Error::last_os_error();
                if create_error.raw_os_error() != Some(libc::EEXIST) {
                    return Err(ActivationError::Archive("extract"));
                }
            }
            // SAFETY: same owned parent and C string.
            fd = unsafe {
                libc::openat(
                    parent,
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
        }
    }
    if fd < 0 {
        return Err(ActivationError::Archive("extract"));
    }
    // SAFETY: each successful openat returns a fresh descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn extract_app(payload: &[u8], destination: &Path) -> Result<PathBuf, ActivationError> {
    if payload.is_empty() || payload.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(ActivationError::Archive("size"));
    }
    let decoder = MultiGzDecoder::new(Cursor::new(payload));
    let mut stream = BoundedReader::new(decoder, MAX_DECODED_STREAM_BYTES);

    let destination_name = CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| ActivationError::UnsafePath)?;
    // SAFETY: destination is the owner-only same-volume candidate root; open
    // it as a no-follow directory descriptor for all extraction operations.
    let root_fd = unsafe {
        libc::open(
            destination_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(ActivationError::Archive("destination"));
    }
    // SAFETY: root_fd is a fresh descriptor owned by this frame.
    let root = unsafe { File::from_raw_fd(root_fd) };

    let mut headers = 0_usize;
    let mut members = 0_usize;
    let mut files = 0_usize;
    let mut expanded = 0_u64;
    let mut seen_exact = HashSet::new();
    let mut seen_folded = HashSet::new();
    let mut directories = HashSet::new();
    let mut regular_files = HashSet::new();
    let mut pending_pax = false;

    loop {
        let mut block = [0_u8; 512];
        if !stream.read_block(&mut block)? {
            return Err(ActivationError::Archive("terminator"));
        }
        if block.iter().all(|byte| *byte == 0) {
            let mut second = [0_u8; 512];
            if !stream.read_block(&mut second)? || second.iter().any(|byte| *byte != 0) {
                return Err(ActivationError::Archive("terminator"));
            }
            stream.drain_zero_tail()?;
            break;
        }
        headers += 1;
        if headers > MAX_HEADERS {
            return Err(ActivationError::Archive("headers"));
        }
        let header = tar::Header::from_byte_slice(&block);
        let checksum = header
            .cksum()
            .map_err(|_| ActivationError::Archive("checksum"))?;
        let sum = block[..148]
            .iter()
            .chain(&block[156..])
            .fold(0_u32, |total, byte| total + u32::from(*byte))
            + 8 * 32;
        if sum != checksum {
            return Err(ActivationError::Archive("checksum"));
        }
        let magic = &block[257..263];
        if header.as_gnu().is_some()
            || !(header.as_ustar().is_some() || magic.iter().all(|byte| *byte == 0))
        {
            return Err(ActivationError::Archive("format"));
        }
        let typeflag = block[156];
        let size = header
            .entry_size()
            .map_err(|_| ActivationError::Archive("size"))?;
        if size > MAX_FILE_BYTES {
            return Err(ActivationError::Archive("file-size"));
        }
        if typeflag == b'x' {
            if pending_pax {
                return Err(ActivationError::Archive("extension"));
            }
            if size > MAX_EXTENSION_BYTES {
                return Err(ActivationError::Archive("extension"));
            }
            expanded = expanded.saturating_add(size);
            if expanded > MAX_EXPANDED_BYTES {
                return Err(ActivationError::Archive("expanded"));
            }
            let mut extension = vec![0_u8; size as usize];
            stream.read_exact_bytes(&mut extension)?;
            stream.skip_padding(size)?;
            validate_pax_records(&extension)?;
            pending_pax = true;
            continue;
        }
        let is_dir = match typeflag {
            b'0' | b'\0' => false,
            b'5' => true,
            _ => return Err(ActivationError::Archive("type")),
        };
        if size > MAX_FILE_BYTES || (is_dir && size != 0) {
            return Err(ActivationError::Archive("size"));
        }
        members += 1;
        if members > MAX_MEMBERS {
            return Err(ActivationError::Archive("members"));
        }
        let raw_path = header.path_bytes();
        let (normalized, components) = normalize_member_path(raw_path.as_ref(), is_dir)?;
        let folded = normalized.to_ascii_lowercase();
        if !seen_exact.insert(normalized.clone()) || !seen_folded.insert(folded.clone()) {
            return Err(ActivationError::Archive("duplicate"));
        }
        for depth in 1..components.len() {
            let ancestor = components[..depth].join("/").to_ascii_lowercase();
            if regular_files.contains(&ancestor) {
                return Err(ActivationError::Archive("shape"));
            }
        }
        if is_dir {
            if regular_files.contains(&folded) {
                return Err(ActivationError::Archive("shape"));
            }
            directories.insert(folded.clone());
        } else {
            if directories.contains(&folded) {
                return Err(ActivationError::Archive("shape"));
            }
            regular_files.insert(folded.clone());
        }
        expanded = expanded.saturating_add(size);
        if expanded > MAX_EXPANDED_BYTES {
            return Err(ActivationError::Archive("expanded"));
        }

        if is_dir {
            let mut current = root.as_raw_fd();
            let mut opened = Vec::new();
            for component in &components {
                let next = open_or_create_directory(current, component, true)?;
                current = next.as_raw_fd();
                opened.push(next);
            }
            for fd in &opened {
                // SAFETY: fchmod only changes mode on this owned directory fd.
                if unsafe { libc::fchmod(fd.as_raw_fd(), 0o755) } != 0 {
                    return Err(ActivationError::Archive("extract"));
                }
            }
        } else {
            files += 1;
            let parents = &components[..components.len() - 1];
            let name = c_string_component(&components[components.len() - 1])?;
            let mut parent_fd = root.as_raw_fd();
            let mut opened = Vec::new();
            for component in parents {
                let next = open_or_create_directory(parent_fd, component, true)?;
                parent_fd = next.as_raw_fd();
                opened.push(next);
            }
            // SAFETY: parent_fd is an owned directory fd and name is valid.
            let fd = unsafe {
                libc::openat(
                    parent_fd,
                    name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(ActivationError::Archive("extract"));
            }
            // SAFETY: the new regular file descriptor is uniquely owned.
            let mut file = unsafe { File::from_raw_fd(fd) };
            drop(opened);
            let mode_bits = header
                .mode()
                .map_err(|_| ActivationError::Archive("mode"))?;
            let final_mode = if mode_bits & 0o100 != 0 { 0o755 } else { 0o644 };
            let mut remaining = size;
            let mut buffer = [0_u8; 16 * 1024];
            while remaining > 0 {
                let chunk = (remaining as usize).min(buffer.len());
                stream.read_exact_bytes(&mut buffer[..chunk])?;
                file.write_all(&buffer[..chunk])
                    .map_err(|_| ActivationError::Archive("extract"))?;
                remaining -= chunk as u64;
            }
            // SAFETY: fchmod only changes mode on the owned new file.
            if unsafe { libc::fchmod(file.as_raw_fd(), final_mode) } != 0 {
                return Err(ActivationError::Archive("extract"));
            }
            stream.skip_padding(size)?;
        }
        pending_pax = false;
    }
    if pending_pax || files == 0 {
        return Err(ActivationError::Archive("empty"));
    }
    let app = destination.join(APP_BUNDLE_NAME);
    let metadata = fs::symlink_metadata(&app).map_err(|_| ActivationError::Archive("app"))?;
    if !metadata.file_type().is_dir() {
        return Err(ActivationError::Archive("app"));
    }
    sanitize_tree(destination, &app)?;
    let executable = app.join(APP_EXECUTABLE);
    let executable_metadata =
        fs::symlink_metadata(&executable).map_err(|_| ActivationError::Archive("executable"))?;
    if !executable_metadata.file_type().is_file() || executable_metadata.len() == 0 {
        return Err(ActivationError::Archive("executable"));
    }
    let plist = app.join("Contents/Info.plist");
    let plist_metadata =
        fs::symlink_metadata(&plist).map_err(|_| ActivationError::Archive("plist"))?;
    if !plist_metadata.file_type().is_file()
        || plist_metadata.len() == 0
        || plist_metadata.len() > MAX_PLIST_BYTES
    {
        return Err(ActivationError::Archive("plist"));
    }
    sync_directory(destination)?;
    Ok(app)
}

fn sanitize_tree(root: &Path, app: &Path) -> Result<(), ActivationError> {
    let mut count = 0_usize;
    let mut total = 0_u64;
    walk(app, root, &mut count, &mut total)
}

fn walk(
    path: &Path,
    root: &Path,
    count: &mut usize,
    total: &mut u64,
) -> Result<(), ActivationError> {
    *count += 1;
    if *count > MAX_MEMBERS {
        return Err(ActivationError::Archive("members"));
    }
    if !path.starts_with(root) {
        return Err(ActivationError::Archive("escape"));
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| ActivationError::Archive("tree"))?;
    if metadata.uid() != effective_uid() {
        return Err(ActivationError::Archive("owner"));
    }
    if metadata.file_type().is_symlink() {
        return Err(ActivationError::Archive("link"));
    }
    if metadata.file_type().is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(ActivationError::Io)?;
        let mut children: Vec<_> = fs::read_dir(path)
            .map_err(|_| ActivationError::Archive("tree"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ActivationError::Archive("tree"))?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            walk(&child.path(), root, count, total)?;
        }
        // Directories are flushed bottom-up after their final mode and all
        // children are durable.
        sync_tree_directory(path)?;
        return Ok(());
    }
    if !metadata.file_type().is_file() {
        return Err(ActivationError::Archive("type"));
    }
    let size = metadata.len();
    *total = total.saturating_add(size);
    if size > MAX_FILE_BYTES || *total > MAX_EXPANDED_BYTES {
        return Err(ActivationError::Archive("expanded"));
    }
    let executable = metadata.mode() & 0o100 != 0;
    let mode = if executable { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(ActivationError::Io)?;
    // Checked flush after the final file mode is applied.
    sync_tree_file(path)?;
    Ok(())
}

fn read_record(txn_root: &Path) -> Result<TrialRecord, ActivationError> {
    let bytes = read_bounded(&txn_root.join(STATE_FILE), 16 * 1024)?;
    serde_json::from_slice(&bytes).map_err(|_| ActivationError::UnsafePath)
}

fn persist_record(txn_root: &Path, record: &TrialRecord) -> Result<(), ActivationError> {
    persist_named_record(txn_root, STATE_FILE, record)
}

const TERMINAL_CERTIFICATE: &str = "terminal-certified.json";

fn persist_named_record(
    txn_root: &Path,
    name: &str,
    record: &TrialRecord,
) -> Result<(), ActivationError> {
    let bytes = serde_json::to_vec(record).map_err(|_| ActivationError::UnsafePath)?;
    if bytes.len() > 16 * 1024 {
        return Err(ActivationError::UnsafePath);
    }
    let temporary = txn_root.join(format!(".{name}-{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(ActivationError::Io)?;
    file.write_all(&bytes).map_err(ActivationError::Io)?;
    sync_full(&file)?;
    drop(file);
    fs::rename(&temporary, txn_root.join(name)).map_err(ActivationError::Io)?;
    sync_directory(txn_root)
}

fn mark_phase(
    record: &mut TrialRecord,
    phase: &'static str,
    txn_root: &Path,
) -> Result<(), ActivationError> {
    record.phase = phase.to_owned();
    persist_record(txn_root, record)
}

fn private_directory(path: &Path) -> Result<PathBuf, ActivationError> {
    let canonical = fs::canonicalize(path).map_err(|_| ActivationError::UnsafePath)?;
    if canonical != path {
        return Err(ActivationError::UnsafePath);
    }
    let metadata = fs::symlink_metadata(&canonical).map_err(ActivationError::Io)?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(ActivationError::UnsafePath);
    }
    Ok(canonical)
}

fn canonical_app(path: &Path) -> Result<PathBuf, ActivationError> {
    let canonical = fs::canonicalize(path).map_err(|_| ActivationError::UnsafePath)?;
    if canonical != path || canonical.file_name().and_then(OsStr::to_str) != Some(APP_BUNDLE_NAME) {
        return Err(ActivationError::UnsafePath);
    }
    let metadata = fs::symlink_metadata(&canonical).map_err(ActivationError::Io)?;
    if !metadata.file_type().is_dir() {
        return Err(ActivationError::UnsafePath);
    }
    Ok(canonical)
}

fn same_volume(first: &Path, second: &Path) -> bool {
    fs::metadata(first)
        .ok()
        .zip(fs::metadata(second).ok())
        .is_some_and(|(first, second)| first.dev() == second.dev())
}

fn same_volume_strict(first: &Path, second: &Path) -> bool {
    fs::symlink_metadata(first)
        .ok()
        .zip(fs::symlink_metadata(second).ok())
        .is_some_and(|(first, second)| {
            first.file_type().is_dir()
                && !first.file_type().is_symlink()
                && second.file_type().is_dir()
                && !second.file_type().is_symlink()
                && first.dev() == second.dev()
        })
}

fn absolute_text(path: &Path) -> Result<String, ActivationError> {
    path.to_str()
        .filter(|value| value.starts_with('/'))
        .map(str::to_owned)
        .ok_or(ActivationError::UnsafePath)
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

/// Checked flush for a regular file on Darwin.
///
/// `fsync(2)` only flushes host buffers to the drive; `fcntl(F_FULLFSYNC)`
/// additionally asks the drive to flush its buffered data to permanent
/// storage. Filesystems that do not implement `F_FULLFSYNC` report `ENOTSUP`
/// and fall back to `fsync`; every other failure is a real sync failure and
/// is returned, never ignored.
fn sync_file(file: &File) -> Result<(), ActivationError> {
    loop {
        // SAFETY: fcntl only acts on the live file description.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.raw_os_error() == Some(libc::ENOTSUP) {
            return file.sync_all().map_err(ActivationError::Io);
        }
        return Err(ActivationError::Io(error));
    }
}

/// Checked flush for a directory on Darwin. Directory entries are made durable
/// with `fsync(2)` on the pinned directory descriptor; `F_FULLFSYNC` is a file
/// data flush, not the directory-entry primitive, and is not used here.
fn sync_directory_handle(directory: &File) -> Result<(), ActivationError> {
    loop {
        // SAFETY: fsync only acts on the live directory descriptor.
        if unsafe { libc::fsync(directory.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ActivationError::Io(error));
    }
}

fn sync_directory(path: &Path) -> Result<(), ActivationError> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(ActivationError::Io)?;
    sync_directory_handle(&directory)
}

fn sync_tree_file(path: &Path) -> Result<(), ActivationError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(ActivationError::Io)?;
    if !file
        .metadata()
        .map_err(ActivationError::Io)?
        .file_type()
        .is_file()
    {
        return Err(ActivationError::Archive("tree"));
    }
    sync_file(&file)
}

fn sync_tree_directory(path: &Path) -> Result<(), ActivationError> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(ActivationError::Io)?;
    sync_directory_handle(&directory)
}

fn sync_full(file: &File) -> Result<(), ActivationError> {
    sync_file(file)
}

fn remove_private_tree(path: &Path) {
    if path
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.starts_with(".alloto-inplace-"))
    {
        let _ = fs::remove_dir_all(path);
    }
}

fn mark(text: &str) {
    eprintln!("{text}");
}

fn scan_terminal_records(
    activation: &Path,
) -> Result<Option<Vec<(String, PathBuf, TrialRecord)>>, ()> {
    let Ok(entries) = fs::read_dir(activation) else {
        return Ok(None);
    };
    let mut terminals = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        if !path.join(STATE_FILE).exists() {
            continue;
        }
        let Ok(record) = read_record(&path) else {
            return Err(());
        };
        match record.phase.as_str() {
            "armed" | "swapping" | "swapped" | "spawned" | "child-stopped" | "rolling-back"
            | "swap-failed" | "recovery-required" => return Err(()),
            "committed" | "rolled-back" => {
                let Some(txn) = entry.file_name().to_str().map(str::to_owned) else {
                    return Err(());
                };
                terminals.push((txn, path, record));
            }
            _ => {}
        }
    }
    if terminals.is_empty() {
        Ok(None)
    } else {
        Ok(Some(terminals))
    }
}

fn certify_terminal_records(
    activation: &Path,
    terminals: &[(String, PathBuf, TrialRecord)],
    lock_file: &File,
    lock_path: &Path,
    verifier: &dyn PlatformVerifier,
) -> bool {
    if verify_inherited_lock(lock_file.as_raw_fd(), lock_path).is_err() {
        return true;
    }
    for (txn, txn_root, record) in terminals {
        let installed_app = Path::new(&record.installed_app);
        if validate_record_shape(record, txn).is_err()
            || certify_terminal_record(
                activation,
                installed_app,
                txn_root,
                record,
                lock_file,
                verifier,
            )
            .is_err()
        {
            return true;
        }
    }
    false
}

fn recovery_required_at_held(
    state_root: &Path,
    lock_file: &File,
    lock_path: &Path,
    verifier: &dyn PlatformVerifier,
) -> bool {
    let activation = state_root.join(ACTIVATION_DIR);
    match scan_terminal_records(&activation) {
        Ok(None) => false,
        Ok(Some(terminals)) => {
            certify_terminal_records(&activation, &terminals, lock_file, lock_path, verifier)
        }
        Err(()) => true,
    }
}

/// Whether a durable record from a prior activation still needs manual
/// recovery. Only phases after the swap are uncertain. A visible committed or
/// rolled-back record is tentative until an independent nonblocking existing
/// install lock verifies the exact txn/bundle identity, re-flushes the exact
/// record and its parent directory with checked flushes, and revalidates it.
pub(crate) fn recovery_required_at(state_root: &Path) -> bool {
    recovery_required_with(state_root, verifier_for_build().as_ref())
}

fn recovery_required_with(state_root: &Path, verifier: &dyn PlatformVerifier) -> bool {
    let activation = state_root.join(ACTIVATION_DIR);
    match scan_terminal_records(&activation) {
        Ok(None) => return false,
        Ok(Some(_)) => {}
        Err(()) => return true,
    }
    let lock_path = activation.join(CURRENT_LOCK);
    let Ok(lock_file) = open_existing_lock(&lock_path) else {
        return true;
    };
    if lock_exclusive(&lock_file).is_err() {
        return true;
    }
    recovery_required_at_held(state_root, &lock_file, &lock_path, verifier)
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct TrialRecord {
    schema: String,
    txn: String,
    phase: String,
    version: String,
    architecture: String,
    bundle_token: String,
    installed_app: String,
    candidate_app: String,
    payload_sha256: String,
    payload_size: u64,
    helper_sha256: String,
    old_pid: u32,
    old_start_sec: u64,
    old_start_usec: u64,
    child_pid: Option<u32>,
    child_start_sec: Option<u64>,
    child_start_usec: Option<u64>,
    helper_pid: Option<u32>,
    helper_start_sec: Option<u64>,
    helper_start_usec: Option<u64>,
    failure: Option<String>,
}

/// Read-only strict ad-hoc verification for the explicit hosted fixture route.
/// It is compiled only with `inplace-update-test`. The fixture packager emits a
/// linker-ad-hoc `alloto-desktop` executable inside an otherwise unsigned app
/// bundle; an explicitly ad-hoc signed bundle is accepted too. A Developer ID
/// or otherwise non-ad-hoc signature is refused, and the reviewed candidate
/// preflight still checks every metadata/architecture fact. The catalog and
/// artifact bytes are authenticated by the inert fixture key; no production
/// Developer ID or real Team is involved.
#[cfg(feature = "inplace-update-test")]
pub(crate) struct FixturePlatformVerifier;

#[cfg(feature = "inplace-update-test")]
fn fixture_adhoc_verify(
    path: &Path,
    expected_identifier: Option<&str>,
) -> Result<(), NativeVerificationError> {
    let output = super::mac_candidate_preflight::fixed_command(Path::new("/usr/bin/codesign"))
        .args(["-d", "--verbose=4"])
        .arg(path)
        .output()
        .map_err(|_| NativeVerificationError::Unavailable)?;
    if !output.status.success() {
        return Err(NativeVerificationError::Rejected);
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    let mut identifier = None;
    let mut signature = None;
    let mut team = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Identifier=") {
            if identifier.replace(value.to_owned()).is_some() {
                return Err(NativeVerificationError::IdentityUnreadable);
            }
        } else if let Some(value) = line.strip_prefix("Signature=") {
            if signature.replace(value.to_owned()).is_some() {
                return Err(NativeVerificationError::IdentityUnreadable);
            }
        } else if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            if team.replace(value.to_owned()).is_some() {
                return Err(NativeVerificationError::IdentityUnreadable);
            }
        } else if line.starts_with("Authority=") {
            return Err(NativeVerificationError::Rejected);
        }
    }
    if signature.as_deref() != Some("adhoc") {
        return Err(NativeVerificationError::Rejected);
    }
    if team.as_deref().is_some_and(|value| value != "not set") {
        return Err(NativeVerificationError::Rejected);
    }
    if let Some(expected) = expected_identifier
        && identifier.as_deref() != Some(expected)
    {
        return Err(NativeVerificationError::Rejected);
    }
    let verified = super::mac_candidate_preflight::fixed_command(Path::new("/usr/bin/codesign"))
        .args(["--verify", "--strict"])
        .arg(path)
        .output()
        .map_err(|_| NativeVerificationError::Unavailable)?;
    if verified.status.success() {
        Ok(())
    } else {
        Err(NativeVerificationError::Rejected)
    }
}

#[cfg(feature = "inplace-update-test")]
impl PlatformVerifier for FixturePlatformVerifier {
    fn verify_developer_id(
        &self,
        bundle: &Path,
        _expected_team: Option<VerifiedTeam>,
    ) -> Result<VerifiedIdentity, NativeVerificationError> {
        let executable = bundle.join("Contents").join("MacOS").join("alloto-desktop");
        let helper = bundle
            .join("Contents")
            .join("MacOS")
            .join("alloto-update-helper");
        let bundle_display =
            super::mac_candidate_preflight::fixed_command(Path::new("/usr/bin/codesign"))
                .args(["-d", "--verbose=4"])
                .arg(bundle)
                .output()
                .map_err(|_| NativeVerificationError::Unavailable)?;
        if bundle_display.status.success() {
            fixture_adhoc_verify(bundle, Some(APP_IDENTIFIER))?;
        } else {
            // The real packager output is an unsigned app bundle holding
            // linker-ad-hoc executables. Require both executables to pass
            // strict ad-hoc verification; a Developer ID signature lacks
            // `Signature=adhoc` and is refused.
            fixture_adhoc_verify(&executable, None)?;
            fixture_adhoc_verify(&helper, None)?;
        }
        let team = VerifiedTeam::from_verified_text("FIXTURE001")
            .ok_or(NativeVerificationError::IdentityUnreadable)?;
        Ok(VerifiedIdentity {
            identifier: APP_IDENTIFIER.to_owned(),
            team,
        })
    }

    fn read_metadata(&self, info_plist: &Path) -> Result<BundleMetadata, NativeVerificationError> {
        ApplePlatformVerifier::new().read_metadata(info_plist)
    }
}

#[cfg(test)]
mod tests {
    use super::super::mac_candidate_preflight::{BundleMetadata, VerifiedIdentity};
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST: AtomicU64 = AtomicU64::new(0);

    struct TempTree {
        path: PathBuf,
    }

    impl TempTree {
        fn new(label: &str) -> Self {
            let nonce = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let base = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
            let path = base.join(format!(
                "alloto-inplace-test-{label}-{}-{nanos}-{nonce}",
                std::process::id()
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create private test root");
            Self { path }
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct FakeVerifier;

    impl PlatformVerifier for FakeVerifier {
        fn verify_developer_id(
            &self,
            _bundle: &Path,
            expected_team: Option<VerifiedTeam>,
        ) -> Result<VerifiedIdentity, NativeVerificationError> {
            let team = VerifiedTeam::from_verified_text("FIXTURE001")
                .ok_or(NativeVerificationError::IdentityUnreadable)?;
            if expected_team.is_some_and(|expected| expected != team) {
                return Err(NativeVerificationError::TeamMismatch);
            }
            Ok(VerifiedIdentity {
                identifier: APP_IDENTIFIER.to_owned(),
                team,
            })
        }

        fn read_metadata(
            &self,
            info_plist: &Path,
        ) -> Result<BundleMetadata, NativeVerificationError> {
            let text = fs::read_to_string(info_plist)
                .map_err(|_| NativeVerificationError::MetadataUnreadable)?;
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|_| NativeVerificationError::MetadataInvalid)?;
            let field = |name: &str| {
                value
                    .get(name)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .ok_or(NativeVerificationError::MetadataInvalid)
            };
            Ok(BundleMetadata {
                identifier: field("CFBundleIdentifier")?,
                executable: field("CFBundleExecutable")?,
                package_type: field("CFBundlePackageType")?,
                short_version: field("CFBundleShortVersionString")?,
                minimum_os: field("LSMinimumSystemVersion")?,
            })
        }
    }

    fn macho_bytes(architecture: Architecture) -> Vec<u8> {
        let (cputype, cpusubtype): (u32, u32) = match architecture {
            Architecture::X86_64 => (0x0100_0007, 3),
            Architecture::Aarch64 => (0x0100_000c, 0),
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        bytes.extend_from_slice(&cputype.to_le_bytes());
        bytes.extend_from_slice(&cpusubtype.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0x32u32.to_le_bytes());
        bytes.extend_from_slice(&24u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0x000c_0000u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes
    }

    fn write_bundle(app: &Path, version: &str, architecture: Architecture) {
        let macos = app.join("Contents").join("MacOS");
        fs::create_dir_all(&macos).expect("create bundle dirs");
        fs::write(macos.join("alloto-desktop"), macho_bytes(architecture))
            .expect("write executable");
        fs::write(
            app.join("Contents").join("Info.plist"),
            serde_json::json!({
                "CFBundleIdentifier": APP_IDENTIFIER,
                "CFBundleExecutable": "alloto-desktop",
                "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": version,
                "LSMinimumSystemVersion": "12.0",
            })
            .to_string(),
        )
        .expect("write plist");
    }

    struct RecoveryFixture {
        _tree: TempTree,
        state_root: PathBuf,
        activation: PathBuf,
        installed_app: PathBuf,
        candidate_app: PathBuf,
        txn_root: PathBuf,
        record: TrialRecord,
    }

    fn recovery_fixture(swapped: bool, phase: &str) -> RecoveryFixture {
        let tree = TempTree::new("recovery");
        let state_root = tree.path.join("updater");
        let activation = state_root.join(ACTIVATION_DIR);
        let applications = tree.path.join("Applications");
        for directory in [&state_root, &activation, &applications] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(directory)
                .expect("create private directory");
        }
        let txn = "4242-99".to_owned();
        let txn_root = activation.join(&txn);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&txn_root)
            .expect("create transaction root");
        let installed_app = applications.join(APP_BUNDLE_NAME);
        let candidate_root = applications.join(format!(".alloto-inplace-{txn}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&candidate_root)
            .expect("create candidate root");
        let candidate_app = candidate_root.join(APP_BUNDLE_NAME);
        let architecture = Architecture::X86_64;
        let current_version = env!("CARGO_PKG_VERSION");
        if swapped {
            write_bundle(&installed_app, current_version, architecture);
            write_bundle(&candidate_app, "0.0.9", architecture);
        } else {
            write_bundle(&installed_app, "0.0.9", architecture);
            write_bundle(&candidate_app, current_version, architecture);
        }
        let pair = PinnedSwap::open(&installed_app, &candidate_root).expect("open pinned pair");
        let observed = pair.swap_token().expect("observed token");
        let recorded = if swapped {
            SwapToken {
                parent: observed.parent,
                candidate: observed.candidate,
                old: observed.new.clone(),
                new: observed.old.clone(),
            }
        } else {
            observed
        };
        let bundle_token = format!(
            "{}:{}:{}:{}",
            recorded.parent.token(),
            recorded.candidate.token(),
            recorded.old.text(),
            recorded.new.text()
        );
        let helper_sha = Sha256Digest::of(b"copied helper").to_hex();
        let record = TrialRecord {
            schema: TXN_SCHEMA.to_owned(),
            txn: txn.clone(),
            phase: phase.to_owned(),
            version: current_version.to_owned(),
            architecture: architecture_text(architecture).to_owned(),
            bundle_token,
            installed_app: absolute_text(&installed_app).unwrap(),
            candidate_app: absolute_text(&candidate_app).unwrap(),
            payload_sha256: "a".repeat(64),
            payload_size: 1024,
            helper_sha256: helper_sha,
            old_pid: 7001,
            old_start_sec: 100,
            old_start_usec: 5,
            child_pid: None,
            child_start_sec: None,
            child_start_usec: None,
            helper_pid: Some(7002),
            helper_start_sec: Some(200),
            helper_start_usec: Some(6),
            failure: None,
        };
        persist_record(&txn_root, &record).expect("persist record");
        let lock_path = activation.join(CURRENT_LOCK);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .expect("create lock");
        drop(lock);
        let helper_path = txn_root.join(HELPER_FILE);
        fs::write(&helper_path, b"copied helper").expect("write helper copy");
        fs::set_permissions(&helper_path, fs::Permissions::from_mode(0o700))
            .expect("mode helper copy");
        RecoveryFixture {
            _tree: tree,
            state_root,
            activation,
            installed_app,
            candidate_app,
            txn_root,
            record,
        }
    }

    fn prepare(fixture: &RecoveryFixture) -> (Option<StartupRecovery>, bool) {
        prepare_startup_recovery_at(
            &fixture.state_root,
            &fixture.installed_app,
            &FakeVerifier,
            &|_| true,
        )
    }

    fn record_at(fixture: &RecoveryFixture) -> TrialRecord {
        read_record(&fixture.txn_root).expect("record reads")
    }

    #[test]
    fn token_round_trips_and_rejects_malformed_shapes() {
        let fixture = recovery_fixture(true, "swapped");
        let token = SwapToken::parse(&fixture.record.bundle_token).expect("token parses");
        assert_eq!(
            format!(
                "{}:{}:{}:{}",
                token.parent.token(),
                token.candidate.token(),
                token.old.text(),
                token.new.text()
            ),
            fixture.record.bundle_token
        );
        assert!(SwapToken::parse("1:2:3").is_err());
        let mut wrong_digest = fixture.record.bundle_token.clone();
        wrong_digest.pop();
        wrong_digest.push('z');
        assert!(SwapToken::parse(&wrong_digest).is_err());
    }

    #[test]
    fn sync_helpers_succeed_on_regular_file_and_directory() {
        let tree = TempTree::new("sync");
        let file_path = tree.path.join("file");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file_path)
            .unwrap();
        file.write_all(b"durable").unwrap();
        sync_file(&file).unwrap();
        drop(file);
        sync_directory(&tree.path).unwrap();
        sync_tree_file(&file_path).unwrap();
    }

    #[test]
    fn swapped_eligible_phases_arm_and_finish_writes_committed_without_removal() {
        for phase in ["swapping", "swapped", "spawned"] {
            let mut fixture = recovery_fixture(true, phase);
            if phase == "spawned" {
                fixture.record.child_pid = Some(7003);
                fixture.record.child_start_sec = Some(300);
                fixture.record.child_start_usec = Some(7);
                persist_record(&fixture.txn_root, &fixture.record).unwrap();
            }
            let (recovery, state_seen) = prepare(&fixture);
            assert!(state_seen);
            let recovery = recovery.unwrap_or_else(|| panic!("{phase} must arm recovery"));
            recovery
                .mark_second_frame()
                .expect("second-frame event before commit");
            recovery.finish().expect("finish succeeds");
            let terminal = record_at(&fixture);
            assert_eq!(terminal.phase, "committed");
            assert_eq!(terminal.failure, None);
            let identity = process_identity(std::process::id()).unwrap();
            assert_eq!(terminal.child_pid, Some(std::process::id()));
            assert_eq!(terminal.child_start_sec, Some(identity.0));
            assert_eq!(terminal.child_start_usec, Some(identity.1));
            assert_eq!(terminal.helper_pid, fixture.record.helper_pid);
            assert_eq!(terminal.old_pid, fixture.record.old_pid);
            assert_eq!(terminal.bundle_token, fixture.record.bundle_token);
            assert!(
                fixture.candidate_app.is_dir(),
                "candidate old bundle remains"
            );
            assert!(
                fixture.txn_root.join(STATE_FILE).is_file(),
                "journal remains"
            );
            assert!(
                fixture.txn_root.join(HELPER_FILE).is_file(),
                "helper copy remains"
            );
            assert!(
                fixture.installed_app.is_dir(),
                "installed new bundle remains"
            );
            // The independent startup lock is released only after the durable record.
            let lock_path = fixture.activation.join(CURRENT_LOCK);
            let probe = open_existing_lock(&lock_path).unwrap();
            lock_exclusive(&probe).expect("lock is released after finish");
        }
    }

    #[test]
    fn swapping_before_exchange_is_not_promoted() {
        let fixture = recovery_fixture(false, "swapping");
        let before = record_at(&fixture);
        let (recovery, state_seen) = prepare(&fixture);
        assert!(state_seen);
        assert!(recovery.is_none(), "unswapped slots must not be promoted");
        assert_eq!(record_at(&fixture), before);
        assert!(fixture.candidate_app.is_dir());
    }

    #[test]
    fn active_helper_lock_blocks_mutation() {
        let fixture = recovery_fixture(true, "swapped");
        let before = record_at(&fixture);
        let lock_path = fixture.activation.join(CURRENT_LOCK);
        let held = open_existing_lock(&lock_path).unwrap();
        lock_exclusive(&held).unwrap();
        let (recovery, state_seen) = prepare(&fixture);
        assert!(state_seen);
        assert!(recovery.is_none());
        assert_eq!(record_at(&fixture), before);
        drop(held);
        let (recovery, _) = prepare(&fixture);
        assert!(
            recovery.is_some(),
            "the same state arms after the helper lock is gone"
        );
    }

    #[test]
    fn failure_rollback_and_nonterminal_phases_block_mutation() {
        for (phase, failure) in [
            ("spawned", Some("window-timeout")),
            ("child-stopped", None),
            ("rolling-back", None),
            ("armed", None),
            ("recovery-required", None),
            ("swap-failed", None),
            ("prepared", None),
        ] {
            let mut fixture = recovery_fixture(true, phase);
            if phase == "spawned" {
                fixture.record.child_pid = Some(7003);
                fixture.record.child_start_sec = Some(300);
                fixture.record.child_start_usec = Some(7);
            }
            if phase == "prepared" {
                fixture.record.helper_pid = None;
                fixture.record.helper_start_sec = None;
                fixture.record.helper_start_usec = None;
            }
            fixture.record.failure = failure.map(str::to_owned);
            persist_record(&fixture.txn_root, &fixture.record).unwrap();
            let before = record_at(&fixture);
            let (recovery, state_seen) = prepare(&fixture);
            assert!(state_seen);
            assert!(recovery.is_none(), "phase {phase} must not arm recovery");
            assert_eq!(record_at(&fixture), before);
        }
    }

    #[test]
    fn multiple_eligible_transactions_block_mutation() {
        let fixture = recovery_fixture(true, "swapped");
        let second_txn = "4243-100";
        let second_root = fixture.activation.join(second_txn);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&second_root)
            .unwrap();
        let mut second = fixture.record.clone();
        second.txn = second_txn.to_owned();
        persist_record(&second_root, &second).unwrap();
        let before = record_at(&fixture);
        let (recovery, state_seen) = prepare(&fixture);
        assert!(state_seen);
        assert!(recovery.is_none());
        assert_eq!(record_at(&fixture), before);
        assert_eq!(read_record(&second_root).unwrap(), second);
    }

    #[test]
    fn stale_version_and_mismatched_pinned_identity_block_mutation() {
        let mut stale = recovery_fixture(true, "swapped");
        stale.record.version = "9.9.9".to_owned();
        persist_record(&stale.txn_root, &stale.record).unwrap();
        let before = record_at(&stale);
        let (recovery, _) = prepare(&stale);
        assert!(recovery.is_none());
        assert_eq!(record_at(&stale), before);

        let mut mismatched = recovery_fixture(true, "swapped");
        let mut token = SwapToken::parse(&mismatched.record.bundle_token).unwrap();
        token.new.digest = "c".repeat(64);
        mismatched.record.bundle_token = format!(
            "{}:{}:{}:{}",
            token.parent.token(),
            token.candidate.token(),
            token.old.text(),
            token.new.text()
        );
        persist_record(&mismatched.txn_root, &mismatched.record).unwrap();
        let before = record_at(&mismatched);
        let (recovery, _) = prepare(&mismatched);
        assert!(recovery.is_none());
        assert_eq!(record_at(&mismatched), before);
    }

    #[test]
    fn corrupt_record_blocks_mutation() {
        let fixture = recovery_fixture(true, "swapped");
        fs::write(fixture.txn_root.join(STATE_FILE), b"{not-json").unwrap();
        let raw = fs::read(fixture.txn_root.join(STATE_FILE)).unwrap();
        let (recovery, state_seen) = prepare(&fixture);
        assert!(state_seen);
        assert!(recovery.is_none());
        assert_eq!(fs::read(fixture.txn_root.join(STATE_FILE)).unwrap(), raw);
    }

    #[test]
    fn corrupted_copied_helper_blocks_mutation() {
        let fixture = recovery_fixture(true, "swapped");
        fs::write(fixture.txn_root.join(HELPER_FILE), b"tampered helper").unwrap();
        let before = record_at(&fixture);
        let (recovery, state_seen) = prepare(&fixture);
        assert!(state_seen);
        assert!(recovery.is_none());
        assert_eq!(record_at(&fixture), before);
        assert_eq!(
            fs::read(fixture.txn_root.join(HELPER_FILE)).unwrap(),
            b"tampered helper"
        );
    }

    #[test]
    fn finish_refuses_if_record_or_pinned_bundle_changed_after_prepare() {
        let mut changed_record = recovery_fixture(true, "swapped");
        let (recovery, _) = prepare(&changed_record);
        let recovery = recovery.expect("armed");
        changed_record.record.phase = "rolled-back".to_owned();
        persist_record(&changed_record.txn_root, &changed_record.record).unwrap();
        assert!(recovery.finish().is_err());
        assert_eq!(record_at(&changed_record).phase, "rolled-back");
        assert!(changed_record.candidate_app.is_dir());

        let changed_bundle = recovery_fixture(true, "swapped");
        let (recovery, _) = prepare(&changed_bundle);
        let recovery = recovery.expect("armed");
        let executable = changed_bundle.installed_app.join(APP_EXECUTABLE);
        fs::write(&executable, b"changed installed executable").unwrap();
        assert!(recovery.finish().is_err());
        assert_eq!(record_at(&changed_bundle).phase, "swapped");
        assert!(changed_bundle.candidate_app.is_dir());
        assert!(changed_bundle.txn_root.join(STATE_FILE).is_file());
    }

    fn hold_fixture_lock(fixture: &RecoveryFixture) -> File {
        let lock_path = fixture.activation.join(CURRENT_LOCK);
        let lock = open_existing_lock(&lock_path).expect("open existing lock");
        lock_exclusive(&lock).expect("hold lock");
        lock
    }

    #[test]
    fn terminal_records_are_certified_before_being_trusted() {
        for (swapped, phase) in [(true, "committed"), (false, "rolled-back")] {
            let fixture = recovery_fixture(swapped, phase);
            let before = record_at(&fixture);
            let (recovery, state_seen) = prepare(&fixture);
            assert!(state_seen);
            assert!(
                recovery.is_none(),
                "{phase} terminal is not an eligible swap"
            );
            assert_eq!(record_at(&fixture), before);
            assert!(
                !recovery_required_with(&fixture.state_root, &FakeVerifier),
                "{phase} terminal must certify under the independent lock"
            );
            assert_eq!(record_at(&fixture), before);
        }
    }

    #[test]
    fn tentative_terminal_mismatch_is_not_trusted_and_preserves_evidence() {
        let mismatched = recovery_fixture(false, "committed");
        let before = record_at(&mismatched);
        let (recovery, state_seen) = prepare(&mismatched);
        assert!(state_seen);
        assert!(recovery.is_none());
        assert_eq!(record_at(&mismatched), before);
        assert!(
            recovery_required_with(&mismatched.state_root, &FakeVerifier),
            "a terminal whose pinned bundle identity does not match must stay tentative"
        );
        assert!(mismatched.installed_app.is_dir());
        assert!(mismatched.candidate_app.is_dir());
        assert!(mismatched.txn_root.join(STATE_FILE).is_file());

        let mut corrupt = recovery_fixture(true, "committed");
        let mut token = SwapToken::parse(&corrupt.record.bundle_token).unwrap();
        token.new.digest = "d".repeat(64);
        corrupt.record.bundle_token = format!(
            "{}:{}:{}:{}",
            token.parent.token(),
            token.candidate.token(),
            token.old.text(),
            token.new.text()
        );
        persist_record(&corrupt.txn_root, &corrupt.record).unwrap();
        let before = record_at(&corrupt);
        let (recovery, _) = prepare(&corrupt);
        assert!(recovery.is_none());
        assert_eq!(record_at(&corrupt), before);
        assert!(recovery_required_with(&corrupt.state_root, &FakeVerifier));
        assert!(corrupt.installed_app.is_dir());
        assert!(corrupt.candidate_app.is_dir());

        let missing_bundle = recovery_fixture(true, "committed");
        let before = record_at(&missing_bundle);
        fs::remove_dir_all(&missing_bundle.candidate_app).unwrap();
        let (recovery, _) = prepare(&missing_bundle);
        assert!(recovery.is_none());
        assert_eq!(record_at(&missing_bundle), before);
        assert!(recovery_required_with(
            &missing_bundle.state_root,
            &FakeVerifier
        ));
        assert!(missing_bundle.installed_app.is_dir());
        assert!(missing_bundle.txn_root.join(STATE_FILE).is_file());
    }

    #[test]
    fn busy_terminal_lock_keeps_tentative_terminal_and_evidence_intact() {
        let fixture = recovery_fixture(true, "committed");
        let before = record_at(&fixture);
        let held = hold_fixture_lock(&fixture);
        let (recovery, state_seen) = prepare(&fixture);
        assert!(state_seen);
        assert!(recovery.is_none());
        assert_eq!(record_at(&fixture), before);
        assert!(recovery_required_with(&fixture.state_root, &FakeVerifier));
        assert_eq!(record_at(&fixture), before);
        assert!(fixture.installed_app.is_dir());
        assert!(fixture.candidate_app.is_dir());
        drop(held);
        assert!(!recovery_required_with(&fixture.state_root, &FakeVerifier));
        let (recovery, _) = prepare(&fixture);
        assert!(recovery.is_none());
        assert_eq!(record_at(&fixture), before);
    }

    #[test]
    fn certified_history_does_not_block_rollback_retry_or_startup_recovery() {
        let a = recovery_fixture(true, "committed");
        let b = recovery_fixture(false, "rolled-back");
        assert!(!recovery_required_with(&a.state_root, &FakeVerifier));
        // Put B's candidate and terminal journal next to A while keeping A's
        // original slot identities as historical evidence.
        let txn = "4242-100";
        let root = a.activation.join(txn);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(b.txn_root.join(HELPER_FILE), root.join(HELPER_FILE)).unwrap();
        let candidate_root = a
            .installed_app
            .with_file_name(format!(".alloto-inplace-{txn}"));
        fs::rename(b.candidate_app.parent().unwrap(), &candidate_root).unwrap();
        let candidate = candidate_root.join(APP_BUNDLE_NAME);
        let archived = a.installed_app.with_file_name("previous.app");
        fs::rename(&a.installed_app, &archived).unwrap();
        fs::rename(&b.installed_app, &a.installed_app).unwrap();
        let mut record = b.record.clone();
        record.txn = txn.to_owned();
        record.installed_app = absolute_text(&a.installed_app).unwrap();
        record.candidate_app = absolute_text(&candidate).unwrap();
        record.version = "99.1.0".to_owned();
        write_bundle(&candidate, &record.version, Architecture::X86_64);
        record.bundle_token = PinnedSwap::open(&a.installed_app, &candidate_root)
            .unwrap()
            .token()
            .unwrap();
        record.failure = Some("window-timeout".to_owned());
        persist_record(&root, &record).unwrap();
        assert!(
            !recovery_required_with(&a.state_root, &FakeVerifier),
            "a proven A must not veto B's rollback retry"
        );
        assert_eq!(record_at(&a), a.record);
        assert_eq!(read_record(&root).unwrap(), record);
        let lock = hold_fixture_lock(&a);
        assert!(
            scan_recovery_records(&a.activation, &a.installed_app, &lock, &FakeVerifier)
                .unwrap()
                .is_none()
        );
        assert!(!recovery_required_at_held(
            &a.state_root,
            &lock,
            &a.activation.join(CURRENT_LOCK),
            &FakeVerifier
        ));

        // Certification is bound to the exact record, not just its txn name.
        let mut changed = a.record.clone();
        changed.payload_size += 1;
        persist_record(&a.txn_root, &changed).unwrap();
        assert!(
            scan_recovery_records(&a.activation, &a.installed_app, &lock, &FakeVerifier).is_err()
        );
        assert!(recovery_required_at_held(
            &a.state_root,
            &lock,
            &a.activation.join(CURRENT_LOCK),
            &FakeVerifier
        ));
    }

    #[test]
    fn certify_terminal_rejects_changed_exact_record_without_mutation() {
        let fixture = recovery_fixture(true, "committed");
        let lock = hold_fixture_lock(&fixture);
        let mut wrong = fixture.record.clone();
        wrong.failure = Some("window-timeout".to_owned());
        assert!(
            certify_terminal_record(
                &fixture.activation,
                &fixture.installed_app,
                &fixture.txn_root,
                &wrong,
                &lock,
                &FakeVerifier,
            )
            .is_err()
        );
        assert_eq!(record_at(&fixture), fixture.record);
    }

    #[test]
    fn startup_finish_requires_exact_second_frame_event_before_commit() {
        let fixture = recovery_fixture(true, "swapped");
        let (recovery, _) = prepare(&fixture);
        let recovery = recovery.expect("eligible swapped state arms recovery");
        assert!(
            recovery.finish().is_err(),
            "commit must refuse without the second-frame event"
        );
        assert_eq!(record_at(&fixture).phase, "swapped");

        let (recovery, _) = prepare(&fixture);
        let recovery = recovery.expect("eligible swapped state arms recovery again");
        recovery
            .mark_second_frame()
            .expect("first second-frame event");
        assert!(
            recovery.mark_second_frame().is_err(),
            "second-frame event must be observed only once"
        );
        recovery.finish().expect("checked commit succeeds");
        let terminal = record_at(&fixture);
        assert_eq!(terminal.phase, "committed");
        assert_eq!(terminal.failure, None);
        assert_eq!(terminal.child_pid, Some(std::process::id()));
        assert!(fixture.installed_app.is_dir());
        assert!(fixture.candidate_app.is_dir());
    }
}
