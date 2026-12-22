//! App-owned in-place update trial for macOS.
//!
//! This module owns the one product-controlled activation path added by the
//! reviewed Intel trial branch. It is deliberately narrower than a general
//! installer:
//!
//! 1. The caller supplies the exact staged install returned by the ordinary
//!    download path and the exact accepted release facts. The staged payload is
//!    opened without following links, its size is checked, and its bytes are
//!    re-hashed against the staged SHA-256 before anything is extracted.
//! 2. The payload must be a normal bounded `Alloto.app.tar.gz`: one `Alloto.app`
//!    top-level directory, regular files and directories only, no links, no
//!    traversal, no duplicates and fixed member/expanded/path bounds. It is
//!    extracted into an owner-only directory beside the exact installed bundle
//!    on the same volume, never over it.
//! 3. The extracted candidate is re-validated by the reviewed read-only
//!    candidate preflight (strict Developer ID identity/Team, product
//!    identifier, exact offered version, native thin architecture, minimum OS).
//! 4. The helper is copied out of the already verified current bundle into the
//!    private transaction root, hash-compared with its source, and (in the
//!    production path) re-verified as a Developer ID helper from the same Team.
//! 5. The old app arms the helper over a private inherited socket while holding
//!    one per-install advisory lock that the helper and the replacement child
//!    inherit. Only after the exact old process exits does the helper perform
//!    one `renamex_np(RENAME_SWAP)`, spawn the exact new executable, and wait up
//!    to 30 monotonic seconds for the child's first-window readiness mark.
//! 6. A verified failure asks only the exact child to stop, confirms it with
//!    `waitpid`, swaps the old bundle back, and launches the old executable with
//!    a visible failure mark. Any lost supervisor, uncertain process identity
//!    or uncertain path leaves both bundles and a durable record intact and
//!    reports manual recovery; it never guesses.
//!
//! This module never elevates privileges, never uses a DMG, never treats a
//! translocated/read-only/unsupported install as updatable, and never copies or
//! deletes a bundle as a fallback for the atomic swap. The production backend
//! remains unreachable until the build has a trusted update key.

use std::{
    collections::HashSet,
    ffi::{CString, OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    ptr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloto_updater::{Sha256Digest, StagedInstall};
use flate2::read::GzDecoder;

#[cfg(feature = "inplace-update-test")]
use super::mac_candidate_preflight::{
    ApplePlatformVerifier, BundleMetadata, VerifiedIdentity, VerifiedTeam,
};
use super::mac_candidate_preflight::{
    NativeVerificationError, OfferedRelease, Platform, PlatformVerifier, PreflightError,
    verify_prepared_candidate,
};

const ACTIVATION_DIR: &str = "activation";
const CURRENT_LOCK: &str = "current.lock";
const STATE_FILE: &str = "state.json";
const TXN_SCHEMA: &str = "alloto-desktop-in-place-trial/v1";
const APP_BUNDLE_NAME: &str = "Alloto.app";
const APP_EXECUTABLE: &str = "Contents/MacOS/alloto-desktop";
const HELPER_IN_BUNDLE: &str = "Contents/MacOS/alloto-update-helper";
const HELPER_FILE: &str = "alloto-update-helper";
const HELPER_IDENTIFIER: &str = "ai.alloto.desktop.update-helper";
const APP_IDENTIFIER: &str = "ai.alloto.desktop";
const CONTROL_FD: RawFd = 3;
const LOCK_FD: RawFd = 4;
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const ARM_TIMEOUT: Duration = Duration::from_secs(15);
const EXIT_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_GRACE: Duration = Duration::from_secs(3);
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EXPANDED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MEMBERS: usize = 128;
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 1024;
const MAX_DEPTH: usize = 8;
const MAX_HELPER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PLIST_BYTES: u64 = 1024 * 1024;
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
        formatter.write_str(match self {
            Self::Unsupported(_) => "in-place activation is unsupported for this install",
            Self::UnsafePath => "an in-place activation path is unsafe",
            Self::PermissionDenied => "the install location cannot be updated by this user",
            Self::Locked => "another in-place activation already owns this install",
            Self::StagedMismatch => "the staged payload does not match the accepted offer",
            Self::Archive(_) => "the staged payload is not a supported signed app archive",
            Self::Preflight(_) => "the candidate preflight refused the update",
            Self::Helper(_) => "the update helper could not be verified",
            Self::RecoveryRequired => "a prior in-place activation needs manual recovery",
            Self::Io(_) => "in-place activation I/O failed",
        })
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

/// Start one explicit activation. Nothing is swapped here: this prepares the
/// candidate, starts the helper, verifies the exact parent identity, and returns
/// the handles that must survive until the app exits.
pub(crate) fn begin_activation(
    request: ActivationRequest<'_>,
) -> Result<ActivationGuard, ActivationError> {
    if request.offered.platform != Platform::Macos {
        return Err(ActivationError::Unsupported("not a macOS offer"));
    }
    if !request.staged.file_name.ends_with(".app.tar.gz") {
        return Err(ActivationError::Unsupported(
            "the offered artifact is not an app tar archive",
        ));
    }
    if recovery_required_at(request.state_root) {
        return Err(ActivationError::RecoveryRequired);
    }

    let state_root = private_directory(request.state_root)?;
    let installed_app = canonical_app(request.installed_app)?;
    let installed_parent = installed_app.parent().ok_or(ActivationError::UnsafePath)?;
    let payload = read_verified_payload(request.staged)?;

    let (txn, txn_root) = create_transaction(&state_root)?;
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(state_root.join(ACTIVATION_DIR).join(CURRENT_LOCK))
        .map_err(ActivationError::Io)?;
    lock_exclusive(&lock_file)?;

    let candidate_root = create_candidate_root(installed_parent, &txn)?;
    let prepared = prepare_candidate(
        &installed_app,
        &candidate_root,
        &payload,
        request.offered,
        request.verifier,
    );
    let candidate_app = match prepared {
        Ok(app) => app,
        Err(error) => {
            remove_private_tree(&candidate_root);
            return Err(error);
        }
    };

    let (helper_path, helper_sha) = match copy_helper(&installed_app, &txn_root) {
        Ok(value) => value,
        Err(error) => {
            remove_private_tree(&candidate_root);
            return Err(error);
        }
    };

    let old_identity = process_identity(std::process::id()).ok_or(ActivationError::UnsafePath)?;
    let record = TrialRecord {
        schema: TXN_SCHEMA.to_owned(),
        txn: txn.clone(),
        phase: "prepared".to_owned(),
        version: request.offered.version.clone(),
        installed_app: absolute_text(&installed_app)?,
        candidate_app: absolute_text(&candidate_app)?,
        payload_sha256: request.staged.sha256.to_hex(),
        payload_size: request.staged.size,
        helper_sha256: helper_sha.to_hex(),
        old_pid: std::process::id(),
        old_start_sec: old_identity.0,
        old_start_usec: old_identity.1,
        child_pid: None,
        child_start_sec: None,
        child_start_usec: None,
        failure: None,
    };
    persist_record(&txn_root, &record)?;

    let (control, child_control) = socket_pair()?;
    let spawn = spawn_exact(
        &helper_path,
        &[
            helper_path.as_os_str().to_owned(),
            txn_root.as_os_str().to_owned(),
        ],
        &helper_environment(),
        &[
            (child_control.as_raw_fd(), CONTROL_FD),
            (lock_file.as_raw_fd(), LOCK_FD),
        ],
    );
    drop(child_control);
    let helper_pid = match spawn {
        Ok(pid) => pid,
        Err(error) => {
            remove_private_tree(&candidate_root);
            return Err(error);
        }
    };

    let arm = format!(
        "ARM {txn} {} {} {}\n",
        std::process::id(),
        old_identity.0,
        old_identity.1
    );
    let abort_before_arm = |txn_root: &Path| {
        if stop_exact_child(helper_pid) {
            let _ = fs::remove_dir_all(txn_root);
        }
    };
    if let Err(error) = write_all(&control, arm.as_bytes()) {
        abort_before_arm(&txn_root);
        remove_private_tree(&candidate_root);
        return Err(error.into());
    }
    let reply = match read_line_timeout(&control, Instant::now() + ARM_TIMEOUT) {
        Ok(Some(line)) => line,
        Ok(None) => {
            abort_before_arm(&txn_root);
            remove_private_tree(&candidate_root);
            return Err(ActivationError::Helper(
                NativeVerificationError::Unavailable,
            ));
        }
        Err(error) => {
            abort_before_arm(&txn_root);
            remove_private_tree(&candidate_root);
            return Err(error.into());
        }
    };
    if reply.trim() != format!("ARMED {txn} {helper_pid}") {
        abort_before_arm(&txn_root);
        remove_private_tree(&candidate_root);
        return Err(ActivationError::Helper(
            NativeVerificationError::Unavailable,
        ));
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
const UPDATE_TEST_ENV: [&str; 10] = [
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

fn prepare_candidate(
    installed_app: &Path,
    candidate_root: &Path,
    payload: &[u8],
    offered: &OfferedRelease,
    verifier: &dyn PlatformVerifier,
) -> Result<PathBuf, ActivationError> {
    let app = extract_app(payload, candidate_root)?;
    let verified =
        verify_prepared_candidate(installed_app, candidate_root, &app, offered, verifier)?;
    if verified.version() != offered.version || verified.architecture() != offered.architecture {
        return Err(ActivationError::StagedMismatch);
    }
    Ok(verified.app().to_path_buf())
}

/// The single helper entry point. The helper is a separate executable inside
/// the signed bundle; it is copied out for one activation and checks that it is
/// running from a private transaction root with the two inherited descriptors.
pub fn helper_main() -> i32 {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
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

fn run_helper(txn_root: &Path) -> Result<i32, ActivationError> {
    if !valid_fd(CONTROL_FD) || !valid_fd(LOCK_FD) {
        return Err(ActivationError::UnsafePath);
    }
    let txn_root = private_directory(txn_root)?;
    let mut record = read_record(&txn_root)?;
    if record.schema != TXN_SCHEMA
        || txn_root.file_name().and_then(OsStr::to_str) != Some(record.txn.as_str())
    {
        return Err(ActivationError::UnsafePath);
    }
    let installed_app = canonical_app(Path::new(&record.installed_app))?;
    let candidate_app = canonical_app(Path::new(&record.candidate_app))?;
    if installed_app == candidate_app
        || !same_volume(&installed_app, &candidate_app)
        || installed_app.parent() != candidate_app.parent().and_then(Path::parent)
    {
        return Err(ActivationError::UnsafePath);
    }
    let control = unsafe { File::from_raw_fd(CONTROL_FD) };
    let arm = read_line_timeout(&control, Instant::now() + ARM_TIMEOUT)?
        .ok_or(ActivationError::UnsafePath)?;
    let (arm_txn, arm_pid, arm_sec, arm_usec) = parse_arm(&arm)?;
    if arm_txn != record.txn
        || arm_pid != record.old_pid
        || process_identity(arm_pid) != Some((arm_sec, arm_usec))
    {
        return Err(ActivationError::UnsafePath);
    }
    mark_phase(&mut record, "armed", &txn_root)?;
    write_all(
        &control,
        format!("ARMED {} {}\n", record.txn, std::process::id()).as_bytes(),
    )?;

    if !wait_for_control_eof(&control, Instant::now() + EXIT_TIMEOUT) {
        mark_phase(&mut record, "recovery-required", &txn_root)?;
        mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=parent-exit");
        return Ok(6);
    }
    if process_identity(arm_pid) == Some((arm_sec, arm_usec)) {
        mark_phase(&mut record, "recovery-required", &txn_root)?;
        mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=parent-identity");
        return Ok(6);
    }

    if !helper_matches(&txn_root, &record) {
        mark_phase(&mut record, "recovery-required", &txn_root)?;
        mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=helper");
        return Ok(6);
    }

    mark_phase(&mut record, "swapping", &txn_root)?;
    if let Err(error) = swap(&installed_app, &candidate_app) {
        mark_phase(&mut record, "swap-failed", &txn_root)?;
        let _ = spawn_old_failure(&installed_app, &record);
        return Err(error);
    }
    mark_phase(&mut record, "swapped", &txn_root)?;

    let (ready_parent, ready_child) = socket_pair()?;
    let new_executable = installed_app.join(APP_EXECUTABLE);
    let new_env = child_environment(&record, true);
    let ready_deadline = Instant::now() + READY_TIMEOUT;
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
            return Ok(rollback(
                &mut record,
                &txn_root,
                &installed_app,
                &candidate_app,
            ));
        }
    };
    let child_identity = process_identity(child_pid);
    record.child_pid = Some(child_pid);
    if let Some((sec, usec)) = child_identity {
        record.child_start_sec = Some(sec);
        record.child_start_usec = Some(usec);
    }
    mark_phase(&mut record, "spawned", &txn_root)?;

    let outcome = match child_identity {
        Some(identity) => wait_for_ready(&ready_parent, &record, identity, ready_deadline),
        None => ReadyOutcome::ChildExited,
    };
    match outcome {
        ReadyOutcome::Ready => {
            mark_phase(&mut record, "committed", &txn_root)?;
            mark("ALLOTO_INPLACE_COMMITTED");
            Ok(0)
        }
        outcome => {
            record.failure = Some(
                match outcome {
                    ReadyOutcome::Timeout => "window-timeout",
                    ReadyOutcome::ChildExited => "child-exited",
                    ReadyOutcome::InvalidAck => "invalid-ack",
                    ReadyOutcome::Ready => unreachable!(),
                }
                .to_owned(),
            );
            let stopped = stop_exact_child(child_pid);
            if !stopped {
                mark_phase(&mut record, "recovery-required", &txn_root)?;
                mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=child-stop");
                return Ok(6);
            }
            mark_phase(&mut record, "child-stopped", &txn_root)?;
            Ok(rollback(
                &mut record,
                &txn_root,
                &installed_app,
                &candidate_app,
            ))
        }
    }
}

fn rollback(
    record: &mut TrialRecord,
    txn_root: &Path,
    installed_app: &Path,
    candidate_app: &Path,
) -> i32 {
    if mark_phase(record, "rolling-back", txn_root).is_err() {
        mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=record");
        return 6;
    }
    if swap(candidate_app, installed_app).is_err() {
        let _ = mark_phase(record, "recovery-required", txn_root);
        mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=swap-back");
        return 6;
    }
    if mark_phase(record, "rolled-back", txn_root).is_err() {
        mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=record");
        return 6;
    }
    if spawn_old_failure(installed_app, record).is_err() {
        mark("ALLOTO_INPLACE_RECOVERY_REQUIRED reason=old-launch");
        return 6;
    }
    mark("ALLOTO_INPLACE_ROLLED_BACK");
    0
}

fn spawn_old_failure(app: &Path, record: &TrialRecord) -> Result<(), ActivationError> {
    let executable = app.join(APP_EXECUTABLE);
    let env = child_environment(record, false);
    let pid = spawn_exact(
        &executable,
        &[executable.as_os_str().to_owned()],
        &env,
        &[(LOCK_FD, LOCK_FD)],
    )?;
    let _ = pid;
    Ok(())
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
    ];
    for name in ["HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(name) {
            env.push((OsString::from(name), value));
        }
    }
    if ready {
        env.push((
            OsString::from("ALLOTO_UPDATE_READY_FD"),
            OsString::from("3"),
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

fn helper_matches(txn_root: &Path, record: &TrialRecord) -> bool {
    let path = txn_root.join(HELPER_FILE);
    match read_bounded(&path, MAX_HELPER_BYTES) {
        Ok(bytes) => Sha256Digest::of(&bytes).to_hex() == record.helper_sha256,
        Err(_) => false,
    }
}

enum ReadyOutcome {
    Ready,
    Timeout,
    ChildExited,
    InvalidAck,
}

fn wait_for_ready(
    control: &File,
    record: &TrialRecord,
    child: (u64, u64),
    deadline: Instant,
) -> ReadyOutcome {
    loop {
        if Instant::now() >= deadline {
            return ReadyOutcome::Timeout;
        }
        let child_pid = record.child_pid.unwrap_or(0);
        let mut status = 0;
        // SAFETY: waitpid is called only for the direct child this helper
        // spawned. A zombie is therefore detected and reaped without guessing.
        let reaped = unsafe { libc::waitpid(child_pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if reaped == child_pid as libc::pid_t
            || (reaped < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            return ReadyOutcome::ChildExited;
        }
        if process_identity(child_pid) != Some(child) {
            return ReadyOutcome::ChildExited;
        }
        match read_line_timeout(control, Instant::now() + Duration::from_millis(100)) {
            Ok(Some(line)) => {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() == 3
                    && fields[0] == "READY"
                    && fields[1] == record.txn
                    && fields[2].parse::<u32>().ok() == record.child_pid
                {
                    return ReadyOutcome::Ready;
                }
                return ReadyOutcome::InvalidAck;
            }
            Ok(None) => continue,
            Err(_) => return ReadyOutcome::InvalidAck,
        }
    }
}

fn wait_for_control_eof(control: &File, deadline: Instant) -> bool {
    let mut buffer = [0_u8; 256];
    loop {
        if Instant::now() >= deadline {
            return false;
        }
        match poll_readable(control.as_raw_fd(), Duration::from_millis(100)) {
            Ok(true) => {
                let read = unsafe {
                    libc::read(
                        control.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                    )
                };
                if read == 0 {
                    return true;
                }
                if read < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    return false;
                }
            }
            Ok(false) => {}
            Err(_) => return false,
        }
    }
}

fn parse_arm(line: &str) -> Result<(String, u32, u64, u64), ActivationError> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() != 5 || fields[0] != "ARM" {
        return Err(ActivationError::UnsafePath);
    }
    Ok((
        fields[1].to_owned(),
        fields[2].parse().map_err(|_| ActivationError::UnsafePath)?,
        fields[3].parse().map_err(|_| ActivationError::UnsafePath)?,
        fields[4].parse().map_err(|_| ActivationError::UnsafePath)?,
    ))
}

fn swap(first: &Path, second: &Path) -> Result<(), ActivationError> {
    let first =
        CString::new(first.as_os_str().as_bytes()).map_err(|_| ActivationError::UnsafePath)?;
    let second =
        CString::new(second.as_os_str().as_bytes()).map_err(|_| ActivationError::UnsafePath)?;
    // SAFETY: both pointers are valid NUL-terminated paths for this call.
    let result = unsafe { libc::renamex_np(first.as_ptr(), second.as_ptr(), libc::RENAME_SWAP) };
    if result == 0 {
        Ok(())
    } else {
        Err(ActivationError::Io(io::Error::last_os_error()))
    }
}

fn stop_exact_child(pid: u32) -> bool {
    let Some(identity) = process_identity(pid) else {
        // The PID is already gone or a zombie: confirm with waitpid before
        // treating it as stopped.
        return reap_known_child(pid);
    };
    // SAFETY: kill only signals the PID whose identity was just read.
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
        return reap_known_child(pid);
    }
    if wait_for_reap(pid, STOP_GRACE) {
        return true;
    }
    if process_identity(pid) != Some(identity) {
        return false;
    }
    // SAFETY: same exact child identity; SIGKILL is the final bounded stop.
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    wait_for_reap(pid, Duration::from_secs(5))
}

fn reap_known_child(pid: u32) -> bool {
    let mut status = 0;
    // SAFETY: waitpid is called only for a direct child PID.
    let result = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    result == pid as libc::pid_t
        || (result < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
}

fn wait_for_reap(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let mut status = 0;
        // SAFETY: waitpid is called only for a direct child PID.
        let result = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if result == pid as libc::pid_t {
            return true;
        }
        if result < 0 {
            return false;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn process_identity(pid: u32) -> Option<(u64, u64)> {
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
    (written == size && info.pbi_pid == pid)
        .then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
}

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
    for (source, target) in descriptors {
        // SAFETY: descriptors are live in this process and targets are fixed.
        if unsafe { libc::posix_spawn_file_actions_adddup2(&mut actions, *source, *target) } != 0 {
            result = Err(ActivationError::Io(io::Error::last_os_error()));
            break;
        }
    }
    if result.is_ok() {
        for fd in 0..=2 {
            // SAFETY: stdio is inherited explicitly; the flag closes everything
            // else that is not named by a file action.
            if unsafe { libc::posix_spawn_file_actions_adddup2(&mut actions, fd, fd) } != 0 {
                result = Err(ActivationError::Io(io::Error::last_os_error()));
                break;
            }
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
        let written =
            unsafe { libc::write(file.as_raw_fd(), remaining.as_ptr().cast(), remaining.len()) };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ActivationError::Io(error));
        }
        remaining = &remaining[written as usize..];
    }
    Ok(())
}

fn read_line_timeout(file: &File, deadline: Instant) -> Result<Option<String>, ActivationError> {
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
        if line.len() > 512 {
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
    Ok(result > 0 && descriptor.revents & libc::POLLIN != 0)
}

fn valid_fd(fd: RawFd) -> bool {
    // SAFETY: fcntl only reads flags on the supplied fd.
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

fn lock_exclusive(file: &File) -> Result<(), ActivationError> {
    // SAFETY: flock only locks the live file description.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Err(ActivationError::Locked);
        }
        return Err(ActivationError::Io(error));
    }
    Ok(())
}

fn create_transaction(state_root: &Path) -> Result<(String, PathBuf), ActivationError> {
    let activation = state_root.join(ACTIVATION_DIR);
    if !activation.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&activation)
            .map_err(ActivationError::Io)?;
        sync_directory(state_root)?;
    }
    let activation = private_directory(&activation)?;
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

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, ActivationError> {
    let metadata = fs::symlink_metadata(path).map_err(ActivationError::Io)?;
    if !metadata.file_type().is_file() || metadata.len() > limit {
        return Err(ActivationError::UnsafePath);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(ActivationError::Io)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes).map_err(ActivationError::Io)?;
    if bytes.len() as u64 > limit {
        return Err(ActivationError::UnsafePath);
    }
    Ok(bytes)
}

fn copy_helper(
    installed_app: &Path,
    txn_root: &Path,
) -> Result<(PathBuf, Sha256Digest), ActivationError> {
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
        .open(&destination)
        .map_err(ActivationError::Io)?;
    file.write_all(&bytes).map_err(ActivationError::Io)?;
    sync_full(&file)?;
    let copied = read_bounded(&destination, MAX_HELPER_BYTES)?;
    if Sha256Digest::of(&copied) != digest {
        return Err(ActivationError::UnsafePath);
    }
    #[cfg(not(feature = "inplace-update-test"))]
    verify_production_helper(&destination, installed_app)?;
    Ok((destination, digest))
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
    let team = current.1.expect("checked above");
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
        } else if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            if team.replace(value.to_owned()).is_some() {
                return Err(ActivationError::Helper(
                    NativeVerificationError::IdentityUnreadable,
                ));
            }
        }
    }
    let identifier = identifier.ok_or(ActivationError::Helper(
        NativeVerificationError::IdentityUnreadable,
    ))?;
    let team = team.filter(|value| !value.is_empty() && value != "not set");
    Ok((identifier, team))
}

fn extract_app(payload: &[u8], destination: &Path) -> Result<PathBuf, ActivationError> {
    if payload.is_empty() || payload.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(ActivationError::Archive("size"));
    }
    let decoder = GzDecoder::new(Cursor::new(payload));
    let mut archive = tar::Archive::new(decoder);
    let mut members = 0_usize;
    let mut expanded = 0_u64;
    let mut seen = HashSet::new();
    let mut files = 0_usize;
    for entry in archive
        .entries()
        .map_err(|_| ActivationError::Archive("tar"))?
    {
        let mut entry = entry.map_err(|_| ActivationError::Archive("entry"))?;
        members += 1;
        if members > MAX_MEMBERS {
            return Err(ActivationError::Archive("members"));
        }
        let path = entry.path().map_err(|_| ActivationError::Archive("path"))?;
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES || path.is_absolute() {
            return Err(ActivationError::Archive("path"));
        }
        let components: Vec<&OsStr> = path
            .components()
            .map(|component| match component {
                Component::Normal(value) => Ok(value),
                _ => Err(ActivationError::Archive("components")),
            })
            .collect::<Result<_, _>>()?;
        if components.is_empty()
            || components.len() > MAX_DEPTH
            || components[0] != OsStr::new(APP_BUNDLE_NAME)
        {
            return Err(ActivationError::Archive("shape"));
        }
        if !seen.insert(bytes.to_vec()) {
            return Err(ActivationError::Archive("duplicate"));
        }
        let entry_type = entry.header().entry_type();
        let size = entry.size();
        if size > MAX_FILE_BYTES {
            return Err(ActivationError::Archive("file-size"));
        }
        expanded = expanded.saturating_add(size);
        if expanded > MAX_EXPANDED_BYTES {
            return Err(ActivationError::Archive("expanded"));
        }
        if entry_type.is_file() {
            files += 1;
        } else if !entry_type.is_dir() {
            return Err(ActivationError::Archive("type"));
        }
        if !entry
            .unpack_in(destination)
            .map_err(|_| ActivationError::Archive("unpack"))?
        {
            return Err(ActivationError::Archive("escape"));
        }
    }
    if files == 0 {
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
    Ok(())
}

fn read_record(txn_root: &Path) -> Result<TrialRecord, ActivationError> {
    let bytes = read_bounded(&txn_root.join(STATE_FILE), 16 * 1024)?;
    serde_json::from_slice(&bytes).map_err(|_| ActivationError::UnsafePath)
}

fn persist_record(txn_root: &Path, record: &TrialRecord) -> Result<(), ActivationError> {
    let bytes = serde_json::to_vec(record).map_err(|_| ActivationError::UnsafePath)?;
    if bytes.len() > 16 * 1024 {
        return Err(ActivationError::UnsafePath);
    }
    let temporary = txn_root.join(format!(".state-{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(ActivationError::Io)?;
    file.write_all(&bytes).map_err(ActivationError::Io)?;
    sync_full(&file)?;
    drop(file);
    fs::rename(&temporary, txn_root.join(STATE_FILE)).map_err(ActivationError::Io)?;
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

fn sync_full(file: &File) -> Result<(), ActivationError> {
    // SAFETY: fcntl only acts on the live file description.
    let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
    file.sync_all().map_err(ActivationError::Io)
}

fn sync_directory(path: &Path) -> Result<(), ActivationError> {
    let directory = File::open(path).map_err(ActivationError::Io)?;
    // SAFETY: fsync only acts on the live directory descriptor.
    if unsafe { libc::fsync(directory.as_raw_fd()) } != 0 {
        return Err(ActivationError::Io(io::Error::last_os_error()));
    }
    Ok(())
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

/// Whether a durable record from a prior activation still needs manual
/// recovery. Only phases after the swap are uncertain; a committed or rolled
/// back record is terminal.
pub(crate) fn recovery_required_at(state_root: &Path) -> bool {
    let activation = state_root.join(ACTIVATION_DIR);
    let Ok(entries) = fs::read_dir(&activation) else {
        return false;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        if !entry.path().join(STATE_FILE).exists() {
            continue;
        }
        let Ok(record) = read_record(&entry.path()) else {
            return true;
        };
        if matches!(
            record.phase.as_str(),
            "armed"
                | "swapping"
                | "swapped"
                | "spawned"
                | "child-stopped"
                | "rolling-back"
                | "swap-failed"
                | "recovery-required"
        ) {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct TrialRecord {
    schema: String,
    txn: String,
    phase: String,
    version: String,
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
