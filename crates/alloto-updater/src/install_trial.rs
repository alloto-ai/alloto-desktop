//! Trial install seam: scoped staging, previous-version retention, and
//! synthetic startup failure/rollback.
//!
//! # What this is
//!
//! A filesystem state machine used to prove the *transaction shape* before any
//! real installer or application activation exists:
//!
//! 1. [`InstallTrial::stage`] takes only a [`VerifiedUpdate`] and writes its
//!    exact bytes into a scoped trial root, leaving the active version and its
//!    payload untouched (the previous version is retained). A version that is
//!    not strictly newer than the active one is refused, so a delayed download
//!    can never downgrade or re-stage the active release.
//! 2. macOS: [`InstallTrial::confirm_startup`] re-verifies the staged payload on
//!    disk before promoting it, and records the previously active version as
//!    `previous` (retained until explicitly discarded).
//! 3. macOS: [`InstallTrial::rollback_failed_startup`] clears the pending
//!    install and leaves the active version exactly as it was, so the same
//!    verified update can be retried.
//! 4. Windows: staging is verified, but the outcome is an
//!    [`ExplicitHandoff`] only. Startup verification and transactional rollback
//!    are not proven there, so both operations fail with
//!    [`TrialError::PlatformTransactionsUnproven`] instead of claiming support.
//!
//! # Serialization
//!
//! One [`InstallTrial`] handle owns its root for its whole lifetime through an
//! exclusive advisory lock file (`.install-trial.lock`). A second handle cannot
//! open the same root while the first lives; it fails closed with
//! [`TrialError::Locked`]. A crashed process releases the operating-system lock
//! when its handle closes.
//!
//! # Durability and failure ordering
//!
//! State transitions build the next state, write it durably, and only then
//! update the in-memory state. A write error is treated as ambiguous: the state
//! file is read back, and the in-memory state becomes whatever is durable (or is
//! left unchanged if that cannot be read). Never does memory claim a transition
//! that was not written.
//!
//! The state file is replaced atomically. On Unix the directory entry is
//! flushed too. On Windows the temporary file is flushed and the rename is
//! atomic, but std offers no directory flush, so directory-entry durability
//! across a crash is **not proven** there. Do not claim it.
//!
//! # Scoping
//!
//! Every write and remove stays inside the trial root. Paths are re-checked with
//! no-follow metadata: the root, the `payloads` directory, each version
//! directory, and the state/lock files must be plain files or directories, never
//! symlinks. A symlink or other unexpected object fails closed with
//! [`TrialError::ScopeViolation`]; nothing outside the root is read, replaced, or
//! removed. A failed startup keeps the failed version's payload so the same
//! verified update can be retried; pruning it is the caller's decision.
//!
//! The trial never touches the catalog acceptance record. Rolling back or
//! dropping an install therefore cannot clear the durable manifest identity, and
//! the same catalog is still checked for staleness on the next run.
//!
//! # What this is not
//!
//! This module never executes an installer, elevates privileges, launches a
//! process, writes to a real application bundle, or activates a release. A
//! caller still owns installation. The trial root is a dedicated directory
//! created by [`InstallTrial::create`], never a user or system application
//! directory, and every operation stays inside it.

use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{MAX_ARTIFACT_BYTES, Os, Sha256Digest, VerifiedUpdate, fsutil};

/// Exact schema string of the trial state file.
pub const TRIAL_STATE_SCHEMA: &str = "alloto-desktop-install-trial/v1";

/// Maximum accepted trial state file size.
pub const MAX_TRIAL_STATE_BYTES: usize = 16 * 1024;

const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = ".install-trial.lock";
const PAYLOAD_DIRECTORY: &str = "payloads";

/// One recorded version and the identity of its staged payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialVersion {
    pub version: Version,
    pub sha256: Sha256Digest,
}

/// A staged but not yet confirmed install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingInstall {
    pub version: Version,
    pub sha256: Sha256Digest,
    pub generation: u64,
    pub os: Os,
    pub file_name: String,
    pub size: u64,
}

impl PendingInstall {
    fn matches(&self, update: &VerifiedUpdate) -> bool {
        let plan = update.plan();
        let artifact = plan.artifact();
        self.version == *plan.version()
            && self.sha256 == artifact.sha256
            && self.generation == plan.generation()
            && self.os == artifact.os
            && self.file_name == artifact.file_name
            && self.size == artifact.size
    }
}

/// The persisted trial state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrialState {
    /// The version the application is known to be running.
    pub active: Option<TrialVersion>,
    /// The previously active version, retained after a verified startup.
    pub previous: Option<TrialVersion>,
    /// A staged install waiting for startup verification.
    pub pending: Option<PendingInstall>,
}

/// A macOS install staged into the trial root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedInstall {
    pub version: Version,
    pub generation: u64,
    pub file_name: String,
    pub payload_path: PathBuf,
    pub size: u64,
    pub sha256: Sha256Digest,
    /// The exact same verified update was already staged.
    pub already_staged: bool,
}

/// A verified Windows payload for an explicit handoff.
///
/// No activation or rollback is implied. The caller must perform and verify the
/// installation itself until a transaction is proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplicitHandoff {
    pub os: Os,
    pub version: Version,
    pub generation: u64,
    pub file_name: String,
    pub payload_path: PathBuf,
    pub size: u64,
    pub sha256: Sha256Digest,
}

/// The result of staging one verified update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageOutcome {
    /// macOS: staged for a transaction that can still be confirmed or rolled
    /// back by this trial.
    Staged(StagedInstall),
    /// Windows: verified bytes plus an explicit handoff; no transaction is
    /// claimed.
    HandoffOnly(ExplicitHandoff),
}

/// A verified startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupConfirmation {
    pub active: TrialVersion,
    /// The version that was active before this startup; retained on disk.
    pub previous_retained: Option<TrialVersion>,
}

/// A rolled-back startup attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackOutcome {
    /// The version that remains active.
    pub restored: Option<TrialVersion>,
    /// The pending install that was cleared. Its payload is retained so the
    /// same verified update can be retried.
    pub cleared_pending: PendingInstall,
}

/// A failure in the trial install seam.
#[derive(Debug, Error)]
pub enum TrialError {
    #[error("install trial I/O failed: {0}")]
    Io(#[source] io::Error),

    #[error("install trial root already exists: {path}")]
    RootExists { path: PathBuf },

    #[error("install trial root is missing: {path}")]
    MissingRoot { path: PathBuf },

    #[error("install trial root is not a plain directory: {path}")]
    InvalidRoot { path: PathBuf },

    #[error("path is outside the scoped trial layout: {path}: {reason}")]
    ScopeViolation { path: PathBuf, reason: &'static str },

    #[error("another install trial handle owns this root: {path}")]
    Locked { path: PathBuf },

    #[error("install trial state is corrupt: {reason}")]
    Corrupt { reason: &'static str },

    #[error("another install is already pending: {version}")]
    PendingConflict { version: String },

    #[error("update version {attempted} is not newer than the active version {active}")]
    NotNewer { active: Version, attempted: Version },

    #[error("no install is pending")]
    NoPendingInstall,

    #[error("the staged payload does not match the verified update: {reason}")]
    PayloadMismatch { reason: &'static str },

    #[error("{os} install transactions are not proven in this trial: {reason}")]
    PlatformTransactionsUnproven { os: Os, reason: &'static str },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateWire {
    schema: String,
    active: Option<VersionWire>,
    previous: Option<VersionWire>,
    pending: Option<PendingWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionWire {
    version: Version,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingWire {
    version: Version,
    sha256: String,
    generation: u64,
    os: Os,
    file_name: String,
    size: u64,
}

/// A scoped trial root and its state.
///
/// `create` refuses an existing path (including a symlink) and makes the new
/// directory owner-only on Unix. `open` refuses a symlink or non-directory. The
/// handle holds an exclusive advisory lock for its lifetime; a second handle for
/// the same root fails with [`TrialError::Locked`].
#[derive(Debug)]
pub struct InstallTrial {
    root: PathBuf,
    state: TrialState,
    /// Held for the handle's lifetime; dropping it releases the root lock.
    _lock: RootLock,
}

impl InstallTrial {
    /// Create a new, empty trial root.
    pub fn create(root: &Path) -> Result<Self, TrialError> {
        match fs::create_dir(root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(TrialError::RootExists {
                    path: root.to_path_buf(),
                });
            }
            Err(error) => return Err(TrialError::Io(error)),
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700)).map_err(TrialError::Io)?;
        }

        let lock = acquire_lock(root)?;
        let mut trial = Self {
            root: root.to_path_buf(),
            state: TrialState::default(),
            _lock: lock,
        };
        trial.persist(TrialState::default())?;
        Ok(trial)
    }

    /// Open an existing trial root.
    pub fn open(root: &Path) -> Result<Self, TrialError> {
        ensure_plain_directory(
            root,
            TrialError::MissingRoot {
                path: root.to_path_buf(),
            },
        )?;

        let lock = acquire_lock(root)?;
        let state = read_state(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            state,
            _lock: lock,
        })
    }

    pub fn state(&self) -> &TrialState {
        &self.state
    }

    /// The path a staged payload occupies.
    pub fn payload_path(&self, version: &Version, file_name: &str) -> PathBuf {
        self.root
            .join(PAYLOAD_DIRECTORY)
            .join(version.to_string())
            .join(file_name)
    }

    /// Stage a verified update into this scoped root.
    ///
    /// The update version must be strictly newer than the active version; an
    /// older or equal version is refused so a delayed download cannot downgrade
    /// or replace the active release. The active version and its payload are
    /// never modified. A matching pending install is an idempotent retry unless
    /// its on-disk payload no longer verifies, in which case the exact verified
    /// bytes are rewritten.
    pub fn stage(&mut self, update: &VerifiedUpdate) -> Result<StageOutcome, TrialError> {
        self.ensure_root()?;

        let plan = update.plan();
        let artifact = plan.artifact();

        if let Some(active) = &self.state.active
            && plan.version() <= &active.version
        {
            return Err(TrialError::NotNewer {
                active: active.version.clone(),
                attempted: plan.version().clone(),
            });
        }

        if let Some(pending) = self.state.pending.clone() {
            if !pending.matches(update) {
                return Err(TrialError::PendingConflict {
                    version: pending.version.to_string(),
                });
            }
            let payload_path = self.payload_path(&pending.version, &pending.file_name);
            if self
                .verify_payload_file(&payload_path, pending.size, pending.sha256)
                .is_ok()
            {
                // Re-write even for an exact retry: a previous write may have
                // been lost or its durability ambiguous, and the caller is
                // asking for this pending install to be established.
                self.persist(self.state.clone())?;
                return Ok(self.outcome(&pending, true));
            }
        }

        self.ensure_payload_directory(plan.version())?;
        let payload_path = self.payload_path(plan.version(), &artifact.file_name);
        fsutil::write_atomic(&payload_path, update.bytes()).map_err(TrialError::Io)?;
        self.verify_payload_file(&payload_path, artifact.size, artifact.sha256)?;

        let pending = PendingInstall {
            version: plan.version().clone(),
            sha256: artifact.sha256,
            generation: plan.generation(),
            os: artifact.os,
            file_name: artifact.file_name.clone(),
            size: artifact.size,
        };
        let mut next = self.state.clone();
        next.pending = Some(pending.clone());
        self.persist(next)?;
        Ok(self.outcome(&pending, false))
    }

    /// Promote the pending install after the caller observed a verified
    /// startup.
    ///
    /// macOS only. The staged payload is re-verified on disk first; a tampered
    /// payload fails closed and leaves the trial pending.
    pub fn confirm_startup(&mut self) -> Result<StartupConfirmation, TrialError> {
        self.ensure_root()?;

        let pending = self.pending()?;
        require_transaction_support(pending.os)?;

        let payload_path = self.payload_path(&pending.version, &pending.file_name);
        self.verify_payload_file(&payload_path, pending.size, pending.sha256)?;

        let active = TrialVersion {
            version: pending.version.clone(),
            sha256: pending.sha256,
        };
        let mut next = self.state.clone();
        let previous = next.active.replace(active.clone());
        next.previous = previous.clone();
        next.pending = None;
        self.persist(next)?;

        Ok(StartupConfirmation {
            active,
            previous_retained: previous,
        })
    }

    /// Clear a pending install after the new version failed to start.
    ///
    /// macOS only. The active version is never changed and its payload is never
    /// removed, so the application keeps running the version it had. The failed
    /// payload is retained so the same verified update can be retried.
    pub fn rollback_failed_startup(&mut self) -> Result<RollbackOutcome, TrialError> {
        self.ensure_root()?;

        let pending = self.pending()?;
        require_transaction_support(pending.os)?;

        let mut next = self.state.clone();
        next.pending = None;
        self.persist(next)?;

        Ok(RollbackOutcome {
            restored: self.state.active.clone(),
            cleared_pending: pending,
        })
    }

    /// Remove the retained previous version's payload.
    ///
    /// macOS only in practice; on Windows no previous version is recorded, so
    /// this returns `None`. The active version is never removed.
    ///
    /// The previous reference is cleared and persisted **before** the payload is
    /// removed, so a crash or a refused removal can never leave a duplicate
    /// previous reference behind. A symlinked or non-directory payload path is
    /// refused and nothing outside the root is removed.
    pub fn discard_previous(&mut self) -> Result<Option<TrialVersion>, TrialError> {
        self.ensure_root()?;

        let Some(previous) = self.state.previous.clone() else {
            return Ok(None);
        };
        if self
            .state
            .active
            .as_ref()
            .is_some_and(|active| active.version == previous.version)
        {
            return Err(TrialError::Corrupt {
                reason: "previous version equals the active version",
            });
        }

        let mut next = self.state.clone();
        next.previous = None;
        self.persist(next)?;

        self.remove_payload_directory(&previous.version)?;
        Ok(Some(previous))
    }

    fn pending(&self) -> Result<PendingInstall, TrialError> {
        self.state
            .pending
            .clone()
            .ok_or(TrialError::NoPendingInstall)
    }

    fn outcome(&self, pending: &PendingInstall, already_staged: bool) -> StageOutcome {
        let payload_path = self.payload_path(&pending.version, &pending.file_name);
        match pending.os {
            Os::Macos => StageOutcome::Staged(StagedInstall {
                version: pending.version.clone(),
                generation: pending.generation,
                file_name: pending.file_name.clone(),
                payload_path,
                size: pending.size,
                sha256: pending.sha256,
                already_staged,
            }),
            Os::Windows => StageOutcome::HandoffOnly(ExplicitHandoff {
                os: pending.os,
                version: pending.version.clone(),
                generation: pending.generation,
                file_name: pending.file_name.clone(),
                payload_path,
                size: pending.size,
                sha256: pending.sha256,
            }),
        }
    }

    fn ensure_root(&self) -> Result<(), TrialError> {
        let metadata = fs::symlink_metadata(&self.root).map_err(TrialError::Io)?;
        if !metadata.file_type().is_dir() {
            return Err(TrialError::InvalidRoot {
                path: self.root.clone(),
            });
        }
        Ok(())
    }

    fn ensure_payload_directory(&self, version: &Version) -> Result<(), TrialError> {
        let payloads = self.root.join(PAYLOAD_DIRECTORY);
        ensure_plain_directory(
            &payloads,
            TrialError::ScopeViolation {
                path: payloads.clone(),
                reason: "the payload directory is not a plain directory",
            },
        )?;
        let version_directory = payloads.join(version.to_string());
        ensure_plain_directory(
            &version_directory,
            TrialError::ScopeViolation {
                path: version_directory.clone(),
                reason: "the version directory is not a plain directory",
            },
        )
    }

    fn remove_payload_directory(&self, version: &Version) -> Result<(), TrialError> {
        let directory = self.root.join(PAYLOAD_DIRECTORY).join(version.to_string());
        let metadata = match fs::symlink_metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(TrialError::Io(error)),
        };
        if !metadata.file_type().is_dir() {
            return Err(TrialError::ScopeViolation {
                path: directory,
                reason: "refusing to remove a non-directory or symlinked payload path",
            });
        }
        fs::remove_dir_all(&directory).map_err(TrialError::Io)
    }

    fn verify_payload_file(
        &self,
        path: &Path,
        expected_size: u64,
        expected_sha256: Sha256Digest,
    ) -> Result<(), TrialError> {
        let limit = usize::try_from(expected_size).map_err(|_| TrialError::PayloadMismatch {
            reason: "payload size does not fit this platform",
        })?;
        let bytes = match fsutil::read_bounded(path, limit) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(TrialError::PayloadMismatch {
                    reason: "staged payload is missing",
                });
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                return Err(TrialError::ScopeViolation {
                    path: path.to_path_buf(),
                    reason: "the staged payload is not a regular file",
                });
            }
            Err(error) => return Err(TrialError::Io(error)),
        };
        if bytes.len() as u64 != expected_size {
            return Err(TrialError::PayloadMismatch {
                reason: "staged payload size differs from the verified plan",
            });
        }
        if Sha256Digest::of(&bytes) != expected_sha256 {
            return Err(TrialError::PayloadMismatch {
                reason: "staged payload digest differs from the verified plan",
            });
        }
        Ok(())
    }

    /// Write the next state durably, then adopt it in memory.
    ///
    /// A write error is ambiguous (the rename may have landed). The state file is
    /// read back: if it now equals `next`, the transition is treated as
    /// committed; otherwise memory becomes the durable value and the error is
    /// returned.
    fn persist(&mut self, next: TrialState) -> Result<(), TrialError> {
        let bytes = state_bytes(&next)?;
        match fsutil::write_atomic(&self.root.join(STATE_FILE), &bytes) {
            Ok(()) => {
                self.state = next;
                Ok(())
            }
            Err(error) => match read_state(&self.root) {
                Ok(durable) if durable == next => {
                    self.state = durable;
                    Ok(())
                }
                Ok(durable) => {
                    self.state = durable;
                    Err(TrialError::Io(error))
                }
                Err(_) => Err(TrialError::Io(error)),
            },
        }
    }
}

fn state_bytes(state: &TrialState) -> Result<Vec<u8>, TrialError> {
    let wire = StateWire {
        schema: TRIAL_STATE_SCHEMA.to_owned(),
        active: state.active.as_ref().map(version_wire),
        previous: state.previous.as_ref().map(version_wire),
        pending: state.pending.as_ref().map(|pending| PendingWire {
            version: pending.version.clone(),
            sha256: pending.sha256.to_hex(),
            generation: pending.generation,
            os: pending.os,
            file_name: pending.file_name.clone(),
            size: pending.size,
        }),
    };
    let mut bytes = serde_json::to_vec(&wire).map_err(|_| {
        TrialError::Io(io::Error::other(
            "could not serialize the install trial state",
        ))
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn version_wire(version: &TrialVersion) -> VersionWire {
    VersionWire {
        version: version.version.clone(),
        sha256: version.sha256.to_hex(),
    }
}

#[derive(Debug)]
struct RootLock {
    file: fs::File,
    canonical_root: PathBuf,
}

impl Drop for RootLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        let mut registry = active_roots()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.remove(&self.canonical_root);
    }
}

fn active_roots() -> &'static Mutex<HashSet<PathBuf>> {
    static ACTIVE_ROOTS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    ACTIVE_ROOTS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Take the root for this handle's lifetime.
///
/// A process-wide registry refuses a second handle in the same process on every
/// platform; the advisory lock file additionally excludes other processes. Both
/// are released when the handle drops.
fn acquire_lock(root: &Path) -> Result<RootLock, TrialError> {
    let canonical_root = fs::canonicalize(root).map_err(TrialError::Io)?;
    {
        let mut registry = active_roots()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !registry.insert(canonical_root.clone()) {
            return Err(TrialError::Locked {
                path: root.join(LOCK_FILE),
            });
        }
    }

    let outcome = (|| -> Result<fs::File, TrialError> {
        let path = root.join(LOCK_FILE);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(TrialError::ScopeViolation {
                    path,
                    reason: "the trial lock is not a plain file (symlinks are not followed)",
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(TrialError::Io(error)),
        }

        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(TrialError::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(fs::TryLockError::WouldBlock) => Err(TrialError::Locked { path }),
            Err(fs::TryLockError::Error(error)) => Err(TrialError::Io(error)),
        }
    })();

    match outcome {
        Ok(file) => Ok(RootLock {
            file,
            canonical_root,
        }),
        Err(error) => {
            let mut registry = active_roots()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            registry.remove(&canonical_root);
            Err(error)
        }
    }
}

/// Require an existing plain directory, or create one when `missing` describes
/// a missing path.
fn ensure_plain_directory(path: &Path, missing: TrialError) -> Result<(), TrialError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(()),
        Ok(_) => Err(TrialError::ScopeViolation {
            path: path.to_path_buf(),
            reason: "path is not a plain directory (symlinks are not followed)",
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => match missing {
            TrialError::MissingRoot { .. } => Err(missing),
            _ => {
                fs::create_dir(path).map_err(|error| {
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        TrialError::ScopeViolation {
                            path: path.to_path_buf(),
                            reason: "path appeared concurrently and is not a plain directory",
                        }
                    } else {
                        TrialError::Io(error)
                    }
                })?;
                let metadata = fs::symlink_metadata(path).map_err(TrialError::Io)?;
                if metadata.file_type().is_dir() {
                    Ok(())
                } else {
                    Err(TrialError::ScopeViolation {
                        path: path.to_path_buf(),
                        reason: "path is not a plain directory after creation",
                    })
                }
            }
        },
        Err(error) => Err(TrialError::Io(error)),
    }
}

fn require_transaction_support(os: Os) -> Result<(), TrialError> {
    match os {
        Os::Macos => Ok(()),
        Os::Windows => Err(TrialError::PlatformTransactionsUnproven {
            os,
            reason: "startup verification and transactional rollback are not proven; use the verified staging handoff",
        }),
    }
}

fn read_state(root: &Path) -> Result<TrialState, TrialError> {
    let path = root.join(STATE_FILE);
    let bytes =
        fsutil::read_bounded(&path, MAX_TRIAL_STATE_BYTES).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => TrialError::Corrupt {
                reason: "state file is missing",
            },
            io::ErrorKind::InvalidInput => TrialError::ScopeViolation {
                path: path.clone(),
                reason: "the state file is not a regular file",
            },
            _ => TrialError::Io(error),
        })?;
    if bytes.len() > MAX_TRIAL_STATE_BYTES {
        return Err(TrialError::Corrupt {
            reason: "exceeds the 16384-byte limit",
        });
    }

    let wire: StateWire = serde_json::from_slice(&bytes).map_err(|_| TrialError::Corrupt {
        reason: "is not valid JSON for the install trial schema",
    })?;
    if wire.schema != TRIAL_STATE_SCHEMA {
        return Err(TrialError::Corrupt {
            reason: "schema mismatch",
        });
    }

    let state = TrialState {
        active: wire.active.as_ref().map(version_from_wire).transpose()?,
        previous: wire.previous.as_ref().map(version_from_wire).transpose()?,
        pending: wire.pending.as_ref().map(pending_from_wire).transpose()?,
    };

    if let (Some(active), Some(previous)) = (&state.active, &state.previous)
        && active.version == previous.version
    {
        return Err(TrialError::Corrupt {
            reason: "previous version equals the active version",
        });
    }
    if let Some(active) = &state.active
        && let Some(pending) = &state.pending
        && active.version == pending.version
    {
        return Err(TrialError::Corrupt {
            reason: "pending version equals the active version",
        });
    }

    Ok(state)
}

fn version_from_wire(wire: &VersionWire) -> Result<TrialVersion, TrialError> {
    validate_version(&wire.version)?;
    let sha256 = Sha256Digest::from_hex(&wire.sha256).map_err(|_| TrialError::Corrupt {
        reason: "payload digest is not 64 lowercase hexadecimal characters",
    })?;
    Ok(TrialVersion {
        version: wire.version.clone(),
        sha256,
    })
}

fn pending_from_wire(wire: &PendingWire) -> Result<PendingInstall, TrialError> {
    validate_version(&wire.version)?;
    if wire.generation == 0 {
        return Err(TrialError::Corrupt {
            reason: "pending generation is zero",
        });
    }
    if wire.size == 0 || wire.size > MAX_ARTIFACT_BYTES {
        return Err(TrialError::Corrupt {
            reason: "pending payload size is out of bounds",
        });
    }
    if !is_safe_file_name(&wire.file_name) {
        return Err(TrialError::Corrupt {
            reason: "pending file name is unsafe",
        });
    }
    let sha256 = Sha256Digest::from_hex(&wire.sha256).map_err(|_| TrialError::Corrupt {
        reason: "payload digest is not 64 lowercase hexadecimal characters",
    })?;
    Ok(PendingInstall {
        version: wire.version.clone(),
        sha256,
        generation: wire.generation,
        os: wire.os,
        file_name: wire.file_name.clone(),
        size: wire.size,
    })
}

fn validate_version(version: &Version) -> Result<(), TrialError> {
    if !version.pre.is_empty() || !version.build.is_empty() {
        return Err(TrialError::Corrupt {
            reason: "version is not a stable SemVer release",
        });
    }
    Ok(())
}

fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}
