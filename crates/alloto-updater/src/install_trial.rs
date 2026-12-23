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
//! 4. For Windows targets on a supported storage host, staging writes the
//!    verified bytes and returns an [`ExplicitHandoff`] only. Startup
//!    confirmation and rollback are not proven for that target, so both
//!    operations fail with [`TrialError::PlatformTransactionsUnproven`]
//!    instead of claiming support. On Windows hosts, durable scoped writes
//!    fail closed with `Unsupported` until non-elevated directory-entry
//!    durability has a hosted native proof.
//!
//! # Serialization
//!
//! One [`InstallTrial`] handle locks its root directory for its whole lifetime.
//! A second handle cannot open the same directory while the first lives; it
//! fails with [`TrialError::Locked`]. A crashed process releases the advisory
//! lock when its handle closes.
//!
//! # Durability and failure ordering
//!
//! State transitions flush the new record and its directory entry before
//! adopting the new state. A write error is returned even if the new state is
//! visible. The handle retains its last confirmed snapshot and must be reopened
//! before any further mutation. A previous payload is never removed after a
//! failed state write; a failure may leave an orphan payload.
//!
//! # Scoping
//!
//! Unix scoped I/O uses the locked directory descriptor and resolves one
//! component at a time without following links. Windows scoped I/O opens
//! retained NT directory handles from the local fixed volume's device root
//! without following reparse points, pins local NTFS with persistent ACLs, and
//! creates owner-only protected DACLs. The atomic temp-write/flush/handle-
//! relative rename plus post-rename directory flush and parent-entry flush for
//! new directories are implemented but gated fail-closed: public Windows
//! documentation does not establish non-elevated directory-entry durability,
//! so durable writes return `Unsupported` on Windows hosts until a hosted
//! native proof is recorded. Other hosts where scoped storage is not
//! implemented also return `Unsupported`; [`VerifiedUpdate`] still provides
//! the inert, verified bytes in memory. A failed startup keeps the failed
//! payload so the update can be retried.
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
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
};

use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    MAX_ARTIFACT_BYTES, Os, Sha256Digest, VerifiedUpdate,
    fsutil::{self, ScopedDir},
};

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

    #[error("install trial state write failed; reopen the root before retrying")]
    ReopenRequired,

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
    directory: ScopedDir,
    state: TrialState,
    reopen_required: bool,
    /// Also keep the sidecar locked for compatibility with old handles.
    _lock: fs::File,
}

impl InstallTrial {
    /// Create a new, empty trial root.
    pub fn create(root: &Path) -> Result<Self, TrialError> {
        let root = std::path::absolute(root).map_err(TrialError::Io)?;
        let name = root
            .file_name()
            .ok_or_else(|| TrialError::InvalidRoot { path: root.clone() })?;
        let parent_path = fsutil::parent_directory(&root);
        let parent =
            ScopedDir::open(parent_path).map_err(|error| scoped_error(parent_path, error))?;
        let directory = match parent.create_child(name) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(TrialError::RootExists { path: root });
            }
            Err(error) => return Err(scoped_error(&root, error)),
        };
        Self::create_in(root, &parent, directory)
    }

    fn create_in(
        root: PathBuf,
        parent: &ScopedDir,
        directory: ScopedDir,
    ) -> Result<Self, TrialError> {
        let lock = acquire_lock(&directory, &root)?;
        parent.sync().map_err(TrialError::Io)?;
        let mut trial = Self {
            root,
            directory,
            state: TrialState::default(),
            reopen_required: false,
            _lock: lock,
        };
        trial.persist(TrialState::default())?;
        Ok(trial)
    }

    /// Open an existing trial root.
    pub fn open(root: &Path) -> Result<Self, TrialError> {
        let root = std::path::absolute(root).map_err(TrialError::Io)?;
        if root.file_name().is_none() {
            return Err(TrialError::InvalidRoot { path: root });
        }
        let directory = open_root(&root)?;
        Self::open_in(root, directory)
    }

    fn open_in(root: PathBuf, directory: ScopedDir) -> Result<Self, TrialError> {
        let lock = acquire_lock(&directory, &root)?;
        let state = read_state(&directory, &root)?;
        Ok(Self {
            root,
            directory,
            state,
            reopen_required: false,
            _lock: lock,
        })
    }

    pub(crate) fn open_or_create_private_at(
        parent: &ScopedDir,
        parent_path: &Path,
        name: &OsStr,
    ) -> Result<Self, TrialError> {
        let root = parent_path.join(name);
        let path_error = |error: io::Error| {
            if error.kind() == io::ErrorKind::InvalidInput {
                TrialError::InvalidRoot { path: root.clone() }
            } else {
                scoped_error(&root, error)
            }
        };
        let (dir, created) = match parent.child(name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match parent.create_child(name) {
                    Ok(dir) => (dir, true),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        (parent.child(name).map_err(path_error)?, false)
                    }
                    Err(error) => return Err(path_error(error)),
                }
            }
            result => (result.map_err(path_error)?, false),
        };
        dir.verify_private(&root).map_err(path_error)?;
        if created {
            Self::create_in(root, parent, dir)
        } else {
            Self::open_in(root, dir)
        }
    }

    /// Last accepted snapshot, not a read-back of a failed write.
    pub fn state(&self) -> &TrialState {
        &self.state
    }

    /// Absolute display path, not a capability for opening a verified file.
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
        self.ensure_usable()?;

        let plan = update.plan();
        let artifact = plan.artifact();

        self.require_newer(plan.version())?;

        if let Some(pending) = &self.state.pending
            && !pending.matches(update)
        {
            return Err(TrialError::PendingConflict {
                version: pending.version.to_string(),
            });
        }

        let (payloads, directory) = self.payload_directory(plan.version(), true)?;
        let payload_path = self.payload_path(plan.version(), &artifact.file_name);
        let already_staged = if self.state.pending.is_some() {
            match verify_payload_file(&directory, &payload_path, artifact.size, artifact.sha256) {
                Ok(()) => true,
                Err(TrialError::PayloadMismatch { .. } | TrialError::ScopeViolation { .. }) => {
                    false
                }
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        if !already_staged {
            directory
                .write_atomic(OsStr::new(&artifact.file_name), update.bytes())
                .map_err(|error| scoped_error(&payload_path, error))?;
            verify_payload_file(&directory, &payload_path, artifact.size, artifact.sha256)?;
        }
        payloads.sync().map_err(TrialError::Io)?;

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
        Ok(self.outcome(&pending, already_staged))
    }

    /// Promote the pending install after the caller observed a verified
    /// startup.
    ///
    /// macOS only. The staged payload is re-verified on disk first; a tampered
    /// payload fails closed and leaves the trial pending.
    pub fn confirm_startup(&mut self) -> Result<StartupConfirmation, TrialError> {
        self.ensure_usable()?;

        let pending = self.pending()?;
        require_transaction_support(pending.os)?;
        self.require_newer(&pending.version)?;

        let payload_path = self.payload_path(&pending.version, &pending.file_name);
        let (payloads, directory) = self.payload_directory(&pending.version, false).map_err(|error| {
            if matches!(&error, TrialError::Io(source) if source.kind() == io::ErrorKind::NotFound) {
                TrialError::PayloadMismatch { reason: "staged payload directory is missing" }
            } else {
                error
            }
        })?;
        verify_payload_file(&directory, &payload_path, pending.size, pending.sha256)?;
        payloads.sync().map_err(TrialError::Io)?;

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
        self.ensure_usable()?;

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
    /// Only macOS promotion records a previous version. The active or pending
    /// version is never removed.
    ///
    /// The cleared previous reference is flushed **before** the payload is
    /// removed. Refused or interrupted cleanup may leave an orphan. Cleanup
    /// never descends into a nested directory or follows a symlink.
    pub fn discard_previous(&mut self) -> Result<Option<TrialVersion>, TrialError> {
        self.ensure_usable()?;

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
        if self
            .state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.version == previous.version)
        {
            return Err(TrialError::Corrupt {
                reason: "previous version is also pending",
            });
        }

        // A Windows target never authorizes deletion, even with a restored state.
        if let Some(pending) = &self.state.pending {
            require_transaction_support(pending.os)?;
        }

        let mut next = self.state.clone();
        next.previous = None;
        self.persist(next)?;

        let path = self.root.join(PAYLOAD_DIRECTORY);
        match self.directory.child(OsStr::new(PAYLOAD_DIRECTORY)) {
            Ok(payloads) => payloads
                .remove_payload_directory(OsStr::new(&previous.version.to_string()))
                .map_err(|error| scoped_error(&path.join(previous.version.to_string()), error))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(scoped_error(&path, error)),
        }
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

    fn ensure_usable(&self) -> Result<(), TrialError> {
        if self.reopen_required {
            return Err(TrialError::ReopenRequired);
        }
        // The path is only for display. Never switch I/O to the newly opened handle.
        let current = open_root(&self.root)?;
        if !self
            .directory
            .same_directory(&current)
            .map_err(TrialError::Io)?
        {
            return Err(TrialError::ScopeViolation {
                path: self.root.clone(),
                reason: "the trial root no longer names the locked directory",
            });
        }
        Ok(())
    }

    fn require_newer(&self, version: &Version) -> Result<(), TrialError> {
        if let Some(active) = &self.state.active
            && version <= &active.version
        {
            return Err(TrialError::NotNewer {
                active: active.version.clone(),
                attempted: version.clone(),
            });
        }
        Ok(())
    }

    fn payload_directory(
        &self,
        version: &Version,
        create: bool,
    ) -> Result<(ScopedDir, ScopedDir), TrialError> {
        let open = |parent: &ScopedDir, path: &Path, name: &OsStr| {
            match parent.child(name) {
                Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                    parent.create_child(name)
                }
                result => result,
            }
            .map_err(|error| scoped_error(path, error))
        };
        let path = self.root.join(PAYLOAD_DIRECTORY);
        let payloads = open(&self.directory, &path, OsStr::new(PAYLOAD_DIRECTORY))?;
        let version = version.to_string();
        let directory = open(&payloads, &path.join(&version), OsStr::new(&version))?;
        Ok((payloads, directory))
    }

    fn persist(&mut self, next: TrialState) -> Result<(), TrialError> {
        let bytes = state_bytes(&next)?;
        let name = OsStr::new(STATE_FILE);
        if let Err(error) = self
            .directory
            .check_regular_or_missing(name)
            .and_then(|()| self.directory.write_atomic(name, &bytes))
        {
            self.reopen_required = true;
            return Err(scoped_error(&self.root.join(name), error));
        }
        self.state = next;
        Ok(())
    }
}

fn verify_payload_file(
    directory: &ScopedDir,
    path: &Path,
    expected_size: u64,
    expected_sha256: Sha256Digest,
) -> Result<(), TrialError> {
    let limit = usize::try_from(expected_size).map_err(|_| TrialError::PayloadMismatch {
        reason: "payload size does not fit this platform",
    })?;
    let file = directory
        .open_regular_writable(path.file_name().expect("validated payload name"))
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                TrialError::PayloadMismatch {
                    reason: "staged payload is missing",
                }
            } else {
                scoped_error(path, error)
            }
        })?;
    let bytes = fsutil::read_bounded(&file, limit).map_err(TrialError::Io)?;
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
    // A visible payload from an earlier failed sync is not evidence of durability.
    file.sync_all().map_err(TrialError::Io)?;
    directory.sync().map_err(TrialError::Io)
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

fn acquire_lock(directory: &ScopedDir, root: &Path) -> Result<fs::File, TrialError> {
    let path = root.join(LOCK_FILE);
    let lock = |file: &fs::File| match file.try_lock() {
        Ok(()) => Ok(()),
        Err(fs::TryLockError::WouldBlock) => Err(TrialError::Locked { path: path.clone() }),
        Err(fs::TryLockError::Error(error)) => Err(TrialError::Io(error)),
    };
    // On Unix the directory descriptor itself is locked so replacing the
    // sidecar cannot release the root. Windows cannot byte-range lock a
    // directory handle; the retained sidecar lock and the no-reparse root
    // identity check in `ensure_usable` carry the same guarantee there.
    #[cfg(unix)]
    lock(directory.file())?;
    let sidecar = directory
        .open_regular(OsStr::new(LOCK_FILE), true)
        .map_err(|error| scoped_error(&path, error))?;
    lock(&sidecar)?;
    Ok(sidecar)
}

fn scoped_error(path: &Path, error: io::Error) -> TrialError {
    if error.kind() == io::ErrorKind::InvalidInput {
        TrialError::ScopeViolation {
            path: path.to_path_buf(),
            reason: "invalid component, link, or unexpected file type",
        }
    } else {
        TrialError::Io(error)
    }
}

fn open_root(root: &Path) -> Result<ScopedDir, TrialError> {
    ScopedDir::open(root).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            TrialError::MissingRoot {
                path: root.to_path_buf(),
            }
        } else {
            scoped_error(root, error)
        }
    })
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

fn read_state(directory: &ScopedDir, root: &Path) -> Result<TrialState, TrialError> {
    let path = root.join(STATE_FILE);
    let file = directory
        .open_regular(OsStr::new(STATE_FILE), false)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => TrialError::Corrupt {
                reason: "state file is missing",
            },
            _ => scoped_error(&path, error),
        })?;
    let bytes = fsutil::read_bounded(&file, MAX_TRIAL_STATE_BYTES).map_err(TrialError::Io)?;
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    /// A sibling test that spawns a subprocess forks this process first, so the
    /// child briefly inherits the advisory lock fd until it execs and CLOEXEC
    /// closes it. Wait for that release instead of treating it as a leaked lock.
    fn reopen_after_inherited_fork(path: &Path) -> InstallTrial {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match InstallTrial::open(path) {
                Ok(trial) => return trial,
                Err(TrialError::Locked { .. }) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("reopen after drop failed: {error}"),
            }
        }
    }

    #[test]
    fn a_visible_clear_after_failed_sync_never_authorizes_payload_deletion() {
        let parent = std::env::temp_dir().canonicalize().unwrap();
        let path = parent.join(format!(
            "alloto-discard-fault-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let mut trial = InstallTrial::create(&path).unwrap();
        let _cleanup = Cleanup(path.clone());
        let version = Version::new(1, 0, 0);
        let bytes = b"synthetic retained payload";
        let payload = trial.payload_path(&version, "previous.dmg");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::write(&payload, bytes).unwrap();
        let prior = TrialState {
            previous: Some(TrialVersion {
                version,
                sha256: Sha256Digest::of(bytes),
            }),
            ..TrialState::default()
        };
        trial.persist(prior.clone()).unwrap();

        fsutil::fault::FAIL_SYNC_AFTER_RENAME.set(Some(STATE_FILE));
        assert!(matches!(trial.discard_previous(), Err(TrialError::Io(_))));
        let visible = read_state(&trial.directory, &path).unwrap();
        assert!(visible.previous.is_none(), "the rename already took effect");
        assert_eq!(
            trial.state(),
            &prior,
            "readability cannot commit a transaction"
        );
        assert!(matches!(
            trial.discard_previous(),
            Err(TrialError::ReopenRequired)
        ));
        assert_eq!(fs::read(&payload).unwrap(), bytes);
        drop(trial);

        let mut reopened = reopen_after_inherited_fork(&path);
        assert_eq!(reopened.discard_previous().unwrap(), None);
        assert_eq!(
            fs::read(&payload).unwrap(),
            bytes,
            "prefer an orphan to uncertain deletion"
        );
    }
}
