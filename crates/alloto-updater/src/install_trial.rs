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
//!    payload untouched (the previous version is retained).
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
//! # What this is not
//!
//! This module never executes an installer, elevates privileges, launches a
//! process, writes to a real application bundle, or activates a release. A
//! caller still owns installation. The trial root is a dedicated directory
//! created by [`InstallTrial::create`], never a user or system application
//! directory, and every operation stays inside it.
//!
//! The trial state file is replaced atomically. Only one application process is
//! expected to drive one trial root; unlike the catalog state, this record does
//! not take a cross-process lock.
//!
//! A failed startup keeps the failed version's payload so the same verified
//! update can be retried; pruning it is the caller's decision. A crash between
//! writing a payload and recording the pending install leaves an unreferenced
//! payload file, which the next stage of that version simply replaces.
//!
//! The trial never touches the catalog acceptance record. Rolling back or
//! dropping an install therefore cannot clear the durable manifest identity, and
//! the same catalog is still checked for staleness on the next run.

use std::{
    fs, io,
    path::{Path, PathBuf},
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

    #[error("install trial state is corrupt: {reason}")]
    Corrupt { reason: &'static str },

    #[error("another install is already pending: {version}")]
    PendingConflict { version: String },

    #[error("the active version {version} is already installed")]
    AlreadyActive { version: Version },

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
/// directory owner-only on Unix. `open` refuses a symlink or non-directory.
#[derive(Clone, Debug)]
pub struct InstallTrial {
    root: PathBuf,
    state: TrialState,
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

        let trial = Self {
            root: root.to_path_buf(),
            state: TrialState::default(),
        };
        trial.write_state()?;
        Ok(trial)
    }

    /// Open an existing trial root.
    pub fn open(root: &Path) -> Result<Self, TrialError> {
        let metadata = match fs::symlink_metadata(root) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(TrialError::MissingRoot {
                    path: root.to_path_buf(),
                });
            }
            Err(error) => return Err(TrialError::Io(error)),
        };
        if !metadata.file_type().is_dir() {
            return Err(TrialError::InvalidRoot {
                path: root.to_path_buf(),
            });
        }

        let state = read_state(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            state,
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
    /// The active version and its payload are never modified. A matching
    /// pending install is an idempotent retry unless its on-disk payload no
    /// longer verifies, in which case the exact verified bytes are rewritten.
    pub fn stage(&mut self, update: &VerifiedUpdate) -> Result<StageOutcome, TrialError> {
        let plan = update.plan();
        let artifact = plan.artifact();

        if let Some(active) = &self.state.active
            && active.version == *plan.version()
        {
            return Err(TrialError::AlreadyActive {
                version: plan.version().clone(),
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
                return Ok(self.outcome(&pending, true));
            }
        }

        let payload_path = self.payload_path(plan.version(), &artifact.file_name);
        if let Some(parent) = payload_path.parent() {
            fs::create_dir_all(parent).map_err(TrialError::Io)?;
        }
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
        self.state.pending = Some(pending.clone());
        self.write_state()?;
        Ok(self.outcome(&pending, false))
    }

    /// Promote the pending install after the caller observed a verified
    /// startup.
    ///
    /// macOS only. The staged payload is re-verified on disk first; a tampered
    /// payload fails closed and leaves the trial pending.
    pub fn confirm_startup(&mut self) -> Result<StartupConfirmation, TrialError> {
        let pending = self.pending()?;
        require_transaction_support(pending.os)?;

        let payload_path = self.payload_path(&pending.version, &pending.file_name);
        self.verify_payload_file(&payload_path, pending.size, pending.sha256)?;

        let active = TrialVersion {
            version: pending.version.clone(),
            sha256: pending.sha256,
        };
        let previous = self.state.active.replace(active.clone());
        self.state.previous = previous.clone();
        self.state.pending = None;
        self.write_state()?;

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
        let pending = self.pending()?;
        require_transaction_support(pending.os)?;

        self.state.pending = None;
        self.write_state()?;

        Ok(RollbackOutcome {
            restored: self.state.active.clone(),
            cleared_pending: pending,
        })
    }

    /// Remove the retained previous version's payload.
    ///
    /// macOS only in practice; on Windows no previous version is recorded, so
    /// this returns `None`. The active version is never removed.
    pub fn discard_previous(&mut self) -> Result<Option<TrialVersion>, TrialError> {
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

        let directory = self
            .root
            .join(PAYLOAD_DIRECTORY)
            .join(previous.version.to_string());
        match fs::remove_dir_all(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(TrialError::Io(error)),
        }

        self.state.previous = None;
        self.write_state()?;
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

    fn write_state(&self) -> Result<(), TrialError> {
        let wire = StateWire {
            schema: TRIAL_STATE_SCHEMA.to_owned(),
            active: self.state.active.as_ref().map(version_wire),
            previous: self.state.previous.as_ref().map(version_wire),
            pending: self.state.pending.as_ref().map(|pending| PendingWire {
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
        fsutil::write_atomic(&self.root.join(STATE_FILE), &bytes).map_err(TrialError::Io)
    }
}

fn version_wire(version: &TrialVersion) -> VersionWire {
    VersionWire {
        version: version.version.clone(),
        sha256: version.sha256.to_hex(),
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
    let bytes =
        fsutil::read_bounded(&root.join(STATE_FILE), MAX_TRIAL_STATE_BYTES).map_err(|error| {
            match error.kind() {
                io::ErrorKind::NotFound => TrialError::Corrupt {
                    reason: "state file is missing",
                },
                _ => TrialError::Io(error),
            }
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
