//! Durable catalog acceptance state.
//!
//! The application must persist the highest accepted catalog generation and its
//! authenticated manifest identity (the SHA-256 of the exact signed payload
//! bytes). Without it, replay protection cannot work: an older manifest or a
//! different manifest under the same generation would be accepted again.
//!
//! [`CatalogStateStore`] owns that record:
//!
//! * writes are serialized with an exclusive advisory file lock, so two
//!   updater processes cannot interleave a read-modify-write;
//! * the record is replaced atomically (temporary file, flush, rename) and is
//!   owner-only on Unix;
//! * generations are monotonic: an older generation is rejected and the record
//!   is never lowered, including after the application itself is rolled back to
//!   an older version;
//! * an equal generation with the exact same manifest identity is an idempotent
//!   retry that re-writes the record (re-asserting durability); an equal
//!   generation with different bytes is a conflict;
//! * a corrupt record fails closed. It is never treated as a first run and it is
//!   never overwritten.
//!
//! On Unix the replacement and its directory entry are flushed, and storage
//! runs relative to an open directory handle without following symlinks. On
//! Windows storage resolves through retained NT directory handles opened from
//! the local fixed volume's device root without following reparse points, pins
//! local NTFS with persistent ACLs, and verifies owner-only protected DACLs
//! for created/private storage. Because public Windows documentation does not
//! establish non-elevated directory-entry durability (including a new private
//! parent entry), durable Windows-host writes fail closed with `Unsupported`
//! until a hosted native proof is recorded; unsupported flush statuses are
//! never coerced to success. [`CatalogStateStore::ensure_record_supported`]
//! exposes that write gate so the persisted check flows refuse an unsupported
//! host before any catalog request. Hosts without this backend return an
//! unsupported I/O error; they must not treat the catalog as accepted or the
//! state as missing.
//!
//! V1 has no expiry, "not after", or wall-clock freshness field. Staleness is
//! decided only by the generation and identity above; this crate makes no
//! expiry promise.
//!
//! The store never fetches, verifies, installs, or activates anything; it only
//! records the caller's accepted identity.

use std::{
    ffi::{OsStr, OsString},
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use thiserror::Error;

use crate::{
    InstallTrial, LastAcceptedCatalog, Sha256Digest, StageOutcome, TrialError, VerifiedUpdate,
    fsutil::{self, PrivateRoot, ScopedDir},
};

/// Exact schema string of the durable state file.
pub const STATE_SCHEMA: &str = "alloto-desktop-update-state/v1";

/// Maximum accepted state file size.
pub const MAX_STATE_BYTES: usize = 4096;

/// How long a writer waits for the state lock before failing closed.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Poll interval while waiting for the state lock.
const LOCK_POLL: Duration = Duration::from_millis(10);

/// The durable catalog identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogState {
    generation: u64,
    payload_sha256: Sha256Digest,
}

impl CatalogState {
    pub const fn new(generation: u64, payload_sha256: Sha256Digest) -> Self {
        Self {
            generation,
            payload_sha256,
        }
    }

    /// The highest accepted catalog generation.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// SHA-256 of the exact authenticated manifest (payload) bytes.
    pub const fn payload_sha256(&self) -> Sha256Digest {
        self.payload_sha256
    }

    /// Convert to the replay-tracking record used by selection.
    pub const fn last_accepted(self) -> LastAcceptedCatalog {
        LastAcceptedCatalog::new(self.generation, self.payload_sha256)
    }
}

impl From<LastAcceptedCatalog> for CatalogState {
    fn from(acceptance: LastAcceptedCatalog) -> Self {
        Self::new(acceptance.generation, acceptance.payload_sha256)
    }
}

impl From<CatalogState> for LastAcceptedCatalog {
    fn from(state: CatalogState) -> Self {
        state.last_accepted()
    }
}

/// Result of recording a catalog identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordedState {
    /// A newer generation was written durably.
    Recorded,
    /// The same generation and the exact same manifest identity were already
    /// accepted. The record is written again so the accepted identity is durable
    /// even if the earlier write was lost or ambiguously durable.
    AlreadyAccepted,
}

/// A failure while loading or recording the durable catalog identity.
#[derive(Debug, Error)]
pub enum StateError {
    #[error("update state I/O failed: {0}")]
    Io(#[source] io::Error),

    #[error("update state is corrupt: {reason}")]
    Corrupt { reason: &'static str },

    #[error(
        "update state has generation {current}; refusing to replace it with older generation {attempted}"
    )]
    Stale { current: u64, attempted: u64 },

    #[error(
        "update state generation {generation} was already accepted with a different manifest identity"
    )]
    Conflict { generation: u64 },

    #[error("timed out waiting for the update state lock")]
    Locked,

    #[error("refusing to record catalog generation 0")]
    InvalidGeneration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateWire {
    schema: String,
    generation: u64,
    payload_sha256: String,
}

/// A durable record of the highest accepted catalog identity.
///
/// Construct one per application data directory. The file does not exist on a
/// first run; [`Self::load`] returns `None` until the first accepted catalog is
/// recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogStateStore {
    path: PathBuf,
    private: bool,
}

impl CatalogStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            private: false,
        }
    }

    /// Product storage at an absolute, canonical path. On macOS, every open
    /// verifies the directory and its ancestors before reading or writing.
    /// Other hosts do not support private product storage.
    pub fn new_private(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            private: true,
        }
    }

    /// Create missing owner-only ancestors and the private updater root.
    pub fn prepare_private_root(&self) -> Result<(), StateError> {
        self.prepare(PrivateRoot::CreateMissing)
    }

    /// Create a fresh private updater root under existing trusted ancestors.
    /// An existing leaf is never reused.
    pub fn create_private_root(&self) -> Result<(), StateError> {
        self.prepare(PrivateRoot::Fresh)
    }

    fn prepare(&self, mode: PrivateRoot) -> Result<(), StateError> {
        if !self.private || !self.path.is_absolute() {
            return Err(StateError::Io(io::ErrorKind::InvalidInput.into()));
        }
        ScopedDir::open_private(fsutil::parent_directory(&self.path), mode)
            .map(drop)
            .map_err(StateError::Io)
    }

    fn absolute_path(&self) -> Result<PathBuf, StateError> {
        if self.private {
            if !self.path.is_absolute() {
                return Err(StateError::Io(io::ErrorKind::InvalidInput.into()));
            }
            return Ok(self.path.clone());
        }
        std::path::absolute(&self.path).map_err(StateError::Io)
    }

    fn open_parent(&self, parent: &Path) -> io::Result<ScopedDir> {
        if self.private {
            ScopedDir::open_private(parent, PrivateRoot::Existing)
        } else {
            ScopedDir::open(parent)
        }
    }

    /// The state file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Fail closed before any network request when this host cannot durably
    /// record an accepted catalog identity.
    ///
    /// Windows supports the scoped read path but gates durable writes closed
    /// with [`io::ErrorKind::Unsupported`] until non-elevated directory-entry
    /// durability has a hosted native proof. The persisted check flows call
    /// this before fetching the catalog so an unsupported plan exits before
    /// any fetch, staging, or handoff. It performs no write and creates no
    /// file.
    pub fn ensure_record_supported(&self) -> Result<(), StateError> {
        let _ = self.absolute_path()?;
        fsutil::ensure_durable_state_writes_supported().map_err(StateError::Io)
    }

    /// The advisory lock file that serializes writers.
    pub fn lock_path(&self) -> PathBuf {
        let name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state.json");
        fsutil::parent_directory(&self.path).join(format!(".{name}.lock"))
    }

    /// Load the accepted identity, or `None` if nothing has been accepted yet.
    ///
    /// A present but invalid file is [`StateError::Corrupt`]; missing is the
    /// only case that means "first run".
    pub fn load(&self) -> Result<Option<CatalogState>, StateError> {
        let path = self.absolute_path()?;
        let name = state_name(&path)?;
        let directory = match self.open_parent(fsutil::parent_directory(&path)) {
            Ok(directory) => directory,
            Err(error) if !self.private && error.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(StateError::Io(error)),
        };
        Self::load_in(&directory, name)
    }

    fn load_in(directory: &ScopedDir, name: &OsStr) -> Result<Option<CatalogState>, StateError> {
        let file = match directory.open_regular(name, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StateError::Io(error)),
        };
        let bytes = fsutil::read_bounded(&file, MAX_STATE_BYTES).map_err(StateError::Io)?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(StateError::Corrupt {
                reason: "exceeds the 4096-byte limit",
            });
        }

        let wire: StateWire = serde_json::from_slice(&bytes).map_err(|_| StateError::Corrupt {
            reason: "is not valid JSON for the update state schema",
        })?;
        if wire.schema != STATE_SCHEMA {
            return Err(StateError::Corrupt {
                reason: "schema mismatch",
            });
        }
        if wire.generation == 0 {
            return Err(StateError::Corrupt {
                reason: "generation is zero",
            });
        }
        let payload_sha256 =
            Sha256Digest::from_hex(&wire.payload_sha256).map_err(|_| StateError::Corrupt {
                reason: "manifest identity is not 64 lowercase hexadecimal characters",
            })?;

        Ok(Some(CatalogState::new(wire.generation, payload_sha256)))
    }

    /// Durably record an accepted catalog identity.
    ///
    /// * a newer generation replaces the record atomically;
    /// * the same generation with the exact same identity is
    ///   [`RecordedState::AlreadyAccepted`] **and is written again**, so a lost or
    ///   ambiguously durable earlier write is re-established instead of trusted;
    /// * an older generation is [`StateError::Stale`];
    /// * the same generation with different bytes is [`StateError::Conflict`].
    ///
    /// All decisions and the write happen while holding the state lock. A write
    /// error is returned to the caller even when the previous value is still
    /// readable; the caller must not treat the identity as accepted.
    pub fn record(&self, acceptance: LastAcceptedCatalog) -> Result<RecordedState, StateError> {
        if acceptance.generation == 0 {
            return Err(StateError::InvalidGeneration);
        }
        let path = self.absolute_path()?;
        let name = state_name(&path)?;
        let directory = self
            .open_parent(fsutil::parent_directory(&path))
            .map_err(StateError::Io)?;
        let lock_path = self.lock_path();
        let _guard = Self::acquire(&directory, state_name(&lock_path)?)?;

        let outcome = match Self::load_in(&directory, name)? {
            Some(current) => match current.generation.cmp(&acceptance.generation) {
                std::cmp::Ordering::Greater => {
                    return Err(StateError::Stale {
                        current: current.generation,
                        attempted: acceptance.generation,
                    });
                }
                std::cmp::Ordering::Equal => {
                    if current.payload_sha256 != acceptance.payload_sha256 {
                        return Err(StateError::Conflict {
                            generation: acceptance.generation,
                        });
                    }
                    RecordedState::AlreadyAccepted
                }
                std::cmp::Ordering::Less => RecordedState::Recorded,
            },
            None => RecordedState::Recorded,
        };

        let wire = format!(
            "{{\"schema\":\"{STATE_SCHEMA}\",\"generation\":{},\"payload_sha256\":\"{}\"}}\n",
            acceptance.generation,
            acceptance.payload_sha256.to_hex()
        );
        directory
            .check_regular_or_missing(name)
            .map_err(StateError::Io)?;
        directory
            .write_atomic(name, wire.as_bytes())
            .map_err(StateError::Io)?;
        Ok(outcome)
    }

    /// Acquire the store's exclusive cross-process lock without writing the
    /// record.
    ///
    /// Use this to keep the accepted identity stable across a read and a
    /// subsequent commit that must be conditioned on that identity. The lock
    /// is the same advisory file lock used by [`Self::record`], so an updater
    /// process cannot advance the record while the guard is alive. It is a
    /// blocking filesystem lock: never hold it across a network request, and
    /// always acquire it before any other updater lock.
    pub fn lock(&self) -> Result<CatalogStateLock, StateError> {
        let path = self.absolute_path()?;
        let name = state_name(&path)?.to_os_string();
        let parent = fsutil::parent_directory(&path);
        let directory = self.open_parent(parent).map_err(StateError::Io)?;
        let _lock = Self::acquire(&directory, state_name(&self.lock_path())?)?;
        Ok(CatalogStateLock {
            directory,
            name,
            private_root: self.private.then(|| parent.to_path_buf()),
            _lock,
        })
    }

    fn acquire(directory: &ScopedDir, name: &OsStr) -> Result<StateLock, StateError> {
        let file = directory.open_regular(name, true).map_err(StateError::Io)?;
        Self::acquire_lock(file)
    }

    fn acquire_lock(file: fs::File) -> Result<StateLock, StateError> {
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(StateLock { file }),
                Err(fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(StateError::Locked);
                    }
                    thread::sleep(LOCK_POLL);
                }
                Err(fs::TryLockError::Error(error)) => return Err(StateError::Io(error)),
            }
        }
    }
}

fn state_name(path: &Path) -> Result<&OsStr, StateError> {
    path.file_name().ok_or_else(|| {
        StateError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "state path has no file name",
        ))
    })
}

struct StateLock {
    file: fs::File,
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// An acquired [`CatalogStateStore`] lock.
///
/// The guard keeps the same cross-process advisory lock that [`CatalogStateStore::record`]
/// uses. While it is alive the accepted identity cannot be advanced by another
/// updater process, so a caller can condition a commit on [`Self::load`] and
/// only then perform that commit. Drop it before any blocking network work.
pub struct CatalogStateLock {
    directory: ScopedDir,
    name: OsString,
    private_root: Option<PathBuf>,
    _lock: StateLock,
}

impl CatalogStateLock {
    /// Load the accepted identity under this guard.
    pub fn load(&self) -> Result<Option<CatalogState>, StateError> {
        CatalogStateStore::load_in(&self.directory, &self.name)
    }

    /// Stage into a private trial child of the same verified directory as this
    /// catalog lock, acquiring the trial lock second.
    pub fn stage_private_trial(
        &self,
        name: &OsStr,
        verified: &VerifiedUpdate,
    ) -> Result<StageOutcome, TrialError> {
        let root = self
            .private_root
            .as_deref()
            .ok_or_else(|| TrialError::Io(io::ErrorKind::InvalidInput.into()))?;
        self.directory
            .verify_private(root)
            .map_err(TrialError::Io)?;
        InstallTrial::open_or_create_private_at(&self.directory, root, name)?.stage(verified)
    }
}
