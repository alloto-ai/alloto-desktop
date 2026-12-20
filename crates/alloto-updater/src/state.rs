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
//! Durability: on Unix the replacement and its directory entry are flushed, so
//! an accepted record is durable across a crash. Windows has no directory-handle
//! flush through std: the temporary file is flushed and the rename is atomic,
//! but directory-entry durability across a crash is **not proven**. Do not claim
//! crash-durable replacement on Windows; the exact-retry rewrite above repairs a
//! lost record on the next run.
//!
//! V1 has no expiry, "not after", or wall-clock freshness field. Staleness is
//! decided only by the generation and identity above; this crate makes no
//! expiry promise.
//!
//! The store never fetches, verifies, installs, or activates anything; it only
//! records the caller's accepted identity.

use std::{
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use thiserror::Error;

use crate::{LastAcceptedCatalog, Sha256Digest, fsutil};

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
}

impl CatalogStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The state file path.
    pub fn path(&self) -> &Path {
        &self.path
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
        let bytes = match fsutil::read_bounded(&self.path, MAX_STATE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StateError::Io(error)),
        };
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
        let _guard = self.lock()?;

        let outcome = match self.load()? {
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
        fsutil::write_atomic(&self.path, wire.as_bytes()).map_err(StateError::Io)?;
        Ok(outcome)
    }

    fn lock(&self) -> Result<StateLock, StateError> {
        let path = self.lock_path();
        // The lock file is an implementation detail beside the state file. A
        // symlink there is never followed and always fails closed.
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(StateError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "state lock path is not a regular file (symlinks are not followed)",
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StateError::Io(error)),
        }
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(StateError::Io)?;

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

struct StateLock {
    file: fs::File,
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
