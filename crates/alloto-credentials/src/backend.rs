use crate::error::CredentialError;
use crate::secret::ApiKey;

/// Result of reading the Alloto API key from the platform store.
///
/// `Found` owns the in-memory secret and redacts its `Debug` output. The caller
/// must drop it promptly and must not serialize it.
#[derive(Debug)]
pub enum ReadOutcome {
    /// The fixed Alloto item exists and was decoded as a key.
    Found(ApiKey),
    /// The fixed Alloto item does not exist. No fallback store was consulted.
    Missing,
}

/// Result of deleting the Alloto API key from the platform store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoveOutcome {
    /// The fixed Alloto item existed and was deleted.
    Removed,
    /// The fixed Alloto item did not exist.
    Missing,
}

/// Presence of the fixed Alloto item, without exposing the key to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStatus {
    /// The fixed Alloto item exists.
    Present,
    /// The fixed Alloto item does not exist.
    Missing,
}

/// Platform backend contract.
///
/// This trait is private on purpose: the only production backend is the native
/// one selected by [`crate::CredentialStore::native`]. Tests inject an inert
/// in-memory implementation to exercise format, status, and method-contract
/// behavior without touching a real credential API.
pub(crate) trait Backend: Send + Sync {
    fn read(&self) -> Result<ReadOutcome, CredentialError>;

    /// Read without allowing an operating-system prompt.
    ///
    /// Backends that can suppress prompts override this. The default keeps
    /// the read contract unchanged for stores that cannot show a prompt.
    fn read_noninteractive(&self) -> Result<ReadOutcome, CredentialError> {
        self.read()
    }

    fn store(&self, key: &ApiKey) -> Result<(), CredentialError>;
    fn remove(&self) -> Result<RemoveOutcome, CredentialError>;

    /// Check presence without handing the key to the caller.
    ///
    /// Backends may override this with a metadata-only native query. The
    /// default reads and immediately drops the key.
    fn status(&self) -> Result<CredentialStatus, CredentialError> {
        match self.read()? {
            ReadOutcome::Found(_) => Ok(CredentialStatus::Present),
            ReadOutcome::Missing => Ok(CredentialStatus::Missing),
        }
    }
}
