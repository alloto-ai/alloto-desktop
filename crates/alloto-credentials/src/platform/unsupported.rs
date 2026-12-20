//! Fail-closed backend for targets without a native Alloto credential store.
//!
//! The crate still compiles in a cross-platform workspace so the normal
//! workspace checks can cover it, but construction always fails with
//! [`CredentialError::Unavailable`] and every operation would fail the same
//! way. There is deliberately no file, environment variable, argument, or
//! in-memory fallback on these targets.

use crate::backend::{Backend, ReadOutcome, RemoveOutcome};
use crate::error::CredentialError;
use crate::secret::ApiKey;

pub(crate) struct NativeBackend;

impl NativeBackend {
    pub(crate) fn new() -> Result<Self, CredentialError> {
        Err(CredentialError::Unavailable)
    }
}

impl Backend for NativeBackend {
    fn read(&self) -> Result<ReadOutcome, CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn store(&self, _key: &ApiKey) -> Result<(), CredentialError> {
        Err(CredentialError::Unavailable)
    }

    fn remove(&self) -> Result<RemoveOutcome, CredentialError> {
        Err(CredentialError::Unavailable)
    }
}
