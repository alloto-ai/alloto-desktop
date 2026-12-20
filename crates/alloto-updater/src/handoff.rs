//! Guarded handoff of verified artifact bytes.
//!
//! A [`VerifiedUpdate`] can only be built after the bytes were checked against
//! the selected plan's exact size, SHA-256, and detached Ed25519 signature with
//! the trusted key. The install-trial seam accepts nothing else, so an
//! unverified, truncated, or substituted body cannot reach staging.
//!
//! This type carries no installer, elevation, launch, or activation capability.
//! It is a value, not an action.

use semver::Version;

use crate::{CheckOutcome, Error, UpdateKey, UpdatePlan, verify_artifact};

/// Artifact bytes that passed size, digest, and signature verification for one
/// immutable update plan.
#[derive(Clone, Debug)]
pub struct VerifiedUpdate {
    plan: UpdatePlan,
    bytes: Vec<u8>,
}

impl VerifiedUpdate {
    /// Verify `bytes` against `plan` again before they become a handoff.
    ///
    /// Callers normally receive already-verified bytes from
    /// [`crate::check_and_download_update`] or
    /// [`crate::check_and_download_update_persisted`]; re-checking here keeps
    /// the seam safe if a caller assembles the pair itself.
    pub fn new(plan: UpdatePlan, bytes: Vec<u8>, key: &UpdateKey) -> Result<Self, Error> {
        verify_artifact(&plan, &bytes, key)?;
        Ok(Self { plan, bytes })
    }

    /// Convert a completed check into a handoff.
    ///
    /// `NoUpdate` yields `None`; `ArtifactReady` is verified again with `key`.
    pub fn from_outcome(outcome: CheckOutcome, key: &UpdateKey) -> Result<Option<Self>, Error> {
        match outcome {
            CheckOutcome::NoUpdate => Ok(None),
            CheckOutcome::ArtifactReady { plan, bytes } => Self::new(*plan, bytes, key).map(Some),
        }
    }

    pub fn plan(&self) -> &UpdatePlan {
        &self.plan
    }

    pub fn version(&self) -> &Version {
        self.plan.version()
    }

    pub fn generation(&self) -> u64 {
        self.plan.generation()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the handoff into its verified parts.
    ///
    /// The bytes in the returned vector were verified when `self` was built.
    pub fn into_parts(self) -> (UpdatePlan, Vec<u8>) {
        (self.plan, self.bytes)
    }
}
