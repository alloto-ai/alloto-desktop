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

use crate::{CheckOutcome, Error, KeyIdentity, UpdateKey, UpdatePlan, verify_artifact};

/// The result of turning a completed check into a handoff.
///
/// This keeps the transport's distinction between "nothing newer", "nothing
/// compatible", and "artifact missing" intact, instead of collapsing all of
/// them into "no update". Only [`Self::Verified`] carries bytes that may reach
/// an installer.
#[derive(Debug)]
pub enum HandoffOutcome {
    /// The verified catalog has no release newer than the installed version.
    UpToDate,
    /// Newer releases exist, but none has a compatible artifact for this host.
    NoCompatibleRelease,
    /// A newer compatible release was selected, but both trusted hosts returned
    /// 404 for its artifact. The plan is carried for reporting only; it is not
    /// an installable handoff.
    ArtifactUnavailable { plan: UpdatePlan },
    /// The bytes passed verification for this exact plan.
    Verified(VerifiedUpdate),
}

/// Artifact bytes that passed size, digest, and signature verification for one
/// immutable update plan.
#[derive(Clone, Debug)]
pub struct VerifiedUpdate {
    plan: UpdatePlan,
    bytes: Vec<u8>,
    /// Exact pinned key that authenticated these bytes. Private and set only
    /// after verification, so later roles can prove one-key binding without
    /// accepting an unpinned or mixed-key handoff.
    key_identity: KeyIdentity,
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
        Ok(Self {
            plan,
            bytes,
            key_identity: key.identity(),
        })
    }

    /// Exact pinned verifier identity that authenticated these bytes.
    pub(crate) fn key_identity(&self) -> KeyIdentity {
        self.key_identity
    }

    /// Convert a completed check into a handoff.
    ///
    /// Every non-installable outcome stays distinct:
    /// [`CheckOutcome::UpToDate`] and [`CheckOutcome::NoCompatibleRelease`] map
    /// to their [`HandoffOutcome`] counterparts, and
    /// [`CheckOutcome::ArtifactUnavailable`] keeps the selected plan so the
    /// caller can report the missing release. [`CheckOutcome::ArtifactReady`]
    /// is verified again with `key` before it becomes [`HandoffOutcome::Verified`].
    pub fn from_outcome(outcome: CheckOutcome, key: &UpdateKey) -> Result<HandoffOutcome, Error> {
        Ok(match outcome {
            CheckOutcome::UpToDate => HandoffOutcome::UpToDate,
            CheckOutcome::NoCompatibleRelease => HandoffOutcome::NoCompatibleRelease,
            CheckOutcome::ArtifactUnavailable { plan } => {
                HandoffOutcome::ArtifactUnavailable { plan: *plan }
            }
            CheckOutcome::ArtifactReady { plan, bytes } => {
                HandoffOutcome::Verified(Self::new(*plan, bytes, key)?)
            }
        })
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
