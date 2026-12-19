//! Selection of the highest compatible strictly newer release, and detached
//! artifact verification.
//!
//! Selection is a pure function of a verified catalog, the current version,
//! the last accepted catalog identity, and the host target. A successful
//! selection produces one opaque [`UpdatePlan`]; retries must reuse that plan
//! and re-verify the same bytes. There is intentionally no API that selects a
//! different (including older) release after a download failure.

use std::cmp::Ordering;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;

use crate::{
    Arch, Error, Os, OsVersion, Target, UpdateKey,
    catalog::{LastAcceptedCatalog, VerifiedCatalog},
    digest::Sha256Digest,
};

/// Persisted trust inputs supplied by the application.
#[derive(Clone, Debug)]
pub struct UpdateTrust {
    /// The version currently installed on this machine.
    pub current_version: Version,
    /// The last accepted catalog identity, or `None` on first run.
    ///
    /// Persist [`VerifiedCatalog::acceptance`] after accepting a catalog. Equal
    /// generations are idempotent only for the exact authenticated payload;
    /// older generations and same-generation conflicts are rejected.
    pub last_accepted: Option<LastAcceptedCatalog>,
}

impl UpdateTrust {
    pub fn new(current_version: Version, last_accepted: Option<LastAcceptedCatalog>) -> Self {
        Self {
            current_version,
            last_accepted,
        }
    }
}

/// A detached Ed25519 signature: exactly 64 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetachedSignature([u8; 64]);

impl DetachedSignature {
    pub fn from_base64(value: &str) -> Result<Self, Error> {
        let bytes = STANDARD
            .decode(value.as_bytes())
            .map_err(Error::ArtifactSignatureBase64)?;
        let actual = bytes.len();
        let bytes: [u8; 64] = bytes
            .try_into()
            .map_err(|_| Error::ArtifactSignatureLength { actual })?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn to_base64(self) -> String {
        STANDARD.encode(self.0)
    }
}

/// The single artifact selected for an update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedArtifact {
    pub os: Os,
    pub arch: Arch,
    pub minimum_os: OsVersion,
    /// Immutable relative path from the signed catalog.
    pub path: String,
    /// Final path component; GitHub release assets are flat.
    pub file_name: String,
    pub size: u64,
    pub sha256: Sha256Digest,
    pub signature: DetachedSignature,
}

/// An immutable update decision.
///
/// Retry a failed download with the same plan (primary first, then the mirror),
/// and pass every downloaded body to [`verify_artifact`].
#[derive(Clone, Debug)]
pub struct UpdatePlan {
    generation: u64,
    version: Version,
    target: Target,
    artifact: PlannedArtifact,
}

impl UpdatePlan {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn version(&self) -> &Version {
        &self.version
    }

    pub fn target(&self) -> Target {
        self.target
    }

    pub fn artifact(&self) -> &PlannedArtifact {
        &self.artifact
    }
}

/// Select the highest release that is strictly newer than the installed
/// version and compatible with the host target.
///
/// * A release is compatible when it has an artifact for exactly the target's
///   OS and architecture and that artifact's `minimum_os` is less than or equal
///   to the host OS version.
/// * If no release qualifies, returns `Ok(None)`; the caller stays on the
///   installed version. Older catalog releases are never selected.
/// * Replay handling uses `(generation, authenticated payload SHA-256)`:
///   older generations are rejected; an equal generation is accepted
///   idempotently only when the exact authenticated payload digest matches;
///   an equal generation with different bytes is rejected as a conflict.
pub fn select_update(
    catalog: &VerifiedCatalog,
    target: Target,
    trust: &UpdateTrust,
) -> Result<Option<UpdatePlan>, Error> {
    if let Some(last) = trust.last_accepted {
        match catalog.generation().cmp(&last.generation) {
            Ordering::Less => {
                return Err(Error::Replay {
                    generation: catalog.generation(),
                    last_accepted: last.generation,
                });
            }
            Ordering::Equal => {
                if catalog.payload_sha256() != last.payload_sha256 {
                    return Err(Error::ReplayConflict {
                        generation: catalog.generation(),
                    });
                }
            }
            Ordering::Greater => {}
        }
    }

    for release in catalog.releases().iter().rev() {
        if release.version <= trust.current_version {
            // Releases are strictly ascending, so every remaining release is
            // also not newer.
            break;
        }

        let Some(artifact) = release.artifacts.iter().find(|artifact| {
            artifact.os == target.os
                && artifact.arch == target.arch
                && artifact.minimum_os <= target.os_version
        }) else {
            continue;
        };

        let file_name = artifact
            .path
            .rsplit_once('/')
            .map(|(_, file_name)| file_name)
            .unwrap_or_default();
        if file_name.is_empty() {
            // Verification rejects this; keep the function panic-free if the
            // invariant is ever weakened.
            return Err(Error::ArtifactPath {
                reason: "has no file name",
            });
        }

        return Ok(Some(UpdatePlan {
            generation: catalog.generation(),
            version: release.version.clone(),
            target,
            artifact: PlannedArtifact {
                os: artifact.os,
                arch: artifact.arch,
                minimum_os: artifact.minimum_os,
                path: artifact.path.clone(),
                file_name: file_name.to_owned(),
                size: artifact.size,
                sha256: Sha256Digest::from_hex(&artifact.sha256)?,
                signature: DetachedSignature::from_base64(&artifact.signature)?,
            },
        }));
    }

    Ok(None)
}

/// Verify a downloaded body against the selected plan before handing it to an
/// installer.
///
/// Checks, in order: exact size, SHA-256, and the detached Ed25519 signature
/// over the exact bytes. Size and digest are checked first so a truncated or
/// corrupted body does not cost a curve operation.
pub fn verify_artifact(plan: &UpdatePlan, artifact: &[u8], key: &UpdateKey) -> Result<(), Error> {
    let expected = plan.artifact();

    if artifact.len() as u64 != expected.size {
        return Err(Error::ArtifactSizeMismatch {
            expected: expected.size,
            actual: artifact.len() as u64,
        });
    }

    if Sha256Digest::of(artifact) != expected.sha256 {
        return Err(Error::ArtifactDigestMismatch);
    }

    key.verify_artifact(artifact, expected.signature.as_bytes())
}
