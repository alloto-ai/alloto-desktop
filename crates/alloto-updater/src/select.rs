//! Selection of the highest compatible strictly newer release, and detached
//! artifact verification.
//!
//! Selection is a pure function of a verified catalog, the current version,
//! the last accepted catalog generation, and the host target. A successful
//! selection produces one opaque [`UpdatePlan`]; retries must reuse that plan
//! and re-verify the same bytes. There is intentionally no API that selects a
//! different (including older) release after a download failure.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;
use sha2::{Digest as _, Sha256};

use crate::{Arch, Error, Os, OsVersion, Target, UpdateKey, catalog::VerifiedCatalog};

/// Persisted trust inputs supplied by the application.
#[derive(Clone, Debug)]
pub struct UpdateTrust {
    /// The version currently installed on this machine.
    pub current_version: Version,
    /// Highest catalog generation this installation has already accepted.
    /// `None` on first run. The application must persist this value after a
    /// successful catalog verification.
    pub last_seen_generation: Option<u64>,
}

impl UpdateTrust {
    pub fn new(current_version: Version, last_seen_generation: Option<u64>) -> Self {
        Self {
            current_version,
            last_seen_generation,
        }
    }
}

/// A SHA-256 digest in catalog wire form: 64 lowercase hexadecimal characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    pub fn from_hex(value: &str) -> Result<Self, Error> {
        let bytes = hex_decode(value).ok_or(Error::ArtifactSha256)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        hex_encode(&self.0)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex_encode(&self.0))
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
/// * A catalog generation that is not strictly newer than
///   `trust.last_seen_generation` is rejected as a replay.
pub fn select_update(
    catalog: &VerifiedCatalog,
    target: Target,
    trust: &UpdateTrust,
) -> Result<Option<UpdatePlan>, Error> {
    if let Some(last_seen) = trust.last_seen_generation
        && catalog.generation() <= last_seen
    {
        return Err(Error::Replay {
            generation: catalog.generation(),
            last_seen,
        });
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

    let digest = Sha256::digest(artifact);
    if digest[..] != expected.sha256.as_bytes()[..] {
        return Err(Error::ArtifactDigestMismatch);
    }

    key.verify_artifact(artifact, expected.signature.as_bytes())
}

fn hex_decode(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }

    let bytes = value.as_bytes();
    let mut output = [0_u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = (nibble(bytes[index * 2])? << 4) | nibble(bytes[index * 2 + 1])?;
    }
    Some(output)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
