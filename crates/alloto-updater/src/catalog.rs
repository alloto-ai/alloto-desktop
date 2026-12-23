//! Signed catalog envelope parsing, signature verification, and schema
//! validation.
//!
//! Signature verification always happens over the exact decoded payload bytes
//! that arrived in the envelope. The payload is parsed only after the
//! signature has been accepted, so parsing never sees unauthenticated bytes.

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    Arch, Error, Os, OsVersion, UpdateKey, digest::Sha256Digest, wire::deserialize_object,
};

/// Exact schema string required in the outer envelope.
pub const ENVELOPE_SCHEMA: &str = "alloto-desktop-update-envelope/v1";

/// Exact schema string required in the signed payload.
pub const CATALOG_SCHEMA: &str = "alloto-desktop-update-catalog/v1";

/// Domain-separation prefix for the catalog signature.
///
/// The signed bytes are this prefix followed by the exact payload bytes.
pub const CATALOG_SIGNING_CONTEXT: &[u8] = b"alloto-desktop-update-catalog/v1\0";

/// Maximum accepted envelope size, before JSON parsing.
pub const MAX_ENVELOPE_BYTES: usize = 768 * 1024;

/// Maximum accepted decoded payload size, before JSON parsing.
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

/// Maximum number of releases in one catalog.
pub const MAX_RELEASES: usize = 64;

/// Maximum number of artifacts in one release.
pub const MAX_ARTIFACTS_PER_RELEASE: usize = 16;

/// Maximum byte length of an artifact path.
pub const MAX_ARTIFACT_PATH_BYTES: usize = 256;

/// Maximum accepted artifact size (4 GiB).
pub const MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The signed payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CatalogPayload {
    pub schema: String,
    pub generation: u64,
    pub releases: Vec<Release>,
}

impl<'de> Deserialize<'de> for CatalogPayload {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            generation: u64,
            releases: Vec<Release>,
        }

        let Wire {
            schema,
            generation,
            releases,
        } = deserialize_object(deserializer)?;
        Ok(Self {
            schema,
            generation,
            releases,
        })
    }
}

/// One stable product release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Release {
    pub version: Version,
    pub artifacts: Vec<Artifact>,
}

impl<'de> Deserialize<'de> for Release {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: Version,
            artifacts: Vec<Artifact>,
        }

        let Wire { version, artifacts } = deserialize_object(deserializer)?;
        Ok(Self { version, artifacts })
    }
}

/// One downloadable installer for a release and target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Artifact {
    pub os: Os,
    pub arch: Arch,
    pub minimum_os: OsVersion,
    /// Relative, immutable path under the trusted download base.
    pub path: String,
    pub size: u64,
    /// Lowercase hexadecimal SHA-256 of the exact artifact bytes.
    pub sha256: String,
    /// Standard-base64 detached Ed25519 signature over the exact artifact
    /// bytes.
    pub signature: String,
}

impl<'de> Deserialize<'de> for Artifact {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            os: Os,
            arch: Arch,
            minimum_os: OsVersion,
            path: String,
            size: u64,
            sha256: String,
            signature: String,
        }

        let Wire {
            os,
            arch,
            minimum_os,
            path,
            size,
            sha256,
            signature,
        } = deserialize_object(deserializer)?;
        Ok(Self {
            os,
            arch,
            minimum_os,
            path,
            size,
            sha256,
            signature,
        })
    }
}

/// A catalog whose envelope signature and payload schema have been verified.
///
/// Values of this type cannot be constructed outside this crate, so selection
/// can rely on the schema invariants checked by [`verify_catalog`].
#[derive(Clone, Debug)]
pub struct VerifiedCatalog {
    payload: CatalogPayload,
    payload_sha256: Sha256Digest,
}

impl VerifiedCatalog {
    /// Monotonic catalog generation.
    pub fn generation(&self) -> u64 {
        self.payload.generation
    }

    /// SHA-256 of the exact authenticated payload bytes that were signed.
    ///
    /// This is not a re-serialization of the parsed types. It is the identity
    /// that must be persisted alongside the generation for idempotent replay
    /// tracking.
    pub fn payload_sha256(&self) -> Sha256Digest {
        self.payload_sha256
    }

    /// Releases in strictly ascending SemVer order.
    pub fn releases(&self) -> &[Release] {
        &self.payload.releases
    }

    /// The verified payload, for callers that need to persist or display it.
    pub fn payload(&self) -> &CatalogPayload {
        &self.payload
    }

    /// The replay-tracking record to persist after accepting this catalog.
    pub fn acceptance(&self) -> LastAcceptedCatalog {
        LastAcceptedCatalog {
            generation: self.generation(),
            payload_sha256: self.payload_sha256,
        }
    }
}

/// The last accepted catalog identity, persisted by the application.
///
/// Equal generations are accepted idempotently only when the authenticated
/// payload SHA-256 also matches. An older generation, or the same generation
/// with different authenticated bytes, is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastAcceptedCatalog {
    /// Accepted catalog generation.
    pub generation: u64,
    /// SHA-256 of the exact authenticated payload bytes.
    pub payload_sha256: Sha256Digest,
}

impl LastAcceptedCatalog {
    pub const fn new(generation: u64, payload_sha256: Sha256Digest) -> Self {
        Self {
            generation,
            payload_sha256,
        }
    }
}

struct EnvelopeWire {
    schema: String,
    payload: String,
    signature: String,
}

impl<'de> Deserialize<'de> for EnvelopeWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            payload: String,
            signature: String,
        }

        let Wire {
            schema,
            payload,
            signature,
        } = deserialize_object(deserializer)?;
        Ok(Self {
            schema,
            payload,
            signature,
        })
    }
}

/// Verify a bounded signed catalog envelope and parse its payload.
///
/// Steps, in order:
/// 1. reject an envelope larger than [`MAX_ENVELOPE_BYTES`];
/// 2. parse the envelope and require [`ENVELOPE_SCHEMA`];
/// 3. base64-decode the payload and signature, enforcing [`MAX_PAYLOAD_BYTES`]
///    and a 64-byte signature;
/// 4. verify the Ed25519 signature over the exact payload bytes;
/// 5. parse the payload and require [`CATALOG_SCHEMA`];
/// 6. validate generation, releases, versions, artifacts, paths, hashes, and
///    signatures.
pub fn verify_catalog(envelope: &[u8], key: &UpdateKey) -> Result<VerifiedCatalog, Error> {
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::EnvelopeTooLarge {
            limit: MAX_ENVELOPE_BYTES,
        });
    }

    let wire: EnvelopeWire = serde_json::from_slice(envelope).map_err(Error::EnvelopeJson)?;
    if wire.schema != ENVELOPE_SCHEMA {
        return Err(Error::EnvelopeSchema);
    }

    let payload = STANDARD
        .decode(wire.payload.as_bytes())
        .map_err(Error::PayloadBase64)?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::PayloadTooLarge {
            limit: MAX_PAYLOAD_BYTES,
        });
    }

    let signature = STANDARD
        .decode(wire.signature.as_bytes())
        .map_err(Error::SignatureBase64)?;
    let actual = signature.len();
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| Error::SignatureLength { actual })?;

    key.verify_catalog(&payload, &signature)?;

    let payload_sha256 = Sha256Digest::of(&payload);
    let payload: CatalogPayload = serde_json::from_slice(&payload).map_err(Error::PayloadJson)?;
    validate_payload(&payload)?;

    Ok(VerifiedCatalog {
        payload,
        payload_sha256,
    })
}

/// Validate a payload that has already been signature-verified.
///
/// This is public so packaging tooling can run the same checks before signing.
/// It is not a substitute for [`verify_catalog`]: callers must still verify the
/// envelope signature before trusting a payload.
pub fn validate_payload(payload: &CatalogPayload) -> Result<(), Error> {
    if payload.schema != CATALOG_SCHEMA {
        return Err(Error::PayloadSchema);
    }
    if payload.generation == 0 {
        return Err(Error::GenerationZero);
    }
    if payload.releases.is_empty() || payload.releases.len() > MAX_RELEASES {
        return Err(Error::ReleaseCount {
            limit: MAX_RELEASES,
        });
    }

    let mut previous: Option<&Version> = None;
    let mut all_paths: HashSet<&str> = HashSet::new();

    for release in &payload.releases {
        if !is_stable_version(&release.version) {
            return Err(Error::UnstableVersion {
                version: release.version.to_string(),
            });
        }
        if let Some(previous) = previous
            && release.version <= *previous
        {
            return Err(Error::ReleaseOrder);
        }
        previous = Some(&release.version);

        if release.artifacts.is_empty() || release.artifacts.len() > MAX_ARTIFACTS_PER_RELEASE {
            return Err(Error::ArtifactCount {
                version: release.version.to_string(),
                limit: MAX_ARTIFACTS_PER_RELEASE,
            });
        }

        let mut targets: HashSet<(Os, Arch)> = HashSet::new();
        let mut file_names: HashSet<&str> = HashSet::new();

        for artifact in &release.artifacts {
            if !targets.insert((artifact.os, artifact.arch)) {
                return Err(Error::DuplicateTarget {
                    version: release.version.to_string(),
                    os: artifact.os,
                    arch: artifact.arch,
                });
            }

            let floor = artifact.os.minimum_supported();
            if artifact.minimum_os < floor {
                return Err(Error::MinimumBelowFloor {
                    os: artifact.os,
                    minimum: artifact.minimum_os,
                    floor,
                });
            }

            let file_name = validate_artifact_path(&artifact.path, &release.version)?;
            if !all_paths.insert(artifact.path.as_str()) {
                return Err(Error::DuplicatePath {
                    path: artifact.path.clone(),
                });
            }
            if !file_names.insert(file_name) {
                return Err(Error::DuplicateFileName {
                    version: release.version.to_string(),
                    file_name: file_name.to_owned(),
                });
            }

            if artifact.size == 0 || artifact.size > MAX_ARTIFACT_BYTES {
                return Err(Error::ArtifactSize {
                    limit: MAX_ARTIFACT_BYTES,
                });
            }

            if !is_lower_hex_sha256(&artifact.sha256) {
                return Err(Error::ArtifactSha256);
            }

            let signature = STANDARD
                .decode(artifact.signature.as_bytes())
                .map_err(Error::ArtifactSignatureBase64)?;
            let actual = signature.len();
            if actual != 64 {
                return Err(Error::ArtifactSignatureLength { actual });
            }
        }
    }

    Ok(())
}

fn is_stable_version(version: &Version) -> bool {
    version.pre.is_empty() && version.build.is_empty()
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn validate_artifact_path<'a>(
    path: &'a str,
    version: &Version,
) -> Result<&'a str, Error> {
    if path.is_empty() || path.len() > MAX_ARTIFACT_PATH_BYTES || !path.is_ascii() {
        return Err(Error::ArtifactPath {
            reason: "must be non-empty ASCII and at most 256 bytes",
        });
    }
    if !path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(Error::ArtifactPath {
            reason: "contains a character outside ASCII letters, digits, '/', '.', '_', '-'",
        });
    }

    // Validate every component before checking the version prefix so an
    // absolute path or traversal sequence is always reported as an unsafe
    // path, never as a mere version mismatch.
    for component in path.split('/') {
        if component.is_empty() {
            return Err(Error::ArtifactPath {
                reason: "contains an empty path component",
            });
        }
        if component.len() > 128 {
            return Err(Error::ArtifactPath {
                reason: "contains a path component longer than 128 bytes",
            });
        }
        if component == "." || component == ".." || component.starts_with('.') {
            return Err(Error::ArtifactPath {
                reason: "contains a dot component or a hidden component",
            });
        }
    }

    let prefix = format!("v{version}/");
    let Some(rest) = path.strip_prefix(&prefix) else {
        return Err(Error::ArtifactPathVersion {
            version: version.to_string(),
            path: path.to_owned(),
        });
    };

    let Some(file_name) = rest.rsplit('/').next() else {
        return Err(Error::ArtifactPath {
            reason: "has no file name",
        });
    };
    if file_name.is_empty() {
        return Err(Error::ArtifactPath {
            reason: "has no file name",
        });
    }

    Ok(file_name)
}
