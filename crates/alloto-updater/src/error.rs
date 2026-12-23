//! Errors returned by catalog verification, selection, and artifact checking.
//!
//! Callers may render these to logs, but they must not be treated as
//! user-facing localisation strings.

use std::io;

use thiserror::Error;

use crate::{Arch, Os, OsVersion};

/// A failure while verifying a signed catalog, selecting an update, or
/// validating a downloaded artifact.
#[derive(Debug, Error)]
pub enum Error {
    #[error("catalog envelope exceeds the {limit}-byte limit")]
    EnvelopeTooLarge { limit: usize },

    #[error("catalog envelope is not valid JSON: {0}")]
    EnvelopeJson(#[source] serde_json::Error),

    #[error("catalog envelope schema is not the expected schema")]
    EnvelopeSchema,

    #[error("catalog payload exceeds the {limit}-byte limit")]
    PayloadTooLarge { limit: usize },

    #[error("catalog payload is not valid base64: {0}")]
    PayloadBase64(#[source] base64::DecodeError),

    #[error("catalog signature is not valid base64: {0}")]
    SignatureBase64(#[source] base64::DecodeError),

    #[error("catalog signature must be 64 bytes, got {actual}")]
    SignatureLength { actual: usize },

    #[error("catalog signature verification failed")]
    SignatureInvalid,

    #[error("catalog payload is not valid JSON: {0}")]
    PayloadJson(#[source] serde_json::Error),

    #[error("catalog payload schema is not the expected schema")]
    PayloadSchema,

    #[error("catalog generation must be at least 1")]
    GenerationZero,

    #[error(
        "catalog replay rejected: generation {generation} is older than last accepted {last_accepted}"
    )]
    Replay { generation: u64, last_accepted: u64 },

    #[error(
        "catalog replay conflict: generation {generation} was already accepted with a different authenticated payload"
    )]
    ReplayConflict { generation: u64 },

    #[error("catalog must contain between 1 and {limit} releases")]
    ReleaseCount { limit: usize },

    #[error("catalog version {version} is not a stable SemVer release")]
    UnstableVersion { version: String },

    #[error("catalog releases must be strictly ascending by version")]
    ReleaseOrder,

    #[error("release {version} must contain between 1 and {limit} artifacts")]
    ArtifactCount { version: String, limit: usize },

    #[error("release {version} has more than one artifact for {os}/{arch}")]
    DuplicateTarget { version: String, os: Os, arch: Arch },

    #[error("artifact for {os} declares minimum OS {minimum}, below the platform floor {floor}")]
    MinimumBelowFloor {
        os: Os,
        minimum: OsVersion,
        floor: OsVersion,
    },

    #[error("artifact path is invalid: {reason}")]
    ArtifactPath { reason: &'static str },

    #[error("artifact path {path:?} is not under v{version}/")]
    ArtifactPathVersion { version: String, path: String },

    #[error("artifact path {path:?} appears more than once in the catalog")]
    DuplicatePath { path: String },

    #[error(
        "release {version} has more than one artifact named {file_name:?}; GitHub fallback assets are flat"
    )]
    DuplicateFileName { version: String, file_name: String },

    #[error("artifact size must be between 1 and {limit} bytes")]
    ArtifactSize { limit: u64 },

    #[error("artifact SHA-256 must be 64 lowercase hexadecimal characters")]
    ArtifactSha256,

    #[error("artifact signature is not valid base64: {0}")]
    ArtifactSignatureBase64(#[source] base64::DecodeError),

    #[error("artifact signature must be 64 bytes, got {actual}")]
    ArtifactSignatureLength { actual: usize },

    #[error("update public key is not valid base64: {0}")]
    KeyBase64(#[source] base64::DecodeError),

    #[error("update public key must be 32 bytes, got {actual}")]
    KeyLength { actual: usize },

    #[error("update public key is not a valid Ed25519 public key")]
    KeyInvalid,

    #[error("invalid GitHub fallback repository: {reason}")]
    InvalidGitHubRepo { reason: &'static str },

    #[error("Windows update binding envelope exceeds the {limit}-byte limit")]
    WindowsBindingEnvelopeTooLarge { limit: usize },

    #[error("Windows update binding envelope is not valid JSON: {0}")]
    WindowsBindingEnvelopeJson(#[source] serde_json::Error),

    #[error("Windows update binding envelope schema is not the expected schema")]
    WindowsBindingEnvelopeSchema,

    #[error("Windows update binding payload exceeds the {limit}-byte limit")]
    WindowsBindingPayloadTooLarge { limit: usize },

    #[error("Windows update binding payload is not valid base64: {0}")]
    WindowsBindingPayloadBase64(#[source] base64::DecodeError),

    #[error("Windows update binding signature is not valid base64: {0}")]
    WindowsBindingSignatureBase64(#[source] base64::DecodeError),

    #[error("Windows update binding signature must be 64 bytes, got {actual}")]
    WindowsBindingSignatureLength { actual: usize },

    #[error("Windows update binding signature verification failed")]
    WindowsBindingSignatureInvalid,

    #[error("Windows update binding payload is not valid JSON: {0}")]
    WindowsBindingPayloadJson(#[source] serde_json::Error),

    #[error("Windows update binding payload schema is not the expected schema")]
    WindowsBindingPayloadSchema,

    #[error("Windows update binding version {version} is not a stable SemVer release")]
    WindowsBindingVersionUnstable { version: String },

    #[error("Windows update binding target is not Windows")]
    WindowsBindingUnsupportedTarget,

    #[error("Windows update binding installer is not a Windows NSIS .exe")]
    WindowsBindingUnsupportedInstaller,

    #[error("Windows update binding installer size must be between 1 and {limit} bytes")]
    WindowsBindingSize { limit: u64 },

    #[error("Windows update binding installer SHA-256 must be 64 lowercase hexadecimal characters")]
    WindowsBindingSha256,

    #[error(
        "Windows update binding expected installed EXE SHA-256 must be 64 lowercase hexadecimal characters"
    )]
    WindowsBindingInstalledExeSha256,

    #[error("Windows update binding installer capability is not recognized")]
    WindowsBindingInstallerCapability,

    #[error("Windows update binding version {binding} does not match the selected release {plan}")]
    WindowsBindingVersionMismatch { binding: String, plan: String },

    #[error(
        "Windows update binding architecture {binding} does not match the selected target {plan}"
    )]
    WindowsBindingArchMismatch { binding: Arch, plan: Arch },

    #[error(
        "Windows update binding path {binding:?} does not match the selected artifact {plan:?}"
    )]
    WindowsBindingPathMismatch { binding: String, plan: String },

    #[error(
        "Windows update binding installer size or SHA-256 does not match the verified installer bytes"
    )]
    WindowsBindingInstallerMismatch,

    #[error(
        "Windows update binding was verified with a different update key than the verified update"
    )]
    WindowsBindingKeyMismatch,

    #[error("post-install executable bytes do not match the authenticated Windows update binding")]
    WindowsBindingInstalledExeMismatch,

    #[error("could not read the post-install executable for verification: {0}")]
    WindowsInstalledExeRead(#[source] io::Error),

    #[error("downloaded artifact size mismatch: expected {expected}, got {actual}")]
    ArtifactSizeMismatch { expected: u64, actual: u64 },

    #[error("downloaded artifact SHA-256 does not match the catalog")]
    ArtifactDigestMismatch,

    #[error("downloaded artifact signature verification failed")]
    ArtifactSignatureInvalid,
}
