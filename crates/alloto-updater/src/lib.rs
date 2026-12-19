//! Signed update-catalog verification and artifact selection for Alloto
//! Desktop (D3 updater slice).
//!
//! # Scope
//!
//! This crate implements only the deterministic, testable core of D3:
//!
//! * a bounded, signed catalog envelope;
//! * exact-payload-bytes Ed25519 verification before parsing;
//! * strict object-only V1 schema, idempotent replay tracking over the last
//!   accepted `(generation, authenticated payload SHA-256)`, stable SemVer
//!   releases, target, numeric OS components, immutable path, size, SHA-256,
//!   and detached-signature validation;
//! * selection of the highest compatible strictly newer release, with no
//!   downgrade fallback;
//! * trusted URL construction for `dl.alloto.ai` and GitHub Releases, and
//!   mirror-only retry of the same selected artifact;
//! * bounded, inert HTTPS transport for the catalog and the selected artifact,
//!   with explicit redirect allowlists, fresh no-auth origin headers, platform
//!   TLS trust (macOS Keychain trust settings and Windows certificate stores)
//!   with an independent rustls leaf-hostname check, the
//!   platform/`*_PROXY`/`NO_PROXY` proxy policy, timeouts, byte caps
//!   enforced on the bytes actually read, and a separate 128 MiB trial
//!   in-memory budget below the 4 GiB wire maximum;
//! * verification of downloaded artifact bytes before they are handed on.
//!
//! It deliberately does not contain installer invocation, app/UI integration,
//! privilege elevation, automatic update checks, acceptance or download
//! persistence, catalog generation, key generation, release packaging, or CI
//! wiring. Those remain unclaimed by this slice. See `README.md` and
//! `WIRE_FORMAT.md` in this crate.
//!
//! # Trust
//!
//! Load [`UpdateKey`] from trusted application configuration, never from a
//! catalog, response, or user file. Persist [`VerifiedCatalog::acceptance`] (the
//! generation and authenticated payload SHA-256) after each accepted catalog so
//! replay protection is effective. Re-fetching the same generation and exact
//! payload is idempotent; a different payload under the same generation is
//! rejected.
//!
//! # Integration status
//!
//! This crate is a standalone trial workspace so the in-flight D1/D2 changes do
//! not collide with the repository root manifest. It is not yet a member of the
//! root Cargo workspace and is not wired into `alloto-desktop`. The desktop
//! workflow runs its locked tests inside this workspace, including the
//! hosted-only native platform harness. Integration is a separate step after
//! D1.

mod catalog;
mod digest;
mod error;
mod key;
mod proxy;
mod select;
mod sources;
mod transport;
mod version;
mod wire;

#[cfg(test)]
mod proxy_tests;

pub use catalog::{
    Artifact, CATALOG_SCHEMA, CATALOG_SIGNING_CONTEXT, CatalogPayload, ENVELOPE_SCHEMA,
    LastAcceptedCatalog, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_PATH_BYTES, MAX_ARTIFACTS_PER_RELEASE,
    MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES, MAX_RELEASES, Release, VerifiedCatalog,
    validate_payload, verify_catalog,
};
pub use digest::Sha256Digest;
pub use error::Error;
pub use key::UpdateKey;
pub use select::{
    DetachedSignature, PlannedArtifact, UpdatePlan, UpdateTrust, select_update, verify_artifact,
};
pub use sources::{
    CATALOG_URL, DownloadSource, DownloadTarget, GITHUB_BASE, PRIMARY_BASE, ReleaseSources,
};
pub use transport::{
    AcceptanceError, ArtifactDownload, CheckError, CheckOutcome, DownloadError, HttpRequest,
    HttpResponse, HttpTransport, MAX_REDIRECTS, ReqwestTransport, TRIAL_MAX_IN_MEMORY_BYTES,
    TransportConfig, TransportFailure, TransportSetupError, check_and_download_update,
    download_catalog_bytes, fetch_verified_artifact, fetch_verified_catalog,
};
pub use version::{Arch, MACOS_MINIMUM, Os, OsVersion, Target, WINDOWS_MINIMUM};
