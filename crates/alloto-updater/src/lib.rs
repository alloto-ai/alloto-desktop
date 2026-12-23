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
//! * verification of downloaded artifact bytes before they are handed on;
//! * bounded per-attempt byte progress for the actual artifact download. It
//!   resets on a mirror retry, never exceeds the signed size, is silent for the
//!   catalog and check-only paths, and reports verification only after the
//!   independent size, SHA-256, and signature checks pass;
//! * distinct check results for a current install, a newer-but-incompatible
//!   release, and a selected artifact missing from both trusted hosts, with
//!   offline/transport failures kept as errors instead of folded into any of
//!   those results;
//! * a durable, locked, atomically replaced record of the highest accepted
//!   catalog generation and authenticated manifest identity, with exact-retry
//!   idempotency and fail-closed corrupt-state handling; Unix uses
//!   descriptor-relative no-symlink I/O, and Windows pins local NTFS with
//!   handle-relative no-reparse I/O and owner-only DACLs but fails closed
//!   (`Unsupported`) for durable writes until non-elevated directory-entry
//!   durability has a hosted native proof; the record is independent of the
//!   installed application version, so it survives an app rollback;
//! * a guarded [`VerifiedUpdate`] handoff that retains the exact pinned key
//!   identity which authenticated its bytes, and an install-trial seam that
//!   stages verified bytes into a scoped root on Unix hosts, retains the
//!   previous macOS version until a verified startup, and models a startup
//!   failure/rollback. Windows targets are handoff-only: startup confirmation
//!   and rollback remain unproven, and Windows-host durable staging also fails
//!   closed until the hosted native durability proof is recorded;
//! * a draft authenticated Windows installed-EXE binding descriptor
//!   ([`WindowsUpdateBinding`]) verified with the trusted key and a disjoint
//!   signing context; it binds the exact verified NSIS installer bytes,
//!   target, version, architecture, one pinned key identity, and the expected
//!   new target-version installed-EXE SHA-256 (never the current EXE) without
//!   changing the V1 catalog schema, and offers a post-install exact-byte or
//!   open-handle check that refuses old bytes. Missing descriptors or
//!   non-Windows targets are unavailable, never an unbound install path;
//! * a dormant app-owned Windows NSIS install/restart lifecycle model
//!   ([`windows_lifecycle_availability`]): pinned per-user install identity
//!   including the bound HKCU package install directory, private handoff with
//!   a differently named helper, exact launched-helper handle/identity and
//!   private-channel readiness before clean app exit, owned old-app process
//!   handle wait with serialization/competing checks, absolute non-elevating
//!   current-user `CreateProcessW` `/S /NS`, pinned verified handles,
//!   installer exit 0 plus same-path signed new-EXE digest before ordinary
//!   relaunch, and manual official reinstall guidance for unsupported
//!   installers and partial/unknown identity. The current signed NSIS
//!   installer is manual-only: automatic handoff requires an authenticated
//!   future installer capability. It is explicitly unavailable in this build
//!   (no production trust, unproven Windows durability, no packaged helper)
//!   and is not wired to the app;
//! * build-time-only trust availability; this trial ships no production public
//!   key, so updates report unavailable and there is no runtime override.
//!
//! It deliberately does not contain live installer invocation, privilege
//! elevation, automatic update checks, release activation, catalog generation,
//! key generation, release packaging, or CI wiring. The install trial never runs
//! an installer or activates a release, and the dormant Windows lifecycle model
//! is explicitly unavailable and unwired. V1 has no expiry field and the client
//! makes no expiry promise. See `README.md` and `WIRE_FORMAT.md` in this crate.
//!
//! # Trust
//!
//! Load [`UpdateKey`] from trusted application configuration, never from a
//! catalog, response, or user file. [`trusted_update_key`] is the build-time
//! entry point for the released key; this trial ships none, so it reports
//! updates as unavailable and there is no runtime override. Persist
//! [`VerifiedCatalog::acceptance`] (the generation and authenticated payload
//! SHA-256) after each accepted catalog so replay protection is effective; use
//! [`CatalogStateStore`] or an equivalent durable store. Re-fetching the same
//! generation and exact payload is idempotent; a different payload under the
//! same generation is rejected.
//!
//! # Integration status
//!
//! This crate keeps its own standalone workspace and `Cargo.lock`; the root
//! workspace lists it under `exclude` and the desktop crate depends on it by
//! path. Root desktop builds therefore resolve the reviewed crate through the
//! pinned `crates/alloto-updater/Cargo.lock`, while the updater acceptance
//! workflows keep running its own `--locked` manifest. The bounded macOS
//! product slice in `alloto-desktop/src/updater.rs` attaches an `UpdateBackend`
//! that uses [`check_update_persisted_with_acceptance`] with the real native
//! host and an updater-owned private state root, then
//! [`fetch_verified_artifact_with_progress`] for the exact offered
//! [`UpdatePlan`] and the install-trial staging seam. It reports a safe scoped
//! staged state only: product-owned install, restart, rollback, and activation
//! remain unimplemented. With no build-time key the desktop build attaches no
//! backend and performs no update network, state, or staging work.
//!
//! The desktop workflow also runs this crate's locked tests, including the
//! hosted-only native platform harness.

mod catalog;
mod digest;
mod error;
mod fsutil;
mod handoff;
mod install_trial;
mod key;
pub(crate) use key::KeyIdentity;
mod proxy;
mod select;
mod sources;
mod state;
mod transport;
mod trust;
mod version;
mod windows_binding;
mod windows_lifecycle;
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
pub use handoff::{HandoffOutcome, VerifiedUpdate};
pub use install_trial::{
    ExplicitHandoff, InstallTrial, MAX_TRIAL_STATE_BYTES, PendingInstall, RollbackOutcome,
    StageOutcome, StagedInstall, StartupConfirmation, TRIAL_STATE_SCHEMA, TrialError, TrialState,
    TrialVersion,
};
pub use key::UpdateKey;
pub use select::{
    DetachedSignature, PlannedArtifact, UpdatePlan, UpdateTrust, select_update, verify_artifact,
};
pub use sources::{
    CATALOG_URL, DownloadSource, DownloadTarget, GITHUB_BASE, PRIMARY_BASE, ReleaseSources,
};
pub use state::{
    CatalogState, CatalogStateLock, CatalogStateStore, MAX_STATE_BYTES, RecordedState,
    STATE_SCHEMA, StateError,
};
pub use transport::{
    AcceptanceError, ArtifactDownload, ArtifactProgress, ArtifactProgressObserver, CheckError,
    CheckOutcome, CheckStatus, DownloadError, HttpRequest, HttpResponse, HttpTransport,
    MAX_REDIRECTS, PersistedCheck, ReqwestTransport, TRIAL_MAX_IN_MEMORY_BYTES, TransportConfig,
    TransportFailure, TransportSetupError, check_and_download_update,
    check_and_download_update_persisted, check_and_download_update_persisted_with_progress,
    check_and_download_update_with_progress, check_update_persisted,
    check_update_persisted_with_acceptance, download_catalog_bytes, fetch_verified_artifact,
    fetch_verified_artifact_with_progress, fetch_verified_catalog,
};
pub use trust::{
    PRODUCTION_UPDATE_PUBLIC_KEY, UnavailableReason, UpdateAvailability, trusted_update_key,
};
pub use version::{Arch, MACOS_MINIMUM, Os, OsVersion, Target, WINDOWS_MINIMUM};
pub use windows_binding::{
    MAX_BINDING_ENVELOPE_BYTES, MAX_BINDING_PAYLOAD_BYTES, VerifiedWindowsUpdate,
    WINDOWS_BINDING_ENVELOPE_SCHEMA, WINDOWS_BINDING_SCHEMA, WINDOWS_BINDING_SIGNING_CONTEXT,
    WINDOWS_INSTALLER_CAPABILITY_MANUAL_ONLY, WINDOWS_INSTALLER_CAPABILITY_PINNED_TARGET,
    WindowsBindingOutcome, WindowsBindingUnavailable, WindowsInstallerCapability,
    WindowsUpdateBinding, bind_windows_update, verify_windows_update_binding,
};
pub use windows_lifecycle::{
    ManualReinstallGuidance, ManualReinstallReason, WINDOWS_INSTALL_DIRECTORY_NAME,
    WINDOWS_INSTALLED_EXECUTABLE_NAME, WINDOWS_NSIS_SILENT_ARGS,
    WINDOWS_PACKAGE_INSTALL_REGISTRY_KEY, WINDOWS_PRIVATE_HANDOFF_COMPONENTS,
    WINDOWS_UPDATE_HELPER_NAME, WindowsAppAction, WindowsAppHandoff, WindowsAppHandoffState,
    WindowsHandleIdentity, WindowsHandoffBinding, WindowsHandoffLayout, WindowsHelperArming,
    WindowsHelperLifecycle, WindowsHelperPhase, WindowsHelperPlan, WindowsHelperReadyEvidence,
    WindowsHelperStep, WindowsInstallFacts, WindowsInstallPin, WindowsInstalledExecutableEvidence,
    WindowsInstallerEvidence, WindowsInstallerExit, WindowsLaunchedHelper, WindowsLifecycleEntry,
    WindowsLifecycleEnvironment, WindowsLifecycleInputs, WindowsLifecycleNotStarted,
    WindowsLifecycleOutcome, WindowsLifecycleRefusal, WindowsLifecycleRequest,
    WindowsLifecycleStart, WindowsLifecycleTransaction, WindowsLifecycleUnavailable,
    WindowsOldAppExitObservation, WindowsOldAppHandleEvidence, WindowsPackageInstallDirectory,
    WindowsPrivateChannel, WindowsProcessIdentity, WindowsStartedProcessEvidence,
    prepare_windows_lifecycle, windows_lifecycle_availability,
};
