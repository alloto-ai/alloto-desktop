//! Authenticated binding of an expected installed Windows executable to one
//! exact verified NSIS installer.
//!
//! # Why a separate descriptor
//!
//! The V1 catalog signs the exact installer bytes for a target, version, and
//! architecture. It deliberately has no installed-EXE field: old clients reject
//! unknown fields, and adding an unsigned field would let anyone change which
//! installed executable an installer is allowed to replace. Changing the V1
//! artifact schema would also break legacy clients.
//!
//! This module therefore defines a narrow, separately signed descriptor whose
//! signature uses a distinct domain-separation context:
//!
//! ```text
//! "alloto-desktop-windows-update-binding/v1" || 0x00 || <exact payload bytes>
//! ```
//!
//! The catalog context (`alloto-desktop-update-catalog/v1\0`) and the raw
//! artifact signature remain disjoint, so a signature from one role can never
//! be replayed as another. Verification uses the same trusted [`UpdateKey`] and
//! standard Ed25519 library as the catalog and artifact checks.
//!
//! # What the descriptor binds
//!
//! The signed payload names the stable release version, Windows architecture,
//! exact catalog artifact path, exact installer size and SHA-256, and the
//! SHA-256 of the **expected new target-version executable** the NSIS
//! installer must leave at the installed path. It is not the digest of the
//! currently installed executable; proving the pre-install current path and
//! version is a separate helper-stage obligation that this descriptor does not
//! represent. An optional `installerCapability` field may authenticate a
//! future installer capability; absent or `manualOnlyNsis` keeps the current
//! signed NSIS installer manual-only. Binding succeeds only when the
//! descriptor fields equal the selected [`UpdatePlan`] and exact
//! [`VerifiedUpdate`] bytes, and when the descriptor, the verified update, and
//! the caller all name the same pinned [`UpdateKey`] identity. A missing
//! descriptor or a non-Windows target is explicitly unavailable, never an
//! unbound install path.
//!
//! The verified binding carries the expected installed-EXE digest as metadata
//! and offers a post-install check over exact bytes or an already-open handle
//! ([`VerifiedWindowsUpdate::verify_installed_executable`]), refusing old or
//! substituted bytes. That check is not a pre-install capability.
//!
//! This module performs no path-based I/O, launches no process, and never
//! executes an installer. The future app-owned helper stage must separately
//! prove the exact current executable path/version, hand process handles
//! without a shell or elevation, run NSIS with `/S /NS`, verify the post-install
//! executable through a handle with this check, verify a same-path relaunch,
//! and fall back to the manual download path on any ambiguity.

use std::{
    fs::File,
    io::{Read as _, Seek as _, SeekFrom},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;
use serde::{Deserialize, Deserializer};
use sha2::{Digest as _, Sha256};

use crate::{
    Arch, Error, KeyIdentity, MAX_ARTIFACT_BYTES, Os, Sha256Digest, UpdateKey, UpdatePlan,
    VerifiedUpdate, catalog::validate_artifact_path, wire::deserialize_object,
};

/// Exact schema string required in the binding envelope.
pub const WINDOWS_BINDING_ENVELOPE_SCHEMA: &str =
    "alloto-desktop-windows-update-binding-envelope/v1";

/// Exact schema string required in the signed binding payload.
pub const WINDOWS_BINDING_SCHEMA: &str = "alloto-desktop-windows-update-binding/v1";

/// Domain-separation prefix for the binding signature.
///
/// The signed bytes are this prefix followed by the exact payload bytes.
pub const WINDOWS_BINDING_SIGNING_CONTEXT: &[u8] = b"alloto-desktop-windows-update-binding/v1\0";

/// Maximum accepted binding envelope size, before JSON parsing.
pub const MAX_BINDING_ENVELOPE_BYTES: usize = 16 * 1024;

/// Maximum accepted decoded binding payload size, before JSON parsing.
pub const MAX_BINDING_PAYLOAD_BYTES: usize = 4 * 1024;

/// Wire value of the optional authenticated `installerCapability` field that
/// keeps the current signed NSIS installer manual-only.
pub const WINDOWS_INSTALLER_CAPABILITY_MANUAL_ONLY: &str = "manualOnlyNsis";

/// Wire value of a future authenticated installer capability that guarantees a
/// pinned actual HKCU target, busy refusal instead of terminating running
/// Alloto processes, and no termination by image name.
pub const WINDOWS_INSTALLER_CAPABILITY_PINNED_TARGET: &str = "pinnedTargetBusyRefusalNoNameKill";

/// What the authenticated Windows binding says about the installer's automatic
/// lifecycle safety.
///
/// This value is derived only from the signed binding payload verified with the
/// pinned update key. It is not a caller-supplied flag, so a lifecycle input
/// cannot spoof it. The current signed NSIS installer is
/// [`Self::ManualOnlyNsis`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsInstallerCapability {
    /// The current signed NSIS installer: it may restore a different
    /// destination from HKCU and terminate running processes by image name, so
    /// automatic install is unavailable and only manual official reinstall is
    /// offered.
    ManualOnlyNsis,
    /// A future authenticated installer that pins the actual target, refuses
    /// while Alloto is busy, and never terminates processes by image name.
    PinnedTargetBusyRefusalNoNameKill,
}

struct BindingEnvelopeWire {
    schema: String,
    payload: String,
    signature: String,
}

impl<'de> Deserialize<'de> for BindingEnvelopeWire {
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

struct BindingPayloadWire {
    schema: String,
    version: Version,
    os: Os,
    arch: Arch,
    path: String,
    size: u64,
    sha256: String,
    installed_exe_sha256: String,
    installer_capability: Option<String>,
}

impl<'de> Deserialize<'de> for BindingPayloadWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            version: Version,
            os: Os,
            arch: Arch,
            path: String,
            size: u64,
            sha256: String,
            #[serde(rename = "installedExeSha256")]
            installed_exe_sha256: String,
            #[serde(rename = "installerCapability")]
            installer_capability: Option<String>,
        }

        let Wire {
            schema,
            version,
            os,
            arch,
            path,
            size,
            sha256,
            installed_exe_sha256,
            installer_capability,
        } = deserialize_object(deserializer)?;
        Ok(Self {
            schema,
            version,
            os,
            arch,
            path,
            size,
            sha256,
            installed_exe_sha256,
            installer_capability,
        })
    }
}

/// A Windows update binding descriptor whose envelope signature and schema
/// have been verified with the trusted update key.
///
/// Values of this type cannot be constructed outside this crate, so binding
/// checks can rely on the validated fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsUpdateBinding {
    version: Version,
    arch: Arch,
    path: String,
    installer_size: u64,
    installer_sha256: Sha256Digest,
    installed_exe_sha256: Sha256Digest,
    installer_capability: WindowsInstallerCapability,
    key_identity: KeyIdentity,
}

impl WindowsUpdateBinding {
    /// The stable release version the descriptor binds.
    pub fn version(&self) -> &Version {
        &self.version
    }

    /// The Windows architecture the descriptor binds.
    pub fn arch(&self) -> Arch {
        self.arch
    }

    /// The exact immutable catalog artifact path the descriptor binds.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Exact installer byte length.
    pub fn installer_size(&self) -> u64 {
        self.installer_size
    }

    /// SHA-256 of the exact installer bytes.
    pub fn installer_sha256(&self) -> Sha256Digest {
        self.installer_sha256
    }

    /// SHA-256 of the expected new target-version executable the NSIS
    /// installer must leave at the installed path. This is not the digest of
    /// the currently installed executable.
    pub fn expected_installed_exe_sha256(&self) -> Sha256Digest {
        self.installed_exe_sha256
    }

    /// The authenticated installer capability declared by the signed payload.
    /// An absent field means the current signed NSIS installer, which is
    /// manual-only.
    pub fn installer_capability(&self) -> WindowsInstallerCapability {
        self.installer_capability
    }

    /// The exact pinned key identity that authenticated this binding.
    pub(crate) fn key_identity(&self) -> KeyIdentity {
        self.key_identity
    }

    /// Bind this authenticated descriptor to an already verified update.
    ///
    /// The plan, its exact verified bytes, and the pinned verifier identity
    /// must all match the descriptor. The descriptor's expected installed-EXE
    /// digest is carried as verified metadata for the later post-install
    /// check; it is never compared with the current executable here.
    pub fn bind(self, update: VerifiedUpdate) -> Result<VerifiedWindowsUpdate, Error> {
        let plan = update.plan();
        let artifact = plan.artifact();

        if artifact.os != Os::Windows {
            return Err(Error::WindowsBindingUnsupportedTarget);
        }
        if self.key_identity != update.key_identity() {
            return Err(Error::WindowsBindingKeyMismatch);
        }
        if plan.version() != &self.version {
            return Err(Error::WindowsBindingVersionMismatch {
                binding: self.version.to_string(),
                plan: plan.version().to_string(),
            });
        }
        if artifact.arch != self.arch {
            return Err(Error::WindowsBindingArchMismatch {
                binding: self.arch,
                plan: artifact.arch,
            });
        }
        if artifact.path != self.path {
            return Err(Error::WindowsBindingPathMismatch {
                binding: self.path.clone(),
                plan: artifact.path.clone(),
            });
        }
        if artifact.size != self.installer_size || artifact.sha256 != self.installer_sha256 {
            return Err(Error::WindowsBindingInstallerMismatch);
        }
        let bytes = update.bytes();
        if bytes.len() as u64 != self.installer_size
            || Sha256Digest::of(bytes) != self.installer_sha256
        {
            return Err(Error::WindowsBindingInstallerMismatch);
        }

        Ok(VerifiedWindowsUpdate {
            update,
            binding: self,
        })
    }
}

/// A Windows update that passed both the ordinary verified-artifact check and
/// the authenticated installed-EXE binding check.
///
/// This value is still not an installer capability: nothing here stages or
/// launches a process. It carries the expected new target-version executable
/// digest as verified metadata and can check post-install bytes through an
/// already-open handle. The future app-owned helper stage must separately
/// prove the pre-install current executable path/version, own process handles,
/// relaunch verification, and manual fallback.
#[derive(Clone, Debug)]
pub struct VerifiedWindowsUpdate {
    update: VerifiedUpdate,
    binding: WindowsUpdateBinding,
}

impl VerifiedWindowsUpdate {
    pub fn plan(&self) -> &UpdatePlan {
        self.update.plan()
    }

    pub fn version(&self) -> &Version {
        self.update.version()
    }

    pub fn binding(&self) -> &WindowsUpdateBinding {
        &self.binding
    }

    /// SHA-256 of the expected new target-version executable after NSIS.
    pub fn expected_installed_exe_sha256(&self) -> Sha256Digest {
        self.binding.expected_installed_exe_sha256()
    }

    /// The authenticated installer capability declared by the signed binding.
    pub fn installer_capability(&self) -> WindowsInstallerCapability {
        self.binding.installer_capability()
    }

    /// Post-install check over exact executable bytes.
    ///
    /// Refuses the old executable, a truncated file, or any other substituted
    /// bytes. This does not prove the pre-install current executable or that
    /// the bytes came from the installed path; the caller must obtain them
    /// from the exact installed handle after NSIS.
    pub fn verify_installed_executable_bytes(&self, bytes: &[u8]) -> Result<(), Error> {
        if Sha256Digest::of(bytes) != self.expected_installed_exe_sha256() {
            return Err(Error::WindowsBindingInstalledExeMismatch);
        }
        Ok(())
    }

    /// Post-install check over an already-open executable handle.
    ///
    /// Rewinds the caller-supplied handle to byte zero, reads the exact bytes
    /// from that handle (never by path), hashes them with bounded memory, and
    /// compares them with the expected new target-version executable digest.
    /// Refuses the old executable or any other substituted bytes.
    pub fn verify_installed_executable(&self, file: &File) -> Result<(), Error> {
        let mut reader = file;
        reader
            .seek(SeekFrom::Start(0))
            .map_err(Error::WindowsInstalledExeRead)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(Error::WindowsInstalledExeRead)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != *self.expected_installed_exe_sha256().as_bytes() {
            return Err(Error::WindowsBindingInstalledExeMismatch);
        }
        Ok(())
    }

    pub fn update(&self) -> &VerifiedUpdate {
        &self.update
    }

    /// The exact pinned key identity that authenticated the underlying update.
    pub(crate) fn key_identity(&self) -> KeyIdentity {
        self.update.key_identity()
    }

    pub fn into_update(self) -> VerifiedUpdate {
        self.update
    }
}

/// Why an otherwise verified Windows update has no binding to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsBindingUnavailable {
    /// No binding descriptor was supplied for the selected update.
    DescriptorMissing,
    /// The selected update is not a Windows target, so no binding is defined.
    UnsupportedTarget,
}

/// Result of resolving the authenticated Windows binding for an update.
#[derive(Clone, Debug)]
pub enum WindowsBindingOutcome {
    /// The installer, target, version, architecture, pinned verifier identity,
    /// and expected target-version installed-EXE digest all match one
    /// authenticated binding descriptor.
    Verified(Box<VerifiedWindowsUpdate>),
    /// No binding is available; the update must not be staged as a bound
    /// Windows update.
    Unavailable(WindowsBindingUnavailable),
}

/// Verify a bounded, signed Windows binding descriptor.
///
/// Steps, in order:
/// 1. reject an envelope larger than [`MAX_BINDING_ENVELOPE_BYTES`];
/// 2. parse the object-only envelope and require
///    [`WINDOWS_BINDING_ENVELOPE_SCHEMA`];
/// 3. base64-decode the payload and signature, enforcing
///    [`MAX_BINDING_PAYLOAD_BYTES`] and a 64-byte signature;
/// 4. verify the Ed25519 signature over the exact payload bytes with the
///    binding domain context;
/// 5. parse the object-only payload and validate schema, stable version,
///    Windows target, path, size, and digests.
pub fn verify_windows_update_binding(
    envelope: &[u8],
    key: &UpdateKey,
) -> Result<WindowsUpdateBinding, Error> {
    if envelope.len() > MAX_BINDING_ENVELOPE_BYTES {
        return Err(Error::WindowsBindingEnvelopeTooLarge {
            limit: MAX_BINDING_ENVELOPE_BYTES,
        });
    }

    let wire: BindingEnvelopeWire =
        serde_json::from_slice(envelope).map_err(Error::WindowsBindingEnvelopeJson)?;
    if wire.schema != WINDOWS_BINDING_ENVELOPE_SCHEMA {
        return Err(Error::WindowsBindingEnvelopeSchema);
    }

    let payload = STANDARD
        .decode(wire.payload.as_bytes())
        .map_err(Error::WindowsBindingPayloadBase64)?;
    if payload.len() > MAX_BINDING_PAYLOAD_BYTES {
        return Err(Error::WindowsBindingPayloadTooLarge {
            limit: MAX_BINDING_PAYLOAD_BYTES,
        });
    }

    let signature = STANDARD
        .decode(wire.signature.as_bytes())
        .map_err(Error::WindowsBindingSignatureBase64)?;
    let actual = signature.len();
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| Error::WindowsBindingSignatureLength { actual })?;

    key.verify_windows_binding(&payload, &signature)?;

    let payload: BindingPayloadWire =
        serde_json::from_slice(&payload).map_err(Error::WindowsBindingPayloadJson)?;
    validate_binding_payload(payload, key.identity())
}

fn validate_binding_payload(
    payload: BindingPayloadWire,
    key_identity: KeyIdentity,
) -> Result<WindowsUpdateBinding, Error> {
    if payload.schema != WINDOWS_BINDING_SCHEMA {
        return Err(Error::WindowsBindingPayloadSchema);
    }
    if !payload.version.pre.is_empty() || !payload.version.build.is_empty() {
        return Err(Error::WindowsBindingVersionUnstable {
            version: payload.version.to_string(),
        });
    }
    if payload.os != Os::Windows {
        return Err(Error::WindowsBindingUnsupportedTarget);
    }
    let file_name = validate_artifact_path(&payload.path, &payload.version)?;
    if !file_name.ends_with(".exe") || file_name.len() <= ".exe".len() {
        return Err(Error::WindowsBindingUnsupportedInstaller);
    }
    if payload.size == 0 || payload.size > MAX_ARTIFACT_BYTES {
        return Err(Error::WindowsBindingSize {
            limit: MAX_ARTIFACT_BYTES,
        });
    }
    let installer_sha256 =
        Sha256Digest::from_hex(&payload.sha256).map_err(|_| Error::WindowsBindingSha256)?;
    let installed_exe_sha256 = Sha256Digest::from_hex(&payload.installed_exe_sha256)
        .map_err(|_| Error::WindowsBindingInstalledExeSha256)?;
    let installer_capability = match payload.installer_capability.as_deref() {
        None | Some(WINDOWS_INSTALLER_CAPABILITY_MANUAL_ONLY) => {
            WindowsInstallerCapability::ManualOnlyNsis
        }
        Some(WINDOWS_INSTALLER_CAPABILITY_PINNED_TARGET) => {
            WindowsInstallerCapability::PinnedTargetBusyRefusalNoNameKill
        }
        Some(_) => return Err(Error::WindowsBindingInstallerCapability),
    };

    Ok(WindowsUpdateBinding {
        version: payload.version,
        arch: payload.arch,
        path: payload.path,
        installer_size: payload.size,
        installer_sha256,
        installed_exe_sha256,
        installer_capability,
        key_identity,
    })
}

/// Resolve and bind the authenticated Windows descriptor for one verified
/// update.
///
/// * A non-Windows update returns
///   [`WindowsBindingOutcome::Unavailable`] with
///   [`WindowsBindingUnavailable::UnsupportedTarget`].
/// * A missing descriptor returns `Unavailable` with
///   [`WindowsBindingUnavailable::DescriptorMissing`]; it never falls back to
///   an unbound install path.
/// * A present but invalid, untrusted, or mismatched descriptor is an error.
/// * The key must be the exact pinned verifier identity that authenticated
///   the update; a mixed or unpinned key is refused.
pub fn bind_windows_update(
    update: VerifiedUpdate,
    descriptor: Option<&[u8]>,
    key: &UpdateKey,
) -> Result<WindowsBindingOutcome, Error> {
    if update.plan().artifact().os != Os::Windows {
        return Ok(WindowsBindingOutcome::Unavailable(
            WindowsBindingUnavailable::UnsupportedTarget,
        ));
    }
    let Some(descriptor) = descriptor else {
        return Ok(WindowsBindingOutcome::Unavailable(
            WindowsBindingUnavailable::DescriptorMissing,
        ));
    };
    if update.key_identity() != key.identity() {
        return Err(Error::WindowsBindingKeyMismatch);
    }
    let binding = verify_windows_update_binding(descriptor, key)?;
    binding
        .bind(update)
        .map(|bound| WindowsBindingOutcome::Verified(Box::new(bound)))
}
