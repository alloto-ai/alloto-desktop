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
//! SHA-256 of the installed executable the installer is expected to replace.
//! Binding succeeds only when all of those equal the selected [`UpdatePlan`],
//! the exact [`VerifiedUpdate`] bytes, and the caller-supplied digest of the
//! installed executable. A missing descriptor or a non-Windows target is
//! explicitly unavailable, never an unbound install path.
//!
//! This module performs no I/O, launches no process, and never executes an
//! installer. The future app-owned helper stage must still prove the installed
//! executable digest itself, hand process handles without a shell or elevation,
//! run NSIS with `/S /NS`, verify a same-path relaunch, and fall back to the
//! manual download path on any ambiguity.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;
use serde::{Deserialize, Deserializer};

use crate::{
    Arch, Error, MAX_ARTIFACT_BYTES, Os, Sha256Digest, UpdateKey, UpdatePlan, VerifiedUpdate,
    catalog::validate_artifact_path, wire::deserialize_object,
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

    /// SHA-256 of the installed executable the installer is expected to
    /// replace.
    pub fn installed_exe_sha256(&self) -> Sha256Digest {
        self.installed_exe_sha256
    }

    /// Bind this authenticated descriptor to an already verified update and
    /// the digest of the installed executable.
    ///
    /// The plan, its exact verified bytes, and the caller's installed-EXE
    /// digest must all match the descriptor. Any mismatch is refused.
    pub fn bind(
        self,
        update: VerifiedUpdate,
        installed_exe_sha256: Sha256Digest,
    ) -> Result<VerifiedWindowsUpdate, Error> {
        let plan = update.plan();
        let artifact = plan.artifact();

        if artifact.os != Os::Windows {
            return Err(Error::WindowsBindingUnsupportedTarget);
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
        if installed_exe_sha256 != self.installed_exe_sha256 {
            return Err(Error::WindowsBindingInstalledExeMismatch);
        }

        Ok(VerifiedWindowsUpdate {
            update,
            binding: self,
            installed_exe_sha256,
        })
    }
}

/// A Windows update that passed both the ordinary verified-artifact check and
/// the authenticated installed-EXE binding check.
///
/// This value is still not an installer capability: nothing here stages or
/// launches a process. The future app-owned helper stage must re-prove the
/// installed executable digest and own process handles, relaunch verification,
/// and manual fallback.
#[derive(Clone, Debug)]
pub struct VerifiedWindowsUpdate {
    update: VerifiedUpdate,
    binding: WindowsUpdateBinding,
    installed_exe_sha256: Sha256Digest,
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

    pub fn installed_exe_sha256(&self) -> Sha256Digest {
        self.installed_exe_sha256
    }

    pub fn update(&self) -> &VerifiedUpdate {
        &self.update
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
    /// The installer, target, version, architecture, and installed-EXE digest
    /// all match one authenticated binding descriptor.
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
    validate_binding_payload(payload)
}

fn validate_binding_payload(payload: BindingPayloadWire) -> Result<WindowsUpdateBinding, Error> {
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

    Ok(WindowsUpdateBinding {
        version: payload.version,
        arch: payload.arch,
        path: payload.path,
        installer_size: payload.size,
        installer_sha256,
        installed_exe_sha256,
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
pub fn bind_windows_update(
    update: VerifiedUpdate,
    descriptor: Option<&[u8]>,
    installed_exe_sha256: Sha256Digest,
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
    let binding = verify_windows_update_binding(descriptor, key)?;
    binding
        .bind(update, installed_exe_sha256)
        .map(|bound| WindowsBindingOutcome::Verified(Box::new(bound)))
}
