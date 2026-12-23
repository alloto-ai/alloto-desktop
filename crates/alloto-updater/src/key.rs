//! The trusted Ed25519 update key and signature verification.
//!
//! The application must load this public key from its own configuration or
//! build, never from an envelope, payload, HTTP response, or any other
//! attacker-reachable input. This crate has no key discovery or key rotation
//! logic.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::{
    Error, catalog::CATALOG_SIGNING_CONTEXT, windows_binding::WINDOWS_BINDING_SIGNING_CONTEXT,
};

/// Exact raw public-key bytes identifying the pinned verifier.
///
/// This is the literal public-key label already carried by [`UpdateKey`], not
/// a new fingerprint or cryptographic construction. It lets verification
/// results from different roles prove they were authenticated by one exact
/// pinned key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyIdentity([u8; 32]);

/// A trusted Ed25519 public key used for both the catalog envelope and
/// detached artifact signatures.
#[derive(Clone, Debug)]
pub struct UpdateKey {
    verifying_key: VerifyingKey,
}

impl UpdateKey {
    /// Decode a standard-base64 32-byte Ed25519 public key.
    pub fn from_base64(value: &str) -> Result<Self, Error> {
        let bytes = STANDARD
            .decode(value.as_bytes())
            .map_err(Error::KeyBase64)?;
        let actual = bytes.len();
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error::KeyLength { actual })?;
        Self::from_bytes(bytes)
    }

    /// Validate and wrap a raw 32-byte Ed25519 public key.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Error> {
        VerifyingKey::from_bytes(&bytes)
            .map(|verifying_key| Self { verifying_key })
            .map_err(|_| Error::KeyInvalid)
    }

    /// Standard-base64 wire form of the public key.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.verifying_key.to_bytes())
    }

    /// Exact public-key identity of this pinned verifier.
    pub(crate) fn identity(&self) -> KeyIdentity {
        KeyIdentity(self.verifying_key.to_bytes())
    }

    /// Verify a catalog envelope signature.
    ///
    /// The signed message is [`CATALOG_SIGNING_CONTEXT`] followed by the exact
    /// payload bytes. The context prevents a catalog signature from being
    /// reused as an artifact signature.
    pub(crate) fn verify_catalog(&self, payload: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
        let mut message = Vec::with_capacity(CATALOG_SIGNING_CONTEXT.len() + payload.len());
        message.extend_from_slice(CATALOG_SIGNING_CONTEXT);
        message.extend_from_slice(payload);
        self.verify(&message, signature)
            .map_err(|_| Error::SignatureInvalid)
    }

    /// Verify the signature of a Windows installed-EXE binding descriptor.
    ///
    /// The signed message is [`WINDOWS_BINDING_SIGNING_CONTEXT`] followed by
    /// the exact payload bytes. The distinct context keeps catalog, artifact,
    /// and binding signatures disjoint.
    pub(crate) fn verify_windows_binding(
        &self,
        payload: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        let mut message = Vec::with_capacity(WINDOWS_BINDING_SIGNING_CONTEXT.len() + payload.len());
        message.extend_from_slice(WINDOWS_BINDING_SIGNING_CONTEXT);
        message.extend_from_slice(payload);
        self.verify(&message, signature)
            .map_err(|_| Error::WindowsBindingSignatureInvalid)
    }

    /// Verify a detached artifact signature over the exact artifact bytes.
    pub(crate) fn verify_artifact(
        &self,
        artifact: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        self.verify(artifact, signature)
            .map_err(|_| Error::ArtifactSignatureInvalid)
    }

    fn verify(
        &self,
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), ed25519_dalek::SignatureError> {
        let signature = Signature::from_bytes(signature);
        self.verifying_key.verify_strict(message, &signature)
    }
}
