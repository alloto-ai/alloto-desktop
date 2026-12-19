//! Inert test-only keys and fixture builders.
//!
//! The seeds below are deliberately public constants in test code. They must
//! never be used to sign a real catalog or artifact.

#![allow(dead_code)]

use alloto_updater::{
    Arch, Artifact, CATALOG_SCHEMA, CATALOG_SIGNING_CONTEXT, CatalogPayload, ENVELOPE_SCHEMA, Os,
    OsVersion, Release, UpdateKey,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use semver::Version;
use sha2::{Digest as _, Sha256};

/// Inert, test-only signing seed. Not a production key.
pub const TEST_ONLY_SIGNING_SEED: [u8; 32] = [0x5a; 32];

/// A second inert, test-only seed used to prove wrong-key rejection.
pub const TEST_ONLY_OTHER_SEED: [u8; 32] = [0x6b; 32];

/// Bytes the default fixture artifact signature covers.
pub const ARTIFACT_BYTES: &[u8] = b"inert alloto updater test artifact bytes";

pub fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&TEST_ONLY_SIGNING_SEED)
}

pub fn other_signing_key() -> SigningKey {
    SigningKey::from_bytes(&TEST_ONLY_OTHER_SEED)
}

pub fn update_key() -> UpdateKey {
    UpdateKey::from_bytes(signing_key().verifying_key().to_bytes()).expect("valid test key")
}

pub fn other_update_key() -> UpdateKey {
    UpdateKey::from_bytes(other_signing_key().verifying_key().to_bytes()).expect("valid test key")
}

pub fn version(value: &str) -> Version {
    Version::parse(value).expect("valid test SemVer")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

pub fn sign_catalog(payload: &[u8], key: &SigningKey) -> [u8; 64] {
    let mut message = Vec::with_capacity(CATALOG_SIGNING_CONTEXT.len() + payload.len());
    message.extend_from_slice(CATALOG_SIGNING_CONTEXT);
    message.extend_from_slice(payload);
    key.sign(&message).to_bytes()
}

pub fn envelope(payload: &CatalogPayload) -> Vec<u8> {
    envelope_from_bytes(&payload_bytes(payload))
}

pub fn envelope_from_bytes(payload: &[u8]) -> Vec<u8> {
    envelope_signed_by(payload, &signing_key())
}

pub fn envelope_signed_by(payload: &[u8], key: &SigningKey) -> Vec<u8> {
    envelope_with_signature(payload, &sign_catalog(payload, key), ENVELOPE_SCHEMA)
}

pub fn envelope_with_signature(payload: &[u8], signature: &[u8; 64], schema: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema": schema,
        "payload": STANDARD.encode(payload),
        "signature": STANDARD.encode(signature),
    }))
    .expect("serialize test envelope")
}

pub fn payload(generation: u64, releases: Vec<Release>) -> CatalogPayload {
    CatalogPayload {
        schema: CATALOG_SCHEMA.to_owned(),
        generation,
        releases,
    }
}

pub fn payload_bytes(payload: &CatalogPayload) -> Vec<u8> {
    serde_json::to_vec(payload).expect("serialize test payload")
}

pub fn release(version: Version, artifacts: Vec<Artifact>) -> Release {
    Release { version, artifacts }
}

pub fn artifact(os: Os, arch: Arch, minimum_os: OsVersion, version: &Version) -> Artifact {
    let extension = match os {
        Os::Macos => "dmg",
        Os::Windows => "exe",
    };
    let file_name = format!("Alloto-{}-{}.{extension}", os.as_str(), arch.as_str());
    artifact_signed_with(
        os,
        arch,
        minimum_os,
        version,
        &file_name,
        ARTIFACT_BYTES,
        &signing_key(),
    )
}

pub fn artifact_signed_with(
    os: Os,
    arch: Arch,
    minimum_os: OsVersion,
    version: &Version,
    file_name: &str,
    bytes: &[u8],
    key: &SigningKey,
) -> Artifact {
    let signature = key.sign(bytes).to_bytes();
    Artifact {
        os,
        arch,
        minimum_os,
        path: format!("v{version}/{}/{}/{}", os.as_str(), arch.as_str(), file_name),
        size: bytes.len() as u64,
        sha256: sha256_hex(bytes),
        signature: STANDARD.encode(signature),
    }
}

pub fn installers(version: &Version, minimum_os: OsVersion) -> Vec<Artifact> {
    vec![
        artifact(Os::Macos, Arch::Aarch64, minimum_os, version),
        artifact(Os::Macos, Arch::X86_64, minimum_os, version),
        artifact(Os::Windows, Arch::X86_64, minimum_os, version),
        artifact(Os::Windows, Arch::Aarch64, minimum_os, version),
    ]
}
