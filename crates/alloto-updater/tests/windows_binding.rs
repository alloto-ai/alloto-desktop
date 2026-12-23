//! Authenticated Windows installed-EXE binding descriptor: fixture acceptance,
//! missing/unsupported trust, mismatch refusal, and unchanged V1 catalog
//! compatibility.
//!
//! Everything here uses inert test keys and fixture bytes. No installer is
//! executed and no real application data is read or written.

mod support;

#[cfg(unix)]
use alloto_updater::StageOutcome;
use alloto_updater::{
    Arch, Error, Os, Sha256Digest, Target, UpdateTrust, VerifiedUpdate,
    WINDOWS_BINDING_ENVELOPE_SCHEMA, WINDOWS_BINDING_SCHEMA,
    WINDOWS_INSTALLER_CAPABILITY_MANUAL_ONLY, WINDOWS_INSTALLER_CAPABILITY_PINNED_TARGET,
    WINDOWS_MINIMUM, WindowsBindingOutcome, WindowsBindingUnavailable, WindowsInstallerCapability,
    bind_windows_update, select_update, verify_catalog, verify_windows_update_binding,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::Signer as _;
use serde_json::json;
use support::TempRoot;
use support::{
    artifact_signed_with, binding_envelope, binding_envelope_signed_by,
    binding_envelope_with_signature, envelope, envelope_from_bytes, other_signing_key,
    other_update_key, payload, release, sha256_hex, sign_catalog, signing_key, update_key, version,
};

const INSTALLER_BYTES: &[u8] = b"MZ inert Windows NSIS installer bytes for Alloto 0.4.0";
/// The currently installed (old) executable that must never satisfy the
/// post-install check for the target version.
const OLD_INSTALLED_EXE_BYTES: &[u8] =
    b"MZ inert currently installed Alloto executable bytes 0.3.0";
/// The expected new target-version executable NSIS must leave after install.
const NEW_INSTALLED_EXE_BYTES: &[u8] =
    b"MZ inert expected target-version Alloto executable bytes 0.4.0";

fn verified_update_for(
    os: Os,
    arch: Arch,
    release_version: &str,
    installer: &[u8],
) -> VerifiedUpdate {
    let minimum_os = os.minimum_supported();
    let parsed = version(release_version);
    let file_name = match os {
        Os::Macos => format!("Alloto-{release_version}.dmg"),
        Os::Windows => format!("Alloto-{release_version}-{}.exe", arch.as_str()),
    };
    let artifact = artifact_signed_with(
        os,
        arch,
        minimum_os,
        &parsed,
        &file_name,
        installer,
        &signing_key(),
    );
    let catalog = verify_catalog(
        &envelope(&payload(7, vec![release(parsed, vec![artifact])])),
        &update_key(),
    )
    .expect("valid single-release test catalog");
    let plan = select_update(
        &catalog,
        Target::new(os, arch, minimum_os),
        &UpdateTrust::new(version("0.1.0"), None),
    )
    .expect("selection succeeds")
    .expect("an update exists");
    VerifiedUpdate::new(plan, installer.to_vec(), &update_key()).expect("verified handoff")
}

fn windows_update(release_version: &str, arch: Arch) -> VerifiedUpdate {
    verified_update_for(Os::Windows, arch, release_version, INSTALLER_BYTES)
}

fn binding_path(release_version: &str, arch: Arch) -> String {
    format!(
        "v{release_version}/windows/{}/Alloto-{release_version}-{}.exe",
        arch.as_str(),
        arch.as_str()
    )
}

fn binding_value(release_version: &str, arch: Arch) -> serde_json::Value {
    json!({
        "schema": WINDOWS_BINDING_SCHEMA,
        "version": release_version,
        "os": "windows",
        "arch": arch.as_str(),
        "path": binding_path(release_version, arch),
        "size": INSTALLER_BYTES.len() as u64,
        "sha256": sha256_hex(INSTALLER_BYTES),
        "installedExeSha256": sha256_hex(NEW_INSTALLED_EXE_BYTES),
    })
}

fn binding_payload(release_version: &str, arch: Arch) -> Vec<u8> {
    serde_json::to_vec(&binding_value(release_version, arch)).expect("binding payload JSON")
}

fn binding_payload_value(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("binding payload JSON")
}

#[test]
fn authenticated_binding_accepts_the_exact_windows_installer_and_expected_new_exe() {
    let update = windows_update("0.4.0", Arch::X86_64);
    let payload_bytes = binding_payload("0.4.0", Arch::X86_64);
    let descriptor = binding_envelope(&payload_bytes);

    let binding = verify_windows_update_binding(&descriptor, &update_key())
        .expect("binding descriptor verifies with the trusted key");
    assert_eq!(binding.version(), &version("0.4.0"));
    assert_eq!(binding.arch(), Arch::X86_64);
    assert_eq!(binding.path(), binding_path("0.4.0", Arch::X86_64));
    assert_eq!(binding.installer_size(), INSTALLER_BYTES.len() as u64);
    assert_eq!(
        binding.installer_sha256(),
        Sha256Digest::of(INSTALLER_BYTES)
    );
    assert_eq!(
        binding.expected_installed_exe_sha256(),
        Sha256Digest::of(NEW_INSTALLED_EXE_BYTES)
    );
    assert_ne!(
        Sha256Digest::of(OLD_INSTALLED_EXE_BYTES),
        Sha256Digest::of(NEW_INSTALLED_EXE_BYTES),
        "the test must use differentiated old and new executable bytes"
    );

    let outcome = bind_windows_update(update, Some(&descriptor), &update_key())
        .expect("matching binding is accepted");
    let WindowsBindingOutcome::Verified(bound) = outcome else {
        panic!("a matching Windows binding must be verified: {outcome:?}");
    };
    assert_eq!(bound.version(), &version("0.4.0"));
    assert_eq!(bound.binding(), &binding);
    assert_eq!(
        bound.expected_installed_exe_sha256(),
        Sha256Digest::of(NEW_INSTALLED_EXE_BYTES)
    );
    assert_eq!(bound.update().bytes(), INSTALLER_BYTES);
    assert_eq!(
        bound.plan().artifact().sha256,
        Sha256Digest::of(INSTALLER_BYTES)
    );
    assert_eq!(bound.plan().artifact().os, Os::Windows);
    assert_eq!(bound.plan().artifact().arch, Arch::X86_64);
    assert_eq!(
        bound.installer_capability(),
        WindowsInstallerCapability::ManualOnlyNsis,
        "a binding without the optional field stays manual-only"
    );
}

#[test]
fn installer_capability_is_optional_and_authenticated_by_the_signed_binding() {
    let payload_bytes = binding_payload("0.4.0", Arch::X86_64);
    let binding = verify_windows_update_binding(&binding_envelope(&payload_bytes), &update_key())
        .expect("binding verifies");
    assert_eq!(
        binding.installer_capability(),
        WindowsInstallerCapability::ManualOnlyNsis
    );

    let mut explicit_manual = binding_value("0.4.0", Arch::X86_64);
    explicit_manual["installerCapability"] = json!(WINDOWS_INSTALLER_CAPABILITY_MANUAL_ONLY);
    let manual_bytes = binding_payload_value(&explicit_manual);
    let binding = verify_windows_update_binding(&binding_envelope(&manual_bytes), &update_key())
        .expect("explicit manual-only capability verifies");
    assert_eq!(
        binding.installer_capability(),
        WindowsInstallerCapability::ManualOnlyNsis
    );

    let mut capable = binding_value("0.4.0", Arch::X86_64);
    capable["installerCapability"] = json!(WINDOWS_INSTALLER_CAPABILITY_PINNED_TARGET);
    let capable_bytes = binding_payload_value(&capable);
    let descriptor = binding_envelope(&capable_bytes);
    let binding = verify_windows_update_binding(&descriptor, &update_key())
        .expect("signed capability verifies with the pinned key");
    assert_eq!(
        binding.installer_capability(),
        WindowsInstallerCapability::PinnedTargetBusyRefusalNoNameKill
    );
    let WindowsBindingOutcome::Verified(bound) = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&descriptor),
        &update_key(),
    )
    .expect("binding succeeds") else {
        panic!("a matching capability binding must be verified");
    };
    assert_eq!(
        bound.installer_capability(),
        WindowsInstallerCapability::PinnedTargetBusyRefusalNoNameKill
    );

    let mut unknown = binding_value("0.4.0", Arch::X86_64);
    unknown["installerCapability"] = json!("unrecognizedCapability");
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&unknown)),
        &update_key(),
    )
    .expect_err("an unknown installer capability must fail");
    assert!(
        matches!(error, Error::WindowsBindingInstallerCapability),
        "{error:?}"
    );

    let untrusted = binding_envelope_signed_by(&capable_bytes, &other_signing_key());
    let error = verify_windows_update_binding(&untrusted, &update_key())
        .expect_err("a capability signed by another key must fail");
    assert!(
        matches!(error, Error::WindowsBindingSignatureInvalid),
        "{error:?}"
    );
}

#[test]
fn a_direct_binding_carries_expected_new_exe_and_refuses_old_bytes_post_install() {
    let payload_bytes = binding_payload("0.4.0", Arch::X86_64);
    let binding = verify_windows_update_binding(&binding_envelope(&payload_bytes), &update_key())
        .expect("binding verifies");

    let bound = binding
        .clone()
        .bind(windows_update("0.4.0", Arch::X86_64))
        .expect("binding carries the expected target-version EXE digest");
    assert_eq!(
        bound.expected_installed_exe_sha256(),
        Sha256Digest::of(NEW_INSTALLED_EXE_BYTES)
    );

    bound
        .verify_installed_executable_bytes(NEW_INSTALLED_EXE_BYTES)
        .expect("exact new target-version bytes pass the post-install check");
    let error = bound
        .verify_installed_executable_bytes(OLD_INSTALLED_EXE_BYTES)
        .expect_err("the old current executable must be refused post-install");
    assert!(
        matches!(error, Error::WindowsBindingInstalledExeMismatch),
        "{error:?}"
    );
    let error = bound
        .verify_installed_executable_bytes(b"a different or truncated installed executable")
        .expect_err("substituted bytes must be refused post-install");
    assert!(
        matches!(error, Error::WindowsBindingInstalledExeMismatch),
        "{error:?}"
    );

    let root = TempRoot::new("windows-post-install-check");
    let old_path = root.join("old-Alloto.exe");
    std::fs::write(&old_path, OLD_INSTALLED_EXE_BYTES).expect("write old fixture");
    let old_file = std::fs::File::open(&old_path).expect("open old fixture");
    let error = bound
        .verify_installed_executable(&old_file)
        .expect_err("the old handle bytes must be refused post-install");
    assert!(
        matches!(error, Error::WindowsBindingInstalledExeMismatch),
        "{error:?}"
    );

    let new_path = root.join("new-Alloto.exe");
    std::fs::write(&new_path, NEW_INSTALLED_EXE_BYTES).expect("write new fixture");
    let mut new_file = std::fs::File::open(&new_path).expect("open new fixture");
    use std::io::{Seek as _, SeekFrom};
    new_file
        .seek(SeekFrom::End(0))
        .expect("leave the handle at the end before the post-install check");
    bound
        .verify_installed_executable(&new_file)
        .expect("exact new target-version handle bytes pass the post-install check");
}

#[test]
fn mixed_verifier_keys_are_refused() {
    let payload_bytes = binding_payload("0.4.0", Arch::X86_64);
    let descriptor = binding_envelope_signed_by(&payload_bytes, &other_signing_key());
    let other_binding = verify_windows_update_binding(&descriptor, &other_update_key())
        .expect("the other key verifies its own descriptor");

    let error = other_binding
        .clone()
        .bind(windows_update("0.4.0", Arch::X86_64))
        .expect_err("a descriptor verified under another key must not bind");
    assert!(
        matches!(error, Error::WindowsBindingKeyMismatch),
        "{error:?}"
    );

    let error = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&descriptor),
        &other_update_key(),
    )
    .expect_err("the update verifier and descriptor verifier must be the same key");
    assert!(
        matches!(error, Error::WindowsBindingKeyMismatch),
        "{error:?}"
    );
}

#[test]
fn one_pinned_key_is_borrowed_for_catalog_artifact_and_descriptor() {
    let pinned = update_key();
    let descriptor = binding_envelope(&binding_payload("0.4.0", Arch::X86_64));
    let outcome = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&descriptor),
        &pinned,
    )
    .expect("the same pinned key verifies the catalog, artifact, and descriptor");
    assert!(matches!(outcome, WindowsBindingOutcome::Verified(_)));

    let error = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&descriptor),
        &other_update_key(),
    )
    .expect_err("borrowing a different pinned key must be refused");
    assert!(
        matches!(error, Error::WindowsBindingKeyMismatch),
        "{error:?}"
    );
}

#[test]
fn missing_descriptor_or_non_windows_target_is_unavailable() {
    let outcome = bind_windows_update(windows_update("0.4.0", Arch::X86_64), None, &update_key())
        .expect("a missing descriptor is unavailable, not a trust bypass");
    assert!(
        matches!(
            outcome,
            WindowsBindingOutcome::Unavailable(WindowsBindingUnavailable::DescriptorMissing)
        ),
        "{outcome:?}"
    );

    let descriptor = binding_envelope(&binding_payload("0.4.0", Arch::X86_64));
    let macos = verified_update_for(
        Os::Macos,
        Arch::Aarch64,
        "0.4.0",
        b"inert macOS payload that has no Windows binding",
    );
    let outcome = bind_windows_update(macos, Some(&descriptor), &update_key())
        .expect("a non-Windows target has no binding and is unavailable");
    assert!(
        matches!(
            outcome,
            WindowsBindingOutcome::Unavailable(WindowsBindingUnavailable::UnsupportedTarget)
        ),
        "{outcome:?}"
    );
}

#[test]
fn mismatched_installer_identity_is_refused() {
    // A self-consistent descriptor for different installer bytes must not bind
    // to the catalog's verified installer.
    let mut value = binding_value("0.4.0", Arch::X86_64);
    value["sha256"] = json!(sha256_hex(b"other installer bytes"));
    let other_descriptor = binding_envelope(&binding_payload_value(&value));
    let error = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&other_descriptor),
        &update_key(),
    )
    .expect_err("installer digest mismatch must be refused");
    assert!(
        matches!(error, Error::WindowsBindingInstallerMismatch),
        "{error:?}"
    );

    let mut value = binding_value("0.4.0", Arch::X86_64);
    value["size"] = json!(INSTALLER_BYTES.len() as u64 + 1);
    let wrong_size = binding_envelope(&binding_payload_value(&value));
    let error = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&wrong_size),
        &update_key(),
    )
    .expect_err("installer size mismatch must be refused");
    assert!(
        matches!(error, Error::WindowsBindingInstallerMismatch),
        "{error:?}"
    );
}

#[test]
fn mismatched_version_arch_and_path_are_refused() {
    let older_binding = binding_envelope(&binding_payload("0.4.0", Arch::X86_64));
    let error = bind_windows_update(
        windows_update("0.5.0", Arch::X86_64),
        Some(&older_binding),
        &update_key(),
    )
    .expect_err("version mismatch must be refused");
    assert!(
        matches!(error, Error::WindowsBindingVersionMismatch { .. }),
        "{error:?}"
    );

    // Keep the path identical so the architecture check is the one that fails.
    let mut value = binding_value("0.4.0", Arch::X86_64);
    value["arch"] = json!("aarch64");
    value["path"] = json!(binding_path("0.4.0", Arch::X86_64));
    let wrong_arch = binding_envelope(&binding_payload_value(&value));
    let error = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&wrong_arch),
        &update_key(),
    )
    .expect_err("arch mismatch must be refused");
    assert!(
        matches!(error, Error::WindowsBindingArchMismatch { .. }),
        "{error:?}"
    );

    let mut value = binding_value("0.4.0", Arch::X86_64);
    value["path"] = json!("v0.4.0/windows/x86_64/Alloto-other-installer.exe");
    let wrong_path = binding_envelope(&binding_payload_value(&value));
    let error = bind_windows_update(
        windows_update("0.4.0", Arch::X86_64),
        Some(&wrong_path),
        &update_key(),
    )
    .expect_err("path mismatch must be refused");
    assert!(
        matches!(error, Error::WindowsBindingPathMismatch { .. }),
        "{error:?}"
    );
}

#[test]
fn wrong_key_wrong_domain_and_tampered_descriptors_are_refused() {
    let payload_bytes = binding_payload("0.4.0", Arch::X86_64);

    let wrong_key = binding_envelope_signed_by(&payload_bytes, &other_signing_key());
    let error = verify_windows_update_binding(&wrong_key, &update_key())
        .expect_err("a descriptor signed by another key must fail");
    assert!(
        matches!(error, Error::WindowsBindingSignatureInvalid),
        "{error:?}"
    );

    // A catalog-domain signature over the same payload is a disjoint signature
    // and must never verify as a binding descriptor.
    let catalog_domain = binding_envelope_with_signature(
        &payload_bytes,
        &sign_catalog(&payload_bytes, &signing_key()),
    );
    let error = verify_windows_update_binding(&catalog_domain, &update_key())
        .expect_err("catalog domain separation must hold");
    assert!(
        matches!(error, Error::WindowsBindingSignatureInvalid),
        "{error:?}"
    );

    let raw_signature = binding_envelope_with_signature(
        &payload_bytes,
        &signing_key().sign(&payload_bytes).to_bytes(),
    );
    let error = verify_windows_update_binding(&raw_signature, &update_key())
        .expect_err("a raw artifact-style signature must not verify a binding");
    assert!(
        matches!(error, Error::WindowsBindingSignatureInvalid),
        "{error:?}"
    );

    let mut tampered = binding_value("0.4.0", Arch::X86_64);
    tampered["installedExeSha256"] = json!(sha256_hex(b"tampered installed EXE"));
    let envelope = binding_envelope(&payload_bytes);
    let mut value: serde_json::Value = serde_json::from_slice(&envelope).expect("envelope JSON");
    value["payload"] = json!(STANDARD.encode(binding_payload_value(&tampered)));
    let tampered_envelope = serde_json::to_vec(&value).expect("envelope bytes");
    let error = verify_windows_update_binding(&tampered_envelope, &update_key())
        .expect_err("tampered payload bytes must fail verification");
    assert!(
        matches!(error, Error::WindowsBindingSignatureInvalid),
        "{error:?}"
    );
}

#[test]
fn malformed_or_unsupported_descriptors_fail_closed() {
    let valid = binding_value("0.4.0", Arch::X86_64);

    let mut value = valid.clone();
    value["os"] = json!("macos");
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("a non-Windows binding target must fail");
    assert!(
        matches!(error, Error::WindowsBindingUnsupportedTarget),
        "{error:?}"
    );

    let mut value = valid.clone();
    value["path"] = json!("v0.4.0/windows/x86_64/Alloto-installer.msi");
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("a non-EXE installer binding must fail");
    assert!(
        matches!(error, Error::WindowsBindingUnsupportedInstaller),
        "{error:?}"
    );

    let mut value = valid.clone();
    value["version"] = json!("0.4.0-beta.1");
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("an unstable version must fail");
    assert!(
        matches!(error, Error::WindowsBindingVersionUnstable { .. }),
        "{error:?}"
    );

    let mut value = valid.clone();
    value["sha256"] = json!(sha256_hex(INSTALLER_BYTES).to_uppercase());
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("an uppercase installer digest must fail");
    assert!(matches!(error, Error::WindowsBindingSha256), "{error:?}");

    let mut value = valid.clone();
    value["installedExeSha256"] = json!(sha256_hex(NEW_INSTALLED_EXE_BYTES).to_uppercase());
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("an uppercase installed EXE digest must fail");
    assert!(
        matches!(error, Error::WindowsBindingInstalledExeSha256),
        "{error:?}"
    );

    let mut value = valid.clone();
    value
        .as_object_mut()
        .expect("payload object")
        .remove("installedExeSha256");
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("a missing installed EXE digest must fail");
    assert!(
        matches!(error, Error::WindowsBindingPayloadJson(_)),
        "{error:?}"
    );

    let mut value = valid.clone();
    value["unexpected"] = json!(true);
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("an unknown payload field must fail");
    assert!(
        matches!(error, Error::WindowsBindingPayloadJson(_)),
        "{error:?}"
    );

    let positional = json!([
        WINDOWS_BINDING_SCHEMA,
        "0.4.0",
        "windows",
        "x86_64",
        binding_path("0.4.0", Arch::X86_64),
        INSTALLER_BYTES.len() as u64,
        sha256_hex(INSTALLER_BYTES),
        sha256_hex(NEW_INSTALLED_EXE_BYTES),
    ]);
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&positional)),
        &update_key(),
    )
    .expect_err("a positional payload must fail");
    assert!(
        matches!(error, Error::WindowsBindingPayloadJson(_)),
        "{error:?}"
    );

    let mut value = valid.clone();
    value["schema"] = json!("alloto-desktop-windows-update-binding/v2");
    let error = verify_windows_update_binding(
        &binding_envelope(&binding_payload_value(&value)),
        &update_key(),
    )
    .expect_err("an unknown payload schema must fail");
    assert!(
        matches!(error, Error::WindowsBindingPayloadSchema),
        "{error:?}"
    );

    let payload_bytes = binding_payload("0.4.0", Arch::X86_64);
    let signature = support::sign_windows_binding(&payload_bytes, &signing_key());
    let duplicate_payload = format!(
        r#"{{"schema":"{WINDOWS_BINDING_SCHEMA}","schema":"{WINDOWS_BINDING_SCHEMA}","version":"0.4.0","os":"windows","arch":"x86_64","path":"{}","size":{},"sha256":"{}","installedExeSha256":"{}"}}"#,
        binding_path("0.4.0", Arch::X86_64),
        INSTALLER_BYTES.len(),
        sha256_hex(INSTALLER_BYTES),
        sha256_hex(NEW_INSTALLED_EXE_BYTES),
    );
    let duplicate_signature =
        support::sign_windows_binding(duplicate_payload.as_bytes(), &signing_key());
    let error = verify_windows_update_binding(
        &binding_envelope_with_signature(duplicate_payload.as_bytes(), &duplicate_signature),
        &update_key(),
    )
    .expect_err("a duplicate payload field must fail");
    assert!(
        matches!(error, Error::WindowsBindingPayloadJson(_)),
        "{error:?}"
    );

    let duplicate_envelope = format!(
        r#"{{"schema":"{WINDOWS_BINDING_ENVELOPE_SCHEMA}","schema":"{WINDOWS_BINDING_ENVELOPE_SCHEMA}","payload":"{}","signature":"{}"}}"#,
        STANDARD.encode(&payload_bytes),
        STANDARD.encode(signature),
    );
    let error = verify_windows_update_binding(duplicate_envelope.as_bytes(), &update_key())
        .expect_err("a duplicate envelope field must fail");
    assert!(
        matches!(error, Error::WindowsBindingEnvelopeJson(_)),
        "{error:?}"
    );

    let mut value: serde_json::Value =
        serde_json::from_slice(&binding_envelope(&payload_bytes)).expect("envelope JSON");
    value["unexpected"] = json!(true);
    let error = verify_windows_update_binding(
        &serde_json::to_vec(&value).expect("envelope bytes"),
        &update_key(),
    )
    .expect_err("an unknown envelope field must fail");
    assert!(
        matches!(error, Error::WindowsBindingEnvelopeJson(_)),
        "{error:?}"
    );

    let mut value: serde_json::Value =
        serde_json::from_slice(&binding_envelope(&payload_bytes)).expect("envelope JSON");
    value["schema"] = json!("alloto-desktop-windows-update-binding-envelope/v2");
    let error = verify_windows_update_binding(
        &serde_json::to_vec(&value).expect("envelope bytes"),
        &update_key(),
    )
    .expect_err("an unknown envelope schema must fail");
    assert!(
        matches!(error, Error::WindowsBindingEnvelopeSchema),
        "{error:?}"
    );

    let oversized = vec![b' '; alloto_updater::MAX_BINDING_ENVELOPE_BYTES + 1];
    let error = verify_windows_update_binding(&oversized, &update_key())
        .expect_err("an oversized binding envelope must fail before parsing");
    assert!(
        matches!(error, Error::WindowsBindingEnvelopeTooLarge { .. }),
        "{error:?}"
    );
}

#[test]
fn v1_catalog_does_not_accept_an_unsigned_installed_exe_field() {
    let parsed = version("0.4.0");
    let artifact = artifact_signed_with(
        Os::Windows,
        Arch::X86_64,
        WINDOWS_MINIMUM,
        &parsed,
        "Alloto-windows-x86_64.exe",
        INSTALLER_BYTES,
        &signing_key(),
    );
    let catalog = payload(7, vec![release(parsed, vec![artifact])]);
    let mut value = serde_json::to_value(&catalog).expect("payload value");
    value["releases"][0]["artifacts"][0]["installedExeSha256"] =
        json!(sha256_hex(NEW_INSTALLED_EXE_BYTES));
    let bytes = serde_json::to_vec(&value).expect("payload bytes");

    let error = verify_catalog(&envelope_from_bytes(&bytes), &update_key())
        .expect_err("V1 artifacts must not gain an unsigned installedExeSha256 field");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");
}

#[cfg(unix)]
#[test]
fn a_bound_windows_update_still_stages_as_an_explicit_handoff_only() {
    let update = windows_update("0.4.0", Arch::X86_64);
    let descriptor = binding_envelope(&binding_payload("0.4.0", Arch::X86_64));
    let bound = match bind_windows_update(update, Some(&descriptor), &update_key())
        .expect("binding verifies")
    {
        WindowsBindingOutcome::Verified(bound) => bound,
        other => panic!("expected verified binding: {other:?}"),
    };

    let root = TempRoot::new("windows-binding-stage");
    let trial_root = root.join("trial");
    let mut trial = alloto_updater::InstallTrial::create(&trial_root).expect("create trial root");
    let StageOutcome::HandoffOnly(handoff) = trial
        .stage(bound.update())
        .expect("staging the bound update succeeds")
    else {
        panic!("Windows staging remains an explicit handoff only");
    };
    assert_eq!(handoff.version, version("0.4.0"));
    assert_eq!(handoff.os, Os::Windows);
    assert_eq!(handoff.size, INSTALLER_BYTES.len() as u64);
    assert_eq!(handoff.sha256, Sha256Digest::of(INSTALLER_BYTES));
    assert_eq!(
        std::fs::read(&handoff.payload_path).expect("read staged payload"),
        INSTALLER_BYTES
    );
    assert!(
        matches!(
            trial.confirm_startup(),
            Err(alloto_updater::TrialError::PlatformTransactionsUnproven {
                os: Os::Windows,
                ..
            })
        ),
        "no activation or rollback claim is enabled"
    );
    assert!(trial.state().active.is_none());
}
