mod support;

use alloto_updater::{
    Arch, Artifact, CATALOG_SCHEMA, ENVELOPE_SCHEMA, Error, MACOS_MINIMUM, MAX_ARTIFACT_BYTES,
    MAX_ARTIFACTS_PER_RELEASE, MAX_ENVELOPE_BYTES, MAX_RELEASES, Os, OsVersion, Release,
    WINDOWS_MINIMUM, verify_catalog,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;
use support::{
    artifact, artifact_signed_with, envelope, envelope_from_bytes, envelope_signed_by,
    envelope_with_signature, other_signing_key, payload, payload_bytes, release, sha256_hex,
    sign_catalog, signing_key, update_key, version,
};

fn both_targets(version: &Version) -> Release {
    release(
        version.clone(),
        vec![
            artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, version),
            artifact(Os::Macos, Arch::X86_64, MACOS_MINIMUM, version),
            artifact(Os::Windows, Arch::X86_64, WINDOWS_MINIMUM, version),
            artifact(Os::Windows, Arch::Aarch64, WINDOWS_MINIMUM, version),
        ],
    )
}

fn valid_payload() -> alloto_updater::CatalogPayload {
    payload(
        7,
        vec![
            both_targets(&version("0.1.0")),
            both_targets(&version("0.2.0")),
        ],
    )
}

fn verify_error(payload: &alloto_updater::CatalogPayload) -> Error {
    verify_catalog(&envelope(payload), &update_key()).expect_err("catalog must be rejected")
}

#[test]
fn accepts_valid_signed_catalog() {
    let catalog =
        verify_catalog(&envelope(&valid_payload()), &update_key()).expect("valid catalog");

    assert_eq!(catalog.generation(), 7);
    assert_eq!(catalog.releases().len(), 2);
    assert_eq!(catalog.releases()[0].version, version("0.1.0"));
    assert_eq!(catalog.releases()[1].version, version("0.2.0"));
    assert_eq!(catalog.releases()[1].artifacts.len(), 4);
    assert_eq!(
        catalog.releases()[1].artifacts[0].sha256,
        sha256_hex(support::ARTIFACT_BYTES)
    );
}

#[test]
fn rejects_tampered_payload_after_signing() {
    let payload = payload_bytes(&valid_payload());
    let signature = sign_catalog(&payload, &signing_key());
    let mut tampered = payload;
    tampered[4] ^= 0x01;

    let error = verify_catalog(
        &envelope_with_signature(&tampered, &signature, ENVELOPE_SCHEMA),
        &update_key(),
    )
    .expect_err("tampered payload must be rejected");
    assert!(matches!(error, Error::SignatureInvalid), "{error:?}");
}

#[test]
fn rejects_envelope_signed_by_another_key() {
    let payload = payload_bytes(&valid_payload());
    let envelope = envelope_signed_by(&payload, &other_signing_key());

    let error = verify_catalog(&envelope, &update_key()).expect_err("wrong key must be rejected");
    assert!(matches!(error, Error::SignatureInvalid), "{error:?}");
}

#[test]
fn rejects_tampered_signature() {
    let payload = payload_bytes(&valid_payload());
    let mut signature = sign_catalog(&payload, &signing_key());
    signature[0] ^= 0x80;

    let error = verify_catalog(
        &envelope_with_signature(&payload, &signature, ENVELOPE_SCHEMA),
        &update_key(),
    )
    .expect_err("tampered signature must be rejected");
    assert!(matches!(error, Error::SignatureInvalid), "{error:?}");
}

#[test]
fn rejects_wrong_envelope_schema_even_when_signed() {
    let payload = payload_bytes(&valid_payload());
    let signature = sign_catalog(&payload, &signing_key());
    let envelope = envelope_with_signature(&payload, &signature, "alloto-envelope/v2");

    let error = verify_catalog(&envelope, &update_key()).expect_err("wrong schema must fail");
    assert!(matches!(error, Error::EnvelopeSchema), "{error:?}");
}

#[test]
fn rejects_wrong_payload_schema_even_when_signed() {
    let mut payload = valid_payload();
    payload.schema = "alloto-desktop-update-catalog/v2".to_owned();

    let error = verify_error(&payload);
    assert!(matches!(error, Error::PayloadSchema), "{error:?}");
}

#[test]
fn rejects_unknown_payload_fields() {
    let payload = valid_payload();
    let mut value = serde_json::to_value(&payload).expect("payload value");
    value
        .as_object_mut()
        .expect("payload object")
        .insert("unexpected".to_owned(), serde_json::json!(true));
    let bytes = serde_json::to_vec(&value).expect("payload bytes");

    let error = verify_catalog(&envelope_from_bytes(&bytes), &update_key())
        .expect_err("unknown payload field must fail");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");

    let mut value = serde_json::to_value(valid_payload()).expect("payload value");
    value["releases"][0]["artifacts"][0]["unexpected"] = serde_json::json!(true);
    let bytes = serde_json::to_vec(&value).expect("payload bytes");
    let error = verify_catalog(&envelope_from_bytes(&bytes), &update_key())
        .expect_err("unknown nested field must fail");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");
}

#[test]
fn rejects_unknown_envelope_fields() {
    let payload = payload_bytes(&valid_payload());
    let envelope = envelope_from_bytes(&payload);
    let mut value: serde_json::Value = serde_json::from_slice(&envelope).expect("envelope value");
    value
        .as_object_mut()
        .expect("envelope object")
        .insert("unexpected".to_owned(), serde_json::json!(true));
    let envelope = serde_json::to_vec(&value).expect("envelope bytes");

    let error = verify_catalog(&envelope, &update_key()).expect_err("unknown field must fail");
    assert!(matches!(error, Error::EnvelopeJson(_)), "{error:?}");
}

#[test]
fn rejects_signed_non_json_payload() {
    let error = verify_catalog(&envelope_from_bytes(b"not json"), &update_key())
        .expect_err("non-JSON payload must fail");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");
}

#[test]
fn rejects_oversized_envelope_before_parsing() {
    let envelope = vec![b' '; MAX_ENVELOPE_BYTES + 1];
    let error = verify_catalog(&envelope, &update_key()).expect_err("oversized envelope");
    assert!(
        matches!(error, Error::EnvelopeTooLarge { limit } if limit == MAX_ENVELOPE_BYTES),
        "{error:?}"
    );
}

#[test]
fn rejects_generation_zero() {
    let mut payload = valid_payload();
    payload.generation = 0;
    let error = verify_error(&payload);
    assert!(matches!(error, Error::GenerationZero), "{error:?}");
}

#[test]
fn rejects_unstable_semver_releases() {
    for unstable in ["0.2.0-beta.1", "0.2.0+build.1"] {
        let mut payload = valid_payload();
        payload.releases[1].version = version(unstable);
        let error = verify_error(&payload);
        assert!(
            matches!(&error, Error::UnstableVersion { version } if version == unstable),
            "{unstable}: {error:?}"
        );
    }
}

#[test]
fn rejects_descending_or_duplicate_release_versions() {
    for versions in [["0.2.0", "0.1.0"], ["0.1.0", "0.1.0"]] {
        let payload = payload(
            1,
            vec![
                both_targets(&version(versions[0])),
                both_targets(&version(versions[1])),
            ],
        );
        let error = verify_error(&payload);
        assert!(
            matches!(error, Error::ReleaseOrder),
            "{versions:?}: {error:?}"
        );
    }
}

#[test]
fn rejects_too_many_releases() {
    let releases = (0..=MAX_RELEASES)
        .map(|index| {
            let version = version(&format!("0.1.{index}"));
            release(
                version.clone(),
                vec![artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &version)],
            )
        })
        .collect();
    let error = verify_error(&payload(1, releases));
    assert!(
        matches!(error, Error::ReleaseCount { limit } if limit == MAX_RELEASES),
        "{error:?}"
    );
}

#[test]
fn rejects_too_many_artifacts() {
    let version = version("0.1.0");
    let artifacts = (0..=MAX_ARTIFACTS_PER_RELEASE)
        .map(|_| artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &version))
        .collect();
    let error = verify_error(&payload(1, vec![release(version, artifacts)]));
    assert!(
        matches!(error, Error::ArtifactCount { limit, .. } if limit == MAX_ARTIFACTS_PER_RELEASE),
        "{error:?}"
    );
}

#[test]
fn rejects_duplicate_targets_in_one_release() {
    let version = version("0.1.0");
    let one = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        MACOS_MINIMUM,
        &version,
        "one.dmg",
        support::ARTIFACT_BYTES,
        &signing_key(),
    );
    let two = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        MACOS_MINIMUM,
        &version,
        "two.dmg",
        support::ARTIFACT_BYTES,
        &signing_key(),
    );
    let error = verify_error(&payload(1, vec![release(version, vec![one, two])]));
    assert!(matches!(error, Error::DuplicateTarget { .. }), "{error:?}");
}

#[test]
fn rejects_artifact_minimum_below_the_platform_floor() {
    let version = version("0.1.0");

    let mac = artifact(
        Os::Macos,
        Arch::Aarch64,
        OsVersion::new(11, 9, 9, 0),
        &version,
    );
    let error = verify_error(&payload(1, vec![release(version.clone(), vec![mac])]));
    assert!(
        matches!(error, Error::MinimumBelowFloor { os: Os::Macos, .. }),
        "{error:?}"
    );

    let windows = artifact(
        Os::Windows,
        Arch::X86_64,
        OsVersion::new(10, 0, 18361, 0),
        &version,
    );
    let error = verify_error(&payload(1, vec![release(version, vec![windows])]));
    assert!(
        matches!(
            error,
            Error::MinimumBelowFloor {
                os: Os::Windows,
                ..
            }
        ),
        "{error:?}"
    );
}

fn artifact_with_path(path: &str) -> Artifact {
    let version = version("0.1.0");
    let mut artifact = artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &version);
    artifact.path = path.to_owned();
    artifact
}

#[test]
fn rejects_unsafe_artifact_paths() {
    let version = version("0.1.0");
    let long_path = format!("v0.1.0/{}", "a".repeat(250));

    for path in [
        "",
        "/v0.1.0/absolute.dmg",
        "v0.1.0/../escape.dmg",
        "v0.1.0/macos/../../escape.dmg",
        "v0.1.0\\windows\\escape.exe",
        "https://evil.example/v0.1.0/file.dmg",
        "v0.1.0/%2e%2e/file.dmg",
        "v0.1.0//file.dmg",
        "v0.1.0/",
        "v0.1.0/file.dmg/",
        "v0.1.0/.hidden.dmg",
        "v0.1.0/é.dmg",
    ] {
        let error = verify_error(&payload(
            1,
            vec![release(version.clone(), vec![artifact_with_path(path)])],
        ));
        assert!(
            matches!(error, Error::ArtifactPath { .. }),
            "{path:?} produced {error:?}"
        );
    }

    let error = verify_error(&payload(
        1,
        vec![release(
            version.clone(),
            vec![artifact_with_path(&long_path)],
        )],
    ));
    assert!(matches!(error, Error::ArtifactPath { .. }), "{error:?}");
}

#[test]
fn rejects_path_outside_the_release_version_directory() {
    let version = version("0.1.0");
    let artifact = artifact_with_path("v0.2.0/macos/aarch64/Alloto.dmg");
    let error = verify_error(&payload(1, vec![release(version, vec![artifact])]));
    assert!(
        matches!(error, Error::ArtifactPathVersion { .. }),
        "{error:?}"
    );
}

#[test]
fn rejects_duplicate_paths() {
    let version = version("0.1.0");
    let path = "v0.1.0/shared/Alloto.dmg";
    let one = artifact_with_path(path);
    let mut two = artifact(Os::Macos, Arch::X86_64, MACOS_MINIMUM, &version);
    two.path = path.to_owned();

    let error = verify_error(&payload(1, vec![release(version, vec![one, two])]));
    assert!(matches!(error, Error::DuplicatePath { .. }), "{error:?}");
}

#[test]
fn rejects_duplicate_file_names_within_a_release() {
    let version = version("0.1.0");
    let one = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        MACOS_MINIMUM,
        &version,
        "Alloto.dmg",
        support::ARTIFACT_BYTES,
        &signing_key(),
    );
    let two = artifact_signed_with(
        Os::Macos,
        Arch::X86_64,
        MACOS_MINIMUM,
        &version,
        "Alloto.dmg",
        support::ARTIFACT_BYTES,
        &signing_key(),
    );

    let error = verify_error(&payload(1, vec![release(version, vec![one, two])]));
    assert!(
        matches!(error, Error::DuplicateFileName { .. }),
        "{error:?}"
    );
}

#[test]
fn rejects_out_of_range_artifact_sizes() {
    let version = version("0.1.0");
    for size in [0, MAX_ARTIFACT_BYTES + 1] {
        let mut artifact = artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &version);
        artifact.size = size;
        let error = verify_error(&payload(1, vec![release(version.clone(), vec![artifact])]));
        assert!(
            matches!(error, Error::ArtifactSize { limit } if limit == MAX_ARTIFACT_BYTES),
            "{size}: {error:?}"
        );
    }
}

#[test]
fn rejects_malformed_sha256() {
    let version = version("0.1.0");
    for sha in ["A".repeat(64), "0".repeat(63), "g".repeat(64)] {
        let mut artifact = artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &version);
        artifact.sha256 = sha;
        let error = verify_error(&payload(1, vec![release(version.clone(), vec![artifact])]));
        assert!(matches!(error, Error::ArtifactSha256), "{error:?}");
    }
}

#[test]
fn rejects_malformed_artifact_signatures() {
    let version = version("0.1.0");
    for signature in ["not base64!".to_owned(), STANDARD.encode([0_u8; 63])] {
        let mut artifact = artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &version);
        artifact.signature = signature;
        let error = verify_error(&payload(1, vec![release(version.clone(), vec![artifact])]));
        assert!(
            matches!(
                error,
                Error::ArtifactSignatureBase64(_) | Error::ArtifactSignatureLength { .. }
            ),
            "{error:?}"
        );
    }
}

#[test]
fn rejects_malformed_update_public_keys() {
    assert!(matches!(
        alloto_updater::UpdateKey::from_base64("not base64!"),
        Err(Error::KeyBase64(_))
    ));
    assert!(matches!(
        alloto_updater::UpdateKey::from_base64(&STANDARD.encode([0_u8; 31])),
        Err(Error::KeyLength { actual: 31 })
    ));
}

#[test]
fn payload_schema_matches_the_public_constant() {
    assert_eq!(valid_payload().schema, CATALOG_SCHEMA);
    assert_eq!(ENVELOPE_SCHEMA, "alloto-desktop-update-envelope/v1");
}

#[test]
fn numeric_os_version_wire_round_trips_windows_revision_and_orders_lexicographically() {
    let wire = serde_json::json!({
        "major": 10,
        "minor": 0,
        "patch": 19045,
        "build": 4046,
    });
    let parsed: OsVersion = serde_json::from_value(wire.clone()).expect("valid numeric version");
    let revision = OsVersion::new(10, 0, 19045, 4046);

    assert_eq!(parsed, revision);
    assert_eq!(parsed.parts(), (10, 0, 19045, 4046));
    assert_eq!(parsed.to_string(), "10.0.19045.4046");
    assert_eq!(serde_json::to_value(parsed).expect("serialize"), wire);
    assert!(parsed > WINDOWS_MINIMUM);
    assert!(OsVersion::new(10, 0, 18362, 0) < OsVersion::new(10, 0, 19045, 4046));
    assert!(OsVersion::new(10, 0, 19045, 4046) < OsVersion::new(10, 1, 0, 0));

    let max = OsVersion::new(u32::MAX, u32::MAX, u32::MAX, u32::MAX);
    assert_eq!(max.parts(), (u32::MAX, u32::MAX, u32::MAX, u32::MAX));

    for invalid in [
        serde_json::json!({"major": 4_294_967_296_u64, "minor": 0, "patch": 0, "build": 0}),
        serde_json::json!({"major": 10, "minor": 0, "patch": 19045, "build": 4046, "extra": 1}),
        serde_json::json!([10, 0, 19045, 4046]),
    ] {
        assert!(
            serde_json::from_value::<OsVersion>(invalid.clone()).is_err(),
            "{invalid} must be rejected"
        );
    }
}

#[test]
fn rejects_oversized_payload_before_signature_verification() {
    let payload = vec![b' '; alloto_updater::MAX_PAYLOAD_BYTES + 1];
    let envelope = envelope_from_bytes(&payload);
    assert!(envelope.len() <= MAX_ENVELOPE_BYTES);

    let error = verify_catalog(&envelope, &update_key()).expect_err("oversized payload");
    assert!(
        matches!(error, Error::PayloadTooLarge { limit } if limit == alloto_updater::MAX_PAYLOAD_BYTES),
        "{error:?}"
    );
}

#[test]
fn rejects_malformed_envelope_encodings() {
    let payload = payload_bytes(&valid_payload());
    let signature = sign_catalog(&payload, &signing_key());

    let valid = serde_json::to_value(
        serde_json::from_slice::<serde_json::Value>(&envelope_with_signature(
            &payload,
            &signature,
            ENVELOPE_SCHEMA,
        ))
        .expect("envelope value"),
    )
    .expect("envelope value");

    let mut bad_payload = valid.clone();
    bad_payload["payload"] = serde_json::json!("not base64!");
    let error = verify_catalog(
        &serde_json::to_vec(&bad_payload).expect("envelope bytes"),
        &update_key(),
    )
    .expect_err("bad payload base64");
    assert!(matches!(error, Error::PayloadBase64(_)), "{error:?}");

    for bad_signature in ["not base64!".to_owned(), STANDARD.encode([0_u8; 63])] {
        let mut envelope = valid.clone();
        envelope["signature"] = serde_json::json!(bad_signature);
        let error = verify_catalog(
            &serde_json::to_vec(&envelope).expect("envelope bytes"),
            &update_key(),
        )
        .expect_err("bad signature encoding");
        assert!(
            matches!(
                error,
                Error::SignatureBase64(_) | Error::SignatureLength { .. }
            ),
            "{error:?}"
        );
    }
}

#[test]
fn records_the_authenticated_payload_digest() {
    let payload = valid_payload();
    let exact_payload_bytes = payload_bytes(&payload);
    let catalog = verify_catalog(&envelope(&payload), &update_key()).expect("valid catalog");

    assert_eq!(
        catalog.payload_sha256().to_hex(),
        sha256_hex(&exact_payload_bytes)
    );
    assert_eq!(catalog.acceptance().generation, 7);
    assert_eq!(
        catalog.acceptance().payload_sha256,
        catalog.payload_sha256()
    );
}

#[test]
fn rejects_positional_array_wire_shapes() {
    let error = verify_catalog(
        br#"["alloto-desktop-update-envelope/v1","",""]"#,
        &update_key(),
    )
    .expect_err("array envelope must fail");
    assert!(matches!(error, Error::EnvelopeJson(_)), "{error:?}");

    let error = verify_catalog(&envelope_from_bytes(b"[1,2,3]"), &update_key())
        .expect_err("array payload must fail");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");

    let mut value = serde_json::to_value(valid_payload()).expect("payload value");
    value["releases"][0]["artifacts"][0]["minimum_os"] = serde_json::json!([12, 0, 0, 0]);
    let bytes = serde_json::to_vec(&value).expect("payload bytes");
    let error = verify_catalog(&envelope_from_bytes(&bytes), &update_key())
        .expect_err("array minimum_os must fail");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");

    let mut value = serde_json::to_value(valid_payload()).expect("payload value");
    value["releases"][0]["artifacts"][0] = serde_json::json!(["macos", "aarch64"]);
    let bytes = serde_json::to_vec(&value).expect("payload bytes");
    let error = verify_catalog(&envelope_from_bytes(&bytes), &update_key())
        .expect_err("array artifact must fail");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");
}

#[test]
fn rejects_duplicate_wire_fields() {
    let payload = payload_bytes(&valid_payload());
    let signature = sign_catalog(&payload, &signing_key());
    let duplicate_envelope = format!(
        r#"{{"schema":"{ENVELOPE_SCHEMA}","schema":"{ENVELOPE_SCHEMA}","payload":"{}","signature":"{}"}}"#,
        STANDARD.encode(&payload),
        STANDARD.encode(signature)
    );
    let error = verify_catalog(duplicate_envelope.as_bytes(), &update_key())
        .expect_err("duplicate envelope field must fail");
    assert!(matches!(error, Error::EnvelopeJson(_)), "{error:?}");

    let compact = String::from_utf8(payload_bytes(&valid_payload())).expect("UTF-8 payload");
    let duplicate_payload =
        compact.replacen("\"generation\":7", "\"generation\":7,\"generation\":7", 1);
    assert!(duplicate_payload.contains("\"generation\":7,\"generation\":7"));
    let error = verify_catalog(
        &envelope_from_bytes(duplicate_payload.as_bytes()),
        &update_key(),
    )
    .expect_err("duplicate payload field must fail");
    assert!(matches!(error, Error::PayloadJson(_)), "{error:?}");
}

#[test]
fn public_wire_objects_reject_positional_arrays() {
    assert!(
        serde_json::from_value::<alloto_updater::CatalogPayload>(serde_json::json!([
            "alloto-desktop-update-catalog/v1",
            1,
            []
        ]))
        .is_err()
    );
    assert!(serde_json::from_value::<Release>(serde_json::json!(["0.1.0", []])).is_err());
    assert!(
        serde_json::from_value::<Artifact>(serde_json::json!([
            "macos",
            "aarch64",
            {"major": 12, "minor": 0, "patch": 0, "build": 0},
            "v0.1.0/macos/aarch64/Alloto.dmg",
            1,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "AAAA"
        ]))
        .is_err()
    );
}
