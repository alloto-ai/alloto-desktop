mod support;

use alloto_updater::{
    Arch, Error, MACOS_MINIMUM, Os, ReleaseSources, Target, UpdateTrust, select_update,
    verify_artifact, verify_catalog,
};
use support::{
    ARTIFACT_BYTES, artifact_signed_with, envelope, other_signing_key, other_update_key, payload,
    release, sha256_hex, signing_key, update_key, version,
};

fn plan_for_artifact(
    artifact_bytes: &[u8],
    signing_key: &ed25519_dalek::SigningKey,
) -> alloto_updater::UpdatePlan {
    let release_version = version("0.3.0");
    let artifact = artifact_signed_with(
        Os::Macos,
        Arch::Aarch64,
        MACOS_MINIMUM,
        &release_version,
        "Alloto-macos-aarch64.dmg",
        artifact_bytes,
        signing_key,
    );
    let catalog = verify_catalog(
        &envelope(&payload(
            7,
            vec![release(release_version.clone(), vec![artifact])],
        )),
        &update_key(),
    )
    .expect("valid test catalog");
    select_update(
        &catalog,
        Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM),
        &UpdateTrust::new(version("0.1.0"), None),
    )
    .expect("selection succeeds")
    .expect("an update exists")
}

#[test]
fn verifies_the_exact_selected_artifact() {
    let plan = plan_for_artifact(ARTIFACT_BYTES, &signing_key());
    verify_artifact(&plan, ARTIFACT_BYTES, &update_key()).expect("artifact verifies");
    assert_eq!(plan.artifact().sha256.to_hex(), sha256_hex(ARTIFACT_BYTES));
}

#[test]
fn rejects_a_truncated_artifact_before_hashing_or_signature_checking() {
    let plan = plan_for_artifact(ARTIFACT_BYTES, &signing_key());
    let truncated = &ARTIFACT_BYTES[..ARTIFACT_BYTES.len() - 1];

    let error = verify_artifact(&plan, truncated, &update_key()).expect_err("short body");
    assert!(
        matches!(
            error,
            Error::ArtifactSizeMismatch { expected, actual }
                if expected == ARTIFACT_BYTES.len() as u64 && actual == expected - 1
        ),
        "{error:?}"
    );
}

#[test]
fn rejects_an_empty_artifact() {
    let plan = plan_for_artifact(ARTIFACT_BYTES, &signing_key());
    let error = verify_artifact(&plan, &[], &update_key()).expect_err("empty body");
    assert!(
        matches!(error, Error::ArtifactSizeMismatch { actual: 0, .. }),
        "{error:?}"
    );
}

#[test]
fn rejects_same_length_but_different_bytes() {
    let plan = plan_for_artifact(ARTIFACT_BYTES, &signing_key());
    let mut tampered = ARTIFACT_BYTES.to_vec();
    *tampered.last_mut().expect("non-empty fixture") ^= 0x01;

    let error = verify_artifact(&plan, &tampered, &update_key()).expect_err("tampered body");
    assert!(matches!(error, Error::ArtifactDigestMismatch), "{error:?}");
}

#[test]
fn rejects_an_artifact_signed_by_another_key_even_with_the_right_hash() {
    let plan = plan_for_artifact(ARTIFACT_BYTES, &other_signing_key());
    assert_eq!(plan.artifact().sha256.to_hex(), sha256_hex(ARTIFACT_BYTES));

    let error = verify_artifact(&plan, ARTIFACT_BYTES, &update_key())
        .expect_err("artifact signature must fail");
    assert!(
        matches!(error, Error::ArtifactSignatureInvalid),
        "{error:?}"
    );
}

#[test]
fn rejects_verification_with_the_wrong_update_key() {
    let plan = plan_for_artifact(ARTIFACT_BYTES, &signing_key());
    let error = verify_artifact(&plan, ARTIFACT_BYTES, &other_update_key())
        .expect_err("wrong update key must fail");
    assert!(
        matches!(error, Error::ArtifactSignatureInvalid),
        "{error:?}"
    );
}

#[test]
fn mirror_retry_checks_the_same_bytes_against_the_same_expectation() {
    let plan = plan_for_artifact(ARTIFACT_BYTES, &signing_key());
    let sources = ReleaseSources::new("alloto-labs", "alloto-desktop").expect("valid repo");

    for target in sources.download_targets(&plan) {
        // The source is irrelevant: the body is checked against the plan, not
        // against the URL that produced it.
        assert!(target.url.contains(plan.artifact().file_name.as_str()));
        verify_artifact(&plan, ARTIFACT_BYTES, &update_key())
            .unwrap_or_else(|error| panic!("{} failed: {error:?}", target.url));
    }

    let retries = sources.retry_targets(&plan);
    assert_eq!(retries.len(), 1);
    verify_artifact(&plan, ARTIFACT_BYTES, &update_key()).expect("mirror body verifies");
}
