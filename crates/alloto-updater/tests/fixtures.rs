mod support;

use alloto_updater::{
    Arch, CatalogPayload, MACOS_MINIMUM, Os, Target, UpdateKey, UpdateTrust, WINDOWS_MINIMUM,
    select_update, verify_artifact, verify_catalog,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;

const ENVELOPE: &[u8] = include_bytes!("../fixtures/sample-envelope.json");
const PAYLOAD: &[u8] = include_bytes!("../fixtures/sample-payload.json");
const ARTIFACT: &[u8] = include_bytes!("../fixtures/sample-artifact.bin");
const PUBLIC_KEY: &str = include_str!("../fixtures/test-public-key.txt");

#[test]
fn checked_in_inert_fixtures_verify_end_to_end() {
    let key = UpdateKey::from_base64(PUBLIC_KEY.trim()).expect("valid inert test key");
    let catalog = verify_catalog(ENVELOPE, &key).expect("fixture envelope verifies");

    assert_eq!(catalog.generation(), 3);
    assert_eq!(
        catalog.payload_sha256().to_hex(),
        support::sha256_hex(PAYLOAD)
    );
    assert_eq!(catalog.releases().len(), 1);
    assert_eq!(
        catalog.releases()[0].version,
        Version::parse("0.3.0").unwrap()
    );

    // The checked-in payload file is the exact signed payload, not a
    // re-serialization of the parsed types.
    let envelope: serde_json::Value = serde_json::from_slice(ENVELOPE).expect("envelope JSON");
    let encoded_payload = envelope["payload"].as_str().expect("payload string");
    assert_eq!(
        STANDARD.decode(encoded_payload).expect("payload base64"),
        PAYLOAD
    );
    let parsed_payload: CatalogPayload = serde_json::from_slice(PAYLOAD).expect("payload JSON");
    assert_eq!(&parsed_payload, catalog.payload());

    let plan = select_update(
        &catalog,
        Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM),
        &UpdateTrust::new(Version::parse("0.1.0").unwrap(), None),
    )
    .expect("selection succeeds")
    .expect("fixture has an update");
    assert_eq!(plan.version(), &Version::parse("0.3.0").unwrap());
    verify_artifact(&plan, ARTIFACT, &key).expect("fixture artifact verifies");
}

#[test]
#[ignore = "regenerates the inert fixtures; run explicitly when the wire format changes"]
fn regenerate_inert_fixtures() {
    let version = Version::parse("0.3.0").unwrap();
    let release = support::release(
        version.clone(),
        vec![
            support::artifact(Os::Macos, Arch::Aarch64, MACOS_MINIMUM, &version),
            support::artifact(Os::Macos, Arch::X86_64, MACOS_MINIMUM, &version),
            support::artifact(Os::Windows, Arch::X86_64, WINDOWS_MINIMUM, &version),
            support::artifact(Os::Windows, Arch::Aarch64, WINDOWS_MINIMUM, &version),
        ],
    );
    let payload = support::payload(3, vec![release]);
    let payload_bytes = serde_json::to_vec_pretty(&payload).expect("payload bytes");
    let envelope = support::envelope_from_bytes(&payload_bytes);
    let envelope_value: serde_json::Value =
        serde_json::from_slice(&envelope).expect("envelope value");
    let envelope_pretty = serde_json::to_vec_pretty(&envelope_value).expect("envelope bytes");

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    std::fs::create_dir_all(&root).expect("fixtures directory");
    std::fs::write(root.join("sample-payload.json"), &payload_bytes).expect("payload");
    std::fs::write(root.join("sample-envelope.json"), &envelope_pretty).expect("envelope");
    std::fs::write(root.join("sample-artifact.bin"), support::ARTIFACT_BYTES).expect("artifact");
    std::fs::write(
        root.join("test-public-key.txt"),
        support::update_key().to_base64(),
    )
    .expect("public key");
}
