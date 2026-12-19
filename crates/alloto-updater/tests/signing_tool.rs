mod support;

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use alloto_updater::{
    Arch, Artifact, CatalogPayload, MACOS_MINIMUM, Os, Sha256Digest, Target, UpdateKey,
    UpdateTrust, select_update, verify_artifact, verify_catalog,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use semver::Version;

const BIN: &str = env!("CARGO_BIN_EXE_alloto-update-sign");

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let nonce = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after the Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "alloto-signing-tool-{}-{nanos}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create unique temporary directory");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("temporary directory is owner-only");
        }

        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn keygen(path: &Path) -> Output {
    Command::new(BIN)
        .arg("keygen")
        .arg("--private-key-out")
        .arg(path)
        .output()
        .expect("run keygen")
}

fn write_test_seed_file(path: &Path) {
    let mut contents = STANDARD
        .encode(support::TEST_ONLY_SIGNING_SEED)
        .into_bytes();
    contents.push(b'\n');

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).expect("create inert test key file");
    file.write_all(&contents)
        .expect("write inert test key file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .expect("inert test key file is owner-only");
    }
}

fn sign_catalog(key: &Path, payload: &Path, out: &Path) -> Output {
    Command::new(BIN)
        .arg("sign-catalog")
        .arg("--key")
        .arg(key)
        .arg("--payload")
        .arg(payload)
        .arg("--out")
        .arg(out)
        .output()
        .expect("run sign-catalog")
}

fn sign_artifact(key: &Path, artifact: &Path, out: &Path) -> Output {
    Command::new(BIN)
        .arg("sign-artifact")
        .arg("--key")
        .arg(key)
        .arg("--artifact")
        .arg(artifact)
        .arg("--out")
        .arg(out)
        .output()
        .expect("run sign-artifact")
}

fn assert_success(output: &Output, label: &str) {
    assert!(
        output.status.success(),
        "{label} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failure(output: &Output, label: &str) {
    assert!(
        !output.status.success(),
        "{label} unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn keygen_writes_owner_only_seed_and_never_prints_it() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    let output = keygen(&key_path);
    assert_success(&output, "keygen");

    let stdout_text = String::from_utf8(output.stdout).expect("public key is UTF-8");
    let public_key = stdout_text.trim().to_owned();
    let public_key_bytes = STANDARD
        .decode(public_key.as_bytes())
        .expect("public key is standard base64");
    assert_eq!(public_key_bytes.len(), 32);
    assert!(
        public_key.ends_with('='),
        "raw 32-byte public key is padded: {public_key}"
    );
    UpdateKey::from_base64(&public_key).expect("verifier accepts the generated public key");

    let private_text = fs::read_to_string(&key_path).expect("read private key");
    assert_eq!(private_text.lines().count(), 1, "one seed line only");
    let seed = private_text.trim();
    let seed_bytes = STANDARD
        .decode(seed.as_bytes())
        .expect("seed is standard base64");
    assert_eq!(seed_bytes.len(), 32);
    assert!(seed.ends_with('='), "raw 32-byte seed is padded");
    assert_ne!(seed, public_key);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout_text.contains(seed),
        "stdout must not contain the private seed"
    );
    assert!(
        !stderr.contains(seed),
        "stderr must not contain the private seed"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&key_path)
            .expect("private key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "private key must be owner-only");
    }
}

#[test]
fn keygen_refuses_existing_relative_and_symlink_destinations() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    assert_success(&keygen(&key_path), "first keygen");
    let before = fs::read(&key_path).expect("read original private key");

    let second = keygen(&key_path);
    assert_failure(&second, "second keygen");
    assert_eq!(
        fs::read(&key_path).expect("read key after refusal"),
        before,
        "an existing private key must never be overwritten"
    );

    let relative = Command::new(BIN)
        .current_dir(dir.path())
        .args(["keygen", "--private-key-out", "relative.key"])
        .output()
        .expect("run relative keygen");
    assert_failure(&relative, "relative keygen");
    assert!(!dir.path().join("relative.key").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let target = dir.path().join("symlink-target.key");
        let link = dir.path().join("release-link.key");
        symlink(&target, &link).expect("create output symlink");
        assert_failure(&keygen(&link), "symlink keygen");
        assert!(!target.exists(), "a symlink target must not be created");

        let open_dir = dir.path().join("open-directory");
        fs::create_dir(&open_dir).expect("create group/world-writable directory");
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777))
            .expect("make the directory group/world writable");
        let open_key = open_dir.join("release.key");
        assert_failure(&keygen(&open_key), "insecure directory keygen");
        assert!(!open_key.exists());
    }
}

#[test]
fn signing_cli_reproduces_the_checked_in_inert_fixture() {
    let dir = TempDir::new();
    let key_path = dir.path().join("inert-test-seed.key");
    write_test_seed_file(&key_path);

    let payload_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-payload.json");
    let envelope_path = dir.path().join("latest.json");
    assert_success(
        &sign_catalog(&key_path, &payload_path, &envelope_path),
        "sign-catalog",
    );

    let produced: serde_json::Value =
        serde_json::from_slice(&fs::read(&envelope_path).expect("read produced envelope"))
            .expect("produced envelope JSON");
    let checked_in: serde_json::Value =
        serde_json::from_slice(include_bytes!("../fixtures/sample-envelope.json"))
            .expect("checked-in envelope JSON");
    assert_eq!(produced["schema"], checked_in["schema"]);
    assert_eq!(produced["payload"], checked_in["payload"]);
    assert_eq!(
        produced["signature"], checked_in["signature"],
        "the CLI must emit the same domain-separated catalog signature"
    );

    let artifact_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
    let signature_path = dir.path().join("artifact.sig");
    assert_success(
        &sign_artifact(&key_path, &artifact_path, &signature_path),
        "sign-artifact",
    );
    let produced_signature = fs::read_to_string(&signature_path).expect("read produced signature");
    let expected_payload: CatalogPayload =
        serde_json::from_slice(include_bytes!("../fixtures/sample-payload.json"))
            .expect("checked-in payload JSON");
    let expected_signature = &expected_payload.releases[0].artifacts[0].signature;
    assert_eq!(
        produced_signature.trim(),
        expected_signature,
        "the CLI must emit the same raw detached artifact signature"
    );
}

#[test]
fn signing_cli_produces_envelopes_and_signatures_the_verifier_accepts() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    let keygen_output = keygen(&key_path);
    assert_success(&keygen_output, "keygen");
    let public_key = String::from_utf8(keygen_output.stdout)
        .expect("public key is UTF-8")
        .trim()
        .to_owned();
    let update_key = UpdateKey::from_base64(&public_key).expect("generated public key");

    // Inert repository artifact bytes only.
    let artifact_bytes: &[u8] = include_bytes!("../fixtures/sample-artifact.bin");
    let artifact_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
    let signature_path = dir.path().join("artifact.sig");
    assert_success(
        &sign_artifact(&key_path, &artifact_path, &signature_path),
        "sign-artifact",
    );

    let signature_text = fs::read_to_string(&signature_path).expect("read detached signature");
    let signature = signature_text.trim();
    assert!(
        signature.ends_with("=="),
        "raw 64-byte signature is standard padded base64"
    );
    let signature_bytes = STANDARD
        .decode(signature.as_bytes())
        .expect("signature is standard base64");
    assert_eq!(signature_bytes.len(), 64);

    let version = Version::parse("0.3.0").expect("test version");
    let artifact = Artifact {
        os: Os::Macos,
        arch: Arch::Aarch64,
        minimum_os: MACOS_MINIMUM,
        path: format!("v{version}/macos/aarch64/Alloto-0.3.0.dmg"),
        size: artifact_bytes.len() as u64,
        sha256: support::sha256_hex(artifact_bytes),
        signature: signature.to_owned(),
    };
    let payload = support::payload(7, vec![support::release(version.clone(), vec![artifact])]);
    let payload_bytes = serde_json::to_vec_pretty(&payload).expect("serialize test payload");
    let payload_path = dir.path().join("sample-payload.json");
    fs::write(&payload_path, &payload_bytes).expect("write test payload");

    let envelope_path = dir.path().join("latest.json");
    assert_success(
        &sign_catalog(&key_path, &payload_path, &envelope_path),
        "sign-catalog",
    );
    let envelope_bytes = fs::read(&envelope_path).expect("read signed envelope");

    let envelope: serde_json::Value =
        serde_json::from_slice(&envelope_bytes).expect("envelope JSON");
    let encoded_payload = envelope["payload"].as_str().expect("payload field");
    assert_eq!(
        STANDARD
            .decode(encoded_payload.as_bytes())
            .expect("payload base64"),
        payload_bytes,
        "the envelope must carry the exact signed payload bytes, not a reserialization"
    );

    let catalog = verify_catalog(&envelope_bytes, &update_key).expect("verifier accepts envelope");
    assert_eq!(catalog.generation(), 7);
    assert_eq!(catalog.payload_sha256(), Sha256Digest::of(&payload_bytes));

    let plan = select_update(
        &catalog,
        Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM),
        &UpdateTrust::new(Version::parse("0.1.0").expect("installed version"), None),
    )
    .expect("selection succeeds")
    .expect("payload has an update");
    assert_eq!(plan.version(), &version);
    verify_artifact(&plan, artifact_bytes, &update_key).expect("artifact signature verifies");

    assert!(
        verify_catalog(&envelope_bytes, &support::other_update_key()).is_err(),
        "the signed envelope must not verify under an unrelated key"
    );
}
