#![cfg(target_os = "macos")]

mod support;

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloto_updater::{
    Arch, Artifact, CatalogPayload, MACOS_MINIMUM, MAX_PAYLOAD_BYTES, Os, Sha256Digest, Target,
    UpdateKey, UpdateTrust, select_update, verify_artifact, verify_catalog,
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
        // macOS /var is a symlink to /private/var. The tool deliberately
        // refuses symlinked ancestors, so tests use the resolved real path.
        let path = fs::canonicalize(&path).expect("canonicalize temporary directory");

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

fn write_owner_only_file(path: &Path, contents: &[u8]) {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(path).expect("create owner-only test file");
    file.write_all(contents)
        .expect("write owner-only test file");
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .expect("owner-only test file permissions");
}

fn write_test_seed_file(path: &Path) {
    let mut contents = STANDARD
        .encode(support::TEST_ONLY_SIGNING_SEED)
        .into_bytes();
    contents.push(b'\n');
    write_owner_only_file(path, &contents);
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

fn assert_no_private_path(output: &Output, path: &Path) {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let path = path.to_string_lossy();
    assert!(
        !text.contains(path.as_ref()),
        "tool output must not echo the private key path"
    );
}

#[test]
fn check_key_refuses_a_key_the_app_does_not_trust() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    write_test_seed_file(&key_path);
    let output = Command::new(BIN)
        .args(["check-key", "--key"])
        .arg(&key_path)
        .output()
        .expect("run check-key");
    assert_failure(&output, "check-key");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("does not belong to the public key built into the app")
    );
    assert_no_private_path(&output, &key_path);
}

#[test]
fn keygen_writes_owner_only_seed_and_never_prints_it() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    let output = keygen(&key_path);
    assert_success(&output, "keygen");

    let stdout_text = String::from_utf8(output.stdout.clone()).expect("public key is UTF-8");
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
    assert_no_private_path(&output, &key_path);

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
    assert_no_private_path(&second, &key_path);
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
        let linked = keygen(&link);
        assert_failure(&linked, "symlink keygen");
        assert_no_private_path(&linked, &link);
        assert!(!target.exists(), "a symlink target must not be created");

        let open_dir = dir.path().join("open-directory");
        fs::create_dir(&open_dir).expect("create group/world-writable directory");
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777))
            .expect("make the directory group/world writable");
        let open_key = open_dir.join("release.key");
        let opened = keygen(&open_key);
        assert_failure(&opened, "insecure directory keygen");
        assert_no_private_path(&opened, &open_key);
        assert!(!open_key.exists());
    }
}

#[test]
fn signing_refuses_a_key_file_with_an_allow_acl() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    assert_success(&keygen(&key_path), "keygen");

    let chmod = Command::new("/bin/chmod")
        .arg("+a")
        .arg("everyone allow read")
        .arg(&key_path)
        .output()
        .expect("run chmod +a");
    assert_success(&chmod, "chmod +a");

    let artifact_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
    let out = dir.path().join("artifact.sig");
    let result = sign_artifact(&key_path, &artifact_path, &out);
    assert_failure(&result, "allow ACL key");
    assert!(!out.exists());
    assert_no_private_path(&result, &key_path);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("allow ACL entries"),
        "expected the fixed ACL error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn signing_refuses_a_directory_with_an_allow_acl() {
    let dir = TempDir::new();
    let key_dir = dir.path().join("key-dir");
    fs::create_dir(&key_dir).expect("create key directory");
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700))
            .expect("key directory is owner-only");
    }

    let chmod = Command::new("/bin/chmod")
        .arg("+a")
        .arg("everyone allow read")
        .arg(&key_dir)
        .output()
        .expect("run chmod +a on directory");
    assert_success(&chmod, "chmod +a directory");

    let key_path = key_dir.join("release.key");
    let result = keygen(&key_path);
    assert_failure(&result, "directory allow ACL keygen");
    assert!(!key_path.exists());
    assert_no_private_path(&result, &key_path);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("allow ACL entries"),
        "expected the fixed directory ACL error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn signing_accepts_a_deny_only_acl_on_the_key_file() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    assert_success(&keygen(&key_path), "keygen");

    let chmod_add = Command::new("/bin/chmod")
        .arg("+a")
        .arg("everyone deny write")
        .arg(&key_path)
        .output()
        .expect("run chmod +a deny");
    assert_success(&chmod_add, "chmod +a deny");

    let artifact_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
    let out = dir.path().join("artifact.sig");
    let result = sign_artifact(&key_path, &artifact_path, &out);
    assert_success(&result, "deny-only ACL key");
    assert!(out.exists());

    // Remove the ACL so temporary-directory cleanup can remove the file.
    let chmod_remove = Command::new("/bin/chmod")
        .arg("-N")
        .arg(&key_path)
        .output()
        .expect("run chmod -N");
    assert_success(&chmod_remove, "chmod -N");
}

#[test]
fn signing_refuses_a_symlinked_parent_directory() {
    let dir = TempDir::new();
    let real_parent = dir.path().join("real-parent");
    fs::create_dir(&real_parent).expect("create real parent");
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700))
            .expect("real parent is owner-only");
    }

    let key_path = real_parent.join("release.key");
    assert_success(&keygen(&key_path), "keygen under real parent");

    let linked_parent = dir.path().join("linked-parent");
    std::os::unix::fs::symlink(&real_parent, &linked_parent).expect("create parent symlink");
    let linked_key = linked_parent.join("release.key");
    let artifact_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
    let out = dir.path().join("artifact.sig");
    let result = sign_artifact(&linked_key, &artifact_path, &out);
    assert_failure(&result, "symlinked parent");
    assert!(!out.exists());
    assert_no_private_path(&result, &linked_key);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("private key path is not acceptable"),
        "expected the fixed path error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn signing_refuses_a_writable_ancestor_directory() {
    let dir = TempDir::new();
    let open = dir.path().join("open-ancestor");
    fs::create_dir(&open).expect("create open ancestor");
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777))
            .expect("open ancestor is group/world writable");
    }
    let private = open.join("private");
    fs::create_dir(&private).expect("create private child");
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700))
            .expect("private child is owner-only");
    }

    let key_path = private.join("release.key");
    let result = keygen(&key_path);
    assert_failure(&result, "writable ancestor keygen");
    assert!(!key_path.exists());
    assert_no_private_path(&result, &key_path);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("not writable by group or others"),
        "expected the fixed directory error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn signing_refuses_parent_components_in_the_private_path() {
    let dir = TempDir::new();
    let target_name = format!(
        "{}-escape.key",
        dir.path()
            .file_name()
            .expect("temporary directory has a name")
            .to_string_lossy()
    );
    let escaped_path = dir.path().join("..").join(&target_name);
    let escaped_target = dir
        .path()
        .parent()
        .expect("temporary parent")
        .join(&target_name);

    let result = keygen(&escaped_path);
    assert_failure(&result, "parent component keygen");
    assert!(!escaped_target.exists());
    assert_no_private_path(&result, &escaped_path);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("private key path is not acceptable"),
        "expected the fixed path error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn private_paths_are_rejected_before_dot_and_empty_components_are_normalized() {
    let dir = TempDir::new();
    let root = dir.path().display();
    for path in [
        format!("{root}/release.key/."),
        format!("{root}/release.key/"),
        format!("{root}/./release.key"),
        format!("{root}//release.key"),
        format!("/{root}/release.key"),
    ] {
        let output = keygen(Path::new(&path));
        assert_failure(&output, "ambiguous private destination");
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            b"alloto-update-sign: the private key path is not acceptable\n"
        );
        assert!(!dir.path().join("release.key").exists());
    }
}

#[test]
fn invalid_utf8_in_arguments_gets_a_fixed_error_without_echo() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};

    let invalid = OsStr::from_bytes(b"inert-argument-7f3a\xff");
    for args in [
        vec![invalid],
        vec![OsStr::new("keygen"), invalid],
        vec![
            OsStr::new("keygen"),
            OsStr::new("--private-key-out"),
            invalid,
        ],
        vec![OsStr::new("--help"), invalid],
    ] {
        let output = Command::new(BIN).args(args).output().expect("run signer");
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            b"alloto-update-sign: an argument is not valid UTF-8\n"
        );
    }
}

#[test]
fn signing_rejects_an_artifact_fifo_without_waiting_for_a_writer() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt as _, process::Stdio};

    let dir = TempDir::new();
    let key_path = dir.path().join("inert-test-seed.key");
    write_test_seed_file(&key_path);
    let fifo = dir.path().join("artifact.fifo");
    let fifo_name = CString::new(fifo.as_os_str().as_bytes()).expect("temporary path has no NUL");
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);

    let out = dir.path().join("artifact.sig");
    let mut child = Command::new(BIN)
        .arg("sign-artifact")
        .arg("--key")
        .arg(&key_path)
        .arg("--artifact")
        .arg(&fifo)
        .arg("--out")
        .arg(&out)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start signer");
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().expect("check signer status").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().expect("reap timed-out signer");
            panic!("signer did not reject a FIFO without a writer");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().expect("collect signer output");
    assert_failure(&output, "artifact FIFO");
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"alloto-update-sign: the artifact is not a regular file\n"
    );
    assert!(!out.exists());
}

#[test]
fn signing_refuses_an_oversized_key_file() {
    let dir = TempDir::new();
    let key_path = dir.path().join("oversized.key");
    write_owner_only_file(&key_path, &[b'A'; 129]);

    let artifact_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
    let out = dir.path().join("artifact.sig");
    let result = sign_artifact(&key_path, &artifact_path, &out);
    assert_failure(&result, "oversized key");
    assert!(!out.exists());
    assert_no_private_path(&result, &key_path);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("not a valid owner-only Ed25519 seed"),
        "expected the fixed key-format error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn signing_refuses_a_malformed_key_without_echoing_it() {
    let dir = TempDir::new();
    let key_path = dir.path().join("malformed.key");
    let marker = "inert-not-a-seed-7f3a";
    write_owner_only_file(&key_path, format!("{marker}\n").as_bytes());

    let artifact_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
    let out = dir.path().join("artifact.sig");
    let result = sign_artifact(&key_path, &artifact_path, &out);
    assert_failure(&result, "malformed key");
    assert!(!out.exists());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !text.contains(marker),
        "offending key bytes must not be echoed"
    );
    assert_no_private_path(&result, &key_path);
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("not a valid owner-only Ed25519 seed"),
        "expected the fixed key-format error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn sign_catalog_refuses_an_oversized_payload() {
    let dir = TempDir::new();
    let key_path = dir.path().join("release.key");
    assert_success(&keygen(&key_path), "keygen");

    let payload_path = dir.path().join("payload.json");
    fs::write(&payload_path, vec![b' '; MAX_PAYLOAD_BYTES + 1]).expect("write oversized payload");
    let out = dir.path().join("latest.json");
    let result = sign_catalog(&key_path, &payload_path, &out);
    assert_failure(&result, "oversized payload");
    assert!(!out.exists());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains(&format!(
            "exceeds the {MAX_PAYLOAD_BYTES}-byte signing budget"
        )),
        "expected the fixed payload budget error: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn help_warns_against_passing_the_seed_on_the_command_line() {
    let output = Command::new(BIN).arg("--help").output().expect("run help");
    assert_success(&output, "help");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("never put the private seed itself on a command line")
    );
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
