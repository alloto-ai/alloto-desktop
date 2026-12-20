//! macOS native Keychain contract test.
//!
//! This test writes the fixed Alloto identity into a disposable keychain and
//! never uses a real user key. It runs only when explicitly opted in on a
//! GitHub-hosted runner or inside a disposable Tart VM:
//!
//! ```text
//! ALLOTO_NATIVE_CREDENTIAL_TEST=1 ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1 \
//!   cargo test -p alloto-credentials --test native_macos \
//!   -- --test-threads=1 --nocapture
//! ```
//!
//! The temporary keychain has a test-only password and is removed afterwards.
//! User interaction is disabled for the whole test so a missing keychain or a
//! locked item returns a typed error instead of a prompt.

#![cfg(target_os = "macos")]

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};

use alloto_credentials::{
    ApiKey, CredentialError, CredentialStatus, CredentialStore, ReadOutcome, RemoveOutcome,
};

const TEST_PASSWORD: &str = "alloto-test-only-keychain";
const FIRST_KEY: &str = "alloto-native-test-key-first";
const SECOND_KEY: &str = "alloto-native-test-key-second";
const THIRD_KEY: &str = "alloto-native-test-key-third";

fn opted_in() -> bool {
    if env::var("ALLOTO_NATIVE_CREDENTIAL_TEST").as_deref() != Ok("1") {
        eprintln!(
            "SKIP native_macos: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 in a disposable macOS environment"
        );
        return false;
    }

    let hosted = env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
        && env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted");
    let disposable_vm =
        env::var("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM").as_deref() == Ok("1");
    assert!(
        hosted || disposable_vm,
        "refusing to touch a keychain outside a GitHub-hosted runner or an explicitly disposable Tart VM"
    );
    true
}

fn run_security(args: &[&str]) -> String {
    let output = Command::new("/usr/bin/security")
        .args(args)
        .output()
        .expect("run /usr/bin/security");
    assert!(
        output.status.success(),
        "/usr/bin/security {:?} failed with {:?}: {}",
        args,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("security output is UTF-8")
}

fn parse_default_keychain(stdout: &str) -> String {
    let trimmed = stdout.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(trimmed)
        .to_owned()
}

struct DisposableKeychain {
    dir: PathBuf,
    path: PathBuf,
    previous_default: String,
    interaction: Option<KeychainUserInteractionLock>,
}

impl DisposableKeychain {
    fn new() -> Option<Self> {
        if !opted_in() {
            return None;
        }

        let previous_default = parse_default_keychain(&run_security(&["default-keychain"]));
        assert!(!previous_default.is_empty(), "no user default keychain");

        let dir = env::temp_dir().join(format!("alloto-credentials-native-{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("remove stale test keychain directory");
        }
        fs::create_dir_all(&dir).expect("create test keychain directory");
        // `security create-keychain` does not preserve the requested password
        // in a group/world-readable directory. Keep the disposable keychain in
        // a private directory, like `mktemp -d` does.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .expect("make the test keychain directory private");
        let path = dir.join("alloto-test.keychain-db");
        let path_text = path.to_string_lossy();

        run_security(&["create-keychain", "-p", TEST_PASSWORD, &path_text]);
        run_security(&["unlock-keychain", "-p", TEST_PASSWORD, &path_text]);
        run_security(&["default-keychain", "-s", &path_text]);

        let interaction =
            Some(SecKeychain::disable_user_interaction().expect("disable keychain prompts"));

        Some(Self {
            dir,
            path,
            previous_default,
            interaction,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) {
        run_security(&["lock-keychain", &self.path.to_string_lossy()]);
    }

    fn unlock(&self) {
        run_security(&[
            "unlock-keychain",
            "-p",
            TEST_PASSWORD,
            &self.path.to_string_lossy(),
        ]);
    }
}

impl Drop for DisposableKeychain {
    fn drop(&mut self) {
        // Unlock first, then allow prompts again, so cleanup cannot leave the
        // disposable keychain locked.
        let _ = Command::new("/usr/bin/security")
            .args([
                "unlock-keychain",
                "-p",
                TEST_PASSWORD,
                &self.path.to_string_lossy(),
            ])
            .status();
        drop(self.interaction.take());
        let _ = Command::new("/usr/bin/security")
            .args(["default-keychain", "-s", &self.previous_default])
            .status();
        let _ = Command::new("/usr/bin/security")
            .args(["delete-keychain", &self.path.to_string_lossy()])
            .status();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn key(value: &str) -> ApiKey {
    ApiKey::parse(value).expect("synthetic test key")
}

fn found_key(outcome: ReadOutcome) -> String {
    match outcome {
        ReadOutcome::Found(key) => key.expose().to_owned(),
        ReadOutcome::Missing => panic!("expected the fixed Alloto item to exist"),
    }
}

#[test]
fn missing_first_create_replace_reopen_delete_and_failures() {
    let Some(fixture) = DisposableKeychain::new() else {
        return;
    };
    assert!(
        fixture.path().exists(),
        "disposable keychain was not created"
    );

    let first = key(FIRST_KEY);
    let second = key(SECOND_KEY);
    let third = key(THIRD_KEY);

    // Start from the real missing state. A stale item from an aborted local
    // rerun in the disposable VM is removed first; a fresh hosted runner has
    // nothing to remove.
    let store = CredentialStore::native().expect("open the disposable keychain");
    let _ = store.remove();
    assert_eq!(store.status().expect("status"), CredentialStatus::Missing);
    assert!(matches!(store.read(), Ok(ReadOutcome::Missing)));
    assert_eq!(store.remove().expect("remove"), RemoveOutcome::Missing);

    // First create.
    store.store(&first).expect("first store creates the item");
    assert_eq!(store.status().expect("status"), CredentialStatus::Present);
    assert_eq!(found_key(store.read().expect("read")), FIRST_KEY);

    // Replace.
    store
        .store(&second)
        .expect("second store replaces the item");
    assert_eq!(found_key(store.read().expect("read")), SECOND_KEY);

    // Reopen the store, as a restarted process would.
    drop(store);
    let store = CredentialStore::native().expect("reopen the disposable keychain");
    assert_eq!(
        found_key(store.read().expect("read after reopen")),
        SECOND_KEY
    );

    // A locked keychain with interaction disabled is a typed failure, not a
    // prompt or a plaintext fallback.
    fixture.lock();
    let denied = store.read().map(|_| ()).expect_err("locked read must fail");
    assert!(
        matches!(
            denied,
            CredentialError::InteractionRequired | CredentialError::AccessDenied
        ),
        "unexpected locked-read error: {denied:?}"
    );
    assert!(!format!("{denied:?}").contains(SECOND_KEY));
    assert!(!denied.to_string().contains(SECOND_KEY));

    // A failed replace keeps the previous value. The add reports a duplicate
    // and the update is refused while locked.
    let write_error = store.store(&third).expect_err("locked replace must fail");
    assert!(
        matches!(
            write_error,
            CredentialError::InteractionRequired | CredentialError::AccessDenied
        ),
        "unexpected locked-write error: {write_error:?}"
    );
    assert!(!format!("{write_error:?}").contains(THIRD_KEY));

    fixture.unlock();
    assert_eq!(
        found_key(store.read().expect("read after unlock")),
        SECOND_KEY
    );

    // Delete.
    assert_eq!(store.remove().expect("remove"), RemoveOutcome::Removed);
    assert_eq!(store.status().expect("status"), CredentialStatus::Missing);
    assert!(matches!(store.read(), Ok(ReadOutcome::Missing)));
    assert_eq!(
        store.remove().expect("remove again"),
        RemoveOutcome::Missing
    );
}
