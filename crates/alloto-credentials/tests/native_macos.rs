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
//!
//! This test uses one build and therefore checks the authorized same-build
//! lifecycle, including the noninteractive (startup/background) read path. A
//! different build must be denied by the default app-bound access object; that
//! is checked by `scripts/tests/credentials-native-cross-build.sh`.

#![cfg(target_os = "macos")]

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use core_foundation::base::TCFType;
use security_framework::os::macos::keychain::{
    KeychainUserInteractionLock, SecKeychain, SecPreferencesDomain,
};
use security_framework_sys::base::SecKeychainRef;

use alloto_credentials::{
    ACCOUNT, ApiKey, CredentialError, CredentialStatus, CredentialStore, ReadOutcome,
    RemoveOutcome, SERVICE,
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
        "/usr/bin/security {} failed with {:?}: {}",
        args.first().copied().unwrap_or(""),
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

// `SecKeychainGetPath` is not re-exported by security-framework. The test uses
// it only to observe the process-visible default keychain; it never reads item
// data through this call.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainGetPath(
        keychain: SecKeychainRef,
        io_path_length: *mut u32,
        path_name: *mut std::ffi::c_char,
    ) -> i32;
}

fn current_default_path() -> Option<PathBuf> {
    let keychain = SecKeychain::default_for_domain(SecPreferencesDomain::User).ok()?;
    let mut buffer = vec![0u8; 4096];
    let mut length = u32::try_from(buffer.len()).ok()?;
    // SAFETY: `buffer` is a writable allocation of `length` bytes and the
    // keychain reference is a live object from the safe wrapper.
    let status = unsafe {
        SecKeychainGetPath(
            keychain.as_concrete_TypeRef(),
            &mut length,
            buffer.as_mut_ptr().cast(),
        )
    };
    if status != 0 {
        return None;
    }
    let end = buffer.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&buffer[..end]).ok().map(PathBuf::from)
}

// Security.framework caches the legacy keychain preference for up to 30
// seconds (`kDLDbListCFPrefRevertInterval` in Apple's Security source). A
// default changed by another process (`/usr/bin/security` here) is therefore
// not visible to this process immediately. Wait for the public default query
// to report the change instead of relaxing the assertion or touching the
// preference cache from the test.
fn wait_for_process_default(path: &Path) {
    let expected = fs::canonicalize(path).expect("canonicalize the expected keychain");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let observed = current_default_path().and_then(|current| fs::canonicalize(current).ok());
        if observed.as_deref() == Some(expected.as_path()) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the process did not observe {} as the default keychain within 60s",
            path.display()
        );
        thread::sleep(Duration::from_millis(500));
    }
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

    fn create_other_keychain(&self) -> PathBuf {
        let path = self.dir.join("other.keychain-db");
        let text = path.to_string_lossy();
        run_security(&["create-keychain", "-p", TEST_PASSWORD, &text]);
        run_security(&["unlock-keychain", "-p", TEST_PASSWORD, &text]);
        path
    }

    fn set_default(&self, path: &Path) {
        run_security(&["default-keychain", "-s", &path.to_string_lossy()]);
        wait_for_process_default(path);
    }

    /// Allow Keychain prompts for the next call. Dropping the scoped lock
    /// restores the process-wide "interaction allowed" state.
    fn allow_interaction(&mut self) {
        self.interaction = None;
    }

    /// Disable prompts again after a call that needed "allowed" as the
    /// starting policy.
    fn disable_interaction(&mut self) {
        self.interaction =
            Some(SecKeychain::disable_user_interaction().expect("disable keychain prompts"));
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

fn item_exists_in_keychain(path: &Path) -> bool {
    let output = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            SERVICE,
            "-a",
            ACCOUNT,
            &path.to_string_lossy(),
        ])
        .output()
        .expect("run /usr/bin/security find-generic-password");
    match output.status.code() {
        Some(0) => true,
        Some(44) => false,
        code => panic!("unexpected security find status: {code:?}"),
    }
}

fn assert_found(outcome: ReadOutcome, expected: &str) {
    match outcome {
        ReadOutcome::Found(key) => assert!(key.expose() == expected, "stored key did not match"),
        ReadOutcome::Missing => panic!("expected the fixed Alloto item to exist"),
    }
}

#[test]
fn missing_first_create_replace_reopen_delete_and_failures() {
    let Some(mut fixture) = DisposableKeychain::new() else {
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

    // Reopening and deleting the cleanup item must leave the login intact.
    let cleanup = alloto_credentials::CleanupStore::native().unwrap();
    assert!(matches!(cleanup.read(), Ok(ReadOutcome::Missing)));
    cleanup.replace(Some(&first)).unwrap();
    assert!(matches!(
        store.read_noninteractive(),
        Ok(ReadOutcome::Missing)
    ));
    store.store(&second).unwrap();
    let reopened = alloto_credentials::CleanupStore::native().unwrap();
    assert_found(reopened.read().unwrap(), FIRST_KEY);
    reopened.replace(Some(&third)).unwrap();
    assert_found(cleanup.read().unwrap(), THIRD_KEY);
    reopened.replace(None).unwrap();
    assert_found(store.read_noninteractive().unwrap(), SECOND_KEY);
    assert_eq!(store.remove().unwrap(), RemoveOutcome::Removed);

    // A changed default is refused before either keychain is written.
    // `set_default` waits for this process's legacy preference cache to see the
    // external change (up to 30 seconds); the refusal itself is unchanged.
    let other_path = fixture.create_other_keychain();
    fixture.set_default(&other_path);
    assert_eq!(store.store(&first), Err(CredentialError::Unavailable));
    assert!(
        !item_exists_in_keychain(&other_path),
        "a create must not fall back to the other keychain"
    );
    assert_eq!(store.status().expect("status"), CredentialStatus::Missing);

    // A separately opened store can use the alternate keychain deliberately.
    // Its existing synthetic item must survive a rejected save by the
    // original store, even though the alternate is now the default.
    let other_store = CredentialStore::native().expect("open the alternate keychain");
    other_store
        .store(&second)
        .expect("seed the alternate keychain");
    assert_eq!(store.store(&third), Err(CredentialError::Unavailable));
    assert_eq!(
        store.remove().expect("remove pinned"),
        RemoveOutcome::Missing
    );
    assert_found(other_store.read().expect("read alternate item"), SECOND_KEY);
    drop(other_store);

    fixture.set_default(fixture.path());
    run_security(&["delete-keychain", &other_path.to_string_lossy()]);
    assert_eq!(store.status().expect("status"), CredentialStatus::Missing);

    // First create with the default app-bound access object.
    store.store(&first).expect("first store creates the item");
    assert_eq!(store.status().expect("status"), CredentialStatus::Present);
    assert_found(store.read().expect("read"), FIRST_KEY);

    // Replace.
    store
        .store(&second)
        .expect("second store replaces the item");
    assert_found(store.read().expect("read"), SECOND_KEY);

    // Reopen the store, as a restarted process would.
    drop(store);
    let store = CredentialStore::native().expect("reopen the disposable keychain");
    assert_found(store.read().expect("read after reopen"), SECOND_KEY);

    // A background load must not prompt for a key this build can already
    // decrypt. Starting from "interaction allowed" proves the call installs
    // and then restores the temporary no-prompt policy. No Keychain call is
    // made in the brief window where interaction is allowed: the only call is
    // `read_noninteractive`, which disables it again before reading.
    fixture.allow_interaction();
    assert!(
        SecKeychain::user_interaction_allowed().expect("read interaction policy"),
        "the fixture must allow interaction before the noninteractive read"
    );
    assert_found(
        store
            .read_noninteractive()
            .expect("noninteractive read of an authorized item"),
        SECOND_KEY,
    );
    assert!(
        SecKeychain::user_interaction_allowed().expect("read interaction policy"),
        "a noninteractive read must restore the previous interaction policy"
    );

    // If the caller already disabled interaction, the noninteractive read must
    // not re-enable it when it returns.
    fixture.disable_interaction();
    assert!(
        !SecKeychain::user_interaction_allowed().expect("read interaction policy"),
        "the fixture must have interaction disabled"
    );
    assert_found(
        store
            .read_noninteractive()
            .expect("noninteractive read with interaction already disabled"),
        SECOND_KEY,
    );
    assert!(
        !SecKeychain::user_interaction_allowed().expect("read interaction policy"),
        "a noninteractive read must not clobber an existing no-prompt policy"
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

    // The same locked read through the background path must also fail typed
    // and leave the item untouched for the later unlock.
    let denied_background = store
        .read_noninteractive()
        .map(|_| ())
        .expect_err("locked noninteractive read must fail");
    assert!(
        matches!(
            denied_background,
            CredentialError::InteractionRequired | CredentialError::AccessDenied
        ),
        "unexpected locked noninteractive-read error: {denied_background:?}"
    );
    assert!(!format!("{denied_background:?}").contains(SECOND_KEY));
    assert!(!denied_background.to_string().contains(SECOND_KEY));

    // A failed replace keeps the previous value when the write is refused
    // while locked.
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
    assert_found(store.read().expect("read after unlock"), SECOND_KEY);
    assert_found(
        store
            .read_noninteractive()
            .expect("noninteractive read after unlock"),
        SECOND_KEY,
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
