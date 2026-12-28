//! Opt-in Windows lifecycle on a disjoint, randomly named test target.

use std::env;
use std::fmt::Write as _;
use std::process::Command;
use std::ptr;

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

use super::NativeBackend;
use crate::{ApiKey, CredentialStatus, CredentialStore, ReadOutcome, RemoveOutcome};

const TEST_PREFIX: &str = "alloto-ci-credential-fixture/v1/";
const FIRST_KEY: &str = "alloto-windows-native-test-key-first";
const SECOND_KEY: &str = "alloto-windows-native-test-key-second";
const CHILD_NONCE_ENV: &str = "ALLOTO_WINDOWS_NATIVE_CHILD_NONCE";
const FRESH_MARKER: &str = "fresh_process_read=MATCH";
const COMPLETION_WITNESS: &str = "windows_credential_lifecycle=COMPLETE";

fn require_hosted_opt_in() {
    assert!(
        env::var("ALLOTO_NATIVE_CREDENTIAL_TEST").as_deref() == Ok("1")
            && env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
            && env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted"),
        "Windows credential fixture requires an explicit opt-in on a GitHub-hosted runner"
    );
}

fn fresh_nonce() -> String {
    let mut bytes = [0u8; 16];
    // SAFETY: the system-preferred RNG requires a null algorithm handle;
    // bytes is writable for the full buffer length supplied to Windows.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    assert_eq!(
        status, 0,
        "generate a fixture nonce with the Windows system RNG"
    );
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("format fixture nonce");
    }
    hex
}

fn test_target(nonce: &str) -> Option<String> {
    (nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("{TEST_PREFIX}{nonce}"))
}

fn fixture_store(nonce: &str) -> CredentialStore {
    CredentialStore::with_backend(NativeBackend {
        test_target: Some(test_target(nonce).expect("invalid fixture nonce")),
        ..NativeBackend::new().unwrap()
    })
}

fn fixture_cleanup(nonce: &str) -> crate::CleanupStore {
    crate::CleanupStore(NativeBackend {
        test_target: Some(test_target(nonce).expect("invalid cleanup fixture nonce")),
        ..NativeBackend::cleanup().unwrap()
    })
}

fn assert_product_target_missing(product: &CredentialStore) {
    assert_eq!(
        product.status().expect("check product target presence"),
        CredentialStatus::Missing,
        "the fixture requires the product target to be absent"
    );
}

fn assert_read_matches(store: &CredentialStore, expected: &str) {
    assert!(
        matches!(store.read().expect("read fixture target"), ReadOutcome::Found(found) if found.expose() == expected),
        "the fixture target did not return the expected synthetic value"
    );
}

fn fresh_marker_present(stdout: &[u8]) -> bool {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter(|line| *line == FRESH_MARKER)
        .count()
        == 1
}

fn run_fresh_process_read(nonce: &str) {
    let output = Command::new(env::current_exe().expect("current test executable"))
        .args([
            "--exact",
            "platform::windows::native_test::child_fresh_process_read",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_NONCE_ENV, nonce)
        .output()
        .expect("spawn a fresh test process");
    assert!(
        output.status.success() && fresh_marker_present(&output.stdout),
        "fresh-process read did not report one exact {FRESH_MARKER} line"
    );
}

#[test]
#[ignore = "writes a synthetic item on a GitHub-hosted Windows runner only"]
fn windows_credential_lifecycle() {
    require_hosted_opt_in();
    let product = CredentialStore::native().expect("fixed Windows credential store");
    assert_product_target_missing(&product);

    // The writing parent accepts no target input. Only the reading child gets
    // the nonce, never either synthetic key.
    let nonce = fresh_nonce();
    let store = fixture_store(&nonce);
    assert_eq!(
        store.status().expect("initial fixture status"),
        CredentialStatus::Missing
    );
    assert!(matches!(
        store.read_noninteractive().expect("initial fixture read"),
        ReadOutcome::Missing
    ));

    let first = ApiKey::parse(FIRST_KEY).expect("first synthetic key");
    store.store(&first).expect("first save");
    assert_read_matches(&store, FIRST_KEY);
    assert_eq!(
        store.status().expect("status after first save"),
        CredentialStatus::Present
    );
    run_fresh_process_read(&nonce);

    let second = ApiKey::parse(SECOND_KEY).expect("second synthetic key");
    store.store(&second).expect("replace");
    assert_read_matches(&store, SECOND_KEY);

    let cleanup_nonce = fresh_nonce();
    assert_ne!(nonce, cleanup_nonce);
    let cleanup = fixture_cleanup(&cleanup_nonce);
    assert!(matches!(cleanup.read(), Ok(ReadOutcome::Missing)));
    cleanup.replace(Some(&first)).unwrap();
    let reopened = fixture_cleanup(&cleanup_nonce);
    assert!(
        matches!(reopened.read(), Ok(ReadOutcome::Found(value)) if value.expose() == FIRST_KEY)
    );
    reopened.replace(None).unwrap();
    assert!(matches!(cleanup.read(), Ok(ReadOutcome::Missing)));
    assert_read_matches(&store, SECOND_KEY);

    // CredDeleteW cannot compare and delete. This explicit delete names only
    // the randomly generated fixture target; there is no rollback delete.
    assert_eq!(
        store.remove().expect("delete fixture target"),
        RemoveOutcome::Removed
    );
    assert_eq!(
        store.status().expect("status after delete"),
        CredentialStatus::Missing
    );
    assert!(matches!(
        store.read().expect("read after delete"),
        ReadOutcome::Missing
    ));
    assert_product_target_missing(&product);
    // libtest can prefix the test name on the first output line.
    println!("\n{COMPLETION_WITNESS}");
}

#[test]
#[ignore = "read-only child started by windows_credential_lifecycle"]
fn child_fresh_process_read() {
    require_hosted_opt_in();
    let nonce = env::var(CHILD_NONCE_ENV).expect("parent fixture nonce required");
    let store = fixture_store(&nonce);
    assert_read_matches(&store, FIRST_KEY);
    assert_eq!(
        store.status().expect("fresh-process status"),
        CredentialStatus::Present
    );
    println!("\n{FRESH_MARKER}");
}

#[test]
fn child_target_requires_a_nonce_and_is_disjoint_from_product() {
    let cleanup = NativeBackend::cleanup().unwrap();
    assert_ne!(cleanup.target(), NativeBackend::new().unwrap().target());
    assert!(test_target(cleanup.target()).is_none());
    let target = test_target("0123456789abcdef0123456789abcdef").expect("fixture target");
    assert_eq!(
        target,
        "alloto-ci-credential-fixture/v1/0123456789abcdef0123456789abcdef"
    );
    assert!(test_target(crate::WINDOWS_TARGET).is_none());
    assert!(test_target("0123456789abcdef0123456789abcde\0").is_none());
    assert!(test_target("").is_none());
}

#[test]
fn fresh_marker_must_be_one_exact_stdout_line() {
    assert!(fresh_marker_present(
        b"test child ... \nfresh_process_read=MATCH\nok\n"
    ));
    assert!(!fresh_marker_present(b"fresh_process_read=MISMATCH\n"));
    assert!(!fresh_marker_present(b"fresh_process_read=MATCH-but-not\n"));
    assert!(!fresh_marker_present(b" fresh_process_read=MATCH\n"));
    assert!(!fresh_marker_present(
        b"fresh_process_read=MATCH\nfresh_process_read=MATCH\n"
    ));
    assert!(!fresh_marker_present(b""));
}
