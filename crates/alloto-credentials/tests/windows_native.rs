//! Windows native Credential Manager contract test.
//!
//! This test writes only synthetic values to the fixed Alloto generic target
//! `ai.alloto.desktop/api-key`. It never enumerates Credential Manager, reads
//! another target, or cleans anything except that fixed target.
//!
//! It runs only on a GitHub-hosted Windows runner with an explicit opt-in:
//!
//! ```text
//! ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
//!   cargo test -p alloto-credentials --test windows_native \
//!   -- --test-threads=1 --nocapture
//! ```
//!
//! The lifecycle is: remove a leftover of the owned target, observe Missing,
//! save, read in this process, read from a fresh process, replace, delete, and
//! observe Missing again. A drop guard removes only the owned target if the
//! test panics part way through. This is same-build plus fresh-process
//! evidence; it does not prove installed cross-version reuse.

#![cfg(target_os = "windows")]

use std::env;
use std::process::Command;

use alloto_credentials::{ApiKey, CredentialStatus, CredentialStore, ReadOutcome, RemoveOutcome};

const FIRST_KEY: &str = "alloto-windows-native-test-key-first";
const SECOND_KEY: &str = "alloto-windows-native-test-key-second";
const CHILD_READ_ENV: &str = "ALLOTO_WINDOWS_NATIVE_CHILD_READ";
const CHILD_VALUE_ENV: &str = "ALLOTO_WINDOWS_NATIVE_CHILD_VALUE";

fn opted_in() -> bool {
    if env::var("ALLOTO_NATIVE_CREDENTIAL_TEST").as_deref() != Ok("1") {
        eprintln!(
            "SKIP windows_native: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 on a GitHub-hosted Windows runner"
        );
        return false;
    }
    let hosted = env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
        && env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted");
    assert!(
        hosted,
        "refusing to examine Windows credential storage outside a GitHub-hosted runner"
    );
    true
}

/// The fixed Alloto target is the only item this test may remove. The guard
/// makes a panicking run leave no owned credential behind.
struct OwnedCredential {
    store: CredentialStore,
}

impl OwnedCredential {
    fn new() -> Self {
        Self {
            store: CredentialStore::native().expect("fixed Windows credential store"),
        }
    }

    fn store(&self) -> &CredentialStore {
        &self.store
    }

    fn remove_owned(&self) -> RemoveOutcome {
        self.store
            .remove()
            .expect("remove only the fixed Alloto target")
    }
}

impl Drop for OwnedCredential {
    fn drop(&mut self) {
        let _ = self.store.remove();
    }
}

fn assert_read_matches(store: &CredentialStore, expected: &str) {
    match store.read().expect("read the fixed Alloto target") {
        ReadOutcome::Found(found) => assert!(
            found.expose() == expected,
            "the fixed Alloto target did not return the synthetic test value"
        ),
        ReadOutcome::Missing => panic!("the fixed Alloto target is missing after a save"),
    }
}

fn run_fresh_process_read(expected: &str) {
    let executable = env::current_exe().expect("current test executable");
    let output = Command::new(executable)
        .args([
            "--exact",
            "child_fresh_process_read",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_READ_ENV, "1")
        .env(CHILD_VALUE_ENV, expected)
        .output()
        .expect("spawn a fresh test process");
    assert!(
        output.status.success(),
        "fresh-process read failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn native_windows_credential_lifecycle_uses_only_the_owned_target() {
    if !opted_in() {
        return;
    }

    let owned = OwnedCredential::new();
    // Clear only a leftover of this fixed Alloto target from an interrupted run.
    let _ = owned.remove_owned();
    assert_eq!(
        owned.store().status().expect("status after cleanup"),
        CredentialStatus::Missing
    );
    assert!(matches!(
        owned.store().read().expect("missing read"),
        ReadOutcome::Missing
    ));
    assert!(matches!(
        owned
            .store()
            .read_noninteractive()
            .expect("missing noninteractive read"),
        ReadOutcome::Missing
    ));

    let first = ApiKey::parse(FIRST_KEY).expect("first synthetic key");
    owned.store().store(&first).expect("first save");
    assert_eq!(
        owned.store().status().expect("status after first save"),
        CredentialStatus::Present
    );
    assert_read_matches(owned.store(), FIRST_KEY);

    // A second process reads the same fixed target without sharing memory.
    run_fresh_process_read(FIRST_KEY);

    let second = ApiKey::parse(SECOND_KEY).expect("second synthetic key");
    owned.store().store(&second).expect("replace");
    assert_read_matches(owned.store(), SECOND_KEY);

    assert_eq!(owned.remove_owned(), RemoveOutcome::Removed);
    assert_eq!(
        owned.store().status().expect("status after delete"),
        CredentialStatus::Missing
    );
    assert!(matches!(
        owned.store().read().expect("read after delete"),
        ReadOutcome::Missing
    ));
}

/// Child half of the fresh-process read. It is ignored unless the parent starts
/// it with the private marker, and it prints no key material.
#[test]
#[ignore = "started by native_windows_credential_lifecycle_uses_only_the_owned_target"]
fn child_fresh_process_read() {
    if env::var(CHILD_READ_ENV).as_deref() != Ok("1") {
        return;
    }
    assert!(
        opted_in(),
        "the child process must inherit the hosted opt-in"
    );

    let expected = env::var(CHILD_VALUE_ENV).expect("synthetic child value");
    let store = CredentialStore::native().expect("fixed Windows credential store");
    match store.read().expect("fresh-process read") {
        ReadOutcome::Found(found) => assert!(
            found.expose() == expected,
            "fresh process read a different synthetic value"
        ),
        ReadOutcome::Missing => panic!("fresh process did not find the fixed Alloto target"),
    }
    assert_eq!(
        store.status().expect("fresh-process status"),
        CredentialStatus::Present
    );
    println!("fresh_process_read=MATCH");
}
