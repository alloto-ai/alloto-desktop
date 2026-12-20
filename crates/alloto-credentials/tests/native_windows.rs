//! Windows Credential Manager lifecycle test.
//!
//! The test uses only the fixed Alloto target and synthetic keys, and it runs
//! only on a GitHub-hosted Windows runner:
//!
//! ```text
//! ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
//!   cargo test -p alloto-credentials --test native_windows \
//!   -- --test-threads=1 --nocapture
//! ```
//!
//! It removes the fixed item at the start and end so the hosted runner is left
//! clean. It never reads or writes a real Alloto key and never prints one.

#![cfg(target_os = "windows")]

use std::env;

use alloto_credentials::{ApiKey, CredentialStatus, CredentialStore, ReadOutcome, RemoveOutcome};

const FIRST_KEY: &str = "alloto-native-test-key-first";
const SECOND_KEY: &str = "alloto-native-test-key-second";

fn opted_in() -> bool {
    if env::var("ALLOTO_NATIVE_CREDENTIAL_TEST").as_deref() != Ok("1") {
        eprintln!(
            "SKIP native_windows: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 on a GitHub-hosted Windows runner"
        );
        return false;
    }
    let hosted = env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
        && env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted");
    assert!(
        hosted,
        "refusing to touch Credential Manager outside a GitHub-hosted runner"
    );
    true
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
fn missing_first_create_replace_reopen_delete() {
    if !opted_in() {
        return;
    }

    let store = CredentialStore::native().expect("open Credential Manager");
    let _ = store.remove();
    assert_eq!(store.status().expect("status"), CredentialStatus::Missing);
    assert!(matches!(store.read(), Ok(ReadOutcome::Missing)));
    assert_eq!(store.remove().expect("remove"), RemoveOutcome::Missing);

    let first = key(FIRST_KEY);
    let second = key(SECOND_KEY);

    store.store(&first).expect("first store creates the item");
    assert_eq!(store.status().expect("status"), CredentialStatus::Present);
    assert_eq!(found_key(store.read().expect("read")), FIRST_KEY);

    store
        .store(&second)
        .expect("second store replaces the item");
    assert_eq!(found_key(store.read().expect("read")), SECOND_KEY);

    drop(store);
    let store = CredentialStore::native().expect("reopen Credential Manager");
    assert_eq!(
        found_key(store.read().expect("read after reopen")),
        SECOND_KEY
    );

    assert_eq!(store.remove().expect("remove"), RemoveOutcome::Removed);
    assert_eq!(store.status().expect("status"), CredentialStatus::Missing);
    assert!(matches!(store.read(), Ok(ReadOutcome::Missing)));
    assert_eq!(
        store.remove().expect("remove again"),
        RemoveOutcome::Missing
    );
}
