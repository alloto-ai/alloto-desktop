//! Windows persistent credential storage is disabled by default.
//!
//! A Credential Manager generic credential is scoped to the logged-in user,
//! not to an application. Until Alloto has a packaged/signed app identity with
//! app-bound protection, `CredentialStore::native()` must fail closed and no
//! credential may be written or read.
//!
//! This test runs only on a GitHub-hosted Windows runner:
//!
//! ```text
//! ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
//!   cargo test -p alloto-credentials --test windows_persistent_disabled \
//!   -- --test-threads=1 --nocapture
//! ```

#![cfg(target_os = "windows")]

use std::env;

use alloto_credentials::{CredentialError, CredentialStore};

fn opted_in() -> bool {
    if env::var("ALLOTO_NATIVE_CREDENTIAL_TEST").as_deref() != Ok("1") {
        eprintln!(
            "SKIP windows_persistent_disabled: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 on a GitHub-hosted Windows runner"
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

#[test]
fn persistent_store_is_disabled_without_an_app_identity() {
    if !opted_in() {
        return;
    }

    assert!(
        matches!(CredentialStore::native(), Err(CredentialError::Unavailable)),
        "Windows persistent storage must fail closed until an app identity exists"
    );
}
