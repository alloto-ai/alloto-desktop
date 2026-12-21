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
//! The lifecycle is: refuse without deleting when the fixed target is already
//! present or unreadable, observe Missing, save, read in this process, read from
//! a fresh process that must print the exact `fresh_process_read=MATCH` marker,
//! replace, delete, and observe Missing again. Cleanup is armed only after this
//! fixture's own first save is confirmed, and it deletes only when the current
//! value is one of the synthetic keys below. This is same-build, same-logon plus
//! fresh-process evidence; it does not prove installed cross-version reuse.

#![cfg(target_os = "windows")]

use std::cell::Cell;
use std::env;
use std::process::Command;

use alloto_credentials::{ApiKey, CredentialStatus, CredentialStore, ReadOutcome, RemoveOutcome};

const FIRST_KEY: &str = "alloto-windows-native-test-key-first";
const SECOND_KEY: &str = "alloto-windows-native-test-key-second";
const CHILD_READ_ENV: &str = "ALLOTO_WINDOWS_NATIVE_CHILD_READ";
const CHILD_VALUE_ENV: &str = "ALLOTO_WINDOWS_NATIVE_CHILD_VALUE";
const FRESH_MARKER: &str = "fresh_process_read=MATCH";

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

/// Whether a value is one this test wrote. Cleanup must never remove anything
/// else, even if another process replaced the fixed target concurrently.
fn owns_synthetic(value: &str) -> bool {
    value == FIRST_KEY || value == SECOND_KEY
}

/// The fresh child must prove it actually ran the read. A successful exit alone
/// is not enough: a filter that matches no test also exits successfully. The
/// marker is an exact stdout line so a substring or a partial value cannot pass,
/// and the check never involves the key material or a path.
fn fresh_marker_present(stdout: &[u8]) -> bool {
    String::from_utf8_lossy(stdout)
        .lines()
        .any(|line| line.trim() == FRESH_MARKER)
}

/// The fixed Alloto target is the only item this test may remove. The guard
/// stays inert until [`OwnedCredential::arm`] records a confirmed first save.
struct OwnedCredential {
    store: CredentialStore,
    armed: Cell<bool>,
}

impl OwnedCredential {
    fn new() -> Self {
        Self {
            store: CredentialStore::native().expect("fixed Windows credential store"),
            armed: Cell::new(false),
        }
    }

    fn store(&self) -> &CredentialStore {
        &self.store
    }

    /// Allow cleanup only after this fixture confirmed it wrote a synthetic key
    /// to a target that was absent before the write.
    fn arm(&self) {
        self.armed.set(true);
    }

    fn disarm(&self) {
        self.armed.set(false);
    }

    /// Remove only when cleanup is armed and the current value is one of the
    /// synthetic keys this test wrote. A different, missing, or unreadable value
    /// is left untouched. No error is unwrapped here because this also runs from
    /// `Drop`.
    fn remove_if_owned(
        &self,
    ) -> Option<Result<RemoveOutcome, alloto_credentials::CredentialError>> {
        if !self.armed.get() {
            return None;
        }
        match self.store.read() {
            Ok(ReadOutcome::Found(found)) if owns_synthetic(found.expose()) => {
                Some(self.store.remove())
            }
            _ => None,
        }
    }
}

impl Drop for OwnedCredential {
    fn drop(&mut self) {
        let _ = self.remove_if_owned();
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
        output.status.success() && fresh_marker_present(&output.stdout),
        "fresh-process read did not report the exact {FRESH_MARKER} marker"
    );
}

#[test]
fn native_windows_credential_lifecycle_uses_only_the_owned_target() {
    if !opted_in() {
        return;
    }

    let owned = OwnedCredential::new();
    // Never delete a pre-existing or unreadable fixed target. Only a confirmed
    // absent target is used for this synthetic lifecycle.
    match owned.store().read() {
        Ok(ReadOutcome::Missing) => {}
        Ok(ReadOutcome::Found(_)) => {
            eprintln!(
                "SKIP windows_native: the fixed Alloto target is occupied; refusing to delete it"
            );
            return;
        }
        Err(error) => {
            eprintln!(
                "SKIP windows_native: the fixed Alloto target is unreadable ({error}); refusing to delete it"
            );
            return;
        }
    }
    assert_eq!(
        owned.store().status().expect("status of the absent target"),
        CredentialStatus::Missing
    );
    assert!(matches!(
        owned
            .store()
            .read_noninteractive()
            .expect("missing noninteractive read"),
        ReadOutcome::Missing
    ));

    let first = ApiKey::parse(FIRST_KEY).expect("first synthetic key");
    owned.store().store(&first).expect("first save");
    assert_read_matches(owned.store(), FIRST_KEY);
    // The target was absent and this fixture's write is confirmed, so cleanup
    // may now remove only a value equal to one of its synthetic keys.
    owned.arm();
    assert_eq!(
        owned.store().status().expect("status after first save"),
        CredentialStatus::Present
    );

    // A second process reads the same fixed target without sharing memory.
    run_fresh_process_read(FIRST_KEY);

    let second = ApiKey::parse(SECOND_KEY).expect("second synthetic key");
    owned.store().store(&second).expect("replace");
    assert_read_matches(owned.store(), SECOND_KEY);

    let removed = owned
        .remove_if_owned()
        .expect("the armed guard owns the current synthetic value")
        .expect("remove the owned synthetic target");
    owned.disarm();
    assert_eq!(removed, RemoveOutcome::Removed);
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
/// it with the private marker, and it prints no key material or path.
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
    // libtest prefixes the test name on the same line as captured output, so a
    // leading newline keeps this exact marker on its own line.
    println!("\n{FRESH_MARKER}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_synthetic_values_are_owned() {
        assert!(owns_synthetic(FIRST_KEY));
        assert!(owns_synthetic(SECOND_KEY));
        assert!(!owns_synthetic("a-different-value"));
        assert!(!owns_synthetic(""));
    }

    #[test]
    fn fresh_marker_must_be_an_exact_stdout_line() {
        assert!(fresh_marker_present(
            b"running 1 test\ntest child ... \nfresh_process_read=MATCH\nok\n"
        ));
        assert!(!fresh_marker_present(b"fresh_process_read=MISMATCH\n"));
        assert!(!fresh_marker_present(b"fresh_process_read=MATCH-but-not\n"));
        assert!(!fresh_marker_present(b"no marker here\n"));
        assert!(!fresh_marker_present(b""));
    }
}
