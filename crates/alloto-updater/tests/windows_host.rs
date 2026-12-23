//! Windows-host state and staging seams: reparse refusal and fail-closed
//! durable storage until non-elevated directory-entry durability has a hosted
//! native proof.
//!
//! These tests run only on Windows hosts. They use isolated temporary roots and
//! never touch a real application directory, installer, or executable.

#![cfg(windows)]

mod support;

use std::fs;

use alloto_updater::{
    CatalogStateStore, InstallTrial, LastAcceptedCatalog, Sha256Digest, StateError, TrialError,
};
use support::TempRoot;

fn acceptance(generation: u64, bytes: &[u8]) -> LastAcceptedCatalog {
    LastAcceptedCatalog::new(generation, Sha256Digest::of(bytes))
}

#[test]
fn windows_host_state_store_fails_closed_without_proven_directory_durability() {
    let root = TempRoot::new("windows-state");
    let store = CatalogStateStore::new(root.join("state.json"));
    assert_eq!(store.load().expect("missing state loads as None"), None);

    let record = acceptance(3, b"first accepted catalog");
    let error = store
        .record(record)
        .expect_err("durable state recording must fail closed");
    assert!(
        matches!(
            error,
            StateError::Io(ref source)
                if source.kind() == std::io::ErrorKind::Unsupported
        ),
        "{error:?}"
    );
    assert!(
        !root.join("state.json").exists(),
        "no state file may be written without proven directory durability"
    );
    assert!(
        !root.join(".state.json.lock").exists(),
        "no lock side effect may be created without proven directory durability"
    );

    let private_store = CatalogStateStore::new_private(root.join("updater").join("state.json"));
    let error = private_store
        .create_private_root()
        .expect_err("private root creation must fail closed");
    assert!(
        matches!(
            error,
            StateError::Io(ref source)
                if source.kind() == std::io::ErrorKind::Unsupported
        ),
        "{error:?}"
    );
    assert!(
        !root.join("updater").exists(),
        "no private root may be created without proven directory durability"
    );
    let error = private_store
        .prepare_private_root()
        .expect_err("private root preparation must fail closed");
    assert!(
        matches!(
            error,
            StateError::Io(ref source)
                if source.kind() == std::io::ErrorKind::Unsupported
        ),
        "{error:?}"
    );
}

#[test]
fn windows_host_trial_staging_fails_closed_without_proven_directory_durability() {
    let root = TempRoot::new("windows-trial");
    let trial_root = root.join("trial");
    let error = InstallTrial::create(&trial_root).expect_err("staging must fail closed");
    assert!(
        matches!(
            error,
            TrialError::Io(ref source)
                if source.kind() == std::io::ErrorKind::Unsupported
        ),
        "{error:?}"
    );
    assert!(
        !trial_root.exists(),
        "no trial root may be created without proven directory durability"
    );
}

#[test]
fn windows_host_refuses_a_symlinked_state_parent() {
    use std::os::windows::fs::symlink_dir;

    let root = TempRoot::new("windows-link");
    let real = root.join("real");
    fs::create_dir(&real).expect("create real directory");
    let link = root.join("link");
    if symlink_dir(&real, &link).is_err() {
        // Some unprivileged developer hosts cannot create symlinks. Hosted CI
        // exercises this branch when symlink creation is available.
        return;
    }

    let store = CatalogStateStore::new(link.join("state.json"));
    let error = store
        .load()
        .expect_err("a symlinked parent must fail closed");
    assert!(
        matches!(error, StateError::Io(ref source) if source.kind() == std::io::ErrorKind::InvalidInput),
        "{error:?}"
    );
    let error = store
        .record(acceptance(1, b"refused"))
        .expect_err("a symlinked parent must not be written through");
    assert!(
        matches!(error, StateError::Io(ref source) if source.kind() == std::io::ErrorKind::InvalidInput),
        "{error:?}"
    );
}
