//! Windows-host state and staging seams: owner-only private roots, atomic
//! replacement, exclusive locking, reparse refusal, and explicit handoff-only
//! Windows staging.
//!
//! These tests run only on Windows hosts. They use isolated temporary roots and
//! never touch a real application directory, installer, or executable.

#![cfg(windows)]

mod support;

use std::fs;

use alloto_updater::{
    Arch, CatalogStateStore, InstallTrial, LastAcceptedCatalog, Os, RecordedState, Sha256Digest,
    StageOutcome, StateError, Target, TrialError, UpdateTrust, VerifiedUpdate, WINDOWS_MINIMUM,
    select_update, verify_catalog,
};
use support::{
    TempRoot, artifact_signed_with, envelope, payload, release, signing_key, update_key, version,
};

fn acceptance(generation: u64, bytes: &[u8]) -> LastAcceptedCatalog {
    LastAcceptedCatalog::new(generation, Sha256Digest::of(bytes))
}

fn verified_windows_update(release_version: &str) -> VerifiedUpdate {
    let bytes = format!("inert Windows NSIS installer bytes for {release_version}").into_bytes();
    let parsed = version(release_version);
    let artifact = artifact_signed_with(
        Os::Windows,
        Arch::X86_64,
        WINDOWS_MINIMUM,
        &parsed,
        "Alloto-windows-x86_64.exe",
        &bytes,
        &signing_key(),
    );
    let catalog = verify_catalog(
        &envelope(&payload(7, vec![release(parsed, vec![artifact])])),
        &update_key(),
    )
    .expect("valid single-release test catalog");
    let plan = select_update(
        &catalog,
        Target::new(Os::Windows, Arch::X86_64, WINDOWS_MINIMUM),
        &UpdateTrust::new(version("0.1.0"), None),
    )
    .expect("selection succeeds")
    .expect("an update exists");
    VerifiedUpdate::new(plan, bytes, &update_key()).expect("verified handoff")
}

#[test]
fn windows_host_state_store_records_atomically_and_reopens_privately() {
    let root = TempRoot::new("windows-state");
    let store = CatalogStateStore::new(root.join("state.json"));
    assert_eq!(store.load().expect("missing state loads as None"), None);

    let record = acceptance(3, b"first accepted catalog");
    assert_eq!(
        store.record(record).expect("first record succeeds"),
        RecordedState::Recorded
    );
    let loaded = store.load().expect("state reloads").expect("state exists");
    assert_eq!(loaded.generation(), 3);
    assert_eq!(loaded.payload_sha256(), record.payload_sha256);
    assert_eq!(
        store.record(record).expect("exact retry is idempotent"),
        RecordedState::AlreadyAccepted
    );
    assert!(matches!(
        store.record(acceptance(2, b"older")),
        Err(StateError::Stale { .. })
    ));
    assert!(matches!(
        store.record(acceptance(3, b"different")),
        Err(StateError::Conflict { .. })
    ));

    let private_store = CatalogStateStore::new_private(root.join("updater").join("state.json"));
    private_store
        .create_private_root()
        .expect("create owner-only private root");
    assert_eq!(
        private_store
            .record(record)
            .expect("private record succeeds"),
        RecordedState::Recorded
    );
    assert_eq!(
        private_store
            .load()
            .expect("private state reloads")
            .expect("private state exists")
            .generation(),
        3
    );
}

#[test]
fn windows_host_trial_stages_as_handoff_only_and_locks_its_root() {
    let root = TempRoot::new("windows-trial");
    let trial_root = root.join("trial");
    let mut trial = InstallTrial::create(&trial_root).expect("create trial root");
    let update = verified_windows_update("0.4.0");

    let StageOutcome::HandoffOnly(handoff) = trial.stage(&update).expect("stage windows update")
    else {
        panic!("Windows staging must remain an explicit handoff only");
    };
    assert_eq!(handoff.os, Os::Windows);
    assert_eq!(handoff.version, version("0.4.0"));
    assert_eq!(
        fs::read(&handoff.payload_path).expect("read staged payload"),
        update.bytes()
    );
    assert!(matches!(
        trial.confirm_startup(),
        Err(TrialError::PlatformTransactionsUnproven {
            os: Os::Windows,
            ..
        })
    ));
    assert!(trial.state().active.is_none());

    let error = InstallTrial::open(&trial_root).expect_err("second handle must be locked out");
    assert!(matches!(error, TrialError::Locked { .. }), "{error:?}");
    drop(trial);
    let reopened = InstallTrial::open(&trial_root).expect("lock releases when the handle drops");
    assert!(reopened.state().pending.is_some());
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
