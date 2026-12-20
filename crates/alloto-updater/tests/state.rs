//! Durable catalog acceptance state: load, monotonic record, corruption
//! handling, atomic replace, and cross-thread serialization.
//!
//! Every test uses an isolated temporary directory under the platform temporary
//! directory. No test reads or writes real application configuration.

#![cfg(unix)]

mod support;

use std::{
    fs,
    sync::{Arc, Barrier, mpsc},
    thread,
    time::Duration,
};

use alloto_updater::{
    CatalogStateStore, LastAcceptedCatalog, MAX_STATE_BYTES, RecordedState, Sha256Digest,
    StateError,
};
use support::TempRoot;

fn acceptance(generation: u64, bytes: &[u8]) -> LastAcceptedCatalog {
    LastAcceptedCatalog::new(generation, Sha256Digest::of(bytes))
}

#[test]
fn catalog_storage_refuses_a_link_in_its_parent_path() {
    use std::os::unix::fs::symlink;

    let root = TempRoot::new("state-parent-link");
    let real_parent = root.join("real/app");
    fs::create_dir_all(&real_parent).unwrap();
    let direct = CatalogStateStore::new(real_parent.join("state.json"));
    let original = acceptance(7, b"original");
    direct.record(original).unwrap();
    symlink(root.join("real"), root.join("aliased")).unwrap();
    let aliased = CatalogStateStore::new(root.join("aliased/app/state.json"));

    for error in [
        aliased.load().unwrap_err(),
        aliased.record(acceptance(8, b"later")).unwrap_err(),
    ] {
        assert!(
            matches!(error, StateError::Io(ref source) if source.kind() == std::io::ErrorKind::InvalidInput)
        );
    }
    assert_eq!(direct.load().unwrap(), Some(original.into()));
}

fn read_state_file(path: &std::path::Path) -> Vec<u8> {
    fs::read(path).expect("read state file")
}

fn temporary_entries(root: &std::path::Path) -> Vec<String> {
    fs::read_dir(root)
        .expect("list temporary root")
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .into_string()
                .unwrap()
        })
        .filter(|name| name.contains("tmp"))
        .collect()
}

#[test]
fn missing_state_is_none_and_the_first_record_is_private_and_durable() {
    let root = TempRoot::new("state-first");
    let store = CatalogStateStore::new(root.join("state.json"));

    assert_eq!(store.load().expect("missing state loads as None"), None);

    let record = acceptance(3, b"first accepted catalog");
    assert_eq!(
        store.record(record).expect("first record succeeds"),
        RecordedState::Recorded
    );

    let path = store.path();
    assert!(
        path.is_file(),
        "state file must exist at {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(path)
            .expect("state metadata")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "state file must be owner-only, got {mode:o}"
        );
    }
    assert!(
        temporary_entries(root.path()).is_empty(),
        "atomic writes must not leave temporary files"
    );

    let wire: serde_json::Value =
        serde_json::from_slice(&read_state_file(path)).expect("state file is JSON");
    assert_eq!(wire["schema"], "alloto-desktop-update-state/v1");
    assert_eq!(wire["generation"], 3);
    assert_eq!(wire["payload_sha256"], record.payload_sha256.to_hex());

    let reopened = CatalogStateStore::new(root.join("state.json"));
    let loaded = reopened
        .load()
        .expect("state reloads")
        .expect("state exists");
    assert_eq!(loaded.generation(), 3);
    assert_eq!(loaded.payload_sha256(), record.payload_sha256);
}

#[test]
fn the_exact_same_generation_and_manifest_identity_is_an_idempotent_retry() {
    let root = TempRoot::new("state-idempotent");
    let store = CatalogStateStore::new(root.join("state.json"));
    let record = acceptance(7, b"exact catalog payload");

    store.record(record).expect("first record");
    let before = read_state_file(store.path());

    assert_eq!(
        store.record(record).expect("exact retry is accepted"),
        RecordedState::AlreadyAccepted
    );
    assert_eq!(
        read_state_file(store.path()),
        before,
        "the re-written record is the same deterministic value"
    );
}

#[cfg(unix)]
#[test]
fn an_exact_retry_re_asserts_durability_with_a_real_write() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = TempRoot::new("state-retry-durable");
    let store = CatalogStateStore::new(root.join("state.json"));
    let record = acceptance(7, b"exact catalog payload");
    store.record(record).expect("first record");

    let directory = root.path();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o500))
        .expect("make the directory read-only");
    let probe = directory.join(".write-probe");
    let writable = fs::write(&probe, b"probe").is_ok();
    let outcome = store.record(record);
    let _ = fs::remove_file(&probe);
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        .expect("restore the directory mode");

    if writable {
        eprintln!("skipping the read-only assertion: this user can write anyway");
        return;
    }
    let error = outcome
        .expect_err("an exact retry must attempt a durable write, so a read-only directory fails");
    assert!(matches!(error, StateError::Io(_)), "{error:?}");
    assert_eq!(
        store.load().expect("load").expect("state").generation(),
        7,
        "the failed re-assertion leaves the previous durable record intact"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_state_or_lock_files_fail_closed_without_touching_outside() {
    use std::os::unix::fs::symlink;

    let root = TempRoot::new("state-symlink");
    let outside = root.join("outside.json");
    fs::write(
        &outside,
        br#"{"schema":"alloto-desktop-update-state/v1","generation":9,"payload_sha256":"1111111111111111111111111111111111111111111111111111111111111111"}
"#,
    )
    .expect("write the outside target");
    let before = read_state_file(&outside);

    let state_path = root.join("state.json");
    symlink(&outside, &state_path).expect("symlink the state file");
    let store = CatalogStateStore::new(&state_path);
    let error = store.load().expect_err("a symlinked state file is refused");
    assert!(matches!(error, StateError::Io(_)), "{error:?}");
    let error = store
        .record(acceptance(10, b"new catalog"))
        .expect_err("a symlinked state file is refused");
    assert!(matches!(error, StateError::Io(_)), "{error:?}");
    assert_eq!(
        read_state_file(&outside),
        before,
        "the outside target must not be read or overwritten"
    );

    fs::remove_file(&state_path).expect("remove the symlink");
    let lock_path = store.lock_path();
    fs::remove_file(&lock_path).expect("remove the earlier lock file");
    symlink(&outside, &lock_path).expect("symlink the lock file");
    let error = store
        .record(acceptance(10, b"new catalog"))
        .expect_err("a symlinked lock file is refused");
    assert!(matches!(error, StateError::Io(_)), "{error:?}");
    assert!(
        !state_path.exists(),
        "no state may be written via a symlinked lock"
    );
}

#[test]
fn an_older_generation_is_rejected_and_never_lowers_the_record() {
    let root = TempRoot::new("state-stale");
    let store = CatalogStateStore::new(root.join("state.json"));
    let current = acceptance(5, b"generation five catalog");
    store.record(current).expect("record generation 5");
    let before = read_state_file(store.path());

    let error = store
        .record(acceptance(4, b"generation four catalog"))
        .expect_err("an older generation must be rejected");
    assert!(
        matches!(
            error,
            StateError::Stale {
                current: 5,
                attempted: 4
            }
        ),
        "{error:?}"
    );
    assert_eq!(
        read_state_file(store.path()),
        before,
        "a rejected stale record must not touch the durable state"
    );
    assert_eq!(
        store.load().expect("load").expect("state").generation(),
        5,
        "state survives an app rollback that presents an older catalog"
    );
}

#[test]
fn the_same_generation_with_a_different_manifest_identity_is_a_conflict() {
    let root = TempRoot::new("state-conflict");
    let store = CatalogStateStore::new(root.join("state.json"));
    let first = acceptance(5, b"first catalog bytes");
    store.record(first).expect("record generation 5");
    let before = read_state_file(store.path());

    let error = store
        .record(acceptance(5, b"different catalog bytes"))
        .expect_err("same generation with different bytes must conflict");
    assert!(
        matches!(error, StateError::Conflict { generation: 5 }),
        "{error:?}"
    );
    assert_eq!(read_state_file(store.path()), before);
}

#[test]
fn a_corrupt_state_file_fails_closed_and_is_never_treated_as_first_run() {
    let cases: [(&str, Vec<u8>); 7] = [
        ("invalid json", b"not json".to_vec()),
        (
            "wrong schema",
            br#"{"schema":"alloto-desktop-update-state/v2","generation":1,"payload_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#.to_vec(),
        ),
        (
            "generation zero",
            br#"{"schema":"alloto-desktop-update-state/v1","generation":0,"payload_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#.to_vec(),
        ),
        (
            "uppercase digest",
            br#"{"schema":"alloto-desktop-update-state/v1","generation":1,"payload_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#.to_vec(),
        ),
        (
            "unknown field",
            br#"{"schema":"alloto-desktop-update-state/v1","generation":1,"payload_sha256":"0000000000000000000000000000000000000000000000000000000000000000","extra":true}"#.to_vec(),
        ),
        (
            "trailing garbage",
            br#"{"schema":"alloto-desktop-update-state/v1","generation":1,"payload_sha256":"0000000000000000000000000000000000000000000000000000000000000000"} trailing"#.to_vec(),
        ),
        ("oversized", vec![b' '; MAX_STATE_BYTES + 1]),
    ];

    for (label, bytes) in cases {
        let root = TempRoot::new("state-corrupt");
        let path = root.join("state.json");
        fs::write(&path, &bytes).expect("write corrupt fixture");
        let store = CatalogStateStore::new(&path);

        let error = store.load().expect_err(label);
        assert!(
            matches!(error, StateError::Corrupt { .. }),
            "{label}: corrupt state must fail closed, got {error:?}"
        );

        let error = store
            .record(acceptance(9, b"new catalog"))
            .expect_err(label);
        assert!(
            matches!(error, StateError::Corrupt { .. }),
            "{label}: recording over a corrupt state must fail closed, got {error:?}"
        );
        assert_eq!(
            fs::read(&path).expect("state file still present"),
            bytes,
            "{label}: corrupt state must be preserved, not overwritten"
        );
    }
}

#[test]
fn generation_zero_is_never_recorded() {
    let root = TempRoot::new("state-zero");
    let store = CatalogStateStore::new(root.join("state.json"));

    let error = store
        .record(acceptance(0, b"generation zero"))
        .expect_err("generation zero is invalid");
    assert!(matches!(error, StateError::InvalidGeneration), "{error:?}");
    assert!(!store.path().exists(), "nothing may be written");
    assert_eq!(store.load().expect("load"), None);
}

#[test]
fn a_write_failure_keeps_the_previous_record_intact() {
    let root = TempRoot::new("state-write-failure");
    let store = CatalogStateStore::new(root.join("missing-directory/state.json"));

    let error = store
        .record(acceptance(2, b"cannot be written"))
        .expect_err("a missing parent directory must fail");
    assert!(matches!(error, StateError::Io(_)), "{error:?}");
    assert!(!root.join("missing-directory").exists());

    // A healthy store beside it is unaffected.
    let healthy = CatalogStateStore::new(root.join("state.json"));
    healthy
        .record(acceptance(1, b"healthy record"))
        .expect("healthy store still works");
    assert_eq!(
        healthy.load().expect("load").expect("state").generation(),
        1
    );
}

#[cfg(unix)]
#[test]
fn an_unwritable_directory_fails_closed_and_preserves_the_record() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = TempRoot::new("state-readonly");
    let path = root.join("state.json");
    let store = CatalogStateStore::new(&path);
    store
        .record(acceptance(1, b"original record"))
        .expect("initial record");
    let before = read_state_file(&path);

    let directory = root.path();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o500))
        .expect("make the directory read-only");
    let mode = fs::metadata(directory)
        .expect("directory metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o500, "fixture is really read-only");

    // A root-like environment would ignore the mode; skip rather than assert a
    // permission failure that cannot happen there.
    let probe = directory.join(".write-probe");
    let writable = fs::write(&probe, b"probe").is_ok();
    let outcome = store.record(acceptance(2, b"should not be written"));
    let _ = fs::remove_file(&probe);
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        .expect("restore the directory mode");

    if writable {
        eprintln!("skipping the read-only assertion: this user can write anyway");
        return;
    }
    let error = outcome.expect_err("a read-only directory must fail the write");
    assert!(matches!(error, StateError::Io(_)), "{error:?}");
    assert_eq!(
        read_state_file(&path),
        before,
        "the failed write must leave the previous record byte-for-byte intact"
    );
}

#[test]
fn concurrent_writers_are_serialized_and_never_regress_the_generation() {
    const WRITERS: u64 = 4;
    const PER_WRITER: u64 = 6;

    let root = TempRoot::new("state-concurrent");
    let path = root.join("state.json");
    let barrier = Arc::new(Barrier::new(WRITERS as usize));
    let mut handles = Vec::new();

    for writer in 0..WRITERS {
        let path = path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let store = CatalogStateStore::new(path);
            barrier.wait();
            let mut accepted = Vec::new();
            let mut rejected = Vec::new();
            for step in 1..=PER_WRITER {
                let generation = writer * PER_WRITER + step;
                let digest = Sha256Digest::of(format!("writer {writer} step {step}").as_bytes());
                match store.record(LastAcceptedCatalog::new(generation, digest)) {
                    Ok(state) => accepted.push((generation, state)),
                    Err(error) => rejected.push((generation, error)),
                }
            }
            (accepted, rejected)
        }));
    }

    let mut highest_accepted = 0;
    let mut acceptances = 0;
    for handle in handles {
        let (accepted, rejected) = handle.join().expect("writer thread did not panic");
        for (generation, state) in accepted {
            assert!(matches!(state, RecordedState::Recorded));
            highest_accepted = highest_accepted.max(generation);
            acceptances += 1;
        }
        for (generation, error) in rejected {
            assert!(
                matches!(
                    error,
                    StateError::Stale { .. } | StateError::Conflict { .. } | StateError::Locked
                ),
                "generation {generation} failed with an unexpected error: {error:?}"
            );
        }
    }

    assert!(acceptances > 0, "at least one writer must succeed");
    let final_state = CatalogStateStore::new(&path)
        .load()
        .expect("final load")
        .expect("final state");
    assert_eq!(
        final_state.generation(),
        WRITERS * PER_WRITER,
        "the highest attempted generation must win"
    );
    assert!(
        final_state.generation() >= highest_accepted,
        "the durable generation can never go backwards"
    );
}

#[test]
fn a_held_state_lock_blocks_then_releases_another_writer() {
    let root = TempRoot::new("state-lock");
    let store = CatalogStateStore::new(root.join("state.json"));
    let lock_path = store.lock_path();

    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .expect("open the state lock file");
    lock.try_lock().expect("this test holds the state lock");

    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let worker_path = store.path().to_path_buf();
    let worker = thread::spawn(move || {
        let store = CatalogStateStore::new(worker_path);
        started_tx.send(()).expect("report start");
        let outcome = store.record(acceptance(1, b"blocked writer"));
        done_tx.send(outcome).expect("report completion");
    });

    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker thread started");
    assert!(
        done_rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "a writer must wait while another holder owns the state lock"
    );

    lock.unlock().expect("release the test lock");
    let outcome = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("blocked writer completes after the lock is released");
    outcome.expect("the released writer records successfully");
    worker.join().expect("writer thread did not panic");

    assert_eq!(store.load().expect("load").expect("state").generation(), 1);
}
