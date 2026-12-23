//! The private catalog record on Windows.

#![cfg(windows)]

mod support;

use alloto_updater::{
    CatalogStateStore, LastAcceptedCatalog, RecordedState, Sha256Digest, StateError,
};
use support::TempRoot;

#[test]
fn the_private_record_is_created_kept_and_never_lowered() {
    let root = TempRoot::new("windows-state");
    let folder = root.join("AllotoData").join("updater");
    let store = CatalogStateStore::new_private(folder.join("catalog-state.json"));
    assert!(
        store.load().is_err(),
        "nothing is created before it is asked for"
    );
    store.prepare_private_root().unwrap();
    store.prepare_private_root().unwrap();
    assert_eq!(store.load().unwrap(), None);

    let catalog = |generation, bytes| LastAcceptedCatalog::new(generation, Sha256Digest::of(bytes));
    let accept = |catalog| store.record(catalog);
    assert_eq!(accept(catalog(2, b"two")).unwrap(), RecordedState::Recorded);
    assert_eq!(
        accept(catalog(2, b"two")).unwrap(),
        RecordedState::AlreadyAccepted
    );
    assert_eq!(
        accept(catalog(3, b"three")).unwrap(),
        RecordedState::Recorded
    );
    assert!(matches!(
        accept(catalog(2, b"two")),
        Err(StateError::Stale { .. })
    ));
    assert!(matches!(
        accept(catalog(3, b"other")),
        Err(StateError::Conflict { .. })
    ));
    assert_eq!(store.load().unwrap().unwrap().generation(), 3);
    let mut names: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, [".catalog-state.json.lock", "catalog-state.json"]);
}
