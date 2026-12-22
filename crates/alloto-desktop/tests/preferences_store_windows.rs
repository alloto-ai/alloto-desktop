//! Windows contract tests for the durable preferences file.
//!
//! Every test uses an injected path under the process temporary directory. No
//! test reads or writes the current user's real LocalAppData profile, calls a
//! credential API, or creates a persistent user directory. The native path
//! lookup is checked by composition only; it is never created.

#![cfg(target_os = "windows")]
// The record is intentionally assembled field by field to show exactly which
// approved preference each case exercises.
#![allow(clippy::field_reassign_with_default)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alloto_desktop::ui::contract::Scope;
use alloto_desktop::ui::copy::LanguageSetting;
use alloto_desktop::ui::preferences::{
    FORMAT_VERSION, FilePreferences, PreferenceApi, PreferenceChanges, SelectedModelChange,
    SettingsChanges, SettingsPreferences, StoreError, StoredPreferences,
    platform_path::{current_account_local_app_data, current_account_preferences_path},
    platform_preferences,
};

/// A synthetic temporary tree that is removed even when an assertion fails.
struct TempTree {
    root: PathBuf,
}

impl TempTree {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let root = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp path")
            .join(format!(
                "alloto-preferences-store-windows-{}-{nanos}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&root).expect("create temporary tree");
        Self { root }
    }

    fn file(&self) -> PathBuf {
        self.root.join("data").join("preferences.conf")
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn sample_record() -> StoredPreferences {
    let mut record = StoredPreferences::default();
    record.language = LanguageSetting::Chinese;
    record.sync_new_models = false;
    record.auto_update = false;
    record.remember_key = true;
    record.selected_model = Some("claude-sonnet-4.5".to_owned());
    record.scope = Scope::wsl("Ubuntu-24.04");
    record
}

fn all_fields(record: &StoredPreferences) -> PreferenceChanges {
    PreferenceChanges {
        language: Some(record.language),
        sync_new_models: Some(record.sync_new_models),
        auto_update: Some(record.auto_update),
        remember_key: Some(record.remember_key),
        seed_remember_key: None,
        selected_model: match &record.selected_model {
            Some(model) => SelectedModelChange::Select(model.clone()),
            None => SelectedModelChange::Clear,
        },
        scope: Some(record.scope.clone()),
    }
}

#[test]
fn missing_file_reads_defaults_without_creating_anything() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    assert_eq!(
        store.load_record().expect("missing file is first launch"),
        StoredPreferences::default()
    );
    assert!(!path.exists(), "a read must not create the record");
    assert!(
        !path.parent().expect("parent").exists(),
        "a read must not create the data directory"
    );
}

#[test]
fn save_then_load_roundtrips_every_approved_field() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    let record = sample_record();
    store
        .update(all_fields(&record))
        .expect("write record from field changes");

    assert_eq!(store.load_record().expect("load record"), record);
    assert_eq!(
        store.load().expect("load switch subset"),
        SettingsPreferences {
            sync_new_models: false,
            auto_update: false,
        }
    );
    assert_eq!(
        store.load_full().expect("load full subset").remember_key,
        Some(true)
    );
    assert_eq!(
        fs::read_to_string(&path).expect("read record"),
        format!(
            "version = {FORMAT_VERSION}\nlanguage = chinese\nsync_new_models = false\nauto_update = false\nremember_key = true\nselected_model = claude-sonnet-4.5\ntarget_scope = wsl:Ubuntu-24.04\n"
        )
    );
}

#[test]
fn field_level_update_preserves_the_other_field_and_unknown_lines() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(
        &path,
        "version = 1\nsync_new_models = true\nauto_update = false\nkeep_me = true\n",
    )
    .expect("seed record");

    FilePreferences::new(&path)
        .update(PreferenceChanges {
            auto_update: Some(true),
            ..PreferenceChanges::default()
        })
        .expect("update one field");

    let record = FilePreferences::new(&path).load_record().expect("load");
    assert!(record.sync_new_models, "the untouched switch stays set");
    assert!(record.auto_update);
    assert_eq!(record.unknown_fields(), ["keep_me = true"]);
}

#[test]
fn save_changes_seeds_only_a_genuinely_absent_remember_choice() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    let seeded = store
        .save_changes(
            SettingsChanges {
                sync_new_models: Some(true),
                auto_update: None,
            },
            Some(true),
        )
        .expect("first change seeds the remember default");
    assert!(seeded);
    assert!(store.load_record().expect("load").has_remember_key());

    let explicit = store
        .save_changes(
            SettingsChanges {
                sync_new_models: None,
                auto_update: Some(true),
            },
            Some(false),
        )
        .expect("later change keeps the explicit value");
    assert!(explicit, "the explicit true wins over a stale false seed");
}

#[test]
fn a_successful_replacement_leaves_no_temporary_file() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    store
        .update(PreferenceChanges {
            auto_update: Some(true),
            ..PreferenceChanges::default()
        })
        .expect("first write");
    store
        .update(PreferenceChanges {
            auto_update: Some(false),
            ..PreferenceChanges::default()
        })
        .expect("replace");

    let leftovers: Vec<String> = fs::read_dir(path.parent().expect("parent"))
        .expect("read parent")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "temporary files must be removed");
    assert!(!store.load_record().expect("load").auto_update);
}

#[test]
fn a_directory_at_the_record_path_is_unreadable_and_is_not_replaced() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(&path).expect("create directory at record path");

    assert_eq!(
        FilePreferences::new(&path)
            .load_record()
            .expect_err("a directory is not a record"),
        StoreError::Unreadable
    );
    assert_eq!(
        FilePreferences::new(&path).update(PreferenceChanges::default()),
        Err(StoreError::Unreadable)
    );
    assert!(path.is_dir(), "the store must not replace the directory");
}

#[test]
fn a_non_directory_parent_is_refused_before_writing() {
    let tree = TempTree::new();
    let path = tree.file();
    let parent = path.parent().expect("parent").to_owned();
    fs::write(&parent, "not a directory").expect("create file at parent path");

    assert_eq!(
        FilePreferences::new(&path).update(PreferenceChanges::default()),
        Err(StoreError::WriteFailed)
    );
    assert_eq!(
        fs::read_to_string(&parent).expect("read parent file"),
        "not a directory"
    );
    assert!(!path.exists());
}

#[test]
fn ordinary_windows_provider_binds_the_local_app_data_record() {
    let local_app_data = current_account_local_app_data().expect("Windows resolves LocalAppData");
    let path = current_account_preferences_path().expect("Windows resolves LocalAppData");
    assert!(path.is_absolute());
    assert_eq!(path.file_name(), Some(std::ffi::OsStr::new("preferences")));
    assert_eq!(
        path.parent().and_then(Path::file_name),
        Some(std::ffi::OsStr::new("desktop"))
    );
    assert_eq!(
        path.parent()
            .and_then(Path::parent)
            .and_then(Path::file_name),
        Some(std::ffi::OsStr::new("AllotoData"))
    );
    assert!(
        !path.starts_with(local_app_data.join("Alloto")),
        "the record must stay outside the default NSIS install root"
    );
    assert!(
        platform_preferences().is_some(),
        "the ordinary Windows launch must bind the durable provider"
    );
}
