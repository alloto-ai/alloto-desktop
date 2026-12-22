//! The file store must be explicitly unavailable outside macOS and Windows.
//!
//! The two supported platforms have durable stores with their own platform
//! checks. Every other target must refuse every operation instead of exposing
//! a write path that only looks atomic. This test runs only where that
//! contract applies.

#![cfg(not(any(target_os = "macos", target_os = "windows")))]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alloto_desktop::ui::copy::LanguageSetting;
use alloto_desktop::ui::preferences::{
    FilePreferences, PreferenceApi, PreferenceChanges, PreferenceError, SettingsChanges,
    SettingsPreferences, StoreError,
};

fn temporary_path() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    std::env::temp_dir()
        .join(format!(
            "alloto-preferences-unsupported-{}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
        .join("data")
        .join("preferences.conf")
}

#[test]
fn the_file_store_refuses_to_touch_anything() {
    let path = temporary_path();
    let directory = path.parent().expect("parent").to_owned();
    let store = FilePreferences::new(&path);

    assert_eq!(
        store.load_record().expect_err("reading is unsupported too"),
        StoreError::UnsupportedPlatform
    );

    let change = PreferenceChanges {
        sync_new_models: Some(true),
        ..PreferenceChanges::default()
    };
    assert_eq!(
        store.update(change).expect_err("updating is unsupported"),
        StoreError::UnsupportedPlatform
    );
    assert_eq!(
        store
            .load()
            .expect_err("the preference API reports unavailability"),
        PreferenceError::Unavailable
    );
    assert_eq!(
        store
            .load_full()
            .expect_err("the full preference API is unavailable too"),
        PreferenceError::Unavailable
    );
    assert_eq!(
        store
            .save(SettingsPreferences {
                sync_new_models: true,
                auto_update: true,
            })
            .expect_err("saving is unsupported"),
        PreferenceError::Unavailable
    );
    assert_eq!(
        store
            .save_changes(
                SettingsChanges {
                    sync_new_models: Some(true),
                    auto_update: None,
                },
                None,
            )
            .expect_err("field-level saving is unsupported"),
        PreferenceError::Unavailable
    );
    assert_eq!(
        store
            .save_language(LanguageSetting::Chinese, None)
            .expect_err("saving the language is unsupported"),
        PreferenceError::Unavailable
    );
    assert_eq!(
        store
            .save_remember_key(true)
            .expect_err("saving the remember choice is unsupported"),
        PreferenceError::Unavailable
    );

    assert!(!path.exists(), "no record may be created");
    assert!(
        !directory.exists(),
        "no data directory may be created on an unsupported platform"
    );
    let _ = fs::remove_dir_all(directory);
}
