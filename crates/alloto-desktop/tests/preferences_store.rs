//! Dedicated tests for the durable preferences file.
//!
//! Every test uses an injected path under the process temporary directory. No
//! test reads `HOME`, calls `platform_preferences()`, touches a credential
//! store, or writes a real user directory.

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
    FORMAT_VERSION, FilePreferences, MAX_FILE_BYTES, PreferenceApi, PreferenceError,
    SettingsPreferences, StoreError, StoredPreferences,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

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
        let root = std::env::temp_dir().join(format!(
            "alloto-preferences-store-{}-{nanos}-{}",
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
    store.save_record(&record).expect("save record");

    assert_eq!(store.load_record().expect("load record"), record);
    // The UI-facing subset is exactly the two switches.
    assert_eq!(
        store.load().expect("load settings"),
        SettingsPreferences {
            sync_new_models: false,
            auto_update: false,
        }
    );
}

#[test]
fn disabled_switches_are_written_explicitly_and_survive_a_restart() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    store
        .save_record(&StoredPreferences::default())
        .expect("save defaults");
    let contents = fs::read_to_string(&path).expect("read raw record");
    assert!(
        contents.contains("sync_new_models = false\n"),
        "a disabled switch must be present, not omitted: {contents:?}"
    );
    assert!(
        contents.contains("auto_update = false\n"),
        "a disabled switch must be present, not omitted: {contents:?}"
    );
    assert!(contents.contains("remember_key = false\n"));

    let restarted = FilePreferences::new(&path);
    let reloaded = restarted.load_record().expect("reload after restart");
    assert!(!reloaded.sync_new_models);
    assert!(!reloaded.auto_update);
    assert!(!reloaded.remember_key);
}

#[test]
fn partial_older_record_defaults_every_missing_field() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(&path, "version = 1\nsync_new_models = true\n").expect("write old record");

    let record = FilePreferences::new(&path)
        .load_record()
        .expect("older record still loads");

    assert!(record.sync_new_models);
    assert!(!record.auto_update, "missing switch defaults to off");
    assert!(!record.remember_key, "missing choice defaults to off");
    assert_eq!(record.language, LanguageSetting::System);
    assert_eq!(record.selected_model, None);
    assert_eq!(record.scope, Scope::Native);
    assert!(record.unknown_fields().is_empty());
}

#[test]
fn unknown_fields_and_comments_survive_a_settings_save() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    let original = "\
version = 1
language = chinese
sync_new_models = false
auto_update = false
remember_key = false
selected_model = claude-sonnet-4.5
target_scope = wsl:Ubuntu-24.04
future_feature = alpha
# a hand-written note
another_tool = a = b
";
    fs::write(&path, original).expect("write record with extras");

    let store = FilePreferences::new(&path);
    let record = store.load_record().expect("load record");
    assert_eq!(record.language, LanguageSetting::Chinese);
    assert_eq!(record.scope, Scope::wsl("Ubuntu-24.04"));
    assert_eq!(
        record.unknown_fields(),
        [
            "future_feature = alpha",
            "# a hand-written note",
            "another_tool = a = b",
        ]
    );

    // The current UI only writes the two switches; everything it did not see
    // must still be there afterwards.
    store
        .save(SettingsPreferences {
            sync_new_models: true,
            auto_update: false,
        })
        .expect("save switches");

    let reloaded = store.load_record().expect("reload after save");
    assert!(reloaded.sync_new_models);
    assert!(!reloaded.auto_update);
    assert_eq!(reloaded.language, LanguageSetting::Chinese);
    assert_eq!(
        reloaded.selected_model.as_deref(),
        Some("claude-sonnet-4.5")
    );
    assert_eq!(reloaded.scope, Scope::wsl("Ubuntu-24.04"));
    assert_eq!(
        reloaded.unknown_fields(),
        [
            "future_feature = alpha",
            "# a hand-written note",
            "another_tool = a = b",
        ]
    );

    let contents = fs::read_to_string(&path).expect("read raw record");
    for line in reloaded.unknown_fields() {
        assert!(
            contents.lines().any(|candidate| candidate == line),
            "unknown line {line:?} was dropped from {contents:?}"
        );
    }
}

#[test]
fn special_characters_roundtrip_within_values() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);
    let mut record = StoredPreferences::default();
    record.selected_model = Some("model/with:chars = tab\tand\\slash".to_owned());
    record.scope = Scope::wsl("Ubuntu = 24.04 \\ test");

    store.save_record(&record).expect("save escaped record");
    assert_eq!(store.load_record().expect("load escaped record"), record);
}

#[test]
fn saving_the_same_record_is_idempotent() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);
    let record = sample_record();

    store.save_record(&record).expect("first save");
    let first = fs::read(&path).expect("read first");
    store.save_record(&record).expect("second save");
    let second = fs::read(&path).expect("read second");

    assert_eq!(first, second, "normalized saves must be byte-stable");
}

#[test]
fn future_version_is_refused_and_the_original_is_retained() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    let future = "version = 999\nsync_new_models = true\nunknown_from_future = keep\n";
    fs::write(&path, future).expect("write future record");
    let before = fs::read(&path).expect("read before");

    let store = FilePreferences::new(&path);
    assert_eq!(
        store.load_record().expect_err("future version is refused"),
        StoreError::FutureVersion(999)
    );
    assert_eq!(
        store.load().expect_err("the API reports a read failure"),
        PreferenceError::ReadFailed
    );
    assert_eq!(
        store
            .save(SettingsPreferences {
                sync_new_models: false,
                auto_update: false,
            })
            .expect_err("a switch save must not overwrite a future file"),
        PreferenceError::WriteFailed
    );
    assert_eq!(
        store
            .save_record(&StoredPreferences::default())
            .expect_err("a record save must not overwrite a future file"),
        StoreError::FutureVersion(999)
    );

    assert_eq!(
        fs::read(&path).expect("read after"),
        before,
        "the future-version file must be byte-for-byte unchanged"
    );
}

#[test]
fn corrupt_record_is_refused_and_the_original_is_retained() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    let corrupt = "version = 1\nsync_new_models = maybe\n";
    fs::write(&path, corrupt).expect("write corrupt record");
    let before = fs::read(&path).expect("read before");

    let store = FilePreferences::new(&path);
    assert_eq!(
        store.load_record().expect_err("invalid boolean is refused"),
        StoreError::Invalid { line: 2 }
    );
    assert_eq!(
        store
            .save(SettingsPreferences {
                sync_new_models: true,
                auto_update: true,
            })
            .expect_err("a switch save must not reset a corrupt file"),
        PreferenceError::WriteFailed
    );
    assert_eq!(
        fs::read(&path).expect("read after"),
        before,
        "the corrupt file must be byte-for-byte unchanged"
    );
}

#[test]
fn structural_problems_are_reported() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    let store = FilePreferences::new(&path);

    fs::write(&path, "sync_new_models = true\n").expect("write missing version");
    assert_eq!(
        store.load_record().expect_err("missing version"),
        StoreError::MissingVersion
    );

    fs::write(&path, "version = 0\n").expect("write zero version");
    assert_eq!(
        store.load_record().expect_err("zero version"),
        StoreError::Invalid { line: 1 }
    );

    fs::write(&path, "version = 1\nnot a field\n").expect("write malformed line");
    assert_eq!(
        store.load_record().expect_err("line without equals"),
        StoreError::Invalid { line: 2 }
    );

    fs::write(&path, "version = 1\nversion = 1\n").expect("write duplicate version");
    assert_eq!(
        store.load_record().expect_err("duplicate version"),
        StoreError::Invalid { line: 2 }
    );

    fs::write(&path, "version = 1\ntarget_scope = wsl:\n").expect("write empty distro");
    assert_eq!(
        store.load_record().expect_err("empty WSL distro"),
        StoreError::Invalid { line: 2 }
    );

    fs::write(&path, "version = 1\nselected_model = bad\\escape\n").expect("write bad escape");
    assert_eq!(
        store.load_record().expect_err("unknown escape"),
        StoreError::Invalid { line: 2 }
    );

    fs::write(&path, [0xff, 0xfe]).expect("write non-utf8");
    assert_eq!(
        store.load_record().expect_err("non-utf8"),
        StoreError::Unreadable
    );

    fs::write(&path, vec![b'a'; MAX_FILE_BYTES + 1]).expect("write oversized record");
    assert_eq!(
        store.load_record().expect_err("oversized"),
        StoreError::TooLarge
    );
}

#[test]
fn impossible_destination_reports_failure_without_disturbing_the_original() {
    let tree = TempTree::new();
    let blocking_file = tree.root.join("not-a-directory");
    fs::write(&blocking_file, b"keep me").expect("write blocking file");
    let store = FilePreferences::new(blocking_file.join("preferences.conf"));

    // The destination cannot exist because its parent is a regular file. The
    // store reports a failure before any write and never touches that file.
    assert_eq!(
        store
            .save_record(&StoredPreferences::default())
            .expect_err("parent is a file"),
        StoreError::Unreadable
    );
    assert_eq!(
        store
            .save(SettingsPreferences {
                sync_new_models: true,
                auto_update: true,
            })
            .expect_err("the user-facing save also fails"),
        PreferenceError::WriteFailed
    );
    assert_eq!(
        fs::read(&blocking_file).expect("read blocking file"),
        b"keep me"
    );
}

#[cfg(unix)]
#[test]
fn new_directory_is_private_and_the_record_is_owner_only() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    store
        .save_record(&StoredPreferences::default())
        .expect("save record");

    let directory = path.parent().expect("parent");
    assert_eq!(mode(directory), 0o700);
    assert_eq!(mode(&path), 0o600);

    let entries: Vec<_> = fs::read_dir(directory)
        .expect("read data directory")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(
        entries,
        vec![path.file_name().expect("file name").to_os_string()],
        "no temporary file may be left behind"
    );
}

#[cfg(unix)]
#[test]
fn replacing_a_loose_file_tightens_its_permissions() {
    let tree = TempTree::new();
    let path = tree.file();
    let directory = path.parent().expect("parent");
    fs::create_dir_all(directory).expect("create existing directory");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).expect("loosen directory");
    fs::write(&path, "version = 1\n").expect("write valid record");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("loosen record");

    FilePreferences::new(&path)
        .save_record(&StoredPreferences::default())
        .expect("replace record");

    assert_eq!(mode(&path), 0o600, "the replacement must be owner-only");
    // An existing parent is not silently chmodded: only the record is ours to
    // tighten when the caller chose the directory.
    assert_eq!(mode(directory), 0o755);
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn empty_model_and_distro_are_rejected_before_any_write() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    let mut empty_model = StoredPreferences::default();
    empty_model.selected_model = Some(String::new());
    assert_eq!(
        store.save_record(&empty_model).expect_err("empty model"),
        StoreError::WriteFailed
    );
    assert!(!path.exists());

    let mut empty_distro = StoredPreferences::default();
    empty_distro.scope = Scope::wsl("");
    assert_eq!(
        store.save_record(&empty_distro).expect_err("empty distro"),
        StoreError::WriteFailed
    );
    assert!(!path.exists());
}

#[test]
fn the_record_never_mentions_key_material_or_catalog_payloads() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);
    store
        .save_record(&sample_record())
        .expect("save sample record");

    let contents = fs::read_to_string(&path).expect("read record");
    assert_eq!(
        contents.lines().next(),
        Some(format!("version = {FORMAT_VERSION}").as_str())
    );
    for forbidden in ["api_key", "api-key", "sk-", "authorization", "validated"] {
        assert!(
            !contents.to_ascii_lowercase().contains(forbidden),
            "the preferences record must not contain {forbidden:?}: {contents:?}"
        );
    }
}
