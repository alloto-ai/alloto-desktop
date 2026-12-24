//! Dedicated tests for the durable preferences file.
//!
//! Every test uses an injected path under the process temporary directory. No
//! test reads `HOME`, calls `platform_preferences()`, touches a credential
//! store, or writes a real user directory. The store is macOS-only; the unsupported-platform contract
//! has its own test file.

#![cfg(target_os = "macos")]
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
    FORMAT_VERSION, FilePreferences, MAX_FILE_BYTES, PreferenceApi, PreferenceChanges,
    PreferenceError, SelectedModelChange, SettingsChanges, SettingsPreferences, StoreError,
    StoredPreferences, platform_preferences,
};

use std::os::unix::fs::{MetadataExt, PermissionsExt};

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

/// A full snapshot expressed as field-level changes. Tests use this only to
/// seed a record; production callers must submit just the fields they changed.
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

    let mut changes = PreferenceChanges::default();
    changes.auto_update = Some(false);
    store.update(changes).expect("save switches");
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
    assert!(
        record.auto_update,
        "updates are automatic unless turned off"
    );
    assert!(!record.remember_key, "missing choice defaults to off");
    assert_eq!(record.language, LanguageSetting::System);
    assert_eq!(record.selected_model, None);
    assert_eq!(record.scope, Scope::Native);
    assert!(record.unknown_fields().is_empty());
}

#[test]
fn unknown_boolean_flags_survive_a_settings_save_verbatim() {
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
future_feature   =   false
another_tool = true
";
    fs::write(&path, original).expect("write record with extras");

    let store = FilePreferences::new(&path);
    let record = store.load_record().expect("load record");
    assert_eq!(record.language, LanguageSetting::Chinese);
    assert_eq!(record.scope, Scope::wsl("Ubuntu-24.04"));
    assert_eq!(
        record.unknown_fields(),
        ["future_feature   =   false", "another_tool = true"]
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
        ["future_feature   =   false", "another_tool = true"]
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
fn save_changes_updates_only_the_submitted_switch() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(
        &path,
        "version = 1\nsync_new_models = false\nauto_update = true\n",
    )
    .expect("write record");

    FilePreferences::new(&path)
        .save_changes(
            SettingsChanges {
                sync_new_models: Some(true),
                auto_update: None,
            },
            None,
        )
        .expect("save one switch");

    let record = FilePreferences::new(&path)
        .load_record()
        .expect("reload record");
    assert!(record.sync_new_models);
    assert!(
        record.auto_update,
        "a switch the caller did not submit keeps its on-disk value"
    );
}

#[test]
fn only_submitted_fields_change() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(
        &path,
        "\
version = 1
language = chinese
sync_new_models = false
auto_update = false
remember_key = true
selected_model = claude-sonnet-4.5
target_scope = wsl:Ubuntu-24.04
future_feature = true
",
    )
    .expect("write record");

    let store = FilePreferences::new(&path);
    let before = store.load_record().expect("load before");

    let mut change = PreferenceChanges::default();
    change.language = Some(LanguageSetting::English);
    store.update(change).expect("change only the language");

    let after = store.load_record().expect("load after");
    assert_eq!(after.language, LanguageSetting::English);
    assert_eq!(after.sync_new_models, before.sync_new_models);
    assert_eq!(after.auto_update, before.auto_update);
    assert_eq!(after.remember_key, before.remember_key);
    assert_eq!(after.selected_model, before.selected_model);
    assert_eq!(after.scope, before.scope);
    assert_eq!(after.unknown_fields(), before.unknown_fields());
}

#[test]
fn special_characters_roundtrip_within_values() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);
    let mut record = StoredPreferences::default();
    record.selected_model = Some("model/with:chars = tab\tand\\slash".to_owned());
    record.scope = Scope::wsl("Ubuntu = 24.04 \\ test");

    store
        .update(all_fields(&record))
        .expect("save escaped record");
    assert_eq!(store.load_record().expect("load escaped record"), record);
}

#[test]
fn saving_the_same_record_is_idempotent() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);
    let record = sample_record();

    store.update(all_fields(&record)).expect("first save");
    let first = fs::read(&path).expect("read first");
    store.update(all_fields(&record)).expect("second save");
    let second = fs::read(&path).expect("read second");

    assert_eq!(first, second, "normalized saves must be byte-stable");
}

#[test]
fn a_no_op_update_is_byte_stable() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);
    store
        .update(all_fields(&sample_record()))
        .expect("seed record");
    let before = fs::read(&path).expect("read before no-op");

    store
        .update(PreferenceChanges::default())
        .expect("no-op update");

    assert_eq!(
        fs::read(&path).expect("read after no-op"),
        before,
        "an update that submits no fields must not rewrite the record"
    );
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
            .update(PreferenceChanges::default())
            .expect_err("a field update must not overwrite a future file"),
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
fn prohibited_secret_catalog_and_validation_fields_are_refused_without_echoing_values() {
    const CANARY: &str = "canary-do-not-echo-this-value";
    let tree = TempTree::new();
    let path = tree.file();
    let parent = path.parent().expect("parent").to_owned();
    fs::create_dir_all(&parent).expect("create parent");

    for key in [
        "api_key",
        "openai_api_key",
        "access_token",
        "model_catalog",
        "last_validated",
        "authorization_result",
    ] {
        let contents = format!("version = 1\n{key} = {CANARY}\n");
        fs::write(&path, &contents).expect("write prohibited field");
        let before = fs::read(&path).expect("read prohibited field");
        let store = FilePreferences::new(&path);

        let error = store
            .load_record()
            .expect_err("prohibited field is refused");
        assert_eq!(error, StoreError::ReservedField { line: 2 });
        let diagnostic = format!("{error:?}");
        assert!(
            !diagnostic.contains(CANARY),
            "the diagnostic must not echo the value: {diagnostic}"
        );

        assert_eq!(
            store
                .update(PreferenceChanges::default())
                .expect_err("a field update must not rewrite a prohibited field"),
            StoreError::ReservedField { line: 2 }
        );
        assert_eq!(
            store
                .save(SettingsPreferences::default())
                .expect_err("a switch save must not rewrite a prohibited field"),
            PreferenceError::WriteFailed
        );
        assert_eq!(
            fs::read(&path).expect("read after refusal"),
            before,
            "a prohibited field must be left byte-for-byte untouched"
        );
    }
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
        store.load_record().expect_err("parent is a file"),
        StoreError::Unreadable
    );
    assert_eq!(
        store
            .update(PreferenceChanges::default())
            .expect_err("parent is a file"),
        StoreError::WriteFailed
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

#[test]
fn opaque_extensions_are_not_copied_into_a_replacement() {
    let tree = TempTree::new();
    let path = tree.file();
    let parent = path.parent().unwrap();
    fs::create_dir(parent).unwrap();
    for line in [
        "# sk-synthetic-canary",
        "legacy_hint = sk-synthetic-canary",
        "legacy_hint = synthetic-canary-without-prefix",
        "legacy_hint = a = b",
        "sk-synthetic-canary = true",
    ] {
        let original = format!("version = 1\n{line}\n");
        fs::write(&path, &original).unwrap();
        let inode = fs::metadata(&path).unwrap().ino();
        let store = FilePreferences::new(&path);
        assert_eq!(
            store.load_record(),
            Err(StoreError::OpaqueField { line: 2 })
        );
        assert_eq!(
            store.update(PreferenceChanges::default()),
            Err(StoreError::OpaqueField { line: 2 })
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert!(fs::read_dir(parent).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-")
        }));
    }
}

#[test]
fn group_or_other_writable_directories_are_refused_before_creating_a_lock() {
    let tree = TempTree::new();
    let path = tree.file();
    let directory = path.parent().unwrap();
    fs::create_dir(directory).unwrap();
    for (untrusted, permissions) in [(directory, 0o775), (tree.root.as_path(), 0o777)] {
        fs::set_permissions(untrusted, fs::Permissions::from_mode(permissions)).unwrap();
        assert_eq!(mode(untrusted), permissions);
        let result = FilePreferences::new(&path).update(PreferenceChanges::default());
        fs::set_permissions(untrusted, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        assert_eq!(fs::read_dir(directory).unwrap().count(), 0);
    }
}

#[test]
fn inheritable_acl_grants_are_refused_even_on_a_0700_directory() {
    let tree = TempTree::new();
    let path = tree.file();
    let directory = path.parent().unwrap();
    fs::create_dir(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit,only_inherit"])
            .arg(directory)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(mode(directory), 0o700);
    let probe = directory.join("empty-inheritance-probe");
    fs::File::create(&probe)
        .unwrap()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    let listing = std::process::Command::new("/bin/ls")
        .arg("-le")
        .arg(&probe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8(listing.stdout)
            .unwrap()
            .contains("inherited allow read")
    );
    fs::remove_file(probe).unwrap();

    assert!(
        FilePreferences::new(&path)
            .update(PreferenceChanges::default())
            .is_err()
    );
    assert_eq!(fs::read_dir(directory).unwrap().count(), 0);
}

#[test]
fn deny_only_ancestor_acl_like_the_default_macos_home_is_allowed() {
    let tree = TempTree::new();
    let path = tree.file();
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone deny delete"])
            .arg(&tree.root)
            .status()
            .unwrap()
            .success()
    );
    let acl = std::process::Command::new("/bin/ls")
        .arg("-led")
        .arg(&tree.root)
        .output()
        .unwrap();
    assert!(
        String::from_utf8(acl.stdout)
            .unwrap()
            .contains("everyone deny delete")
    );
    let store = FilePreferences::new(&path);
    let result = store.update(PreferenceChanges::default());
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["-a", "everyone deny delete"])
            .arg(&tree.root)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(result, Ok(()));
    assert!(path.is_file());
}

#[test]
fn new_directory_is_private_and_the_record_is_owner_only() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    store
        .update(PreferenceChanges::default())
        .expect("save record");

    let directory = path.parent().expect("parent");
    assert_eq!(mode(directory), 0o700);
    assert_eq!(mode(&path), 0o600);
    let lock = directory.join(".preferences.conf.lock");
    assert_eq!(mode(&lock), 0o600, "the lock file is owner-only");

    let mut entries: Vec<_> = fs::read_dir(directory)
        .expect("read data directory")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    entries.sort();
    let expected = vec![
        std::ffi::OsString::from(".preferences.conf.lock"),
        path.file_name().expect("file name").to_os_string(),
    ];
    assert_eq!(
        entries, expected,
        "the record and retained lock file are the only entries; no temporary file is left behind"
    );
}

#[test]
fn a_missing_nested_parent_is_created_private() {
    let tree = TempTree::new();
    let path = tree
        .root
        .join("first")
        .join("second")
        .join("preferences.conf");
    let store = FilePreferences::new(&path);

    store
        .update(PreferenceChanges::default())
        .expect("create nested record");

    assert_eq!(mode(path.parent().expect("parent")), 0o700);
    assert_eq!(
        mode(
            path.parent()
                .expect("parent")
                .parent()
                .expect("grandparent")
        ),
        0o700
    );
    assert_eq!(
        store.load_record().expect("load nested record"),
        StoredPreferences::default()
    );
}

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
        .update(PreferenceChanges::default())
        .expect("replace record");

    assert_eq!(mode(&path), 0o600, "the replacement must be owner-only");
    assert_eq!(mode(&directory.join(".preferences.conf.lock")), 0o600);
    // An existing parent is not silently chmodded: only the record is ours to
    // tighten when the caller chose the directory.
    assert_eq!(mode(directory), 0o755);
}

#[test]
fn a_read_only_directory_fails_before_replacing_the_record() {
    let tree = TempTree::new();
    let path = tree.file();
    let directory = path.parent().expect("parent");
    fs::create_dir_all(directory).expect("create existing directory");
    fs::write(&path, "version = 1\nauto_update = false\n").expect("write valid record");
    let before = fs::read(&path).expect("read before");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o500))
        .expect("make directory read-only");

    let result = FilePreferences::new(&path).update(PreferenceChanges::default());

    // Restore write permission before assertions so the temporary tree can be
    // removed even when a check below fails.
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).expect("restore directory");

    assert_eq!(
        result.expect_err("read-only directory"),
        StoreError::WriteFailed
    );
    assert_eq!(
        fs::read(&path).expect("read after"),
        before,
        "a pre-rename failure leaves the record untouched"
    );
}

#[test]
fn serialized_bytes_over_the_read_bound_are_rejected_before_replacing() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    let mut change = PreferenceChanges::default();
    change.selected_model = SelectedModelChange::Select("m".repeat(MAX_FILE_BYTES));
    assert_eq!(
        store
            .update(change)
            .expect_err("a record larger than the read bound cannot be written"),
        StoreError::RecordTooLarge
    );
    assert!(!path.exists());
}

#[test]
fn non_round_trip_values_are_rejected_before_replacing() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(&path, "version = 1\nsync_new_models = true\n").expect("write valid record");
    let before = fs::read(&path).expect("read before");
    let store = FilePreferences::new(&path);

    let mut change = PreferenceChanges::default();
    change.scope = Some(Scope::wsl("Ubuntu "));
    assert_eq!(
        store
            .update(change)
            .expect_err("trailing whitespace in the scope would be trimmed on read"),
        StoreError::NotRoundTrip
    );

    let mut change = PreferenceChanges::default();
    change.selected_model = SelectedModelChange::Select("claude ".to_owned());
    assert_eq!(
        store
            .update(change)
            .expect_err("trailing whitespace in the model ID would be trimmed on read"),
        StoreError::NotRoundTrip
    );

    assert_eq!(
        fs::read(&path).expect("read after"),
        before,
        "a rejected update leaves the record untouched"
    );
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn empty_model_and_distro_are_rejected_before_any_write() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    let mut empty_model = PreferenceChanges::default();
    empty_model.selected_model = SelectedModelChange::Select(String::new());
    assert_eq!(
        store.update(empty_model).expect_err("empty model"),
        StoreError::WriteFailed
    );
    assert!(!path.exists());
    assert!(
        !path.parent().expect("parent").exists(),
        "invalid submitted values are rejected before creating the data directory"
    );

    let mut empty_distro = PreferenceChanges::default();
    empty_distro.scope = Some(Scope::wsl(""));
    assert_eq!(
        store.update(empty_distro).expect_err("empty distro"),
        StoreError::WriteFailed
    );
    assert!(!path.exists());
    assert!(!path.parent().expect("parent").exists());
}

#[test]
fn the_record_never_mentions_key_material_or_catalog_payloads() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);
    store
        .update(all_fields(&sample_record()))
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

#[test]
fn the_full_snapshot_reports_an_absent_record_without_writing_one() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    let loaded = store.load_full().expect("missing file is a first launch");
    assert_eq!(loaded.settings, SettingsPreferences::default());
    assert!(
        loaded.settings.auto_update,
        "a new installation updates itself"
    );
    assert_eq!(loaded.language, LanguageSetting::System);
    assert_eq!(
        loaded.remember_key, None,
        "an absent record is not an explicit false"
    );
    assert!(!path.exists(), "loading the full snapshot must not write");
}

#[test]
fn the_full_snapshot_roundtrips_language_and_the_remember_choice() {
    let tree = TempTree::new();
    let path = tree.file();
    let store = FilePreferences::new(&path);

    let mut changes = PreferenceChanges::default();
    changes.language = Some(LanguageSetting::Chinese);
    changes.remember_key = Some(false);
    store
        .update(changes)
        .expect("write language and remember choice");

    let loaded = store.load_full().expect("load full snapshot");
    assert_eq!(loaded.language, LanguageSetting::Chinese);
    assert_eq!(loaded.remember_key, Some(false));
    assert_eq!(loaded.settings, SettingsPreferences::default());
}

#[test]
fn a_genuinely_absent_remember_field_is_not_an_explicit_false() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(&path, "version = 1\nlanguage = english\n").expect("write older record");

    let store = FilePreferences::new(&path);
    let loaded = store.load_full().expect("load older record");
    assert_eq!(
        loaded.remember_key, None,
        "a missing line is absent, not an explicit false"
    );

    let record = store.load_record().expect("load full record");
    assert!(!record.remember_key);
    assert!(
        !record.has_remember_key(),
        "the record knows the remember line was genuinely absent"
    );
}

#[test]
fn first_change_seeds_a_genuinely_absent_remember_field() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(&path, "version = 1\nlanguage = system\n").expect("write older record");

    let store = FilePreferences::new(&path);
    store
        .update(PreferenceChanges {
            language: Some(LanguageSetting::English),
            seed_remember_key: Some(true),
            ..PreferenceChanges::default()
        })
        .expect("seed the effective default with the first change");

    let loaded = store.load_full().expect("reload seeded record");
    assert_eq!(loaded.language, LanguageSetting::English);
    assert_eq!(
        loaded.remember_key,
        Some(true),
        "the first change records the effective default"
    );
}

#[test]
fn a_stale_first_launch_seed_never_overwrites_an_explicit_false() {
    let tree = TempTree::new();
    let path = tree.file();
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(
        &path,
        "version = 1\nlanguage = system\nremember_key = false\n",
    )
    .expect("another window already stored an explicit off");

    // This writer still believes the first-launch default (on) and supplies a
    // seed with its language change. The store must keep the explicit false.
    let store = FilePreferences::new(&path);
    let remember_key = store
        .save_language(LanguageSetting::Chinese, Some(true))
        .expect("save the language with a stale seed");
    assert!(
        !remember_key,
        "the save returns the explicit off to this window"
    );
    let remember_key = store
        .save_changes(
            SettingsChanges {
                auto_update: Some(true),
                ..SettingsChanges::default()
            },
            Some(true),
        )
        .expect("save a switch with a stale seed");
    assert!(
        !remember_key,
        "the switch save also returns the explicit off"
    );

    let loaded = store.load_full().expect("reload merged record");
    assert_eq!(loaded.language, LanguageSetting::Chinese);
    assert!(loaded.settings.auto_update);
    assert_eq!(
        loaded.remember_key,
        Some(false),
        "an explicit off from another window must win over the stale default"
    );
}

#[test]
fn the_macos_platform_binding_is_present() {
    // Constructing the provider resolves the account path but does not read or
    // create the record; the dedicated platform-path test checks the exact
    // components without touching this account. Windows has its own binding
    // test in preferences_store_windows.rs.
    assert!(platform_preferences().is_some());
}
