//! ZCode through the production transaction: configure, exact undo, selected
//! restore and every read-only conflict. These tests write only inside their
//! own fresh temporary home.

use super::*;
use crate::setup::execute::test_context;
use crate::setup::paths::{Platform, with_zcode_provider_path};
use crate::setup::store::ManagedFormat;
use crate::setup::types::{ApiKey, BackupRef, Catalog, Endpoint, IssueReason, Model, Target};

const KEY: &str = "SYNTHETIC-NOT-A-KEY";
const FIXTURE_REL: &str = ".zcode/v2/provider_config.json";

fn fixture(case: &str, part: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/zcode")
        .join(case)
        .join(part)
        .join(FIXTURE_REL);
    std::fs::read(path).unwrap()
}

fn write_private(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn mode_of(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0
    }
}

fn assert_private_mode(path: &Path, message: &str) {
    #[cfg(unix)]
    assert_eq!(mode_of(path), 0o600, "{message}");
    #[cfg(not(unix))]
    {
        let _ = (path, message);
    }
}

fn zcode_context(home: &Path, state: &Path) -> TargetContext {
    let base = test_context("zcode", home, state, Platform::current());
    with_zcode_provider_path(base).unwrap()
}

fn zcode_catalog(key: &ApiKey) -> Catalog {
    Catalog::new(
        ["deepseek-sample", "claude-sample", "gpt-sample"]
            .into_iter()
            .map(|id| Model {
                id: id.to_owned(),
                name: None,
            })
            .collect(),
        Endpoint::production(),
        key,
    )
}

fn lock_path(config: &Path) -> PathBuf {
    let mut name = config.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
        paths.sort();
        for path in paths {
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                out.push((format!("{relative}/"), Vec::new()));
                visit(root, &path, out);
            } else {
                out.push((relative, std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    visit(root, root, &mut out);
    out.sort();
    out
}

fn configure_fixture(case: &str) -> (tempfile::TempDir, TargetContext, PathBuf, Vec<u8>, Vec<u8>) {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let before = fixture(case, "before");
    let expected = fixture(case, "expected");
    let path = home.join(FIXTURE_REL);
    write_private(&path, &before);
    let context = zcode_context(&home, &state);
    (temp, context, path, before, expected)
}

#[test]
fn configure_and_undo_round_trip_exact_bytes_and_remove_the_lock() {
    let (_temp, context, path, before, expected) = configure_fixture("preseeded");
    let key = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&key, &zcode_catalog(&key), &context);
    assert_eq!(row.state, RowState::Configured, "{row:?}");
    assert!(row.error.is_none(), "{row:?}");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert_private_mode(&path, "configured file stays owner-only");
    let lock = lock_path(&path);
    assert!(
        !lock.exists(),
        "the native lock is released after configure"
    );
    let entries: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        entries,
        vec!["provider_config.json".to_owned()],
        "no stage or lock is left"
    );

    let store = Store::for_context(&context);
    let record = store.load_record(&context.key()).unwrap().unwrap();
    assert!(record.is_applied());
    assert_eq!(record.files.len(), 1);
    assert_eq!(record.files[0].managed_format, ManagedFormat::ZCode);
    assert!(record.files[0].private);
    store.validate_record(&context, &record).unwrap();
    let status = status_row(&context, &store);
    assert_eq!(status.state, RowState::Configured, "{status:?}");
    assert!(status.error.is_none(), "{status:?}");

    let undo = undo_record_inner(
        &record,
        &context,
        &store,
        UndoPolicy::AllowMerge,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .unwrap();
    assert_eq!(undo.state, RowState::NotConfigured, "{undo:?}");
    assert!(undo.undo_completed, "{undo:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before, "byte-exact undo");
    assert_private_mode(&path, "baseline mode returns exactly");
    assert!(!lock.exists());
    assert!(
        !store
            .pending_target_keys()
            .unwrap()
            .contains(&context.key())
    );
}

#[test]
fn reconfigure_replaces_the_owned_entry_and_undo_returns_the_original_baseline() {
    let (_temp, context, path, before, expected) = configure_fixture("preseeded");
    let first = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&first, &zcode_catalog(&first), &context);
    assert_eq!(row.state, RowState::Configured, "{row:?}");
    assert_eq!(std::fs::read(&path).unwrap(), expected);

    let second = ApiKey::parse("SYNTHETIC-SECOND-KEY").unwrap();
    let row = configure_one_at(&second, &zcode_catalog(&second), &context);
    assert_eq!(row.state, RowState::Configured, "{row:?}");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("SYNTHETIC-SECOND-KEY"), "{text}");
    assert!(!text.contains(KEY), "{text}");
    assert_eq!(text.matches("\"providerName\": \"Alloto\"").count(), 1);
    assert!(text.contains("\"modelId\": \"claude-sample\""));
    assert!(!lock_path(&path).exists());

    let store = Store::for_context(&context);
    let record = store.load_record(&context.key()).unwrap().unwrap();
    let undo = undo_record_inner(
        &record,
        &context,
        &store,
        UndoPolicy::AllowMerge,
        &adapters::antigravity::GatewayEnv::default(),
    )
    .unwrap();
    assert_eq!(undo.state, RowState::NotConfigured, "{undo:?}");
    assert!(undo.undo_completed, "{undo:?}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "undo restores the original baseline, not the first configured file"
    );
    assert!(!lock_path(&path).exists());
}

#[test]
fn selected_restore_is_byte_exact_and_leaves_no_lock() {
    let (_temp, context, path, before, expected) = configure_fixture("preseeded");
    let state = context.state_root.clone();
    let home = context.home.clone();
    let key = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&key, &zcode_catalog(&key), &context);
    assert_eq!(row.state, RowState::Configured, "{row:?}");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    let store = Store::for_context(&context);
    let record = store.load_record(&context.key()).unwrap().unwrap();
    let reference = BackupRef {
        mutation_id: record.mutation_id.clone(),
        target: Target::native("zcode").unwrap(),
    };
    let report = restore_selected_with(
        &[reference],
        |_target| Ok(zcode_context(&home, &state)),
        || {},
    );
    assert_eq!(report.results.len(), 1, "{report:?}");
    assert!(report.results[0].error.is_none(), "{report:?}");
    assert_eq!(report.results[0].state, RowState::NotConfigured);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!lock_path(&path).exists());
}

#[test]
fn missing_data_folder_blocks_configure_and_creates_nothing() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let context = zcode_context(&home, &state);
    let key = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&key, &zcode_catalog(&key), &context);
    assert_eq!(row.state, RowState::Error, "{row:?}");
    let issue = row.error.expect("issue");
    assert_eq!(issue.code, ErrorCode::Conflict);
    assert_eq!(issue.reason, Some(IssueReason::ZcodeDataDirectoryMissing));
    assert!(!home.exists(), "Alloto never creates ZCode's folder");
    assert!(
        !state.exists(),
        "a preflight conflict creates no state or lock"
    );
}

#[test]
fn unmanaged_existing_entry_conflicts_before_any_state_or_lock() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let before = fixture("unmanaged-alloto", "before");
    let path = home.join(FIXTURE_REL);
    write_private(&path, &before);
    let context = zcode_context(&home, &state);
    let key = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&key, &zcode_catalog(&key), &context);
    assert_eq!(row.state, RowState::Error, "{row:?}");
    let issue = row.error.expect("issue");
    assert_eq!(issue.code, ErrorCode::Conflict);
    assert_eq!(
        issue.reason,
        Some(IssueReason::ZcodeExistingProviderConflict)
    );
    assert!(!format!("{issue:?}").contains(KEY));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!lock_path(&path).exists());
    assert!(
        !state.exists(),
        "the conflict is answered before any lock or state entry"
    );
}

#[test]
fn moved_data_folder_undo_and_replace_are_read_only_conflicts() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let old_path = home.join(FIXTURE_REL);
    let before = fixture("preseeded", "before");
    write_private(&old_path, &before);
    let old_context = zcode_context(&home, &state);
    let key = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&key, &zcode_catalog(&key), &old_context);
    assert_eq!(row.state, RowState::Configured, "{row:?}");
    let configured = std::fs::read(&old_path).unwrap();
    let store = Store::for_context(&old_context);
    let record = store.load_record(&old_context.key()).unwrap().unwrap();
    let record_bytes = std::fs::read(store.record_path(&old_context.key())).unwrap();
    let journal = std::fs::read(store.journal_path()).unwrap();

    // The user moves ZCode's data folder in Settings; the copy is byte-equal.
    let new_base = temp.path().join("moved-zcode-data");
    let new_path = new_base.join(FIXTURE_REL);
    write_private(&new_path, &configured);
    let setting = serde_json::to_string(&serde_json::json!({
        "dataBaseDir": new_base.to_string_lossy(),
    }))
    .unwrap();
    write_private(&home.join(".zcode/v2/setting.json"), setting.as_bytes());
    let new_context = zcode_context(&home, &state);
    assert_eq!(new_context.zcode_provider_config_path(), new_path);
    let new_before = std::fs::read(&new_path).unwrap();
    let new_mode = mode_of(&new_path);
    let new_tree = tree(&new_base);

    let undo = undo_record_locked(&record, &new_context, &store, UndoPolicy::AllowMerge);
    assert_eq!(undo.state, RowState::Error, "{undo:?}");
    let issue = undo.error.expect("issue");
    assert_eq!(issue.code, ErrorCode::Conflict);
    assert_eq!(issue.reason, Some(IssueReason::ZcodeUndoEntryConflict));
    assert_eq!(std::fs::read(&new_path).unwrap(), new_before);
    assert_eq!(mode_of(&new_path), new_mode);
    assert_eq!(
        tree(&new_base),
        new_tree,
        "no lock or stage in the moved folder"
    );
    assert_eq!(
        std::fs::read(&old_path).unwrap(),
        configured,
        "old folder untouched"
    );
    assert!(!lock_path(&old_path).exists());
    assert_eq!(
        std::fs::read(store.record_path(&old_context.key())).unwrap(),
        record_bytes
    );
    assert_eq!(std::fs::read(store.journal_path()).unwrap(), journal);

    let replace = configure_one_at(&key, &zcode_catalog(&key), &new_context);
    assert_eq!(replace.state, RowState::Error, "{replace:?}");
    let issue = replace.error.expect("issue");
    assert_eq!(issue.code, ErrorCode::Conflict);
    assert_eq!(
        issue.reason,
        Some(IssueReason::ZcodeExistingProviderConflict)
    );
    assert_eq!(std::fs::read(&new_path).unwrap(), new_before);
    assert_eq!(
        tree(&new_base),
        new_tree,
        "replace is refused without a lock"
    );
    assert_eq!(std::fs::read(&old_path).unwrap(), configured);
    assert_eq!(
        std::fs::read(store.record_path(&old_context.key())).unwrap(),
        record_bytes
    );
    assert!(!lock_path(&old_path).exists());

    // Delete Alloto in ZCode at the new location, then replace again: this is
    // a fresh write at the effective folder, never an undo of the old one.
    let fresh_before = fixture("preseeded", "before");
    let fresh_expected = fixture("preseeded", "expected");
    write_private(&new_path, &fresh_before);
    let replace = configure_one_at(&key, &zcode_catalog(&key), &new_context);
    assert_eq!(replace.state, RowState::Configured, "{replace:?}");
    assert_eq!(std::fs::read(&new_path).unwrap(), fresh_expected);
    assert_eq!(
        std::fs::read(&old_path).unwrap(),
        configured,
        "old folder stays untouched"
    );
    assert!(!lock_path(&new_path).exists());
    assert!(!lock_path(&old_path).exists());
    let fresh_record = store.load_record(&old_context.key()).unwrap().unwrap();
    assert_eq!(fresh_record.files.len(), 1);
    assert_eq!(fresh_record.files[0].path, new_path.display().to_string());
}

#[test]
fn changed_entry_undo_conflicts_and_preserves_exact_bytes_state_and_lock_area() {
    let (_temp, context, path, _before, expected) = configure_fixture("normal");
    let key = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&key, &zcode_catalog(&key), &context);
    assert_eq!(row.state, RowState::Configured, "{row:?}");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    let store = Store::for_context(&context);
    let record = store.load_record(&context.key()).unwrap().unwrap();
    let record_bytes = std::fs::read(store.record_path(&context.key())).unwrap();
    let journal = std::fs::read(store.journal_path()).unwrap();

    let applied = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    for (label, changed) in [
        (
            "key",
            applied.replace(KEY, "SYNTHETIC-CHANGED-KEY"),
        ),
        (
            "baseUrl",
            applied.replace(
                "https://api.alloto.ai/v1",
                "https://changed.example.invalid/v1",
            ),
        ),
        (
            "headers",
            applied.replace(
                "\"baseUrl\": \"https://api.alloto.ai/v1\"",
                "\"baseUrl\": \"https://api.alloto.ai/v1\",\n              \"headers\": {\n                \"X-User\": \"1\"\n              }",
            ),
        ),
    ] {
        assert_ne!(changed, applied, "{label}");
        write_private(&path, changed.as_bytes());
        let current_bytes = std::fs::read(&path).unwrap();
        let current_mode = mode_of(&path);
        let undo = undo_record_locked(&record, &context, &store, UndoPolicy::AllowMerge);
        assert_eq!(undo.state, RowState::Conflict, "{label}: {undo:?}");
        let issue = undo.error.expect("issue");
        assert_eq!(issue.code, ErrorCode::Conflict, "{label}");
        assert_eq!(
            issue.reason,
            Some(IssueReason::ZcodeUndoEntryConflict),
            "{label}"
        );
        let rendered = format!("{issue:?}");
        assert!(!rendered.contains(KEY), "{label}");
        assert!(!rendered.contains("SYNTHETIC-CHANGED-KEY"), "{label}");
        assert!(!rendered.contains("X-User"), "{label}");
        assert_eq!(std::fs::read(&path).unwrap(), current_bytes, "{label}");
        assert_eq!(mode_of(&path), current_mode, "{label}");
        assert!(!lock_path(&path).exists(), "{label}: own lock is released");
        let entries: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries, vec!["provider_config.json".to_owned()], "{label}");
        assert_eq!(
            std::fs::read(store.record_path(&context.key())).unwrap(),
            record_bytes,
            "{label}: the active record stays"
        );
        assert_eq!(std::fs::read(store.journal_path()).unwrap(), journal, "{label}");
        assert!(store.load_record(&context.key()).unwrap().unwrap().is_applied());
        assert!(!store.pending_target_keys().unwrap().contains(&context.key()));
    }

    // An exact-only selection refuses the same edit before any write too.
    let changed = applied.replace(KEY, "SYNTHETIC-CHANGED-KEY");
    write_private(&path, changed.as_bytes());
    let undo = undo_record_locked(&record, &context, &store, UndoPolicy::ExactOnly);
    assert_eq!(undo.state, RowState::Error, "{undo:?}");
    assert_eq!(
        undo.error.as_ref().map(|issue| issue.code),
        Some(ErrorCode::Conflict)
    );
    assert_eq!(std::fs::read(&path).unwrap(), changed.as_bytes());
    assert!(!lock_path(&path).exists());
}

#[test]
fn whitespace_only_edits_are_undone_by_splicing_from_live_bytes() {
    for label in ["reindented", "final newline removed"] {
        let (_temp, context, path, before, expected) = configure_fixture("preseeded");
        let key = ApiKey::parse(KEY).unwrap();
        let row = configure_one_at(&key, &zcode_catalog(&key), &context);
        assert_eq!(row.state, RowState::Configured, "{label}: {row:?}");
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        let applied = std::fs::read_to_string(&path).unwrap();
        // A whitespace-only edit is still a user edit: undo must splice the
        // owned entry from the live bytes, not restore the baseline over it.
        let edited = match label {
            "reindented" => applied.replace("\n  ", "\n    "),
            _ => applied.strip_suffix('\n').unwrap().to_owned(),
        };
        assert_ne!(edited, applied, "{label}");
        write_private(&path, edited.as_bytes());
        let store = Store::for_context(&context);
        let record = store.load_record(&context.key()).unwrap().unwrap();
        let undo = undo_record_locked(&record, &context, &store, UndoPolicy::AllowMerge);
        assert_eq!(undo.state, RowState::NotConfigured, "{label}: {undo:?}");
        assert!(undo.undo_completed, "{label}: {undo:?}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_ne!(
            text.as_bytes(),
            before.as_slice(),
            "{label}: the baseline does not replace a later whitespace edit"
        );
        assert!(!text.contains(KEY), "{label}");
        assert!(!text.contains("\"providerName\": \"Alloto\""), "{label}");
        assert_eq!(text.ends_with('\n'), edited.ends_with('\n'), "{label}");
        assert_private_mode(&path, "a spliced file stays private");
        assert!(!lock_path(&path).exists(), "{label}");
    }
}

#[test]
fn cross_volume_or_unproven_layout_is_refused_before_configure_can_become_non_undoable() {
    use crate::setup::adapters::zcode::TestStateVolume;
    // Present provider config: a different volume or an unproven one is a
    // read-only conflict answered before any lock or state entry exists.
    for forced in [Some(0), None] {
        let (temp, context, path, before, _expected) = configure_fixture("preseeded");
        let state = temp.path().join("state");
        let key = ApiKey::parse(KEY).unwrap();
        let _guard = TestStateVolume::force(Some(forced));
        let row = configure_one_at(&key, &zcode_catalog(&key), &context);
        assert_eq!(row.state, RowState::Error, "{forced:?}: {row:?}");
        let issue = row.error.expect("issue");
        assert_eq!(issue.code, ErrorCode::Conflict, "{forced:?}: {issue:?}");
        assert!(!format!("{issue:?}").contains(KEY), "{forced:?}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "{forced:?}");
        assert!(!lock_path(&path).exists(), "{forced:?}");
        assert!(!state.exists(), "{forced:?}: preflight creates no state");
        drop(_guard);
        // The same fixture configures when the volume matches.
        let row = configure_one_at(&key, &zcode_catalog(&key), &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
    }
    // Absent provider config: the same refusal comes before Alloto would
    // create the file and an entry whose undo needs a cross-volume move.
    for forced in [Some(0), None] {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".zcode/v2")).unwrap();
        let context = zcode_context(&home, &state);
        let key = ApiKey::parse(KEY).unwrap();
        let _guard = TestStateVolume::force(Some(forced));
        let row = configure_one_at(&key, &zcode_catalog(&key), &context);
        assert_eq!(row.state, RowState::Error, "{forced:?}: {row:?}");
        let issue = row.error.expect("issue");
        assert_eq!(issue.code, ErrorCode::Conflict, "{forced:?}: {issue:?}");
        assert!(!home.join(FIXTURE_REL).exists(), "{forced:?}");
        assert!(!lock_path(&home.join(FIXTURE_REL)).exists(), "{forced:?}");
        assert!(!state.exists(), "{forced:?}: preflight creates no state");
        drop(_guard);
        let row = configure_one_at(&key, &zcode_catalog(&key), &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        assert_eq!(
            std::fs::read(home.join(FIXTURE_REL)).unwrap(),
            fixture("new", "expected")
        );
    }
}

#[test]
fn busy_or_stale_foreign_lock_blocks_configure_without_changing_bytes_or_lock() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let before = fixture("preseeded", "before");
    let path = home.join(FIXTURE_REL);
    write_private(&path, &before);
    let lock = lock_path(&path);
    std::fs::create_dir(&lock).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    // A live owner file is the ordinary busy case; Alloto waits its bounded
    // eight seconds and never reclaims it.
    let owner = lock.join("owner-foreign.json");
    std::fs::write(
        &owner,
        format!(
            "{{\"pid\":{},\"createdAt\":1,\"token\":\"foreign\"}}\n",
            std::process::id()
        ),
    )
    .unwrap();
    let lock_tree = tree(&lock);
    let context = zcode_context(&home, &state);
    let key = ApiKey::parse(KEY).unwrap();
    let row = configure_one_at(&key, &zcode_catalog(&key), &context);
    assert_eq!(row.state, RowState::Error, "{row:?}");
    let issue = row.error.expect("issue");
    assert_eq!(issue.code, ErrorCode::FileBusy);
    assert!(issue.message.contains("ZCode"), "{issue:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_private_mode(&path, "busy lock leaves the file untouched");
    assert_eq!(tree(&lock), lock_tree, "foreign lock bytes are identical");
    let mut entries: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        vec![
            "provider_config.json".to_owned(),
            "provider_config.json.lock".to_owned()
        ]
    );
    assert!(
        !Store::for_context(&context)
            .pending_target_keys()
            .unwrap()
            .contains(&context.key())
    );
}
