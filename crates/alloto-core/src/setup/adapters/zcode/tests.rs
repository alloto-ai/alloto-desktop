use super::*;
use crate::setup::execute::{test_context, test_tempdir};
use crate::setup::paths::{Platform, with_zcode_provider_path};
use crate::setup::store::{FileRecord, ManagedFormat, Record};
use crate::setup::types::{ApiKey, Endpoint, ErrorCode, IssueReason, Model};

const KEY: &str = "SYNTHETIC-NOT-A-KEY";
const FIXTURE_REL: &str = ".zcode/v2/provider_config.json";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zcode")
}

fn fixture_bytes(case: &str, part: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(case).join(part).join(FIXTURE_REL)).unwrap()
}

fn context_at(platform: Platform, home: &Path, state: &Path) -> TargetContext {
    let base = test_context("zcode", home, state, platform);
    with_zcode_provider_path(base).unwrap()
}

fn new_context() -> (tempfile::TempDir, TargetContext) {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    (temp, context_at(Platform::MacOs, &home, &state))
}

fn sample_models() -> Vec<Model> {
    ["deepseek-sample", "claude-sample", "gpt-sample"]
        .into_iter()
        .map(|id| Model {
            id: id.to_owned(),
            name: None,
        })
        .collect()
}

fn plan_with(context: &TargetContext, key: &str) -> Result<Plan, Issue> {
    let key = ApiKey::parse(key).unwrap();
    let endpoint = Endpoint::production();
    let models = sample_models();
    plan(
        context,
        &Wire {
            key: &key,
            endpoint: &endpoint,
            models: &models,
            menu: None,
        },
    )
}

fn write_config(home: &Path, bytes: &[u8]) -> PathBuf {
    let path = home.join(FIXTURE_REL);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

fn setting_bytes(dir: &Path) -> Vec<u8> {
    serde_json::to_string(&serde_json::json!({
        "dataBaseDir": dir.to_string_lossy(),
    }))
    .unwrap()
    .into_bytes()
}

fn single_write(plan: &Plan) -> &PlannedWrite {
    assert_eq!(plan.writes.len(), 1, "{plan:?}");
    let write = &plan.writes[0];
    assert!(write.private);
    assert_eq!(write.format, ManagedFormat::ZCode);
    assert_eq!(write.managed.len(), 1);
    assert_eq!(write.managed[0].path, FIELD_OWNERSHIP);
    write
}

fn into_single(mut plan: Plan) -> PlannedWrite {
    assert_eq!(plan.writes.len(), 1, "{plan:?}");
    plan.writes.remove(0)
}

fn file_record_for(write: &PlannedWrite) -> FileRecord {
    FileRecord {
        path: write.path.display().to_string(),
        private: true,
        existed: true,
        after_hash: Some(fsops::hash_bytes(&write.bytes).hex()),
        managed_format: ManagedFormat::ZCode,
        managed: write.managed.clone(),
        buddy_ownership: write.buddy_ownership.clone(),
        ..Default::default()
    }
}

fn record_with(file: FileRecord) -> Record {
    Record {
        client_id: CLIENT_ID.to_owned(),
        operation: "configure".to_owned(),
        status: "applied".to_owned(),
        phase: "applied".to_owned(),
        files: vec![file],
        ..Default::default()
    }
}

fn lock_path_for(path: &Path) -> PathBuf {
    lock_path(path)
}

fn write_foreign_lock(lock_dir: &Path, name: &str, payload: &str) -> PathBuf {
    std::fs::create_dir_all(lock_dir).unwrap();
    let owner = lock_dir.join(name);
    std::fs::write(&owner, payload).unwrap();
    owner
}

fn snapshot_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if metadata.is_dir() {
                out.push((format!("{relative}/"), Vec::new()));
                pending.push(path);
            } else {
                out.push((relative, std::fs::read(&path).unwrap()));
            }
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Fixtures, official encoder order and exact Undo
// ---------------------------------------------------------------------------

#[test]
fn normal_and_preseeded_fixtures_plan_expected_bytes_and_undo_exactly() {
    for case in ["normal", "preseeded"] {
        let (temp, context) = new_context();
        let home = temp.path().join("home");
        let before = fixture_bytes(case, "before");
        let expected = fixture_bytes(case, "expected");
        let path = write_config(&home, &before);

        let plan = plan_with(&context, KEY).unwrap();
        let write = single_write(&plan);
        assert_eq!(write.path, path);
        assert_eq!(write.bytes, expected, "{case}");
        assert!(
            !lock_path_for(&path).exists(),
            "{case}: planning never locks"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "{case}");
        assert!(
            String::from_utf8(write.bytes.clone())
                .unwrap()
                .contains(KEY),
            "{case}: the key belongs only in the private file"
        );

        let file = file_record_for(write);
        let restored = restore_file(&write.bytes, Some(&before), &file).unwrap();
        assert_eq!(restored, Some(before.clone()), "{case}: exact undo");
        validate_file_applied(&write.bytes, &file).unwrap();
    }
}

#[test]
fn preseeded_selection_and_unrelated_bytes_are_untouched() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let before = fixture_bytes("preseeded", "before");
    let before_text = String::from_utf8(before.clone()).unwrap();
    write_config(&home, &before);
    let plan = plan_with(&context, KEY).unwrap();
    let write = single_write(&plan);
    let after_text = String::from_utf8(write.bytes.clone()).unwrap();
    let selection = "\"defaultModelSelection\": {\n      \"providerId\": \"alloto\",\n      \"modelId\": \"claude-sample\",\n      \"options\": {\n        \"reasoningLevel\": \"disabled\"\n      }\n    }";
    assert!(before_text.contains(selection));
    assert!(
        after_text.contains(selection),
        "the user's selection is kept byte-for-byte"
    );
    let prefix_end = before_text.find("\"providerRules\": []").unwrap();
    assert!(after_text.starts_with(&before_text[..prefix_end]));
    assert!(!after_text.contains("\"providerOrder\""));
}

#[test]
fn new_file_fixture_uses_the_official_encoder_key_order() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let path = home.join(FIXTURE_REL);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let expected = fixture_bytes("new", "expected");

    let plan = plan_with(&context, KEY).unwrap();
    let write = single_write(&plan);
    assert_eq!(write.path, path);
    assert_eq!(write.bytes, expected);
    let text = String::from_utf8(write.bytes.clone()).unwrap();
    let rule_start = text.find("\"providerId\": \"alloto\"").unwrap();
    let rule = &text[rule_start..];
    for pair in [
        ("\"providerId\": \"alloto\"", "\"providerName\": \"Alloto\""),
        ("\"providerName\": \"Alloto\"", "\"enabled\": true"),
        ("\"enabled\": true", "\"config\": {"),
        ("\"group\": \"standard-personal\"", "\"access\": {"),
        ("\"type\": \"api-key\"", "\"apiKey\":"),
        ("\"access\": {", "\"api\": {"),
        ("\"type\": \"openai-chat-completions\"", "\"baseUrl\":"),
        ("\"api\": {", "\"personalModelIds\":"),
        ("\"personalModelIds\":", "\"modelOrder\":"),
    ] {
        let left = rule
            .find(pair.0)
            .unwrap_or_else(|| panic!("missing {}", pair.0));
        let right = rule
            .find(pair.1)
            .unwrap_or_else(|| panic!("missing {}", pair.1));
        assert!(
            left < right,
            "official key order: {} before {}",
            pair.0,
            pair.1
        );
    }
    assert!(!text.contains("defaultModelSelection"));
    assert!(!text.contains("providerOrder"));
    let file = file_record_for(write);
    assert_eq!(restore_file(&write.bytes, None, &file).unwrap(), None);
}

#[test]
fn minified_file_keeps_every_unrelated_byte_around_the_inserted_entry() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let before = fixture_bytes("official-minified", "before");
    let path = write_config(&home, &before);
    let plan = plan_with(&context, KEY).unwrap();
    let write = single_write(&plan);
    let before_text = String::from_utf8(before).unwrap();
    let after_text = String::from_utf8(write.bytes.clone()).unwrap();
    let close = before_text.find("]},\"modelConfigRules\"").unwrap();
    assert!(
        after_text.starts_with(&before_text[..close]),
        "minified prefix stays byte-exact"
    );
    assert!(
        after_text.ends_with(&format!("{}\n", &before_text[close..])),
        "minified suffix stays byte-exact apart from the final newline"
    );
    assert!(after_text.contains("\"providerId\": \"alloto\""));
    let value = strict_value(&write.bytes, Some(&path)).unwrap();
    validate_config(&value).unwrap();
    assert_eq!(alloto_rules(&value).len(), 1);
}

#[test]
fn invalid_fixtures_are_refused_without_touching_bytes_or_lock() {
    for case in [
        "invalid-bom",
        "invalid-comment",
        "invalid-schema-version",
        "invalid-missing-manual-array",
        "invalid-extra-root-field",
    ] {
        let (temp, context) = new_context();
        let home = temp.path().join("home");
        let before = fixture_bytes(case, "before");
        let path = write_config(&home, &before);
        let error = match plan_with(&context, KEY) {
            Ok(plan) => panic!("{case} must conflict: {plan:?}"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::Conflict, "{case}: {error:?}");
        assert!(!format!("{error:?}").contains(KEY), "{case}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "{case}");
        assert_eq!(
            snapshot_tree(&home.join(".zcode/v2")),
            vec![(String::from("provider_config.json"), before.clone())],
            "{case}: no lock folder or staged file"
        );
    }
}

#[test]
fn unmanaged_same_id_entry_conflicts_and_keeps_the_file() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let before = fixture_bytes("unmanaged-alloto", "before");
    let path = write_config(&home, &before);
    let error = plan_with(&context, KEY).unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(
        error.reason,
        Some(IssueReason::ZcodeExistingProviderConflict)
    );
    assert!(!format!("{error:?}").contains(KEY));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!lock_path_for(&path).exists());
}

#[test]
fn owned_replaces_in_place_with_the_official_key_order() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let before = fixture_bytes("normal", "before");
    write_config(&home, &before);
    let first = plan_with(&context, KEY).unwrap();
    let first_write = into_single(first);
    write_config(&home, &first_write.bytes);
    let record = record_with(file_record_for(&first_write));

    let rotated = "SYNTHETIC-ROTATED-KEY";
    let key = ApiKey::parse(rotated).unwrap();
    let endpoint = Endpoint::production();
    let models = sample_models();
    let plan = plan_with_record(
        &context,
        &Wire {
            key: &key,
            endpoint: &endpoint,
            models: &models,
            menu: None,
        },
        Some(&record),
    )
    .unwrap();
    let write = single_write(&plan);
    let text = String::from_utf8(write.bytes.clone()).unwrap();
    assert!(text.contains(rotated));
    assert!(!text.contains(KEY));
    assert_eq!(text.matches("\"providerId\": \"alloto\"").count(), 1);
    assert!(text.contains("\"providerId\": \"keep\""));
    assert!(text.contains("\"defaultModelSelection\""));
    let provider = text.find("\"providerId\": \"alloto\"").unwrap();
    let name = text.find("\"providerName\": \"Alloto\"").unwrap();
    let enabled = text[provider..].find("\"enabled\": true").unwrap() + provider;
    assert!(provider < name && name < enabled);
}

// ---------------------------------------------------------------------------
// Later edits, changed entries and Undo
// ---------------------------------------------------------------------------

fn planned_with_edits(case: &str) -> (tempfile::TempDir, TargetContext, Vec<u8>, PlannedWrite) {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let before = fixture_bytes(case, "before");
    write_config(&home, &before);
    let plan = plan_with(&context, KEY).unwrap();
    let write = into_single(plan);
    (temp, context, before, write)
}

#[test]
fn undo_removes_only_allotos_entry_and_keeps_later_unrelated_edits() {
    let (_temp, _context, before, write) = planned_with_edits("normal");
    let file = file_record_for(&write);
    let applied = String::from_utf8(write.bytes.clone()).unwrap();
    let before_text = String::from_utf8(before.clone()).unwrap();
    let old_order = "\"providerOrder\": [\n      \"keep\"\n    ]";
    let new_order = "\"providerOrder\": [\n      \"keep\",\n      \"alloto\"\n    ]";
    assert!(applied.contains(old_order));
    let edited = applied.replace(old_order, new_order);
    let restored = restore_file(edited.as_bytes(), Some(&before), &file)
        .unwrap()
        .expect("user content remains");
    let restored_text = String::from_utf8(restored.clone()).unwrap();
    assert!(!restored_text.contains("\"providerId\": \"alloto\""));
    assert!(!restored_text.contains(KEY));
    assert!(
        restored_text.contains(new_order),
        "later unrelated edit stays"
    );
    let keep_start = before_text.find("        {\n").unwrap();
    let keep_end_marker = "\n        }\n      ]";
    let keep_end = before_text.find(keep_end_marker).unwrap() + "\n        }".len();
    let keep_rule = &before_text[keep_start..keep_end];
    assert!(
        restored_text.contains(keep_rule),
        "other provider bytes stay exact"
    );
    assert_ne!(restored, before);
}

#[test]
fn undo_refuses_any_changed_entry_field_and_preserves_current_bytes() {
    let (_temp, _context, _before, write) = planned_with_edits("normal");
    let file = file_record_for(&write);
    let applied = String::from_utf8(write.bytes.clone()).unwrap();
    let changes = [
        ("key", applied.replace(KEY, "SYNTHETIC-OTHER-KEY")),
        (
            "endpoint",
            applied.replace(
                "https://api.alloto.ai/v1",
                "https://other.example.invalid/v1",
            ),
        ),
        (
            "enabled",
            applied.replace("\"enabled\": true", "\"enabled\": false"),
        ),
        (
            "headers",
            applied.replace(
                "\"baseUrl\": \"https://api.alloto.ai/v1\"",
                "\"baseUrl\": \"https://api.alloto.ai/v1\",\n              \"headers\": {\n                \"X-Test\": \"1\"\n              }",
            ),
        ),
        (
            "provider name",
            applied.replace("\"providerName\": \"Alloto\"", "\"providerName\": \"Mine\""),
        ),
        (
            "model order",
            applied.replace(
                "\"modelOrder\": [\n              \"deepseek-sample\",\n              \"claude-sample\",\n              \"gpt-sample\"\n            ]",
                "\"modelOrder\": [\n              \"claude-sample\",\n              \"deepseek-sample\",\n              \"gpt-sample\"\n            ]",
            ),
        ),
    ];
    for (name, current) in changes {
        assert_ne!(current, applied, "mutation {name} must apply");
        let error = restore_file(current.as_bytes(), None, &file).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict, "{name}: {error:?}");
        assert_eq!(
            error.reason,
            Some(IssueReason::ZcodeUndoEntryConflict),
            "{name}"
        );
        let rendered = format!("{error:?}");
        assert!(!rendered.contains(KEY), "{name}");
        assert!(!rendered.contains("SYNTHETIC-OTHER-KEY"), "{name}");
        assert!(!rendered.contains("X-Test"), "{name}");
    }
}

#[test]
fn undo_keeps_an_already_removed_entry_and_cleans_only_an_empty_shell() {
    let (_temp, _context, before, write) = planned_with_edits("normal");
    let file = file_record_for(&write);
    let before_text = String::from_utf8(before.clone()).unwrap();
    let applied = String::from_utf8(write.bytes.clone()).unwrap();
    let without_entry = before_text.clone();
    assert_ne!(without_entry, applied);
    assert_eq!(
        restore_file(without_entry.as_bytes(), Some(&before), &file).unwrap(),
        Some(without_entry.clone().into_bytes()),
        "a removed entry is not re-added or treated as a conflict"
    );

    // A file Alloto created is removed only when nothing else is left in it.
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let path = home.join(FIXTURE_REL);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let plan = plan_with(&context, KEY).unwrap();
    let write = into_single(plan);
    let file = file_record_for(&write);
    assert_eq!(restore_file(&write.bytes, None, &file).unwrap(), None);
    let edited = String::from_utf8(write.bytes.clone()).unwrap().replace(
        "\"schemaVersion\": 1,",
        "\"schemaVersion\": 1,\n  \"userField\": true,",
    );
    // A user field outside the v1 schema is refused rather than silently rewritten.
    let error = restore_file(edited.as_bytes(), None, &file).unwrap_err();
    assert_eq!(error.reason, Some(IssueReason::ZcodeUndoEntryConflict));
}

#[test]
fn edited_fixtures_splice_from_live_bytes_and_exact_applied_restores_the_baseline() {
    let (_temp, _context, before, write) = planned_with_edits("preseeded");
    let file = file_record_for(&write);
    for (case, part) in [
        ("edited-whitespace", "edited-whitespace"),
        ("edited-crlf", "edited-crlf"),
        ("edited-final-newline", "edited-final-newline"),
    ] {
        let live = fixture_bytes(case, "applied");
        let expected = fixture_bytes(part, "expected");
        assert_ne!(live, expected, "{case}");
        assert_ne!(
            expected, before,
            "{case}: the baseline must not replace a later edit"
        );
        let restored = restore_file(&live, Some(&before), &file)
            .unwrap()
            .expect("content remains");
        assert_eq!(restored, expected, "{case}");
        let value = strict_value(&restored, None).unwrap();
        validate_config(&value).unwrap();
        assert!(alloto_rules(&value).is_empty(), "{case}");
    }
    // Official minified output has no trailing newline originally: the applied
    // bytes gain one, and only the exact applied bytes return the original.
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let original = fixture_bytes("official-minified", "before");
    assert!(!original.ends_with(b"\n"));
    write_config(&home, &original);
    let write = into_single(plan_with(&context, KEY).unwrap());
    assert_eq!(write.bytes, fixture_bytes("official-minified", "expected"));
    let file = file_record_for(&write);
    assert_eq!(
        restore_file(&write.bytes, Some(&original), &file).unwrap(),
        Some(original.clone())
    );
}

#[test]
fn whitespace_crlf_and_newline_only_edits_are_spliced_from_live_bytes_not_baseline() {
    let (_temp, _context, before, write) = planned_with_edits("preseeded");
    let file = file_record_for(&write);
    let applied = String::from_utf8(write.bytes.clone()).unwrap();
    assert_ne!(applied, String::from_utf8(before.clone()).unwrap());

    // Re-indenting every line is a user edit. The baseline must not replace it.
    let reindented = applied.replace("\n  ", "\n    ");
    assert_ne!(reindented, applied);
    let restored = restore_file(reindented.as_bytes(), Some(&before), &file)
        .unwrap()
        .expect("the edited file remains");
    let text = String::from_utf8(restored.clone()).unwrap();
    assert_ne!(
        restored, before,
        "a whitespace-only edit is not replaced by the baseline"
    );
    assert!(text.contains("\n    \"schemaVersion\": 1,"), "{text}");
    assert!(!text.contains("\"providerName\": \"Alloto\""));
    assert!(!text.contains(KEY));
    assert!(text.ends_with('\n'));
    let value = strict_value(&restored, None).unwrap();
    validate_config(&value).unwrap();
    assert!(alloto_rules(&value).is_empty());

    // Converting the file to CRLF is a user edit; the splice stays CRLF.
    let crlf = applied.replace('\n', "\r\n");
    let restored = restore_file(crlf.as_bytes(), Some(&before), &file)
        .unwrap()
        .expect("the edited file remains");
    let text = String::from_utf8(restored.clone()).unwrap();
    assert_ne!(
        restored, before,
        "CRLF edit is not replaced by the LF baseline"
    );
    assert!(text.contains("\r\n"));
    assert!(
        !text.replace("\r\n", "").contains('\n'),
        "every line ending stays CRLF"
    );
    assert!(text.ends_with("\r\n"));
    assert!(!text.contains(KEY));
    validate_config(&strict_value(&restored, None).unwrap()).unwrap();

    // Removing the final newline is a user edit; the splice keeps it absent.
    let no_newline = applied.strip_suffix('\n').unwrap();
    let restored = restore_file(no_newline.as_bytes(), Some(&before), &file)
        .unwrap()
        .expect("the edited file remains");
    let text = String::from_utf8(restored.clone()).unwrap();
    assert_ne!(restored, before);
    assert!(
        !text.ends_with('\n'),
        "the user's missing final newline is preserved"
    );
    assert!(!text.contains(KEY));
    validate_config(&strict_value(&restored, None).unwrap()).unwrap();

    // Only the exact originally applied bytes may return the baseline.
    assert_eq!(
        restore_file(&write.bytes, Some(&before), &file).unwrap(),
        Some(before.clone())
    );
}

#[test]
fn whitespace_edit_of_a_file_alloto_created_is_spliced_not_deleted() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let path = home.join(FIXTURE_REL);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let plan = plan_with(&context, KEY).unwrap();
    let write = into_single(plan);
    let file = file_record_for(&write);
    let applied = String::from_utf8(write.bytes.clone()).unwrap();
    // Exactly what Alloto applied is the empty shell: undo removes the file.
    assert_eq!(restore_file(&write.bytes, None, &file).unwrap(), None);
    let reindented = applied.replace("\n  ", "\n    ");
    assert_ne!(reindented, applied);
    let restored = restore_file(reindented.as_bytes(), None, &file)
        .unwrap()
        .expect("the edited file stays instead of being deleted");
    let text = String::from_utf8(restored).unwrap();
    assert!(text.contains("\n    \"schemaVersion\": 1,"), "{text}");
    assert!(!text.contains(KEY));
    assert!(!text.contains("\"providerId\": \"alloto\""));
    let value = strict_value(text.as_bytes(), None).unwrap();
    validate_config(&value).unwrap();
    assert!(alloto_rules(&value).is_empty());
}

// ---------------------------------------------------------------------------
// Path resolution, missing folder and portability
// ---------------------------------------------------------------------------

#[test]
fn setting_data_base_dir_moves_the_file_and_falls_back_on_unusable_shapes() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let moved = temp.path().join("moved-zcode-data");
    let setting = home.join(".zcode/v2/setting.json");
    std::fs::create_dir_all(setting.parent().unwrap()).unwrap();
    std::fs::write(&setting, setting_bytes(&moved)).unwrap();
    let context = context_at(Platform::MacOs, &home, &state);
    assert_eq!(
        context.zcode_provider_config_path(),
        moved.join(FIXTURE_REL)
    );
    assert_eq!(path(&context), moved.join(FIXTURE_REL));
    let roots = context.allowed_roots();
    assert!(roots.contains(&moved.join(FIXTURE_REL)));
    assert!(!roots.contains(&moved));

    // Moved folder has its own config; the plan follows it.
    let moved_path = moved.join(FIXTURE_REL);
    std::fs::create_dir_all(moved_path.parent().unwrap()).unwrap();
    std::fs::write(&moved_path, fixture_bytes("normal", "before")).unwrap();
    let plan = plan_with(&context, KEY).unwrap();
    assert_eq!(single_write(&plan).path, moved_path);

    // Invalid, blank, relative, traversing or non-string values fall back home.
    for bad in [
        "{\"dataBaseDir\":\"   \"}",
        "{\"dataBaseDir\":\"relative/path\"}",
        "{\"dataBaseDir\":\"../escape\"}",
        "{\"dataBaseDir\":42}",
        "{not json",
        "[1,2,3]",
    ] {
        std::fs::write(&setting, bad).unwrap();
        let context = context_at(Platform::MacOs, &home, &state);
        assert_eq!(
            context.zcode_provider_config_path(),
            home.join(FIXTURE_REL),
            "{bad}"
        );
    }

    // A byte-order mark on the bootstrap file is refused by JSON.parse and
    // falls back exactly like the official early bootstrap.
    let mut with_bom = b"\xef\xbb\xbf".to_vec();
    with_bom.extend_from_slice(&setting_bytes(&moved));
    std::fs::write(&setting, with_bom).unwrap();
    let context = context_at(Platform::MacOs, &home, &state);
    assert_eq!(context.zcode_provider_config_path(), home.join(FIXTURE_REL));
}

#[cfg(unix)]
#[test]
fn linked_bootstrap_setting_is_refused_by_the_path_proof() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let settings_dir = home.join(".zcode/v2");
    std::fs::create_dir_all(&settings_dir).unwrap();
    let target = temp.path().join("target-setting.json");
    std::fs::write(&target, "{\"dataBaseDir\":\"/elsewhere\"}").unwrap();
    std::os::unix::fs::symlink(&target, settings_dir.join("setting.json")).unwrap();
    let base = test_context("zcode", &home, &state, Platform::MacOs);
    let error = with_zcode_provider_path(base).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsafePath);
}

#[test]
fn missing_data_folder_conflicts_and_creates_nothing() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let error = plan_with(&context, KEY).unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.reason, Some(IssueReason::ZcodeDataDirectoryMissing));
    assert!(!home.exists(), "Alloto never creates ~/.zcode");
    for purpose in [LockPurpose::Configure, LockPurpose::Existing] {
        let error = lock_with_timeout(&context, purpose, Duration::from_millis(20)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(error.reason, Some(IssueReason::ZcodeDataDirectoryMissing));
        assert!(!home.exists());
    }
}

#[test]
fn hosted_context_keeps_the_synthetic_home_and_its_exact_moved_file() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let target = crate::setup::Target::native("zcode").unwrap();
    let context =
        TargetContext::resolve_hosted(&target, &home, state.clone(), Platform::MacOs).unwrap();
    assert_eq!(context.zcode_provider_config_path(), home.join(FIXTURE_REL));
    assert!(
        context
            .dirs
            .contains_key(crate::setup::paths::ZCODE_PROVIDER_CONFIG_KEY)
    );

    let setting = home.join(".zcode/v2/setting.json");
    std::fs::create_dir_all(setting.parent().unwrap()).unwrap();
    let moved = home.join("moved-data");
    std::fs::write(&setting, setting_bytes(&moved)).unwrap();
    let context =
        TargetContext::resolve_hosted(&target, &home, state.clone(), Platform::MacOs).unwrap();
    assert_eq!(
        context.zcode_provider_config_path(),
        moved.join(FIXTURE_REL)
    );
    assert!(!moved.exists(), "resolution creates nothing");

    let outside = temp.path().join("outside-home");
    std::fs::write(&setting, setting_bytes(&outside)).unwrap();
    let error = TargetContext::resolve_hosted(&target, &home, state, Platform::MacOs).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsafePath);
}

#[test]
fn windows_platform_uses_the_same_home_relative_layout_and_lock_name() {
    let temp = test_tempdir();
    let home = temp.path().join("home");
    let state = temp.path().join("state");
    let context = context_at(Platform::Windows, &home, &state);
    let expected = home.join(".zcode").join("v2").join("provider_config.json");
    assert_eq!(path(&context), expected);
    assert_eq!(paths(&context).as_slice(), std::slice::from_ref(&expected));
    assert_eq!(
        lock_path(&expected),
        home.join(".zcode")
            .join("v2")
            .join("provider_config.json.lock")
    );
}

// ---------------------------------------------------------------------------
// Native directory lock
// ---------------------------------------------------------------------------

#[test]
fn lock_acquires_an_official_owner_claim_and_releases_only_its_own() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let path = write_config(&home, &fixture_bytes("normal", "before"));
    let dir = lock_path(&path);
    let lock = lock_with_timeout(&context, LockPurpose::Configure, Duration::from_millis(100))
        .expect("lock");
    assert!(dir.is_dir());
    assert!(!lock_path(&path).with_extension("lock.tmp").exists());
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 1);
    let name = &names[0];
    assert!(
        name.starts_with("owner-") && name.ends_with(".json"),
        "{name}"
    );
    let token = name
        .strip_prefix("owner-")
        .and_then(|rest| rest.strip_suffix(".json"))
        .unwrap();
    let payload = std::fs::read(dir.join(name)).unwrap();
    let value = serde_json::from_str::<Value>(std::str::from_utf8(&payload).unwrap()).unwrap();
    assert_eq!(
        value.get("pid").and_then(Value::as_u64),
        Some(std::process::id() as u64)
    );
    assert_eq!(value.get("token").and_then(Value::as_str), Some(token));
    assert!(value.get("createdAt").and_then(Value::as_u64).is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    drop(lock);
    assert!(
        !dir.exists(),
        "releasing removes the proven own lock and claim"
    );
}

#[test]
fn foreign_live_or_stale_lock_is_never_reclaimed_or_modified() {
    for (label, payload) in [
        (
            "live",
            format!(
                "{{\"pid\":{},\"createdAt\":1,\"token\":\"foreign\"}}\n",
                std::process::id()
            ),
        ),
        (
            "stale",
            "{\"pid\":999999,\"createdAt\":1,\"token\":\"stale-foreign\"}\n".to_owned(),
        ),
        ("ownerless", "{not json".to_owned()),
    ] {
        let (temp, context) = new_context();
        let home = temp.path().join("home");
        let config_before = fixture_bytes("normal", "before");
        let path = write_config(&home, &config_before);
        let dir = lock_path(&path);
        write_foreign_lock(&dir, "owner-foreign.json", &payload);
        let before = snapshot_tree(&dir);

        for purpose in [LockPurpose::Configure, LockPurpose::Existing] {
            let error =
                lock_with_timeout(&context, purpose, Duration::from_millis(60)).unwrap_err();
            assert_eq!(error.code, ErrorCode::FileBusy, "{label}: {error:?}");
            assert!(error.message.contains("ZCode"), "{label}: {error:?}");
            assert!(!format!("{error:?}").contains(KEY), "{label}");
            assert_eq!(snapshot_tree(&dir), before, "{label}: lock bytes unchanged");
            assert_eq!(std::fs::read(&path).unwrap(), config_before, "{label}");
        }
    }
}

#[test]
fn release_does_not_touch_a_foreign_takeover_of_the_lock_directory() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let path = write_config(&home, &fixture_bytes("normal", "before"));
    let dir = lock_path(&path);
    let lock =
        lock_with_timeout(&context, LockPurpose::Configure, Duration::from_millis(100)).unwrap();
    // Simulate a foreign writer taking over the directory while our guard is
    // still alive: our owner file is gone and theirs is present.
    std::fs::remove_dir_all(&dir).unwrap();
    write_foreign_lock(
        &dir,
        "owner-taken-over.json",
        "{\"pid\":1,\"createdAt\":1,\"token\":\"taken-over\"}\n",
    );
    let before = snapshot_tree(&dir);
    drop(lock);
    assert_eq!(
        snapshot_tree(&dir),
        before,
        "a replaced lock is left untouched"
    );
}

#[test]
fn lock_requires_a_real_parent_directory() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let parent = home.join(".zcode/v2");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::remove_dir(&parent).unwrap();
    // A file where the folder belongs is a conflict, not a directory to replace.
    std::fs::write(&parent, b"not a directory").unwrap();
    let error =
        lock_with_timeout(&context, LockPurpose::Configure, Duration::from_millis(20)).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsafePath);
    assert_eq!(std::fs::read(&parent).unwrap(), b"not a directory");
}

#[test]
fn a_data_folder_moved_before_the_lock_is_a_conflict_that_leaves_no_lock() {
    let (temp, context) = new_context();
    let home = temp.path().join("home");
    let before = fixture_bytes("normal", "before");
    let config = write_config(&home, &before);
    // ZCode moves its data after Alloto resolved the folder.
    let moved = temp.path().join("moved");
    std::fs::create_dir_all(moved.join(".zcode").join("v2")).unwrap();
    std::fs::write(bootstrap_settings_path(&context), setting_bytes(&moved)).unwrap();

    for purpose in [LockPurpose::Configure, LockPurpose::Existing] {
        let error = lock(&context, purpose).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
        assert_eq!(std::fs::read(&config).unwrap(), before);
        assert!(!lock_path(&config).exists());
        assert!(!lock_path(&default_config_path(&moved)).exists());
    }
}
