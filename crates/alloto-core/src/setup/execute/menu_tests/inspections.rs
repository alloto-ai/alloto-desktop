use super::*;
use crate::setup::execute::{
    inspect::{ConfigStatus, LoginStatus, OverrideSource, SettingOverride, inspect_in},
    preview::{RestoreAction, RestoreChange, RestoreItem, confirm_in, preview_in},
};
use crate::setup::{inspect_connection, preview_restore};

fn put(fixture: &Fixture, name: &str, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = fixture.path(name);
    crate::setup::execute::tests::write_private_fixture(&path, text.as_bytes());
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(mode(&path), 0o600);
}

fn snapshot(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(snapshot(&path));
            files.insert(path, Vec::new());
        } else {
            files.insert(path.clone(), std::fs::read(path).unwrap());
        }
    }
    files
}

#[test]
fn first_use_and_unsupported_targets_do_not_create_files_or_resolve_another_scope() {
    let fixture = Fixture::new("claude-code");
    let before = snapshot(fixture._temp.path());
    assert_eq!(inspect_in(&fixture.context).config, ConfigStatus::Missing);
    assert_eq!(
        preview_in(&fixture.context, None).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(snapshot(fixture._temp.path()), before);
    for target in [
        Target::wsl("codex", "Debian").unwrap(),
        Target::wsl("claude-code", "Debian").unwrap(),
        Target::native("cherry-studio").unwrap(),
    ] {
        assert_eq!(
            inspect_connection(&target),
            Err(ErrorCode::UnsupportedReplace)
        );
        assert_eq!(preview_restore(&target, None), Ok(None));
    }
}

#[test]
fn connection_check_reports_only_matching_persisted_names_and_known_sources() {
    let fixture = Fixture::new("claude-code");
    put(
        &fixture,
        ".zshrc",
        "export ANTHROPIC_BASE_URL_EXTRA=bad\n# export ANTHROPIC_API_KEY=ignored\nexport ANTHROPIC_AUTH_TOKEN=CANARY\n",
    );
    put(
        &fixture,
        ".profile",
        "OPENAI_BASE_URL=wrong-client\nexport ANTHROPIC_AUTH_TOKEN=CANARY\n",
    );
    put(
        &fixture,
        ".config/fish/config.fish",
        "set -gx CLAUDE_CONFIG_DIR CANARY\n",
    );
    put(
        &fixture,
        CLAUDE,
        r#"{"env":{"ANTHROPIC_API_KEY":"CANARY","unrelated":"CANARY"}}"#,
    );
    fixture.write_ok(&plain_catalog());
    let before = snapshot(fixture._temp.path());
    let check = inspect_in(&fixture.context);
    assert_eq!(check.config, ConfigStatus::Alloto);
    assert!(!check.config_changed && !check.incomplete);
    assert_eq!(check.login, LoginStatus::NotChecked);
    assert_eq!(
        check.overrides,
        [
            SettingOverride {
                source: OverrideSource::Client,
                name: "ANTHROPIC_API_KEY"
            },
            SettingOverride {
                source: OverrideSource::Shell,
                name: "ANTHROPIC_AUTH_TOKEN"
            },
            SettingOverride {
                source: OverrideSource::Shell,
                name: "CLAUDE_CONFIG_DIR"
            },
        ]
    );
    assert!(!format!("{check:?}").contains("CANARY"));
    assert_eq!(snapshot(fixture._temp.path()), before);

    put(
        &fixture,
        CLAUDE,
        r#"{"env":{"ANTHROPIC_BASE_URL":"CANARY"}}"#,
    );
    let changed = inspect_in(&fixture.context);
    assert_eq!(changed.config, ConfigStatus::Other);
    assert!(changed.config_changed);
    put(&fixture, CLAUDE, "not JSON CANARY");
    assert_eq!(inspect_in(&fixture.context).config, ConfigStatus::Invalid);
}

#[test]
fn codex_reports_the_address_separately_from_a_broken_list_or_profile() {
    let fixture = Fixture::new("codex");
    fixture.write_ok(&catalog());
    put(&fixture, LIST, "CANARY");
    put(
        &fixture,
        CONFIG,
        &format!(
            "profile = \"CANARY\"\n{}\n[profiles.CANARY]\nmodel = \"CANARY\"\n",
            fixture.text(CONFIG)
        ),
    );
    let check = inspect_in(&fixture.context);
    assert_eq!(check.config, ConfigStatus::Alloto);
    assert!(check.menu_broken && check.config_changed);
    assert_eq!(
        check.overrides,
        [SettingOverride {
            source: OverrideSource::Client,
            name: "profile"
        }]
    );
    assert!(!format!("{check:?}").contains("CANARY"));
}

#[test]
fn absent_baseline_removes_only_the_generated_file_and_requires_fresh_consent_after_an_edit() {
    let fixture = Fixture::new("claude-code");
    fixture.write_ok(&plain_catalog());
    let before = snapshot(fixture._temp.path());
    let preview = preview_in(&fixture.context, None).unwrap();
    assert_eq!(
        preview.changes(),
        [RestoreChange {
            action: RestoreAction::Remove,
            item: RestoreItem::Config
        }]
    );
    assert_eq!(snapshot(fixture._temp.path()), before);
    let mut settings = fixture.json(CLAUDE);
    settings["custom"] = json!("CANARY");
    put(&fixture, CLAUDE, &settings.to_string());
    assert_eq!(
        confirm_in(&fixture.context, &preview).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(fixture.json(CLAUDE), settings);
    let merged = preview_in(&fixture.context, None).unwrap();
    assert!(merged.changes().contains(&RestoreChange {
        action: RestoreAction::Keep,
        item: RestoreItem::OtherSettings
    }));
    assert!(merged.changes().contains(&RestoreChange {
        action: RestoreAction::Remove,
        item: RestoreItem::Field("env.ANTHROPIC_AUTH_TOKEN")
    }));
    assert!(!format!("{merged:?}").contains("CANARY"));
    settings["custom"] = json!("different CANARY");
    put(&fixture, CLAUDE, &settings.to_string());
    // The same public actions do not authorize a different set of bytes.
    let fresh = preview_in(&fixture.context, None).unwrap();
    assert_eq!(merged.changes(), fresh.changes());
    assert_eq!(
        confirm_in(&fixture.context, &merged).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert!(confirm_in(&fixture.context, &fresh).unwrap().results[0].undo_completed);
    let actual = fixture.json(CLAUDE);
    assert_eq!(actual["custom"], "different CANARY");
    assert!(actual["env"].get("ANTHROPIC_AUTH_TOKEN").is_none());
}

#[test]
fn restoring_identical_bytes_still_replaces_the_file_and_restores_its_mode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    for exact in [false, true] {
        let fixture = Fixture::new("claude-code");
        let original = r#"{"other":1}"#;
        put(&fixture, CLAUDE, original);
        let path = fixture.path(CLAUDE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        fixture.write_ok(&plain_catalog());
        let record = Store::for_context(&fixture.context)
            .load_record(&fixture.context.key())
            .unwrap()
            .unwrap();
        // The user has already put back the old bytes, but the file still
        // has the private mode that was applied when enabling Alloto.
        put(&fixture, CLAUDE, original);
        let before = std::fs::metadata(&path).unwrap();
        let preview = preview_in(
            &fixture.context,
            exact.then_some(record.mutation_id.as_str()),
        )
        .unwrap();
        assert_eq!(
            preview.changes(),
            [RestoreChange {
                action: RestoreAction::Restore,
                item: RestoreItem::Config,
            }]
        );
        let after_preview = std::fs::metadata(&path).unwrap();
        assert_eq!(after_preview.ino(), before.ino());
        assert_eq!(after_preview.mode() & 0o777, 0o600);
        assert_eq!(fixture.text(CLAUDE), original);
        assert!(confirm_in(&fixture.context, &preview).unwrap().results[0].undo_completed);
        let after = std::fs::metadata(&path).unwrap();
        assert_ne!(after.ino(), before.ino());
        assert_eq!(after.mode() & 0o777, 0o644);
        assert_eq!(fixture.text(CLAUDE), original);
    }
}

#[test]
fn codex_checks_only_the_presence_of_a_required_chatgpt_login_file() {
    let fixture = Fixture::new("codex");
    let auth = ".codex/auth.json";
    put(
        &fixture,
        auth,
        r#"{"auth_mode":"chatgpt","tokens":{"access_token":"login-CANARY"}}"#,
    );
    fixture.write_ok(&catalog());
    let before = inspect_in(&fixture.context);
    assert_eq!(before.login, LoginStatus::Unverified);
    assert!(!before.config_changed);
    put(&fixture, auth, "unparseable-CANARY");
    assert_eq!(inspect_in(&fixture.context), before);
    std::fs::remove_file(fixture.path(auth)).unwrap();
    let after = inspect_in(&fixture.context);
    assert_eq!(after.login, LoginStatus::FileMissing);
    assert!(!after.config_changed);
    assert!(!fixture.path(auth).exists());
    assert!(!format!("{after:?}").contains("CANARY"));

    let no_account = Fixture::new("codex");
    no_account.write_ok(&catalog());
    assert_eq!(
        inspect_in(&no_account.context).login,
        LoginStatus::NotChecked
    );
}

#[test]
fn codex_preview_protects_official_login_and_binds_an_exact_generation() {
    let fixture = Fixture::new("codex");
    let auth = ".codex/auth.json";
    let login = r#"{"auth_mode":"chatgpt","tokens":{"access_token":"login-CANARY"}}"#;
    let original = "model = \"model-CANARY\"\nuser_feature = true\n";
    put(&fixture, auth, login);
    put(&fixture, CONFIG, original);
    fixture.write_ok(&catalog());
    let store = Store::for_context(&fixture.context);
    let generation = store
        .load_record(&fixture.context.key())
        .unwrap()
        .unwrap()
        .mutation_id;
    let before = snapshot(fixture._temp.path());
    let exact = preview_in(&fixture.context, Some(&generation)).unwrap();
    assert!(exact.is_exact());
    let native = Target::native("codex").unwrap();
    assert!(exact.matches(&native, Some(&generation)));
    assert!(!exact.matches(&native, None));
    assert!(!exact.matches(&native, Some("older-generation")));
    assert!(!exact.matches(&Target::wsl("codex", "Debian").unwrap(), Some(&generation)));
    assert_eq!(snapshot(fixture._temp.path()), before);
    for (action, item) in [
        (RestoreAction::Keep, RestoreItem::Login),
        (RestoreAction::Remove, RestoreItem::ModelList),
        (
            RestoreAction::Remove,
            RestoreItem::Field("model_providers.alloto"),
        ),
        (RestoreAction::Restore, RestoreItem::Field("model")),
    ] {
        assert!(
            exact.changes().contains(&RestoreChange { action, item }),
            "{exact:?}"
        );
    }
    let visible = format!("{exact:?}");
    for secret in [
        "CANARY",
        "sk-alloto",
        "access_token",
        "auth.json",
        &generation,
    ] {
        assert!(!visible.contains(secret));
    }
    let newer = login.replace("login-CANARY", "replacement-CANARY");
    put(&fixture, auth, &newer);
    assert_eq!(
        confirm_in(&fixture.context, &exact).unwrap_err().code,
        ErrorCode::Conflict
    );
    let previous = preview_in(&fixture.context, None).unwrap();
    fixture.write_ok(&catalog());
    assert_eq!(
        confirm_in(&fixture.context, &previous).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        preview_in(&fixture.context, Some(&generation))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let generation = store
        .load_record(&fixture.context.key())
        .unwrap()
        .unwrap()
        .mutation_id;
    let fresh = preview_in(&fixture.context, Some(&generation)).unwrap();
    assert!(confirm_in(&fixture.context, &fresh).unwrap().results[0].undo_completed);
    assert_eq!(fixture.text(CONFIG), original);
    assert_eq!(fixture.text(auth), newer);
    assert!(!fixture.path(LIST).exists());
}

#[test]
fn an_exact_restore_cannot_silently_switch_to_merge_or_replace_a_damaged_backup() {
    let fixture = Fixture::new("codex");
    put(&fixture, CONFIG, "model = \"before\"\n");
    fixture.write_ok(&plain_catalog());
    let record = Store::for_context(&fixture.context)
        .load_record(&fixture.context.key())
        .unwrap()
        .unwrap();
    let exact = Some(record.mutation_id.as_str());
    let preview = preview_in(&fixture.context, exact).unwrap();
    let changed = format!("custom = 11\n{}", fixture.text(CONFIG));
    put(&fixture, CONFIG, &changed);
    assert_eq!(
        preview_in(&fixture.context, exact).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        confirm_in(&fixture.context, &preview).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert!(preview_in(&fixture.context, None).is_ok());
    let backup = record
        .files
        .iter()
        .find_map(FileRecord::backup_path)
        .unwrap();
    std::fs::remove_file(backup).unwrap();
    assert_eq!(
        preview_in(&fixture.context, None).unwrap_err().code,
        ErrorCode::RecoveryRequired
    );
    assert_eq!(fixture.text(CONFIG), changed);
}
