use std::cell::RefCell;
use std::rc::Rc;

#[path = "../src/ui/mod.rs"]
mod ui;

use ui::contract::{ClientId, ErrorCode, Issue, NetworkState, OutcomeStatus, Scope, Target};
use ui::copy::{ButtonLabel, Copy, Language, LanguageSetting, detect_system_language_from_env};
use ui::mock::{FakeCore, FakeStats, Scenario, fake_catalog, fake_status};
use ui::model::{KeyState, Screen, UiSession};

fn session_with_key(scenario: Scenario) -> (UiSession, Rc<RefCell<FakeStats>>) {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(scenario, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_key_input("sk-test-key");
    session
        .submit_key()
        .expect("full and partial-failure scenarios validate");
    (session, stats)
}

#[test]
fn system_language_follows_locale_with_lc_all_winning() {
    assert_eq!(
        detect_system_language_from_env(Some("zh_CN.UTF-8"), None, None),
        Language::Chinese
    );
    assert_eq!(
        detect_system_language_from_env(Some("zh-Hans"), Some("en_US.UTF-8"), None),
        Language::English
    );
    assert_eq!(
        detect_system_language_from_env(Some("en_US.UTF-8"), None, Some("zh_TW.UTF-8")),
        Language::Chinese
    );
    assert_eq!(
        detect_system_language_from_env(None, None, None),
        Language::English
    );
    assert_eq!(
        detect_system_language_from_env(Some("ZH_hans"), None, None),
        Language::Chinese
    );
}

#[test]
fn language_setting_overrides_then_returns_to_system() {
    let core = FakeCore::new(Scenario::Full);
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    assert_eq!(session.state.language, Language::Chinese);
    assert_eq!(session.state.language_setting, LanguageSetting::System);

    session.set_language_setting(LanguageSetting::English);
    assert_eq!(session.state.language, Language::English);
    session.set_language_setting(LanguageSetting::Chinese);
    assert_eq!(session.state.language, Language::Chinese);
    session.set_language_setting(LanguageSetting::System);
    assert_eq!(session.state.language, Language::Chinese);
}

#[test]
fn chinese_buttons_keep_english_and_append_chinese_in_parentheses() {
    for label in [
        ButtonLabel::Continue,
        ButtonLabel::ConfigureSelected,
        ButtonLabel::RestartClaudeDesktop,
        ButtonLabel::OpenCherryStudio,
        ButtonLabel::CheckForUpdates,
    ] {
        let chinese = label.text(Language::Chinese);
        assert!(chinese.starts_with(label.english()), "{chinese}");
        assert!(
            chinese.contains('（') && chinese.ends_with('）'),
            "missing Chinese suffix: {chinese}"
        );
        assert_eq!(label.text(Language::English), label.english());
    }

    let copy = Copy::new(Language::Chinese);
    for client in [
        ClientId::from_static("claude-desktop"),
        ClientId::from_static("codex"),
    ] {
        let name = copy.client_name(client);
        assert!(!name.contains('（'), "product name was suffixed: {name}");
    }
    assert_eq!(
        copy.client_name(ClientId::from_static("claude-desktop")),
        "Claude 桌面端"
    );
    assert_eq!(
        Copy::new(Language::English).client_name(ClientId::from_static("claude-desktop")),
        "Claude Desktop"
    );
}

#[test]
fn known_errors_are_chinese_only_and_always_have_a_next_step() {
    let copy = Copy::new(Language::Chinese);
    for code in ErrorCode::ALL
        .into_iter()
        .filter(|code| *code != ErrorCode::Unknown)
    {
        let issue = Issue::new(code)
            .with_detail("upstream English text that must not leak")
            .with_file(
                "C:\\Users\\张三\\AppData\\Roaming\\Codex\\config.toml",
                Some(42),
            );
        let error = copy.error(&issue);
        assert!(!error.title.is_empty(), "{code:?}");
        assert!(!error.guidance.is_empty(), "{code:?}");
        let combined = error.combined();
        assert!(
            !combined.contains(code.as_str()),
            "Chinese error leaked the wire code: {combined}"
        );
        assert!(
            !combined.contains("upstream English text"),
            "Chinese error leaked upstream English: {combined}"
        );
        assert!(error.original.is_none(), "{code:?}");

        let english = Copy::new(Language::English).error(&issue);
        assert!(!english.title.is_empty(), "{code:?}");
        assert!(!english.guidance.is_empty(), "{code:?}");
    }

    let invalid_config = copy.error(&Issue::new(ErrorCode::InvalidConfig).with_file(
        "~/Library/Application Support/Code/User/settings.json",
        Some(12),
    ));
    assert!(invalid_config.guidance.contains("settings.json"));
    assert!(invalid_config.guidance.contains("第 12 行"));

    let unknown = copy.error(&Issue::unknown("socket closed unexpectedly"));
    assert!(unknown.title.starts_with("未知错误："));
    assert!(unknown.title.contains("socket closed unexpectedly"));
}

#[test]
fn warnings_appear_on_both_the_list_and_results_screens() {
    let (mut session, _) = session_with_key(Scenario::Full);
    assert_eq!(session.state.screen, Screen::Clients);
    let list_warnings = session.visible_warnings();
    assert_eq!(list_warnings.len(), 2);
    assert!(
        list_warnings
            .iter()
            .any(|warning| warning.starts_with("Claude 桌面端："))
    );
    assert!(
        list_warnings
            .iter()
            .any(|warning| warning.starts_with("Codex："))
    );
    for warning in &list_warnings {
        assert!(warning.contains("桌面端看不到原来账号下的会话"));
        assert!(warning.contains("什么都不会删"));
    }

    session.configure().expect("configuration report");
    assert_eq!(session.state.screen, Screen::Results);
    let result_warnings = session.visible_warnings();
    assert_eq!(result_warnings.len(), 2);
    assert!(
        result_warnings
            .iter()
            .any(|warning| warning.starts_with("Claude 桌面端："))
    );
    assert!(
        result_warnings
            .iter()
            .any(|warning| warning.starts_with("Codex："))
    );

    let snapshot = session.text_snapshot();
    assert_eq!(
        snapshot
            .iter()
            .filter(|line| line.contains("什么都不会删"))
            .count(),
        2
    );
}

#[test]
fn default_list_hides_uninstalled_until_expanded() {
    let (mut session, _) = session_with_key(Scenario::Full);
    assert_eq!(session.installed_clients().len(), 8);
    assert_eq!(session.uninstalled_count(), 5);
    assert_eq!(session.visible_clients().len(), 8);

    let collapsed = session.text_snapshot();
    assert!(
        collapsed
            .iter()
            .any(|line| line.contains("另有 5 个未安装的客户端"))
    );
    assert!(
        collapsed
            .iter()
            .any(|line| line.contains("安装后点 Refresh（刷新）重新检测"))
    );
    assert!(collapsed.iter().any(|line| line.contains("已安装的客户端")));

    session.toggle_uninstalled();
    assert_eq!(session.visible_clients().len(), 13);
    let expanded = session.text_snapshot();
    assert!(expanded.iter().any(|line| line == "未安装"));
    assert!(
        expanded
            .iter()
            .any(|line| line.contains("WorkBuddy") && line.contains("未检测到安装"))
    );

    session.toggle_uninstalled();
    assert_eq!(session.visible_clients().len(), 8);
}

#[test]
fn empty_machine_start_state_explains_the_next_step_everywhere() {
    let core = FakeCore::new(Scenario::EmptyMachine);
    let mut session = UiSession::new(Box::new(core), Language::Chinese);

    let key = session.text_snapshot();
    assert!(key.iter().any(|line| line.contains("还没有填 Key")));
    assert!(key.iter().any(|line| line.contains("本预览不写系统钥匙串")));

    session.set_screen(Screen::Clients);
    let clients = session.text_snapshot();
    assert!(
        clients
            .iter()
            .any(|line| line.contains("没有检测到已安装的客户端"))
    );
    assert!(
        clients
            .iter()
            .any(|line| line.contains("先安装一个受支持的客户端"))
    );

    session.set_screen(Screen::Results);
    let results = session.text_snapshot();
    assert!(results.iter().any(|line| line.contains("还没有配置结果")));
    assert!(results.iter().any(|line| line.contains("先在客户端列表")));

    session.set_screen(Screen::Steps);
    let steps = session.text_snapshot();
    assert!(steps.iter().any(|line| line.contains("还没有可显示的 Key")));

    session.set_screen(Screen::Settings);
    let settings = session.text_snapshot();
    assert!(
        settings
            .iter()
            .any(|line| line.contains("还没有验证过的 Key"))
    );

    session.set_screen(Screen::Key);
    session.set_key_input("sk-test-key");
    session
        .submit_key()
        .expect("empty machine still has models");
    assert!(session.installed_clients().is_empty());
    assert_eq!(session.visible_clients().len(), 0);
    assert!(
        session.configure().is_none(),
        "no installed target selected"
    );
}

#[test]
fn network_failure_is_a_chinese_next_step_and_retry_fetches_again() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::NoNetwork, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_key_input("sk-test-key");
    let issue = session.submit_key().expect_err("offline");
    assert_eq!(issue.code, ErrorCode::Network);
    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(session.state.screen, Screen::Key);
    assert!(matches!(session.state.key_state, KeyState::Invalid(_)));
    assert!(session.state.catalog.is_none());

    let snapshot = session.text_snapshot();
    assert!(snapshot.iter().any(|line| line == "网络不通"));
    assert!(snapshot.iter().any(|line| line.contains("检查网络或代理")));
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("network is unreachable"))
    );

    session.submit_key().expect_err("offline retry still fails");
    assert_eq!(stats.borrow().fetch_calls, 2);
}

#[test]
fn one_fetch_validates_and_the_same_catalog_is_reused() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::Full, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_key_input("sk-test-key");
    session.submit_key().expect("valid key");
    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(session.state.screen, Screen::Clients);

    session.configure().expect("configured");
    assert_eq!(stats.borrow().fetch_calls, 1, "configure must not refetch");
    assert_eq!(stats.borrow().configure_calls, 1);
    let expected: Vec<String> = fake_catalog()
        .models
        .iter()
        .map(|model| model.id.clone())
        .collect();
    assert_eq!(stats.borrow().last_configure_catalog_model_ids, expected);
    assert!(!stats.borrow().last_configure_targets.is_empty());
}

#[test]
fn continuing_with_an_already_validated_key_does_not_fetch_again() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::Full, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_key_input("sk-test-key");
    session.submit_key().expect("valid key");
    assert_eq!(stats.borrow().fetch_calls, 1);

    session.set_screen(Screen::Key);
    session
        .submit_key()
        .expect("an existing in-memory key is enough");
    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(session.state.screen, Screen::Clients);
    assert_eq!(session.state.key_state, KeyState::Valid);
}

#[test]
fn results_distinguish_manual_steps_restart_confirmation_and_failures() {
    let (mut session, _) = session_with_key(Scenario::PartialFailure);
    session.configure().expect("report");

    let report = session.state.results.as_ref().expect("results");
    assert_eq!(report.failed_count(), 3);
    assert_eq!(report.manual_count(), 2);
    assert_eq!(report.configured_count(), 5);

    let codex = report
        .outcomes
        .iter()
        .find(|outcome| outcome.target.client.as_str() == "codex")
        .expect("codex outcome");
    assert_eq!(codex.status, OutcomeStatus::Failed);
    assert_eq!(
        codex.issue.as_ref().map(|issue| issue.code),
        Some(ErrorCode::PermissionDenied)
    );

    let cursor = report
        .outcomes
        .iter()
        .find(|outcome| outcome.target.client.as_str() == "cursor")
        .expect("cursor outcome");
    assert_eq!(cursor.status, OutcomeStatus::ManualSteps);
    assert!(
        session
            .copy()
            .result_next_step(cursor)
            .contains("View steps（查看步骤）")
    );

    let claude = report
        .outcomes
        .iter()
        .find(|outcome| outcome.target.client.as_str() == "claude-desktop")
        .expect("claude outcome");
    assert_eq!(claude.status, OutcomeStatus::NeedsRestart);

    let cherry = report
        .outcomes
        .iter()
        .find(|outcome| outcome.target.client.as_str() == "cherry-studio")
        .expect("cherry outcome");
    assert_eq!(cherry.status, OutcomeStatus::AwaitingConfirmation);

    let snapshot = session.text_snapshot();
    assert!(snapshot.iter().any(|line| line.contains("没有权限")));
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains("配置文件格式错误"))
    );
}

#[test]
fn undo_restores_the_target_without_another_fetch() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    session.configure().expect("report");
    let target = Target::native(ClientId::from_static("codex"));
    session.undo_target(target.clone());

    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(stats.borrow().undo_calls, 1);
    assert_eq!(stats.borrow().last_undo_targets, vec![target.clone()]);
    let outcome = session
        .state
        .results
        .as_ref()
        .expect("results")
        .outcome_for(&target)
        .expect("outcome");
    assert_eq!(outcome.status, OutcomeStatus::Undone);
    assert!(
        session
            .state
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("已恢复写入前的备份"))
    );
}

#[test]
fn stable_ids_scopes_and_error_codes_match_the_frozen_contract() {
    for code in [
        "invalid_key",
        "network",
        "no_models",
        "invalid_config",
        "file_busy",
        "permission_denied",
        "conflict",
        "unsafe_path",
        "unsupported_replace",
        "recovery_required",
        "unknown",
        "something_new",
    ] {
        let parsed = ErrorCode::from_code(code);
        if code == "something_new" {
            assert_eq!(parsed, ErrorCode::Unknown);
        } else {
            assert_eq!(parsed.as_str(), code);
        }
    }

    let report = fake_status(Scenario::Full);
    assert_eq!(report.network, NetworkState::Online);
    let claude_code = report
        .clients
        .iter()
        .find(|status| status.client.as_str() == "claude-code")
        .expect("claude code");
    assert!(claude_code.scopes.contains(&Scope::Native));
    assert!(claude_code.scopes.contains(&Scope::wsl("Ubuntu-22.04")));
    assert!(claude_code.scopes.contains(&Scope::wsl("Debian")));

    let (mut session, _) = session_with_key(Scenario::Full);
    let wsl_target = Target::wsl(ClientId::from_static("claude-code"), "Debian");
    assert!(session.is_scope_selected(&wsl_target));
    session.toggle_scope(wsl_target.clone());
    assert!(!session.is_scope_selected(&wsl_target));
    session.toggle_scope(wsl_target.clone());
    assert!(session.is_scope_selected(&wsl_target));
}

#[test]
fn screen_transitions_and_settings_language_work() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.set_steps_focus(ClientId::from_static("cline"));
    session.set_screen(Screen::Steps);
    assert_eq!(session.state.screen, Screen::Steps);
    let steps = session.text_snapshot();
    assert!(steps.iter().any(|line| line.contains("Base URL")));
    assert!(steps.iter().any(|line| line.contains("Cursor")));
    assert!(steps.iter().any(|line| line.contains("Cline")));

    session.back_to_results();
    assert_eq!(session.state.screen, Screen::Results);
    session.back_to_clients();
    assert_eq!(session.state.screen, Screen::Clients);

    session.set_screen(Screen::Settings);
    session.toggle_sync_new_models();
    assert!(!session.state.settings.sync_new_models);
    session.toggle_auto_update();
    assert!(!session.state.settings.auto_update);
    session.sync_models_now();
    assert!(session.state.settings.last_sync.is_some());
    session.check_for_updates();
    assert!(session.state.settings.notice.is_some());

    session.set_language_setting(LanguageSetting::English);
    let english = session.text_snapshot();
    assert!(english.iter().any(|line| line.contains("Settings")));
    let chinese = {
        session.set_language_setting(LanguageSetting::Chinese);
        session.text_snapshot()
    };
    assert!(chinese.iter().any(|line| line.contains("设置")));
}
