use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration as StdDuration;
use std::time::Instant;

#[path = "../src/ui/mod.rs"]
mod ui;

use alloto_core::install::{
    self, ClientInstall, Detection, ErrorCode as InstallErrorCode, Issue as InstallIssue,
    SCOPE_NATIVE,
};
use alloto_core::models as model_api;
use alloto_core::setup::ModelChoice;
use alloto_credentials::{ApiKey as StoredApiKey, CredentialError};
use ui::contract::{
    ApiKey, AvailableUpdate, Backup, BackupRef, Capabilities, Catalog, ClientId, ConfigureMethod,
    CoreApi, ErrorCode, InstallDetection, Issue, KeyValidation, KeyValidator, Model, NetworkState,
    OutcomeStatus, Report, Scope, Selection, StagedUpdate, Target, TargetOutcome,
    UpdateAvailability, UpdateBackend, UpdateCheck, UpdateProgress, ValidatedEndpoint,
};
use ui::copy::{
    ButtonLabel, Copy, CopyPlatform, Language, LanguageSetting, language_from_preferences,
};
use ui::credential_recovery::RecoveryReadKind;
use ui::credentials::{
    CredentialApi, CredentialJob, CredentialOutcome, KEY_MASK, KeyEditError, KeyEntryStatus,
    SyntheticCredentials,
};
use ui::mock::{
    DEMO_TOKEN, FakeCore, FakeStats, Scenario, fake_catalog, fake_status, preview_session,
};
use ui::model::{
    ContinueStep, DSH_CLIENT_ID, DSH_PREFERRED_MODEL, KeyState, ManualCopyUnavailable, ManualField,
    ModelKind, RowState, Screen, Tone, UiSession, UpdateGate, UpdateJob, UpdateState,
};
#[cfg(target_os = "macos")]
use ui::preferences::FilePreferences;
use ui::preferences::{PreferenceApi, SettingsPreferences, SyntheticPreferences};

/// Press the button of every client this build writes, from top to bottom.
fn write_all(session: &mut UiSession) -> Option<&Report> {
    let mut routed = false;
    for target in writable_targets(session) {
        routed |= session.write_target(&target).is_some();
    }
    session.state.results.as_ref().filter(|_| routed)
}

fn writable_targets(session: &UiSession) -> Vec<Target> {
    session
        .writable_clients()
        .into_iter()
        .flat_map(|status| {
            status.scopes.iter().map(|scope| Target {
                client: status.client,
                scope: scope.clone(),
            })
        })
        .filter(|target| session.is_setup_supported(target))
        .collect()
}

fn session_with_key(scenario: Scenario) -> (UiSession, Rc<RefCell<FakeStats>>) {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(scenario, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese)
        .with_preferences(Arc::new(SyntheticPreferences::default()))
        .with_update_backend(Arc::new(SyntheticUpdateBackend::supported()));
    session.set_test_key_input("sk-test-key");
    session
        .submit_key()
        .expect("full and partial-failure scenarios validate");
    (session, stats)
}

/// A simulated adapter with independent validation and status evidence.
struct WiredCore {
    inner: FakeCore,
    base_url: Rc<RefCell<Option<String>>>,
    status_network: Rc<Cell<NetworkState>>,
    validation_network: NetworkState,
    fail_fetch: Rc<Cell<bool>>,
    sync_mode: Rc<Cell<SyncMode>>,
    update_mode: Rc<Cell<UpdateMode>>,
    sync_calls: Rc<Cell<usize>>,
    update_calls: Rc<Cell<usize>>,
}

#[derive(Clone, Copy)]
enum SyncMode {
    /// A real successful sync reporting this time.
    Time(&'static str),
    /// The sync request failed.
    Fail,
}

#[derive(Clone, Copy)]
enum UpdateMode {
    /// The core reports that this version is current.
    UpToDate,
    /// A newer signed release is available.
    Available(&'static str),
    /// The check failed while offline.
    Network,
    /// The check failed for another reason.
    Permission,
}

impl WiredCore {
    fn new(scenario: Scenario, base_url: Option<&str>) -> Self {
        Self {
            inner: FakeCore::new(scenario),
            base_url: Rc::new(RefCell::new(base_url.map(str::to_owned))),
            status_network: Rc::new(Cell::new(NetworkState::Online)),
            validation_network: NetworkState::Online,
            fail_fetch: Rc::new(Cell::new(false)),
            sync_mode: Rc::new(Cell::new(SyncMode::Time("2026-12-19 10:20"))),
            update_mode: Rc::new(Cell::new(UpdateMode::UpToDate)),
            sync_calls: Rc::new(Cell::new(0)),
            update_calls: Rc::new(Cell::new(0)),
        }
    }
}

impl CoreApi for WiredCore {
    fn status(&self) -> Report {
        let mut report = self.inner.status();
        report.network = self.status_network.get();
        report
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        if self.fail_fetch.replace(false) {
            return Err(
                Issue::new(ErrorCode::Network).with_detail("simulated revalidation failure")
            );
        }
        let mut validation = self.inner.fetch_models(key)?;
        validation.endpoint = self
            .base_url
            .borrow()
            .clone()
            .map(|base_url| ValidatedEndpoint {
                base_url,
                network: self.validation_network,
            });
        Ok(validation)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn sync_models(&mut self) -> Result<Option<String>, Issue> {
        self.sync_calls.set(self.sync_calls.get() + 1);
        match self.sync_mode.get() {
            SyncMode::Time(time) => Ok(Some(time.to_owned())),
            SyncMode::Fail => Err(Issue::new(ErrorCode::Network)),
        }
    }

    fn check_update(&mut self) -> Result<Option<String>, Issue> {
        self.update_calls.set(self.update_calls.get() + 1);
        match self.update_mode.get() {
            UpdateMode::UpToDate => Ok(None),
            UpdateMode::Available(version) => Ok(Some(version.to_owned())),
            UpdateMode::Network => Err(Issue::new(ErrorCode::Network)),
            UpdateMode::Permission => Err(Issue::new(ErrorCode::PermissionDenied)),
        }
    }
}

/// A deterministic in-memory signed-update fixture. It never opens a socket,
/// reads a file, or starts a process; it records the exact steps the session
/// requested so the tests can prove checks, downloads, and restarts stay
/// separate and explicit.
#[derive(Default)]
struct SyntheticUpdateBackend {
    availability: UpdateAvailability,
    automatic_checks: bool,
    checks: Mutex<VecDeque<Result<UpdateCheck, Issue>>>,
    downloads: Mutex<VecDeque<Result<StagedUpdate, Issue>>>,
    restarts: Mutex<VecDeque<Result<(), Issue>>>,
    progress: Mutex<Vec<UpdateProgress>>,
    check_calls: AtomicUsize,
    download_calls: AtomicUsize,
    restart_calls: AtomicUsize,
}

impl SyntheticUpdateBackend {
    fn supported() -> Self {
        Self {
            availability: UpdateAvailability::Supported,
            automatic_checks: true,
            ..Self::default()
        }
    }

    /// A supported backend that only works on a click.
    fn explicit_only() -> Self {
        Self {
            availability: UpdateAvailability::Supported,
            automatic_checks: false,
            ..Self::default()
        }
    }

    fn unavailable() -> Self {
        Self::default()
    }

    fn with_check(mut self, result: Result<UpdateCheck, Issue>) -> Self {
        self.checks
            .get_mut()
            .expect("fixture queue")
            .push_back(result);
        self
    }

    fn with_download(mut self, result: Result<StagedUpdate, Issue>) -> Self {
        self.downloads
            .get_mut()
            .expect("fixture queue")
            .push_back(result);
        self
    }

    fn with_restart(mut self, result: Result<(), Issue>) -> Self {
        self.restarts
            .get_mut()
            .expect("fixture queue")
            .push_back(result);
        self
    }

    fn report_progress(&self, downloaded: u64, total: u64) -> UpdateProgress {
        let progress = UpdateProgress::new(downloaded, total);
        self.progress
            .lock()
            .expect("fixture progress")
            .push(progress);
        progress
    }

    fn progress_reports(&self) -> Vec<UpdateProgress> {
        self.progress.lock().expect("fixture progress").clone()
    }
}

impl UpdateBackend for SyntheticUpdateBackend {
    fn availability(&self) -> UpdateAvailability {
        self.availability
    }

    fn automatic_checks_supported(&self) -> bool {
        self.automatic_checks
    }

    fn check(&self) -> Result<UpdateCheck, Issue> {
        self.check_calls.fetch_add(1, Ordering::SeqCst);
        self.checks
            .lock()
            .expect("fixture checks")
            .pop_front()
            .unwrap_or(Ok(UpdateCheck::UpToDate))
    }

    fn download(
        &self,
        _update: &AvailableUpdate,
        progress: &mut dyn FnMut(UpdateProgress),
    ) -> Result<StagedUpdate, Issue> {
        self.download_calls.fetch_add(1, Ordering::SeqCst);
        // Report a normal attempt, an over-total value, and an unknown total.
        // The bounded type must clamp the middle value and leave zero total
        // indeterminate.
        progress(self.report_progress(5, 10));
        progress(self.report_progress(25, 10));
        progress(self.report_progress(0, 0));
        self.downloads
            .lock()
            .expect("fixture downloads")
            .pop_front()
            .unwrap_or(Ok(StagedUpdate {
                version: "1.4.0".to_owned(),
            }))
    }

    fn restart(&self, _staged: &StagedUpdate) -> Result<(), Issue> {
        self.restart_calls.fetch_add(1, Ordering::SeqCst);
        self.restarts
            .lock()
            .expect("fixture restarts")
            .pop_front()
            .unwrap_or(Ok(()))
    }
}

fn update_session(backend: Arc<SyntheticUpdateBackend>) -> UiSession {
    UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(Arc::new(SyntheticPreferences::default()))
        .with_update_backend(backend)
}

#[derive(Default)]
struct ClipboardStandIn {
    entries: Vec<String>,
}

impl ClipboardStandIn {
    fn write(&mut self, value: &str) {
        self.entries.push(value.to_owned());
    }
}

#[test]
fn system_language_is_the_first_supported_preferred_language() {
    use Language::{Chinese, De, English, Es, Fr, Ja, Ko, PtBr, ZhHant};
    for (preferred, expected) in [
        // Recorded shapes: macOS, Windows, and POSIX.
        (&["zh-Hans-CN", "en-CN"][..], Chinese),
        (&["en-CN", "zh-Hans-CN"], English),
        (&["zh-CN"], Chinese),
        (&["zh-Hant-TW"], ZhHant),
        (&["zh-TW-u-ca-chinese"], ZhHant),
        (&["ja-JP-x-test"], Ja),
        (&["zh-TW"], ZhHant),
        (&["zh_HK"], ZhHant),
        (&["zh-MO"], ZhHant),
        (&["zh-Hans-HK"], Chinese),
        (&["zh-Hant-CN"], ZhHant),
        (&["zh-SG"], Chinese),
        (&["ko-KR"], Ko),
        (&["es-MX"], Es),
        (&["pt_BR.UTF-8"], PtBr),
        (&["pt-PT"], PtBr),
        (&["de-AT"], De),
        (&["fr-FR", "de-DE"], Fr),
        (&["ja-JP", "zh-Hans-JP", "en-JP"], Ja),
        (&["ZH_hans"], Chinese),
        (&["zh_CN.UTF-8"], Chinese),
        (&["en-US"], English),
        // A language the app does not have is skipped, like the system does.
        (&["und", "zh-Hans-JP", "en-JP"], Chinese),
        (&["zz-ZZ", "und"], English),
        (&["zha-CN"], English),
        (&["C"], English),
        (&[], English),
    ] {
        assert_eq!(
            language_from_preferences(preferred),
            expected,
            "{preferred:?}"
        );
    }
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

fn is_cjk(c: char) -> bool {
    matches!(c, '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}')
}

/// True for `English（中文）`, the pattern removed from Alloto's own buttons.
fn has_english_word_with_chinese_parentheses(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    for (index, ch) in chars.iter().enumerate() {
        if *ch != '（' || index == 0 || !chars[index - 1].is_ascii_alphanumeric() {
            continue;
        }
        let mut cursor = index + 1;
        let mut has_chinese = false;
        while cursor < chars.len() && chars[cursor] != '）' {
            has_chinese |= is_cjk(chars[cursor]);
            cursor += 1;
        }
        if has_chinese {
            return true;
        }
    }
    false
}

#[test]
fn chinese_buttons_are_chinese_only_and_english_buttons_are_english_only() {
    // ButtonLabel::ALL is the regression guard: a button added later is checked
    // by this test as soon as it is listed there.
    for label in ButtonLabel::ALL {
        let chinese = label.text(Language::Chinese);
        assert_eq!(chinese, label.chinese(), "{label:?}");
        assert!(
            chinese.chars().any(is_cjk),
            "Chinese button has no Chinese text: {chinese}"
        );
        assert!(
            !chinese.contains('（') && !chinese.contains('）'),
            "Chinese button kept a parenthetical: {chinese}"
        );
        assert!(
            !has_english_word_with_chinese_parentheses(chinese),
            "Chinese button kept an English word: {chinese}"
        );

        let english = label.text(Language::English);
        assert_eq!(english, label.english(), "{label:?}");
        assert!(
            !english.chars().any(is_cjk),
            "English button contains Chinese: {english}"
        );
    }

    for (label, chinese) in [
        (ButtonLabel::Continue, "继续"),
        (ButtonLabel::Retry, "重试"),
        (ButtonLabel::ShowSteps, "查看步骤"),
        (ButtonLabel::Rescan, "重新检测"),
        (ButtonLabel::FilledIn, "我填好了"),
    ] {
        assert_eq!(label.text(Language::Chinese), chinese);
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
    let english = Copy::new(Language::English);
    assert_eq!(
        english.client_name(ClientId::from_static("claude-desktop")),
        "Claude Desktop"
    );
    // One file sets up both the app and the command line, except inside WSL,
    // which has no ChatGPT app.
    let codex = |scope| Target {
        client: ClientId::from_static("codex"),
        scope,
    };
    for (copy, name) in [
        (copy, "ChatGPT 客户端 / Codex"),
        (english, "ChatGPT app / Codex"),
    ] {
        assert_eq!(copy.backup_target_label(&codex(Scope::Native)), name);
        assert_eq!(
            copy.backup_target_label(&codex(Scope::wsl("Ubuntu"))),
            "Codex · WSL · Ubuntu"
        );
    }
}

#[test]
fn account_link_and_key_guidance_use_the_local_account_name() {
    use Language::*;
    for (language, link, account) in [
        (English, "My account", "your account"),
        (Chinese, "我的账户", "「我的账户」"),
        (ZhHant, "我的帳號", "「我的帳號」"),
        (Ja, "マイページ", "マイページ"),
        (Ko, "내 계정", "내 계정"),
        (Es, "Mi cuenta", "tu cuenta"),
        (PtBr, "Minha conta", "sua conta"),
        (De, "Mein Konto", "Ihrem Konto"),
        (Fr, "Mon compte", "votre compte"),
    ] {
        let copy = Copy::new(language);
        assert_eq!(copy.console_link(), link);
        let invalid = copy.key_problem(&Issue::new(ErrorCode::InvalidKey));
        let unavailable = copy.manual_copy_unavailable(ManualCopyUnavailable::KeyNotCopyable);
        for text in [invalid, unavailable.guidance] {
            assert!(text.contains(account), "{language:?}: {text}");
        }
    }
}

#[test]
fn formal_chinese_copy_drops_trial_wording_and_keeps_parentheses_for_third_party_terms() {
    let copy = Copy::new(Language::Chinese);
    let mut strings: Vec<String> = ButtonLabel::ALL
        .iter()
        .map(|label| label.text(Language::Chinese).to_owned())
        .collect();
    for screen in Screen::ALL {
        strings.push(copy.screen_title(screen).to_owned());
    }
    for client in ClientId::all() {
        strings.push(copy.client_name(client).to_owned());
        strings.push(copy.manual_title(client));
    }
    for scope in [Scope::Native, Scope::wsl("Ubuntu-22.04")] {
        strings.push(copy.scope_label(&scope));
    }
    for state in [
        RowState::NotWritten,
        RowState::Written,
        RowState::NeedsRestart,
        RowState::NeedsConfirmation,
        RowState::Failed,
    ] {
        strings.extend(copy.row_state(state).map(str::to_owned));
    }
    for state in [
        ui::model::UpdateState::Idle,
        ui::model::UpdateState::Unavailable,
        ui::model::UpdateState::Checking,
        ui::model::UpdateState::UpToDate,
        ui::model::UpdateState::NoCompatibleRelease,
        ui::model::UpdateState::Available("0.2.0".to_owned()),
        ui::model::UpdateState::Downloading {
            version: "0.2.0".to_owned(),
            progress: UpdateProgress::new(1, 2),
        },
        ui::model::UpdateState::Staged("0.2.0".to_owned()),
        ui::model::UpdateState::Restarting,
        ui::model::UpdateState::RestartRequested,
        ui::model::UpdateState::Failed(Issue::new(ErrorCode::Network)),
    ] {
        strings.push(copy.update_state(&state));
    }
    for setting in [
        LanguageSetting::System,
        LanguageSetting::English,
        LanguageSetting::Chinese,
    ] {
        strings.push(copy.language_setting_label(setting).to_owned());
    }
    for value in [
        copy.welcome_title(),
        copy.key_label(),
        copy.key_placeholder(),
        copy.remember_label(),
        copy.key_storage_heading(),
        copy.key_storage_system(),
        copy.key_storage_not_remembered(),
        copy.key_storage_still_saved(),
        copy.key_storage_session(),
        copy.key_storage_unavailable(),
        copy.windows_key_storage_note(),
        copy.key_continue_unsaved_warning(),
        copy.no_key_guidance(),
        copy.key_unavailable_guidance(),
        copy.models_heading(),
        copy.writing(),
        copy.reopen_client(),
        copy.write_again(),
        copy.client_changed_guidance(),
        copy.opencode_conflict(),
        copy.restart_client(ClientId::from_static("claude-desktop"), true),
        copy.restart_client(ClientId::from_static("codex"), true),
        copy.restart_client(ClientId::from_static("codex"), false),
        copy.write_failure(Some(&Issue::new(ErrorCode::NoModels)))
            .leak(),
        copy.confirm_in_client(),
        copy.zed_waiting_for_key(),
        copy.zed_paste_guidance(),
        copy.zed_undo_next_step(),
        copy.antigravity_before_replace(),
        copy.antigravity_admin_conflict(),
        copy.kimi_code_conflict(),
        copy.grok_build_conflict(),
        copy.zcode_lock_timeout(),
        copy.zcode_folder_missing(),
        copy.zcode_undo_entry_conflict(),
        copy.zcode_existing_provider_conflict(),
        copy.replaced_hint(ClientId::from_static("qwen-code")),
        copy.replaced_hint(ClientId::from_static("copilot-cli")),
        copy.replaced_hint(ClientId::from_static("grok-build")),
        copy.replaced_hint(ClientId::from_static("goose")),
        copy.replaced_hint(ClientId::from_static("strix")),
        copy.replaced_hint(ClientId::from_static("zcode")),
        copy.by_hand(),
        copy.unsupported_heading(),
        copy.claude_desktop_note(),
        copy.not_connected_guidance(),
        copy.configure_unavailable_guidance(),
        copy.undo_unavailable_guidance(),
        copy.undo_next_step(),
        copy.undo_next_step_with_chats(2).leak(),
        copy.restart_with_earlier_chats(true),
        copy.restart_with_earlier_chats(false),
        copy.earlier_chats(),
        copy.earlier_chats_count(2).leak(),
        copy.earlier_chats_stay(),
        copy.earlier_chats_move(),
        copy.earlier_chats_moved(3, 0, true).leak(),
        copy.earlier_chats_moved(3, 2, true).leak(),
        copy.earlier_chats_moved(3, 2, false).leak(),
        copy.earlier_chats_still_moved(2, true).leak(),
        copy.earlier_chats_still_moved(2, false).leak(),
        copy.earlier_chats_failed(),
        copy.undo_nothing_changed(),
        copy.sync_unavailable_guidance(),
        copy.settings_sync_failed(),
        copy.settings_sync_needs_key(),
        copy.settings_sync_running(),
        copy.settings_sync_busy(),
        copy.update_unavailable_guidance(),
        copy.settings_preferences_unavailable(),
        copy.settings_preferences_failed(),
        copy.network_guidance(),
        copy.empty_text(),
        copy.clients_no_detection(),
        copy.clients_partial(),
        copy.wsl_note(true),
        copy.wsl_note(false),
        copy.backups_heading(),
        copy.backup_empty(),
        copy.settings_update_heading(),
        copy.settings_auto_update(),
        copy.settings_language_heading(),
        copy.settings_version_heading(),
        copy.update_busy(),
        copy.update_download_not_ready(),
        copy.update_restart_not_ready(),
        copy.update_restart_succeeded(),
        copy.update_wait_for_key_write(),
        copy.update_wait_for_configure(),
        copy.wait_for_pending_request(),
        copy.update_retry_nothing(),
        &copy.update_restart_requested_for("1.2.3"),
        &copy.others_summary(4, 7),
        &copy.others_summary(0, 7),
        &copy.others_summary(4, 0),
        &copy.connection_status(true, 8),
        &copy.connection_status(false, 0),
        &copy.write_failure(None),
        &copy.write_failure(Some(&Issue::new(ErrorCode::PermissionDenied))),
    ] {
        strings.push(value.to_owned());
    }
    for reason in [
        ManualCopyUnavailable::DemoData,
        ManualCopyUnavailable::NoKey,
        ManualCopyUnavailable::NoCatalog,
        ManualCopyUnavailable::Offline,
        ManualCopyUnavailable::NotWired,
    ] {
        strings.push(copy.manual_copy_unavailable(reason).combined());
    }
    for code in ErrorCode::ALL
        .into_iter()
        .filter(|code| *code != ErrorCode::Unknown)
    {
        let error = copy.error(&Issue::new(code));
        strings.push(error.title);
        strings.push(error.guidance);
        strings.push(copy.key_problem(&Issue::new(code)));
        strings.push(copy.saved_key_guidance(&Issue::new(code)));
    }

    // The only allowed parentheses point at a third-party app's English UI.
    let third_party_terms = [
        "Settings（设置）",
        "Models（模型）",
        "LLM Providers（模型服务商）",
        "Override OpenAI Base URL（覆盖 OpenAI 基础地址）",
        "API Provider（接口类型）",
        "API Provider（API 提供商）",
        "OpenAI Compatible（兼容 OpenAI）",
        "Base URL（基础地址）",
        "Advanced（高级）",
        "Custom Model（自定义模型）",
        "Providers（提供商）",
        "Use custom（使用自定义）",
        "Individual plan（个人版）",
        "Add custom model...（添加自定义模型）",
        "Custom（自定义）",
        "Provider（服务商）",
        "Model（模型）",
    ];
    for text in &strings {
        for forbidden in ["试运行", "预览", "假数据", "本预览", "模拟"] {
            assert!(
                !text.contains(forbidden),
                "formal copy still contains {forbidden}: {text}"
            );
        }
        let mut stripped = text.clone();
        for term in third_party_terms {
            stripped = stripped.replace(term, "");
        }
        assert!(
            !has_english_word_with_chinese_parentheses(&stripped),
            "formal copy kept an English button word: {text}"
        );
    }

    let steps = manual_step_text(copy);
    for step in &steps {
        let mut stripped = step.clone();
        for term in third_party_terms {
            stripped = stripped.replace(term, "");
        }
        assert!(
            !stripped.contains('（'),
            "step kept an unexplained parenthetical: {step}"
        );
    }
    let steps = steps.join(" ");
    for term in [
        "Settings（设置）",
        "Models（模型）",
        "API Provider（接口类型）",
        "OpenAI Compatible（兼容 OpenAI）",
        "Advanced（高级）",
        "Custom Model（自定义模型）",
        "Providers（提供商）",
        "API Provider（API 提供商）",
        "Use custom（使用自定义）",
        "Individual plan（个人版）",
        "Add custom model...（添加自定义模型）",
        "Custom（自定义）",
        "Provider（服务商）",
        "Model（模型）",
    ] {
        assert!(steps.contains(term), "missing third-party term: {term}");
    }
}

/// The instructions for every client that is filled in by hand.
fn manual_step_text(copy: Copy) -> Vec<String> {
    ["cursor", "cline", "openhands", "zoo-code", "qoder"]
        .into_iter()
        .flat_map(|client| copy.manual_steps(ClientId::from_static(client)))
        .map(|(text, _)| text.to_owned())
        .collect()
}

#[test]
fn wsl_copy_says_whether_a_distribution_is_changed() {
    for language in [Language::Chinese, Language::English] {
        let copy = Copy::new(language);
        assert_ne!(copy.wsl_note(true), copy.wsl_note(false));
        assert!(!copy.wsl_note(false).contains("一并配置"));
        assert!(!copy.wsl_note(false).contains("also configures"));
        assert!(!copy.wsl_note(false).contains("wsl.localhost"));
    }
}

#[test]
fn inventory_copy_never_promises_a_complete_list() {
    for language in [Language::Chinese, Language::English] {
        let copy = Copy::new(language);
        for text in [
            copy.empty_note().to_owned(),
            copy.clients_no_detection().to_owned(),
            copy.clients_partial().to_owned(),
            copy.others_summary(4, 5),
        ] {
            let lower = text.to_lowercase();
            for forbidden in ["完整名单", "所有客户端", "full list", "every client"] {
                assert!(!lower.contains(forbidden), "{forbidden}: {text}");
            }
        }
    }
    assert!(
        Copy::new(Language::Chinese)
            .clients_partial()
            .contains("可能不完整")
    );
    assert!(
        Copy::new(Language::English)
            .clients_partial()
            .contains("may be incomplete")
    );
}

#[test]
fn demo_label_is_the_only_trial_copy_left() {
    let chinese = Copy::new(Language::Chinese);
    assert_eq!(chinese.demo_data_badge(), "演示数据");
    assert_eq!(Copy::new(Language::English).demo_data_badge(), "Demo data");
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
fn claude_desktop_gets_one_note_about_its_account() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let copy = session.copy();
    let count = |session: &UiSession, note: &str| {
        session
            .text_snapshot()
            .iter()
            .filter(|line| line.as_str() == note)
            .count()
    };
    let note = copy.claude_desktop_note();
    assert_eq!(count(&session, note), 0, "nobody misses a chat yet");
    write_all(&mut session).expect("configuration report");
    assert_eq!(count(&session, note), 1);
    session.set_screen(Screen::Settings);
    assert_eq!(count(&session, note), 0);
    session.set_screen(Screen::Clients);
    session.undo_all();
    assert_eq!(count(&session, note), 0);
}

#[test]
fn the_list_groups_clients_by_what_can_be_done_with_them() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let ids = |clients: Vec<&ui::contract::ClientStatus>| -> Vec<&'static str> {
        clients
            .into_iter()
            .map(|status| status.client.as_str())
            .collect()
    };
    assert_eq!(
        ids(session.writable_clients()),
        [
            "claude-desktop",
            "claude-code",
            "codex",
            "opencode",
            "kilo-code",
            "cherry-studio"
        ]
    );
    assert_eq!(
        ids(session.manual_clients()),
        ["cursor", "cline", "openhands", "zoo-code", "qoder"]
    );
    assert_eq!(session.unsupported_clients().len(), 0);
    assert_eq!(session.uninstalled_count(), 16);
    assert_eq!(session.others_count(), 16);

    let closed = session.text_snapshot();
    assert!(closed.iter().any(|line| line == "另外 16 个没有检测到"));
    assert!(closed.iter().any(|line| line == "Cherry Studio — 启用"));
    assert!(closed.iter().any(|line| line == "Claude Code — 启用"));
    assert!(closed.iter().any(|line| line == "Cursor — 需要手动填写"));
    for name in ["OpenHands", "Zoo Code", "Qoder"] {
        assert!(
            closed
                .iter()
                .any(|line| line == &format!("{name} — 需要手动填写")),
            "missing manual row {name}"
        );
    }
    assert!(!closed.iter().any(|line| line == "WorkBuddy"));

    session.toggle_others();
    let open = session.text_snapshot();
    for name in [
        "WorkBuddy",
        "DeepSeek Harness",
        "pi",
        "Qwen Code",
        "Copilot CLI",
        "Antigravity",
        "Zed",
        "Kimi Code",
        "Grok Build",
        "oh-my-pi",
        "Goose",
        "ZCode",
    ] {
        assert!(open.iter().any(|line| line == name), "missing {name}");
    }

    session.toggle_others();
    assert_eq!(session.text_snapshot(), closed);
}

#[test]
fn batch_four_manual_clients_are_steps_and_cherry_studio_is_automatic() {
    let (session, _) = session_with_key(Scenario::Full);
    let method = |id: &'static str| {
        let status = session
            .status_for(ClientId::from_static(id))
            .unwrap_or_else(|| panic!("{id} row"));
        session.client_method(status)
    };
    for id in ["openhands", "zoo-code", "qoder"] {
        let client = ClientId::from_static(id);
        assert_eq!(method(id), ConfigureMethod::Steps, "{id}");
        assert!(
            !session.is_setup_supported(&Target::native(client)),
            "{id} is never an automatic target"
        );
        assert_eq!(
            session.copy().manual_steps(client).len(),
            3,
            "{id} keeps the three manual steps"
        );
    }
    let cherry = Target::native(ClientId::from_static("cherry-studio"));
    assert_eq!(method("cherry-studio"), ConfigureMethod::AutomaticRestart);
    assert!(session.is_setup_supported(&cherry));
}

#[test]
fn cherry_studio_sets_up_and_undoes_without_handing_off_the_key() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let cherry = Target::native(ClientId::from_static("cherry-studio"));
    assert_eq!(session.write_label(&cherry), Some(ButtonLabel::Replace));
    assert!(session.can_write(&cherry));
    assert_eq!(
        row_text(&session, &cherry).as_deref(),
        Some(session.copy().cherry_before())
    );
    session.write_target(&cherry).expect("setup");
    assert_eq!(stats.borrow().last_configure_targets, vec![cherry.clone()]);
    assert_eq!(session.row_state(&cherry), RowState::NeedsRestart);
    assert!(session.can_undo(&cherry));
    assert!(!session.copy_key(&cherry, |_| panic!("no key handoff")));
    session.undo_target(cherry.clone());
    assert_eq!(session.row_state(&cherry), RowState::NotWritten);
    assert!(!session.can_undo(&cherry));
    assert_eq!(
        row_text(&session, &cherry).as_deref(),
        Some(session.copy().cherry_undone())
    );
}

#[test]
fn cherry_studio_undo_survives_rescan_without_a_database_backup() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let cherry = Target::native(ClientId::from_static("cherry-studio"));
    session.write_target(&cherry).expect("setup");
    assert!(
        session
            .state
            .results
            .as_ref()
            .unwrap()
            .outcome_for(&cherry)
            .unwrap()
            .backup
            .is_none()
    );
    session.state.results = None;
    session.rescan();
    assert!(session.can_undo(&cherry));
    session.undo_target(cherry.clone());
    assert!(!session.can_undo(&cherry));
}

#[test]
fn cherry_studio_failure_explains_what_to_check_without_exposing_private_details() {
    use alloto_core::setup::IssueReason;
    let (mut session, _) = session_with_key(Scenario::Full);
    let cherry = Target::native(ClientId::from_static("cherry-studio"));
    for (code, reason, hint) in [
        (ErrorCode::FileBusy, IssueReason::CherryRunning, "托盘"),
        (
            ErrorCode::InvalidConfig,
            IssueReason::CherryLayout,
            "2.2.12",
        ),
        (ErrorCode::Conflict, IssueReason::CherryConflict, "服务商"),
        (
            ErrorCode::RecoveryRequired,
            IssueReason::CherryCommitted,
            "数据库已更新",
        ),
    ] {
        let mut issue = Issue::new(code).with_detail("sensitive-fixture");
        issue.reason = Some(reason);
        let mut report = session.state.status.clone();
        report.outcomes = vec![TargetOutcome {
            target: cherry.clone(),
            status: OutcomeStatus::Failed,
            issue: Some(issue),
            backup: None,
            note: None,
            can_undo: false,
        }];
        session.state.results = Some(report);
        let text = row_text(&session, &cherry).unwrap();
        assert!(text.contains(hint));
        assert!(!text.contains("sensitive-fixture"));
        assert!(!session.can_undo(&cherry));
    }
}

#[test]
fn cherry_studio_needs_a_connection_and_an_installed_native_target() {
    let cherry = Target::native(ClientId::from_static("cherry-studio"));
    let (core, _) = BatchTwoCore::new(&["cherry-studio"], &[], None);
    let session = UiSession::new(Box::new(core), Language::Chinese);
    assert!(!session.can_write(&cherry));
    let (absent, _) = batch_two_session(&["zed"], &[], ZED_CATALOG);
    assert!(!absent.can_write(&cherry));
    let (connected, _) = session_with_key(Scenario::Full);
    assert!(!connected.can_write(&Target::wsl(cherry.client, "Ubuntu")));
}

#[test]
fn empty_machine_start_state_explains_the_next_step_everywhere() {
    let core = FakeCore::new(Scenario::EmptyMachine);
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    let copy = session.copy();

    let key = session.text_snapshot();
    for line in copy.paste_steps().into_iter().flatten() {
        assert!(key.iter().any(|text| text == line), "{line}");
    }

    session.set_screen(Screen::Clients);
    let clients = session.text_snapshot();
    assert!(
        clients
            .iter()
            .any(|line| { line == copy.empty_text() || line == copy.clients_no_detection() })
    );

    session.set_screen(Screen::Steps);
    let steps = session.text_snapshot();
    assert!(
        steps.iter().any(|line| line.contains("请先登录")),
        "{steps:?}"
    );

    session.set_screen(Screen::Settings);
    let settings = session.text_snapshot();
    assert!(settings.iter().any(|line| line == "未连接"));

    session.set_screen(Screen::Key);
    session.set_test_key_input("sk-test-key");
    session
        .submit_key()
        .expect("empty machine still has models");
    assert!(session.installed_clients().is_empty());
    assert_eq!(session.uninstalled_count(), 27);
    assert!(
        write_all(&mut session).is_none(),
        "no installed target selected"
    );

    session.toggle_others();
    let expanded = session.text_snapshot();
    for client in [
        "Claude Code",
        "Claude 桌面端",
        "ChatGPT 客户端 / Codex",
        "OpenCode",
        "Kilo Code",
        "Cline",
        "Cursor",
        "Cherry Studio",
        "OpenClaw",
        "Hermes Agent",
        "CodeBuddy",
        "WorkBuddy",
        "DeepSeek Harness",
        "pi",
        "Qwen Code",
        "Copilot CLI",
        "Antigravity",
        "Zed",
        "Kimi Code",
        "Grok Build",
        "oh-my-pi",
        "Goose",
        "OpenHands",
        "Zoo Code",
        "Qoder",
        "Strix",
        "ZCode",
    ] {
        assert!(
            expanded.iter().any(|line| line == client),
            "missing expanded name: {client}"
        );
    }
}

#[test]
fn network_failure_is_a_chinese_next_step_and_retry_fetches_again() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::NoNetwork, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.mark_preview(true);
    session.set_test_key_input("sk-test-key");
    let issue = session.submit_key().expect_err("offline");
    assert_eq!(issue.code, ErrorCode::Network);
    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(session.state.screen, Screen::Key);
    assert!(matches!(session.state.key_state, KeyState::Invalid(_)));
    assert!(session.state.catalog.is_none());

    let snapshot = session.text_snapshot();
    assert!(snapshot.iter().any(|line| line.contains("--scenario full")));
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("network is unreachable"))
    );
    assert!(!snapshot.iter().any(|line| line.contains("Retry")));

    session.submit_key().expect_err("offline retry still fails");
    assert_eq!(stats.borrow().fetch_calls, 2);
}

#[test]
fn one_fetch_validates_and_the_same_catalog_is_reused() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::Full, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("valid key");
    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(session.state.screen, Screen::Clients);

    write_all(&mut session).expect("configured");
    assert_eq!(stats.borrow().fetch_calls, 1, "configure must not refetch");
    assert_eq!(stats.borrow().configure_calls, 6, "one for each client");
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
    session.set_test_key_input("sk-test-key");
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
fn results_show_only_the_supported_preview_rows() {
    let (mut session, _) = session_with_key(Scenario::PartialFailure);
    write_all(&mut session).expect("report");

    let report = session.state.results.as_ref().expect("results");
    assert_eq!(report.failed_count(), 2);
    assert_eq!(report.manual_count(), 0);
    assert_eq!(report.configured_count(), 4);
    assert_eq!(report.stats().awaiting, 0);

    let codex = report
        .outcomes
        .iter()
        .find(|outcome| outcome.target.client.as_str() == "codex")
        .expect("codex outcome");
    assert_eq!(codex.status, OutcomeStatus::Failed);
    assert!(!codex.can_undo);
    assert_eq!(
        codex.issue.as_ref().map(|issue| issue.code),
        Some(ErrorCode::PermissionDenied)
    );

    let kilo_code = report
        .outcomes
        .iter()
        .find(|outcome| outcome.target.client.as_str() == "kilo-code")
        .expect("kilo-code outcome");
    assert_eq!(kilo_code.status, OutcomeStatus::Failed);
    assert!(!kilo_code.can_undo);
    assert_eq!(
        kilo_code.issue.as_ref().map(|issue| issue.code),
        Some(ErrorCode::InvalidConfig)
    );

    for client in ["cursor", "cline", "openhands", "zoo-code", "qoder"] {
        assert!(
            report
                .outcomes
                .iter()
                .all(|outcome| outcome.target.client.as_str() != client),
            "{client} is not a supported preview target and must never route"
        );
    }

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
    write_all(&mut session).expect("report");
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
    assert!(session.state.notice.is_none());
    assert_eq!(
        row_text(&session, &target).as_deref(),
        Some(session.copy().undo_next_step()),
        "the row says what is left to do"
    );
}

/// A connected session on a computer with five earlier Codex chats, and the
/// number of them Codex has open.
fn session_with_earlier_chats(open: usize) -> (UiSession, Rc<Cell<usize>>) {
    let open = Rc::new(Cell::new(open));
    let core = FakeCore::new(Scenario::Full).with_earlier_chats(5, open.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.use_demo_token().expect("demo token");
    (session, open)
}

/// The line under a client's name.
fn row_text(session: &UiSession, target: &Target) -> Option<String> {
    let status = session.status_for(target.client).expect("a listed client");
    session.row_detail(status, target).map(|(_, text)| text)
}

fn earlier_chats_text(session: &UiSession) -> String {
    let (count, _, text) = session.earlier_chats_option().expect("the option is shown");
    assert_eq!(count, 5);
    text
}

#[test]
fn earlier_codex_chats_stay_unless_the_user_asks() {
    let (mut session, _) = session_with_earlier_chats(0);
    let copy = session.copy();
    assert!(!session.earlier_chats_on());
    write_all(&mut session).expect("report");
    assert_eq!(earlier_chats_text(&session), copy.earlier_chats_stay());
    session.undo_all();
    let codex = Target::native(ClientId::from_static("codex"));
    assert_eq!(
        row_text(&session, &codex).as_deref(),
        Some(copy.undo_next_step())
    );

    // Without earlier chats there is nothing to choose.
    let (session, _) = session_with_key(Scenario::Full);
    assert!(session.earlier_chats_option().is_none());
}

#[test]
fn earlier_codex_chats_follow_a_write_and_its_undo() {
    let (mut session, open) = session_with_earlier_chats(2);
    let copy = session.copy();
    session.toggle_earlier_chats();
    assert_eq!(earlier_chats_text(&session), copy.earlier_chats_move());
    assert!(
        !session.earlier_chats_waiting(),
        "nothing moves before a write"
    );

    write_all(&mut session).expect("report");
    assert_eq!(
        earlier_chats_text(&session),
        copy.earlier_chats_moved(3, 2, true)
    );
    assert!(session.earlier_chats_waiting());
    assert!(!session.sync_earlier_chats(), "they are still open");
    open.set(0);
    assert!(session.sync_earlier_chats());
    assert_eq!(
        earlier_chats_text(&session),
        copy.earlier_chats_moved(5, 0, true)
    );
    assert!(!session.earlier_chats_waiting());

    open.set(1);
    let codex = Target::native(ClientId::from_static("codex"));
    session.undo_target(codex.clone());
    assert_eq!(
        row_text(&session, &codex),
        Some(copy.undo_next_step_with_chats(4))
    );
    assert_eq!(
        earlier_chats_text(&session),
        copy.earlier_chats_still_moved(1, true)
    );
    open.set(0);
    assert!(session.sync_earlier_chats());
    assert_eq!(
        row_text(&session, &codex),
        Some(copy.undo_next_step_with_chats(5)),
        "the last one counts too"
    );
    assert_eq!(earlier_chats_text(&session), copy.earlier_chats_move());

    // Another client's undo and write leave what this row says alone, and the
    // next write to Codex starts over.
    let claude = Target::native(ClientId::from_static("claude-code"));
    session.undo_target(claude.clone());
    session.write_target(&claude).expect("report");
    assert_eq!(
        row_text(&session, &codex),
        Some(copy.undo_next_step_with_chats(5))
    );
    session.write_target(&codex).expect("report");
    session.undo_target(codex.clone());
    assert_eq!(
        row_text(&session, &codex),
        Some(copy.undo_next_step_with_chats(5)),
        "not ten"
    );
}

#[test]
fn earlier_codex_chats_change_at_once_while_codex_is_on_alloto() {
    let (mut session, _) = session_with_earlier_chats(0);
    let copy = session.copy();
    write_all(&mut session).expect("report");
    session.toggle_earlier_chats();
    assert_eq!(
        earlier_chats_text(&session),
        copy.earlier_chats_moved(5, 0, true)
    );
    assert!(
        session
            .write_label(&Target::native(ClientId::from_static("codex")))
            .is_none(),
        "it is not another write"
    );
    session.toggle_earlier_chats();
    assert_eq!(earlier_chats_text(&session), copy.earlier_chats_stay());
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
    assert!(
        !session.is_setup_supported(&wsl_target),
        "the synthetic WSL scope is listed but never writable"
    );
    assert!(session.write_target(&wsl_target).is_none());
    assert_eq!(session.row_state(&wsl_target), RowState::NotWritten);
}

#[test]
fn screen_transitions_and_settings_language_work() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.set_steps_focus(ClientId::from_static("cline"));
    session.set_screen(Screen::Steps);
    assert_eq!(session.state.screen, Screen::Steps);
    let steps = session.text_snapshot();
    assert!(steps.iter().any(|line| line.contains("没有服务地址")));
    assert!(!steps.iter().any(|line| line.starts_with("Base URL:")));
    assert!(steps.iter().any(|line| line == "手动配置 Cline"));

    session.back_to_clients();
    assert_eq!(session.state.screen, Screen::Clients);
    write_all(&mut session).expect("supported report");
    session.open_steps(ClientId::from_static("cline"));
    session.back_to_clients();
    assert_eq!(session.state.screen, Screen::Clients);

    session.set_screen(Screen::Settings);
    session.toggle_sync_new_models();
    assert!(session.state.settings.sync_new_models);
    session.toggle_auto_update();
    assert!(!session.state.settings.auto_update);
    let _ = session.sync_models_now();
    assert!(session.state.settings.last_sync.is_some());

    session.set_language_setting(LanguageSetting::English);
    let english = session.text_snapshot();
    assert!(english.iter().any(|line| line.contains("Settings")));
    let chinese = {
        session.set_language_setting(LanguageSetting::Chinese);
        session.text_snapshot()
    };
    assert!(chinese.iter().any(|line| line.contains("设置")));
}

#[test]
fn manual_steps_return_to_the_client_list() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let cursor = ClientId::from_static("cursor");
    session.open_steps(cursor);
    assert_eq!(session.state.screen, Screen::Steps);
    assert_eq!(session.steps_client(), cursor);
    session.back_to_clients();
    assert_eq!(session.state.screen, Screen::Clients);

    write_all(&mut session).expect("supported report");
    assert_eq!(
        session.state.screen,
        Screen::Clients,
        "a write reports in the list it was started from"
    );
    session.open_steps(cursor);
    session.back_to_clients();
    assert_eq!(session.state.screen, Screen::Clients);
    assert!(session.state.results.is_some(), "the report is still there");
}

#[test]
fn settings_sync_and_update_only_show_real_results_and_trigger_requests() {
    let core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
    let sync_mode = core.sync_mode.clone();
    let update_mode = core.update_mode.clone();
    let sync_calls = core.sync_calls.clone();
    let update_calls = core.update_calls.clone();
    let mut session = UiSession::new(Box::new(core), Language::Chinese)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    session.set_screen(Screen::Settings);

    // A manual sync is a real request to the core and records only what it
    // returns.
    assert_eq!(session.state.settings.last_sync, None);
    let _ = session.sync_models_now();
    assert_eq!(sync_calls.get(), 1, "the click must reach the service");
    assert_eq!(
        session.state.settings.last_sync.as_deref(),
        Some("2026-12-19 10:20")
    );

    // A failed sync keeps the last successful time and never invents a new one.
    sync_mode.set(SyncMode::Fail);
    let _ = session.sync_models_now();
    assert_eq!(sync_calls.get(), 2);
    assert_eq!(
        session.state.settings.last_sync.as_deref(),
        Some("2026-12-19 10:20"),
        "a failed sync must not advance or clear the last success"
    );
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("没能刷新模型"))
    );

    // Offline and permission failures are failures, never "up to date".
    update_mode.set(UpdateMode::Network);
    session.check_for_updates();
    assert_eq!(update_calls.get(), 1);
    assert!(matches!(
        session.state.settings.update,
        UpdateState::Failed(ref issue) if issue.code == ErrorCode::Network
    ));
    assert_ne!(session.state.settings.update, UpdateState::UpToDate);

    update_mode.set(UpdateMode::Permission);
    session.check_for_updates();
    assert_eq!(update_calls.get(), 2);
    assert!(matches!(
        session.state.settings.update,
        UpdateState::Failed(ref issue) if issue.code == ErrorCode::PermissionDenied
    ));

    // Only a successful check reports current or names a real version.
    update_mode.set(UpdateMode::UpToDate);
    session.check_for_updates();
    assert_eq!(update_calls.get(), 3);
    assert_eq!(session.state.settings.update, UpdateState::UpToDate);

    update_mode.set(UpdateMode::Available("0.5.1"));
    session.check_for_updates();
    assert_eq!(update_calls.get(), 4);
    assert_eq!(
        session.state.settings.update,
        UpdateState::Available("0.5.1".to_owned())
    );
    assert!(session.update_text().contains("0.5.1"));
}

#[test]
fn manual_update_check_download_and_restart_stay_separate_and_explicit() {
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.4.0".to_owned(),
            })))
            .with_download(Ok(StagedUpdate {
                version: "1.4.0".to_owned(),
            })),
    );
    let mut session = update_session(Arc::clone(&backend));
    session.set_screen(Screen::Settings);

    // Opening Settings or constructing the session starts nothing.
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);
    assert_eq!(session.state.settings.update, UpdateState::Idle);

    // A manual check is one explicit action and downloads nothing.
    let job = session
        .begin_update_check()
        .expect("supported backend starts a check");
    let check_attempt = job.attempt();
    assert_eq!(session.state.settings.update, UpdateState::Checking);
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Available("1.4.0".to_owned())
    );
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.download_calls.load(Ordering::SeqCst),
        0,
        "a check never requests an artifact"
    );
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);

    // The confirmed download reports bounded progress. A value over the total
    // is clamped and a zero total stays indeterminate.
    let job = session
        .begin_update_download()
        .expect("an Available result can be downloaded");
    let attempt = job.attempt();
    assert!(matches!(
        session.state.settings.update,
        UpdateState::Downloading { progress, .. } if progress == UpdateProgress::default()
    ));
    assert!(session.apply_update_progress(attempt, UpdateProgress::new(7, 10)));
    // A report from any other attempt (here, the earlier check) is stale and
    // changes nothing.
    assert!(!session.apply_update_progress(check_attempt, UpdateProgress::new(1, 10)));
    assert!(matches!(
        session.state.settings.update,
        UpdateState::Downloading { progress, .. } if progress.downloaded() == 7
    ));
    assert!(matches!(
        session.state.settings.update,
        UpdateState::Downloading { progress, .. } if progress.downloaded() == 7 && progress.total() == 10
    ));
    let outcome = job.execute_with_progress(|_| {});
    assert_eq!(
        backend.progress_reports(),
        vec![
            UpdateProgress::new(5, 10),
            UpdateProgress::new(10, 10),
            UpdateProgress::new(0, 0),
        ]
    );
    assert!(session.apply_update_outcome(outcome));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.4.0".to_owned())
    );
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.restart_calls.load(Ordering::SeqCst),
        0,
        "a staged update never restarts by itself"
    );

    // Only the explicit restart action reaches the backend.
    let job = session
        .begin_update_restart()
        .expect("a staged update can be restarted into");
    assert_eq!(session.state.settings.update, UpdateState::Restarting);
    assert!(session.apply_update_outcome(job.execute()));
    // Acceptance means a restart was requested, never that the app is current.
    assert_eq!(session.state.settings.update, UpdateState::RestartRequested);
    assert_ne!(session.state.settings.update, UpdateState::UpToDate);
    assert!(session.update_restart_requested());
    assert_eq!(session.update_handoff_version(), Some("1.4.0"));
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 1);

    // Nothing starts after an accepted restart in the same run.
    assert!(!session.leave_update_for_later());
    assert!(session.begin_update_check().is_none());
    assert!(session.begin_update_download().is_none());
    assert!(session.begin_update_restart().is_none());
    assert!(session.retry_update().is_none());
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn update_progress_is_always_bounded_by_the_signed_total() {
    let over = UpdateProgress::new(99, 10);
    assert_eq!(over.downloaded(), 10);
    assert_eq!(over.total(), 10);
    assert_eq!(over.fraction(), 1.0);
    assert!(over.is_complete());

    let indeterminate = UpdateProgress::new(7, 0);
    assert_eq!(indeterminate, UpdateProgress::default());
    assert_eq!(indeterminate.fraction(), 0.0);
    assert!(!indeterminate.is_complete());

    let partial = UpdateProgress::new(2, 8);
    assert_eq!(partial.downloaded(), 2);
    assert_eq!(partial.total(), 8);
    assert!(!partial.is_complete());
}

#[test]
fn automatic_update_check_requires_the_switch_and_a_supported_backend() {
    let backend = Arc::new(SyntheticUpdateBackend::supported());
    let mut session = update_session(Arc::clone(&backend));
    assert!(session.auto_update_on(), "on until it is turned off");
    session.toggle_auto_update();
    assert!(!session.auto_update_on());
    assert!(session.begin_automatic_update_check().is_none());
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);

    session.toggle_auto_update();
    assert!(session.auto_update_on());
    let job = session
        .begin_automatic_update_check()
        .expect("opt-in and support together allow one automatic check");
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);

    // What was downloaded is never thrown away by a later check.
    session.state.settings.update = UpdateState::Staged("1.4.0".to_owned());
    assert!(session.begin_automatic_update_check().is_none());

    // A saved opt-in cannot make an unavailable build check automatically.
    let preferences = Arc::new(SyntheticPreferences::with_value(SettingsPreferences {
        sync_new_models: false,
        auto_update: true,
    }));
    let unsupported = Arc::new(SyntheticUpdateBackend::unavailable());
    let mut unsupported_session =
        UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
            .with_preferences(preferences)
            .with_update_backend(Arc::clone(&unsupported) as Arc<dyn UpdateBackend>);
    assert!(unsupported_session.state.settings.auto_update);
    assert!(!unsupported_session.auto_update_on());
    assert!(unsupported_session.begin_automatic_update_check().is_none());
    assert_eq!(unsupported.check_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn update_unavailable_is_distinct_from_a_failure_and_retry_repeats_only_the_failed_step() {
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Err(Issue::new(ErrorCode::Network)))
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.5.0".to_owned(),
            })))
            .with_download(Err(Issue::new(ErrorCode::PermissionDenied)))
            .with_download(Ok(StagedUpdate {
                version: "1.5.0".to_owned(),
            }))
            .with_restart(Err(Issue::new(ErrorCode::PermissionDenied)))
            .with_restart(Ok(())),
    );
    let mut session = update_session(Arc::clone(&backend));
    session.set_screen(Screen::Settings);

    let job = session.begin_update_check().expect("check starts");
    let stale = job.execute();
    assert!(session.apply_update_outcome(stale.clone()));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Failed(Issue::new(ErrorCode::Network))
    );
    assert_ne!(session.state.settings.update, UpdateState::Unavailable);
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 0);
    // Replaying the already-applied result is ignored, not applied twice.
    assert!(!session.apply_update_outcome(stale));

    // Retry repeats the check, reaches the next scripted result, and does not
    // download by itself.
    let job = session.retry_update().expect("retry starts a check");
    let UpdateJob::Check(job) = job else {
        panic!("a failed check retries a check");
    };
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Available("1.5.0".to_owned())
    );
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 2);
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 0);

    // Download failure retries only the download and keeps the selected plan.
    let job = session.begin_update_download().expect("download starts");
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Failed(Issue::new(ErrorCode::PermissionDenied))
    );
    let job = session.retry_update().expect("retry starts a download");
    let UpdateJob::Download(job) = job else {
        panic!("a failed download retries a download");
    };
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.5.0".to_owned())
    );
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 2);

    // Restart failure retries only the restart; the staged handle is retained.
    let job = session.begin_update_restart().expect("restart starts");
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Failed(Issue::new(ErrorCode::PermissionDenied))
    );
    let job = session.retry_update().expect("retry starts a restart");
    let UpdateJob::Restart(job) = job else {
        panic!("a failed restart retries a restart");
    };
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 2);

    // The retry that succeeds ends in the requested state, not UpToDate.
    assert_eq!(session.state.settings.update, UpdateState::RestartRequested);
}

#[test]
fn unavailable_update_build_is_not_an_error_and_reaches_no_backend_step() {
    let backend = Arc::new(SyntheticUpdateBackend::unavailable());
    let mut session = update_session(Arc::clone(&backend));
    session.set_screen(Screen::Settings);

    assert!(!session.update_supported());
    assert_eq!(session.state.settings.update, UpdateState::Unavailable);
    assert_ne!(
        session.state.settings.update,
        UpdateState::Failed(Issue::new(ErrorCode::Network))
    );
    assert!(session.begin_update_check().is_none());
    assert!(session.begin_update_download().is_none());
    assert!(session.begin_update_restart().is_none());
    assert!(session.retry_update().is_none());
    assert!(!session.auto_update_toggle_available());
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("不能自动更新"))
    );
}

#[test]
fn automatic_check_needs_a_loaded_opt_in_and_a_supported_injected_backend() {
    // No durable store was loaded: even a set value is not a saved opt-in.
    let backend = Arc::new(SyntheticUpdateBackend::supported());
    let mut session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);
    session.state.settings.auto_update = true;
    assert!(session.update_supported());
    assert!(!session.auto_update_on(), "no loaded store means no opt-in");
    assert!(session.begin_automatic_update_check().is_none());
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);

    // A loaded store keeps the opt-in off until the user turns it on.
    let preferences = Arc::new(SyntheticPreferences::with_value(SettingsPreferences {
        sync_new_models: false,
        auto_update: false,
    }));
    let mut off = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(preferences)
        .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);
    assert!(off.begin_automatic_update_check().is_none());
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);

    // A saved opt-in plus a supported backend is the only path that checks.
    let preferences = Arc::new(SyntheticPreferences::with_value(SettingsPreferences {
        sync_new_models: false,
        auto_update: true,
    }));
    let mut on = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(preferences)
        .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);
    assert!(on.auto_update_on());
    let job = on
        .begin_automatic_update_check()
        .expect("a saved opt-in and supported backend allow one automatic check");
    assert!(on.apply_update_outcome(job.execute()));
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn only_the_restart_waits_for_a_write() {
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.6.0".to_owned(),
            })))
            .with_download(Ok(StagedUpdate {
                version: "1.6.0".to_owned(),
            })),
    );
    let mut session = update_session(Arc::clone(&backend));
    assert!(session.begin_setup_request());
    let job = session.begin_automatic_update_check().expect("check");
    assert!(session.apply_update_outcome(job.execute()));
    // Refusing here would leave a found version waiting for a click that the
    // automatic update promised to spare.
    let job = session.begin_update_download().expect("download");
    assert!(session.apply_update_outcome(job.execute()));
    assert!(session.begin_update_restart().is_none());
    session.finish_setup_request();
    assert!(session.begin_update_restart().is_some());
}

#[test]
fn update_restart_and_retry_wait_for_a_key_write_and_new_writes_stop_after_handoff() {
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.6.0".to_owned(),
            })))
            .with_download(Ok(StagedUpdate {
                version: "1.6.0".to_owned(),
            })),
    );
    let credentials = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = UiSession::new(
        Box::new(KeyEntryCore {
            inner: ui::ordinary::OrdinaryCore::with_detection(native_inventory(&[])),
        }),
        Language::Chinese,
    )
    .with_key_entry(Arc::clone(&credentials) as Arc<dyn CredentialApi>)
    .with_preferences(Arc::new(SyntheticPreferences::default()))
    .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);

    let job = session.begin_update_check().expect("check starts");
    assert!(session.apply_update_outcome(job.execute()));
    let job = session.begin_update_download().expect("download starts");
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.6.0".to_owned())
    );

    // A pending credential write defers the restart without touching the
    // backend or the staged handle.
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("test key draft");
    let job = session.begin_key_test().expect("test starts");
    assert!(session.apply_key_test(job.execute()));
    let save = session.begin_key_save().expect("save starts");
    assert!(session.key_entry_is_saving());
    assert!(session.begin_update_restart().is_none());
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.6.0".to_owned())
    );
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("写入密钥"))
    );
    // The job is dropped without running: the save stays pending until its
    // real completion, so no new update step may overlap it.
    drop(save);

    // A pending setup/rollback request also defers a retry.
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.6.1".to_owned(),
            })))
            .with_download(Err(Issue::new(ErrorCode::Network))),
    );
    let mut failing = update_session(Arc::clone(&backend));
    let job = failing.begin_update_check().expect("check starts");
    assert!(failing.apply_update_outcome(job.execute()));
    let job = failing.begin_update_download().expect("download starts");
    assert!(failing.apply_update_outcome(job.execute()));
    assert!(matches!(
        failing.state.settings.update,
        UpdateState::Failed(_)
    ));
    assert!(failing.begin_setup_request());
    assert!(failing.retry_update().is_none());
    assert_eq!(backend.download_calls.load(Ordering::SeqCst), 1);
    assert!(
        failing
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("配置或回滚"))
    );
    failing.finish_setup_request();
    assert!(failing.retry_update().is_some());

    // After the restart is accepted, no new update, setup, undo, or preference
    // write starts in this run. A fresh session has no key write in flight.
    let mut handed_off = update_session(Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.6.2".to_owned(),
            })))
            .with_download(Ok(StagedUpdate {
                version: "1.6.2".to_owned(),
            }))
            .with_restart(Ok(())),
    ));
    let job = handed_off.begin_update_check().expect("check starts");
    assert!(handed_off.apply_update_outcome(job.execute()));
    let job = handed_off.begin_update_download().expect("download starts");
    assert!(handed_off.apply_update_outcome(job.execute()));
    let job = handed_off.begin_update_restart().expect("restart starts");
    assert!(handed_off.apply_update_outcome(job.execute()));
    assert!(handed_off.update_restart_requested());
    assert_eq!(
        handed_off.state.settings.update,
        UpdateState::RestartRequested
    );
    assert!(handed_off.begin_update_restart().is_none());
    assert!(handed_off.retry_update().is_none());
    let auto_before = handed_off.state.settings.auto_update;
    handed_off.toggle_auto_update();
    assert_eq!(handed_off.state.settings.auto_update, auto_before);
}

#[test]
fn restart_dispatch_blocks_setup_and_preferences_until_its_own_failure() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.4.0".to_owned(),
            })))
            .with_restart(Err(Issue::new(ErrorCode::PermissionDenied))),
    );
    let preferences = Arc::new(SyntheticPreferences::default());
    session = session
        .with_preferences(preferences.clone())
        .with_update_backend(backend);
    let target = Target::native(ClientId::from_static("claude-code"));
    let check = session.begin_update_check().unwrap().execute();
    assert!(session.apply_update_outcome(check.clone()));
    let download = session.begin_update_download().unwrap();
    assert!(session.apply_update_outcome(download.execute()));

    let restart = session.begin_update_restart().unwrap();
    assert!(!session.apply_update_outcome(check));
    assert!(!session.begin_setup_request());
    assert!(session.write_target(&target).is_none());
    session.undo_target(target.clone());
    session.undo_all();
    session.toggle_auto_update();
    session.toggle_sync_new_models();
    session.set_language_setting(LanguageSetting::English);
    assert_eq!(stats.borrow().configure_calls, 0);
    assert_eq!(stats.borrow().undo_calls, 0);
    let saved = preferences.load_full().unwrap();
    assert_eq!(saved.settings, SettingsPreferences::default());
    assert_eq!(saved.language, LanguageSetting::System);

    let failure = restart.execute();
    assert!(session.apply_update_outcome(failure.clone()));
    assert!(session.write_target(&target).is_some());
    session.undo_target(target);
    session.toggle_auto_update();
    assert_eq!(stats.borrow().configure_calls, 1);
    assert_eq!(stats.borrow().undo_calls, 1);
    assert!(!preferences.load_full().unwrap().settings.auto_update);

    let Some(UpdateJob::Restart(retry)) = session.retry_update() else {
        panic!("the failed restart can be retried");
    };
    assert!(!session.apply_update_outcome(failure));
    assert!(!session.begin_setup_request());
    assert!(session.apply_update_outcome(retry.execute()));
    assert!(session.update_restart_requested());
    assert!(!session.begin_setup_request());
    session.undo_all();
    session.toggle_sync_new_models();
    assert_eq!(stats.borrow().undo_calls, 1);
    assert!(!preferences.load_full().unwrap().settings.sync_new_models);
}

#[test]
fn restart_dispatch_blocks_credential_save_and_remember_preference() {
    let credentials = Arc::new(SyntheticCredentials::persistent(None));
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = key_entry_session(credentials.clone())
        .with_preferences(preferences.clone())
        .with_update_backend(Arc::new(
            SyntheticUpdateBackend::supported()
                .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                    version: "1.4.0".to_owned(),
                })))
                .with_restart(Err(Issue::new(ErrorCode::PermissionDenied))),
        ));
    session.paste_key_text(ORDINARY_TEST_KEY).unwrap();
    assert!(accept_key_draft(&mut session));
    let check = session.begin_update_check().unwrap();
    assert!(session.apply_update_outcome(check.execute()));
    let download = session.begin_update_download().unwrap();
    assert!(session.apply_update_outcome(download.execute()));
    let restart = session.begin_update_restart().unwrap();

    assert!(session.begin_key_save().is_none());
    assert!(credentials.calls().is_empty());
    session.toggle_remember_key();
    assert!(preferences.load_full().unwrap().remember_key.is_none());

    assert!(session.apply_update_outcome(restart.execute()));
    session.toggle_remember_key();
    assert_eq!(preferences.load_full().unwrap().remember_key, Some(false));
    assert!(session.begin_key_save().is_some());
}

#[test]
fn only_the_owning_session_can_cancel_an_unsubmitted_restart() {
    let staged = || {
        let mut session = update_session(Arc::new(SyntheticUpdateBackend::supported().with_check(
            Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.4.0".to_owned(),
            })),
        )));
        let check = session.begin_update_check().unwrap();
        assert!(session.apply_update_outcome(check.execute()));
        let download = session.begin_update_download().unwrap();
        assert!(session.apply_update_outcome(download.execute()));
        session
    };
    let mut session = staged();
    let restart = session.begin_update_restart().unwrap();
    let foreign = staged().begin_update_restart().unwrap();
    assert!(!session.cancel_update_restart(foreign));
    assert!(!session.begin_setup_request());
    assert!(session.cancel_update_restart(restart));
    assert!(session.begin_setup_request());
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.4.0".to_owned())
    );
}

#[test]
fn stale_results_and_mismatched_versions_are_ignored() {
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.7.0".to_owned(),
            })))
            .with_download(Ok(StagedUpdate {
                version: "9.9.9".to_owned(),
            })),
    );
    let mut session = update_session(Arc::clone(&backend));

    let job = session.begin_update_check().expect("check starts");
    let first = job.execute();
    assert!(session.apply_update_outcome(first.clone()));
    assert!(!session.apply_update_outcome(first), "a replay is stale");

    let job = session.begin_update_download().expect("download starts");
    let download = job.execute();
    // A staged handoff naming a different release than the one requested is
    // never staged; it becomes an explicit, retryable failure.
    assert!(session.apply_update_outcome(download));
    assert_eq!(
        session.state.settings.update,
        UpdateState::Failed(Issue::new(ErrorCode::Conflict))
    );
    assert!(!session.update_pending());
    assert!(session.retry_update().is_some());
}

#[test]
fn a_staged_update_waits_for_the_user_and_can_be_left_staged() {
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.8.0".to_owned(),
            })))
            .with_download(Ok(StagedUpdate {
                version: "1.8.0".to_owned(),
            })),
    );
    let mut session = update_session(Arc::clone(&backend));
    let job = session.begin_update_check().expect("check starts");
    assert!(session.apply_update_outcome(job.execute()));
    let job = session.begin_update_download().expect("download starts");
    assert!(session.apply_update_outcome(job.execute()));

    // Navigating or waiting changes nothing and starts no restart.
    session.set_screen(Screen::Clients);
    session.set_screen(Screen::Settings);
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.8.0".to_owned())
    );
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);
    assert!(session.update_gate().is_none());
}

#[test]
fn settings_switches_need_a_durable_store_and_survive_restart_with_one() {
    let preferences = Arc::new(SyntheticPreferences::default());
    let make_session = |preferences: Arc<SyntheticPreferences>| {
        UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
            .with_preferences(preferences)
            .with_update_backend(Arc::new(SyntheticUpdateBackend::supported()))
    };

    // With a store attached, a switch is interactive and the saved value comes
    // back in a new session, as after a restart.
    let mut first = make_session(preferences.clone());
    assert!(!first.sync_new_models_on());
    assert!(first.auto_update_on());
    first.toggle_sync_new_models();
    first.toggle_auto_update();
    assert!(first.sync_new_models_on());
    assert!(!first.auto_update_on());
    assert_eq!(
        preferences.current(),
        SettingsPreferences {
            sync_new_models: true,
            auto_update: false,
        }
    );
    assert_eq!(
        preferences.calls(),
        vec!["load", "save_changes", "save_changes"],
        "the first change carries the remember seed inside the same save"
    );

    let restarted = make_session(preferences.clone());
    assert!(restarted.sync_new_models_on());
    assert!(!restarted.auto_update_on());

    // A failed write leaves the switch at its previous value.
    preferences.fail_next_save();
    let mut failing = make_session(preferences.clone());
    assert!(failing.sync_new_models_on());
    failing.toggle_sync_new_models();
    assert!(
        failing.sync_new_models_on(),
        "a save failure must not flip the switch"
    );
    assert!(preferences.current().sync_new_models);
    assert!(
        failing
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("没有保存"))
    );

    // A failed load leaves both switches off and blocks saves, so the values
    // still on disk cannot be replaced by the blank defaults this run saw.
    let unreadable = Arc::new(SyntheticPreferences::with_value(SettingsPreferences {
        sync_new_models: true,
        auto_update: true,
    }));
    unreadable.fail_next_load();
    let mut unread = make_session(unreadable.clone());
    assert!(
        !unread.sync_toggle_available(),
        "a failed read disables the switch"
    );
    assert!(!unread.auto_update_toggle_available());
    assert!(!unread.sync_new_models_on());
    assert!(!unread.auto_update_on());
    unread.toggle_sync_new_models();
    unread.toggle_auto_update();
    assert_eq!(
        unreadable.calls(),
        vec!["load"],
        "a failed read must not be followed by a save"
    );
    assert_eq!(
        unreadable.current(),
        SettingsPreferences {
            sync_new_models: true,
            auto_update: true,
        },
        "the values still stored on disk must be untouched"
    );
    assert!(!unread.state.settings.sync_new_models);
    assert!(!unread.state.settings.auto_update);

    // Without a store a switch cannot be enabled at all, even though the core
    // could perform the underlying action.
    let core = FakeCore::new(Scenario::Full);
    let mut no_store = UiSession::new(Box::new(core), Language::Chinese);
    assert!(!no_store.sync_toggle_available());
    assert!(!no_store.sync_new_models_on());
    no_store.toggle_sync_new_models();
    assert!(!no_store.state.settings.sync_new_models);
    assert!(
        no_store
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("还不能保存设置"))
    );
}

#[test]
fn first_change_seeds_a_missing_remember_choice_exactly_once() {
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
        .with_preferences(preferences.clone());

    assert!(
        session.remember_key_on(),
        "first launch shows the platform default"
    );
    assert_eq!(preferences.current_remember_key(), None);

    session.set_language_setting(LanguageSetting::English);
    assert_eq!(
        preferences.current_remember_key(),
        Some(true),
        "the first language change records the effective default"
    );

    // A later change carries no seed, so it cannot revive a value another
    // writer may have changed in between.
    session.toggle_remember_key();
    assert_eq!(preferences.current_remember_key(), Some(false));
    session.set_language_setting(LanguageSetting::Chinese);
    assert_eq!(
        preferences.current_remember_key(),
        Some(false),
        "an explicit off must survive a later language change"
    );
    assert_eq!(preferences.current_language(), LanguageSetting::Chinese);
}

#[test]
fn stale_first_launch_default_never_overwrites_another_windows_explicit_off() {
    let make = |preferences: Arc<SyntheticPreferences>| {
        UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
            .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
            .with_preferences(preferences)
            .with_update_backend(Arc::new(SyntheticUpdateBackend::supported()))
    };

    for change_language in [true, false] {
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut first = make(preferences.clone());
        assert!(first.remember_key_on(), "window A starts with the default");
        make(preferences.clone()).toggle_remember_key();

        // Neither unrelated save in A should revive B's explicit off.
        if change_language {
            first.set_language_setting(LanguageSetting::English);
            assert_eq!(preferences.current_language(), LanguageSetting::English);
        } else {
            first.toggle_auto_update();
            assert!(!first.auto_update_on());
        }
        assert_eq!(preferences.current_remember_key(), Some(false));
        assert!(first.remember_key_available());
        assert!(!first.remember_key_on(), "window A must now show B's Off");
    }
}

#[test]
fn uncertain_write_with_unreadable_reread_says_unconfirmed_and_disables_writes() {
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
        .with_preferences(preferences.clone());
    session.set_screen(Screen::Settings);

    // The write may have landed (uncertain), and the follow-up read fails too.
    preferences.fail_next_save_uncertain();
    preferences.fail_next_load();
    session.set_language_setting(LanguageSetting::English);

    assert_eq!(
        session.state.language_setting,
        LanguageSetting::English,
        "an unconfirmed write must not be reported as an unchanged value"
    );
    assert!(!session.sync_toggle_available());
    assert!(!session.auto_update_toggle_available());
    assert!(!session.remember_key_available());

    let calls_after_failure = preferences.calls();
    session.toggle_auto_update();
    session.toggle_remember_key();
    assert_eq!(
        preferences.calls(),
        calls_after_failure,
        "an unconfirmed store must accept no further writes"
    );
    assert!(session.sync_models_now().is_none());
    assert_eq!(
        session.settings_notice(),
        Some(session.copy().settings_sync_needs_key()),
    );
    assert!(
        session
            .text_snapshot()
            .iter()
            .any(|line| line.contains("could not be re-read")),
        "the unconfirmed-write warning is visible alongside the manual sync status"
    );
}

#[test]
fn offline_preview_service_reports_failure_not_success_or_up_to_date() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::NoNetwork, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.mark_preview(true);
    session.set_screen(Screen::Settings);

    // The offline scenario has no service, so a sync is a real failure and no
    // synchronization time is invented.
    let _ = session.sync_models_now();
    assert_eq!(stats.borrow().sync_calls, 1);
    assert!(session.state.settings.last_sync.is_none());
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("没能刷新模型"))
    );

    // An offline update check is a network failure, never "up to date".
    session.check_for_updates();
    assert_eq!(stats.borrow().update_calls, 1);
    assert!(matches!(
        session.state.settings.update,
        UpdateState::Failed(ref issue) if issue.code == ErrorCode::Network
    ));
    assert_ne!(session.state.settings.update, UpdateState::UpToDate);
}

#[test]
fn preview_switches_are_disabled_so_synthetic_values_never_look_saved() {
    let mut session = preview_session(Scenario::Full, Screen::Settings, LanguageSetting::Chinese);
    assert!(!session.sync_toggle_available());
    assert!(!session.auto_update_toggle_available());
    assert!(!session.sync_new_models_on());
    assert!(!session.auto_update_on());

    session.toggle_sync_new_models();
    session.toggle_auto_update();
    assert!(!session.state.settings.sync_new_models);
    assert!(!session.state.settings.auto_update);
}

#[test]
fn ordinary_settings_sync_needs_a_loaded_key_and_update_stays_disabled() {
    let mut session = ui::ordinary::ordinary_session_with_language(Language::Chinese);
    assert_eq!(session.capabilities(), Capabilities::ORDINARY);
    assert!(!session.sync_toggle_available());
    assert!(!session.auto_update_toggle_available());
    assert!(!session.sync_new_models_on());
    assert!(!session.auto_update_on());

    session.set_screen(Screen::Settings);
    let settings = session.text_snapshot();
    assert!(
        !settings
            .iter()
            .any(|line| line.contains("自动同步")
                || line == session.copy().settings_update_heading()),
        "the ordinary launch must not offer what it cannot do: {settings:?}"
    );

    // Sync is wired, but the active-Key authority only exists after an explicit
    // load or save. Without it the click starts no request and records no time.
    assert!(session.sync_models_now().is_none());
    assert!(session.state.settings.last_sync.is_none());
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("先登录"))
    );

    session.check_for_updates();
    assert_eq!(session.state.settings.update, UpdateState::Unavailable);
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("不能自动更新"))
    );

    // Attempting a disabled switch changes nothing and explains the gap.
    session.toggle_sync_new_models();
    session.toggle_auto_update();
    assert!(!session.state.settings.sync_new_models);
    assert!(!session.state.settings.auto_update);

    let up_to_date = session.copy().update_state(&UpdateState::UpToDate);
    assert!(
        !session
            .text_snapshot()
            .iter()
            .any(|line| line == &up_to_date),
        "the ordinary launch must not claim to be current"
    );
}

#[test]
fn manual_copy_writes_the_validated_values_without_cached_online_status() {
    let core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
    core.status_network.set(NetworkState::Unknown);
    let base_url = core.base_url.clone();
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    assert_eq!(session.state.status.network, NetworkState::Unknown);
    session.set_test_key_input("sk-emulator-key");
    session.submit_key().expect("wired core validates");
    session.set_screen(Screen::Steps);

    let mut clipboard = ClipboardStandIn::default();
    let copied_base = session
        .copy_manual_value(ManualField::BaseUrl, |value| clipboard.write(value))
        .expect("the validated address copies");
    let copied_model = session
        .copy_manual_value(ManualField::Model, |value| clipboard.write(value))
        .expect("the validated model copies");
    assert_eq!(copied_base, "http://127.0.0.1:9443/v1");
    assert_eq!(copied_model, "claude-sonnet-4-5");
    assert_eq!(clipboard.entries, vec![copied_base, copied_model]);

    // The key never leaves the credential lifecycle for a clipboard copy.
    assert_eq!(
        session.copy_manual_value(ManualField::Key, |value| clipboard.write(value)),
        Err(ManualCopyUnavailable::KeyNotCopyable)
    );
    assert_eq!(
        clipboard.entries,
        vec!["http://127.0.0.1:9443/v1", "claude-sonnet-4-5"]
    );

    // The address is bound to the validation that produced it. A core that
    // changes its address afterwards cannot lend a new URL to the old key.
    base_url.replace(Some("http://127.0.0.1:9555/v1".to_owned()));
    let mut rebound = ClipboardStandIn::default();
    let copied_url = session
        .copy_manual_value(ManualField::BaseUrl, |value| rebound.write(value))
        .expect("the validated address still copies");
    assert_eq!(copied_url, "http://127.0.0.1:9443/v1");
    assert_eq!(rebound.entries, vec!["http://127.0.0.1:9443/v1"]);

    let snapshot = session.text_snapshot();
    assert!(
        snapshot
            .iter()
            .any(|line| line == "Base URL: http://127.0.0.1:9443/v1")
    );
    assert!(
        !snapshot.iter().any(|line| line.contains("sk-emulator-key")),
        "the full key must stay masked on screen"
    );
}

#[test]
fn demo_steps_never_expose_a_copyable_service_value() {
    let session = preview_session(Scenario::Full, Screen::Steps, LanguageSetting::Chinese);
    let mut clipboard = ClipboardStandIn::default();
    for field in ManualField::ALL {
        assert_eq!(
            session.copy_manual_value(field, |value| clipboard.write(value)),
            Err(ManualCopyUnavailable::DemoData)
        );
    }
    assert!(clipboard.entries.is_empty());
    let snapshot = session.text_snapshot();
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains("演示数据不能作为可用配置"))
    );
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("api.example.invalid"))
    );
    assert!(!snapshot.iter().any(|line| line.starts_with("Base URL:")));
}

#[test]
fn switching_or_invalidating_a_key_drops_manual_values() {
    let core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
    let fail_fetch = core.fail_fetch.clone();
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-emulator-key");
    session.submit_key().expect("wired core validates");
    assert!(session.manual_config().is_ok());

    // Revalidating the same key still withdraws the prior pair first. A failed
    // attempt must not leave the old key, address, or model copyable.
    session.set_test_key_input("sk-emulator-key");
    fail_fetch.set(true);
    let issue = session
        .submit_key()
        .expect_err("the repeated validation fails");
    assert_eq!(issue.code, ErrorCode::Network);
    assert_eq!(
        session.manual_config(),
        Err(ManualCopyUnavailable::NoKey),
        "a failed same-key validation must not keep the old pair"
    );

    session.set_test_key_input("invalid");
    let issue = session
        .submit_key()
        .expect_err("the second key is rejected");
    assert_eq!(issue.code, ErrorCode::InvalidKey);
    assert_eq!(
        session.manual_config(),
        Err(ManualCopyUnavailable::NoKey),
        "a rejected switch must not keep the old account's values"
    );
    let mut clipboard = ClipboardStandIn::default();
    assert_eq!(
        session.copy_manual_value(ManualField::Key, |value| clipboard.write(value)),
        Err(ManualCopyUnavailable::NoKey)
    );
    assert!(clipboard.entries.is_empty());

    session.set_test_key_input("sk-emulator-key");
    session
        .submit_key()
        .expect("the original key validates again");
    session.set_test_key_input("sk-other-key");
    session.submit_key().expect("the replacement key validates");
    assert_eq!(
        session.copy_manual_value(ManualField::Key, |value| clipboard.write(value)),
        Err(ManualCopyUnavailable::KeyNotCopyable)
    );
    assert_eq!(
        clipboard.entries,
        Vec::<String>::new(),
        "the key is never copied, even after a successful replacement"
    );

    session.set_test_catalog(Some(Catalog { models: vec![] }));
    assert_eq!(
        session.manual_config(),
        Err(ManualCopyUnavailable::NoCatalog)
    );

    // A later catalog cannot lend its replacement model to the validated key.
    session.set_test_catalog(Some(Catalog {
        models: vec![Model {
            id: "replacement-model".to_owned(),
            display_name: "Replacement".to_owned(),
        }],
    }));
    assert_eq!(
        session.copy_manual_value(ManualField::Model, |value| clipboard.write(value)),
        Err(ManualCopyUnavailable::NoCatalog)
    );
    assert_eq!(
        clipboard.entries,
        Vec::<String>::new(),
        "no value, and never the key, is copied after the catalog changes"
    );
}

#[test]
fn change_key_withdraws_copyable_values_even_when_cancelled() {
    let core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-emulator-key");
    session.submit_key().expect("wired core validates");
    assert!(session.manual_config().is_ok());

    session.change_key();
    assert_eq!(session.state.screen, Screen::Key);
    assert_eq!(session.state.key_state, KeyState::Missing);
    assert!(session.state.key_input.is_empty());
    assert!(!session.has_key());
    assert_eq!(
        session.manual_config(),
        Err(ManualCopyUnavailable::NoKey),
        "Change Key must withdraw the old pair before any replacement validates"
    );

    // Cancelling by leaving the key screen changes nothing: no old value comes
    // back and nothing reaches the clipboard.
    session.back_to_clients();
    session.set_screen(Screen::Steps);
    let mut clipboard = ClipboardStandIn::default();
    for field in ManualField::ALL {
        assert_eq!(
            session.copy_manual_value(field, |value| clipboard.write(value)),
            Err(ManualCopyUnavailable::NoKey)
        );
    }
    assert!(clipboard.entries.is_empty());
}

#[test]
fn an_offline_report_revokes_copy_until_revalidation() {
    let core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
    let network = core.status_network.clone();
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-emulator-key");
    session.submit_key().expect("wired core validates");
    assert!(session.manual_config().is_ok());

    // Reading local files says nothing about the network, so it proves
    // nothing against the key that was just verified.
    network.set(NetworkState::Unknown);
    session.refresh_status();
    assert!(session.manual_config().is_ok());

    for report in [NetworkState::Offline, NetworkState::Online] {
        network.set(report);
        session.refresh_status();
        assert_eq!(
            session.copy_manual_value(ManualField::Key, |_| panic!("must not write")),
            Err(ManualCopyUnavailable::Offline),
            "report {report:?} must not restore the proof that was lost"
        );
    }

    session.set_test_key_input("sk-emulator-key");
    session.submit_key().expect("wired core revalidates");
    assert!(session.manual_config().is_ok());
}

#[test]
fn online_status_cannot_supply_missing_request_proof() {
    for non_online in [NetworkState::Offline, NetworkState::Unknown] {
        let mut core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
        core.validation_network = non_online;
        let mut session = UiSession::new(Box::new(core), Language::Chinese);
        assert_eq!(session.state.status.network, NetworkState::Online);
        session.set_test_key_input("sk-emulator-key");
        session.submit_key().expect("a catalog is available");
        for refresh in [false, true] {
            if refresh {
                session.refresh_status();
            }
            for field in ManualField::ALL {
                assert_eq!(
                    session.copy_manual_value(field, |_| panic!("must not write")),
                    Err(ManualCopyUnavailable::Offline)
                );
            }
        }
    }
}

#[test]
fn manual_copy_fails_closed_without_a_validated_endpoint() {
    let (unwired, _) = session_with_key(Scenario::Full);
    assert_eq!(
        unwired.manual_config(),
        Err(ManualCopyUnavailable::NotWired),
        "a core without a real address must disable copying"
    );

    let mut ordinary =
        ui::ordinary::ordinary_session_with_detection(native_inventory(&[]), Language::Chinese);
    ordinary.set_test_key_input("sk-emulator-key");
    assert_eq!(ordinary.capabilities(), Capabilities::ORDINARY);
    assert_eq!(
        ordinary.submit_key().expect_err("ordinary is unwired").code,
        ErrorCode::UnsupportedReplace
    );
    assert_eq!(
        ordinary.copy_manual_value(ManualField::Key, |_| panic!("ordinary must not write")),
        Err(ManualCopyUnavailable::NoKey)
    );
}

#[test]
fn preview_is_fixed_to_the_demo_token_only() {
    let key_screen = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    let key_text = key_screen.text_snapshot();
    assert!(key_text.iter().any(|line| line.contains("密钥")));
    assert!(
        !key_text
            .iter()
            .any(|line| line.contains("Use demo token") || line.contains("使用演示令牌"))
    );
    assert!(!key_text.iter().any(|line| line.contains("Alloto 控制台")));
    assert!(!key_text.iter().any(|line| line.contains("api.alloto.ai")));
    assert!(!key_text.iter().any(|line| line.contains("粘贴完整的 Key")));
    assert!(
        !key_text
            .iter()
            .any(|line| line.contains("read_from_clipboard"))
    );

    let validated = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    assert!(validated.has_key());
    assert!(DEMO_TOKEN.starts_with("alloto-demo-token-invalid"));
    assert!(DEMO_TOKEN.contains("invalid"));
    assert_eq!(
        validated
            .state
            .catalog
            .as_ref()
            .map(|catalog| catalog.models.len()),
        Some(5)
    );
    assert_eq!(
        validated.manual_config(),
        Err(ManualCopyUnavailable::DemoData),
        "the demo must never offer its values as usable configuration"
    );
}

#[test]
fn manual_setup_copy_is_formal_and_points_at_third_party_terms() {
    for language in [Language::English, Language::Chinese] {
        let steps = manual_step_text(Copy::new(language))
            .join(" ")
            .to_lowercase();
        for forbidden in [
            "preview only",
            "demo values",
            "this preview",
            "试运行",
            "预览",
            "假数据",
            "请勿粘贴",
            "example.invalid",
            "above",
            "上面的",
            "alloto will write",
            "alloto 会写入",
        ] {
            assert!(!steps.contains(forbidden), "{forbidden}: {steps}");
        }
        for term in [
            "settings",
            "models",
            "base url",
            "api key",
            "override openai base url",
            "openai compatible",
            "advanced",
            "custom model",
            "providers",
            "use custom",
            "individual plan",
            "add custom model...",
            "provider",
        ] {
            assert!(
                steps.contains(term),
                "third-party term lost, {term}: {steps}"
            );
        }
    }
    assert!(
        manual_step_text(Copy::new(Language::Chinese))
            .join(" ")
            .contains("Settings（设置）→ Models（模型）")
    );

    // Every client asks for the address and the model exactly once.
    for client in ["cursor", "cline", "openhands", "zoo-code", "qoder"] {
        let fields: Vec<ManualField> = Copy::new(Language::English)
            .manual_steps(ClientId::from_static(client))
            .into_iter()
            .filter_map(|(_, field)| field)
            .collect();
        assert_eq!(
            fields,
            [ManualField::BaseUrl, ManualField::Model],
            "{client}"
        );
    }
}

#[test]
fn key_storage_copy_matches_where_the_key_really_is() {
    // Without a store that keeps the key, nothing on the page may promise one.
    let api = Arc::new(SyntheticCredentials::session_only());
    let session = key_entry_session(api);
    let copy = session.copy();
    let lines = session.text_snapshot();
    assert!(lines.iter().any(|line| line == copy.key_storage_session()));
    assert!(!lines.iter().any(|line| line.contains("钥匙串")));

    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = key_entry_session(api)
        .with_platform(CopyPlatform::MacOs)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    let copy = session.copy();
    assert_eq!(session.key_storage_line(), copy.key_storage_system());
    session.toggle_remember_key();
    assert_eq!(
        session.key_storage_line(),
        copy.key_storage_not_remembered()
    );
}

#[test]
fn preview_view_has_no_keyboard_or_clipboard_key_input() {
    let mut session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    assert!(!session.key_entry_enabled());
    assert!(session.key_entry_status().is_none());
    assert!(session.begin_key_load().is_none());
    assert!(session.begin_key_save().is_none());
    assert!(session.paste_key_text("sk-test-key").is_err());
    assert!(session.masked_key().is_none());

    let example = include_str!("../examples/ui_preview.rs");
    let copy = include_str!("../src/ui/copy.rs");
    assert!(!example.contains("read_from_clipboard"));
    assert!(!example.contains("on_key_down"));
    assert!(!example.contains("set_key_input"));
    assert!(!example.contains("set_test_key_input"));
    assert!(!copy.contains("api.alloto.ai"));
    assert!(!copy.contains("Alloto 控制台"));
}

#[test]
fn opencode_says_what_stands_in_the_way() {
    let (mut session, _) = session_with_key(Scenario::Full);
    write_all(&mut session).expect("report");
    let reason = session.copy().opencode_conflict();
    let shown = |session: &UiSession| {
        let lines = session.text_snapshot();
        lines.iter().filter(|line| line.contains(reason)).count()
    };
    let report = session.state.results.as_mut().expect("results");
    for outcome in &mut report.outcomes {
        outcome.status = OutcomeStatus::Failed;
        outcome.issue = Some(Issue::new(ErrorCode::Conflict));
    }
    assert_eq!(shown(&session), 1, "only OpenCode has this reason");
    let report = session.state.results.as_mut().expect("results");
    for outcome in &mut report.outcomes {
        outcome.issue = Some(Issue::new(ErrorCode::PermissionDenied));
    }
    assert_eq!(shown(&session), 0);
}

#[test]
fn unsupported_preview_targets_are_never_routed() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let claude_code = ClientId::from_static("claude-code");
    let claude = Target::native(claude_code);
    let codex = Target::native(ClientId::from_static("codex"));
    let cherry_studio = ClientId::from_static("cherry-studio");
    let wsl = Target::wsl(claude_code, "Debian");

    assert_eq!(
        writable_targets(&session),
        vec![
            Target::native(ClientId::from_static("claude-desktop")),
            claude.clone(),
            codex,
            Target::native(ClientId::from_static("opencode")),
            Target::native(ClientId::from_static("kilo-code")),
            Target::native(cherry_studio),
        ],
        "only native supported clients have a button"
    );
    assert!(session.is_setup_supported(&Target::native(cherry_studio)));
    assert!(!session.is_setup_supported(&wsl));
    assert!(session.write_target(&wsl).is_none());
    assert_eq!(
        session.state.notice.as_deref(),
        Some(session.copy().client_changed_guidance())
    );
    assert_eq!(session.state.screen, Screen::Clients);
    assert!(session.state.results.is_none());
    assert_eq!(stats.borrow().configure_calls, 0);

    // The supported demo still reaches the simulated write boundary.
    session
        .write_target(&claude)
        .expect("supported preview target");
    assert!(session.state.notice.is_none());
    assert_eq!(stats.borrow().last_configure_targets, vec![claude]);
}

#[test]
fn settings_restore_uses_the_exact_selected_generation_and_refreshes_the_list() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let backup = session
        .state
        .status
        .backups
        .iter()
        .find(|backup| {
            backup.reference.target.client.as_str() == "codex"
                && backup.reference.target.scope.is_native()
        })
        .expect("codex native backup")
        .clone();
    let untouched = session
        .state
        .status
        .backups
        .iter()
        .find(|other| other.reference != backup.reference)
        .cloned()
        .expect("another backup");
    let status_calls = stats.borrow().status_calls;
    session.set_screen(Screen::Settings);

    session.restore_backup(backup.clone());

    assert_eq!(
        stats.borrow().last_undo_backups,
        vec![backup.reference.clone()]
    );
    let feedback = session.settings_restore().expect("keyed restore result");
    assert!(feedback.restored);
    assert_eq!(feedback.backup, backup);
    assert!(
        feedback.message.contains("已换回备份里的配置") && feedback.message.contains("Codex"),
        "{}",
        feedback.message
    );
    assert!(
        stats.borrow().status_calls > status_calls,
        "the Settings list must be refreshed after terminal completion"
    );
    assert!(
        !session
            .state
            .status
            .backups
            .iter()
            .any(|candidate| candidate.reference == backup.reference),
        "the restored generation must leave the list"
    );
    assert!(
        session
            .state
            .status
            .backups
            .iter()
            .any(|candidate| candidate.reference == untouched.reference),
        "an unselected backup must stay listed"
    );
    assert!(
        session
            .text_snapshot()
            .iter()
            .any(|line| line.contains("已换回备份里的配置")),
        "the result is visible on the Settings snapshot"
    );
}

#[test]
fn settings_restore_failure_keeps_the_list_and_retries_only_from_the_list() {
    let (mut session, stats) = session_with_key(Scenario::ActionRequestFailed);
    let backup = session
        .state
        .status
        .backups
        .first()
        .expect("a listed backup")
        .clone();
    let listed = session.state.status.backups.clone();
    session.set_screen(Screen::Settings);

    session.restore_backup(backup.clone());

    let feedback = session.settings_restore().expect("keyed restore result");
    assert!(!feedback.restored, "a failure must never claim a restore");
    assert_eq!(feedback.backup, backup);
    assert!(
        feedback.message.contains("没有还原") && feedback.message.contains("权限"),
        "{}",
        feedback.message
    );
    assert_eq!(session.state.status.backups, listed);
    assert_eq!(
        stats.borrow().last_undo_backups,
        vec![backup.reference.clone()]
    );

    // A retry is a new explicit click on the still-listed fresh selection; it
    // is never an automatic replay of the stale reference.
    session.restore_backup(
        session
            .state
            .status
            .backups
            .first()
            .expect("still listed")
            .clone(),
    );
    assert_eq!(stats.borrow().undo_calls, 2);
    assert!(!session.settings_restore().expect("result").restored);
}

#[test]
fn settings_list_keeps_same_client_scopes_exact_and_restores_only_the_wsl_entry() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let wsl = Backup {
        reference: BackupRef {
            mutation_id: "synthetic-wsl-generation".to_owned(),
            target: Target::wsl(ClientId::from_static("claude-code"), "Ubuntu-22.04"),
        },
        path: "~/.alloto/backups/claude-code/wsl-Ubuntu-22.04/baseline".to_owned(),
        created_at: "2026-12-19 10:12".to_owned(),
    };
    let native = session
        .state
        .status
        .backups
        .iter()
        .find(|backup| {
            backup.reference.target.client.as_str() == "claude-code"
                && backup.reference.target.scope.is_native()
        })
        .expect("same client native backup")
        .clone();
    session.state.status.backups.push(wsl.clone());
    session.set_screen(Screen::Settings);

    assert!(
        session
            .text_snapshot()
            .iter()
            .any(|line| line.contains("WSL · Ubuntu-22.04")),
        "the WSL scope is shown exactly, not as native"
    );

    session.restore_backup(wsl.clone());

    assert_eq!(
        stats.borrow().last_undo_backups,
        vec![wsl.reference.clone()]
    );
    assert!(
        !session
            .state
            .status
            .backups
            .iter()
            .any(|backup| backup.reference == wsl.reference)
    );
    assert!(
        session
            .state
            .status
            .backups
            .iter()
            .any(|backup| backup.reference == native.reference),
        "the same client's native backup is untouched"
    );
    let outcome_target = &wsl.reference.target;
    assert_eq!(
        outcome_target,
        &Target::wsl(ClientId::from_static("claude-code"), "Ubuntu-22.04")
    );
}

#[test]
fn settings_restore_keeps_both_success_and_refresh_error_visible() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::Full, stats).with_status_issue(Some(
        Issue::new(ErrorCode::PermissionDenied).with_detail("synthetic refresh failure"),
    ));
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    let backup = session
        .state
        .status
        .backups
        .first()
        .expect("a listed backup")
        .clone();

    session.restore_backup(backup.clone());

    let feedback = session.settings_restore().expect("keyed restore result");
    assert!(feedback.restored, "the restore itself succeeded");
    assert!(
        feedback.message.contains("已换回备份里的配置")
            && feedback.message.contains("没能刷新备份列表"),
        "both the genuine result and the refresh error stay visible: {}",
        feedback.message
    );
}

#[test]
fn each_client_is_written_by_its_own_button() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let claude = Target::native(ClientId::from_static("claude-code"));
    let codex = Target::native(ClientId::from_static("codex"));
    assert_eq!(
        stats.borrow().configure_calls,
        0,
        "connecting writes nothing"
    );
    for target in writable_targets(&session) {
        assert_eq!(session.write_label(&target), Some(ButtonLabel::Replace));
        assert!(session.can_write(&target));
    }

    session
        .write_target(&claude)
        .expect("the client is written");
    assert_eq!(
        stats.borrow().last_configure_targets,
        std::slice::from_ref(&claude)
    );
    assert_eq!(session.row_state(&claude), RowState::Written);
    assert_eq!(
        session.write_label(&claude),
        None,
        "nothing is left to write"
    );
    assert_eq!(
        row_text(&session, &claude).as_deref(),
        Some(session.copy().reopen_client())
    );
    assert_eq!(session.row_state(&codex), RowState::NotWritten);
    assert!(!session.can_undo_all(), "one write has its own Undo");

    session.write_target(&codex).expect("the second is written");
    assert_eq!(session.row_state(&claude), RowState::Written);
    assert!(session.can_undo_all());

    // An undone client is up for writing again; the other one is not.
    session.undo_target(codex.clone());
    assert_eq!(session.write_label(&codex), Some(ButtonLabel::Replace));
    assert_eq!(session.write_label(&claude), None);
}

#[test]
fn another_key_makes_every_written_client_worth_writing_again() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let claude = Target::native(ClientId::from_static("claude-code"));
    let codex = Target::native(ClientId::from_static("codex"));
    session.write_target(&claude).expect("the first key");
    session.write_target(&codex).expect("the first key");

    session.change_key();
    assert_eq!(
        session.write_label(&claude),
        None,
        "there is no key to write"
    );
    session.set_test_key_input("sk-second-key");
    session.submit_key().expect("the second key is valid");
    session.set_screen(Screen::Clients);
    let again = session.copy().write_again();
    for target in [&claude, &codex] {
        assert_eq!(session.write_label(target), Some(ButtonLabel::ReplaceAgain));
        assert_eq!(row_text(&session, target).as_deref(), Some(again));
        assert!(session.can_undo(target), "it can still be undone");
    }

    // One client gets the new key, and the other still says that it has not.
    session.write_target(&claude).expect("the second key");
    assert_eq!(session.write_label(&claude), None);
    assert_eq!(session.write_label(&codex), Some(ButtonLabel::ReplaceAgain));
    assert_eq!(row_text(&session, &codex).as_deref(), Some(again));
}

#[test]
fn a_failure_with_the_last_key_is_forgotten_with_that_key() {
    let (mut session, _) = session_with_key(Scenario::PartialFailure);
    let codex = Target::native(ClientId::from_static("codex"));
    session.write_target(&codex).expect("a report");
    assert_eq!(session.row_state(&codex), RowState::Failed);
    assert_eq!(session.write_label(&codex), Some(ButtonLabel::Retry));

    session.change_key();
    session.set_test_key_input("sk-second-key");
    session.submit_key().expect("the second key is valid");
    assert_eq!(session.write_label(&codex), Some(ButtonLabel::Replace));
}

/// Codex has the ChatGPT app's name only where that app is.
#[test]
fn codex_without_the_chatgpt_app_goes_by_its_own_name() {
    let codex = Target::native(ClientId::from_static("codex"));
    for (chatgpt_app, name) in [
        (Some(true), "ChatGPT 客户端 / Codex"),
        (None, "ChatGPT 客户端 / Codex"),
        (Some(false), "Codex"),
    ] {
        let mut detection = native_inventory(&["codex"]);
        detection.chatgpt_app = chatgpt_app;
        let session = UiSession::new(Box::new(ActiveSetupCore::new(detection)), Language::Chinese);
        let alone = chatgpt_app == Some(false);
        assert_eq!(session.target_label(&codex), name);
        assert_eq!(session.is_codex_alone(&codex), alone);
        assert!(session.is_codex_alone(&Target::wsl(codex.client, "Ubuntu")));
        let status = &session.state.status.clients[0];
        let (_, about) = session.row_detail(status, &codex).expect("a line below");
        let copy = session.copy();
        assert_eq!(about, copy.client_about(codex.client, alone));
        assert_eq!(about.contains("普通聊天不变"), !alone);
    }
}

#[test]
fn a_reopened_app_shows_what_is_already_written() {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let codex = Target::native(ClientId::from_static("codex"));
    stats.borrow_mut().recorded_targets.push(codex.clone());
    let core = FakeCore::with_stats(Scenario::Full, stats.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("the key is valid");

    assert!(
        session.state.results.is_none(),
        "nothing was written in this run"
    );
    assert_eq!(session.row_state(&codex), RowState::Written);
    assert_eq!(
        session.write_label(&codex),
        Some(ButtonLabel::ReplaceAgain),
        "writing again refreshes the key in the file"
    );
    assert_ne!(
        row_text(&session, &codex).as_deref(),
        Some(session.copy().write_again()),
        "nobody knows whether the key in the file is another one"
    );
}

#[test]
fn a_rescan_notices_a_file_that_was_changed_back() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let codex = Target::native(ClientId::from_static("codex"));
    write_all(&mut session).expect("both clients are written");
    session.rescan();
    assert_eq!(session.write_label(&codex), None, "nothing changed on disk");

    stats
        .borrow_mut()
        .recorded_targets
        .retain(|target| *target != codex);
    session.rescan();
    assert_eq!(session.row_state(&codex), RowState::NotWritten);
    assert_eq!(session.write_label(&codex), Some(ButtonLabel::Replace));
}

#[test]
fn undo_all_restores_only_successful_writes_across_configure_runs() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let claude = Target::native(ClientId::from_static("claude-code"));
    let codex_target = Target::native(ClientId::from_static("codex"));

    let first = session.write_target(&claude).expect("first report");
    assert_eq!(
        first.outcome_for(&claude).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert!(first.outcome_for(&codex_target).is_none());

    // Each client is written in a run of its own.
    let latest = session.write_target(&codex_target).expect("second report");
    assert_eq!(latest.outcomes.len(), 2, "the first write is still listed");
    assert_eq!(
        latest.outcome_for(&claude).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );

    let expected = vec![claude.clone(), codex_target.clone()];
    let recorded = stats.borrow().recorded_targets.clone();
    assert_eq!(recorded, expected);

    session.undo_all();
    let report = session.state.results.as_ref().expect("results");
    let mut restored: Vec<_> = report
        .outcomes
        .iter()
        .map(|outcome| {
            assert_eq!(outcome.status, OutcomeStatus::Undone);
            outcome.target.clone()
        })
        .collect();
    restored.sort();
    let mut expected_sorted = expected.clone();
    expected_sorted.sort();
    assert_eq!(restored, expected_sorted);
    assert_eq!(recorded, expected);
    let stats = stats.borrow();
    assert_eq!(stats.undo_calls, 1);
    assert_eq!(stats.last_undo_targets, expected);
    assert!(stats.recorded_targets.is_empty());
}

fn outcome_for(target: Target, status: OutcomeStatus) -> TargetOutcome {
    TargetOutcome {
        target,
        status,
        issue: None,
        backup: None,
        note: None,
        can_undo: matches!(
            status,
            OutcomeStatus::Configured | OutcomeStatus::NeedsRestart
        ),
    }
}

#[test]
fn report_stats_count_each_target_once_and_keep_statuses_exclusive() {
    let claude = ClientId::from_static("claude-code");
    let report = Report {
        outcomes: vec![
            outcome_for(Target::native(claude), OutcomeStatus::Configured),
            outcome_for(
                Target::wsl(claude, "Ubuntu-22.04"),
                OutcomeStatus::NeedsRestart,
            ),
            outcome_for(Target::wsl(claude, "Debian"), OutcomeStatus::ManualSteps),
            outcome_for(
                Target::native(ClientId::from_static("codex")),
                OutcomeStatus::AwaitingConfirmation,
            ),
            outcome_for(
                Target::native(ClientId::from_static("cursor")),
                OutcomeStatus::Failed,
            ),
            outcome_for(
                Target::native(ClientId::from_static("opencode")),
                OutcomeStatus::Undone,
            ),
            outcome_for(
                Target::native(ClientId::from_static("cline")),
                OutcomeStatus::Skipped,
            ),
        ],
        ..Report::default()
    };
    let stats = report.stats();
    assert_eq!(stats.total(), 7);
    assert_eq!(stats.configured, 2, "needs-restart counts as configured");
    assert_eq!(stats.needs_restart, 1);
    assert_eq!(stats.failed, 1);
    assert_eq!(stats.manual, 1);
    assert_eq!(stats.awaiting, 1);
    assert_eq!(stats.undone, 1);
    assert_eq!(stats.skipped, 1);

    let mut duplicated = report.clone();
    duplicated.outcomes.push(report.outcomes[0].clone());
    duplicated.outcomes.push(report.outcomes[1].clone());
    assert_eq!(
        duplicated.stats(),
        stats,
        "one client + scope combination counts once"
    );
    duplicated.dedupe_outcomes();
    assert_eq!(duplicated.outcomes.len(), 7);
    assert_eq!(duplicated.stats().total(), 7);
}

#[test]
fn full_results_summary_and_snapshot_share_one_count_of_supported_targets() {
    let (mut session, _) = session_with_key(Scenario::Full);
    write_all(&mut session).expect("report");
    let report = session.state.results.as_ref().expect("results");
    let stats = report.stats();
    assert_eq!(
        (
            stats.total(),
            stats.configured,
            stats.failed,
            stats.manual,
            stats.awaiting
        ),
        (6, 6, 0, 0, 0)
    );
    assert_eq!(stats.needs_restart, 2);

    let unique: BTreeSet<Target> = report.outcomes.iter().map(|o| o.target.clone()).collect();
    assert_eq!(unique.len(), 6, "each client + scope appears once");

    let lines = session.text_snapshot();
    for line in [
        "Claude Code — 已配置 Alloto",
        "Claude 桌面端 — 正在用 Alloto",
        "ChatGPT 客户端 / Codex — 已配置 Alloto",
        "OpenCode — 正在用 Alloto",
        "Kilo Code — 正在用 Alloto",
        "Cherry Studio — 正在用 Alloto",
    ] {
        assert_eq!(lines.iter().filter(|text| *text == line).count(), 1);
    }
    assert!(
        lines
            .iter()
            .any(|line| line == session.copy().reopen_client())
    );

    let claude_code = report
        .outcome_for(&Target::native(ClientId::from_static("claude-code")))
        .expect("claude code row");
    assert_eq!(claude_code.status, OutcomeStatus::Configured);
}

#[test]
fn partial_failure_summary_adds_up_for_supported_targets() {
    let (mut session, _) = session_with_key(Scenario::PartialFailure);
    write_all(&mut session).expect("report");
    let stats = session.state.results.as_ref().expect("results").stats();
    assert_eq!(
        (
            stats.total(),
            stats.configured,
            stats.failed,
            stats.manual,
            stats.awaiting
        ),
        (6, 4, 2, 0, 0)
    );
}

#[test]
fn retry_replaces_only_its_own_row_and_keeps_the_total() {
    let (mut session, _) = session_with_key(Scenario::Full);
    write_all(&mut session).expect("report");
    let codex = Target::native(ClientId::from_static("codex"));
    let untouched = Target::native(ClientId::from_static("claude-code"));
    let untouched_before = session
        .state
        .results
        .as_ref()
        .expect("results")
        .outcome_for(&untouched)
        .cloned()
        .expect("claude code row");

    {
        let report = session.state.results.as_mut().expect("results");
        let row = report
            .outcomes
            .iter_mut()
            .find(|outcome| outcome.target == codex)
            .expect("codex row");
        row.status = OutcomeStatus::Failed;
        row.can_undo = false;
    }
    session.write_target(&codex).expect("a report");

    let report = session.state.results.as_ref().expect("results");
    let stats = report.stats();
    assert_eq!(stats.total(), 6);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.configured, 6);
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(report.outcome_for(&untouched), Some(&untouched_before));
}

#[test]
fn undo_replaces_only_its_own_row_and_moves_the_count() {
    let (mut session, _) = session_with_key(Scenario::Full);
    write_all(&mut session).expect("report");
    let before = session.state.results.as_ref().expect("results").stats();
    let codex = Target::native(ClientId::from_static("codex"));
    session.undo_target(codex.clone());

    let report = session.state.results.as_ref().expect("results");
    let stats = report.stats();
    assert_eq!(stats.total(), before.total());
    assert_eq!(stats.configured, before.configured - 1);
    assert_eq!(stats.undone, 1);
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.status),
        Some(OutcomeStatus::Undone)
    );
    assert_eq!(session.row_state(&codex), RowState::NotWritten);
    assert!(
        !session.can_undo(&codex),
        "an undone write is not undone again"
    );
    assert_eq!(session.write_label(&codex), Some(ButtonLabel::Replace));
}

#[test]
fn request_level_failure_adds_no_result_rows() {
    let (mut session, _) = session_with_key(Scenario::RequestFailed);
    let report = write_all(&mut session).expect("a failed request is still a report");
    assert!(report.issue.is_some());
    assert!(report.outcomes.is_empty());
    assert_eq!(report.stats().total(), 0);
    assert_eq!(session.state.screen, Screen::Clients);

    let snapshot = session.text_snapshot();
    assert!(snapshot.iter().any(|line| line.contains("没有权限")));
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("正在用 Alloto") || line.contains("已配置 Alloto"))
    );
}

#[test]
fn ordinary_session_never_claims_a_demo_or_a_write() {
    let mut session = ui::ordinary::ordinary_session_with_language(Language::Chinese);
    assert!(session.key_entry_enabled());
    assert_eq!(session.capabilities(), Capabilities::ORDINARY);
    let copy = session.copy();
    let key = session.text_snapshot();
    assert!(!key.iter().any(|line| line == copy.demo_data_badge()));
    assert!(
        !key.iter()
            .any(|line| line == copy.key_unavailable_guidance()),
        "this build does take a key: {key:?}"
    );
    assert!(session.masked_key().is_none());
    assert!(write_all(&mut session).is_none());
    assert!(session.state.results.is_none());

    session.set_screen(Screen::Clients);
    let clients = session.text_snapshot();
    assert!(!clients.iter().any(|line| line.contains("正在用 Alloto")));

    session.set_screen(Screen::Settings);
    let settings = session.text_snapshot();
    assert!(settings.iter().any(|line| line == "未连接"));
    assert!(
        !settings
            .iter()
            .any(|line| line == copy.settings_update_heading()),
        "an update row needs something that can update: {settings:?}"
    );
    assert!(session.state.settings.last_sync.is_none());
    assert_eq!(session.state.settings.update, ui::model::UpdateState::Idle);
}

/// An ordinary core whose explicit Test succeeds without network I/O. The
/// synthetic Key lifecycle tests use it to prove that only a successful Test
/// unlocks a persistent Save.
struct KeyEntryCore {
    inner: ui::ordinary::OrdinaryCore,
}

impl CoreApi for KeyEntryCore {
    fn status(&self) -> Report {
        self.inner.status()
    }

    fn fetch_models(&mut self, _key: &ApiKey) -> Result<KeyValidation, Issue> {
        Ok(KeyValidation {
            catalog: Catalog {
                models: vec![Model {
                    id: "test-model".to_owned(),
                    display_name: "Test Model".to_owned(),
                }],
            },
            shared_catalog: None,
            endpoint: None,
        })
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        Some(Arc::new(AcceptingKeyValidator))
    }
}

struct AcceptingKeyValidator;

impl KeyValidator for AcceptingKeyValidator {
    fn validate(&self, _key: &ApiKey) -> Result<KeyValidation, Issue> {
        Ok(KeyValidation {
            catalog: Catalog {
                models: vec![Model {
                    id: "test-model".to_owned(),
                    display_name: "Test Model".to_owned(),
                }],
            },
            shared_catalog: None,
            endpoint: None,
        })
    }
}

fn key_entry_session(api: Arc<SyntheticCredentials>) -> UiSession {
    key_entry_session_with_language(api, Language::Chinese)
}

fn key_entry_session_with_language(
    api: Arc<SyntheticCredentials>,
    language: Language,
) -> UiSession {
    let detection = native_inventory(&["claude-code"]);
    UiSession::new(
        Box::new(KeyEntryCore {
            inner: ui::ordinary::OrdinaryCore::with_detection(detection),
        }),
        language,
    )
    .with_key_entry(api)
}

fn apply_load(session: &mut UiSession, api: &SyntheticCredentials) -> bool {
    let job = session.begin_key_load().expect("load starts");
    let CredentialJob::Load { generation, .. } = job else {
        panic!("expected a load job");
    };
    session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read(),
    })
}

fn apply_remove(session: &mut UiSession, api: &SyntheticCredentials) -> bool {
    let job = session.begin_key_remove().expect("remove starts");
    let CredentialJob::Remove { generation, .. } = job else {
        panic!("expected a remove job");
    };
    session.apply_key_outcome(CredentialOutcome::Remove {
        generation,
        result: api.remove(),
    })
}

/// A session whose key went through Continue, including the save that follows.
fn connected_session(
    api: Arc<SyntheticCredentials>,
    platform: CopyPlatform,
    remember: Option<bool>,
) -> UiSession {
    let mut session = recovery_session_for(platform, api.clone(), remember);
    let key = "sk-connected-session-key";
    session.paste_key_text(key).expect("private draft");
    let check = session.begin_key_continue().expect("Continue starts");
    assert!(session.apply_key_test(check.execute()));
    if let Some(job) = session.take_key_continue_save_job() {
        let CredentialJob::Save { generation, .. } = job else {
            panic!("expected a save job");
        };
        assert!(session.apply_key_outcome(CredentialOutcome::Save {
            generation,
            result: api.store(&StoredApiKey::parse(key).expect("candidate key")),
        }));
    }
    assert!(session.connected());
    session
}

fn accept_key_draft(session: &mut UiSession) -> bool {
    let job = session.begin_key_test().expect("Test starts");
    session.apply_key_test(job.execute())
}

fn apply_save(session: &mut UiSession, api: &SyntheticCredentials, candidate: &str) -> bool {
    let job = session.begin_key_save().expect("save starts");
    let CredentialJob::Save { generation, .. } = job else {
        panic!("expected a save job");
    };
    session.apply_key_outcome(CredentialOutcome::Save {
        generation,
        result: api.store(&StoredApiKey::parse(candidate).expect("candidate key")),
    })
}

/// A Key lifecycle with the ordinary durable-preference gate attached.
///
/// `None` models a first launch (remember shows the platform default); `Some`
/// models an already recorded explicit choice. The original recovery tests
/// pin the macOS policy so they keep testing the same Keychain rules when the
/// workspace suite runs natively on Windows.
fn recovery_session_for(
    platform: CopyPlatform,
    api: Arc<SyntheticCredentials>,
    remember: Option<bool>,
) -> UiSession {
    let preferences = Arc::new(SyntheticPreferences::default());
    if let Some(remember) = remember {
        preferences
            .save_remember_key(remember)
            .expect("store the remember choice");
    }
    key_entry_session(api)
        .with_platform(platform)
        .with_preferences(preferences)
}

fn recovery_session(api: Arc<SyntheticCredentials>, remember: Option<bool>) -> UiSession {
    recovery_session_for(CopyPlatform::MacOs, api, remember)
}

#[test]
fn remember_off_prevents_the_startup_read_but_explicit_load_still_works() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session(api.clone(), Some(false));

    assert!(!session.remember_key_on(), "the explicit off is loaded");
    assert!(
        session.begin_startup_key_load().is_none(),
        "remember off must prevent the automatic read"
    );
    assert!(api.calls().is_empty(), "the store was not touched");
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Idle));

    assert!(apply_load(&mut session, &api));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert_eq!(
        api.calls(),
        ["read"],
        "an explicit user action may still use the interactive read"
    );
}

#[test]
fn startup_recovery_reads_without_prompt_and_test_never_touches_the_store() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session(api.clone(), None);

    assert!(
        session.remember_key_on(),
        "a first launch defaults to remembering on a persistent platform"
    );
    let job = session
        .begin_startup_key_load()
        .expect("startup read starts");
    let CredentialJob::Load {
        generation, read, ..
    } = job
    else {
        panic!("expected a load job");
    };
    assert_eq!(read, RecoveryReadKind::WithoutPrompt);
    assert!(
        session.begin_key_load().is_none(),
        "an explicit read cannot overlap the startup read"
    );
    assert!(session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read_noninteractive(),
    }));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(
        session.begin_startup_key_load().is_none(),
        "a completed startup read is never repeated"
    );

    let calls = api.calls();
    let job = session.begin_key_test().expect("Test uses the active key");
    let _ = session.apply_key_test(job.execute());
    assert_eq!(
        api.calls(),
        calls,
        "Test Key is read-only and never touches the credential store"
    );
}

#[test]
fn startup_denial_keeps_the_stored_key_and_explicit_retry_is_interactive() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session(api.clone(), None);

    api.fail_next(CredentialError::AccessDenied);
    let job = session
        .begin_startup_key_load()
        .expect("startup read starts");
    let CredentialJob::Load { generation, .. } = job else {
        panic!("expected a load job");
    };
    assert!(session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read_noninteractive(),
    }));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Denied));
    assert!(api.stored_matches("stored-secret-old"));
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(!api.calls().contains(&"store"));
    assert!(
        session.begin_startup_key_load().is_none(),
        "denial must not loop on the automatic read"
    );

    // Entering a new key is the existing explicit draft/save path. It keeps the
    // old stored item until a real save, and this recovery path writes nothing.
    session
        .paste_key_text("replacement-new-key")
        .expect("new key draft");
    assert!(session.key_entry_has_draft());
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(!api.calls().contains(&"store"));
    assert!(api.stored_matches("stored-secret-old"));
    session.clear_key_draft();
    assert!(!session.key_entry_has_draft());

    let job = session.begin_key_load().expect("explicit retry starts");
    let CredentialJob::Load {
        generation, read, ..
    } = job
    else {
        panic!("expected a load job");
    };
    assert_eq!(read, RecoveryReadKind::UserAction);
    assert!(session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read(),
    }));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert_eq!(api.calls(), ["read_noninteractive", "read"]);
    assert!(api.stored_matches("stored-secret-old"));
}

#[test]
fn an_edit_during_the_startup_read_releases_only_when_its_result_arrives() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session(api.clone(), None);

    let job = session
        .begin_startup_key_load()
        .expect("startup read starts");
    let CredentialJob::Load { generation, .. } = job else {
        panic!("expected a load job");
    };
    session.append_key_text("replacement-draft");
    assert!(session.key_entry_has_draft());
    assert!(
        session.key_entry_is_pending(),
        "the native read still occupies the store"
    );
    assert!(session.begin_startup_key_load().is_none());
    assert!(session.begin_key_load().is_none());

    assert!(!session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read_noninteractive(),
    }));
    assert!(!session.key_entry_is_pending());
    assert!(session.key_entry_has_draft());
    assert!(api.stored_matches("stored-secret-old"));
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(!api.calls().contains(&"store"));
}

#[test]
fn windows_startup_loads_the_saved_key_without_a_prompt_by_default() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session_for(CopyPlatform::Windows, api.clone(), None);

    assert!(session.remember_key_on(), "Windows defaults to remembering");
    let job = session
        .begin_startup_key_load()
        .expect("Windows normal start loads the saved key");
    let CredentialJob::Load {
        generation, read, ..
    } = job
    else {
        panic!("expected a load job");
    };
    assert_eq!(read, RecoveryReadKind::WithoutPrompt);
    assert!(session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read_noninteractive(),
    }));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert_eq!(session.key_entry_mask(), Some(KEY_MASK));
    assert!(session.key_entry_has_active());
    assert!(!session.key_entry_has_draft());
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(!api.calls().contains(&"store"));
    assert!(!api.calls().contains(&"remove"));
    assert!(
        session.begin_startup_key_load().is_none(),
        "a completed Windows startup read is never repeated"
    );

    let copy = session.copy();
    let lines = session.text_snapshot();
    assert!(lines.iter().any(|line| line == copy.key_storage_system()));
    assert!(
        !lines.iter().any(|line| line.contains("stored-secret-old")),
        "the loaded secret never reaches the snapshot"
    );
    assert!(
        !session.key_entry_can_load(),
        "a loaded key leaves nothing to load by hand"
    );
}

#[test]
fn windows_explicit_remember_off_prevents_startup_load_but_explicit_load_works() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session_for(CopyPlatform::Windows, api.clone(), Some(false));

    assert!(!session.remember_key_on(), "the explicit off is loaded");
    assert!(
        session.begin_startup_key_load().is_none(),
        "an explicit Windows off must prevent the automatic read"
    );
    assert!(api.calls().is_empty(), "the store was not touched");
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Idle));

    let copy = session.copy();
    let expected = copy.key_storage_not_remembered();
    let key_lines = session.text_snapshot();
    assert!(
        key_lines.iter().any(|line| line == expected),
        "explicit off says that the key will not be kept"
    );
    assert!(
        !key_lines
            .iter()
            .any(|line| line == copy.windows_key_storage_note()),
        "explicit off must not leave the unqualified automatic-load promise"
    );

    assert!(apply_load(&mut session, &api));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert_eq!(api.calls(), ["read"]);

    // Explicit loads keep reporting their errors; only startup failures are
    // quiet on Windows.
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session_for(CopyPlatform::Windows, api.clone(), Some(false));
    api.fail_next(CredentialError::AccessDenied);
    assert!(apply_load(&mut session, &api));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Denied));
}

#[test]
fn windows_explicit_delete_is_not_resurrected_on_the_next_start() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut first = recovery_session_for(CopyPlatform::Windows, api.clone(), None);
    let job = first
        .begin_startup_key_load()
        .expect("first start loads the saved key");
    let CredentialJob::Load { generation, .. } = job else {
        panic!("expected a load job");
    };
    assert!(first.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read_noninteractive(),
    }));
    assert_eq!(first.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert!(first.can_remove_saved_key());
    assert!(apply_remove(&mut first, &api));
    assert_eq!(first.key_entry_status(), Some(&KeyEntryStatus::Missing));
    assert_eq!(first.key_entry_mask(), None);
    assert!(!first.key_entry_has_active());
    assert!(!api.stored_is_some(), "the fixed item was deleted");

    let mut reopened = recovery_session_for(CopyPlatform::Windows, api.clone(), None);
    let job = reopened
        .begin_startup_key_load()
        .expect("the next normal start still checks the fixed item");
    let CredentialJob::Load { generation, .. } = job else {
        panic!("expected a load job");
    };
    assert!(reopened.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read_noninteractive(),
    }));
    assert_eq!(reopened.key_entry_status(), Some(&KeyEntryStatus::Missing));
    assert_eq!(reopened.key_entry_mask(), None);
    assert!(!reopened.key_entry_has_active());
    assert!(!reopened.key_entry_has_draft());
    assert_eq!(
        api.calls(),
        ["read_noninteractive", "remove", "read_noninteractive"],
        "a deleted key is never rewritten or resurrected"
    );
    assert!(!api.calls().contains(&"store"));
    let lines = reopened.text_snapshot();
    assert!(reopened.key_message().is_none());
    assert!(!lines.iter().any(|line| line.contains("stored-secret-old")));
}

#[test]
fn windows_startup_fails_closed_when_the_preference_choice_cannot_be_loaded() {
    for unreadable_store in [false, true] {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut session = key_entry_session(api.clone()).with_platform(CopyPlatform::Windows);
        if unreadable_store {
            preferences.fail_next_load();
            session = session.with_preferences(preferences.clone());
            assert!(session.preferences_available());
            assert!(
                !session.remember_key_available(),
                "an unreadable preference record leaves the switch unavailable"
            );
        } else {
            assert!(!session.preferences_available());
        }
        assert!(
            session.begin_startup_key_load().is_none(),
            "an unbound or unreadable preference choice cannot prove there is no saved opt-out, so no startup read runs"
        );
        assert!(
            api.calls().is_empty(),
            "fail-closed startup must not touch the credential store"
        );
        assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Idle));
        assert_eq!(session.key_entry_mask(), None);
        assert!(!session.key_entry_has_active());
        assert!(!session.key_entry_has_draft());
        assert_eq!(session.state.key_state, KeyState::Missing);

        let copy = session.copy();
        let key_lines = session.text_snapshot();
        assert!(
            key_lines
                .iter()
                .any(|line| line == copy.key_storage_not_remembered()),
            "nothing is promised that a failed startup cannot keep: {key_lines:?}"
        );
        assert!(!key_lines.iter().any(
            |line| line == copy.windows_key_storage_note() || line == copy.key_storage_system()
        ));
        for forbidden in [
            "读取或保存系统凭据失败",
            "系统拒绝访问",
            "无法使用系统凭据存储",
            "The system credential operation failed",
            "refused access",
            "cannot use the system credential store",
            "stored-secret-old",
        ] {
            assert!(
                !key_lines.iter().any(|line| line.contains(forbidden)),
                "fail-closed startup must not show {forbidden:?}: {key_lines:?}"
            );
        }

        if unreadable_store {
            preferences.fail_next_load();
        }
        session.set_screen(Screen::Settings);
        assert_eq!(
            api.calls(),
            Vec::<&str>::new(),
            "Settings never reads the credential store"
        );
    }
}

#[test]
fn windows_startup_missing_unreadable_or_invalid_leaves_the_key_blank_without_an_error() {
    for (stored, failure) in [
        (None, None),
        (
            Some("stored-secret-old"),
            Some(CredentialError::AccessDenied),
        ),
        (
            Some("stored-secret-old"),
            Some(CredentialError::Unavailable),
        ),
        (
            Some("stored-secret-old"),
            Some(CredentialError::InvalidStoredValue),
        ),
        (
            Some("stored-secret-old"),
            Some(CredentialError::Platform { code: 5 }),
        ),
    ] {
        let api = Arc::new(SyntheticCredentials::persistent(stored));
        let mut session = recovery_session_for(CopyPlatform::Windows, api.clone(), None);
        if let Some(error) = failure {
            api.fail_next(error);
        }
        let job = session
            .begin_startup_key_load()
            .expect("Windows startup read starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(session.apply_key_outcome(CredentialOutcome::Load {
            generation,
            result: api.read_noninteractive(),
        }));
        assert_eq!(
            session.key_entry_status(),
            Some(&KeyEntryStatus::Missing),
            "a missing, unreadable, or invalid saved key leaves the normal blank state"
        );
        assert_eq!(session.key_entry_mask(), None);
        assert!(!session.key_entry_has_active());
        assert!(!session.key_entry_has_draft());
        assert_eq!(session.state.key_state, KeyState::Missing);
        assert_eq!(api.calls(), ["read_noninteractive"]);
        assert!(!api.calls().contains(&"store"));
        assert!(!api.calls().contains(&"remove"));
        if stored.is_some() {
            assert!(
                api.stored_matches("stored-secret-old"),
                "a failed startup read never deletes the stored item"
            );
        }
        assert!(
            session.begin_startup_key_load().is_none(),
            "a failed startup read never loops"
        );

        let copy = session.copy();
        let lines = session.text_snapshot();
        assert!(session.key_message().is_none());
        assert!(lines.iter().any(|line| line == copy.key_storage_system()));
        for forbidden in [
            "读取或保存系统凭据失败",
            "系统拒绝访问",
            "还需要你在系统中完成一步操作",
            "无法使用系统凭据存储",
            "The system credential operation failed",
            "refused access",
            "needs one more step",
            "cannot use the system credential store",
            "stored-secret-old",
        ] {
            assert!(
                !lines.iter().any(|line| line.contains(forbidden)),
                "quiet Windows startup must not show {forbidden:?}: {lines:?}"
            );
        }
    }
}

#[test]
fn windows_startup_result_never_overwrites_a_newer_user_edit() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = recovery_session_for(CopyPlatform::Windows, api.clone(), None);
    let job = session
        .begin_startup_key_load()
        .expect("Windows startup read starts");
    let CredentialJob::Load { generation, .. } = job else {
        panic!("expected a load job");
    };
    session.append_key_text("newer-user-draft");
    assert!(session.key_entry_has_draft());
    assert!(session.key_entry_is_pending());

    assert!(!session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read_noninteractive(),
    }));
    assert!(!session.key_entry_is_pending());
    assert!(session.key_entry_has_draft());
    assert!(!session.key_entry_has_active());
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Idle));
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(api.stored_matches("stored-secret-old"));
    let lines = session.text_snapshot();
    assert!(!lines.iter().any(|line| line.contains("stored-secret-old")));
    assert!(!lines.iter().any(|line| line.contains("newer-user-draft")));
}

#[test]
fn macos_startup_policy_keeps_the_existing_noninteractive_statuses() {
    for (error, expected) in [
        (CredentialError::AccessDenied, KeyEntryStatus::Denied),
        (
            CredentialError::InteractionRequired,
            KeyEntryStatus::InteractionRequired,
        ),
        (CredentialError::Unavailable, KeyEntryStatus::Unavailable),
        (
            CredentialError::InvalidStoredValue,
            KeyEntryStatus::Failed(CredentialError::InvalidStoredValue),
        ),
    ] {
        let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
        let mut session = recovery_session_for(CopyPlatform::MacOs, api.clone(), None);
        api.fail_next(error);
        let job = session
            .begin_startup_key_load()
            .expect("macOS startup read starts");
        let CredentialJob::Load { generation, .. } = job else {
            panic!("expected a load job");
        };
        assert!(session.apply_key_outcome(CredentialOutcome::Load {
            generation,
            result: api.read_noninteractive(),
        }));
        assert_eq!(session.key_entry_status(), Some(&expected));
        assert!(api.stored_matches("stored-secret-old"));
        assert!(!api.calls().contains(&"store"));
    }
}

#[test]
fn key_entry_starts_without_store_access_and_never_snapshots_plaintext() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone());

    let startup = session.text_snapshot();
    assert!(api.calls().is_empty(), "launch must not touch the store");
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Idle));
    assert!(
        session.key_message().is_none(),
        "an empty field needs no words"
    );
    assert!(
        !startup
            .iter()
            .any(|line| line.contains("stored-secret-old"))
    );

    session
        .paste_key_text("draft-plain-text")
        .expect("single-line paste");
    let snapshot = session.text_snapshot();
    assert_eq!(session.masked_key().as_deref(), Some(KEY_MASK));
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("draft-plain-text"))
    );
    assert!(snapshot.iter().any(|line| line == KEY_MASK));
    assert!(
        session.key_for_copy().is_none(),
        "a credential-store key must never be copyable from Steps"
    );
}

#[test]
fn ordinary_key_continue_is_actionable_only_with_a_key_and_advances_after_verification() {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = key_entry_session(api.clone());
    assert!(
        !session.key_entry_can_continue(),
        "an empty Key is not actionable"
    );
    assert!(!session.key_entry_current_verified());
    assert_eq!(
        session.continue_from_verified_key(),
        ContinueStep::Blocked,
        "an unverified Key cannot continue"
    );
    assert_eq!(session.state.screen, Screen::Key);

    session
        .paste_key_text("continue-draft")
        .expect("single-line draft");
    assert!(session.key_entry_can_continue());
    assert!(!session.key_entry_current_verified());

    let job = session.begin_key_test().expect("Test starts");
    assert!(
        !session.key_entry_can_continue(),
        "an in-flight test is not actionable"
    );
    assert!(
        session.begin_key_test().is_none(),
        "a duplicate click starts nothing"
    );
    assert!(session.apply_key_test(job.execute()));
    assert!(session.key_entry_current_verified());
    assert!(session.key_entry_can_continue());
    assert_eq!(session.state.screen, Screen::Key);

    assert_eq!(session.continue_from_verified_key(), ContinueStep::Advanced);
    assert_eq!(session.state.screen, Screen::Clients);

    // Returning to Connection keeps the verified current Key: Continue
    // advances again without another probe.
    session.set_screen(Screen::Key);
    assert!(session.key_entry_current_verified());
    assert_eq!(session.continue_from_verified_key(), ContinueStep::Advanced);
    assert_eq!(session.state.screen, Screen::Clients);

    // Editing the Key withdraws the verified state before another Continue.
    session.set_screen(Screen::Key);
    session
        .paste_key_text("replacement-draft")
        .expect("replacement draft");
    assert!(!session.key_entry_current_verified());
    assert_eq!(session.continue_from_verified_key(), ContinueStep::Blocked);
    assert_eq!(session.state.screen, Screen::Key);
    assert!(session.key_entry_can_continue());
    let snapshot = session.text_snapshot();
    for plaintext in ["continue-draft", "replacement-draft"] {
        assert!(!snapshot.iter().any(|line| line.contains(plaintext)));
    }
    assert!(api.calls().is_empty(), "validation never touches the store");
}

#[test]
fn ordinary_key_continue_discards_a_late_result_after_an_edit_during_pending() {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = key_entry_session(api.clone());
    session.paste_key_text("first-draft").expect("first draft");
    let job = session.begin_key_test().expect("Test starts");

    session
        .paste_key_text("edited-during-pending")
        .expect("edit while the test is pending");
    assert!(!session.key_entry_is_validating());
    assert!(!session.key_entry_current_verified());

    assert!(
        !session.apply_key_test(job.execute()),
        "a late success for the replaced draft must be discarded"
    );
    assert_eq!(session.continue_from_verified_key(), ContinueStep::Blocked);
    assert_eq!(session.state.screen, Screen::Key);
    assert_eq!(session.state.key_state, KeyState::Missing);
    assert!(session.key_entry_has_draft());
    assert!(session.key_entry_can_continue());
    assert!(session.state.catalog.is_none());
    let snapshot = session.text_snapshot();
    for plaintext in ["first-draft", "edited-during-pending"] {
        assert!(!snapshot.iter().any(|line| line.contains(plaintext)));
    }
    assert!(api.calls().is_empty(), "validation never touches the store");
}

#[test]
fn ordinary_continue_departure_cancels_advance_and_keeps_evidence() {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = key_entry_session(api.clone());
    session
        .paste_key_text("departure-draft")
        .expect("private draft");
    let job = session.begin_key_continue().expect("Continue starts");
    assert_eq!(session.state.key_state, KeyState::Validating);

    session.set_screen(Screen::Settings);
    session.set_screen(Screen::Key);
    assert!(session.apply_key_test(job.execute()));

    assert_eq!(
        session.state.screen,
        Screen::Key,
        "returning to Connection must not rearm the cancelled advance"
    );
    assert_eq!(session.state.key_state, KeyState::Valid);
    assert!(session.key_entry_current_verified());
    assert!(session.has_key(), "valid evidence must be retained");
    assert!(session.state.catalog.is_some());
    assert!(api.calls().is_empty(), "validation never touches the store");

    // A later explicit Continue click may still use the retained evidence.
    assert_eq!(session.continue_from_verified_key(), ContinueStep::Advanced);
    assert_eq!(session.state.screen, Screen::Clients);
}

#[test]
fn nothing_can_be_written_until_continue_has_checked_the_key() {
    let mut session = UiSession::new(
        Box::new(ActiveSetupCore::new(native_inventory(&[
            "claude-code",
            "codex",
        ]))),
        Language::Chinese,
    )
    .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)));
    session
        .paste_key_text("continue-draft")
        .expect("private draft");
    let job = session.begin_key_continue().expect("Continue starts");
    session.set_screen(Screen::Clients);
    let targets = writable_targets(&session);
    assert_eq!(targets.len(), 2);
    for target in &targets {
        assert_eq!(session.write_label(target), Some(ButtonLabel::Replace));
        assert!(!session.can_write(target));
    }

    assert!(session.apply_key_test(job.execute()));
    assert_eq!(session.state.screen, Screen::Clients);
    assert_eq!(session.state.key_state, KeyState::Valid);
    assert!(targets.iter().all(|target| session.can_write(target)));
    assert!(session.state.results.is_none(), "nothing writes by itself");
}

#[test]
fn ordinary_continue_stale_result_does_not_consume_a_newer_continue_intent() {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = key_entry_session(api.clone());
    session.paste_key_text("first-draft").expect("first draft");
    let stale = session.begin_key_continue().expect("first Continue");

    session
        .paste_key_text("edited-during-pending")
        .expect("edit during pending");
    let fresh = session
        .begin_key_continue()
        .expect("new Continue after the edit");
    assert_eq!(session.state.key_state, KeyState::Validating);

    assert!(
        !session.apply_key_test(stale.execute()),
        "the stale success must be discarded"
    );
    assert_eq!(session.state.screen, Screen::Key);
    assert_eq!(session.state.key_state, KeyState::Validating);
    assert!(!session.has_key());
    assert!(session.state.catalog.is_none());

    assert!(session.apply_key_test(fresh.execute()));
    assert_eq!(session.state.screen, Screen::Clients);
    assert_eq!(session.state.key_state, KeyState::Valid);
    assert!(session.has_key());
    assert!(session.state.catalog.is_some());
    let snapshot = session.text_snapshot();
    for plaintext in ["first-draft", "edited-during-pending"] {
        assert!(!snapshot.iter().any(|line| line.contains(plaintext)));
    }
    assert!(api.calls().is_empty());
}

#[test]
fn continue_auto_saves_on_both_platforms_and_the_next_start_loads_it() {
    for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
        let key = "continue-auto-save-secret";
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut session = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        assert!(
            session.remember_key_on(),
            "first launch defaults to remembering"
        );
        session.paste_key_text(key).expect("private Continue draft");
        let probe = session.begin_key_continue().expect("Continue validates");
        assert!(session.apply_key_test(probe.execute()));
        assert_eq!(
            session.state.screen,
            Screen::Key,
            "Clients opens only after the automatic save finishes"
        );
        assert!(session.key_entry_is_saving());
        assert!(
            !session.key_entry_can_continue(),
            "duplicate Continue is disabled while saving"
        );
        assert!(api.calls().is_empty(), "validation never touches the store");
        let save = session
            .take_key_continue_save_job()
            .expect("Continue auto-save starts");
        let CredentialJob::Save { generation, .. } = save else {
            panic!("expected a save job");
        };
        let result = api.store(&StoredApiKey::parse(key).expect("candidate key"));
        assert!(result.is_ok());
        assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
        assert_eq!(session.state.screen, Screen::Clients);
        assert_eq!(session.state.key_state, KeyState::Valid);
        assert!(
            session.key_entry_current_verified(),
            "the saved Key keeps the accepted Test evidence"
        );
        assert!(session.has_key());
        assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Saved));
        assert!(!session.key_entry_has_draft());
        assert!(session.key_entry_has_active());
        assert_eq!(api.calls(), ["store"]);
        assert!(api.stored_matches(key));
        assert!(session.key_continue_unsaved_notice().is_none());
        assert!(
            !session
                .text_snapshot()
                .iter()
                .any(|line| line.contains(key))
        );
        let preference_calls = preferences.calls();
        assert!(
            !preference_calls.iter().any(|call| call.starts_with("save")),
            "auto-save must not change the remember preference: {preference_calls:?}"
        );

        // A normal next start loads the key through the existing startup path.
        let mut reopened = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        let load = reopened
            .begin_startup_key_load()
            .expect("next start loads the saved key");
        let CredentialJob::Load { generation, .. } = load else {
            panic!("expected a load job");
        };
        assert!(reopened.apply_key_outcome(CredentialOutcome::Load {
            generation,
            result: api.read_noninteractive(),
        }));
        assert_eq!(reopened.key_entry_status(), Some(&KeyEntryStatus::Loaded));
        assert!(reopened.key_entry_has_active());
        assert_eq!(reopened.key_entry_mask(), Some(KEY_MASK));
        assert_eq!(api.calls(), ["store", "read_noninteractive"]);
    }
}

#[test]
fn continue_auto_save_failure_advances_with_localized_redacted_warning() {
    for (language, expected) in [
        (
            Language::Chinese,
            "这个密钥没有存下来，下次打开时需要重新输入。",
        ),
        (
            Language::English,
            "This key was not saved. You will need to enter it again next time.",
        ),
    ] {
        let key = "continue-unsaved-secret";
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut session = key_entry_session_with_language(api.clone(), language)
            .with_platform(CopyPlatform::Windows)
            .with_preferences(preferences);
        session.paste_key_text(key).expect("private Continue draft");
        let probe = session.begin_key_continue().expect("Continue validates");
        assert!(session.apply_key_test(probe.execute()));
        let save = session
            .take_key_continue_save_job()
            .expect("Continue auto-save starts");
        let CredentialJob::Save { generation, .. } = save else {
            panic!("expected a save job");
        };
        api.fail_next(CredentialError::AccessDenied);
        let result = api.store(&StoredApiKey::parse(key).expect("candidate key"));
        assert!(result.is_err());
        assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
        assert_eq!(
            session.state.screen,
            Screen::Clients,
            "a save failure still enters Clients"
        );
        let warning = session
            .key_continue_unsaved_notice()
            .expect("the Clients screen shows the unsaved warning");
        assert_eq!(warning, expected);
        let snapshot = session.text_snapshot();
        assert!(
            snapshot.iter().any(|line| line == expected),
            "the warning belongs to the Clients snapshot: {snapshot:?}"
        );
        assert!(!snapshot.iter().any(|line| line.contains(key)));
        assert!(matches!(
            session.key_entry_status(),
            Some(KeyEntryStatus::Unsaved(CredentialError::AccessDenied))
        ));
        assert!(session.key_entry_has_draft());
        assert!(!session.key_entry_has_active());
        assert_eq!(session.state.key_state, KeyState::Valid);
        assert!(
            session.key_entry_current_verified(),
            "the exact verified draft stays current after the failed auto-save"
        );
        assert!(session.has_key());
        assert!(session.state.catalog.is_some());
        assert_eq!(api.calls(), ["store"]);

        // Leaving Clients clears the warning; the verified draft remains the
        // current Key and can still be configured or explicitly saved now.
        session.set_screen(Screen::Key);
        assert!(session.key_continue_unsaved_notice().is_none());
        assert!(session.key_entry_has_draft());
        assert!(session.key_entry_can_save());
    }
}

#[test]
fn continue_with_explicit_remember_off_never_writes_store_or_preference() {
    for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
        let key = "explicit-off-continue-secret";
        let old = "stored-secret-old";
        let api = Arc::new(SyntheticCredentials::persistent(Some(old)));
        let preferences = Arc::new(SyntheticPreferences::default());
        preferences
            .save_remember_key(false)
            .expect("record the explicit off choice");
        let mut session = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        let before = preferences.calls();
        assert!(!session.remember_key_on(), "the explicit off is loaded");
        session.paste_key_text(key).expect("private Continue draft");
        let probe = session.begin_key_continue().expect("Continue validates");
        assert!(session.apply_key_test(probe.execute()));
        assert_eq!(session.state.screen, Screen::Clients);
        assert!(session.take_key_continue_save_job().is_none());
        assert!(api.calls().is_empty(), "explicit off writes nothing");
        assert!(api.stored_matches(old), "the old stored key is unchanged");
        let after_continue = preferences.calls();
        assert_eq!(&after_continue[..before.len()], &before[..]);
        assert!(
            after_continue[before.len()..]
                .iter()
                .all(|call| *call == "load"),
            "Continue only re-reads the stored preference: {after_continue:?}"
        );
        assert_eq!(preferences.current_remember_key(), Some(false));
        assert!(
            session.key_continue_unsaved_notice().is_none(),
            "an explicit opt-out is not a save failure"
        );
        assert!(session.key_entry_current_verified());
        assert!(session.key_entry_has_draft());
        assert_eq!(session.state.key_state, KeyState::Valid);

        // Explicit Save remains available by the existing rules.
        session.set_screen(Screen::Key);
        assert!(session.key_entry_can_save());
        let save = session.begin_key_save().expect("explicit Save starts");
        let CredentialJob::Save { generation, .. } = save else {
            panic!("expected a save job");
        };
        let result = api.store(&StoredApiKey::parse(key).expect("candidate key"));
        assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
        assert_eq!(api.calls(), ["store"]);
        assert!(api.stored_matches(key));
        assert_eq!(preferences.calls(), after_continue);
        assert_eq!(preferences.current_remember_key(), Some(false));

        // The already-verified path also respects the explicit off.
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        preferences
            .save_remember_key(false)
            .expect("record the explicit off choice");
        let mut verified = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences);
        verified
            .paste_key_text(key)
            .expect("private verified draft");
        assert!(accept_key_draft(&mut verified));
        assert!(verified.key_entry_current_verified());
        assert_eq!(
            verified.continue_from_verified_key(),
            ContinueStep::Advanced
        );
        assert_eq!(verified.state.screen, Screen::Clients);
        assert!(verified.take_key_continue_save_job().is_none());
        assert!(api.calls().is_empty());
    }
}

#[test]
fn continue_auth_failure_writes_nothing_and_stays_on_connection() {
    let (port, count, handle) = loopback_sequence(vec![LoopbackReply::Respond(response_bytes(
        "401 Unauthorized",
        "",
    ))]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = ordinary_loopback_session(port, api.clone()).with_preferences(preferences);
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("private Continue draft");
    let job = session.begin_key_continue().expect("Continue validates");
    assert!(session.apply_key_test(job.execute()));
    let requests = handle.join().expect("loopback server");
    assert_request_is_one_synthetic_get(&requests, count.load(Ordering::SeqCst));
    assert_eq!(session.state.screen, Screen::Key);
    let KeyState::Invalid(issue) = &session.state.key_state else {
        panic!(
            "expected an invalid Key state, got {:?}",
            session.state.key_state
        );
    };
    assert_eq!(issue.code, ErrorCode::InvalidKey);
    assert!(
        session.take_key_continue_save_job().is_none(),
        "failed verification never saves"
    );
    assert!(api.calls().is_empty(), "an auth error writes nothing");
    assert!(session.key_continue_unsaved_notice().is_none());
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Idle));
    assert_no_plaintext_key(&session);
}

#[test]
fn continue_after_prior_verified_test_auto_saves_once_and_reuses_the_saved_key() {
    for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
        let key = "prior-verified-continue-secret";
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut session = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences);
        session.paste_key_text(key).expect("private verified draft");
        assert!(
            accept_key_draft(&mut session),
            "explicit Test only verifies"
        );
        assert!(session.key_entry_current_verified());
        assert_eq!(
            session.state.screen,
            Screen::Key,
            "Test Key remains test-only"
        );
        assert!(api.calls().is_empty(), "explicit Test never writes");

        assert_eq!(session.continue_from_verified_key(), ContinueStep::Saving);
        assert_eq!(session.state.screen, Screen::Key);
        assert!(session.key_entry_is_saving());
        assert!(
            !session.key_entry_can_continue(),
            "duplicate Continue is guarded while saving"
        );
        assert_eq!(
            session.continue_from_verified_key(),
            ContinueStep::Blocked,
            "a duplicate Continue click starts no second save"
        );
        let save = session
            .take_key_continue_save_job()
            .expect("one Continue save job");
        let CredentialJob::Save { generation, .. } = save else {
            panic!("expected a save job");
        };
        let result = api.store(&StoredApiKey::parse(key).expect("candidate key"));
        assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
        assert_eq!(session.state.screen, Screen::Clients);
        assert!(session.key_entry_current_verified());
        assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Saved));
        assert!(!session.key_entry_has_draft());
        assert_eq!(api.calls(), ["store"]);

        // Returning to Connection and pressing Continue again reuses the
        // verified saved key without another save.
        session.set_screen(Screen::Key);
        assert!(session.key_entry_current_verified());
        assert!(session.key_entry_can_continue());
        assert_eq!(session.continue_from_verified_key(), ContinueStep::Advanced);
        assert_eq!(session.state.screen, Screen::Clients);
        assert!(session.take_key_continue_save_job().is_none());
        assert_eq!(api.calls(), ["store"], "no duplicate save");

        // The explicit Test action still only tests the saved active key.
        session.set_screen(Screen::Key);
        let test = session.begin_key_test().expect("Test the saved active key");
        assert!(session.apply_key_test(test.execute()));
        assert_eq!(session.state.screen, Screen::Key);
        assert_eq!(api.calls(), ["store"], "Test Key never writes");
    }
}

#[test]
fn continue_stale_or_navigated_save_completion_never_navigates_or_warns_for_replacement() {
    // Leaving Connection for Settings cancels the auto-advance; the chosen
    // screen stays put and shows no Clients-only warning.
    let key = "navigated-save-secret";
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = key_entry_session(api.clone())
        .with_platform(CopyPlatform::Windows)
        .with_preferences(preferences.clone());
    session.paste_key_text(key).expect("draft");
    let probe = session.begin_key_continue().expect("Continue validates");
    assert!(session.apply_key_test(probe.execute()));
    let save = session.take_key_continue_save_job().expect("save starts");
    let CredentialJob::Save { generation, .. } = save else {
        panic!("expected a save job");
    };
    session.set_screen(Screen::Settings);
    api.fail_next(CredentialError::AccessDenied);
    let result = api.store(&StoredApiKey::parse(key).expect("candidate key"));
    assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
    assert_eq!(session.state.screen, Screen::Settings);
    assert!(session.key_continue_unsaved_notice().is_none());
    assert!(matches!(
        session.key_entry_status(),
        Some(KeyEntryStatus::Unsaved(CredentialError::AccessDenied))
    ));
    session.set_screen(Screen::Key);
    assert!(session.key_continue_unsaved_notice().is_none());

    // Choosing Clients manually while the save is pending keeps that screen
    // and still shows the matching failure warning there.
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = key_entry_session(api.clone())
        .with_platform(CopyPlatform::MacOs)
        .with_preferences(preferences);
    session
        .paste_key_text("clients-nav-save-secret")
        .expect("draft");
    let probe = session.begin_key_continue().expect("Continue validates");
    assert!(session.apply_key_test(probe.execute()));
    let save = session.take_key_continue_save_job().expect("save starts");
    let CredentialJob::Save { generation, .. } = save else {
        panic!("expected a save job");
    };
    session.set_screen(Screen::Clients);
    api.fail_next(CredentialError::AccessDenied);
    let result = api.store(&StoredApiKey::parse("clients-nav-save-secret").expect("candidate key"));
    assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
    assert_eq!(session.state.screen, Screen::Clients);
    let warning = session
        .key_continue_unsaved_notice()
        .expect("failure warns on the manually chosen Clients screen");
    assert!(session.text_snapshot().iter().any(|line| line == warning));
    assert!(session.key_entry_has_draft());
    assert!(session.key_entry_current_verified());

    // Choosing Clients while the save succeeds keeps that screen with no warning.
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = key_entry_session(api.clone())
        .with_platform(CopyPlatform::Windows)
        .with_preferences(preferences);
    session
        .paste_key_text("clients-nav-save-ok-secret")
        .expect("draft");
    let probe = session.begin_key_continue().expect("Continue validates");
    assert!(session.apply_key_test(probe.execute()));
    let save = session.take_key_continue_save_job().expect("save starts");
    let CredentialJob::Save { generation, .. } = save else {
        panic!("expected a save job");
    };
    session.set_screen(Screen::Clients);
    let result =
        api.store(&StoredApiKey::parse("clients-nav-save-ok-secret").expect("candidate key"));
    assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
    assert_eq!(session.state.screen, Screen::Clients);
    assert!(session.key_continue_unsaved_notice().is_none());
    assert!(session.key_entry_current_verified());

    // A stale completion for a different revision neither navigates nor warns.
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let preferences = Arc::new(SyntheticPreferences::default());
    let mut session = key_entry_session(api.clone())
        .with_platform(CopyPlatform::MacOs)
        .with_preferences(preferences);
    session.paste_key_text("stale-save-secret").expect("draft");
    let probe = session.begin_key_continue().expect("Continue validates");
    assert!(session.apply_key_test(probe.execute()));
    let save = session.take_key_continue_save_job().expect("save starts");
    let CredentialJob::Save { generation, .. } = save else {
        panic!("expected a save job");
    };
    let stale = generation.wrapping_add(1);
    assert!(!session.apply_key_outcome(CredentialOutcome::Save {
        generation: stale,
        result: Err(CredentialError::AccessDenied),
    }));
    assert_eq!(session.state.screen, Screen::Key);
    assert!(session.key_continue_unsaved_notice().is_none());
    assert!(
        session.key_entry_is_saving(),
        "the real save is still pending"
    );
    assert!(session.key_entry_has_draft());
    let result = api.store(&StoredApiKey::parse("stale-save-secret").expect("candidate key"));
    assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
    assert_eq!(session.state.screen, Screen::Clients);
    assert!(session.key_continue_unsaved_notice().is_none());

    // Replaying the old save completion after a replacement draft neither
    // navigates nor claims the warning for that replacement key.
    session.set_screen(Screen::Key);
    session
        .paste_key_text("replacement-continue-draft")
        .expect("replacement draft");
    assert!(!session.apply_key_outcome(CredentialOutcome::Save {
        generation,
        result: Err(CredentialError::AccessDenied),
    }));
    assert_eq!(session.state.screen, Screen::Key);
    assert!(session.key_continue_unsaved_notice().is_none());
    assert!(session.key_entry_has_draft());
    assert!(!session.text_snapshot().iter().any(|line| {
        line.contains("stale-save-secret") || line.contains("replacement-continue-draft")
    }));
}

#[test]
fn continue_auto_save_keeps_validated_handoff_for_configuration() {
    let (port, count, handle) = loopback_sequence(vec![json_reply(
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let (mut session, records, _supported) =
        recording_loopback_session(port, api.clone(), "sk-private-continue");
    session = session.with_preferences(Arc::new(SyntheticPreferences::default()));
    session
        .paste_key_text("sk-private-continue")
        .expect("private Continue draft");
    let job = session.begin_key_continue().expect("Continue validates");
    assert!(session.apply_key_test(job.execute()));
    let save = session
        .take_key_continue_save_job()
        .expect("auto-save starts");
    let CredentialJob::Save { generation, .. } = save else {
        panic!("expected a save job");
    };
    let result = api.store(&StoredApiKey::parse("sk-private-continue").expect("candidate key"));
    assert!(session.apply_key_outcome(CredentialOutcome::Save { generation, result }));
    assert_eq!(session.state.screen, Screen::Clients);
    assert_eq!(api.calls(), ["store"]);
    assert!(api.stored_matches("sk-private-continue"));

    let targets = writable_targets(&session);
    assert!(!targets.is_empty());
    let report = write_all(&mut session).expect("configuration still uses the verified saved Key");
    assert_eq!(report.configured_count(), targets.len());
    {
        let records = records.borrow();
        assert_eq!(records.len(), 1);
        assert!(records[0].key_matches_expected);
        assert!(records[0].catalog_belongs_to_expected);
        assert_eq!(records[0].catalog_models, vec!["alpha"]);
        assert_eq!(records[0].targets, targets);
    }
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
    assert_no_plaintext_key(&session);
}

#[test]
fn continue_failed_save_keeps_exact_verified_draft_for_configure_and_drops_it_on_edit() {
    const DRAFT: &str = "sk-failed-continue-draft";
    const REPLACEMENT: &str = "sk-replacement-continue-draft";
    let (port, count, handle) = loopback_sequence(vec![json_reply(
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let (mut session, records, _supported) = recording_loopback_session(port, api.clone(), DRAFT);
    session = session.with_preferences(Arc::new(SyntheticPreferences::default()));
    session
        .paste_key_text(DRAFT)
        .expect("private Continue draft");
    let job = session.begin_key_continue().expect("Continue validates");
    assert!(session.apply_key_test(job.execute()));
    let save = session
        .take_key_continue_save_job()
        .expect("auto-save starts");
    let CredentialJob::Save { generation, .. } = save else {
        panic!("expected a save job");
    };
    api.fail_next(CredentialError::AccessDenied);
    let failed = api.store(&StoredApiKey::parse(DRAFT).expect("candidate key"));
    assert!(failed.is_err());
    assert!(session.apply_key_outcome(CredentialOutcome::Save {
        generation,
        result: failed,
    }));
    assert_eq!(session.state.screen, Screen::Clients);
    assert!(session.key_continue_unsaved_notice().is_some());
    assert!(session.key_entry_has_draft());
    assert!(
        session.key_entry_current_verified(),
        "the exact draft stays verified after the failed auto-save"
    );
    assert!(session.state.catalog.is_some());
    assert_eq!(api.calls(), ["store"]);

    // Clients can configure with that exact verified draft right now.
    let targets = writable_targets(&session);
    assert!(!targets.is_empty());
    let report =
        write_all(&mut session).expect("Configure succeeds now with the verified unsaved Key");
    assert_eq!(report.configured_count(), targets.len());
    {
        let records = records.borrow();
        assert_eq!(records.len(), 1);
        assert!(records[0].key_matches_expected);
        assert!(records[0].catalog_belongs_to_expected);
        assert_eq!(records[0].catalog_models, vec!["alpha"]);
        assert_eq!(records[0].targets, targets);
    }

    // Editing to a replacement withdraws the old evidence; a stale completion
    // can neither configure nor claim the warning for the replacement draft.
    session.set_screen(Screen::Key);
    session
        .paste_key_text(REPLACEMENT)
        .expect("replacement draft");
    assert!(!session.key_entry_current_verified());
    assert_eq!(session.state.key_state, KeyState::Missing);
    assert_eq!(session.manual_config(), Err(ManualCopyUnavailable::NoKey));
    assert!(!session.apply_key_outcome(CredentialOutcome::Save {
        generation,
        result: Err(CredentialError::AccessDenied),
    }));
    assert_eq!(session.state.screen, Screen::Key);
    assert!(session.key_entry_has_draft());
    assert!(session.state.catalog.is_none());
    session.set_screen(Screen::Clients);
    assert!(session.key_continue_unsaved_notice().is_none());
    assert!(
        write_all(&mut session).is_none(),
        "a replacement draft never reuses stale evidence"
    );
    assert_eq!(records.borrow().len(), 1);
    let snapshot = session.text_snapshot();
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains(DRAFT) || line.contains(REPLACEMENT))
    );
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
}

#[test]
fn continue_rereads_shared_durable_preference_before_auto_save_off_skips() {
    for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
        let key = "reread-off-continue-secret";
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut first = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        assert!(first.remember_key_on());
        let mut second = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        assert!(second.remember_key_on());
        second.toggle_remember_key();
        assert!(!second.remember_key_on());
        assert_eq!(preferences.current_remember_key(), Some(false));
        assert!(
            first.remember_key_on(),
            "the first session still holds its startup snapshot"
        );

        first.paste_key_text(key).expect("private Continue draft");
        let probe = first.begin_key_continue().expect("Continue validates");
        assert!(first.apply_key_test(probe.execute()));
        assert_eq!(first.state.screen, Screen::Clients);
        assert!(
            first.take_key_continue_save_job().is_none(),
            "the fresh durable Off skips the automatic write"
        );
        assert!(api.calls().is_empty(), "no key store access");
        assert!(!api.stored_is_some());
        assert!(
            first.key_continue_unsaved_notice().is_none(),
            "a fresh explicit Off is not a save failure"
        );
        assert!(
            !first.remember_key_on(),
            "the session reflects the fresh durable choice"
        );
        assert_eq!(preferences.current_remember_key(), Some(false));
        assert!(
            first.key_entry_can_save(),
            "explicit Save remains available by existing rules"
        );

        // The already verified Continue path re-reads the same way.
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut verified = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        verified
            .paste_key_text(key)
            .expect("private verified draft");
        assert!(accept_key_draft(&mut verified));
        let mut second = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        second.toggle_remember_key();
        assert!(verified.remember_key_on());
        assert_eq!(
            verified.continue_from_verified_key(),
            ContinueStep::Advanced
        );
        assert_eq!(verified.state.screen, Screen::Clients);
        assert!(verified.take_key_continue_save_job().is_none());
        assert!(api.calls().is_empty());
        assert!(verified.key_continue_unsaved_notice().is_none());
        assert!(!verified.remember_key_on());
    }
}

#[test]
fn continue_rereads_shared_durable_preference_on_and_read_failure_fails_closed() {
    for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
        let key = "reread-on-continue-secret";
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut writer = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        writer.toggle_remember_key();
        assert_eq!(preferences.current_remember_key(), Some(false));
        let mut first = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        assert!(
            !first.remember_key_on(),
            "the first session loaded the durable Off"
        );
        writer.toggle_remember_key();
        assert_eq!(preferences.current_remember_key(), Some(true));
        assert!(
            !first.remember_key_on(),
            "the first session still holds its stale Off snapshot"
        );
        first.paste_key_text(key).expect("private Continue draft");
        let probe = first.begin_key_continue().expect("Continue validates");
        assert!(first.apply_key_test(probe.execute()));
        let save = first
            .take_key_continue_save_job()
            .expect("the fresh durable On allows the automatic save");
        let CredentialJob::Save { generation, .. } = save else {
            panic!("expected a save job");
        };
        let result = api.store(&StoredApiKey::parse(key).expect("candidate key"));
        assert!(first.apply_key_outcome(CredentialOutcome::Save { generation, result }));
        assert_eq!(first.state.screen, Screen::Clients);
        assert_eq!(api.calls(), ["store"]);
        assert!(api.stored_matches(key));
        assert!(first.key_continue_unsaved_notice().is_none());
    }

    // A read failure at Continue fails closed with the unsaved warning.
    for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
        let key = "reread-failed-continue-secret";
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        let mut session = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(preferences.clone());
        assert!(session.remember_key_on());
        preferences.fail_next_load();
        session.paste_key_text(key).expect("private Continue draft");
        let probe = session.begin_key_continue().expect("Continue validates");
        assert!(session.apply_key_test(probe.execute()));
        assert_eq!(session.state.screen, Screen::Clients);
        assert!(session.take_key_continue_save_job().is_none());
        assert!(
            api.calls().is_empty(),
            "an unreadable preference fails closed with no key store access"
        );
        assert!(!api.stored_is_some());
        assert!(
            session.key_continue_unsaved_notice().is_some(),
            "the user is told the Key was not saved"
        );
        assert!(!session.remember_key_available());
        assert!(session.key_entry_has_draft());
        assert_eq!(session.state.key_state, KeyState::Valid);
        assert!(session.key_entry_current_verified());
        assert_eq!(preferences.current_remember_key(), None);
    }
}

#[test]
fn settings_entry_retries_unloaded_preferences_after_continue() {
    for (durable_on, still_unreadable) in [(true, false), (false, false), (true, true)] {
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let preferences = Arc::new(SyntheticPreferences::default());
        preferences.save_remember_key(!durable_on).unwrap();
        let mut session = key_entry_session(api.clone()).with_preferences(preferences.clone());
        assert_eq!(session.remember_key_on(), !durable_on);

        preferences.fail_next_load();
        session.paste_key_text("synthetic-continue-draft").unwrap();
        let probe = session.begin_key_continue().expect("Continue validates");
        assert!(session.apply_key_test(probe.execute()));
        assert_eq!(session.state.screen, Screen::Clients);
        assert!(session.take_key_continue_save_job().is_none());
        assert!(!session.remember_key_available());

        // The durable choice can differ from the session's last readable value.
        preferences.save_remember_key(durable_on).unwrap();
        if still_unreadable {
            preferences.fail_next_load();
        }
        let before = preferences.calls().len();
        session.set_screen(Screen::Steps);
        assert!(!session.remember_key_available());
        session.set_screen(Screen::Settings);
        assert_eq!(session.remember_key_available(), !still_unreadable);
        assert_eq!(session.remember_key_on(), durable_on && !still_unreadable);
        session.set_screen(Screen::Settings);
        assert_eq!(session.remember_key_available(), !still_unreadable);
        assert_eq!(&preferences.calls()[before..], &["load"]);
        assert_eq!(preferences.current_remember_key(), Some(durable_on));
        assert!(api.calls().is_empty());

        if !still_unreadable {
            if durable_on {
                session.toggle_remember_key();
                assert_eq!(preferences.current_remember_key(), Some(false));
            }
            session.set_screen(Screen::Key);
            assert_eq!(session.continue_from_verified_key(), ContinueStep::Advanced);
            assert!(session.take_key_continue_save_job().is_none());
            assert!(api.calls().is_empty());
        }
    }
}

#[test]
fn continue_unconfirmed_preferences_fail_closed_without_a_store_write() {
    for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
        for unreadable in [false, true] {
            let key = "unconfirmed-preference-secret";
            let api = Arc::new(SyntheticCredentials::persistent(None));
            let mut session = key_entry_session(api.clone()).with_platform(platform);
            let preferences = if unreadable {
                let preferences = Arc::new(SyntheticPreferences::default());
                preferences.fail_next_load();
                session = session.with_preferences(preferences.clone());
                assert!(!session.remember_key_available());
                Some(preferences)
            } else {
                assert!(!session.preferences_available());
                None
            };
            if let Some(preferences) = &preferences {
                preferences.fail_next_load();
            }
            session.paste_key_text(key).expect("private draft");
            let probe = session.begin_key_continue().expect("Continue validates");
            assert!(session.apply_key_test(probe.execute()));
            assert_eq!(session.state.screen, Screen::Clients);
            assert!(session.take_key_continue_save_job().is_none());
            assert!(
                api.calls().is_empty(),
                "an unconfirmed preference fails closed with no store write"
            );
            assert!(
                session.key_continue_unsaved_notice().is_some(),
                "the user is told the Key was not saved"
            );
            assert!(session.key_entry_has_draft());
            assert_eq!(session.state.key_state, KeyState::Valid);
            assert!(session.key_entry_current_verified());
            session.set_screen(Screen::Key);
            assert!(
                session.key_entry_can_save(),
                "explicit Save remains available by existing rules"
            );
            assert!(api.calls().is_empty());
        }
    }
}

#[test]
fn ordinary_settings_removes_the_saved_key_and_clears_the_active_copy() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone());
    assert!(
        !session.can_remove_saved_key(),
        "there is no active key before an explicit load or save"
    );
    assert!(apply_load(&mut session, &api));
    assert!(session.can_remove_saved_key());

    session.set_screen(Screen::Settings);
    assert!(apply_remove(&mut session, &api));

    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Missing));
    assert_eq!(session.masked_key(), None);
    assert!(!api.stored_is_some(), "the fixed stored item was removed");
    assert_eq!(
        session.settings_notice(),
        Some(session.copy().settings_key_removed())
    );
    let lines = session.text_snapshot();
    assert!(
        !lines.iter().any(|line| line.contains("stored-secret-old")),
        "removal never renders the secret"
    );
}

#[test]
fn pending_remove_blocks_editing_change_key_and_the_update_restart_gate() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone());
    assert!(apply_load(&mut session, &api));
    assert!(accept_key_draft(&mut session));
    assert_eq!(session.state.key_state, KeyState::Valid);

    session.set_screen(Screen::Settings);
    let job = session.begin_key_remove().expect("remove starts");
    let CredentialJob::Remove { generation, .. } = job else {
        panic!("expected a remove job");
    };
    assert!(session.key_entry_is_writing());
    assert!(!session.key_entry_accepts_edits());
    assert_eq!(
        session.paste_key_text("replacement-secret"),
        Err(KeyEditError::Busy),
        "an edit must wait for the remove to finish"
    );
    assert!(session.begin_key_save().is_none());
    assert!(session.begin_key_load().is_none());
    assert!(
        session.begin_key_test().is_none(),
        "a Test must wait for the remove"
    );

    // The update restart gate treats the pending remove exactly like a save.
    assert_eq!(session.update_gate(), Some(UpdateGate::KeyWrite));

    // Change Key must not withdraw the key state while the remove is writing.
    let screen = session.state.screen;
    let key_state = session.state.key_state.clone();
    session.change_key();
    assert_eq!(
        session.state.screen, screen,
        "Change Key waits for the remove to finish"
    );
    assert_eq!(session.state.key_state, key_state);
    assert!(session.key_entry_has_active());

    // Applying the result still clears this run's active copy.
    assert!(session.apply_key_outcome(CredentialOutcome::Remove {
        generation,
        result: api.remove(),
    }));
    assert!(!session.key_entry_has_active());
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Missing));
}

#[test]
fn failed_remove_keeps_the_active_key_and_reports_the_failure() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone());
    assert!(apply_load(&mut session, &api));
    assert!(accept_key_draft(&mut session));
    assert_eq!(session.state.key_state, KeyState::Valid);

    api.fail_next(CredentialError::AccessDenied);
    assert!(apply_remove(&mut session, &api));

    assert!(
        session.key_entry_has_active(),
        "the previous active key stays in use"
    );
    assert!(api.stored_is_some(), "the stored item was not deleted");
    assert_eq!(
        session.key_entry_status(),
        Some(&KeyEntryStatus::Failed(CredentialError::AccessDenied))
    );
    assert_eq!(
        session.settings_notice(),
        Some(session.copy().settings_key_remove_failed())
    );
    assert!(
        session.key_entry_accepts_edits(),
        "editing resumes once the failed write is released"
    );
    session.set_screen(Screen::Key);
    let calls = api.calls();
    for &language in Language::ALL {
        session.set_language_setting(language.setting());
        let expected = session.copy().settings_key_remove_failed();
        assert_eq!(session.settings_notice(), Some(expected));
        assert_eq!(session.key_message().unwrap().1, expected);
        assert!(session.connection_notice().is_none());
        assert_eq!(
            session
                .text_snapshot()
                .iter()
                .filter(|line| *line == expected)
                .count(),
            1
        );
        assert!(session.key_entry_has_active());
        assert!(api.stored_is_some());
        assert_eq!(api.calls(), calls);
    }
    // The failed write releases the Change Key gate as well.
    session.change_key();
    assert_eq!(session.state.screen, Screen::Key);
}

#[test]
fn key_entry_reopen_and_failed_save_keep_the_old_key_and_retry_draft() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone());
    assert!(apply_load(&mut session, &api));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert_eq!(session.masked_key().as_deref(), Some(KEY_MASK));
    assert!(session.key_for_copy().is_none());

    // Reopening a window must load the same stored key only when asked.
    let mut reopened = key_entry_session(api.clone());
    assert!(api.calls().iter().all(|call| *call == "read"));
    assert!(apply_load(&mut reopened, &api));
    assert_eq!(reopened.key_entry_status(), Some(&KeyEntryStatus::Loaded));

    session
        .paste_key_text("replacement-secret")
        .expect("replacement draft");
    assert!(
        !session.key_entry_can_save(),
        "an untested draft cannot replace the saved key"
    );
    assert!(accept_key_draft(&mut session));
    assert!(session.key_entry_can_save());
    api.fail_next(CredentialError::AccessDenied);
    assert!(
        apply_save(&mut session, &api, "replacement-secret"),
        "the failure result is accepted and shown"
    );
    assert!(
        matches!(
            session.key_entry_status(),
            Some(KeyEntryStatus::Unsaved(CredentialError::AccessDenied))
        ),
        "failed save must be reported as unsaved"
    );
    assert_eq!(
        session.masked_key().as_deref(),
        Some(KEY_MASK),
        "the retry draft stays masked"
    );
    assert!(api.stored_matches("stored-secret-old"));
    let failed = session.text_snapshot();
    assert!(failed.iter().any(|line| line.contains("没有存下来")));
    for plaintext in ["stored-secret-old", "replacement-secret"] {
        assert!(!failed.iter().any(|line| line.contains(plaintext)));
    }

    assert!(accept_key_draft(&mut session));
    assert!(apply_save(&mut session, &api, "replacement-secret"));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Saved));
    assert!(api.stored_matches("replacement-secret"));
    assert!(
        session.key_message().is_none(),
        "a saved key needs no words"
    );
}

#[test]
fn first_save_failure_states_unconfirmed_and_no_loaded_old_key() {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = key_entry_session(api.clone());
    session.paste_key_text("first-secret").expect("first draft");
    assert!(accept_key_draft(&mut session));
    api.fail_next(CredentialError::AccessDenied);
    assert!(apply_save(&mut session, &api, "first-secret"));

    assert!(!session.key_entry_has_active());
    assert!(session.key_entry_has_draft());
    assert!(!api.stored_is_some());
    let (_, text) = session.key_message().expect("a failed save needs words");
    assert!(text.contains("没有存下来"), "{text}");
    assert!(!snapshot_contains(&session, "first-secret"));
}

#[test]
fn synthetic_session_only_key_is_not_saved_and_asks_for_reentry() {
    let api = Arc::new(SyntheticCredentials::session_only());
    let mut session = key_entry_session(api.clone());
    session
        .paste_key_text("session-only-secret")
        .expect("session draft");
    assert!(session.begin_key_save().is_none());
    assert_eq!(
        session.key_entry_status(),
        Some(&KeyEntryStatus::SessionOnly)
    );
    assert!(api.calls().is_empty(), "no persistence substitute may run");
    assert_eq!(session.masked_key().as_deref(), Some(KEY_MASK));

    let snapshot = session.text_snapshot();
    assert!(
        snapshot
            .iter()
            .any(|line| line == session.copy().key_storage_session())
    );
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("session-only-secret"))
    );
}

#[test]
fn denied_access_is_not_reported_as_a_fine_grained_cancel() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone());
    api.fail_next(CredentialError::AccessDenied);
    assert!(apply_load(&mut session, &api));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Denied));
    let (_, text) = session.key_message().expect("a refusal needs words");
    assert!(text.contains("系统没有允许"), "{text}");
    assert!(text.contains("重新粘贴"), "{text}");
    assert!(!text.contains("取消"), "{text}");
    assert!(
        session.key_entry_can_load(),
        "the saved key can be asked for again"
    );
}

#[test]
fn interaction_required_status_is_neutral_and_suggests_load_or_reentry() {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone());
    api.fail_next(CredentialError::InteractionRequired);
    assert!(apply_load(&mut session, &api));
    assert_eq!(
        session.key_entry_status(),
        Some(&KeyEntryStatus::InteractionRequired)
    );

    let (_, text) = session.key_message().expect("the state needs words");
    assert!(session.key_entry_can_load());
    for next_step in [
        ButtonLabel::LoadSavedKey.text(Language::Chinese),
        "重新粘贴",
    ] {
        assert!(
            text.contains(next_step),
            "the neutral status must offer {next_step}: {text}"
        );
    }
    for overclaim in ["锁定", "解锁", "已授权", "授权成功", "locked", "unlocked"] {
        assert!(
            !text.contains(overclaim),
            "the status must not claim {overclaim}: {text}"
        );
    }
    assert!(
        !snapshot_contains(&session, "stored-secret-old"),
        "the stored value never reaches the visible snapshot"
    );
}

#[test]
fn a_refused_key_says_what_to_do_and_blames_nothing_else() {
    for (language, next_step) in [
        (Language::English, "create a new one"),
        (Language::Chinese, "新建一个"),
    ] {
        let copy = Copy::new(language);
        let text = copy.key_problem(&Issue::new(ErrorCode::InvalidKey));
        let lower = text.to_ascii_lowercase();
        for forbidden in [
            "locked",
            "unlock",
            "authoriz",
            "keychain",
            "钥匙串",
            "invalid_key",
        ] {
            assert!(!lower.contains(forbidden), "{forbidden}: {text}");
        }
        assert!(text.contains(next_step), "{text}");
    }
}

fn snapshot_contains(session: &UiSession, value: &str) -> bool {
    session
        .text_snapshot()
        .iter()
        .any(|line| line.contains(value))
}

fn native_inventory(installed: &[&str]) -> Detection {
    Detection {
        rows: alloto_core::CLIENTS
            .iter()
            .map(|client| ClientInstall {
                client_id: client.id.to_owned(),
                scope: SCOPE_NATIVE.to_owned(),
                installed: installed.contains(&client.id),
            })
            .collect(),
        issues: Vec::new(),
        chatgpt_app: None,
    }
}

/// A synthetic active setup core: the status and support policy still come
/// from the ordinary mapping and the setup core, while the launch-only gate is
/// opened for the test. It records no write and touches no file.
struct ActiveSetupCore {
    inner: ui::ordinary::OrdinaryCore,
    supported: BTreeSet<Target>,
}

impl ActiveSetupCore {
    fn new(detection: Detection) -> Self {
        let supported = detection
            .rows
            .iter()
            .filter(|row| row.installed)
            .filter_map(|row| {
                let client = ClientId::from_stable_id(&row.client_id)?;
                let scope = if row.scope == SCOPE_NATIVE {
                    Scope::Native
                } else {
                    Scope::wsl(row.scope.strip_prefix("wsl:")?)
                };
                let target = Target { client, scope };
                ui::ordinary::setup_target_supported(&target).then_some(target)
            })
            .collect();
        Self {
            inner: ui::ordinary::OrdinaryCore::with_detection(detection),
            supported,
        }
    }
}

impl CoreApi for ActiveSetupCore {
    fn status(&self) -> Report {
        self.inner.status()
    }

    fn fetch_models(&mut self, _key: &ApiKey) -> Result<KeyValidation, Issue> {
        Ok(KeyValidation {
            catalog: Catalog {
                models: vec![Model {
                    id: "test-model".to_owned(),
                    display_name: "Test Model".to_owned(),
                }],
            },
            shared_catalog: None,
            endpoint: None,
        })
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, _targets: &[Target]) -> Report {
        panic!("the active selection fixture does not route a write");
    }

    fn undo(&mut self, _selection: Selection) -> Report {
        panic!("the active selection fixture does not route an undo");
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.supported.contains(target)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            demo_token: false,
            configure: true,
            undo: true,
            sync_models: false,
            automatic_sync_models: false,
            check_updates: false,
        }
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        Some(Arc::new(AcceptingKeyValidator))
    }
}

#[test]
fn ordinary_client_list_says_nothing_was_found_not_that_it_is_missing() {
    let mut session =
        ui::ordinary::ordinary_session_with_detection(native_inventory(&[]), Language::Chinese);
    session.set_screen(Screen::Clients);
    let clients = session.text_snapshot();
    assert_eq!(
        session.state.status.install_detection,
        InstallDetection::Supported
    );
    assert!(
        clients
            .iter()
            .any(|line| line == session.copy().empty_text()),
        "{clients:?}"
    );
    assert!(
        clients.iter().any(|line| line.contains("没有检测到")),
        "{clients:?}"
    );
    session.toggle_others();
    assert!(
        session
            .text_snapshot()
            .iter()
            .all(|line| !line.contains("未安装"))
    );
}

#[test]
fn one_capability_authority_leaves_unsupported_rows_without_a_button() {
    // Installed evidence is not a writable target. Cursor is detected natively
    // and Codex also has a WSL2 registration, but the setup route accepts only
    // native Claude Code and Codex. The buttons and the write itself ask the
    // same core-owned predicate.
    let mut rows = Vec::new();
    for id in ["claude-code", "codex", "cursor"] {
        rows.push(ClientInstall {
            client_id: id.to_owned(),
            scope: SCOPE_NATIVE.to_owned(),
            installed: true,
        });
    }
    rows.push(ClientInstall {
        client_id: "codex".to_owned(),
        scope: install::wsl_scope("Ubuntu-22.04"),
        installed: true,
    });
    let detection = Detection {
        rows,
        issues: Vec::new(),
        chatgpt_app: None,
    };
    let mut session = UiSession::new(Box::new(ActiveSetupCore::new(detection)), Language::Chinese);
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("synthetic model validation");

    let claude_code = ClientId::from_static("claude-code");
    let codex = ClientId::from_static("codex");
    let cursor = ClientId::from_static("cursor");
    let claude_target = Target::native(claude_code);
    let codex_target = Target::native(codex);
    let cursor_target = Target::native(cursor);
    let codex_wsl = Target::wsl(codex, "Ubuntu-22.04");
    let codex_wsl_supported = ui::ordinary::setup_target_supported(&codex_wsl);
    let mut expected_targets = vec![claude_target.clone(), codex_target.clone()];
    if codex_wsl_supported {
        expected_targets.push(codex_wsl.clone());
    }
    assert_eq!(writable_targets(&session), expected_targets);

    // The unsupported client remains listed, but is no write target on any
    // host. The WSL scope follows the host/core route policy (supported only on
    // a Windows test-endpoint build; rejected everywhere else).
    assert!(
        session
            .status_for(cursor)
            .is_some_and(|status| status.installed)
    );
    assert!(!session.is_setup_supported(&cursor_target));
    assert!(session.write_target(&cursor_target).is_none());
    assert!(session.state.results.is_none());
    assert_eq!(session.is_setup_supported(&codex_wsl), codex_wsl_supported);
    if !codex_wsl_supported {
        assert!(session.write_target(&codex_wsl).is_none());
        assert!(session.state.results.is_none());
    }
}

#[test]
fn closed_setup_gate_leaves_no_row_to_write() {
    let session = ui::ordinary::ordinary_session_with_detection(
        native_inventory(&["claude-code", "codex", "cursor", "opencode"]),
        Language::Chinese,
    );
    assert_eq!(session.capabilities(), Capabilities::ORDINARY);
    assert!(
        writable_targets(&session).is_empty(),
        "a closed launch/platform gate must not offer anything"
    );
    for client in ["claude-code", "codex", "opencode"] {
        let status = session
            .status_for(ClientId::from_static(client))
            .expect("installed row");
        assert_eq!(
            session.client_method(status),
            ConfigureMethod::Unsupported,
            "{client} must be visibly unsupported while the gate is closed"
        );
    }
    let cursor = session
        .status_for(ClientId::from_static("cursor"))
        .expect("installed row");
    assert_eq!(session.client_method(cursor), ConfigureMethod::Steps);
}

#[test]
fn synthetic_wsl_and_manual_clients_keep_their_own_labels_without_a_button() {
    let mut rows = Vec::new();
    for (id, scope) in [
        ("claude-code", SCOPE_NATIVE),
        ("claude-code", "wsl:Ubuntu-22.04"),
        ("kilo-code", SCOPE_NATIVE),
        ("cursor", SCOPE_NATIVE),
        ("cursor", "wsl:Debian"),
        ("cline", SCOPE_NATIVE),
    ] {
        rows.push(ClientInstall {
            client_id: id.to_owned(),
            scope: scope.to_owned(),
            installed: true,
        });
    }
    let mut session = UiSession::new(
        Box::new(ActiveSetupCore::new(Detection {
            rows,
            issues: Vec::new(),
            chatgpt_app: None,
        })),
        Language::Chinese,
    );
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("synthetic model validation");

    let claude = ClientId::from_static("claude-code");
    let cursor = ClientId::from_static("cursor");
    let cline = ClientId::from_static("cline");
    let kilo_code = ClientId::from_static("kilo-code");
    let claude_status = session.status_for(claude).expect("claude row");
    let cursor_status = session.status_for(cursor).expect("cursor row");
    let cline_status = session.status_for(cline).expect("cline row");
    let kilo_code_status = session.status_for(kilo_code).expect("kilo-code row");

    assert_eq!(
        session.client_method(claude_status),
        ConfigureMethod::Automatic
    );
    let wsl_target = Target::wsl(claude, "Ubuntu-22.04");
    let wsl_supported = ui::ordinary::setup_target_supported(&wsl_target);
    assert_eq!(
        session.scope_method(claude_status, &Scope::wsl("Ubuntu-22.04")),
        if wsl_supported {
            ConfigureMethod::Automatic
        } else {
            ConfigureMethod::Unsupported
        }
    );
    assert_eq!(session.client_method(cursor_status), ConfigureMethod::Steps);
    assert_eq!(
        session.scope_method(cursor_status, &Scope::wsl("Debian")),
        ConfigureMethod::Steps
    );
    assert_eq!(session.client_method(cline_status), ConfigureMethod::Steps);
    assert_eq!(
        session.client_method(kilo_code_status),
        ConfigureMethod::Automatic
    );

    let mut expected_targets = vec![Target::native(claude), Target::native(kilo_code)];
    if wsl_supported {
        // The WSL scope follows its client's native row.
        expected_targets.insert(1, wsl_target);
    }
    assert_eq!(
        writable_targets(&session),
        expected_targets,
        "native supported targets and, only on a wired Windows route, the WSL scope have buttons"
    );

    let snapshot = session.text_snapshot();
    let wsl_label = if wsl_supported {
        "Claude Code · WSL · Ubuntu-22.04 — 启用"
    } else {
        "Claude Code · WSL · Ubuntu-22.04 — 暂不支持"
    };
    for line in [
        "Claude Code — 启用",
        "Kilo Code — 启用",
        wsl_label,
        "Cursor — 需要手动填写",
        "Cline — 需要手动填写",
    ] {
        assert!(
            snapshot.iter().any(|value| value == line),
            "missing client capability label: {line}\n{snapshot:?}"
        );
    }
}

#[test]
fn ordinary_partial_inventory_keeps_wsl_scopes_and_omits_unknown_rows() {
    let mut detection = native_inventory(&["claude-code"]);
    // Cursor's native source is unreadable, so the detector omits its row.
    detection.rows.retain(|row| row.client_id != "cursor");
    detection.rows.push(ClientInstall {
        client_id: "claude-code".to_owned(),
        scope: install::wsl_scope("Ubuntu-22.04"),
        installed: true,
    });
    detection.rows.push(ClientInstall {
        client_id: "codex".to_owned(),
        scope: install::wsl_scope("Ubuntu-22.04"),
        installed: false,
    });
    detection.rows.push(ClientInstall {
        client_id: "opencode".to_owned(),
        scope: install::wsl_scope("Debian"),
        installed: true,
    });
    detection.issues.push(InstallIssue::new(
        InstallErrorCode::Unavailable,
        "VS Code extension locations could not be read (unavailable); affected clients are omitted.",
    ));

    let mut session = ui::ordinary::ordinary_session_with_detection(detection, Language::Chinese);
    assert_eq!(
        session.state.status.install_detection,
        InstallDetection::Partial
    );
    assert_eq!(
        session.state.status.clients.len(),
        alloto_core::CLIENTS.len() - 1,
        "the omitted client is not invented as an uninstalled row"
    );
    assert_eq!(session.installed_clients().len(), 2);
    assert_eq!(session.uninstalled_count(), 24);
    assert!(
        session
            .state
            .status
            .clients
            .iter()
            .all(|status| status.client.as_str() != "cursor")
    );

    let claude_code = session
        .status_for(ClientId::from_static("claude-code"))
        .expect("claude-code row");
    assert_eq!(
        claude_code.scopes,
        vec![Scope::Native, Scope::wsl("Ubuntu-22.04")]
    );
    let opencode = session
        .status_for(ClientId::from_static("opencode"))
        .expect("opencode row");
    assert!(opencode.installed);
    assert_eq!(
        opencode.scopes,
        vec![Scope::wsl("Debian")],
        "a WSL-only client keeps no fabricated native scope"
    );
    let codex = session
        .status_for(ClientId::from_static("codex"))
        .expect("codex row");
    assert_eq!(
        codex.scopes,
        vec![Scope::Native],
        "a distribution without evidence is not a scope"
    );

    session.set_screen(Screen::Clients);
    let clients = session.text_snapshot();
    assert!(
        clients
            .iter()
            .any(|line| line == session.copy().clients_partial()),
        "{clients:?}"
    );
    session.toggle_others();
    let expanded = session.text_snapshot();
    assert!(
        expanded.iter().all(|line| !line.starts_with("Cursor")),
        "an undetermined client is not claimed to be absent: {expanded:?}"
    );
}

#[test]
fn retry_request_failure_keeps_rows_and_shows_the_error_once() {
    let (mut session, _) = session_with_key(Scenario::ActionRequestFailed);
    write_all(&mut session).expect("initial configure succeeds");
    let before = session.state.results.as_ref().expect("results").clone();

    session.write_target(&Target::native(ClientId::from_static("codex")));

    let after = session.state.results.as_ref().expect("results");
    assert_eq!(after.outcomes, before.outcomes, "retry must keep every row");
    assert_eq!(after.stats(), before.stats(), "counts must not move");
    assert_eq!(
        after
            .outcomes
            .iter()
            .filter(|outcome| outcome.status == OutcomeStatus::Failed)
            .count(),
        0,
        "a request failure must not invent failed rows"
    );

    let error = session
        .copy()
        .error(&Issue::new(ErrorCode::PermissionDenied))
        .combined();
    let snapshot = session.text_snapshot();
    assert_eq!(
        snapshot.iter().filter(|line| **line == error).count(),
        1,
        "the request error is shown once: {snapshot:?}"
    );
}

#[test]
fn undo_request_failure_keeps_rows_and_marks_nothing_undone() {
    let (mut session, _) = session_with_key(Scenario::ActionRequestFailed);
    write_all(&mut session).expect("initial configure succeeds");
    let before = session.state.results.as_ref().expect("results").clone();
    let codex = Target::native(ClientId::from_static("codex"));

    session.undo_target(codex);
    let after = session.state.results.as_ref().expect("results");
    assert_eq!(after.outcomes, before.outcomes, "undo must keep every row");
    assert_eq!(after.stats(), before.stats(), "counts must not move");
    assert_eq!(
        after
            .outcomes
            .iter()
            .filter(|outcome| outcome.status == OutcomeStatus::Undone)
            .count(),
        0,
        "nothing is undone when the request failed"
    );

    let error = session
        .copy()
        .error(&Issue::new(ErrorCode::PermissionDenied))
        .combined();
    let snapshot = session.text_snapshot();
    assert_eq!(snapshot.iter().filter(|line| **line == error).count(), 1);
}

#[test]
fn undo_all_request_failure_keeps_rows() {
    let (mut session, _) = session_with_key(Scenario::ActionRequestFailed);
    write_all(&mut session).expect("initial configure succeeds");
    let before = session.state.results.as_ref().expect("results").clone();

    session.undo_all();
    let after = session.state.results.as_ref().expect("results");
    assert_eq!(after.outcomes, before.outcomes);
    assert_eq!(after.stats(), before.stats());
    assert_eq!(
        after
            .outcomes
            .iter()
            .filter(|outcome| outcome.status == OutcomeStatus::Undone)
            .count(),
        0
    );
}

/// A misbehaving adapter that answers an undo without marking the row undone.
struct UndoReportsConfigured {
    inner: FakeCore,
}

impl CoreApi for UndoReportsConfigured {
    fn status(&self) -> Report {
        self.inner.status()
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        let mut report = self.inner.undo(selection);
        for outcome in &mut report.outcomes {
            outcome.status = OutcomeStatus::Configured;
            outcome.can_undo = true;
        }
        report
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

#[test]
fn undo_success_is_claimed_only_for_an_explicitly_undone_target() {
    let core = UndoReportsConfigured {
        inner: FakeCore::new(Scenario::Full),
    };
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("valid key");
    write_all(&mut session).expect("report");
    let before = session.state.results.as_ref().expect("results").stats();
    let codex = Target::native(ClientId::from_static("codex"));
    let nothing_changed = session.copy().undo_nothing_changed().to_owned();

    session.undo_target(codex.clone());

    let report = session.state.results.as_ref().expect("results");
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured),
        "the model must not invent an undone row"
    );
    assert_eq!(report.stats(), before);
    assert_eq!(
        session.state.notice.as_deref(),
        Some(nothing_changed.as_str())
    );
}

// ---------------------------------------------------------------------------
// Ordinary Key Test action against the literal loopback model endpoint.
// These tests never use the production endpoint: OrdinaryCore::with_test_endpoint
// is only compiled with the test-only feature; an injected detection fixture
// without it is Disabled and performs no I/O.
// ---------------------------------------------------------------------------

const ORDINARY_TEST_KEY: &str = "sk-loopback-key";

enum LoopbackReply {
    Respond(Vec<u8>),
    Close,
}

fn response_bytes(status: &str, body: &str) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body.as_bytes());
    response
}

fn json_reply(body: &str) -> LoopbackReply {
    LoopbackReply::Respond(response_bytes("200 OK", body))
}

/// Serve each reply to one request, then fail the test if any further request
/// arrives during a quiet window.
/// The next request that is not for the list of a single client. Those are
/// optional, and this service has none.
fn accept_models_request(listener: &TcpListener) -> std::io::Result<(TcpStream, String)> {
    loop {
        let (mut stream, _) = listener.accept()?;
        stream.set_nonblocking(false).ok();
        stream
            .set_read_timeout(Some(StdDuration::from_secs(2)))
            .ok();
        let mut buf = [0u8; 8192];
        let size = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..size]).into_owned();
        if !request.starts_with("GET /v1/models?") {
            return Ok((stream, request));
        }
        stream
            .write_all(&response_bytes("404 Not Found", "{}"))
            .ok();
    }
}

fn loopback_sequence(
    replies: Vec<LoopbackReply>,
) -> (u16, Arc<AtomicUsize>, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("loopback address").port();
    assert_ne!(port, 0);
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, request) =
                accept_models_request(&listener).expect("accept model request");
            seen.fetch_add(1, Ordering::SeqCst);
            requests.push(request);
            match reply {
                LoopbackReply::Respond(bytes) => {
                    stream.write_all(&bytes).ok();
                    stream.flush().ok();
                }
                LoopbackReply::Close => {}
            }
        }
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let deadline = Instant::now() + StdDuration::from_millis(200);
        while Instant::now() < deadline {
            match accept_models_request(&listener) {
                Ok(_) => panic!("an unexpected second model request was sent"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(StdDuration::from_millis(5));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        }
        requests
    });
    (port, count, handle)
}

fn loopback_held(
    body: &str,
) -> (
    u16,
    mpsc::Receiver<String>,
    mpsc::Sender<()>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("loopback address").port();
    assert_ne!(port, 0);
    let body = body.to_owned();
    let (seen_tx, seen_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept held request");
        let mut buf = [0u8; 8192];
        let size = stream.read(&mut buf).unwrap_or(0);
        seen_tx
            .send(String::from_utf8_lossy(&buf[..size]).into_owned())
            .expect("report request");
        release_rx
            .recv_timeout(StdDuration::from_secs(10))
            .expect("release held response");
        stream.write_all(&response_bytes("200 OK", &body)).ok();
        stream.flush().ok();
        stream.shutdown(std::net::Shutdown::Write).ok();
        stream
            .set_read_timeout(Some(StdDuration::from_millis(200)))
            .ok();
        let mut extra = [0u8; 1024];
        assert_eq!(
            stream.read(&mut extra).unwrap_or(0),
            0,
            "a held Test must not create a second request"
        );
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        assert!(
            accept_models_request(&listener).is_err(),
            "a held Test must not create a second request"
        );
    });
    (port, seen_rx, release_tx, handle)
}

fn ordinary_loopback_session(port: u16, api: Arc<SyntheticCredentials>) -> UiSession {
    let core =
        ui::ordinary::OrdinaryCore::with_test_endpoint(native_inventory(&["claude-code"]), port)
            .expect("literal loopback endpoint");
    UiSession::new(Box::new(core), Language::Chinese).with_key_entry(api)
}

fn assert_request_is_one_synthetic_get(requests: &[String], count: usize) {
    assert_eq!(count, 1, "exactly one GET per accepted Test");
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert!(
        request.starts_with("GET /v1/models HTTP/1.1"),
        "unexpected request: {request}"
    );
    assert!(
        request.to_ascii_lowercase().contains(&format!(
            "authorization: bearer {}",
            ORDINARY_TEST_KEY.to_ascii_lowercase()
        )),
        "the synthetic key must be the only authorization: {request}"
    );
}

fn assert_no_plaintext_key(session: &UiSession) {
    assert!(
        !session
            .text_snapshot()
            .iter()
            .any(|line| line.contains(ORDINARY_TEST_KEY)),
        "the key must never reach the rendered snapshot"
    );
    assert!(session.key_for_copy().is_none());
}

#[test]
fn ordinary_test_action_validates_private_unsaved_draft_without_store_or_key_copy() {
    let (port, count, handle) = loopback_sequence(vec![json_reply(
        r#"{"data":[{"id":"alpha","name":"Alpha"},{"id":"beta"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = ordinary_loopback_session(port, api.clone());

    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("unsaved private draft");
    assert!(
        api.calls().is_empty(),
        "Test must not read or write the credential store"
    );
    let job = session.begin_key_test().expect("one explicit Test starts");
    assert_eq!(session.state.key_state, KeyState::Validating);
    assert_eq!(
        session.key_entry_status(),
        Some(&KeyEntryStatus::Idle),
        "the Test is independent of save status"
    );
    assert!(
        session.begin_key_test().is_none(),
        "a duplicate Test must not start a second GET"
    );
    assert!(session.apply_key_test(job.execute()));

    let requests = handle.join().expect("loopback server");
    assert_request_is_one_synthetic_get(&requests, count.load(Ordering::SeqCst));
    assert!(api.calls().is_empty(), "still no store access");

    assert_eq!(session.state.key_state, KeyState::Valid);
    assert_eq!(
        session.key_entry_status(),
        Some(&KeyEntryStatus::Idle),
        "validation success is not save success"
    );
    assert!(session.has_key());
    assert_eq!(session.capabilities(), Capabilities::ORDINARY);
    let catalog = session.state.catalog.as_ref().expect("catalog");
    assert_eq!(
        catalog
            .models
            .iter()
            .map(|model| model.id.as_str())
            .collect::<Vec<_>>(),
        vec!["alpha", "beta"]
    );

    let snapshot = session.text_snapshot();
    for line in ["已连接 · 2 个模型", "alpha", "beta"] {
        assert!(snapshot.iter().any(|text| text == line), "{snapshot:?}");
    }
    assert_no_plaintext_key(&session);

    let config = session.manual_config().expect("same-request evidence");
    assert_eq!(
        config.value(ManualField::BaseUrl).to_owned(),
        format!("http://127.0.0.1:{port}/v1")
    );
    assert_eq!(config.value(ManualField::Model), "alpha");
    assert_eq!(config.value(ManualField::Key), "");

    let mut clipboard = ClipboardStandIn::default();
    assert_eq!(
        session.copy_manual_value(ManualField::BaseUrl, |value| clipboard.write(value)),
        Ok(format!("http://127.0.0.1:{port}/v1"))
    );
    assert_eq!(
        session.copy_manual_value(ManualField::Model, |value| clipboard.write(value)),
        Ok("alpha".to_owned())
    );
    assert_eq!(
        session.copy_manual_value(ManualField::Key, |value| clipboard.write(value)),
        Err(ManualCopyUnavailable::KeyNotCopyable)
    );
    assert_eq!(
        clipboard.entries,
        vec![format!("http://127.0.0.1:{port}/v1"), "alpha".to_owned()],
        "only non-secret values may be copied"
    );

    session.set_screen(Screen::Steps);
    let steps = session.text_snapshot();
    let expected_base = format!("Base URL: http://127.0.0.1:{port}/v1");
    assert!(steps.iter().any(|line| line == &expected_base));
    assert!(steps.iter().any(|line| line == "模型: alpha"));
    assert!(
        !steps
            .iter()
            .any(|line| line.contains("sk-") || line.contains(ORDINARY_TEST_KEY)),
        "Steps must not contain the key or a key-like label"
    );
}

#[test]
fn synthetic_session_only_no_op_save_keeps_test_evidence() {
    let (port, count, handle) = loopback_sequence(vec![json_reply(r#"{"data":[{"id":"alpha"}]}"#)]);
    let api = Arc::new(SyntheticCredentials::session_only());
    let mut session = ordinary_loopback_session(port, api.clone());
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("session draft");
    assert!(session.begin_key_save().is_none());
    assert!(!session.key_entry_has_draft());
    assert_eq!(
        session.key_entry_status(),
        Some(&KeyEntryStatus::SessionOnly)
    );

    let job = session
        .begin_key_test()
        .expect("Test starts for the active key");
    assert!(session.apply_key_test(job.execute()));
    assert_eq!(session.state.key_state, KeyState::Valid);

    // Enter in the key field calls the same save path, even without a draft.
    for _ in 0..2 {
        assert!(session.begin_key_save().is_none());
    }
    let requests = handle.join().expect("loopback server");
    assert_request_is_one_synthetic_get(&requests, count.load(Ordering::SeqCst));
    assert!(api.calls().is_empty());
    assert_eq!(session.state.key_state, KeyState::Valid);
    assert_eq!(
        session
            .state
            .catalog
            .as_ref()
            .and_then(Catalog::first_model_id),
        Some("alpha")
    );

    let mut clipboard = ClipboardStandIn::default();
    for field in [ManualField::BaseUrl, ManualField::Model] {
        session
            .copy_manual_value(field, |value| clipboard.write(value))
            .expect("the successful Test still permits non-secret copy");
    }
    assert_eq!(
        clipboard.entries,
        [format!("http://127.0.0.1:{port}/v1"), "alpha".to_owned()]
    );
}

#[test]
fn ordinary_test_uses_loaded_or_active_key_and_save_result_does_not_validate() {
    let (port, count, handle) = loopback_sequence(vec![
        json_reply(r#"{"data":[{"id":"alpha"}]}"#),
        json_reply(r#"{"data":[{"id":"beta"}]}"#),
        json_reply(r#"{"data":[{"id":"gamma"}]}"#),
    ]);
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = ordinary_loopback_session(port, api.clone());

    assert!(apply_load(&mut session, &api));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "loading a stored key must not start model I/O"
    );

    // No draft: the explicitly loaded key is tested.
    let first = session.begin_key_test().expect("loaded key test");
    assert!(session.apply_key_test(first.execute()));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(session.manual_config().is_ok());

    // A replacement draft needs its own explicit Test before Save. The Test
    // result then belongs to that revision; the save result must not start a
    // GET and must drop the evidence.
    session
        .paste_key_text("replacement-key")
        .expect("replacement draft");
    assert_eq!(session.manual_config(), Err(ManualCopyUnavailable::NoKey));
    assert!(!session.key_entry_can_save());
    let replacement = session.begin_key_test().expect("replacement Test");
    assert!(session.apply_key_test(replacement.execute()));
    assert!(session.key_entry_can_save());
    let before_save = count.load(Ordering::SeqCst);
    assert_eq!(before_save, 2);
    assert!(apply_save(&mut session, &api, "replacement-key"));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Saved));
    assert_eq!(
        count.load(Ordering::SeqCst),
        before_save,
        "a save result must not start a model request"
    );
    assert_eq!(session.manual_config(), Err(ManualCopyUnavailable::NoKey));
    assert!(session.state.catalog.is_none());

    // After the save the active key is available to an explicit Test.
    let second = session.begin_key_test().expect("active key test");
    assert!(session.apply_key_test(second.execute()));
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert!(request.starts_with("GET /v1/models HTTP/1.1"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer ")
        );
    }
    assert!(session.manual_config().is_ok());
}

#[test]
fn ordinary_test_held_response_does_not_block_the_ui() {
    let (port, request_rx, release, handle) = loopback_held(r#"{"data":[{"id":"alpha"}]}"#);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = ordinary_loopback_session(port, api.clone());
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("unsaved private draft");

    let job = session.begin_key_test().expect("one explicit Test starts");
    let worker = std::thread::spawn(move || job.execute());

    let request = request_rx
        .recv_timeout(StdDuration::from_secs(5))
        .expect("request is in flight");
    assert!(request.starts_with("GET /v1/models HTTP/1.1"), "{request}");

    // The UI thread keeps answering while the response is held.
    assert_eq!(session.state.key_state, KeyState::Validating);
    assert!(session.key_entry_is_validating());
    assert!(session.connecting(), "the button says so while it waits");
    session.set_screen(Screen::Key);
    assert_eq!(session.state.screen, Screen::Key);

    release.send(()).expect("release response");
    let outcome = worker.join().expect("validation worker");
    handle.join().expect("held server");
    assert!(session.apply_key_test(outcome));
    assert_eq!(session.state.key_state, KeyState::Valid);
    assert!(!session.key_entry_is_validating());
}

#[test]
fn ordinary_rejected_paste_and_late_result_drop_test_evidence() {
    // A successful Test first, so there is real evidence to withdraw.
    let (port, _, handle) = loopback_sequence(vec![json_reply(r#"{"data":[{"id":"alpha"}]}"#)]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = ordinary_loopback_session(port, api.clone());
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("unsaved private draft");
    let first = session.begin_key_test().expect("first Test");
    assert!(session.apply_key_test(first.execute()));
    handle.join().expect("first server");
    assert!(session.manual_config().is_ok());

    // A rejected paste still bumps the key revision and clears evidence.
    assert_eq!(
        session.paste_key_text("line\nbreak"),
        Err(ui::credentials::KeyEditError::Invalid(
            alloto_credentials::KeyIssue::ControlCharacter
        ))
    );
    assert_eq!(session.manual_config(), Err(ManualCopyUnavailable::NoKey));
    assert!(session.state.catalog.is_none());
    assert_no_plaintext_key(&session);

    // A late result for a replaced key is discarded.
    let (port, request_rx, release, handle) = loopback_held(r#"{"data":[{"id":"late"}]}"#);
    let mut late_session = ordinary_loopback_session(port, api.clone());
    late_session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("draft A");
    let stale = late_session.begin_key_test().expect("stale Test");
    let worker = std::thread::spawn(move || stale.execute());
    request_rx
        .recv_timeout(StdDuration::from_secs(5))
        .expect("stale request in flight");
    late_session
        .paste_key_text("replacement-draft")
        .expect("replacement draft");
    assert!(late_session.state.catalog.is_none());
    release.send(()).expect("release late response");
    let late = worker.join().expect("late worker");
    handle.join().expect("late server");
    assert!(!late_session.apply_key_test(late));
    assert!(late_session.state.catalog.is_none());
    assert!(late_session.manual_config().is_err());
}

#[test]
fn ordinary_failed_save_keeps_unsaved_status_and_drops_test_evidence() {
    let (port, count, handle) = loopback_sequence(vec![
        json_reply(r#"{"data":[{"id":"alpha"}]}"#),
        json_reply(r#"{"data":[{"id":"alpha"}]}"#),
    ]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = ordinary_loopback_session(port, api.clone());
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("unsaved private draft");
    let first = session.begin_key_test().expect("Test before save");
    assert!(session.apply_key_test(first.execute()));
    assert!(session.manual_config().is_ok());

    api.fail_next(CredentialError::AccessDenied);
    assert!(apply_save(&mut session, &api, ORDINARY_TEST_KEY));
    assert!(
        matches!(
            session.key_entry_status(),
            Some(KeyEntryStatus::Unsaved(CredentialError::AccessDenied))
        ),
        "failed save must stay explicitly unsaved: {:?}",
        session.key_entry_status()
    );
    assert_eq!(session.manual_config(), Err(ManualCopyUnavailable::NoKey));
    assert!(session.state.catalog.is_none());
    assert_eq!(count.load(Ordering::SeqCst), 1, "save made no request");
    assert_no_plaintext_key(&session);

    // The retained draft can be tested again without a save.
    let second = session.begin_key_test().expect("Test after failed save");
    assert!(session.apply_key_test(second.execute()));
    handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert!(session.manual_config().is_ok());
}

#[test]
fn ordinary_test_failures_keep_no_model_address_or_copy_ability() {
    for (failure, expected_code, title_fragment) in [
        (
            LoopbackReply::Respond(response_bytes("401 Unauthorized", "")),
            ErrorCode::InvalidKey,
            "这个密钥无效",
        ),
        (LoopbackReply::Close, ErrorCode::Network, "连不上 Alloto"),
        (
            json_reply(r#"{"data":[]}"#),
            ErrorCode::NoModels,
            "没有可用的模型",
        ),
    ] {
        let (port, count, handle) =
            loopback_sequence(vec![json_reply(r#"{"data":[{"id":"alpha"}]}"#), failure]);
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let mut session = ordinary_loopback_session(port, api.clone());

        // First Test succeeds, so there is evidence to revoke.
        session
            .paste_key_text(ORDINARY_TEST_KEY)
            .expect("first draft");
        let first = session.begin_key_test().expect("first Test");
        assert!(session.apply_key_test(first.execute()));
        assert!(session.manual_config().is_ok());

        // Replacing the draft withdraws the evidence before the next request.
        session
            .paste_key_text("replacement-key")
            .expect("replacement draft");
        assert!(session.manual_config().is_err());
        let second = session.begin_key_test().expect("second Test");
        assert!(session.apply_key_test(second.execute()));

        let requests = handle.join().expect("loopback server");
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert!(request.starts_with("GET /v1/models HTTP/1.1"));
        }

        let KeyState::Invalid(issue) = &session.state.key_state else {
            panic!(
                "expected an invalid Test state, got {:?}",
                session.state.key_state
            );
        };
        assert_eq!(issue.code, expected_code);
        assert!(session.state.catalog.is_none());
        assert!(!session.has_key());
        assert!(matches!(
            session.manual_config(),
            Err(ManualCopyUnavailable::NoKey)
        ));
        assert!(session.key_for_copy().is_none());
        let mut clipboard = ClipboardStandIn::default();
        for field in ManualField::ALL {
            assert_eq!(
                session.copy_manual_value(field, |value| clipboard.write(value)),
                Err(ManualCopyUnavailable::NoKey)
            );
        }
        assert!(clipboard.entries.is_empty());
        let snapshot = session.text_snapshot();
        assert!(
            snapshot.iter().any(|line| line.contains(title_fragment)),
            "missing failure guidance in {snapshot:?}"
        );
        assert_no_plaintext_key(&session);
    }
}

#[test]
fn injected_detection_without_literal_endpoint_is_disabled() {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = UiSession::new(
        Box::new(ui::ordinary::OrdinaryCore::with_detection(
            native_inventory(&["claude-code"]),
        )),
        Language::Chinese,
    )
    .with_key_entry(api);
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("private draft");
    let job = session.begin_key_test().expect("Test starts without I/O");
    assert!(session.apply_key_test(job.execute()));
    let KeyState::Invalid(issue) = &session.state.key_state else {
        panic!("a Disabled route must not validate");
    };
    assert_eq!(issue.code, ErrorCode::UnsupportedReplace);
    assert!(session.state.catalog.is_none());
    assert!(session.manual_config().is_err());
    assert_no_plaintext_key(&session);
}

// ---------------------------------------------------------------------------
// Configuration handoff: only the accepted Test's actual catalog and the key
// that produced it may reach a recording boundary. No filesystem, credential
// write, or second model request is involved.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ConfigureRecord {
    key_matches_expected: bool,
    catalog_models: Vec<String>,
    catalog_belongs_to_expected: bool,
    targets: Vec<Target>,
}

type RecordingSession = (
    UiSession,
    Rc<RefCell<Vec<ConfigureRecord>>>,
    Rc<RefCell<BTreeSet<Target>>>,
);

struct RecordingConfigureCore {
    inner: ui::ordinary::OrdinaryCore,
    expected_key: &'static str,
    records: Rc<RefCell<Vec<ConfigureRecord>>>,
    supported: Rc<RefCell<BTreeSet<Target>>>,
}

impl RecordingConfigureCore {
    fn new(
        inner: ui::ordinary::OrdinaryCore,
        expected_key: &'static str,
        records: Rc<RefCell<Vec<ConfigureRecord>>>,
        supported: Rc<RefCell<BTreeSet<Target>>>,
    ) -> Self {
        Self {
            inner,
            expected_key,
            records,
            supported,
        }
    }
}

impl CoreApi for RecordingConfigureCore {
    fn status(&self) -> Report {
        self.inner.status()
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, _targets: &[Target]) -> Report {
        panic!("a validated handoff must never use the presentation configure path");
    }

    fn configure_validated(
        &mut self,
        key: &ApiKey,
        catalog: &model_api::Catalog,
        targets: &[Target],
    ) -> Option<Report> {
        let parsed = model_api::ApiKey::parse(key.expose()).ok();
        self.records.borrow_mut().push(ConfigureRecord {
            key_matches_expected: key.expose() == self.expected_key,
            catalog_models: catalog
                .models()
                .iter()
                .map(|model| model.id.clone())
                .collect(),
            catalog_belongs_to_expected: parsed
                .as_ref()
                .is_some_and(|parsed| catalog.belongs_to(parsed)),
            targets: targets.to_vec(),
        });
        let mut report = self.inner.status();
        report.outcomes = targets
            .iter()
            .map(|target| TargetOutcome {
                target: target.clone(),
                status: OutcomeStatus::Configured,
                issue: None,
                backup: None,
                note: None,
                can_undo: false,
            })
            .collect();
        report.issue = None;
        Some(report)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.supported.borrow().contains(target)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            demo_token: false,
            configure: true,
            undo: false,
            sync_models: false,
            automatic_sync_models: false,
            check_updates: false,
        }
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        self.inner.key_validator()
    }
}

fn recording_loopback_session(
    port: u16,
    api: Arc<SyntheticCredentials>,
    expected_key: &'static str,
) -> RecordingSession {
    let claude_code = Target::native(ClientId::from_static("claude-code"));
    let inner = ui::ordinary::OrdinaryCore::with_test_endpoint(
        native_inventory(&["claude-code", "opencode"]),
        port,
    )
    .expect("literal loopback endpoint");
    let records = Rc::new(RefCell::new(Vec::new()));
    let supported = Rc::new(RefCell::new(BTreeSet::from([claude_code])));
    let core = RecordingConfigureCore::new(inner, expected_key, records.clone(), supported.clone());
    (
        UiSession::new(Box::new(core), Language::Chinese).with_key_entry(api),
        records,
        supported,
    )
}

#[test]
fn ordinary_configuration_handoff_uses_unsaved_b_and_its_catalog_with_one_request() {
    const SAVED_A: &str = "sk-saved-a";
    const DRAFT_B: &str = "sk-private-draft-b";

    let (port, count, handle) = loopback_sequence(vec![json_reply(
        r#"{"data":[{"id":"alpha","name":"Alpha"},{"id":"beta"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::persistent(Some(SAVED_A)));
    let (mut session, records, _supported) = recording_loopback_session(port, api.clone(), DRAFT_B);

    assert!(apply_load(&mut session, &api));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Loaded));
    session
        .paste_key_text(DRAFT_B)
        .expect("private unsaved draft B");
    assert_eq!(
        api.calls(),
        vec!["read"],
        "editing must not touch the store"
    );

    let job = session.begin_key_test().expect("one explicit Test");
    assert!(session.apply_key_test(job.execute()));
    assert_eq!(session.state.key_state, KeyState::Valid);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(api.stored_matches(SAVED_A), "the saved system key stays A");
    assert!(!api.stored_matches(DRAFT_B));
    assert_eq!(api.calls(), vec!["read"], "the Test must not save B");

    let targets = writable_targets(&session);
    assert!(!targets.is_empty(), "an installed target can be written");
    let report = write_all(&mut session).expect("configured through the recording boundary");
    assert_eq!(report.configured_count(), targets.len());

    {
        let records = records.borrow();
        assert_eq!(records.len(), 1);
        let first = &records[0];
        assert!(first.key_matches_expected, "configuration must use draft B");
        assert!(
            first.catalog_belongs_to_expected,
            "the catalog must stay bound to B"
        );
        assert_eq!(first.catalog_models, vec!["alpha", "beta"]);
        assert_eq!(first.targets, targets);
    }

    let retried = targets[0].clone();
    session.write_target(&retried).expect("written again");
    {
        let records = records.borrow();
        assert_eq!(records.len(), 2);
        let second = &records[1];
        assert!(second.key_matches_expected, "retry must also use draft B");
        assert!(second.catalog_belongs_to_expected);
        assert_eq!(second.catalog_models, vec!["alpha", "beta"]);
        assert_eq!(second.targets, vec![retried]);
    }

    // Clearing the draft moves the key revision and revokes the handoff.
    session.clear_key_draft();
    assert!(session.write_target(&targets[0]).is_none());
    assert_eq!(
        records.borrow().len(),
        2,
        "a cleared key must not reach configuration or retry"
    );

    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /v1/models HTTP/1.1"));
    assert!(
        requests[0].to_ascii_lowercase().contains(&format!(
            "authorization: bearer {}",
            DRAFT_B.to_ascii_lowercase()
        )),
        "the one request must carry draft B and no other authorization"
    );
    assert!(api.stored_matches(SAVED_A), "A stays the system credential");
    assert_no_plaintext_key(&session);
}

#[test]
fn a_client_that_just_changed_is_not_written() {
    const DRAFT_B: &str = "sk-private-draft-b";

    let (port, count, handle) = loopback_sequence(vec![json_reply(
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let (mut session, records, supported) = recording_loopback_session(port, api.clone(), DRAFT_B);
    session
        .paste_key_text(DRAFT_B)
        .expect("private unsaved draft");
    let job = session.begin_key_test().expect("one explicit Test");
    assert!(session.apply_key_test(job.execute()));
    assert_eq!(session.state.key_state, KeyState::Valid);

    // The client could be written when its button was drawn.
    let claude = Target::native(ClientId::from_static("claude-code"));
    assert!(session.can_write(&claude));
    supported.borrow_mut().remove(&claude);
    assert!(session.write_target(&claude).is_none());
    assert!(records.borrow().is_empty(), "the route must not be reached");
    assert!(session.state.results.is_none());
    assert_eq!(
        session.state.notice.as_deref(),
        Some(session.copy().client_changed_guidance())
    );

    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
}

#[test]
fn ordinary_configuration_handoff_refuses_failed_or_late_evidence() {
    const DRAFT_B: &str = "sk-private-draft-b";

    // A failed Test leaves no key or catalog evidence to hand off.
    {
        let (port, count, handle) = loopback_sequence(vec![LoopbackReply::Respond(
            response_bytes("401 Unauthorized", ""),
        )]);
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let (mut session, records, _supported) =
            recording_loopback_session(port, api.clone(), DRAFT_B);
        session.paste_key_text(DRAFT_B).expect("private draft B");
        let job = session.begin_key_test().expect("Test starts");
        assert!(session.apply_key_test(job.execute()));
        assert!(matches!(session.state.key_state, KeyState::Invalid(_)));
        assert!(
            session
                .write_target(&Target::native(ClientId::from_static("claude-code")))
                .is_none()
        );
        assert!(
            records.borrow().is_empty(),
            "a failed Test must not configure or retry"
        );
        handle.join().expect("loopback server");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_no_plaintext_key(&session);
    }

    // A late result for a replaced draft is discarded before configuration.
    {
        let (port, request_rx, release, handle) = loopback_held(r#"{"data":[{"id":"alpha"}]}"#);
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let (mut session, records, _supported) =
            recording_loopback_session(port, api.clone(), DRAFT_B);
        session.paste_key_text(DRAFT_B).expect("private draft B");
        let stale = session.begin_key_test().expect("stale Test");
        let worker = std::thread::spawn(move || stale.execute());
        request_rx
            .recv_timeout(StdDuration::from_secs(5))
            .expect("request in flight");
        session
            .paste_key_text("replacement-draft")
            .expect("replacement draft");
        release.send(()).expect("release late response");
        let late = worker.join().expect("late worker");
        handle.join().expect("late server");
        assert!(!session.apply_key_test(late));
        assert!(
            session
                .write_target(&Target::native(ClientId::from_static("claude-code")))
                .is_none()
        );
        assert!(
            records.borrow().is_empty(),
            "a late result must not configure or retry"
        );
        assert_no_plaintext_key(&session);
    }
}

#[test]
fn ordinary_sync_uses_active_key_and_keeps_last_success_on_failure() {
    let (port, count, handle) = loopback_sequence(vec![
        json_reply(r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#),
        LoopbackReply::Respond(response_bytes("401 Unauthorized", "")),
    ]);
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-sync-key")));
    let mut session = ordinary_loopback_session(port, api.clone());
    assert!(apply_load(&mut session, &api));
    session.set_screen(Screen::Settings);
    assert!(session.state.settings.last_sync.is_none());

    // One real GET against the active loaded key is the only thing that can
    // produce a sync time.
    let job = session
        .sync_models_now()
        .expect("sync starts for the active key");
    assert!(session.key_entry_is_syncing());
    assert!(
        session.state.settings.last_sync.is_none(),
        "a started request is not a completed sync"
    );
    assert!(session.apply_sync_outcome(job.execute()));
    assert!(!session.key_entry_is_syncing());
    let first = session
        .state
        .settings
        .last_sync
        .clone()
        .expect("verified response records a time");
    assert!(first.ends_with(" UTC"), "unexpected label: {first}");
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // A failed request keeps the previous real time and never invents one.
    let job = session.sync_models_now().expect("second sync starts");
    assert!(session.apply_sync_outcome(job.execute()));
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(
        session.state.settings.last_sync.as_deref(),
        Some(first.as_str())
    );
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("没能刷新模型"))
    );

    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert!(
            request.starts_with("GET /v1/models HTTP/1.1"),
            "unexpected request: {request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer stored-sync-key"),
            "the active key must authorize the sync: {request}"
        );
    }
    assert!(
        !session
            .text_snapshot()
            .iter()
            .any(|line| line.contains("stored-sync-key"))
    );
}

#[test]
fn ordinary_sync_needs_an_active_key_and_discards_a_late_result_after_a_switch() {
    // A private draft is not an authenticated identity. Sync starts no request
    // and reads no store.
    let (port, count, handle) = loopback_sequence(Vec::new());
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = ordinary_loopback_session(port, api.clone());
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("unsaved draft");
    assert!(session.sync_models_now().is_none());
    assert!(session.state.settings.last_sync.is_none());
    assert!(
        api.calls().is_empty(),
        "sync must not read or write the credential store"
    );
    handle.join().expect("quiet loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 0);

    // The same action with an active key is abandoned by a Key switch, so the
    // late result cannot advance the new key's sync time.
    let (port, request_rx, release, handle) = loopback_held(r#"{"data":[{"id":"late"}]}"#);
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-old-key")));
    let mut session = ordinary_loopback_session(port, api.clone());
    assert!(apply_load(&mut session, &api));
    let job = session.sync_models_now().expect("sync starts");
    let worker = std::thread::spawn(move || job.execute());
    request_rx
        .recv_timeout(StdDuration::from_secs(5))
        .expect("sync request in flight");

    session.change_key();
    assert!(
        !session.key_entry_is_syncing(),
        "a key switch abandons the old sync request"
    );
    release.send(()).expect("release late response");
    let late = worker.join().expect("late sync worker");
    handle.join().expect("held loopback server");
    assert!(!session.apply_sync_outcome(late));
    assert!(session.state.settings.last_sync.is_none());
}

#[cfg(target_os = "macos")]
fn temporary_preferences_path(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let root = std::env::temp_dir()
        .canonicalize()
        .expect("canonical temporary directory")
        .join(format!(
            "alloto-ui-preferences-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
    let path = root.join("desktop").join("preferences");
    (root, path)
}

#[cfg(target_os = "macos")]
#[test]
fn windows_startup_fails_closed_on_a_corrupt_preferences_record() {
    use std::fs;

    let (root, path) = temporary_preferences_path("windows-corrupt");
    fs::create_dir_all(path.parent().expect("preferences parent")).expect("temporary root");
    fs::write(&path, "not a valid preferences record\n").expect("write corrupt record");
    let store = Arc::new(FilePreferences::new(&path));
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = key_entry_session(api.clone())
        .with_platform(CopyPlatform::Windows)
        .with_preferences(store);
    assert!(session.preferences_available());
    assert!(
        !session.remember_key_available(),
        "a corrupt record cannot provide the remember switch"
    );
    assert!(
        session.begin_startup_key_load().is_none(),
        "a corrupt preference record cannot prove an opt-out is absent"
    );
    assert!(api.calls().is_empty(), "no credential read is attempted");

    let copy = session.copy();
    let key_lines = session.text_snapshot();
    assert!(
        key_lines
            .iter()
            .any(|line| line == copy.key_storage_not_remembered())
    );
    session.set_screen(Screen::Settings);
    assert_eq!(api.calls(), Vec::<&str>::new());

    fs::remove_dir_all(&root).expect("clean temporary preferences tree");
}

#[cfg(target_os = "macos")]
#[test]
fn ordinary_file_preferences_restore_language_remember_and_independent_switches() {
    use std::fs;

    let (root, path) = temporary_preferences_path("restore");
    let store = Arc::new(FilePreferences::new(&path));
    let make = |store: Arc<FilePreferences>| {
        UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
            .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
            .with_preferences(store)
    };

    let mut first = make(store.clone());
    assert_eq!(first.state.language_setting, LanguageSetting::System);
    assert!(first.remember_key_available());
    assert!(
        first.remember_key_on(),
        "first launch defaults to remembering when the platform persists keys"
    );
    assert!(
        !path.exists(),
        "showing the default must not write a record"
    );

    // Changing the language seeds the effective remember choice in the same
    // first write, so a later launch cannot read it back as an explicit false.
    first.set_language_setting(LanguageSetting::English);
    assert_eq!(first.state.language, Language::English);
    let saved = store.load_record().expect("read the written record");
    assert_eq!(saved.language, LanguageSetting::English);
    assert!(
        saved.remember_key,
        "the first change records the effective remember default"
    );
    assert!(!saved.sync_new_models);
    assert!(saved.auto_update, "updates are automatic unless turned off");

    // Each switch saves only its own field.
    first.toggle_sync_new_models();
    assert!(first.sync_new_models_on());
    let saved = store.load_record().expect("read the switch record");
    assert!(saved.sync_new_models);
    assert!(saved.auto_update, "the other switch stays as it was");
    assert!(saved.remember_key);

    first.toggle_remember_key();
    assert!(!first.remember_key_on());
    let saved = store.load_record().expect("read the remember record");
    assert!(!saved.remember_key, "an explicit off must survive");
    assert!(saved.sync_new_models);
    assert_eq!(saved.language, LanguageSetting::English);

    drop(first);
    let restarted = make(store.clone());
    assert_eq!(restarted.state.language_setting, LanguageSetting::English);
    assert!(restarted.state.settings.sync_new_models);
    assert!(restarted.state.settings.auto_update);
    assert!(!restarted.state.settings.remember_key);
    assert!(!restarted.remember_key_on());

    // A later change to any supported locale still updates only this field.
    for &setting in LanguageSetting::ALL {
        let mut window = make(store.clone());
        window.set_language_setting(setting);
        drop(window);
        let reopened = make(store.clone());
        assert_eq!(reopened.state.language_setting, setting);
        assert_eq!(reopened.state.language, setting.resolve(Language::Chinese));
        assert!(reopened.state.settings.sync_new_models);
        assert!(reopened.state.settings.auto_update);
        assert!(!reopened.remember_key_on());
    }

    fs::remove_dir_all(&root).expect("clean temporary preferences tree");
}

#[cfg(target_os = "macos")]
#[test]
fn ordinary_test_action_never_writes_saved_preferences() {
    let (root, path) = temporary_preferences_path("test-key");
    let (port, count, handle) = loopback_sequence(vec![json_reply(
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let store = Arc::new(FilePreferences::new(&path));
    let mut session =
        ordinary_loopback_session(port, Arc::new(SyntheticCredentials::persistent(None)))
            .with_preferences(store);
    assert!(!path.exists());

    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("unsaved private draft");
    let job = session.begin_key_test().expect("one explicit Test starts");
    assert!(session.apply_key_test(job.execute()));
    let requests = handle.join().expect("loopback server");
    assert_request_is_one_synthetic_get(&requests, count.load(Ordering::SeqCst));

    assert!(
        !path.exists(),
        "Test must never save a preference or create the record"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn about_version_is_the_built_package_version() {
    let copy = Copy::new(Language::English);
    assert_eq!(copy.about_version(), env!("CARGO_PKG_VERSION"));
    assert!(!copy.about_version().is_empty());
}

#[test]
fn compiled_copy_platform_matches_the_target() {
    let platform = CopyPlatform::current();
    #[cfg(target_os = "windows")]
    assert_eq!(platform, CopyPlatform::Windows);
    #[cfg(not(target_os = "windows"))]
    assert_eq!(platform, CopyPlatform::MacOs);
    assert_eq!(Copy::new(Language::English).platform(), platform);
}

#[test]
fn windows_storage_copy_is_the_exact_approved_copy_where_a_key_is_in_use() {
    let english = "Your key is stored in Windows Credential Manager and loads automatically next time. Other programs running under this Windows account may be able to read it.";
    let chinese = "密钥存在 Windows 凭据管理器里，下次打开会自动载入。用这个 Windows 账户运行的其他程序也可能读到。";
    for (language, note) in [(Language::English, english), (Language::Chinese, chinese)] {
        let copy = Copy::for_platform(language, CopyPlatform::Windows);
        assert_eq!(copy.windows_key_storage_note(), note);

        let api = Arc::new(SyntheticCredentials::persistent(None));
        let mut session = connected_session(api.clone(), CopyPlatform::Windows, None);
        session.set_language_setting(language.setting());
        assert!(session.key_entry_has_active(), "Continue saved the key");
        assert_eq!(session.connected_key_storage_line(), note);

        // With remembering off, the saved copy is not read again by itself.
        session.toggle_remember_key();
        assert_eq!(
            session.connected_key_storage_line(),
            copy.key_storage_still_saved()
        );
    }
}

#[test]
fn macos_persistent_key_copy_keeps_keychain_wording() {
    for (language, name) in [
        (Language::English, "macOS Keychain"),
        (Language::Chinese, "macOS 钥匙串"),
    ] {
        let copy = Copy::for_platform(language, CopyPlatform::MacOs);
        for text in [copy.key_storage_system(), copy.key_storage_still_saved()] {
            assert!(text.contains(name), "{text}");
            assert!(!text.contains("Windows"), "{text}");
        }
        let windows = Copy::for_platform(language, CopyPlatform::Windows);
        for text in [
            windows.key_storage_system(),
            windows.key_storage_still_saved(),
        ] {
            assert!(
                !text.contains("Keychain") && !text.contains("钥匙串"),
                "{text}"
            );
        }
    }
}

#[test]
fn both_platforms_offer_the_same_remember_choice() {
    for platform in [CopyPlatform::Windows, CopyPlatform::MacOs] {
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let session = key_entry_session(api.clone())
            .with_platform(platform)
            .with_preferences(Arc::new(SyntheticPreferences::default()));
        assert!(session.remember_key_available());
        assert!(session.remember_key_on());
        assert_eq!(
            session.key_storage_line(),
            session.copy().key_storage_system()
        );
        assert!(
            api.calls().is_empty(),
            "showing the choice must not read the credential store"
        );
    }
}

#[test]
fn without_a_preference_store_the_remember_choice_is_not_offered() {
    for platform in [CopyPlatform::Windows, CopyPlatform::MacOs] {
        let session = key_entry_session(Arc::new(SyntheticCredentials::persistent(None)))
            .with_platform(platform);
        assert!(!session.remember_key_available());
        assert_eq!(
            session.key_storage_line(),
            session.copy().key_storage_not_remembered(),
            "a choice that cannot be read back is never assumed to be on"
        );
    }
}

#[test]
fn explicit_only_backend_blocks_launch_check_and_auto_update_writes() {
    let preferences = Arc::new(SyntheticPreferences::with_value(SettingsPreferences {
        sync_new_models: false,
        auto_update: true,
    }));
    let backend = Arc::new(SyntheticUpdateBackend::explicit_only());
    let preferences_api: Arc<dyn PreferenceApi> = preferences.clone();
    let mut session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(preferences_api)
        .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);

    // The saved opt-in is visible but cannot enable either the switch or an
    // automatic check for a backend that only works on a click.
    assert!(session.state.settings.auto_update);
    assert!(!session.auto_update_toggle_available());
    assert!(!session.auto_update_on());
    assert!(session.begin_automatic_update_check().is_none());
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);

    // The setter and its indirect dispatch path must not persist a preference.
    let before = preferences.calls();
    session.toggle_auto_update();
    assert_eq!(preferences.calls(), before, "no automatic-update write");
    assert!(
        preferences.current().auto_update,
        "stored value is unchanged"
    );
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);

    // The explicit manual check still works.
    let check = session.begin_update_check().expect("manual check starts");
    assert!(session.apply_update_outcome(check.execute()));
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);
}

// ---- DeepSeek Harness -----------------------------------------------------

/// The preview core with one supported, installed DeepSeek Harness row. Only
/// the UI state and copy are exercised; no file is touched.
struct DshCore {
    inner: FakeCore,
    dsh: Target,
    config_path: Option<String>,
}

impl DshCore {
    fn new() -> Self {
        Self::with_stats(Rc::new(RefCell::new(FakeStats::default())))
    }

    fn configured() -> Self {
        let stats = Rc::new(RefCell::new(FakeStats::default()));
        stats
            .borrow_mut()
            .recorded_targets
            .push(Target::native(ClientId::from_static(DSH_CLIENT_ID)));
        Self::with_stats(stats)
    }

    fn with_stats(stats: Rc<RefCell<FakeStats>>) -> Self {
        Self {
            inner: FakeCore::with_stats(Scenario::Full, stats),
            dsh: Target::native(ClientId::from_static(DSH_CLIENT_ID)),
            config_path: Some("~/.dsh/profiles".to_owned()),
        }
    }

    fn with_config_path(config_path: Option<&str>) -> Self {
        let mut core = Self::new();
        core.config_path = config_path.map(str::to_owned);
        core
    }
}

impl CoreApi for DshCore {
    fn status(&self) -> Report {
        let mut report = self.inner.status();
        for status in &mut report.clients {
            if status.client.as_str() == DSH_CLIENT_ID {
                status.installed = true;
                status.method = ConfigureMethod::Automatic;
                status.scopes = vec![Scope::Native];
                status.config_path = self.config_path.clone();
                if status.configured {
                    report.backups.push(Backup {
                        reference: BackupRef {
                            mutation_id: "backup-dsh-native".to_owned(),
                            target: self.dsh.clone(),
                        },
                        path: "~/.alloto/backups/dsh/native/2026-12-25T10-00-00.bak".to_owned(),
                        created_at: "2026-12-25 10:00".to_owned(),
                    });
                }
            }
        }
        report
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        *target == self.dsh || self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

fn catalog_with(ids: &[&str]) -> Catalog {
    Catalog {
        models: ids
            .iter()
            .map(|id| Model {
                id: (*id).to_owned(),
                display_name: (*id).to_owned(),
            })
            .collect(),
    }
}

fn dsh_session(catalog_ids: &[&str]) -> (UiSession, Target) {
    let dsh = Target::native(ClientId::from_static(DSH_CLIENT_ID));
    let mut session = UiSession::new(Box::new(DshCore::new()), Language::Chinese)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("key validates");
    session.set_test_catalog(Some(catalog_with(catalog_ids)));
    (session, dsh)
}

#[test]
fn dsh_row_says_what_it_is_for_before_setup_in_both_languages() {
    let (mut session, dsh) = dsh_session(&[DSH_PREFERRED_MODEL]);
    let about = "在终端里写代码";
    assert_eq!(dsh.client.display_name(), "DeepSeek Harness");
    assert!(
        session
            .writable_clients()
            .iter()
            .any(|status| status.client == dsh.client)
    );
    assert_eq!(session.row_state(&dsh), RowState::NotWritten);
    assert_eq!(session.write_label(&dsh), Some(ButtonLabel::Replace));
    assert_eq!(row_text(&session, &dsh).as_deref(), Some(about));

    let chinese = session.text_snapshot();
    for line in ["DeepSeek Harness — 启用", about] {
        assert!(
            chinese.iter().any(|value| value == line),
            "{line}: {chinese:?}"
        );
    }

    session.set_language_setting(LanguageSetting::English);
    assert_eq!(
        row_text(&session, &dsh).as_deref(),
        Some("Writes code in the terminal")
    );
    let english = session.text_snapshot();
    assert!(
        english
            .iter()
            .any(|line| line == "DeepSeek Harness — Turn on"),
        "{english:?}"
    );

    let windows = Copy::for_platform(Language::English, CopyPlatform::Windows);
    assert_eq!(windows.dsh_profiles_path(), "%USERPROFILE%\\.dsh\\profiles");
}

#[test]
fn dsh_setup_names_the_preferred_model_when_the_plan_has_it() {
    let (mut session, dsh) = dsh_session(&["some-other-model", DSH_PREFERRED_MODEL]);
    assert_eq!(DSH_PREFERRED_MODEL, "deepseek-v4.1-flash");

    session.write_target(&dsh).expect("the row is written");
    assert_eq!(session.row_state(&dsh), RowState::Written);
    assert_eq!(session.write_label(&dsh), None);
    assert!(session.can_undo(&dsh));

    let expected =
        format!("新会话默认用 {DSH_PREFERRED_MODEL}（Alloto），其他模型在模型选择器里选。");
    assert_eq!(row_text(&session, &dsh).as_deref(), Some(expected.as_str()));
    let snapshot = session.text_snapshot();
    for line in ["DeepSeek Harness — 正在用 Alloto", expected.as_str()] {
        assert!(
            snapshot.iter().any(|value| value == line),
            "{line}: {snapshot:?}"
        );
    }

    session.set_language_setting(LanguageSetting::English);
    assert_eq!(
        row_text(&session, &dsh).as_deref(),
        Some(
            format!(
                "New sessions use {DSH_PREFERRED_MODEL} (Alloto) by default. Pick other models in the model picker."
            )
            .as_str()
        )
    );
    assert!(
        session
            .text_snapshot()
            .iter()
            .any(|line| line == "DeepSeek Harness — Using Alloto")
    );
}

#[test]
fn dsh_setup_uses_the_first_catalog_model_when_the_preferred_one_is_absent() {
    let (mut session, dsh) = dsh_session(&["first-model", "second-model"]);
    session.write_target(&dsh).expect("the row is written");
    assert_eq!(session.row_state(&dsh), RowState::Written);
    assert_eq!(
        row_text(&session, &dsh).as_deref(),
        Some("新会话默认用 first-model（Alloto），其他模型在模型选择器里选。")
    );
    assert_eq!(session.dsh_default_model().as_deref(), Some("first-model"));
}

#[test]
fn dsh_undo_takes_back_the_row_and_its_default_model() {
    let (mut session, dsh) = dsh_session(&[DSH_PREFERRED_MODEL]);
    session.write_target(&dsh).expect("the row is written");
    assert!(session.can_undo(&dsh));

    session.undo_target(dsh.clone());
    assert_eq!(session.row_state(&dsh), RowState::NotWritten);
    assert_eq!(session.write_label(&dsh), Some(ButtonLabel::Replace));
    assert!(session.dsh_default_model().is_none());
    let text = row_text(&session, &dsh);
    assert_ne!(
        text.as_deref(),
        Some(
            format!("新会话默认用 {DSH_PREFERRED_MODEL}（Alloto），其他模型在模型选择器里选。")
                .as_str()
        ),
        "the replaced line must go away with Undo"
    );
    assert!(
        !session
            .text_snapshot()
            .iter()
            .any(|line| line == "DeepSeek Harness — 正在用 Alloto")
    );
}

#[test]
fn the_settings_name_the_resolved_dsh_profiles_when_the_core_reports_one() {
    let dsh = Target::native(ClientId::from_static(DSH_CLIENT_ID));
    let short = Copy::for_platform(Language::Chinese, CopyPlatform::current()).dsh_profiles_path();
    for (config_path, expected) in [
        (Some("~/.dsh/profiles/desktop/cordis.patch.yml"), short),
        (
            Some("~/custom-dsh/profiles/web/cordis.patch.yml"),
            "~/custom-dsh/profiles",
        ),
        (
            Some("/Volumes/Work/dsh-home/profiles/desktop/cordis.patch.yml"),
            "/Volumes/Work/dsh-home/profiles",
        ),
        (Some("~/.dsh"), short),
        (None, short),
    ] {
        let session = UiSession::new(
            Box::new(DshCore::with_config_path(config_path)),
            Language::Chinese,
        );
        assert!(
            session
                .config_files()
                .contains(&(session.target_label(&dsh), expected.to_owned())),
            "{config_path:?}"
        );
    }

    let windows = Copy::for_platform(Language::English, CopyPlatform::Windows);
    assert_eq!(
        windows.dsh_profiles_display(Some("D:\\dsh\\profiles\\desktop\\cordis.patch.yml")),
        "D:\\dsh\\profiles"
    );
    assert_eq!(
        windows.dsh_profiles_display(Some("%USERPROFILE%\\.dsh\\profiles\\web\\cordis.patch.yml")),
        "%USERPROFILE%\\.dsh\\profiles"
    );
}

#[test]
fn reopened_dsh_row_never_claims_a_model_from_a_fresh_catalog() {
    let dsh = Target::native(ClientId::from_static(DSH_CLIENT_ID));
    let mut session = UiSession::new(Box::new(DshCore::configured()), Language::Chinese);
    session.set_screen(Screen::Clients);
    assert_eq!(session.row_state(&dsh), RowState::Written);
    assert!(session.can_undo(&dsh));
    let generic = "新会话默认用 Alloto，其他模型在模型选择器里选。";
    assert_eq!(
        row_text(&session, &dsh).as_deref(),
        Some(generic),
        "without evidence from this run the line never guesses a model"
    );
    assert!(session.dsh_default_model().is_none());
    assert!(
        session
            .text_snapshot()
            .iter()
            .any(|line| line == "DeepSeek Harness — 正在用 Alloto")
    );

    session.use_demo_token().expect("preview key validates");
    session.set_test_catalog(Some(catalog_with(&["first-model", DSH_PREFERRED_MODEL])));
    assert_eq!(
        row_text(&session, &dsh).as_deref(),
        Some(generic),
        "a fresh catalog is not evidence of the installed snapshot"
    );
    assert!(session.dsh_default_model().is_none());

    session.write_target(&dsh).expect("the row is written");
    assert_eq!(
        row_text(&session, &dsh).as_deref(),
        Some(
            format!("新会话默认用 {DSH_PREFERRED_MODEL}（Alloto），其他模型在模型选择器里选。")
                .as_str()
        ),
        "a successful write in this run names the exact model it set"
    );
    assert_eq!(
        session.dsh_default_model().as_deref(),
        Some(DSH_PREFERRED_MODEL)
    );
}

// ---- Batch 2 UI seams ------------------------------------------------------

const ZED_SAMPLE_KEY: &str = "sk-zed-sample-key";

/// Validates through the literal loopback model endpoint so the session holds
/// a real key-bound catalog for `verified_handoff`.
struct BatchTwoValidator {
    port: u16,
}

impl KeyValidator for BatchTwoValidator {
    fn validate(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        let parsed = model_api::ApiKey::parse(key.expose())
            .map_err(|_| Issue::new(ErrorCode::InvalidKey))?;
        let endpoint = model_api::Endpoint::test_loopback(self.port)
            .map_err(|_| Issue::new(ErrorCode::InvalidKey))?;
        let shared = model_api::fetch_models_at(&parsed, &endpoint)
            .map_err(|_| Issue::new(ErrorCode::Network))?;
        let models = shared
            .models()
            .iter()
            .map(|model| Model {
                id: model.id.clone(),
                display_name: model.name.clone().unwrap_or_else(|| model.id.clone()),
            })
            .collect();
        Ok(KeyValidation {
            catalog: Catalog { models },
            shared_catalog: Some(shared),
            endpoint: Some(ValidatedEndpoint {
                base_url: endpoint.v1(),
                network: NetworkState::Online,
            }),
        })
    }
}

/// The preview core plus a small set of supported native batch-2 rows. It only
/// exercises the UI state machine; no client file is read or written.
struct BatchTwoCore {
    inner: FakeCore,
    installed: Vec<&'static str>,
    initially_configured: Vec<&'static str>,
    port: Option<u16>,
    changed: Rc<Cell<bool>>,
}

impl BatchTwoCore {
    fn new(
        installed: &[&'static str],
        initially_configured: &[&'static str],
        port: Option<u16>,
    ) -> (Self, Rc<Cell<bool>>) {
        let changed = Rc::new(Cell::new(false));
        (
            Self {
                inner: FakeCore::new(Scenario::EmptyMachine),
                installed: installed.to_vec(),
                initially_configured: initially_configured.to_vec(),
                port,
                changed: changed.clone(),
            },
            changed,
        )
    }

    fn config_path(client: &str) -> Option<&'static str> {
        match client {
            "qwen-code" => Some("~/.qwen/settings.json"),
            "copilot-cli" => Some("~/.copilot/providers.json"),
            "antigravity" => Some("~/.gemini/config/config.json"),
            "zed" => Some("~/.config/zed/settings.json"),
            "kimi-code" => Some("~/.kimi-code/config.toml"),
            "grok-build" => Some("~/.grok/config.toml"),
            "hermes-agent" => Some("~/.hermes/config.yaml"),
            "omp" => Some("~/.omp/agent/models.yml"),
            "goose" => Some("~/.config/goose/config.yaml"),
            "strix" => Some("~/.strix/cli-config.json"),
            _ => None,
        }
    }
}

impl CoreApi for BatchTwoCore {
    fn status(&self) -> Report {
        let mut report = self.inner.status();
        for status in &mut report.clients {
            let id = status.client.as_str();
            if !self.installed.contains(&id) {
                continue;
            }
            status.installed = true;
            status.scopes = vec![Scope::Native];
            status.method = ui::contract::configure_method(status.client);
            status.config_path = Self::config_path(id).map(str::to_owned);
            let still_configured = status.configured || self.initially_configured.contains(&id);
            status.configured = still_configured && !(id == "zed" && self.changed.get());
            if status.configured {
                let target = Target::native(status.client);
                if !report
                    .backups
                    .iter()
                    .any(|backup| backup.reference.target == target)
                {
                    report.backups.push(Backup {
                        reference: BackupRef {
                            mutation_id: format!("backup-{id}-native"),
                            target,
                        },
                        path: format!("~/.alloto/backups/{id}/native/2026-12-26T01-00-00.bak"),
                        created_at: "2026-12-26 01:00".to_owned(),
                    });
                }
            }
        }
        report
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn configure_validated(
        &mut self,
        key: &ApiKey,
        catalog: &model_api::Catalog,
        targets: &[Target],
    ) -> Option<Report> {
        let presentation = Catalog {
            models: catalog
                .models()
                .iter()
                .map(|model| Model {
                    id: model.id.clone(),
                    display_name: model.name.clone().unwrap_or_else(|| model.id.clone()),
                })
                .collect(),
        };
        Some(self.configure(key, &presentation, targets))
    }

    fn undo(&mut self, selection: Selection) -> Report {
        let report = self.inner.undo(selection);
        for outcome in &report.outcomes {
            if outcome.status == OutcomeStatus::Undone {
                self.initially_configured
                    .retain(|id| *id != outcome.target.client.as_str());
            }
        }
        report
    }

    fn setup_supported(&self, target: &Target) -> bool {
        (target.scope.is_native() && self.installed.contains(&target.client.as_str()))
            || self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            demo_token: false,
            configure: true,
            undo: true,
            sync_models: false,
            automatic_sync_models: false,
            check_updates: false,
        }
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        self.port
            .map(|port| Arc::new(BatchTwoValidator { port }) as Arc<dyn KeyValidator>)
    }
}

/// One explicit Test through the loopback endpoint, leaving the session
/// connected with a real verified handoff and on the Clients screen.
fn batch_two_session(
    installed: &[&'static str],
    initially_configured: &[&'static str],
    reply: &str,
) -> (UiSession, Rc<Cell<bool>>) {
    let (port, count, handle) = loopback_sequence(vec![json_reply(reply)]);
    let (core, changed) = BatchTwoCore::new(installed, initially_configured, Some(port));
    let api = Arc::new(SyntheticCredentials::session_only());
    let mut session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    session
        .paste_key_text(ZED_SAMPLE_KEY)
        .expect("synthetic draft key");
    let job = session.begin_key_test().expect("one explicit Test starts");
    assert!(session.apply_key_test(job.execute()));
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(requests[0].starts_with("GET /v1/models HTTP/1.1"));
    assert_eq!(session.state.key_state, KeyState::Valid);
    session.set_screen(Screen::Clients);
    (session, changed)
}

const ZED_CATALOG: &str = r#"{"data":[{"id":"claude-sonnet-4-5","name":"Claude Sonnet 4.5"}]}"#;

#[test]
fn zed_write_waits_for_key_inside_zed_and_undo_reminds_to_remove_it_there() {
    let (mut session, _changed) = batch_two_session(&["zed"], &[], ZED_CATALOG);
    let zed = Target::native(ClientId::from_static("zed"));
    let copy = session.copy();

    assert_eq!(session.row_state(&zed), RowState::NotWritten);
    assert_eq!(session.write_label(&zed), Some(ButtonLabel::Replace));
    assert!(!session.can_copy_key(&zed));

    session.write_target(&zed).expect("zed is written");
    assert_eq!(session.row_state(&zed), RowState::NeedsConfirmation);
    assert_eq!(session.write_label(&zed), None);
    assert!(session.can_undo(&zed), "the core proved can_undo");
    assert!(session.can_copy_key(&zed));
    assert_eq!(
        row_text(&session, &zed).as_deref(),
        Some(copy.zed_paste_guidance())
    );

    let snapshot = session.text_snapshot();
    assert!(
        snapshot
            .iter()
            .any(|line| line == "Zed — 等待在 Zed 里填密钥"),
        "{snapshot:?}"
    );
    assert!(
        snapshot
            .iter()
            .any(|line| line == copy.zed_paste_guidance()),
        "{snapshot:?}"
    );
    assert!(!snapshot.iter().any(|line| line == "Zed — 正在用 Alloto"));
    assert!(
        snapshot
            .iter()
            .any(|line| line == copy.experimental_setup_note())
    );

    // An explicit Copy key click hands the verified key to the callback only.
    let mut copied = ClipboardStandIn::default();
    assert!(session.copy_key(&zed, |value| copied.write(value)));
    assert_eq!(copied.entries, vec![ZED_SAMPLE_KEY.to_owned()]);
    assert_eq!(session.row_state(&zed), RowState::NeedsConfirmation);
    assert_eq!(
        row_text(&session, &zed).as_deref(),
        Some(copy.zed_paste_guidance())
    );
    assert!(session.key_for_copy().is_none());
    assert!(
        !session
            .text_snapshot()
            .iter()
            .any(|line| line.contains(ZED_SAMPLE_KEY))
    );
    // Copying does not prove the key was pasted; reopening or rescanning keeps
    // the row waiting.
    session.rescan();
    assert_eq!(session.row_state(&zed), RowState::NeedsConfirmation);
    assert_eq!(
        row_text(&session, &zed).as_deref(),
        Some(copy.zed_paste_guidance())
    );
    assert!(session.can_copy_key(&zed));

    // Undo restores settings.json and reminds the user to remove Zed's key.
    session.undo_target(zed.clone());
    assert_eq!(session.row_state(&zed), RowState::NotWritten);
    assert_eq!(session.write_label(&zed), Some(ButtonLabel::Replace));
    assert!(!session.can_undo(&zed));
    assert!(!session.can_copy_key(&zed));
    let mut untouched = ClipboardStandIn::default();
    assert!(!session.copy_key(&zed, |value| untouched.write(value)));
    assert!(untouched.entries.is_empty());
    assert_eq!(
        row_text(&session, &zed).as_deref(),
        Some(copy.zed_undo_next_step())
    );
    assert!(
        copy.zed_undo_next_step()
            .contains("Zed 里存下的密钥要在 Zed 里自己删")
    );
    assert!(
        session
            .text_snapshot()
            .iter()
            .any(|line| line == copy.zed_undo_next_step())
    );
}

#[test]
fn reopened_zed_stays_waiting_and_undo_needs_a_real_backup() {
    let (session, _changed) = batch_two_session(&["zed"], &["zed"], ZED_CATALOG);
    let zed = Target::native(ClientId::from_static("zed"));
    let copy = session.copy();

    assert_eq!(session.row_state(&zed), RowState::NeedsConfirmation);
    assert_eq!(
        row_text(&session, &zed).as_deref(),
        Some(copy.zed_paste_guidance())
    );
    assert!(session.can_undo(&zed), "the listed backup proves undo");
    assert!(session.can_copy_key(&zed));
    let snapshot = session.text_snapshot();
    assert!(
        snapshot
            .iter()
            .any(|line| line.starts_with("Zed — 等待在 Zed 里填密钥"))
    );
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("Zed — 正在用 Alloto"))
    );

    // Without a real backup for this target, the reopened row stays pending
    // but offers no Undo.
    let (mut core, _changed) = BatchTwoCore::new(&["zed"], &[], None);
    core.initially_configured.clear();
    // Mark configured in status without listing a backup by wrapping the
    // status report.
    struct NoBackupCore(BatchTwoCore);
    impl CoreApi for NoBackupCore {
        fn status(&self) -> Report {
            let mut report = self.0.status();
            report
                .backups
                .retain(|backup| backup.reference.target.client.as_str() != "zed");
            for status in &mut report.clients {
                if status.client.as_str() == "zed" {
                    status.installed = true;
                    status.scopes = vec![Scope::Native];
                    status.method = ui::contract::configure_method(status.client);
                    status.configured = true;
                    status.config_path = Some("~/.config/zed/settings.json".to_owned());
                }
            }
            report
        }
        fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
            self.0.fetch_models(key)
        }
        fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
            self.0.configure(key, catalog, targets)
        }
        fn undo(&mut self, selection: Selection) -> Report {
            self.0.undo(selection)
        }
        fn setup_supported(&self, target: &Target) -> bool {
            self.0.setup_supported(target)
        }
        fn capabilities(&self) -> Capabilities {
            self.0.capabilities()
        }
    }
    let mut no_backup = UiSession::new(Box::new(NoBackupCore(core)), Language::Chinese);
    no_backup.set_screen(Screen::Clients);
    assert_eq!(no_backup.row_state(&zed), RowState::NeedsConfirmation);
    assert!(!no_backup.can_undo(&zed), "no backup means no Undo");
}

#[test]
fn zed_copy_key_refuses_non_zed_wsl_demo_and_unverified_evidence() {
    let (mut session, _changed) =
        batch_two_session(&["zed", "antigravity"], &["antigravity"], ZED_CATALOG);
    let zed = Target::native(ClientId::from_static("zed"));
    let antigravity = Target::native(ClientId::from_static("antigravity"));
    let zed_wsl = Target::wsl(ClientId::from_static("zed"), "Ubuntu");

    // Not pending yet.
    let mut sink = ClipboardStandIn::default();
    assert!(!session.copy_key(&zed, |value| sink.write(value)));
    assert!(sink.entries.is_empty());

    // Non-Zed and WSL rows never qualify.
    assert!(!session.can_copy_key(&antigravity));
    assert!(!session.copy_key(&antigravity, |value| sink.write(value)));
    assert!(!session.can_copy_key(&zed_wsl));
    assert!(!session.copy_key(&zed_wsl, |value| sink.write(value)));
    assert!(sink.entries.is_empty());

    // Make Zed pending by writing it, then withdraw evidence by changing key.
    session.write_target(&zed).expect("zed is written");
    assert!(session.can_copy_key(&zed));
    session.change_key();
    assert!(!session.can_copy_key(&zed));
    assert!(!session.copy_key(&zed, |value| sink.write(value)));
    assert!(sink.entries.is_empty());
    assert!(session.key_for_copy().is_none());

    // A simulated preview session never qualifies even when the row is pending.
    let (core, _changed_core) = BatchTwoCore::new(&["zed"], &["zed"], None);
    let mut preview = UiSession::new(Box::new(core), Language::Chinese);
    preview.mark_preview(false);
    preview.set_test_key_input("sk-preview-demo");
    preview.submit_key().expect("preview key validates");
    preview.set_screen(Screen::Clients);
    assert_eq!(preview.row_state(&zed), RowState::NeedsConfirmation);
    assert!(!preview.can_copy_key(&zed));
    assert!(!preview.copy_key(&zed, |value| sink.write(value)));
    assert!(sink.entries.is_empty());
}

#[test]
fn zed_rescan_drops_the_pending_row_when_the_config_is_gone() {
    let (mut session, changed) = batch_two_session(&["zed"], &[], ZED_CATALOG);
    let zed = Target::native(ClientId::from_static("zed"));
    session.write_target(&zed).expect("zed is written");
    assert_eq!(session.row_state(&zed), RowState::NeedsConfirmation);
    assert!(session.can_undo(&zed));

    changed.set(true);
    session.rescan();
    assert_eq!(session.row_state(&zed), RowState::NotWritten);
    assert!(!session.can_undo(&zed));
    assert!(!session.can_copy_key(&zed));
}

#[test]
fn antigravity_warning_is_visible_before_replace_and_conflicts_are_specific() {
    use alloto_core::setup::IssueReason;
    let (mut session, _changed) = batch_two_session(
        &["antigravity", "kimi-code", "grok-build", "zcode"],
        &[],
        ZED_CATALOG,
    );
    let antigravity = Target::native(ClientId::from_static("antigravity"));
    let copy = session.copy();

    assert_eq!(session.row_state(&antigravity), RowState::NotWritten);
    assert_eq!(
        row_text(&session, &antigravity).as_deref(),
        Some(copy.antigravity_before_replace())
    );
    let warning = copy.antigravity_before_replace();
    assert!(warning.contains("Google"));
    assert!(warning.contains("admin_settings.json"));
    assert!(warning.contains("AGY_LLM_GATEWAY_*"));
    let snapshot = session.text_snapshot();
    assert!(snapshot.iter().any(|line| line == "Antigravity — 启用"));
    assert!(snapshot.iter().any(|line| line == warning));

    for (id, expected) in [
        ("antigravity", copy.antigravity_admin_conflict()),
        ("kimi-code", copy.kimi_code_conflict()),
        ("grok-build", copy.grok_build_conflict()),
    ] {
        let target = Target::native(ClientId::from_static(id));
        let mut failed = session.state.status.clone();
        let mut issue = Issue::new(ErrorCode::Conflict);
        if id == "antigravity" {
            issue.reason = Some(IssueReason::AntigravityAdminSettings);
        }
        failed.outcomes = vec![TargetOutcome {
            target: target.clone(),
            status: OutcomeStatus::Failed,
            issue: Some(issue),
            backup: None,
            note: None,
            can_undo: false,
        }];
        session.state.results = Some(failed);
        assert_eq!(session.row_state(&target), RowState::Failed);
        assert!(!session.can_undo(&target));
        assert_eq!(
            row_text(&session, &target).as_deref(),
            Some(expected),
            "{id}"
        );
    }

    // ZCode's own reasons get their exact next step on the row in both UI
    // languages, and the row never echoes the issue's personal path.
    let zcode = Target::native(ClientId::from_static("zcode"));
    let lock_file = "/home/someone/private/.zcode/v2/provider_config.json.lock";
    for setting in [LanguageSetting::Chinese, LanguageSetting::English] {
        session.set_language_setting(setting);
        let copy = session.copy();
        for (issue, expected) in [
            (
                Issue::new(ErrorCode::FileBusy).with_file(lock_file, None),
                copy.zcode_lock_timeout(),
            ),
            (
                Issue {
                    reason: Some(IssueReason::ZcodeDataDirectoryMissing),
                    ..Issue::new(ErrorCode::Conflict)
                },
                copy.zcode_folder_missing(),
            ),
            (
                Issue {
                    reason: Some(IssueReason::ZcodeUndoEntryConflict),
                    ..Issue::new(ErrorCode::Conflict)
                },
                copy.zcode_undo_entry_conflict(),
            ),
            (
                Issue {
                    reason: Some(IssueReason::ZcodeExistingProviderConflict),
                    ..Issue::new(ErrorCode::Conflict)
                },
                copy.zcode_existing_provider_conflict(),
            ),
        ] {
            let mut failed = session.state.status.clone();
            failed.outcomes = vec![TargetOutcome {
                target: zcode.clone(),
                status: OutcomeStatus::Failed,
                issue: Some(issue),
                backup: None,
                note: None,
                can_undo: false,
            }];
            session.state.results = Some(failed);
            assert_eq!(session.row_state(&zcode), RowState::Failed);
            assert!(!session.can_undo(&zcode));
            let text = row_text(&session, &zcode).expect("a row detail");
            assert_eq!(text, expected, "{setting:?}");
            assert!(
                !text.contains("someone"),
                "row echoed a personal path: {text}"
            );
        }
    }
    session.set_language_setting(LanguageSetting::Chinese);
    let copy = session.copy();

    // A FileBusy that does not name ZCode's own lock keeps the ordinary
    // busy-file report and never tells the user ZCode is holding it.
    for other in [
        Issue::new(ErrorCode::FileBusy)
            .with_file("/home/someone/private/.zcode/v2/provider_config.json", None),
        Issue::new(ErrorCode::FileBusy)
            .with_file("/home/someone/.alloto/state/locks/setup.lock", None),
        Issue::new(ErrorCode::FileBusy),
    ] {
        let expected = copy.error(&other).combined();
        assert!(!expected.contains("ZCode"), "{expected}");
        let mut failed = session.state.status.clone();
        failed.outcomes = vec![TargetOutcome {
            target: zcode.clone(),
            status: OutcomeStatus::Failed,
            issue: Some(other),
            backup: None,
            note: None,
            can_undo: false,
        }];
        session.state.results = Some(failed);
        let text = row_text(&session, &zcode).expect("a row detail");
        assert_eq!(text, expected);
        assert!(
            !text.contains("someone"),
            "row echoed a personal path: {text}"
        );
        assert!(
            !text.contains("退出 ZCode") && !text.contains("Quit ZCode"),
            "{text}"
        );
    }

    // A conflict without a ZCode reason, such as a malformed provider config,
    // keeps the ordinary conflict report and never claims the folder moved.
    let malformed = Issue::new(ErrorCode::Conflict)
        .with_file("/home/someone/private/.zcode/v2/provider_config.json", None);
    let expected = copy.error(&malformed).combined();
    assert!(
        !expected.contains("数据目录")
            && !expected.contains("data folder")
            && !expected.contains("目录换了位置"),
        "{expected}"
    );
    let mut failed = session.state.status.clone();
    failed.outcomes = vec![TargetOutcome {
        target: zcode.clone(),
        status: OutcomeStatus::Failed,
        issue: Some(malformed),
        backup: None,
        note: None,
        can_undo: false,
    }];
    session.state.results = Some(failed);
    assert_eq!(
        row_text(&session, &zcode).as_deref(),
        Some(expected.as_str())
    );
}

/// An undo whose row fails with one exact issue and no request-level
/// error.
struct ScopedUndoFails {
    inner: BatchTwoCore,
    issue: Issue,
}

impl CoreApi for ScopedUndoFails {
    fn status(&self) -> Report {
        self.inner.status()
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        let mut report = self.inner.undo(selection);
        report.issue = None;
        for outcome in &mut report.outcomes {
            outcome.status = OutcomeStatus::Failed;
            outcome.issue = Some(self.issue.clone());
            outcome.can_undo = false;
        }
        report
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

#[test]
fn cherry_studio_undo_notice_gives_the_same_action_as_setup() {
    use alloto_core::setup::IssueReason;
    let cherry = Target::native(ClientId::from_static("cherry-studio"));
    for language in [Language::Chinese, Language::English] {
        for (code, reason) in [
            (ErrorCode::FileBusy, IssueReason::CherryRunning),
            (ErrorCode::InvalidConfig, IssueReason::CherryLayout),
            (ErrorCode::Conflict, IssueReason::CherryConflict),
        ] {
            let issue = Issue {
                reason: Some(reason),
                ..Issue::new(code).with_file("/private/fixture", None)
            };
            let expected = Copy::new(language).cherry_issue(&issue).unwrap();
            let (inner, _) = BatchTwoCore::new(&["cherry-studio"], &["cherry-studio"], None);
            let mut session = UiSession::new(Box::new(ScopedUndoFails { inner, issue }), language);
            session.undo_target(cherry.clone());
            assert_eq!(session.state.notice.as_deref(), Some(expected));
        }
    }
}

fn zcode_undo_session(issue: Issue, language: Language) -> UiSession {
    let (inner, _changed) = BatchTwoCore::new(&["zcode"], &["zcode"], None);
    let mut session = UiSession::new(Box::new(ScopedUndoFails { inner, issue }), language)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("synthetic key validates");
    session.set_screen(Screen::Clients);
    session
}

#[test]
fn zcode_undo_notice_names_the_exact_issue_and_never_echoes_a_path() {
    use alloto_core::setup::IssueReason;
    let zcode = Target::native(ClientId::from_static("zcode"));
    let lock_file = "/home/someone/private/.zcode/v2/provider_config.json.lock";
    for language in [Language::Chinese, Language::English] {
        let copy = Copy::new(language);
        for (issue, expected) in [
            (
                Issue {
                    reason: Some(IssueReason::ZcodeUndoEntryConflict),
                    ..Issue::new(ErrorCode::Conflict)
                },
                copy.zcode_undo_entry_conflict(),
            ),
            (
                Issue {
                    reason: Some(IssueReason::ZcodeDataDirectoryMissing),
                    ..Issue::new(ErrorCode::Conflict)
                },
                copy.zcode_folder_missing(),
            ),
            (
                Issue::new(ErrorCode::FileBusy).with_file(lock_file, None),
                copy.zcode_lock_timeout(),
            ),
        ] {
            let mut session = zcode_undo_session(issue, language);
            assert_eq!(session.copy().language, language);
            session.undo_target(zcode.clone());
            let notice = session.state.notice.clone().expect("a notice");
            assert_eq!(notice, expected, "{language:?}");
            assert!(
                !notice.contains("someone"),
                "notice echoed a path: {notice}"
            );
            assert!(!notice.contains("重新打开") && !notice.contains("Reopen"));
        }
    }

    // An ordinary conflict or a FileBusy that is not ZCode's own lock keeps
    // the ordinary report, never the folder-move or quit-ZCode text.
    for (issue, unexpected) in [
        (
            Issue::new(ErrorCode::Conflict)
                .with_file("/home/someone/private/.zcode/v2/provider_config.json", None),
            Copy::new(Language::Chinese).zcode_undo_entry_conflict(),
        ),
        (
            Issue::new(ErrorCode::FileBusy)
                .with_file("/home/someone/.alloto/state/locks/setup.lock", None),
            Copy::new(Language::Chinese).zcode_lock_timeout(),
        ),
    ] {
        let expected = Copy::new(Language::Chinese).error(&issue).combined();
        let mut session = zcode_undo_session(issue, Language::Chinese);
        session.undo_target(zcode.clone());
        let notice = session.state.notice.clone().expect("a notice");
        assert_eq!(notice, expected);
        assert_ne!(notice, unexpected);
        assert!(
            !notice.contains("someone"),
            "notice echoed a path: {notice}"
        );
        assert!(
            !notice.contains("退出 ZCode") && !notice.contains("Quit ZCode"),
            "{notice}"
        );
        assert!(
            !notice.contains("数据目录") && !notice.contains("data folder"),
            "{notice}"
        );
    }
}

#[test]
fn antigravity_upgrade_exposes_only_the_proven_undo_and_localizes_the_repair() {
    use alloto_core::setup::IssueReason;
    let (mut session, _) = batch_two_session(&["antigravity"], &["antigravity"], ZED_CATALOG);
    let target = Target::native(ClientId::from_static("antigravity"));
    let mut issue = Issue::new(ErrorCode::Conflict).with_file("~/.antigravity/settings.json", None);
    issue.reason = Some(IssueReason::AntigravityUndoLegacy);
    let mut failed = session.state.status.clone();
    failed.outcomes = vec![TargetOutcome {
        target: target.clone(),
        status: OutcomeStatus::Failed,
        issue: Some(issue),
        backup: None,
        note: None,
        can_undo: true, // the core verified the previous record and its backups
    }];
    session.state.results = Some(failed);
    assert_eq!(session.row_state(&target), RowState::Failed);
    assert!(session.can_undo(&target));
    assert_eq!(session.write_label(&target), None, "Undo, not Retry");
    assert!(!session.can_write(&target));
    assert!(session.write_target(&target).is_none());
    let zh = row_text(&session, &target).unwrap();
    assert!(
        zh.contains("旧版")
            && zh.contains("先点「换回原来的」")
            && !zh.contains("admin_settings.json")
    );
    session.set_language_setting(LanguageSetting::English);
    let en = row_text(&session, &target).unwrap();
    assert!(
        en.contains("older") && en.contains("Switch back first") && !en.contains("administrator")
    );

    let verified = session.state.results.clone();
    // Neither a configured file nor a previously listed backup grants a
    // repair button when this refusal did not verify that Undo is available.
    let outcome = &mut session.state.results.as_mut().unwrap().outcomes[0];
    outcome.can_undo = false;
    assert!(!session.can_undo(&target));
    assert!(!row_text(&session, &target).unwrap().contains("Undo first"));

    // An unrelated conflict at the same path must not be mistaken for
    // verified legacy ownership or an administrator's file.
    let outcome = &mut session.state.results.as_mut().unwrap().outcomes[0];
    outcome.issue.as_mut().unwrap().reason = None;
    assert!(!session.can_undo(&target));
    assert_eq!(session.write_label(&target), Some(ButtonLabel::Retry));
    let text = row_text(&session, &target).unwrap();
    assert!(!text.contains("administrator") && !text.contains("Undo first"));

    // The exposed action uses the existing scoped Undo flow.
    session.state.results = verified;
    session.undo_target(target.clone());
    assert_eq!(
        session.outcome(&target).unwrap().status,
        OutcomeStatus::Undone
    );
    assert!(!session.can_undo(&target));
    assert_eq!(session.write_label(&target), Some(ButtonLabel::Replace));
}

#[test]
fn qwen_and_copilot_notes_explain_env_overrides_and_copilot_restart() {
    let (mut session, _changed) =
        batch_two_session(&["qwen-code", "copilot-cli"], &[], ZED_CATALOG);
    let copy = session.copy();
    for (id, env, restart) in [
        ("qwen-code", "ALLOTO_API_KEY", "Qwen Code"),
        ("copilot-cli", "COPILOT_PROVIDER_*", "Copilot CLI"),
    ] {
        let target = Target::native(ClientId::from_static(id));
        session.write_target(&target).expect("written");
        assert_eq!(session.row_state(&target), RowState::Written);
        let text = row_text(&session, &target).expect("a hint");
        assert_eq!(text, copy.replaced_hint(target.client));
        assert!(text.contains(env), "{id}: {text}");
        assert!(text.contains(restart), "{id}: {text}");
        assert!(session.can_undo(&target));
    }
    let notes = session.clients_notes();
    let note = copy.experimental_setup_note();
    assert!(
        !notes.iter().any(|line| line == note),
        "non-experimental clients must not show the experimental note: {notes:?}"
    );
    assert!(note.contains("WorkBuddy"));
    assert!(note.contains("Zed"));
    assert!(note.contains("Antigravity"));
    assert!(!note.contains("Qwen Code"));
    assert!(!note.contains("Copilot CLI"));
}

#[test]
fn batch_three_clients_reopen_and_goose_explains_env_precedence() {
    let (mut session, _changed) =
        batch_two_session(&["hermes-agent", "omp", "goose"], &[], ZED_CATALOG);
    let copy = session.copy();
    for id in ["hermes-agent", "omp"] {
        let target = Target::native(ClientId::from_static(id));
        session.write_target(&target).expect("written");
        assert_eq!(session.row_state(&target), RowState::Written);
        assert_eq!(
            row_text(&session, &target).as_deref(),
            Some(copy.reopen_client())
        );
    }
    let goose = Target::native(ClientId::from_static("goose"));
    session.write_target(&goose).expect("written");
    assert_eq!(session.row_state(&goose), RowState::Written);
    let goose_text = row_text(&session, &goose).expect("a hint");
    assert_eq!(goose_text, copy.replaced_hint(goose.client));
    assert!(goose_text.contains("GOOSE_PROVIDER"));
    assert!(goose_text.contains("GOOSE_MODEL"));

    let note = copy.experimental_setup_note();
    for name in ["Hermes Agent", "Goose", "oh-my-pi"] {
        assert!(!note.contains(name), "{name}: {note}");
    }
    assert!(
        !session.clients_notes().iter().any(|line| line == note),
        "non-experimental clients must not show the experimental note"
    );
}

// ---- the models page ----------------------------------------------------

const MENU_MODELS: [&str; 6] = [
    "gpt-6.2-astra",
    "claude-opus-5-6",
    "claude-sonnet-5-6",
    "kimi-k3",
    "deepseek-v4.1-flash",
    "gpt-6.2-sol",
];

struct MenuFixture {
    session: UiSession,
    choice: Rc<RefCell<ModelChoice>>,
    failures: Rc<RefCell<std::collections::BTreeMap<&'static str, ErrorCode>>>,
    stats: Rc<RefCell<FakeStats>>,
}

fn only(picked: &[&str], known: &[&str]) -> ModelChoice {
    let ids = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect();
    ModelChoice::Only {
        picked: ids(picked),
        known: ids(known),
    }
}

/// Claude Code, Claude Desktop, Codex and OpenCode use Alloto, and the page is
/// open with this choice stored.
fn menus(models: &[&str], stored: ModelChoice) -> MenuFixture {
    let choice = Rc::new(RefCell::new(stored));
    let failures = Rc::default();
    let core = FakeCore::new(Scenario::Full)
        .with_catalog(catalog_with(models))
        .with_model_choice(Rc::clone(&choice))
        .with_failures(Rc::clone(&failures));
    let stats = core.stats();
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("key validates");
    for client in ["claude-code", "claude-desktop", "codex", "opencode"] {
        session
            .write_target(&native(client))
            .expect("the client is written");
    }
    session.set_screen(Screen::Models);
    stats.borrow_mut().configure_calls = 0;
    MenuFixture {
        session,
        choice,
        failures,
        stats,
    }
}

fn native(client: &'static str) -> Target {
    Target::native(ClientId::from_static(client))
}

fn untick(session: &mut UiSession, ids: &[&str]) {
    session.pick_models(ids.iter().map(|id| (*id).to_owned()), false);
}

/// What the view does with the clients a save returns.
fn save(session: &mut UiSession) -> Vec<Target> {
    let targets = session.save_models();
    for target in &targets {
        session.write_target(target);
    }
    targets
}

fn menu_texts(session: &UiSession) -> Vec<(&'static str, String)> {
    let rows = session.menu_rows().into_iter();
    rows.map(|row| (row.target.client.as_str(), row.text))
        .collect()
}

#[test]
fn the_models_page_starts_with_every_model_in_every_menu() {
    let MenuFixture { session, .. } = menus(&MENU_MODELS, ModelChoice::All);
    assert!(!session.models_only());
    assert!(!session.models_changed());
    let groups: Vec<_> = session
        .model_groups()
        .into_iter()
        .map(|group| (group.kind, group.rows.len()))
        .collect();
    assert_eq!(
        groups,
        [
            (ModelKind::Claude, 2),
            (ModelKind::Gpt, 2),
            (ModelKind::DeepSeek, 1),
            (ModelKind::Other, 1),
        ]
    );
    assert_eq!(
        menu_texts(&session),
        [
            ("claude-desktop", "2 个 Claude 模型".to_owned()),
            ("claude-code", "2 个 Claude 模型".to_owned()),
            ("codex", "6 个 · 默认 gpt-6.2-astra".to_owned()),
            ("opencode", "6 个 · 默认 gpt-6.2-astra".to_owned()),
        ]
    );
    assert_eq!(session.menus_result(), None);
}

#[test]
fn a_smaller_choice_is_stored_and_reaches_every_client_that_uses_alloto() {
    let MenuFixture {
        mut session,
        choice,
        stats,
        ..
    } = menus(&MENU_MODELS, ModelChoice::All);
    session.set_models_only(true);
    // It starts from the menus as they are.
    assert_eq!(session.picked_count(), MENU_MODELS.len());
    untick(&mut session, &["claude-sonnet-5-6", "gpt-6.2-astra"]);
    assert!(session.models_changed() && session.can_save_models());
    assert_eq!(*choice.borrow(), ModelChoice::All, "nothing is stored yet");
    assert_eq!(stats.borrow().configure_calls, 0);
    assert_eq!(menu_texts(&session)[2].1, "4 个 · 默认 gpt-6.2-sol");

    let written = save(&mut session);
    assert_eq!(
        written,
        ["claude-desktop", "claude-code", "codex", "opencode"].map(native)
    );
    assert_eq!(stats.borrow().configure_calls, 4);
    assert_eq!(
        *choice.borrow(),
        only(
            &[
                "gpt-6.2-sol",
                "claude-opus-5-6",
                "kimi-k3",
                "deepseek-v4.1-flash"
            ],
            &MENU_MODELS
        )
        .sorted_like(&MENU_MODELS)
    );
    assert!(!session.models_changed());
    assert_eq!(
        session.menus_result(),
        Some((
            Tone::Good,
            "已更新 4 个软件。Claude 桌面端的旧会话如果用的是没选中的模型，请重选一次，不然会用菜单里的第一个。".to_owned()
        ))
    );
    assert_eq!(
        menu_texts(&session),
        [
            ("claude-desktop", "1 个 Claude 模型 · 重启后生效".to_owned()),
            ("claude-code", "1 个 Claude 模型 · 已生效".to_owned()),
            ("codex", "4 个 · 重启后生效".to_owned()),
            ("opencode", "4 个 · 重启后生效".to_owned()),
        ]
    );

    // Back to all of them, which forgets the list for good.
    session.set_models_only(false);
    assert!(session.models_changed());
    assert_eq!(session.menus_result(), None, "the old result is about less");
    assert_eq!(save(&mut session).len(), 4);
    assert_eq!(*choice.borrow(), ModelChoice::All);
}

trait SortedLike {
    fn sorted_like(self, ids: &[&str]) -> Self;
}

impl SortedLike for ModelChoice {
    /// A choice is stored in the order of the model list.
    fn sorted_like(self, ids: &[&str]) -> Self {
        let ModelChoice::Only { mut picked, known } = self else {
            return self;
        };
        picked.sort_by_key(|id| ids.iter().position(|other| other == id));
        ModelChoice::Only { picked, known }
    }
}

#[test]
fn an_empty_choice_cannot_be_saved() {
    let MenuFixture {
        mut session,
        choice,
        stats,
        ..
    } = menus(&MENU_MODELS, ModelChoice::All);
    session.set_models_only(true);
    untick(&mut session, &MENU_MODELS);
    assert!(session.models_changed());
    assert!(!session.can_save_models());
    assert!(session.save_models().is_empty());
    assert_eq!(*choice.borrow(), ModelChoice::All);
    assert_eq!(stats.borrow().configure_calls, 0);
}

#[test]
fn a_client_that_cannot_be_written_keeps_its_reason_and_can_be_retried() {
    let MenuFixture {
        mut session,
        failures,
        ..
    } = menus(&MENU_MODELS, ModelChoice::All);
    session.set_models_only(true);
    untick(&mut session, &["kimi-k3"]);
    failures.borrow_mut().insert("codex", ErrorCode::FileBusy);
    assert_eq!(save(&mut session).len(), 4, "the others are written anyway");
    assert_eq!(
        session.menus_result(),
        Some((Tone::Warn, "已更新 3 个软件，1 个没更新。".to_owned()))
    );
    let row = session.menu_rows().remove(2);
    assert_eq!(row.text, "没更新，配置文件正被占用");
    assert!(row.retry && row.tone == Tone::Bad);
    assert!(!session.menu_needs_list(&native("codex")));

    // The failure is still there after a look at another page.
    session.set_screen(Screen::Clients);
    session.set_screen(Screen::Models);
    assert!(session.menu_rows()[2].retry);

    failures.borrow_mut().clear();
    session.write_target(&native("codex"));
    assert_eq!(
        session.menus_result(),
        Some((Tone::Good, "已更新 4 个软件。".to_owned()))
    );
    assert!(!session.menu_rows()[2].retry);
    session.set_screen(Screen::Clients);
    session.set_screen(Screen::Models);
    assert_eq!(session.menus_result(), None, "good news is told once");
}

#[test]
fn a_client_whose_list_was_not_read_asks_for_the_list_again() {
    let MenuFixture {
        mut session,
        failures,
        ..
    } = menus(&MENU_MODELS, ModelChoice::All);
    session.set_models_only(true);
    failures
        .borrow_mut()
        .insert("claude-code", ErrorCode::Network);
    save(&mut session);
    assert!(session.menu_needs_list(&native("claude-code")));
    let row = menu_texts(&session)
        .into_iter()
        .find(|row| row.0 == "claude-code")
        .expect("claude-code row");
    assert_eq!(row.1, "没更新，没读到它的模型列表");
}

#[test]
fn unsaved_ticks_stay_while_other_pages_are_open_and_can_be_dropped() {
    let stored = only(&["claude-opus-5-6"], &MENU_MODELS);
    let MenuFixture {
        mut session,
        choice,
        ..
    } = menus(&MENU_MODELS, stored.clone());
    assert!(session.models_only() && !session.models_changed());
    assert_eq!(session.picked_count(), 1);
    session.pick_models(["kimi-k3".to_owned()], true);
    session.set_models_find("kimi".to_owned());
    session.set_screen(Screen::Settings);
    session.set_language_setting(LanguageSetting::English);
    // Something else stores a choice meanwhile; the half-made one stays.
    *choice.borrow_mut() = only(&["gpt-6.2-sol"], &MENU_MODELS);
    session.set_screen(Screen::Models);
    assert_eq!(session.picked_count(), 2);
    assert_eq!(session.models_find(), "");
    session.discard_models();
    assert!(!session.models_changed());
    assert_eq!(session.picked_count(), 1);

    // Without one, the page shows what is stored now.
    session.set_screen(Screen::Clients);
    session.set_screen(Screen::Models);
    let picked: Vec<_> = session
        .model_groups()
        .into_iter()
        .flat_map(|group| group.rows)
        .filter(|row| row.picked)
        .map(|row| row.id)
        .collect();
    assert_eq!(picked, ["gpt-6.2-sol"]);
}

#[test]
fn new_models_are_pointed_out_until_they_are_taken_or_ignored() {
    let known = &MENU_MODELS[..4];
    let stored = only(&["claude-opus-5-6"], known);
    let MenuFixture {
        mut session,
        choice,
        stats,
        ..
    } = menus(&MENU_MODELS, stored.clone());
    assert_eq!(session.new_models(), ["deepseek-v4.1-flash", "gpt-6.2-sol"]);
    assert!(!session.models_changed());
    let marked = |session: &UiSession| {
        let groups = session.model_groups().into_iter();
        groups
            .flat_map(|group| group.rows)
            .filter(|row| row.new)
            .count()
    };
    assert_eq!(marked(&session), 2);

    session.pick_models(session.new_models(), true);
    assert!(session.new_models().is_empty());
    assert_eq!(marked(&session), 2, "the rows keep their mark until a save");
    assert_eq!(session.picked_count(), 3);
    session.discard_models();

    // Ignoring them stores that they were seen and changes no menu.
    session.ignore_new_models();
    assert!(session.new_models().is_empty() && marked(&session) == 0);
    assert_eq!(*choice.borrow(), only(&["claude-opus-5-6"], &MENU_MODELS));
    assert_eq!(stats.borrow().configure_calls, 0);

    // All models means the new ones too, so there is nothing to point out.
    let MenuFixture { mut session, .. } = menus(&MENU_MODELS, stored);
    session.set_models_only(false);
    assert!(session.new_models().is_empty());
}

#[test]
fn models_that_are_gone_are_reported_and_never_leave_an_empty_menu() {
    let stored = only(&["claude-opus-4-1", "gpt-6.2-sol"], &MENU_MODELS);
    let MenuFixture {
        mut session,
        choice,
        ..
    } = menus(&MENU_MODELS, stored);
    assert_eq!((session.gone_models(), session.picked_count()), (1, 1));
    assert!(session.can_save_models());
    assert_eq!(save(&mut session).len(), 4);
    assert_eq!(*choice.borrow(), only(&["gpt-6.2-sol"], &MENU_MODELS));
    assert_eq!(session.gone_models(), 0);
    assert_eq!(menu_texts(&session)[0].1, "没选 Claude 模型，仍显示全部");

    let stored = only(&["claude-opus-4-1"], &MENU_MODELS);
    let MenuFixture { session, .. } = menus(&MENU_MODELS, stored);
    assert_eq!((session.gone_models(), session.picked_count()), (1, 0));
    assert!(!session.can_save_models());
    assert_eq!(menu_texts(&session)[2].1, "没选它能用的模型，仍显示全部");
    assert!(snapshot_contains(&session, "选中的模型都下架了"));
}

#[test]
fn a_choice_that_cannot_be_stored_changes_no_client() {
    let core = FakeCore::new(Scenario::Full).with_unwritable_choice();
    let stats = core.stats();
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("key validates");
    session.write_target(&native("codex"));
    session.set_screen(Screen::Models);
    session.set_models_only(true);
    session.pick_models(["qwen3-coder".to_owned()], false);
    assert!(session.save_models().is_empty());
    assert!(session.models_changed(), "what was ticked is still there");
    assert_eq!(stats.borrow().configure_calls, 1);
    let notice = session.state.notice.as_deref().expect("a reason");
    assert!(notice.contains("没能保存"), "{notice}");
}

#[test]
fn a_choice_saved_before_any_client_uses_alloto_waits_for_the_first_one() {
    let choice = Rc::new(RefCell::new(ModelChoice::All));
    let core = FakeCore::new(Scenario::Full).with_model_choice(Rc::clone(&choice));
    let mut session = UiSession::new(Box::new(core), Language::English);
    session.set_screen(Screen::Models);
    assert!(!session.models_available());
    assert!(session.save_models().is_empty());
    assert!(snapshot_contains(&session, "Sign in first"));

    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("key validates");
    session.set_screen(Screen::Models);
    assert!(session.menu_rows().is_empty());
    session.set_models_only(true);
    session.pick_models(["qwen3-coder".to_owned()], false);
    assert!(session.save_models().is_empty());
    assert_ne!(*choice.borrow(), ModelChoice::All);
    assert_eq!(
        session.menus_result(),
        Some((
            Tone::Good,
            "Saved. Apps you turn on later use this selection.".to_owned()
        ))
    );
}

#[test]
fn an_undone_client_leaves_the_list_of_menus() {
    let MenuFixture { mut session, .. } = menus(&MENU_MODELS, ModelChoice::All);
    session.set_models_only(true);
    save(&mut session);
    session.undo_target(native("codex"));
    let clients: Vec<_> = menu_texts(&session).into_iter().map(|row| row.0).collect();
    assert_eq!(clients, ["claude-desktop", "claude-code", "opencode"]);
    assert_eq!(
        session.menus_result(),
        Some((Tone::Good, "已更新 3 个软件。".to_owned()))
    );
}

/// Claude Desktop puts its first model in place of one that left its menu and
/// can go on showing another name, so a save that can cause it says so.
#[test]
fn a_save_mentions_earlier_claude_desktop_sessions_only_when_they_can_change() {
    let MenuFixture {
        mut session,
        failures,
        ..
    } = menus(&MENU_MODELS, ModelChoice::All);
    let told = |session: &UiSession| {
        let (_, text) = session.menus_result().expect("a save is over");
        text.contains("Claude 桌面端的旧会话")
    };
    session.set_models_only(true);
    untick(&mut session, &["kimi-k3"]);
    save(&mut session);
    assert!(!told(&session), "every Claude model is still in its menu");

    untick(&mut session, &["claude-opus-5-6"]);
    failures
        .borrow_mut()
        .insert("claude-desktop", ErrorCode::FileBusy);
    save(&mut session);
    assert!(!told(&session), "its menu is still the old one");

    failures.borrow_mut().clear();
    session.write_target(&native("claude-desktop"));
    assert!(told(&session));
    assert!(snapshot_contains(&session, "请重选一次"));

    untick(&mut session, &["claude-sonnet-5-6"]);
    save(&mut session);
    assert!(
        !told(&session),
        "without a Claude model it lists all of them"
    );
}

#[test]
fn a_search_narrows_what_select_all_touches() {
    let stored = only(&["kimi-k3"], &MENU_MODELS);
    let MenuFixture { mut session, .. } = menus(&MENU_MODELS, stored);
    session.set_models_find(" OPUS ".to_owned());
    let groups = session.model_groups();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].rows.len(), 1);
    assert!(!groups[0].all_picked());
    let ids: Vec<_> = groups[0].rows.iter().map(|row| row.id.clone()).collect();
    session.pick_models(ids, true);
    session.set_models_find(String::new());
    assert_eq!(session.picked_count(), 2);
    session.set_models_find("llama".to_owned());
    assert!(session.model_groups().is_empty());
}

#[test]
fn a_plan_without_claude_models_says_so() {
    let MenuFixture { session, .. } = menus(&["gpt-6.2-sol"], ModelChoice::All);
    let rows = session.menu_rows();
    assert_eq!(rows[0].text, "套餐里没有 Claude 模型");
    assert_eq!(rows[2].text, "1 个 · 默认 gpt-6.2-sol");
}

/// One service, three lists: everything, Claude's own names, and Codex's.
fn serve_client_lists() -> (u16, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("loopback address").port();
    let handle = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("a model request");
            stream
                .set_read_timeout(Some(StdDuration::from_secs(2)))
                .ok();
            let mut buf = [0u8; 8192];
            let size = stream.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..size]).into_owned();
            let line = request.lines().next().unwrap_or_default().to_owned();
            let body = if line.contains("limit=1000") {
                r#"{"data":[{"id":"claude-opus-5-6","display_name":"Claude Opus 5.6"},{"id":"claude-opus-5-6[Eco]","display_name":"Claude Opus 5.6 Eco"}]}"#
            } else if line.contains("client_version=") {
                r#"{"models":[]}"#
            } else {
                r#"{"data":[{"id":"gpt-6.2-sol"},{"id":"claude-opus-5-6-eco"}]}"#
            };
            stream.write_all(&response_bytes("200 OK", body)).ok();
            lines.push(line);
        }
        lines.sort();
        lines
    });
    (port, handle)
}

#[test]
fn names_only_claude_lists_are_offered_and_never_given_to_other_clients() {
    let (port, server) = serve_client_lists();
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = ordinary_loopback_session(port, api);
    session
        .paste_key_text(ORDINARY_TEST_KEY)
        .expect("the key is well formed");
    let job = session.begin_key_continue().expect("the check starts");
    assert!(session.apply_key_test(job.execute()));
    let lines = server.join().expect("loopback server");
    assert_eq!(
        lines,
        [
            "GET /v1/models HTTP/1.1",
            "GET /v1/models?client_version=999.0.0 HTTP/1.1",
            "GET /v1/models?limit=1000 HTTP/1.1",
        ]
    );
    assert_eq!(session.model_count(), 3);
    let ids: Vec<_> = session
        .model_groups()
        .into_iter()
        .flat_map(|group| group.rows)
        .map(|row| row.id)
        .collect();
    assert_eq!(
        ids,
        ["claude-opus-5-6", "claude-opus-5-6-eco", "gpt-6.2-sol"]
    );
    // Steps for clients that are set up by hand name a model all of them take.
    let mut copied = String::new();
    session
        .copy_manual_value(ManualField::Model, |value| copied = value.to_owned())
        .expect("the checked key has a model");
    assert_eq!(copied, "gpt-6.2-sol");
}

/// Codex names a list whose file is gone; reading the service's models puts it
/// back when `repairs` is set, the way the real core does.
struct LostListCore {
    inner: FakeCore,
    lost: Cell<bool>,
    repairs: bool,
}

impl CoreApi for LostListCore {
    fn status(&self) -> Report {
        let mut report = self.inner.status();
        for status in &mut report.clients {
            if status.client.as_str() == "codex" {
                status.menu_broken = self.lost.get();
                status.configured = !self.lost.get();
            }
        }
        report
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.lost.set(false);
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn refresh_menus(&mut self, _: &alloto_core::models::Catalog) {
        if self.repairs {
            self.lost.set(false);
        }
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

#[test]
fn a_codex_that_lost_its_list_says_so_and_is_repaired_by_a_press_or_by_itself() {
    let reason = "模型列表文件丢了或坏了，Codex 现在打不开。点「启用」修好。";
    let codex = native("codex");
    let detail = |session: &UiSession| {
        let status = session.status_for(codex.client).expect("codex status");
        session.row_detail(status, &codex)
    };
    for repairs in [false, true] {
        let core = LostListCore {
            inner: FakeCore::new(Scenario::Full),
            lost: Cell::new(true),
            repairs,
        };
        let mut session = UiSession::new(Box::new(core), Language::Chinese);
        assert_eq!(detail(&session), Some((Tone::Bad, reason.to_owned())));
        assert_eq!(session.row_state(&codex), RowState::NotWritten);
        session.set_test_key_input("sk-test-key");
        session.submit_key().expect("key validates");
        if repairs {
            assert_eq!(session.row_state(&codex), RowState::Written);
        } else {
            assert_eq!(detail(&session), Some((Tone::Bad, reason.to_owned())));
            session.write_target(&codex).expect("the repair is routed");
        }
        assert_ne!(
            detail(&session).map(|(tone, _)| tone),
            Some(Tone::Bad),
            "the reason goes once it is repaired"
        );
    }
}

#[test]
fn connection_evidence_survives_neither_key_changes_nor_an_offline_wake() {
    use ui::model::{Change, Review};
    let core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
    let status = core.status_network.clone();
    let fetches = core.inner.stats();
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    let change = Change::Inspect(Target::native(ClientId::from_static("codex")));
    assert_eq!(session.last_model_check(), (NetworkState::Unknown, false));
    session.set_test_key_input("sk-test-CANARY");
    session.submit_key().unwrap();
    assert_eq!(session.last_model_check(), (NetworkState::Online, true));
    let review = Review::Connection(Ok(alloto_core::setup::ConnectionCheck {
        config: alloto_core::setup::ConfigStatus::Alloto,
        menu_broken: true,
        login: alloto_core::setup::LoginStatus::FileMissing,
        config_changed: true,
        overrides: vec![],
        incomplete: false,
    }));
    assert!(!review.can_confirm());
    let text = session
        .review_lines(&change, &review, false)
        .into_iter()
        .map(|(_, text)| text)
        .collect::<Vec<_>>()
        .join(" ");
    for expected in [
        "配置文件指向 Alloto",
        "模型列表文件",
        "重新检测",
        "登录文件",
        "上次检查时",
        "能读取模型列表",
        "尚未确认客户端向 Alloto 发出请求",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert!(!text.contains("CANARY") && !text.contains("127.0.0.1"));
    status.set(NetworkState::Offline);
    session.rescan();
    assert_eq!(session.last_model_check(), (NetworkState::Offline, false));
    status.set(NetworkState::Online);
    session.rescan();
    assert_ne!(session.last_model_check(), (NetworkState::Online, true));
    assert_eq!(fetches.borrow().fetch_calls, 1);
    session.set_test_key_input("new-CANARY");
    assert_eq!(session.last_model_check(), (NetworkState::Unknown, false));
    session.submit_key().unwrap();
    assert_eq!(session.last_model_check(), (NetworkState::Online, true));
}

#[test]
fn inspect_and_restore_prompts_never_display_backend_details_or_backup_paths() {
    use ui::model::{Change, Review};
    let (session, stats) = session_with_key(Scenario::Full);
    let target = Target::native(ClientId::from_static("claude-code"));
    let backup = Backup {
        reference: BackupRef {
            mutation_id: "CANARY".into(),
            target: target.clone(),
        },
        path: "/private/CANARY".into(),
        created_at: "CANARY".into(),
    };
    let change = Change::RestoreBackup(backup);
    assert!(session.asks_before(&change) && session.asks_before(&Change::Restore(target)));
    let review = Review::Manual(ErrorCode::Conflict);
    assert!(!review.can_confirm());
    let lines = session.review_lines(&change, &review, true);
    let text = format!("{lines:?}");
    assert!(text.contains("重新核对") && text.contains("需要手动处理") && text.contains("冲突"));
    assert!(!text.contains("CANARY"));
    assert_eq!(stats.borrow().undo_calls, 0);
}

#[test]
fn codex_setup_prompts_distinguish_configuration_from_a_verified_request_and_offer_repair() {
    use ui::contract::DesktopApp;
    let (mut session, stats) = session_with_key(Scenario::Full);
    let codex = native("codex");
    session.write_target(&codex).unwrap();
    let copy = session.copy();
    assert_eq!(copy.done_title(DesktopApp::ChatGpt), "Codex 已配置 Alloto");
    let body = copy.done_text(DesktopApp::ChatGpt);
    assert!(body.contains("新会话") && body.contains("旧会话"));
    assert!(!body.contains("有回复就成功"));
    assert!(session.write_label(&codex).is_none());
    session
        .state
        .status
        .clients
        .iter_mut()
        .find(|row| row.client == codex.client)
        .unwrap()
        .menu_broken = true;
    assert_eq!(session.write_label(&codex), Some(ButtonLabel::ReplaceAgain));
    assert_eq!(stats.borrow().configure_calls, 1);
}

#[test]
fn single_restores_only_sync_chats_after_a_successful_native_codex_change() {
    use ui::model::{Change, Review};
    for exact in [false, true] {
        let open = Rc::new(Cell::new(2));
        let core = FakeCore::new(Scenario::Full).with_earlier_chats(5, open.clone());
        let stats = core.stats();
        let mut session = UiSession::new(Box::new(core), Language::Chinese);
        session.use_demo_token().unwrap();
        let claude = native("claude-code");
        let codex = native("codex");
        session.write_target(&claude).unwrap();
        session.toggle_earlier_chats();
        session.write_target(&codex).unwrap();
        let previous = stats.borrow().chat_sync_calls;
        assert_eq!(
            earlier_chats_text(&session),
            session.copy().earlier_chats_moved(3, 2, true)
        );
        // Two chats became available. Restoring Claude must not move them.
        open.set(0);
        for target in [&claude, &codex] {
            let backup = session
                .state
                .status
                .backups
                .iter()
                .find(|backup| backup.reference.target == *target)
                .unwrap()
                .clone();
            let change = if exact {
                Change::RestoreBackup(backup.clone())
            } else {
                Change::Restore(target.clone())
            };
            let review = session.review(&change);
            let warns = |review| {
                session
                    .review_lines(&change, review, false)
                    .iter()
                    .any(|(_, line)| line.contains("旧会话") && line.contains("占用"))
            };
            assert_eq!(warns(&review), *target == codex);
            assert!(!warns(&Review::Manual(ErrorCode::Conflict)));
            assert_eq!(stats.borrow().chat_sync_calls, previous);
            if *target == codex {
                open.set(1);
            }
            let restored = if exact {
                session.restore_backup(backup)
            } else {
                session.undo_target(target.clone())
            };
            assert!(restored);
            if *target == claude {
                assert_eq!(stats.borrow().chat_sync_calls, previous);
                assert_eq!(
                    earlier_chats_text(&session),
                    session.copy().earlier_chats_moved(3, 2, true)
                );
            }
        }
        assert_eq!(stats.borrow().undo_calls, 2);
        assert_eq!(stats.borrow().chat_sync_calls, previous + 1);
        assert_eq!(
            earlier_chats_text(&session),
            session.copy().earlier_chats_still_moved(1, true)
        );
        open.set(0);
        assert!(session.sync_earlier_chats());
        assert!(!session.earlier_chats_waiting());

        let (mut failed, stats) = session_with_key(Scenario::ActionRequestFailed);
        for target in [native("codex"), native("claude-code")] {
            let backup = failed
                .state
                .status
                .backups
                .iter()
                .find(|backup| backup.reference.target == target)
                .unwrap()
                .clone();
            let restored = if exact {
                failed.restore_backup(backup)
            } else {
                failed.undo_target(target)
            };
            assert!(!restored);
        }
        assert_eq!(stats.borrow().undo_calls, 2);
        assert_eq!(stats.borrow().chat_sync_calls, 0);
    }
}
