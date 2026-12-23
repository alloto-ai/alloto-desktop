use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::net::TcpListener;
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
use alloto_credentials::{ApiKey as StoredApiKey, CredentialError};
use ui::contract::{
    ApiKey, AvailableUpdate, Backup, BackupRef, Capabilities, Catalog, ClientId, ConfigureMethod,
    CoreApi, ErrorCode, InstallDetection, Issue, KeyValidation, KeyValidator, Model, NetworkState,
    OutcomeStatus, Report, ReportStats, Scope, Selection, StagedUpdate, Target, TargetOutcome,
    UpdateAvailability, UpdateBackend, UpdateCheck, UpdateProgress, ValidatedEndpoint,
};
use ui::copy::{
    ButtonLabel, Copy, CopyPlatform, Language, LanguageSetting, language_from_preferences,
};
use ui::credential_recovery::RecoveryReadKind;
use ui::credentials::{
    CredentialApi, CredentialAvailability, CredentialJob, CredentialOutcome, KEY_MASK,
    KeyEditError, KeyEntryStatus, SyntheticCredentials,
};
use ui::mock::{
    DEMO_TOKEN, FakeCore, FakeStats, Scenario, fake_catalog, fake_status, preview_session,
};
use ui::model::{
    ContinueStep, KeyState, ManualCopyUnavailable, ManualField, Screen, UiSession, UpdateGate,
    UpdateJob, UpdateState,
};
#[cfg(target_os = "macos")]
use ui::preferences::FilePreferences;
use ui::preferences::{PreferenceApi, SettingsPreferences, SyntheticPreferences};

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

    /// A supported backend that refuses the saved launch-time opt-in, like the
    /// explicit-only product updater.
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
    use Language::{Chinese, English};
    for (preferred, expected) in [
        // Recorded shapes: macOS, Windows, and POSIX.
        (&["zh-Hans-CN", "en-CN"][..], Chinese),
        (&["en-CN", "zh-Hans-CN"], English),
        (&["zh-CN"], Chinese),
        (&["zh-Hant-TW"], Chinese),
        (&["ZH_hans"], Chinese),
        (&["zh_CN.UTF-8"], Chinese),
        (&["en-US"], English),
        // A language the app does not have is skipped, like the system does.
        (&["ja-JP", "zh-Hans-JP", "en-JP"], Chinese),
        (&["fr-FR", "de-DE"], English),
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
            !has_english_word_with_chinese_parentheses(&chinese),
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
        (ButtonLabel::ConfigureSelected, "配置选中的客户端"),
        (ButtonLabel::Retry, "重试"),
        (ButtonLabel::ViewSteps, "查看步骤"),
        (ButtonLabel::Refresh, "刷新"),
        (ButtonLabel::RestartClaudeDesktop, "重启 Claude 桌面端"),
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
    assert_eq!(
        Copy::new(Language::English).client_name(ClientId::from_static("claude-desktop")),
        "Claude Desktop"
    );
}

#[test]
fn formal_chinese_copy_drops_trial_wording_and_keeps_parentheses_for_third_party_terms() {
    let copy = Copy::new(Language::Chinese);
    let mut strings: Vec<String> = ButtonLabel::ALL
        .iter()
        .map(|label| label.text(Language::Chinese))
        .collect();
    let screens = [
        Screen::Key,
        Screen::Clients,
        Screen::Results,
        Screen::Steps,
        Screen::Settings,
    ];
    for screen in screens {
        strings.push(copy.nav_label(screen).to_owned());
        strings.push(copy.screen_title(screen).to_owned());
        strings.push(copy.screen_subtitle(screen).to_owned());
        strings.push(copy.screen_kicker(screen).to_owned());
    }
    let methods = [
        ConfigureMethod::Automatic,
        ConfigureMethod::AutomaticRestart,
        ConfigureMethod::Confirm,
        ConfigureMethod::Steps,
        ConfigureMethod::Unsupported,
    ];
    for method in methods {
        strings.push(copy.method_badge(method).to_owned());
        strings.push(copy.method_explanation(method).to_owned());
    }
    for client in ClientId::all() {
        strings.push(copy.client_name(client).to_owned());
        if let Some(warning) = copy.client_warning(client) {
            strings.push(warning);
        }
    }
    for scope in [Scope::Native, Scope::wsl("Ubuntu-22.04")] {
        strings.push(copy.scope_label(&scope));
        for method in methods {
            strings.push(copy.scope_note(&scope, method).to_owned());
        }
    }
    for status in [
        OutcomeStatus::Configured,
        OutcomeStatus::NeedsRestart,
        OutcomeStatus::ManualSteps,
        OutcomeStatus::AwaitingConfirmation,
        OutcomeStatus::Failed,
        OutcomeStatus::Undone,
        OutcomeStatus::Skipped,
    ] {
        strings.push(copy.result_status(status).to_owned());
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
        copy.key_heading(),
        copy.key_label(),
        copy.key_placeholder(),
        copy.key_guidance(),
        copy.key_storage_note(),
        copy.footer_storage_note(),
        copy.key_validation_note(),
        copy.no_key_guidance(),
        copy.key_unavailable_guidance(),
        copy.configure_unavailable_guidance(),
        copy.undo_unavailable_guidance(),
        copy.sync_unavailable_guidance(),
        copy.update_unavailable_guidance(),
        copy.settings_preferences_unavailable(),
        copy.settings_preferences_failed(),
        copy.settings_sync_failed(),
        copy.network_guidance(),
        copy.results_simulated_note(),
        copy.clients_empty_title(),
        copy.clients_empty_guidance(),
        copy.clients_no_detection_title(),
        copy.clients_no_detection_guidance(),
        copy.clients_partial_title(),
        copy.clients_partial_guidance(),
        copy.no_install_evidence(),
        copy.installed_heading(),
        copy.uninstalled_heading(),
        copy.not_installed_note(),
        copy.installed_note(),
        copy.configured_note(),
        copy.wsl_heading(),
        copy.wsl_note(true),
        copy.wsl_note(false),
        copy.no_selection_guidance(),
        copy.results_empty_title(),
        copy.results_empty_guidance(),
        copy.undo_next_step(),
        copy.undo_nothing_changed(),
        copy.backups_heading(),
        copy.backup_empty(),
        copy.retained_files_note(),
        copy.undo_note(),
        copy.restart_note(),
        copy.cherry_note(),
        copy.steps_intro(),
        copy.steps_no_key(),
        copy.base_url_label(),
        copy.model_label(),
        copy.settings_key_heading(),
        copy.settings_key_present(),
        copy.settings_key_missing(),
        copy.settings_sync_heading(),
        copy.settings_sync_note(),
        copy.settings_update_heading(),
        copy.settings_update_note(),
        copy.update_busy(),
        copy.update_download_not_ready(),
        copy.update_restart_not_ready(),
        copy.update_restart_succeeded(),
        copy.update_wait_for_key_write(),
        copy.update_wait_for_configure(),
        copy.wait_for_pending_request(),
        copy.update_retry_nothing(),
        &copy.update_restart_requested_for("1.2.3"),
        copy.settings_backup_heading(),
        copy.settings_language_heading(),
        copy.settings_about_heading(),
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
    strings.push(copy.uninstalled_summary(7));
    strings.push(copy.uninstalled_disclosure(7));
    strings.push(copy.selection_summary(3, 6));
    strings.push(copy.results_summary(&ReportStats {
        configured: 2,
        needs_restart: 1,
        failed: 1,
        manual: 2,
        ..ReportStats::default()
    }));
    strings.push(copy.settings_sync_last(None));
    strings.push(copy.settings_sync_last(Some("今天 10:42")));
    strings.push(copy.language_current(Language::Chinese));
    strings.push(copy.language_current(Language::English));
    strings.extend(copy.about_lines().map(str::to_owned));

    for code in ErrorCode::ALL
        .into_iter()
        .filter(|code| *code != ErrorCode::Unknown)
    {
        let error = copy.error(&Issue::new(code));
        strings.push(error.title);
        strings.push(error.guidance);
    }

    for text in &strings {
        for forbidden in ["试运行", "预览", "假数据", "本预览", "模拟"] {
            assert!(
                !text.contains(forbidden),
                "formal copy still contains {forbidden}: {text}"
            );
        }
        assert!(
            !has_english_word_with_chinese_parentheses(text),
            "formal copy kept an English button word: {text}"
        );
    }

    // The only allowed parentheses point at a third-party app's English UI.
    let third_party_terms = [
        "Settings（设置）",
        "Models（模型）",
        "Override OpenAI Base URL（覆盖 OpenAI 基础地址）",
        "API Provider（接口提供方）",
    ];
    for step in copy.cursor_steps().into_iter().chain(copy.cline_steps()) {
        let mut stripped = step.to_owned();
        for term in third_party_terms {
            stripped = stripped.replace(term, "");
        }
        assert!(
            !stripped.contains('（'),
            "step kept an unexplained parenthetical: {step}"
        );
    }
    let steps = copy
        .cursor_steps()
        .into_iter()
        .chain(copy.cline_steps())
        .collect::<Vec<_>>()
        .join(" ");
    for term in [
        "Settings（设置）",
        "Models（模型）",
        "API Provider（接口提供方）",
    ] {
        assert!(steps.contains(term), "missing third-party term: {term}");
    }
}

#[test]
fn wsl_copy_matches_supported_manual_and_unsupported_states() {
    for language in [Language::Chinese, Language::English] {
        let copy = Copy::new(language);
        let wsl = Scope::wsl("Ubuntu-22.04");

        let unsupported = copy.scope_note(&wsl, ConfigureMethod::Unsupported);
        assert!(
            matches!(
                language,
                Language::Chinese if unsupported.contains("不会改动")
            ) || matches!(
                language,
                Language::English if unsupported.contains("will not change")
            )
        );
        assert!(!unsupported.contains("wsl.localhost"));
        assert!(!copy.wsl_note(false).contains("一并配置"));
        assert!(!copy.wsl_note(false).contains("also configures"));

        let manual = copy.scope_note(&wsl, ConfigureMethod::Steps);
        assert!(
            matches!(
                language,
                Language::Chinese if manual.contains("手动")
            ) || matches!(
                language,
                Language::English if manual.contains("follow the steps")
            )
        );
        assert!(!manual.contains("wsl.localhost"));

        let supported = copy.scope_note(&wsl, ConfigureMethod::Automatic);
        assert!(supported.contains("wsl.localhost"));
    }
}

#[test]
fn ordinary_inventory_copy_names_every_source_and_never_claims_registry_only() {
    let chinese = Copy::new(Language::Chinese);
    for text in [
        chinese.clients_empty_guidance(),
        chinese.clients_no_detection_guidance(),
        chinese.not_installed_note(),
    ] {
        assert!(
            !text.contains("只在 Windows 卸载注册表") && !text.contains("只读 Windows 卸载注册表"),
            "stale registry-only copy: {text}"
        );
    }
    let empty = chinese.clients_empty_guidance();
    assert!(empty.contains("macOS"));
    assert!(empty.contains("Windows 卸载注册表"));
    assert!(empty.contains("WSL2 注册"));
    assert!(empty.contains("PATH"));
    assert!(empty.contains("VS Code"));
    assert!(
        !empty.contains("完整名单") && !empty.contains("所有客户端"),
        "the expanded list is not promised to be complete: {empty}"
    );
    let partial = chinese.clients_partial_guidance();
    assert!(partial.contains("WSL2"));
    assert!(
        partial.contains("注册") && partial.contains("内部"),
        "WSL registrations must be distinguished from distribution interiors: {partial}"
    );

    let english = Copy::new(Language::English);
    for text in [
        english.clients_empty_guidance(),
        english.clients_no_detection_guidance(),
        english.not_installed_note(),
    ] {
        let lower = text.to_lowercase();
        assert!(
            !lower.contains("only in the windows uninstall registry")
                && !lower.contains("only from the windows uninstall registry"),
            "stale registry-only copy: {text}"
        );
    }
    let empty = english.clients_empty_guidance();
    assert!(empty.contains("WSL2 registrations"));
    assert!(empty.contains("distribution interiors"));
    assert!(
        !empty.to_lowercase().contains("full list")
            && !empty.to_lowercase().contains("full registry"),
        "the expanded list is not promised to be complete: {empty}"
    );
    let partial = english.clients_partial_guidance();
    assert!(partial.contains("WSL2"));
    assert!(partial.contains("registration") && partial.contains("interiors"));

    for copy in [chinese, english] {
        let subtitle = copy.screen_subtitle(Screen::Clients);
        assert!(
            !subtitle.contains("完整名单") && !subtitle.contains("full list"),
            "the client subtitle still promises a full list: {subtitle}"
        );
    }
}

#[test]
fn demo_label_is_the_only_trial_copy_left() {
    let chinese = Copy::new(Language::Chinese);
    assert_eq!(chinese.demo_data_badge(), "演示数据");
    assert_eq!(chinese.trial_badge(), chinese.demo_data_badge());
    assert_eq!(chinese.trial_note(), "");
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
    // Only the supported native Codex row reaches Results; Claude Desktop and
    // its WSL scopes are not selectable in the preview.
    assert_eq!(result_warnings.len(), 1);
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
        1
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
            .any(|line| line.contains("另有 5 个没有安装证据"))
    );
    assert!(
        collapsed
            .iter()
            .any(|line| line.contains("安装后点“刷新”重新检测"))
    );
    assert!(
        collapsed
            .iter()
            .any(|line| line.contains("检测到安装证据的客户端"))
    );

    session.toggle_uninstalled();
    assert_eq!(session.visible_clients().len(), 13);
    let expanded = session.text_snapshot();
    assert!(expanded.iter().any(|line| line == "没有安装证据"));
    assert!(
        expanded
            .iter()
            .any(|line| line.contains("WorkBuddy") && line.contains("未检测到安装证据"))
    );

    session.toggle_uninstalled();
    assert_eq!(session.visible_clients().len(), 8);
}

#[test]
fn empty_machine_start_state_explains_the_next_step_everywhere() {
    let core = FakeCore::new(Scenario::EmptyMachine);
    let mut session = UiSession::new(Box::new(core), Language::Chinese);

    let key = session.text_snapshot();
    assert!(key.iter().any(|line| line.contains("还没有可用的 Key")));
    assert!(
        key.iter()
            .any(|line| line.contains("Key 只在本次运行中使用"))
    );

    session.set_screen(Screen::Clients);
    let clients = session.text_snapshot();
    // The fixture has no installed clients, so the list must not claim the
    // clients are missing.
    assert!(clients.iter().any(|line| {
        line.contains("本机还没有可用的安装检测") || line.contains("没有检测到安装证据")
    }));
    assert!(
        clients
            .iter()
            .any(|line| line.contains("Windows 卸载注册表"))
    );
    assert!(
        clients
            .iter()
            .any(|line| line.contains("安装后点“刷新”重新检测"))
    );

    session.set_screen(Screen::Results);
    let results = session.text_snapshot();
    assert!(results.iter().any(|line| line.contains("还没有配置结果")));
    assert!(results.iter().any(|line| line.contains("先在客户端列表")));

    session.set_screen(Screen::Steps);
    let steps = session.text_snapshot();
    assert!(steps.iter().any(|line| line.contains("还没有可用的 Key")));

    session.set_screen(Screen::Settings);
    let settings = session.text_snapshot();
    assert!(
        settings
            .iter()
            .any(|line| line.contains("还没有可用的 Key"))
    );

    session.set_screen(Screen::Key);
    session.set_test_key_input("sk-test-key");
    session
        .submit_key()
        .expect("empty machine still has models");
    assert!(session.installed_clients().is_empty());
    assert_eq!(session.visible_clients().len(), 0);
    assert!(
        session.configure().is_none(),
        "no installed target selected"
    );

    session.toggle_uninstalled();
    assert_eq!(session.visible_clients().len(), 13);
    let expanded = session.text_snapshot();
    for client in [
        "Claude Code",
        "Claude 桌面端",
        "Codex",
        "OpenCode",
        "Kilo Code",
        "Cline",
        "Roo Code",
        "Cursor",
        "Cherry Studio",
        "OpenClaw",
        "Hermes Agent",
        "CodeBuddy",
        "WorkBuddy",
    ] {
        assert!(
            expanded.iter().any(|line| line.starts_with(client)),
            "missing expanded row: {client}"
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
    assert!(snapshot.iter().any(|line| line == "离线演示场景"));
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
    session.configure().expect("report");

    let report = session.state.results.as_ref().expect("results");
    assert_eq!(report.failed_count(), 1);
    assert_eq!(report.manual_count(), 0);
    assert_eq!(report.configured_count(), 1);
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

    for client in [
        "cursor",
        "cline",
        "claude-desktop",
        "cherry-studio",
        "opencode",
        "kilo-code",
    ] {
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
        !snapshot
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
    assert!(
        !session.is_setup_supported(&wsl_target),
        "the synthetic WSL scope is listed but never writable"
    );
    assert!(!session.is_scope_selected(&wsl_target));
    session.toggle_scope(wsl_target.clone());
    assert!(!session.is_scope_selected(&wsl_target));
}

#[test]
fn screen_transitions_and_settings_language_work() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.set_steps_focus(ClientId::from_static("cline"));
    session.set_screen(Screen::Steps);
    assert_eq!(session.state.screen, Screen::Steps);
    let steps = session.text_snapshot();
    assert!(
        steps
            .iter()
            .any(|line| line.contains("还没有接通真实服务地址"))
    );
    assert!(!steps.iter().any(|line| line.starts_with("Base URL:")));
    assert!(steps.iter().any(|line| line.contains("Cursor")));
    assert!(steps.iter().any(|line| line.contains("Cline")));

    session.back_to_results();
    assert_eq!(
        session.state.screen,
        Screen::Clients,
        "manual steps without a report must return to Clients"
    );
    session.configure().expect("supported report");
    session.open_steps(ClientId::from_static("cline"));
    session.back_to_results();
    assert_eq!(session.state.screen, Screen::Results);
    session.back_to_clients();
    assert_eq!(session.state.screen, Screen::Clients);

    session.set_screen(Screen::Settings);
    session.toggle_sync_new_models();
    assert!(session.state.settings.sync_new_models);
    session.toggle_auto_update();
    assert!(session.state.settings.auto_update);
    let _ = session.sync_models_now();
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

#[test]
fn manual_steps_return_to_clients_until_a_report_exists() {
    let (mut session, _) = session_with_key(Scenario::Full);
    let cursor = ClientId::from_static("cursor");

    session.open_steps(cursor);
    assert_eq!(session.state.screen, Screen::Steps);
    session.back_to_results();
    assert_eq!(
        session.state.screen,
        Screen::Clients,
        "finishing steps from Clients must not open an empty Results screen"
    );
    assert!(session.state.results.is_none());

    session.configure().expect("supported report");
    session.open_steps(cursor);
    session.back_to_results();
    assert_eq!(
        session.state.screen,
        Screen::Results,
        "a real report keeps the existing result navigation"
    );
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
            .is_some_and(|notice| notice.contains("同步失败"))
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
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("0.5.1"))
    );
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
fn automatic_update_check_requires_opt_in_and_a_supported_backend() {
    let backend = Arc::new(SyntheticUpdateBackend::supported());
    let mut session = update_session(Arc::clone(&backend));
    assert!(!session.auto_update_on(), "no opt-in yet");
    assert!(session.begin_automatic_update_check().is_none());
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 0);

    session.toggle_auto_update();
    assert!(session.auto_update_on());
    let job = session
        .begin_automatic_update_check()
        .expect("opt-in and support together allow one automatic check");
    assert!(session.apply_update_outcome(job.execute()));
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);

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
            .is_some_and(|notice| notice.contains("还没有接通更新检查"))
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
    session.clear_selection();
    session.toggle_scope(target.clone());
    let check = session.begin_update_check().unwrap().execute();
    assert!(session.apply_update_outcome(check.clone()));
    let download = session.begin_update_download().unwrap();
    assert!(session.apply_update_outcome(download.execute()));

    let restart = session.begin_update_restart().unwrap();
    assert!(!session.apply_update_outcome(check));
    assert!(!session.begin_setup_request());
    assert!(session.configure().is_none());
    session.retry_target(target.clone());
    session.undo_target(target.clone());
    session.undo_all();
    session.toggle_auto_update();
    session.toggle_sync_new_models();
    session.set_language_setting(LanguageSetting::English);
    assert_eq!(stats.borrow().configure_calls, 0);
    assert_eq!(stats.borrow().undo_calls, 0);
    let saved = preferences.load_full().unwrap();
    assert!(!saved.settings.auto_update);
    assert!(!saved.settings.sync_new_models);
    assert_eq!(saved.language, LanguageSetting::System);

    let failure = restart.execute();
    assert!(session.apply_update_outcome(failure.clone()));
    assert!(session.configure().is_some());
    session.undo_target(target);
    session.toggle_auto_update();
    assert_eq!(stats.borrow().configure_calls, 1);
    assert_eq!(stats.borrow().undo_calls, 1);
    assert!(preferences.load_full().unwrap().settings.auto_update);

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
    assert!(!first.auto_update_on());
    first.toggle_sync_new_models();
    first.toggle_auto_update();
    assert!(first.sync_new_models_on());
    assert!(first.auto_update_on());
    assert_eq!(
        preferences.current(),
        SettingsPreferences {
            sync_new_models: true,
            auto_update: true,
        }
    );
    assert_eq!(
        preferences.calls(),
        vec!["load", "save_changes", "save_changes"],
        "the first change carries the remember seed inside the same save"
    );

    let restarted = make_session(preferences.clone());
    assert!(restarted.sync_new_models_on());
    assert!(restarted.auto_update_on());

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
            .is_some_and(|notice| notice.contains("偏好没有保存"))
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
            .is_some_and(|notice| notice.contains("不能保存设置偏好"))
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
            assert!(first.auto_update_on());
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
            .is_some_and(|notice| notice.contains("同步失败"))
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
        settings
            .iter()
            .any(|line| line.as_str() == session.copy().settings_sync_automatic_unavailable()),
        "automatic sync stays disabled while the manual action remains available"
    );
    assert!(
        !settings
            .iter()
            .any(|line| line.as_str() == session.copy().settings_sync_note()),
        "the ordinary launch must not describe an automatic sync it cannot enable"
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
            .is_some_and(|notice| notice.contains("载入或保存 Key"))
    );

    session.check_for_updates();
    assert_eq!(session.state.settings.update, UpdateState::Unavailable);
    assert!(
        session
            .state
            .settings
            .notice
            .as_deref()
            .is_some_and(|notice| notice.contains("还没有接通更新检查"))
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
fn non_online_reports_revoke_copy_until_revalidation() {
    for non_online in [NetworkState::Offline, NetworkState::Unknown] {
        let core = WiredCore::new(Scenario::Full, Some("http://127.0.0.1:9443/v1"));
        let network = core.status_network.clone();
        let mut session = UiSession::new(Box::new(core), Language::Chinese);
        session.set_test_key_input("sk-emulator-key");
        session.submit_key().expect("wired core validates");
        assert!(session.manual_config().is_ok());

        for report in [non_online, NetworkState::Online] {
            network.set(report);
            session.refresh_status();
            assert_eq!(
                session.copy_manual_value(ManualField::Key, |_| panic!("must not write")),
                Err(ManualCopyUnavailable::Offline),
                "report {report:?} must not restore proof lost to {non_online:?}"
            );
        }

        session.set_test_key_input("sk-emulator-key");
        session.submit_key().expect("wired core revalidates");
        assert!(session.manual_config().is_ok());
    }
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
    assert!(key_text.iter().any(|line| line.contains("API Key")));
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
    for setting in [LanguageSetting::English, LanguageSetting::Chinese] {
        let session = preview_session(Scenario::Full, Screen::Results, setting);
        let copy = session.copy();
        let cursor = copy.cursor_steps().join(" ").to_lowercase();
        let cline = copy.cline_steps().join(" ").to_lowercase();
        let steps = format!("{cursor} {cline}");

        for forbidden in [
            "preview only",
            "demo values",
            "this preview",
            "试运行",
            "预览",
            "假数据",
            "请勿粘贴",
            "example.invalid",
            "粘贴上面的 base url",
            "paste the base url above",
            "粘贴上面的模型名",
            "paste the model name above",
        ] {
            assert!(!steps.contains(forbidden), "{forbidden}: {steps}");
        }
        assert!(steps.contains("settings"), "{steps}");
        assert!(steps.contains("models"), "{steps}");
        assert!(steps.contains("base url"), "{steps}");
        assert!(steps.contains("api key"), "{steps}");
        assert!(
            steps.contains("override openai base url"),
            "third-party field name lost: {steps}"
        );
        assert!(
            steps.contains("openai api key"),
            "third-party field name lost: {steps}"
        );
        assert!(
            steps.contains("openai compatible"),
            "third-party field name lost: {steps}"
        );
        assert!(!steps.contains("alloto will write"), "{steps}");
        assert!(!steps.contains("alloto 会写入"), "{steps}");

        let intro = copy.steps_intro().to_lowercase();
        assert!(
            intro.contains("服务值") || intro.contains("service values"),
            "manual steps do not name the service values: {intro}"
        );
        assert!(
            !intro.contains("示例") && !intro.contains("example"),
            "manual steps still call the values examples: {intro}"
        );
        let done = if copy.language.is_chinese() {
            "我填好了"
        } else {
            "i've filled it in"
        };
        assert!(
            steps.contains(done),
            "manual steps do not point at the actual continuation {done}: {steps}"
        );
    }

    let chinese = Copy::new(Language::Chinese);
    let steps = chinese
        .cursor_steps()
        .into_iter()
        .chain(chinese.cline_steps())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        steps.contains("Settings（设置）→ Models（模型）"),
        "{steps}"
    );
}

#[test]
fn connect_and_settings_copy_do_not_claim_input_keychain_or_two_calls() {
    let chinese = Copy::new(Language::Chinese);
    let mut chinese_texts = vec![
        chinese.key_placeholder().to_owned(),
        chinese.key_guidance().to_owned(),
        chinese.key_storage_note().to_owned(),
        chinese.footer_storage_note().to_owned(),
        chinese.key_validation_note().to_owned(),
        chinese.no_key_guidance().to_owned(),
        chinese.settings_key_present().to_owned(),
        chinese.settings_key_missing().to_owned(),
        chinese.screen_subtitle(Screen::Key).to_owned(),
    ];
    chinese_texts.push(chinese.error(&Issue::new(ErrorCode::InvalidKey)).combined());
    for text in &chinese_texts {
        for forbidden in ["钥匙串", "粘贴", "先验证", "读取一次"] {
            assert!(
                !text.contains(forbidden),
                "connect/settings copy still claims {forbidden}: {text}"
            );
        }
    }
    assert!(
        chinese.key_storage_note().contains("本次运行"),
        "{}",
        chinese.key_storage_note()
    );
    assert!(
        chinese.key_validation_note().contains("同时验证"),
        "{}",
        chinese.key_validation_note()
    );

    let english = Copy::new(Language::English);
    let mut english_texts = vec![
        english.key_placeholder().to_owned(),
        english.key_guidance().to_owned(),
        english.key_storage_note().to_owned(),
        english.footer_storage_note().to_owned(),
        english.key_validation_note().to_owned(),
        english.no_key_guidance().to_owned(),
        english.settings_key_present().to_owned(),
        english.settings_key_missing().to_owned(),
        english.screen_subtitle(Screen::Key).to_owned(),
    ];
    english_texts.push(english.error(&Issue::new(ErrorCode::InvalidKey)).combined());
    for text in &english_texts {
        for forbidden in ["keychain", "Paste", "paste", "validates the key first"] {
            assert!(
                !text.contains(forbidden),
                "connect/settings copy still claims {forbidden}: {text}"
            );
        }
    }
    assert!(
        english.key_storage_note().contains("this run"),
        "{}",
        english.key_storage_note()
    );
    assert!(
        english.key_validation_note().contains("also validates"),
        "{}",
        english.key_validation_note()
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
fn unsupported_preview_targets_are_never_selected_or_routed() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let claude_code = ClientId::from_static("claude-code");
    let claude = Target::native(claude_code);
    let codex = Target::native(ClientId::from_static("codex"));
    let opencode = ClientId::from_static("opencode");
    let wsl = Target::wsl(claude_code, "Debian");

    assert_eq!(
        session.selected_targets(),
        vec![claude.clone(), codex],
        "only native supported clients are pre-selected"
    );
    assert!(!session.is_setup_supported(&Target::native(opencode)));
    assert!(!session.is_setup_supported(&wsl));

    session.clear_selection();
    session.toggle_client(opencode);
    session.toggle_scope(wsl);
    assert!(session.selected_targets().is_empty());
    assert!(session.configure().is_none());
    assert_eq!(session.state.screen, Screen::Clients);
    assert!(session.state.results.is_none());
    assert_eq!(stats.borrow().configure_calls, 0);

    // The supported demo still reaches the simulated write boundary.
    session.toggle_client(claude_code);
    session.configure().expect("supported preview target");
    assert_eq!(stats.borrow().last_configure_targets, vec![claude]);
}

#[test]
fn restart_and_cherry_notices_are_formal_in_results() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.configure().expect("report");

    session.request_restart(ClientId::from_static("claude-desktop"));
    let restart = session.text_snapshot();
    assert!(restart.iter().any(|line| line.contains("请手动重启")));
    assert!(
        restart
            .iter()
            .any(|line| line.contains("重启完成后再确认配置"))
    );
    assert!(
        !restart
            .iter()
            .any(|line| line.contains("本预览") || line.contains("模拟"))
    );
    assert!(
        !restart.iter().any(|line| line.contains("正在重启")),
        "notice must not claim a restart began"
    );

    session.request_cherry_confirmation();
    let cherry = session.text_snapshot();
    assert!(
        cherry
            .iter()
            .any(|line| line.contains("请手动打开 Cherry Studio"))
    );
    assert!(
        cherry.iter().any(|line| line.contains("确认模型")),
        "cherry notice should tell the user to verify models"
    );
    assert!(
        !cherry.iter().any(|line| line.contains("本预览")
            || line.contains("模拟")
            || line.contains("Alloto 会打开 Cherry Studio")),
        "notice must not claim Alloto opens Cherry Studio"
    );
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
        feedback.message.contains("已恢复所选备份") && feedback.message.contains("Codex"),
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
            .any(|line| line.contains("已恢复所选备份")),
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
        feedback.message.contains("未恢复") && feedback.message.contains("权限"),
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
        feedback.message.contains("已恢复所选备份")
            && feedback.message.contains("刷新备份列表失败"),
        "both the genuine result and the refresh error stay visible: {}",
        feedback.message
    );
}

#[test]
fn undo_all_restores_only_successful_writes_across_configure_runs() {
    let (mut session, stats) = session_with_key(Scenario::Full);
    let claude_code = ClientId::from_static("claude-code");
    let codex = ClientId::from_static("codex");
    let claude = Target::native(claude_code);
    let codex_target = Target::native(codex);

    let first = session.configure().expect("first report");
    assert_eq!(
        first.outcome_for(&claude).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(
        first
            .outcome_for(&codex_target)
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );

    session.back_to_clients();
    session.clear_selection();
    session.toggle_client(claude_code);
    let latest = session.configure().expect("second report");
    assert_eq!(latest.outcomes.len(), 1);
    assert_eq!(latest.outcomes[0].target, claude);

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
    session.configure().expect("report");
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
        (2, 2, 0, 0, 0)
    );
    assert_eq!(stats.needs_restart, 0);

    let unique: BTreeSet<Target> = report.outcomes.iter().map(|o| o.target.clone()).collect();
    assert_eq!(unique.len(), 2, "each client + scope appears once");

    let summary = session.copy().results_summary(&stats);
    for fragment in [
        "共 2 项目标",
        "完成 2 项",
        "失败 0 项",
        "需手动 0 项",
        "待确认 0 项",
    ] {
        assert!(summary.contains(fragment), "missing {fragment}: {summary}");
    }
    assert!(session.text_snapshot().iter().any(|line| line == &summary));

    let claude_code = report
        .outcome_for(&Target::native(ClientId::from_static("claude-code")))
        .expect("claude code row");
    assert_eq!(claude_code.status, OutcomeStatus::Configured);
    assert!(
        session
            .copy()
            .result_next_step(claude_code)
            .contains("已写入")
    );
}

#[test]
fn partial_failure_summary_adds_up_for_supported_targets() {
    let (mut session, _) = session_with_key(Scenario::PartialFailure);
    session.configure().expect("report");
    let stats = session.state.results.as_ref().expect("results").stats();
    assert_eq!(
        (
            stats.total(),
            stats.configured,
            stats.failed,
            stats.manual,
            stats.awaiting
        ),
        (2, 1, 1, 0, 0)
    );
}

#[test]
fn retry_replaces_only_its_own_row_and_keeps_the_total() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.configure().expect("report");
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
    session.retry_target(codex.clone());

    let report = session.state.results.as_ref().expect("results");
    let stats = report.stats();
    assert_eq!(stats.total(), 2);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.configured, 2);
    assert_eq!(
        report.outcome_for(&codex).map(|outcome| outcome.status),
        Some(OutcomeStatus::Configured)
    );
    assert_eq!(report.outcome_for(&untouched), Some(&untouched_before));
}

#[test]
fn undo_replaces_only_its_own_row_and_moves_the_count() {
    let (mut session, _) = session_with_key(Scenario::Full);
    session.configure().expect("report");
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
    let summary = session.copy().results_summary(&stats);
    assert!(summary.contains("已撤销 1 项"), "{summary}");
}

#[test]
fn request_level_failure_adds_no_result_rows() {
    let (mut session, _) = session_with_key(Scenario::RequestFailed);
    let report = session
        .configure()
        .expect("a failed request is still a report");
    assert!(report.issue.is_some());
    assert!(report.outcomes.is_empty());
    assert_eq!(report.stats().total(), 0);
    assert_eq!(session.state.screen, Screen::Results);

    let snapshot = session.text_snapshot();
    assert!(snapshot.iter().any(|line| line.contains("没有权限")));
    assert!(snapshot.iter().any(|line| line.contains("共 0 项目标")));
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("已写入") || line.contains("失败 1 项"))
    );
}

#[test]
fn ordinary_session_never_claims_a_demo_or_a_write() {
    let mut session = ui::ordinary::ordinary_session_with_language(Language::Chinese);
    assert!(session.key_entry_enabled());
    assert_eq!(session.capabilities(), Capabilities::ORDINARY);
    let key = session.text_snapshot();
    assert!(!key.iter().any(|line| line == "演示数据"));
    assert!(
        key.iter()
            .any(|line| line.contains("可以输入并保存这份 Key"))
    );
    assert!(
        !key.iter()
            .any(|line| line.contains("还没有接通 Key 输入和验证"))
    );
    assert!(
        !key.iter()
            .any(|line| line.contains("Alloto 会验证这份 Key"))
    );
    assert!(
        !key.iter()
            .any(|line| line.contains("配置写入和撤销还没有接通")),
        "setup writes are reachable in the regular launch; the Key guidance must not deny them"
    );
    assert!(session.masked_key().is_none());
    assert!(session.configure().is_none());
    assert!(session.state.results.is_none());

    session.set_screen(Screen::Clients);
    let clients = session.text_snapshot();
    assert!(
        clients
            .iter()
            .any(|line| line.as_str() == session.copy().configure_unavailable_guidance())
    );
    assert!(
        clients
            .iter()
            .any(|line| line.contains("输入后保存，或载入系统凭据中已保存的 Key"))
    );

    session.set_screen(Screen::Results);
    let results = session.text_snapshot();
    assert!(
        results
            .iter()
            .any(|line| line.as_str() == session.copy().configure_unavailable_guidance())
    );

    session.set_screen(Screen::Settings);
    let settings = session.text_snapshot();
    assert!(
        settings
            .iter()
            .any(|line| line.as_str() == session.copy().settings_sync_automatic_unavailable()),
        "manual sync is wired, but automatic sync stays disabled"
    );
    let no_sync = session.copy().settings_sync_last(None);
    assert!(
        settings.iter().any(|line| line == &no_sync),
        "no sync time exists before a verified response"
    );
    assert!(
        settings
            .iter()
            .any(|line| line.contains("还没有接通更新检查"))
    );
    assert!(settings.iter().any(|line| line.contains("不会自动清理")));
    let up_to_date = session
        .copy()
        .update_state(&ui::model::UpdateState::UpToDate);
    assert!(!settings.iter().any(|line| line == &up_to_date));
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
    assert!(
        lines
            .iter()
            .any(|line| line == copy.windows_key_storage_note()),
        "the Windows Key screen uses the exact approved storage copy"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.as_str() == copy.windows_key_storage_notice(false)),
        "automatic load on keeps the exact approved copy without the exception"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("Load saved key") || line.contains("载入已保存的 Key")),
        "Windows no longer asks for an explicit Load after a normal start"
    );
    assert!(
        !lines.iter().any(|line| line.contains("stored-secret-old")),
        "the loaded secret never reaches the snapshot"
    );

    session.set_screen(Screen::Settings);
    let lines = session.text_snapshot();
    assert!(
        lines
            .iter()
            .any(|line| line == copy.windows_key_storage_note()),
        "bound Windows Settings uses the same exact approved storage copy"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.as_str() == copy.windows_key_storage_notice(false)),
        "Settings omits the exception while automatic load is on"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("Load saved key") || line.contains("载入已保存的 Key")),
        "Settings makes no manual-load promise while automatic load is on"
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
    let expected = copy.windows_key_storage_notice(false);
    assert_eq!(expected, copy.windows_key_storage_unavailable_note());
    assert!(!expected.contains("loads automatically"));
    assert!(!expected.contains("下次打开会自动载入"));
    let key_lines = session.text_snapshot();
    assert!(
        key_lines.iter().any(|line| line == &expected),
        "explicit off shows the exact disabled/unconfirmed storage help"
    );
    assert!(
        !key_lines
            .iter()
            .any(|line| line == copy.windows_key_storage_note()),
        "explicit off must not leave the unqualified automatic-load promise"
    );
    session.set_screen(Screen::Settings);
    let settings_lines = session.text_snapshot();
    assert!(
        settings_lines.iter().any(|line| line == &expected),
        "explicit off Settings uses the same disabled/unconfirmed storage help"
    );
    assert!(
        !settings_lines
            .iter()
            .any(|line| line == copy.windows_key_storage_note()),
        "explicit off Settings must not promise automatic loading"
    );
    session.set_screen(Screen::Key);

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
    let copy = reopened.copy();
    let lines = reopened.text_snapshot();
    assert!(lines.iter().any(|line| line.as_str()
        == copy.key_entry_status_text(
            &KeyEntryStatus::Missing,
            false,
            false,
            CredentialAvailability::Persistent,
        )));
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
        assert!(session.native_windows_storage_note());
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
        let expected = copy.windows_key_storage_notice(false);
        assert_eq!(expected, copy.windows_key_storage_unavailable_note());
        assert!(!expected.contains("loads automatically"));
        assert!(!expected.contains("下次打开会自动载入"));
        let key_lines = session.text_snapshot();
        assert!(
            key_lines.iter().any(|line| line == &expected),
            "Key screen shows the exact disabled/unconfirmed storage help"
        );
        assert!(
            !key_lines
                .iter()
                .any(|line| line == copy.windows_key_storage_note()),
            "the unqualified automatic-load promise must not appear when startup fails closed"
        );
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
        let lines = session.text_snapshot();
        assert!(
            lines
                .iter()
                .any(|line| line == copy.settings_native_windows_heading())
        );
        assert!(
            lines.iter().any(|line| line == &expected),
            "Settings uses the same disabled/unconfirmed storage help"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line == copy.windows_key_storage_note()),
            "Settings must not leave the contradictory unqualified promise"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line == copy.settings_remember_unavailable()
                    || line == copy.settings_remember_note())
        );
        assert!(
            !lines.iter().any(|line| line.contains("Load saved key")
                && line.contains("this build does not")
                || line.contains("此版本不会自动载入")),
            "the stale manual-load Settings note is gone"
        );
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
        assert!(lines.iter().any(|line| line.as_str()
            == copy.key_entry_status_text(
                &KeyEntryStatus::Missing,
                false,
                false,
                CredentialAvailability::Persistent,
            )));
        assert!(
            lines
                .iter()
                .any(|line| line == copy.windows_key_storage_note())
        );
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
        startup
            .iter()
            .any(|line| line.contains("可以输入并保存这份 Key"))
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
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains(&format!("Key: {KEY_MASK}")))
    );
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
fn ordinary_continue_touched_selection_is_preserved_and_default_resets_when_untouched() {
    let claude = Target::native(ClientId::from_static("claude-code"));
    let codex = Target::native(ClientId::from_static("codex"));
    let installed = ["claude-code", "codex"];

    let continue_session = || {
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let mut session = UiSession::new(
            Box::new(ActiveSetupCore::new(native_inventory(&installed))),
            Language::Chinese,
        )
        .with_key_entry(api);
        session
            .paste_key_text("selection-draft")
            .expect("private draft");
        session
    };

    // Claude only while Continue is pending: success keeps exactly Claude.
    let mut session = continue_session();
    let job = session.begin_key_continue().expect("Continue starts");
    session.set_screen(Screen::Clients);
    session.toggle_client(ClientId::from_static("claude-code"));
    assert_eq!(session.selected_targets(), vec![claude.clone()]);
    assert!(session.apply_key_test(job.execute()));
    assert_eq!(session.state.screen, Screen::Clients);
    assert_eq!(session.state.key_state, KeyState::Valid);
    assert_eq!(
        session.selected_targets(),
        vec![claude.clone()],
        "a touched selection must not reset to the default set"
    );
    assert!(session.has_key());

    // Explicit Clear leaves an empty selection empty after delayed success.
    let mut cleared = continue_session();
    let job = cleared.begin_key_continue().expect("Continue starts");
    cleared.set_screen(Screen::Clients);
    cleared.clear_selection();
    assert!(cleared.apply_key_test(job.execute()));
    assert!(cleared.selected_targets().is_empty());
    assert_eq!(cleared.state.key_state, KeyState::Valid);
    assert!(cleared.has_key());

    // A reverted toggle still counts as touched and stays empty.
    let mut reverted = continue_session();
    let job = reverted.begin_key_continue().expect("Continue starts");
    reverted.set_screen(Screen::Clients);
    reverted.toggle_client(ClientId::from_static("codex"));
    reverted.toggle_client(ClientId::from_static("codex"));
    assert!(reverted.selected_targets().is_empty());
    assert!(reverted.apply_key_test(job.execute()));
    assert!(reverted.selected_targets().is_empty());
    assert_eq!(reverted.state.key_state, KeyState::Valid);

    // Untouched Clients during Continue keeps the existing default reset.
    let mut untouched = continue_session();
    let job = untouched.begin_key_continue().expect("Continue starts");
    untouched.set_screen(Screen::Clients);
    assert!(untouched.apply_key_test(job.execute()));
    assert_eq!(
        untouched.selected_targets(),
        vec![claude, codex],
        "an untouched selection still gets the default installed set"
    );
    assert_eq!(untouched.state.key_state, KeyState::Valid);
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
            "这个 Key 没有保存到系统凭据；下次打开时需要重新输入。",
        ),
        (
            Language::English,
            "This key was not saved to the system credential; you will need to enter it again next time.",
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

    let targets = session.selected_targets();
    assert!(!targets.is_empty());
    let report = session
        .configure()
        .expect("configuration still uses the verified saved Key");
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
    let targets = session.selected_targets();
    assert!(!targets.is_empty());
    let report = session
        .configure()
        .expect("Configure succeeds now with the verified unsaved Key");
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
        session.configure().is_none(),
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
    assert!(
        failed
            .iter()
            .any(|line| line.contains("保存失败，保存结果未确认"))
    );
    assert!(
        failed
            .iter()
            .any(|line| line.contains("原来保存或载入的 Key 仍在使用"))
    );
    for plaintext in ["stored-secret-old", "replacement-secret"] {
        assert!(!failed.iter().any(|line| line.contains(plaintext)));
    }

    assert!(accept_key_draft(&mut session));
    assert!(apply_save(&mut session, &api, "replacement-secret"));
    assert_eq!(session.key_entry_status(), Some(&KeyEntryStatus::Saved));
    assert!(api.stored_matches("replacement-secret"));
    assert!(
        session
            .text_snapshot()
            .iter()
            .any(|line| line.contains("遮罩后的重试草稿已清除"))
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
    let snapshot = session.text_snapshot();
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains("已保留遮罩后的重试输入"))
    );
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains("本次会话没有已载入的旧 Key"))
    );
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("原来保存或载入的 Key 仍在使用"))
    );
    assert!(!snapshot.iter().any(|line| line.contains("first-secret")));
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
            .any(|line| line.contains("重启后需要重新输入"))
    );
    assert!(snapshot.iter().any(|line| line.contains("输入草稿已清除")));
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains("未写入任何持久存储"))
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
    let snapshot = session.text_snapshot();
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains("无法区分拒绝和取消"))
    );
    assert!(
        snapshot
            .iter()
            .any(|line| line.contains("更新构建后可能需要重新授权"))
    );
    assert!(
        !snapshot
            .iter()
            .any(|line| line.contains("已取消") || line.contains("cancelled"))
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

    let text = session.copy().key_entry_status_text(
        &KeyEntryStatus::InteractionRequired,
        false,
        false,
        CredentialAvailability::Persistent,
    );
    for next_step in ["载入已保存的 Key", "重新输入 Key"] {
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
fn synthetic_session_only_test_failure_is_neutral_and_asks_for_reentry() {
    for language in [Language::English, Language::Chinese] {
        let copy = Copy::new(language);
        let error = copy.key_entry_test_failure(
            &Issue::new(ErrorCode::InvalidKey),
            CredentialAvailability::SessionOnly,
        );
        let lower = error.guidance.to_ascii_lowercase();
        for forbidden in ["locked", "unlock", "authoriz", "continue", "system store"] {
            assert!(
                !lower.contains(forbidden),
                "{language:?} guidance must not claim {forbidden}: {}",
                error.guidance
            );
        }
        if language == Language::English {
            assert!(error.guidance.contains("Re-enter the key"));
            assert!(error.guidance.contains("Test key again"));
            assert!(error.guidance.contains("nothing is persisted"));
        } else {
            assert!(error.guidance.contains("重新输入 Key"));
            assert!(error.guidance.contains("测试 Key"));
            assert!(error.guidance.contains("不会写入持久存储"));
        }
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
fn ordinary_client_list_says_no_evidence_not_missing() {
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
            .any(|line| line.contains("没有检测到安装证据")),
        "the empty list must say there is no evidence: {clients:?}"
    );
    assert!(
        !clients
            .iter()
            .any(|line| line.contains("只在 Windows 卸载注册表")),
        "detection is not registry-only any more: {clients:?}"
    );
    assert!(
        clients.iter().any(|line| line.contains("PATH")),
        "the empty guidance names the detector sources: {clients:?}"
    );
    assert!(!clients.iter().any(|line| line == "未安装"));

    session.toggle_uninstalled();
    let expanded = session.text_snapshot();
    assert!(expanded.iter().any(|line| line == "没有安装证据"));
    assert!(
        expanded
            .iter()
            .any(|line| line.contains("本机未检测到安装证据"))
    );
    assert!(expanded.iter().all(|line| !line.ends_with(" — 未安装")));
}

#[test]
fn one_capability_authority_drives_selection_and_leaves_unsupported_rows_inert() {
    // Installed evidence is not a writable target. Cursor is detected natively
    // and Codex also has a WSL2 registration, but the setup route accepts only
    // native Claude Code and Codex. Default/Select All, direct toggles, model
    // refresh and stale submission all ask the same core-owned predicate.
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
    assert_eq!(
        session.selected_targets(),
        vec![claude_target.clone(), codex_target.clone()],
        "the model refresh pre-selects only supported native targets"
    );

    session.clear_selection();
    session.toggle_client(cursor);
    session.toggle_scope(codex_wsl.clone());
    assert!(session.selected_targets().is_empty());

    session.select_all_installed();
    assert_eq!(
        session.selected_targets(),
        vec![claude_target.clone(), codex_target.clone()],
        "Select All uses the same capability predicate"
    );

    session.clear_selection();
    session.toggle_client(claude_code);
    session.toggle_scope(codex_target.clone());
    assert_eq!(
        session.selected_targets(),
        vec![claude_target.clone(), codex_target.clone()],
        "direct toggles accept only supported targets"
    );

    // The unsupported client remains listed, but has no selectable scope and no
    // write target.
    assert!(
        session
            .status_for(cursor)
            .is_some_and(|status| status.installed)
    );
    assert!(!session.is_client_selected(cursor));
    assert!(!session.is_scope_selected(&cursor_target));
    assert!(!session.is_scope_selected(&codex_wsl));
    assert!(!session.is_setup_supported(&cursor_target));
    assert!(!session.is_setup_supported(&codex_wsl));
}

#[test]
fn closed_setup_gate_makes_every_automatic_row_unselectable() {
    let mut session = ui::ordinary::ordinary_session_with_detection(
        native_inventory(&["claude-code", "codex", "cursor", "opencode"]),
        Language::Chinese,
    );
    assert_eq!(session.capabilities(), Capabilities::ORDINARY);
    session.select_all_installed();
    assert!(
        session.selected_targets().is_empty(),
        "a closed launch/platform gate must not pre-select anything"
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
fn synthetic_wsl_and_manual_clients_keep_their_own_labels_without_selection() {
    let mut rows = Vec::new();
    for (id, scope) in [
        ("claude-code", SCOPE_NATIVE),
        ("claude-code", "wsl:Ubuntu-22.04"),
        ("opencode", SCOPE_NATIVE),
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
        })),
        Language::Chinese,
    );
    session.set_test_key_input("sk-test-key");
    session.submit_key().expect("synthetic model validation");

    let claude = ClientId::from_static("claude-code");
    let cursor = ClientId::from_static("cursor");
    let cline = ClientId::from_static("cline");
    let opencode = ClientId::from_static("opencode");
    let claude_status = session.status_for(claude).expect("claude row");
    let cursor_status = session.status_for(cursor).expect("cursor row");
    let cline_status = session.status_for(cline).expect("cline row");
    let opencode_status = session.status_for(opencode).expect("opencode row");

    assert_eq!(
        session.client_method(claude_status),
        ConfigureMethod::Automatic
    );
    assert_eq!(
        session.scope_method(claude_status, &Scope::wsl("Ubuntu-22.04")),
        ConfigureMethod::Unsupported
    );
    assert_eq!(session.client_method(cursor_status), ConfigureMethod::Steps);
    assert_eq!(
        session.scope_method(cursor_status, &Scope::wsl("Debian")),
        ConfigureMethod::Steps
    );
    assert_eq!(session.client_method(cline_status), ConfigureMethod::Steps);
    assert_eq!(
        session.client_method(opencode_status),
        ConfigureMethod::Unsupported
    );

    assert_eq!(
        session.selected_targets(),
        vec![Target::native(claude)],
        "only the supported native target is selected by default"
    );
    session.clear_selection();
    session.toggle_client(cursor);
    session.toggle_client(cline);
    session.toggle_scope(Target::wsl(claude, "Ubuntu-22.04"));
    session.toggle_scope(Target::wsl(ClientId::from_static("cursor"), "Debian"));
    assert!(session.selected_targets().is_empty());
    session.select_all_installed();
    assert_eq!(session.selected_targets(), vec![Target::native(claude)]);

    let snapshot = session.text_snapshot();
    for line in [
        "Claude Code — 自动写入",
        "WSL · Ubuntu-22.04 — 暂不支持",
        "OpenCode — 暂不支持",
        "Cursor — 照步骤",
        "WSL · Debian — 照步骤",
        "Cline — 照步骤",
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
    assert_eq!(session.uninstalled_count(), 10);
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
            .any(|line| line.contains("部分安装证据读取不到"))
    );
    assert!(clients.iter().any(|line| line.contains("WSL2")));
    assert!(
        !clients
            .iter()
            .any(|line| line.contains("Windows 卸载注册表"))
    );
    assert!(!clients.iter().any(|line| line.starts_with("Cursor")));

    session.toggle_uninstalled();
    let expanded = session.text_snapshot();
    assert!(
        expanded.iter().all(|line| !line.starts_with("Cursor")),
        "an undetermined client must not appear in the no-evidence list: {expanded:?}"
    );
    assert!(expanded.iter().all(|line| !line.ends_with(" — 未安装")));
}

#[test]
fn retry_request_failure_keeps_rows_and_shows_the_error_once() {
    let (mut session, _) = session_with_key(Scenario::ActionRequestFailed);
    session.configure().expect("initial configure succeeds");
    let before = session.state.results.as_ref().expect("results").clone();

    session.retry_target(Target::native(ClientId::from_static("codex")));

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
    session.configure().expect("initial configure succeeds");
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
    session.configure().expect("initial configure succeeds");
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
    session.configure().expect("report");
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
            let (mut stream, _) = listener.accept().expect("accept model request");
            seen.fetch_add(1, Ordering::SeqCst);
            stream
                .set_read_timeout(Some(StdDuration::from_secs(2)))
                .ok();
            let mut buf = [0u8; 8192];
            let size = stream.read(&mut buf).unwrap_or(0);
            requests.push(String::from_utf8_lossy(&buf[..size]).into_owned());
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
            match listener.accept() {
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
    assert!(
        snapshot
            .iter()
            .any(|line| line == "验证成功，返回 2 个模型。")
    );
    assert!(snapshot.iter().any(|line| line == "模型: alpha"));
    assert!(snapshot.iter().any(|line| line == "模型: beta"));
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
    let snapshot = session.text_snapshot();
    assert!(snapshot.iter().any(|line| line.contains("正在后台验证")));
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
            "API Key 无效",
        ),
        (LoopbackReply::Close, ErrorCode::Network, "网络不通"),
        (
            json_reply(r#"{"data":[]}"#),
            ErrorCode::NoModels,
            "套餐里没有可用模型",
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

    let targets = session.selected_targets();
    assert!(!targets.is_empty(), "an installed target is selected");
    let report = session
        .configure()
        .expect("configured through the recording boundary");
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
    session.retry_target(retried.clone());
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
    assert!(session.configure().is_none());
    session.retry_target(targets[0].clone());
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
fn stale_selection_fails_the_batch_without_routing_the_valid_subset() {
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

    let claude = Target::native(ClientId::from_static("claude-code"));
    let opencode = Target::native(ClientId::from_static("opencode"));
    assert_eq!(session.selected_targets(), vec![claude.clone()]);

    // Simulate a capability change after selection. The unsupported row is
    // carried as a stale target rather than dropped from the batch.
    session.state.selected.insert(opencode.clone());
    let report = session.configure().expect("stale report");
    assert!(records.borrow().is_empty(), "the route must not be reached");
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].target, opencode);
    assert_eq!(report.outcomes[0].status, OutcomeStatus::Failed);
    assert_eq!(
        report.outcomes[0].issue.as_ref().expect("issue").code,
        ErrorCode::UnsupportedReplace
    );
    assert_eq!(
        session.selected_targets(),
        vec![claude.clone(), opencode.clone()],
        "a rejected batch is not silently rewritten"
    );

    // Retry uses the same recheck and leaves the existing row in place.
    session.retry_target(opencode.clone());
    assert!(records.borrow().is_empty());
    assert_eq!(
        session
            .state
            .results
            .as_ref()
            .expect("results")
            .outcome_for(&opencode)
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Failed)
    );

    // A previously supported target that becomes unsupported also rejects
    // before the write boundary.
    session.back_to_clients();
    supported.borrow_mut().remove(&claude);
    let report = session.configure().expect("stale report");
    assert!(records.borrow().is_empty(), "no subset may be written");
    assert_eq!(
        report
            .outcomes
            .iter()
            .map(|outcome| outcome.target.clone())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([claude, opencode])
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
        assert!(session.configure().is_none());
        session.retry_target(Target::native(ClientId::from_static("claude-code")));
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
        assert!(session.configure().is_none());
        session.retry_target(Target::native(ClientId::from_static("claude-code")));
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
            .is_some_and(|notice| notice.contains("同步失败"))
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
    assert!(session.native_windows_storage_note());
    assert!(
        session.begin_startup_key_load().is_none(),
        "a corrupt preference record cannot prove an opt-out is absent"
    );
    assert!(api.calls().is_empty(), "no credential read is attempted");

    let copy = session.copy();
    let expected = copy.windows_key_storage_notice(false);
    let key_lines = session.text_snapshot();
    assert!(key_lines.iter().any(|line| line == &expected));
    assert!(
        !key_lines
            .iter()
            .any(|line| line == copy.windows_key_storage_note())
    );
    session.set_screen(Screen::Settings);
    let lines = session.text_snapshot();
    assert!(lines.iter().any(|line| line == &expected));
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
    assert!(!saved.auto_update);

    // Each switch saves only its own field.
    first.toggle_sync_new_models();
    assert!(first.sync_new_models_on());
    let saved = store.load_record().expect("read the switch record");
    assert!(saved.sync_new_models);
    assert!(!saved.auto_update, "the other switch stays off");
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
    assert!(!restarted.state.settings.auto_update);
    assert!(!restarted.state.settings.remember_key);
    assert!(!restarted.remember_key_on());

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
fn windows_persistent_key_copy_is_the_exact_approved_copy_on_key_and_settings() {
    let english = "Your key is stored in Windows Credential Manager and loads automatically next time. Other programs running under this Windows account may be able to read it.";
    let chinese = "Key 存在 Windows 凭据管理器里，下次打开会自动载入。用这个 Windows 账户运行的其他程序也可能读到。";
    let windows_english = Copy::for_platform(Language::English, CopyPlatform::Windows);
    let windows_chinese = Copy::for_platform(Language::Chinese, CopyPlatform::Windows);

    assert_eq!(
        windows_english.key_entry_storage_note(CredentialAvailability::Persistent),
        english
    );
    assert_eq!(
        windows_chinese.key_entry_storage_note(CredentialAvailability::Persistent),
        chinese
    );
    assert_eq!(windows_english.windows_key_storage_note(), english);
    assert_eq!(windows_chinese.windows_key_storage_note(), chinese);
    let unavailable_english = "Your key can be stored in Windows Credential Manager. Automatic loading is off or could not be confirmed; after restarting, choose Load saved key. Other programs running under this Windows account may be able to read it.";
    let unavailable_chinese = "Key 可以存在 Windows 凭据管理器里。自动载入未开启或无法确认，重启后请点‘载入已保存的 Key’。用这个 Windows 账户运行的其他程序也可能读到。";
    assert_eq!(
        windows_english.windows_key_storage_unavailable_note(),
        unavailable_english
    );
    assert_eq!(
        windows_chinese.windows_key_storage_unavailable_note(),
        unavailable_chinese
    );
    assert_eq!(windows_english.windows_key_storage_notice(true), english);
    assert_eq!(windows_chinese.windows_key_storage_notice(true), chinese);
    assert_eq!(
        windows_english.windows_key_storage_notice(false),
        unavailable_english,
        "disabled or unknown automatic loading uses the exact approved help"
    );
    assert_eq!(
        windows_chinese.windows_key_storage_notice(false),
        unavailable_chinese,
        "disabled or unknown automatic loading uses the exact approved help"
    );
    assert!(
        !windows_english
            .settings_native_windows_heading()
            .contains("Saved key")
    );
    assert!(
        !windows_chinese
            .settings_native_windows_heading()
            .contains("已保存")
    );
    for note in [english, chinese] {
        assert!(!note.contains("Load saved key"));
        assert!(!note.contains("载入已保存的 Key"));
        assert!(
            !note
                .to_lowercase()
                .contains("does not load it automatically")
        );
    }
    for note in [unavailable_english, unavailable_chinese] {
        assert!(
            note.contains("Load saved key") || note.contains("载入已保存的 Key"),
            "disabled/unknown help points to the explicit load action: {note}"
        );
        assert!(!note.contains("loads automatically next time"));
        assert!(!note.contains("下次打开会自动载入"));
        assert!(!note.contains("Windows Credential Manager and loads"));
        assert!(!note.contains("凭据管理器里，下次打开会自动载入"));
    }
}

#[test]
fn macos_persistent_key_copy_keeps_keychain_wording() {
    let english = Copy::for_platform(Language::English, CopyPlatform::MacOs)
        .key_entry_storage_note(CredentialAvailability::Persistent);
    assert!(english.contains("system keychain"));
    assert!(!english.contains("Windows Credential Manager"));

    let chinese = Copy::for_platform(Language::Chinese, CopyPlatform::MacOs)
        .key_entry_storage_note(CredentialAvailability::Persistent);
    assert!(chinese.contains("系统钥匙串"));
    assert!(!chinese.contains("Windows 凭据管理器"));
}

#[test]
fn windows_settings_with_bound_preferences_uses_exact_storage_copy_and_remember_switch() {
    for language in [Language::English, Language::Chinese] {
        let credentials = Arc::new(SyntheticCredentials::persistent(None));
        let mut session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), language)
            .with_platform(CopyPlatform::Windows)
            .with_key_entry(credentials.clone())
            .with_preferences(Arc::new(SyntheticPreferences::default()));
        assert!(session.preferences_available());
        assert!(!session.native_windows_storage_note());
        assert!(
            session.remember_key_available(),
            "a bound Windows preference store offers the same remember choice as macOS"
        );
        assert!(session.remember_key_on());
        let copy = session.copy();
        let key_lines = session.text_snapshot();
        assert!(
            key_lines
                .iter()
                .any(|line| line == copy.windows_key_storage_note()),
            "bound Windows Key screen shows the exact approved storage copy"
        );
        assert!(
            !key_lines
                .iter()
                .any(|line| line.as_str() == copy.windows_key_storage_notice(false)),
            "bound Windows Key screen omits the exception while auto load is on"
        );
        session.set_screen(Screen::Settings);
        let lines = session.text_snapshot();
        assert!(
            lines
                .iter()
                .any(|line| line == copy.settings_remember_heading())
        );
        assert!(
            lines
                .iter()
                .any(|line| line == copy.windows_key_storage_note()),
            "bound Windows Settings shows the exact approved storage copy"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.as_str() == copy.windows_key_storage_notice(false)),
            "bound Windows Settings omits the exception while auto load is on"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line == copy.settings_remember_note())
        );
        assert!(
            !lines
                .iter()
                .any(|line| line == copy.settings_native_windows_heading())
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains("Load saved key") || line.contains("载入已保存的 Key")),
            "the stale manual-load instruction must not appear on Settings"
        );
        assert!(
            credentials.calls().is_empty(),
            "Settings must not read the credential store"
        );
    }
}

#[test]
fn macos_settings_keeps_the_remember_row_without_a_preference_store() {
    let mut session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::English)
        .with_platform(CopyPlatform::MacOs)
        .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)));
    assert!(!session.native_windows_storage_note());
    assert!(!session.remember_key_available());
    session.set_screen(Screen::Settings);
    let copy = session.copy();
    let lines = session.text_snapshot();
    assert!(
        lines
            .iter()
            .any(|line| line == copy.settings_remember_heading())
    );
    assert!(
        lines
            .iter()
            .any(|line| line == copy.settings_remember_unavailable())
    );
    assert!(
        !lines
            .iter()
            .any(|line| line == copy.windows_key_storage_note()
                || line.as_str() == copy.windows_key_storage_notice(false)
                || line == copy.settings_native_windows_heading()
                || line.contains(copy.windows_key_storage_unavailable_note()))
    );
}

#[test]
fn deferred_restart_reports_the_staged_state_without_offering_restart() {
    let backend = Arc::new(
        SyntheticUpdateBackend::supported()
            .with_check(Ok(UpdateCheck::Available(AvailableUpdate {
                version: "1.4.0".to_owned(),
            })))
            .with_download(Ok(StagedUpdate {
                version: "1.4.0".to_owned(),
            })),
    );
    let mut session = update_session(Arc::clone(&backend)).with_update_restart_deferred();
    session.set_screen(Screen::Settings);
    assert!(!session.update_restart_supported());

    let check = session.begin_update_check().expect("check starts");
    assert!(session.apply_update_outcome(check.execute()));
    let download = session.begin_update_download().expect("download starts");
    assert!(session.apply_update_outcome(download.execute()));

    // The verified download is reported as safely staged, but the restart
    // action is not offered and the backend is never asked to restart.
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.4.0".to_owned())
    );
    assert!(session.begin_update_restart().is_none());
    assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        session.state.settings.update,
        UpdateState::Staged("1.4.0".to_owned())
    );
    let notice = session.state.settings.notice.clone().unwrap_or_default();
    assert!(
        notice.contains("暂存") || notice.contains("staged"),
        "staged copy must not promise a restart: {notice}"
    );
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
    // automatic check for this explicit-only backend.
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
