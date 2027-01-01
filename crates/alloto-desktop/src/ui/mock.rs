//! Deterministic fake core used by the D2 UI trial, examples, and tests.
//!
//! The fake never reads a real key from disk, never persists one, never opens a
//! socket, and never writes user configuration. It exists to exercise the UI
//! state machine and the frozen D1 call shape.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use alloto_core::setup::ModelChoice;

use super::contract::{
    Account, ApiKey, AppControl, Backup, BackupRef, Capabilities, Catalog, ChatSync, ClientId,
    ClientStatus, ConfigureMethod, CoreApi, DesktopApp, EarlierChats, ErrorCode, InstallDetection,
    Issue, KeyValidation, KeyValidator, Model, NetworkState, OutcomeStatus, Report, Scope,
    Selection, SignInApi, SignInAttempt, SignInProblem, SignedIn, Target, TargetOutcome,
};
use super::copy::{LanguageSetting, detect_system_language};
use super::model::{Screen, UiSession};

pub const DEMO_TOKEN: &str = "alloto-demo-token-invalid";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// Eleven clients installed, online, and a healthy catalog.
    Full,
    /// No client installed; the list must explain what to do next.
    EmptyMachine,
    /// Key validation fails with `network`.
    NoNetwork,
    /// Key validation fails with `invalid_key`.
    InvalidKey,
    /// Key validation fails with `no_models`.
    NoModels,
    /// Some targets fail with structured issues after a successful fetch.
    PartialFailure,
    /// The whole configure request fails at report level and changes nothing.
    RequestFailed,
    /// A client is written once, then writing it again or undoing it fails at
    /// report level.
    ActionRequestFailed,
}

impl Scenario {
    pub const ALL: [Scenario; 8] = [
        Scenario::Full,
        Scenario::EmptyMachine,
        Scenario::NoNetwork,
        Scenario::InvalidKey,
        Scenario::NoModels,
        Scenario::PartialFailure,
        Scenario::RequestFailed,
        Scenario::ActionRequestFailed,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::EmptyMachine => "empty",
            Self::NoNetwork => "offline",
            Self::InvalidKey => "invalid-key",
            Self::NoModels => "no-models",
            Self::PartialFailure => "partial-failure",
            Self::RequestFailed => "request-failed",
            Self::ActionRequestFailed => "action-request-failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scenario| scenario.name() == value)
    }

    pub const fn installed_ids(self) -> &'static [&'static str] {
        match self {
            Self::EmptyMachine => &[],
            _ => &[
                "claude-code",
                "claude-desktop",
                "codex",
                "opencode",
                "kilo-code",
                "cursor",
                "cline",
                "cherry-studio",
                "openhands",
                "zoo-code",
                "qoder",
            ],
        }
    }
}

#[derive(Debug, Default)]
pub struct FakeStats {
    pub status_calls: usize,
    pub fetch_calls: usize,
    pub configure_calls: usize,
    pub undo_calls: usize,
    pub chat_sync_calls: usize,
    pub sync_calls: usize,
    pub update_calls: usize,
    pub last_configure_catalog_model_ids: Vec<String>,
    pub last_configure_targets: Vec<Target>,
    pub last_undo_targets: Vec<Target>,
    pub last_undo_backups: Vec<BackupRef>,
    pub recorded_targets: Vec<Target>,
    /// Fail just this row on the next bulk restore, leaving its record in place.
    pub fail_next_restore: Option<Target>,
}

pub fn fake_catalog() -> Catalog {
    Catalog {
        models: vec![
            Model {
                id: "claude-sonnet-4-5".to_owned(),
                display_name: "Claude Sonnet 4.5".to_owned(),
            },
            Model {
                id: "claude-opus-4-1".to_owned(),
                display_name: "Claude Opus 4.1".to_owned(),
            },
            Model {
                id: "gpt-5.1-codex".to_owned(),
                display_name: "GPT-5.1 Codex".to_owned(),
            },
            Model {
                id: "gemini-2.5-pro".to_owned(),
                display_name: "Gemini 2.5 Pro".to_owned(),
            },
            Model {
                id: "qwen3-coder".to_owned(),
                display_name: "Qwen3 Coder".to_owned(),
            },
        ],
    }
}

/// A catalog of models that have nothing but a name.
pub fn catalog_of(ids: &[&str]) -> Catalog {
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

/// The same models as the menus of the clients are worked out from.
pub fn unbound(catalog: &Catalog) -> alloto_core::models::Catalog {
    alloto_core::models::Catalog::unbound(
        catalog
            .models
            .iter()
            .map(|model| alloto_core::models::Model {
                id: model.id.clone(),
                name: Some(model.display_name.clone()),
            })
            .collect(),
    )
}

/// The D1 plan's method per client. The real status report will provide this;
/// the fake uses the same shared table so the preview cannot invent a method.
pub fn expected_method(client: ClientId) -> ConfigureMethod {
    super::contract::configure_method(client)
}

fn fake_backups() -> Vec<Backup> {
    vec![
        Backup {
            reference: BackupRef {
                mutation_id: "backup-codex-20261219-1012".to_owned(),
                target: Target::native(ClientId::from_static("codex")),
            },
            path: "~/.alloto/backups/codex/2026-12-19T10-12-00.toml".to_owned(),
            created_at: "2026-12-19 10:12".to_owned(),
        },
        Backup {
            reference: BackupRef {
                mutation_id: "backup-claude-code-20261219-1012".to_owned(),
                target: Target::native(ClientId::from_static("claude-code")),
            },
            path: "~/.alloto/backups/claude-code/2026-12-19T10-12-00.json".to_owned(),
            created_at: "2026-12-19 10:12".to_owned(),
        },
    ]
}

pub fn fake_status(scenario: Scenario) -> Report {
    let mut clients = Vec::new();
    for client in ClientId::all() {
        let installed = scenario.installed_ids().contains(&client.as_str());
        let mut scopes = vec![Scope::Native];
        if installed && matches!(client.as_str(), "claude-code" | "codex") {
            scopes.push(Scope::wsl("Ubuntu-22.04"));
            if client.as_str() == "claude-code" {
                scopes.push(Scope::wsl("Debian"));
            }
        }
        clients.push(ClientStatus {
            client,
            installed,
            method: expected_method(client),
            scopes,
            configured: false,
            config_path: match client.as_str() {
                "claude-code" => Some("~/.claude/settings.json".to_owned()),
                "codex" => Some("~/.codex/config.toml".to_owned()),
                "opencode" => Some("~/.config/opencode/opencode.jsonc".to_owned()),
                _ => None,
            },
            menu_broken: false,
            command_line_only: false,
            last_known_scopes: Vec::new(),
            wsl_not_running_scopes: Vec::new(),
        });
    }

    Report {
        key_present: false,
        network: if scenario == Scenario::NoNetwork {
            NetworkState::Offline
        } else {
            NetworkState::Online
        },
        clients,
        outcomes: Vec::new(),
        backups: fake_backups(),
        issue: None,
        install_detection: InstallDetection::Supported,
    }
}

pub struct FakeCore {
    scenario: Scenario,
    status: Report,
    catalog: Catalog,
    stats: Rc<RefCell<FakeStats>>,
    status_issue: Option<Issue>,
    chats: Option<EarlierChats>,
    /// How many of the chats Codex has open, which nothing can change.
    open_chats: Rc<Cell<usize>>,
    /// The stored choice of models, and whether storing one works.
    choice: Rc<RefCell<ModelChoice>>,
    choice_fails: bool,
    /// Clients whose next writes fail, until the entry is taken away.
    failures: Failures,
    service: Option<FakeService>,
}

/// Signing in, and what is wrong with every key while the test says so.
type FakeService = (Arc<FakeSignIn>, Arc<Mutex<Option<ErrorCode>>>);

struct FakeValidator {
    catalog: Catalog,
    refused: Arc<Mutex<Option<ErrorCode>>>,
}

impl KeyValidator for FakeValidator {
    fn validate(&self, _: &ApiKey) -> Result<KeyValidation, Issue> {
        match *self.refused.lock().expect("fake answer") {
            Some(code) => Err(Issue::new(code)),
            None => Ok(KeyValidation {
                catalog: self.catalog.clone(),
                shared_catalog: Some(unbound(&self.catalog)),
                endpoint: None,
            }),
        }
    }
}

type Failures = Rc<RefCell<BTreeMap<&'static str, ErrorCode>>>;

impl FakeCore {
    pub fn new(scenario: Scenario) -> Self {
        Self::with_stats(scenario, Rc::new(RefCell::new(FakeStats::default())))
    }

    pub fn with_stats(scenario: Scenario, stats: Rc<RefCell<FakeStats>>) -> Self {
        Self {
            scenario,
            status: fake_status(scenario),
            catalog: fake_catalog(),
            stats,
            status_issue: None,
            chats: None,
            open_chats: Rc::default(),
            choice: Rc::default(),
            choice_fails: false,
            failures: Rc::default(),
            service: None,
        }
    }

    /// Sign in through the browser, and check keys in the background.
    pub fn with_sign_in(
        mut self,
        api: Arc<FakeSignIn>,
        refused: Arc<Mutex<Option<ErrorCode>>>,
    ) -> Self {
        self.service = Some((api, refused));
        self
    }

    pub fn with_failures(mut self, failures: Failures) -> Self {
        self.failures = failures;
        self
    }

    pub fn with_catalog(mut self, catalog: Catalog) -> Self {
        self.catalog = catalog;
        self
    }

    /// The choice of models as another part of Alloto may also change it.
    pub fn with_model_choice(mut self, choice: Rc<RefCell<ModelChoice>>) -> Self {
        self.choice = choice;
        self
    }

    pub fn with_unwritable_choice(mut self) -> Self {
        self.choice_fails = true;
        self
    }

    /// Codex chats from before Alloto, some of them open until the test says
    /// otherwise.
    pub fn with_earlier_chats(mut self, count: usize, open: Rc<Cell<usize>>) -> Self {
        self.chats = Some(EarlierChats {
            original: count,
            ..EarlierChats::default()
        });
        self.open_chats = open;
        self
    }

    /// Inject a report-level status issue, used to prove a refresh error stays
    /// visible beside a genuine restore result.
    pub fn with_status_issue(mut self, issue: Option<Issue>) -> Self {
        self.status_issue = issue;
        self
    }

    pub fn stats(&self) -> Rc<RefCell<FakeStats>> {
        self.stats.clone()
    }

    fn backup_for(target: &Target) -> Backup {
        let scope = match &target.scope {
            Scope::Native => "native".to_owned(),
            Scope::Wsl { distro } => format!("wsl-{distro}"),
        };
        Backup {
            reference: BackupRef {
                mutation_id: format!("backup-{}-{scope}", target.client.as_str()),
                target: target.clone(),
            },
            path: format!(
                "~/.alloto/backups/{}/{scope}/2026-12-19T10-12-00.bak",
                target.client.as_str()
            ),
            created_at: "2026-12-19 10:12".to_owned(),
        }
    }
}

impl CoreApi for FakeCore {
    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        let (_, refused) = self.service.as_ref()?;
        Some(Arc::new(FakeValidator {
            catalog: self.catalog.clone(),
            refused: refused.clone(),
        }))
    }

    fn sign_in(&self) -> Option<Arc<dyn SignInApi>> {
        let (api, _) = self.service.as_ref()?;
        Some(api.clone())
    }

    fn status(&self) -> Report {
        self.stats.borrow_mut().status_calls += 1;
        let mut status = self.status.clone();
        status.issue = self.status_issue.clone();
        let written = &self.stats.borrow().recorded_targets;
        for client in &mut status.clients {
            client.configured |= written.contains(&Target::native(client.client));
        }
        status
    }

    fn inspect_connection(
        &self,
        target: &Target,
    ) -> Result<alloto_core::setup::ConnectionCheck, ErrorCode> {
        use alloto_core::setup::{ConfigStatus, ConnectionCheck};
        if !target.scope.is_native() {
            return Err(ErrorCode::UnsupportedReplace);
        }
        Ok(ConnectionCheck {
            config: if self.stats.borrow().recorded_targets.contains(target) {
                ConfigStatus::Alloto
            } else {
                ConfigStatus::Missing
            },
            menu_broken: false,
            config_changed: false,
            login: alloto_core::setup::LoginStatus::NotChecked,
            overrides: Vec::new(),
            incomplete: false,
        })
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.stats.borrow_mut().fetch_calls += 1;
        match self.scenario {
            Scenario::NoNetwork => {
                Err(Issue::new(ErrorCode::Network).with_detail("simulated offline scenario"))
            }
            Scenario::InvalidKey => Err(Issue::new(ErrorCode::InvalidKey)),
            Scenario::NoModels => Err(Issue::new(ErrorCode::NoModels)),
            _ => {
                let value = key.expose().trim();
                if value.is_empty() || value.eq_ignore_ascii_case("invalid") {
                    Err(Issue::new(ErrorCode::InvalidKey))
                } else {
                    Ok(KeyValidation {
                        catalog: self.catalog.clone(),
                        shared_catalog: Some(unbound(&self.catalog)),
                        endpoint: None,
                    })
                }
            }
        }
    }

    fn configure(&mut self, _key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        let mut stats = self.stats.borrow_mut();
        stats.configure_calls += 1;
        stats.last_configure_catalog_model_ids = catalog
            .models
            .iter()
            .map(|model| model.id.clone())
            .collect();
        stats.last_configure_targets = targets.to_vec();

        if self.scenario == Scenario::RequestFailed
            || (self.scenario == Scenario::ActionRequestFailed
                && targets
                    .iter()
                    .any(|target| stats.recorded_targets.contains(target)))
        {
            // A request-level failure never fabricates per-target rows.
            return Report {
                key_present: true,
                network: self.status.network,
                clients: self.status.clients.clone(),
                outcomes: Vec::new(),
                backups: self.status.backups.clone(),
                issue: Some(
                    Issue::new(ErrorCode::PermissionDenied)
                        .with_detail("simulated request failure"),
                ),
                install_detection: self.status.install_detection,
            };
        }

        let outcomes = targets
            .iter()
            .map(|target| {
                let method = expected_method(target.client);
                let failure = match self.scenario {
                    Scenario::PartialFailure if target.client.as_str() == "codex" => {
                        Some(Issue::new(ErrorCode::PermissionDenied).with_file(
                            "~/.codex/config.toml",
                            None,
                        ))
                    }
                    Scenario::PartialFailure if target.client.as_str() == "kilo-code" => {
                        Some(
                            Issue::new(ErrorCode::InvalidConfig)
                                .with_file("~/Library/Application Support/Code/User/globalStorage/kilo.kilo-code/settings.json", Some(12)),
                        )
                    }
                    _ => self
                        .failures
                        .borrow()
                        .get(target.client.as_str())
                        .map(|code| Issue::new(*code)),
                };

                if let Some(issue) = failure {
                    return TargetOutcome {
                        target: target.clone(),
                        status: OutcomeStatus::Failed,
                        issue: Some(issue),
                        backup: None,
                        note: None,
                        can_undo: false,
                    };
                }

                let (status, backup) = match method {
                    ConfigureMethod::Automatic => {
                        (OutcomeStatus::Configured, Some(Self::backup_for(target)))
                    }
                    ConfigureMethod::AutomaticRestart => {
                        (OutcomeStatus::NeedsRestart, (target.client.as_str()!="cherry-studio").then(||Self::backup_for(target)))
                    }
                    ConfigureMethod::Confirm if target.client.as_str() == "zed" => (
                        OutcomeStatus::AwaitingConfirmation,
                        Some(Self::backup_for(target)),
                    ),
                    ConfigureMethod::Confirm => (OutcomeStatus::AwaitingConfirmation, None),
                    ConfigureMethod::Steps => (OutcomeStatus::ManualSteps, None),
                    ConfigureMethod::Unsupported => (OutcomeStatus::Failed, None),
                };

                let note = match &target.scope {
                    Scope::Native => None,
                    Scope::Wsl { distro } => Some(format!("WSL · {distro}")),
                };

                let can_undo = matches!(
                    status,
                    OutcomeStatus::Configured | OutcomeStatus::NeedsRestart
                ) || (status == OutcomeStatus::AwaitingConfirmation
                    && target.client.as_str() == "zed");
                if can_undo && !stats.recorded_targets.contains(target) {
                    stats.recorded_targets.push(target.clone());
                }
                TargetOutcome {
                    target: target.clone(),
                    status,
                    issue: None,
                    backup,
                    note,
                    can_undo,
                }
            })
            .collect();

        Report {
            key_present: true,
            network: self.status.network,
            clients: self.status.clients.clone(),
            outcomes,
            backups: self.status.backups.clone(),
            issue: None,
            install_detection: self.status.install_detection,
        }
    }

    fn earlier_chats(&self) -> Option<EarlierChats> {
        self.chats
    }

    fn sync_earlier_chats(
        &mut self,
        follow: Option<bool>,
        _catalog: Option<&alloto_core::models::Catalog>,
    ) -> Result<ChatSync, Issue> {
        self.stats.borrow_mut().chat_sync_calls += 1;
        let Some(chats) = self.chats.as_mut() else {
            return Ok(ChatSync::default());
        };
        chats.follow = follow.unwrap_or(chats.follow);
        let codex = Target::native(ClientId::from_static("codex"));
        let on = chats.follow && self.stats.borrow().recorded_targets.contains(&codex);
        let open = self.open_chats.get();
        let mut done = ChatSync::default();
        if on {
            done.waiting = open.min(chats.original);
            done.moved = chats.original - done.waiting;
        } else {
            done.waiting = open.min(chats.moved);
            done.restored = chats.moved - done.waiting;
        }
        chats.original = chats.original + done.restored - done.moved;
        chats.moved = chats.moved + done.moved - done.restored;
        Ok(done)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        // The preview answers with the same pure support policy as the setup
        // core for native clients. Its synthetic WSL scopes and unimplemented
        // clients stay inert in the preview: the fake may simulate a native
        // write, but never invents a supported WSL target off Windows (or a
        // supported unimplemented client).
        if matches!(target.scope, Scope::Wsl { .. }) {
            return false;
        }
        super::ordinary::setup_target_supported(target)
    }

    fn model_choice(&self) -> ModelChoice {
        self.choice.borrow().clone()
    }

    fn save_model_choice(&mut self, choice: &ModelChoice) -> Result<(), Issue> {
        if self.choice_fails {
            return Err(Issue::new(ErrorCode::PermissionDenied));
        }
        *self.choice.borrow_mut() = choice.clone();
        Ok(())
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::PREVIEW
    }

    fn sync_models(&mut self) -> Result<Option<String>, Issue> {
        self.stats.borrow_mut().sync_calls += 1;
        if self.scenario == Scenario::NoNetwork {
            // The fixed offline scenario has no service to answer it, so the
            // preview must fail the request rather than invent a sync time.
            return Err(Issue::new(ErrorCode::Network).with_detail("simulated offline scenario"));
        }
        Ok(Some("2026-12-19 10:20".to_owned()))
    }

    fn check_update(&mut self) -> Result<Option<String>, Issue> {
        self.stats.borrow_mut().update_calls += 1;
        if self.scenario == Scenario::NoNetwork {
            // Offline is a failed check, never "up to date".
            return Err(Issue::new(ErrorCode::Network).with_detail("simulated offline scenario"));
        }
        Ok(None)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        if self.scenario == Scenario::ActionRequestFailed {
            {
                let mut stats = self.stats.borrow_mut();
                stats.undo_calls += 1;
                stats.last_undo_backups = selection.backups.clone();
            }
            return Report {
                key_present: true,
                network: self.status.network,
                clients: self.status.clients.clone(),
                outcomes: Vec::new(),
                backups: self.status.backups.clone(),
                issue: Some(
                    Issue::new(ErrorCode::PermissionDenied)
                        .with_detail("simulated request failure"),
                ),
                install_detection: self.status.install_detection,
            };
        }
        let (effective_targets, exact_backups) = {
            let mut stats = self.stats.borrow_mut();
            stats.undo_calls += 1;
            stats.last_undo_backups = selection.backups.clone();
            if !selection.backups.is_empty() {
                let targets: Vec<Target> = selection
                    .backups
                    .iter()
                    .map(|backup| backup.target.clone())
                    .collect();
                stats.last_undo_targets = targets.clone();
                stats
                    .recorded_targets
                    .retain(|recorded| !targets.contains(recorded));
                (targets, selection.backups.clone())
            } else {
                let targets = if selection.all_recorded_changes {
                    stats.recorded_targets.clone()
                } else {
                    selection.targets.clone()
                };
                stats.last_undo_targets = targets.clone();
                if selection.all_recorded_changes {
                    stats.recorded_targets.clear();
                } else {
                    stats
                        .recorded_targets
                        .retain(|recorded| !targets.contains(recorded));
                }
                (targets, Vec::new())
            }
        };
        if !exact_backups.is_empty() {
            self.status
                .backups
                .retain(|backup| !exact_backups.contains(&backup.reference));
        }
        let failed = if selection.all_recorded_changes {
            let mut stats = self.stats.borrow_mut();
            let failed = stats
                .fail_next_restore
                .take()
                .filter(|t| effective_targets.contains(t));
            stats.recorded_targets.extend(failed.iter().cloned());
            failed
        } else {
            None
        };
        let outcomes = effective_targets
            .iter()
            .map(|target| TargetOutcome {
                target: target.clone(),
                status: if failed.as_ref() == Some(target) {
                    OutcomeStatus::Failed
                } else {
                    OutcomeStatus::Undone
                },
                issue: (failed.as_ref() == Some(target))
                    .then(|| Issue::new(ErrorCode::PermissionDenied)),
                backup: (target.client.as_str() != "cherry-studio")
                    .then(|| Self::backup_for(target)),
                note: None,
                can_undo: false,
            })
            .collect();

        Report {
            key_present: true,
            network: self.status.network,
            clients: self.status.clients.clone(),
            outcomes,
            backups: self.status.backups.clone(),
            issue: None,
            install_detection: self.status.install_detection,
        }
    }
}

/// A website and a service that answer a sign-in as the test says.
#[derive(Default)]
pub struct FakeSignIn {
    /// What the browser brings back; nothing when signing in cannot start.
    pub answers: Mutex<VecDeque<Result<(&'static str, &'static str), SignInProblem>>>,
    /// What the account can pay for, one answer for each time it is asked.
    /// The last one stays.
    pub accounts: Mutex<VecDeque<Result<Account, SignInProblem>>>,
    pub signed_out: Mutex<Vec<String>>,
    pub sign_out_fails: AtomicBool,
}

impl FakeSignIn {
    pub fn new(
        answers: impl IntoIterator<Item = Result<(&'static str, &'static str), SignInProblem>>,
        accounts: impl IntoIterator<Item = Result<Account, SignInProblem>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            accounts: Mutex::new(accounts.into_iter().collect()),
            ..Self::default()
        })
    }
}

struct FakeAttempt(Result<(&'static str, &'static str), SignInProblem>);

impl SignInAttempt for FakeAttempt {
    fn query(&self) -> String {
        "challenge=fake&state=fake&port=50000".to_owned()
    }

    fn finish(self: Box<Self>, _: &str, _: &AtomicBool) -> Result<SignedIn, SignInProblem> {
        self.0.map(|(key, email)| SignedIn {
            key: key.to_owned().into(),
            email: email.to_owned(),
        })
    }
}

impl SignInApi for FakeSignIn {
    fn start(&self) -> Result<Box<dyn SignInAttempt>, SignInProblem> {
        let answer = self.answers.lock().expect("fake answers").pop_front();
        Ok(Box::new(FakeAttempt(answer.ok_or(SignInProblem::Offline)?)))
    }

    fn account(&self, _: &ApiKey, _: bool) -> Result<Account, SignInProblem> {
        let mut accounts = self.accounts.lock().expect("fake accounts");
        let answer = accounts.front().copied().unwrap_or(Ok(Account::Ready));
        if accounts.len() > 1 {
            accounts.pop_front();
        }
        answer
    }

    fn sign_out(&self, key: &ApiKey) -> Result<(), SignInProblem> {
        if self
            .sign_out_fails
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(SignInProblem::Offline);
        }
        self.signed_out
            .lock()
            .expect("fake sign-outs")
            .push(key.expose().to_owned());
        Ok(())
    }
}

/// Programs that are open, and what was asked of them.
#[derive(Default)]
pub struct FakeApps {
    pub running: Mutex<Vec<DesktopApp>>,
    pub process_id: std::sync::atomic::AtomicU32,
    /// They ignore being asked to quit.
    pub stubborn: AtomicBool,
    pub log: Mutex<Vec<String>>,
}

impl FakeApps {
    pub fn running(apps: &[DesktopApp]) -> Arc<Self> {
        Arc::new(Self {
            running: Mutex::new(apps.to_vec()),
            ..Self::default()
        })
    }

    pub fn close(&self, app: DesktopApp) {
        self.running
            .lock()
            .expect("fake apps")
            .retain(|open| *open != app);
    }

    pub fn log(&self) -> Vec<String> {
        self.log.lock().expect("fake log").clone()
    }

    fn note(&self, what: &str, app: DesktopApp) {
        let mut log = self.log.lock().expect("fake log");
        log.push(format!("{what} {}", app.name()));
    }
}

impl AppControl for FakeApps {
    fn is_running(&self, app: DesktopApp) -> bool {
        self.running.lock().expect("fake apps").contains(&app)
    }

    fn running_ids(&self, app: DesktopApp) -> Option<Vec<u32>> {
        Some(if self.is_running(app) {
            vec![self.process_id.load(std::sync::atomic::Ordering::Relaxed)]
        } else {
            Vec::new()
        })
    }

    fn quit(&self, app: DesktopApp) -> bool {
        self.note("quit", app);
        if self.stubborn.load(std::sync::atomic::Ordering::Relaxed) {
            return false;
        }
        self.close(app);
        true
    }

    fn open(&self, app: DesktopApp) -> bool {
        self.note("open", app);
        self.running.lock().expect("fake apps").push(app);
        true
    }
}

/// Build a session already positioned on a screen for the preview example.
pub fn preview_session(scenario: Scenario, screen: Screen, setting: LanguageSetting) -> UiSession {
    let core = FakeCore::new(scenario);
    // No preferences store is attached: an in-memory synthetic value would
    // look saved and survive only until the process exits. The preview keeps
    // both switches off and disabled, exactly like the unwired launch.
    let mut session = UiSession::new(Box::new(core), detect_system_language());
    session.set_language_setting(setting);
    session.mark_preview(scenario == Scenario::NoNetwork);

    if screen != Screen::Key {
        let validated = session.use_demo_token().is_ok();
        if validated {
            if screen == Screen::Steps {
                session.open_steps(ClientId::from_static("cursor"));
            } else {
                session.set_screen(screen);
            }
        }
    }

    session
}
