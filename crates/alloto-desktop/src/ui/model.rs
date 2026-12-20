//! Pure UI state machine for the D2 trial.
//!
//! This module intentionally has no GPUI types. It is exercised directly by
//! integration tests and by the GPUI view, so the transitions can be checked
//! without opening a window.

use std::collections::BTreeSet;

use super::contract::{
    ApiKey, Capabilities, Catalog, ClientId, ClientStatus, CoreApi, Issue, Report, Scope,
    Selection, Target,
};
use super::copy::{Copy, ErrorText, Language, LanguageSetting};
use super::credentials::{
    CredentialApi, CredentialAvailability, CredentialJob, CredentialOutcome, KEY_MASK,
    KeyEditError, KeyEntry, KeyEntryStatus,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Screen {
    Key,
    Clients,
    Results,
    Steps,
    Settings,
}

impl Screen {
    pub const ALL: [Screen; 5] = [
        Screen::Key,
        Screen::Clients,
        Screen::Results,
        Screen::Steps,
        Screen::Settings,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Clients => "clients",
            Self::Results => "results",
            Self::Steps => "steps",
            Self::Settings => "settings",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|screen| screen.name() == value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyState {
    Missing,
    Ready,
    Validating,
    Valid,
    Invalid(Issue),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateState {
    Idle,
    Checking,
    UpToDate,
    Available(String),
    Failed(Issue),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsState {
    pub sync_new_models: bool,
    pub auto_update: bool,
    pub update: UpdateState,
    pub last_sync: Option<String>,
    pub notice: Option<String>,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            sync_new_models: true,
            auto_update: true,
            update: UpdateState::Idle,
            last_sync: None,
            notice: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiState {
    pub screen: Screen,
    pub language_setting: LanguageSetting,
    pub system_language: Language,
    pub language: Language,
    pub key_input: String,
    pub key_state: KeyState,
    pub catalog: Option<Catalog>,
    pub status: Report,
    pub results: Option<Report>,
    pub selected: BTreeSet<Target>,
    pub show_uninstalled: bool,
    pub steps_focus: Option<ClientId>,
    pub settings: SettingsState,
    pub notice: Option<String>,
    /// True for any preview session. The preview is a fake-data slice.
    pub simulated: bool,
    /// The fixed offline preview scenario, which must explain itself instead of
    /// asking the user to reach a real endpoint or retry a network operation.
    pub simulated_offline: bool,
}

pub struct UiSession {
    pub state: UiState,
    key: Option<ApiKey>,
    key_entry: Option<KeyEntry>,
    core: Box<dyn CoreApi>,
}

impl UiSession {
    pub fn new(core: Box<dyn CoreApi>, system_language: Language) -> Self {
        let status = core.status();
        let language_setting = LanguageSetting::System;
        let language = language_setting.resolve(system_language);
        let mut state = UiState {
            screen: Screen::Key,
            language_setting,
            system_language,
            language,
            key_input: String::new(),
            key_state: KeyState::Missing,
            catalog: None,
            status,
            results: None,
            selected: BTreeSet::new(),
            show_uninstalled: false,
            steps_focus: None,
            settings: SettingsState::default(),
            notice: None,
            simulated: false,
            simulated_offline: false,
        };
        state.key_state = KeyState::Missing;
        Self {
            state,
            key: None,
            key_entry: None,
            core,
        }
    }

    /// Attach the explicit Key entry lifecycle. The ordinary launch uses this
    /// with the platform credential API; preview sessions deliberately do not.
    pub fn with_key_entry(mut self, api: std::sync::Arc<dyn CredentialApi>) -> Self {
        self.key_entry = Some(KeyEntry::new(api));
        self
    }

    pub fn copy(&self) -> Copy {
        Copy::new(self.state.language)
    }

    /// What the current core can actually do. The view disables every action
    /// this does not allow and says why.
    pub fn capabilities(&self) -> Capabilities {
        self.core.capabilities()
    }

    pub fn set_screen(&mut self, screen: Screen) {
        self.state.screen = screen;
        self.state.notice = None;
    }

    pub fn set_language_setting(&mut self, setting: LanguageSetting) {
        self.state.language_setting = setting;
        self.state.language = setting.resolve(self.state.system_language);
    }

    /// Mark this session as the fake preview. The view must not accept a real
    /// key, so this is set by the preview constructor, not by UI input.
    pub fn mark_preview(&mut self, offline: bool) {
        self.state.simulated = true;
        self.state.simulated_offline = offline;
    }

    /// Test-only seam for the pure preview state tests. The preview never calls
    /// it; its only key path is the fixed demo token below. The ordinary Key
    /// screen uses the explicit credential lifecycle instead.
    #[cfg(test)]
    pub fn set_test_key_input(&mut self, value: impl Into<String>) {
        self.state.key_input = value.into();
        self.state.key_state = if self.state.key_input.trim().is_empty() {
            KeyState::Missing
        } else {
            KeyState::Ready
        };
    }

    pub fn use_demo_token(&mut self) -> Result<(), Issue> {
        if !self.capabilities().demo_token {
            // The ordinary launch never takes this path. Returning an error
            // keeps a future wiring mistake from producing a demo success.
            return Err(Issue::new(super::contract::ErrorCode::UnsupportedReplace));
        }
        if self.key.is_some() && self.state.catalog.is_some() {
            self.state.key_state = KeyState::Valid;
            self.state.screen = Screen::Clients;
            self.state.notice = None;
            return Ok(());
        }
        self.state.key_input = super::mock::DEMO_TOKEN.to_owned();
        self.state.key_state = KeyState::Ready;
        self.submit_key()
    }

    pub fn error_text(&self, issue: &Issue) -> ErrorText {
        if self.state.simulated {
            match issue.code {
                super::contract::ErrorCode::Network => {
                    return self.copy().simulated_offline_guidance();
                }
                super::contract::ErrorCode::InvalidKey => {
                    return self.copy().simulated_invalid_token_guidance();
                }
                super::contract::ErrorCode::NoModels => {
                    return self.copy().simulated_no_models_guidance();
                }
                _ => {}
            }
        }
        self.copy().error(issue)
    }

    pub fn network_guidance_text(&self) -> &'static str {
        if self.state.simulated_offline {
            self.copy().simulated_offline_guidance_text()
        } else {
            self.copy().network_guidance()
        }
    }

    pub fn masked_key(&self) -> Option<String> {
        if let Some(mask) = self.key_entry_mask() {
            return Some(mask.to_owned());
        }
        self.key.as_ref().map(ApiKey::masked)
    }

    /// The raw key is only exposed to the copy button on the manual-steps
    /// screen for the fixed preview token. A Key saved through the explicit
    /// credential lifecycle is never returned here, so the Steps screen cannot
    /// reveal or copy a real value.
    pub fn key_for_copy(&self) -> Option<&str> {
        self.key.as_ref().map(ApiKey::expose)
    }

    pub fn key_entry_enabled(&self) -> bool {
        self.key_entry.is_some()
    }

    pub fn key_entry_availability(&self) -> Option<CredentialAvailability> {
        self.key_entry.as_ref().map(KeyEntry::availability)
    }

    pub fn key_entry_status(&self) -> Option<&KeyEntryStatus> {
        self.key_entry.as_ref().map(KeyEntry::status)
    }

    pub fn key_entry_can_input(&self) -> bool {
        self.key_entry
            .as_ref()
            .is_some_and(KeyEntry::can_accept_input)
    }

    pub fn key_entry_has_draft(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::has_draft)
    }

    pub fn key_entry_has_active(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::has_active)
    }

    pub fn key_entry_is_pending(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::is_pending)
    }

    pub fn key_entry_accepts_edits(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::accepts_edits)
    }

    pub fn key_entry_is_saving(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::is_saving)
    }

    pub fn key_entry_mask(&self) -> Option<&'static str> {
        self.key_entry.as_ref().and_then(KeyEntry::mask)
    }

    pub fn append_key_text(&mut self, text: &str) {
        if let Some(entry) = &mut self.key_entry {
            let _ = entry.append_text(text);
        }
    }

    pub fn backspace_key(&mut self) {
        if let Some(entry) = &mut self.key_entry {
            entry.backspace();
        }
    }

    pub fn paste_key_text(&mut self, text: &str) -> Result<(), KeyEditError> {
        match &mut self.key_entry {
            Some(entry) => entry.paste_text(text),
            None => Err(KeyEditError::Invalid(alloto_credentials::KeyIssue::Empty)),
        }
    }

    pub fn clear_key_draft(&mut self) {
        if let Some(entry) = &mut self.key_entry {
            entry.clear_draft();
        }
    }

    pub fn begin_key_load(&mut self) -> Option<CredentialJob> {
        self.key_entry.as_mut().and_then(KeyEntry::begin_load)
    }

    pub fn begin_key_save(&mut self) -> Option<CredentialJob> {
        self.key_entry.as_mut().and_then(KeyEntry::begin_save)
    }

    /// Apply a background result. Returns false when a newer request or edit
    /// made it stale.
    pub fn apply_key_outcome(&mut self, outcome: CredentialOutcome) -> bool {
        self.key_entry
            .as_mut()
            .is_some_and(|entry| entry.apply(outcome))
    }

    /// Validate the key with exactly one `fetch_models` call and reuse the
    /// returned catalog for all later configuration in this session.
    pub fn submit_key(&mut self) -> Result<(), Issue> {
        let trimmed = self.state.key_input.trim().to_owned();
        if trimmed.is_empty() {
            if self.key.is_some() {
                self.state.key_state = KeyState::Valid;
                self.state.screen = Screen::Clients;
                return Ok(());
            }
            self.state.key_state = KeyState::Missing;
            return Err(Issue::new(super::contract::ErrorCode::InvalidKey));
        }

        let candidate = ApiKey::new(trimmed);
        self.state.key_state = KeyState::Validating;
        match self.core.fetch_models(&candidate) {
            Ok(catalog) => {
                self.state.catalog = Some(catalog);
                self.state.key_state = KeyState::Valid;
                self.state.key_input.clear();
                self.key = Some(candidate);
                self.init_selection_from_status();
                self.state.screen = Screen::Clients;
                self.state.notice = None;
                Ok(())
            }
            Err(issue) => {
                self.state.key_state = KeyState::Invalid(issue.clone());
                Err(issue)
            }
        }
    }

    fn init_selection_from_status(&mut self) {
        self.state.selected.clear();
        for client in self
            .state
            .status
            .clients
            .iter()
            .filter(|client| client.installed)
        {
            for scope in &client.scopes {
                self.state.selected.insert(Target {
                    client: client.client,
                    scope: scope.clone(),
                });
            }
        }
    }

    pub fn installed_clients(&self) -> Vec<&ClientStatus> {
        self.state
            .status
            .clients
            .iter()
            .filter(|client| client.installed)
            .collect()
    }

    pub fn uninstalled_clients(&self) -> Vec<&ClientStatus> {
        self.state
            .status
            .clients
            .iter()
            .filter(|client| !client.installed)
            .collect()
    }

    pub fn visible_clients(&self) -> Vec<&ClientStatus> {
        self.state
            .status
            .clients
            .iter()
            .filter(|client| client.installed || self.state.show_uninstalled)
            .collect()
    }

    pub fn uninstalled_count(&self) -> usize {
        self.state
            .status
            .clients
            .iter()
            .filter(|client| !client.installed)
            .count()
    }

    pub fn toggle_uninstalled(&mut self) {
        self.state.show_uninstalled = !self.state.show_uninstalled;
    }

    pub fn status_for(&self, client: ClientId) -> Option<&ClientStatus> {
        self.state
            .status
            .clients
            .iter()
            .find(|status| status.client == client)
    }

    pub fn is_client_selected(&self, client: ClientId) -> bool {
        self.state
            .selected
            .iter()
            .any(|target| target.client == client)
    }

    pub fn is_scope_selected(&self, target: &Target) -> bool {
        self.state.selected.contains(target)
    }

    pub fn toggle_client(&mut self, client: ClientId) {
        if self.is_client_selected(client) {
            self.state.selected.retain(|target| target.client != client);
            return;
        }
        let scopes = self
            .status_for(client)
            .filter(|status| status.installed)
            .map(|status| status.scopes.clone())
            .unwrap_or_default();
        for scope in scopes {
            self.state.selected.insert(Target { client, scope });
        }
    }

    pub fn toggle_scope(&mut self, target: Target) {
        if !self.state.selected.remove(&target) {
            self.state.selected.insert(target);
        }
    }

    pub fn clear_selection(&mut self) {
        self.state.selected.clear();
    }

    pub fn select_all_installed(&mut self) {
        self.init_selection_from_status();
    }

    pub fn selected_targets(&self) -> Vec<Target> {
        self.state.selected.iter().cloned().collect()
    }

    pub fn selected_target_count(&self) -> usize {
        self.state.selected.len()
    }

    pub fn configure(&mut self) -> Option<&Report> {
        if !self.capabilities().configure {
            self.state.notice = Some(self.copy().configure_unavailable_guidance().to_owned());
            return None;
        }
        let (Some(key), Some(catalog)) = (self.key.as_ref(), self.state.catalog.as_ref()) else {
            self.state.notice = Some(self.copy().no_key_guidance().to_owned());
            return None;
        };
        let targets = self.selected_targets();
        if targets.is_empty() {
            self.state.notice = Some(self.copy().no_selection_guidance().to_owned());
            return None;
        }

        let mut report = self.core.configure(key, catalog, &targets);
        // One row per client + scope keeps the summary and the detail equal.
        report.dedupe_outcomes();
        self.state.results = Some(report);
        self.state.screen = Screen::Results;
        self.state.notice = None;
        self.state.results.as_ref()
    }

    pub fn open_steps(&mut self, client: ClientId) {
        self.state.steps_focus = Some(client);
        self.state.screen = Screen::Steps;
        self.state.notice = None;
    }

    pub fn retry_target(&mut self, target: Target) {
        if !self.capabilities().configure {
            self.state.notice = Some(self.copy().configure_unavailable_guidance().to_owned());
            return;
        }
        let (Some(key), Some(catalog)) = (self.key.as_ref(), self.state.catalog.as_ref()) else {
            self.state.notice = Some(self.copy().no_key_guidance().to_owned());
            return;
        };
        let mut report = self.core.configure(key, catalog, &[target]);
        report.dedupe_outcomes();
        let issue = report.issue.clone();
        if let Some(results) = self.state.results.as_mut() {
            results.replace_outcomes(report);
        } else {
            self.state.results = Some(report);
        }
        // A request-level failure keeps every existing row and is shown once.
        self.state.notice = issue.map(|issue| self.copy().error(&issue).combined());
    }

    pub fn back_to_results(&mut self) {
        self.state.screen = Screen::Results;
        self.state.notice = None;
    }

    pub fn back_to_clients(&mut self) {
        self.state.screen = Screen::Clients;
        self.state.notice = None;
    }

    pub fn undo_target(&mut self, target: Target) {
        if !self.capabilities().undo {
            self.state.notice = Some(self.copy().undo_unavailable_guidance().to_owned());
            return;
        }
        let report = self.core.undo(Selection::new([target.clone()]));
        let issue = report.issue.clone();
        let undone = report
            .outcome_for(&target)
            .filter(|outcome| outcome.status == super::contract::OutcomeStatus::Undone)
            .cloned();
        let changed = undone.is_some();
        if let Some(results) = self.state.results.as_mut() {
            // A single undo changes only the target the adapter explicitly
            // reported as undone; every other row keeps its status.
            if let Some(outcome) = undone {
                let mut replacement = report;
                replacement.outcomes = vec![outcome];
                results.replace_outcomes(replacement);
            }
        } else if let Some(outcome) = undone {
            let mut replacement = report;
            replacement.outcomes = vec![outcome];
            self.state.results = Some(replacement);
        }
        // A request-level failure changes no row and is shown once. A success
        // is claimed only when the adapter explicitly reported this target as
        // undone.
        self.state.notice = match issue {
            Some(issue) => Some(self.copy().error(&issue).combined()),
            None if changed => Some(self.copy().undo_next_step().to_owned()),
            None => Some(self.copy().undo_nothing_changed().to_owned()),
        };
    }

    pub fn undo_all(&mut self) {
        if !self.capabilities().undo {
            self.state.notice = Some(self.copy().undo_unavailable_guidance().to_owned());
            return;
        }
        // D1's `undo --all` means every recorded change, not only the rows
        // currently rendered. The adapter owns that lookup.
        let report = self.core.undo(Selection::all_recorded());
        let issue = report.issue.clone();
        if let Some(results) = self.state.results.as_mut() {
            results.replace_outcomes(report);
        } else {
            self.state.results = Some(report);
        }
        self.state.notice = match issue {
            Some(issue) => Some(self.copy().error(&issue).combined()),
            None => Some(self.copy().undo_note().to_owned()),
        };
    }

    pub fn refresh_status(&mut self) {
        let previous = self.state.selected.clone();
        self.state.status = self.core.status();
        let available: BTreeSet<Target> = self
            .state
            .status
            .clients
            .iter()
            .filter(|client| client.installed)
            .flat_map(|client| {
                client.scopes.iter().map(move |scope| Target {
                    client: client.client,
                    scope: scope.clone(),
                })
            })
            .collect();
        self.state.selected = previous
            .into_iter()
            .filter(|target| available.contains(target))
            .collect();
    }

    pub fn request_restart(&mut self, client: ClientId) {
        self.state.notice = Some(format!(
            "{}：{}",
            self.copy().client_name(client),
            self.copy().restart_note()
        ));
    }

    pub fn request_cherry_confirmation(&mut self) {
        self.state.notice = Some(self.copy().cherry_note().to_owned());
    }

    pub fn check_for_updates(&mut self) {
        if !self.capabilities().check_updates {
            self.state.settings.notice = Some(self.copy().update_unavailable_guidance().to_owned());
            return;
        }
        self.state.settings.update = UpdateState::Checking;
        self.state.settings.update = match self.core.check_update() {
            Ok(None) => UpdateState::UpToDate,
            Ok(Some(version)) => UpdateState::Available(version),
            Err(issue) => UpdateState::Failed(issue),
        };
        self.state.settings.notice = Some(self.copy().update_state(&self.state.settings.update));
    }

    pub fn sync_models_now(&mut self) {
        if !self.capabilities().sync_models {
            self.state.settings.notice = Some(self.copy().sync_unavailable_guidance().to_owned());
            return;
        }
        match self.core.sync_models() {
            Ok(last_sync) => {
                self.state.settings.last_sync = last_sync;
                self.state.settings.notice = Some(
                    self.copy()
                        .settings_sync_last(self.state.settings.last_sync.as_deref()),
                );
            }
            Err(_) => {
                self.state.settings.notice =
                    Some(self.copy().sync_unavailable_guidance().to_owned());
            }
        }
    }

    pub fn toggle_sync_new_models(&mut self) {
        self.state.settings.sync_new_models = !self.state.settings.sync_new_models;
    }

    pub fn toggle_auto_update(&mut self) {
        self.state.settings.auto_update = !self.state.settings.auto_update;
    }

    pub fn set_steps_focus(&mut self, client: ClientId) {
        self.state.steps_focus = Some(client);
    }

    /// Warnings required on both the list and results screens.
    pub fn visible_warnings(&self) -> Vec<String> {
        let copy = self.copy();
        let clients: Vec<ClientId> = match self.state.screen {
            Screen::Clients => self
                .visible_clients()
                .into_iter()
                .map(|status| status.client)
                .collect(),
            Screen::Results => self
                .state
                .results
                .as_ref()
                .map(|report| {
                    report
                        .outcomes
                        .iter()
                        .map(|outcome| outcome.target.client)
                        .filter(|client| matches!(client.as_str(), "claude-desktop" | "codex"))
                        .collect()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let mut warnings = Vec::new();
        for client in clients {
            if let Some(warning) = copy.client_warning(client)
                && !warnings.contains(&warning)
            {
                warnings.push(warning);
            }
        }
        warnings
    }

    /// A plain-text view of the current screen. The GPUI view uses the same
    /// copy methods; tests use this snapshot to assert guidance is present.
    pub fn text_snapshot(&self) -> Vec<String> {
        let copy = self.copy();
        let capabilities = self.capabilities();
        let mut lines = vec![
            format!("Alloto — {}", copy.screen_title(self.state.screen)),
            copy.screen_subtitle(self.state.screen).to_owned(),
        ];
        if self.state.simulated {
            lines.push(copy.demo_data_badge().to_owned());
        }
        if self.state.screen != Screen::Results {
            lines.extend(self.visible_warnings());
        }
        if self.state.status.network == super::contract::NetworkState::Offline {
            lines.push(self.network_guidance_text().to_owned());
        }

        match self.state.screen {
            Screen::Key => {
                lines.push(copy.key_heading().to_owned());
                if self.key_entry_enabled() {
                    let availability = self
                        .key_entry_availability()
                        .unwrap_or(CredentialAvailability::Unavailable);
                    lines.push(copy.key_entry_guidance().to_owned());
                    lines.push(copy.key_entry_storage_note(availability).to_owned());
                    lines.push(copy.key_entry_status_text(
                        self.key_entry_status().unwrap_or(&KeyEntryStatus::Idle),
                        self.key_entry_has_draft(),
                        self.key_entry_has_active(),
                        availability,
                    ));
                    if self.key_entry_mask().is_some() {
                        lines.push(format!("{}: {KEY_MASK}", copy.key_label()));
                    }
                } else {
                    if capabilities.demo_token {
                        lines.push(copy.key_guidance().to_owned());
                        lines.push(copy.key_validation_note().to_owned());
                    } else {
                        lines.push(copy.key_unavailable_guidance().to_owned());
                    }
                    lines.push(copy.key_storage_note().to_owned());
                    if self.key.is_none() && capabilities.demo_token {
                        lines.push(copy.no_key_guidance().to_owned());
                    }
                }
                if matches!(self.state.key_state, KeyState::Validating) {
                    lines.push(copy.text("正在验证…", "Validating…").to_owned());
                }
                if let KeyState::Invalid(issue) = &self.state.key_state {
                    let error = self.error_text(issue);
                    lines.push(error.title);
                    lines.push(error.guidance);
                }
            }
            Screen::Clients => {
                if self.installed_clients().is_empty() {
                    if self.state.status.install_detection
                        == super::contract::InstallDetection::Unsupported
                    {
                        lines.push(copy.clients_no_detection_title().to_owned());
                        lines.push(copy.clients_no_detection_guidance().to_owned());
                    } else {
                        lines.push(copy.clients_empty_title().to_owned());
                        lines.push(copy.clients_empty_guidance().to_owned());
                    }
                } else {
                    lines.push(copy.installed_heading().to_owned());
                    for status in self.installed_clients() {
                        lines.push(copy.client_name(status.client).to_owned());
                    }
                }
                if !self.state.show_uninstalled {
                    lines.push(copy.uninstalled_summary(self.uninstalled_count()));
                    lines.push(copy.uninstalled_disclosure(self.uninstalled_count()));
                } else {
                    lines.push(copy.uninstalled_heading().to_owned());
                    for status in self.uninstalled_clients() {
                        lines.push(format!(
                            "{} — {}",
                            copy.client_name(status.client),
                            copy.no_install_evidence()
                        ));
                    }
                }
                if self.state.status.install_detection == super::contract::InstallDetection::Partial
                {
                    lines.push(copy.clients_partial_title().to_owned());
                    lines.push(copy.clients_partial_guidance().to_owned());
                }
                lines.push(copy.selection_summary(
                    self.selected_target_count(),
                    self.installed_clients().len(),
                ));
                if self.selected_target_count() == 0 {
                    lines.push(copy.no_selection_guidance().to_owned());
                }
                if self.state.key_state != KeyState::Valid && capabilities.demo_token {
                    lines.push(copy.no_key_guidance().to_owned());
                }
                if self.key_entry_enabled() && self.masked_key().is_none() {
                    lines.push(copy.key_entry_missing_guidance().to_owned());
                }
                if !capabilities.configure {
                    lines.push(copy.configure_unavailable_guidance().to_owned());
                }
            }
            Screen::Results => {
                if let Some(report) = &self.state.results {
                    if let Some(issue) = &report.issue {
                        let error = self.error_text(issue);
                        lines.push(error.title);
                        lines.push(error.guidance);
                    }
                    lines.push(copy.results_summary(&report.stats()));
                    for outcome in &report.outcomes {
                        lines.push(format!(
                            "{} — {}",
                            copy.client_name(outcome.target.client),
                            copy.result_status(outcome.status)
                        ));
                        lines.push(copy.result_next_step(outcome));
                        if let Some(warning) = copy.client_warning(outcome.target.client) {
                            lines.push(warning);
                        }
                    }
                    lines.push(copy.undo_note().to_owned());
                } else {
                    lines.push(copy.results_empty_title().to_owned());
                    lines.push(copy.results_empty_guidance().to_owned());
                    if !capabilities.configure {
                        lines.push(copy.configure_unavailable_guidance().to_owned());
                    } else if self.key.is_none() {
                        lines.push(copy.no_key_guidance().to_owned());
                    }
                    if self.key_entry_enabled() && self.masked_key().is_none() {
                        lines.push(copy.key_entry_missing_guidance().to_owned());
                    }
                }
            }
            Screen::Steps => {
                lines.push(copy.steps_intro().to_owned());
                if self.key.is_none() {
                    if self.key_entry_enabled() {
                        lines.push(if self.masked_key().is_none() {
                            copy.key_entry_missing_guidance().to_owned()
                        } else {
                            copy.key_entry_steps_deferred().to_owned()
                        });
                    } else {
                        lines.push(if capabilities.demo_token {
                            copy.steps_no_key().to_owned()
                        } else {
                            copy.key_unavailable_guidance().to_owned()
                        });
                    }
                } else {
                    lines.push(format!(
                        "{}: {}",
                        copy.base_url_label(),
                        super::model::STEPS_BASE_URL
                    ));
                    if let Some(model) = self
                        .state
                        .catalog
                        .as_ref()
                        .and_then(|catalog| catalog.first_model_id())
                    {
                        lines.push(format!("{}: {model}", copy.model_label()));
                    }
                    lines.extend(copy.cursor_steps().into_iter().map(str::to_owned));
                    lines.extend(copy.cline_steps().into_iter().map(str::to_owned));
                }
            }
            Screen::Settings => {
                lines.push(copy.settings_key_heading().to_owned());
                lines.push(if self.masked_key().is_some() {
                    copy.settings_key_present().to_owned()
                } else if self.key_entry_enabled() {
                    copy.key_entry_missing_guidance().to_owned()
                } else {
                    copy.settings_key_missing().to_owned()
                });
                lines.push(copy.settings_sync_heading().to_owned());
                lines.push(if capabilities.sync_models {
                    copy.settings_sync_note().to_owned()
                } else {
                    copy.sync_unavailable_guidance().to_owned()
                });
                lines.push(copy.settings_sync_last(self.state.settings.last_sync.as_deref()));
                lines.push(copy.settings_update_heading().to_owned());
                lines.push(if capabilities.check_updates {
                    copy.settings_update_note().to_owned()
                } else {
                    copy.update_unavailable_guidance().to_owned()
                });
                lines.push(copy.update_state(&self.state.settings.update));
                lines.push(copy.settings_backup_heading().to_owned());
                if self.state.status.backups.is_empty() {
                    lines.push(copy.backup_empty().to_owned());
                } else {
                    for backup in &self.state.status.backups {
                        lines.push(format!(
                            "{} · {}",
                            backup.client.as_str(),
                            backup.created_at
                        ));
                    }
                }
                lines.push(copy.settings_language_heading().to_owned());
                lines.push(copy.language_current(self.state.language));
                lines.push(copy.settings_about_heading().to_owned());
                lines.extend(copy.about_lines().into_iter().map(str::to_owned));
            }
        }

        if let Some(notice) = &self.state.notice {
            lines.push(notice.clone());
        }
        lines
    }
}

pub const STEPS_BASE_URL: &str = "https://api.example.invalid/v1";

/// Scopes a result row can show, flattened and de-duplicated for rendering.
pub fn scope_chips(status: &ClientStatus) -> Vec<Scope> {
    status.scopes.clone()
}
