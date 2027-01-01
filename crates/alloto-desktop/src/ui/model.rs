//! Pure UI state machine for the D2 trial.
//!
//! This module intentionally has no GPUI types. It is exercised directly by
//! integration tests and by the GPUI view, so the transitions can be checked
//! without opening a window.

mod apps;
mod inspection;
mod menus;
mod sign_in;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use alloto_core::models as model_api;
use alloto_core::setup::{IssueReason, client_menu};

use super::contract::{
    ApiKey, AvailableUpdate, Backup, Capabilities, Catalog, ClientId, ClientStatus,
    ConfigureMethod, CoreApi, DesktopApp, EarlierChats, Issue, KeyValidation, NetworkState,
    OutcomeStatus, Report, Scope, Selection, StagedUpdate, Target, TargetOutcome,
    UpdateAvailability, UpdateBackend, UpdateCheck, UpdateProgress, ValidatedEndpoint,
};
use super::copy::{ButtonLabel, Copy, CopyPlatform, ErrorText, Language, LanguageSetting};
use super::credentials::{
    CredentialApi, CredentialAvailability, CredentialJob, CredentialOutcome, KEY_MASK,
    KeyEditError, KeyEntry, KeyEntryStatus, KeyValidationJob, KeyValidationOutcome,
};
use super::preferences::{LoadedPreferences, PreferenceApi, PreferenceError, SettingsChanges};

pub use apps::{AppRow, Change, Review};
pub use menus::{MenuRow, ModelGroup, ModelKind, ModelRow};
pub use sign_in::{AccountJob, AfterAccount, AfterSignIn, SignInNotice, SignInStage, website_page};

/// Stable registry id of DeepSeek Harness.
pub const DSH_CLIENT_ID: &str = "deepseek-harness";

/// The model new DeepSeek Harness sessions use when the account offers it.
/// The adapter falls back to the first model in the catalog when it does not.
pub const DSH_PREFERRED_MODEL: &str = "deepseek-v4.1-flash";

/// The default model a DeepSeek Harness write chooses from the catalog: the
/// preferred model when present, otherwise the first one.
fn dsh_default_from<'a>(models: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut first = None;
    for model in models {
        if model == DSH_PREFERRED_MODEL {
            return Some(model.to_owned());
        }
        if first.is_none() {
            first = Some(model.to_owned());
        }
    }
    first
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Screen {
    Key,
    /// The client list. A write shows its result in the same rows.
    Clients,
    /// Which models the clients list.
    Models,
    Steps,
    Settings,
}

impl Screen {
    pub const ALL: [Screen; 5] = [
        Screen::Key,
        Screen::Clients,
        Screen::Models,
        Screen::Steps,
        Screen::Settings,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Clients => "clients",
            Self::Models => "models",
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

/// How a line of status text is meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Quiet,
    Good,
    Warn,
    Bad,
}

/// What a client row shows for one scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowState {
    NotWritten,
    Written,
    NeedsRestart,
    NeedsConfirmation,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateState {
    Idle,
    /// This build has no trusted update helper. This is not a request failure
    /// and must never be painted as one.
    Unavailable,
    Checking,
    UpToDate,
    /// Newer releases exist, but none runs on this host.
    NoCompatibleRelease,
    Available(String),
    /// An explicit confirmed download is running. Progress is bounded by the
    /// signed total and resets (never overflows) on a retry.
    Downloading {
        version: String,
        progress: UpdateProgress,
    },
    /// Verified bytes are staged for the user's explicit restart.
    Staged(String),
    /// The user asked to restart into the staged update. Nothing starts by
    /// itself.
    Restarting,
    /// The backend accepted the restart request. This is not proof that the
    /// new release is running; it applies only after the app restarts.
    RestartRequested,
    Failed(Issue),
}

/// Which step an explicit Retry should repeat. Only the failed step is retried;
/// a failed check never silently downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateRetry {
    Check,
    Download,
    Restart,
}

/// What a background update call was asked to do. The attempt identity names
/// one specific job, not just the kind of step: a late result or progress
/// report from an earlier job carrying the same kind is still stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateStep {
    Check,
    Download,
    Restart,
}

/// The outcome of one explicit Settings restore, keyed to the exact backup
/// that was selected. The list may already have refreshed by the time the
/// message is painted, so the feedback carries its own copy of the reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupRestoreFeedback {
    pub backup: Backup,
    pub restored: bool,
    pub message: String,
}

/// Only a complete restore permits automatic sign-out. A restored native
/// Codex row can still have busy chats, even when another row failed.
#[derive(Default)]
pub struct BulkRestore {
    pub complete: bool,
    pub restored_codex: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsState {
    pub sync_new_models: bool,
    pub auto_update: bool,
    /// Remember the API key on this device. This is the user's saved choice;
    /// the key itself is never part of the preferences record.
    pub remember_key: bool,
    pub update: UpdateState,
    pub last_sync: Option<String>,
    pub notice: Option<String>,
    /// The latest exact-backup restore result. It is separate from `notice` so
    /// a later sync/update message cannot hide a genuine restore or refresh
    /// error.
    pub restore: Option<BackupRestoreFeedback>,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            // A switch that has not been loaded from a durable store must not
            // look enabled. The ordinary launch keeps both off and disabled.
            sync_new_models: false,
            auto_update: false,
            remember_key: false,
            update: UpdateState::Idle,
            last_sync: None,
            notice: None,
            restore: None,
        }
    }
}

/// One value the manual Cursor/Cline steps can copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualField {
    BaseUrl,
    Key,
    Model,
}

impl ManualField {
    pub const ALL: [Self; 3] = [Self::BaseUrl, Self::Key, Self::Model];
}

/// The three values copied from the manual setup screen. Only the non-secret
/// address and model are ever produced; the key is not stored here.
#[derive(Clone, PartialEq, Eq)]
pub struct ManualConfig {
    base_url: String,
    model: String,
}

impl std::fmt::Debug for ManualConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManualConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .finish()
    }
}

impl ManualConfig {
    pub fn value(&self, field: ManualField) -> &str {
        match field {
            ManualField::BaseUrl => &self.base_url,
            // A key never leaves the credential lifecycle for the manual
            // steps screen. The variant stays for a clear disabled action.
            ManualField::Key => "",
            ManualField::Model => &self.model,
        }
    }
}

/// The values and online proof captured by one explicit Test result.
///
/// Evidence is bound to the exact Test request and key revision that produced
/// it. It never stores the key. A later edit, replacement, clear, save result,
/// or failed Test clears it, and a revision mismatch fails closed.
struct ManualEvidence {
    endpoint: Option<ValidatedEndpoint>,
    model: Option<String>,
    /// The transport's actual catalog, bound to the key that produced it. It
    /// stays private here (never in the cloneable [`UiState`]) and is the only
    /// catalog a configuration or retry may pass on.
    shared_catalog: Option<model_api::Catalog>,
    request: u64,
    revision: u64,
}

/// One update step that can be moved to the background executor.
///
/// The session returns a job only after an explicit user action (or an opt-in
/// automatic check) and after applying the in-flight state. The view must
/// execute the job off the UI thread and hand the outcome back to
/// [`UiSession::apply_update_outcome`].
pub enum UpdateJob {
    Check(UpdateCheckJob),
    Download(UpdateDownloadJob),
    Restart(UpdateRestartJob),
}

impl UpdateJob {
    pub fn execute(self) -> UpdateOutcome {
        match self {
            Self::Check(job) => job.execute(),
            Self::Download(job) => job.execute(),
            Self::Restart(job) => job.execute(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateAttempt(u64);

pub struct UpdateCheckJob {
    backend: std::sync::Arc<dyn UpdateBackend>,
    attempt: UpdateAttempt,
}

impl UpdateCheckJob {
    pub fn attempt(&self) -> UpdateAttempt {
        self.attempt
    }

    pub fn execute(self) -> UpdateOutcome {
        UpdateOutcome::checked(self.attempt, self.backend.check())
    }
}

pub struct UpdateDownloadJob {
    backend: std::sync::Arc<dyn UpdateBackend>,
    update: AvailableUpdate,
    attempt: UpdateAttempt,
}

impl UpdateDownloadJob {
    pub fn attempt(&self) -> UpdateAttempt {
        self.attempt
    }

    pub fn execute(self) -> UpdateOutcome {
        self.execute_with_progress(|_| {})
    }

    /// Run the one confirmed download and forward every bounded progress report
    /// to `progress`. A backend may reset to zero on a mirror retry; the value
    /// is still clamped by [`UpdateProgress::new`].
    pub fn execute_with_progress<F>(self, mut progress: F) -> UpdateOutcome
    where
        F: FnMut(UpdateProgress) + Send,
    {
        let Self {
            backend,
            update,
            attempt,
        } = self;
        let result = backend.download(&update, &mut |reported| progress(reported));
        UpdateOutcome::downloaded(attempt, result)
    }

    /// Run the confirmed download and forward each bounded report together
    /// with the attempt it belongs to, so a consumer can ignore reports from a
    /// job that has since gone stale.
    pub fn execute_with_attempt_progress<F>(self, mut report: F) -> UpdateOutcome
    where
        F: FnMut(UpdateAttempt, UpdateProgress) + Send,
    {
        let Self {
            backend,
            update,
            attempt,
        } = self;
        let result = backend.download(&update, &mut |reported| report(attempt, reported));
        UpdateOutcome::downloaded(attempt, result)
    }
}

pub struct UpdateRestartJob {
    backend: std::sync::Arc<dyn UpdateBackend>,
    staged: StagedUpdate,
    attempt: UpdateAttempt,
}

impl UpdateRestartJob {
    pub fn attempt(&self) -> UpdateAttempt {
        self.attempt
    }

    pub fn execute(self) -> UpdateOutcome {
        UpdateOutcome::restarted(self.attempt, self.backend.restart(&self.staged))
    }
}

/// The result of one background update step, tagged with the attempt that
/// produced it. A result whose attempt is no longer the one the session is
/// waiting for is ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    Checked {
        attempt: UpdateAttempt,
        result: Result<UpdateCheck, Issue>,
    },
    Downloaded {
        attempt: UpdateAttempt,
        result: Result<StagedUpdate, Issue>,
    },
    Restarted {
        attempt: UpdateAttempt,
        result: Result<(), Issue>,
    },
}

impl UpdateOutcome {
    pub fn checked(attempt: UpdateAttempt, result: Result<UpdateCheck, Issue>) -> Self {
        Self::Checked { attempt, result }
    }

    pub fn downloaded(attempt: UpdateAttempt, result: Result<StagedUpdate, Issue>) -> Self {
        Self::Downloaded { attempt, result }
    }

    pub fn restarted(attempt: UpdateAttempt, result: Result<(), Issue>) -> Self {
        Self::Restarted { attempt, result }
    }

    pub fn attempt(&self) -> UpdateAttempt {
        match self {
            Self::Checked { attempt, .. }
            | Self::Downloaded { attempt, .. }
            | Self::Restarted { attempt, .. } => *attempt,
        }
    }

    pub fn step(&self) -> UpdateStep {
        match self {
            Self::Checked { .. } => UpdateStep::Check,
            Self::Downloaded { .. } => UpdateStep::Download,
            Self::Restarted { .. } => UpdateStep::Restart,
        }
    }
}

/// What the session is waiting for from the background executor. One pending
/// update attempt exists at a time, and its identity is fixed when the job is
/// handed out.
struct PendingUpdate {
    attempt: UpdateAttempt,
    step: UpdateStep,
    version: Option<String>,
}

/// Restart and retry wait while a credential write or a setup/rollback request
/// is pending. A dispatched restart in turn excludes new writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateGate {
    KeyWrite,
    Configure,
    RestartInProgress,
    RestartAlreadyRequested,
}

/// Why the manual setup screen cannot offer real values to copy. Every reason
/// has its own explanation in [`Copy::manual_copy_unavailable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualCopyUnavailable {
    /// The visible window is the explicit demo and must not look usable.
    DemoData,
    /// No key has been validated in this run.
    NoKey,
    /// The validated key has no catalog, or the catalog has no model.
    NoCatalog,
    /// The validation did not prove the service was online, or later lost proof.
    Offline,
    /// This build has no real service address wired, so no value is real.
    NotWired,
    /// The key is held by the credential lifecycle and is never copyable here.
    KeyNotCopyable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiState {
    pub screen: Screen,
    pub language_setting: LanguageSetting,
    pub system_language: Language,
    pub language: Language,
    /// Preview/test-only input for the synchronous demo path. The ordinary
    /// launch uses the private credential draft instead and never writes a real
    /// key here; this field never holds a credential-lifecycle key.
    pub key_input: String,
    pub key_state: KeyState,
    pub catalog: Option<Catalog>,
    pub status: Report,
    /// What each write, retry, and undo of this run reported, one outcome per
    /// client and scope.
    pub results: Option<Report>,
    pub show_others: bool,
    pub steps_focus: Option<ClientId>,
    pub settings: SettingsState,
    pub notice: Option<String>,
    /// True for any preview session. The preview is a fake-data slice.
    pub simulated: bool,
    /// The fixed offline preview scenario, which must explain itself instead of
    /// asking the user to reach a real endpoint or retry a network operation.
    pub simulated_offline: bool,
}

/// The model shown to someone who sets a client up by hand. The page lists
/// Claude's own names too, and those work only in Claude's clients.
fn model_for_any_client(catalog: &Catalog, shared: Option<&model_api::Catalog>) -> Option<String> {
    match shared {
        Some(shared) => shared.primary_model().map(|model| model.id.clone()),
        None => catalog.first_model_id().map(str::to_owned),
    }
}

/// Intent for the one in-flight validation started by Continue. It is consumed
/// only when that exact request and key revision are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingContinue {
    /// Advance to Clients on success unless the user left the Key screen.
    advance: bool,
}

/// Intent for the one save started by Continue after the current Key was
/// verified. It is consumed only for that exact save revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingContinueSave {
    /// The save revision reported by the credential lifecycle.
    revision: u64,
    /// The validated revision whose accepted Test evidence may be adopted by
    /// the successful save of that exact key.
    validated_revision: u64,
    /// Advance to Clients on completion unless the user left the Key screen.
    advance: bool,
}

/// What Continue did for an already verified current Key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinueStep {
    /// Moved to Clients without a credential write.
    Advanced,
    /// Started the automatic Save Key step; take and run its job.
    Saving,
    /// Stayed on Connection; the notice explains the blocking policy.
    Blocked,
}

/// Result of trying to start the automatic Save Key step for Continue.
enum ContinueSaveStart {
    Started(CredentialJob),
    NothingToSave,
    Failed,
    Blocked,
}

/// How the loaded remember-key preference treats automatic key handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutomaticKeyPolicy {
    /// A loaded preference allows automatic startup load and automatic save.
    Allowed,
    /// The user explicitly turned remembering off; no automatic load or save.
    DisabledByUser,
    /// The preference choice cannot be confirmed, so automatic work fails closed.
    Unconfirmed,
    /// The credential store cannot persist keys, so nothing runs automatically.
    Unsupported,
}

pub struct UiSession {
    pub state: UiState,
    /// Compiled platform in production; tests may inject the other platform
    /// to cover both native credential policies and copies.
    platform: CopyPlatform,
    manual: Option<ManualEvidence>,
    key_entry: Option<KeyEntry>,
    validator: Option<std::sync::Arc<dyn super::contract::KeyValidator>>,
    pending_continue: Option<PendingContinue>,
    pending_continue_save: Option<PendingContinueSave>,
    pending_continue_save_job: Option<CredentialJob>,
    key_continue_unsaved: bool,
    /// Presentation context for the otherwise generic Failed status. Only
    /// applies to this revision, never to a later read of the same saved key.
    failed_key_removal: Option<u64>,
    evidence_request: u64,
    /// The accepted Test whose key and models each client got in this run.
    written_with: BTreeMap<Target, u64>,
    /// The default model the last accepted DeepSeek Harness write set for new
    /// sessions, when this run knows it.
    dsh_default: Option<String>,
    preferences: Option<std::sync::Arc<dyn PreferenceApi>>,
    /// True only after a durable read succeeded. A failed read keeps the store
    /// attached but leaves every switch non-interactive, so a blank default can
    /// never be written over the values that are still on disk.
    preferences_loaded: bool,
    preferences_write_uncertain: bool,
    /// True once the record carries an explicit remember-key choice. A first
    /// launch shows the platform default but does not write it; the first real
    /// change stores the effective choice together with that change.
    remember_key_recorded: bool,
    /// The injectable signed-update boundary. The ordinary launch attaches
    /// none, so no update action is reachable and no network or disk work can
    /// start.
    update_backend: Option<std::sync::Arc<dyn UpdateBackend>>,
    /// The selected release an explicit download may consume.
    update_available: Option<AvailableUpdate>,
    /// The verified staged release an explicit restart may consume.
    update_staged: Option<StagedUpdate>,
    /// The step an explicit Retry repeats after a failure.
    update_retry: Option<UpdateRetry>,
    /// The one background update attempt whose result may still be applied.
    update_pending: Option<PendingUpdate>,
    /// True once the backend accepted a restart request. No later update or
    /// write step starts in this run; a new process is needed to apply it.
    update_handed_off: bool,
    /// The confirmed release whose restart the backend accepted, kept only so
    /// the session can say which release is waiting for the new process.
    update_handoff_version: Option<String>,
    /// Setup/rollback request in flight. The synchronous routes are not
    /// re-entrant from this model today, but a pending request is still tracked
    /// so no update restart/retry can overlap one.
    setup_in_flight: bool,
    /// Codex chats from before Alloto, as last read from the core.
    earlier_chats: Option<EarlierChats>,
    /// The choice made in this run; until then the one the core remembers.
    earlier_chats_choice: Option<bool>,
    earlier_chats_failed: bool,
    /// How many of them were put back since Codex itself last changed.
    earlier_chats_restored: usize,
    menus: menus::Menus,
    sign_in: sign_in::SignIn,
    apps: apps::Apps,
    core: Box<dyn CoreApi>,
}

/// Classify the automatic key-load/save policy from the loaded preference.
///
/// Both platforms fail closed when the preference choice cannot be loaded: an
/// unreadable, corrupt, or unbound preference store cannot prove that a saved
/// opt-out is absent, so no automatic credential work runs. A readable store
/// that genuinely has no remember-key field keeps the Windows default on; an
/// explicit Windows off still prevents it. macOS keeps its strict Keychain
/// policy: automatic work needs a loaded preference record with remember on.
fn automatic_key_policy(
    windows: bool,
    availability: Option<CredentialAvailability>,
    preferences_loaded: bool,
    remember_key_recorded: bool,
    remember_key: bool,
) -> AutomaticKeyPolicy {
    if availability != Some(CredentialAvailability::Persistent) {
        return AutomaticKeyPolicy::Unsupported;
    }
    if !preferences_loaded {
        return AutomaticKeyPolicy::Unconfirmed;
    }
    if windows {
        if remember_key_recorded && !remember_key {
            AutomaticKeyPolicy::DisabledByUser
        } else {
            AutomaticKeyPolicy::Allowed
        }
    } else if remember_key {
        AutomaticKeyPolicy::Allowed
    } else if remember_key_recorded {
        AutomaticKeyPolicy::DisabledByUser
    } else {
        AutomaticKeyPolicy::Unconfirmed
    }
}

/// Whether the one automatic startup read may start.
fn startup_key_load_allowed(
    windows: bool,
    availability: Option<CredentialAvailability>,
    preferences_loaded: bool,
    remember_key_recorded: bool,
    remember_key: bool,
) -> bool {
    automatic_key_policy(
        windows,
        availability,
        preferences_loaded,
        remember_key_recorded,
        remember_key,
    ) == AutomaticKeyPolicy::Allowed
}

/// Whether this target is Zed on this computer. Zed keeps its key in its own
/// keychain, so its row stays unfinished until the user pastes the key there.
fn is_native_zed(target: &Target) -> bool {
    target.client.as_str() == "zed" && target.scope.is_native()
}

impl UiSession {
    pub fn new(core: Box<dyn CoreApi>, system_language: Language) -> Self {
        let status = core.status();
        let earlier_chats = core.earlier_chats();
        let menus = menus::Menus::new(core.model_choice());
        let sign_in = sign_in::SignIn::new(core.sign_in());
        let validator = core.key_validator();
        let update_backend = core.update_backend();
        let initial_update = match update_backend.as_ref() {
            Some(backend) if backend.availability() != UpdateAvailability::Supported => {
                UpdateState::Unavailable
            }
            _ => UpdateState::Idle,
        };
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
            show_others: false,
            steps_focus: None,
            settings: SettingsState {
                update: initial_update,
                ..SettingsState::default()
            },
            notice: None,
            simulated: false,
            simulated_offline: false,
        };
        state.key_state = KeyState::Missing;
        Self {
            state,
            platform: CopyPlatform::current(),
            manual: None,
            key_entry: None,
            validator,
            pending_continue: None,
            pending_continue_save: None,
            pending_continue_save_job: None,
            key_continue_unsaved: false,
            failed_key_removal: None,
            evidence_request: 0,
            written_with: BTreeMap::new(),
            dsh_default: None,
            preferences: None,
            preferences_loaded: false,
            preferences_write_uncertain: false,
            remember_key_recorded: false,
            update_backend,
            update_available: None,
            update_staged: None,
            update_retry: None,
            update_pending: None,
            update_handed_off: false,
            update_handoff_version: None,
            setup_in_flight: false,
            earlier_chats,
            earlier_chats_choice: None,
            earlier_chats_failed: false,
            earlier_chats_restored: 0,
            menus,
            sign_in,
            apps: apps::Apps::default(),
            core,
        }
    }

    /// Attach an explicit signed-update backend. Tests and a future trusted
    /// build use this; the ordinary session deliberately attaches none.
    pub fn with_update_backend(mut self, backend: std::sync::Arc<dyn UpdateBackend>) -> Self {
        if self.restart_write_gate().is_some() {
            return self;
        }
        if backend.availability() != UpdateAvailability::Supported {
            self.state.settings.update = UpdateState::Unavailable;
        } else if self.state.settings.update == UpdateState::Unavailable {
            self.state.settings.update = UpdateState::Idle;
        }
        self.update_backend = Some(backend);
        self
    }

    /// Attach the explicit Key entry lifecycle. The ordinary launch uses this
    /// with the platform credential API; preview sessions deliberately do not.
    pub fn with_key_entry(mut self, api: std::sync::Arc<dyn CredentialApi>) -> Self {
        self.attach_cleanup(&api);
        self.key_entry = Some(KeyEntry::new(api));
        self
    }

    #[cfg(feature = "test-endpoint")]
    pub(super) fn with_manual_fixture_key_entry(mut self) -> Self {
        self.key_entry = Some(KeyEntry::manual_fixture());
        self
    }

    /// Attach a durable settings-preferences store and load the saved values.
    ///
    /// Without a store the two settings switches stay off and disabled: an
    /// in-memory value must never look like a saved preference. A load failure
    /// also leaves both switches off and non-interactive, because an unknown
    /// stored value cannot be shown as enabled and must never be overwritten by
    /// a blank default.
    ///
    /// A first launch (no record yet) shows the remember-key default for a
    /// platform that can persist the key, but writes nothing. The first real
    /// change records the effective choice together with that change, so an
    /// explicit `false` is never mistaken for the missing record.
    pub fn with_preferences(mut self, api: std::sync::Arc<dyn PreferenceApi>) -> Self {
        match api.load_full() {
            Ok(saved) => {
                self.apply_loaded_preferences(saved);
                self.preferences_loaded = true;
            }
            Err(_) => {
                // An unreadable store cannot be shown as enabled; keep both off.
                // The store stays attached but unloaded, so no save is allowed
                // until a later read succeeds.
                self.state.settings.notice =
                    Some(self.copy().settings_preferences_failed().to_owned());
            }
        }
        self.preferences = Some(api);
        self
    }

    /// Apply a fresh record without writing anything back.
    fn apply_loaded_preferences(&mut self, saved: LoadedPreferences) {
        self.state.settings.sync_new_models = saved.settings.sync_new_models;
        self.state.settings.auto_update = saved.settings.auto_update;
        self.state.language_setting = saved.language;
        self.state.language = saved.language.resolve(self.state.system_language);
        match saved.remember_key {
            Some(remember_key) => {
                self.state.settings.remember_key = remember_key;
                self.remember_key_recorded = true;
            }
            None => {
                self.state.settings.remember_key = matches!(
                    self.key_entry_availability(),
                    Some(CredentialAvailability::Persistent)
                );
                self.remember_key_recorded = false;
            }
        }
    }

    #[cfg(test)]
    pub fn with_platform(mut self, platform: CopyPlatform) -> Self {
        self.platform = platform;
        self
    }

    pub fn copy(&self) -> Copy {
        Copy::for_platform(self.state.language, self.platform)
    }

    /// What the current core can actually do. The view disables every action
    /// this does not allow and says why.
    pub fn capabilities(&self) -> Capabilities {
        self.core.capabilities()
    }

    pub fn set_screen(&mut self, screen: Screen) {
        if self.state.screen == Screen::Key && screen != Screen::Key {
            // Leaving Connection cancels only the automatic advance. The
            // in-flight validation or save and its eventual result stay intact.
            if let Some(pending) = self.pending_continue.as_mut() {
                pending.advance = false;
            }
            if let Some(pending) = self.pending_continue_save.as_mut() {
                pending.advance = false;
            }
        }
        if self.state.screen != screen {
            self.menus_follow_screen(screen);
            self.forget_done();
            // Both messages answer an action on the page being left.
            self.state.settings.notice = None;
            self.state.settings.restore = None;
            if screen == Screen::Settings && !self.preferences_loaded {
                self.refresh_preferences();
                if self.preferences.is_some() && !self.preferences_loaded {
                    self.state.settings.notice =
                        Some(self.copy().settings_preferences_failed().to_owned());
                }
            }
        }
        self.key_continue_unsaved = false;
        self.state.screen = screen;
        self.state.notice = None;
    }

    /// Choose the UI language and persist the choice when a durable store is
    /// loaded. The text changes immediately; a failed save restores the
    /// previous choice so the screen never claims a preference that was not
    /// stored.
    pub fn set_language_setting(&mut self, setting: LanguageSetting) {
        if self.refuse_restart_write() {
            return;
        }
        let previous = self.state.language_setting;
        self.state.language_setting = setting;
        let language = setting.resolve(self.state.system_language);
        if language != self.state.language {
            // These were written in the language being left.
            self.state.notice = None;
            self.state.settings.notice = None;
            self.state.settings.restore = None;
        }
        self.state.language = language;
        if previous == setting || !self.preferences_loaded {
            return;
        }
        let Some(api) = self.preferences.as_ref().map(std::sync::Arc::clone) else {
            return;
        };
        // A first launch shows the effective remember default without writing
        // it. Pass that default with this language change so the store fills a
        // genuinely missing field under its own lock; if another window already
        // stored an explicit choice, the store keeps it instead.
        let seed = (!self.remember_key_recorded).then_some(self.state.settings.remember_key);
        match api.save_language(setting, seed) {
            Ok(remember_key) => self.confirm_preference_write(remember_key),
            Err(PreferenceError::WriteUncertain) => self.reread_preferences(),
            Err(_) => {
                self.state.language_setting = previous;
                self.state.language = previous.resolve(self.state.system_language);
                self.state.settings.notice =
                    Some(self.copy().settings_preference_failed().to_owned());
            }
        }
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

    /// Test-only seam for a catalog that changes after validation, such as a
    /// model being withdrawn by a later sync. Copying is bound to the model
    /// captured at validation, so a changed catalog stops qualifying instead
    /// of lending its replacement model to the old key.
    #[cfg(test)]
    pub fn set_test_catalog(&mut self, catalog: Option<Catalog>) {
        if let Some(evidence) = self.manual.as_mut() {
            evidence.shared_catalog = catalog.as_ref().map(super::mock::unbound);
        }
        self.state.catalog = catalog;
    }

    /// Withdraw every copyable value and return to key entry.
    ///
    /// The old key and catalog stop being evidence the moment the user asks to
    /// change the key. Cancelling or navigating away does not restore them;
    /// only a new successful validation does.
    pub fn change_key(&mut self) {
        if let Some(entry) = &self.key_entry
            && !entry.can_change_key()
        {
            // A save or remove of the fixed item is already in flight. Let it
            // finish rather than withdrawing its result halfway through.
            return;
        }
        if let Some(entry) = &mut self.key_entry {
            entry.invalidate_validation();
        }
        self.pending_continue = None;
        self.pending_continue_save = None;
        self.pending_continue_save_job = None;
        self.key_continue_unsaved = false;
        self.withdraw_validation_evidence();
        self.state.key_input.clear();
        self.state.key_state = KeyState::Missing;
        self.state.screen = Screen::Key;
        self.state.notice = None;
    }

    pub fn use_demo_token(&mut self) -> Result<(), Issue> {
        if !self.capabilities().demo_token {
            // The ordinary launch never takes this path. Returning an error
            // keeps a future wiring mistake from producing a demo success.
            return Err(Issue::new(super::contract::ErrorCode::UnsupportedReplace));
        }
        if self.manual.is_some() && self.state.catalog.is_some() {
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
        (self.manual.is_some() || self.state.key_state == KeyState::Valid)
            .then(|| KEY_MASK.to_owned())
    }

    /// Whether an explicit Test produced the current evidence.
    pub fn has_key(&self) -> bool {
        self.manual.is_some()
    }

    /// The non-secret values manual-client setup may offer. The address and model
    /// come from the latest explicit Test result for the current key revision.
    /// The key itself stays in the credential lifecycle and is never offered.
    /// A demo window never qualifies, even when its fake core has a catalog.
    pub fn manual_config(&self) -> Result<ManualConfig, ManualCopyUnavailable> {
        if self.state.simulated {
            return Err(ManualCopyUnavailable::DemoData);
        }
        let Some(evidence) = self.manual.as_ref() else {
            return Err(ManualCopyUnavailable::NoKey);
        };
        if evidence.request != self.evidence_request || evidence.request == 0 {
            // The evidence does not belong to the current accepted Test.
            return Err(ManualCopyUnavailable::NoKey);
        }
        if let Some(entry) = &self.key_entry
            && evidence.revision != entry.revision()
        {
            // A save/load result, edit, clear, rejected paste, or replacement
            // changed the key after this evidence was captured.
            return Err(ManualCopyUnavailable::NoKey);
        }
        let listed = self
            .state
            .catalog
            .iter()
            .flat_map(|catalog| &catalog.models);
        let Some(model) = evidence
            .model
            .as_deref()
            .filter(|model| listed.into_iter().any(|listed| listed.id == **model))
        else {
            return Err(ManualCopyUnavailable::NoCatalog);
        };
        let Some(endpoint) = evidence
            .endpoint
            .as_ref()
            .filter(|endpoint| !endpoint.base_url.trim().is_empty())
        else {
            return Err(ManualCopyUnavailable::NotWired);
        };
        if endpoint.network != NetworkState::Online {
            return Err(ManualCopyUnavailable::Offline);
        }
        Ok(ManualConfig {
            base_url: endpoint.base_url.clone(),
            model: model.to_owned(),
        })
    }

    /// Resolve one manual value and hand the exact clipboard text to the
    /// caller's sink. A disabled action writes nothing. The Key field is always
    /// disabled: only the non-secret address and model are copyable.
    pub fn copy_manual_value(
        &self,
        field: ManualField,
        mut write: impl FnMut(&str),
    ) -> Result<String, ManualCopyUnavailable> {
        let config = self.manual_config()?;
        if field == ManualField::Key {
            return Err(ManualCopyUnavailable::KeyNotCopyable);
        }
        let value = config.value(field).to_owned();
        write(&value);
        Ok(value)
    }

    /// No generic accessor may return a key. The credential lifecycle keeps the
    /// real value and the manual steps screen only copies non-secret values.
    pub fn key_for_copy(&self) -> Option<&str> {
        None
    }

    /// Zed requires a manual key handoff.
    pub fn key_pending(&self, target: &Target) -> bool {
        is_native_zed(target) && self.row_state(target) == RowState::NeedsConfirmation
    }

    /// Whether an explicit Copy key click could hand over the current verified
    /// key right now. Only a real, non-demo validated key with matching
    /// evidence qualifies.
    pub fn can_copy_key(&self, target: &Target) -> bool {
        !self.state.simulated && self.key_pending(target) && self.verified_handoff().is_some()
    }

    /// Hand the current key to the caller's clipboard sink for a row that waits
    /// for it. This is only reachable from an explicit Copy key click for a
    /// real validated key; it never logs, persists, or returns the secret, and
    /// it leaves the row waiting because copying does not prove the key was
    /// pasted in the other app.
    pub fn copy_key(&self, target: &Target, write: impl FnOnce(&str)) -> bool {
        if !self.can_copy_key(target) {
            return false;
        }
        let Some((key, _catalog)) = self.verified_handoff() else {
            return false;
        };
        write(key.expose());
        true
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

    /// Only for drawing one dot per typed character inside the key field.
    pub fn key_entry_draft_chars(&self) -> usize {
        self.key_entry.as_ref().map_or(0, KeyEntry::draft_chars)
    }

    pub fn note_nothing_to_paste(&mut self) {
        if let Some(entry) = self.key_entry.as_mut() {
            entry.note_nothing_to_paste();
        }
    }

    pub fn key_entry_has_active(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::has_active)
    }

    pub fn key_entry_is_pending(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::is_pending)
    }

    pub fn reading_startup_key(&self) -> bool {
        self.key_entry
            .as_ref()
            .is_some_and(KeyEntry::reading_startup_key)
    }

    pub fn key_entry_accepts_edits(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::accepts_edits)
    }

    pub fn key_entry_is_saving(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::is_saving)
    }

    /// Whether a credential write (save or remove) is in flight. Both kinds
    /// serialize with the update restart/retry gate.
    pub fn key_entry_is_writing(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::is_writing)
    }

    /// Whether the explicit Save action may replace the stored key. On a
    /// persistent platform this needs a successful Test of the current draft
    /// revision; Session-only input is not gated on Test.
    pub fn key_entry_can_save(&self) -> bool {
        self.restart_write_gate().is_none()
            && self.key_entry.as_ref().is_some_and(KeyEntry::can_save)
    }

    pub fn key_entry_is_validating(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::is_validating)
    }

    pub fn key_entry_is_syncing(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::is_syncing)
    }

    /// The Settings notice to paint. A live sync takes its running message from
    /// the request state itself, so an edit or key replacement that abandons
    /// the request cannot leave a stale "Syncing" notice behind.
    pub fn settings_notice(&self) -> Option<&str> {
        self.connection_notice().or_else(|| {
            self.key_removal_failed()
                .then(|| self.copy().settings_key_remove_failed())
        })
    }

    /// The key form already renders removal failures beside the affected key.
    pub fn connection_notice(&self) -> Option<&str> {
        if self.key_entry_is_syncing() {
            Some(self.copy().settings_sync_running())
        } else {
            self.state.settings.notice.as_deref()
        }
    }

    /// The latest exact-backup restore result. Kept separate from the sync and
    /// update notice so a refresh error cannot replace a genuine restore error
    /// (or the reverse).
    pub fn settings_restore(&self) -> Option<&BackupRestoreFeedback> {
        self.state.settings.restore.as_ref()
    }

    /// An uncertain write is independent of sync progress or results.
    pub fn settings_preferences_warning(&self) -> Option<&'static str> {
        self.preferences_write_uncertain.then(|| {
            if self.preferences_loaded {
                self.copy().settings_preferences_uncertain()
            } else {
                self.copy().settings_preferences_unconfirmed()
            }
        })
    }

    /// Whether the explicit Test action is active. It does not depend on a
    /// retained save/load status.
    pub fn key_entry_can_test(&self) -> bool {
        self.key_entry
            .as_ref()
            .is_some_and(KeyEntry::can_start_test)
    }

    /// Whether Continue may act on the ordinary Key screen: a non-empty,
    /// actionable Key and no credential, validation, or sync request in flight.
    pub fn key_entry_can_continue(&self) -> bool {
        self.key_entry_can_test()
    }

    /// Whether the current Key already has a successful Test for its exact
    /// revision, so Continue can advance without another model-list request.
    pub fn key_entry_current_verified(&self) -> bool {
        self.state.key_state == KeyState::Valid
            && self
                .key_entry
                .as_ref()
                .is_some_and(KeyEntry::current_is_validated)
    }

    /// Whether the connection page has a verified key to describe. Until then
    /// it asks for one. Saving that key because the user turned remembering on
    /// keeps the page; the save Continue starts belongs to asking for the key.
    pub fn connected(&self) -> bool {
        match &self.pending_continue_save {
            Some(pending) => !pending.advance,
            None if self.key_entry.is_some() => self.key_entry_current_verified(),
            None => self.state.key_state == KeyState::Valid,
        }
    }

    /// Keep the client list usable for restoring an earlier configuration,
    /// even if the account currently cannot pay for new requests.
    pub fn can_retry_connection(&self) -> bool {
        use super::contract::ErrorCode;
        let KeyState::Invalid(issue) = &self.state.key_state else {
            return false;
        };
        match issue.code {
            ErrorCode::NoPlan => self.state.screen == Screen::Clients,
            ErrorCode::Network => {
                self.state.screen == Screen::Clients
                    || (self.key_entry_has_active() && !self.key_entry_has_draft())
            }
            _ => false,
        }
    }

    pub fn connecting(&self) -> bool {
        self.key_entry_is_validating()
            || self.key_entry_is_saving()
            || self.state.key_state == KeyState::Validating
    }

    pub fn connection_status(&self) -> String {
        if self.key_entry_is_validating() {
            ButtonLabel::Connecting
                .text(self.copy().language)
                .to_owned()
        } else {
            self.copy()
                .connection_status(self.connected(), self.model_count())
        }
    }

    /// Whether loading a key saved earlier can still help: the store may hold
    /// one, and nothing has been typed or loaded in its place.
    pub fn key_entry_can_load(&self) -> bool {
        self.key_entry.as_ref().is_some_and(|entry| {
            entry.availability() == CredentialAvailability::Persistent
                && entry.accepts_edits()
                && !entry.is_pending()
                && !entry.has_draft()
                && !entry.has_active()
                && *entry.status() != KeyEntryStatus::Missing
        })
    }

    fn key_removal_failed(&self) -> bool {
        self.key_entry.as_ref().is_some_and(|entry| {
            self.failed_key_removal == Some(entry.revision())
                && matches!(entry.status(), KeyEntryStatus::Failed(_))
        })
    }

    /// The one line under the key field.
    pub fn key_message(&self) -> Option<(Tone, String)> {
        let copy = self.copy();
        if let KeyState::Invalid(issue) = &self.state.key_state {
            let text = if self.state.simulated {
                self.error_text(issue).guidance
            } else {
                copy.key_problem(issue)
            };
            return Some((Tone::Bad, text));
        }
        if self.key_removal_failed() {
            return Some((Tone::Bad, copy.settings_key_remove_failed().to_owned()));
        }
        if let Some(entry) = &self.key_entry {
            return copy.key_status(entry.status());
        }
        if !self.capabilities().demo_token {
            return Some((Tone::Quiet, copy.key_unavailable_guidance().to_owned()));
        }
        (self.state.status.network == NetworkState::Offline)
            .then(|| (Tone::Warn, self.network_guidance_text().to_owned()))
    }

    /// Where the key is kept, in one line.
    pub fn key_storage_line(&self) -> &'static str {
        let copy = self.copy();
        match self.key_entry_availability() {
            Some(CredentialAvailability::Persistent) => {
                if self.automatic_key_load_allowed() {
                    copy.key_storage_system()
                } else {
                    copy.key_storage_not_remembered()
                }
            }
            Some(CredentialAvailability::Unavailable) => copy.key_storage_unavailable(),
            Some(CredentialAvailability::SessionOnly) | None => copy.key_storage_session(),
        }
    }

    /// The storage line of the connection page, where a key is in use.
    pub fn connected_key_storage_line(&self) -> &'static str {
        let copy = self.copy();
        if matches!(self.key_entry_status(), Some(KeyEntryStatus::Unsaved(_))) {
            return copy.key_continue_unsaved_warning();
        }
        if self.key_entry_availability() != Some(CredentialAvailability::Persistent) {
            return self.key_storage_line();
        }
        if !self.automatic_key_load_allowed() && self.key_entry_has_active() {
            return copy.key_storage_still_saved();
        }
        if copy.is_windows() && self.automatic_key_load_allowed() {
            return copy.windows_key_storage_note();
        }
        self.key_storage_line()
    }

    /// Continue for an already verified current Key. When automatic saving is
    /// allowed and a verified draft exists, this starts the existing Save Key
    /// path and returns [`ContinueStep::Saving`]; its completion enters
    /// Clients. Otherwise it enters Clients directly, or stays on Connection
    /// when a write gate reports the blocker.
    pub fn continue_from_verified_key(&mut self) -> ContinueStep {
        if self.state.screen != Screen::Key || !self.key_entry_current_verified() {
            return ContinueStep::Blocked;
        }
        self.advance_or_save_verified_key()
    }

    /// Compatibility entry point for Continue from an already verified Key:
    /// returns whether it acted (advanced or started the automatic save), and
    /// stays false for a stale, failed, or unverified Key.
    pub fn advance_from_verified_key(&mut self) -> bool {
        self.continue_from_verified_key() != ContinueStep::Blocked
    }

    /// Take the save job started by Continue, if any. The caller runs it off
    /// the UI thread and applies its outcome through [`Self::apply_key_outcome`].
    pub fn take_key_continue_save_job(&mut self) -> Option<CredentialJob> {
        self.pending_continue_save_job.take()
    }

    /// The localized warning shown on Clients when Continue could not store
    /// the verified Key. It never contains key material.
    pub fn key_continue_unsaved_notice(&self) -> Option<&'static str> {
        self.key_continue_unsaved
            .then(|| self.copy().key_continue_unsaved_warning())
    }

    fn advance_after_verified_key(&mut self) {
        self.key_continue_unsaved = false;
        self.state.screen = Screen::Clients;
        self.state.notice = None;
    }

    fn advance_after_continue_save_failure(&mut self) {
        self.state.screen = Screen::Clients;
        self.state.notice = None;
        self.key_continue_unsaved = true;
    }

    /// Continue was pressed and the user then opened another page. The key is
    /// stored as they asked, and the page they chose stays open.
    fn save_verified_key_in_place(&mut self) {
        if !self.key_entry_has_draft() {
            return;
        }
        self.refresh_continue_key_preference();
        if self.automatic_key_policy() == AutomaticKeyPolicy::Allowed
            && let ContinueSaveStart::Started(job) = self.begin_continue_save(false)
        {
            self.pending_continue_save_job = Some(job);
        }
    }

    fn advance_or_save_verified_key(&mut self) -> ContinueStep {
        if self.key_entry_has_draft() {
            self.refresh_continue_key_preference();
            match self.automatic_key_policy() {
                AutomaticKeyPolicy::Allowed => match self.begin_continue_save(true) {
                    ContinueSaveStart::Started(job) => {
                        self.pending_continue_save_job = Some(job);
                        return ContinueStep::Saving;
                    }
                    ContinueSaveStart::Blocked => return ContinueStep::Blocked,
                    ContinueSaveStart::NothingToSave => {}
                    ContinueSaveStart::Failed => {
                        self.advance_after_continue_save_failure();
                        return ContinueStep::Advanced;
                    }
                },
                AutomaticKeyPolicy::Unconfirmed => {
                    // The preference cannot prove automatic saving is allowed,
                    // so fail closed and tell the user the Key was not stored.
                    self.advance_after_continue_save_failure();
                    return ContinueStep::Advanced;
                }
                AutomaticKeyPolicy::DisabledByUser | AutomaticKeyPolicy::Unsupported => {}
            }
        }
        self.advance_after_verified_key();
        ContinueStep::Advanced
    }

    /// Re-read the durable remember-key choice immediately before Continue's
    /// automatic save decision. Another instance may have written an explicit
    /// off after this session's startup read; an unreadable or unbound record
    /// fails closed for the automatic write. The existing post-check race is
    /// accepted; no new lock or policy is introduced.
    fn refresh_continue_key_preference(&mut self) {
        if self.key_entry_availability() != Some(CredentialAvailability::Persistent) {
            return;
        }
        self.refresh_preferences();
    }

    fn refresh_preferences(&mut self) {
        let Some(api) = self.preferences.as_ref() else {
            return;
        };
        match api.load_full() {
            Ok(saved) => {
                self.apply_loaded_preferences(saved);
                self.preferences_loaded = true;
            }
            Err(_) => {
                self.preferences_loaded = false;
            }
        }
    }

    /// Store the verified key after the user turned remembering on for it, and
    /// stay on the page. Returns `None` when there is nothing left to store.
    pub fn begin_remembered_key_save(&mut self) -> Option<CredentialJob> {
        if !self.remember_key_on() || !self.key_entry_current_verified() {
            return None;
        }
        match self.begin_continue_save(false) {
            ContinueSaveStart::Started(job) => Some(job),
            _ => None,
        }
    }

    /// Start the existing Save Key path for a verified draft.
    fn begin_continue_save(&mut self, advance: bool) -> ContinueSaveStart {
        if !self.key_entry_has_draft() {
            return ContinueSaveStart::NothingToSave;
        }
        if self.refuse_restart_write() {
            return ContinueSaveStart::Blocked;
        }
        if !self.key_entry_can_save() {
            return ContinueSaveStart::Blocked;
        }
        let Some(entry) = self.key_entry.as_mut() else {
            return ContinueSaveStart::Blocked;
        };
        let validated_revision = entry.revision();
        let Some(job) = entry.begin_save() else {
            return ContinueSaveStart::Failed;
        };
        let CredentialJob::Save { generation, .. } = &job else {
            return ContinueSaveStart::Failed;
        };
        self.pending_continue = None;
        self.pending_continue_save = Some(PendingContinueSave {
            revision: *generation,
            validated_revision,
            advance,
        });
        ContinueSaveStart::Started(job)
    }

    pub fn key_entry_mask(&self) -> Option<&'static str> {
        self.key_entry.as_ref().and_then(KeyEntry::mask)
    }

    fn key_entry_revision(&self) -> Option<u64> {
        self.key_entry.as_ref().map(KeyEntry::revision)
    }

    /// Withdraw evidence whenever the key-entry revision changed, including a
    /// rejected input or a save/load result. A no-op edit changes nothing.
    fn sync_key_entry_revision(&mut self, before: Option<u64>) {
        if before != self.key_entry_revision() {
            self.pending_continue = None;
            self.pending_continue_save = None;
            self.pending_continue_save_job = None;
            self.withdraw_validation_evidence();
            self.state.key_state = KeyState::Missing;
        }
    }

    pub fn append_key_text(&mut self, text: &str) {
        let before = self.key_entry_revision();
        if let Some(entry) = &mut self.key_entry {
            let _ = entry.append_text(text);
        }
        self.sync_key_entry_revision(before);
    }

    pub fn backspace_key(&mut self) {
        let before = self.key_entry_revision();
        if let Some(entry) = &mut self.key_entry {
            entry.backspace();
        }
        self.sync_key_entry_revision(before);
    }

    pub fn paste_key_text(&mut self, text: &str) -> Result<(), KeyEditError> {
        let before = self.key_entry_revision();
        let result = match &mut self.key_entry {
            Some(entry) => entry.paste_text(text),
            None => Err(KeyEditError::Invalid(alloto_credentials::KeyIssue::Empty)),
        };
        self.sync_key_entry_revision(before);
        if result.is_ok() {
            self.protect_pasted_key();
        }
        result
    }

    pub fn clear_key_draft(&mut self) {
        let before = self.key_entry_revision();
        if let Some(entry) = &mut self.key_entry {
            entry.clear_draft();
        }
        self.sync_key_entry_revision(before);
    }

    pub fn begin_key_load(&mut self) -> Option<CredentialJob> {
        let before = self.key_entry_revision();
        let job = self.key_entry.as_mut().and_then(KeyEntry::begin_load);
        self.sync_key_entry_revision(before);
        job
    }

    /// How this session's loaded preference treats automatic key handling.
    fn automatic_key_policy(&self) -> AutomaticKeyPolicy {
        automatic_key_policy(
            self.platform == CopyPlatform::Windows,
            self.key_entry_availability(),
            self.preferences_loaded,
            self.remember_key_recorded,
            self.state.settings.remember_key,
        )
    }

    /// Whether the one automatic startup read is permitted for this session.
    fn automatic_key_load_allowed(&self) -> bool {
        self.automatic_key_policy() == AutomaticKeyPolicy::Allowed
    }

    /// Start the one startup read of a saved key without allowing an operating
    /// system prompt.
    ///
    /// Both platforms require a loaded preference record: an unreadable,
    /// corrupt, or unbound store cannot prove that an explicit opt-out is
    /// absent and therefore fails closed with no credential read. macOS
    /// additionally requires the loaded remember-key choice to be on. Windows
    /// defaults remember on when a readable record genuinely has no choice yet
    /// and honors an explicit off. The caller runs it on the background
    /// executor; a failure never retries by itself.
    pub fn begin_startup_key_load(&mut self) -> Option<CredentialJob> {
        if !self.automatic_key_load_allowed() {
            return None;
        }
        let before = self.key_entry_revision();
        let job = self
            .key_entry
            .as_mut()
            .and_then(KeyEntry::begin_startup_load);
        self.sync_key_entry_revision(before);
        job
    }

    pub fn begin_key_save(&mut self) -> Option<CredentialJob> {
        if self.refuse_restart_write() {
            return None;
        }
        let before = self.key_entry_revision();
        let job = self.key_entry.as_mut().and_then(KeyEntry::begin_save);
        self.sync_key_entry_revision(before);
        job
    }

    /// Whether Settings may offer the explicit remove action for the saved key.
    ///
    /// This is true only when the platform has a persistent store, a key is
    /// active, and no draft or credential/validation/sync operation is in
    /// flight. It never causes a native call by itself.
    pub fn can_remove_saved_key(&self) -> bool {
        self.key_entry.as_ref().is_some_and(KeyEntry::can_remove)
    }

    /// Start one explicit removal of the saved fixed item on the background
    /// executor. A removal is a write, so it honors the same restart gate as a
    /// save.
    pub fn begin_key_remove(&mut self) -> Option<CredentialJob> {
        if self.refuse_restart_write() {
            return None;
        }
        let before = self.key_entry_revision();
        let job = self.key_entry.as_mut().and_then(KeyEntry::begin_remove);
        self.sync_key_entry_revision(before);
        job
    }

    /// Apply a background result. Returns false when a newer request or edit
    /// made it stale. Any accepted save/load/remove result also clears evidence
    /// that belonged to an earlier Test, because the key-entry revision moved.
    /// A save started by Continue instead adopts that same Key's evidence on
    /// success and enters Clients (or enters Clients with the unsaved warning
    /// on failure) only for its exact revision.
    pub fn apply_key_outcome(&mut self, outcome: CredentialOutcome) -> bool {
        let removed = matches!(&outcome, CredentialOutcome::Remove { .. });
        let save_generation = match &outcome {
            CredentialOutcome::Save { generation, .. } => Some(*generation),
            _ => None,
        };
        let quiet_startup = self.platform == CopyPlatform::Windows;
        let applied = self
            .key_entry
            .as_mut()
            .is_some_and(|entry| entry.apply_with_quiet_startup(outcome, quiet_startup));
        if !applied {
            return false;
        }
        self.pending_continue_save_job = None;
        self.pending_continue = None;
        match self.key_entry_status() {
            Some(KeyEntryStatus::Saved) => self.follow_account(true),
            Some(KeyEntryStatus::Loaded) => self.follow_account(false),
            _ => {}
        }
        let continue_save = self.pending_continue_save.take().filter(|pending| {
            save_generation == Some(pending.revision)
                && self.key_entry_revision() == Some(pending.revision)
        });
        if let Some(pending) = continue_save {
            let saved = matches!(self.key_entry_status(), Some(KeyEntryStatus::Saved));
            self.adopt_continue_save_evidence(pending.validated_revision, saved);
            if pending.advance && self.state.screen == Screen::Key {
                if saved {
                    self.advance_after_verified_key();
                } else {
                    self.advance_after_continue_save_failure();
                }
            } else if !saved && self.state.screen == Screen::Clients {
                // The user chose Clients manually while the save was pending;
                // keep that screen and still surface the matching failure.
                self.key_continue_unsaved = true;
            }
            return true;
        }
        self.withdraw_validation_evidence();
        self.state.key_state = KeyState::Missing;
        if removed {
            if matches!(self.key_entry_status(), Some(KeyEntryStatus::Missing)) {
                self.failed_key_removal = None;
                self.state.settings.notice = Some(self.copy().settings_key_removed().to_owned());
            } else {
                self.failed_key_removal = self.key_entry_revision();
                self.state.settings.notice = None;
            }
        }
        true
    }

    /// Carry the accepted Test evidence of the exact validated draft over to
    /// the saved active key (or the retained draft after a failed save), so
    /// Clients can still configure with that exact Key now. Any replacement,
    /// edit, or mismatch fails closed and drops the evidence.
    fn adopt_continue_save_evidence(&mut self, validated_revision: u64, saved: bool) {
        let entry_ready = self.key_entry.as_ref().is_some_and(|entry| {
            if saved {
                entry.has_active() && !entry.has_draft()
            } else {
                entry.has_draft()
            }
        });
        let evidence_ready = self.state.key_state == KeyState::Valid
            && self
                .manual
                .as_ref()
                .is_some_and(|evidence| evidence.revision == validated_revision);
        let Some(current) = self.key_entry_revision() else {
            self.withdraw_validation_evidence();
            self.state.key_state = KeyState::Missing;
            return;
        };
        if !entry_ready || !evidence_ready {
            self.withdraw_validation_evidence();
            self.state.key_state = KeyState::Missing;
            return;
        }
        if let Some(evidence) = self.manual.as_mut() {
            evidence.revision = current;
        }
        if let Some(entry) = self.key_entry.as_mut() {
            if saved {
                entry.mark_current_validated();
            } else {
                entry.mark_current_draft_validated();
            }
        }
    }

    /// Withdraw the current Test result and everything copyable from it. The
    /// key itself stays in the credential lifecycle and is never copied here.
    fn withdraw_validation_evidence(&mut self) {
        self.state.catalog = None;
        self.manual = None;
        self.evidence_request = 0;
    }

    fn begin_key_test_request(&mut self) -> Option<KeyValidationJob> {
        let validator = self.connection_check()?;
        let job = self.key_entry.as_mut()?.begin_test(validator)?;
        self.key_continue_unsaved = false;
        self.withdraw_validation_evidence();
        self.state.key_state = KeyState::Validating;
        self.state.notice = None;
        Some(job)
    }

    /// Start one check without saving or navigating on success. The private
    /// draft is checked when present, otherwise the loaded key is checked. No save
    /// or native write is performed. Starting a second check before the first
    /// lands returns `None`.
    pub fn begin_key_test(&mut self) -> Option<KeyValidationJob> {
        let job = self.begin_key_test_request()?;
        self.pending_continue = None;
        Some(job)
    }

    /// Start the same explicit Test for Continue and arm its advance
    /// intent only when the request is actually accepted.
    pub fn begin_key_continue(&mut self) -> Option<KeyValidationJob> {
        let job = self.begin_key_test_request()?;
        self.pending_continue = Some(PendingContinue { advance: true });
        Some(job)
    }

    /// Apply one Test result. The request id and key revision in the outcome
    /// must still match; a late result for a replaced key is discarded.
    pub fn apply_key_test(&mut self, outcome: KeyValidationOutcome) -> bool {
        let Some(accepted) = self
            .key_entry
            .as_mut()
            .and_then(|entry| entry.apply_validation(outcome))
        else {
            return false;
        };
        let pending = self.pending_continue.take();
        match accepted.result {
            Ok(validation) => {
                let KeyValidation {
                    catalog,
                    shared_catalog,
                    endpoint,
                } = validation;
                self.evidence_request = accepted.request;
                self.manual = Some(ManualEvidence {
                    endpoint,
                    model: model_for_any_client(&catalog, shared_catalog.as_ref()),
                    shared_catalog,
                    request: accepted.request,
                    revision: accepted.revision,
                });
                self.state.catalog = Some(catalog);
                self.state.key_state = KeyState::Valid;
                self.refresh_menus();
                self.forget_failed_writes();
                self.state.notice = None;
            }
            Err(issue) => {
                // A failed Test leaves no address, model, or copyable value.
                self.state.key_state = KeyState::Invalid(issue);
            }
        }
        if self.state.key_state == KeyState::Valid
            && let Some(pending) = pending
        {
            if pending.advance && self.state.screen == Screen::Key {
                self.advance_or_save_verified_key();
            } else {
                self.save_verified_key_in_place();
            }
        }
        true
    }

    /// Synchronous preview/test key validation. The ordinary launch uses the
    /// explicit Test action above and never stores its key here.
    pub fn submit_key(&mut self) -> Result<(), Issue> {
        let trimmed = self.state.key_input.trim().to_owned();
        if trimmed.is_empty() {
            if self.manual.is_some() {
                self.state.key_state = KeyState::Valid;
                self.state.screen = Screen::Clients;
                return Ok(());
            }
            self.state.key_state = KeyState::Missing;
            return Err(Issue::new(super::contract::ErrorCode::InvalidKey));
        }

        let candidate = ApiKey::new(trimmed);
        // Every validation attempt withdraws the old pair before asking the
        // core, including a repeated attempt with the same key. If validation
        // fails, the manual steps must not keep showing the previous account's
        // values.
        self.withdraw_validation_evidence();
        self.state.key_state = KeyState::Validating;
        match self.core.fetch_models(&candidate) {
            Ok(KeyValidation {
                catalog,
                shared_catalog,
                endpoint,
            }) => {
                // A number of its own, so rows written with an earlier key are
                // not taken for rows written with this one.
                self.evidence_request = self.written_with.values().max().map_or(1, |last| last + 1);
                self.manual = Some(ManualEvidence {
                    endpoint,
                    model: model_for_any_client(&catalog, shared_catalog.as_ref()),
                    shared_catalog,
                    request: self.evidence_request,
                    revision: 0,
                });
                self.state.catalog = Some(catalog);
                self.state.key_state = KeyState::Valid;
                self.refresh_menus();
                self.state.key_input.clear();
                self.forget_failed_writes();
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

    fn refresh_menus(&mut self) {
        if let Some(catalog) = self
            .manual
            .as_ref()
            .and_then(|evidence| evidence.shared_catalog.as_ref())
        {
            self.core.refresh_menus(catalog);
            if self
                .state
                .status
                .clients
                .iter()
                .any(|status| status.menu_broken)
            {
                self.refresh_status();
            }
        }
    }

    /// An offline report permanently withdraws this validation's copyable
    /// evidence. A later online report cannot restore it: copying requires a
    /// fresh successful validation. `Unknown` is a report that did not look at
    /// the network, such as every status read of the ordinary app, and proves
    /// nothing against a validation that just succeeded.
    fn observe_network(&mut self, network: NetworkState) {
        if network == NetworkState::Offline
            && let Some(endpoint) = self.manual.as_mut().and_then(|e| e.endpoint.as_mut())
        {
            endpoint.network = network;
        }
    }

    /// What failed with the last key or models may work with these.
    fn forget_failed_writes(&mut self) {
        if let Some(results) = self.state.results.as_mut() {
            results
                .outcomes
                .retain(|outcome| outcome.status != OutcomeStatus::Failed);
            results.issue = None;
        }
    }

    /// Whether this exact installed client + scope may be sent to a write. The
    /// core owns the support policy; the contract's manual-steps method is also
    /// never an automatic target.
    pub fn is_setup_supported(&self, target: &Target) -> bool {
        self.capabilities().configure
            && self.status_for(target.client).is_some_and(|status| {
                status.installed
                    && status.method != ConfigureMethod::Steps
                    && status.scopes.contains(&target.scope)
            })
            && self.core.setup_supported(target)
    }

    /// Whether this row has a button that sets the client up.
    pub fn is_offered(&self, target: &Target) -> bool {
        self.is_setup_supported(target)
    }

    /// Whether any installed row has a WSL2 scope to explain.
    pub fn has_wsl_scopes(&self) -> bool {
        self.installed_clients().iter().any(|status| {
            status
                .scopes
                .iter()
                .any(|scope| matches!(scope, Scope::Wsl { .. }))
        })
    }

    /// Whether this WSL scope is shown from retained last-known evidence
    /// rather than a fresh running probe. Detection and Rescan list such rows
    /// without starting the distribution or reading its filesystem; only an
    /// explicit Replace or Undo on the row may act on the named target. A WSL
    /// scope that is not last-known and not marked not-running is a current row
    /// read from a running distribution in this scan.
    pub fn is_last_known_scope(&self, target: &Target) -> bool {
        matches!(&target.scope, Scope::Wsl { .. })
            && self
                .status_for(target.client)
                .is_some_and(|status| status.is_last_known(&target.scope))
    }

    /// Whether this cached WSL scope's distribution is known not to be running.
    pub fn is_wsl_not_running_scope(&self, target: &Target) -> bool {
        matches!(&target.scope, Scope::Wsl { .. })
            && self
                .status_for(target.client)
                .is_some_and(|status| status.is_wsl_not_running(&target.scope))
    }

    /// Whether any listed WSL2 scope is a real write target. The footer and
    /// row notes use this to promise a write only when the same policy would
    /// actually allow one.
    pub fn wsl_setup_supported(&self) -> bool {
        self.installed_clients().iter().any(|status| {
            status.scopes.iter().any(|scope| {
                matches!(scope, Scope::Wsl { .. })
                    && self.is_setup_supported(&Target {
                        client: status.client,
                        scope: scope.clone(),
                    })
            })
        })
    }

    /// Whether the client row has at least one scope this build writes. A row
    /// with only unsupported/WSL/manual scopes must not mount a write button.
    pub fn client_has_setup_supported(&self, client: ClientId) -> bool {
        self.status_for(client).is_some_and(|status| {
            status.scopes.iter().any(|scope| {
                self.is_setup_supported(&Target {
                    client,
                    scope: scope.clone(),
                })
            })
        })
    }

    /// Whether any place of this client is offered.
    fn client_is_offered(&self, client: ClientId) -> bool {
        self.client_has_setup_supported(client)
    }

    /// The method badge for a client row after the live write capability is
    /// applied. Cursor and Cline keep their manual-steps label and every
    /// other row says "not
    /// supported yet" unless one of its scopes can be written.
    pub fn client_method(&self, status: &ClientStatus) -> ConfigureMethod {
        if status.method == ConfigureMethod::Steps {
            return ConfigureMethod::Steps;
        }
        if self.client_has_setup_supported(status.client) {
            if status.method == ConfigureMethod::Unsupported {
                super::contract::configure_method(status.client)
            } else {
                status.method
            }
        } else {
            ConfigureMethod::Unsupported
        }
    }

    /// The method badge for one scope row. The native row is represented by
    /// [`Self::client_method`]; WSL rows use this exact scope.
    pub fn scope_method(&self, status: &ClientStatus, scope: &Scope) -> ConfigureMethod {
        if status.method == ConfigureMethod::Steps {
            return ConfigureMethod::Steps;
        }
        let target = Target {
            client: status.client,
            scope: scope.clone(),
        };
        if self.is_setup_supported(&target) {
            if status.method == ConfigureMethod::Unsupported {
                super::contract::configure_method(status.client)
            } else {
                status.method
            }
        } else {
            ConfigureMethod::Unsupported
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

    /// Installed clients with a button that sets them up.
    pub fn writable_clients(&self) -> Vec<&ClientStatus> {
        let mut clients = self.installed_clients();
        clients.retain(|status| self.client_is_offered(status.client));
        clients
    }

    /// Installed clients the user fills in by hand.
    pub fn manual_clients(&self) -> Vec<&ClientStatus> {
        let mut clients = self.installed_clients();
        clients.retain(|status| status.method == ConfigureMethod::Steps);
        // The same order as the switch on the page with the steps.
        clients.sort_by_key(|status| match status.client.as_str() {
            "cursor" => 0,
            "cline" => 1,
            "openhands" => 2,
            "zoo-code" => 3,
            "qoder" => 4,
            _ => usize::MAX,
        });
        clients
    }

    /// Installed clients this version cannot set up yet.
    pub fn unsupported_clients(&self) -> Vec<&ClientStatus> {
        let mut clients = self.installed_clients();
        clients.retain(|status| {
            status.method != ConfigureMethod::Steps && !self.client_is_offered(status.client)
        });
        clients
    }

    pub fn uninstalled_count(&self) -> usize {
        self.state
            .status
            .clients
            .iter()
            .filter(|client| !client.installed)
            .count()
    }

    /// How many clients the closing disclosure of the list holds.
    pub fn others_count(&self) -> usize {
        self.unsupported_clients().len() + self.uninstalled_count()
    }

    pub fn toggle_others(&mut self) {
        self.state.show_others = !self.state.show_others;
    }

    pub fn status_for(&self, client: ClientId) -> Option<&ClientStatus> {
        self.state
            .status
            .clients
            .iter()
            .find(|status| status.client == client)
    }

    /// What this run reported for one client and scope.
    pub fn outcome(&self, target: &Target) -> Option<&TargetOutcome> {
        self.state.results.as_ref()?.outcome_for(target)
    }

    /// What a row shows for one client and scope: this run's own report first,
    /// then what the client's configuration file says.
    pub fn row_state(&self, target: &Target) -> RowState {
        match self.outcome(target).map(|outcome| outcome.status) {
            Some(OutcomeStatus::Configured) => RowState::Written,
            Some(OutcomeStatus::NeedsRestart) if self.is_settled(target) => RowState::Written,
            Some(OutcomeStatus::NeedsRestart) => RowState::NeedsRestart,
            Some(OutcomeStatus::AwaitingConfirmation) => RowState::NeedsConfirmation,
            Some(OutcomeStatus::Failed) => RowState::Failed,
            Some(OutcomeStatus::Undone | OutcomeStatus::Skipped | OutcomeStatus::ManualSteps)
            | None => {
                if !self.set_up_on_disk(target) {
                    RowState::NotWritten
                } else if is_native_zed(target) {
                    // Zed's settings file is written, but the connection is
                    // still unfinished until the user pastes the key in Zed.
                    RowState::NeedsConfirmation
                } else {
                    RowState::Written
                }
            }
        }
    }

    /// Whether the last look at the files found this client using Alloto.
    fn set_up_on_disk(&self, target: &Target) -> bool {
        match &target.scope {
            Scope::Native => self
                .status_for(target.client)
                .is_some_and(|status| status.configured),
            // A WSL row is never inferred from the host's native config file.
            // Its applied exact-target record (offline backup inventory, keyed
            // by client + distribution) is the only passive evidence that this
            // named row is set up, so a reopened app can still offer Undo for
            // that exact row.
            Scope::Wsl { .. } => self
                .state
                .status
                .backups
                .iter()
                .any(|backup| backup.reference.target == *target),
        }
    }

    /// A later edit can point away from Alloto. Let the person review the
    /// surviving backup on this row, without adding a disconnected client to
    /// automatic sign-out cleanup or the count for Undo All.
    pub fn can_review_restore(&self, target: &Target) -> bool {
        self.can_undo(target)
            || (self.capabilities().undo
                && self.core.has_restore_preview(target)
                && self.row_state(target) == RowState::NotWritten
                && self.outcome(target).is_none()
                && self
                    .state
                    .status
                    .backups
                    .iter()
                    .any(|backup| backup.reference.target == *target))
    }

    /// Whether a row may offer to put the original file back. A pending Zed
    /// row can be undone after reopening only when the core's own `can_undo`
    /// or the real backup inventory proves this exact target has one.
    pub fn can_undo(&self, target: &Target) -> bool {
        // Cherry's setup evidence is its private row receipt. It has no
        // restorable file backup containing the entire chat database.
        if target.client.as_str() == "cherry-studio" && target.scope.is_native() {
            return self.capabilities().undo
                && (self.set_up_on_disk(target)
                    || self
                        .outcome(target)
                        .is_some_and(|r| r.can_undo && r.status != OutcomeStatus::Undone));
        }
        self.capabilities().undo
            && if self.antigravity_undo_first(target) {
                self.outcome(target).is_some_and(|outcome| outcome.can_undo)
            } else {
                matches!(
                    self.row_state(target),
                    RowState::Written | RowState::NeedsRestart | RowState::NeedsConfirmation
                ) && (self.outcome(target).is_some_and(|outcome| outcome.can_undo)
                    || self
                        .state
                        .status
                        .backups
                        .iter()
                        .any(|backup| backup.reference.target == *target))
            }
    }

    fn antigravity_undo_first(&self, target: &Target) -> bool {
        self.outcome(target).is_some_and(|outcome| {
            outcome.status == OutcomeStatus::Failed
                && outcome.issue.as_ref().and_then(|issue| issue.reason)
                    == Some(IssueReason::AntigravityUndoLegacy)
        })
    }

    /// Whether this row's button may be used now.
    pub fn can_write(&self, target: &Target) -> bool {
        self.connected() && self.is_offered(target) && !self.antigravity_undo_first(target)
    }

    /// Whether this run gave the client an earlier key or model list.
    fn is_out_of_date(&self, target: &Target) -> bool {
        self.connected()
            && self
                .written_with
                .get(target)
                .is_some_and(|request| *request != self.evidence_request)
    }

    /// The button that writes a client, unless it already has the key and the
    /// models in use. What an earlier run wrote may be older, so it can be
    /// written again.
    pub fn write_label(&self, target: &Target) -> Option<ButtonLabel> {
        match self.row_state(target) {
            RowState::NotWritten => Some(ButtonLabel::Replace),
            RowState::Failed if self.antigravity_undo_first(target) => None,
            RowState::Failed => Some(ButtonLabel::Retry),
            RowState::Written | RowState::NeedsRestart | RowState::NeedsConfirmation => {
                let repair = *target == Self::codex()
                    && self
                        .status_for(target.client)
                        .is_some_and(|status| status.menu_broken);
                (self.connected()
                    && (repair || self.written_with.get(target) != Some(&self.evidence_request)))
                .then_some(ButtonLabel::ReplaceAgain)
            }
        }
    }

    /// Whether there is more than one write to undo.
    pub fn can_undo_all(&self) -> bool {
        self.state
            .status
            .clients
            .iter()
            .flat_map(|status| {
                status.scopes.iter().map(|scope| Target {
                    client: status.client,
                    scope: scope.clone(),
                })
            })
            .filter(|target| self.can_undo(target))
            .count()
            > 1
    }

    /// No secret or account data in the refresh identity. Either counter
    /// changing invalidates an outstanding result, even on return to a key.
    pub(super) fn quota_identity(&self) -> Option<(u64, u64)> {
        let evidence = self.manual.as_ref()?;
        (self.connected()
            && !self.state.simulated
            && self.validator.as_ref()?.subscription_reads()
            && evidence.request != 0
            && evidence.request == self.evidence_request
            && self.key_entry.as_ref()?.revision() == evidence.revision
            && evidence.shared_catalog.is_some())
        .then_some((evidence.request, evidence.revision))
    }

    /// Only the worker owns a transient zeroizing key. Reuse the endpoint
    /// and exact catalog binding from the successful validation.
    pub(super) fn quota_job(
        &self,
    ) -> Option<
        impl FnOnce() -> Result<Option<model_api::SubscriptionQuota>, model_api::Issue> + Send + 'static,
    > {
        self.quota_identity()?;
        let (key, catalog) = self.verified_pair()?;
        let endpoint = catalog.endpoint().clone();
        Some(move || model_api::fetch_quota(&model_api::ApiKey::parse(key.expose())?, &endpoint))
    }

    /// The exact key/catalog pair an accepted explicit Test left for
    /// configuration and retry.
    ///
    /// It fails closed unless the evidence still belongs to the current
    /// request, the key revision did not move, a transport catalog was actually
    /// retained, and that catalog is bound to the key the Test would pick now
    /// (the private unsaved draft is preferred over the saved/active key). The
    /// returned key is a transient copy; nothing stores it.
    fn verified_handoff(&self) -> Option<(ApiKey, model_api::Catalog)> {
        self.verified_pair()
            .map(|(key, catalog)| (key, catalog.clone()))
    }

    fn verified_pair(&self) -> Option<(ApiKey, &model_api::Catalog)> {
        let evidence = self.manual.as_ref()?;
        if evidence.request == 0 || evidence.request != self.evidence_request {
            return None;
        }
        let entry = self.key_entry.as_ref()?;
        if evidence.revision != entry.revision() {
            return None;
        }
        let catalog = evidence.shared_catalog.as_ref()?;
        let key = entry.test_candidate()?;
        let parsed = model_api::ApiKey::parse(key.expose()).ok()?;
        if !catalog.belongs_to(&parsed) {
            return None;
        }
        Some((key, catalog))
    }

    /// Write one client, also after a failure or with a newer key.
    pub fn write_target(&mut self, target: &Target) -> Option<&Report> {
        let routed = self.write_target_requested(target);
        self.note_menu_write(target, routed);
        self.state.results.as_ref().filter(|_| routed)
    }

    fn write_target_requested(&mut self, target: &Target) -> bool {
        if self.antigravity_undo_first(target) {
            return false;
        }
        if !self.capabilities().configure {
            self.state.notice = Some(self.copy().configure_unavailable_guidance().to_owned());
            return false;
        }
        if let Some(gate) = self.update_gate() {
            let notice = match gate {
                UpdateGate::RestartInProgress | UpdateGate::RestartAlreadyRequested => {
                    self.update_gate_notice(gate)
                }
                _ => self.copy().wait_for_pending_request(),
            };
            self.state.notice = Some(notice.to_owned());
            return false;
        }
        if !self.begin_setup_request() {
            return false;
        }
        let routed = self.write_target_inner(target);
        self.finish_setup_request();
        routed
    }

    fn write_target_inner(&mut self, target: &Target) -> bool {
        let handoff = self.verified_handoff();
        // Only the explicit preview fake may fall back to its fixed token and
        // presentation catalog. A real ordinary core never configures from
        // display data.
        let preview = self
            .state
            .catalog
            .clone()
            .filter(|_| self.capabilities().demo_token && self.manual.is_some());
        let dsh_default = match self.menu_catalog() {
            Some(catalog) => client_menu(DSH_CLIENT_ID, catalog, &self.core.model_choice()).default,
            None => preview.as_ref().and_then(|catalog| {
                dsh_default_from(catalog.models.iter().map(|model| model.id.as_str()))
            }),
        };
        // The client may have changed since its button was drawn, so it is
        // checked again before any route is reached.
        if (handoff.is_some() || preview.is_some()) && !self.is_setup_supported(target) {
            self.state.notice = Some(self.copy().client_changed_guidance().to_owned());
            return false;
        }
        let targets = std::slice::from_ref(target);
        let report = if let Some((key, catalog)) = handoff {
            self.core.configure_validated(&key, &catalog, targets)
        } else {
            preview.map(|catalog| {
                // Preview and test cores ignore the key value.
                let key = ApiKey::new(super::mock::DEMO_TOKEN);
                self.core.configure(&key, &catalog, targets)
            })
        };
        let Some(report) = report else {
            self.state.notice = Some(self.copy().no_key_guidance().to_owned());
            return false;
        };
        self.record_write(report, dsh_default);
        self.state.notice = None;
        true
    }

    /// Merge one write's outcomes into the rows and read the files again, so
    /// the list and the backups match what is on disk now.
    fn record_write(&mut self, mut report: Report, dsh_default: Option<String>) {
        // One row per client + scope keeps the summary and the detail equal.
        report.dedupe_outcomes();
        self.observe_network(report.network);
        for outcome in &report.outcomes {
            self.written_with
                .insert(outcome.target.clone(), self.evidence_request);
            self.note_change(&outcome.target);
            if outcome.target == Self::codex() {
                self.earlier_chats_restored = 0;
            }
        }
        if report.outcomes.iter().any(|outcome| {
            outcome.target.client.as_str() == DSH_CLIENT_ID
                && matches!(
                    outcome.status,
                    OutcomeStatus::Configured | OutcomeStatus::NeedsRestart
                )
        }) {
            self.dsh_default = dsh_default;
        }
        let issue = report.issue.clone();
        // A WSL-only write must not touch unrelated native Codex chat state.
        let touches_native = report
            .outcomes
            .iter()
            .any(|outcome| outcome.target.scope.is_native());
        match self.state.results.as_mut() {
            Some(results) => {
                results.replace_outcomes(report);
                results.issue = issue;
            }
            None => self.state.results = Some(report),
        }
        self.refresh_status();
        if touches_native && self.codex_on_alloto() {
            self.change_earlier_chats(Some(self.earlier_chats_on()));
        }
    }

    fn codex() -> Target {
        Target::native(ClientId::from_static("codex"))
    }

    fn codex_on_alloto(&self) -> bool {
        matches!(
            self.row_state(&Self::codex()),
            RowState::Written | RowState::NeedsRestart
        )
    }

    /// Whether earlier Codex chats are to use Alloto too. Off until chosen.
    pub fn earlier_chats_on(&self) -> bool {
        self.earlier_chats_choice
            .unwrap_or_else(|| self.earlier_chats.is_some_and(|chats| chats.follow))
    }

    /// The option under the Codex row: how many chats it is about, and what it
    /// does or did.
    pub fn earlier_chats_option(&self) -> Option<(usize, Tone, String)> {
        let copy = self.copy();
        let chats = self.earlier_chats?;
        let total = chats.original + chats.moved;
        let codex = Self::codex();
        let on_alloto = self.codex_on_alloto();
        if total == 0 || !self.is_setup_supported(&codex) {
            return None;
        }
        let on = self.earlier_chats_on();
        let (tone, text) = if self.earlier_chats_failed {
            (Tone::Bad, copy.earlier_chats_failed().to_owned())
        } else if on && on_alloto {
            let text =
                copy.earlier_chats_moved(chats.moved, chats.original, self.has_chatgpt_app());
            (Tone::Quiet, text)
        } else if chats.moved > 0 {
            (
                Tone::Quiet,
                copy.earlier_chats_still_moved(chats.moved, self.has_chatgpt_app()),
            )
        } else if on {
            (Tone::Quiet, copy.earlier_chats_move().to_owned())
        } else {
            (Tone::Quiet, copy.earlier_chats_stay().to_owned())
        };
        Some((total, tone, text))
    }

    /// Before a write this only keeps the choice; the write acts on it. Once
    /// Codex is on Alloto the chats change at once.
    pub fn toggle_earlier_chats(&mut self) {
        let on = !self.earlier_chats_on();
        if !self.codex_on_alloto() {
            self.earlier_chats_choice = Some(on);
        } else if self.begin_setup_request() {
            self.earlier_chats_choice = Some(on);
            self.change_earlier_chats(Some(on));
            self.finish_setup_request();
        }
    }

    /// Change the chats that had to wait, and those of a Codex that was undone
    /// or set up elsewhere since. Says whether the page changed.
    pub fn sync_earlier_chats(&mut self) -> bool {
        if !self.capabilities().configure
            || self.setup_in_flight
            || self.restart_write_gate().is_some()
        {
            return false;
        }
        let before = (self.earlier_chats, self.earlier_chats_failed);
        self.change_earlier_chats(None);
        before != (self.earlier_chats, self.earlier_chats_failed)
    }

    /// Whether some chats are still to change, because Codex has them open.
    pub fn earlier_chats_waiting(&self) -> bool {
        self.earlier_chats.is_some_and(|chats| {
            if self.earlier_chats_on() && self.codex_on_alloto() {
                chats.original > 0
            } else {
                chats.moved > 0
            }
        })
    }

    fn change_earlier_chats(&mut self, choice: Option<bool>) {
        let catalog = self.verified_handoff().map(|(_, catalog)| catalog);
        let result = self.core.sync_earlier_chats(choice, catalog.as_ref());
        self.earlier_chats_failed = result.is_err();
        self.earlier_chats_restored += result.map_or(0, |done| done.restored);
        self.earlier_chats = self.core.earlier_chats();
    }

    /// What is left to do after an undo, in the row it was for.
    fn undone_text(&self, target: &Target) -> String {
        if target.client.as_str() == "cherry-studio" {
            return self.copy().cherry_undone().to_owned();
        }
        if is_native_zed(target) {
            return self.copy().zed_undo_next_step().to_owned();
        }
        match self.earlier_chats_restored {
            restored if restored > 0 && *target == Self::codex() => {
                self.copy().undo_next_step_with_chats(restored)
            }
            _ => self.copy().undo_next_step().to_owned(),
        }
    }

    /// Whether Codex may be in the ChatGPT app here, and not only on the
    /// command line.
    fn has_chatgpt_app(&self) -> bool {
        !self
            .status_for(ClientId::from_static("codex"))
            .is_some_and(|status| status.command_line_only)
    }

    /// Whether this row is about Codex alone. There is no ChatGPT app inside
    /// WSL either.
    pub fn is_codex_alone(&self, target: &Target) -> bool {
        target.client.as_str() == "codex" && !(target.scope.is_native() && self.has_chatgpt_app())
    }

    /// The name of a client and the place it is in.
    pub fn target_label(&self, target: &Target) -> String {
        if target.scope.is_native() && self.is_codex_alone(target) {
            "Codex".to_owned()
        } else {
            self.copy().backup_target_label(target)
        }
    }

    /// Clients that were just undone hold whatever they held before.
    fn forget_undone(&mut self, report: &Report) {
        for outcome in &report.outcomes {
            if outcome.status == OutcomeStatus::Undone {
                self.note_change(&outcome.target);
                self.written_with.remove(&outcome.target);
                self.forget_menu_write(&outcome.target);
                if outcome.target == Self::codex() {
                    self.earlier_chats_restored = 0;
                }
                if outcome.target.client.as_str() == DSH_CLIENT_ID {
                    self.dsh_default = None;
                }
            }
        }
    }

    pub fn open_steps(&mut self, client: ClientId) {
        self.state.steps_focus = Some(client);
        self.state.screen = Screen::Steps;
        self.state.notice = None;
    }

    pub fn back_to_clients(&mut self) {
        self.state.screen = Screen::Clients;
        self.state.notice = None;
    }

    pub fn undo_target(&mut self, target: Target) -> bool {
        if !self.capabilities().undo {
            self.state.notice = Some(self.copy().undo_unavailable_guidance().to_owned());
            return false;
        }
        if !self.begin_setup_request() {
            return false;
        }
        let report = self.core.undo(Selection::new([target.clone()]));
        let restored = self.apply_undo(target, report);
        self.finish_setup_request();
        restored
    }

    // A failed, missing or unrelated outcome cannot authorize any subsequent
    // writes to Codex chat files, even if other chats were already waiting.
    fn refresh_after_restore(&mut self, target: &Target, restored: bool) {
        self.refresh_status();
        if restored && *target == Self::codex() {
            self.change_earlier_chats(None);
        }
    }

    fn apply_undo(&mut self, target: Target, report: Report) -> bool {
        self.observe_network(report.network);
        self.forget_undone(&report);
        let issue = report.issue.clone().or_else(|| {
            let issue = report.outcome_for(&target)?.issue.as_ref()?;
            match issue.reason {
                Some(
                    IssueReason::AntigravityAdminSettings
                    | IssueReason::AntigravityGatewayCredentials,
                ) => Some(issue.clone()),
                _ if target.client.as_str() == "cherry-studio" => Some(issue.clone()),
                // ZCode's own conflict and busy-file outcomes carry the
                // exact next step; other clients keep the existing gate.
                _ if target.client.as_str() == "zcode"
                    && matches!(
                        issue.code,
                        super::contract::ErrorCode::Conflict | super::contract::ErrorCode::FileBusy
                    ) =>
                {
                    Some(issue.clone())
                }
                _ => None,
            }
        });
        let undone = report
            .outcome_for(&target)
            .filter(|outcome| outcome.status == super::contract::OutcomeStatus::Undone)
            .cloned();
        let changed =
            report.issue.is_none() && undone.as_ref().is_some_and(|row| row.issue.is_none());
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
        self.refresh_after_restore(&target, changed);
        self.state.notice = match issue {
            Some(issue) => {
                let hint = match target.client.as_str() {
                    "cherry-studio" => self.copy().cherry_issue(&issue),
                    "zcode" => self.copy().zcode_issue(&issue),
                    _ => None,
                };
                Some(
                    hint.map(str::to_owned)
                        .unwrap_or_else(|| self.copy().error(&issue).combined()),
                )
            }
            // The row says it.
            None if changed => None,
            None => Some(self.copy().undo_nothing_changed().to_owned()),
        };
        changed
    }

    /// Restore exactly the backup selected in Settings.
    ///
    /// Success is claimed only when the core reports that same target as
    /// undone after its journaled terminal verification. The list and report
    /// are then refreshed from the core; a restore error and a refresh error
    /// are both kept in the keyed feedback rather than one replacing the other.
    pub fn restore_backup(&mut self, backup: Backup) -> bool {
        if !self.capabilities().undo {
            self.state.settings.notice = Some(self.copy().undo_unavailable_guidance().to_owned());
            return false;
        }
        if !self.begin_setup_request() {
            return false;
        }
        let report = self
            .core
            .undo(Selection::for_backups([backup.backup_ref()]));
        let restored = self.apply_backup_restore(backup, report);
        self.finish_setup_request();
        restored
    }

    fn apply_backup_restore(&mut self, backup: Backup, report: Report) -> bool {
        let target = backup.reference.target.clone();
        self.observe_network(report.network);
        self.forget_undone(&report);
        let issue = report.issue.clone().or_else(|| {
            report
                .outcome_for(&target)
                .and_then(|outcome| outcome.issue.clone())
        });
        let outcome = report.outcome_for(&target).cloned();
        let restored = issue.is_none()
            && outcome
                .as_ref()
                .is_some_and(|outcome| outcome.status == super::contract::OutcomeStatus::Undone);
        if let Some(results) = self.state.results.as_mut()
            && let Some(outcome) =
                outcome.filter(|outcome| outcome.status == super::contract::OutcomeStatus::Undone)
        {
            // A restore from Settings changes only the matching results row.
            let mut replacement = report.clone();
            replacement.outcomes = vec![outcome];
            results.replace_outcomes(replacement);
        }

        self.refresh_after_restore(&target, restored);
        let refresh_issue = self.state.status.issue.clone();
        let label = self.target_label(&target);
        let mut message = match (issue, restored) {
            (Some(issue), _) => self.copy().backup_restore_failed(&label, &issue),
            (None, true) => self.copy().backup_restored(&label),
            (None, false) => self.copy().backup_restore_nothing(&label),
        };
        if let Some(issue) = refresh_issue {
            message = format!("{message} {}", self.copy().backup_refresh_failed(&issue));
        }
        self.state.settings.restore = Some(BackupRestoreFeedback {
            backup,
            restored,
            message,
        });
        restored
    }

    pub fn undo_all(&mut self) -> BulkRestore {
        self.try_undo_all(&[])
    }

    /// Only a fresh, complete undo may authorize the automatic part of sign-out.
    pub fn restore_before_sign_out(&mut self) -> BulkRestore {
        let targets = self.targets_set_up();
        if targets.is_empty() {
            return BulkRestore {
                complete: true,
                restored_codex: false,
            };
        }
        self.try_undo_all(&targets)
    }

    fn try_undo_all(&mut self, expected: &[Target]) -> BulkRestore {
        if !self.capabilities().undo {
            self.state.notice = Some(self.copy().undo_unavailable_guidance().to_owned());
            return BulkRestore::default();
        }
        if !self.begin_setup_request() {
            return BulkRestore::default();
        }
        let restored = self.undo_all_inner(expected);
        self.finish_setup_request();
        restored
    }

    fn undo_all_inner(&mut self, expected: &[Target]) -> BulkRestore {
        // D1's `undo --all` means every recorded change, not only the rows
        // currently rendered. The adapter owns that lookup.
        let report = self.core.undo(Selection::all_recorded());
        self.observe_network(report.network);
        self.forget_undone(&report);
        let incomplete = expected.iter().filter(|target| {
            !report
                .outcome_for(target)
                .is_some_and(|row| row.status == OutcomeStatus::Undone)
        });
        let mut unfinished: Vec<_> = incomplete.map(|target| self.target_label(target)).collect();
        for row in &report.outcomes {
            if (row.status == OutcomeStatus::Failed || row.issue.is_some())
                && !expected.contains(&row.target)
            {
                unfinished.push(self.target_label(&row.target));
            }
        }
        let issue = report
            .issue
            .as_ref()
            .or_else(|| report.outcomes.iter().find_map(|row| row.issue.as_ref()));
        let complete = issue.is_none() && unfinished.is_empty();
        let mut notice = issue.map(|issue| self.copy().error(issue).combined());
        if !unfinished.is_empty() {
            let names = unfinished.join(", ");
            notice = Some(match notice {
                Some(detail) => format!("{names} — {detail}"),
                None => format!("{names} — {}", self.copy().restore_incomplete()),
            });
        }
        // Look only at this report. Previous results may still contain an
        // older Codex undo when this attempt only restored Claude or WSL.
        let restored_codex = report
            .outcome_for(&Self::codex())
            .is_some_and(|row| row.status == OutcomeStatus::Undone && row.issue.is_none());
        // Keep the existing resync for an explicit Restore All with no
        // records. Sign-out never uses this fallback.
        let sync_empty = expected.is_empty() && report.outcomes.is_empty() && complete;
        if let Some(results) = self.state.results.as_mut() {
            results.replace_outcomes(report);
        } else {
            self.state.results = Some(report);
        }
        self.refresh_status();
        if restored_codex || sync_empty {
            self.change_earlier_chats(None);
        }
        self.state.notice = notice;
        BulkRestore {
            complete,
            restored_codex,
        }
    }

    pub fn refresh_status(&mut self) {
        let status = self.core.status();
        self.observe_network(status.network);
        self.state.status = status;
        self.earlier_chats = self.core.earlier_chats();
    }

    /// The user asked to look again: read everything, and stop calling a file
    /// written once someone has changed it back.
    pub fn rescan(&mut self) {
        self.refresh_status();
        self.settle_apps();
        self.sync_earlier_chats();
        let Some(results) = self.state.results.as_mut() else {
            return;
        };
        let clients = &self.state.status.clients;
        results.outcomes.retain(|outcome| {
            !matches!(
                outcome.status,
                OutcomeStatus::Configured
                    | OutcomeStatus::NeedsRestart
                    | OutcomeStatus::AwaitingConfirmation
            ) || !outcome.target.scope.is_native()
                || !clients.iter().any(|status| {
                    status.client == outcome.target.client
                        && status.config_path.is_some()
                        && !status.configured
                })
        });
    }

    /// Whether this session can offer any update action.
    ///
    /// A supported injected backend always qualifies. An ordinary session has
    /// none, so a capability flag alone never enables the controls there and
    /// every update action stays disabled and reported as unavailable rather
    /// than failed. Only the explicitly marked preview keeps its fixed inline
    /// fake seam.
    pub fn update_supported(&self) -> bool {
        match &self.update_backend {
            Some(backend) => backend.availability() == UpdateAvailability::Supported,
            None => self.state.simulated && self.capabilities().check_updates,
        }
    }

    /// Whether this session may persist the automatic-update switch and count
    /// as supporting automatic checks.
    ///
    /// An attached backend must opt in explicitly. A preview keeps its switch tied
    /// to the loaded store, but its fixed inline check has no attached backend
    /// and stays manual-only at startup.
    fn automatic_update_supported(&self) -> bool {
        match &self.update_backend {
            Some(backend) => {
                backend.availability() == UpdateAvailability::Supported
                    && backend.automatic_checks_supported()
            }
            None => self.state.simulated && self.capabilities().check_updates,
        }
    }

    fn mark_update_unavailable(&mut self) {
        if let Some(gate) = self.restart_write_gate() {
            self.refuse_update_gate(gate);
            return;
        }
        self.update_available = None;
        self.update_staged = None;
        self.update_retry = None;
        self.update_pending = None;
        self.state.settings.update = UpdateState::Unavailable;
        self.state.settings.notice = Some(self.copy().update_unavailable_guidance().to_owned());
    }

    fn update_busy(&self) -> bool {
        self.update_pending.is_some()
            || matches!(
                self.state.settings.update,
                UpdateState::Checking | UpdateState::Downloading { .. } | UpdateState::Restarting
            )
    }

    /// Why a restart or retry must wait, if it must. Credential writes and
    /// setup/rollback requests come first. A check and a download touch
    /// nothing those use, so they wait only for a restart.
    pub fn update_gate(&self) -> Option<UpdateGate> {
        if self.key_entry_is_writing() {
            Some(UpdateGate::KeyWrite)
        } else if self.setup_in_flight {
            Some(UpdateGate::Configure)
        } else {
            self.restart_write_gate()
        }
    }

    fn restart_write_gate(&self) -> Option<UpdateGate> {
        if self.update_handed_off {
            Some(UpdateGate::RestartAlreadyRequested)
        } else if self
            .update_pending
            .as_ref()
            .is_some_and(|pending| pending.step == UpdateStep::Restart)
        {
            Some(UpdateGate::RestartInProgress)
        } else {
            None
        }
    }

    fn update_gate_notice(&self, gate: UpdateGate) -> &'static str {
        match gate {
            UpdateGate::KeyWrite => self.copy().update_wait_for_key_write(),
            UpdateGate::Configure => self.copy().update_wait_for_configure(),
            UpdateGate::RestartInProgress => self.copy().update_busy(),
            UpdateGate::RestartAlreadyRequested => self.copy().update_restart_succeeded(),
        }
    }

    fn refuse_restart_write(&mut self) -> bool {
        let Some(gate) = self.restart_write_gate() else {
            return false;
        };
        self.state.notice = Some(self.update_gate_notice(gate).to_owned());
        true
    }

    fn refuse_update_gate(&mut self, gate: UpdateGate) {
        self.state.settings.notice = Some(self.update_gate_notice(gate).to_owned());
    }

    fn next_update_attempt(&mut self, step: UpdateStep, version: Option<String>) -> UpdateAttempt {
        // Attempts remain distinct even across sessions.
        static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(1);
        let attempt = UpdateAttempt(NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed));
        self.update_pending = Some(PendingUpdate {
            attempt,
            step,
            version,
        });
        attempt
    }

    /// Start one manual check, off the UI thread when a backend is attached.
    ///
    /// No artifact is requested by a check, and nothing happens without a
    /// supported backend.
    pub fn begin_update_check(&mut self) -> Option<UpdateCheckJob> {
        if !self.update_supported() {
            self.mark_update_unavailable();
            return None;
        }
        if self.update_busy() {
            self.state.settings.notice = Some(self.copy().update_busy().to_owned());
            return None;
        }
        if let Some(gate) = self.restart_write_gate() {
            self.refuse_update_gate(gate);
            return None;
        }
        let Some(backend) = self.update_backend.clone() else {
            // Preview-only fallback: the fixed fake answers inline and starts
            // no background work.
            self.check_for_updates();
            return None;
        };
        let attempt = self.next_update_attempt(UpdateStep::Check, None);
        self.update_available = None;
        self.update_staged = None;
        self.update_retry = None;
        self.state.settings.update = UpdateState::Checking;
        Some(UpdateCheckJob { backend, attempt })
    }

    /// Start one automatic check only when an attached backend exists, the
    /// switch is on, the preferences were loaded from a durable store, and
    /// that backend explicitly supports automatic checks. A version that is
    /// waiting for the restart is left alone. The preview's inline check stays
    /// manual-only.
    pub fn begin_automatic_update_check(&mut self) -> Option<UpdateCheckJob> {
        if self.update_backend.is_none()
            || !self.auto_update_on()
            || matches!(self.state.settings.update, UpdateState::Staged(_))
        {
            return None;
        }
        self.begin_update_check()
    }

    /// Start the confirmed download of the release a successful check selected.
    ///
    /// A check never downloads by itself, and this action is refused unless an
    /// explicit Available result is still current.
    pub fn begin_update_download(&mut self) -> Option<UpdateDownloadJob> {
        if !self.update_supported() {
            self.mark_update_unavailable();
            return None;
        }
        if self.update_busy() {
            self.state.settings.notice = Some(self.copy().update_busy().to_owned());
            return None;
        }
        if let Some(gate) = self.restart_write_gate() {
            self.refuse_update_gate(gate);
            return None;
        }
        let Some(update) = self.update_available.clone() else {
            self.state.settings.notice = Some(self.copy().update_download_not_ready().to_owned());
            return None;
        };
        let Some(backend) = self.update_backend.clone() else {
            self.state.settings.notice = Some(self.copy().update_download_not_ready().to_owned());
            return None;
        };
        let attempt = self.next_update_attempt(UpdateStep::Download, Some(update.version.clone()));
        self.update_retry = None;
        self.state.settings.update = UpdateState::Downloading {
            version: update.version.clone(),
            progress: UpdateProgress::default(),
        };
        Some(UpdateDownloadJob {
            backend,
            update,
            attempt,
        })
    }

    /// Apply one bounded progress report for the running download attempt.
    /// A report that arrives for another state or for a different attempt is
    /// ignored. Returns false when ignored.
    pub fn apply_update_progress(
        &mut self,
        attempt: UpdateAttempt,
        progress: UpdateProgress,
    ) -> bool {
        if !matches!(
            self.update_pending.as_ref(),
            Some(pending)
                if pending.attempt == attempt && pending.step == UpdateStep::Download
        ) {
            return false;
        }
        let UpdateState::Downloading {
            progress: current, ..
        } = &mut self.state.settings.update
        else {
            return false;
        };
        *current = progress;
        true
    }

    /// Whether the background executor still owes this session an update
    /// outcome. The view uses this to keep the controls busy.
    pub fn update_pending(&self) -> bool {
        self.update_pending.is_some()
    }

    /// Whether the backend accepted a restart request in this run.
    pub fn update_restart_requested(&self) -> bool {
        self.update_handed_off
    }

    /// The confirmed release whose restart the backend accepted, if any.
    pub fn update_handoff_version(&self) -> Option<&str> {
        self.update_handoff_version.as_deref()
    }

    /// Leave the selected release for later: drops the download offer without
    /// downloading, restarting, or writing anything. A verified staged update
    /// and its Restart button are kept. Ignored while a step is running or
    /// after a restart request was accepted.
    pub fn leave_update_for_later(&mut self) -> bool {
        if self.update_busy() || self.update_handed_off {
            return false;
        }
        if !matches!(self.state.settings.update, UpdateState::Available(_)) {
            return false;
        }
        self.update_available = None;
        self.update_retry = None;
        self.state.settings.update = UpdateState::Idle;
        self.state.settings.notice = None;
        true
    }

    /// Start the explicit restart into a verified staged update. Nothing in
    /// this slice starts a process by itself.
    pub fn begin_update_restart(&mut self) -> Option<UpdateRestartJob> {
        if !self.update_supported() {
            self.mark_update_unavailable();
            return None;
        }
        if self.update_busy() {
            self.state.settings.notice = Some(self.copy().update_busy().to_owned());
            return None;
        }
        if let Some(gate) = self.update_gate() {
            self.refuse_update_gate(gate);
            return None;
        }
        let Some(staged) = self.update_staged.clone() else {
            self.state.settings.notice = Some(self.copy().update_restart_not_ready().to_owned());
            return None;
        };
        let Some(backend) = self.update_backend.clone() else {
            self.state.settings.notice = Some(self.copy().update_restart_not_ready().to_owned());
            return None;
        };
        let attempt = self.next_update_attempt(UpdateStep::Restart, Some(staged.version.clone()));
        self.update_retry = None;
        self.state.settings.update = UpdateState::Restarting;
        Some(UpdateRestartJob {
            backend,
            staged,
            attempt,
        })
    }

    /// Cancel only an unsubmitted restart. Consuming the job proves it cannot
    /// still execute; a dispatched worker must return its own outcome.
    pub fn cancel_update_restart(&mut self, job: UpdateRestartJob) -> bool {
        if !self.update_pending.as_ref().is_some_and(|pending| {
            pending.attempt == job.attempt && pending.step == UpdateStep::Restart
        }) {
            return false;
        }
        self.update_pending = None;
        self.state.settings.update = UpdateState::Staged(job.staged.version);
        true
    }

    /// Retry only the step that failed. A failed check never starts a download,
    /// and a failed download never starts a restart. Retry is deferred while a
    /// credential write or a setup/rollback request is pending and is refused
    /// after an accepted restart.
    pub fn retry_update(&mut self) -> Option<UpdateJob> {
        if !self.update_supported() {
            self.mark_update_unavailable();
            return None;
        }
        if let Some(gate) = self.update_gate() {
            self.refuse_update_gate(gate);
            return None;
        }
        match self.update_retry {
            Some(UpdateRetry::Check) => self.begin_update_check().map(UpdateJob::Check),
            Some(UpdateRetry::Download) => self.begin_update_download().map(UpdateJob::Download),
            Some(UpdateRetry::Restart) => self.begin_update_restart().map(UpdateJob::Restart),
            None => {
                if self.state.settings.notice.is_none() {
                    self.state.settings.notice =
                        Some(self.copy().update_retry_nothing().to_owned());
                }
                None
            }
        }
    }

    /// Apply one background update outcome. Returns false when the outcome is
    /// not for the attempt the session is currently waiting for.
    pub fn apply_update_outcome(&mut self, outcome: UpdateOutcome) -> bool {
        let accepted = self.update_pending.as_ref().is_some_and(|pending| {
            pending.attempt == outcome.attempt() && pending.step == outcome.step()
        });
        if !accepted {
            return false;
        }
        let version = self.update_pending.as_ref().and_then(|p| p.version.clone());
        let applied = match outcome {
            UpdateOutcome::Checked { result, .. } => self.apply_update_check(result),
            UpdateOutcome::Downloaded { result, .. } => {
                self.apply_update_download(version.clone(), result)
            }
            UpdateOutcome::Restarted { result, .. } => self.apply_update_restart(version, result),
        };
        if applied {
            self.update_pending = None;
        }
        applied
    }

    fn apply_update_check(&mut self, result: Result<UpdateCheck, Issue>) -> bool {
        if self.state.settings.update != UpdateState::Checking {
            return false;
        }
        match result {
            Ok(UpdateCheck::UpToDate) => {
                self.update_available = None;
                self.update_retry = None;
                self.state.settings.update = UpdateState::UpToDate;
            }
            Ok(UpdateCheck::NoCompatibleRelease) => {
                self.update_available = None;
                self.update_retry = None;
                self.state.settings.update = UpdateState::NoCompatibleRelease;
            }
            Ok(UpdateCheck::Available(update)) => {
                self.update_available = Some(update.clone());
                self.update_retry = None;
                self.state.settings.update = UpdateState::Available(update.version);
            }
            Err(issue) => {
                self.update_available = None;
                self.update_retry = Some(UpdateRetry::Check);
                self.state.settings.update = UpdateState::Failed(issue);
            }
        }
        true
    }

    fn apply_update_download(
        &mut self,
        requested: Option<String>,
        result: Result<StagedUpdate, Issue>,
    ) -> bool {
        if !matches!(self.state.settings.update, UpdateState::Downloading { .. }) {
            return false;
        }
        // The staged handoff must name exactly the release this attempt
        // downloaded; a result for any other version is ignored as stale and
        // leaves the current state alone.
        match result {
            Ok(staged) if requested.as_deref() == Some(staged.version.as_str()) => {
                self.update_retry = None;
                self.state.settings.update = UpdateState::Staged(staged.version.clone());
                self.update_staged = Some(staged);
            }
            Ok(_) => {
                // The verified handoff named a release other than the one this
                // attempt requested. It is never staged; the offer becomes a
                // failed download that can be retried explicitly.
                self.update_retry = Some(UpdateRetry::Download);
                self.state.settings.update =
                    UpdateState::Failed(Issue::new(super::contract::ErrorCode::Conflict));
            }
            Err(issue) => {
                self.update_retry = Some(UpdateRetry::Download);
                self.state.settings.update = UpdateState::Failed(issue);
            }
        }
        true
    }

    fn apply_update_restart(
        &mut self,
        requested_version: Option<String>,
        result: Result<(), Issue>,
    ) -> bool {
        if self.state.settings.update != UpdateState::Restarting {
            return false;
        }
        match result {
            Ok(()) => {
                // Acceptance means the restart was requested, never that the
                // app is already on the new release. The confirmed release is
                // exactly the one this attempt staged and requested.
                self.update_retry = None;
                self.update_available = None;
                self.update_handed_off = true;
                self.update_handoff_version = requested_version;
                self.state.settings.update = UpdateState::RestartRequested;
            }
            Err(issue) => {
                self.update_retry = Some(UpdateRetry::Restart);
                self.state.settings.update = UpdateState::Failed(issue);
            }
        }
        true
    }

    /// The synchronous preview/test check retained for preview cores without
    /// a backend. A session with any attached backend never takes this path:
    /// its work must run through [`UiSession::begin_update_check`] off the UI
    /// thread.
    pub fn check_for_updates(&mut self) {
        if self.update_backend.is_some() {
            return;
        }
        if self.capabilities().check_updates {
            // Preview core: the fixed inline fake answers. The real app never
            // reaches this branch because its core advertises no check-update
            // capability and attaches no backend.
            self.state.settings.update = match self.core.check_update() {
                Ok(None) => UpdateState::UpToDate,
                Ok(Some(version)) => UpdateState::Available(version),
                Err(issue) => UpdateState::Failed(issue),
            };
            return;
        }
        self.mark_update_unavailable();
    }

    /// Marks a setup or rollback request as in flight before it reaches the
    /// core, and clears it when the core returns (synchronously today).
    pub fn begin_setup_request(&mut self) -> bool {
        if self.refuse_restart_write() {
            return false;
        }
        if self.setup_in_flight {
            self.state.notice = Some(self.copy().wait_for_pending_request().to_owned());
            return false;
        }
        self.setup_in_flight = true;
        true
    }

    pub fn finish_setup_request(&mut self) {
        self.setup_in_flight = false;
    }

    /// Whether a setup/rollback request is still marked pending. The session's
    /// synchronous route clears it as soon as the core returns; while it is
    /// set, update restart/retry and new writes are refused.
    pub fn setup_request_pending(&self) -> bool {
        self.setup_in_flight
    }

    pub fn sync_models_now(&mut self) -> Option<KeyValidationJob> {
        if !self.capabilities().sync_models {
            self.state.settings.notice = Some(self.copy().sync_unavailable_guidance().to_owned());
            return None;
        }

        // The ordinary launch reads the list for the key in use through the
        // same read-only model transport that verified it. This action never
        // reads the store or uses a draft that was not verified.
        if let Some(entry) = self.key_entry.as_ref()
            && !entry.has_active()
            && !entry.current_is_validated()
        {
            self.state.settings.notice = Some(self.copy().settings_sync_needs_key().to_owned());
            return None;
        }
        if let (Some(entry), Some(validator)) = (self.key_entry.as_mut(), self.validator.clone()) {
            let job = entry.begin_sync(validator);
            // While the request is live the running notice is derived from
            // `key_entry_is_syncing`; storing it here would outlive an edit or
            // replacement that abandons the request.
            self.state.settings.notice = job
                .is_none()
                .then(|| self.copy().settings_sync_busy().to_owned());
            return job;
        }

        // A preview or synchronous core has no credential lifecycle and answers
        // inline with its own fixed result.
        match self.core.sync_models() {
            Ok(last_sync) => {
                self.state.settings.last_sync = last_sync;
                self.state.settings.notice = None;
            }
            Err(_) => {
                // A failed sync never advances or clears the last successful
                // time; the row keeps the previous real value.
                self.state.settings.notice = Some(self.copy().settings_sync_failed().to_owned());
            }
        }
        None
    }

    /// Apply the one Settings sync result that still matches the active request
    /// and key revision. The last successful time advances only for a real,
    /// verified model-list response; a stale or failed result changes nothing.
    pub fn apply_sync_outcome(&mut self, outcome: KeyValidationOutcome) -> bool {
        let Some(result) = self
            .key_entry
            .as_mut()
            .and_then(|entry| entry.apply_sync(outcome))
        else {
            return false;
        };
        match result {
            Ok(validation) => {
                self.state.settings.last_sync = Some(utc_now_label());
                self.state.settings.notice = None;
                // The same key just returned a newer list, so the values it
                // offers and the next write follow that list.
                if let Some(evidence) = self.manual.as_mut()
                    && self
                        .key_entry
                        .as_ref()
                        .is_some_and(|entry| entry.revision() == evidence.revision)
                {
                    evidence.model = model_for_any_client(
                        &validation.catalog,
                        validation.shared_catalog.as_ref(),
                    );
                    evidence.endpoint = validation.endpoint;
                    evidence.shared_catalog = validation.shared_catalog;
                    self.state.catalog = Some(validation.catalog);
                    self.refresh_menus();
                }
            }
            Err(_) => {
                self.state.settings.notice = Some(self.copy().settings_sync_failed().to_owned());
            }
        }
        true
    }

    /// Whether the automatic-sync switch can be changed and persisted.
    ///
    /// Automatic sync at launch is not implemented yet, so it stays disabled
    /// even though the manual [`UiSession::sync_models_now`] action is wired.
    /// A store whose saved values could not be read also does not qualify:
    /// saving over it would replace values this run never saw.
    pub fn sync_toggle_available(&self) -> bool {
        self.capabilities().automatic_sync_models && self.preferences_loaded
    }

    /// Whether the automatic-update switch can be changed and persisted. A
    /// backend that only supports explicit actions keeps it off, and a store
    /// whose saved values could not be read does not qualify.
    pub fn auto_update_toggle_available(&self) -> bool {
        self.automatic_update_supported() && self.preferences_loaded
    }

    pub fn preferences_available(&self) -> bool {
        self.preferences.is_some()
    }

    /// The switch value the view paints. A switch without a store is off.
    pub fn sync_new_models_on(&self) -> bool {
        self.sync_toggle_available() && self.state.settings.sync_new_models
    }

    /// The switch value the view paints. A switch without a store is off.
    pub fn auto_update_on(&self) -> bool {
        self.auto_update_toggle_available() && self.state.settings.auto_update
    }

    pub fn toggle_sync_new_models(&mut self) {
        if !self.capabilities().automatic_sync_models {
            self.state.settings.notice =
                Some(self.copy().settings_sync_automatic_unavailable().to_owned());
            return;
        }
        if !self.sync_toggle_available() {
            self.state.settings.notice =
                Some(self.copy().settings_preferences_unavailable().to_owned());
            return;
        }
        let next = !self.state.settings.sync_new_models;
        let changes = SettingsChanges {
            sync_new_models: Some(next),
            auto_update: None,
        };
        if self.save_settings_changes(changes) {
            self.state.settings.sync_new_models = next;
        }
    }

    pub fn toggle_auto_update(&mut self) {
        if !self.update_supported() {
            self.state.settings.notice = Some(self.copy().update_unavailable_guidance().to_owned());
            return;
        }
        if !self.auto_update_toggle_available() {
            self.state.settings.notice =
                Some(self.copy().settings_preferences_unavailable().to_owned());
            return;
        }
        let next = !self.state.settings.auto_update;
        let changes = SettingsChanges {
            sync_new_models: None,
            auto_update: Some(next),
        };
        if self.save_settings_changes(changes) {
            self.state.settings.auto_update = next;
        }
    }

    /// The saved remember-key choice depends on both a loaded store and a
    /// platform that can persist the key. Anything else keeps the switch off
    /// and disabled instead of claiming the key will come back.
    pub fn remember_key_available(&self) -> bool {
        self.preferences_loaded
            && matches!(
                self.key_entry_availability(),
                Some(CredentialAvailability::Persistent)
            )
    }

    /// The switch value the view paints. Without both a loaded store and key
    /// persistence the switch is off.
    pub fn remember_key_on(&self) -> bool {
        self.remember_key_available() && self.state.settings.remember_key
    }

    pub fn toggle_remember_key(&mut self) {
        if self.refuse_restart_write() {
            return;
        }
        if !self.remember_key_available() {
            self.state.settings.notice =
                Some(self.copy().settings_remember_unavailable().to_owned());
            return;
        }
        let next = !self.state.settings.remember_key;
        let Some(api) = self.preferences.as_ref().map(std::sync::Arc::clone) else {
            return;
        };
        match api.save_remember_key(next) {
            Ok(()) => self.confirm_preference_write(next),
            Err(PreferenceError::WriteUncertain) => self.reread_preferences(),
            Err(_) => {
                self.state.settings.notice =
                    Some(self.copy().settings_preference_failed().to_owned());
            }
        }
    }

    fn confirm_preference_write(&mut self, remember_key: bool) {
        self.state.settings.remember_key = remember_key;
        self.remember_key_recorded = true;
        self.preferences_write_uncertain = false;
    }

    /// Re-read after an uncertain write. A failed read disables further
    /// writes without guessing which values landed.
    fn reread_preferences(&mut self) {
        self.preferences_write_uncertain = true;
        if let Some(Ok(saved)) = self.preferences.as_ref().map(|api| api.load_full()) {
            self.apply_loaded_preferences(saved);
        } else {
            self.preferences_loaded = false;
        }
    }

    /// Persist only the switches that changed. A failed write leaves both
    /// switches at their previous values and says so; an uncertain write
    /// re-reads the record instead of guessing. The first-change remember
    /// default travels in the same locked update, so it cannot overwrite an
    /// explicit choice another window already stored.
    fn save_settings_changes(&mut self, changes: SettingsChanges) -> bool {
        if let Some(gate) = self.restart_write_gate() {
            self.refuse_update_gate(gate);
            return false;
        }
        if !self.preferences_loaded {
            self.state.settings.notice =
                Some(self.copy().settings_preferences_unavailable().to_owned());
            return false;
        }
        let Some(api) = self.preferences.as_ref().map(std::sync::Arc::clone) else {
            self.state.settings.notice =
                Some(self.copy().settings_preferences_unavailable().to_owned());
            return false;
        };
        let seed = (!self.remember_key_recorded).then_some(self.state.settings.remember_key);
        match api.save_changes(changes, seed) {
            Ok(remember_key) => {
                self.confirm_preference_write(remember_key);
                true
            }
            Err(PreferenceError::WriteUncertain) => {
                self.reread_preferences();
                false
            }
            Err(_) => {
                self.state.settings.notice =
                    Some(self.copy().settings_preference_failed().to_owned());
                false
            }
        }
    }

    pub fn set_steps_focus(&mut self, client: ClientId) {
        self.state.steps_focus = Some(client);
    }

    fn sign_in_lines(&self, copy: Copy, lines: &mut Vec<String>) {
        lines.extend(
            self.sign_in_notice()
                .map(|notice| copy.sign_in_notice(notice).to_owned()),
        );
        let (title, text) = self.sign_in_text();
        lines.push(title.to_owned());
        lines.push(text);
    }

    /// The title of the page before there is a key, and the line under it.
    pub fn sign_in_text(&self) -> (&'static str, String) {
        let copy = self.copy();
        match self.sign_in_stage() {
            SignInStage::Welcome | SignInStage::Manual => {
                (copy.welcome_title(), copy.welcome_text().to_owned())
            }
            SignInStage::Waiting => (copy.waiting_title(), copy.waiting_text().to_owned()),
            SignInStage::Preparing => (copy.preparing_title(), copy.preparing_text().to_owned()),
            SignInStage::NoPlan => (
                copy.no_plan_title(),
                copy.no_plan_text(self.account_email()),
            ),
        }
    }

    /// Every sentence and value on the current page, in reading order. The view
    /// takes them from the same methods; tests read them here.
    pub fn text_snapshot(&self) -> Vec<String> {
        let copy = self.copy();
        let mut lines = vec![copy.screen_title(self.state.screen).to_owned()];
        if self.state.simulated {
            lines.push(copy.demo_data_badge().to_owned());
        }
        lines.push(self.connection_status());
        match self.state.screen {
            Screen::Key if self.connected() => self.connection_lines(copy, &mut lines),
            Screen::Key if self.sign_in_stage() != SignInStage::Manual => {
                self.sign_in_lines(copy, &mut lines);
            }
            Screen::Key => self.key_lines(copy, &mut lines),
            Screen::Clients => self.client_lines(copy, &mut lines),
            Screen::Models => self.menu_lines(copy, &mut lines),
            Screen::Steps => self.step_lines(copy, &mut lines),
            Screen::Settings => self.settings_lines(copy, &mut lines),
        }
        lines.extend(self.state.notice.clone());
        lines
    }

    pub fn model_count(&self) -> usize {
        self.state
            .catalog
            .as_ref()
            .map_or(0, |catalog| catalog.models.len())
    }

    fn key_lines(&self, copy: Copy, lines: &mut Vec<String>) {
        lines.extend(copy.paste_steps().into_iter().flatten().map(str::to_owned));
        lines.extend(self.masked_key());
        lines.extend(self.key_message().map(|(_, text)| text));
        lines.extend(self.connection_notice().map(str::to_owned));
        lines.push(self.key_storage_line().to_owned());
    }

    fn connection_lines(&self, copy: Copy, lines: &mut Vec<String>) {
        lines.push(copy.key_label().to_owned());
        lines.extend(self.masked_key());
        lines.extend(self.key_message().map(|(_, text)| text));
        lines.push(
            if self.remember_key_available() {
                copy.remember_label()
            } else {
                copy.key_storage_heading()
            }
            .to_owned(),
        );
        lines.push(self.connected_key_storage_line().to_owned());
        lines.extend(self.connection_notice().map(str::to_owned));
        lines.push(copy.models_heading().to_owned());
        for model in self
            .state
            .catalog
            .iter()
            .flat_map(|catalog| &catalog.models)
        {
            lines.push(model.id.clone());
        }
    }

    /// Rows that are folded away count too.
    fn client_lines(&self, copy: Copy, lines: &mut Vec<String>) {
        let empty = self.no_apps();
        let head = if empty {
            [copy.empty_title(), copy.empty_text()]
        } else {
            [copy.apps_title(), copy.apps_text()]
        };
        lines.extend(head.map(str::to_owned));
        lines.extend(self.clients_guidance().map(|(_, text)| text));
        lines.extend(self.key_continue_unsaved_notice().map(str::to_owned));
        if let Some(issue) = self.state.results.as_ref().and_then(|r| r.issue.as_ref()) {
            lines.push(self.error_text(issue).combined());
        }
        if empty {
            for app in [DesktopApp::Claude, DesktopApp::ChatGpt] {
                lines.push(app.name().to_owned());
                lines.push(copy.empty_app(app).to_owned());
            }
            lines.push(copy.empty_note().to_owned());
        }
        if let Some(app) = self.done().and_then(|target| self.app_of(target)) {
            lines.push(copy.done_title(app));
            lines.push(copy.done_text(app).to_owned());
        }
        let (everyday, tools) = self.app_rows();
        for (part, rows) in [everyday, tools].into_iter().enumerate() {
            if part == 1 && self.tools_count() > 0 {
                lines.push(copy.tools_summary(self.tools_count()));
            }
            for (status, target) in rows {
                let name = self.target_label(&target);
                if self.is_recommended(&target) {
                    lines.push(copy.recommended().to_owned());
                }
                if self.is_offered(&target) {
                    let state = self.row_state_label(&target).into_iter();
                    let button = self.write_label(&target);
                    let words = state.chain(button.map(|button| button.text(copy.language)));
                    lines.push(format!(
                        "{name} — {}",
                        words.collect::<Vec<_>>().join(" · ")
                    ));
                } else {
                    lines.push(format!("{name} — {}", copy.unsupported_heading()));
                }
                lines.extend(self.row_detail(&status, &target).map(|(_, text)| text));
                if target == Self::codex()
                    && let Some((count, _, text)) = self.earlier_chats_option()
                {
                    lines.push(format!(
                        "{} · {}",
                        copy.earlier_chats(),
                        copy.earlier_chats_count(count)
                    ));
                    lines.push(text);
                }
            }
        }
        for status in self.manual_clients() {
            lines.push(format!(
                "{} — {}",
                copy.client_name(status.client),
                copy.by_hand()
            ));
        }
        if self.others_count() > 0 {
            lines.push(
                copy.others_summary(self.unsupported_clients().len(), self.uninstalled_count()),
            );
            if self.state.show_others {
                lines.extend(
                    self.unsupported_clients()
                        .into_iter()
                        .chain(self.uninstalled_clients())
                        .map(|status| copy.client_name(status.client).to_owned()),
                );
            }
        }
        lines.extend(self.clients_notes());
    }

    /// The default model shown under DeepSeek Harness after setup: only the
    /// model a successful write in this run set. A fresh catalog is not proof
    /// of what the installed snapshot holds, so a reopened app says only that
    /// Alloto is the default.
    pub fn dsh_default_model(&self) -> Option<String> {
        let dsh = Target::native(ClientId::from_static(DSH_CLIENT_ID));
        if !matches!(
            self.row_state(&dsh),
            RowState::Written | RowState::NeedsRestart
        ) {
            return None;
        }
        self.dsh_default.clone()
    }

    /// The state next to a row's buttons. A program that still works with its
    /// earlier settings does not use Alloto yet, whatever its file says.
    pub fn row_state_label(&self, target: &Target) -> Option<&'static str> {
        (!self.can_reopen(target))
            .then(|| {
                self.copy()
                    .row_state_for(target.client, self.row_state(target))
            })
            .flatten()
    }

    /// The small line under a client's name: why it failed, what is left to
    /// do, or what the program is for.
    pub fn row_detail(&self, status: &ClientStatus, target: &Target) -> Option<(Tone, String)> {
        let copy = self.copy();
        let state = self.row_state(target);
        let written = matches!(state, RowState::Written | RowState::NeedsRestart);
        if written && self.is_out_of_date(target) {
            return Some((Tone::Warn, copy.write_again().to_owned()));
        }
        if self.can_reopen(target) {
            return Some((Tone::Warn, copy.reopen_client().to_owned()));
        }
        if self.is_settled(target) && state != RowState::Failed && !status.menu_broken {
            return Some((Tone::Quiet, self.about(target).to_owned()));
        }
        if matches!(state, RowState::Written | RowState::NeedsRestart)
            && target.client.as_str() == DSH_CLIENT_ID
            && target.scope.is_native()
        {
            return Some((
                Tone::Warn,
                copy.dsh_replaced(self.dsh_default_model().as_deref()),
            ));
        }
        match (state, self.outcome(target).map(|outcome| outcome.status)) {
            (RowState::Failed, _) => self.outcome(target).map(|outcome| {
                let issue = outcome.issue.as_ref();
                let conflict =
                    issue.is_some_and(|issue| issue.code == super::contract::ErrorCode::Conflict);
                let text = if status.client.as_str() == "cherry-studio"
                    && let Some(text) = issue.and_then(|i| copy.cherry_issue(i))
                {
                    text.to_owned()
                } else if status.client.as_str() == "opencode" && conflict {
                    copy.opencode_conflict().to_owned()
                } else if self.antigravity_undo_first(target) {
                    copy.antigravity_undo_legacy(self.can_undo(target))
                        .to_owned()
                } else if issue.and_then(|issue| issue.reason)
                    == Some(IssueReason::AntigravityAdminSettings)
                {
                    copy.antigravity_admin_conflict().to_owned()
                } else if status.client.as_str() == "kimi-code" && conflict {
                    copy.kimi_code_conflict().to_owned()
                } else if status.client.as_str() == "grok-build" && conflict {
                    copy.grok_build_conflict().to_owned()
                } else if status.client.as_str() == "zcode"
                    && let Some(text) = issue.and_then(|issue| copy.zcode_issue(issue))
                {
                    text.to_owned()
                } else {
                    copy.write_failure(issue)
                };
                (Tone::Bad, text)
            }),
            (RowState::NeedsRestart, _) => {
                let moved = *target == Self::codex()
                    && self.earlier_chats_on()
                    && self.earlier_chats.is_some_and(|chats| chats.moved > 0);
                let text = if moved {
                    copy.restart_with_earlier_chats(self.has_chatgpt_app())
                } else {
                    copy.restart_client(status.client, self.has_chatgpt_app())
                };
                Some((Tone::Warn, text.to_owned()))
            }
            (RowState::NeedsConfirmation, _) => {
                let text = if is_native_zed(target) {
                    copy.zed_paste_guidance()
                } else {
                    copy.confirm_in_client()
                };
                Some((Tone::Warn, text.to_owned()))
            }
            (RowState::Written, Some(OutcomeStatus::Configured)) => {
                Some((Tone::Warn, copy.replaced_hint(status.client).to_owned()))
            }
            (RowState::NotWritten, Some(OutcomeStatus::Undone)) => {
                Some((Tone::Warn, self.undone_text(target)))
            }
            (RowState::Written | RowState::NotWritten, _)
                if status.menu_broken && target.scope.is_native() =>
            {
                Some((Tone::Bad, copy.codex_list_lost().to_owned()))
            }
            (RowState::Written | RowState::NotWritten, _) => {
                // A cached WSL row is shown from last-known evidence. Only an
                // explicit action on its row may act on it; the hint promises a
                // start only when that effort is actually offered, and only
                // says "not running" when the safe list established that.
                if self.is_last_known_scope(target) {
                    let can_start = self.is_setup_supported(target);
                    let text = if self.is_wsl_not_running_scope(target) {
                        copy.wsl_not_running_hint(can_start)
                    } else {
                        copy.wsl_last_known_hint()
                    };
                    return Some((Tone::Quiet, text.to_owned()));
                }
                // The account-switch warning must be visible before Replace.
                if target.client.as_str() == "antigravity"
                    && target.scope.is_native()
                    && state == RowState::NotWritten
                {
                    return Some((Tone::Warn, copy.antigravity_before_replace().to_owned()));
                }
                if target.client.as_str() == "cherry-studio" && target.scope.is_native() {
                    return Some((Tone::Warn, copy.cherry_before().to_owned()));
                }
                target
                    .scope
                    .is_native()
                    .then(|| (Tone::Quiet, self.about(target).to_owned()))
            }
        }
    }

    /// What a program is for, in a few words.
    fn about(&self, target: &Target) -> &'static str {
        self.copy()
            .client_about(target.client, self.is_codex_alone(target))
    }

    /// What stops the list from being useful, most important first.
    pub fn clients_guidance(&self) -> Option<(Tone, String)> {
        let copy = self.copy();
        if let KeyState::Invalid(issue) = &self.state.key_state
            && issue.code == super::contract::ErrorCode::NoPlan
        {
            return Some((Tone::Warn, copy.no_plan_text(self.account_email())));
        }
        if self.key_entry_has_active()
            && !self.key_entry_has_draft()
            && let KeyState::Invalid(issue) = &self.state.key_state
        {
            return Some((Tone::Warn, copy.saved_key_guidance(issue)));
        }
        if self.state.status.install_detection == super::contract::InstallDetection::Unsupported {
            return Some((Tone::Warn, copy.clients_no_detection().to_owned()));
        }
        // The page itself says what to install.
        if self.no_apps() {
            return None;
        }
        if !self.capabilities().configure {
            return Some((Tone::Warn, copy.configure_unavailable_guidance().to_owned()));
        }
        if !self.connected() && !self.key_entry_is_validating() {
            return Some((Tone::Warn, copy.not_connected_guidance().to_owned()));
        }
        None
    }

    /// The quiet notes under the list.
    pub fn clients_notes(&self) -> Vec<String> {
        let copy = self.copy();
        let mut notes = Vec::new();
        // Notes about folded rows wait until the rows are shown.
        let tools_open = self.tools_open();
        if tools_open
            && self
                .writable_clients()
                .iter()
                .any(|status| super::copy::is_experimental_client(status.client))
        {
            notes.push(copy.experimental_setup_note().to_owned());
        }
        // Where the earlier chats are, once somebody can miss them.
        if self
            .targets_set_up()
            .iter()
            .any(|target| target.client.as_str() == "claude-desktop")
        {
            notes.push(copy.claude_desktop_note().to_owned());
        }
        if tools_open && self.has_wsl_scopes() {
            notes.push(copy.wsl_note(self.wsl_setup_supported()).to_owned());
        }
        if self.state.status.install_detection == super::contract::InstallDetection::Partial {
            notes.push(copy.clients_partial().to_owned());
        }
        notes
    }

    fn step_lines(&self, copy: Copy, lines: &mut Vec<String>) {
        let client = self.steps_client();
        lines.push(copy.manual_title(client));
        let config = self.manual_config();
        if let Err(reason) = &config {
            lines.push(copy.manual_copy_unavailable(*reason).combined());
        }
        for (text, field) in copy.manual_steps(client) {
            lines.push(text.to_owned());
            if let (Some(field), Ok(config)) = (field, &config) {
                lines.push(format!(
                    "{}: {}",
                    copy.field_label(field),
                    config.value(field)
                ));
            }
        }
    }

    /// The client whose manual steps are open.
    pub fn steps_client(&self) -> ClientId {
        self.state
            .steps_focus
            .unwrap_or_else(|| ClientId::from_static("cursor"))
    }

    fn settings_lines(&self, copy: Copy, lines: &mut Vec<String>) {
        lines.extend(self.settings_preferences_warning().map(str::to_owned));
        lines.extend(self.settings_notice().map(str::to_owned));
        lines.push(copy.settings_account().to_owned());
        lines.push(self.account_line().to_owned());
        lines.push(copy.settings_language_heading().to_owned());
        lines.push(format!(
            "{} {}",
            copy.settings_version_heading(),
            copy.about_version()
        ));
        if self.update_supported() || self.update_restart_requested() {
            lines.push(copy.settings_update_heading().to_owned());
            lines.push(self.update_text());
        }
        lines.push(copy.settings_contact_note().to_owned());
        if !self.targets_set_up().is_empty() {
            lines.push(copy.settings_restore_all().to_owned());
            lines.push(copy.settings_restore_all_note().to_owned());
        }
        lines.push(copy.settings_more().to_owned());
        for (name, path) in self.config_files() {
            lines.push(format!("{name} — {path}"));
        }
        lines.push(copy.backups_heading().to_owned());
        lines.extend(
            self.state
                .settings
                .restore
                .as_ref()
                .map(|r| r.message.clone()),
        );
        lines.extend(
            self.state
                .status
                .issue
                .as_ref()
                .map(|issue| copy.error(issue).combined()),
        );
        if self.state.status.backups.is_empty() {
            lines.push(copy.backup_empty().to_owned());
        }
        for backup in &self.state.status.backups {
            lines.push(format!(
                "{} · {} · {}",
                self.target_label(&backup.reference.target),
                copy.backup_date(&backup.created_at),
                backup.path
            ));
        }
    }

    /// The state of the update row.
    pub fn update_text(&self) -> String {
        let copy = self.copy();
        match &self.state.settings.update {
            UpdateState::RestartRequested => self
                .update_handoff_version()
                .map(|version| copy.update_restart_requested_for(version))
                .unwrap_or_else(|| copy.update_state(&self.state.settings.update)),
            state => copy.update_state(state),
        }
    }
}

/// The completion time recorded only after a verified model-list response.
///
/// The UI keeps this in memory for the session; no preference or user file is
/// written. UTC keeps the label independent of the host timezone without adding
/// a date-formatting dependency.
fn utc_now_label() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    utc_label_from_unix_nanos(nanos)
}

/// Format one record's Unix nanosecond timestamp in UTC for display.
pub(crate) fn utc_label_from_unix_nanos(nanos: u128) -> String {
    let seconds = u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
    let day_seconds = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// Convert a Unix day count to a Gregorian date (Howard Hinnant's civil
/// algorithm). Used only for the UTC sync label.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::{
        AutomaticKeyPolicy, CredentialAvailability, automatic_key_policy, startup_key_load_allowed,
    };

    #[test]
    fn startup_load_policy_fails_closed_and_keeps_windows_default_on_for_readable_unset() {
        let persistent = Some(CredentialAvailability::Persistent);
        // macOS: only a loaded, explicit/default-on remember choice allows it.
        assert!(startup_key_load_allowed(
            false, persistent, true, true, true
        ));
        assert!(startup_key_load_allowed(
            false, persistent, true, false, true
        ));
        assert!(!startup_key_load_allowed(
            false, persistent, true, true, false
        ));
        assert!(!startup_key_load_allowed(
            false, persistent, false, false, false
        ));
        // Windows: a readable record with no stored choice keeps the default
        // on; an explicit on allows it and an explicit off prevents it.
        assert!(startup_key_load_allowed(
            true, persistent, true, false, true
        ));
        assert!(startup_key_load_allowed(
            true, persistent, true, false, false
        ));
        assert!(startup_key_load_allowed(true, persistent, true, true, true));
        assert!(!startup_key_load_allowed(
            true, persistent, true, true, false
        ));
        // Unreadable, corrupt, or unbound preferences fail closed on both
        // platforms even when the in-memory default looks enabled.
        for windows in [false, true] {
            for recorded in [false, true] {
                assert!(!startup_key_load_allowed(
                    windows, persistent, false, recorded, true
                ));
                assert!(!startup_key_load_allowed(
                    windows, persistent, false, recorded, false
                ));
            }
            // Neither platform attempts an automatic read without a persistent store.
            assert!(!startup_key_load_allowed(
                windows,
                Some(CredentialAvailability::SessionOnly),
                true,
                false,
                true
            ));
            assert!(!startup_key_load_allowed(
                windows,
                Some(CredentialAvailability::Unavailable),
                true,
                false,
                true
            ));
            assert!(!startup_key_load_allowed(windows, None, true, false, true));
        }
    }

    #[test]
    fn automatic_key_policy_keeps_enabled_explicit_off_and_unknown_distinct() {
        let persistent = Some(CredentialAvailability::Persistent);
        // A readable unset record keeps the Windows default on.
        assert_eq!(
            automatic_key_policy(true, persistent, true, false, false),
            AutomaticKeyPolicy::Allowed
        );
        assert_eq!(
            automatic_key_policy(false, persistent, true, false, true),
            AutomaticKeyPolicy::Allowed
        );
        // Explicit off is distinct from an unconfirmed choice on both platforms.
        assert_eq!(
            automatic_key_policy(true, persistent, true, true, false),
            AutomaticKeyPolicy::DisabledByUser
        );
        assert_eq!(
            automatic_key_policy(false, persistent, true, true, false),
            AutomaticKeyPolicy::DisabledByUser
        );
        assert_eq!(
            automatic_key_policy(true, persistent, false, false, true),
            AutomaticKeyPolicy::Unconfirmed
        );
        assert_eq!(
            automatic_key_policy(false, persistent, false, false, false),
            AutomaticKeyPolicy::Unconfirmed
        );
        assert_eq!(
            automatic_key_policy(false, persistent, true, false, false),
            AutomaticKeyPolicy::Unconfirmed
        );
        // Non-persistent builds have nothing to load or save automatically.
        for availability in [
            Some(CredentialAvailability::SessionOnly),
            Some(CredentialAvailability::Unavailable),
            None,
        ] {
            for windows in [false, true] {
                assert_eq!(
                    automatic_key_policy(windows, availability, true, false, true),
                    AutomaticKeyPolicy::Unsupported
                );
            }
        }
    }
}
