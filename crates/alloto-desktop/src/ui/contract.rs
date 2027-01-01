//! The mocked core contract this D2 UI slice is written against.
//!
//! D1 owns the real implementation. The UI adapts the frozen D1 calls, with
//! manual-copy evidence carried in the validation result:
//!
//! ```text
//! status() -> Report
//! fetch_models(&ApiKey) -> Result<KeyValidation, Issue>
//! configure(&ApiKey, &Catalog, &[Target]) -> Report
//! undo(Selection) -> Report
//! ```
//!
//! Nothing here writes to disk, talks to the network, or persists a key. The
//! preview core stores its fixed demo key in memory for the session only; the
//! ordinary Key screen uses the separate explicit `credentials` lifecycle.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use alloto_core::CLIENTS;
use alloto_core::setup::ModelChoice;
pub use alloto_core::setup::{ChatSync, ConnectionCheck, EarlierChats, RestorePreview};
pub use alloto_core::sign_in::{Account, Problem as SignInProblem, SignedIn};

/// One of the thirteen stable D0 client IDs.
///
/// Construction from an arbitrary string goes through [`ClientId::from_stable_id`],
/// so a typo in UI code cannot create a target D1 does not know about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(&'static str);

impl ClientId {
    pub const fn from_static(id: &'static str) -> Self {
        Self(id)
    }

    /// Resolve a D0 stable ID. Unknown IDs are rejected instead of coerced.
    pub fn from_stable_id(id: &str) -> Option<Self> {
        CLIENTS
            .iter()
            .find(|client| client.id == id)
            .map(|client| Self(client.id))
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }

    /// D0's registered display name. Product names are not translated by D0.
    pub fn display_name(self) -> &'static str {
        CLIENTS
            .iter()
            .find(|client| client.id == self.0)
            .map(|client| client.display_name)
            .unwrap_or(self.0)
    }

    pub fn all() -> impl Iterator<Item = ClientId> {
        CLIENTS.iter().map(|client| Self(client.id))
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Where a configuration write happens.
///
/// Windows can configure both the native tool and the copy inside a WSL2
/// distribution; the distribution name is part of the target identity so the
/// same client can be selected twice with different scopes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    Native,
    Wsl { distro: String },
}

impl Scope {
    pub fn wsl(distro: impl Into<String>) -> Self {
        Self::Wsl {
            distro: distro.into(),
        }
    }

    pub fn is_native(&self) -> bool {
        matches!(self, Self::Native)
    }
}

/// How D1 is expected to apply a client's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigureMethod {
    /// Written automatically and picked up by the client.
    Automatic,
    /// Written automatically, but the client must be restarted.
    AutomaticRestart,
    /// The other app has to confirm an import or deep link.
    Confirm,
    /// Alloto only shows steps and values; it does not write.
    Steps,
    /// This build or platform cannot configure the client yet.
    Unsupported,
}

/// The method each client needs, independent of detection.
///
/// This is product metadata, not a detected fact: the client list, the preview,
/// and the ordinary launch all use this one table so they cannot disagree about
/// whether a client needs a restart or manual steps.
pub fn configure_method(client: ClientId) -> ConfigureMethod {
    match client.as_str() {
        "claude-desktop" | "cherry-studio" => ConfigureMethod::AutomaticRestart,
        "zed" => ConfigureMethod::Confirm,
        "cursor" | "cline" | "openhands" | "zoo-code" | "qoder" => ConfigureMethod::Steps,
        _ => ConfigureMethod::Automatic,
    }
}

/// What the current [`CoreApi`] can actually do.
///
/// The ordinary launch reports the explicit Key lifecycle and, on a supported
/// platform, the gated setup handoff. The view must disable any action the core
/// does not advertise and explain why instead of painting a believable fake
/// success. The preview core opts in explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// The preview may press Continue with its fixed demo token.
    pub demo_token: bool,
    /// `configure` writes real client configuration.
    pub configure: bool,
    /// `undo` restores real backups.
    pub undo: bool,
    /// The settings screen can sync the model catalog now, on demand.
    pub sync_models: bool,
    /// The settings screen can persist an automatic sync-at-launch choice.
    /// Kept separate from [`Capabilities::sync_models`]: the manual sync is
    /// wired for the ordinary launch, but automatic sync is not implemented
    /// yet and must stay disabled.
    pub automatic_sync_models: bool,
    /// The settings screen can check for a newer release.
    pub check_updates: bool,
}

impl Capabilities {
    /// Every preview/test seam. Never used by the ordinary launch.
    pub const PREVIEW: Self = Self {
        demo_token: true,
        configure: true,
        undo: true,
        sync_models: true,
        automatic_sync_models: true,
        check_updates: true,
    };

    /// A closed core with no credential, setup, sync, or update action.
    pub const UNWIRED: Self = Self {
        demo_token: false,
        configure: false,
        undo: false,
        sync_models: false,
        automatic_sync_models: false,
        check_updates: false,
    };

    /// The ordinary launch when setup is unavailable: the explicit Key
    /// lifecycle can run one read-only model-list sync, while demo, writes,
    /// undo, update checks, and automatic sync remain unavailable.
    pub const ORDINARY: Self = Self {
        demo_token: false,
        configure: false,
        undo: false,
        sync_models: true,
        automatic_sync_models: false,
        check_updates: false,
    };
}

/// A single client + scope pair. This is the unit D1 configures and undoes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    pub client: ClientId,
    pub scope: Scope,
}

impl Target {
    pub fn native(client: ClientId) -> Self {
        Self {
            client,
            scope: Scope::Native,
        }
    }

    pub fn wsl(client: ClientId, distro: impl Into<String>) -> Self {
        Self {
            client,
            scope: Scope::wsl(distro),
        }
    }
}

/// An API key held in memory. Debug output never contains the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn masked(&self) -> String {
        let chars: Vec<char> = self.0.chars().collect();
        if chars.is_empty() {
            return "—".to_owned();
        }
        if chars.len() <= 8 {
            return "•".repeat(chars.len().max(4));
        }
        let head: String = chars.iter().take(3).collect();
        let tail: String = chars.iter().rev().take(4).rev().collect();
        format!("{head}••••{tail}")
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(••••)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    pub id: String,
    pub display_name: String,
}

/// The validated model catalog returned by `GET /v1/models`.
///
/// D1 owns the real catalog type. Treat it as opaque data bound to the key that
/// produced it: an adapter must not reuse a catalog with a different
/// [`ApiKey`]. The UI only displays model IDs and never persists the catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    pub models: Vec<Model>,
}

impl Catalog {
    pub fn first_model_id(&self) -> Option<&str> {
        self.models.first().map(|model| model.id.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.models.is_empty()
    }
}

/// Stable error codes from the frozen D1 contract, plus an explicit unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
    InvalidKey,
    Network,
    /// The account has neither a plan nor a balance.
    NoPlan,
    NoModels,
    InvalidConfig,
    FileBusy,
    PermissionDenied,
    Conflict,
    UnsafePath,
    UnsupportedReplace,
    RecoveryRequired,
    Unknown,
}

impl ErrorCode {
    pub const ALL: [ErrorCode; 12] = [
        Self::InvalidKey,
        Self::Network,
        Self::NoPlan,
        Self::NoModels,
        Self::InvalidConfig,
        Self::FileBusy,
        Self::PermissionDenied,
        Self::Conflict,
        Self::UnsafePath,
        Self::UnsupportedReplace,
        Self::RecoveryRequired,
        Self::Unknown,
    ];

    /// Wire code used by D1 and the command-line JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidKey => "invalid_key",
            Self::Network => "network",
            Self::NoPlan => "no_plan",
            Self::NoModels => "no_models",
            Self::InvalidConfig => "invalid_config",
            Self::FileBusy => "file_busy",
            Self::PermissionDenied => "permission_denied",
            Self::Conflict => "conflict",
            Self::UnsafePath => "unsafe_path",
            Self::UnsupportedReplace => "unsupported_replace",
            Self::RecoveryRequired => "recovery_required",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_code(code: &str) -> Self {
        match code {
            "invalid_key" => Self::InvalidKey,
            "network" => Self::Network,
            "no_plan" => Self::NoPlan,
            "no_models" => Self::NoModels,
            "invalid_config" => Self::InvalidConfig,
            "file_busy" => Self::FileBusy,
            "permission_denied" => Self::PermissionDenied,
            "conflict" => Self::Conflict,
            "unsafe_path" => Self::UnsafePath,
            "unsupported_replace" => Self::UnsupportedReplace,
            "recovery_required" => Self::RecoveryRequired,
            _ => Self::Unknown,
        }
    }
}

/// A structured failure. Known codes carry enough location detail to give a
/// concrete next step; unknown codes keep the original text for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub code: ErrorCode,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub detail: Option<String>,
    pub reason: Option<alloto_core::setup::IssueReason>,
}

impl Issue {
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            file: None,
            line: None,
            detail: None,
            reason: None,
        }
    }

    pub fn with_file(mut self, file: impl Into<String>, line: Option<u32>) -> Self {
        self.file = Some(file.into());
        self.line = line;
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn unknown(detail: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unknown).with_detail(detail)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkState {
    Online,
    Offline,
    #[default]
    Unknown,
}

/// The catalog and, when wired, service evidence from one request using the
/// supplied key. A demo or an adapter without request-scoped evidence uses `None`.
pub struct KeyValidation {
    /// The display list drawn by the Key screen.
    pub catalog: Catalog,
    /// The actual `alloto_core::models::Catalog` that this one request produced,
    /// still bound to the key that fetched it. A demo or fixture leaves this
    /// `None`; it must never be rebuilt from [`Catalog`] or another presentation
    /// copy, because only the transport's catalog carries the key association a
    /// configuration write needs.
    pub shared_catalog: Option<alloto_core::models::Catalog>,
    pub endpoint: Option<ValidatedEndpoint>,
}

pub struct ValidatedEndpoint {
    /// The exact API base URL used for this catalog request.
    pub base_url: String,
    /// `Online` requires proof from that same request, not from a status report,
    /// a cache, or a check against another endpoint.
    pub network: NetworkState,
}

/// A blocking key check that can be moved to a background executor.
///
/// The ordinary Key screen uses this so one explicit submit performs exactly
/// one `GET /v1/models` off the UI thread. Implementations must not log,
/// serialize, or otherwise expose the supplied key.
pub trait KeyValidator: Send + Sync {
    fn validate(&self, key: &ApiKey) -> Result<KeyValidation, Issue>;

    /// Synthetic validators and preview sessions never initiate extra reads.
    fn subscription_reads(&self) -> bool {
        false
    }
}

/// Signing in through the browser. Every call may block, so the view runs it
/// off the UI thread.
pub trait SignInApi: Send + Sync {
    /// Get ready for one answer from the browser.
    fn start(&self) -> Result<Box<dyn SignInAttempt>, SignInProblem>;

    /// What the account behind `key` can pay for. With `wait`, a key or a plan
    /// that is seconds old gets the time it needs to work everywhere.
    fn account(&self, key: &ApiKey, wait: bool) -> Result<Account, SignInProblem>;

    /// Make the service refuse `key` from now on.
    fn sign_out(&self, key: &ApiKey) -> Result<(), SignInProblem>;
}

/// One sign-in, from opening the page of the website to its answer.
pub trait SignInAttempt: Send {
    /// The query of the page to open.
    fn query(&self) -> String;

    /// Wait for the answer, then send the browser on to `page`.
    fn finish(
        self: Box<Self>,
        page: &str,
        cancelled: &AtomicBool,
    ) -> Result<SignedIn, SignInProblem>;
}

/// A desktop program that reads its settings only while it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DesktopApp {
    Claude,
    /// The ChatGPT app, which holds Codex.
    ChatGpt,
}

/// Closing and opening those programs for the person.
pub trait AppControl: Send + Sync {
    /// Quick enough for the UI thread.
    fn is_running(&self, app: DesktopApp) -> bool;

    /// A short quit/reopen can happen entirely while Alloto is closed.
    /// Return None when it is unsafe to conclude that an old reader stopped.
    fn running_ids(&self, app: DesktopApp) -> Option<Vec<u32>>;

    /// Ask the program to quit and wait until it has. `false` when it is still
    /// open after a while. Blocks.
    fn quit(&self, app: DesktopApp) -> bool;

    /// Blocks. `false` when nothing could be opened.
    fn open(&self, app: DesktopApp) -> bool;
}

/// Whether this build ships a usable signed-update helper.
///
/// This is separate from [`Capabilities::check_updates`], which only says the
/// settings surface can offer the action. A build without the trusted key and
/// shipped helper reports [`UpdateAvailability::Unavailable`] and every update
/// action stays disabled; that state is not an error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UpdateAvailability {
    /// No build-time trusted key or shipped helper exists in this build.
    #[default]
    Unavailable,
    /// A build-time trusted backend can check, download, and stage updates.
    Supported,
}

/// The newer signed release selected by a completed check. No artifact bytes
/// are carried here; a download always needs a separate explicit action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub version: String,
}

/// A confirmed, verified download waiting for the user's explicit restart.
///
/// This slice only models the handoff. It never runs an installer, replaces the
/// running application, or restarts the process by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedUpdate {
    pub version: String,
}

/// Bounded byte progress for one confirmed download attempt.
///
/// Values are clamped so a backend cannot report more than the signed total, or
/// a total without any downloaded bytes. A zero total means the backend did not
/// know the size yet and is painted as indeterminate progress.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpdateProgress {
    downloaded: u64,
    total: u64,
}

impl UpdateProgress {
    pub fn new(downloaded: u64, total: u64) -> Self {
        if total == 0 {
            Self::default()
        } else {
            Self {
                downloaded: downloaded.min(total),
                total,
            }
        }
    }

    pub const fn downloaded(self) -> u64 {
        self.downloaded
    }

    pub const fn total(self) -> u64 {
        self.total
    }

    pub fn fraction(self) -> f32 {
        if self.total == 0 {
            0.0
        } else {
            self.downloaded as f32 / self.total as f32
        }
    }

    pub fn is_complete(self) -> bool {
        self.total > 0 && self.downloaded == self.total
    }
}

/// The result of a completed manual or automatic check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCheck {
    /// The installed version is current.
    UpToDate,
    /// A newer release exists, but none is compatible with this host.
    NoCompatibleRelease,
    /// A newer compatible release was selected. No artifact was requested.
    Available(AvailableUpdate),
}

/// The injectable signed-update boundary used by the settings screen.
///
/// Every method is synchronous so it can run on the background executor; no
/// implementation may touch the UI thread. A build without the release public
/// key attaches none, and then no update control is shown.
///
/// * `check` may contact the trusted catalog and must not download an artifact.
/// * `download` follows a click, or a check when automatic updates are on. It
///   reports bounded progress, verifies the bytes, and returns a staged handoff.
/// * `restart` is only called after an explicit restart action. It must not run
///   by itself. Once it succeeds the new version is opening and the app quits.
pub trait UpdateBackend: Send + Sync {
    fn availability(&self) -> UpdateAvailability;
    fn check(&self) -> Result<UpdateCheck, Issue>;
    fn download(
        &self,
        update: &AvailableUpdate,
        progress: &mut dyn FnMut(UpdateProgress),
    ) -> Result<StagedUpdate, Issue>;
    fn restart(&self, staged: &StagedUpdate) -> Result<(), Issue>;

    /// Whether this backend may work without a click while the automatic-update
    /// switch is on. Without it the switch is not shown.
    fn automatic_checks_supported(&self) -> bool {
        false
    }
}

/// Whether the report could consult the supported install evidence sources.
///
/// `installed: false` always means "no supported evidence", never a confirmed
/// absence. Detection reads native application locations, `PATH` command shims
/// and VS Code family extensions on every platform, plus the Windows uninstall
/// registry and WSL2 registrations on Windows. WSL2 distribution interiors are
/// not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InstallDetection {
    /// Every applicable source was read.
    Supported,
    /// At least one source was read, but another could not be. The affected
    /// clients or WSL2 scopes are omitted instead of being reported as
    /// uninstalled.
    Partial,
    /// This platform has no supported evidence source in this build.
    #[default]
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientStatus {
    pub client: ClientId,
    pub installed: bool,
    pub method: ConfigureMethod,
    pub scopes: Vec<Scope>,
    /// Whether the native configuration file already uses Alloto's address.
    pub configured: bool,
    /// The native file a write changes, when this build can write the client.
    pub config_path: Option<String>,
    /// Codex names Alloto's model list and that file is gone or damaged, so
    /// Codex does not start until it is written again.
    pub menu_broken: bool,
    /// Only the command-line tool of a client that is also in an app is here.
    /// This is Codex without the ChatGPT app.
    pub command_line_only: bool,
    /// WSL scopes shown from retained last-known evidence instead of a fresh
    /// running probe in this scan. A WSL scope in [`Self::scopes`] that is not
    /// here is a current row read from a running distribution in this scan
    /// (first discovery needs no prior cache). Detection and Rescan never start
    /// a stopped distribution or read its files; only an explicit Replace or
    /// Undo on the row may act on the named target. A never-seen distribution
    /// has no row here or in [`Self::scopes`], and a WSL row never uses the
    /// host's native config file as evidence.
    pub last_known_scopes: Vec<Scope>,
    /// The subset of [`Self::last_known_scopes`] whose distribution the safe
    /// non-starting list reports as not running. Only these rows say the
    /// distribution is not running; other cached rows only say this is what was
    /// last seen, and current rows do not carry either marker.
    pub wsl_not_running_scopes: Vec<Scope>,
}

impl ClientStatus {
    pub fn native_scopes(&self) -> impl Iterator<Item = &Scope> {
        self.scopes.iter()
    }

    /// Whether this exact scope is shown from last-known evidence instead of
    /// an open read in this scan.
    pub fn is_last_known(&self, scope: &Scope) -> bool {
        matches!(scope, Scope::Wsl { .. }) && self.last_known_scopes.contains(scope)
    }

    /// Whether this exact cached scope's distribution is known not to be
    /// running.
    pub fn is_wsl_not_running(&self, scope: &Scope) -> bool {
        matches!(scope, Scope::Wsl { .. }) && self.wsl_not_running_scopes.contains(scope)
    }
}

/// An immutable reference to one exact applied backup generation.
///
/// The mutation id and the exact client + scope travel together, so a restore
/// cannot silently pick another generation for the same client or fall back to
/// native. The Settings list and the ordinary core carry this value unchanged.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackupRef {
    pub mutation_id: String,
    pub target: Target,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub reference: BackupRef,
    pub path: String,
    pub created_at: String,
}

impl Backup {
    pub fn backup_ref(&self) -> BackupRef {
        self.reference.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeStatus {
    Configured,
    NeedsRestart,
    ManualSteps,
    AwaitingConfirmation,
    Failed,
    Undone,
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetOutcome {
    pub target: Target,
    pub status: OutcomeStatus,
    pub issue: Option<Issue>,
    pub backup: Option<Backup>,
    pub note: Option<String>,
    /// D1's per-scope undo capability. The adapter must map its own `can_undo`
    /// flag here; the UI must not infer undoability from the status alone.
    pub can_undo: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub targets: Vec<Target>,
    /// D1's `undo --all` means every recorded change, not only the rows the UI
    /// happens to be rendering. The adapter must honor this flag.
    pub all_recorded_changes: bool,
    /// Exact applied backups requested from the Settings list. An adapter
    /// restores only these recorded generations and rejects a stale one; it
    /// never substitutes another generation for the same client.
    pub backups: Vec<BackupRef>,
}

impl Selection {
    pub fn new(targets: impl IntoIterator<Item = Target>) -> Self {
        Self {
            targets: targets.into_iter().collect(),
            all_recorded_changes: false,
            backups: Vec::new(),
        }
    }

    pub fn all_recorded() -> Self {
        Self {
            targets: Vec::new(),
            all_recorded_changes: true,
            backups: Vec::new(),
        }
    }

    pub fn for_backups(backups: impl IntoIterator<Item = BackupRef>) -> Self {
        Self {
            targets: Vec::new(),
            all_recorded_changes: false,
            backups: backups.into_iter().collect(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub key_present: bool,
    pub network: NetworkState,
    pub clients: Vec<ClientStatus>,
    pub outcomes: Vec<TargetOutcome>,
    pub backups: Vec<Backup>,
    /// A report-level error (for example a recovery or permission failure that
    /// prevents a per-scope write). D1 adapters must surface it once here,
    /// rather than copying it into every row.
    pub issue: Option<Issue>,
    /// Whether every supported install evidence source was readable.
    pub install_detection: InstallDetection,
}

impl Report {
    /// One mutually exclusive count per [`OutcomeStatus`], computed from the
    /// same row set the screen renders. `configured` includes rows that still
    /// need a restart; those rows keep their inline restart hint.
    pub fn stats(&self) -> ReportStats {
        let mut seen = BTreeSet::new();
        let mut stats = ReportStats::default();
        for outcome in &self.outcomes {
            // One client + scope combination counts once, even if an adapter
            // returns the same target twice.
            if !seen.insert(&outcome.target) {
                continue;
            }
            match outcome.status {
                OutcomeStatus::Configured => stats.configured += 1,
                OutcomeStatus::NeedsRestart => {
                    stats.configured += 1;
                    stats.needs_restart += 1;
                }
                OutcomeStatus::ManualSteps => stats.manual += 1,
                OutcomeStatus::AwaitingConfirmation => stats.awaiting += 1,
                OutcomeStatus::Failed => stats.failed += 1,
                OutcomeStatus::Undone => stats.undone += 1,
                OutcomeStatus::Skipped => stats.skipped += 1,
            }
        }
        stats
    }

    pub fn configured_count(&self) -> usize {
        self.stats().configured
    }

    pub fn failed_count(&self) -> usize {
        self.stats().failed
    }

    pub fn manual_count(&self) -> usize {
        self.stats().manual
    }

    pub fn outcome_for(&self, target: &Target) -> Option<&TargetOutcome> {
        self.outcomes
            .iter()
            .find(|outcome| &outcome.target == target)
    }

    /// Collapse duplicate client + scope rows, keeping the last one an adapter
    /// reported. The count and the rendered detail must stay the same size.
    pub fn dedupe_outcomes(&mut self) {
        let mut unique: Vec<TargetOutcome> = Vec::with_capacity(self.outcomes.len());
        for outcome in self.outcomes.drain(..) {
            if let Some(existing) = unique
                .iter_mut()
                .find(|existing| existing.target == outcome.target)
            {
                *existing = outcome;
            } else {
                unique.push(outcome);
            }
        }
        self.outcomes = unique;
    }

    /// Replace the rows for the targets in `replacement` and leave every other
    /// row untouched. A retry or undo never changes the number of targets the
    /// report already knows about.
    pub fn replace_outcomes(&mut self, replacement: Report) {
        for outcome in replacement.outcomes {
            if let Some(existing) = self
                .outcomes
                .iter_mut()
                .find(|existing| existing.target == outcome.target)
            {
                *existing = outcome;
            } else {
                self.outcomes.push(outcome);
            }
        }
        self.dedupe_outcomes();
    }
}

/// The one statistics view shared by the results subtitle, the screen body, and
/// the plain-text snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportStats {
    /// Configured rows, including rows that still need a restart.
    pub configured: usize,
    /// Subset of `configured` whose client must be restarted by the user.
    pub needs_restart: usize,
    pub failed: usize,
    pub manual: usize,
    pub awaiting: usize,
    pub undone: usize,
    pub skipped: usize,
}

impl ReportStats {
    pub fn total(&self) -> usize {
        self.configured + self.failed + self.manual + self.awaiting + self.undone + self.skipped
    }
}

/// The four frozen D1 calls, narrowed to what this UI needs.
///
/// Adapter notes for the D1 handoff:
///
/// * `Report` must expose one row per client **and scope**; the UI treats
///   `Target { client, scope }` as the row identity.
/// * Map D1's per-row `can_undo` into [`TargetOutcome::can_undo`]. Do not
///   derive it from the UI status.
/// * Put a report-level failure in [`Report::issue`] once. Do not duplicate it
///   into every scope row.
/// * [`Catalog`] is opaque and bound to the validated [`ApiKey`]. Revalidate
///   when the key changes; never pair a catalog with a different key.
/// * [`Selection::all_recorded_changes`] is D1's `undo --all`: it means every
///   recorded change in D1's ownership records, not only the rendered rows.
/// * A non-empty [`Selection::backups`] is an exact restore from Settings. The
///   adapter must restore only those recorded generations and reject a stale
///   one; it must never substitute the client's current or native record.
pub trait CoreApi {
    fn status(&self) -> Report;
    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue>;
    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report;

    /// Configure from the actual catalog that an accepted explicit Test
    /// produced, together with the key that produced it.
    ///
    /// The default returns `None`, so a core that cannot write — including the
    /// ordinary launch whose `capabilities().configure` is false — never falls
    /// back to a presentation catalog. A synthetic recording core uses this
    /// boundary to prove which key and catalog reach configuration without
    /// touching the filesystem. A future real adapter must still keep its
    /// public writes disabled until isolation is proven.
    fn configure_validated(
        &mut self,
        _key: &ApiKey,
        _catalog: &alloto_core::models::Catalog,
        _targets: &[Target],
    ) -> Option<Report> {
        None
    }

    fn undo(&mut self, selection: Selection) -> Report;

    /// Neither an injected core nor a disabled setup route may inspect the
    /// host by default. Only explicitly unsupported previews may continue
    /// through the existing restore route after the user sees a warning.
    fn inspect_connection(&self, _target: &Target) -> Result<ConnectionCheck, ErrorCode> {
        Err(ErrorCode::UnsupportedReplace)
    }

    fn has_restore_preview(&self, _target: &Target) -> bool {
        false
    }

    fn preview_restore(
        &self,
        _target: &Target,
        _exact: Option<&str>,
    ) -> Result<Option<RestorePreview>, ErrorCode> {
        Ok(None)
    }

    fn confirm_restore(&mut self, _preview: &RestorePreview) -> Result<Report, ErrorCode> {
        Err(ErrorCode::UnsupportedReplace)
    }

    /// Codex chats from before Alloto, or `None` when there are none to move.
    fn earlier_chats(&self) -> Option<EarlierChats> {
        None
    }

    /// Bring those chats in line with the service Codex uses now. `follow` is
    /// the user's choice when it was just made; a core remembers it.
    fn sync_earlier_chats(
        &mut self,
        _follow: Option<bool>,
        _catalog: Option<&alloto_core::models::Catalog>,
    ) -> Result<ChatSync, Issue> {
        Ok(ChatSync::default())
    }

    /// Which models the clients list. Every write reads it again, and so does
    /// the command line.
    fn model_choice(&self) -> ModelChoice {
        ModelChoice::All
    }

    fn save_model_choice(&mut self, _choice: &ModelChoice) -> Result<(), Issue> {
        Err(Issue::new(ErrorCode::UnsupportedReplace))
    }

    /// A newer model list was read. Brings up to date only a list file that
    /// Alloto keeps for a client, never the client's own settings.
    fn refresh_menus(&mut self, _catalog: &alloto_core::models::Catalog) {}

    /// Whether this exact client + scope may be offered as an automatic setup
    /// target and routed to a write.
    ///
    /// The setup core owns this decision; the UI must not keep a second client
    /// allowlist. The default is closed so a core that has not answered cannot
    /// make an unsupported row selectable by accident.
    fn setup_supported(&self, _target: &Target) -> bool {
        false
    }

    /// What this core can actually do. Every core states it explicitly so a
    /// not-yet-wired build cannot inherit a demo success by accident.
    fn capabilities(&self) -> Capabilities;

    /// The blocking model-list validator for the ordinary Key screen. A preview
    /// or synchronous fake returns `None` and keeps using `fetch_models`.
    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        None
    }

    /// Signing in through the browser. Without it the first page asks for a
    /// key.
    fn sign_in(&self) -> Option<Arc<dyn SignInApi>> {
        None
    }

    /// The last successful model sync, for the settings screen. The preview
    /// core supplies its fixed clock and answers inline. The ordinary launch
    /// does not use this method for its explicit sync: it sends one request
    /// through [`KeyValidator`] with the active Key so a stale result can be
    /// tied to the key revision.
    fn sync_models(&mut self) -> Result<Option<String>, Issue> {
        Err(Issue::new(ErrorCode::UnsupportedReplace))
    }

    /// The newest available version, or `None` when already current. The
    /// preview core returns `None`; the real updater lands later.
    fn check_update(&mut self) -> Result<Option<String>, Issue> {
        Err(Issue::new(ErrorCode::UnsupportedReplace))
    }

    /// A background signed-update backend, when this build ships one.
    ///
    /// The default is `None`, so the ordinary launch never gains update
    /// actions by accident. A test or a future trusted build attaches a
    /// fixture through [`super::model::UiSession::with_update_backend`] or by
    /// overriding this method; the UI never constructs one in the real app.
    fn update_backend(&self) -> Option<Arc<dyn UpdateBackend>> {
        None
    }
}
