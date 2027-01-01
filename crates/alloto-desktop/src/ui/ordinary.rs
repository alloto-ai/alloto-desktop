//! The ordinary launch: real install evidence and nothing invented.
//!
//! This core is what `alloto-desktop` uses when a user starts the app. It reads
//! the same read-only install inventory as `alloto-desktop status` and reports
//! everything it cannot do as unavailable, so the window never shows a fabricated
//! installed list, backup, sync time, update state, or write result. The preview
//! example and the tests keep using the explicit fake in [`super::mock`].
//!
//! Nothing in this core's status path reads client configuration, opens a
//! credential store, reaches the network, or writes to disk. The ordinary
//! session separately attaches the explicit Key lifecycle in
//! [`super::credentials`]; after a user saves or loads a key, the session runs
//! exactly one read-only model-list request through
//! [`KeyValidator`] to validate that key. An explicit Settings sync reuses the
//! same transport and the active key, one request at a time, and never reads
//! the store by itself. That module touches the platform store only after a
//! user reads or saves the key.
//!
//! An installed build compiled with the explicit `test-endpoint` feature can
//! point the same Key Test at the existing `Endpoint::test_loopback` through
//! `ALLOTO_TEST_ENDPOINT_PORT`. That branch accepts only a bare nonzero port on
//! a GitHub-hosted macOS ARM64 runner for the window, or the hosted macOS X64
//! image for the test-feature setup CLI, and before it reads install inventory it
//! also requires the shared Core proof of the disposable
//! `RUNNER_TEMP/alloto-installed-smoke-*` root. No ambient home or client
//! directory override is accepted. Any other input fails closed to Disabled
//! instead of Production. Neither test launch attaches preferences or a
//! credential store.
//!
//! The same compiled feature also accepts one explicit manual opt-in,
//! `--manual-synthetic-home R`, for a person running the ordinary window on
//! their own Mac. It requires `R` to be the exact canonical synthetic root that
//! the environment already proves, uses the fixed literal `127.0.0.1:47654`
//! endpoint with the private #74 fixture, and ignores the hosted markers and
//! `ALLOTO_TEST_ENDPOINT_PORT` entirely. The window accepts only its compiled
//! public fixture key; other clipboard input is not kept, sent, or stored.
//! A bad argument or environment exits before any inventory, key,
//! preference, credential-store, or network access; the zero-argument and
//! production launches are unchanged.
//!
//! The production launch opens the setup handoff: a validated
//! `configure_validated` or `undo` call routes the key-bound catalog and the
//! validated native target set to the public
//! `alloto_core::setup::{configure, undo}` entry points. Only the regular
//! launch enables those capability flags. Injected detection fixtures and the
//! closed test-endpoint launch keep the gate shut, so they return the known
//! unavailable report before parsing a key, reading inventory, validating a
//! native target, or calling a route.

use std::sync::Arc;

use alloto_core::install::{self, Detection, Platform, SCOPE_NATIVE};
use alloto_core::models as model_api;
use alloto_core::setup as setup_api;
use alloto_core::sign_in;
use alloto_core::wsl;

use super::contract::{
    Account, ApiKey, Backup, BackupRef, Capabilities, Catalog, ClientStatus, ConfigureMethod,
    CoreApi, ErrorCode, InstallDetection, Issue, KeyValidation, KeyValidator, Model, NetworkState,
    OutcomeStatus, Report, Scope, Selection, SignInApi, SignInAttempt, SignInProblem, SignedIn,
    Target, TargetOutcome, ValidatedEndpoint, configure_method,
};
use super::copy::{Language, detect_system_language};
use super::model::UiSession;

/// Where the ordinary model check may go.
///
/// `new()` (the real app) always uses the immutable #35 HTTPS route. An
/// injected detection/library fixture is `Disabled` unless it was built with
/// the explicit literal loopback address, so it can never make live I/O.
enum ModelRoute {
    Production,
    Disabled,
    #[cfg(any(test, feature = "test-endpoint"))]
    Loopback(model_api::Endpoint),
    #[cfg(feature = "test-endpoint")]
    ManualLoopback(model_api::Endpoint),
}

/// The single read-only model request used by the ordinary launch.
struct ModelValidator {
    route: ModelRoute,
}

impl ModelValidator {
    fn production() -> Self {
        Self {
            route: ModelRoute::Production,
        }
    }

    fn disabled() -> Self {
        Self {
            route: ModelRoute::Disabled,
        }
    }

    #[cfg(any(test, feature = "test-endpoint"))]
    fn loopback(endpoint: model_api::Endpoint) -> Self {
        Self {
            route: ModelRoute::Loopback(endpoint),
        }
    }

    #[cfg(feature = "test-endpoint")]
    fn manual_loopback(endpoint: model_api::Endpoint) -> Self {
        Self {
            route: ModelRoute::ManualLoopback(endpoint),
        }
    }

    fn fetch(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        #[cfg(feature = "test-endpoint")]
        if matches!(self.route, ModelRoute::ManualLoopback(_))
            && key.expose() != MANUAL_WINDOW_FIXTURE_KEY
        {
            return Err(Issue::new(ErrorCode::InvalidKey));
        }
        let key = model_api::ApiKey::parse(key.expose()).map_err(map_models_issue)?;
        let catalog = match &self.route {
            ModelRoute::Production => model_api::fetch_models(&key).map_err(map_models_issue),
            ModelRoute::Disabled => Err(not_wired()),
            #[cfg(any(test, feature = "test-endpoint"))]
            ModelRoute::Loopback(endpoint) => {
                model_api::fetch_models_at(&key, endpoint).map_err(map_models_issue)
            }
            #[cfg(feature = "test-endpoint")]
            ModelRoute::ManualLoopback(endpoint) => {
                model_api::fetch_models_at(&key, endpoint).map_err(map_models_issue)
            }
        };

        // Some clients get a list of their own; without it they keep working.
        let catalog = model_api::with_client_lists(&key, catalog?);
        // Keep the transport's actual catalog, which is bound to this key, for
        // the no-write configuration handoff. The presentation list below is
        // display-only and is never rebuilt into a catalog later.
        let models = setup_api::listed_models(&catalog)
            .into_iter()
            .map(|model| Model {
                display_name: model.name.unwrap_or_else(|| model.id.clone()),
                id: model.id,
            })
            .collect();
        let endpoint = Some(ValidatedEndpoint {
            base_url: catalog.endpoint().v1(),
            network: NetworkState::Online,
        });
        Ok(KeyValidation {
            catalog: Catalog { models },
            shared_catalog: Some(catalog),
            // The successful request is the only source of the service address
            // and online proof. Neither comes from a status report or a cache.
            endpoint,
        })
    }
}

impl KeyValidator for ModelValidator {
    fn subscription_reads(&self) -> bool {
        matches!(self.route, ModelRoute::Production)
    }

    fn validate(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.fetch(key)
    }
}

/// Signing in through the browser, for the service at `endpoint`.
struct BrowserSignIn {
    endpoint: model_api::Endpoint,
}

impl SignInApi for BrowserSignIn {
    fn start(&self) -> Result<Box<dyn SignInAttempt>, SignInProblem> {
        Ok(Box::new(sign_in::Attempt::start(&self.endpoint)?))
    }

    fn account(&self, key: &ApiKey, wait: bool) -> Result<Account, SignInProblem> {
        let Ok(key) = model_api::ApiKey::parse(key.expose()) else {
            return Ok(Account::Unknown);
        };
        if wait {
            sign_in::new_account(&self.endpoint, &key)
        } else {
            sign_in::account(&self.endpoint, &key)
        }
    }

    fn sign_out(&self, key: &ApiKey) -> Result<(), SignInProblem> {
        match model_api::ApiKey::parse(key.expose()) {
            Ok(key) => sign_in::sign_out(&self.endpoint, &key),
            // No service could have issued it.
            Err(_) => Ok(()),
        }
    }
}

impl SignInAttempt for sign_in::Attempt {
    fn query(&self) -> String {
        self.query()
    }

    fn finish(
        self: Box<Self>,
        page: &str,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<SignedIn, SignInProblem> {
        (*self).finish(page, cancelled)
    }
}

/// Map the transport's stable codes onto the UI contract. No message, endpoint,
/// response byte, or key is copied into the UI error.
fn map_models_issue(issue: model_api::Issue) -> Issue {
    let code = match issue.code {
        model_api::ErrorCode::InvalidKey => ErrorCode::InvalidKey,
        model_api::ErrorCode::Network => ErrorCode::Network,
        model_api::ErrorCode::NoModels => ErrorCode::NoModels,
        model_api::ErrorCode::InvalidConfig => ErrorCode::InvalidConfig,
    };
    Issue::new(code)
}

/// The two setup-core routes an ordinary configure or undo would call.
///
/// The production implementation is [`PublicSetupRoutes`], which calls the
/// public, compile-time-gated `alloto_core::setup::{configure, undo}` entry
/// points. Tests inject a recording implementation so the routing — the
/// validated key/catalog handoff, the native target set, and `Selection::All` —
/// can be proven without reading or writing a client file, touching a
/// credential, or making a request.
trait SetupRoutes: Send + Sync {
    fn configure(
        &self,
        key: &setup_api::ApiKey,
        catalog: &setup_api::Catalog,
        targets: &[setup_api::Target],
    ) -> setup_api::Report;

    fn undo(&self, selection: setup_api::Selection) -> setup_api::Report;

    /// Restore only the exact recorded backups named by the Settings list.
    fn restore(&self, references: &[setup_api::BackupRef]) -> setup_api::Report;
}

/// The only production route. While either setup-core write gate stays closed,
/// both entry points return the disabled report before resolving a home
/// directory, so this route reads and writes no configuration, touches no
/// credential, and starts no request.
struct PublicSetupRoutes;

impl SetupRoutes for PublicSetupRoutes {
    fn configure(
        &self,
        key: &setup_api::ApiKey,
        catalog: &setup_api::Catalog,
        targets: &[setup_api::Target],
    ) -> setup_api::Report {
        setup_api::configure(key, catalog, targets)
    }

    fn undo(&self, selection: setup_api::Selection) -> setup_api::Report {
        setup_api::undo(selection)
    }

    fn restore(&self, references: &[setup_api::BackupRef]) -> setup_api::Report {
        setup_api::restore_selected(references)
    }
}

/// Map the setup core's stable codes onto the UI contract.
fn map_setup_code(code: setup_api::ErrorCode) -> ErrorCode {
    match code {
        setup_api::ErrorCode::InvalidKey => ErrorCode::InvalidKey,
        setup_api::ErrorCode::Network => ErrorCode::Network,
        setup_api::ErrorCode::NoModels => ErrorCode::NoModels,
        setup_api::ErrorCode::InvalidConfig => ErrorCode::InvalidConfig,
        setup_api::ErrorCode::FileBusy => ErrorCode::FileBusy,
        setup_api::ErrorCode::PermissionDenied => ErrorCode::PermissionDenied,
        setup_api::ErrorCode::Conflict => ErrorCode::Conflict,
        setup_api::ErrorCode::UnsafePath => ErrorCode::UnsafePath,
        setup_api::ErrorCode::UnsupportedReplace => ErrorCode::UnsupportedReplace,
        setup_api::ErrorCode::RecoveryRequired => ErrorCode::RecoveryRequired,
    }
}

/// Carry the stable code and, when a known error names one, the file and line
/// the window needs for a concrete next step. The setup message is fixed and
/// redacted, but known UI errors are rendered from the code, so the message is
/// not copied into the issue.
fn map_setup_issue(issue: setup_api::Issue) -> Issue {
    let line = issue.line.and_then(|line| u32::try_from(line).ok());
    let mut mapped = Issue::new(map_setup_code(issue.code));
    mapped.reason = issue.reason;
    match issue.path {
        Some(path) => mapped = mapped.with_file(path, line),
        None => mapped.line = line,
    }
    mapped
}

/// The UI scope a setup report row names. An unparseable scope is dropped
/// rather than coerced to native, so a WSL row can never look native.
fn contract_scope(scope: &str) -> Option<Scope> {
    if scope == "native" {
        return Some(Scope::Native);
    }
    scope
        .strip_prefix("wsl:")
        .filter(|distro| !distro.is_empty())
        .map(Scope::wsl)
}

/// One setup report row as a UI outcome. Backups and notes are never invented:
/// this batch's setup report carries neither. `exact` is true only for a
/// Settings restore of a named backup, where a rowless success really did
/// restore the selected record and can be reported as undone.
fn outcome_from_row(row: setup_api::Row, undo: bool, exact: bool) -> Option<TargetOutcome> {
    let client = super::contract::ClientId::from_stable_id(&row.client_id)?;
    let scope = contract_scope(&row.scope)?;
    let target = Target { client, scope };
    let status = match row.state {
        setup_api::RowState::Configured => match row.next_action {
            Some(setup_api::NextAction::Restart) => OutcomeStatus::NeedsRestart,
            Some(setup_api::NextAction::ConfirmInClient) => OutcomeStatus::AwaitingConfirmation,
            Some(setup_api::NextAction::ManualSteps) => OutcomeStatus::ManualSteps,
            None => OutcomeStatus::Configured,
        },
        setup_api::RowState::NeedsRestart => OutcomeStatus::NeedsRestart,
        setup_api::RowState::ConfirmInClient => OutcomeStatus::AwaitingConfirmation,
        setup_api::RowState::ManualSteps => OutcomeStatus::ManualSteps,
        // The core marks `undo_completed` only after its journaled terminal
        // verification and commit succeeded: that change was undone. An exact
        // Settings restore keeps its own proven row. Any other undo (an absent
        // record, a no-op, or an error) keeps the prior row unless it has a
        // scoped error to show.
        setup_api::RowState::NotConfigured
            if undo && row.error.is_none() && (row.undo_completed || exact) =>
        {
            OutcomeStatus::Undone
        }
        setup_api::RowState::NotConfigured if undo => {
            row.error.as_ref()?;
            OutcomeStatus::Failed
        }
        setup_api::RowState::NotConfigured | setup_api::RowState::NotInstalled => {
            OutcomeStatus::Skipped
        }
        setup_api::RowState::Conflict
        | setup_api::RowState::RecoveryRequired
        | setup_api::RowState::Error => OutcomeStatus::Failed,
    };
    // A failed row always names a stable code, even when the core left `error`
    // empty, so the UI can never turn a bare failure into a silent success.
    let issue = match (status, row.error) {
        (OutcomeStatus::Failed, None) => Some(Issue::new(match row.state {
            setup_api::RowState::Conflict => ErrorCode::Conflict,
            setup_api::RowState::RecoveryRequired => ErrorCode::RecoveryRequired,
            _ => ErrorCode::Unknown,
        })),
        (_, error) => error.map(map_setup_issue),
    };
    Some(TargetOutcome {
        target,
        status,
        issue,
        backup: None,
        note: None,
        can_undo: row.can_undo,
    })
}

/// Fold a setup report onto the read-only status report. The report-level
/// error is surfaced once, exactly as the contract requires; the rows become
/// one outcome per client + scope.
fn map_setup_report(base: Report, report: setup_api::Report) -> Report {
    map_setup_report_kind(base, report, false)
}

fn map_setup_report_kind(base: Report, report: setup_api::Report, exact: bool) -> Report {
    let undo = report.command == "undo";
    // Schema v1 has no distinct gate code. Recognize only the core's explicit
    // rowless write-gate report, not other pathless or scoped permission errors.
    let gate_closed = (undo || report.command == "configure")
        && report.results.is_empty()
        && report.error.as_ref().is_some_and(|issue| {
            issue.code == setup_api::ErrorCode::PermissionDenied
                && issue.message
                    == "Setup writes are disabled in this build; no configuration was read or changed."
                && issue.path.is_none()
                && issue.line.is_none()
        });
    Report {
        outcomes: report
            .results
            .into_iter()
            .filter_map(|row| outcome_from_row(row, undo, exact))
            .collect(),
        issue: if gate_closed {
            Some(not_wired())
        } else {
            report.error.map(map_setup_issue)
        },
        ..base
    }
}

/// WSL setup needs the Windows host that owns the distribution. The CLI
/// applies the same rule in its scoped preflight; the window applies it here so
/// a macOS/Linux build (including a test-endpoint fixture with synthetic WSL
/// rows) never offers a WSL write or a shortcut around the Windows route.
fn wsl_host_supported() -> bool {
    setup_api::Platform::current() == setup_api::Platform::Windows
}

/// Map one UI target onto a setup target, applying the host rule and the shared
/// pure support policy. A WSL scope stays its own named target and is never
/// rewritten as native; the setup core decides from the build's transport
/// whether it is writable once the host is Windows. No file, environment
/// variable, standard input, or network is read.
fn setup_target(target: &Target) -> Result<setup_api::Target, Issue> {
    let client = setup_api::ClientId::parse(target.client.as_str()).map_err(map_setup_issue)?;
    let scope = match &target.scope {
        Scope::Native => setup_api::Scope::Native,
        Scope::Wsl { distro } => setup_api::Scope::wsl(distro.clone()).map_err(map_setup_issue)?,
    };
    let target = setup_api::Target::new(client, scope);
    setup_api::supported(&target).map_err(map_setup_issue)?;
    if matches!(target.scope, setup_api::Scope::Wsl { .. }) && !wsl_host_supported() {
        return Err(map_setup_issue(setup_api::Issue::new(
            setup_api::ErrorCode::UnsupportedReplace,
            "WSL setup is only available on Windows; no configuration was read or changed.",
        )));
    }
    Ok(target)
}

/// Reuse the setup handoff's support policy without applying any launch or
/// platform gate. UI fixtures that only simulate a write use this so their
/// supported rows still come from the setup core, not a second allowlist.
pub(crate) fn setup_target_supported(target: &Target) -> bool {
    setup_target(target).is_ok()
}

/// The method a row may advertise after the write-capability gate. Cursor and
/// Cline stay manual regardless of the gate because they are never automatic
/// targets. Everything else falls back to "not supported yet" unless at least
/// one of its detected scopes is a real target.
fn status_method(
    client: super::contract::ClientId,
    scopes: &[Scope],
    setup_active: bool,
    supported: impl Fn(&Target) -> bool,
) -> ConfigureMethod {
    let method = configure_method(client);
    if method == ConfigureMethod::Steps {
        return method;
    }
    if setup_active
        && scopes.iter().any(|scope| {
            supported(&Target {
                client,
                scope: scope.clone(),
            })
        })
    {
        method
    } else {
        ConfigureMethod::Unsupported
    }
}

fn failed_outcome(target: Target, issue: Issue) -> TargetOutcome {
    TargetOutcome {
        target,
        status: OutcomeStatus::Failed,
        issue: Some(issue),
        backup: None,
        note: None,
        can_undo: false,
    }
}

/// Validate a whole target list before the write route is reached. One
/// rejected target rejects the request, so the valid rows are never written
/// while another is reported failed. The rejected UI targets come back as
/// structured failed outcomes for the results screen.
fn setup_targets(targets: &[Target]) -> Result<Vec<setup_api::Target>, Vec<TargetOutcome>> {
    let mut accepted = Vec::with_capacity(targets.len());
    let mut rejected = Vec::new();
    for target in targets {
        match setup_target(target) {
            Ok(target) => accepted.push(target),
            Err(issue) => rejected.push(failed_outcome(target.clone(), issue)),
        }
    }
    if rejected.is_empty() {
        Ok(accepted)
    } else {
        Err(rejected)
    }
}

/// Map one eligible core backup onto the Settings list. An unparseable client
/// or scope is dropped rather than coerced to native, so a WSL entry can never
/// be painted as a native one.
fn backup_from_entry(entry: setup_api::EligibleBackup) -> Option<Backup> {
    let client = super::contract::ClientId::from_stable_id(&entry.client_id)?;
    let scope = contract_scope(&entry.scope)?;
    Some(Backup {
        reference: BackupRef {
            mutation_id: entry.mutation_id,
            target: Target { client, scope },
        },
        path: entry.path,
        created_at: super::model::utc_label_from_unix_nanos(entry.created_at),
    })
}

/// Attach the core's read-only inventory. The first issue is preserved at the
/// report level while every eligible entry stays visible.
fn with_backup_inventory(mut base: Report, inventory: setup_api::BackupInventory) -> Report {
    base.backups = inventory
        .backups
        .into_iter()
        .filter_map(backup_from_entry)
        .collect();
    if base.issue.is_none() {
        base.issue = inventory.issues.into_iter().next().map(map_setup_issue);
    }
    base
}

/// Validate an exact Settings restore before the route is reached. One rejected
/// reference rejects the whole request, and the rejected target comes back as
/// a structured failure without being redirected to another scope or record.
fn setup_backup_refs(
    backups: &[BackupRef],
) -> Result<Vec<setup_api::BackupRef>, Vec<TargetOutcome>> {
    let mut accepted = Vec::with_capacity(backups.len());
    let mut rejected = Vec::new();
    for backup in backups {
        match setup_target(&backup.target) {
            Ok(target) => accepted.push(setup_api::BackupRef {
                mutation_id: backup.mutation_id.clone(),
                target,
            }),
            Err(issue) => rejected.push(failed_outcome(backup.target.clone(), issue)),
        }
    }
    if rejected.is_empty() {
        Ok(accepted)
    } else {
        Err(rejected)
    }
}

/// `all_recorded_changes` is the setup core's `undo --all`: every recorded
/// change, not only the rows this window happens to render. It must reach the
/// core as [`setup_api::Selection::All`], never as a target list rebuilt from
/// visible rows.
fn setup_selection(selection: &Selection) -> Result<setup_api::Selection, Vec<TargetOutcome>> {
    if selection.all_recorded_changes {
        return Ok(setup_api::Selection::All);
    }
    setup_targets(&selection.targets).map(setup_api::Selection::Targets)
}

/// The ordinary launch core: real install evidence and the gated setup handoff.
pub struct OrdinaryCore {
    /// A supplied read-only detection result, used by tests so they never probe
    /// this host. `None` means the real inventory is read on each status call.
    detection: Option<Detection>,
    validator: Arc<dyn KeyValidator>,
    /// The gated setup routes. Production always uses [`PublicSetupRoutes`];
    /// only tests substitute a recording implementation.
    routes: Arc<dyn SetupRoutes>,
    /// Test-only inventory snapshot. Production reads the real read-only
    /// inventory; an injected detection fixture keeps this `None` so it never
    /// touches a developer's state root.
    inventory: Option<setup_api::BackupInventory>,
    /// Whether the setup routes may be reached. The regular production launch
    /// and the valid hosted test-endpoint launch open it; injected fixtures,
    /// the closed test-endpoint launch, and the test-only recording helper keep
    /// it shut so they can never write a user configuration.
    setup_writes_enabled: bool,
    /// The validated hosted root for an explicit acceptance build. A shipped
    /// test-endpoint launch always holds `Some`; the UI re-proves it before
    /// every mutation. Test fixtures may hold `None` because they only route to
    /// a recording backend.
    #[cfg(feature = "test-endpoint")]
    hosted_root: Option<alloto_core::setup::hosted::HostedRoot>,
}

impl OrdinaryCore {
    pub fn new() -> Self {
        Self {
            detection: None,
            validator: Arc::new(ModelValidator::production()),
            routes: Arc::new(PublicSetupRoutes),
            inventory: None,
            setup_writes_enabled: true,
            #[cfg(feature = "test-endpoint")]
            hosted_root: None,
        }
    }

    /// Build a core from a supplied detection result. Tests use this to exercise
    /// partial, WSL and undetermined inventories without reading host state.
    /// The model route is Disabled unless the caller also supplies the literal
    /// test endpoint, so an injected fixture never performs live I/O.
    pub fn with_detection(detection: Detection) -> Self {
        Self {
            detection: Some(detection),
            validator: Arc::new(ModelValidator::disabled()),
            routes: Arc::new(PublicSetupRoutes),
            inventory: None,
            setup_writes_enabled: false,
            #[cfg(feature = "test-endpoint")]
            hosted_root: None,
        }
    }

    /// The test-only literal loopback endpoint. This constructor is compiled
    /// only for tests and the explicit `test-endpoint` feature; production has
    /// no endpoint override at all. An injected fixture keeps setup write
    /// capability closed.
    #[cfg(any(test, feature = "test-endpoint"))]
    pub fn with_test_endpoint(detection: Detection, port: u16) -> Result<Self, Issue> {
        let endpoint = model_api::Endpoint::test_loopback(port).map_err(map_models_issue)?;
        Ok(Self {
            detection: Some(detection),
            validator: Arc::new(ModelValidator::loopback(endpoint)),
            routes: Arc::new(PublicSetupRoutes),
            inventory: None,
            setup_writes_enabled: false,
            #[cfg(feature = "test-endpoint")]
            hosted_root: None,
        })
    }

    /// The test-only hosted fixture. It opens the setup routes so a routing
    /// test can reach a recording backend, but holds no validated real-root
    /// proof, so a shipped launch must use the validated constructor below.
    #[cfg(test)]
    fn with_hosted_test_endpoint(detection: Detection, port: u16) -> Result<Self, Issue> {
        let endpoint = model_api::Endpoint::test_loopback(port).map_err(map_models_issue)?;
        Ok(Self {
            detection: Some(detection),
            validator: Arc::new(ModelValidator::loopback(endpoint)),
            routes: Arc::new(PublicSetupRoutes),
            inventory: None,
            setup_writes_enabled: true,
            #[cfg(feature = "test-endpoint")]
            hosted_root: None,
        })
    }

    /// The valid hosted test-endpoint launch. It can only be built with a root
    /// already validated by the shared Core guard; the UI re-proves that exact
    /// root before every mutation.
    #[cfg(feature = "test-endpoint")]
    fn with_validated_hosted_endpoint(
        detection: Detection,
        port: u16,
        root: alloto_core::setup::hosted::HostedRoot,
    ) -> Result<Self, Issue> {
        let endpoint = model_api::Endpoint::test_loopback(port).map_err(map_models_issue)?;
        Ok(Self {
            detection: Some(detection),
            validator: Arc::new(ModelValidator::loopback(endpoint)),
            routes: Arc::new(PublicSetupRoutes),
            inventory: None,
            setup_writes_enabled: true,
            hosted_root: Some(root),
        })
    }

    /// The fixed manual loopback route, with the same synthetic-root recheck
    /// before each setup mutation as in the hosted lane.
    #[cfg(feature = "test-endpoint")]
    fn with_validated_hosted_manual_endpoint(
        detection: Detection,
        root: alloto_core::setup::hosted::HostedRoot,
    ) -> Result<Self, Issue> {
        let endpoint =
            model_api::Endpoint::test_loopback(MANUAL_WINDOW_PORT).map_err(map_models_issue)?;
        Ok(Self {
            detection: Some(detection),
            validator: Arc::new(ModelValidator::manual_loopback(endpoint)),
            routes: Arc::new(PublicSetupRoutes),
            inventory: None,
            setup_writes_enabled: true,
            hosted_root: Some(root),
        })
    }

    /// Fail-closed test build with no model route. It never falls back to
    /// Production, so an absent or malformed test port cannot perform
    /// production I/O.
    #[cfg(any(test, feature = "test-endpoint"))]
    fn test_endpoint_disabled() -> Self {
        Self {
            detection: Some(empty_detection()),
            validator: Arc::new(ModelValidator::disabled()),
            routes: Arc::new(PublicSetupRoutes),
            inventory: None,
            setup_writes_enabled: false,
            #[cfg(feature = "test-endpoint")]
            hosted_root: None,
        }
    }

    /// The report every direct setup request returns while the write gate is
    /// closed. It is the known "automatic replacement is unavailable" state,
    /// built without reading the install inventory, parsing the key, validating
    /// a native target, or calling a route. A platform this build cannot mutate,
    /// or a test build without a validated hosted root, uses the same answer so
    /// the visible option and the route agree.
    fn disabled_setup_report(&self) -> Option<Report> {
        (!self.setup_active()).then(setup_unavailable_report)
    }

    /// Whether the visible option and the route may mutate: the compile-time
    /// gate, the Core platform authority, and, in a test build, a validated
    /// hosted root. Test fixtures may omit the root because they only route to
    /// a recording backend.
    #[cfg(feature = "test-endpoint")]
    fn setup_active(&self) -> bool {
        self.setup_writes_enabled
            && setup_api::mutations_supported()
            && (self.hosted_root.is_some() || cfg!(test))
    }

    #[cfg(not(feature = "test-endpoint"))]
    fn setup_active(&self) -> bool {
        self.setup_writes_enabled && setup_api::mutations_supported()
    }

    /// Re-prove the validated hosted root before a UI mutation. A shipped
    /// test-endpoint launch always has one; a test fixture routes to a recording
    /// backend and may omit it.
    #[cfg(feature = "test-endpoint")]
    fn recheck_hosted_root(&self) -> Result<(), Issue> {
        match &self.hosted_root {
            Some(root) => root.verify().map_err(map_setup_issue),
            None if cfg!(test) => Ok(()),
            None => Err(Issue::new(ErrorCode::UnsupportedReplace)),
        }
    }

    /// A supplied detection stays free of host reads, unless it comes with the
    /// validated synthetic root that the core stays inside.
    fn reaches_own_files(&self) -> bool {
        #[cfg(feature = "test-endpoint")]
        let synthetic = self.hosted_root.is_some();
        #[cfg(not(feature = "test-endpoint"))]
        let synthetic = false;
        self.setup_active() && (synthetic || self.detection.is_none())
    }

    /// Reapply the launch and platform gate to every rendered row. A fixture
    /// can already carry a status snapshot, so the status constructor's
    /// platform-only answer is not sufficient for this launch.
    fn apply_setup_methods(&self, report: &mut Report) {
        let setup_active = self.setup_active();
        for status in &mut report.clients {
            status.method = status_method(
                status.client,
                &status.scopes,
                setup_active,
                setup_target_supported,
            );
        }
    }
}

impl Default for OrdinaryCore {
    fn default() -> Self {
        Self::new()
    }
}

/// The window's install inventory. `install::detect` is the non-blocking WSL2
/// flavor: it returns the cached discovery snapshot and starts at most one
/// background discovery cycle, so opening or refreshing the window never waits
/// on `wsl.exe`. The CLI `status` command instead calls `install::status`,
/// which completes one bounded discovery cycle for a cold invocation.
fn current_detection() -> Detection {
    let platform = Platform::current();
    install::detect(platform, &install::NativeHost::new(platform))
}

/// A deterministic, I/O-free install snapshot for the explicit test build.
/// The acceptance window must not probe the host inventory.
#[cfg(any(test, feature = "test-endpoint"))]
fn empty_detection() -> Detection {
    Detection {
        rows: Vec::new(),
        issues: Vec::new(),
        chatgpt_app: None,
    }
}

/// Build the honest starting report: one row per client with the evidence the
/// read-only detector found. `installed: false` means "no supported evidence",
/// not a confirmed absence. Native and WSL2 rows are grouped so a client appears
/// once, with every scope that has evidence.
pub fn status_report() -> Report {
    status_report_from(current_detection())
}

/// Map one detection result onto the window report.
///
/// Detection covers application bundles on macOS, `PATH` command shims and VS
/// Code family extension directories everywhere, and the Windows uninstall
/// registry plus WSL2 rows on Windows. WSL2 rows come from the core's discovery
/// snapshot: a running distribution the fresh running list named and probed
/// contributes current command evidence (first discovery needs no prior
/// cache), while a stopped or unprobed distribution contributes only its
/// retained last-known client ids (no paths). Discovery probes only a
/// distribution a fresh running list named; it never writes based on that
/// snapshot, opens no share, and never knowingly starts a stopped distribution.
/// A never-seen or unreadable distribution contributes no rows, and `Partial`
/// means at least one source could not be read: affected clients or WSL2
/// scopes are omitted from the rows.
///
/// A client whose native row was omitted because a source could not be read is
/// omitted here too rather than shown as uninstalled; [`Report::install_detection`]
/// is [`InstallDetection::Partial`] instead. If a detection result includes WSL
/// rows, they keep the distribution scope, so a client with only that evidence
/// is shown with the WSL scope and no fabricated native scope. A registered
/// WSL2 distribution with no snapshot or retained evidence contributes a
/// partial result rather than rows. Pure mapping invents no run state: the
/// window's `status()` adds the last-known / not-running markers from the same
/// non-blocking snapshot.
pub fn status_report_from(detection: Detection) -> Report {
    let mut clients = Vec::with_capacity(alloto_core::CLIENTS.len());
    for spec in alloto_core::CLIENTS {
        let mut installed = false;
        let mut native_seen = false;
        let mut scopes = Vec::new();
        for row in detection.rows.iter().filter(|row| row.client_id == spec.id) {
            let Some(scope) = install_scope(&row.scope) else {
                continue;
            };
            if scope.is_native() {
                native_seen = true;
            }
            if row.installed && !scopes.contains(&scope) {
                installed = true;
                scopes.push(scope);
            }
        }
        if !installed {
            if !native_seen {
                // The detector omitted this client because its only applicable
                // source was unreadable. Do not claim it is absent.
                continue;
            }
            scopes.push(Scope::Native);
        }
        let Some(client) = super::contract::ClientId::from_stable_id(spec.id) else {
            continue;
        };
        let method = status_method(
            client,
            &scopes,
            setup_api::mutations_supported(),
            setup_target_supported,
        );
        clients.push(ClientStatus {
            client,
            installed,
            method,
            scopes,
            configured: false,
            config_path: None,
            menu_broken: false,
            command_line_only: spec.id == "codex" && detection.chatgpt_app == Some(false),
            // Running-probe rows are current as soon as core detection returns
            // them; retained last-known and not-running markers are added in
            // `status()` from the same non-blocking snapshot for the real
            // launch.
            last_known_scopes: Vec::new(),
            wsl_not_running_scopes: Vec::new(),
        });
    }
    Report {
        key_present: false,
        network: NetworkState::Unknown,
        clients,
        outcomes: Vec::new(),
        backups: Vec::new(),
        issue: None,
        install_detection: if detection.complete() {
            InstallDetection::Supported
        } else {
            InstallDetection::Partial
        },
    }
}

/// Whether the native configuration file is evidence for this client row.
/// A WSL-only row reads no host configuration and never falls back to the
/// native file: its file lives inside the distribution and is only known to
/// the scoped WSL transaction.
fn reads_native_config(status: &ClientStatus) -> bool {
    status.installed && status.scopes.contains(&Scope::Native)
}

/// Say which host file each installed native client uses and whether it
/// already points at Alloto, so a reopened app does not call a written client
/// "not set up". A client installed only inside a WSL2 distribution is skipped:
/// the Linux path and its contents are never read from the Windows host here.
fn read_client_files(report: &mut Report) {
    for status in report
        .clients
        .iter_mut()
        .filter(|status| reads_native_config(status))
    {
        let Ok(target) = setup_target(&Target::native(status.client)) else {
            continue;
        };
        if let Some(file) = setup_api::client_file(&target) {
            status.configured = file.points_at_alloto;
            status.menu_broken = file.menu_broken;
            status.config_path = Some(file.path);
        }
    }
}

fn install_scope(scope: &str) -> Option<Scope> {
    if scope == SCOPE_NATIVE {
        return Some(Scope::Native);
    }
    scope
        .strip_prefix("wsl:")
        .filter(|distribution| !distribution.is_empty())
        .map(Scope::wsl)
}

/// Mark scopes whose rows come from retained last-known client ids rather than
/// a fresh running probe. The snapshot is the core's non-blocking cached view:
/// reading it never waits for `wsl.exe`, never reads inside a distribution and
/// never starts one. A distribution with a fresh probe from the current
/// discovery cycle keeps its current rows unmarked. A stopped distribution
/// with retained ids is marked last-known and "not running"; a cached row whose
/// state is not confirmed stopped (unknown list, failed probe, or before the
/// first cycle) is marked last-known only, so the UI never claims it is stopped.
/// A distribution that was never seen contributes no rows.
fn annotate_wsl_last_known(mut report: Report, snapshot: &wsl::WslSnapshot) -> Report {
    for distro in &snapshot.distributions {
        if distro.is_live() || distro.retained_clients().is_empty() {
            continue;
        }
        let scope = Scope::wsl(distro.id.clone());
        let not_running = distro.state == wsl::WslRunState::Stopped;
        for status in report.clients.iter_mut() {
            if status.scopes.contains(&scope) && !status.last_known_scopes.contains(&scope) {
                status.last_known_scopes.push(scope.clone());
                if not_running {
                    status.wsl_not_running_scopes.push(scope.clone());
                }
            }
        }
    }
    report
}

fn not_wired() -> Issue {
    Issue::new(super::contract::ErrorCode::UnsupportedReplace)
}

fn setup_unavailable_report() -> Report {
    Report {
        issue: Some(not_wired()),
        ..Report::default()
    }
}

impl CoreApi for OrdinaryCore {
    fn status(&self) -> Report {
        let mut base = self
            .detection
            .clone()
            .map(status_report_from)
            .unwrap_or_else(status_report);
        // A supplied detection fixture never reads a real state root. Production
        // attaches the read-only exact-backup inventory; an explicit test
        // fixture may inject one without any filesystem access.
        if let Some(inventory) = self.inventory.clone() {
            base = with_backup_inventory(base, inventory);
        } else if self.detection.is_none() && self.setup_active() {
            base = with_backup_inventory(base, setup_api::backup_inventory());
        }
        self.apply_setup_methods(&mut base);
        // A supplied detection must stay free of host reads here too.
        if self.detection.is_none() && self.setup_active() {
            read_client_files(&mut base);
        }
        // The non-blocking WSL snapshot is read only for the real launch: a
        // supplied detection fixture must stay free of host registry reads.
        // The GUI never waits for `wsl.exe`; a cold start shows what the cache
        // has (nothing before first discovery completes) and one background
        // discovery cycle refreshes it for the next status / Rescan. It never
        // starts a stopped distribution and never reads a file inside one.
        if self.detection.is_none()
            && let Ok(snapshot) = wsl::status()
        {
            base = annotate_wsl_last_known(base, &snapshot);
        }
        base
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.setup_active() && setup_target_supported(target)
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.validator.validate(key)
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, _targets: &[Target]) -> Report {
        // The presentation catalog is not bound to a key, so it is never
        // routed to a write. The only accepted handoff is
        // `configure_validated`, below.
        setup_unavailable_report()
    }

    /// The ordinary launch's validated setup handoff. The key and catalog are
    /// the exact pair an accepted explicit Test left for configuration; the
    /// targets are validated against the shared pure support policy before the
    /// route is reached. The route itself is the public, gated setup entry
    /// point, so this returns the disabled report while the write gates are
    /// closed and performs no I/O.
    fn configure_validated(
        &mut self,
        key: &ApiKey,
        catalog: &alloto_core::models::Catalog,
        targets: &[Target],
    ) -> Option<Report> {
        // The disabled answer is known before the key is parsed, the inventory
        // is read, a native target is validated, or a route is called.
        if let Some(report) = self.disabled_setup_report() {
            return Some(report);
        }
        // The shared hosted guard is re-proved before any inventory or route.
        #[cfg(feature = "test-endpoint")]
        if let Err(issue) = self.recheck_hosted_root() {
            return Some(Report {
                issue: Some(issue),
                ..Report::default()
            });
        }
        let base = self.status();
        let targets = match setup_targets(targets) {
            Ok(targets) => targets,
            Err(failures) => {
                return Some(Report {
                    outcomes: failures,
                    ..base
                });
            }
        };
        let key = match setup_api::ApiKey::parse(key.expose()) {
            Ok(key) => key,
            Err(issue) => {
                // `setup::ApiKey` re-exports the model client's key type, so
                // its parse error uses the model issue mapping.
                return Some(Report {
                    issue: Some(map_models_issue(issue)),
                    ..base
                });
            }
        };
        // Re-prove the catalog binding the UI handoff already checked: a
        // catalog fetched with another key is never written.
        if !catalog.belongs_to(&key) {
            return Some(Report {
                issue: Some(Issue::new(ErrorCode::InvalidKey)),
                ..base
            });
        }
        Some(map_setup_report(
            base,
            self.routes.configure(&key, catalog, &targets),
        ))
    }

    /// Route an undo selection to the setup core. An `all_recorded_changes`
    /// selection reaches the core as `Selection::All`, so it covers every
    /// recorded change rather than the rows this window renders. A target
    /// selection is validated first and rejected as structured failures
    /// without calling the route.
    fn undo(&mut self, selection: Selection) -> Report {
        if let Some(report) = self.disabled_setup_report() {
            return report;
        }
        // The shared hosted guard is re-proved before any inventory or route.
        #[cfg(feature = "test-endpoint")]
        if let Err(issue) = self.recheck_hosted_root() {
            return Report {
                issue: Some(issue),
                ..Report::default()
            };
        }
        let base = self.status();
        // An exact Settings restore names recorded generations, not merely a
        // client row. It must never be combined with `undo --all` or rebuilt
        // from the current target list.
        if !selection.backups.is_empty() {
            if selection.all_recorded_changes || !selection.targets.is_empty() {
                return Report {
                    issue: Some(Issue::new(ErrorCode::InvalidConfig)),
                    ..base
                };
            }
            let mut report = match setup_backup_refs(&selection.backups) {
                Ok(references) => {
                    map_setup_report_kind(base, self.routes.restore(&references), true)
                }
                Err(failures) => Report {
                    outcomes: failures,
                    ..base
                },
            };
            if report.issue.is_none() && selection.backups.len() == 1 {
                report.issue = report
                    .outcomes
                    .iter()
                    .find_map(|outcome| outcome.issue.clone());
            }
            return report;
        }
        // A single explicit target is the results-screen undo button. The
        // session keeps the previous result row and reads only the report-level
        // issue for its notice, so lift that target's existing scoped issue
        // once. `undo --all` replaces the rows and keeps the issues in them.
        let single = !selection.all_recorded_changes && selection.targets.len() == 1;
        let mut report = match setup_selection(&selection) {
            Ok(selection) => map_setup_report(base, self.routes.undo(selection)),
            Err(failures) => Report {
                outcomes: failures,
                ..base
            },
        };
        if single && report.issue.is_none() {
            report.issue = report
                .outcomes
                .iter()
                .find_map(|outcome| outcome.issue.clone());
        }
        report
    }

    fn inspect_connection(&self, target: &Target) -> Result<setup_api::ConnectionCheck, ErrorCode> {
        if !self.reaches_own_files() || !target.scope.is_native() {
            return Err(ErrorCode::UnsupportedReplace);
        }
        let target = setup_target(target).map_err(|issue| issue.code)?;
        setup_api::inspect_connection(&target).map_err(map_setup_code)
    }

    fn has_restore_preview(&self, target: &Target) -> bool {
        self.reaches_own_files()
            && setup_target(target).is_ok_and(|target| setup_api::has_restore_preview(&target))
    }

    fn preview_restore(
        &self,
        target: &Target,
        exact: Option<&str>,
    ) -> Result<Option<setup_api::RestorePreview>, ErrorCode> {
        if !self.reaches_own_files() {
            return Err(ErrorCode::UnsupportedReplace);
        }
        let target = setup_target(target).map_err(|issue| issue.code)?;
        setup_api::preview_restore(&target, exact).map_err(map_setup_code)
    }

    fn confirm_restore(
        &mut self,
        preview: &setup_api::RestorePreview,
    ) -> Result<Report, ErrorCode> {
        if !self.reaches_own_files() {
            return Err(ErrorCode::UnsupportedReplace);
        }
        #[cfg(feature = "test-endpoint")]
        self.recheck_hosted_root().map_err(|issue| issue.code)?;
        let report = setup_api::confirm_restore(preview).map_err(map_setup_code)?;
        let mut report = map_setup_report_kind(Report::default(), report, preview.is_exact());
        if report.issue.is_none() {
            report.issue = report
                .outcomes
                .iter()
                .find_map(|outcome| outcome.issue.clone());
        }
        Ok(report)
    }

    fn earlier_chats(&self) -> Option<super::contract::EarlierChats> {
        self.reaches_own_files()
            .then(setup_api::codex_chats)
            .flatten()
    }

    fn sync_earlier_chats(
        &mut self,
        follow: Option<bool>,
        catalog: Option<&alloto_core::models::Catalog>,
    ) -> Result<super::contract::ChatSync, Issue> {
        if !self.reaches_own_files() {
            return Ok(Default::default());
        }
        setup_api::sync_codex_chats(follow, catalog).map_err(map_setup_issue)
    }

    fn model_choice(&self) -> setup_api::ModelChoice {
        if self.reaches_own_files() {
            setup_api::model_choice()
        } else {
            setup_api::ModelChoice::All
        }
    }

    fn save_model_choice(&mut self, choice: &setup_api::ModelChoice) -> Result<(), Issue> {
        if !self.reaches_own_files() {
            return Err(Issue::new(ErrorCode::UnsupportedReplace));
        }
        setup_api::save_model_choice(choice).map_err(map_setup_issue)
    }

    fn refresh_menus(&mut self, catalog: &alloto_core::models::Catalog) {
        if self.reaches_own_files() {
            // The list Codex has keeps working; the next one read tries again.
            let _ = setup_api::refresh_codex_menu(catalog);
        }
    }

    fn capabilities(&self) -> Capabilities {
        if self.setup_active() {
            Capabilities {
                demo_token: false,
                configure: true,
                undo: true,
                sync_models: true,
                automatic_sync_models: false,
                check_updates: false,
            }
        } else {
            Capabilities::ORDINARY
        }
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        Some(Arc::clone(&self.validator))
    }

    fn sign_in(&self) -> Option<Arc<dyn SignInApi>> {
        // Only the real service has a website to sign in on.
        self.validator.subscription_reads().then(|| {
            Arc::new(BrowserSignIn {
                endpoint: model_api::Endpoint::production(),
            }) as Arc<dyn SignInApi>
        })
    }
}

/// The opt-in environment variable that selects the literal loopback endpoint
/// for an installed ordinary acceptance build.
///
/// It is compiled only with the explicit desktop `test-endpoint` feature.
/// Default release builds never read it and have no environment or
/// command-line endpoint override.
#[cfg(feature = "test-endpoint")]
pub const TEST_ENDPOINT_PORT_ENV: &str = "ALLOTO_TEST_ENDPOINT_PORT";

/// The explicit opt-in argument for a manual, user-run acceptance window.
///
/// It is compiled only with the explicit desktop `test-endpoint` feature, so a
/// production build has no such argument and its unknown-argument path is
/// unchanged. The value is one synthetic root; it never names a port, a
/// client directory, or a hosted marker.
#[cfg(feature = "test-endpoint")]
pub const MANUAL_HOME_ARG: &str = "--manual-synthetic-home";

/// The one fixed literal loopback port the manual window may reach.
///
/// The private #74 fixture binds exactly this port on `127.0.0.1`; the manual
/// launch accepts no port argument and never reads `ALLOTO_TEST_ENDPOINT_PORT`,
/// so a manual run cannot choose another endpoint.
#[cfg(feature = "test-endpoint")]
pub const MANUAL_WINDOW_PORT: u16 = 47654;

/// Public synthetic input for the manual window only, not a credential.
/// Must match the manual loopback fixture and launcher contract test.
#[cfg(feature = "test-endpoint")]
pub(super) const MANUAL_WINDOW_FIXTURE_KEY: &str =
    "alloto-public-manual-window-fixture-not-a-credential";

/// Accept only a port. The host is the fixed literal `127.0.0.1`, so the whole
/// input is a bare base-10 `u16`; a nonzero check is repeated by
/// `Endpoint::test_loopback`.
#[cfg(any(test, feature = "test-endpoint"))]
fn parse_test_endpoint_port(value: Option<&std::ffi::OsStr>) -> Option<u16> {
    let text = value?.to_str()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

/// Build the test core for an optional port. `Some(port)` uses the literal
/// loopback endpoint and opens the guarded setup routes; anything else is
/// Disabled with no setup capability. Production is unreachable here by
/// construction.
#[cfg(test)]
fn test_endpoint_core(port: Option<u16>) -> OrdinaryCore {
    match port {
        Some(port) => OrdinaryCore::with_hosted_test_endpoint(empty_detection(), port)
            .unwrap_or_else(|_| OrdinaryCore::test_endpoint_disabled()),
        None => OrdinaryCore::test_endpoint_disabled(),
    }
}

/// The two outcomes of the compiled acceptance start. Production is not a
/// variant, so the zero-argument launch of a test-endpoint build cannot reach
/// it, even when the environment value is absent.
#[cfg(any(test, feature = "test-endpoint"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestEndpointLaunch {
    /// Hosted acceptance markers plus a valid port: the literal loopback route.
    Hosted(u16),
    /// Everything else, including an absent, malformed, or zero port, and any
    /// launch without the hosted runner markers: the Disabled route.
    Closed,
}

/// The two hosted runner markers every hosted acceptance launch must present
/// exactly. The OS and architecture are checked separately because the ordinary
/// window and the setup CLI accept different images.
#[cfg(any(test, feature = "test-endpoint"))]
fn hosted_runner_markers_from(mut value: impl FnMut(&str) -> Option<String>) -> bool {
    value("GITHUB_ACTIONS").as_deref() == Some("true")
        && value("RUNNER_ENVIRONMENT").as_deref() == Some("github-hosted")
}

/// The ordinary window accepts only the hosted macOS ARM64 image. The OS marker
/// must agree with the compiled binary, so a Windows or Linux build cannot open
/// the window route.
#[cfg(any(test, feature = "test-endpoint"))]
fn hosted_acceptance_from(mut value: impl FnMut(&str) -> Option<String>) -> bool {
    hosted_runner_markers_from(&mut value)
        && cfg!(target_os = "macos")
        && value("RUNNER_OS").as_deref() == Some("macOS")
        && value("RUNNER_ARCH").as_deref() == Some("ARM64")
}

/// The test-feature setup CLI also runs on the hosted macOS X64 image and on the
/// native Windows X64/ARM64 images, which have no ordinary-window acceptance
/// lane. The `RUNNER_OS` marker must agree with the compiled binary, and a
/// Windows `RUNNER_ARCH` must match the native architecture. The ordinary
/// window above stays macOS ARM64-only.
#[cfg(any(test, feature = "test-endpoint"))]
fn hosted_cli_acceptance_from(mut value: impl FnMut(&str) -> Option<String>) -> bool {
    if !hosted_runner_markers_from(&mut value) {
        return false;
    }
    let arch = value("RUNNER_ARCH");
    match value("RUNNER_OS").as_deref() {
        Some("macOS") => {
            cfg!(target_os = "macos") && matches!(arch.as_deref(), Some("ARM64" | "X64"))
        }
        Some("Windows") => {
            if !cfg!(windows) {
                return false;
            }
            match arch.as_deref() {
                Some("X64") => cfg!(target_arch = "x86_64"),
                Some("ARM64") => cfg!(target_arch = "aarch64"),
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(feature = "test-endpoint")]
fn hosted_acceptance() -> bool {
    hosted_acceptance_from(|name| std::env::var(name).ok())
}

#[cfg(feature = "test-endpoint")]
fn hosted_cli_acceptance() -> bool {
    hosted_cli_acceptance_from(|name| std::env::var(name).ok())
}

/// The one compiled guard used by the setup CLI.
///
/// Only the exact GitHub-hosted macOS ARM64 or X64 markers plus a bare nonzero
/// `ALLOTO_TEST_ENDPOINT_PORT` return a loopback port. Every other launch is
/// `None`, so a test build never falls back to production or an arbitrary URL.
#[cfg(feature = "test-endpoint")]
pub fn hosted_test_endpoint_port() -> Option<u16> {
    match test_endpoint_launch(
        std::env::var_os(TEST_ENDPOINT_PORT_ENV).as_deref(),
        hosted_cli_acceptance(),
    ) {
        TestEndpointLaunch::Hosted(port) => Some(port),
        TestEndpointLaunch::Closed => None,
    }
}

/// Only a valid port on the hosted acceptance runner selects the loopback
/// route. Every other input is [`TestEndpointLaunch::Closed`].
#[cfg(any(test, feature = "test-endpoint"))]
fn test_endpoint_launch(value: Option<&std::ffi::OsStr>, hosted: bool) -> TestEndpointLaunch {
    match (hosted, parse_test_endpoint_port(value)) {
        (true, Some(port)) => TestEndpointLaunch::Hosted(port),
        _ => TestEndpointLaunch::Closed,
    }
}

/// The compiled acceptance start can exercise Test without persistent stores.
///
/// The shared Core guard validates the disposable installed-smoke root before
/// any install inventory is read. A valid hosted launch then reads the runner's
/// synthetic home for its deterministic rows; the public setup core confines
/// its state and writes to that same home. The closed launch reads no home at
/// all.
#[cfg(feature = "test-endpoint")]
fn test_endpoint_session() -> UiSession {
    let launch = test_endpoint_launch(
        std::env::var_os(TEST_ENDPOINT_PORT_ENV).as_deref(),
        hosted_acceptance(),
    );
    let language = detect_system_language();
    let TestEndpointLaunch::Hosted(port) = launch else {
        return session_for_core(OrdinaryCore::test_endpoint_disabled(), language);
    };
    // The root proof runs before the inventory read. A failure is the same
    // closed launch, never Production.
    let Ok(root) = alloto_core::setup::hosted::HostedRoot::validate() else {
        return session_for_core(OrdinaryCore::test_endpoint_disabled(), language);
    };
    let detection = current_detection();
    let core = OrdinaryCore::with_validated_hosted_endpoint(detection, port, root)
        .unwrap_or_else(|_| OrdinaryCore::test_endpoint_disabled());
    session_for_core(core, language)
}

/// The explicit test/acceptance session. It never binds a durable store.
#[cfg(any(test, feature = "test-endpoint"))]
fn session_for_core(core: OrdinaryCore, language: Language) -> UiSession {
    // Legacy Keychain item creation can fall back to the default when an
    // explicit handle stops resolving. Leave both durable stores detached.
    UiSession::new(Box::new(core), language)
        .with_key_entry(Arc::new(super::credentials::SessionOnlyCredentials))
}

#[cfg(feature = "test-endpoint")]
fn manual_session_for_core(core: OrdinaryCore, language: Language) -> UiSession {
    UiSession::new(Box::new(core), language).with_manual_fixture_key_entry()
}

/// Build the manual acceptance window for one explicit synthetic root.
///
/// This is the only manual entry point. The shared Core proof of the exact
/// canonical root and its environment runs before inventory. Nothing falls
/// back to Production or the hosted marker launch. Key entry and transport
/// both enforce the compiled public fixture key. A valid root keeps the
/// ordinary GUI and setup paths: real install
/// detection, the ordinary setup routes, the hosted-root recheck before every
/// mutation, the session-only credential store, and no preference provider.
#[cfg(feature = "test-endpoint")]
pub fn manual_window_session(root: &std::path::Path) -> Result<UiSession, Issue> {
    let root =
        alloto_core::setup::hosted::HostedRoot::validate_at(root).map_err(map_setup_issue)?;
    let core = OrdinaryCore::with_validated_hosted_manual_endpoint(current_detection(), root)?;
    Ok(manual_session_for_core(core, detect_system_language()))
}

/// The test-only hosted fixture session. It exercises the closed/guarded launch
/// shapes without a real validated root; it is never a shipped entry point.
#[cfg(test)]
fn test_endpoint_session_for_launch(
    launch: TestEndpointLaunch,
    detection: Detection,
    language: Language,
) -> UiSession {
    let core = match launch {
        TestEndpointLaunch::Hosted(port) => {
            OrdinaryCore::with_hosted_test_endpoint(detection, port)
                .unwrap_or_else(|_| OrdinaryCore::test_endpoint_disabled())
        }
        TestEndpointLaunch::Closed => OrdinaryCore::test_endpoint_disabled(),
    };
    session_for_core(core, language)
}

/// The regular window alone binds the platform preferences and credential store.
#[cfg(not(feature = "test-endpoint"))]
fn production_session(core: Box<dyn CoreApi>) -> UiSession {
    attach_platform_preferences(
        UiSession::new(core, detect_system_language())
            .with_key_entry(super::credentials::platform_credentials())
            .with_apps(super::apps::platform_apps()),
    )
}

/// Build the session the ordinary window starts on.
///
/// This zero-argument start is the only caller that binds the platform
/// preferences store: on macOS it resolves the effective account's
/// `Library/Application Support/Alloto/desktop/preferences`; on Windows it
/// resolves the current user's `LocalAppData\AllotoData\desktop\preferences`,
/// outside the NSIS install root. The
/// builders below are explicit test/acceptance entry points and never resolve
/// that path; a caller that needs persisted values injects its own temporary
/// store with [`UiSession::with_preferences`].
///
/// An installed build compiled with the explicit `test-endpoint` feature instead
/// reads only `ALLOTO_TEST_ENDPOINT_PORT` and the four hosted runner markers. A
/// default release build compiles no environment read at all.
pub fn ordinary_session() -> UiSession {
    #[cfg(feature = "test-endpoint")]
    return test_endpoint_session();
    #[cfg(not(feature = "test-endpoint"))]
    production_session(Box::new(OrdinaryCore::new()))
}

/// Same as [`ordinary_session`] with an explicit UI language, for tests. It
/// uses an injected detection snapshot and the Disabled model route, so a test
/// cannot reach the production endpoint by accident. It does not bind the
/// platform preferences path.
pub fn ordinary_session_with_language(language: Language) -> UiSession {
    UiSession::new(
        Box::new(OrdinaryCore::with_detection(current_detection())),
        language,
    )
    .with_key_entry(super::credentials::platform_credentials())
}

/// Same as [`ordinary_session_with_language`] with an injected detection result.
/// It does not bind the platform preferences path.
pub fn ordinary_session_with_detection(detection: Detection, language: Language) -> UiSession {
    UiSession::new(Box::new(OrdinaryCore::with_detection(detection)), language)
        .with_key_entry(super::credentials::platform_credentials())
}

/// The single wiring point for the regular launch's durable preferences provider.
#[cfg(not(feature = "test-endpoint"))]
fn attach_platform_preferences(session: UiSession) -> UiSession {
    match super::preferences::platform_preferences() {
        Some(api) => session.with_preferences(api),
        None => session,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::model::{KeyState, UpdateState};
    use alloto_core::install::{ClientInstall, Issue as InstallIssue};

    fn native_rows(installed: &[&str]) -> Vec<ClientInstall> {
        alloto_core::CLIENTS
            .iter()
            .map(|client| ClientInstall {
                client_id: client.id.to_owned(),
                scope: SCOPE_NATIVE.to_owned(),
                installed: installed.contains(&client.id),
            })
            .collect()
    }

    #[test]
    fn ordinary_status_maps_native_and_wsl_rows_once_per_client() {
        // A detection result may carry per-distribution rows (running probe
        // rows or stopped last-known rows); map them without duplicating the
        // client or inventing a native scope.
        let mut rows = native_rows(&["claude-code", "codex"]);
        rows.push(ClientInstall {
            client_id: "claude-code".to_owned(),
            scope: install::wsl_scope("Ubuntu-22.04"),
            installed: true,
        });
        rows.push(ClientInstall {
            client_id: "codex".to_owned(),
            scope: install::wsl_scope("Ubuntu-22.04"),
            installed: false,
        });
        rows.push(ClientInstall {
            client_id: "opencode".to_owned(),
            scope: install::wsl_scope("Debian"),
            installed: true,
        });

        let report = status_report_from(Detection {
            rows,
            issues: Vec::new(),
            chatgpt_app: None,
        });

        assert_eq!(report.clients.len(), alloto_core::CLIENTS.len());
        assert_eq!(report.install_detection, InstallDetection::Supported);
        let claude_code = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "claude-code")
            .expect("claude-code row");
        assert!(claude_code.installed);
        assert_eq!(
            claude_code.scopes,
            vec![Scope::Native, Scope::wsl("Ubuntu-22.04")]
        );

        let opencode = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "opencode")
            .expect("opencode row");
        assert!(opencode.installed);
        assert_eq!(
            opencode.scopes,
            vec![Scope::wsl("Debian")],
            "a WSL-only client must not gain a fabricated native scope"
        );

        let codex = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "codex")
            .expect("codex row");
        assert!(codex.installed);
        assert_eq!(
            codex.scopes,
            vec![Scope::Native],
            "a distribution without evidence is not a configure scope"
        );
    }

    fn synthetic_probe() -> alloto_core::wsl::WslProbe {
        alloto_core::wsl::WslProbe {
            home: "/home/test".to_owned(),
            home_resolved: "/home/test".to_owned(),
            paths: std::collections::BTreeMap::new(),
            mounts: Vec::new(),
            commands: std::collections::BTreeMap::new(),
            path_errors: Vec::new(),
        }
    }

    #[test]
    fn stopped_wsl_snapshot_marks_only_its_own_last_known_scopes() {
        let mut rows = native_rows(&["claude-code"]);
        for (client, distro) in [
            ("claude-code", "Ubuntu-22.04"),
            ("claude-code", "Debian"),
            ("codex", "Unknown-Distro"),
            ("claude-code", "Ubuntu-Running"),
            ("claude-code", "Ubuntu-ProbeFailed"),
        ] {
            rows.push(ClientInstall {
                client_id: client.to_owned(),
                scope: install::wsl_scope(distro),
                installed: true,
            });
        }
        let base = status_report_from(Detection {
            rows,
            issues: Vec::new(),
            chatgpt_app: None,
        });
        assert!(
            base.clients
                .iter()
                .all(|status| status.last_known_scopes.is_empty()),
            "the pure detection mapping invents no run state"
        );

        let snapshot = alloto_core::wsl::WslSnapshot {
            distributions: vec![
                alloto_core::wsl::WslDistroStatus {
                    registration: "11111111-1111-1111-1111-111111111111".to_owned(),
                    id: "Ubuntu-22.04".to_owned(),
                    state: alloto_core::wsl::WslRunState::Stopped,
                    reason: Some(alloto_core::wsl::WslReason::NotRunning),
                    live: None,
                    last_known: Some(vec!["claude-code".to_owned()]),
                },
                alloto_core::wsl::WslDistroStatus {
                    registration: "22222222-2222-2222-2222-222222222222".to_owned(),
                    id: "Debian".to_owned(),
                    state: alloto_core::wsl::WslRunState::Stopped,
                    reason: Some(alloto_core::wsl::WslReason::NotRunning),
                    live: None,
                    last_known: None,
                },
                alloto_core::wsl::WslDistroStatus {
                    registration: "33333333-3333-3333-3333-333333333333".to_owned(),
                    id: "Unknown-Distro".to_owned(),
                    state: alloto_core::wsl::WslRunState::Unknown,
                    reason: Some(alloto_core::wsl::WslReason::ProbePending),
                    live: None,
                    last_known: Some(vec!["claude-code".to_owned()]),
                },
                alloto_core::wsl::WslDistroStatus {
                    registration: "44444444-4444-4444-4444-444444444444".to_owned(),
                    id: "Ubuntu-Running".to_owned(),
                    state: alloto_core::wsl::WslRunState::Running,
                    reason: None,
                    live: Some(synthetic_probe()),
                    last_known: Some(vec!["claude-code".to_owned()]),
                },
                alloto_core::wsl::WslDistroStatus {
                    registration: "55555555-5555-5555-5555-555555555555".to_owned(),
                    id: "Ubuntu-ProbeFailed".to_owned(),
                    state: alloto_core::wsl::WslRunState::Running,
                    reason: Some(alloto_core::wsl::WslReason::ProbeFailed),
                    live: None,
                    last_known: Some(vec!["claude-code".to_owned()]),
                },
            ],
        };
        let report = annotate_wsl_last_known(base.clone(), &snapshot);
        assert_eq!(report.clients.len(), base.clients.len());
        let claude = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "claude-code")
            .expect("claude row");
        assert!(
            claude
                .last_known_scopes
                .contains(&Scope::wsl("Ubuntu-22.04"))
        );
        assert!(
            claude
                .last_known_scopes
                .contains(&Scope::wsl("Ubuntu-ProbeFailed")),
            "a running distribution whose probe failed falls back to last-known display"
        );
        assert_eq!(
            claude.wsl_not_running_scopes,
            vec![Scope::wsl("Ubuntu-22.04")],
            "only the stopped distribution carries the not-running marker"
        );
        assert!(
            !claude
                .last_known_scopes
                .contains(&Scope::wsl("Ubuntu-Running")),
            "a fresh running probe is current, not last-known, even with a retained cache"
        );
        assert!(
            !claude.last_known_scopes.contains(&Scope::wsl("Debian")),
            "a distribution without retained ids contributes no row or marker"
        );
        assert_eq!(
            claude.scopes,
            base.clients
                .iter()
                .find(|status| status.client.as_str() == "claude-code")
                .expect("base claude row")
                .scopes,
            "annotation adds no row and changes no scope"
        );
        let codex = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "codex")
            .expect("codex row");
        assert_eq!(
            codex.last_known_scopes,
            vec![Scope::wsl("Unknown-Distro")],
            "a cached row whose state is not confirmed stopped is still last-known"
        );
        assert!(
            codex.wsl_not_running_scopes.is_empty(),
            "an unconfirmed state is never marked as a stopped last view"
        );
    }

    #[test]
    fn wsl_only_rows_never_use_the_native_config_as_evidence() {
        let claude = native_client("claude-code");
        let mut rows = native_rows(&["claude-code"]);
        rows.push(ClientInstall {
            client_id: "codex".to_owned(),
            scope: install::wsl_scope("Ubuntu-22.04"),
            installed: true,
        });
        let report = status_report_from(Detection {
            rows,
            issues: Vec::new(),
            chatgpt_app: None,
        });
        let native = report
            .clients
            .iter()
            .find(|status| status.client == claude)
            .expect("native claude row");
        let wsl_only = report
            .clients
            .iter()
            .find(|status| status.client.as_str() == "codex")
            .expect("wsl codex row");
        assert!(native.scopes.contains(&Scope::Native));
        assert_eq!(wsl_only.scopes, vec![Scope::wsl("Ubuntu-22.04")]);
        assert!(
            reads_native_config(native),
            "a row with a native scope may read its host config file"
        );
        assert!(
            !reads_native_config(wsl_only),
            "a WSL-only row must not read or fall back to the host's native config"
        );
    }

    #[test]
    fn ordinary_status_omits_undetermined_clients_and_marks_the_run_partial() {
        let mut rows = native_rows(&["claude-code"]);
        rows.retain(|row| row.client_id != "cursor");
        let report = status_report_from(Detection {
            rows,
            issues: vec![InstallIssue::new(
                install::ErrorCode::Unavailable,
                "VS Code extension locations could not be read (unavailable); affected clients are omitted.",
            )],
            chatgpt_app: None,
        });

        assert_eq!(report.install_detection, InstallDetection::Partial);
        assert_eq!(report.clients.len(), alloto_core::CLIENTS.len() - 1);
        assert!(
            report
                .clients
                .iter()
                .all(|status| status.client.as_str() != "cursor"),
            "an unreadable source must not turn into an uninstalled row"
        );
    }

    #[test]
    fn wsl_registration_only_is_partial_and_adds_no_wsl_scope() {
        let report = status_report_from(Detection {
            rows: native_rows(&["claude-code"]),
            issues: vec![InstallIssue::new(
                install::ErrorCode::Unavailable,
                "WSL2 distribution Ubuntu could not be read (unavailable); its rows are omitted.",
            )],
            chatgpt_app: None,
        });

        assert_eq!(report.install_detection, InstallDetection::Partial);
        assert!(
            report
                .clients
                .iter()
                .all(|status| { status.scopes.iter().all(|scope| scope.is_native()) })
        );
        assert!(
            report.clients.iter().all(|status| !status
                .scopes
                .iter()
                .any(|scope| matches!(scope, Scope::Wsl { .. }))),
            "a registration-only result must not claim a distribution interior was read"
        );
    }

    fn assert_native_status_rows(report: &Report, installed: &[&str]) {
        assert_eq!(report.install_detection, InstallDetection::Supported);
        assert_eq!(report.clients.len(), alloto_core::CLIENTS.len());
        for (status, client) in report.clients.iter().zip(alloto_core::CLIENTS) {
            assert_eq!(status.client.as_str(), client.id);
            assert_eq!(
                status.installed,
                installed.contains(&client.id),
                "{} must keep the detection row's installed flag",
                client.id
            );
            assert_eq!(status.scopes, vec![Scope::Native]);
            assert!(!status.configured);
            assert_eq!(
                status.method,
                status_method(
                    status.client,
                    &status.scopes,
                    setup_api::mutations_supported(),
                    setup_target_supported
                )
            );
        }
        assert!(!report.key_present);
        assert_eq!(report.network, NetworkState::Unknown);
        assert!(report.outcomes.is_empty());
        assert!(report.backups.is_empty());
        assert!(report.issue.is_none());
    }

    #[test]
    fn ordinary_status_maps_a_partial_install_row_for_row() {
        // A machine with some clients present and others absent must show one
        // row per registered client with the detector's flag, never a
        // fabricated WSL scope, key, write outcome or backup.
        let report = status_report_from(Detection {
            rows: native_rows(&["cursor", "codebuddy"]),
            issues: Vec::new(),
            chatgpt_app: None,
        });

        assert_native_status_rows(&report, &["cursor", "codebuddy"]);
    }

    #[test]
    fn ordinary_status_with_no_install_evidence_keeps_every_row() {
        // "No evidence" is not "missing": every client still gets a row with
        // installed false and only the native scope, and the rest of the
        // report stays unknown.
        let report = status_report_from(Detection {
            rows: native_rows(&[]),
            issues: Vec::new(),
            chatgpt_app: None,
        });

        assert_native_status_rows(&report, &[]);
        assert!(report.clients.iter().all(|status| !status.installed));
    }

    #[test]
    fn ordinary_injected_fixture_has_no_fake_success_surface() {
        let mut session = ordinary_session_with_language(Language::Chinese);
        assert!(!session.state.simulated);
        assert!(session.state.key_state == KeyState::Missing);
        assert!(session.masked_key().is_none());
        assert!(session.state.results.is_none());
        assert!(session.state.settings.last_sync.is_none());
        assert_eq!(session.state.settings.update, UpdateState::Idle);
        assert_eq!(
            session.capabilities(),
            Capabilities::ORDINARY,
            "the ordinary launch may only add the read-only model sync"
        );
        // No fake or backend update route exists in the ordinary launch: there
        // is nothing to check, download, restart, or do automatically.
        assert!(!session.update_supported());
        assert!(session.begin_automatic_update_check().is_none());
        assert!(session.state.settings.update == UpdateState::Idle);

        // An injected detection fixture keeps writes closed: neither the demo
        // token nor a write/undo/restore can run through it.
        assert!(session.use_demo_token().is_err());
        assert!(session.masked_key().is_none());
        assert!(
            session
                .write_target(&Target::native(ClientId::from_static("claude-code")))
                .is_none()
        );
        assert!(session.state.results.is_none());
        session.undo_all();
        assert!(session.state.results.is_none());

        // Sync exists only behind the explicit active-Key authority. Without a
        // loaded/saved key it starts no request and records no time.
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
    }

    // --- Ordinary setup routing -------------------------------------------

    use crate::ui::contract::ClientId;
    use alloto_core::setup;
    use std::sync::Mutex;

    /// Records the exact route arguments and returns a caller-supplied setup
    /// report. It performs no I/O, so a routing test never touches a client
    /// file, credential, or network.
    struct RecordingRoutes {
        calls: Mutex<Vec<String>>,
        configure_report: setup::Report,
        undo_report: setup::Report,
    }

    impl RecordingRoutes {
        fn new(configure_report: setup::Report, undo_report: setup::Report) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                configure_report,
                undo_report,
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("route log").clone()
        }
    }

    impl SetupRoutes for RecordingRoutes {
        fn configure(
            &self,
            _key: &setup::ApiKey,
            _catalog: &setup::Catalog,
            targets: &[setup::Target],
        ) -> setup::Report {
            self.calls
                .lock()
                .expect("route log")
                .push(format!("configure:{}", targets.len()));
            self.configure_report.clone()
        }

        fn undo(&self, selection: setup::Selection) -> setup::Report {
            let call = match &selection {
                setup::Selection::All => "undo:all".to_owned(),
                setup::Selection::Targets(targets) => format!("undo:targets:{}", targets.len()),
            };
            self.calls.lock().expect("route log").push(call);
            self.undo_report.clone()
        }

        fn restore(&self, references: &[setup::BackupRef]) -> setup::Report {
            self.calls
                .lock()
                .expect("route log")
                .push(format!("restore:{}", references.len()));
            self.undo_report.clone()
        }
    }

    fn core_with_routes(routes: Arc<RecordingRoutes>) -> OrdinaryCore {
        OrdinaryCore {
            detection: Some(Detection {
                rows: native_rows(&["claude-code", "codex"]),
                issues: Vec::new(),
                chatgpt_app: None,
            }),
            validator: Arc::new(ModelValidator::disabled()),
            routes,
            inventory: None,
            // Only the injected recording route opens the setup path. The
            // production constructors keep it closed.
            setup_writes_enabled: true,
            #[cfg(feature = "test-endpoint")]
            hosted_root: None,
        }
    }

    fn core_with_inventory(
        routes: Arc<RecordingRoutes>,
        inventory: setup::BackupInventory,
    ) -> OrdinaryCore {
        let mut core = core_with_routes(routes);
        core.inventory = Some(inventory);
        core
    }

    fn eligible_backup(client_id: &str, scope: &str, mutation_id: &str) -> setup::EligibleBackup {
        setup::EligibleBackup {
            mutation_id: mutation_id.to_owned(),
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
            path: format!("/synthetic/{client_id}/{scope}/baseline"),
            created_at: 1_766_000_000_000_000_000,
        }
    }

    fn native_client(id: &str) -> ClientId {
        ClientId::from_stable_id(id).expect("registered client")
    }

    #[test]
    fn ordinary_setup_accepts_only_native_claude_code_and_codex() {
        let targets = vec![
            Target::native(native_client("claude-code")),
            Target::native(native_client("codex")),
        ];
        let accepted = setup_targets(&targets).expect("native Claude Code and Codex are supported");
        assert_eq!(
            accepted,
            vec![
                setup::Target::native("claude-code").expect("registered"),
                setup::Target::native("codex").expect("registered"),
            ]
        );
    }

    #[test]
    fn ordinary_setup_rejects_unsupported_wsl_clients_and_gates_other_hosts() {
        // A client without an adapter (or a desktop/manual client) is rejected
        // inside WSL on every host, before any route.
        let unsupported_client = Target::wsl(native_client("cursor"), "Ubuntu");
        let failures = setup_targets(std::slice::from_ref(&unsupported_client))
            .expect_err("no WSL adapter for this client");
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].target, unsupported_client);
        assert_eq!(failures[0].status, OutcomeStatus::Failed);
        assert_eq!(
            failures[0].issue.as_ref().expect("issue").code,
            ErrorCode::InvalidConfig
        );
        assert!(!failures[0].can_undo);

        // A supported WSL CLI client + valid distribution follows the host and
        // core route: accepted only on Windows when the core carries the WSL
        // route, otherwise rejected as unsupported without a native fallback.
        let target = Target::wsl(native_client("codex"), "Ubuntu-22.04");
        let core_allows = setup_api::supported(
            &setup_api::Target::wsl("codex", "Ubuntu-22.04").expect("valid target"),
        )
        .is_ok();
        match setup_targets(std::slice::from_ref(&target)) {
            Ok(accepted) => {
                assert!(
                    cfg!(windows) && core_allows,
                    "WSL is only accepted on Windows with the core route available"
                );
                assert_eq!(
                    accepted,
                    vec![setup_api::Target::wsl("codex", "Ubuntu-22.04").expect("valid")]
                );
            }
            Err(failures) => {
                assert!(
                    !cfg!(windows) || !core_allows,
                    "a non-Windows host or a closed core route rejects WSL"
                );
                assert_eq!(failures.len(), 1);
                assert_eq!(failures[0].target, target);
                assert_eq!(failures[0].status, OutcomeStatus::Failed);
                assert_eq!(
                    failures[0].issue.as_ref().expect("issue").code,
                    ErrorCode::UnsupportedReplace
                );
                assert!(!failures[0].can_undo);
            }
        }
    }

    #[test]
    fn ordinary_setup_rejects_an_unimplemented_client() {
        let target = Target::native(native_client("cursor"));
        let failures = setup_targets(std::slice::from_ref(&target)).expect_err("no adapter");
        assert_eq!(
            failures[0].issue.as_ref().expect("issue").code,
            ErrorCode::InvalidConfig
        );
    }

    #[test]
    fn ordinary_setup_rejects_a_mixed_batch_as_a_whole() {
        let claude_code = Target::native(native_client("claude-code"));
        let unsupported = Target::native(native_client("cline"));
        let failures = setup_targets(&[claude_code.clone(), unsupported.clone()])
            .expect_err("one unsupported target rejects the batch");
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].target, unsupported);
        assert_eq!(
            failures[0].issue.as_ref().expect("issue").code,
            ErrorCode::InvalidConfig
        );
        assert!(
            failures.iter().all(|failure| failure.target != claude_code),
            "the valid target is not returned as an accepted route input"
        );
    }

    #[test]
    fn ordinary_status_labels_unfinished_clients_and_keeps_manual_steps() {
        let mut rows = native_rows(&[
            "claude-code",
            "opencode",
            "kilo-code",
            "cherry-studio",
            "cursor",
            "cline",
        ]);
        rows.push(ClientInstall {
            client_id: "opencode".to_owned(),
            scope: install::wsl_scope("Debian"),
            installed: true,
        });
        rows.push(ClientInstall {
            client_id: "claude-code".to_owned(),
            scope: install::wsl_scope("Ubuntu-22.04"),
            installed: true,
        });
        let report = status_report_from(Detection {
            rows,
            issues: Vec::new(),
            chatgpt_app: None,
        });
        let method = |id: &str| {
            report
                .clients
                .iter()
                .find(|status| status.client.as_str() == id)
                .expect("client row")
                .method
        };

        let supported_native = setup_api::mutations_supported()
            && setup_target_supported(&Target::native(native_client("claude-code")));
        assert_eq!(
            method("claude-code"),
            if supported_native {
                configure_method(native_client("claude-code"))
            } else {
                ConfigureMethod::Unsupported
            }
        );
        assert_eq!(method("opencode"), method("claude-code"));
        assert_eq!(method("kilo-code"), method("claude-code"));
        assert_eq!(method("cursor"), ConfigureMethod::Steps);
        assert_eq!(method("cline"), ConfigureMethod::Steps);
        assert_eq!(
            method("cherry-studio"),
            if supported_native {
                ConfigureMethod::AutomaticRestart
            } else {
                ConfigureMethod::Unsupported
            }
        );
    }

    #[test]
    fn ordinary_undo_all_routes_the_true_all_selection() {
        // Even with visible rows present, `all_recorded_changes` must reach the
        // core as `Selection::All`, not a translated target list.
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let undo_report = setup::Report::with_results(
            "undo",
            vec![setup::Row::new(
                &claude_code,
                &setup::Scope::Native,
                setup::RowState::NotConfigured,
            )],
        );
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            undo_report,
        ));
        let mut core = core_with_routes(Arc::clone(&routes));

        let mut selection = Selection::new([Target::native(native_client("claude-code"))]);
        selection.all_recorded_changes = true;
        let report = core.undo(selection);

        assert_eq!(routes.calls(), vec!["undo:all"]);
        assert!(report.outcomes.is_empty());
        assert!(report.issue.is_none());
    }

    #[test]
    fn ordinary_undo_one_routes_validated_targets() {
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::new("undo"),
        ));
        let mut core = core_with_routes(Arc::clone(&routes));

        let report = core.undo(Selection::new([Target::native(native_client("codex"))]));

        assert_eq!(routes.calls(), vec!["undo:targets:1"]);
        assert!(report.outcomes.is_empty());
    }

    #[test]
    fn ordinary_undo_rejects_an_unsupported_wsl_target_without_routing() {
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::new("undo"),
        ));
        let mut core = core_with_routes(Arc::clone(&routes));

        let report = core.undo(Selection::new([Target::wsl(
            native_client("cursor"),
            "Ubuntu",
        )]));

        assert!(routes.calls().is_empty(), "the route must not be reached");
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].status, OutcomeStatus::Failed);
        assert_eq!(
            report.outcomes[0].issue.as_ref().expect("issue").code,
            ErrorCode::InvalidConfig
        );
        assert!(
            report
                .outcome_for(&Target::native(native_client("cursor")))
                .is_none(),
            "the rejected WSL target is never redirected to native"
        );
    }

    #[test]
    fn ordinary_wsl_undo_routes_the_exact_named_target_when_the_route_is_wired() {
        let target = Target::wsl(native_client("codex"), "Ubuntu-22.04");
        if !setup_target_supported(&target) {
            // Non-Windows or a core without the WSL route: covered by the
            // rejection test above and the CLI/synthetic route proofs.
            return;
        }
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::new("undo"),
        ));
        let mut core = core_with_routes(Arc::clone(&routes));

        let report = core.undo(Selection::new([target.clone()]));

        assert_eq!(routes.calls(), vec!["undo:targets:1"]);
        assert_eq!(report.outcomes, Vec::new());
        assert!(
            !report
                .outcomes
                .iter()
                .any(|outcome| outcome.target.scope.is_native()),
            "the named WSL target is never widened or swapped to native"
        );
    }

    #[test]
    fn ordinary_exact_restore_routes_the_selected_generation() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let undo_report = setup::Report::with_results(
            "undo",
            vec![setup::Row::new(
                &claude_code,
                &setup::Scope::Native,
                setup::RowState::NotConfigured,
            )],
        );
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            undo_report,
        ));
        let mut core = core_with_routes(Arc::clone(&routes));
        let reference = BackupRef {
            mutation_id: "synthetic-generation".to_owned(),
            target: Target::native(native_client("claude-code")),
        };

        let report = core.undo(Selection::for_backups([reference.clone()]));

        assert_eq!(routes.calls(), vec!["restore:1"]);
        assert!(report.issue.is_none());
        let outcome = report
            .outcome_for(&reference.target)
            .expect("exact target outcome");
        assert_eq!(outcome.status, OutcomeStatus::Undone);
        assert!(!outcome.can_undo);
    }

    #[test]
    fn ordinary_exact_restore_rejects_unsupported_wsl_without_native_fallback() {
        // A synthetic WSL-style backup reference for a client with no WSL
        // adapter: the exact target is carried to the adapter, which must
        // reject it before the route. It must not be rewritten as the native
        // target for the same client.
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::new("undo"),
        ));
        let mut core = core_with_routes(Arc::clone(&routes));
        let reference = BackupRef {
            mutation_id: "synthetic-wsl-generation".to_owned(),
            target: Target::wsl(native_client("cursor"), "Ubuntu-22.04"),
        };

        let report = core.undo(Selection::for_backups([reference.clone()]));

        assert!(routes.calls().is_empty(), "the route must not be reached");
        let outcome = report
            .outcome_for(&reference.target)
            .expect("the exact WSL target is reported");
        assert_eq!(outcome.status, OutcomeStatus::Failed);
        assert_eq!(
            outcome.issue.as_ref().expect("issue").code,
            ErrorCode::InvalidConfig
        );
        assert!(
            report
                .outcome_for(&Target::native(native_client("cursor")))
                .is_none(),
            "an unsupported WSL target must not be redirected to native"
        );
    }

    #[test]
    fn ordinary_exact_restore_routes_the_exact_wsl_generation_when_supported() {
        let target = Target::wsl(native_client("claude-code"), "Ubuntu-22.04");
        if !setup_target_supported(&target) {
            return;
        }
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let undo_report = setup::Report::with_results(
            "undo",
            vec![setup::Row::new(
                &claude_code,
                &setup::Scope::Wsl {
                    distro: "Ubuntu-22.04".to_owned(),
                },
                setup::RowState::NotConfigured,
            )],
        );
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            undo_report,
        ));
        let mut core = core_with_routes(Arc::clone(&routes));
        let reference = BackupRef {
            mutation_id: "synthetic-wsl-generation".to_owned(),
            target: target.clone(),
        };

        let report = core.undo(Selection::for_backups([reference.clone()]));

        assert_eq!(routes.calls(), vec!["restore:1"]);
        let outcome = report
            .outcome_for(&target)
            .expect("the exact WSL target outcome");
        assert_eq!(outcome.status, OutcomeStatus::Undone);
        assert!(!outcome.can_undo);
        assert!(
            report
                .outcome_for(&Target::native(native_client("claude-code")))
                .is_none(),
            "the exact WSL generation is never swapped to native"
        );
    }

    #[test]
    fn ordinary_status_lists_exact_scope_and_keeps_a_partial_inventory_issue() {
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::new("undo"),
        ));
        let inventory = setup::BackupInventory {
            backups: vec![
                eligible_backup("codex", "native", "m-native"),
                eligible_backup("claude-code", "wsl:Ubuntu-22.04", "m-wsl"),
            ],
            issues: vec![setup::Issue::new(
                setup::ErrorCode::RecoveryRequired,
                "a synthetic record is withheld",
            )],
        };
        let core = core_with_inventory(routes, inventory);

        let report = core.status();

        assert_eq!(report.backups.len(), 2);
        let native = report
            .backups
            .iter()
            .find(|backup| backup.reference.target.scope.is_native())
            .expect("native backup");
        assert_eq!(native.reference.target.client.as_str(), "codex");
        assert_eq!(native.reference.mutation_id, "m-native");
        let wsl = report
            .backups
            .iter()
            .find(|backup| !backup.reference.target.scope.is_native())
            .expect("WSL backup stays WSL");
        assert_eq!(
            wsl.reference.target,
            Target::wsl(native_client("claude-code"), "Ubuntu-22.04")
        );
        assert_eq!(
            report.issue.as_ref().map(|issue| issue.code),
            Some(ErrorCode::RecoveryRequired),
            "a partial inventory issue is not hidden"
        );
    }

    #[test]
    fn ordinary_setup_report_maps_rows_without_inventing_backups() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let codex = setup::ClientId::parse("codex").expect("registered");
        let report = setup::Report::with_results(
            "configure",
            vec![
                setup::Row::new(
                    &claude_code,
                    &setup::Scope::Native,
                    setup::RowState::Configured,
                )
                .with_undo(true),
                setup::Row::new(&codex, &setup::Scope::Native, setup::RowState::Error).with_error(
                    setup::Issue::new(setup::ErrorCode::InvalidConfig, "fixed message")
                        .at_path("/tmp/config.toml")
                        .at_line(3),
                ),
            ],
        );

        let mapped = map_setup_report(Report::default(), report);

        assert!(mapped.issue.is_none());
        assert_eq!(mapped.outcomes.len(), 2);

        let configured = &mapped.outcomes[0];
        assert_eq!(
            configured.target,
            Target::native(native_client("claude-code"))
        );
        assert_eq!(configured.status, OutcomeStatus::Configured);
        assert!(configured.can_undo);
        assert!(configured.backup.is_none(), "a backup is never invented");
        assert!(configured.note.is_none());

        let failed = &mapped.outcomes[1];
        assert_eq!(failed.target, Target::native(native_client("codex")));
        assert_eq!(failed.status, OutcomeStatus::Failed);
        let issue = failed.issue.as_ref().expect("issue");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.file.as_deref(), Some("/tmp/config.toml"));
        assert_eq!(issue.line, Some(3));
    }

    #[test]
    fn ordinary_setup_report_surfaces_a_report_level_error_once() {
        let pathless = setup::Issue::new(setup::ErrorCode::PermissionDenied, "No native home.");
        for (input, path) in [
            (pathless.clone(), None),
            (
                pathless.at_path("/tmp/config.toml"),
                Some("/tmp/config.toml"),
            ),
        ] {
            let report = setup::Report::failed("configure", input);
            let mapped = map_setup_report(Report::default(), report);
            assert!(mapped.outcomes.is_empty());
            let issue = mapped.issue.expect("report-level issue");
            assert_eq!(issue.code, ErrorCode::PermissionDenied);
            assert_eq!(issue.file.as_deref(), path);
        }
    }

    #[test]
    fn ordinary_setup_gate_maps_to_unavailable_not_file_permission() {
        let gate_issue = setup::Issue::new(
            setup::ErrorCode::PermissionDenied,
            "Setup writes are disabled in this build; no configuration was read or changed.",
        );
        for (command, expected) in [
            ("configure", ErrorCode::UnsupportedReplace),
            ("undo", ErrorCode::UnsupportedReplace),
            ("status", ErrorCode::PermissionDenied),
        ] {
            let mapped = map_setup_report(
                Report::default(),
                setup::Report::failed(command, gate_issue.clone()),
            );
            assert_eq!(mapped.issue, Some(Issue::new(expected)));
        }
    }

    #[test]
    fn ordinary_setup_report_fills_a_bare_conflict_code() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let row = setup::Row::new(
            &claude_code,
            &setup::Scope::Native,
            setup::RowState::Conflict,
        );
        let mapped = map_setup_report(
            Report::default(),
            setup::Report::with_results("undo", vec![row]),
        );
        assert_eq!(mapped.outcomes[0].status, OutcomeStatus::Failed);
        assert_eq!(
            mapped.outcomes[0].issue.as_ref().expect("issue").code,
            ErrorCode::Conflict
        );
    }

    #[test]
    fn ordinary_setup_report_keeps_prior_rows_for_unproven_undo() {
        // The same row state is used for a completed undo and for a target
        // Alloto never recorded. It must not replace a prior row with a claim
        // that the backup was restored or that nothing changed.
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let mut previous = map_setup_report(
            Report::default(),
            setup::Report::with_results(
                "configure",
                vec![setup::Row::new(
                    &claude_code,
                    &setup::Scope::Native,
                    setup::RowState::Configured,
                )],
            ),
        );
        let before = previous.clone();
        let row = setup::Row::new(
            &claude_code,
            &setup::Scope::Native,
            setup::RowState::NotConfigured,
        );
        let mapped = map_setup_report(
            Report::default(),
            setup::Report::with_results("undo", vec![row]),
        );
        assert!(mapped.issue.is_none());
        assert!(mapped.outcomes.is_empty());
        previous.replace_outcomes(mapped);
        assert_eq!(previous, before);
    }

    #[test]
    fn ordinary_setup_report_maps_only_a_proven_completed_undo_to_undone() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let mut completed = setup::Row::new(
            &claude_code,
            &setup::Scope::Native,
            setup::RowState::NotConfigured,
        );
        completed.undo_completed = true;
        let mapped = map_setup_report(
            Report::default(),
            setup::Report::with_results("undo", vec![completed]),
        );
        assert!(mapped.issue.is_none());
        assert_eq!(mapped.outcomes.len(), 1);
        let outcome = &mapped.outcomes[0];
        assert_eq!(outcome.target, Target::native(native_client("claude-code")));
        assert_eq!(outcome.status, OutcomeStatus::Undone);
        assert!(outcome.issue.is_none());
        assert!(outcome.backup.is_none());
        assert!(!outcome.can_undo);

        // The completion flag never overrides an error or a non-undo command.
        let mut errored = setup::Row::new(
            &claude_code,
            &setup::Scope::Native,
            setup::RowState::NotConfigured,
        );
        errored.undo_completed = true;
        errored.error = Some(setup::Issue::new(
            setup::ErrorCode::Conflict,
            "fixed message",
        ));
        let mapped = map_setup_report(
            Report::default(),
            setup::Report::with_results("undo", vec![errored]),
        );
        assert_eq!(mapped.outcomes[0].status, OutcomeStatus::Failed);
        assert_eq!(
            mapped.outcomes[0].issue.as_ref().expect("issue").code,
            ErrorCode::Conflict
        );

        let mut status_row = setup::Row::new(
            &claude_code,
            &setup::Scope::Native,
            setup::RowState::NotConfigured,
        );
        status_row.undo_completed = true;
        let mapped = map_setup_report(
            Report::default(),
            setup::Report::with_results("status", vec![status_row]),
        );
        assert_eq!(mapped.outcomes[0].status, OutcomeStatus::Skipped);
    }

    #[test]
    fn ordinary_undo_target_claims_completion_only_from_the_completed_row() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let target = Target::native(native_client("claude-code"));
        let mut completed = setup::Row::new(
            &claude_code,
            &setup::Scope::Native,
            setup::RowState::NotConfigured,
        );
        completed.undo_completed = true;
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::with_results("undo", vec![completed]),
        ));
        let mut session = session_for_core(core_with_routes(routes), Language::English);
        session.undo_target(target.clone());
        let outcome = session
            .state
            .results
            .as_ref()
            .expect("a completed undo reports its row")
            .outcome_for(&target)
            .expect("target outcome");
        assert_eq!(outcome.status, OutcomeStatus::Undone);
        let status = session.status_for(target.client).expect("a listed client");
        assert_eq!(
            session.row_detail(status, &target).map(|(_, text)| text),
            Some(session.copy().undo_next_step().to_owned())
        );

        let absent_routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::with_results(
                "undo",
                vec![setup::Row::new(
                    &claude_code,
                    &setup::Scope::Native,
                    setup::RowState::NotConfigured,
                )],
            ),
        ));
        let mut session = session_for_core(core_with_routes(absent_routes), Language::English);
        session.undo_target(target);
        assert!(
            session.state.results.is_none(),
            "an absent record invents no row"
        );
        assert_eq!(
            session.state.notice.as_deref(),
            Some(session.copy().undo_nothing_changed())
        );
    }

    #[test]
    fn ordinary_setup_report_drops_an_unparseable_scope() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let mut row = setup::Row::new(
            &claude_code,
            &setup::Scope::Native,
            setup::RowState::Configured,
        );
        row.scope = "not-a-scope".to_owned();
        let mapped = map_setup_report(
            Report::default(),
            setup::Report::with_results("status", vec![row]),
        );
        assert!(mapped.outcomes.is_empty());
    }

    #[test]
    fn ordinary_production_core_opens_only_the_setup_capabilities() {
        // The real launch may write client configuration and undo it only on a
        // platform the Core executor supports. The read-only sync stays wired
        // and every fake, automatic, or update action stays unavailable.
        let capabilities = OrdinaryCore::new().capabilities();
        assert_eq!(capabilities.configure, setup_api::mutations_supported());
        assert_eq!(capabilities.undo, setup_api::mutations_supported());
        assert!(capabilities.sync_models);
        assert!(!capabilities.demo_token);
        assert!(!capabilities.automatic_sync_models);
        assert!(!capabilities.check_updates);
        assert_eq!(
            OrdinaryCore::new().disabled_setup_report().is_none(),
            setup_api::mutations_supported(),
            "the visible option and the route share the Core platform authority"
        );
        let core = OrdinaryCore::new();
        for client in [
            "claude-code",
            "codex",
            "opencode",
            "kilo-code",
            "openclaw",
            "codebuddy",
            "workbuddy",
            "pi",
            "hermes-agent",
            "omp",
            "goose",
            "strix",
            "cherry-studio",
        ] {
            assert_eq!(
                core.setup_supported(&Target::native(native_client(client))),
                setup_api::mutations_supported(),
                "{client} follows the launch/platform authority"
            );
        }
        for target in [
            Target::native(native_client("cursor")),
            Target::wsl(native_client("cherry-studio"), "Ubuntu"),
            Target::wsl(native_client("cursor"), "Ubuntu"),
        ] {
            assert!(
                !core.setup_supported(&target),
                "{target:?} must not be selectable"
            );
        }
        // A supported WSL CLI target follows the Windows host and the core's
        // own WSL-route policy; the window never adds a second allowlist.
        let wsl = Target::wsl(native_client("codex"), "Ubuntu");
        assert_eq!(core.setup_supported(&wsl), setup_target_supported(&wsl));
        assert_eq!(
            core.setup_supported(&wsl),
            cfg!(windows)
                && setup_api::supported(
                    &setup_api::Target::wsl("codex", "Ubuntu").expect("valid target")
                )
                .is_ok()
        );
    }

    #[test]
    fn ordinary_injected_fixture_keeps_setup_actions_disabled() {
        let capabilities = OrdinaryCore::with_detection(empty_detection()).capabilities();
        assert_eq!(capabilities, Capabilities::ORDINARY);
        assert!(!capabilities.configure);
        assert!(!capabilities.undo);
    }

    #[test]
    fn ordinary_disabled_setup_gate_reports_unavailable_without_inventory() {
        // An injected fixture has a detection snapshot, but the closed gate
        // must answer before it reads that snapshot: the report has no rows.
        let core = OrdinaryCore::with_detection(empty_detection());
        let report = core
            .disabled_setup_report()
            .expect("the injected fixture keeps the gate closed");
        assert_eq!(
            report.issue.expect("unavailable issue").code,
            ErrorCode::UnsupportedReplace
        );
        assert!(report.clients.is_empty());
        assert!(report.outcomes.is_empty());
        assert!(report.backups.is_empty());
        assert_eq!(report.install_detection, InstallDetection::Unsupported);
    }

    #[test]
    fn ordinary_closed_gate_direct_configure_and_undo_skip_inventory_and_routes() {
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            setup::Report::new("undo"),
        ));
        let mut core = core_with_routes(Arc::clone(&routes));
        core.setup_writes_enabled = false;

        let expected = Report {
            issue: Some(Issue::new(ErrorCode::UnsupportedReplace)),
            ..Report::default()
        };
        let target = Target::wsl(native_client("codex"), "Ubuntu");
        assert_eq!(
            core.configure(&ApiKey::new(""), &Catalog { models: vec![] }, &[target]),
            expected
        );
        assert_eq!(core.undo(Selection::all_recorded()), expected);
        assert!(routes.calls().is_empty(), "the route must not be reached");
    }

    #[test]
    fn ordinary_scoped_undo_failure_surfaces_its_issue_once() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let undo_report = setup::Report::with_results(
            "undo",
            vec![setup::Row::new(
                &claude_code,
                &setup::Scope::Native,
                setup::RowState::Conflict,
            )],
        );
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            undo_report,
        ));
        let mut core = core_with_routes(Arc::clone(&routes));

        let target = Target::native(native_client("claude-code"));
        let report = core.undo(Selection::new([target]));

        assert_eq!(routes.calls(), vec!["undo:targets:1"]);
        // The scoped issue is surfaced once through the report-level field the
        // single-target notice reads; the failed row is not turned into a
        // success and no backup is claimed.
        assert_eq!(
            report.issue.as_ref().expect("scoped issue").code,
            ErrorCode::Conflict
        );
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].status, OutcomeStatus::Failed);
        assert_eq!(
            report.outcomes[0].issue.as_ref().expect("row issue").code,
            ErrorCode::Conflict
        );
        assert!(report.outcomes[0].backup.is_none());
    }

    #[test]
    fn ordinary_undo_all_keeps_scoped_failures_in_their_rows() {
        let claude_code = setup::ClientId::parse("claude-code").expect("registered");
        let undo_report = setup::Report::with_results(
            "undo",
            vec![setup::Row::new(
                &claude_code,
                &setup::Scope::Native,
                setup::RowState::Conflict,
            )],
        );
        let routes = Arc::new(RecordingRoutes::new(
            setup::Report::new("configure"),
            undo_report,
        ));
        let mut core = core_with_routes(Arc::clone(&routes));

        let report = core.undo(Selection::all_recorded());

        assert_eq!(routes.calls(), vec!["undo:all"]);
        // `undo --all` replaces the result rows, so its scoped issue stays on
        // the row instead of becoming one report-level failure.
        assert!(report.issue.is_none());
        assert_eq!(report.outcomes[0].status, OutcomeStatus::Failed);
        assert_eq!(
            report.outcomes[0].issue.as_ref().expect("row issue").code,
            ErrorCode::Conflict
        );
    }

    // --- Installed test-endpoint seam -------------------------------------

    use std::ffi::OsStr;

    #[test]
    fn test_endpoint_port_accepts_only_a_bare_nonzero_u16() {
        assert_eq!(
            parse_test_endpoint_port(Some(OsStr::new("47831"))),
            Some(47831)
        );
        assert_eq!(parse_test_endpoint_port(Some(OsStr::new("0042"))), Some(42));
        for rejected in [
            "", "0", "00", " 1", "1 ", "+1", "-1", "65536", "abc", "47831\n",
        ] {
            assert_eq!(
                parse_test_endpoint_port(Some(OsStr::new(rejected))),
                None,
                "must reject {rejected:?}"
            );
        }
        assert_eq!(parse_test_endpoint_port(None), None);
    }

    #[test]
    fn a_valid_port_selects_the_literal_loopback_route() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve a loopback port");
        let port = listener.local_addr().expect("loopback address").port();
        drop(listener);
        let core = test_endpoint_core(Some(port));
        // Nothing listens on the released literal loopback port now, so the
        // transport reports a network failure. The Disabled route would
        // instead report UnsupportedReplace before any connection attempt.
        let issue = match core
            .validator
            .validate(&ApiKey::new("synthetic-test-key".to_owned()))
        {
            Ok(_) => panic!("a closed loopback port must not validate"),
            Err(issue) => issue,
        };
        assert_eq!(issue.code, ErrorCode::Network);
    }

    #[test]
    fn malformed_or_absent_test_endpoint_fails_closed_to_disabled() {
        // The Disabled route rejects before parsing transport input or making a
        // request, so a malformed port can never fall back to Production.
        let core = test_endpoint_core(None);
        let issue = match core
            .validator
            .validate(&ApiKey::new("synthetic-test-key".to_owned()))
        {
            Ok(_) => panic!("the Disabled route must not validate"),
            Err(issue) => issue,
        };
        assert_eq!(issue.code, ErrorCode::UnsupportedReplace);
    }

    #[test]
    fn the_compiled_seam_never_selects_production() {
        // Only a valid port on a hosted runner reaches the literal loopback
        // route; every other input, including an absent value, stays Disabled.
        for (value, hosted) in [
            (None, true),
            (None, false),
            (Some("0"), true),
            (Some("00"), true),
            (Some("abc"), true),
            (Some(" 47831"), true),
            (Some("65536"), true),
            (Some("47831"), false),
        ] {
            assert_eq!(
                test_endpoint_launch(value.map(OsStr::new), hosted),
                TestEndpointLaunch::Closed,
                "{value:?} hosted={hosted} must fail closed"
            );
        }
        assert_eq!(
            test_endpoint_launch(Some(OsStr::new("47831")), true),
            TestEndpointLaunch::Hosted(47831)
        );
    }

    #[test]
    fn hosted_markers_must_all_be_present_exactly() {
        let complete = [
            ("GITHUB_ACTIONS", "true"),
            ("RUNNER_ENVIRONMENT", "github-hosted"),
            ("RUNNER_OS", "macOS"),
            ("RUNNER_ARCH", "ARM64"),
        ];
        let lookup = |values: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = values
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            move |name: &str| {
                owned
                    .iter()
                    .find(|(candidate, _)| candidate == name)
                    .map(|(_, value)| value.clone())
            }
        };
        assert_eq!(
            hosted_acceptance_from(lookup(&complete)),
            cfg!(target_os = "macos"),
            "the macOS ARM64 window marker must agree with the compiled OS"
        );
        for index in 0..complete.len() {
            let mut missing = complete.to_vec();
            missing.remove(index);
            assert!(
                !hosted_acceptance_from(lookup(&missing)),
                "a missing {} must not be accepted",
                complete[index].0
            );
        }
        for wrong in [
            ("GITHUB_ACTIONS", "false"),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("RUNNER_OS", "macos"),
            ("RUNNER_ARCH", "X64"),
        ] {
            let mut values = complete.to_vec();
            for entry in &mut values {
                if entry.0 == wrong.0 {
                    entry.1 = wrong.1;
                }
            }
            assert!(
                !hosted_acceptance_from(lookup(&values)),
                "{wrong:?} must not be accepted"
            );
        }
    }

    #[test]
    fn setup_cli_guard_accepts_hosted_macos_and_windows_exactly() {
        // The setup CLI is the only lane that may run on the hosted macOS X64
        // image and on the native Windows X64/ARM64 images. Every marker value
        // is exact; no environment read can stand in for a marker, and the
        // ordinary window keeps macOS ARM64 only.
        let macos = [
            ("GITHUB_ACTIONS", "true"),
            ("RUNNER_ENVIRONMENT", "github-hosted"),
            ("RUNNER_OS", "macOS"),
            ("RUNNER_ARCH", "X64"),
        ];
        let windows = [
            ("GITHUB_ACTIONS", "true"),
            ("RUNNER_ENVIRONMENT", "github-hosted"),
            ("RUNNER_OS", "Windows"),
            ("RUNNER_ARCH", "X64"),
        ];
        let lookup = |values: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = values
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            move |name: &str| {
                owned
                    .iter()
                    .find(|(candidate, _)| candidate == name)
                    .map(|(_, value)| value.clone())
            }
        };
        for arch in ["ARM64", "X64"] {
            let mut values = macos.to_vec();
            values[3].1 = arch;
            assert_eq!(
                hosted_cli_acceptance_from(lookup(&values)),
                cfg!(target_os = "macos"),
                "hosted macOS {arch} is accepted only by a macOS binary"
            );
        }
        for arch in ["X64", "ARM64"] {
            let mut values = windows.to_vec();
            values[3].1 = arch;
            let native = match arch {
                "X64" => cfg!(target_arch = "x86_64"),
                "ARM64" => cfg!(target_arch = "aarch64"),
                _ => false,
            };
            assert_eq!(
                hosted_cli_acceptance_from(lookup(&values)),
                cfg!(windows) && native,
                "hosted Windows {arch} needs the matching native Windows binary"
            );
            assert!(
                !hosted_acceptance_from(lookup(&values)),
                "the ordinary window must stay macOS-only"
            );
        }
        for complete in [&macos, &windows] {
            for index in 0..complete.len() {
                let mut missing = complete.to_vec();
                missing.remove(index);
                assert!(
                    !hosted_cli_acceptance_from(lookup(&missing)),
                    "a missing {} must not be accepted by the setup CLI",
                    complete[index].0
                );
            }
            for wrong in [
                ("GITHUB_ACTIONS", "false"),
                ("RUNNER_ENVIRONMENT", "self-hosted"),
                ("RUNNER_OS", "macos"),
            ] {
                let mut values = complete.to_vec();
                for entry in &mut values {
                    if entry.0 == wrong.0 {
                        entry.1 = wrong.1;
                    }
                }
                assert!(
                    !hosted_cli_acceptance_from(lookup(&values)),
                    "{wrong:?} must not be accepted by the setup CLI"
                );
            }
        }
        for os in ["linux", "windows", "MacOS", "Windows ", ""] {
            let mut values = windows.to_vec();
            values[2].1 = os;
            assert!(
                !hosted_cli_acceptance_from(lookup(&values)),
                "the setup CLI must not accept RUNNER_OS={os:?}"
            );
        }
        for arch in ["x64", "amd64", "X86_64", "arm64", "ARM64 ", "", "ARM", "M1"] {
            let mut values = windows.to_vec();
            values[3].1 = arch;
            assert!(
                !hosted_cli_acceptance_from(lookup(&values)),
                "the setup CLI must not accept RUNNER_ARCH={arch:?}"
            );
        }
        let mut window = macos.to_vec();
        window[3].1 = "X64";
        assert!(
            !hosted_acceptance_from(lookup(&window)),
            "the ordinary window must stay ARM64-only"
        );
    }

    #[test]
    fn closed_session_binds_no_platform_preferences_or_store() {
        use crate::ui::credentials::CredentialAvailability;

        let session = test_endpoint_session_for_launch(
            TestEndpointLaunch::Closed,
            empty_detection(),
            Language::English,
        );
        assert_eq!(
            session.key_entry_availability(),
            Some(CredentialAvailability::SessionOnly),
            "the closed test build must not bind the platform credential store"
        );
        assert!(
            !session.preferences_available(),
            "the closed test build must not bind the platform preferences"
        );
        assert!(
            !session.remember_key_available(),
            "the closed test build must not claim a saved key choice"
        );
        assert!(
            !session.capabilities().configure && !session.capabilities().undo,
            "the closed test launch cannot write setup"
        );
    }

    #[test]
    fn valid_hosted_launch_uses_synthetic_rows_and_opens_only_guarded_writes() {
        use crate::ui::credentials::CredentialAvailability;

        // The runner replaces HOME with its synthetic tree before launching.
        // This fixture is the same shape an installed Claude Code/Codex pair
        // would produce, so rows are deterministic and no host scan runs.
        let detection = Detection {
            rows: native_rows(&["claude-code", "codex"]),
            issues: Vec::new(),
            chatgpt_app: None,
        };
        let session = test_endpoint_session_for_launch(
            TestEndpointLaunch::Hosted(47831),
            detection,
            Language::English,
        );

        assert_eq!(
            session.state.status.install_detection,
            InstallDetection::Supported
        );
        assert_eq!(
            session.state.status.clients.len(),
            alloto_core::CLIENTS.len()
        );
        for (status, client) in session
            .state
            .status
            .clients
            .iter()
            .zip(alloto_core::CLIENTS)
        {
            assert_eq!(status.client.as_str(), client.id);
            assert_eq!(
                status.installed,
                matches!(client.id, "claude-code" | "codex")
            );
            assert_eq!(status.scopes, vec![Scope::Native]);
        }
        assert_eq!(
            session.key_entry_availability(),
            Some(CredentialAvailability::SessionOnly),
            "the hosted window must not bind the platform credential store"
        );
        assert!(!session.preferences_available());
        assert!(!session.remember_key_available());
        assert!(session.capabilities().configure);
        assert!(session.capabilities().undo);
        assert!(!session.capabilities().demo_token);
        assert!(
            session.state.results.is_none(),
            "no write happened at launch"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn forged_hosted_markers_with_a_valid_port_cannot_bind_default_stores() {
        use crate::ui::credentials::CredentialAvailability;

        let hosted = hosted_acceptance_from(|name| {
            match name {
                "GITHUB_ACTIONS" => Some("true"),
                "RUNNER_ENVIRONMENT" => Some("github-hosted"),
                "RUNNER_OS" => Some("macOS"),
                "RUNNER_ARCH" => Some("ARM64"),
                _ => None,
            }
            .map(str::to_owned)
        });
        let launch = test_endpoint_launch(Some(OsStr::new("47831")), hosted);
        assert_eq!(launch, TestEndpointLaunch::Hosted(47831));
        let mut session =
            test_endpoint_session_for_launch(launch, empty_detection(), Language::English);

        assert_eq!(
            session.key_entry_availability(),
            Some(CredentialAvailability::SessionOnly)
        );
        assert!(!session.preferences_available());
        assert!(!session.remember_key_available());
        assert!(session.capabilities().configure);
        assert!(session.begin_startup_key_load().is_none());
        session
            .paste_key_text("synthetic-smoke-draft")
            .expect("accept an inert draft");
        assert!(
            session.key_entry_can_test(),
            "loopback Test remains available without persistence"
        );
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn manual_window_rejects_non_fixture_paste_without_retaining_a_draft() {
        let mut session = manual_session_for_core(test_endpoint_core(None), Language::English);
        let fixture = "alloto-public-manual-window-fixture-not-a-credential";
        let longer = format!("{fixture}x");
        for wrong in [
            "not-the-fixture",
            &fixture[..fixture.len() - 1],
            &longer,
            " ",
        ] {
            assert!(session.paste_key_text(wrong).is_err());
            assert!(session.key_entry_mask().is_none());
        }
        // Copying the line from a terminal brings its line end along.
        session
            .paste_key_text(&format!("{fixture}\n"))
            .expect("exact fixture paste");
        assert!(session.key_entry_can_test());
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn manual_window_cannot_test_or_activate_a_non_fixture_typed_draft() {
        let mut session = manual_session_for_core(test_endpoint_core(None), Language::English);
        session.append_key_text("alloto-public-");
        session.append_key_text("not-the-fixture");
        assert!(!session.key_entry_can_test());
        assert!(session.begin_key_test().is_none());
        assert!(!session.key_entry_can_save());
        assert!(session.begin_key_save().is_none());
        session.clear_key_draft();
        assert!(session.key_entry_mask().is_none(), "no active key");

        session.append_key_text("alloto-public-");
        session.append_key_text("manual-window-fixture-not-a-credential");
        assert!(session.key_entry_can_test(), "exact key can be typed");
        assert!(session.key_entry_can_save());
        assert!(session.begin_key_save().is_none(), "no durable storage job");
        assert!(
            session.key_entry_mask().is_some(),
            "fixture is active this run"
        );
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn manual_validator_refuses_a_non_fixture_key_before_any_request() {
        let endpoint =
            model_api::Endpoint::test_loopback(MANUAL_WINDOW_PORT).expect("loopback endpoint");
        let validator = ModelValidator::manual_loopback(endpoint);
        let padded = format!("{MANUAL_WINDOW_FIXTURE_KEY} ");
        for candidate in ["fixture-bearer-token-not-a-credential", &padded, ""] {
            // The gate runs before the transport, so this cannot make a
            // request even though the loopback fixture is not running.
            let error = match validator.fetch(&ApiKey::new(candidate)) {
                Ok(_) => panic!("a non-fixture key must be refused"),
                Err(error) => error,
            };
            assert_eq!(error.code, ErrorCode::InvalidKey);
        }
    }
}
