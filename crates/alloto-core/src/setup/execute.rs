//! Transactional execution, status, configure and undo.

pub(super) mod inspect;
pub(super) mod preview;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::adapters::{self, Plan, Wire};
use super::cherry;
use super::fsops::{self, StagedWrite};
use super::paths::read_view::WorldReads;
use super::paths::{self, Platform, TargetContext, ensure_safe_path, state_root};
use super::store::{
    FileRecord, ManagedFormat, OpaqueRecord, Record, Store, new_mutation_id, now_nanos,
};
use super::types::{
    ApiKey, BackupInventory, BackupRef, Catalog, ClientId, EligibleBackup, ErrorCode, Issue,
    IssueReason, NextAction, Report, Row, RowState, Scope, Selection, SetupMode, Target,
};

// Retention, recovery and isolation evidence for this build has landed, so the
// reviewed activation change opens the write path here and in the CLI and
// ordinary-window gates together.
const SETUP_WRITES_AVAILABLE: bool = true;

fn writes_disabled(command: &str) -> Report {
    Report::failed(
        command,
        Issue::new(
            ErrorCode::PermissionDenied,
            "Setup writes are disabled in this build; no configuration was read or changed.",
        ),
    )
}

/// Whether native setup mutation is supported on this host. The executor's
/// no-follow staging and advisory locks are implemented and tested on macOS,
/// Linux and Windows. Front ends use this same authority for their visible
/// options and routes, so the production window and setup CLI opt in together.
fn mutations_supported_on(platform: Platform) -> bool {
    matches!(
        platform,
        Platform::MacOs | Platform::Linux | Platform::Windows
    )
}

pub fn mutations_supported() -> bool {
    mutations_supported_on(Platform::current())
}

fn platform_read_only(command: &str) -> Report {
    Report::failed(
        command,
        Issue::new(
            ErrorCode::UnsupportedReplace,
            "Setup writes are not supported on this platform; no configuration was read or changed.",
        ),
    )
}

/// In an explicit acceptance build, prove the hosted root before any setup IO.
/// The core's own unit tests use synthetic temporary contexts and run with
/// `cfg(test)`, so this real-environment proof is compiled only into the
/// shipped feature build.
#[cfg(all(feature = "test-endpoint", not(test)))]
fn hosted_root_guard() -> Result<(), Issue> {
    super::hosted::HostedRoot::validate().map(|_| ())
}

#[cfg(not(all(feature = "test-endpoint", not(test))))]
fn hosted_root_guard() -> Result<(), Issue> {
    Ok(())
}

/// Pure support policy for one target: a native scope with a client that has
/// an adapter in this batch, or a WSL scope with one of the settled
/// command-line clients when this build carries a WSL transport (never a native
/// fallback). It applies the same rules as the executor with the same
/// structured errors, and it reads no file, environment variable, standard
/// input, or network. Front ends call it before acquiring a secret or touching
/// a home directory; the executor reuses it for each target.
pub fn supported(target: &Target) -> Result<(), Issue> {
    support_parts(&target.client, &target.scope)
}

fn support_parts(client: &ClientId, scope: &Scope) -> Result<(), Issue> {
    match scope {
        Scope::Native => {
            if !adapters::implemented(client) {
                return Err(Issue::new(
                    ErrorCode::InvalidConfig,
                    "This client is not supported yet.",
                ));
            }
            Ok(())
        }
        Scope::Wsl { distro } => {
            // A WSL target is its own scope: never resolved or written as
            // native. The distribution name is revalidated before anything
            // else, and only the settled command-line client list is accepted.
            Scope::wsl(distro.clone())?;
            if !adapters::implemented(client) || !super::wsl::supports_client(client.as_str()) {
                return Err(Issue::new(
                    ErrorCode::InvalidConfig,
                    "This client is not supported yet.",
                ));
            }
            if !super::wsl::transport_available() {
                return Err(super::wsl::unavailable());
            }
            if !adapters::wsl_view_ready(client.as_str()) {
                // A client whose WSL planning reads are not routed through the
                // injected read view is refused here, before any explicit
                // action world or probe can start its distribution.
                return Err(adapters::wsl_view_unavailable());
            }
            Ok(())
        }
    }
}

fn wsl_explicit_action_only() -> Issue {
    Issue::new(
        ErrorCode::UnsupportedReplace,
        "WSL rows are changed only by their own explicit Replace, Undo or exact restore action; nothing was changed.",
    )
}

/// Private state root for one explicit WSL action. The hosted acceptance route
/// and the ordinary route share this exact explicit-action path; the root is
/// only the caller-supplied private state directory.
#[derive(Clone)]
struct WslRoute {
    state_root: PathBuf,
    /// The validated hosted root for a compiled `test-endpoint` route. The
    /// ordinary route never carries one and never resolves a WSL target
    /// without the executable's own hosted guard.
    #[cfg(feature = "test-endpoint")]
    hosted: Option<super::hosted::HostedRoot>,
}

impl WslRoute {
    #[cfg_attr(feature = "test-endpoint", allow(dead_code))]
    fn new(state_root: PathBuf) -> Self {
        Self {
            state_root,
            #[cfg(feature = "test-endpoint")]
            hosted: None,
        }
    }

    /// A route whose Core state and re-proof come from the already validated
    /// hosted root. The hosted build never derives a WSL route from a native
    /// Known Folder or the real profile.
    #[cfg(feature = "test-endpoint")]
    fn hosted(root: super::hosted::HostedRoot) -> Self {
        let state_root = root.core_state().to_path_buf();
        Self {
            state_root,
            hosted: Some(root),
        }
    }
}

/// The private state root for an explicit WSL action in the ordinary build,
/// resolved only when a WSL target is actually selected. Returns `None` when
/// the native home is unavailable, the transport is not available in this
/// build, or no WSL target is named. A compiled `test-endpoint` build takes
/// its state root from the validated hosted root instead and refuses when
/// that root is not a valid Windows hosted root.
fn production_wsl_route(targets: impl Iterator<Item = Scope>) -> Option<WslRoute> {
    if !super::wsl::transport_available() {
        return None;
    }
    if !targets
        .into_iter()
        .any(|scope| matches!(scope, Scope::Wsl { .. }))
    {
        return None;
    }
    #[cfg(feature = "test-endpoint")]
    {
        let root = super::hosted::HostedRoot::validate().ok()?;
        (root.platform() == Platform::Windows).then(|| WslRoute::hosted(root))
    }
    #[cfg(not(feature = "test-endpoint"))]
    {
        let native = paths::native_home_public().ok()?;
        Some(WslRoute::new(state_root(&native, Platform::current())))
    }
}

/// Codex chats from before Alloto, or `None` when there are none to move.
pub fn codex_chats() -> Option<super::codex_chats::EarlierChats> {
    super::codex_chats::survey(&codex_context().ok()?)
}

/// Bring the earlier Codex chats in line with the service Codex uses now.
///
/// `follow` is the user's choice, given with the write that sets Codex up and
/// remembered from then on, so a later call also covers the chats this one had
/// to leave, and a Codex that was undone. Without a choice nothing ever moves.
pub fn sync_codex_chats(
    follow: Option<bool>,
    catalog: Option<&Catalog>,
) -> Result<super::codex_chats::ChatSync, Issue> {
    let context = codex_context()?;
    if let Some(follow) = follow {
        let ids = |catalog: &Catalog| {
            catalog
                .models()
                .iter()
                .map(|model| model.id.clone())
                .collect()
        };
        super::codex_chats::set_follow(&context, follow, catalog.map(ids))?;
    }
    super::codex_chats::sync(&context)
}

/// Which models the user wants in their clients' menus.
pub fn model_choice() -> super::ModelChoice {
    codex_context().map_or_else(
        |_| super::ModelChoice::default(),
        |context| super::menu::load(&context.state_root),
    )
}

/// Keep the choice. Clients follow it the next time they are written.
pub fn save_model_choice(choice: &super::ModelChoice) -> Result<(), Issue> {
    super::menu::save(&codex_context()?.state_root, choice)
}

/// Bring the list Alloto wrote for Codex up to date with the service, and
/// repair it when it is gone or damaged. Nothing else is touched, and nothing
/// at all unless Codex's settings name that list. Returns whether it changed.
pub fn refresh_codex_menu(catalog: &Catalog) -> Result<bool, Issue> {
    refresh_codex_menu_at(&codex_context()?, catalog)
}

fn refresh_codex_menu_at(context: &TargetContext, catalog: &Catalog) -> Result<bool, Issue> {
    refresh_codex_menu_at_between(
        context,
        catalog,
        #[cfg(test)]
        || {},
    )
}

fn refresh_codex_menu_at_between(
    context: &TargetContext,
    catalog: &Catalog,
    #[cfg(test)] before_config_use: impl Fn(),
) -> Result<bool, Issue> {
    let choice = super::menu::load(&context.state_root);
    let Some(menu) = super::menu::menu_for("codex", catalog, &choice)?.codex else {
        return Ok(false);
    };
    let path = adapters::codex_menu_path(context);
    super::paths::ensure_safe_path(&context.allowed_roots(), &path)?;
    let mut lock =
        super::lock::SetupLock::acquire(&context.state_root, adapters::potential_paths(context))?;
    Store::for_context(context).recover_target(context)?;
    // Menu ownership and the settings cleanup share one read of the config.
    let config_path = adapters::codex_config_path(context);
    let config_snapshot = adapters::load_snapshot(&config_path, "")?;
    #[cfg(test)]
    before_config_use();
    let Ok(mut document) = adapters::parse_codex_config(&config_snapshot.text, &config_path) else {
        return Ok(false);
    };
    if !adapters::codex_menu_named(context, &document) {
        return Ok(false);
    }
    if refresh_codex_model_references(
        context,
        &mut lock,
        &menu,
        &config_path,
        &config_snapshot,
        &mut document,
    )? {
        return Ok(true);
    }
    let now = fsops::read_optional(&path)?;
    if now.as_deref() == Some(menu.as_slice()) {
        return Ok(false);
    }
    fsops::replace_locked_state(&path, &menu, now.as_deref().map(fsops::hash_bytes))?;
    Ok(true)
}

/// The refreshed list is the menu Codex actually gets. While it still names
/// Alloto's list and this target has an intact record, take out settings that
/// name a model the new list no longer has, or a subagent reasoning effort not
/// every new model offers, through the same configure transaction and
/// managed-field record as a write. Nothing else is touched.
fn refresh_codex_model_references(
    context: &TargetContext,
    lock: &mut super::lock::SetupLock,
    menu: &[u8],
    config_path: &Path,
    config_snapshot: &adapters::Snapshot,
    document: &mut toml_edit::DocumentMut,
) -> Result<bool, Issue> {
    let Some(menu_models) = super::codex_menu::menu_models(menu) else {
        return Ok(false);
    };
    let store = Store::for_context(context);
    let Some(existing) = store.load_record(&context.key())?.filter(|record| {
        record.is_applied()
            && record.is_v2()
            && record.client_id == "codex"
            && store.validate_record(context, record).is_ok()
    }) else {
        return Ok(false);
    };
    let menu_path = adapters::codex_menu_path(context);
    let find = |path: &Path| {
        existing
            .files
            .iter()
            .find(|file| Path::new(&file.path) == path)
    };
    let (Some(menu_file), Some(config_file)) = (find(&menu_path), find(config_path)) else {
        return Ok(false);
    };
    let (changed, reference_fields) =
        adapters::codex_clean_model_references(document, Some(&menu_models), &config_file.managed);
    if !changed {
        return Ok(false);
    }
    // The write would replace the recorded baseline. Refuse unless the backup
    // undo needs is still the exact object it was, so a setting removed here
    // can always be put back.
    if !store.verify_eligible_baseline(&existing)? {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The retained backup no longer matches its record; nothing was changed.",
        )
        .at_path(config_path.display().to_string()));
    }
    let mut managed: Vec<super::store::ManagedField> = config_file
        .managed
        .iter()
        .filter(|field| !adapters::codex_cleaned_field(&field.path))
        .cloned()
        .collect();
    managed.extend(reference_fields);
    let menu_snapshot = adapters::load_raw_snapshot(&menu_path)?;
    let config_bytes = config_snapshot.style.encode(&document.to_string());
    let plan = Plan::default()
        .write_snapshot(
            menu_path,
            menu.to_vec(),
            true,
            &menu_snapshot,
            ManagedFormat::Own,
            menu_file.managed.clone(),
        )
        .write_snapshot(
            config_path.to_path_buf(),
            config_bytes,
            true,
            config_snapshot,
            ManagedFormat::Toml,
            managed,
        );
    let _client_locks = adapters::lock_client_for_configure(context)?;
    // Reject stale input before journaling: rollback cannot treat a concurrent
    // edit as either the snapshot or Alloto's staged output.
    if fsops::read_verified(config_path)? != config_snapshot.identity.zip(config_snapshot.hash) {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The Codex config changed during refresh; nothing was changed.",
        )
        .at_path(config_path.display().to_string()));
    }
    execute_plan_locked(context, &store, plan, Some(&existing), lock)?;
    Ok(true)
}

fn codex_context() -> Result<TargetContext, Issue> {
    if !SETUP_WRITES_AVAILABLE || !mutations_supported() {
        return Err(Issue::code(ErrorCode::UnsupportedReplace));
    }
    inspection_context(&Target::native("codex")?)
}

fn inspection_context(target: &Target) -> Result<TargetContext, Issue> {
    // The acceptance build proves its synthetic root and stays inside it.
    #[cfg(all(feature = "test-endpoint", not(test)))]
    {
        let root = super::hosted::HostedRoot::validate()?;
        let state = root.core_state().to_path_buf();
        TargetContext::resolve_hosted(target, root.home(), state, root.platform())
    }
    #[cfg(not(all(feature = "test-endpoint", not(test))))]
    TargetContext::resolve(target)
}

/// Read-only state for the two clients this batch can configure.
pub fn status() -> Report {
    let platform = Platform::current();
    let native = match paths::native_home_public() {
        Ok(home) => home,
        Err(issue) => return Report::failed("status", issue),
    };
    let state = state_root(&native, platform);
    let store = Store::new(&state);
    let mut rows = Vec::new();
    for id in adapters::IMPLEMENTED {
        let client = ClientId::parse(id).expect("registry id");
        let scope = Scope::Native;
        let target = Target::new(client.clone(), scope.clone());
        let context = match TargetContext::resolve_with(&target, &native, state.clone(), platform) {
            Ok(context) => context,
            Err(issue) => {
                rows.push(Row::new(&client, &scope, RowState::Error).with_error(issue));
                continue;
            }
        };
        rows.push(status_row(&context, &store));
    }
    // WSL rows come from the private state only (records and pending journal);
    // no distribution is started and no WSL file is read here. Installed but
    // not configured WSL rows belong to the last-seen probe snapshot.
    rows.extend(super::wsl::status_rows(&state));
    Report::with_results("status", rows)
}

/// What a client's own configuration file says right now, for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFile {
    /// The file a write changes, relative to the user's home folder.
    pub path: String,
    /// Whether the client already uses Alloto's address, whoever wrote it.
    pub points_at_alloto: bool,
    /// Codex is told to read Alloto's model list and that file is gone or
    /// damaged, so Codex does not start. Writing the client again repairs it.
    pub menu_broken: bool,
}

/// Read one supported target's configuration file. Nothing is written and no
/// credential file is opened.
pub fn client_file(target: &Target) -> Option<ClientFile> {
    support_parts(&target.client, &target.scope).ok()?;
    hosted_root_guard().ok()?;
    client_file_in(&TargetContext::resolve(target).ok()?)
}

fn client_file_in(context: &TargetContext) -> Option<ClientFile> {
    let path = adapters::config_path(context)?;
    let (home, separator) = match context.platform {
        Platform::Windows => ("%USERPROFILE%", '\\'),
        Platform::MacOs | Platform::Linux => ("~", '/'),
    };
    Some(ClientFile {
        path: path.strip_prefix(&context.home).map_or_else(
            |_| path.display().to_string(),
            |inside| format!("{home}{separator}{}", inside.display()),
        ),
        points_at_alloto: adapters::detect_configured(context) && !signed_in_since(context),
        menu_broken: context.client.as_str() == "codex" && adapters::codex_menu_lost(context),
    })
}

/// Whether the client's credential file is no longer the one Alloto wrote: the
/// user signed in or out since, so the address alone no longer connects.
fn signed_in_since(context: &TargetContext) -> bool {
    Store::for_context(context)
        .load_record(&context.key())
        .ok()
        .flatten()
        .and_then(|record| record.files.into_iter().find(|file| file.credential))
        .is_some_and(|file| credential_state(&file) != CredentialState::Ours)
}

/// Whether the official sign-in moved aside is still in the backup folder.
fn kept_aside(record: &Record, item: &OpaqueRecord) -> Result<bool, Issue> {
    let Some(identity) = item.identity() else {
        return Ok(false);
    };
    fsops::verify_retained_opaque_file(
        &item.backup_path(),
        record.opaque_backup_parents(item),
        identity,
        record.is_v2(),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CredentialState {
    /// Exactly the object Alloto wrote.
    Ours,
    /// Removed, for example by signing out.
    Gone,
    /// Another object, or its folder was replaced as a whole.
    Replaced,
}

fn credential_state(file: &FileRecord) -> CredentialState {
    let ours = file.after_identity().is_some_and(|identity| {
        fsops::verify_pinned_opaque_file(&file.path(), &file.parents, identity).unwrap_or(false)
    });
    if ours {
        CredentialState::Ours
    } else if fsops::verify_pinned_absent(&file.path(), &file.parents).unwrap_or(false) {
        CredentialState::Gone
    } else {
        CredentialState::Replaced
    }
}

/// The record without the parts that no longer describe the disk.
///
/// A credential file Alloto did not write is never touched. When it is simply
/// gone, the sign-in kept aside can still come back. When there is a newer one,
/// that one stays and the older sign-in remains in the backup folder.
fn without_lost_credential(record: &Record) -> Record {
    let mut record = record.clone();
    let Some(index) = record.files.iter().position(|file| file.credential) else {
        return record;
    };
    match credential_state(&record.files[index]) {
        CredentialState::Ours => {}
        CredentialState::Gone => {
            record.files.remove(index);
        }
        CredentialState::Replaced => {
            record.files.remove(index);
            record.opaque.clear();
        }
    }
    record
}

fn status_row(context: &TargetContext, store: &Store) -> Row {
    if context.client.as_str() == cherry::ID {
        if cherry::configured(context) {
            return configured_row(context, status_action(SetupMode::RestartRequired), true);
        }
        let state = if cherry::database(context).is_file() {
            RowState::NotConfigured
        } else {
            RowState::NotInstalled
        };
        return Row::new(&context.client, &context.scope, state);
    }
    let mode = adapters::mode(&context.client);
    let record = match store.load_record(&context.key()) {
        Ok(record) => record,
        Err(issue) => {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
    };
    let mut can_undo = false;
    if let Some(record) = record {
        match record_state(context, store, &record) {
            RecordState::Matches => {
                return configured_row(context, status_action(mode), true);
            }
            RecordState::Changed => {
                if adapters::detect_configured(context) && !signed_in_since(context) {
                    return configured_row(context, status_action(mode), true);
                }
                can_undo = true;
            }
            RecordState::Recovery => {
                let mut row = Row::new(&context.client, &context.scope, RowState::RecoveryRequired);
                row.error = Some(Issue::code(ErrorCode::RecoveryRequired));
                return row;
            }
        }
    }

    if mode == SetupMode::ManualSteps {
        return Row::new(&context.client, &context.scope, RowState::Error).with_error(Issue::new(
            ErrorCode::InvalidConfig,
            "This client is not supported yet.",
        ));
    }

    if !adapters::installed(context) {
        return Row::new(&context.client, &context.scope, RowState::NotInstalled)
            .with_undo(can_undo);
    }
    if !can_undo && adapters::detect_configured(context) {
        return Row::new(&context.client, &context.scope, RowState::Configured);
    }
    Row::new(&context.client, &context.scope, RowState::NotConfigured).with_undo(can_undo)
}

fn status_action(mode: SetupMode) -> Option<NextAction> {
    match mode {
        SetupMode::RestartRequired => Some(NextAction::Restart),
        // A configured settings file is not the end for a client whose key the
        // user must still paste, such as Zed. The row stays `Configured`
        // because the files match; the action carries the remaining step.
        SetupMode::ConfirmInClient => Some(NextAction::ConfirmInClient),
        SetupMode::Automatic | SetupMode::ManualSteps => None,
    }
}

enum RecordState {
    /// Every file is exactly as Alloto left it.
    Matches,
    /// A client or the user changed a file since. Clients do this all the
    /// time, so it never stops a write or an undo.
    Changed,
    Recovery,
}

fn record_state(context: &TargetContext, store: &Store, record: &Record) -> RecordState {
    if !record.is_applied() || store.validate_record(context, record).is_err() {
        return RecordState::Recovery;
    }
    let mut changed = false;
    for file in &record.files {
        if file.existed && !file.backup_path().is_some_and(|backup| backup.exists()) {
            return RecordState::Recovery;
        }
        changed |= if file.credential {
            credential_state(file) != CredentialState::Ours
        } else {
            let (Some(identity), Some(hash)) = (file.stage_identity_value(), file.after()) else {
                return RecordState::Recovery;
            };
            // An unreadable folder counts as changed: it was removed or
            // replaced, and nothing Alloto wrote is left at this path.
            !fsops::verify_pinned_file(&file.path(), &file.parents, identity, hash).unwrap_or(false)
        };
    }
    if !record
        .opaque
        .iter()
        .all(|item| kept_aside(record, item).unwrap_or(false))
    {
        return RecordState::Recovery;
    }
    if changed {
        RecordState::Changed
    } else {
        RecordState::Matches
    }
}

pub fn fetch_models(key: &ApiKey) -> Result<Catalog, Issue> {
    // The shared read-only transport owns the only runtime HTTP client. Its
    // errors are already fixed and redacted; the setup report widens the code
    // set without ever re-rendering the key, endpoint, or response bytes.
    crate::models::fetch_models(key).map_err(Issue::from_models)
}

pub fn configure(key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return writes_disabled("configure");
    }
    // Answer before target resolution, lock creation, or staging on a platform
    // this build cannot mutate.
    if !mutations_supported() {
        return platform_read_only("configure");
    }
    if let Err(issue) = hosted_root_guard() {
        return Report::failed("configure", issue);
    }
    configure_internal(key, catalog, targets)
}

/// Internal route used by unit, hosted and CLI tests after the public entry
/// point's reviewed activation check. This function is not exported.
pub(crate) fn configure_internal(key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
    let route = production_wsl_route(targets.iter().map(|target| target.scope.clone()));
    configure_internal_routed(key, catalog, targets, TargetContext::resolve, route)
}

/// Configure against a caller-supplied target resolution. The production route
/// resolves from the OS home; the hosted acceptance route resolves every
/// client and state path from the already validated synthetic root.
#[cfg_attr(not(test), allow(dead_code))]
fn configure_internal_at(
    key: &ApiKey,
    catalog: &Catalog,
    targets: &[Target],
    resolve: impl Fn(&Target) -> Result<TargetContext, Issue>,
) -> Report {
    configure_internal_routed(key, catalog, targets, resolve, None)
}

fn configure_internal_routed(
    key: &ApiKey,
    catalog: &Catalog,
    targets: &[Target],
    resolve: impl Fn(&Target) -> Result<TargetContext, Issue>,
    wsl_route: Option<WslRoute>,
) -> Report {
    if !catalog.belongs_to(key) {
        return Report::failed(
            "configure",
            Issue::new(
                ErrorCode::InvalidKey,
                "This model list was fetched with a different key.",
            ),
        );
    }
    if catalog.is_empty() {
        return Report::failed("configure", Issue::code(ErrorCode::NoModels));
    }
    if targets.is_empty() {
        return Report::failed(
            "configure",
            Issue::new(ErrorCode::InvalidConfig, "No client was selected."),
        );
    }

    let mut rows = Vec::new();
    for target in targets {
        if matches!(target.scope, Scope::Wsl { .. }) {
            // A WSL target is its own scope and is routed only through the
            // explicit named WSL action; it never resolves as native.
            match wsl_route.as_ref() {
                Some(route) => rows.push(wsl_configure_one(key, catalog, target, route)),
                None => {
                    let issue = match support_parts(&target.client, &target.scope) {
                        Ok(()) => super::wsl::unavailable(),
                        Err(issue) => issue,
                    };
                    rows.push(
                        Row::new(&target.client, &target.scope, RowState::Error).with_error(issue),
                    );
                }
            }
            continue;
        }
        let context = match resolve(target) {
            Ok(context) => context,
            Err(issue) => {
                rows.push(
                    Row::new(&target.client, &target.scope, RowState::Error).with_error(issue),
                );
                continue;
            }
        };
        rows.push(configure_one_at(key, catalog, &context));
    }
    Report::with_results("configure", rows)
}

/// Configure one explicit hosted root. Called only by the compiled
/// `test-endpoint` acceptance CLI after it has already validated the same root.
/// The root is re-proved here, then every client and store path is taken from
/// its synthetic home and Core state, so a Windows acceptance process can never
/// fall back to a Known Folder or the real profile.
#[cfg(feature = "test-endpoint")]
pub fn configure_hosted(
    root: &super::hosted::HostedRoot,
    key: &ApiKey,
    catalog: &Catalog,
    targets: &[Target],
) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return writes_disabled("configure");
    }
    if let Err(issue) = root.verify() {
        return Report::failed("configure", issue);
    }
    let home = root.home();
    let state = root.core_state().to_path_buf();
    let platform = root.platform();
    let wsl_route = WslRoute::hosted(root.clone());
    configure_internal_routed(
        key,
        catalog,
        targets,
        |target| TargetContext::resolve_hosted(target, home, state.clone(), platform),
        Some(wsl_route),
    )
}

/// Resolve one explicit WSL target into its verified action world, fresh
/// distribution context and Linux-default planning context. Only an explicit
/// named Replace, Undo or exact restore calls this; it never falls back to the
/// native profile and never accepts a distribution other than the one named.
fn wsl_action_target(
    target: &Target,
    route: &WslRoute,
) -> Result<
    (
        super::wsl::ActionWorld,
        super::wsl::WslDistro,
        TargetContext,
    ),
    Issue,
> {
    support_parts(&target.client, &target.scope)?;
    // Re-prove the hosted root immediately before the explicit WSL action.
    #[cfg(feature = "test-endpoint")]
    if let Some(root) = route.hosted.as_ref() {
        root.verify()?;
    }
    let distro_name = target
        .scope
        .distro()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?
        .to_owned();
    let (world, distro) = super::wsl::explicit_world(&distro_name)?;
    let context = super::wsl::context_for(target, &distro, &route.state_root)?;
    Ok((world, distro, context))
}

fn wsl_configure_one(key: &ApiKey, catalog: &Catalog, target: &Target, route: &WslRoute) -> Row {
    let error =
        |issue: Issue| Row::new(&target.client, &target.scope, RowState::Error).with_error(issue);
    let (world, distro, context) = match wsl_action_target(target, route) {
        Ok(resolved) => resolved,
        Err(issue) => return error(issue),
    };
    let store = Store::new(&route.state_root);
    let _lock = match super::lock::SetupLock::acquire(&route.state_root, Vec::<PathBuf>::new()) {
        Ok(lock) => lock,
        Err(issue) => return error(issue),
    };
    // An explicit Replace is allowed to finish or reverse its own unfinished
    // change before planning the new one.
    if let Err(issue) = super::wsl::recover_pending_world(&context, &store, &world) {
        return error(issue);
    }
    let existing = match store.load_record(&context.key()) {
        Ok(record) => record,
        Err(issue) => return error(issue),
    };
    let choice = super::menu::load(&route.state_root);
    let menu = match super::menu::menu_for(target.client.as_str(), catalog, &choice) {
        Ok(menu) => menu,
        Err(issue) => return error(issue),
    };
    let wire = Wire {
        key,
        endpoint: catalog.endpoint(),
        models: &menu.models,
        menu: Some(&menu),
    };
    let reads = WorldReads::new(&world, &distro);
    let recorded = super::wsl::RecordingReads::new(&reads);
    let plan = match adapters::plan_with_view(&context, &wire, existing.as_ref(), &recorded) {
        Ok(plan) => plan,
        Err(issue) => return error(issue),
    };
    match super::wsl::configure_world_checked(
        &context,
        &store,
        plan,
        existing.as_ref(),
        &world,
        Some(&recorded),
    ) {
        Ok(_) => configured_row(&context, adapters::default_action(&context), true),
        Err(issue) => error(issue),
    }
}

fn wsl_undo_one(target: &Target, route: &WslRoute) -> Row {
    let error =
        |issue: Issue| Row::new(&target.client, &target.scope, RowState::Error).with_error(issue);
    let (world, _distro, context) = match wsl_action_target(target, route) {
        Ok(resolved) => resolved,
        Err(issue) => return error(issue),
    };
    let store = Store::new(&route.state_root);
    let _lock = match super::lock::SetupLock::acquire(&route.state_root, Vec::<PathBuf>::new()) {
        Ok(lock) => lock,
        Err(issue) => return error(issue),
    };
    if let Err(issue) = super::wsl::recover_pending_world(&context, &store, &world) {
        return error(issue);
    }
    let active = match store.load_record(&context.key()) {
        Ok(Some(record)) => record,
        Ok(None) => return Row::new(&target.client, &target.scope, RowState::NotConfigured),
        Err(issue) => return error(issue),
    };
    match super::wsl::undo_world(
        &context,
        &store,
        &active,
        UndoPolicy::AllowMerge,
        &world,
        &adapters::antigravity::GatewayEnv::default(),
    ) {
        Ok(row) => row,
        Err(issue) => error(issue),
    }
}

fn wsl_restore_one(reference: &BackupRef, route: &WslRoute) -> Row {
    let target = &reference.target;
    let error =
        |issue: Issue| Row::new(&target.client, &target.scope, RowState::Error).with_error(issue);
    let (world, _distro, context) = match wsl_action_target(target, route) {
        Ok(resolved) => resolved,
        Err(issue) => return error(issue),
    };
    let store = Store::new(&route.state_root);
    let _lock = match super::lock::SetupLock::acquire(&route.state_root, Vec::<PathBuf>::new()) {
        Ok(lock) => lock,
        Err(issue) => return error(issue),
    };
    match super::wsl::restore_world(
        &context,
        &store,
        &reference.mutation_id,
        &world,
        &adapters::antigravity::GatewayEnv::default(),
    ) {
        Ok(row) => row,
        Err(issue) => error(issue),
    }
}

fn configure_one_at(key: &ApiKey, catalog: &Catalog, context: &TargetContext) -> Row {
    if let Err(issue) = support_parts(&context.client, &context.scope) {
        return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
    }
    if matches!(context.scope, Scope::Wsl { .. }) {
        // The native executor never handles a WSL context. The scoped WSL
        // transaction is driven only by a verified world (hosted acceptance
        // fixture or a later wired transport), never by a placeholder write.
        return Row::new(&context.client, &context.scope, RowState::Error)
            .with_error(super::wsl::unavailable());
    }
    let choice = super::menu::load(&context.state_root);
    let menu = match super::menu::menu_for(context.client.as_str(), catalog, &choice) {
        Ok(menu) => menu,
        Err(issue) => {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
    };
    let wire = Wire {
        key,
        endpoint: catalog.endpoint(),
        models: &menu.models,
        menu: Some(&menu),
    };
    // Answer a layout conflict before the first lock folder, state entry or
    // transaction is created.
    if let Err(issue) = adapters::preflight(context, &wire) {
        return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
    }
    let store = Store::for_context(context);
    let mut lock = match super::lock::SetupLock::acquire(
        &context.state_root,
        adapters::potential_paths(context),
    ) {
        Ok(lock) => lock,
        Err(issue) => {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
    };
    if let Err(issue) = store.recover_target(context) {
        return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
    }
    if context.client.as_str() == cherry::ID {
        return cherry::run(context, &mut lock, Some(&wire));
    }
    // Hold the client's own writer locks across the final read, conflict
    // check and commit, so an editor inside the client cannot interleave.
    let _client_locks = match adapters::lock_client_for_configure(context) {
        Ok(locks) => locks,
        Err(issue) => {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
    };
    let existing = match store.load_record(&context.key()) {
        Ok(record) => record,
        Err(issue) => {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
    };
    if let Some(record) = &existing
        && let Err(issue) = lock.add_paths(record_paths(record))
    {
        return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
    }
    // A write replaces whatever the last one left, so no state of the client's
    // own files stops it. A record that no longer proves anything (the folder
    // was restored from a backup, say) is simply not carried forward.
    if matches!(
        context.client.as_str(),
        "codebuddy"
            | "workbuddy"
            | "qwen-code"
            | "grok-build"
            | "kimi-code"
            | "antigravity"
            | "hermes-agent"
            | "omp"
            | "goose"
    ) && existing.as_ref().is_some_and(|record| {
        !record.is_applied() || store.validate_record(context, record).is_err()
    }) {
        return Row::new(&context.client, &context.scope, RowState::Error)
            .with_error(Issue::code(ErrorCode::RecoveryRequired));
    }
    let existing = existing
        .filter(|record| record.is_applied() && store.validate_record(context, record).is_ok())
        .map(|record| {
            let mut record = without_lost_credential(&record);
            record.opaque = record
                .opaque
                .iter()
                .filter(|item| kept_aside(&record, item).unwrap_or(false))
                .cloned()
                .collect();
            record
        });

    let plan = match adapters::plan_with_record(context, &wire, existing.as_ref()) {
        Ok(plan) => plan,
        Err(issue) => {
            let can_undo = issue.reason == Some(IssueReason::AntigravityUndoLegacy)
                && existing
                    .as_ref()
                    .is_some_and(|record| store.verify_eligible_baseline(record).unwrap_or(false));
            return Row::new(&context.client, &context.scope, RowState::Error)
                .with_error(issue)
                .with_undo(can_undo);
        }
    };
    // Reconfigure is one journaled transaction: the previous baseline is
    // carried forward, never undone in a separate step.
    match execute_plan_locked(context, &store, plan, existing.as_ref(), &mut lock) {
        Ok(_) => {
            let action = adapters::default_action(context);
            configured_row(context, action, true)
        }
        Err(issue) => Row::new(&context.client, &context.scope, RowState::Error).with_error(issue),
    }
}

#[cfg(test)]
fn execute_plan(context: &TargetContext, plan: Plan) -> Result<Record, Issue> {
    let store = Store::for_context(context);
    let mut lock =
        super::lock::SetupLock::acquire(&context.state_root, adapters::potential_paths(context))?;
    store.recover_target(context)?;
    let existing = store
        .load_record(&context.key())?
        .filter(Record::is_applied);
    execute_plan_locked(context, &store, plan, existing.as_ref(), &mut lock)
}

fn configured_row(context: &TargetContext, action: Option<NextAction>, can_undo: bool) -> Row {
    let mut row =
        Row::new(&context.client, &context.scope, RowState::Configured).with_undo(can_undo);
    if let Some(action) = action {
        row = row.with_action(action);
    }
    row
}

/// What an undo after this write puts back for one file.
#[derive(Clone)]
pub(crate) enum Baseline {
    /// The file is as Alloto left it: keep the original recorded back then.
    Carried,
    /// The file is new to Alloto, or it changed since. This is what it holds
    /// without Alloto's settings.
    Fresh(Vec<u8>),
    Absent,
}

pub(crate) fn baseline_for(
    existing: Option<&FileRecord>,
    write: &adapters::PlannedWrite,
    model_undo: Option<&adapters::codebuddy::ModelUndo>,
) -> Result<Baseline, Issue> {
    let Some(input) = write.input.as_deref() else {
        return Ok(Baseline::Absent);
    };
    let without_alloto = |format, original: Option<&[u8]>, managed: &[_]| {
        adapters::restore_managed(format, input, original, managed)
            .map(|bytes| bytes.map_or(Baseline::Absent, Baseline::Fresh))
    };
    let Some(file) = existing else {
        // These say themselves which part is Alloto's, so a leftover from a
        // lost record is not mistaken for the user's own setting.
        return match write.format {
            ManagedFormat::Own | ManagedFormat::ProfileList => {
                without_alloto(write.format, None, &write.managed)
            }
            _ => Ok(Baseline::Fresh(input.to_vec())),
        };
    };
    if is_receipt_format(file.managed_format) {
        let original = recorded_baseline(file)?;
        let unchanged = file.after() == Some(fsops::hash_bytes(input));
        if unchanged {
            receipt_validate_applied(file.managed_format, input, file)
                .map_err(|issue| at_file(issue, file))?;
            return Ok(Baseline::Carried);
        }
        let restored = receipt_restore_file(file.managed_format, input, original.as_deref(), file)
            .map_err(|issue| at_file(issue, file))?;
        return Ok(restored.map_or(Baseline::Absent, Baseline::Fresh));
    }
    if matches!(
        file.managed_format,
        ManagedFormat::CodeBuddy | ManagedFormat::WorkBuddy
    ) {
        let original = recorded_baseline(file)?;
        let unchanged = file.after() == Some(fsops::hash_bytes(input));
        let restored = if is_buddy_models(file) {
            let ownership = file
                .buddy_ownership
                .as_ref()
                .ok_or_else(adapters::codebuddy::missing_ownership)?;
            if unchanged {
                adapters::codebuddy::validate_applied_models(
                    input,
                    ownership,
                    file.managed_format == ManagedFormat::WorkBuddy,
                )?;
                return Ok(Baseline::Carried);
            }
            restore_buddy_models(file, input, original.as_deref())?
        } else {
            adapters::codebuddy::restore_settings(
                input,
                original.as_deref(),
                &file.managed,
                unchanged,
                |selection, applied| {
                    model_undo.is_some_and(|models| models.affects(selection, applied))
                },
            )?
        };
        return Ok(if unchanged && restored == original {
            Baseline::Carried
        } else {
            restored.map_or(Baseline::Absent, Baseline::Fresh)
        });
    }
    let original = match recorded_baseline(file) {
        Ok(_) if file.after() == Some(fsops::hash_bytes(input)) => return Ok(Baseline::Carried),
        Ok(original) => original,
        // The original cannot be proven any more; take Alloto's settings out.
        Err(_) => None,
    };
    without_alloto(file.managed_format, original.as_deref(), &file.managed)
        .map_err(|issue| at_file(issue, file))
}

/// The proven bytes a file had before Alloto, or `None` when it did not exist.
pub(crate) fn recorded_baseline(file: &FileRecord) -> Result<Option<Vec<u8>>, Issue> {
    let Some(backup) = file.backup_path() else {
        return Ok(None);
    };
    match fsops::read_verified_bytes(&backup)? {
        Some((original, identity, hash))
            if Some(hash) == file.before() && Some(identity) == file.backup_identity_value() =>
        {
            Ok(Some(original))
        }
        _ => Err(Issue::code(ErrorCode::RecoveryRequired).at_path(file.path.clone())),
    }
}

pub(crate) fn at_file(issue: Issue, file: &FileRecord) -> Issue {
    if issue.path.is_none() {
        issue.at_path(file.path.clone())
    } else {
        issue
    }
}

/// Check the key Undo would restore, not just the previous credential backup.
/// A newly saved key belongs to the live endpoints; a carried key belongs to
/// the previous backup's endpoints. The global patch is checked by the plan
/// while the native writer locks are held.
fn check_dsh_reconfigure_endpoint(
    context: &TargetContext,
    existing: &Record,
    plan: &Plan,
    baselines: &[Baseline],
) -> Result<(), Issue> {
    use super::adapters::{dsh, dsh_ids};
    use super::dsh_restore::{credential_ref, profile_endpoint};

    let conflict = || {
        Issue::new(
            ErrorCode::Conflict,
            "Reconfiguring would save a key with endpoints it was not used with; nothing was changed.",
        )
    };
    let planned = |path: &Path| {
        plan.writes
            .iter()
            .zip(baselines)
            .find(|(write, _)| write.path == path)
            .ok_or_else(conflict)
    };
    let original = |path: &Path| {
        existing
            .files
            .iter()
            .find(|file| file.path() == path)
            .ok_or_else(conflict)
            .and_then(recorded_baseline)
    };
    fn planned_bytes<'a>(baseline: &'a Baseline, original: Option<&'a [u8]>) -> Option<&'a [u8]> {
        match baseline {
            Baseline::Carried => original,
            Baseline::Fresh(bytes) => Some(bytes),
            Baseline::Absent => None,
        }
    }

    let credentials = dsh::credentials_path(context);
    let (write, baseline) = planned(&credentials)?;
    let previous = original(&credentials)?;
    let Some(key) = credential_ref(planned_bytes(baseline, previous.as_deref()))? else {
        return Ok(());
    };
    let carried_key = credential_ref(previous.as_deref())?.as_deref() == Some(key.as_str());
    if !carried_key && credential_ref(write.input.as_deref())?.as_deref() != Some(key.as_str()) {
        return Err(conflict());
    }
    for profile in dsh_ids::PROFILE_NAMES {
        let path = dsh::patch_path(context, profile);
        let (write, baseline) = planned(&path)?;
        let original = original(&path)?;
        let associated = if carried_key {
            original.as_deref()
        } else {
            write.input.as_deref()
        };
        if profile_endpoint(associated)?
            != profile_endpoint(planned_bytes(baseline, original.as_deref()))?
        {
            return Err(conflict());
        }
    }
    Ok(())
}

/// A pre-mutation guard rejected the record before it was journaled or any
/// client file moved. The reserved restore stages have no RAII guard, so remove
/// exactly the inodes Alloto created; staged files clean themselves on drop.
fn discard_reserved_stages(record: &Record) {
    for file in &record.files {
        if let (Some(path), Some(identity)) = (
            file.restore_stage_path_path(),
            file.restore_stage_identity_value(),
        ) {
            let _ = fsops::remove_object_if_matches(&path, identity);
        }
    }
}

fn execute_plan_locked(
    context: &TargetContext,
    store: &Store,
    plan: Plan,
    existing: Option<&Record>,
    lock: &mut super::lock::SetupLock,
) -> Result<Record, Issue> {
    if plan.writes.is_empty() && plan.opaque_moves.is_empty() {
        return Err(Issue::new(
            ErrorCode::InvalidConfig,
            "The adapter produced no changes.",
        ));
    }
    if existing.is_some_and(|record| !record.is_v2()) {
        // A v1 record uses sibling displacements and may retain official auth
        // there. Converting it inside a new transaction would journal legacy
        // sibling state as v2 state; require an explicit v1 undo first.
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "A legacy setup record must be undone before it can be reconfigured.",
        ));
    }
    let mut seen = HashSet::new();
    for write in &plan.writes {
        ensure_safe_path(&context.allowed_roots(), &write.path)?;
        // An existing file will be displaced and retained. Validate that
        // before any baseline, stage or journal entry is created.
        if write.expected.is_some() {
            fsops::ensure_retention_eligible(&write.path)?;
        }
        if !seen.insert(write.path.clone()) {
            return Err(Issue::new(
                ErrorCode::InvalidConfig,
                "The adapter planned the same file twice.",
            )
            .at_path(write.path.display().to_string()));
        }
        let managed_ok = if write.opaque {
            write.format == ManagedFormat::None && write.managed.is_empty()
        } else {
            super::store::managed_fields_valid(write.format, &write.managed)
        };
        if !managed_ok {
            return Err(Issue::new(
                ErrorCode::InvalidConfig,
                "The adapter produced inconsistent managed-field data.",
            )
            .at_path(write.path.display().to_string()));
        }
        if let Err(issue) = adapters::validate_receipt_write(write) {
            let issue = if issue.path.is_none() {
                issue.at_path(write.path.display().to_string())
            } else {
                issue
            };
            return Err(issue);
        }
    }
    if context.client.as_str() == "hermes-agent" {
        let [config, env] = adapters::projected_pair_paths(context)
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
        let write_for = |path: &Path| {
            plan.writes
                .iter()
                .find(|write| {
                    write.path == path
                        && write.private
                        && write.format == ManagedFormat::HermesAgent
                })
                .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))
        };
        if plan.writes.len() != 2 || !plan.opaque_moves.is_empty() {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let config_write = write_for(&config)?;
        let env_write = write_for(&env)?;
        adapters::hermes::validate_applied_pair(
            [&config, &env],
            [&config_write.bytes, &env_write.bytes],
            [&config_write.managed, &env_write.managed],
        )?;
    }
    for path in &plan.opaque_moves {
        ensure_safe_path(&context.allowed_roots(), path)?;
        // This file will be moved aside before its replacement is committed.
        // Validate retention before any secret-bearing stage is created.
        if path.exists() {
            fsops::ensure_retention_eligible(path)?;
        }
    }
    let mut baselines = if let Some(existing) = existing
        && matches!(
            context.client.as_str(),
            "codebuddy" | "workbuddy" | adapters::dsh_ids::CLIENT_ID
        ) {
        let mut model_undo = None;
        let mut baselines = Vec::with_capacity(plan.writes.len());
        for write in &plan.writes {
            let previous = existing.files.iter().find(|file| file.path() == write.path);
            let baseline = baseline_for(previous, write, model_undo.as_ref())?;
            if let (Some(file), Some(input)) = (previous, write.input.as_deref())
                && file.managed_format == ManagedFormat::CodeBuddy
                && is_buddy_models(file)
            {
                let original = match &baseline {
                    Baseline::Carried => recorded_baseline(file)?,
                    Baseline::Fresh(bytes) => Some(bytes.clone()),
                    Baseline::Absent => None,
                };
                model_undo = Some(adapters::codebuddy::ModelUndo::between(
                    input,
                    original.as_deref(),
                )?);
            }
            baselines.push(baseline);
        }
        if context.client.as_str() == adapters::dsh_ids::CLIENT_ID {
            check_dsh_reconfigure_endpoint(context, existing, &plan, &baselines)?;
        }
        baselines.into_iter()
    } else {
        Vec::new().into_iter()
    };
    super::wsl::check_native_paths_against_wsl(store, &plan.paths(), context)?;
    let mut lock_paths: Vec<PathBuf> = plan.paths();
    if let Some(record) = existing {
        lock_paths.extend(record.files.iter().map(FileRecord::path));
        lock_paths.extend(record.opaque.iter().map(OpaqueRecord::path));
    }
    lock.add_paths(lock_paths)?;

    let mutation_id = new_mutation_id();
    let rollback_dir = store.prepare_rollback_dir(&context.key(), &mutation_id)?;
    let displacement_parents = fsops::capture_directory_chain(&rollback_dir)?;
    let mut files = Vec::new();
    let mut staged: Vec<Option<fsops::StagedFile>> = Vec::with_capacity(plan.writes.len());
    let opaque_sources: HashSet<PathBuf> = plan.opaque_moves.iter().cloned().collect();

    for (index, write) in plan.writes.iter().enumerate() {
        let existing_file =
            existing.and_then(|record| record.files.iter().find(|file| file.path() == write.path));
        let (baseline_existed, baseline_backup, baseline_hash, baseline_identity);
        let (rollback_existed, rollback_backup, rollback_hash, rollback_identity);
        if write.opaque {
            let previous = existing_file
                .map(|file| {
                    let Some(previous) = file.after_identity() else {
                        return Err(Issue::new(
                            ErrorCode::RecoveryRequired,
                            "The previous credential record has no identity.",
                        )
                        .at_path(write.path.display().to_string()));
                    };
                    if !fsops::verify_pinned_opaque_file(&write.path, &file.parents, previous)? {
                        return Err(Issue::new(
                            ErrorCode::Conflict,
                            "The credential file changed after Alloto wrote it.",
                        )
                        .at_path(write.path.display().to_string()));
                    }
                    Ok(previous)
                })
                .transpose()?;
            if previous.is_none() && write.path.exists() && !opaque_sources.contains(&write.path) {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    "An unexpected credential file already exists.",
                )
                .at_path(write.path.display().to_string()));
            }
            // Whichever credential occupies this path will be retained beside
            // it. Validate that before creating the replacement's secret
            // stage; the conflict and identity checks above run first.
            if write.path.exists() {
                fsops::ensure_retention_eligible(&write.path)?;
            }
            baseline_existed = existing_file.is_some_and(|file| file.existed);
            baseline_backup = existing_file.and_then(|file| file.backup.clone());
            baseline_hash = existing_file.and_then(|file| file.before_hash.clone());
            baseline_identity = existing_file
                .and_then(FileRecord::backup_identity_value)
                .map(|identity| identity.to_json());
            if let Some(previous) = previous {
                rollback_existed = true;
                rollback_backup = Some(
                    store
                        .displacement_path(&context.key(), &mutation_id, "prior", index)
                        .display()
                        .to_string(),
                );
                rollback_hash = None;
                rollback_identity = Some(previous.to_json());
            } else {
                rollback_existed = false;
                rollback_backup = None;
                rollback_hash = None;
                rollback_identity = None;
            }
        } else {
            if let Some(expected) = write.expected_identity
                && !fsops::object_identity_matches(&write.path, expected)?
            {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    "The file object changed after Alloto read it; nothing was changed.",
                )
                .at_path(write.path.display().to_string()));
            }
            if write.expected.is_some() && write.expected_identity.is_none() {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The adapter did not capture the source object identity.",
                )
                .at_path(write.path.display().to_string()));
            }
            let baseline = match baselines.next() {
                Some(baseline) => baseline,
                None => baseline_for(existing_file, write, None)?,
            };
            match (baseline, existing_file) {
                (Baseline::Carried, Some(file)) => {
                    baseline_existed = file.existed;
                    baseline_backup = file.backup.clone();
                    baseline_hash = file.before_hash.clone();
                    baseline_identity = file
                        .backup_identity_value()
                        .map(|identity| identity.to_json());
                }
                (Baseline::Fresh(bytes), _) => {
                    let backup =
                        store.write_baseline(&context.key(), &mutation_id, index, &bytes)?;
                    baseline_existed = true;
                    baseline_backup = Some(backup.display().to_string());
                    baseline_hash = Some(fsops::hash_bytes(&bytes).hex());
                    baseline_identity = Some(fsops::object_identity(&backup)?.to_json());
                }
                (Baseline::Carried | Baseline::Absent, _) => {
                    baseline_existed = false;
                    baseline_backup = None;
                    baseline_hash = None;
                    baseline_identity = None;
                }
            }
            if let Some(input) = &write.input {
                let backup = store.write_rollback(&context.key(), &mutation_id, index, input)?;
                rollback_existed = true;
                rollback_backup = Some(backup.display().to_string());
                rollback_hash = Some(fsops::hash_bytes(input).hex());
                rollback_identity = None;
            } else {
                rollback_existed = false;
                rollback_backup = None;
                rollback_hash = None;
                rollback_identity = None;
            }
        }
        let pre_mode = if write.opaque {
            None
        } else {
            match (&write.source, write.expected_identity) {
                (Some(source), Some(expected)) => {
                    if fsops::descriptor_identity(source, &write.path)? != expected {
                        return Err(Issue::new(
                            ErrorCode::Conflict,
                            "The file object changed after Alloto read it; nothing was changed.",
                        )
                        .at_path(write.path.display().to_string()));
                    }
                    Some(fsops::descriptor_mode(source, &write.path)?)
                }
                (None, None) => None,
                _ => {
                    return Err(Issue::new(
                        ErrorCode::RecoveryRequired,
                        "The adapter's captured source descriptor and identity disagree.",
                    )
                    .at_path(write.path.display().to_string()));
                }
            }
        };
        let baseline_mode = if write.opaque || !baseline_existed {
            // Absence of a baseline stays absent even if the client has since
            // materialized a file that this transaction now displaces.
            None
        } else {
            existing_file
                .and_then(|file| file.baseline_mode)
                .or(pre_mode)
        };
        let staged_file = fsops::stage_empty(&write.path, write.private)?;
        let parents = staged_file.parent_chain().to_vec();
        let credential = write.opaque;
        let source_absent = if write.opaque {
            !write.path.exists()
        } else {
            write.expected.is_none()
        };
        let before_identity = if credential {
            None
        } else {
            write.expected_identity.map(|identity| identity.to_json())
        };
        let (restore_stage_path, restore_stage_identity) = if !credential && rollback_existed {
            let path = store.restore_stage_path(&write.path, &mutation_id, index);
            let identity = fsops::reserve_empty(&path)?;
            (Some(path.display().to_string()), Some(identity.to_json()))
        } else {
            (None, None)
        };
        let rollback_backup_identity = if write.opaque {
            // The opaque rollback sibling is a destination name, not a file
            // that exists yet. Its moved inode identity is `rollback_identity`.
            None
        } else {
            rollback_backup
                .as_deref()
                .map(Path::new)
                .map(fsops::object_identity)
                .transpose()?
                .map(|identity| identity.to_json())
        };
        files.push(FileRecord {
            path: write.path.display().to_string(),
            private: write.private,
            existed: baseline_existed,
            backup: baseline_backup,
            before_hash: baseline_hash,
            after_hash: if write.opaque {
                None
            } else {
                Some(fsops::hash_bytes(&write.bytes).hex())
            },
            after_identity: None,
            rollback_existed,
            rollback_backup,
            rollback_hash,
            rollback_identity,
            credential,
            source_absent,
            before_identity,
            stage_path: Some(staged_file.temp.display().to_string()),
            stage_identity: Some(staged_file.object.to_json()),
            restore_stage_path,
            restore_stage_identity,
            parents,
            backup_identity: baseline_identity,
            rollback_backup_identity,
            mode: None,
            baseline_mode,
            pre_mode,
            rollback_mode: pre_mode,
            after_mode: if write.opaque { None } else { Some(0o600) },
            displacement_parents: displacement_parents.clone(),
            managed_format: write.format,
            managed: write.managed.clone(),
            buddy_ownership: write.buddy_ownership.clone(),
        });
        staged.push(Some(staged_file));
    }

    let mut opaque = existing
        .map(|record| record.opaque.clone())
        .unwrap_or_default();
    if opaque.is_empty() {
        let existing_alloto_auth: HashSet<PathBuf> =
            plan.writes
                .iter()
                .filter(|write| write.opaque)
                .filter(|write| {
                    existing.is_some_and(|record| {
                        record.files.iter().any(|file| {
                            file.path() == write.path && file.after_identity().is_some()
                        })
                    })
                })
                .map(|write| write.path.clone())
                .collect();
        for (index, path) in plan.opaque_moves.iter().enumerate() {
            if !path.exists() || existing_alloto_auth.contains(path) {
                continue;
            }
            let identity = fsops::identity(path)?;
            let backup = store.displacement_path(&context.key(), &mutation_id, "official", index);
            opaque.push(OpaqueRecord {
                path: path.display().to_string(),
                backup: backup.display().to_string(),
                identity: identity.to_json(),
                restored: false,
                parents: fsops::capture_parent_chain(path)?,
                backup_parents: displacement_parents.clone(),
            });
        }
    } else {
        for item in &opaque {
            if item.identity().is_none() || !item.backup_path().exists() {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The original official credential backup is missing.",
                )
                .at_path(item.path.clone()));
            }
        }
    }

    let mut record = Record {
        schema_version: 2,
        target_key: context.key(),
        client_id: context.client.as_str().to_owned(),
        scope: context.scope.as_string(),
        mutation_id: mutation_id.clone(),
        undo_of: None,
        operation: "configure".to_owned(),
        status: "pending".to_owned(),
        phase: "staged".to_owned(),
        created_at: now_nanos(),
        rollback_dir: Some(rollback_dir.display().to_string()),
        files,
        opaque,
        wsl: None,
    };
    // The exact journaled shape must pass record validation before a pending
    // entry exists or any client file can be committed.
    let record_check = store.validate_record(context, &record).and_then(|()| {
        if record
            .files
            .iter()
            .any(|file| file.buddy_ownership.is_some())
        {
            super::store::preflight_applied_storage(&record)?;
        }
        Ok(())
    });
    if let Err(issue) = record_check {
        discard_reserved_stages(&record);
        return Err(issue);
    }
    store.journal_begin(&record)?;

    let fill_result = (|| -> Result<(), Issue> {
        for (index, write) in plan.writes.iter().enumerate() {
            let Some(staged_file) = staged[index].as_mut() else {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            };
            if write.opaque {
                fsops::fill_staged_identity_only(staged_file, &write.bytes)?;
                record.files[index].after_identity =
                    Some(staged_file.written_identity()?.to_json());
            } else {
                fsops::fill_staged(staged_file, &write.bytes)?;
            }
        }
        record.phase = "written".to_owned();
        store.validate_record(context, &record)?;
        store.journal_begin(&record)?;
        Ok(())
    })();
    if let Err(issue) = fill_result {
        return match super::store::rollback_record(
            &record,
            adapters::credential_path(context).as_deref(),
        ) {
            Ok(()) => {
                let _ = store.journal_abort(&mutation_id, &context.key());
                Err(issue)
            }
            Err(recovery) => Err(recovery),
        };
    }

    let existing_opaque: HashSet<PathBuf> = existing
        .map(|record| record.opaque.iter().map(OpaqueRecord::path).collect())
        .unwrap_or_default();
    let result = commit_transaction(&record, &plan, &staged, &existing_opaque);
    match result {
        Ok(()) => {
            let mut applied = record;
            applied.status = "applied".to_owned();
            applied.phase = "applied".to_owned();
            store.validate_record(context, &applied)?;
            store.save_record(&applied)?;
            // A saved record is not treated as success until the final files
            // and retained official auth are re-proved. Any failure here leaves
            // the record applied and the journal pending; it is never rolled
            // back over committed bytes.
            super::store::verify_applied_record(
                &applied,
                adapters::credential_path(context).as_deref(),
            )?;
            for file in &applied.files {
                if let (Some(path), Some(identity)) = (
                    file.restore_stage_path_path(),
                    file.restore_stage_identity_value(),
                ) {
                    let _ = fsops::remove_object_if_matches(&path, identity);
                }
            }
            store.journal_commit(&mutation_id, &context.key())?;
            Ok(applied)
        }
        Err(issue) => {
            let credential = adapters::credential_path(context);
            // Leave ambiguous moves and already committed client files pending.
            if issue.code == ErrorCode::RecoveryRequired
                || super::store::client_files_terminal(&record, credential.as_deref())?
            {
                return Err(issue);
            }
            let rollback = super::store::rollback_record(&record, credential.as_deref());
            match rollback {
                Ok(()) => {
                    let _ = store.journal_abort(&mutation_id, &context.key());
                    Err(issue)
                }
                Err(recovery) => Err(recovery),
            }
        }
    }
}

fn commit_transaction(
    record: &Record,
    plan: &Plan,
    staged: &[Option<fsops::StagedFile>],
    existing_opaque: &HashSet<PathBuf>,
) -> Result<(), Issue> {
    // Move official auth aside first (first-time configure only). The recorded
    // parent chain is opened once and used for the retention proof, rename,
    // postcheck, move-back and fsync.
    for item in &record.opaque {
        if existing_opaque.contains(&item.path()) {
            continue;
        }
        fsops::retain_opaque_between(
            &item.path(),
            &item.parents,
            &item.backup_path(),
            record.opaque_backup_parents(item),
            item.identity()
                .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?,
        )?;
    }
    for (index, write) in plan.writes.iter().enumerate() {
        let file = &record.files[index];
        fsops::verify_parent_chain(&file.parents)?;
        if write.opaque {
            if let Some(rollback_identity) = file.rollback_identity_value() {
                let Some(rollback_path) = file.rollback_backup_path() else {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                };
                fsops::retain_opaque_between(
                    &write.path,
                    &file.parents,
                    &rollback_path,
                    record.displacement_parents(file),
                    rollback_identity,
                )?;
            }
            let staged_file = staged[index]
                .as_ref()
                .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
            fsops::commit_staged_identity_only(staged_file, &write.path)?;
            let identity = file
                .after_identity()
                .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
            if !fsops::verify_pinned_opaque_file(&write.path, &file.parents, identity)? {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The staged credential did not keep its identity.",
                )
                .at_path(write.path.display().to_string()));
            }
        } else {
            let staged_file = staged[index]
                .as_ref()
                .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
            if staged_file.parent_chain() != file.parents.as_slice() {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
            fsops::write_atomic_prepared_at(
                &StagedWrite {
                    path: write.path.clone(),
                    bytes: write.bytes.clone(),
                    private: write.private,
                    expected: write.expected,
                    expected_identity: file.before_identity_value(),
                    expected_mode: file.pre_mode,
                    source_file: write.source.clone(),
                },
                staged_file,
                &record.displaced_path(file),
                record.displacement_parents(file),
            )?;
        }
    }
    Ok(())
}

pub fn undo(selection: Selection) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return writes_disabled("undo");
    }
    // Answer before target resolution, lock creation, or staging on a platform
    // this build cannot mutate.
    if !mutations_supported() {
        return platform_read_only("undo");
    }
    if let Err(issue) = hosted_root_guard() {
        return Report::failed("undo", issue);
    }
    undo_internal(selection)
}

/// Internal undo route sharing the public entry point's activation check.
pub(crate) fn undo_internal(selection: Selection) -> Report {
    let platform = Platform::current();
    let native = match paths::native_home_public() {
        Ok(home) => home,
        Err(issue) => return Report::failed("undo", issue),
    };
    let state = state_root(&native, platform);
    let scopes: Vec<Scope> = match &selection {
        Selection::Targets(targets) => targets.iter().map(|target| target.scope.clone()).collect(),
        // Group undo never touches a WSL row, so it never resolves a WSL route.
        Selection::All => Vec::new(),
    };
    let route = production_wsl_route(scopes.into_iter());
    undo_internal_routed(selection, state, &TargetContext::resolve, route)
}

/// Undo against an explicit state root and target resolution. The production
/// route uses the OS home; the hosted acceptance route supplies the already
/// validated synthetic root and never reads a native Known Folder.
#[cfg_attr(not(test), allow(dead_code))]
fn undo_internal_at(
    selection: Selection,
    state: PathBuf,
    resolve: &impl Fn(&Target) -> Result<TargetContext, Issue>,
) -> Report {
    undo_internal_routed(selection, state, resolve, None)
}

fn undo_internal_routed(
    selection: Selection,
    state: PathBuf,
    resolve: &impl Fn(&Target) -> Result<TargetContext, Issue>,
    wsl_route: Option<WslRoute>,
) -> Report {
    match selection {
        Selection::All => {
            let store = Store::new(&state);
            let mut lock = match super::lock::SetupLock::acquire(&state, Vec::new()) {
                Ok(lock) => lock,
                Err(issue) => return Report::failed("undo", issue),
            };
            let blocked = match store.recover_all(|record| context_for_record_with(record, resolve))
            {
                Ok(blocked) => blocked,
                Err(issue) => return Report::failed("undo", issue),
            };
            let records = match store.list_records() {
                Ok(records) => records,
                Err(issue) => return Report::failed("undo", issue),
            };
            let mut rows = Vec::new();
            let mut reported = std::collections::HashSet::new();
            for record in records {
                reported.insert(record.target_key.clone());
                if let Some(issue) = blocked.get(&record.target_key) {
                    rows.push(record_error_row(&record, issue.clone()));
                    continue;
                }
                if record.wsl.is_some() || record.scope.starts_with("wsl:") {
                    // Group undo never starts a distribution and never touches
                    // a WSL row: each WSL row is undone explicitly.
                    rows.push(record_error_row(&record, wsl_explicit_action_only()));
                    continue;
                }
                let context = match context_for_record_with(&record, resolve) {
                    Ok(context) => context,
                    Err(issue) => {
                        rows.push(record_error_row(&record, issue));
                        continue;
                    }
                };
                if let Err(issue) = support_parts(&context.client, &context.scope) {
                    rows.push(record_error_row(&record, issue));
                    continue;
                }
                if let Err(issue) = lock.add_paths(record_paths(&record)) {
                    rows.push(record_error_row(&record, issue));
                    continue;
                }
                rows.push(undo_record_locked(
                    &record,
                    &context,
                    &store,
                    UndoPolicy::AllowMerge,
                ));
            }
            if cherry::tracked(&state) {
                let target = Target::native(cherry::ID).expect("registered client");
                match resolve(&target) {
                    Ok(context) => {
                        let row = cherry::run(&context, &mut lock, None);
                        if row.error.is_some() || row.undo_completed {
                            rows.push(row);
                        }
                    }
                    Err(issue) => rows.push(
                        Row::new(&target.client, &target.scope, RowState::Error).with_error(issue),
                    ),
                }
            }
            // Recovery-only failures belong to a pending journal entry with no
            // active target record. They must still be reported instead of
            // making `undo --all` look clean because nothing was configured.
            for (target_key, issue) in blocked {
                if reported.contains(&target_key) {
                    continue;
                }
                rows.push(recovery_only_row(&target_key, issue));
            }
            Report::with_results("undo", rows)
        }
        Selection::Targets(targets) => {
            let mut rows = Vec::new();
            for target in targets {
                // Every failure from here is scoped to this target. Earlier
                // rows already describe completed work and are never dropped
                // because a later target is unsupported or unreadable.
                let row = |issue: Issue| {
                    Row::new(&target.client, &target.scope, RowState::Error).with_error(issue)
                };
                if matches!(target.scope, Scope::Wsl { .. }) {
                    // Explicit per-row WSL Undo uses the scoped WSL engine; the
                    // native executor never resolves or writes it.
                    match wsl_route.as_ref() {
                        Some(route) => rows.push(wsl_undo_one(&target, route)),
                        None => {
                            let issue = match support_parts(&target.client, &target.scope) {
                                Ok(()) => super::wsl::unavailable(),
                                Err(issue) => issue,
                            };
                            rows.push(row(issue));
                        }
                    }
                    continue;
                }
                let context = match resolve(&target) {
                    Ok(context) => context,
                    Err(issue) => {
                        rows.push(row(issue));
                        continue;
                    }
                };
                if let Err(issue) = support_parts(&context.client, &context.scope) {
                    rows.push(row(issue));
                    continue;
                }
                let store = Store::for_context(&context);
                let mut lock =
                    match super::lock::SetupLock::acquire(&context.state_root, Vec::new()) {
                        Ok(lock) => lock,
                        Err(issue) => {
                            rows.push(row(issue));
                            continue;
                        }
                    };
                if let Err(issue) = store.recover_target(&context) {
                    rows.push(row(issue));
                    continue;
                }
                if context.client.as_str() == cherry::ID {
                    rows.push(cherry::run(&context, &mut lock, None));
                    continue;
                }
                let record = match store.load_record(&context.key()) {
                    Ok(record) => record,
                    Err(issue) => {
                        rows.push(row(issue));
                        continue;
                    }
                };
                let Some(record) = record else {
                    rows.push(Row::new(
                        &context.client,
                        &context.scope,
                        RowState::NotConfigured,
                    ));
                    continue;
                };
                if let Err(issue) = lock.add_paths(record_paths(&record)) {
                    rows.push(
                        Row::new(&context.client, &context.scope, RowState::Error)
                            .with_error(issue),
                    );
                    continue;
                }
                rows.push(undo_record_locked(
                    &record,
                    &context,
                    &store,
                    UndoPolicy::AllowMerge,
                ));
            }
            Report::with_results("undo", rows)
        }
    }
}

/// Undo one explicit hosted root. Called only by the compiled `test-endpoint`
/// acceptance CLI after it has already validated the same root. The root is
/// re-proved here, then every client, store, and recovery path comes from its
/// synthetic home and Core state.
#[cfg(feature = "test-endpoint")]
pub fn undo_hosted(root: &super::hosted::HostedRoot, selection: Selection) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return writes_disabled("undo");
    }
    if let Err(issue) = root.verify() {
        return Report::failed("undo", issue);
    }
    let home = root.home();
    let state = root.core_state().to_path_buf();
    let platform = root.platform();
    let resolve =
        |target: &Target| TargetContext::resolve_hosted(target, home, state.clone(), platform);
    let wsl_route = WslRoute::hosted(root.clone());
    undo_internal_routed(selection, state.clone(), &resolve, Some(wsl_route))
}

/// Read the eligible applied backups for this platform.
///
/// Only the current applied record per client + scope is listed: an older
/// generation, an in-flight mutation, and an undo archive are recovery-only.
/// Every listed entry has a proved baseline and retained credential copy. A
/// damaged or in-flight target is reported as an issue while the other entries
/// stay available.
pub fn backup_inventory() -> BackupInventory {
    if !SETUP_WRITES_AVAILABLE || !mutations_supported() {
        return BackupInventory::default();
    }
    if let Err(issue) = hosted_root_guard() {
        return BackupInventory {
            issues: vec![issue],
            ..BackupInventory::default()
        };
    }
    let platform = Platform::current();
    let native = match paths::native_home_public() {
        Ok(home) => home,
        Err(issue) => {
            return BackupInventory {
                issues: vec![issue],
                ..BackupInventory::default()
            };
        }
    };
    let state = state_root(&native, platform);
    backup_inventory_in(&state, |record| {
        let target = record_target(record)?;
        TargetContext::resolve_with(&target, &native, state.clone(), platform)
    })
}

/// Read the inventory from one already-resolved state root. `resolve` maps a
/// record to its exact target context; the public route resolves it from the
/// current home, while tests supply a synthetic context.
fn backup_inventory_in(
    state: &Path,
    resolve: impl Fn(&Record) -> Result<TargetContext, Issue>,
) -> BackupInventory {
    let store = Store::new(state);
    let mut inventory = BackupInventory::default();
    let (records, record_issues) = match store.list_records_collected() {
        Ok(records) => records,
        Err(issue) => {
            inventory.issues.push(issue);
            return inventory;
        }
    };
    inventory.issues.extend(record_issues);
    let pending = match store.pending_target_keys() {
        Ok(pending) => pending,
        Err(issue) => {
            inventory.issues.push(issue);
            return inventory;
        }
    };
    for record in records {
        if !record.is_applied() {
            continue;
        }
        if let Some(entry) =
            eligible_backup(&store, &record, &pending, &resolve, &mut inventory.issues)
        {
            inventory.backups.push(entry);
        }
    }
    inventory.backups.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| left.client_id.cmp(&right.client_id))
            .then_with(|| left.scope.cmp(&right.scope))
    });
    inventory
}

fn eligible_backup(
    store: &Store,
    record: &Record,
    pending: &std::collections::BTreeSet<String>,
    resolve: &impl Fn(&Record) -> Result<TargetContext, Issue>,
    issues: &mut Vec<Issue>,
) -> Option<EligibleBackup> {
    let wsl = record.wsl.is_some();
    let context = if wsl {
        // WSL backups are listed offline from the private state only; no
        // distribution is started or read during inventory.
        match super::wsl::offline_context(record, store.state_root_path()) {
            Ok(context) => context,
            Err(issue) => {
                issues.push(issue);
                return None;
            }
        }
    } else {
        match resolve(record) {
            Ok(context) => context,
            Err(issue) => {
                issues.push(issue);
                return None;
            }
        }
    };
    if wsl {
        if !super::wsl::supports_client(record.client_id.as_str()) {
            issues.push(Issue::new(
                ErrorCode::InvalidConfig,
                "This client is not supported yet.",
            ));
            return None;
        }
    } else if let Err(issue) = support_parts(&context.client, &context.scope) {
        issues.push(issue);
        return None;
    }
    if pending.contains(&record.target_key) {
        issues.push(Issue::new(
            ErrorCode::RecoveryRequired,
            "An unfinished change still owns this target; its backup is withheld.",
        ));
        return None;
    }
    if let Err(issue) = store.validate_record(&context, record) {
        issues.push(issue);
        return None;
    }
    match store.verify_eligible_baseline(record) {
        Ok(true) => {}
        Ok(false) => {
            issues.push(Issue::new(
                ErrorCode::RecoveryRequired,
                "The retained backup no longer matches its record; it is withheld.",
            ));
            return None;
        }
        Err(issue) => {
            issues.push(issue);
            return None;
        }
    }
    let path = record
        .files
        .iter()
        .find_map(|file| file.backup.clone())
        .or_else(|| record.rollback_dir.clone())
        .unwrap_or_else(|| record.files[0].path.clone());
    Some(EligibleBackup {
        mutation_id: record.mutation_id.clone(),
        client_id: record.client_id.clone(),
        scope: record.scope.clone(),
        path,
        created_at: record.created_at,
    })
}

fn record_target(record: &Record) -> Result<Target, Issue> {
    let client = ClientId::parse(&record.client_id)?;
    let scope = match record.scope.strip_prefix("wsl:") {
        Some(distro) if !distro.is_empty() => Scope::Wsl {
            distro: distro.to_owned(),
        },
        Some(_) => return Err(Issue::code(ErrorCode::UnsafePath)),
        None => Scope::Native,
    };
    Ok(Target::new(client, scope))
}

/// Restore only the exact applied backups named by `references`.
///
/// Each reference is revalidated under its own state-root global lock and then
/// its path locks: the recorded mutation id must still be the current applied
/// record, the target must be supported, no unfinished mutation may own the
/// target, and the baseline/credential proof must still pass. A stale, pending,
/// ambiguous, or unsupported reference returns a scoped failure without any
/// write and without falling back to another generation or to native. Later
/// client edits are never merged into the restored backup.
pub fn restore_selected(references: &[BackupRef]) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return writes_disabled("undo");
    }
    if !mutations_supported() {
        return platform_read_only("undo");
    }
    if let Err(issue) = hosted_root_guard() {
        return Report::failed("undo", issue);
    }
    let route = production_wsl_route(
        references
            .iter()
            .map(|reference| reference.target.scope.clone()),
    );
    restore_selected_routed(
        references,
        TargetContext::resolve,
        #[cfg(test)]
        || {},
        route.as_ref(),
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn restore_selected_with(
    references: &[BackupRef],
    resolve: impl Fn(&Target) -> Result<TargetContext, Issue>,
    #[cfg(test)] before_undo_plan: impl Fn(),
) -> Report {
    restore_selected_routed(
        references,
        resolve,
        #[cfg(test)]
        before_undo_plan,
        None,
    )
}

fn restore_selected_routed(
    references: &[BackupRef],
    resolve: impl Fn(&Target) -> Result<TargetContext, Issue>,
    #[cfg(test)] before_undo_plan: impl Fn(),
    wsl_route: Option<&WslRoute>,
) -> Report {
    let mut counts = std::collections::BTreeMap::new();
    for reference in references {
        *counts
            .entry(target_identity(&reference.target))
            .or_insert(0) += 1;
    }
    let mut rows = Vec::with_capacity(references.len());
    for reference in references {
        let target = &reference.target;
        let row = |issue: Issue| {
            Row::new(&target.client, &target.scope, RowState::Error).with_error(issue)
        };
        if !valid_mutation_id(&reference.mutation_id) {
            rows.push(row(stale_backup()));
            continue;
        }
        if counts
            .get(&target_identity(target))
            .is_some_and(|count| *count > 1)
        {
            rows.push(row(Issue::new(
                ErrorCode::Conflict,
                "The selection names more than one backup for the same target; nothing was changed.",
            )));
            continue;
        }
        if matches!(target.scope, Scope::Wsl { .. }) {
            match wsl_route {
                Some(route) => rows.push(wsl_restore_one(reference, route)),
                None => {
                    let issue = match support_parts(&target.client, &target.scope) {
                        Ok(()) => super::wsl::unavailable(),
                        Err(issue) => issue,
                    };
                    rows.push(row(issue));
                }
            }
            continue;
        }
        let context = match resolve(target) {
            Ok(context) => context,
            Err(issue) => {
                rows.push(row(issue));
                continue;
            }
        };
        if let Err(issue) = support_parts(&context.client, &context.scope) {
            rows.push(row(issue));
            continue;
        }
        let store = Store::for_context(&context);
        // The global lock is taken before any record is selected or any path
        // lock is added. A pending mutation is refused, not recovered: an exact
        // restore has no other recovery side effects.
        let mut lock = match super::lock::SetupLock::acquire(&context.state_root, Vec::new()) {
            Ok(lock) => lock,
            Err(issue) => {
                rows.push(row(issue));
                continue;
            }
        };
        let pending = match store.pending_target_keys() {
            Ok(pending) => pending,
            Err(issue) => {
                rows.push(row(issue));
                continue;
            }
        };
        if pending.contains(&context.key()) {
            rows.push(row(Issue::new(
                ErrorCode::RecoveryRequired,
                "An unfinished change still owns this target; nothing was changed.",
            )));
            continue;
        }
        let record = match store.load_record(&context.key()) {
            Ok(Some(record)) => record,
            Ok(None) => {
                rows.push(row(stale_backup()));
                continue;
            }
            Err(issue) => {
                rows.push(row(issue));
                continue;
            }
        };
        if record.mutation_id != reference.mutation_id || !record.is_applied() {
            rows.push(row(stale_backup()));
            continue;
        }
        if let Some(issue) = zcode_moved_conflict(&context, &record) {
            rows.push(row(issue));
            continue;
        }
        if let Err(issue) = store.validate_record(&context, &record) {
            rows.push(row(issue));
            continue;
        }
        if let Err(issue) = lock.add_paths(record_paths(&record)) {
            rows.push(row(issue));
            continue;
        }
        // Re-read only after the path locks are held. The exact tuple must
        // still name this current applied record.
        let record = match store.load_record(&context.key()) {
            Ok(Some(record))
                if record.mutation_id == reference.mutation_id && record.is_applied() =>
            {
                record
            }
            Ok(_) => {
                rows.push(row(stale_backup()));
                continue;
            }
            Err(issue) => {
                rows.push(row(issue));
                continue;
            }
        };
        match store.verify_eligible_baseline(&record) {
            Ok(true) => {}
            Ok(false) => {
                rows.push(row(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The retained backup no longer matches its record; nothing was changed.",
                )));
                continue;
            }
            Err(issue) => {
                rows.push(row(issue));
                continue;
            }
        }
        #[cfg(test)]
        before_undo_plan();
        rows.push(undo_record_locked(
            &record,
            &context,
            &store,
            UndoPolicy::ExactOnly,
        ));
    }
    Report::with_results("undo", rows)
}

fn target_identity(target: &Target) -> String {
    format!("{}@{}", target.client.as_str(), target.scope.as_string())
}

fn valid_mutation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn stale_backup() -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        "The selected backup is no longer the current recorded change; nothing was changed.",
    )
}

fn context_for_record_with(
    record: &Record,
    resolve: &impl Fn(&Target) -> Result<TargetContext, Issue>,
) -> Result<TargetContext, Issue> {
    let client = ClientId::parse(&record.client_id)?;
    let scope = match record.scope.strip_prefix("wsl:") {
        Some(distro) => Scope::Wsl {
            distro: distro.to_owned(),
        },
        None => Scope::Native,
    };
    resolve(&Target::new(client, scope))
}

fn record_error_row(record: &Record, issue: Issue) -> Row {
    let client = ClientId::parse(&record.client_id)
        .unwrap_or_else(|_| ClientId::parse("claude-code").expect("registry id"));
    let scope = match record.scope.strip_prefix("wsl:") {
        Some(distro) => Scope::Wsl {
            distro: distro.to_owned(),
        },
        None => Scope::Native,
    };
    Row::new(&client, &scope, RowState::Error).with_error(issue)
}

/// A row for a recovery-only journal failure whose target has no active record.
/// The key is the `client@scope` form used by `TargetContext::key`.
fn recovery_only_row(target_key: &str, issue: Issue) -> Row {
    let (client_id, scope) = target_key.split_once('@').unwrap_or((target_key, "native"));
    let client = ClientId::parse(client_id)
        .unwrap_or_else(|_| ClientId::parse("claude-code").expect("registry id"));
    let scope = match scope.strip_prefix("wsl:") {
        Some(distro) => Scope::Wsl {
            distro: distro.to_owned(),
        },
        None => Scope::Native,
    };
    Row::new(&client, &scope, RowState::Error).with_error(issue)
}

/// A ZCode record whose one file is no longer the effective data directory is
/// a read-only conflict. Alloto never undoes across directories.
fn zcode_moved_conflict(context: &TargetContext, record: &Record) -> Option<Issue> {
    if context.client.as_str() != "zcode"
        || record.client_id != "zcode"
        || record.files.len() != 1
        || record.files[0].managed_format != ManagedFormat::ZCode
    {
        return None;
    }
    let current = context.zcode_provider_config_path();
    (!fsops::same_path(&current, &record.files[0].path()))
        .then(|| adapters::zcode::data_dir_moved(&current))
}

fn record_paths(record: &Record) -> Vec<PathBuf> {
    record
        .files
        .iter()
        .map(FileRecord::path)
        .chain(record.opaque.iter().map(OpaqueRecord::path))
        .collect()
}

#[cfg(test)]
fn undo_one_with_context(record: &Record, context: &TargetContext) -> Row {
    let store = Store::for_context(context);
    let _lock = match super::lock::SetupLock::acquire(&context.state_root, record_paths(record)) {
        Ok(lock) => lock,
        Err(issue) => {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
    };
    if let Err(issue) = store.recover_target(context) {
        return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
    }
    undo_record_locked(record, context, &store, UndoPolicy::AllowMerge)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UndoPolicy {
    AllowMerge,
    ExactOnly,
}

fn undo_record_locked(
    record: &Record,
    context: &TargetContext,
    store: &Store,
    policy: UndoPolicy,
) -> Row {
    // The caller already holds the Alloto locks. A ZCode data folder that
    // moved after the write is refused before any lock or client path in the
    // new folder is touched.
    if let Some(issue) = zcode_moved_conflict(context, record) {
        return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
    }
    // Take the client's writer locks before the conflict check and keep them
    // through the commit.
    let _client_locks = match adapters::lock_client(context) {
        Ok(locks) => locks,
        Err(issue) => {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
    };
    let env = if context.client.as_str() == "antigravity" {
        if let Err(issue) = adapters::antigravity::check_undo_admin(context) {
            return Row::new(&context.client, &context.scope, RowState::Error).with_error(issue);
        }
        adapters::antigravity::GatewayEnv::from_process()
    } else {
        adapters::antigravity::GatewayEnv::default()
    };
    match undo_record_inner(record, context, store, policy, &env) {
        Ok(row) => row,
        Err(issue) => Row::new(&context.client, &context.scope, RowState::Error).with_error(issue),
    }
}

/// What undo writes for one file. `Exact` is the exact baseline or bytes
/// already restored to it and may return to the proven original mode; `Merged`
/// is a field-level merge of the baseline with later user edits and stays at
/// the private `0600` mode.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Restore {
    Opaque,
    Exact(Vec<u8>),
    Merged(Vec<u8>),
    Absent,
}

enum UndoFilePlan {
    Credential(fsops::FileIdentity),
    Config {
        captured: fsops::CapturedRead,
        current_hash: fsops::ContentHash,
        restore: Restore,
    },
}

/// Field-level three-way decision for one file: original baseline, applied
/// hash Alloto recorded, and the current bytes. Untouched applied bytes (or
/// bytes already restored to the baseline) are handled whole-file; anything
/// else must prove every managed field is still Alloto's before the adapter
/// merges the baseline back in.
fn decide_restore(
    applied: Option<fsops::ContentHash>,
    before: Option<fsops::ContentHash>,
    current: fsops::ContentHash,
    current_bytes: &[u8],
    baseline: Option<&[u8]>,
    format: ManagedFormat,
    managed: &[super::store::ManagedField],
) -> Result<Restore, Issue> {
    if Some(current) == applied || Some(current) == before {
        return Ok(match baseline {
            Some(bytes) => Restore::Exact(bytes.to_vec()),
            None => Restore::Absent,
        });
    }
    Ok(
        super::adapters::restore_managed(format, current_bytes, baseline, managed)?
            .map_or(Restore::Absent, Restore::Merged),
    )
}

enum ConfigUndoOutcome {
    Plan(UndoFilePlan),
    Conflict(Issue),
}

fn is_receipt_format(format: ManagedFormat) -> bool {
    matches!(
        format,
        ManagedFormat::QwenCode
            | ManagedFormat::GrokBuild
            | ManagedFormat::KimiCode
            | ManagedFormat::ZCode
    )
}

fn receipt_validate_applied(
    format: ManagedFormat,
    bytes: &[u8],
    file: &FileRecord,
) -> Result<(), Issue> {
    match format {
        ManagedFormat::QwenCode => adapters::qwen::validate_file_applied(bytes, file),
        ManagedFormat::GrokBuild => adapters::grok::validate_file_applied(bytes, file),
        ManagedFormat::KimiCode => adapters::kimi::validate_file_applied(bytes, file),
        ManagedFormat::ZCode => adapters::zcode::validate_file_applied(bytes, file),
        _ => Err(Issue::code(ErrorCode::RecoveryRequired)),
    }
}

fn receipt_restore_file(
    format: ManagedFormat,
    current: &[u8],
    baseline: Option<&[u8]>,
    file: &FileRecord,
) -> Result<Option<Vec<u8>>, Issue> {
    match format {
        ManagedFormat::QwenCode => adapters::qwen::restore_file(current, baseline, file),
        ManagedFormat::GrokBuild => adapters::grok::restore_file(current, baseline, file),
        ManagedFormat::KimiCode => adapters::kimi::restore_file(current, baseline, file),
        ManagedFormat::ZCode => adapters::zcode::restore_file(current, baseline, file),
        _ => Err(Issue::code(ErrorCode::RecoveryRequired)),
    }
}

fn is_buddy_models(file: &FileRecord) -> bool {
    Path::new(&file.path)
        .file_name()
        .is_some_and(|name| name == "models.json")
        && matches!(
            file.managed_format,
            ManagedFormat::CodeBuddy | ManagedFormat::WorkBuddy
        )
}

fn restore_buddy_models(
    file: &FileRecord,
    input: &[u8],
    baseline: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, Issue> {
    adapters::codebuddy::restore_models(
        input,
        baseline,
        file.buddy_ownership
            .as_ref()
            .ok_or_else(adapters::codebuddy::missing_ownership)?,
        file.managed_format == ManagedFormat::WorkBuddy,
        |_| true,
    )
}

/// Decide one non-credential file's field-level restore. A merge conflict is
/// returned for the caller's row policy; any other error is fatal.
fn plan_config_undo(
    file: &FileRecord,
    captured: fsops::CapturedRead,
    current_hash: fsops::ContentHash,
    baseline: Option<&[u8]>,
    policy: UndoPolicy,
    buddy_models: &adapters::codebuddy::ModelUndo,
) -> Result<ConfigUndoOutcome, Issue> {
    match decide_config_restore(
        file,
        &captured.bytes,
        current_hash,
        baseline,
        policy,
        buddy_models,
    )? {
        RestoreDecision::Conflict(issue) => Ok(ConfigUndoOutcome::Conflict(issue)),
        RestoreDecision::Plan(restore) => Ok(ConfigUndoOutcome::Plan(UndoFilePlan::Config {
            captured,
            current_hash,
            restore,
        })),
    }
}

/// Result of the shared exact/merged/absent restore decision.
pub(crate) enum RestoreDecision {
    Conflict(Issue),
    Plan(Restore),
}

/// Decide one non-credential file's restore from its current bytes alone. The
/// native executor and the WSL transaction engine share this exact rule for
/// exact, merged (field-level) and absent restores, including entry receipts.
pub(crate) fn decide_config_restore(
    file: &FileRecord,
    current: &[u8],
    current_hash: fsops::ContentHash,
    baseline: Option<&[u8]>,
    policy: UndoPolicy,
    buddy_models: &adapters::codebuddy::ModelUndo,
) -> Result<RestoreDecision, Issue> {
    let unchanged = file.after() == Some(current_hash);
    let at_baseline = file.before() == Some(current_hash);
    let to_baseline = || baseline.map_or(Restore::Absent, |bytes| Restore::Exact(bytes.to_vec()));
    let decision = if is_buddy_models(file) {
        if unchanged || at_baseline {
            if unchanged && let Some(ownership) = &file.buddy_ownership {
                adapters::codebuddy::validate_applied_models(
                    current,
                    ownership,
                    file.managed_format == ManagedFormat::WorkBuddy,
                )
                .map_err(|issue| at_file(issue, file))?;
            }
            Ok(to_baseline())
        } else {
            restore_buddy_models(file, current, baseline)
                .map(|out| out.map_or(Restore::Absent, Restore::Merged))
        }
    } else if file.managed_format == ManagedFormat::CodeBuddy {
        if at_baseline {
            Ok(to_baseline())
        } else {
            adapters::codebuddy::restore_settings(
                current,
                baseline,
                &file.managed,
                unchanged,
                |selection, applied| buddy_models.affects(selection, applied),
            )
            .map(|out| {
                if unchanged && out.as_deref() == baseline {
                    to_baseline()
                } else {
                    out.map_or(Restore::Absent, Restore::Merged)
                }
            })
        }
    } else if is_receipt_format(file.managed_format) {
        if unchanged || at_baseline {
            if unchanged {
                receipt_validate_applied(file.managed_format, current, file)
                    .map_err(|issue| at_file(issue, file))?;
            }
            Ok(to_baseline())
        } else {
            receipt_restore_file(file.managed_format, current, baseline, file)
                .map_err(|issue| at_file(issue, file))
                .map(|restored| match restored {
                    Some(bytes) if baseline == Some(bytes.as_slice()) => to_baseline(),
                    Some(bytes) => Restore::Merged(bytes),
                    None => Restore::Absent,
                })
        }
    } else {
        decide_restore(
            file.after(),
            file.before(),
            current_hash,
            current,
            baseline,
            file.managed_format,
            &file.managed,
        )
    };
    let restore = match decision {
        Ok(Restore::Absent)
            if is_buddy_models(file) && !unchanged && policy == UndoPolicy::ExactOnly =>
        {
            return Err(at_file(
                Issue::new(
                    ErrorCode::Conflict,
                    "Buddy's models file changed after Alloto wrote it; an exact restore was not attempted.",
                ),
                file,
            ));
        }
        Ok(restore @ (Restore::Exact(_) | Restore::Absent)) => restore,
        Ok(restore @ Restore::Merged(_)) if policy == UndoPolicy::AllowMerge => restore,
        Ok(Restore::Merged(_)) => {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "A file changed after Alloto wrote it and an exact restore would merge later edits; nothing was changed.",
            )
            .at_path(file.path.clone()));
        }
        Ok(Restore::Opaque) => {
            return Err(Issue::code(ErrorCode::RecoveryRequired).at_path(file.path.clone()));
        }
        Err(issue) => {
            let issue = at_file(issue, file);
            if issue.code == ErrorCode::Conflict {
                return Ok(RestoreDecision::Conflict(issue));
            }
            return Err(issue);
        }
    };
    Ok(RestoreDecision::Plan(restore))
}

type UndoFiles<'a> = Vec<(usize, &'a FileRecord, UndoFilePlan)>;

enum UndoPlan<'a> {
    Ready(UndoFiles<'a>),
    Conflict(Row),
}

fn undo_record_inner(
    record: &Record,
    context: &TargetContext,
    store: &Store,
    policy: UndoPolicy,
    antigravity_env: &adapters::antigravity::GatewayEnv,
) -> Result<Row, Issue> {
    store.validate_record(context, record)?;
    if !record.is_applied() {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let record = &without_lost_credential(record);
    match plan_undo(record, context, store, policy, antigravity_env)? {
        UndoPlan::Conflict(row) => Ok(row),
        UndoPlan::Ready(plans) => commit_undo_plan(record, context, store, plans),
    }
}

/// Shared read-only boundary. No locks, recovery, journal, staging or writes.
/// Both the normal undo and a confirmed preview commit these same captures.
fn plan_undo<'a>(
    record: &'a Record,
    context: &TargetContext,
    store: &Store,
    policy: UndoPolicy,
    antigravity_env: &adapters::antigravity::GatewayEnv,
) -> Result<UndoPlan<'a>, Issue> {
    let client = context.client.clone();
    let scope = context.scope.clone();
    let conflict_row = |issue: Option<Issue>| {
        let issue = issue.unwrap_or_else(|| {
            Issue::new(
                ErrorCode::Conflict,
                "A file changed after Alloto wrote it; nothing was changed.",
            )
        });
        if policy == UndoPolicy::ExactOnly {
            return UndoPlan::Conflict(
                Row::new(&client, &scope, RowState::Error).with_error(issue),
            );
        }
        let mut row = Row::new(&client, &scope, RowState::Conflict).with_undo(true);
        row.error = Some(issue);
        UndoPlan::Conflict(row)
    };
    let changed_file = |file: &FileRecord| {
        (policy == UndoPolicy::ExactOnly).then(|| {
            Issue::new(
                ErrorCode::Conflict,
                "The file changed after Alloto wrote it; nothing was changed.",
            )
            .at_path(file.path.clone())
        })
    };
    let native_paths: Vec<PathBuf> = record
        .files
        .iter()
        .map(FileRecord::path)
        .chain(record.opaque.iter().map(OpaqueRecord::path))
        .collect();
    if let Err(issue) = super::wsl::check_native_paths_against_wsl(store, &native_paths, context) {
        return Ok(conflict_row(Some(issue)));
    }
    for opaque in &record.opaque {
        if !kept_aside(record, opaque)? {
            return Err(Issue::code(ErrorCode::RecoveryRequired).at_path(opaque.backup.clone()));
        }
    }
    let legacy = !record.is_v2();
    if legacy {
        // A v1 undo will retain even edited/Key-bearing live files beside
        // their targets. Preflight every file before staging any undo writes;
        // the exact pinned source is checked again at each retention rename.
        for file in &record.files {
            if fsops::verify_pinned_absent(&file.path(), &file.parents)? {
                return Ok(conflict_row(changed_file(file)));
            }
            fsops::ensure_legacy_retention_eligible(&file.path())?;
        }
    }
    // Plan the whole target from the captures used for commit-time checks.
    // An exact restore that would merge must stop before any staging writes.
    let credential = adapters::credential_path(context);
    let dsh_client = context.client.as_str() == super::adapters::dsh_ids::CLIENT_ID;
    let dsh_credentials = dsh_client.then(|| super::adapters::dsh::credentials_path(context));
    let mut profile_endpoints = Vec::new();
    let mut deferred_credential = None;
    let mut deferred_buddy_settings = None;
    let mut buddy_models = adapters::codebuddy::ModelUndo::default();
    let mut plans: Vec<(usize, &FileRecord, UndoFilePlan)> = Vec::with_capacity(record.files.len());
    for (index, file) in record.files.iter().enumerate() {
        if credential.as_deref() == Some(Path::new(&file.path)) {
            let identity = file.after_identity().ok_or_else(|| {
                Issue::code(ErrorCode::RecoveryRequired).at_path(file.path.clone())
            })?;
            if !fsops::verify_pinned_opaque_file(&file.path(), &file.parents, identity)? {
                return Ok(conflict_row(changed_file(file)));
            }
            plans.push((index, file, UndoFilePlan::Credential(identity)));
            continue;
        }
        let dsh_profile = if dsh_client {
            super::adapters::dsh_ids::PROFILE_NAMES
                .iter()
                .find(|profile| super::adapters::dsh::patch_path(context, profile) == file.path())
                .copied()
        } else {
            None
        };
        if dsh_credentials.as_deref() == Some(Path::new(&file.path)) {
            let Some(captured) = fsops::read_optional_captured(&file.path())? else {
                if policy == UndoPolicy::ExactOnly {
                    return Ok(conflict_row(changed_file(file)));
                }
                continue;
            };
            let baseline = recorded_baseline(file)?;
            deferred_credential = Some((index, file, captured, baseline));
            continue;
        }
        let Some(captured) = fsops::read_optional_captured(&file.path())? else {
            if policy == UndoPolicy::AllowMerge {
                // The user already removed the file; there is nothing of
                // Alloto's left in it to take out.
                if file.managed_format == ManagedFormat::Antigravity
                    && let Err(issue) = adapters::antigravity::check_undo_output(
                        None,
                        None,
                        &file.managed,
                        antigravity_env,
                    )
                {
                    return Ok(conflict_row(Some(at_file(issue, file))));
                }
                if let Some(profile) = dsh_profile {
                    profile_endpoints.push(super::dsh_restore::ProfileEndpoint {
                        profile,
                        planned: Ok(None),
                        baseline: recorded_baseline(file).and_then(|bytes| {
                            super::dsh_restore::profile_endpoint(bytes.as_deref())
                        }),
                    });
                }
                continue;
            }
            return Ok(conflict_row(changed_file(file)));
        };
        let current_hash = fsops::hash_bytes(&captured.bytes);
        let baseline = recorded_baseline(file)?;
        if file.managed_format == ManagedFormat::CodeBuddy && !is_buddy_models(file) {
            deferred_buddy_settings = Some((index, file, captured, baseline));
            continue;
        }
        let plan = match plan_config_undo(
            file,
            captured,
            current_hash,
            baseline.as_deref(),
            policy,
            &buddy_models,
        )? {
            ConfigUndoOutcome::Conflict(issue) => return Ok(conflict_row(Some(issue))),
            ConfigUndoOutcome::Plan(plan) => plan,
        };
        if file.managed_format == ManagedFormat::Antigravity
            && let UndoFilePlan::Config {
                captured, restore, ..
            } = &plan
        {
            let output = match restore {
                Restore::Exact(bytes) | Restore::Merged(bytes) => Some(bytes.as_slice()),
                Restore::Absent => None,
                Restore::Opaque => return Err(Issue::code(ErrorCode::RecoveryRequired)),
            };
            if let Err(issue) = adapters::antigravity::check_undo_output(
                Some(&captured.bytes),
                output,
                &file.managed,
                antigravity_env,
            ) {
                return Ok(conflict_row(Some(at_file(issue, file))));
            }
        }
        if file.managed_format == ManagedFormat::CodeBuddy
            && let UndoFilePlan::Config {
                captured, restore, ..
            } = &plan
        {
            let restored = match restore {
                Restore::Exact(bytes) | Restore::Merged(bytes) => Some(bytes.as_slice()),
                Restore::Absent => None,
                Restore::Opaque => return Err(Issue::code(ErrorCode::RecoveryRequired)),
            };
            buddy_models = adapters::codebuddy::ModelUndo::between(&captured.bytes, restored)?;
        }
        if let Some(profile) = dsh_profile {
            let planned = match &plan {
                UndoFilePlan::Config { restore, .. } => match restore {
                    Restore::Exact(bytes) | Restore::Merged(bytes) => {
                        super::dsh_restore::profile_endpoint(Some(bytes))
                    }
                    Restore::Absent => Ok(None),
                    Restore::Opaque => Err(Issue::code(ErrorCode::RecoveryRequired)),
                },
                UndoFilePlan::Credential(_) => Err(Issue::code(ErrorCode::RecoveryRequired)),
            };
            profile_endpoints.push(super::dsh_restore::ProfileEndpoint {
                profile,
                planned,
                baseline: super::dsh_restore::profile_endpoint(baseline.as_deref()),
            });
        }
        plans.push((index, file, plan));
    }
    if let Some((index, file, captured, baseline)) = deferred_credential {
        // Restoring an earlier DeepSeek Harness credential after a profile's endpoint
        // was changed could hand that earlier key to a different address.
        // Check the endpoints the planned undo will actually leave on both
        // profiles; an unprovable or divergent plan leaves the key untouched.
        if super::dsh_restore::skip_credential_restore(
            context,
            baseline.as_deref(),
            &profile_endpoints,
        )? {
            if policy == UndoPolicy::ExactOnly {
                return Ok(conflict_row(Some(Issue::new(
                    ErrorCode::Conflict,
                    "The endpoints for the saved key cannot be verified; nothing was changed.",
                ))));
            }
        } else {
            let current_hash = fsops::hash_bytes(&captured.bytes);
            let plan = match plan_config_undo(
                file,
                captured,
                current_hash,
                baseline.as_deref(),
                policy,
                &buddy_models,
            )? {
                ConfigUndoOutcome::Conflict(issue) => {
                    return Ok(conflict_row(Some(issue)));
                }
                ConfigUndoOutcome::Plan(plan) => plan,
            };
            plans.push((index, file, plan));
        }
    }
    if let Some((index, file, captured, baseline)) = deferred_buddy_settings {
        let current_hash = fsops::hash_bytes(&captured.bytes);
        match plan_config_undo(
            file,
            captured,
            current_hash,
            baseline.as_deref(),
            policy,
            &buddy_models,
        )? {
            ConfigUndoOutcome::Conflict(issue) => return Ok(conflict_row(Some(issue))),
            ConfigUndoOutcome::Plan(plan) => plans.push((index, file, plan)),
        }
    }
    plans.sort_by_key(|(index, _, _)| *index);

    // Check exact, merged and absent outputs together before staging either file.
    if let Some(paths) = adapters::projected_pair_paths(context) {
        let bytes_for = |path: &Path| match plans
            .iter()
            .find(|(_, file, _)| Path::new(&file.path) == path)
        {
            Some((
                _,
                _,
                UndoFilePlan::Config {
                    restore: Restore::Exact(bytes) | Restore::Merged(bytes),
                    ..
                },
            )) => Ok(Some(bytes.as_slice())),
            Some((
                _,
                _,
                UndoFilePlan::Config {
                    restore: Restore::Absent,
                    ..
                },
            ))
            | None => Ok(None),
            _ => Err(Issue::code(ErrorCode::RecoveryRequired)),
        };
        let paths = paths.each_ref().map(PathBuf::as_path);
        let bytes = [bytes_for(paths[0])?, bytes_for(paths[1])?];
        if let Err(issue) = adapters::validate_undo_pair(context, paths, bytes) {
            return Ok(conflict_row(Some(issue)));
        }
    }

    Ok(UndoPlan::Ready(plans))
}

fn commit_undo_plan(
    record: &Record,
    context: &TargetContext,
    store: &Store,
    plans: UndoFiles<'_>,
) -> Result<Row, Issue> {
    let client = context.client.clone();
    let scope = context.scope.clone();
    let credential = adapters::credential_path(context);
    let legacy = !record.is_v2();
    let mutation_id = new_mutation_id();
    let rollback_dir = if legacy {
        None
    } else {
        Some(store.prepare_rollback_dir(&context.key(), &mutation_id)?)
    };
    let displacement_parents = match &rollback_dir {
        Some(directory) => fsops::capture_directory_chain(directory)?,
        None => Vec::new(),
    };
    let mut files = Vec::new();
    let mut restores = Vec::with_capacity(plans.len());
    let mut staged: Vec<Option<fsops::StagedFile>> = Vec::with_capacity(plans.len());
    for (_, file, plan) in plans {
        if let UndoFilePlan::Credential(identity) = plan {
            files.push(FileRecord {
                path: file.path.clone(),
                private: file.private,
                existed: file.existed,
                backup: file.backup.clone(),
                before_hash: file.before_hash.clone(),
                after_hash: file.before_hash.clone(),
                after_identity: None,
                rollback_existed: true,
                rollback_backup: Some(
                    if legacy {
                        store.opaque_rollback_path(&file.path(), &mutation_id, files.len())
                    } else {
                        store.displacement_path(&context.key(), &mutation_id, "new", files.len())
                    }
                    .display()
                    .to_string(),
                ),
                rollback_hash: None,
                rollback_identity: Some(identity.to_json()),
                credential: file.credential,
                source_absent: false,
                before_identity: None,
                stage_path: None,
                stage_identity: None,
                restore_stage_path: None,
                restore_stage_identity: None,
                parents: fsops::capture_parent_chain(&file.path())?,
                backup_identity: file.backup_identity.clone(),
                rollback_backup_identity: None,
                mode: file.mode,
                baseline_mode: if legacy { None } else { file.baseline_mode },
                pre_mode: None,
                rollback_mode: None,
                after_mode: None,
                displacement_parents: if legacy {
                    Vec::new()
                } else {
                    displacement_parents.clone()
                },
                managed_format: ManagedFormat::None,
                managed: Vec::new(),
                buddy_ownership: None,
            });
            restores.push(Restore::Opaque);
            staged.push(None);
            continue;
        }
        let UndoFilePlan::Config {
            captured,
            current_hash,
            restore: restored,
        } = plan
        else {
            unreachable!("credential handled above");
        };
        let fsops::CapturedRead {
            file: _source,
            bytes: current,
            identity: current_object,
            mode: pre_mode,
        } = captured;
        let rollback = store.write_rollback(&context.key(), &mutation_id, files.len(), &current)?;
        let mut staged_file = if matches!(restored, Restore::Exact(_) | Restore::Merged(_)) {
            Some(fsops::stage_empty(&file.path(), file.private)?)
        } else {
            None
        };
        let stage_path = staged_file
            .as_ref()
            .map(|staged| staged.temp.display().to_string());
        let stage_identity = staged_file.as_ref().map(|staged| staged.object.to_json());
        let restore_stage = store.restore_stage_path(&file.path(), &mutation_id, files.len());
        let restore_stage_identity = fsops::reserve_empty(&restore_stage)?;
        // Journal the hash of the bytes this undo will actually write, not the
        // baseline hash: a field-level merge differs from the original file,
        // and recovery must recognize the completed state.
        let after_hash = match &restored {
            Restore::Exact(bytes) | Restore::Merged(bytes) => Some(fsops::hash_bytes(bytes).hex()),
            Restore::Absent => None,
            Restore::Opaque => unreachable!("handled above"),
        };
        // A v1 active record lacks a descriptor-proven baseline mode, and its
        // undo stays in the legacy sibling layout. A v2 record carries the
        // immutable original mode.
        let baseline_mode = if legacy {
            None
        } else if file.existed {
            file.baseline_mode.or(Some(0o600))
        } else {
            None
        };
        let after_mode = if legacy {
            None
        } else {
            match &restored {
                // An exact return uses the original proven mode. A later edit
                // was never covered by that proof, so the explicit product
                // assumption is that a merged file stays private.
                Restore::Exact(_) => Some(baseline_mode.unwrap_or(0o600)),
                Restore::Merged(_) => Some(0o600),
                Restore::Absent | Restore::Opaque => None,
            }
        };
        files.push(FileRecord {
            path: file.path.clone(),
            private: file.private,
            existed: file.existed,
            backup: file.backup.clone(),
            before_hash: file.before_hash.clone(),
            after_hash,
            after_identity: None,
            rollback_existed: true,
            rollback_backup: Some(rollback.display().to_string()),
            rollback_hash: Some(current_hash.hex()),
            rollback_identity: None,
            credential: file.credential,
            source_absent: false,
            before_identity: Some(current_object.to_json()),
            stage_path,
            stage_identity,
            restore_stage_path: Some(restore_stage.display().to_string()),
            restore_stage_identity: Some(restore_stage_identity.to_json()),
            parents: fsops::capture_parent_chain(&file.path())?,
            backup_identity: file.backup_identity.clone(),
            rollback_backup_identity: Some(fsops::object_identity(&rollback)?.to_json()),
            mode: None,
            baseline_mode,
            pre_mode: if legacy { None } else { Some(pre_mode) },
            rollback_mode: if legacy { None } else { Some(pre_mode) },
            after_mode,
            displacement_parents: if legacy {
                Vec::new()
            } else {
                displacement_parents.clone()
            },
            managed_format: ManagedFormat::None,
            managed: Vec::new(),
            buddy_ownership: None,
        });
        restores.push(restored);
        staged.push(staged_file.take());
    }
    let mut undo_record = Record {
        schema_version: record.schema_version,
        target_key: record.target_key.clone(),
        client_id: record.client_id.clone(),
        scope: record.scope.clone(),
        mutation_id: mutation_id.clone(),
        undo_of: Some(record.mutation_id.clone()),
        operation: "undo".to_owned(),
        status: "pending".to_owned(),
        phase: "staged".to_owned(),
        created_at: now_nanos(),
        rollback_dir: rollback_dir
            .as_ref()
            .map(|directory| directory.display().to_string()),
        files,
        opaque: record.opaque.clone(),
        wsl: None,
    };
    if let Err(issue) = store.validate_record(context, &undo_record) {
        discard_reserved_stages(&undo_record);
        return Ok(Row::new(&client, &scope, RowState::Error).with_error(issue));
    }
    if let Err(issue) = store.journal_begin(&undo_record) {
        return Ok(Row::new(&client, &scope, RowState::Error).with_error(issue));
    }
    let fill_result = (|| -> Result<(), Issue> {
        for (index, restore) in restores.iter().enumerate() {
            let (Restore::Exact(bytes) | Restore::Merged(bytes)) = restore else {
                continue;
            };
            let Some(staged_file) = staged[index].as_mut() else {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            };
            fsops::fill_staged(staged_file, bytes)?;
        }
        undo_record.phase = "written".to_owned();
        store.validate_record(context, &undo_record)?;
        store.journal_begin(&undo_record)?;
        Ok(())
    })();
    if let Err(issue) = fill_result {
        return match super::store::rollback_record(&undo_record, credential.as_deref()) {
            Ok(()) => {
                let _ = store.journal_abort(&mutation_id, &record.target_key);
                Ok(Row::new(&client, &scope, RowState::Error).with_error(issue))
            }
            Err(recovery) => Err(recovery),
        };
    }
    let result = commit_undo_transaction(&undo_record, restores, &staged);
    match result {
        Ok(()) => {
            store.finish_undo(&undo_record)?;
            for file in &undo_record.files {
                if let (Some(path), Some(identity)) = (
                    file.restore_stage_path_path(),
                    file.restore_stage_identity_value(),
                ) {
                    let _ = fsops::remove_object_if_matches(&path, identity);
                }
            }
            // `finish_undo` verified the journaled terminal state and committed
            // it; only this proven completion is marked for the UI.
            let mut row = Row::new(&client, &scope, RowState::NotConfigured);
            row.undo_completed = true;
            Ok(row)
        }
        Err(issue) => {
            // Leave ambiguous moves and already committed client files pending.
            if issue.code == ErrorCode::RecoveryRequired
                || super::store::client_files_terminal(&undo_record, credential.as_deref())?
            {
                return Ok(Row::new(&client, &scope, RowState::Error).with_error(issue));
            }
            super::store::rollback_record(&undo_record, credential.as_deref())?;
            store.journal_abort(&mutation_id, &record.target_key)?;
            Ok(Row::new(&client, &scope, RowState::Error).with_error(issue))
        }
    }
}

/// The order an undo changes files in. A file that goes away goes last: until
/// then another file may name it, and Codex does not start when the list its
/// settings name is missing.
fn undo_steps(files: &[FileRecord], restores: Vec<Restore>) -> Vec<(usize, &FileRecord, Restore)> {
    let mut steps: Vec<_> = files
        .iter()
        .zip(restores)
        .enumerate()
        .map(|(index, (file, restore))| (index, file, restore))
        .collect();
    steps.sort_by_key(|(_, _, restore)| matches!(restore, Restore::Absent));
    steps
}

fn commit_undo_transaction(
    undo_record: &Record,
    restores: Vec<Restore>,
    staged: &[Option<fsops::StagedFile>],
) -> Result<(), Issue> {
    for (index, file, restore) in undo_steps(&undo_record.files, restores) {
        fsops::verify_parent_chain(&file.parents)?;
        let restore_mode = match &restore {
            // An exact return uses the original proven mode. A later edit was
            // never covered by that proof, so the explicit product assumption
            // is that a merged file stays private.
            Restore::Exact(_) => file.baseline_mode.unwrap_or(0o600),
            Restore::Merged(_) => 0o600,
            Restore::Opaque | Restore::Absent => 0o600,
        };
        match restore {
            Restore::Opaque => {
                let Some(identity) = file.rollback_identity_value() else {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                };
                let Some(rollback) = file.rollback_backup_path() else {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                };
                fsops::retain_opaque_between(
                    &file.path(),
                    &file.parents,
                    &rollback,
                    undo_record.displacement_parents(file),
                    identity,
                )?;
            }
            Restore::Exact(bytes) | Restore::Merged(bytes) => {
                let Some(staged_file) = staged[index].as_ref() else {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                };
                if staged_file.parent_chain() != file.parents.as_slice() {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                }
                fsops::write_atomic_prepared_at(
                    &StagedWrite {
                        path: file.path(),
                        bytes,
                        private: file.private,
                        expected: file.rollback_hash_value(),
                        expected_identity: file.before_identity_value(),
                        expected_mode: file.pre_mode,
                        source_file: None,
                    },
                    staged_file,
                    &undo_record.displaced_path(file),
                    undo_record.displacement_parents(file),
                )?;
                // Exact undo returns the original descriptor-proven mode; a
                // merge of later user edits keeps the private mode. Both are
                // applied through the still-open published descriptor.
                staged_file.set_published_mode(restore_mode)?;
            }
            Restore::Absent => {
                let Some(expected) = file.rollback_hash_value() else {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                };
                fsops::preserve_owned_between(
                    &file.path(),
                    &file.parents,
                    &undo_record.displaced_path(file),
                    undo_record.displacement_parents(file),
                    expected,
                    file.before_identity_value(),
                    file.pre_mode,
                )?;
            }
        }
    }
    // Restore official auth last. This cannot be undone by copying bytes; the
    // rollback above only moves our own auth back if this step fails.
    super::store::restore_official_auth(undo_record)?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn undo_internal_at_for_test(
    selection: Selection,
    state: PathBuf,
    resolve: &impl Fn(&Target) -> Result<TargetContext, Issue>,
) -> Report {
    undo_internal_at(selection, state, resolve)
}

#[cfg(test)]
pub(crate) fn backup_inventory_in_for_test(
    state: &Path,
    resolve: impl Fn(&Record) -> Result<TargetContext, Issue>,
) -> BackupInventory {
    backup_inventory_in(state, resolve)
}

#[cfg(test)]
pub(crate) fn test_tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

#[cfg(test)]
pub(crate) fn isolated_mutation_test_tempdir() -> tempfile::TempDir {
    assert_eq!(
        std::env::var("GITHUB_ACTIONS").as_deref(),
        Ok("true"),
        "config-write tests run only in CI, never on a developer machine"
    );
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted"),
        "config-write tests run only on a disposable GitHub-hosted runner"
    );
    test_tempdir()
}

#[cfg(test)]
pub(crate) fn test_context(
    client: &str,
    home: &Path,
    state: &Path,
    platform: Platform,
) -> TargetContext {
    let mut context = TargetContext {
        client: ClientId::parse(client).expect("registry id"),
        scope: Scope::Native,
        home: home.to_path_buf(),
        state_root: state.to_path_buf(),
        platform,
        dirs: std::collections::BTreeMap::new(),
        hosted: false,
    };
    match client {
        "claude-code" => context.dirs.insert("claude-code", home.join(".claude")),
        "codex" => context.dirs.insert("codex", home.join(".codex")),
        _ => None,
    };
    context
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod dsh_tests;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod menu_tests;

#[cfg(test)]
mod zcode_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::types::{Endpoint, Model};
    use serde_json::json;

    /// Synthetic fixtures in ignored mutation tests are owner-only so the
    /// retention preflight can prove they are private when run under #31.
    pub(super) fn write_private_fixture(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// The generated stage and restore-stage names for record fixtures.
    fn test_stage_path(path: &Path) -> PathBuf {
        let name = path.file_name().unwrap().to_string_lossy();
        path.with_file_name(format!(".alloto-stage-{}-0-{name}", std::process::id()))
    }

    fn test_restore_path(store: &Store, path: &Path, mutation_id: &str, index: usize) -> PathBuf {
        store.restore_stage_path(path, mutation_id, index)
    }

    fn catalog(key: &ApiKey) -> Catalog {
        Catalog::new(
            ["alloto-model-a", "claude-model-a"]
                .map(|id| Model {
                    id: id.to_owned(),
                    name: None,
                })
                .to_vec(),
            Endpoint::production(),
            key,
        )
    }

    #[test]
    fn platform_gate_enables_native_writes_on_every_supported_host() {
        // Behavior, not a constant: macOS, Linux and Windows may mutate; the
        // shared authority opens the production window and setup CLI together.
        assert!(super::mutations_supported_on(Platform::MacOs));
        assert!(super::mutations_supported_on(Platform::Linux));
        assert!(super::mutations_supported_on(Platform::Windows));
    }

    #[test]
    fn configure_internal_at_resolves_through_the_given_context_only() {
        // The hosted route supplies its own resolver. An unsupported client is
        // rejected after that one resolution and before any lock or staging, so
        // the test proves the resolver is the only target source without
        // touching a real home or client file.
        let key = ApiKey::parse("synthetic-test-input").unwrap();
        let catalog = catalog(&key);
        let home = PathBuf::from("/runner/alloto-installed-smoke-Ab12cd/home");
        let state = paths::hosted_state_root(&home, Platform::MacOs);
        let calls = std::cell::Cell::new(0usize);
        let report = super::configure_internal_at(
            &key,
            &catalog,
            &[Target::native("cursor").expect("registered client")],
            |target| {
                calls.set(calls.get() + 1);
                TargetContext::resolve_hosted(target, &home, state.clone(), Platform::MacOs)
            },
        );
        assert_eq!(calls.get(), 1, "the supplied resolution ran exactly once");
        assert_eq!(report.results.len(), 1);
        assert_eq!(
            report.results[0]
                .error
                .as_ref()
                .expect("the unsupported client is reported")
                .code,
            ErrorCode::InvalidConfig
        );
    }

    #[test]
    fn undo_internal_at_keeps_recovery_inside_the_supplied_state() {
        // A target with no record resolves from the synthetic home and reads
        // only the supplied state root. Its setup lock must appear under that
        // root and the row must be a plain "not configured".
        let scratch = test_tempdir();
        let home = scratch.path().join("home");
        let state = scratch.path().join("state");
        let resolve_state = state.clone();
        let report = super::undo_internal_at(
            Selection::Targets(vec![
                Target::native("claude-code").expect("registered client"),
            ]),
            state.clone(),
            &|target| {
                TargetContext::resolve_hosted(target, &home, resolve_state.clone(), Platform::MacOs)
            },
        );
        assert_eq!(report.command, "undo");
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].state, RowState::NotConfigured);
        assert!(
            !report.results[0].undo_completed,
            "a target with no record is not a completed undo: {:?}",
            report.results[0]
        );
        assert!(
            state.join("locks").join("setup.lock").exists(),
            "the setup lock is created under the supplied state root"
        );
    }

    #[test]
    fn hosted_recovery_refuses_a_pending_wsl_record_before_any_path() {
        // `undo --all` recovery resolves each record before it touches the
        // store. A WSL record must fail that resolution, not inherit the
        // synthetic native home.
        let home = PathBuf::from("/runner/alloto-installed-smoke-Ab12cd/home");
        let state = paths::hosted_state_root(&home, Platform::MacOs);
        let record = Record {
            schema_version: 2,
            target_key: "codex@wsl:Ubuntu".to_owned(),
            client_id: "codex".to_owned(),
            scope: "wsl:Ubuntu".to_owned(),
            mutation_id: "0".repeat(32),
            undo_of: None,
            operation: "configure".to_owned(),
            status: "applied".to_owned(),
            phase: "applied".to_owned(),
            created_at: 0,
            rollback_dir: None,
            files: Vec::new(),
            opaque: Vec::new(),
            wsl: None,
        };
        let error = context_for_record_with(&record, &|target| {
            TargetContext::resolve_hosted(target, &home, state.clone(), Platform::MacOs)
        })
        .expect_err("a WSL record has no hosted resolution");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
    }

    #[test]
    fn public_mutation_entry_points_delegate_once_writes_are_available() {
        // This build unlocks setup writes. Every assertion stays on the pure
        // argument-validation path and resolves no target, so it never reads
        // or writes a client configuration or the real home directory.
        let key = ApiKey::parse("synthetic-test-input").unwrap();
        let catalog = catalog(&key);

        // `configure` reaches the executor instead of the disabled report, and
        // the empty selection is rejected before any target resolution.
        let report = configure(&key, &catalog, &[]);
        assert_eq!(report.command, "configure");
        assert_eq!(report.exit_code(), 1);
        assert!(report.results.is_empty());
        assert_eq!(report.error.unwrap().code, ErrorCode::InvalidConfig);

        // A catalog bound to another key is still rejected first, without
        // touching a target.
        let other = ApiKey::parse("synthetic-test-other").unwrap();
        let report = configure(&other, &catalog, &[]);
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.error.unwrap().code, ErrorCode::InvalidKey);

        // An empty target selection is a clean no-op rather than a denied write.
        let report = undo(Selection::Targets(Vec::new()));
        assert_eq!(report.command, "undo");
        assert!(report.results.is_empty());
        assert!(report.error.is_none());
        assert_eq!(report.exit_code(), 0);
    }

    fn wire<'a>(key: &'a ApiKey, catalog: &'a Catalog) -> Wire<'a> {
        Wire {
            key,
            endpoint: catalog.endpoint(),
            models: catalog.models(),
            menu: None,
        }
    }

    fn configure_plan(context: &TargetContext, key: &ApiKey) -> Plan {
        let catalog = catalog(key);
        adapters::plan(context, &wire(key, &catalog)).unwrap()
    }

    /// A plan that also replaces the credential file, as Codex once needed.
    fn credential_plan(context: &TargetContext, key: &ApiKey) -> Plan {
        let path = adapters::credential_path(context).unwrap();
        let exists = path.exists();
        let plan =
            configure_plan(context, key).write_opaque(path.clone(), key.expose().into(), true);
        if exists { plan.opaque(path) } else { plan }
    }

    /// One configured existing file in an owned `0755` client directory. Both
    /// modes travel through the private rollback directory and return exactly.
    #[cfg(unix)]
    fn existing_config_mode_round_trip(client: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let (directory, config_name, original, auth) = match client {
            "claude-code" => (
                home.join(".claude"),
                "settings.json",
                b"{\n  // keep\n  \"other\": 1\n}\n".to_vec(),
                None,
            ),
            _ => (
                home.join(".codex"),
                "config.toml",
                b"model = \"old-model\"\n".to_vec(),
                Some(b"\x00synthetic-official-auth\xff".to_vec()),
            ),
        };
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = directory.join(config_name);
        std::fs::write(&config, &original).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(mode)).unwrap();
        if let Some(bytes) = &auth {
            let path = directory.join("auth.json");
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let context = test_context(client, &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = catalog(&key);
        let row = configure_one_at(&key, &catalog, &context);
        assert!(matches!(row.state, RowState::Configured), "{row:?}");
        let record = Store::for_context(&context)
            .load_record(&context.key())
            .unwrap()
            .expect("active record");
        assert!(record.is_v2());
        assert_eq!(record.files[0].baseline_mode, Some(mode));
        assert_eq!(record.files[0].pre_mode, Some(mode));
        assert_eq!(record.files[0].rollback_mode, Some(mode));
        assert_eq!(record.files[0].after_mode, Some(0o600));
        assert_eq!(
            record.files[0]
                .displacement_parents
                .last()
                .map(|last| last.path.as_str()),
            record.rollback_dir.as_deref()
        );
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o755,
            "configure must never chmod a client directory"
        );
        assert_eq!(
            std::fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o600,
            "configure publishes owner-only"
        );
        let live = std::fs::read_to_string(&config).unwrap();
        if client == "claude-code" {
            assert!(live.contains("sk-test"), "{live}");
        } else {
            assert!(live.contains("model_provider = \"alloto\""), "{live}");
        }
        assert!(live.contains("alloto"), "{live}");

        let directory_state = record.rollback_dir.as_ref().expect("v2 rollback dir");
        assert_eq!(
            std::fs::metadata(directory_state)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "displacements live in an owner-only directory"
        );
        let forward = Path::new(directory_state).join("forward-0");
        assert_eq!(std::fs::read(&forward).unwrap(), original);
        assert_eq!(
            std::fs::metadata(&forward).unwrap().permissions().mode() & 0o777,
            mode,
            "the retained original keeps its exact mode"
        );
        if let Some(expected) = &auth {
            assert_eq!(
                &std::fs::read(directory.join("auth.json")).unwrap(),
                expected,
                "the sign-in is left alone"
            );
        }
        let public: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".alloto-"))
            .collect();
        assert!(
            public.is_empty(),
            "no displacement or stage is left in the client directory: {public:?}"
        );

        let undo = undo_one_with_context(&record, &context);
        assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
        assert_eq!(std::fs::read(&config).unwrap(), original);
        assert_eq!(
            std::fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            mode,
            "exact undo returns the original proven mode"
        );
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o755
        );
        if auth.is_some() {
            let auth_path = directory.join("auth.json");
            assert_eq!(
                std::fs::read(&auth_path).unwrap(),
                b"\x00synthetic-official-auth\xff"
            );
            assert_eq!(
                std::fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(!Path::new(directory_state).join("official-0").exists());
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn claude_code_existing_0644_config_in_0755_directory_round_trips() {
        existing_config_mode_round_trip("claude-code", 0o644);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn claude_code_existing_0600_config_in_0755_directory_round_trips() {
        existing_config_mode_round_trip("claude-code", 0o600);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn codex_existing_0644_config_in_0755_directory_round_trips() {
        existing_config_mode_round_trip("codex", 0o644);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn codex_existing_0600_config_in_0755_directory_round_trips() {
        existing_config_mode_round_trip("codex", 0o600);
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn configure_and_undo_claude_code_preserves_other_keys() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        write_private_fixture(
            &home.join(".claude/settings.json"),
            b"{\n  // keep\n  \"env\": {\"KEEP\": \"yes\"},\n  \"other\": 1\n}\n",
        );
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let plan = configure_plan(&context, &key);
        let record = execute_plan(&context, plan).unwrap();
        assert!(record.is_applied());
        let text = std::fs::read_to_string(home.join(".claude/settings.json")).unwrap();
        assert!(text.contains("// keep"));
        assert!(text.contains("KEEP"));
        assert!(text.contains("sk-test"));
        assert!(text.contains("api.alloto.ai"));
        let undo = undo_one_with_context(&record, &context);
        assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
        let restored = std::fs::read_to_string(home.join(".claude/settings.json")).unwrap();
        assert!(!restored.contains("sk-test"));
        assert!(restored.contains("KEEP"));
        assert!(restored.contains("// keep"));
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn undo_preserves_later_user_edits_and_only_reverts_managed_settings() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        write_private_fixture(&home.join(".claude/settings.json"), b"{}\n");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let plan = configure_plan(&context, &key);
        let record = execute_plan(&context, plan).unwrap();

        // The user edits an unrelated setting after Alloto wrote the file.
        let path = home.join(".claude/settings.json");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("ANTHROPIC_BASE_URL"),
            "configure must add the env object to a fixture without one: {text}"
        );
        let mut doc = crate::setup::jsonc::Doc::parse(&text).unwrap();
        // The fixture has no editor object; create the container first rather
        // than changing the lossless parser to invent parents.
        doc.set(&["editor"], &json!({})).unwrap();
        doc.set(&["editor", "fontSize"], &json!(14)).unwrap();
        std::fs::write(&path, doc.source()).unwrap();

        let undo = undo_one_with_context(&record, &context);
        assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
        let restored = std::fs::read_to_string(&path).unwrap();
        assert!(restored.contains("\"fontSize\": 14"), "{restored}");
        assert!(!restored.contains("sk-test"));
        assert!(!restored.contains("ANTHROPIC_BASE_URL"));
        assert!(!restored.contains("ALLOTO_MANAGED"));
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn undo_keeps_an_address_someone_else_set() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let path = home.join(".claude/settings.json");
        write_private_fixture(&path, b"{}\n");
        let context = test_context(
            "claude-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        write_client(&context, "sk-test");
        edit(&path, Endpoint::PRODUCTION, "https://elsewhere.example");

        undo_client(&context);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("https://elsewhere.example"), "{text}");
        assert!(!text.contains("sk-test"), "{text}");
    }

    /// The real write route, which must end with the client connected.
    fn write_client(context: &TargetContext, key: &str) -> Record {
        let key = ApiKey::parse(key).unwrap();
        let row = configure_one_at(&key, &catalog(&key), context);
        assert!(matches!(row.state, RowState::Configured), "{row:?}");
        assert!(client_file_in(context).unwrap().points_at_alloto);
        Store::for_context(context)
            .load_record(&context.key())
            .unwrap()
            .expect("active record")
    }

    /// The real undo route, which must end with no active record.
    fn undo_client(context: &TargetContext) {
        let target = Target::new(context.client.clone(), context.scope.clone());
        let report = undo_internal_at(
            Selection::Targets(vec![target]),
            context.state_root.clone(),
            &|_| Ok(context.clone()),
        );
        let row = &report.results[0];
        assert!(matches!(row.state, RowState::NotConfigured), "{row:?}");
        assert!(row.error.is_none(), "{row:?}");
        let store = Store::for_context(context);
        assert!(store.load_record(&context.key()).unwrap().is_none());
        assert!(!client_file_in(context).unwrap().points_at_alloto);
    }

    /// Save a file the way clients do: a new file moved over the old one.
    fn edit(path: &Path, from: &str, to: &str) {
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.contains(from), "{text}");
        let next = path.with_extension("next");
        write_private_fixture(&next, text.replace(from, to).as_bytes());
        std::fs::rename(next, path).unwrap();
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_client_may_save_its_own_file_between_writes() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let config = home.join(".codex/config.toml");
        write_private_fixture(&config, b"model = \"gpt-5\"\n");
        let context = test_context("codex", &home, &temp.path().join("state"), Platform::MacOs);
        write_client(&context, "sk-first");

        // Codex saves the model picked in its menu and the folders it trusts.
        edit(&config, "alloto-model-a", "alloto-model-b");
        let text = std::fs::read_to_string(&config).unwrap();
        let trusted = "\n[projects.\"/work\"]\ntrust_level = \"trusted\"\n";
        write_private_fixture(&config, format!("{text}{trusted}").as_bytes());
        assert!(client_file_in(&context).unwrap().points_at_alloto);
        let store = Store::for_context(&context);
        let row = status_row(&context, &store);
        assert!(matches!(row.state, RowState::Configured), "{row:?}");
        assert!(row.can_undo);

        write_client(&context, "sk-second");
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(
            text.contains("alloto-model-a") && text.contains("/work"),
            "{text}"
        );

        undo_client(&context);
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(
            text.contains("model = \"gpt-5\"") && text.contains("/work"),
            "{text}"
        );
        assert!(!text.contains("alloto"), "{text}");
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_newer_official_sign_in_is_kept() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let auth = home.join(".codex/auth.json");
        write_private_fixture(&auth, b"first sign-in");
        let context = test_context("codex", &home, &temp.path().join("state"), Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let record = execute_plan(&context, credential_plan(&context, &key)).unwrap();

        // The user signs in again: Codex replaces Alloto's file.
        std::fs::remove_file(&auth).unwrap();
        write_private_fixture(&auth, b"second sign-in");
        assert!(!client_file_in(&context).unwrap().points_at_alloto);
        undo_client(&context);
        assert_eq!(std::fs::read(&auth).unwrap(), b"second sign-in");
        assert_eq!(
            std::fs::read(record.opaque[0].backup_path()).unwrap(),
            b"first sign-in"
        );
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn undo_after_signing_out_brings_the_official_sign_in_back() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let auth = home.join(".codex/auth.json");
        write_private_fixture(&auth, b"official");
        let context = test_context("codex", &home, &temp.path().join("state"), Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        execute_plan(&context, credential_plan(&context, &key)).unwrap();
        std::fs::remove_file(&auth).unwrap();
        std::fs::remove_file(home.join(".codex/config.toml")).unwrap();
        undo_client(&context);
        assert_eq!(std::fs::read(&auth).unwrap(), b"official");
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_removed_client_folder_does_not_block_a_write_or_an_undo() {
        for client in ["claude-code", "codex", "opencode"] {
            let temp = isolated_mutation_test_tempdir();
            let home = temp.path().join("home");
            let context = test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
            let folder = adapters::config_path(&context)
                .unwrap()
                .parent()
                .unwrap()
                .to_path_buf();
            write_private_fixture(&folder.join("history"), b"");
            write_client(&context, "sk-test");
            std::fs::remove_dir_all(&folder).unwrap();
            write_private_fixture(&folder.join("history"), b"");
            write_client(&context, "sk-test");
            std::fs::remove_dir_all(&folder).unwrap();
            write_private_fixture(&folder.join("history"), b"");
            undo_client(&context);
        }
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn undo_and_a_new_write_survive_new_disk_numbers_after_a_restart() {
        fn renumber(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    for (name, value) in map {
                        match value.as_u64().filter(|_| name == "device") {
                            Some(device) => *value = (device + 1000).into(),
                            None => renumber(value),
                        }
                    }
                }
                serde_json::Value::Array(items) => items.iter_mut().for_each(renumber),
                _ => {}
            }
        }
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let auth = home.join(".codex/auth.json");
        write_private_fixture(&auth, b"official");
        let context = test_context("codex", &home, &temp.path().join("state"), Platform::MacOs);
        let record = Store::for_context(&context).record_path(&context.key());
        let restart = || {
            let mut saved = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
            renumber(&mut saved);
            write_private_fixture(&record, saved.to_string().as_bytes());
        };
        write_client(&context, "sk-test");
        restart();
        let store = Store::for_context(&context);
        let row = status_row(&context, &store);
        assert!(matches!(row.state, RowState::Configured), "{row:?}");
        let saved = store.load_record(&context.key()).unwrap().unwrap();
        assert!(store.verify_eligible_baseline(&saved).unwrap());
        write_client(&context, "sk-test");
        restart();
        undo_client(&context);
        assert_eq!(std::fs::read(&auth).unwrap(), b"official");
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_credential_file_is_moved_without_reading_it() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        write_private_fixture(&home.join(".codex/auth.json"), b"\x00official-bytes\xff");
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let record = execute_plan(&context, credential_plan(&context, &key)).unwrap();
        assert_eq!(record.opaque.len(), 1);
        // Status/reconfigure must inspect the retained official auth through
        // its private rollback chain, not the live client directory.
        let status = status_row(&context, &Store::for_context(&context));
        assert!(matches!(status.state, RowState::Configured), "{status:?}");
        let auth_record = record
            .files
            .iter()
            .find(|file| file.path.ends_with("auth.json"))
            .expect("auth file record");
        assert!(auth_record.after_identity.is_some());
        assert!(auth_record.after_hash.is_none());
        assert!(auth_record.backup.is_none());
        let auth = std::fs::read_to_string(home.join(".codex/auth.json")).unwrap();
        assert!(auth.contains("sk-test"));
        let undo = undo_one_with_context(&record, &context);
        assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
        assert_eq!(
            std::fs::read(home.join(".codex/auth.json")).unwrap(),
            b"\x00official-bytes\xff"
        );
    }

    #[test]
    #[ignore = "writes synthetic files; requires independently proven OS-level isolation"]
    fn a_second_write_keeps_the_original_credential_file() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        write_private_fixture(&home.join(".codex/auth.json"), b"official-auth");
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        execute_plan(&context, credential_plan(&context, &key)).unwrap();
        let record = execute_plan(&context, credential_plan(&context, &key)).unwrap();
        let undo = undo_one_with_context(&record, &context);
        assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
        assert_eq!(
            std::fs::read(home.join(".codex/auth.json")).unwrap(),
            b"official-auth"
        );
        let displaced = record
            .files
            .iter()
            .find_map(|file| {
                file.rollback_identity_value()
                    .zip(file.rollback_backup_path())
            })
            .expect("displaced Alloto credential");
        assert!(fsops::identity_matches(&displaced.1, displaced.0).unwrap());
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_second_write_does_not_invent_a_credential_file() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        execute_plan(&context, credential_plan(&context, &key)).unwrap();
        let record = execute_plan(&context, credential_plan(&context, &key)).unwrap();
        assert!(
            record.opaque.is_empty(),
            "Alloto's own auth must not be recorded as official auth"
        );
        let undo = undo_one_with_context(&record, &context);
        assert!(matches!(undo.state, RowState::NotConfigured), "{undo:?}");
        assert!(!home.join(".codex/auth.json").exists());
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_new_credential_file_is_owner_private() {
        use std::os::unix::fs::PermissionsExt;
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        execute_plan(&context, credential_plan(&context, &key)).unwrap();
        let mode = std::fs::metadata(home.join(".codex/auth.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn recovery_finalizes_only_the_fully_written_state() {
        let temp = isolated_mutation_test_tempdir();
        let state = temp.path().join("state");
        let context = test_context("claude-code", temp.path(), &state, Platform::MacOs);
        let file = temp.path().join(".claude/settings.json");
        std::fs::create_dir(file.parent().unwrap()).unwrap();
        let after_bytes = b"after";
        std::fs::write(&file, after_bytes).unwrap();
        let store = Store::new(&state);
        store.ensure_dirs().unwrap();
        let after = fsops::hash_bytes(after_bytes);
        let record = pending_record(&context, &file, Some(b"before"), after);
        store.journal_begin(&record).unwrap();
        Store::new(&state).recover_target(&context).unwrap();
        let saved = Store::new(&state)
            .load_record(&context.key())
            .unwrap()
            .expect("record");
        assert!(saved.is_applied());
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn recovery_aborts_when_nothing_was_written() {
        let temp = isolated_mutation_test_tempdir();
        let state = temp.path().join("state");
        let context = test_context("claude-code", temp.path(), &state, Platform::MacOs);
        let file = temp.path().join(".claude/settings.json");
        std::fs::create_dir(file.parent().unwrap()).unwrap();
        let before = b"before";
        std::fs::write(&file, before).unwrap();
        let store = Store::new(&state);
        store.ensure_dirs().unwrap();
        let record = pending_record(&context, &file, Some(before), fsops::hash_bytes(b"after"));
        store.journal_begin(&record).unwrap();
        Store::new(&state).recover_target(&context).unwrap();
        assert!(
            Store::new(&state)
                .load_record(&context.key())
                .unwrap()
                .is_none()
        );
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn recovery_refuses_an_unknown_partial_state() {
        let temp = isolated_mutation_test_tempdir();
        let state = temp.path().join("state");
        let context = test_context("claude-code", temp.path(), &state, Platform::MacOs);
        let file = temp.path().join(".claude/settings.json");
        std::fs::create_dir(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"someone-else").unwrap();
        let store = Store::new(&state);
        store.ensure_dirs().unwrap();
        let record = pending_record(
            &context,
            &file,
            Some(b"before"),
            fsops::hash_bytes(b"after"),
        );
        store.journal_begin(&record).unwrap();
        let error = Store::new(&state).recover_target(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(&file).unwrap(), b"someone-else");
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn recovery_finalizes_a_merged_undo_with_its_actual_hash() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        write_private_fixture(&home.join(".claude/settings.json"), b"{}\n");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let plan = configure_plan(&context, &key);
        let configured = execute_plan(&context, plan).unwrap();
        let store = Store::for_context(&context);
        let path = home.join(".claude/settings.json");

        // A later unrelated edit, then exactly the bytes undo would write.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("ANTHROPIC_BASE_URL"),
            "configure must add the env object to a fixture without one: {text}"
        );
        let mut doc = crate::setup::jsonc::Doc::parse(&text).unwrap();
        doc.set(&["editor"], &json!({})).unwrap();
        doc.set(&["editor", "fontSize"], &json!(16)).unwrap();
        std::fs::write(&path, doc.source()).unwrap();
        let current = std::fs::read(&path).unwrap();
        let original = std::fs::read(
            configured.files[0]
                .backup
                .as_ref()
                .expect("baseline")
                .as_str(),
        )
        .unwrap();
        let merged = adapters::restore(
            configured.files[0].managed_format,
            &current,
            Some(&original),
            &configured.files[0].managed,
        )
        .unwrap();
        let mutation_id = new_mutation_id();
        let rollback = store
            .write_rollback(&context.key(), &mutation_id, 0, &current)
            .unwrap();
        let undo = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id: mutation_id.clone(),
            undo_of: Some(configured.mutation_id.clone()),
            operation: "undo".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            created_at: now_nanos(),
            rollback_dir: None,
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: true,
                backup: configured.files[0].backup.clone(),
                before_hash: configured.files[0].before_hash.clone(),
                after_hash: Some(fsops::hash_bytes(&merged).hex()),
                after_identity: None,
                rollback_existed: true,
                rollback_backup: Some(rollback.display().to_string()),
                rollback_hash: Some(fsops::hash_bytes(&current).hex()),
                rollback_identity: None,
                before_identity: Some(fsops::object_identity(&path).unwrap().to_json()),
                stage_path: Some(test_stage_path(&path).display().to_string()),
                stage_identity: Some(fsops::object_identity(&path).unwrap().to_json()),
                credential: false,
                source_absent: false,
                restore_stage_path: Some(
                    test_restore_path(&store, &path, &mutation_id, 0)
                        .display()
                        .to_string(),
                ),
                restore_stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 19,
                        inode: 20,
                    }
                    .to_json(),
                ),
                parents: fsops::capture_parent_chain(&path).unwrap(),
                backup_identity: configured.files[0].backup_identity.clone(),
                rollback_backup_identity: Some(
                    fsops::object_identity(&rollback).unwrap().to_json(),
                ),
                mode: None,
                managed_format: ManagedFormat::None,
                managed: Vec::new(),
                ..Default::default()
            }],
            opaque: Vec::new(),
            wsl: None,
        };
        assert_ne!(undo.files[0].after_hash, undo.files[0].before_hash);
        store.journal_begin(&undo).unwrap();
        // Crash after the merged bytes were written but before the archive.
        std::fs::write(&path, &merged).unwrap();
        store.recover_target(&context).unwrap();
        assert!(
            store.load_record(&context.key()).unwrap().is_none(),
            "the completed undo must be archived, not rolled back"
        );
        assert_eq!(std::fs::read(&path).unwrap(), merged);
        assert!(
            std::fs::read_to_string(store.journal_path())
                .unwrap()
                .lines()
                .last()
                .unwrap()
                .contains("\"phase\":\"commit\"")
        );
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn recovery_rolls_back_an_undo_that_did_not_write_its_files() {
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        write_private_fixture(&home.join(".claude/settings.json"), b"{}\n");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let plan = configure_plan(&context, &key);
        let configured = execute_plan(&context, plan).unwrap();
        let store = Store::for_context(&context);
        let path = home.join(".claude/settings.json");
        let current = std::fs::read(&path).unwrap();
        let mutation_id = new_mutation_id();
        let rollback = store
            .write_rollback(&context.key(), &mutation_id, 0, &current)
            .unwrap();
        let undo = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id: mutation_id.clone(),
            undo_of: Some(configured.mutation_id.clone()),
            operation: "undo".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            created_at: now_nanos(),
            rollback_dir: None,
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: true,
                backup: configured.files[0].backup.clone(),
                before_hash: configured.files[0].before_hash.clone(),
                after_hash: Some(fsops::hash_bytes(b"merged but never written").hex()),
                after_identity: None,
                rollback_existed: true,
                rollback_backup: Some(rollback.display().to_string()),
                rollback_hash: Some(fsops::hash_bytes(&current).hex()),
                rollback_identity: None,
                before_identity: Some(fsops::object_identity(&path).unwrap().to_json()),
                stage_path: Some(test_stage_path(&path).display().to_string()),
                stage_identity: Some(fsops::object_identity(&path).unwrap().to_json()),
                credential: false,
                source_absent: false,
                restore_stage_path: Some(
                    test_restore_path(&store, &path, &mutation_id, 0)
                        .display()
                        .to_string(),
                ),
                restore_stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 19,
                        inode: 20,
                    }
                    .to_json(),
                ),
                parents: fsops::capture_parent_chain(&path).unwrap(),
                backup_identity: configured.files[0].backup_identity.clone(),
                rollback_backup_identity: Some(
                    fsops::object_identity(&rollback).unwrap().to_json(),
                ),
                mode: None,
                managed_format: ManagedFormat::None,
                managed: Vec::new(),
                ..Default::default()
            }],
            opaque: Vec::new(),
            wsl: None,
        };
        store.journal_begin(&undo).unwrap();
        store.recover_target(&context).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            current,
            "a partial undo must leave the applied configuration intact"
        );
        assert!(
            store
                .load_record(&context.key())
                .unwrap()
                .is_some_and(|record| record.is_applied())
        );
    }

    #[test]
    #[ignore = "writes synthetic files; requires independently proven OS-level isolation"]
    fn recovery_restores_bytes_displaced_before_a_crash() {
        let temp = isolated_mutation_test_tempdir();
        let state = temp.path().join("state");
        let context = test_context("claude-code", temp.path(), &state, Platform::MacOs);
        let file = temp.path().join(".claude/settings.json");
        let _lock = super::super::lock::SetupLock::acquire(&state, [file.clone()]).unwrap();
        std::fs::create_dir(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"before").unwrap();
        let store = Store::new(&state);
        store.ensure_dirs().unwrap();
        let record = pending_record(
            &context,
            &file,
            Some(b"before"),
            fsops::hash_bytes(b"after"),
        );
        store.journal_begin(&record).unwrap();
        // Simulate a crash after displacing the file, before placing the new
        // bytes: the target name is gone and the previous bytes are preserved
        // beside it under a displacement name.
        let displaced = record.displaced_path(&record.files[0]);
        std::fs::rename(&file, &displaced).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set_mode = |path, mode| {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
            };
            set_mode(file.parent().unwrap(), 0o700);
            set_mode(&displaced, 0o644);
            assert_eq!(
                store.recover_target(&context).unwrap_err().code,
                ErrorCode::UnsafePath
            );
            assert!(!file.exists());
            assert_eq!(std::fs::read(&displaced).unwrap(), b"before");
            set_mode(&displaced, 0o600);
        }
        Store::new(&state).recover_target(&context).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"before");
        assert!(!displaced.exists());
        assert!(
            Store::new(&state)
                .load_record(&context.key())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[ignore = "writes synthetic files; requires independently proven OS-level isolation"]
    fn recovery_drops_only_an_incomplete_trailing_append() {
        let temp = isolated_mutation_test_tempdir();
        let state = temp.path().join("state");
        let context = test_context("claude-code", temp.path(), &state, Platform::MacOs);
        let _lock = super::super::lock::SetupLock::acquire(&state, []).unwrap();
        let store = Store::new(&state);
        store.ensure_dirs().unwrap();
        let good =
            "{\"mutation_id\":\"m1\",\"target_key\":\"claude-code@native\",\"phase\":\"commit\"}\n";
        let mut bytes = good.as_bytes().to_vec();
        bytes.extend_from_slice(b"{\"mutation_id\":\"m2\",\"tar");
        std::fs::write(store.journal_path(), &bytes).unwrap();
        store.recover_target(&context).unwrap();
        let repaired = std::fs::read(store.journal_path()).unwrap();
        assert_eq!(repaired, good.as_bytes());
        store
            .journal_commit("m3", "claude-code@native")
            .expect("appends on a record boundary");
        store.recover_target(&context).unwrap();
        let journal = std::fs::read_to_string(store.journal_path()).unwrap();
        assert!(journal.starts_with(good));
        assert_eq!(journal.lines().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_symlinked_config_file_is_rejected_without_touching_outside_bytes() {
        use std::os::unix::fs::symlink;
        let temp = isolated_mutation_test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let outside = temp.path().join("outside.json");
        std::fs::write(&outside, b"outside").unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        symlink(&outside, home.join(".claude/settings.json")).unwrap();
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = catalog(&key);
        let error = match adapters::plan(&context, &wire(&key, &catalog)) {
            Ok(_) => panic!("a symlinked config must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
    }

    #[test]
    #[ignore = "writes client configuration; runs only with proven OS-level isolation"]
    fn a_wsl_target_is_a_structured_error_without_native_fallback() {
        let _temp = isolated_mutation_test_tempdir();
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = catalog(&key);
        let target = Target::wsl("claude-code", "Ubuntu-22.04").unwrap();
        let report = configure_internal(&key, &catalog, &[target]);
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].state, RowState::Error);
        assert_eq!(
            report.results[0].error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::UnsupportedReplace)
        );
    }

    fn managed(path: &str, value: &str) -> super::super::store::ManagedField {
        super::super::store::ManagedField {
            path: path.to_owned(),
            value_hash: super::super::store::managed_value_hash(value),
        }
    }

    #[test]
    fn undo_decision_restores_applied_bytes_exactly_or_field_by_field() {
        let baseline = b"{\"env\":{}}\n";
        let applied = fsops::hash_bytes(b"{\"env\":{\"K\":\"v\"}}\n");
        let before = fsops::hash_bytes(baseline);
        let fields = [managed("env.K", "v")];

        // Untouched applied file: exact baseline bytes.
        let restored = decide_restore(
            Some(applied),
            Some(before),
            applied,
            b"{\"env\":{\"K\":\"v\"}}\n",
            Some(baseline),
            ManagedFormat::Jsonc,
            &fields,
        )
        .unwrap();
        assert_eq!(restored, Restore::Exact(baseline.to_vec()));

        // Already restored by the user: idempotent.
        let restored = decide_restore(
            Some(applied),
            Some(before),
            before,
            baseline,
            Some(baseline),
            ManagedFormat::Jsonc,
            &fields,
        )
        .unwrap();
        assert_eq!(restored, Restore::Exact(baseline.to_vec()));

        // A file Alloto created: untouched undo removes it.
        let applied_only = fsops::hash_bytes(b"{\"env\":{\"K\":\"v\"}}\n");
        let restored = decide_restore(
            Some(applied_only),
            None,
            applied_only,
            b"{\"env\":{\"K\":\"v\"}}\n",
            None,
            ManagedFormat::Jsonc,
            &fields,
        )
        .unwrap();
        assert_eq!(restored, Restore::Absent);

        // Later unrelated user edit: field-level merge keeps it.
        let current = b"{\"env\":{\"K\":\"v\"},\"editor\":1}\n";
        let restored = decide_restore(
            Some(applied),
            Some(before),
            fsops::hash_bytes(current),
            current,
            Some(baseline),
            ManagedFormat::Jsonc,
            &fields,
        )
        .unwrap();
        match restored {
            Restore::Merged(bytes) => {
                let text = String::from_utf8(bytes).unwrap();
                assert!(text.contains("\"editor\":1"), "{text}");
                assert!(!text.contains("\"K\""), "{text}");
            }
            other => panic!("expected merged bytes, got {other:?}"),
        }

        // Another value in Alloto's place belongs to whoever set it.
        let changed = b"{\"env\":{\"K\":\"other\"}}\n";
        let restored = decide_restore(
            Some(applied),
            Some(before),
            fsops::hash_bytes(changed),
            changed,
            Some(baseline),
            ManagedFormat::Jsonc,
            &fields,
        )
        .unwrap();
        assert_eq!(restored, Restore::Merged(changed.to_vec()));
    }

    #[test]
    fn unsupported_targets_never_discard_earlier_rows() {
        // Both targets fail before any state is touched, so this is a
        // read-only regression: the first row must survive the second target's
        // scope error instead of being replaced by a top-level failure.
        let report = undo_internal(Selection::Targets(vec![
            Target::native("cursor").unwrap(),
            Target::wsl("codex", "Ubuntu-22.04").unwrap(),
        ]));
        assert!(report.error.is_none());
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.results[0].client_id, "cursor");
        assert_eq!(report.results[0].scope, "native");
        assert_eq!(report.results[0].state, RowState::Error);
        assert_eq!(report.results[1].client_id, "codex");
        assert_eq!(report.results[1].scope, "wsl:Ubuntu-22.04");
        assert_eq!(
            report.results[1].error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::UnsupportedReplace)
        );
        assert_eq!(report.exit_code(), 1);

        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = catalog(&key);
        let report = configure_internal(
            &key,
            &catalog,
            &[
                Target::native("cursor").unwrap(),
                Target::wsl("claude-code", "Ubuntu-22.04").unwrap(),
            ],
        );
        assert!(report.error.is_none());
        assert_eq!(report.results.len(), 2);
        assert_eq!(report.results[1].scope, "wsl:Ubuntu-22.04");
        assert_eq!(
            report.results[1].error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::UnsupportedReplace)
        );
    }

    #[test]
    fn recovery_only_failures_keep_their_client_and_scope() {
        let row = recovery_only_row(
            "codex@wsl:Ubuntu-22.04",
            Issue::code(ErrorCode::RecoveryRequired),
        );
        assert_eq!(row.client_id, "codex");
        assert_eq!(row.scope, "wsl:Ubuntu-22.04");
        assert_eq!(row.state, RowState::Error);
        assert_eq!(
            row.error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::RecoveryRequired)
        );

        // A malformed key still produces one redacted row rather than a panic.
        let row = recovery_only_row("not-a-key", Issue::code(ErrorCode::RecoveryRequired));
        assert_eq!(row.state, RowState::Error);
    }

    #[test]
    fn configure_rejects_a_catalog_for_another_key() {
        let first = ApiKey::parse("sk-first").unwrap();
        let second = ApiKey::parse("sk-second").unwrap();
        let catalog = catalog(&first);
        let report =
            configure_internal(&second, &catalog, &[Target::native("claude-code").unwrap()]);
        assert_eq!(report.exit_code(), 1);
        assert!(report.results.is_empty());
        assert_eq!(
            report.error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::InvalidKey)
        );
    }

    #[test]
    fn status_json_never_contains_a_key_or_a_file_body() {
        let report = Report::with_results("status", Vec::new());
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"schema_version\":1"));
        assert!(!json.contains("sk-"));
    }

    fn pending_record(
        context: &TargetContext,
        path: &Path,
        before: Option<&[u8]>,
        after: fsops::ContentHash,
    ) -> Record {
        let store = Store::for_context(context);
        let mutation_id = new_mutation_id();
        let baseline = before.map(|bytes| {
            store
                .write_baseline(&context.key(), &mutation_id, 0, bytes)
                .unwrap()
        });
        let baseline_identity = baseline
            .as_ref()
            .map(|path| fsops::object_identity(path).unwrap().to_json());
        let baseline = baseline.map(|path| path.display().to_string());
        let rollback_backup = before.map(|bytes| {
            store
                .write_rollback(&context.key(), &mutation_id, 0, bytes)
                .unwrap()
        });
        let rollback_backup_identity = rollback_backup
            .as_ref()
            .map(|path| fsops::object_identity(path).unwrap().to_json());
        let rollback_backup = rollback_backup.map(|path| path.display().to_string());
        let before_identity = before.map(|_| fsops::object_identity(path).unwrap().to_json());
        let source_absent = before.is_none();
        let (restore_stage_path, restore_stage_identity) = if before.is_some() {
            let restore = test_restore_path(&store, path, &mutation_id, 0);
            let identity = fsops::reserve_empty(&restore).unwrap();
            (
                Some(restore.display().to_string()),
                Some(identity.to_json()),
            )
        } else {
            (None, None)
        };
        Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: context.client.as_str().to_owned(),
            scope: "native".to_owned(),
            mutation_id,
            undo_of: None,
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            created_at: now_nanos(),
            rollback_dir: None,
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: before.is_some(),
                backup: baseline,
                before_hash: before.map(|bytes| fsops::hash_bytes(bytes).hex()),
                after_hash: Some(after.hex()),
                after_identity: None,
                rollback_existed: before.is_some(),
                rollback_backup,
                rollback_hash: before.map(|bytes| fsops::hash_bytes(bytes).hex()),
                rollback_identity: None,
                credential: false,
                source_absent,
                before_identity,
                stage_path: Some(test_stage_path(path).display().to_string()),
                stage_identity: Some(fsops::object_identity(path).unwrap().to_json()),
                restore_stage_path,
                restore_stage_identity,
                parents: fsops::capture_parent_chain(path).unwrap(),
                backup_identity: baseline_identity,
                rollback_backup_identity,
                mode: None,
                managed_format: ManagedFormat::None,
                managed: Vec::new(),
                ..Default::default()
            }],
            opaque: Vec::new(),
            wsl: None,
        }
    }

    #[test]
    fn the_support_policy_is_pure_and_structured() {
        for client in adapters::IMPLEMENTED {
            assert!(
                supported(&Target::native(client).expect("registry id")).is_ok(),
                "{client} should be supported natively"
            );
        }

        let unimplemented =
            supported(&Target::native("cursor").expect("registry id")).expect_err("no adapter");
        assert_eq!(unimplemented.code, ErrorCode::InvalidConfig);
        assert_eq!(unimplemented.message, "This client is not supported yet.");

        // A WSL scope is its own scope: the settled command-line client list
        // is accepted without ever falling back to the native target, while a
        // client outside that list is refused as not supported.
        assert!(supported(&Target::wsl("codex", "Ubuntu").expect("valid target")).is_ok());
        for excluded in [
            "claude-desktop",
            super::super::DSH_CLIENT_ID,
            "workbuddy",
            "zed",
            "cursor",
        ] {
            let error = supported(&Target::wsl(excluded, "Ubuntu").expect("scope is valid"))
                .expect_err("excluded WSL client");
            assert_eq!(error.code, ErrorCode::InvalidConfig, "{excluded}");
        }
        // A WSL name is still validated as one safe component before policy.
        assert_eq!(
            Target::wsl("codex", "bad/name")
                .expect_err("unsafe name")
                .code,
            ErrorCode::UnsafePath
        );
        // Every settled command-line client is routed through the operation's
        // injected read view; a world whose protective delegates are not wired
        // still fails closed through the defaulted trait methods.
        for client in [
            "antigravity",
            "grok-build",
            "goose",
            "openclaw",
            "claude-code",
            "codex",
        ] {
            assert!(adapters::wsl_view_ready(client), "{client}");
            assert!(
                supported(&Target::wsl(client, "Ubuntu").expect("scope is valid")).is_ok(),
                "{client}"
            );
        }
    }

    // --- D4: exact backup inventory and selected restore ------------------

    #[cfg(windows)]
    #[test]
    fn windows_public_exact_restore_refuses_unresolvable_targets_before_locking() {
        const CHILD: &str = "ALLOTO_TEST_WINDOWS_EXACT_RESTORE_CHILD";
        const CHECKED: &str = "checked native and WSL exact restore";
        const INVALID_OVERRIDE: &str = "relative-codex-dir";
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(std::env::var("CODEX_HOME").as_deref(), Ok(INVALID_OVERRIDE));
            for (target, expected_scope, expected_code) in [
                (
                    Target::native("claude-code").unwrap(),
                    "native",
                    ErrorCode::UnsafePath,
                ),
                (
                    Target::wsl("claude-code", "Ubuntu").unwrap(),
                    "wsl:Ubuntu",
                    ErrorCode::UnsupportedReplace,
                ),
            ] {
                let report = crate::setup::restore_selected(&[BackupRef {
                    mutation_id: "synthetic-generation".to_owned(),
                    target,
                }]);
                assert_eq!(report.command, "undo");
                assert_eq!(report.exit_code(), 1);
                assert!(report.error.is_none(), "row errors: {report:?}");
                assert_eq!(report.results.len(), 1, "no target or fallback: {report:?}");
                let row = &report.results[0];
                assert_eq!(row.scope, expected_scope);
                assert_eq!(row.state, RowState::Error);
                assert_eq!(
                    row.error.as_ref().map(|issue| issue.code),
                    Some(expected_code)
                );
            }
            println!("{CHECKED}");
            return;
        }

        let temp = test_tempdir();
        let claude = temp.path().join(".claude");
        let local = temp.path().join("AppData/Local");
        let state = local.join("Alloto/desktop");
        let config = claude.join("settings.json");
        let journal = Store::new(&state).journal_path();
        let config_bytes = b"{}\n";
        let journal_bytes = br#"{"mutation_id":"torn","target_key":"#;
        write_private_fixture(&config, config_bytes);
        write_private_fixture(&journal, journal_bytes);

        // Windows Known Folders do not use these env overrides. The relative
        // client override and the WSL scope both stop resolution before any
        // lock or profile file access. Set it only in the isolated child.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "setup::execute::tests::windows_public_exact_restore_refuses_unresolvable_targets_before_locking",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("USERPROFILE", temp.path())
            .env("LOCALAPPDATA", &local)
            .env("CLAUDE_CONFIG_DIR", &claude)
            .env("CODEX_HOME", INVALID_OVERRIDE)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.lines().any(|line| line == CHECKED),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(config).unwrap(), config_bytes);
        assert_eq!(std::fs::read(journal).unwrap(), journal_bytes);
        assert!(!state.join("locks").try_exists().unwrap());
    }

    #[test]
    fn restore_rejects_an_ambiguous_selection_before_resolving() {
        let target = Target::native("claude-code").unwrap();
        let references = ["synthetic-generation", "other-generation"].map(|id| BackupRef {
            mutation_id: id.to_owned(),
            target: target.clone(),
        });
        let report = restore_selected_with(
            &references,
            |_| panic!("an ambiguous selection must not resolve a target"),
            || panic!("an ambiguous selection must not reach undo planning"),
        );

        assert_eq!(report.results.len(), 2);
        for row in report.results {
            assert_eq!(row.state, RowState::Error);
            assert_eq!(row.client_id, "claude-code");
            assert_eq!(row.scope, "native");
            assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
        }
    }

    #[test]
    fn restore_rejects_wsl_without_native_fallback() {
        let reference = BackupRef {
            mutation_id: "synthetic-generation".to_owned(),
            target: Target::wsl("claude-code", "Ubuntu").unwrap(),
        };
        let report = restore_selected_with(
            std::slice::from_ref(&reference),
            |target| {
                assert_eq!(target, &reference.target, "must not resolve native");
                Err(paths::scope_home(&target.scope, Path::new("unused")).unwrap_err())
            },
            || panic!("a WSL selection must not reach undo planning"),
        );

        assert_eq!(report.results.len(), 1);
        let row = &report.results[0];
        assert_eq!(row.state, RowState::Error);
        assert_eq!(row.client_id, "claude-code");
        assert_eq!(row.scope, "wsl:Ubuntu");
        assert_eq!(
            row.error.as_ref().unwrap().code,
            ErrorCode::UnsupportedReplace
        );
    }

    // The retained-write fixtures use the real macOS/Linux backend against
    // synthetic client directories and a synthetic state root.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn synthetic_context(temp: &Path, client: &str) -> TargetContext {
        let home = temp.join("home");
        if client == "claude-code" {
            std::fs::create_dir_all(home.join(".claude")).unwrap();
            write_private_fixture(&home.join(".claude/settings.json"), b"{}\n");
        } else {
            std::fs::create_dir_all(home.join(".codex")).unwrap();
            write_private_fixture(&home.join(".codex/config.toml"), b"model = \"old\"\n");
        }
        test_context(client, &home, &temp.join("state"), Platform::MacOs)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_client_file_names_the_real_path_and_the_current_address() {
        let temp = test_tempdir();
        for (client, path, configured) in [
            (
                "claude-code",
                ".claude/settings.json",
                r#"{"env":{"ANTHROPIC_BASE_URL":"https://api.alloto.ai"},"other":1}"#,
            ),
            (
                "codex",
                ".codex/config.toml",
                "openai_base_url = \"https://api.alloto.ai/v1\"\n",
            ),
        ] {
            let mut context = synthetic_context(temp.path(), client);
            let file = client_file_in(&context).unwrap();
            assert_eq!(file.path, format!("~/{path}"));
            assert!(!file.points_at_alloto);

            write_private_fixture(&context.home.join(path), configured.as_bytes());
            assert!(client_file_in(&context).unwrap().points_at_alloto);

            // An override outside the home folder keeps its full path.
            let elsewhere = temp.path().join("elsewhere");
            let id = if client == "codex" {
                "codex"
            } else {
                "claude-code"
            };
            context.dirs.insert(id, elsewhere.clone());
            assert!(
                client_file_in(&context)
                    .unwrap()
                    .path
                    .starts_with(&elsewhere.display().to_string())
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn backup_ref(record: &Record) -> BackupRef {
        BackupRef {
            mutation_id: record.mutation_id.clone(),
            target: Target::new(
                ClientId::parse(&record.client_id).unwrap(),
                match record.scope.strip_prefix("wsl:") {
                    Some(distro) => Scope::Wsl {
                        distro: distro.to_owned(),
                    },
                    None => Scope::Native,
                },
            ),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn inventory_for(context: &TargetContext) -> BackupInventory {
        let home = context.home.clone();
        let state = context.state_root.clone();
        let resolver_state = state.clone();
        backup_inventory_in(&state, move |record| {
            Ok(test_context(
                &record.client_id,
                &home,
                &resolver_state,
                Platform::MacOs,
            ))
        })
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn restore_for(context: &TargetContext, references: &[BackupRef]) -> Report {
        let home = context.home.clone();
        let state = context.state_root.clone();
        restore_selected_with(
            references,
            move |target| {
                Ok(test_context(
                    target.client.as_str(),
                    &home,
                    &state,
                    Platform::MacOs,
                ))
            },
            || {},
        )
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn configure_temp(context: &TargetContext) -> Record {
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = catalog(&key);
        let row = configure_one_at(&key, &catalog, context);
        assert!(matches!(row.state, RowState::Configured), "{row:?}");
        Store::for_context(context)
            .load_record(&context.key())
            .unwrap()
            .expect("applied record")
    }

    /// The ChatGPT app shares the sign-in: it is the same file, byte for byte,
    /// before, during and after, whatever happens to it in between.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn codex_leaves_the_sign_in_alone() {
        let chatgpt = br#"{"auth_mode":"chatgpt","tokens":{"id_token":"x"}}"#;
        for sign_in in [None, Some(chatgpt.as_slice()), Some(b"\x00opaque\xff")] {
            let temp = test_tempdir();
            let context = synthetic_context(temp.path(), "codex");
            let config = context.home.join(".codex/config.toml");
            let auth = context.home.join(".codex/auth.json");
            if let Some(bytes) = sign_in {
                write_private_fixture(&auth, bytes);
            }
            let now = || std::fs::read(&auth).ok();
            let record = configure_temp(&context);
            assert_eq!(now().as_deref(), sign_in);
            assert_eq!(record.files.len(), 1);
            assert!(record.opaque.is_empty());

            // Signing in to ChatGPT or out of it does not disconnect Alloto.
            write_private_fixture(&auth, b"another sign-in");
            assert!(client_file_in(&context).unwrap().points_at_alloto);
            let record = configure_temp(&context);
            let undo = undo_one_with_context(&record, &context);
            assert_eq!(undo.state, RowState::NotConfigured, "{undo:?}");
            assert_eq!(now().as_deref(), Some(b"another sign-in".as_slice()));
            assert_eq!(std::fs::read(&config).unwrap(), b"model = \"old\"\n");
        }
    }

    /// Claude Desktop may rewrite the profile in its own form, and the script it
    /// runs keeps the mark of the last list. Neither a second write nor any way
    /// back may mind, and no copy of the key stays behind.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn claude_desktop_can_be_undone_after_the_app_changed_its_files() {
        let before = r#"{"appliedId":"work","entries":[{"id":"work","name":"Work"}]}"#;
        for original in [None, Some(before)] {
            for exact in [false, true] {
                let temp = test_tempdir();
                let home = temp.path().join("home");
                let state = temp.path().join("state");
                let context = test_context("claude-desktop", &home, &state, Platform::MacOs);
                let paths = adapters::potential_paths(&context);
                let [profile, list, script, seen] = paths.as_slice() else {
                    panic!("{paths:?}");
                };
                std::fs::create_dir_all(list.parent().unwrap()).unwrap();
                if let Some(original) = original {
                    write_private_fixture(list, original.as_bytes());
                }
                write_client(&context, "sk-first");
                edit(profile, "\"gateway\"", "\"gateway\", \"app\": 1");
                write_private_fixture(seen, b"123-45");
                let record = write_client(&context, "sk-second");
                let text = std::fs::read_to_string(script).unwrap();
                assert!(text.contains("sk-second") && !text.contains("sk-first"));
                assert_eq!(
                    std::fs::read(seen).unwrap(),
                    b"",
                    "the list is asked for again"
                );
                edit(profile, "\"gateway\"", "\"gateway\", \"app\": 2");
                write_private_fixture(seen, b"678-90");

                let row = status_row(&context, &Store::for_context(&context));
                assert!(matches!(row.state, RowState::Configured), "{row:?}");
                assert!(row.can_undo, "{row:?}");
                assert_eq!(row.next_action, Some(NextAction::Restart));
                // Without the script the app has no key, so this is no connection.
                let aside = script.with_extension("aside");
                std::fs::rename(script, &aside).unwrap();
                assert!(!client_file_in(&context).unwrap().points_at_alloto);
                std::fs::rename(&aside, script).unwrap();
                if exact {
                    let report = restore_for(&context, &[backup_ref(&record)]);
                    let row = &report.results[0];
                    assert!(row.undo_completed, "{row:?}");
                } else {
                    undo_client(&context);
                }
                for gone in [profile, script, seen] {
                    assert!(!gone.exists(), "{gone:?}");
                }
                assert_eq!(std::fs::read_to_string(list).ok().as_deref(), original);
            }
        }
    }

    /// The whole way there and back on disk, from every starting point.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn opencode_can_be_written_twice_and_undone() {
        let user = "{\n  // mine\n  \"model\": \"other/one\",\n  \"theme\": \"dark\",\n}\n";
        for (name, original) in [
            ("opencode.jsonc", None),
            ("opencode.jsonc", Some(user)),
            ("opencode.json", Some(user)),
        ] {
            for edited in [false, true] {
                let temp = test_tempdir();
                let home = temp.path().join("home");
                let context = test_context(
                    "opencode",
                    &home,
                    &temp.path().join("state"),
                    Platform::MacOs,
                );
                let file = home.join(".config/opencode").join(name);
                if let Some(original) = original {
                    write_private_fixture(&file, original.as_bytes());
                }
                assert!(!client_file_in(&context).unwrap().points_at_alloto);

                write_client(&context, "sk-first");
                write_client(&context, "sk-second");
                let text = std::fs::read_to_string(&file).unwrap();
                assert!(text.contains("sk-second") && !text.contains("sk-first"));
                assert_eq!(
                    std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
                    1,
                    "no second configuration file appears"
                );
                let shown = client_file_in(&context).unwrap();
                assert_eq!(shown.path, format!("~/.config/opencode/{name}"));
                assert!(shown.points_at_alloto);
                let row = status_row(&context, &Store::for_context(&context));
                assert!(matches!(row.state, RowState::Configured), "{row:?}");
                assert_eq!(row.next_action, None);

                if edited {
                    // OpenCode saves its own changes in the same file.
                    edit(&file, "\"model\"", "\"share\": \"disabled\", \"model\"");
                    let row = status_row(&context, &Store::for_context(&context));
                    assert!(matches!(row.state, RowState::Configured), "{row:?}");
                }
                undo_client(&context);
                let left = std::fs::read_to_string(&file).ok();
                if edited {
                    let left = left.unwrap();
                    assert!(left.contains("\"share\": \"disabled\""), "{left}");
                    assert!(!left.contains("alloto") && !left.contains("sk-"), "{left}");
                    assert_eq!(left.contains("other/one"), original.is_some(), "{left}");
                } else {
                    assert_eq!(left.as_deref(), original);
                }
            }
        }
    }

    /// A file-only OpenClaw override outside the home folder is still the only
    /// allowed root. Its generated stage and restore siblings must travel the
    /// real configure and undo pipeline, and exact original bytes return.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn openclaw_outside_home_config_override_writes_and_undoes_exactly() {
        let original = "{\n  // Synthetic OpenClaw comment to keep.\n  \"gateway\": { \"mode\": \"local\" },\n}\n";
        for with_original in [false, true] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let outside = temp.path().join("elsewhere");
            let config = outside.join("openclaw.json");
            let mut context = test_context(
                "openclaw",
                &home,
                &temp.path().join("state"),
                Platform::MacOs,
            );
            context
                .dirs
                .insert(adapters::openclaw::CONFIG_PATH_KEY, config.clone());
            assert!(!client_file_in(&context).unwrap().points_at_alloto);
            if with_original {
                write_private_fixture(&config, original.as_bytes());
            }

            write_client(&context, "sk-first");
            write_client(&context, "sk-second");
            let text = std::fs::read_to_string(&config).unwrap();
            assert!(text.contains("sk-second"), "{text}");
            assert!(!text.contains("sk-first"), "{text}");
            let generated = std::fs::read_dir(&outside)
                .map(|entries| {
                    entries
                        .map(|entry| entry.unwrap().file_name())
                        .filter(|name| name.to_string_lossy().starts_with(".alloto-"))
                        .count()
                })
                .unwrap_or(0);
            assert_eq!(generated, 0, "no generated sibling stays after configure");

            undo_client(&context);
            if with_original {
                assert_eq!(std::fs::read_to_string(&config).unwrap(), original);
            } else {
                assert!(!config.exists(), "the created file is removed");
            }
            let leftovers: Vec<String> = std::fs::read_dir(&outside)
                .map(|entries| {
                    entries
                        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                        .filter(|name| name.starts_with(".alloto-"))
                        .collect()
                })
                .unwrap_or_default();
            assert!(leftovers.is_empty(), "{leftovers:?}");
        }
    }

    /// A config file swapped for a symbolic link after configure is refused by
    /// the strict record validation before undo reads, follows or writes it.
    #[cfg(unix)]
    #[test]
    fn undo_does_not_follow_a_newly_swapped_symlink() {
        use std::os::unix::fs::symlink;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let config = home.join(".openclaw/openclaw.json");
        write_private_fixture(&config, b"{\n  \"gateway\": { \"mode\": \"local\" }\n}\n");
        let context = test_context("openclaw", &home, &state, Platform::MacOs);
        write_client(&context, "sk-first");

        let sentinel = temp.path().join("outside-sentinel.json");
        std::fs::write(&sentinel, b"outside sentinel\n").unwrap();
        std::fs::remove_file(&config).unwrap();
        symlink(&sentinel, &config).unwrap();

        let target = Target::new(context.client.clone(), context.scope.clone());
        let report = undo_internal_at(Selection::Targets(vec![target]), state, &|_| {
            Ok(context.clone())
        });
        let row = &report.results[0];
        assert_eq!(row.state, RowState::Error, "{row:?}");
        let code = row.error.as_ref().expect("structured refusal").code;
        assert!(
            matches!(code, ErrorCode::UnsafePath | ErrorCode::Conflict),
            "{code:?}"
        );
        assert_eq!(
            std::fs::read(&sentinel).unwrap(),
            b"outside sentinel\n",
            "the linked target is never read or written"
        );
        assert!(
            std::fs::symlink_metadata(&config)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the swapped link is left as the user made it"
        );
        assert!(
            Store::for_context(&context)
                .load_record(&context.key())
                .unwrap()
                .is_some(),
            "the active record is untouched"
        );
        let leftovers: Vec<String> = std::fs::read_dir(config.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".alloto-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// The exact shared managed-field rule refuses an oversized or malformed
    /// plan before any baseline, stage, journal or client byte is created.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn invalid_managed_fields_are_rejected_before_any_client_write() {
        let original = b"{\n  \"theme\": \"dark\"\n}\n";
        for invalid in ["too_many", "bad_path", "bad_hash"] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let path = home.join(".claude/settings.json");
            write_private_fixture(&path, original);
            let context = test_context("claude-code", &home, &state, Platform::MacOs);
            let key = ApiKey::parse("sk-test").unwrap();
            let catalog = catalog(&key);
            let mut plan = adapters::plan(&context, &wire(&key, &catalog)).unwrap();
            match invalid {
                "too_many" => {
                    plan.writes[0].managed = (0..17)
                        .map(|index| managed(&format!("extra{index}"), "x"))
                        .collect();
                }
                "bad_path" => plan.writes[0].managed[0].path = "bad..path".into(),
                _ => plan.writes[0].managed[0].value_hash = "zz".into(),
            }
            let error = execute_plan(&context, plan).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidConfig, "{invalid}");
            assert_eq!(std::fs::read(&path).unwrap(), original, "{invalid}");
            assert!(
                Store::for_context(&context)
                    .load_record(&context.key())
                    .unwrap()
                    .is_none(),
                "{invalid}"
            );
            let leftovers: Vec<String> = std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(".alloto-"))
                .collect();
            assert!(leftovers.is_empty(), "{invalid}: {leftovers:?}");
        }
    }

    /// A plan whose exact record would fail validation never commits its client
    /// file, even when the target path passes the coarse root safety check.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_plan_that_would_journal_an_invalid_record_never_commits() {
        let original = b"{\n  \"theme\": \"dark\"\n}\n";
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let path = home.join(".claude/settings.json");
        write_private_fixture(&path, original);
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = catalog(&key);
        let mut plan = adapters::plan(&context, &wire(&key, &catalog)).unwrap();
        let unexpected = home.join(".claude/other.json");
        let write = &mut plan.writes[0];
        write.path = unexpected.clone();
        write.expected = None;
        write.expected_identity = None;
        write.source = None;
        write.input = None;
        let error = execute_plan(&context, plan).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(!unexpected.exists(), "the unexpected path is never written");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(
            Store::for_context(&context)
                .load_record(&context.key())
                .unwrap()
                .is_none()
        );
        let leftovers: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".alloto-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn buddy_undo_preserves_baseline_and_edits_with_normal_and_large_catalogs() {
        for count in [9, 181] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context(
                "codebuddy",
                &home,
                &temp.path().join("state"),
                Platform::MacOs,
            );
            let models_path = home.join(".codebuddy/models.json");
            let url = format!("{}/chat/completions", Endpoint::production().v1());
            let original_entry = format!(
                "{{ \"id\" : \"owned-0\",\n \"vendor\":\"Alloto\", \"url\":\"{url}\", \"name\":\"Original\" }}"
            );
            let original =
                format!(r#"{{"models":[{original_entry}],"availableModels":["owned-0"]}}"#);
            write_private_fixture(&models_path, original.as_bytes());
            let key = ApiKey::parse("sk-synthetic-buddy").unwrap();
            let models = (0..count)
                .map(|n| Model {
                    id: format!("owned-{n}"),
                    name: None,
                })
                .collect();
            let catalog = Catalog::new(models, Endpoint::production(), &key);
            let row = configure_one_at(&key, &catalog, &context);
            assert_eq!(row.state, RowState::Configured, "{row:?}");

            let raw = std::fs::read_to_string(&models_path).unwrap();
            let edited = raw.replace("\"name\": \"owned-1\"", "\"name\": \"My edited model\"")
                .replace(r#""models":["#, &format!(r#""models":[{{"id":"later","vendor":"Alloto","url":"{url}","name":"User addition"}},"#))
                .replace(r#""availableModels":["owned-0""#, r#""availableModels":["later","owned-0""#);
            assert_ne!(raw, edited);
            std::fs::write(&models_path, edited.replace('\n', "\r\n")).unwrap();
            if count == 181 {
                let row = configure_one_at(&key, &catalog, &context);
                assert_eq!(row.state, RowState::Configured, "{row:?}");
            }
            assert_eq!(buddy_undo(&context).state, RowState::NotConfigured);
            let raw = std::fs::read_to_string(&models_path).unwrap();
            assert!(raw.contains(&original_entry), "{raw}");
            let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
            let models = value["models"].as_array().unwrap();
            assert_eq!(models.len(), 3, "{models:?}");
            assert_eq!(models[0]["id"], "later");
            assert_eq!(models[2]["name"], "My edited model");
            assert_eq!(
                value["availableModels"],
                serde_json::json!(["later", "owned-0", "owned-1"])
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn buddy_reconfigure_only_prunes_proven_stale_entries() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "codebuddy",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let path = home.join(".codebuddy/models.json");
        write_private_fixture(&path, br#"{"models":[],"availableModels":["builtin"]}"#);
        configure_temp(&context);
        let mut doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut later = doc["models"][0].clone();
        later["id"] = serde_json::json!("later");
        doc["models"].as_array_mut().unwrap().push(later);
        doc["availableModels"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("later"));
        doc["models"][1]["apiKey"] = serde_json::json!("USER-TEST-VALUE");
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        let key = ApiKey::parse("sk-synthetic-buddy").unwrap();
        let catalog = Catalog::new(
            vec![Model {
                id: "new-model".to_owned(),
                name: None,
            }],
            Endpoint::production(),
            &key,
        );
        let row = configure_one_at(&key, &catalog, &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(doc["models"][0]["apiKey"], "USER-TEST-VALUE");
        assert_eq!(doc["models"][1]["id"], "later");
        assert_eq!(doc["models"][2]["id"], "new-model");
        assert_eq!(
            doc["availableModels"],
            serde_json::json!(["builtin", "claude-model-a", "later", "new-model"])
        );
        assert_eq!(buddy_undo(&context).state, RowState::NotConfigured);
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(doc["models"].as_array().unwrap().len(), 2);
        assert_eq!(doc["models"][0]["apiKey"], "USER-TEST-VALUE");
        assert_eq!(doc["models"][1]["id"], "later");
        assert_eq!(
            doc["availableModels"],
            serde_json::json!(["builtin", "claude-model-a", "later"])
        );
    }

    #[cfg(unix)]
    #[test]
    fn buddy_undo_selection_depends_on_which_models_are_undone() {
        for (selected, edited, original_models, expected) in [
            ("claude-model-a", false, None, "builtin/original"),
            ("claude-model-a", true, None, "custom-local:claude-model-a"),
            ("alloto-model-a", true, None, "custom-local:alloto-model-a"),
            (
                "claude-model-a",
                false,
                Some(r#"{"models":[{"id":"claude-model-a"}],"availableModels":["builtin"]}"#),
                "builtin/original",
            ),
            (
                "claude-model-a",
                false,
                Some(
                    r#"{"models":[{"id":"claude-model-a"}],"availableModels":["claude-model-a"]}"#,
                ),
                "custom-local:claude-model-a",
            ),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context(
                "codebuddy",
                &home,
                &temp.path().join("state"),
                Platform::MacOs,
            );
            let models = home.join(".codebuddy/models.json");
            let settings = home.join(".codebuddy/settings.json");
            if let Some(original) = original_models {
                write_private_fixture(&models, original.as_bytes());
            }
            write_private_fixture(
                &settings,
                br#"{"model":"builtin/original","theme":"original"}"#,
            );
            configure_temp(&context);
            if edited {
                let mut doc: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&models).unwrap()).unwrap();
                let entry = doc["models"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|entry| entry["id"] == selected)
                    .unwrap();
                entry["name"] = serde_json::json!("User-edited model");
                std::fs::write(&models, serde_json::to_vec(&doc).unwrap()).unwrap();
            }
            let theme = if selected == "alloto-model-a" {
                "original"
            } else {
                "later"
            };
            let raw = std::fs::read_to_string(&settings)
                .unwrap()
                .replace(
                    "custom-local:alloto-model-a",
                    &format!("custom-local:{selected}"),
                )
                .replace("\"theme\":\"original\"", &format!("\"theme\":\"{theme}\""));
            std::fs::write(&settings, raw).unwrap();
            assert_eq!(buddy_undo(&context).state, RowState::NotConfigured);
            let doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&settings).unwrap()).unwrap();
            assert_eq!(doc["model"], expected);
            assert_eq!(doc["theme"], theme);
        }
    }

    #[cfg(unix)]
    #[test]
    fn buddy_legacy_evidence_only_allows_an_exact_models_restore() {
        for edited in [false, true] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context(
                "codebuddy",
                &home,
                &temp.path().join("state"),
                Platform::MacOs,
            );
            let path = home.join(".codebuddy/models.json");
            let original = br#"{"models":[{"id":"baseline","vendor":"Alloto"}],"availableModels":["baseline"]}"#;
            write_private_fixture(&path, original);
            let mut record = configure_temp(&context);
            record.files[0].buddy_ownership = None;
            record.files[0].managed = vec![super::super::store::ManagedField {
                path: "url".to_owned(),
                value_hash: super::super::store::managed_value_hash(&format!(
                    "{}/chat/completions",
                    Endpoint::production().v1()
                )),
            }];
            let store = Store::for_context(&context);
            store.save_record(&record).unwrap();
            if edited {
                let raw = std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("baseline", "later");
                std::fs::write(&path, raw.as_bytes()).unwrap();
                let settings = std::fs::read(home.join(".codebuddy/settings.json")).unwrap();
                let key = ApiKey::parse("sk-synthetic-buddy").unwrap();
                let row = configure_one_at(&key, &catalog(&key), &context);
                assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
                assert_eq!(buddy_undo(&context).state, RowState::Conflict);
                assert_eq!(std::fs::read(&path).unwrap(), raw.as_bytes());
                assert_eq!(
                    std::fs::read(home.join(".codebuddy/settings.json")).unwrap(),
                    settings
                );
            } else {
                assert_eq!(buddy_undo(&context).state, RowState::NotConfigured);
                assert_eq!(std::fs::read(&path).unwrap(), original);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn buddy_refuses_malformed_or_conflicting_ownership_without_writing() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "codebuddy",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let record = configure_temp(&context);
        let store = Store::for_context(&context);
        let path = record.files[0].path();
        let saved = store.record_path(&context.key());
        let active = std::fs::read(&saved).unwrap();
        let active_text = std::str::from_utf8(&active).unwrap();
        assert!(!active_text.contains("sk-test") && !active_text.contains("alloto-model-a"));
        let applied = std::fs::read(&path).unwrap();
        let mut malformed = record.clone();
        malformed.files[0].buddy_ownership.as_mut().unwrap().version = 2;
        let mut duplicate = record.clone();
        let manifest = duplicate.files[0].buddy_ownership.as_mut().unwrap();
        manifest.entries[1] = manifest.entries[0].clone();
        let mut unrelated_digest = record.clone();
        unrelated_digest.files[0]
            .buddy_ownership
            .as_mut()
            .unwrap()
            .entries[0]
            .entry_hash = "0".repeat(64);
        for mut damaged in [malformed, duplicate, unrelated_digest] {
            let file = &mut damaged.files[0];
            file.managed[0].value_hash = file
                .buddy_ownership
                .as_ref()
                .unwrap()
                .seal(file.after().unwrap());
            std::fs::write(&saved, serde_json::to_vec(&damaged).unwrap()).unwrap();
            let key = ApiKey::parse("sk-synthetic-buddy").unwrap();
            assert_eq!(
                configure_one_at(&key, &catalog(&key), &context)
                    .error
                    .unwrap()
                    .code,
                ErrorCode::RecoveryRequired
            );
            assert_eq!(
                buddy_undo(&context).error.unwrap().code,
                ErrorCode::RecoveryRequired
            );
            assert_eq!(std::fs::read(&path).unwrap(), applied);
        }
        std::fs::write(&saved, active).unwrap();
        let entry =
            serde_json::from_slice::<serde_json::Value>(&applied).unwrap()["models"][0].clone();
        let mut conflicting = serde_json::from_slice::<serde_json::Value>(&applied).unwrap();
        conflicting["models"].as_array_mut().unwrap().push(entry);
        let changed = serde_json::to_vec(&conflicting).unwrap();
        std::fs::write(&path, &changed).unwrap();
        assert_eq!(buddy_undo(&context).state, RowState::Conflict);
        assert_eq!(std::fs::read(&path).unwrap(), changed);
    }

    #[cfg(unix)]
    fn buddy_undo(context: &TargetContext) -> Row {
        undo_internal_at(
            Selection::Targets(vec![Target::new(
                context.client.clone(),
                context.scope.clone(),
            )]),
            context.state_root.clone(),
            &|_| Ok(context.clone()),
        )
        .results
        .remove(0)
    }

    #[cfg(unix)]
    #[test]
    fn kilo_override_checks_lower_global_provider_restrictions() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let mut context = test_context(
            "kilo-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let xdg = temp.path().join("xdg/kilo");
        let override_dir = temp.path().join("override");
        context.dirs.insert("kilo-code", override_dir.clone());
        context.dirs.insert("kilo-xdg", xdg.clone());
        let restriction = br#"{"disabled_providers":["alloto"]}"#;
        let global = xdg.join("kilo.json");
        write_private_fixture(&global, restriction);
        let key = ApiKey::parse("sk-synthetic-kilo").unwrap();
        let row = configure_one_at(&key, &catalog(&key), &context);
        assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&global).unwrap(), restriction);
        assert!(!override_dir.join("kilo.jsonc").exists());

        let compatible = br#"{"disabled_providers":["unrelated"],"model":"unrelated/model"}"#;
        std::fs::write(&global, compatible).unwrap();
        configure_temp(&context);
        assert!(override_dir.join("kilo.jsonc").is_file());
        assert_eq!(std::fs::read(&global).unwrap(), compatible);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_ignores_an_unsafe_unused_restore_stage_after_proven_publish() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let live = temp.path().join("outside/openclaw.json");
        let mut context = test_context(
            "openclaw",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        context
            .dirs
            .insert(adapters::openclaw::CONFIG_PATH_KEY, live.clone());
        write_private_fixture(&live, br#"{}"#);
        let applied = configure_temp(&context);
        let committed = std::fs::read(&live).unwrap();
        let sibling = applied.files[0].restore_stage_path_path().unwrap();
        let sentinel = temp.path().join("unrelated");
        std::fs::write(&sentinel, b"unchanged").unwrap();
        std::fs::hard_link(&sentinel, &sibling).unwrap();
        let mut pending = applied.clone();
        pending.status = "pending".to_owned();
        pending.phase = "written".to_owned();
        let store = Store::for_context(&context);
        store.journal_begin(&pending).unwrap();
        store.recover_target(&context).unwrap();
        assert!(store.pending_target_keys().unwrap().is_empty());
        assert_eq!(std::fs::read(&live).unwrap(), committed);
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
        assert_eq!(std::fs::read(&sibling).unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn recovery_refuses_an_unsafe_restore_stage_needed_for_rollback() {
        use std::os::unix::fs::symlink;
        for hardlink in [false, true] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let live = temp.path().join("outside/openclaw.json");
            let mut context = test_context(
                "openclaw",
                &home,
                &temp.path().join("state"),
                Platform::MacOs,
            );
            context
                .dirs
                .insert(adapters::openclaw::CONFIG_PATH_KEY, live.clone());
            write_private_fixture(&live, br#"{}"#);
            let mut pending = configure_temp(&context);
            pending.status = "pending".to_owned();
            pending.phase = "staged".to_owned();
            let file = &pending.files[0];
            std::fs::remove_file(pending.displaced_path(file)).unwrap();
            let committed = std::fs::read(&live).unwrap();
            let sibling = file.restore_stage_path_path().unwrap();
            let sentinel = temp.path().join("unrelated");
            std::fs::write(&sentinel, b"unchanged").unwrap();
            if hardlink {
                std::fs::hard_link(&sentinel, &sibling).unwrap();
            } else {
                symlink(&sentinel, &sibling).unwrap();
            }
            // No active record: the staged journal must go down the rollback branch.
            let store = Store::for_context(&context);
            std::fs::remove_file(store.record_path(&context.key())).unwrap();
            store.journal_begin(&pending).unwrap();
            assert!(store.recover_target(&context).is_err());
            assert!(
                store
                    .pending_target_keys()
                    .unwrap()
                    .contains(&context.key())
            );
            assert_eq!(std::fs::read(&live).unwrap(), committed);
            assert!(
                !pending
                    .displaced_path(file)
                    .with_file_name("reverse-0")
                    .exists()
            );
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
            assert_eq!(
                std::fs::symlink_metadata(&sibling).unwrap().is_symlink(),
                !hardlink
            );
        }
    }

    /// Zed writes only settings. Configure and a matching read-only status both
    /// report `Configured` plus the remaining paste-in-Zed action; undo takes
    /// the settings back and leaves nothing waiting. No key is ever written.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn zed_configure_and_matching_status_keep_the_confirm_action_and_undo_clears_it() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("zed", &home, &temp.path().join("state"), Platform::MacOs);
        let key = ApiKey::parse("sk-zed-synthetic").unwrap();
        let catalog = catalog(&key);
        let row = configure_one_at(&key, &catalog, &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        assert_eq!(row.next_action, Some(NextAction::ConfirmInClient));
        assert!(row.can_undo, "the fresh record proves undo");

        let settings = home.join(".config/zed/settings.json");
        let text = std::fs::read_to_string(&settings).unwrap();
        assert!(text.contains("https://api.alloto.ai/v1"), "{text}");
        assert!(!text.contains("sk-zed-synthetic"), "{text}");

        let store = Store::for_context(&context);
        let status = status_row(&context, &store);
        assert_eq!(status.state, RowState::Configured, "{status:?}");
        assert_eq!(status.next_action, Some(NextAction::ConfirmInClient));
        assert!(status.can_undo, "matching status preserves proven undo");

        undo_client(&context);
        assert!(!settings.exists(), "a file Alloto created goes away");
        let status = status_row(&context, &store);
        assert_eq!(status.next_action, None);
        assert!(!status.can_undo);

        // A later user edit that moves the provider away is not Alloto's
        // connection, even though the old record still proves undo.
        let row = configure_one_at(&key, &catalog, &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        // Make the install evidence present so status reaches its config check.
        std::fs::create_dir_all(home.join("Applications/Zed.app")).unwrap();
        let text = std::fs::read_to_string(&settings).unwrap();
        let edited = text.replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1");
        write_private_fixture(&settings, edited.as_bytes());
        let status = status_row(&context, &store);
        assert_eq!(status.state, RowState::NotConfigured, "{status:?}");
        assert_eq!(status.next_action, None);
        assert!(status.can_undo, "the record still proves undo");
    }

    /// Batch 1's adapters travel the real configure and undo pipeline, twice,
    /// from an existing file and from nothing, and every file returns exactly.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_one_clients_can_be_written_twice_and_undone() {
        let user_models = "{\n  \"models\": [],\n  \"keep\": 1\n}\n";
        let cases: [(&str, &[(&str, &str)]); 5] = [
            (
                "kilo-code",
                &[(
                    ".config/kilo/kilo.json",
                    "{\n  \"model\": \"other/one\",\n  \"theme\": \"dark\"\n}\n",
                )],
            ),
            (
                "pi",
                &[
                    (
                        ".pi/agent/models.json",
                        "{\n  \"providers\": {\n    \"keep\": { \"name\": \"Keep\" }\n  }\n}\n",
                    ),
                    (
                        ".pi/agent/settings.json",
                        "{\n  \"defaultProvider\": \"other\",\n  \"theme\": \"dark\"\n}\n",
                    ),
                ],
            ),
            (
                "openclaw",
                &[(
                    ".openclaw/openclaw.json",
                    "{\n  \"models\": { \"mode\": \"merge\" },\n  \"agents\": { \"defaults\": { \"model\": \"other/one\" } }\n}\n",
                )],
            ),
            (
                "codebuddy",
                &[
                    (".codebuddy/models.json", user_models),
                    (".codebuddy/settings.json", "{\n  \"theme\": \"dark\"\n}\n"),
                ],
            ),
            ("workbuddy", &[(".workbuddy/models.json", user_models)]),
        ];
        for (client, files) in cases {
            for with_original in [false, true] {
                let temp = test_tempdir();
                let home = temp.path().join("home");
                let context =
                    test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
                if with_original {
                    for (relative, original) in files {
                        write_private_fixture(&home.join(relative), original.as_bytes());
                    }
                } else if client == "workbuddy" {
                    // An existing edition folder is the only signal that picks
                    // WorkBuddy's target without an explicit override.
                    write_private_fixture(&home.join(".workbuddy/.keep"), b"");
                }

                write_client(&context, "sk-first");
                write_client(&context, "sk-second");
                let primary = adapters::config_path(&context).unwrap();
                let text = std::fs::read_to_string(&primary).unwrap();
                assert!(
                    text.contains("sk-second"),
                    "{client}: {}",
                    primary.display()
                );
                assert!(!text.contains("sk-first"), "{client}");
                if client == "codebuddy" {
                    // The command-line default model lives in the second file.
                    let settings =
                        std::fs::read_to_string(home.join(".codebuddy/settings.json")).unwrap();
                    assert!(
                        settings.contains("custom-local:alloto-model-a"),
                        "{settings}"
                    );
                }

                undo_client(&context);
                for (relative, original) in files {
                    let path = home.join(relative);
                    if with_original {
                        assert_eq!(
                            std::fs::read_to_string(&path).unwrap(),
                            *original,
                            "{client}: {relative}"
                        );
                    } else {
                        assert!(!path.exists(), "{client}: {relative} stays removed");
                    }
                }
                if client == "kilo-code" && !with_original {
                    assert!(!home.join(".config/kilo/kilo.jsonc").exists());
                }
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const QWEN_PREEXISTING: &str = r#"{
  "theme": "dark",
  "modelProviders": {
    "openai": [
      { "id": "deepseek-sample", "name": "My DeepSeek", "baseUrl": "https://mine.example.invalid/v1", "envKey": "MINE_KEY" },
      { "id": "user-model", "name": "User Model", "baseUrl": "https://user.example.invalid/v1", "envKey": "USER_KEY" }
    ]
  },
  "model": { "name": "user-model" }
}
"#;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const COPILOT_PROVIDERS_PREEXISTING: &str = r#"{
  "providers": [
    { "name": "other", "type": "openai", "baseUrl": "https://other.example.invalid/v1", "apiKey": "OTHER-SYNTHETIC-KEY" }
  ],
  "models": [
    { "id": "other-model", "provider": "other", "name": "Other Model", "maxPromptTokens": 1000, "maxOutputTokens": 100 }
  ]
}
"#;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const COPILOT_SETTINGS_PREEXISTING: &str = "{\n  // Synthetic Copilot CLI settings sample only.\n  \"model\": \"other/other-model\",\n  \"theme\": \"dark\"\n}\n";

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const GROK_PREEXISTING: &str = "# Synthetic Grok Build sample only.\n[models]\ndefault = \"mine\"\n\n[model.mine]\nmodel = \"mine\"\nname = \"Mine\"\nbase_url = \"https://mine.example.invalid/v1\"\napi_key = \"MINE-SYNTHETIC-KEY\"\n\n[model.\"alloto-deepseek-sample\"]\n# the user's own table with the same name\nmodel = \"deepseek-sample\"\nname = \"My DeepSeek\"\nbase_url = \"https://mine.example.invalid/v1\"\napi_key = \"MINE-SYNTHETIC-KEY\"\n\n[ui]\ntheme = \"dark\"\n";

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const KIMI_PREEXISTING: &str = "# Synthetic Kimi Code sample only.\n# Keep this comment, another provider and another model.\ndefault_model = \"other/one\" # keep this comment too\ntheme = \"dark\"\n\n[providers.other]\ntype = \"openai\"\nbase_url = \"https://other.example.invalid/v1\"\napi_key = \"OTHER-SYNTHETIC-KEY\"\n\n[models.\"other/one\"]\nprovider = \"other\"\nmodel = \"one\"\nmax_context_size = 64000\ndisplay_name = \"Other One\"\n";

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const ZED_PREEXISTING: &str = "{\n  // Synthetic Zed settings sample only.\n  \"theme\": \"One Dark\",\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" }\n  }\n}\n";

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    const ANTIGRAVITY_PREEXISTING: &str = "{\"userSettings\":{\"theme\":\"dark\"},\"gateway\":{\"enabled\":false,\"url\":\"https://old.example.invalid\",\"apiKey\":\"OLD-SYNTHETIC-KEY\"},\"models\":{\"defaultModelId\":\"old\",\"list\":[]}}";

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn batch_two_catalog(key: &ApiKey) -> Catalog {
        Catalog::new(
            [
                Model {
                    id: "deepseek-sample".to_owned(),
                    name: Some("DeepSeek Sample".to_owned()),
                },
                Model {
                    id: "claude-sample".to_owned(),
                    name: Some("Claude Sample".to_owned()),
                },
                Model {
                    id: "gpt-sample".to_owned(),
                    name: None,
                },
            ]
            .to_vec(),
            Endpoint::production(),
            key,
        )
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn write_batch_two_client(context: &TargetContext, key: &str) -> Record {
        let key = ApiKey::parse(key).unwrap();
        let row = configure_one_at(&key, &batch_two_catalog(&key), context);
        assert!(
            matches!(row.state, RowState::Configured),
            "{}: {row:?}",
            context.client.as_str()
        );
        assert!(
            client_file_in(context).unwrap().points_at_alloto,
            "{}",
            context.client.as_str()
        );
        Store::for_context(context)
            .load_record(&context.key())
            .unwrap()
            .expect("active record")
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn batch_two_undo(context: &TargetContext) -> Row {
        undo_internal_at(
            Selection::Targets(vec![Target::new(
                context.client.clone(),
                context.scope.clone(),
            )]),
            context.state_root.clone(),
            &|_| Ok(context.clone()),
        )
        .results
        .remove(0)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_two_clients_can_be_written_twice_and_undone() {
        let cases: [(&str, &[(&str, &str)]); 6] = [
            ("qwen-code", &[(".qwen/settings.json", QWEN_PREEXISTING)]),
            (
                "copilot-cli",
                &[
                    (".copilot/providers.json", COPILOT_PROVIDERS_PREEXISTING),
                    (".copilot/settings.json", COPILOT_SETTINGS_PREEXISTING),
                ],
            ),
            ("grok-build", &[(".grok/config.toml", GROK_PREEXISTING)]),
            ("kimi-code", &[(".kimi-code/config.toml", KIMI_PREEXISTING)]),
            (
                "antigravity",
                &[(".gemini/config/config.json", ANTIGRAVITY_PREEXISTING)],
            ),
            ("zed", &[(".config/zed/settings.json", ZED_PREEXISTING)]),
        ];
        for (client, files) in cases {
            for with_original in [false, true] {
                let temp = test_tempdir();
                let home = temp.path().join("home");
                let context =
                    test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
                if with_original {
                    for (relative, original) in files {
                        write_private_fixture(&home.join(relative), original.as_bytes());
                    }
                }

                write_batch_two_client(&context, "sk-first");
                let primary = adapters::config_path(&context).unwrap();
                let first_text = std::fs::read_to_string(&primary).unwrap();
                if client != "zed" {
                    assert!(first_text.contains("sk-first"), "{client}");
                }
                let record = write_batch_two_client(&context, "sk-second");
                let text = std::fs::read_to_string(&primary).unwrap();
                if client == "zed" {
                    // Zed keeps the key in its own keychain; Alloto never writes it.
                    assert!(!text.contains("sk-first") && !text.contains("sk-second"));
                    assert_eq!(
                        text.matches("\"Alloto\"").count(),
                        2,
                        "one provider entry and one default model after two writes"
                    );
                } else {
                    assert!(text.contains("sk-second"), "{client}");
                    assert!(!text.contains("sk-first"), "{client}");
                }
                assert!(
                    record.files.iter().all(|file| file.managed.len() <= 8),
                    "{client}"
                );
                match client {
                    "qwen-code" => {
                        assert_eq!(record.files.len(), 1);
                        assert_eq!(record.files[0].managed_format, ManagedFormat::QwenCode);
                        let ownership = record.files[0].buddy_ownership.as_ref().unwrap();
                        assert_eq!(ownership.entries.len(), 3);
                        assert!(ownership.entries.iter().all(|entry| !entry.added_available));
                        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                        let openai = value["modelProviders"]["openai"].as_array().unwrap();
                        let anthropic = value["modelProviders"]["anthropic"].as_array().unwrap();
                        assert_eq!(
                            openai
                                .iter()
                                .filter(|entry| entry["envKey"] == "ALLOTO_API_KEY")
                                .count(),
                            2
                        );
                        assert_eq!(
                            anthropic
                                .iter()
                                .filter(|entry| entry["envKey"] == "ALLOTO_API_KEY")
                                .count(),
                            1
                        );
                        assert_eq!(anthropic[0]["baseUrl"], "https://api.alloto.ai");
                        assert_eq!(value["model"]["name"], "deepseek-sample");
                        assert_eq!(value["security"]["auth"]["selectedType"], "openai");
                        assert_eq!(
                            openai
                                .iter()
                                .filter(|entry| entry["id"] == "deepseek-sample")
                                .count(),
                            if with_original { 2 } else { 1 },
                            "the user's same-id row at another address stays beside Alloto's"
                        );
                        if with_original {
                            assert!(openai.iter().any(|entry| entry["name"] == "My DeepSeek"));
                            assert!(openai.iter().any(|entry| entry["id"] == "user-model"));
                        } else {
                            assert_eq!(openai.len(), 2);
                            assert_eq!(anthropic.len(), 1);
                        }
                    }
                    "copilot-cli" => {
                        assert_eq!(record.files.len(), 2);
                        assert!(
                            record
                                .files
                                .iter()
                                .all(|file| file.buddy_ownership.is_none())
                        );
                        assert!(
                            record
                                .files
                                .iter()
                                .all(|file| file.managed_format == ManagedFormat::CopilotCli)
                        );
                        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                        let providers = value["providers"].as_array().unwrap();
                        let models = value["models"].as_array().unwrap();
                        assert_eq!(providers.len(), if with_original { 4 } else { 3 });
                        assert_eq!(models.len(), if with_original { 4 } else { 3 });
                        let alloto_models: Vec<&serde_json::Value> = models
                            .iter()
                            .filter(|entry| {
                                entry["provider"]
                                    .as_str()
                                    .is_some_and(|name| name.starts_with("alloto"))
                            })
                            .collect();
                        assert_eq!(alloto_models.len(), 3);
                        assert_eq!(alloto_models[0]["id"], "deepseek-sample");
                        assert_eq!(alloto_models[0]["provider"], "alloto");
                        assert_eq!(alloto_models[1]["provider"], "alloto-claude");
                        assert_eq!(alloto_models[2]["provider"], "alloto-gpt");
                        if with_original {
                            assert!(providers.iter().any(|entry| entry["name"] == "other"
                                && entry["apiKey"] == "OTHER-SYNTHETIC-KEY"));
                            assert!(models.iter().any(|entry| entry["id"] == "other-model"));
                        }
                        let settings =
                            std::fs::read_to_string(home.join(".copilot/settings.json")).unwrap();
                        assert!(settings.contains("\"model\": \"alloto/deepseek-sample\""));
                        if with_original {
                            assert!(settings.contains("\"theme\": \"dark\""));
                            assert!(!settings.contains("sk-second"));
                        }
                    }
                    "grok-build" => {
                        assert_eq!(record.files.len(), 1);
                        assert_eq!(record.files[0].managed_format, ManagedFormat::GrokBuild);
                        let ownership = record.files[0].buddy_ownership.as_ref().unwrap();
                        assert_eq!(ownership.entries.len(), 3);
                        assert!(ownership.entries.iter().all(|entry| !entry.added_available));
                        let document = text.parse::<toml_edit::DocumentMut>().unwrap();
                        let tables = document["model"].as_table().unwrap();
                        assert_eq!(tables.len(), if with_original { 4 } else { 3 });
                        assert_eq!(
                            document["models"]["default"].as_str(),
                            Some("alloto-deepseek-sample")
                        );
                        let deepseek = tables["alloto-deepseek-sample"].as_table().unwrap();
                        assert_eq!(
                            deepseek.get("api_key").and_then(toml_edit::Item::as_str),
                            Some("sk-second")
                        );
                        assert_eq!(
                            deepseek.get("base_url").and_then(toml_edit::Item::as_str),
                            Some("https://api.alloto.ai/v1")
                        );
                        assert_eq!(
                            deepseek
                                .get("api_backend")
                                .and_then(toml_edit::Item::as_str),
                            Some("chat_completions")
                        );
                        assert_eq!(
                            tables["alloto-claude-sample"]
                                .as_table()
                                .unwrap()
                                .get("api_backend")
                                .and_then(toml_edit::Item::as_str),
                            Some("messages")
                        );
                        assert_eq!(
                            tables["alloto-gpt-sample"]
                                .as_table()
                                .unwrap()
                                .get("api_backend")
                                .and_then(toml_edit::Item::as_str),
                            Some("responses")
                        );
                        if with_original {
                            assert!(tables["mine"].as_table().is_some());
                        }
                    }
                    "kimi-code" => {
                        assert_eq!(record.files.len(), 1);
                        assert_eq!(record.files[0].managed_format, ManagedFormat::KimiCode);
                        let ownership = record.files[0].buddy_ownership.as_ref().unwrap();
                        assert_eq!(ownership.entries.len(), 3);
                        assert!(ownership.entries.iter().all(|entry| !entry.added_available));
                        let document = text.parse::<toml_edit::DocumentMut>().unwrap();
                        assert_eq!(
                            document["default_model"].as_str(),
                            Some("alloto/deepseek-sample")
                        );
                        let providers = document["providers"].as_table().unwrap();
                        assert_eq!(providers.len(), if with_original { 4 } else { 3 });
                        assert_eq!(providers["alloto"]["type"].as_str(), Some("openai"));
                        assert_eq!(
                            providers["alloto"]["base_url"].as_str(),
                            Some("https://api.alloto.ai/v1")
                        );
                        assert_eq!(providers["alloto"]["api_key"].as_str(), Some("sk-second"));
                        assert_eq!(
                            providers["alloto-gpt"]["type"].as_str(),
                            Some("openai_responses")
                        );
                        assert_eq!(
                            providers["alloto-claude"]["type"].as_str(),
                            Some("anthropic")
                        );
                        assert_eq!(
                            providers["alloto-claude"]["base_url"].as_str(),
                            Some("https://api.alloto.ai")
                        );
                        let models = document["models"].as_table().unwrap();
                        assert_eq!(models.len(), if with_original { 4 } else { 3 });
                        assert_eq!(
                            models["alloto/claude-sample"]["provider"].as_str(),
                            Some("alloto-claude")
                        );
                        assert!(
                            models["alloto/claude-sample"]
                                .as_table()
                                .unwrap()
                                .get("max_output_size")
                                .is_some()
                        );
                        assert!(models["alloto/deepseek-sample"].is_table());
                        assert!(models["alloto/gpt-sample"].is_table());
                        if with_original {
                            assert!(providers["other"].is_table());
                            assert!(models["other/one"].is_table());
                        }
                    }
                    "antigravity" => {
                        assert_eq!(record.files.len(), 1);
                        assert_eq!(record.files[0].managed_format, ManagedFormat::Antigravity);
                        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                        assert_eq!(value["gateway"]["enabled"], true);
                        assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
                        assert_eq!(value["gateway"]["apiKey"], "sk-second");
                        assert_eq!(value["gateway"]["wireProtocol"], "openai");
                        assert_eq!(value["models"]["defaultModelId"], "deepseek-sample");
                        let list = value["models"]["list"].as_array().unwrap();
                        assert_eq!(list.len(), 3);
                        assert_eq!(list[0]["modelId"], "deepseek-sample");
                        assert_eq!(list[0]["maxTokens"], 200_000);
                        assert_eq!(list[0]["maxOutputTokens"], 32_000);
                        if with_original {
                            assert_eq!(value["userSettings"]["theme"], "dark");
                        }
                    }
                    "zed" => {
                        assert_eq!(record.files.len(), 1);
                        assert_eq!(record.files[0].managed_format, ManagedFormat::Zed);
                        let document = crate::setup::jsonc::Doc::parse(&text).unwrap();
                        let provider = ["language_models", "openai_compatible", "Alloto"];
                        assert_eq!(
                            document.get_str(&[provider[0], provider[1], provider[2], "api_url"]),
                            Some("https://api.alloto.ai/v1")
                        );
                        assert_eq!(
                            document.get_str(&["agent", "default_model", "provider"]),
                            Some("Alloto")
                        );
                        assert_eq!(
                            document.get_str(&["agent", "default_model", "model"]),
                            Some("deepseek-sample")
                        );
                        let models = document
                            .get(&[
                                "language_models",
                                "openai_compatible",
                                "Alloto",
                                "available_models",
                            ])
                            .unwrap();
                        assert!(matches!(models.kind, crate::setup::jsonc::Kind::Array(_)));
                        assert_eq!(
                            document.get_str(&[
                                "language_models",
                                "openai_compatible",
                                "Alloto",
                                "api_url"
                            ]),
                            Some("https://api.alloto.ai/v1")
                        );
                        if with_original {
                            assert_eq!(document.get_str(&["theme"]), Some("One Dark"));
                        }
                    }
                    other => panic!("unexpected client {other}"),
                }
                let status = status_row(&context, &Store::for_context(&context));
                assert_eq!(status.state, RowState::Configured, "{client}: {status:?}");
                assert!(status.can_undo, "{client}");
                if client == "zed" {
                    assert_eq!(
                        status.next_action,
                        Some(NextAction::ConfirmInClient),
                        "{client}"
                    );
                } else {
                    assert_eq!(status.next_action, None, "{client}");
                }

                undo_client(&context);
                for (relative, original) in files {
                    let path = home.join(relative);
                    if with_original {
                        assert_eq!(
                            std::fs::read_to_string(&path).unwrap(),
                            *original,
                            "{client}: {relative}"
                        );
                    } else {
                        assert!(!path.exists(), "{client}: {relative} stays removed");
                    }
                }
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn edit_qwen_later(context: &TargetContext) {
        let path = context.home.join(".qwen/settings.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = text
            .replace(
                "\"theme\": \"dark\"",
                "\"theme\": \"light\",\n  \"language\": \"zh\"",
            )
            .replace(
                "\"name\": \"My DeepSeek\"",
                "\"name\": \"My Edited DeepSeek\"",
            );
        assert_ne!(edited, text);
        write_private_fixture(&path, edited.as_bytes());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn edit_copilot_later(context: &TargetContext) {
        let providers_path = context.home.join(".copilot/providers.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&providers_path).unwrap()).unwrap();
        value["providers"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "name": "mine",
                "type": "openai",
                "baseUrl": "https://mine.example.invalid/v1",
                "apiKey": "MINE-SYNTHETIC-KEY"
            }));
        value["models"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "mine-model",
                "provider": "mine",
                "name": "Mine Model",
                "maxPromptTokens": 1000,
                "maxOutputTokens": 100
            }));
        write_private_fixture(&providers_path, &serde_json::to_vec(&value).unwrap());
        let settings_path = context.home.join(".copilot/settings.json");
        let text = std::fs::read_to_string(&settings_path).unwrap();
        let edited = text
            .replace(
                "\"model\": \"alloto/deepseek-sample\"",
                "\"model\": \"mine/mine-model\"",
            )
            .replace("\"theme\": \"dark\"", "\"theme\": \"light\"");
        assert_ne!(edited, text);
        write_private_fixture(&settings_path, edited.as_bytes());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn edit_grok_later(context: &TargetContext) {
        let path = context.home.join(".grok/config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = format!(
            "{}\n[model.user-new]\nmodel = \"user-new\"\nbase_url = \"https://user-new.example.invalid/v1\"\n",
            text.replace("default = \"alloto-deepseek-sample\"", "default = \"mine\"")
                .replace("theme = \"dark\"", "theme = \"light\"")
        );
        assert_ne!(edited, text);
        write_private_fixture(&path, edited.as_bytes());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn edit_kimi_later(context: &TargetContext) {
        let path = context.home.join(".kimi-code/config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = format!(
            "{}\n[providers.mine]\ntype = \"openai\"\nbase_url = \"https://mine.example.invalid/v1\"\napi_key = \"MINE-SYNTHETIC-KEY\"\n\n[models.\"mine/new\"]\nprovider = \"mine\"\nmodel = \"new\"\nmax_context_size = 32000\ndisplay_name = \"Mine New\"\n",
            text.replace(
                "default_model = \"alloto/deepseek-sample\"",
                "default_model = \"other/one\""
            )
            .replace("theme = \"dark\"", "theme = \"light\"")
        );
        assert_ne!(edited, text);
        write_private_fixture(&path, edited.as_bytes());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn edit_zed_later(context: &TargetContext) {
        let path = context.home.join(".config/zed/settings.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = text
            .replace("\"provider\": \"Alloto\"", "\"provider\": \"Keep\"")
            .replace(
                "\"model\": \"deepseek-sample\"",
                "\"model\": \"keep-model\"",
            )
            .replace(
                "\"theme\": \"One Dark\",",
                "\"theme\": \"One Dark\",\n  \"vim_mode\": true,",
            );
        assert_ne!(edited, text);
        write_private_fixture(&path, edited.as_bytes());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn edit_antigravity_later(context: &TargetContext) {
        let path = context.home.join(".gemini/config/config.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["userSettings"]["theme"] = serde_json::json!("light");
        value["plugins"] = serde_json::json!(["mine-plugin"]);
        write_private_fixture(&path, &serde_json::to_vec(&value).unwrap());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn antigravity_exact_undo_checks_the_restored_pair_before_any_mutation() {
        const BEFORE: &[u8] =
            br#"{"gateway":{"enabled":true,"url":"https://old.example","apiKey":"synthetic-old"}}"#;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "antigravity",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let path = home.join(".gemini/config/config.json");
        write_private_fixture(&path, BEFORE);
        let record = write_batch_two_client(&context, "sk-first");
        let applied = std::fs::read(&path).unwrap();
        let store = Store::for_context(&context);
        for (url, api_key) in [
            (Some("https://third.example"), None),
            (Some("https://third.example"), Some("sk-first")),
            (Some("https://third.example"), Some("synthetic-old")),
            (None, Some("synthetic-unrelated")),
        ] {
            let env = adapters::antigravity::GatewayEnv {
                url: url.map(str::to_owned),
                api_key: api_key.map(str::to_owned),
            };
            for (policy, expected_state) in [
                (UndoPolicy::AllowMerge, RowState::Conflict),
                (UndoPolicy::ExactOnly, RowState::Error),
            ] {
                let row = undo_record_inner(&record, &context, &store, policy, &env).unwrap();
                assert_eq!(row.state, expected_state, "{row:?}");
                assert!(!row.undo_completed);
                assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
                assert_eq!(std::fs::read(&path).unwrap(), applied);
                assert_eq!(
                    store
                        .load_record(&context.key())
                        .unwrap()
                        .unwrap()
                        .mutation_id,
                    record.mutation_id
                );
                assert!(store.pending_target_keys().unwrap().is_empty());
            }
        }
        let independent_pair = adapters::antigravity::GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: Some("synthetic-independent".to_owned()),
        };
        let row = undo_record_inner(
            &record,
            &context,
            &store,
            UndoPolicy::ExactOnly,
            &independent_pair,
        )
        .unwrap();
        assert!(row.undo_completed, "{row:?}");
        assert_eq!(std::fs::read(&path).unwrap(), BEFORE);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn antigravity_upgrade_replace_is_refused_and_explicit_undo_restores_both_files() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("antigravity", &home, &state, Platform::MacOs);
        let plist = |version: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n<key>CFBundleIdentifier</key>\n<string>com.google.antigravity</string>\n<key>CFBundleShortVersionString</key>\n<string>{version}</string>\n</dict></plist>\n"
            )
        };
        let app_plist = home.join("Applications/Antigravity.app/Contents/Info.plist");
        write_private_fixture(&app_plist, plist("2.29.1").as_bytes());
        let new_before = "{\n  \"userSettings\": {\"theme\": \"dark\"}\n}\n";
        let legacy_before = "{\n  \"caCertPath\": \"/etc/synthetic-ca.pem\"\n}\n";
        write_private_fixture(
            &home.join(".gemini/config/config.json"),
            new_before.as_bytes(),
        );
        write_private_fixture(
            &home.join(".antigravity/settings.json"),
            legacy_before.as_bytes(),
        );

        let old_record = write_batch_two_client(&context, "sk-first");
        assert_eq!(old_record.files.len(), 2);
        assert!(
            old_record
                .files
                .iter()
                .any(|file| file.path().ends_with(".antigravity/settings.json"))
        );
        for relative in [".gemini/config/config.json", ".antigravity/settings.json"] {
            let text = std::fs::read_to_string(home.join(relative)).unwrap();
            assert!(text.contains("sk-first"), "{relative}: {text}");
        }
        let store = Store::for_context(&context);
        assert!(store.verify_eligible_baseline(&old_record).unwrap());
        assert!(store.pending_target_keys().unwrap().is_empty());
        let record_path = store.record_path(&context.key());
        let saved_before = std::fs::read(&record_path).unwrap();
        let config_before = std::fs::read(home.join(".gemini/config/config.json")).unwrap();
        let legacy_before_bytes = std::fs::read(home.join(".antigravity/settings.json")).unwrap();

        // The desktop upgrades and reads only the new file. Replace cannot
        // carry the recorded legacy ownership, so it refuses before writing.
        write_private_fixture(&app_plist, plist("2.30.0").as_bytes());
        let key = ApiKey::parse("sk-second").unwrap();
        let row = configure_one_at(&key, &batch_two_catalog(&key), &context);
        assert_eq!(row.state, RowState::Error, "{row:?}");
        assert!(
            row.can_undo,
            "the validated record still has both baselines"
        );
        let issue = row.error.expect("conflict");
        assert_eq!(issue.code, ErrorCode::Conflict);
        assert_eq!(issue.reason, Some(IssueReason::AntigravityUndoLegacy));
        assert!(issue.message.contains("Undo"));
        assert_eq!(
            std::fs::read(home.join(".gemini/config/config.json")).unwrap(),
            config_before,
            "the new file is untouched by the refused Replace"
        );
        assert_eq!(
            std::fs::read(home.join(".antigravity/settings.json")).unwrap(),
            legacy_before_bytes,
            "the legacy file is untouched by the refused Replace"
        );
        let kept = store.load_record(&context.key()).unwrap().expect("record");
        assert_eq!(kept.mutation_id, old_record.mutation_id);
        assert!(kept.is_applied());
        assert_eq!(kept.files.len(), 2);
        assert_eq!(std::fs::read(&record_path).unwrap(), saved_before);
        assert!(store.verify_eligible_baseline(&kept).unwrap());

        // Explicit Undo restores both files from the previous proven baselines.
        let row = batch_two_undo(&context);
        assert_eq!(row.state, RowState::NotConfigured, "{row:?}");
        assert!(row.undo_completed);
        assert!(row.error.is_none(), "{row:?}");
        assert_eq!(
            std::fs::read_to_string(home.join(".gemini/config/config.json")).unwrap(),
            new_before
        );
        assert_eq!(
            std::fs::read_to_string(home.join(".antigravity/settings.json")).unwrap(),
            legacy_before
        );
        for relative in [".gemini/config/config.json", ".antigravity/settings.json"] {
            let text = std::fs::read_to_string(home.join(relative)).unwrap();
            assert!(!text.contains("sk-first"), "{relative}: {text}");
            assert!(!text.contains("sk-second"), "{relative}: {text}");
        }
        assert!(store.load_record(&context.key()).unwrap().is_none());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_two_later_user_edits_survive_undo_and_reconfigure() {
        for client in [
            "qwen-code",
            "copilot-cli",
            "grok-build",
            "kimi-code",
            "antigravity",
            "zed",
        ] {
            for reconfigure in [false, true] {
                let temp = test_tempdir();
                let home = temp.path().join("home");
                let context =
                    test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
                match client {
                    "qwen-code" => {
                        write_private_fixture(
                            &home.join(".qwen/settings.json"),
                            QWEN_PREEXISTING.as_bytes(),
                        );
                    }
                    "copilot-cli" => {
                        write_private_fixture(
                            &home.join(".copilot/providers.json"),
                            COPILOT_PROVIDERS_PREEXISTING.as_bytes(),
                        );
                        write_private_fixture(
                            &home.join(".copilot/settings.json"),
                            COPILOT_SETTINGS_PREEXISTING.as_bytes(),
                        );
                    }
                    "grok-build" => {
                        write_private_fixture(
                            &home.join(".grok/config.toml"),
                            GROK_PREEXISTING.as_bytes(),
                        );
                    }
                    "kimi-code" => {
                        write_private_fixture(
                            &home.join(".kimi-code/config.toml"),
                            KIMI_PREEXISTING.as_bytes(),
                        );
                    }
                    "antigravity" => {
                        write_private_fixture(
                            &home.join(".gemini/config/config.json"),
                            ANTIGRAVITY_PREEXISTING.as_bytes(),
                        );
                    }
                    "zed" => {
                        write_private_fixture(
                            &home.join(".config/zed/settings.json"),
                            ZED_PREEXISTING.as_bytes(),
                        );
                    }
                    _ => unreachable!(),
                }
                write_batch_two_client(&context, "sk-first");
                match client {
                    "qwen-code" => edit_qwen_later(&context),
                    "copilot-cli" => edit_copilot_later(&context),
                    "grok-build" => edit_grok_later(&context),
                    "kimi-code" => edit_kimi_later(&context),
                    "antigravity" => edit_antigravity_later(&context),
                    "zed" => edit_zed_later(&context),
                    _ => unreachable!(),
                }
                if reconfigure {
                    write_batch_two_client(&context, "sk-second");
                    let primary = adapters::config_path(&context).unwrap();
                    let text = std::fs::read_to_string(&primary).unwrap();
                    if client == "zed" {
                        assert!(text.contains("Alloto") && !text.contains("sk-second"));
                    } else {
                        assert!(
                            text.contains("sk-second") && !text.contains("sk-first"),
                            "{client}"
                        );
                    }
                }
                let row = batch_two_undo(&context);
                assert_eq!(row.state, RowState::NotConfigured, "{client}: {row:?}");
                assert!(row.error.is_none(), "{client}: {row:?}");

                match client {
                    "qwen-code" => {
                        let text =
                            std::fs::read_to_string(home.join(".qwen/settings.json")).unwrap();
                        assert!(text.contains("\"theme\": \"light\""), "{text}");
                        assert!(text.contains("\"language\": \"zh\""), "{text}");
                        assert!(text.contains("My Edited DeepSeek"), "{text}");
                        assert!(text.contains("user-model"), "{text}");
                        assert!(text.contains("\"name\": \"user-model\""), "{text}");
                        assert!(!text.contains("ALLOTO_API_KEY"), "{text}");
                        assert!(!text.contains("api.alloto.ai"), "{text}");
                        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                        let openai = value["modelProviders"]["openai"].as_array().unwrap();
                        let ids: Vec<&str> = openai
                            .iter()
                            .map(|entry| entry["id"].as_str().unwrap())
                            .collect();
                        assert_eq!(ids, ["deepseek-sample", "user-model"]);
                        assert!(
                            value
                                .get("modelProviders")
                                .unwrap()
                                .get("anthropic")
                                .is_none()
                        );
                        assert!(value.get("env").is_none());
                    }
                    "copilot-cli" => {
                        let providers_original = serde_json::from_slice::<serde_json::Value>(
                            &std::fs::read(home.join(".copilot/providers.json")).unwrap(),
                        )
                        .unwrap();
                        let names: Vec<&str> = providers_original["providers"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|entry| entry["name"].as_str().unwrap())
                            .collect();
                        assert_eq!(names.len(), 2, "{names:?}");
                        assert!(
                            names.contains(&"other") && names.contains(&"mine"),
                            "{names:?}"
                        );
                        let model_ids: Vec<&str> = providers_original["models"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|entry| entry["id"].as_str().unwrap())
                            .collect();
                        assert!(model_ids.contains(&"other-model"));
                        assert!(model_ids.contains(&"mine-model"));
                        let providers_text =
                            std::fs::read_to_string(home.join(".copilot/providers.json")).unwrap();
                        assert!(!providers_text.contains("sk-second"));
                        assert!(!providers_text.contains("sk-first"));
                        let settings =
                            std::fs::read_to_string(home.join(".copilot/settings.json")).unwrap();
                        assert!(settings.contains("\"theme\": \"light\""), "{settings}");
                        assert!(
                            settings.contains("\"model\": \"mine/mine-model\""),
                            "{settings}"
                        );
                        assert!(!settings.contains("alloto"), "{settings}");
                        assert!(!settings.contains("sk-second"), "{settings}");
                    }
                    "grok-build" => {
                        let text = std::fs::read_to_string(home.join(".grok/config.toml")).unwrap();
                        assert!(!text.contains("sk-second"), "{text}");
                        assert!(!text.contains("sk-first"), "{text}");
                        assert!(!text.contains("api.alloto.ai"), "{text}");
                        let document = text.parse::<toml_edit::DocumentMut>().unwrap();
                        assert_eq!(document["models"]["default"].as_str(), Some("mine"));
                        assert_eq!(document["ui"]["theme"].as_str(), Some("light"));
                        let tables = document["model"].as_table().unwrap();
                        assert!(tables["mine"].as_table().is_some());
                        assert!(tables["user-new"].as_table().is_some());
                        assert!(tables.get("alloto-claude-sample").is_none());
                        assert!(tables.get("alloto-gpt-sample").is_none());
                        let restored = tables
                            .get("alloto-deepseek-sample")
                            .unwrap()
                            .as_table()
                            .unwrap();
                        assert_eq!(
                            restored.get("base_url").and_then(toml_edit::Item::as_str),
                            Some("https://mine.example.invalid/v1")
                        );
                        assert_eq!(
                            restored.get("api_key").and_then(toml_edit::Item::as_str),
                            Some("MINE-SYNTHETIC-KEY")
                        );
                    }
                    "kimi-code" => {
                        let text =
                            std::fs::read_to_string(home.join(".kimi-code/config.toml")).unwrap();
                        assert!(!text.contains("sk-second"), "{text}");
                        assert!(!text.contains("sk-first"), "{text}");
                        assert!(!text.contains("api.alloto.ai"), "{text}");
                        let document = text.parse::<toml_edit::DocumentMut>().unwrap();
                        assert_eq!(document["default_model"].as_str(), Some("other/one"));
                        assert_eq!(document["theme"].as_str(), Some("light"));
                        let providers = document["providers"].as_table().unwrap();
                        assert!(providers["other"].is_table());
                        assert!(providers["mine"].is_table());
                        assert!(providers.get("alloto").is_none());
                        assert!(providers.get("alloto-gpt").is_none());
                        assert!(providers.get("alloto-claude").is_none());
                        let models = document["models"].as_table().unwrap();
                        assert!(models["other/one"].is_table());
                        assert!(models["mine/new"].is_table());
                        assert!(models.get("alloto/deepseek-sample").is_none());
                        assert!(models.get("alloto/claude-sample").is_none());
                        assert!(models.get("alloto/gpt-sample").is_none());
                    }
                    "antigravity" => {
                        let value: serde_json::Value = serde_json::from_slice(
                            &std::fs::read(home.join(".gemini/config/config.json")).unwrap(),
                        )
                        .unwrap();
                        assert_eq!(value["userSettings"]["theme"], "light");
                        assert_eq!(value["plugins"], serde_json::json!(["mine-plugin"]));
                        assert_eq!(value["gateway"]["enabled"], false);
                        assert_eq!(value["gateway"]["url"], "https://old.example.invalid");
                        assert_eq!(value["gateway"]["apiKey"], "OLD-SYNTHETIC-KEY");
                        assert_eq!(value["models"]["defaultModelId"], "old");
                        assert_eq!(value["models"]["list"], serde_json::json!([]));
                        let text = std::fs::read_to_string(home.join(".gemini/config/config.json"))
                            .unwrap();
                        assert!(!text.contains("sk-first") && !text.contains("sk-second"));
                    }
                    "zed" => {
                        let text = std::fs::read_to_string(home.join(".config/zed/settings.json"))
                            .unwrap();
                        assert!(!text.contains("sk-second") && !text.contains("sk-first"));
                        assert!(!text.contains("api.alloto.ai"), "{text}");
                        let document = crate::setup::jsonc::Doc::parse(&text).unwrap();
                        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));
                        assert!(matches!(
                            document.get(&["vim_mode"]).map(|node| &node.kind),
                            Some(crate::setup::jsonc::Kind::Bool(true))
                        ));
                        assert_eq!(
                            document.get_str(&["agent", "default_model", "provider"]),
                            Some("Keep")
                        );
                        assert_eq!(
                            document.get_str(&["agent", "default_model", "model"]),
                            Some("keep-model")
                        );
                        assert!(
                            document
                                .get(&["language_models", "openai_compatible", "Alloto"])
                                .is_none()
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn kimi_undo_refuses_when_a_later_user_entry_references_alloto() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "kimi-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        write_batch_two_client(&context, "sk-first");
        let path = home.join(".kimi-code/config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let edited = format!(
            "{text}\n[models.\"later/two\"]\nprovider = \"alloto\"\nmodel = \"two\"\nmax_context_size = 64000\n"
        );
        write_private_fixture(&path, edited.as_bytes());

        let row = batch_two_undo(&context);
        assert_eq!(row.state, RowState::Conflict, "{row:?}");
        assert_eq!(
            row.error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::Conflict)
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            edited,
            "a refused undo leaves the referencing entry and the file untouched"
        );
        let record = Store::for_context(&context)
            .load_record(&context.key())
            .unwrap()
            .expect("active record");
        assert!(record.is_applied());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn reseal_receipt(record: &mut Record, seal_field: &str, domain: &str) {
        let file = &mut record.files[0];
        let ownership = file.buddy_ownership.clone().expect("receipt");
        let manifest = serde_json::to_string(&ownership).unwrap();
        let after = file.after().expect("after hash");
        let seal = super::super::store::managed_value_hash(&format!(
            "{domain}\0{}\0{manifest}",
            after.hex()
        ));
        let field = file
            .managed
            .iter_mut()
            .find(|field| field.path == seal_field)
            .expect("seal field");
        field.value_hash = seal;
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn receipt_clients_fail_closed_on_missing_or_malformed_ownership() {
        for (client, relative, other_relative, seal_field, domain) in [
            (
                "qwen-code",
                ".qwen/settings.json",
                ".qwen/other.json",
                "modelProviders",
                "qwen-ownership",
            ),
            (
                "grok-build",
                ".grok/config.toml",
                ".grok/other.toml",
                "model.ownership",
                "grok-ownership",
            ),
            (
                "kimi-code",
                ".kimi-code/config.toml",
                ".kimi-code/other.toml",
                "models",
                "kimi-ownership",
            ),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
            let record = write_batch_two_client(&context, "sk-first");
            let store = Store::for_context(&context);
            let saved = store.record_path(&context.key());
            let active = std::fs::read(&saved).unwrap();
            let applied = std::fs::read(home.join(relative)).unwrap();

            let mut variants: Vec<(&str, Record)> = Vec::new();
            let mut missing = record.clone();
            missing.files[0].buddy_ownership = None;
            variants.push(("missing receipt", missing));

            let mut version = record.clone();
            version.files[0].buddy_ownership.as_mut().unwrap().version = 2;
            reseal_receipt(&mut version, seal_field, domain);
            variants.push(("wrong version", version));

            let mut added = record.clone();
            added.files[0].buddy_ownership.as_mut().unwrap().entries[0].added_available = true;
            reseal_receipt(&mut added, seal_field, domain);
            variants.push(("added available flag", added));

            let mut duplicate = record.clone();
            let manifest = duplicate.files[0].buddy_ownership.as_mut().unwrap();
            manifest.entries[1] = manifest.entries[0].clone();
            reseal_receipt(&mut duplicate, seal_field, domain);
            variants.push(("duplicate digest", duplicate));

            let mut short = record.clone();
            short.files[0].buddy_ownership.as_mut().unwrap().entries[0].entry_hash = "ab".repeat(4);
            reseal_receipt(&mut short, seal_field, domain);
            variants.push(("short digest", short));

            let mut uppercase = record.clone();
            uppercase.files[0].buddy_ownership.as_mut().unwrap().entries[0].entry_hash =
                "AB".repeat(32);
            reseal_receipt(&mut uppercase, seal_field, domain);
            variants.push(("uppercase digest", uppercase));

            let mut seal = record.clone();
            seal.files[0]
                .managed
                .iter_mut()
                .find(|field| field.path == seal_field)
                .unwrap()
                .value_hash = super::super::store::managed_value_hash("wrong-seal");
            variants.push(("wrong seal", seal));

            let mut after = record.clone();
            after.files[0].after_hash = Some("00".repeat(32));
            variants.push(("after hash changed", after));

            let mut format_changed = record.clone();
            format_changed.files[0].managed_format = ManagedFormat::Jsonc;
            variants.push(("wrong format", format_changed));

            let mut path_changed = record.clone();
            path_changed.files[0].path = home.join(other_relative).display().to_string();
            variants.push(("wrong path", path_changed));

            let mut outside_changed = record.clone();
            let outside = if client == "qwen-code" {
                home.join("settings.json")
            } else {
                home.join("config.toml")
            };
            outside_changed.files[0].path = outside.display().to_string();
            variants.push(("path outside the client folder", outside_changed));

            let mut client_changed = record.clone();
            client_changed.client_id = if client == "kimi-code" {
                "grok-build".to_owned()
            } else {
                "kimi-code".to_owned()
            };
            variants.push(("wrong client", client_changed));

            for (name, damaged) in variants {
                std::fs::write(&saved, serde_json::to_vec(&damaged).unwrap()).unwrap();
                let key = ApiKey::parse("sk-second").unwrap();
                let row = configure_one_at(&key, &batch_two_catalog(&key), &context);
                assert_eq!(row.state, RowState::Error, "{client} {name}: {row:?}");
                assert_eq!(
                    row.error.as_ref().map(|issue| issue.code),
                    Some(ErrorCode::RecoveryRequired),
                    "{client} {name}: {row:?}"
                );
                let undo = batch_two_undo(&context);
                assert_eq!(undo.state, RowState::Error, "{client} {name}: {undo:?}");
                assert_eq!(
                    undo.error.as_ref().map(|issue| issue.code),
                    Some(ErrorCode::RecoveryRequired),
                    "{client} {name}: {undo:?}"
                );
                assert_eq!(
                    std::fs::read(home.join(relative)).unwrap(),
                    applied,
                    "{client} {name}: the client file stays untouched"
                );
            }

            std::fs::write(&saved, active).unwrap();
            undo_client(&context);
            assert!(!home.join(relative).exists(), "{client}");
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn receipt_plan_is_checked_against_exact_output_before_any_mutation() {
        for client in ["qwen-code", "grok-build", "kimi-code"] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
            let key = ApiKey::parse("sk-first").unwrap();
            let catalog = batch_two_catalog(&key);
            let wire = Wire {
                key: &key,
                endpoint: catalog.endpoint(),
                models: catalog.models(),
                menu: None,
            };

            let mut bytes_tampered = adapters::plan_with_record(&context, &wire, None).unwrap();
            bytes_tampered.writes[0].bytes.push(b' ');
            let error = execute_plan(&context, bytes_tampered).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired, "{client}");
            assert!(
                !adapters::config_path(&context).unwrap().exists(),
                "{client}"
            );
            assert!(
                Store::for_context(&context)
                    .load_record(&context.key())
                    .unwrap()
                    .is_none(),
                "{client}"
            );

            let mut receipt_tampered = adapters::plan_with_record(&context, &wire, None).unwrap();
            receipt_tampered.writes[0]
                .buddy_ownership
                .as_mut()
                .unwrap()
                .entries[0]
                .id_hash = "00".repeat(32);
            let error = execute_plan(&context, receipt_tampered).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired, "{client}");
            assert!(
                !adapters::config_path(&context).unwrap().exists(),
                "{client}"
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn grok_requirements_preflight_refuses_before_any_state_or_lock() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "grok-build",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        write_private_fixture(
            &home.join(".grok/requirements.toml"),
            b"[models]\nallowed_models = [\"grok-*\"]\n",
        );
        let key = ApiKey::parse("sk-synthetic-grok").unwrap();
        let row = configure_one_at(&key, &batch_two_catalog(&key), &context);
        assert_eq!(row.state, RowState::Error, "{row:?}");
        assert_eq!(
            row.error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::Conflict)
        );
        assert!(
            !context.state_root.exists(),
            "no lock or state entry is created"
        );
        assert!(!home.join(".grok/config.toml").exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn copilot_exact_file_override_writes_the_registry_and_undoes() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let elsewhere = temp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let providers = elsewhere.join("custom-providers.json");
        let mut context = test_context("copilot-cli", &home, &state, Platform::MacOs);
        context
            .dirs
            .insert("copilot-cli", home.join("copilot-home"));
        context
            .dirs
            .insert(paths::COPILOT_PROVIDERS_CONFIG_KEY, providers.clone());
        let settings = home.join("copilot-home").join("settings.json");

        write_batch_two_client(&context, "sk-first");
        assert!(providers.is_file());
        assert!(settings.is_file());
        assert!(
            !home.join(".copilot").exists(),
            "the default folder stays untouched"
        );
        write_batch_two_client(&context, "sk-second");
        let text = std::fs::read_to_string(&providers).unwrap();
        assert!(text.contains("sk-second") && !text.contains("sk-first"));
        let shown = client_file_in(&context).unwrap();
        assert_eq!(shown.path, providers.display().to_string());
        assert!(shown.points_at_alloto);

        undo_client(&context);
        assert!(!providers.exists());
        assert!(!settings.exists());
        assert!(!home.join(".copilot").exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_two_hosted_contexts_stay_inside_the_synthetic_home() {
        for client in [
            "qwen-code",
            "copilot-cli",
            "grok-build",
            "kimi-code",
            "antigravity",
            "zed",
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("runner-home");
            let target = Target::native(client).expect("registry id");
            let state = paths::hosted_state_root(&home, Platform::MacOs);
            let context =
                TargetContext::resolve_hosted(&target, &home, state, Platform::MacOs).unwrap();
            write_batch_two_client(&context, "sk-first");
            write_batch_two_client(&context, "sk-second");
            let primary = adapters::config_path(&context).unwrap();
            assert!(
                primary.starts_with(&home),
                "{client}: {}",
                primary.display()
            );
            let text = std::fs::read_to_string(&primary).unwrap();
            if client == "zed" {
                assert!(text.contains("Alloto") && !text.contains("sk-second"));
            } else {
                assert!(text.contains("sk-second"), "{client}");
            }
            undo_client(&context);
            for path in adapters::potential_paths(&context) {
                assert!(path.starts_with(&home), "{client}: {}", path.display());
                assert!(!path.exists(), "{client}: {}", path.display());
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_three_hosted_contexts_stay_inside_the_synthetic_home() {
        for client in ["hermes-agent", "omp", "goose", "strix"] {
            let temp = test_tempdir();
            let home = temp.path().join("runner-home");
            let target = Target::native(client).expect("registry id");
            let state = paths::hosted_state_root(&home, Platform::MacOs);
            let context =
                TargetContext::resolve_hosted(&target, &home, state, Platform::MacOs).unwrap();
            let key = ApiKey::parse("sk-synthetic-hosted-b3").unwrap();
            let row = configure_one_at(&key, &catalog(&key), &context);
            assert_eq!(row.state, RowState::Configured, "{client}: {row:?}");
            let primary = adapters::config_path(&context).unwrap();
            assert!(
                primary.starts_with(&home),
                "{client}: {}",
                primary.display()
            );
            for path in adapters::potential_paths(&context) {
                assert!(path.starts_with(&home), "{client}: {}", path.display());
                assert!(path.exists(), "{client}: {}", path.display());
            }
            undo_client(&context);
            for path in adapters::potential_paths(&context) {
                assert!(path.starts_with(&home), "{client}: {}", path.display());
                assert!(!path.exists(), "{client}: {}", path.display());
            }
            assert!(
                context.state_root.starts_with(&home),
                "{client}: {}",
                context.state_root.display()
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_two_full_catalogs_fit_the_record_and_undo() {
        let models: Vec<Model> = (0..181)
            .map(|index| Model {
                id: if index % 3 == 0 {
                    format!("claude-model-{index}")
                } else if index % 3 == 1 {
                    format!("gpt-model-{index}")
                } else {
                    format!("other-model-{index}")
                },
                name: Some(format!("Model {index}")),
            })
            .collect();
        for client in [
            "qwen-code",
            "copilot-cli",
            "grok-build",
            "kimi-code",
            "antigravity",
            "zed",
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
            let key = ApiKey::parse("sk-first").unwrap();
            let catalog = Catalog::new(models.clone(), Endpoint::production(), &key);
            let row = configure_one_at(&key, &catalog, &context);
            assert_eq!(row.state, RowState::Configured, "{client}: {row:?}");
            let record = Store::for_context(&context)
                .load_record(&context.key())
                .unwrap()
                .unwrap();
            assert!(
                record.files.iter().all(|file| file.managed.len() <= 8),
                "{client}"
            );
            if matches!(client, "qwen-code" | "grok-build" | "kimi-code") {
                assert_eq!(
                    record.files[0]
                        .buddy_ownership
                        .as_ref()
                        .unwrap()
                        .entries
                        .len(),
                    181,
                    "{client}"
                );
            }

            let key = ApiKey::parse("sk-second").unwrap();
            let catalog = Catalog::new(models.clone(), Endpoint::production(), &key);
            let row = configure_one_at(&key, &catalog, &context);
            assert_eq!(row.state, RowState::Configured, "{client}: {row:?}");
            let primary = adapters::config_path(&context).unwrap();
            let text = std::fs::read_to_string(&primary).unwrap();
            if client == "zed" {
                assert!(text.contains("Alloto") && !text.contains("sk-second"));
            } else {
                assert!(
                    text.contains("sk-second") && !text.contains("sk-first"),
                    "{client}"
                );
            }
            match client {
                "qwen-code" => {
                    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                    let openai = value["modelProviders"]["openai"].as_array().unwrap();
                    let anthropic = value["modelProviders"]["anthropic"].as_array().unwrap();
                    assert_eq!(openai.len(), 120);
                    assert_eq!(anthropic.len(), 61);
                    assert_eq!(value["model"]["name"], "claude-model-0");
                    assert_eq!(value["security"]["auth"]["selectedType"], "anthropic");
                    for entry in openai.iter().chain(anthropic) {
                        assert_eq!(entry["envKey"], "ALLOTO_API_KEY");
                    }
                }
                "copilot-cli" => {
                    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                    assert_eq!(value["providers"].as_array().unwrap().len(), 3);
                    let models = value["models"].as_array().unwrap();
                    assert_eq!(models.len(), 181);
                    assert_eq!(models[0]["id"], "claude-model-0");
                    assert_eq!(models[0]["provider"], "alloto-claude");
                    let settings =
                        std::fs::read_to_string(home.join(".copilot/settings.json")).unwrap();
                    assert!(settings.contains("\"model\": \"alloto-claude/claude-model-0\""));
                }
                "grok-build" => {
                    let document = text.parse::<toml_edit::DocumentMut>().unwrap();
                    let tables = document["model"].as_table().unwrap();
                    assert_eq!(tables.len(), 181);
                    assert_eq!(
                        document["models"]["default"].as_str(),
                        Some("alloto-claude-model-0")
                    );
                    for (key, item) in tables.iter() {
                        let table = item.as_table().unwrap();
                        assert_eq!(
                            table.get("api_key").and_then(toml_edit::Item::as_str),
                            Some("sk-second"),
                            "{key}"
                        );
                    }
                }
                "kimi-code" => {
                    let document = text.parse::<toml_edit::DocumentMut>().unwrap();
                    assert_eq!(
                        document["default_model"].as_str(),
                        Some("alloto/claude-model-0")
                    );
                    assert_eq!(document["providers"].as_table().unwrap().len(), 3);
                    let models = document["models"].as_table().unwrap();
                    assert_eq!(models.len(), 181);
                    assert_eq!(
                        models["alloto/claude-model-0"]["provider"].as_str(),
                        Some("alloto-claude")
                    );
                    assert_eq!(
                        models["alloto/gpt-model-1"]["provider"].as_str(),
                        Some("alloto-gpt")
                    );
                    assert_eq!(
                        models["alloto/other-model-2"]["provider"].as_str(),
                        Some("alloto")
                    );
                }
                "antigravity" => {
                    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                    assert_eq!(value["models"]["defaultModelId"], "claude-model-0");
                    let list = value["models"]["list"].as_array().unwrap();
                    assert_eq!(list.len(), 181);
                    assert_eq!(list[0]["modelId"], "claude-model-0");
                    assert_eq!(list[180]["modelId"], "claude-model-180");
                    assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
                    assert_eq!(value["gateway"]["wireProtocol"], "openai");
                }
                "zed" => {
                    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                    let provider = &value["language_models"]["openai_compatible"]["Alloto"];
                    assert_eq!(provider["api_url"], "https://api.alloto.ai/v1");
                    let available = provider["available_models"].as_array().unwrap();
                    assert_eq!(available.len(), 181);
                    assert_eq!(available[0]["name"], "claude-model-0");
                    assert_eq!(available[180]["name"], "claude-model-180");
                    assert_eq!(value["agent"]["default_model"]["provider"], "Alloto");
                    assert_eq!(value["agent"]["default_model"]["model"], "claude-model-0");
                }
                _ => unreachable!(),
            }
            undo_client(&context);
            for path in adapters::potential_paths(&context) {
                assert!(!path.exists(), "{client}: {}", path.display());
            }
        }
    }

    /// Someone who clears out the folder with the script can still go back, or
    /// connect again.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn claude_desktop_recovers_from_a_deleted_script_folder() {
        for again in [false, true] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let context = test_context("claude-desktop", &home, &state, Platform::MacOs);
            let paths = adapters::potential_paths(&context);
            write_client(&context, "sk-first");
            std::fs::remove_dir_all(state.join("claude-desktop")).unwrap();
            if again {
                write_client(&context, "sk-second");
                assert!(paths.iter().all(|path| path.exists()));
            }
            undo_client(&context);
            assert!(paths.iter().all(|path| !path.exists()));
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn mixed_fixture_writes_claude_code_and_leaves_an_unsupported_client_untouched() {
        let temp = test_tempdir();
        let claude = synthetic_context(temp.path(), "claude-code");
        let settings = claude.home.join(".claude/settings.json");
        let before = std::fs::read(&settings).unwrap();
        let key = ApiKey::parse("sk-synthetic-mixed").unwrap();
        let catalog = catalog(&key);

        let claude_row = configure_one_at(&key, &catalog, &claude);
        assert!(
            matches!(claude_row.state, RowState::Configured),
            "{claude_row:?}"
        );
        let after_claude = std::fs::read(&settings).unwrap();
        assert_ne!(after_claude, before);
        let text = String::from_utf8(after_claude.clone()).unwrap();
        assert!(text.contains("ANTHROPIC_BASE_URL"), "{text}");
        assert!(text.contains("ANTHROPIC_AUTH_TOKEN"), "{text}");
        assert!(text.contains("ALLOTO_MANAGED"), "{text}");
        let status = status_row(&claude, &Store::for_context(&claude));
        assert_eq!(status.state, RowState::Configured);
        assert!(status.can_undo);

        let unsupported = test_context(
            "cursor",
            &claude.home,
            &temp.path().join("unsupported-state"),
            Platform::MacOs,
        );
        let unsupported_row = configure_one_at(&key, &catalog, &unsupported);
        assert_eq!(unsupported_row.state, RowState::Error);
        assert_eq!(
            unsupported_row.error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::InvalidConfig)
        );
        assert!(
            !unsupported.state_root.exists(),
            "an unsupported client must not create setup state"
        );
        assert_eq!(
            std::fs::read(&settings).unwrap(),
            after_claude,
            "the unsupported row must not change the configured client"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_three_preflight_refuses_invalid_yaml_before_any_state_or_write() {
        let key = ApiKey::parse("sk-synthetic-preflight").unwrap();
        let catalog = catalog(&key);
        for (client, relative, body) in [
            (
                "hermes-agent",
                ".hermes/config.yaml",
                "providers: {alloto: {api: https://api.alloto.ai/v1}}\n",
            ),
            (
                "omp",
                ".omp/agent/models.yml",
                "providers: &alloto\n  alloto: {}\n",
            ),
            (
                "goose",
                ".config/goose/config.yaml",
                "providers: {alloto: {enabled: true}}\n",
            ),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let path = home.join(relative);
            write_private_fixture(&path, body.as_bytes());
            let context = test_context(client, &home, &state, Platform::MacOs);
            let row = configure_one_at(&key, &catalog, &context);
            assert_eq!(row.state, RowState::Error, "{client}: {row:?}");
            assert!(
                matches!(
                    row.error.as_ref().map(|issue| issue.code),
                    Some(ErrorCode::Conflict | ErrorCode::InvalidConfig)
                ),
                "{client}: {row:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), body.as_bytes(), "{client}");
            assert!(
                !state.exists(),
                "{client}: a refused preflight must not create setup state"
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn goose_private_provider_json_undo_is_whole_file_and_conflicts_after_user_edit() {
        for edited in [false, true] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let context = test_context("goose", &home, &state, Platform::MacOs);
            let key = ApiKey::parse("sk-synthetic-goose").unwrap();
            let row = configure_one_at(&key, &catalog(&key), &context);
            assert_eq!(row.state, RowState::Configured, "{row:?}");

            let config = home.join(".config/goose/config.yaml");
            let provider = home
                .join(".config/goose/custom_providers")
                .join("alloto.json");
            let config_before = std::fs::read(&config).unwrap();
            let provider_before = std::fs::read(&provider).unwrap();
            assert!(String::from_utf8_lossy(&provider_before).contains("alloto"));
            if edited {
                let mut changed = provider_before.clone();
                changed.extend_from_slice(b"\n");
                write_private_fixture(&provider, &changed);
            }

            let target = Target::new(context.client.clone(), context.scope.clone());
            let report = undo_internal_at(Selection::Targets(vec![target]), state.clone(), &|_| {
                Ok(context.clone())
            });
            let row = &report.results[0];
            if edited {
                assert_eq!(row.state, RowState::Conflict, "{row:?}");
                assert_eq!(
                    row.error.as_ref().map(|issue| issue.code),
                    Some(ErrorCode::Conflict)
                );
                assert_eq!(
                    std::fs::read(&provider).unwrap(),
                    {
                        let mut changed = provider_before.clone();
                        changed.extend_from_slice(b"\n");
                        changed
                    },
                    "the edited provider JSON must not be deleted or changed"
                );
                assert_eq!(
                    std::fs::read(&config).unwrap(),
                    config_before,
                    "the rest of the undo must not be partly applied"
                );
                assert!(
                    Store::for_context(&context)
                        .load_record(&context.key())
                        .unwrap()
                        .is_some(),
                    "the record stays active after a refused undo"
                );
            } else {
                assert_eq!(row.state, RowState::NotConfigured, "{row:?}");
                assert!(row.error.is_none(), "{row:?}");
                assert!(
                    !provider.exists(),
                    "an untouched Alloto-created JSON is removed"
                );
                assert!(
                    !config.exists(),
                    "an untouched Alloto-created YAML is removed"
                );
                assert!(
                    Store::for_context(&context)
                        .load_record(&context.key())
                        .unwrap()
                        .is_none()
                );
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn batch_three_clients_configure_and_undo_through_the_executor() {
        for client in ["hermes-agent", "omp", "goose", "strix"] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let context = test_context(client, &home, &state, Platform::MacOs);
            let key = ApiKey::parse("sk-synthetic-batch3").unwrap();
            let row = configure_one_at(&key, &catalog(&key), &context);
            assert_eq!(row.state, RowState::Configured, "{client}: {row:?}");
            assert!(
                client_file_in(&context).unwrap().points_at_alloto,
                "{client} should point at Alloto after configure"
            );
            let record = Store::for_context(&context)
                .load_record(&context.key())
                .unwrap()
                .expect("active record");
            assert!(record.is_applied(), "{client}");
            assert!(record.files.iter().all(|file| file.private), "{client}");
            undo_client(&context);
            let paths = adapters::potential_paths(&context);
            assert!(!paths.is_empty(), "{client}");
            assert!(
                paths.iter().all(|path| !path.exists()),
                "{client}: undo removes the files Alloto created"
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn strix_undo_puts_the_old_connection_back_and_keeps_later_changes() {
        // `LLM_EXTRA_HEADERS` is an object here: Strix takes it either way.
        let before = r#"{
  "env": {
    "STRIX_LLM": "openrouter/other",
    "LLM_API_KEY": "synthetic-saved",
    "STRIX_EFFORT_LLMS": "openrouter/small",
    "LLM_EXTRA_HEADERS": {"X-Tenant": "mine"}
  }
}"#;
        let ours = "sk-synthetic-strix";
        // What Strix saves after a run with a search key in the shell.
        let with_search =
            |text: &str| text.replace("\n  }", ",\n    \"EXA_API_KEY\": \"later\"\n  }");
        for (change, expected) in [
            (None, before.to_owned()),
            (Some(("", "")), with_search(before)),
            (
                // Another connection picked since: only Alloto's key goes.
                Some((
                    "https://api.alloto.ai/v1",
                    "https://later.example.invalid/v1",
                )),
                String::new(),
            ),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context("strix", &home, &temp.path().join("state"), Platform::MacOs);
            let config = home.join(".strix").join("cli-config.json");
            std::fs::create_dir_all(config.parent().unwrap()).unwrap();
            write_private_fixture(&config, before.as_bytes());
            let key = ApiKey::parse(ours).unwrap();
            let row = configure_one_at(&key, &catalog(&key), &context);
            assert_eq!(row.state, RowState::Configured, "{row:?}");
            let applied = std::fs::read_to_string(&config).unwrap();
            assert!(applied.contains(ours) && !applied.contains("X-Tenant"));
            if let Some((from, to)) = change {
                let edited = with_search(&applied.replace(from, to));
                write_private_fixture(&config, edited.as_bytes());
            }
            undo_client(&context);
            let after = std::fs::read_to_string(&config).unwrap();
            assert!(!after.contains(ours), "{after}");
            if expected.is_empty() {
                assert!(
                    after.contains("https://later.example.invalid/v1"),
                    "{after}"
                );
                assert!(after.contains("\"EXA_API_KEY\": \"later\""), "{after}");
            } else if change.is_none() {
                assert_eq!(after, expected);
            } else {
                // The settings that were taken out come back at the end.
                let settings =
                    |text: &str| -> serde_json::Value { serde_json::from_str(text).unwrap() };
                assert_eq!(settings(&after), settings(&expected));
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn strix_with_every_setting_in_use_still_fits_the_record() {
        let names = [
            "STRIX_LLM",
            "LLM_API_KEY",
            "OPENAI_API_KEY",
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
            "STRIX_EFFORT_LLMS",
            "LLM_EXTRA_HEADERS",
            "LLM_EXTRA_BODY",
            "STRIX_DEDUPE_MODEL",
            "DEDUPE_LLM_API_KEY",
            "STRIX_ACTION_APPROVAL_MODEL",
            "ACTION_APPROVAL_API_KEY",
        ];
        let env: std::collections::BTreeMap<_, _> =
            names.iter().map(|name| (*name, "mine")).collect();
        let before = serde_json::json!({ "env": env }).to_string();
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("strix", &home, &temp.path().join("state"), Platform::MacOs);
        let config = home.join(".strix").join("cli-config.json");
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        write_private_fixture(&config, before.as_bytes());
        let key = ApiKey::parse("sk-synthetic-strix").unwrap();
        let row = configure_one_at(&key, &catalog(&key), &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        assert!(!std::fs::read_to_string(&config).unwrap().contains("mine"));
        undo_client(&context);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), before);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn hermes_undo_checks_final_yaml_and_dotenv_before_any_mutation() {
        let key = ApiKey::parse("sk-synthetic-hermes-projected").unwrap();
        let cfg = "providers:\n  relay:\n    api: ${RELAY_URL}\n    key_env: ${RELAY_NAME}\n";
        let baseline = b"ALLOTO_API_KEY=synthetic-saved\nRELAY_NAME=RELAY_KEY\nRELAY_KEY=independent\nRELAY_URL=https://foreign.example.invalid/v1\n";
        for (edit_yaml, alias, allowed) in [
            (Some(""), "RELAY_KEY=${ALLOTO_API_KEY}", false),
            (Some("theme: dark\n"), "RELAY_KEY=${ALLOTO_API_KEY}", false),
            (Some(""), "REL\0AY_KEY=${ALLOTO_API_KEY}", false),
            (Some("theme: dark\n"), "RELAY_KEY=still-independent", true),
            (None, "RELAY_KEY=${ALLOTO_API_KEY}", true),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let context = test_context("hermes-agent", &home, &state, Platform::MacOs);
            let dir = home.join(".hermes");
            std::fs::create_dir_all(&dir).unwrap();
            let yaml = dir.join("config.yaml");
            let env = dir.join(".env");
            write_private_fixture(&yaml, cfg.as_bytes());
            write_private_fixture(&env, baseline);
            let row = configure_one_at(&key, &catalog(&key), &context);
            assert_eq!(row.state, RowState::Configured, "{row:?}");
            let applied = std::fs::read_to_string(&yaml).unwrap();
            if let Some(edit) = edit_yaml {
                write_private_fixture(&yaml, format!("{applied}{edit}").as_bytes());
            } else {
                std::fs::remove_file(&yaml).unwrap();
            }
            let edited_env = std::fs::read_to_string(&env)
                .unwrap()
                .replace("RELAY_KEY=independent", alias);
            write_private_fixture(&env, edited_env.as_bytes());
            let store = Store::for_context(&context);
            let record_path = store.record_path(&context.key());
            let journal_before = std::fs::read(store.journal_path()).unwrap();
            let record_before = std::fs::read(&record_path).unwrap();
            let record = store.load_record(&context.key()).unwrap().unwrap();
            let row = undo_one_with_context(&record, &context);
            if allowed {
                assert!(row.undo_completed, "{row:?}");
                let expected = String::from_utf8(baseline.to_vec())
                    .unwrap()
                    .replace("RELAY_KEY=independent", alias);
                assert_eq!(std::fs::read_to_string(&env).unwrap(), expected);
                if let Some(edit) = edit_yaml {
                    assert_eq!(
                        std::fs::read_to_string(&yaml).unwrap(),
                        format!("{cfg}{edit}")
                    );
                } else {
                    assert!(!yaml.exists());
                }
            } else {
                assert_eq!(row.state, RowState::Conflict, "{row:?}");
                let issue = row.error.unwrap();
                assert_eq!(issue.code, ErrorCode::Conflict);
                assert!(!issue.message.contains("synthetic-"));
                assert_eq!(
                    std::fs::read_to_string(&yaml).unwrap(),
                    format!("{applied}{}", edit_yaml.unwrap())
                );
                assert_eq!(std::fs::read_to_string(&env).unwrap(), edited_env);
                assert_eq!(std::fs::read(&record_path).unwrap(), record_before);
                assert_eq!(std::fs::read(store.journal_path()).unwrap(), journal_before);
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn hermes_exact_restore_refuses_an_unsafe_saved_pair() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("hermes-agent", &home, &state, Platform::MacOs);
        let dir = home.join(".hermes");
        let yaml = dir.join("config.yaml");
        let env = dir.join(".env");
        write_private_fixture(&yaml, b"providers:\n  alloto:\n    api: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n");
        write_private_fixture(&env, b"ALLOTO_API_KEY=synthetic-saved\n");
        let record = configure_temp(&context);
        let store = Store::for_context(&context);
        let yaml_before = std::fs::read(&yaml).unwrap();
        let env_before = std::fs::read(&env).unwrap();
        let journal_before = std::fs::read(store.journal_path()).unwrap();
        let row = undo_record_inner(
            &record,
            &context,
            &store,
            UndoPolicy::ExactOnly,
            &adapters::antigravity::GatewayEnv::default(),
        )
        .unwrap();
        assert_eq!(row.state, RowState::Error, "{row:?}");
        assert!(!row.undo_completed);
        assert_eq!(row.error.unwrap().code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&yaml).unwrap(), yaml_before);
        assert_eq!(std::fs::read(&env).unwrap(), env_before);
        assert_eq!(std::fs::read(store.journal_path()).unwrap(), journal_before);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn hermes_recovery_does_not_credit_a_misrouted_terminal_pair() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("hermes-agent", &home, &state, Platform::MacOs);
        let store = Store::for_context(&context);
        let initial = configure_temp(&context);
        let yaml = home.join(".hermes/config.yaml");
        let original = std::fs::read_to_string(&yaml).unwrap();
        let mut pending = initial.clone();
        pending.status = "pending".to_owned();
        pending.phase = "written".to_owned();

        // The interrupted writer's identities and file hashes match, but the
        // routing is unsafe (e.g. a transaction from the older planner).
        let config = pending
            .files
            .iter_mut()
            .find(|file| file.path().ends_with("config.yaml"))
            .unwrap();
        let bytes = original.replace(
            "  alloto:\n",
            "  relay:\n    api: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n  alloto:\n",
        );
        std::fs::write(config.path(), &bytes).unwrap();
        config.after_hash = Some(fsops::hash_bytes(bytes.as_bytes()).hex());
        let mut active = pending.clone();
        active.status = "applied".to_owned();
        active.phase = "applied".to_owned();
        store.save_record(&active).unwrap();
        store.journal_begin(&pending).unwrap();
        let before = std::fs::read(store.journal_path()).unwrap();
        let issue = store.recover_target(&context).unwrap_err();
        assert_eq!(issue.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(store.journal_path()).unwrap(), before);
        assert_eq!(store.pending_target_keys().unwrap(), [context.key()].into());
        assert_eq!(std::fs::read_to_string(&yaml).unwrap(), bytes);

        std::fs::write(&yaml, original).unwrap();
        store.save_record(&initial).unwrap();
        let mut valid_pending = initial;
        valid_pending.status = "pending".to_owned();
        valid_pending.phase = "written".to_owned();
        store.journal_begin(&valid_pending).unwrap();
        store.recover_target(&context).unwrap();
        assert!(store.pending_target_keys().unwrap().is_empty());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn omp_undo_refuses_a_stranded_role_before_any_mutation() {
        let key = ApiKey::parse("sk-synthetic-omp-undo").unwrap();
        let catalog = catalog(&key);
        for (from, to) in [
            ("alloto/alloto-model-a", "alloto/claude-model-a"),
            (
                "modelRoles:\n",
                "modelRoles:\n  smol: alloto/claude-model-a\n",
            ),
            (
                "modelRoles:\n",
                "modelPresets:\n  dormant:\n    modelRoles:\n      smol: 'other/small, alloto/claude-model-a:high'\nmodelRoles:\n",
            ),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let context = test_context("omp", &home, &state, Platform::MacOs);
            let row = configure_one_at(&key, &catalog, &context);
            assert_eq!(row.state, RowState::Configured, "{row:?}");
            let store = Store::for_context(&context);
            let record = store
                .load_record(&context.key())
                .unwrap()
                .expect("active record");
            let models_path = home.join(".omp/agent/models.yml");
            let config_path = home.join(".omp/agent/config.yml");
            let models_before = std::fs::read(&models_path).unwrap();
            let configured_config = std::fs::read_to_string(&config_path).unwrap();
            let edited = configured_config.replace(from, to);
            assert_ne!(edited, configured_config);
            write_private_fixture(&config_path, edited.as_bytes());
            let config_before = std::fs::read(&config_path).unwrap();
            let record_before = std::fs::read(store.record_path(&context.key())).unwrap();
            let journal_before = std::fs::read(store.journal_path()).unwrap();
            let state_before = std::fs::read_dir(&state)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();

            let row = undo_record_inner(
                &record,
                &context,
                &store,
                UndoPolicy::AllowMerge,
                &adapters::antigravity::GatewayEnv::default(),
            )
            .unwrap();
            assert_eq!(row.state, RowState::Conflict, "{row:?}");
            assert!(!row.undo_completed);
            let issue = row.error.expect("conflict");
            assert_eq!(issue.code, ErrorCode::Conflict);
            assert!(!issue.message.contains("claude-model-a"));
            assert!(!issue.message.contains("sk-synthetic-omp-undo"));
            assert_eq!(std::fs::read(&models_path).unwrap(), models_before);
            assert_eq!(std::fs::read(&config_path).unwrap(), config_before);
            assert_eq!(
                std::fs::read(store.record_path(&context.key())).unwrap(),
                record_before,
                "the active record must not be rewritten"
            );
            assert_eq!(
                store
                    .load_record(&context.key())
                    .unwrap()
                    .unwrap()
                    .mutation_id,
                record.mutation_id
            );
            assert!(store.pending_target_keys().unwrap().is_empty());
            assert_eq!(std::fs::read(store.journal_path()).unwrap(), journal_before);
            let state_after = std::fs::read_dir(&state)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();
            assert_eq!(state_after, state_before, "no state entry is added");

            // The exact-only route refuses the same edited merge before any
            // mutation too.
            let issue = undo_record_inner(
                &record,
                &context,
                &store,
                UndoPolicy::ExactOnly,
                &adapters::antigravity::GatewayEnv::default(),
            )
            .unwrap_err();
            assert_eq!(issue.code, ErrorCode::Conflict);
            assert_eq!(std::fs::read(&models_path).unwrap(), models_before);
            assert_eq!(std::fs::read(&config_path).unwrap(), config_before);
            assert!(store.pending_target_keys().unwrap().is_empty());

            // A later choice that points at another provider remains a valid
            // undo: the restored models file has no Alloto role to strand.
            let other = configured_config
                .replace("alloto/alloto-model-a", "other/model")
                .replace("smol: alloto/claude-model-a", "smol: other/small");
            write_private_fixture(&config_path, other.as_bytes());
            let row = undo_record_inner(
                &record,
                &context,
                &store,
                UndoPolicy::AllowMerge,
                &adapters::antigravity::GatewayEnv::default(),
            )
            .unwrap();
            assert_eq!(row.state, RowState::NotConfigured, "{row:?}");
            assert!(row.undo_completed, "{row:?}");
            assert!(!models_path.exists());
            assert_eq!(std::fs::read_to_string(&config_path).unwrap(), other);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn omp_undo_keeps_a_preexisting_alias_the_restored_models_provide() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("omp", &home, &state, Platform::MacOs);
        let models_before = "providers:\n  alloto:\n    name: Old\n    baseUrl: https://old.example.invalid/v1\n    api: openai-completions\n    apiKey: SYNTHETIC-OLD-KEY\n    models:\n      - id: claude-model-a\n        name: Claude A\n";
        let config_before = "theme: dark\nmodelRoles:\n  default: old/model\n  smol: alloto/claude-model-a\n  slow: other/slow\n";
        let folder = home.join(".omp/agent");
        std::fs::create_dir_all(&folder).unwrap();
        write_private_fixture(&folder.join("models.yml"), models_before.as_bytes());
        write_private_fixture(&folder.join("config.yml"), config_before.as_bytes());
        let key = ApiKey::parse("sk-synthetic-omp-valid-undo").unwrap();
        let row = configure_one_at(&key, &catalog(&key), &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        let configured = std::fs::read_to_string(folder.join("config.yml")).unwrap();
        assert!(
            configured.contains("  smol: alloto/claude-model-a\n"),
            "{configured}"
        );
        assert!(configured.contains("  slow: other/slow\n"), "{configured}");
        assert!(
            configured.contains("  default: alloto/alloto-model-a\n"),
            "{configured}"
        );

        let row = undo_one_with_context(
            &Store::for_context(&context)
                .load_record(&context.key())
                .unwrap()
                .unwrap(),
            &context,
        );
        assert_eq!(row.state, RowState::NotConfigured, "{row:?}");
        assert!(row.undo_completed, "{row:?}");
        assert_eq!(
            std::fs::read_to_string(folder.join("models.yml")).unwrap(),
            models_before
        );
        assert_eq!(
            std::fs::read_to_string(folder.join("config.yml")).unwrap(),
            config_before
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn omp_reconfigure_refuses_a_catalog_shrink_that_would_strand_a_role() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("omp", &home, &state, Platform::MacOs);
        let config_before = "theme: dark\nmodelRoles:\n  default: old/model\n  slow: other/slow\nmodelPresets:\n  dormant:\n    modelRoles:\n      smol: alloto/alloto-model-a, alloto/claude-model-a:max\n      advisor: null\n";
        let folder = home.join(".omp/agent");
        std::fs::create_dir_all(&folder).unwrap();
        write_private_fixture(&folder.join("config.yml"), config_before.as_bytes());
        let key = ApiKey::parse("sk-synthetic-omp-shrink").unwrap();
        let catalog_with = |ids: &[&str]| {
            Catalog::new(
                ids.iter()
                    .map(|id| Model {
                        id: (*id).to_owned(),
                        name: None,
                    })
                    .collect(),
                Endpoint::production(),
                &key,
            )
        };
        let full = catalog_with(&["alloto-model-a", "claude-model-a"]);
        let shrunk = catalog_with(&["alloto-model-a"]);
        let row = configure_one_at(&key, &full, &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        let store = Store::for_context(&context);
        let record_before = store
            .load_record(&context.key())
            .unwrap()
            .expect("active record");
        let models_before = std::fs::read(folder.join("models.yml")).unwrap();
        let config_before = std::fs::read(folder.join("config.yml")).unwrap();
        let record_bytes = std::fs::read(store.record_path(&context.key())).unwrap();
        let journal_before = std::fs::read(store.journal_path()).unwrap();

        let row = configure_one_at(&key, &shrunk, &context);
        assert_eq!(row.state, RowState::Error, "{row:?}");
        let issue = row.error.expect("conflict");
        assert_eq!(issue.code, ErrorCode::Conflict);
        assert!(!issue.message.contains("claude-model-a"));
        assert!(!issue.message.contains("sk-synthetic-omp-shrink"));
        assert_eq!(std::fs::read(store.journal_path()).unwrap(), journal_before);
        assert_eq!(
            std::fs::read(folder.join("models.yml")).unwrap(),
            models_before
        );
        assert_eq!(
            std::fs::read(folder.join("config.yml")).unwrap(),
            config_before
        );
        assert_eq!(
            std::fs::read(store.record_path(&context.key())).unwrap(),
            record_bytes
        );
        assert_eq!(
            store
                .load_record(&context.key())
                .unwrap()
                .unwrap()
                .mutation_id,
            record_before.mutation_id
        );

        // A catalog that still provides the alias can replace and keeps both
        // the alias and the unrelated role.
        let row = configure_one_at(&key, &full, &context);
        assert_eq!(row.state, RowState::Configured, "{row:?}");
        let config_after = std::fs::read_to_string(folder.join("config.yml")).unwrap();
        assert!(
            config_after.contains("      smol: alloto/alloto-model-a, alloto/claude-model-a:max\n"),
            "{config_after}"
        );
        assert!(
            config_after.contains("  slow: other/slow\n"),
            "{config_after}"
        );
        assert!(
            config_after.contains("  default: alloto/alloto-model-a\n"),
            "{config_after}"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn inventory_lists_only_eligible_applied_current_backups() {
        let temp = test_tempdir();
        let context = synthetic_context(temp.path(), "claude-code");
        let record = configure_temp(&context);

        let inventory = inventory_for(&context);

        assert!(inventory.issues.is_empty(), "{:?}", inventory.issues);
        assert_eq!(inventory.backups.len(), 1);
        let entry = &inventory.backups[0];
        assert_eq!(entry.client_id, "claude-code");
        assert_eq!(entry.scope, "native");
        assert_eq!(entry.mutation_id, record.mutation_id);
        assert!(entry.created_at > 0);
        assert_eq!(entry.reference().unwrap(), backup_ref(&record));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn inventory_withholds_a_pending_target_but_keeps_another_entry() {
        let temp = test_tempdir();
        let claude = synthetic_context(temp.path(), "claude-code");
        let codex = synthetic_context(temp.path(), "codex");
        let claude_record = configure_temp(&claude);
        configure_temp(&codex);
        // A synthetic unfinished mutation for the same target. Inventory must
        // withhold that target without touching or recovering the journal.
        Store::for_context(&claude)
            .journal_begin(&claude_record)
            .unwrap();

        let inventory = inventory_for(&claude);

        assert_eq!(inventory.backups.len(), 1, "{:?}", inventory.backups);
        assert_eq!(inventory.backups[0].client_id, "codex");
        assert_eq!(inventory.issues.len(), 1);
        assert_eq!(inventory.issues[0].code, ErrorCode::RecoveryRequired);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn restore_rejects_a_stale_generation_without_writing() {
        let temp = test_tempdir();
        let context = synthetic_context(temp.path(), "claude-code");
        let first = configure_temp(&context);
        let first_ref = backup_ref(&first);
        let current = configure_temp(&context);
        assert_ne!(first.mutation_id, current.mutation_id);
        let path = context.home.join(".claude/settings.json");
        let before = std::fs::read(&path).unwrap();

        let report = restore_for(&context, std::slice::from_ref(&first_ref));

        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].state, RowState::Error);
        assert_eq!(
            report.results[0].error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::Conflict)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let stored = Store::for_context(&context)
            .load_record(&context.key())
            .unwrap()
            .unwrap();
        assert_eq!(stored.mutation_id, current.mutation_id);
        assert!(stored.is_applied());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn restore_rejects_a_pending_mutation_without_recovering_it() {
        let temp = test_tempdir();
        let context = synthetic_context(temp.path(), "claude-code");
        let record = configure_temp(&context);
        Store::for_context(&context).journal_begin(&record).unwrap();
        let path = context.home.join(".claude/settings.json");
        let before = std::fs::read(&path).unwrap();

        let report = restore_for(&context, &[backup_ref(&record)]);

        assert_eq!(report.results.len(), 1);
        assert_eq!(
            report.results[0].error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::RecoveryRequired)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            Store::for_context(&context)
                .pending_target_keys()
                .unwrap()
                .contains(&context.key()),
            "the pending journal entry must stay pending, not be recovered by the restore"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn restore_selected_restores_only_the_current_generation_and_leaves_other_records() {
        let temp = test_tempdir();
        let claude = synthetic_context(temp.path(), "claude-code");
        let codex = synthetic_context(temp.path(), "codex");
        configure_temp(&claude);
        configure_temp(&codex);
        let current = configure_temp(&claude);
        let codex_record = Store::for_context(&codex)
            .load_record(&codex.key())
            .unwrap()
            .unwrap();
        let claude_path = claude.home.join(".claude/settings.json");
        let codex_config = codex.home.join(".codex/config.toml");
        let codex_before = std::fs::read(&codex_config).unwrap();

        let report = restore_for(&claude, &[backup_ref(&current)]);

        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].state, RowState::NotConfigured);
        assert!(report.results[0].error.is_none());
        assert!(
            report.results[0].undo_completed,
            "the journaled exact restore completed: {:?}",
            report.results[0]
        );
        assert_eq!(
            std::fs::read(&claude_path).unwrap(),
            b"{}\n",
            "the selected generation restores its exact baseline bytes"
        );
        assert!(
            Store::for_context(&claude)
                .load_record(&claude.key())
                .unwrap()
                .is_none(),
            "the restored generation is archived, not still current"
        );
        assert_eq!(
            std::fs::read(&codex_config).unwrap(),
            codex_before,
            "an unselected client record is untouched"
        );
        let codex_after = Store::for_context(&codex)
            .load_record(&codex.key())
            .unwrap()
            .unwrap();
        assert_eq!(codex_after.mutation_id, codex_record.mutation_id);
        assert!(codex_after.is_applied());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn restore_selected_removes_a_config_that_was_originally_absent() {
        let temp = test_tempdir();
        let context = synthetic_context(temp.path(), "claude-code");
        let path = context.home.join(".claude/settings.json");
        std::fs::remove_file(&path).unwrap();
        let record = configure_temp(&context);
        assert!(path.is_file());

        let report = restore_for(&context, &[backup_ref(&record)]);

        assert_eq!(report.results[0].state, RowState::NotConfigured);
        assert!(!path.try_exists().unwrap());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn restore_rejects_an_incomplete_journal_tail_without_repairing_it() {
        let temp = test_tempdir();
        let context = synthetic_context(temp.path(), "claude-code");
        let record = configure_temp(&context);
        let path = context.home.join(".claude/settings.json");
        let before = std::fs::read(&path).unwrap();
        let store = Store::for_context(&context);
        // A later writer left half a begin line after the last newline.
        let mut journal = std::fs::read(store.journal_path()).unwrap();
        journal.extend_from_slice(br#"{"mutation_id":"torn","target_key":"#);
        write_private_fixture(&store.journal_path(), &journal);

        let report = restore_for(&context, &[backup_ref(&record)]);

        assert_eq!(report.results.len(), 1);
        assert_eq!(
            report.results[0].error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::RecoveryRequired)
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "a torn journal tail must not start an exact restore"
        );
        assert_eq!(
            std::fs::read(store.journal_path()).unwrap(),
            journal,
            "the exact route must not truncate or repair the journal tail"
        );
        let stored = store.load_record(&context.key()).unwrap().unwrap();
        assert_eq!(stored.mutation_id, record.mutation_id);
        assert!(stored.is_applied());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn restore_selected_refuses_a_client_edit_before_undo_planning() {
        let temp = test_tempdir();
        let context = synthetic_context(temp.path(), "codex");
        let record = configure_temp(&context);
        let config = context.home.join(".codex/config.toml");
        let mut edited = std::fs::read(&config).unwrap();
        edited.extend_from_slice(b"\n[later]\nunrelated_edit = \"kept\"\n");
        let store = Store::for_context(&context);
        let journal_before = std::fs::read(store.journal_path()).unwrap();
        let generations = store.backup_dir(&context.key(), &record.mutation_id);
        let generations = generations.parent().unwrap();
        let generation_count = std::fs::read_dir(generations).unwrap().count();

        let report = restore_selected_with(
            &[backup_ref(&record)],
            |_| Ok(context.clone()),
            // A normal client save after eligibility checks, before planning writes.
            || write_private_fixture(&config, &edited),
        );

        assert_eq!(report.results.len(), 1);
        let row = &report.results[0];
        assert_eq!(row.state, RowState::Error);
        assert!(!row.undo_completed, "a refused restore is not credited");
        assert_eq!(
            row.error.as_ref().map(|issue| issue.code),
            Some(ErrorCode::Conflict)
        );
        assert!(
            row.error
                .as_ref()
                .is_some_and(|issue| issue.message.contains("merge")),
            "the refusal must say it would merge later edits: {row:?}"
        );
        assert_eq!(
            std::fs::read(&config).unwrap(),
            edited,
            "the edited config is untouched"
        );
        assert_eq!(
            std::fs::read(store.journal_path()).unwrap(),
            journal_before,
            "a refused merge writes no journal entry"
        );
        assert_eq!(
            std::fs::read_dir(generations).unwrap().count(),
            generation_count,
            "a refused restore does not stage a rollback generation"
        );
        let stored = store.load_record(&context.key()).unwrap().unwrap();
        assert_eq!(stored.mutation_id, record.mutation_id);
        assert!(stored.is_applied());

        let undo = undo_one_with_context(&record, &context);
        assert_eq!(undo.state, RowState::NotConfigured, "{undo:?}");
        assert!(undo.undo_completed, "the completed merge undo is credited");
        let config = std::fs::read_to_string(&config).unwrap();
        assert!(config.contains("model = \"old\""), "{config}");
        assert!(config.contains("unrelated_edit = \"kept\""), "{config}");
        assert!(!config.contains("alloto-model-a"), "{config}");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn completed_synthetic_undo_credits_only_the_verified_row() {
        let temp = test_tempdir();
        let context = synthetic_context(temp.path(), "claude-code");
        let record = configure_temp(&context);
        let home = context.home.clone();
        let state = context.state_root.clone();
        let resolve_state = state.clone();
        let resolve = |target: &Target| {
            TargetContext::resolve_hosted(target, &home, resolve_state.clone(), Platform::MacOs)
        };
        let target = Target::native("claude-code").expect("registered client");

        let completed = super::undo_internal_at(
            Selection::Targets(vec![target.clone()]),
            state.clone(),
            &resolve,
        );
        assert_eq!(completed.command, "undo");
        assert_eq!(completed.results.len(), 1);
        let row = &completed.results[0];
        assert_eq!(row.state, RowState::NotConfigured);
        assert!(row.error.is_none());
        assert!(row.undo_completed, "finish_undo proved the undo: {row:?}");
        assert_eq!(
            serde_json::to_value(&completed).unwrap()["results"][0],
            json!({
                "client_id": "claude-code",
                "scope": "native",
                "state": "not_configured",
                "can_undo": false,
            }),
            "the completion signal must not add or rename a JSON key"
        );
        assert_eq!(
            std::fs::read(context.home.join(".claude/settings.json")).unwrap(),
            b"{}\n"
        );

        // A second undo has no active record: a no-op row is not credited.
        let absent = super::undo_internal_at(Selection::Targets(vec![target]), state, &resolve);
        assert_eq!(absent.results.len(), 1);
        assert_eq!(absent.results[0].state, RowState::NotConfigured);
        assert!(absent.results[0].error.is_none());
        assert!(
            !absent.results[0].undo_completed,
            "an absent record is not a completed undo: {:?}",
            absent.results[0]
        );

        // A stale exact restore reports an error and is never credited.
        let refused = restore_for(&context, &[backup_ref(&record)]);
        assert_eq!(refused.results.len(), 1);
        assert_eq!(refused.results[0].state, RowState::Error);
        assert!(refused.results[0].error.is_some());
        assert!(
            !refused.results[0].undo_completed,
            "an error row is not a completed undo: {:?}",
            refused.results[0]
        );
    }

    #[test]
    fn confirm_in_client_rows_stay_configured_and_carry_the_remaining_action() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("zed", &home, &state, Platform::MacOs);
        let awaiting = configured_row(&context, status_action(SetupMode::ConfirmInClient), true);
        assert_eq!(awaiting.state, RowState::Configured);
        assert_eq!(awaiting.next_action, Some(NextAction::ConfirmInClient));
        assert!(awaiting.can_undo, "a proven record keeps can_undo");
        assert!(!awaiting.undo_completed);
        assert_eq!(
            status_action(SetupMode::RestartRequired),
            Some(NextAction::Restart)
        );
        assert_eq!(status_action(SetupMode::Automatic), None);
        assert_eq!(status_action(SetupMode::ManualSteps), None);
        // A row without a proven record does not gain undo from the action.
        let external = Row::new(&context.client, &context.scope, RowState::Configured);
        assert!(!external.can_undo);
        assert_eq!(external.next_action, None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn inventory_keeps_healthy_entries_when_one_record_is_unreadable() {
        let temp = test_tempdir();
        let claude = synthetic_context(temp.path(), "claude-code");
        let codex = synthetic_context(temp.path(), "codex");
        configure_temp(&claude);
        configure_temp(&codex);
        let claude_store = Store::for_context(&claude);
        let record_path = claude_store.record_path(&claude.key());
        write_private_fixture(&record_path, b"{ not a target record");

        let inventory = inventory_for(&codex);

        assert_eq!(inventory.backups.len(), 1, "{:?}", inventory.backups);
        assert_eq!(inventory.backups[0].client_id, "codex");
        assert_eq!(inventory.issues.len(), 1, "{:?}", inventory.issues);
        assert_eq!(inventory.issues[0].code, ErrorCode::RecoveryRequired);
        assert_eq!(
            inventory.issues[0].path.as_deref(),
            Some(record_path.to_str().unwrap())
        );
    }
}
