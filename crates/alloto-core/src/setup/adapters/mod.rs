//! Client adapters for the setup core.
//!
//! Claude Code (JSONC settings), Codex (TOML config, shared by its command line
//! and the ChatGPT app), Claude Desktop (a connection profile, the list that
//! selects it and the script that gives it the key), OpenCode and Kilo Code
//! (JSONC provider configuration), OpenClaw (JSON5 configuration), CodeBuddy
//! and WorkBuddy (strict-JSON model lists) and ZCode (strict-JSON provider
//! config with its own directory lock) adapters. Adapters only produce
//! desired file contents plus the managed-field record used by undo; the
//! executor owns locking, baselines, backups, atomic replacement and recovery.
//!
//! Official credentials are never changed, copied or passed on. Codex's
//! `auth.json` is only asked which kind of sign-in it holds.

pub(super) mod antigravity;
mod claude_key;
pub(super) mod codebuddy;
mod copilot;
pub(crate) mod dsh;
pub(crate) mod dsh_ids;
pub(super) mod goose;
pub(super) mod grok;
pub(super) mod hermes;
pub(super) mod kimi;
mod model_settings;
pub(crate) mod omp;
pub(crate) mod openclaw;
mod opencode;
mod pi;
pub(super) mod qwen;
mod strix;
pub(super) mod zcode;
mod zed;

use std::path::{Path, PathBuf};

use serde_json::json;

use super::fsops::ContentHash;
use super::jsonc::{Doc, Kind};
use super::paths::Platform;
use super::paths::TargetContext;
use super::paths::read_view::{self, AdapterReads, ProbeKind, ReadContext, ViewCapture};
use super::store::{BuddyOwnership, ManagedField, ManagedFormat, Record, managed_value_hash};
use super::text::TextStyle;
use super::types::{
    ApiKey, ClientId, Endpoint, ErrorCode, Issue, Model, NextAction, Scope, SetupMode,
};
use crate::models::ClaudeModel;

/// Clients with an adapter in this batch.
pub const IMPLEMENTED: [&str; 22] = [
    "cherry-studio",
    "claude-code",
    "claude-desktop",
    "codex",
    dsh_ids::CLIENT_ID,
    "opencode",
    "kilo-code",
    "openclaw",
    "codebuddy",
    "workbuddy",
    "pi",
    "antigravity",
    "zed",
    "qwen-code",
    "copilot-cli",
    "grok-build",
    "kimi-code",
    "hermes-agent",
    "omp",
    "goose",
    "strix",
    "zcode",
];

pub struct Wire<'a> {
    pub key: &'a ApiKey,
    pub endpoint: &'a Endpoint,
    pub models: &'a [Model],
    /// What the client's own model menu lists; `None` leaves it to the client.
    pub menu: Option<&'a super::menu::Menu>,
}

impl Wire<'_> {
    pub fn anthropic_base(&self) -> &str {
        self.endpoint.origin()
    }

    pub fn openai_base(&self) -> String {
        self.endpoint.v1()
    }

    pub fn primary_model(&self) -> Result<&str, Issue> {
        self.models
            .first()
            .map(|model| model.id.as_str())
            .ok_or_else(|| Issue::code(ErrorCode::NoModels))
    }
}

#[derive(Clone)]
pub struct Snapshot {
    pub raw: Option<Vec<u8>>,
    pub hash: Option<ContentHash>,
    /// Object identity of the exact inode whose bytes were read.
    pub identity: Option<super::fsops::ObjectIdentity>,
    /// The retained source descriptor used to verify the same object later.
    pub source: Option<std::sync::Arc<std::fs::File>>,
    pub style: TextStyle,
    pub text: String,
}

pub struct PlannedWrite {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub private: bool,
    /// Exact bytes the adapter parsed before planning. The executor commits
    /// only if the file still hashes to this value.
    pub expected: Option<ContentHash>,
    /// Object identity captured with those bytes; checked before and after a
    /// displacement.
    pub expected_identity: Option<super::fsops::ObjectIdentity>,
    /// Retained descriptor for the exact source object captured above.
    pub source: Option<std::sync::Arc<std::fs::File>>,
    pub input: Option<Vec<u8>>,
    /// Sensitive credential content. The executor stages it and records an inode identity instead of ever hashing the
    /// destination.
    pub opaque: bool,
    pub format: ManagedFormat,
    pub managed: Vec<ManagedField>,
    pub buddy_ownership: Option<BuddyOwnership>,
}

#[derive(Default)]
pub struct Plan {
    pub writes: Vec<PlannedWrite>,
    /// Existing opaque credential files to move aside before writes.
    pub opaque_moves: Vec<PathBuf>,
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Plan")
            .field("writes", &self.writes.len())
            .field("opaque_moves", &self.opaque_moves.len())
            .finish_non_exhaustive()
    }
}

impl Plan {
    pub fn write_snapshot(
        mut self,
        path: PathBuf,
        bytes: Vec<u8>,
        private: bool,
        snapshot: &Snapshot,
        format: ManagedFormat,
        managed: Vec<ManagedField>,
    ) -> Self {
        self.writes.push(PlannedWrite {
            path,
            bytes,
            private,
            expected: snapshot.hash,
            expected_identity: snapshot.identity,
            source: snapshot.source.clone(),
            input: snapshot.raw.clone(),
            opaque: false,
            format,
            managed,
            buddy_ownership: None,
        });
        self
    }

    /// Replace a client's own credential file. No client needs that any more:
    /// Codex takes the key in its settings. Records written this way can still
    /// be undone.
    #[allow(dead_code)]
    pub fn write_opaque(mut self, path: PathBuf, bytes: Vec<u8>, private: bool) -> Self {
        self.writes.push(PlannedWrite {
            path,
            bytes,
            private,
            expected: None,
            expected_identity: None,
            source: None,
            input: None,
            opaque: true,
            format: ManagedFormat::None,
            managed: Vec::new(),
            buddy_ownership: None,
        });
        self
    }

    #[allow(dead_code)]
    pub fn opaque(mut self, path: PathBuf) -> Self {
        self.opaque_moves.push(path);
        self
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self.writes.iter().map(|write| write.path.clone()).collect();
        paths.extend(self.opaque_moves.iter().cloned());
        paths
    }
}

pub fn implemented(client: &ClientId) -> bool {
    IMPLEMENTED.contains(&client.as_str())
}

pub fn mode(client: &ClientId) -> SetupMode {
    match client.as_str() {
        "claude-code" | "codex" | "opencode" | "kilo-code" | "openclaw" | "codebuddy"
        | "workbuddy" | "pi" | "qwen-code" | "copilot-cli" | "antigravity" | "kimi-code"
        | "grok-build" => SetupMode::Automatic,
        "claude-desktop" | "cherry-studio" => SetupMode::RestartRequired,
        // Zed's settings file is written like any other, but its key lives in
        // the system keychain. Alloto never writes the keychain, so the user
        // finishes the connection by pasting the key inside Zed.
        "zed" => SetupMode::ConfirmInClient,
        id if id == dsh_ids::CLIENT_ID => SetupMode::Automatic,
        "hermes-agent" | "omp" | "goose" | "strix" | "zcode" => SetupMode::Automatic,
        "cursor" | "cline" | "openhands" | "zoo-code" | "qoder" => SetupMode::ManualSteps,
        _ => SetupMode::ManualSteps,
    }
}

/// What is left to do after a write. Desktop apps read their settings when they
/// start. The command-line tools do that on every run.
pub fn default_action(context: &TargetContext) -> Option<NextAction> {
    let restart = match context.client.as_str() {
        "claude-desktop" | "cherry-studio" => true,
        // The app keeps this file next to the settings it shares with the
        // command line.
        "codex" => codex_home(context)
            .join(".codex-global-state.json")
            .is_file(),
        _ => false,
    };
    if restart {
        Some(NextAction::Restart)
    } else {
        (mode(&context.client) == SetupMode::ConfirmInClient).then_some(NextAction::ConfirmInClient)
    }
}

/// Read-only install evidence: the client's own directory, the default
/// directory when an override is in use, or its command on `PATH` or in one of
/// the usual install folders. No client is started and no file is opened.
pub fn installed(context: &TargetContext) -> bool {
    let client = context.client.as_str();
    if context.platform == Platform::Windows && !context.hosted {
        let uninstall_labels: &[&str] = match client {
            id if id == dsh_ids::CLIENT_ID => &["DeepSeek Harness"],
            "codebuddy" => &["CodeBuddy", "Tencent CodeBuddy"],
            "workbuddy" => &["WorkBuddy", "WorkBuddyAI", "WorkBuddy AI"],
            "antigravity" => &["Antigravity"],
            "zed" => &["Zed"],
            "goose" => &["Goose"],
            "zcode" => &["ZCode"],
            _ => &[],
        };
        if uninstall_labels
            .iter()
            .any(|label| crate::install::native_uninstall_has(label))
        {
            return true;
        }
    }
    install_markers(context)
        .iter()
        .any(|path| std::fs::symlink_metadata(path).is_ok())
        || commands(client)
            .iter()
            .any(|command| command_found(context, command))
}

/// The usual macOS locations of an installed app. Only the app itself counts:
/// its data folder outlives an uninstall.
fn mac_app_bundles(context: &TargetContext, names: &[&str]) -> Vec<PathBuf> {
    match context.platform {
        Platform::MacOs => names
            .iter()
            .flat_map(|name| {
                [
                    PathBuf::from("/Applications").join(name),
                    context.home.join("Applications").join(name),
                ]
            })
            .collect(),
        Platform::Windows | Platform::Linux => Vec::new(),
    }
}

fn install_markers(context: &TargetContext) -> Vec<PathBuf> {
    match context.client.as_str() {
        "claude-code" => dedup(vec![claude_code_dir(context), context.home.join(".claude")]),
        "codex" => dedup(vec![codex_home(context), context.home.join(".codex")]),
        "opencode" => vec![opencode::folder(context)],
        "kilo-code" => vec![opencode::kilo_folder(context)],
        "openclaw" => vec![openclaw::folder(context)],
        "codebuddy" => mac_app_bundles(context, &["CodeBuddy.app", "CodeBuddy CN.app"]),
        "workbuddy" => mac_app_bundles(
            context,
            &["WorkBuddy.app", "WorkBuddy AI.app", "WorkBuddyAI.app"],
        ),
        "pi" => vec![pi::folder(context)],
        "qwen-code" => vec![context.client_dir(|| context.home.join(".qwen"))],
        "copilot-cli" => vec![context.client_dir(|| context.home.join(".copilot"))],
        "antigravity" => mac_app_bundles(context, &["Antigravity.app"]),
        "zed" => mac_app_bundles(context, &["Zed.app"]),
        "kimi-code" => vec![context.client_dir(|| context.home.join(".kimi-code"))],
        "grok-build" => vec![context.client_dir(|| context.home.join(".grok"))],
        "hermes-agent" => vec![context.hermes_home()],
        "omp" => vec![context.omp_agent_dir()],
        "goose" => {
            let mut markers = mac_app_bundles(context, &["Goose.app"]);
            markers.push(context.goose_config_dir());
            dedup(markers)
        }
        "strix" => vec![strix::folder(context)],
        // Only the app itself: its data folder outlives an uninstall.
        "zcode" => mac_app_bundles(context, &["ZCode.app"]),
        // Only the app itself: its data folder outlives an uninstall.
        "claude-desktop" => mac_app_bundles(context, &["Claude.app"]),
        // The command and the app bundle are the install evidence; its home
        // folder is created by the first run and outlives an uninstall.
        id if id == dsh_ids::CLIENT_ID => match context.platform {
            Platform::MacOs => vec![
                PathBuf::from("/Applications/DeepSeek Harness.app"),
                context.home.join("Applications/DeepSeek Harness.app"),
            ],
            Platform::Windows | Platform::Linux => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn dedup(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

fn commands(client: &str) -> &'static [&'static str] {
    match client {
        "claude-code" => &["claude"],
        "codex" => &["codex"],
        id if id == dsh_ids::CLIENT_ID => &["dsh", "DeepSeek Harness"],
        "opencode" => &["opencode"],
        "kilo-code" => &["kilo"],
        "openclaw" => &["openclaw"],
        "codebuddy" => &["codebuddy"],
        "pi" => &["pi"],
        "qwen-code" => &["qwen"],
        "copilot-cli" => &["copilot"],
        "antigravity" => &["agy"],
        "zed" => &["zed"],
        "kimi-code" => &["kimi"],
        "grok-build" => &["grok"],
        "hermes-agent" => &["hermes"],
        "omp" => &["omp"],
        "goose" => &["goose"],
        "strix" => &["strix"],
        "zcode" => &["zcode"],
        _ => &[],
    }
}

fn command_found(context: &TargetContext, command: &str) -> bool {
    let path = std::env::var_os("PATH");
    #[cfg_attr(not(windows), allow(unused_mut, clippy::useless_vec))]
    let mut names = vec![command.to_owned()];
    #[cfg(windows)]
    {
        let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_owned());
        for extension in extensions.split(';').filter(|value| !value.is_empty()) {
            names.push(format!("{command}{extension}"));
        }
    }
    path.iter()
        .flat_map(std::env::split_paths)
        .chain(crate::install::usual_command_dirs(
            crate::install::Platform::current(),
            Some(&context.home),
        ))
        .any(|directory| names.iter().any(|name| directory.join(name).is_file()))
}

/// Build the plan for one client.
#[cfg(test)]
pub fn plan(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    plan_with_record(context, wire, None)
}

pub(super) fn projected_pair_paths(context: &TargetContext) -> Option<[PathBuf; 2]> {
    match context.client.as_str() {
        "hermes-agent" => Some(hermes::paths(context)),
        "omp" => Some(omp::paths(context)),
        _ => None,
    }
}

pub(super) fn validate_undo_pair(
    context: &TargetContext,
    [first, second]: [&Path; 2],
    bytes: [Option<&[u8]>; 2],
) -> Result<(), Issue> {
    match context.client.as_str() {
        "hermes-agent" => hermes::validate_undo_pair([first, second], bytes),
        "omp" => omp::validate_final_files(bytes[0], bytes[1])
            .map_err(|issue| issue.at_path(second.display().to_string())),
        _ => Err(Issue::code(ErrorCode::RecoveryRequired)),
    }
}

pub(super) fn plan_with_record(
    context: &TargetContext,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    // Native planning (and the existing synthetic mirror tests) keep the exact
    // host filesystem policy.
    let reads = ReadContext::native(context);
    plan_in(&reads, wire, existing)
}

/// Clients whose WSL planning reads are routed through an injected read view.
/// Every other WSL client fails closed here instead of falling back to a native
/// read of a Linux logical path.
///
/// `openclaw` is included because its config-leaf link check is routed through
/// the world's verified logical leaf probe; until a world actually answers
/// that probe the defaulted world method fails closed, so normal WSL OpenClaw
/// planning only proceeds when the leaf delegate is wired for that world.
pub(crate) fn wsl_view_ready(client: &str) -> bool {
    matches!(
        client,
        "claude-code"
            | "codex"
            | "pi"
            | "qwen-code"
            | "copilot-cli"
            | "kimi-code"
            | "hermes-agent"
            | "codebuddy"
            | "opencode"
            | "kilo-code"
            | "omp"
            | "openclaw"
            | "antigravity"
            | "grok-build"
            | "goose"
    )
}

/// Structured refusal for a WSL client whose planning reads are not routed
/// through an injected read view.
pub(crate) fn wsl_view_unavailable() -> Issue {
    Issue::new(
        ErrorCode::UnsupportedReplace,
        "WSL setup for this client is not available in this build; the native target was not changed.",
    )
}

/// Bridge for a WSL transaction: plan with one operation-scoped read backend.
///
/// The transaction owner builds the backend from the verified world (see
/// [`read_view::WorldReads`]) and calls this instead of [`plan_with_record`].
/// A WSL client whose adapter reads are not yet routed fails closed with
/// `UnsupportedReplace`; native planning is unaffected.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn plan_with_view(
    context: &TargetContext,
    wire: &Wire<'_>,
    existing: Option<&Record>,
    reads: &dyn AdapterReads,
) -> Result<Plan, Issue> {
    if matches!(context.scope, Scope::Wsl { .. }) && !wsl_view_ready(context.client.as_str()) {
        return Err(wsl_view_unavailable());
    }
    let reads = ReadContext::new(context, reads);
    plan_in(&reads, wire, existing)
}

fn plan_in(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    validate_paths(context, &plan_potential_paths(context)?)?;
    match context.client.as_str() {
        "claude-code" => claude_code(context, wire, existing),
        "codex" => codex(context, wire, existing),
        "claude-desktop" => claude_desktop(context, wire),
        id if id == dsh_ids::CLIENT_ID => dsh::plan(context, wire),
        "opencode" => opencode::plan(context, wire),
        "kilo-code" => opencode::kilo_plan(context, wire),
        "openclaw" => openclaw::plan(context, wire),
        "codebuddy" | "workbuddy" => codebuddy::plan_with_record(context, wire, existing),
        "pi" => pi::plan(context, wire),
        "antigravity" => antigravity::plan_with_record(context, wire, existing),
        "zed" => zed::plan(context, wire),
        "qwen-code" => qwen::plan_with_record(context, wire, existing),
        "copilot-cli" => copilot::plan(context, wire),
        "grok-build" => grok::plan_with_record(context, wire, existing),
        "kimi-code" => kimi::plan_with_record(context, wire, existing),
        "hermes-agent" => hermes::plan(context, wire),
        "omp" => omp::plan(context, wire),
        "goose" => goose::plan(context, wire),
        "strix" => strix::plan(context, wire),
        "zcode" => zcode::plan_with_record(context, wire, existing),
        other => Err(Issue::new(
            ErrorCode::InvalidConfig,
            format!("No adapter is enabled for client {other}."),
        )),
    }
}

/// A read-only conflict preflight for adapters that must refuse an unsafe
/// layout before any lock folder, state entry or transaction exists.
pub(crate) fn preflight(context: &TargetContext, wire: &Wire<'_>) -> Result<(), Issue> {
    match context.client.as_str() {
        id if id == dsh_ids::CLIENT_ID => dsh::preflight(context, wire),
        "codebuddy" | "workbuddy" => codebuddy::preflight(context, wire),
        "antigravity" => antigravity::preflight(context, wire),
        "grok-build" => grok::preflight(context, wire),
        "hermes-agent" => preflight_via_plan(context, wire, |context, wire| {
            hermes::plan(&ReadContext::native(context), wire)
        }),
        "omp" => preflight_via_plan(context, wire, |context, wire| {
            omp::plan(&ReadContext::native(context), wire)
        }),
        "goose" => goose::preflight(context, wire),
        "strix" => preflight_via_plan(context, wire, strix::plan),
        "zcode" => zcode::preflight(context, wire),
        _ => Ok(()),
    }
}

/// A read-only preflight for adapters whose planner itself checks every
/// conflict before returning bytes. A target with an unfinished journal is
/// left to recovery first.
fn preflight_via_plan(
    context: &TargetContext,
    wire: &Wire<'_>,
    plan: impl Fn(&TargetContext, &Wire<'_>) -> Result<Plan, Issue>,
) -> Result<(), Issue> {
    let pending = super::store::Store::new(&context.state_root).pending_target_keys();
    match pending {
        Ok(keys) if !keys.contains(&context.key()) => plan(context, wire).map(|_| ()),
        _ => Ok(()),
    }
}

/// Held client writer locks. Empty for every client without one.
#[derive(Default)]
pub(crate) struct ClientLocks {
    _dsh: dsh::ClientLocks,
    _zcode: Option<zcode::Lock>,
}

/// Acquire the client's own writer locks without creating folders. Recovery,
/// undo and selected restore call this; a missing folder means the client has
/// no file there.
pub(crate) fn lock_client(context: &TargetContext) -> Result<ClientLocks, Issue> {
    match context.client.as_str() {
        id if id == dsh_ids::CLIENT_ID => Ok(ClientLocks {
            _dsh: dsh::lock(context, false)?,
            _zcode: None,
        }),
        "zcode" => Ok(ClientLocks {
            _dsh: dsh::ClientLocks::default(),
            _zcode: Some(zcode::lock(context, zcode::LockPurpose::Existing)?),
        }),
        _ => Ok(ClientLocks::default()),
    }
}

/// Acquire the client's own writer locks for a configure transaction. ZCode's
/// folder must already exist; Alloto never creates one for it.
pub(crate) fn lock_client_for_configure(context: &TargetContext) -> Result<ClientLocks, Issue> {
    match context.client.as_str() {
        id if id == dsh_ids::CLIENT_ID => Ok(ClientLocks {
            _dsh: dsh::lock(context, true)?,
            _zcode: None,
        }),
        "zcode" => Ok(ClientLocks {
            _dsh: dsh::ClientLocks::default(),
            _zcode: Some(zcode::lock(context, zcode::LockPurpose::Configure)?),
        }),
        _ => Ok(ClientLocks::default()),
    }
}

pub(crate) fn potential_paths(context: &TargetContext) -> Vec<PathBuf> {
    match context.client.as_str() {
        "claude-code" => vec![claude_code_path(context)],
        "codex" => vec![
            codex_config_path(context),
            codex_auth_path(context),
            codex_menu_path(context),
        ],
        "claude-desktop" => vec![
            claude_desktop_profile_path(context),
            claude_desktop_list_path(context),
            claude_key::script_path(context),
            claude_key::seen_path(context),
        ],
        id if id == dsh_ids::CLIENT_ID => dsh::potential_paths(context),
        "opencode" => opencode::paths(context).to_vec(),
        "kilo-code" => opencode::kilo_paths(context).to_vec(),
        "openclaw" => openclaw::paths(context).to_vec(),
        "codebuddy" | "workbuddy" => codebuddy::potential_paths(context),
        "pi" => pi::paths(context).to_vec(),
        "antigravity" => {
            if matches!(context.scope, Scope::Wsl { .. }) {
                // WSL runs the command-line `agy` shared config only; the
                // legacy desktop settings file is never a potential WSL path.
                vec![antigravity::path(context)]
            } else {
                antigravity::paths(context).to_vec()
            }
        }
        "zed" => zed::paths(context).to_vec(),
        "qwen-code" => qwen::paths(context).to_vec(),
        "copilot-cli" => copilot::paths(context).to_vec(),
        "grok-build" => grok::paths(context).to_vec(),
        "kimi-code" => kimi::paths(context).to_vec(),
        "hermes-agent" => hermes::paths(context).to_vec(),
        "omp" => {
            if matches!(context.scope, Scope::Wsl { .. }) {
                // A WSL target has no host probe: list every candidate spelling
                // and let the plan choose through the read view, keeping the
                // chosen spelling as the record's provenance.
                omp::candidate_paths(context).to_vec()
            } else {
                omp::paths(context).to_vec()
            }
        }
        "goose" => goose::paths(context).to_vec(),
        "strix" => vec![strix::path(context)],
        "zcode" => zcode::paths(context).to_vec(),
        _ => Vec::new(),
    }
}

/// The opaque credential file for a client, if it has one.
pub(crate) fn credential_path(context: &TargetContext) -> Option<PathBuf> {
    match context.client.as_str() {
        "codex" => Some(codex_auth_path(context)),
        _ => None,
    }
}

/// The paths a plan may touch. omp's file choice depends on which file exists,
/// so it picks through the operation's read view: a WSL plan never probes the
/// host filesystem to choose its target. Every other adapter's potential paths
/// are pure path construction.
fn plan_potential_paths(context: &ReadContext<'_>) -> Result<Vec<PathBuf>, Issue> {
    if context.client.as_str() == "omp" {
        return Ok(omp::plan_paths(context)?.to_vec());
    }
    Ok(potential_paths(context))
}

fn validate_paths(context: &ReadContext<'_>, paths: &[PathBuf]) -> Result<(), Issue> {
    let roots = context.allowed_roots();
    for path in paths {
        if context.wsl() {
            // A WSL plan path is checked structurally only; the verified WSL
            // proof owns the real filesystem checks and the host must never
            // walk a Linux logical path.
            read_view::check_plan_path(&roots, path)?;
        } else if context.client.as_str() == "openclaw" {
            // OpenClaw reports its own linked config file as a structured
            // conflict, so only its final component may be a link here; every
            // parent folder still has to be link-free and inside the roots. This
            // planning-only allowance is never used by record validation or undo.
            super::paths::ensure_safe_path_allow_leaf_link(&roots, path)?;
        } else {
            super::paths::ensure_safe_path(&roots, path)?;
        }
    }
    Ok(())
}

/// Whether a client's on-disk configuration already points at Alloto. This is
/// only a status fallback when no Alloto record exists. It reads the client's
/// ordinary configuration, never a credential file.
pub fn detect_configured(context: &TargetContext) -> bool {
    match context.client.as_str() {
        "claude-code" => read_jsonc(&claude_code_path(context))
            .ok()
            .and_then(|doc| {
                doc.get_str(&["env", "ANTHROPIC_BASE_URL"])
                    .map(str::to_owned)
            })
            .is_some_and(|url| url == Endpoint::PRODUCTION),
        "codex" => read_text(&codex_config_path(context))
            .ok()
            .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
            .is_some_and(|document| {
                codex_points_at_alloto(&document) && !codex_menu_broken(context, &document)
            }),
        "claude-desktop" => claude_desktop_address(context)
            .is_some_and(|url| url.trim_end_matches('/') == Endpoint::PRODUCTION),
        id if id == dsh_ids::CLIENT_ID => dsh::detect_configured(context),
        "opencode" => {
            opencode::address(context).is_some_and(|url| url == Endpoint::production().v1())
        }
        "kilo-code" => {
            opencode::kilo_address(context).is_some_and(|url| url == Endpoint::production().v1())
        }
        "openclaw" => {
            openclaw::address(context).is_some_and(|url| url == Endpoint::production().v1())
        }
        "codebuddy" | "workbuddy" => codebuddy::detect_configured(context),
        "pi" => pi::address(context).is_some_and(|url| url == Endpoint::production().v1()),
        "antigravity" => antigravity::address(context)
            .is_some_and(|url| url.trim_end_matches('/') == Endpoint::PRODUCTION),
        "zed" => zed::address(context).is_some_and(|url| url == Endpoint::production().v1()),
        "qwen-code" => qwen::detect_configured(context),
        "copilot-cli" => copilot::detect_configured(context),
        "grok-build" => {
            grok::address(context).is_some_and(|url| url == Endpoint::production().v1())
        }
        "kimi-code" => kimi::address(context).is_some_and(|url| url == Endpoint::production().v1()),
        "hermes-agent" => {
            hermes::address(context).is_some_and(|url| url == Endpoint::production().v1())
        }
        "omp" => omp::address(context).is_some_and(|url| url == Endpoint::production().v1()),
        "goose" => goose::detect_configured(context),
        "strix" => strix::address(context).is_some_and(|url| url == Endpoint::production().v1()),
        "cherry-studio" => super::cherry::configured(context),
        "zcode" => zcode::address(context).is_some_and(|url| url == Endpoint::production().v1()),
        _ => false,
    }
}

/// The file a write changes first, for display.
pub fn config_path(context: &TargetContext) -> Option<PathBuf> {
    match context.client.as_str() {
        "claude-code" => Some(claude_code_path(context)),
        "codex" => Some(codex_config_path(context)),
        "claude-desktop" => Some(claude_desktop_list_path(context)),
        id if id == dsh_ids::CLIENT_ID => Some(dsh::dsh_home(context).join("profiles")),
        "opencode" => Some(opencode::path(context)),
        "kilo-code" => Some(opencode::kilo_path(context)),
        "openclaw" => Some(openclaw::path(context)),
        "codebuddy" | "workbuddy" => codebuddy::config_path(context),
        "pi" => Some(pi::path(context)),
        "antigravity" => Some(antigravity::path(context)),
        "zed" => Some(zed::path(context)),
        "qwen-code" => Some(qwen::path(context)),
        "copilot-cli" => Some(copilot::path(context)),
        "grok-build" => Some(grok::path(context)),
        "kimi-code" => Some(kimi::path(context)),
        "hermes-agent" => Some(hermes::path(context)),
        "omp" => Some(omp::path(context)),
        "goose" => Some(goose::path(context)),
        "strix" => Some(strix::path(context)),
        "cherry-studio" => Some(super::cherry::database(context)),
        "zcode" => Some(zcode::path(context)),
        _ => None,
    }
}

fn claude_code_dir(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".claude"))
}

fn claude_code_path(context: &TargetContext) -> PathBuf {
    claude_code_dir(context).join("settings.json")
}

/// Claude Code's own list of models. With `replaceBuiltInOptions` it is the
/// whole menu, apart from the default row and the model a session already uses.
const CLAUDE_CODE_MENU: &str = "modelPicker";

fn claude_code_menu(rows: &[ClaudeModel]) -> serde_json::Value {
    let options: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let mut option = json!({ "model": row.id });
            if let Some(name) = &row.display_name {
                option["label"] = json!(name);
            }
            if let Some(description) = &row.description {
                option["description"] = json!(description);
            }
            option
        })
        .collect();
    json!({ "options": options, "replaceBuiltInOptions": true })
}

/// The recorded state of one of this client's files, when `field` in it was
/// written by Alloto.
fn wrote_field<'a>(
    existing: Option<&'a Record>,
    path: &Path,
    field: &str,
) -> Option<(&'a super::store::FileRecord, &'a ManagedField)> {
    let file = existing?
        .files
        .iter()
        .find(|file| Path::new(&file.path) == path)?;
    let field = file.managed.iter().find(|managed| managed.path == field)?;
    Some((file, field))
}

fn claude_code(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    let path = claude_code_path(context);
    let (snapshot, mut doc) = context.jsonc_snapshot(&path)?;
    ensure_object(&mut doc, &["env"])?;
    let base = wire.anthropic_base();
    let token = wire.key.expose();
    let marker = "1";
    for (key, value) in [
        ("ANTHROPIC_BASE_URL", base),
        ("ANTHROPIC_AUTH_TOKEN", token),
        // Without it the model menu only has the names built into Claude Code.
        // With it every new window asks Alloto for the list.
        ("CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY", "1"),
        ("ALLOTO_MANAGED", marker),
    ] {
        doc.set(&["env", key], &json!(value))
            .map_err(|error| json_error(&path, error))?;
    }
    let mut fields = vec![
        managed("env.ANTHROPIC_BASE_URL", base),
        managed("env.ANTHROPIC_AUTH_TOKEN", token),
        managed("env.CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY", "1"),
        managed("env.ALLOTO_MANAGED", marker),
    ];
    if let Some(rows) = wire.menu.and_then(|menu| menu.claude.as_deref()) {
        let menu = claude_code_menu(rows);
        doc.set(&[CLAUDE_CODE_MENU], &menu)
            .map_err(|error| json_error(&path, error))?;
        fields.push(managed(CLAUDE_CODE_MENU, &copilot::canonical_json(&menu)));
    } else if let Some((file, field)) = wrote_field(existing, &path, CLAUDE_CODE_MENU)
        && jsonc_value_hash(&doc, &[CLAUDE_CODE_MENU]).as_ref() == Some(&field.value_hash)
    {
        // Every model again. A menu the user had before Alloto comes back; one
        // they changed since is theirs and stays.
        let before = super::execute::recorded_baseline(file)
            .ok()
            .flatten()
            .and_then(|bytes| Doc::parse(&decode_text(&bytes).ok()?).ok());
        doc.put_back(&[CLAUDE_CODE_MENU], before.as_ref())
            .map_err(|error| json_error(&path, error))?;
    }
    Ok(Plan::default().write_snapshot(
        path,
        encode(&doc),
        true,
        &snapshot,
        ManagedFormat::Jsonc,
        fields,
    ))
}

/// A managed value as it is hashed: text as it is, anything else as JSON with
/// sorted names, so that a client may lay it out its own way.
fn jsonc_value_hash(doc: &Doc, path: &[&str]) -> Option<String> {
    if let Some(text) = doc.get_str(path) {
        return Some(managed_value_hash(text));
    }
    let node = doc.get(path)?;
    let value = serde_json::from_str(doc.source().get(node.start..node.end)?).ok()?;
    Some(managed_value_hash(&copilot::canonical_json(&value)))
}

/// Alloto's own profile in Claude Desktop's list, in the shape the app gives
/// its own.
const CLAUDE_DESKTOP_PROFILE: &str = "616c6c6f-746f-4000-8000-6465736b746f";

/// Where Claude Desktop keeps its connections other than a Claude account.
fn claude_desktop_library(context: &TargetContext) -> PathBuf {
    context.local_app_data().join("Claude-3p/configLibrary")
}

fn claude_desktop_profile_path(context: &TargetContext) -> PathBuf {
    claude_desktop_library(context).join(format!("{CLAUDE_DESKTOP_PROFILE}.json"))
}

fn claude_desktop_list_path(context: &TargetContext) -> PathBuf {
    claude_desktop_library(context).join("_meta.json")
}

/// The address of the connection Claude Desktop uses, whoever set it up. None
/// when that connection takes its key from Alloto's script and the script is
/// gone: Claude Desktop cannot connect then, and setting it up again helps.
fn claude_desktop_address(context: &TargetContext) -> Option<String> {
    let list = read_jsonc(&claude_desktop_list_path(context)).ok()?;
    let applied = list.get_str(&["appliedId"])?;
    if applied.is_empty()
        || !applied
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    let profile =
        read_jsonc(&claude_desktop_library(context).join(format!("{applied}.json"))).ok()?;
    if applied == CLAUDE_DESKTOP_PROFILE
        && profile.get_str(&["inferenceCredentialKind"]) == Some("helper-script")
        && !claude_key::script_path(context).is_file()
    {
        return None;
    }
    profile
        .get_str(&["inferenceGatewayBaseUrl"])
        .map(str::to_owned)
}

/// The models Claude Desktop lists instead of asking the service. A tier's
/// first model is the one the app uses for that tier.
fn claude_desktop_menu(rows: &[ClaudeModel]) -> serde_json::Value {
    let mut tiers = std::collections::HashSet::new();
    rows.iter()
        .map(|row| {
            let mut entry = json!({ "name": row.id });
            if let Some(name) = &row.display_name {
                entry["labelOverride"] = json!(name);
            }
            if let Some(tier) = &row.family {
                entry["anthropicFamilyTier"] = json!(tier);
                if tiers.insert(tier) {
                    entry["isFamilyDefault"] = json!(true);
                }
            }
            entry
        })
        .collect()
}

/// Claude Desktop reads one profile, the one its list names. The app may rewrite
/// that file in its own form, so the profile is Alloto's as a whole and is never
/// merged. The key is not in it: see [`claude_key`].
fn claude_desktop(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    // The app only offers models it knows as Claude models.
    if !wire
        .models
        .iter()
        .any(|model| model.id.starts_with("claude-"))
    {
        return Err(Issue::new(
            ErrorCode::NoModels,
            "This key has no Claude model, and Claude Desktop offers no other. Nothing was changed.",
        ));
    }
    let base = wire.anthropic_base();
    let profile_path = claude_desktop_profile_path(context);
    let profile_snapshot = load_snapshot(&profile_path, "")?;
    let mut profile = json!({
        // The app keeps the sessions of a Claude account in another folder and
        // does not list them here. This shows its own import page, which copies
        // them and leaves the originals alone.
        "claudeAiImport": { "bannerBehavior": "detect", "enabled": true },
        // Without this the app asks at every start which login to use.
        "disableDeploymentModeChooser": true,
        "inferenceGatewayBaseUrl": base,
        "inferenceProvider": "gateway",
    });
    if let (Some(profile), serde_json::Value::Object(key)) =
        (profile.as_object_mut(), claude_key::settings(context))
    {
        profile.extend(key);
    }
    if let Some(rows) = wire.menu.and_then(|menu| menu.claude.as_deref()) {
        profile["inferenceModels"] = claude_desktop_menu(rows);
    }
    let mut profile = serde_json::to_vec_pretty(&profile)
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))?;
    profile.push(b'\n');

    let list_path = claude_desktop_list_path(context);
    let (list_snapshot, mut list) = load_jsonc_snapshot(&list_path)?;
    let entry = json!({ "id": CLAUDE_DESKTOP_PROFILE, "name": "Alloto" });
    if list.get(&["entries"]).is_none() {
        list.set(&["entries"], &json!([]))
            .map_err(|error| json_error(&list_path, error))?;
    }
    let place = list
        .array_items(&["entries"])
        .ok_or_else(|| {
            Issue::new(
                ErrorCode::InvalidConfig,
                "Claude Desktop's list of connections has an unknown layout.",
            )
            .at_path(list_path.display().to_string())
        })?
        .iter()
        .position(is_alloto_entry);
    if place.is_none() {
        list.push(&["entries"], &entry)
            .map_err(|error| json_error(&list_path, error))?;
    }
    list.set(&["appliedId"], &json!(CLAUDE_DESKTOP_PROFILE))
        .map_err(|error| json_error(&list_path, error))?;

    // The script comes first: the app must never see a profile without it.
    let script_path = claude_key::script_path(context);
    let script_snapshot = load_snapshot(&script_path, "")?;
    let seen_path = claude_key::seen_path(context);
    let seen_snapshot = load_snapshot(&seen_path, "")?;
    Ok(Plan::default()
        .write_snapshot(
            script_path,
            claude_key::script(context, wire),
            true,
            &script_snapshot,
            ManagedFormat::Own,
            vec![managed("url", base)],
        )
        .write_snapshot(
            seen_path,
            Vec::new(),
            true,
            &seen_snapshot,
            ManagedFormat::Own,
            vec![managed("url", base)],
        )
        .write_snapshot(
            profile_path,
            profile,
            true,
            &profile_snapshot,
            ManagedFormat::Own,
            vec![managed("inferenceGatewayBaseUrl", base)],
        )
        .write_snapshot(
            list_path,
            encode(&list),
            true,
            &list_snapshot,
            ManagedFormat::ProfileList,
            vec![managed("appliedId", CLAUDE_DESKTOP_PROFILE)],
        ))
}

fn is_alloto_entry(entry: &super::jsonc::Node) -> bool {
    entry_id(entry) == Some(CLAUDE_DESKTOP_PROFILE)
}

fn entry_id(entry: &super::jsonc::Node) -> Option<&str> {
    let Kind::Object(members) = &entry.kind else {
        return None;
    };
    members.iter().find_map(|member| match &member.value.kind {
        Kind::String(id) if member.key == "id" => Some(id.as_str()),
        _ => None,
    })
}

/// Take Alloto's entry out of Claude Desktop's list. The connection chosen
/// before comes back if it is still listed. `None` when that leaves a list
/// that did not exist before Alloto.
fn restore_profile_list(current: &[u8], baseline: Option<&[u8]>) -> Result<Option<Vec<u8>>, Issue> {
    let mut list = Doc::parse(&decode_text(current)?).map_err(jsonc_parse_issue)?;
    let chosen = list.get_str(&["appliedId"]) == Some(CLAUDE_DESKTOP_PROFILE);
    let listed = |list: &Doc| {
        list.array_items(&["entries"])
            .and_then(|entries| entries.iter().position(is_alloto_entry))
    };
    if !chosen && listed(&list).is_none() {
        return Ok(Some(current.to_vec()));
    }
    let before = baseline
        .map(|bytes| Doc::parse(&decode_text(bytes)?).map_err(jsonc_parse_issue))
        .transpose()?;
    while let Some(index) = listed(&list) {
        list.remove_index(&["entries"], index)
            .map_err(jsonc_parse_issue)?;
    }
    let entries = list.array_items(&["entries"]).unwrap_or_default();
    if chosen {
        let previous = before
            .as_ref()
            .and_then(|before| before.get_str(&["appliedId"]))
            .filter(|id| entries.iter().any(|entry| entry_id(entry) == Some(id)))
            .map(str::to_owned);
        match previous {
            Some(id) => list.set(&["appliedId"], &json!(id)),
            None => list.remove(&["appliedId"]).map(|_| ()),
        }
        .map_err(jsonc_parse_issue)?;
    }
    let left = serde_json::from_str::<serde_json::Value>(list.source()).ok();
    if before.is_none()
        && left.is_some_and(|left| left == json!({}) || left == json!({ "entries": [] }))
    {
        return Ok(None);
    }
    Ok(Some(encode(&list)))
}

pub(super) fn codex_home(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".codex"))
}

pub(super) fn codex_config_path(context: &TargetContext) -> PathBuf {
    codex_home(context).join("config.toml")
}

fn codex_auth_path(context: &TargetContext) -> PathBuf {
    codex_home(context).join("auth.json")
}

const CODEX_MENU: &str = "model_catalog_json";

/// The model list Alloto writes for Codex; see [`super::codex_menu`].
pub(super) fn codex_menu_path(context: &TargetContext) -> PathBuf {
    codex_home(context).join(super::codex_menu::FILE)
}

/// That path the way Codex reads it: inside WSL it is a Linux path.
fn codex_menu_value(context: &TargetContext) -> Option<String> {
    let path = codex_menu_path(context).to_str()?.to_owned();
    Some(if matches!(context.scope, Scope::Wsl { .. }) {
        path.replace('\\', "/")
    } else {
        path
    })
}

pub(super) fn codex_menu_named(context: &TargetContext, document: &toml_edit::DocumentMut) -> bool {
    codex_menu_value(context).is_some_and(|value| toml_str(document, CODEX_MENU) == Some(&value))
}

pub(super) fn codex_points_at_alloto(document: &toml_edit::DocumentMut) -> bool {
    let address = match toml_str(document, "model_provider") {
        // Set up by hand, the way the website describes it.
        None | Some("openai") => toml_str(document, "openai_base_url"),
        Some(CODEX_PROVIDER) => toml_item(document, CODEX_PROVIDER_TABLE)
            .and_then(|table| table.get("base_url")?.as_str()),
        Some(_) => None,
    };
    address == Some(&Endpoint::production().v1())
}

/// Codex is told to use Alloto's list and that file is gone or damaged. Codex
/// does not start then; writing the client again repairs it.
pub(super) fn codex_menu_broken(
    context: &TargetContext,
    document: &toml_edit::DocumentMut,
) -> bool {
    codex_menu_named(context, document)
        && !super::fsops::read_optional(&codex_menu_path(context))
            .ok()
            .flatten()
            .is_some_and(|bytes| super::codex_menu::valid(&bytes))
}

/// Whether they name it while the list cannot be used.
pub(super) fn codex_menu_lost(context: &TargetContext) -> bool {
    codex_document(context).is_some_and(|document| codex_menu_broken(context, &document))
}

fn codex_document(context: &TargetContext) -> Option<toml_edit::DocumentMut> {
    read_text(&codex_config_path(context)).ok()?.parse().ok()
}

/// The provider Alloto adds to Codex.
///
/// Codex sends a provider's own token to that provider and nothing else, so the
/// ChatGPT sign-in in `auth.json` neither has to make room for the key nor
/// reaches Alloto. That sign-in belongs to the whole ChatGPT app, which Codex is
/// a part of: without it the app loses its chats as well.
pub(super) const CODEX_PROVIDER: &str = "alloto";
const CODEX_PROVIDER_TABLE: &str = "model_providers.alloto";

/// Codex layers `[profiles.<profile>]` over the top-level keys Alloto writes. A
/// selected profile that would make them ineffective is refused before a byte
/// is written.
pub(super) fn check_codex_profile(
    document: &toml_edit::DocumentMut,
    path: &Path,
) -> Result<(), Issue> {
    let conflict = |message: &str| {
        Issue::new(ErrorCode::Conflict, message.to_owned()).at_path(path.display().to_string())
    };
    let Some(profile) = document.get("profile") else {
        return Ok(());
    };
    let name = profile.as_str().ok_or_else(|| {
        conflict("Codex has an unsupported profile setting; nothing was changed.")
    })?;
    let profile = document
        .get("profiles")
        .and_then(|item| item.get(name))
        .and_then(|item| item.as_table_like())
        .ok_or_else(|| {
            conflict("The selected Codex profile is missing or unsupported; nothing was changed.")
        })?;
    if profile.contains_key("model") || profile.contains_key("model_provider") {
        return Err(conflict(
            "The selected Codex profile sets its own model or provider; Alloto cannot manage that profile yet.",
        ));
    }
    Ok(())
}

/// Whether Codex is signed in with a ChatGPT account, decided the way Codex
/// does. Only the kind of sign-in is looked at. A read that cannot be proven is
/// an error, never treated as an absent sign-in.
fn codex_has_chatgpt_account(context: &ReadContext<'_>) -> Result<bool, Issue> {
    #[derive(serde::Deserialize)]
    struct SignIn {
        auth_mode: Option<String>,
        #[serde(rename = "OPENAI_API_KEY")]
        api_key: Option<serde::de::IgnoredAny>,
        tokens: Option<serde::de::IgnoredAny>,
    }
    let Some(bytes) = context.read_optional(&codex_auth_path(context))? else {
        return Ok(false);
    };
    let bytes = zeroize::Zeroizing::new(bytes);
    let Ok(sign_in) = serde_json::from_slice::<SignIn>(&bytes) else {
        return Ok(false);
    };
    Ok(match sign_in.auth_mode {
        Some(mode) => mode.starts_with("chatgpt"),
        None => sign_in.api_key.is_none() && sign_in.tokens.is_some(),
    })
}

fn codex(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    let path = codex_config_path(context);
    let snapshot = context.snapshot(&path, "")?;
    let text = &snapshot.text;
    let mut document = if text.trim().is_empty() {
        toml_edit::DocumentMut::new()
    } else {
        // Never echo the file body: it may contain a credential. Only the
        // span-derived line number is exposed.
        parse_codex_config(text, &path)?
    };
    check_codex_profile(&document, &path)?;
    let base = wire.openai_base();
    let model = wire.primary_model()?;

    let mut provider = toml_edit::Table::new();
    let previous_provider_decor = document
        .get("model_providers")
        .and_then(|item| item.as_table_like())
        .and_then(|table| table.get(CODEX_PROVIDER))
        .and_then(|item| item.as_table())
        .map(|table| table.decor().clone());
    if let Some(decor) = previous_provider_decor {
        *provider.decor_mut() = decor;
    }
    provider["name"] = toml_edit::value("Alloto");
    provider["base_url"] = toml_edit::value(&base);
    provider["wire_api"] = toml_edit::value("responses");
    provider["experimental_bearer_token"] = toml_edit::value(wire.key.expose());
    if codex_has_chatgpt_account(context)? {
        // Keeps the account, its chats and its projects in the ChatGPT app.
        // Without a ChatGPT sign-in this would make the app ask for one.
        provider["requires_openai_auth"] = toml_edit::value(true);
        // Left by the website's old steps. Chats from before Alloto still use
        // OpenAI's own provider, and would send this account's sign-in here.
        if toml_str(&document, "openai_base_url") == Some(base.as_str()) {
            document.remove("openai_base_url");
        }
    }
    let providers = document.entry("model_providers").or_insert_with(|| {
        let mut table = toml_edit::Table::new();
        table.set_implicit(true);
        toml_edit::Item::Table(table)
    });
    providers
        .as_table_like_mut()
        .ok_or_else(|| {
            Issue::new(
                ErrorCode::Conflict,
                "Codex has an unsupported model provider list; nothing was changed.",
            )
            .at_path(path.display().to_string())
        })?
        .insert(CODEX_PROVIDER, toml_edit::Item::Table(provider));
    document["model_provider"] = toml_edit::value(CODEX_PROVIDER);
    document["model"] = toml_edit::value(model);
    let mut fields = vec![
        managed("model_provider", CODEX_PROVIDER),
        managed(CODEX_PROVIDER_TABLE, &base),
        managed("model", model),
    ];

    let mut plan = Plan::default();
    let menu_path = codex_menu_path(context);
    let before = context.read_captured(&menu_path)?;
    let named = codex_menu_named(context, &document);
    let theirs = !named
        && !wire.menu.is_some_and(|menu| menu.only)
        && document.contains_key(CODEX_MENU)
        && wrote_field(existing, &path, CODEX_MENU).is_some();
    if theirs {
        // Keep the user's choice in the undo baseline and in the record, even
        // when the service has no list now and another enable has one again.
        let current = toml_str(&document, CODEX_MENU).unwrap_or("");
        fields.push(managed(CODEX_MENU, current));
    }
    let menu = match (wire.menu.and_then(|menu| menu.codex.clone()), &before) {
        (Some(menu), _) => Some(menu),
        // The service's list could not be read now, so the last one stays.
        (None, Some(file)) if named && super::codex_menu::valid(&file.bytes) => {
            Some(file.bytes.clone())
        }
        (None, _) if named => {
            return Err(Issue::new(
                ErrorCode::Network,
                "The model list for Codex could not be read; nothing was changed.",
            ));
        }
        (None, _) => None,
    };
    let mut menu_models = None;
    if let (Some(menu_bytes), Some(value)) = (menu.as_ref(), codex_menu_value(context)) {
        if !theirs {
            document[CODEX_MENU] = toml_edit::value(&value);
            fields.push(managed(CODEX_MENU, &value));
            menu_models = super::codex_menu::menu_models(menu_bytes);
        }
        // The list comes first: Codex must never be told of a missing file.
        let snapshot = Snapshot {
            hash: before
                .as_ref()
                .map(|file| super::fsops::hash_bytes(&file.bytes)),
            identity: before.as_ref().and_then(|file| file.identity),
            source: before.as_ref().and_then(|file| file.source.clone()),
            raw: before.map(|file| file.bytes),
            style: TextStyle {
                bom: false,
                newline: super::text::Newline::Lf,
            },
            text: String::new(),
        };
        plan = plan.write_snapshot(
            menu_path,
            menu_bytes.clone(),
            true,
            &snapshot,
            ManagedFormat::Own,
            vec![managed("url", &base)],
        );
    }
    let previous = existing
        .and_then(|record| {
            record
                .files
                .iter()
                .find(|file| Path::new(&file.path) == path)
        })
        .map(|file| file.managed.as_slice())
        .unwrap_or(&[]);
    let (_, reference_fields) =
        codex_clean_model_references(&mut document, menu_models.as_ref(), previous);
    fields.extend(reference_fields);

    let bytes = snapshot.style.encode(&document.to_string());
    Ok(plan.write_snapshot(path, bytes, true, &snapshot, ManagedFormat::Toml, fields))
}

/// Model settings Codex reads from its configuration instead of a provider
/// request. A value outside the menu Alloto wrote makes `spawn_agent` fail
/// with an unknown model, so it is removed while the menu is in use.
pub(super) const CODEX_MODEL_REFERENCE_PATHS: [&str; 4] = [
    "agents.default_subagent_model",
    "review_model",
    "memories.extract_model",
    "memories.consolidation_model",
];

/// The reasoning effort Codex applies to subagents. Codex refuses or ignores it
/// when any model in its list does not offer that level, so Alloto takes it out
/// while its menu is in use. The top-level reasoning effort is never touched.
pub(super) const CODEX_SUBAGENT_REASONING_EFFORT_PATH: &str =
    "agents.default_subagent_reasoning_effort";

/// Whether Alloto cleans this setting while its Codex menu is in use, and so
/// replaces its managed-field record with what the last cleanup found.
pub(super) fn codex_cleaned_field(path: &str) -> bool {
    CODEX_MODEL_REFERENCE_PATHS.contains(&path) || path == CODEX_SUBAGENT_REASONING_EFFORT_PATH
}

/// Remove the named Codex model settings whose string value is not in the menu
/// written this time, and `agents.default_subagent_reasoning_effort` unless
/// every model in that menu offers its level. Only non-empty string values,
/// never missing keys, values the menu supports, or anything when `menu` is
/// `None` (no valid menu was written). Each removal is recorded as a marker so
/// undo puts the original value back only while the key is still absent. A
/// marker already recorded stays while its key is still absent, so a repeated
/// write keeps the original baseline.
pub(super) fn codex_clean_model_references(
    document: &mut toml_edit::DocumentMut,
    menu: Option<&super::codex_menu::MenuModels>,
    previous: &[ManagedField],
) -> (bool, Vec<ManagedField>) {
    let mut changed = false;
    let mut managed = Vec::new();
    let paths = CODEX_MODEL_REFERENCE_PATHS
        .into_iter()
        .chain([CODEX_SUBAGENT_REASONING_EFFORT_PATH]);
    for path in paths {
        let value = toml_item(document, path)
            .and_then(|item| item.as_str())
            .map(str::to_owned);
        match value {
            Some(value) if !value.is_empty() => {
                let outside = menu.is_some_and(|menu| {
                    if path == CODEX_SUBAGENT_REASONING_EFFORT_PATH {
                        !menu.common_levels.contains(value.as_str())
                    } else {
                        !menu.ids.contains(value.as_str())
                    }
                });
                if outside && remove_toml_key(document, path) {
                    changed = true;
                    managed.push(ManagedField::removed(path));
                }
            }
            Some(_) => {}
            None => {
                if toml_item(document, path).is_none()
                    && let Some(field) = previous
                        .iter()
                        .find(|field| field.path == path && field.is_removed())
                {
                    managed.push(field.clone());
                }
            }
        }
    }
    (changed, managed)
}

fn remove_toml_key(document: &mut toml_edit::DocumentMut, path: &str) -> bool {
    match path.split_once('.') {
        None => {
            let root = document.as_table_mut();
            let Some(block) = key_comment_block(root, path) else {
                return root.remove(path).is_some();
            };
            let next = next_table_key_name(root, path);
            if root.remove(path).is_none() {
                return false;
            }
            if !prepend_to_key_or_item(root, next.as_deref(), &block) {
                prepend_to_root_suffix(root, &block);
            }
            true
        }
        Some((parent, key)) => {
            let (block, next, remove_parent, parent_dotted) = {
                let Some(toml_edit::Item::Table(table)) = document.get_mut(parent) else {
                    return match document.get_mut(parent) {
                        Some(toml_edit::Item::Value(toml_edit::Value::InlineTable(table))) => {
                            table.remove(key).is_some()
                        }
                        _ => false,
                    };
                };
                let block = key_comment_block(table, key);
                let next = next_table_key_name(table, key);
                let parent_dotted = table.is_dotted();
                if table.remove(key).is_none() {
                    return false;
                }
                let remove_parent = table.is_empty() && (table.is_dotted() || table.is_implicit());
                (block, next, remove_parent, parent_dotted)
            };
            let Some(block) = block else {
                if remove_parent {
                    document.as_table_mut().remove(parent);
                }
                return true;
            };
            let mut placed = false;
            if let Some(next) = next.as_deref()
                && let Some(toml_edit::Item::Table(table)) = document.get_mut(parent)
            {
                placed = prepend_to_key_or_item(table, Some(next), &block);
            }
            if placed {
                if remove_parent {
                    document.as_table_mut().remove(parent);
                }
                return true;
            }
            // A table body sits after all root values: its tail comment goes
            // before the next table, not before an unrelated root key.
            let next_root = if parent_dotted {
                next_root_item_name(document.as_table(), parent)
            } else {
                next_root_table_name(document.as_table(), parent)
            };
            if remove_parent {
                document.as_table_mut().remove(parent);
            }
            if let Some(next_root) = next_root.as_deref() {
                placed = prepend_to_key_or_item(document.as_table_mut(), Some(next_root), &block);
            }
            if !placed {
                prepend_to_root_suffix(document.as_table_mut(), &block);
            }
            true
        }
    }
}

fn key_comment_block(table: &toml_edit::Table, key: &str) -> Option<String> {
    let prefix = table
        .key(key)
        .and_then(|key| key.leaf_decor().prefix())
        .and_then(|prefix| prefix.as_str())
        .unwrap_or("");
    let mut block = String::new();
    if prefix
        .lines()
        .any(|line| line.trim_start().starts_with('#'))
    {
        block.push_str(prefix);
        if !block.ends_with('\n') {
            block.push('\n');
        }
    }
    match table.get(key) {
        Some(toml_edit::Item::Value(value)) => {
            if let Some(comment) = value
                .decor()
                .suffix()
                .and_then(|suffix| suffix.as_str())
                .and_then(comment_line_from_text)
            {
                block.push_str(&comment);
            }
        }
        Some(toml_edit::Item::Table(child)) => {
            let prefix = child
                .decor()
                .prefix()
                .and_then(|prefix| prefix.as_str())
                .unwrap_or("");
            if prefix
                .lines()
                .any(|line| line.trim_start().starts_with('#'))
            {
                block.push_str(prefix);
                if !block.ends_with('\n') {
                    block.push('\n');
                }
            }
            if let Some(comment) = child
                .decor()
                .suffix()
                .and_then(|suffix| suffix.as_str())
                .and_then(comment_line_from_text)
            {
                block.push_str(&comment);
            }
        }
        _ => {}
    }
    if block.is_empty() {
        None
    } else {
        if !block.ends_with('\n') {
            block.push('\n');
        }
        Some(block)
    }
}

fn comment_line_from_text(text: &str) -> Option<String> {
    let start = text.find('#')?;
    let line = text[start..]
        .split('\n')
        .next()
        .unwrap_or("")
        .trim_end_matches('\r');
    (!line.is_empty()).then(|| format!("{line}\n"))
}

fn moved_comment_block(prefix: &str, trailing: Option<&str>) -> Option<String> {
    let mut block = String::new();
    if prefix
        .lines()
        .any(|line| line.trim_start().starts_with('#'))
    {
        block.push_str(prefix);
        if !block.ends_with('\n') {
            block.push('\n');
        }
    }
    if let Some(trailing) = trailing {
        block.push_str(trailing);
    }
    if block.is_empty() {
        return None;
    }
    if !block.ends_with('\n') {
        block.push('\n');
    }
    Some(block)
}

fn trailing_comment_line(item: &toml_edit::Item) -> Option<String> {
    let toml_edit::Item::Value(value) = item else {
        return None;
    };
    comment_line_from_text(value.decor().suffix()?.as_str()?)
}

fn next_table_key_name(table: &toml_edit::Table, key: &str) -> Option<String> {
    let mut after = false;
    table.iter().find_map(|(name, _)| {
        if after {
            Some(name.to_owned())
        } else {
            after = name == key;
            None
        }
    })
}

fn next_root_item_name(root: &toml_edit::Table, parent: &str) -> Option<String> {
    let mut after = false;
    root.iter().find_map(|(name, _)| {
        if after {
            Some(name.to_owned())
        } else {
            after = name == parent;
            None
        }
    })
}

fn next_root_table_name(root: &toml_edit::Table, parent: &str) -> Option<String> {
    let mut after = false;
    root.iter().find_map(|(name, item)| {
        if after {
            let visible_table = match item {
                toml_edit::Item::Table(table) => !table.is_dotted(),
                toml_edit::Item::ArrayOfTables(_) => true,
                _ => false,
            };
            if visible_table {
                return Some(name.to_owned());
            }
        } else {
            after = name == parent;
        }
        None
    })
}

fn prepend_to_key_or_item(table: &mut toml_edit::Table, name: Option<&str>, block: &str) -> bool {
    let Some(name) = name else {
        return false;
    };
    let hidden_or_dotted = match table.get(name) {
        Some(toml_edit::Item::Table(child)) => {
            child.is_dotted() || (child.is_implicit() && child.get_values().is_empty())
        }
        _ => false,
    };
    if hidden_or_dotted {
        let first = match table.get(name) {
            Some(toml_edit::Item::Table(child)) => {
                child.iter().next().map(|(name, _)| name.to_owned())
            }
            _ => None,
        };
        let Some(first) = first else {
            return false;
        };
        if let Some(toml_edit::Item::Table(child)) = table.get_mut(name) {
            return prepend_to_key_or_item(child, Some(&first), block);
        }
        return false;
    }
    let is_value = matches!(table.get(name), Some(toml_edit::Item::Value(_)));
    if is_value {
        let existing = table
            .key(name)
            .and_then(|key| key.leaf_decor().prefix())
            .and_then(|prefix| prefix.as_str())
            .unwrap_or("")
            .to_owned();
        if let Some(mut key) = table.key_mut(name) {
            key.leaf_decor_mut()
                .set_prefix(format!("{block}{existing}"));
            return true;
        }
        return false;
    }
    let is_table = matches!(table.get(name), Some(toml_edit::Item::Table(_)));
    if is_table && let Some(toml_edit::Item::Table(child)) = table.get_mut(name) {
        let existing = child
            .decor()
            .prefix()
            .and_then(|prefix| prefix.as_str())
            .unwrap_or("")
            .to_owned();
        child.decor_mut().set_prefix(format!("{block}{existing}"));
        return true;
    }
    false
}

fn prepend_to_root_suffix(root: &mut toml_edit::Table, block: &str) {
    let existing = root
        .decor()
        .suffix()
        .and_then(|suffix| suffix.as_str())
        .unwrap_or("")
        .to_owned();
    root.decor_mut().set_suffix(format!("{block}{existing}"));
}

fn take_prepended_comment(
    original: &toml_edit::Decor,
    current: &mut toml_edit::Decor,
    block: &str,
) -> bool {
    let later_match = |text: &str| {
        text.match_indices('\n')
            .any(|(at, _)| text[at + 1..].starts_with(block))
    };
    let Some(text) = current.prefix().and_then(toml_edit::RawString::as_str) else {
        return false;
    };
    // The write prepended whole lines. If the same lines were already present
    // on this neighbour or now occur twice, we cannot tell which are ours.
    if !block.ends_with('\n')
        || later_match(text)
        || original
            .prefix()
            .and_then(toml_edit::RawString::as_str)
            .is_some_and(|text| text.starts_with(block) || later_match(text))
    {
        return false;
    }
    let Some(rest) = text.strip_prefix(block) else {
        return false;
    };
    current.set_prefix(rest.to_owned());
    true
}

fn take_comment_before_item(
    original: &toml_edit::Table,
    current: &mut toml_edit::Table,
    name: &str,
    block: &str,
) -> bool {
    let hidden = |table: &toml_edit::Table| {
        table.is_dotted() || (table.is_implicit() && table.get_values().is_empty())
    };
    match (original.get(name), current.get_mut(name)) {
        (Some(toml_edit::Item::Value(_)), Some(toml_edit::Item::Value(_))) => original
            .key(name)
            .zip(current.key_mut(name))
            .is_some_and(|(old, mut now)| {
                take_prepended_comment(old.leaf_decor(), now.leaf_decor_mut(), block)
            }),
        (Some(toml_edit::Item::Table(old)), Some(toml_edit::Item::Table(now))) => {
            match (hidden(old), hidden(now)) {
                (false, false) => take_prepended_comment(old.decor(), now.decor_mut(), block),
                (true, true) => {
                    let first = old.iter().next().map(|(name, _)| name);
                    first.is_some_and(|name| {
                        now.iter().next().is_some_and(|(first, _)| first == name)
                            && take_comment_before_item(old, now, name, block)
                    })
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn take_comment_block(
    document: &mut toml_edit::DocumentMut,
    original: &toml_edit::DocumentMut,
    path: &str,
    block: &str,
) -> bool {
    let root = original.as_table();
    let current = document.as_table_mut();
    let (parent, key) = match path.split_once('.') {
        Some(parts) => parts,
        None => {
            return next_table_key_name(root, path)
                .is_some_and(|name| take_comment_before_item(root, current, &name, block));
        }
    };
    let Some(table) = root.get(parent).and_then(toml_edit::Item::as_table) else {
        return false;
    };
    if current.get(parent).is_some_and(|item| !item.is_table()) {
        return false;
    }
    if let Some(name) = next_table_key_name(table, key) {
        return current
            .get_mut(parent)
            .and_then(toml_edit::Item::as_table_mut)
            .is_some_and(|now| take_comment_before_item(table, now, &name, block));
    }
    // The tail of a table can only move to its original successor. If the
    // baseline cannot identify the exact destination, leave the comment alone.
    let next = if table.is_dotted() {
        next_root_item_name(root, parent)
    } else {
        next_root_table_name(root, parent)
    };
    next.is_some_and(|name| take_comment_before_item(root, current, &name, block))
}

/// Parse Codex's settings the one way its adapter and menu refresh do.
pub(super) fn parse_codex_config(text: &str, path: &Path) -> Result<toml_edit::DocumentMut, Issue> {
    text.parse::<toml_edit::DocumentMut>().map_err(|error| {
        Issue::new(
            ErrorCode::InvalidConfig,
            "The existing Codex config.toml is not valid TOML.",
        )
        .at_path(path.display().to_string())
        .at_line(line_from_span(text, error.span()))
    })
}

/// What Codex's configuration selects now.
#[derive(Default)]
pub(super) struct CodexSelection {
    pub provider: Option<String>,
    pub model: Option<String>,
    /// Where Codex keeps its databases, when not in its home.
    pub database_home: Option<PathBuf>,
}

pub(super) fn codex_selection(context: &TargetContext) -> Result<CodexSelection, Issue> {
    let path = codex_config_path(context);
    let document = read_text(&path)?
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| {
            Issue::new(
                ErrorCode::InvalidConfig,
                "The existing Codex config.toml is not valid TOML.",
            )
            .at_path(path.display().to_string())
        })?;
    let value = |name: &str| toml_str(&document, name).map(str::to_owned);
    let profile = value("profile").and_then(|name| {
        let profile = document.get("profiles")?.get(&name)?;
        Some(profile.get("model_provider")?.as_str()?.to_owned())
    });
    Ok(CodexSelection {
        provider: profile.or_else(|| value("model_provider")),
        model: value("model"),
        database_home: value("sqlite_home").map(PathBuf::from),
    })
}

pub(super) fn toml_item<'a>(
    document: &'a toml_edit::DocumentMut,
    path: &str,
) -> Option<&'a toml_edit::Item> {
    path.split('.')
        .try_fold(document.as_item(), |item, key| item.get(key))
}

fn toml_str<'a>(document: &'a toml_edit::DocumentMut, path: &str) -> Option<&'a str> {
    toml_item(document, path)?.as_str()
}

fn managed(path: &str, value: &str) -> ManagedField {
    ManagedField {
        path: path.to_owned(),
        value_hash: managed_value_hash(value),
    }
}

pub(crate) fn load_snapshot(path: &Path, default: &str) -> Result<Snapshot, Issue> {
    let capture = super::fsops::read_optional_captured(path)?.map(|captured| ViewCapture {
        bytes: captured.bytes,
        identity: Some(captured.identity),
        source: Some(captured.file),
    });
    snapshot_from_capture(path, default, capture)
}

/// A snapshot of raw bytes, without decoding them as text. For files Alloto
/// replaces whole, such as the Codex model list, that may be damaged.
pub(crate) fn load_raw_snapshot(path: &Path) -> Result<Snapshot, Issue> {
    let capture = super::fsops::read_optional_captured(path)?;
    Ok(match capture {
        Some(captured) => {
            let (style, _) = TextStyle::detect(&captured.bytes);
            Snapshot {
                hash: Some(super::fsops::hash_bytes(&captured.bytes)),
                identity: Some(captured.identity),
                source: Some(captured.file),
                raw: Some(captured.bytes),
                style,
                text: String::new(),
            }
        }
        None => Snapshot {
            raw: None,
            hash: None,
            identity: None,
            source: None,
            style: TextStyle {
                bom: false,
                newline: super::text::Newline::Lf,
            },
            text: String::new(),
        },
    })
}

fn snapshot_from_capture(
    path: &Path,
    default: &str,
    capture: Option<ViewCapture>,
) -> Result<Snapshot, Issue> {
    match capture {
        Some(captured) => {
            let bytes = captured.bytes;
            let identity = captured.identity;
            let source = captured.source;
            let (style, _) = TextStyle::detect(&bytes);
            // Reject invalid UTF-8 instead of silently replacing bytes.
            let text = String::from_utf8(bytes_without_bom(&bytes).to_vec()).map_err(|_| {
                Issue::new(
                    ErrorCode::InvalidConfig,
                    "The existing file is not valid UTF-8.",
                )
                .at_path(path.display().to_string())
            })?;
            Ok(Snapshot {
                hash: Some(super::fsops::hash_bytes(&bytes)),
                identity,
                source,
                raw: Some(bytes),
                style,
                text,
            })
        }
        None => Ok(Snapshot {
            raw: None,
            hash: None,
            identity: None,
            source: None,
            style: TextStyle {
                bom: false,
                newline: super::text::Newline::Lf,
            },
            text: default.to_owned(),
        }),
    }
}

/// Read helpers on the planning context. Every one of these reads goes through
/// the one read view for this operation; nothing touches the host filesystem by
/// spelling a WSL logical path as a host path.
impl ReadContext<'_> {
    pub(crate) fn snapshot(&self, path: &Path, default: &str) -> Result<Snapshot, Issue> {
        snapshot_from_capture(path, default, self.read_captured(path)?)
    }

    pub(crate) fn jsonc_snapshot(&self, path: &Path) -> Result<(Snapshot, Doc), Issue> {
        let snapshot = self.snapshot(path, "{}\n")?;
        jsonc_snapshot_from(path, snapshot)
    }

    #[allow(dead_code)]
    pub(crate) fn jsonc(&self, path: &Path) -> Result<Doc, Issue> {
        Ok(self.jsonc_snapshot(path)?.1)
    }

    #[allow(dead_code)]
    pub(crate) fn text(&self, path: &Path) -> Result<String, Issue> {
        Ok(String::from_utf8_lossy(&self.read_optional(path)?.unwrap_or_default()).into_owned())
    }

    /// The entries of a directory through the one read view. A backend that
    /// cannot attest directory contents (the WSL world today) fails closed
    /// here; it never falls back to a host directory listing.
    pub(crate) fn list_files(&self, dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue> {
        self.reads().list_files(dir)
    }
}

fn bytes_without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes)
}

fn load_jsonc(path: &Path) -> Result<Doc, Issue> {
    Ok(load_jsonc_snapshot(path)?.1)
}

fn load_jsonc_snapshot(path: &Path) -> Result<(Snapshot, Doc), Issue> {
    let snapshot = load_snapshot(path, "{}\n")?;
    jsonc_snapshot_from(path, snapshot)
}

fn jsonc_snapshot_from(path: &Path, snapshot: Snapshot) -> Result<(Snapshot, Doc), Issue> {
    let text = if snapshot.text.trim().is_empty() {
        "{}\n".to_owned()
    } else {
        snapshot.text.clone()
    };
    let text = if snapshot.style.bom {
        format!("\u{feff}{text}")
    } else {
        text
    };
    let doc = Doc::parse(&text).map_err(|error| {
        Issue::new(ErrorCode::InvalidConfig, error.message)
            .at_path(path.display().to_string())
            .at_line(error.line)
    })?;
    Ok((snapshot, doc))
}

fn read_jsonc(path: &Path) -> Result<Doc, Issue> {
    load_jsonc(path)
}

#[allow(dead_code)]
fn read_text(path: &Path) -> Result<String, Issue> {
    Ok(
        String::from_utf8_lossy(&super::fsops::read_optional(path)?.unwrap_or_default())
            .into_owned(),
    )
}

fn ensure_object(doc: &mut Doc, path: &[&str]) -> Result<(), Issue> {
    if doc.get(path).is_some() {
        return Ok(());
    }
    if path.len() > 1 {
        ensure_object(doc, &path[..path.len() - 1])?;
    }
    doc.set(path, &json!({}))
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.message).at_line(error.line))
}

fn encode(doc: &Doc) -> Vec<u8> {
    let mut text = doc.source().to_owned();
    if !text.ends_with('\n') {
        text.push_str(doc.newline());
    }
    text.into_bytes()
}

fn json_error(path: &Path, error: super::jsonc::ParseError) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, error.message)
        .at_path(path.display().to_string())
        .at_line(error.line)
}

fn line_from_span(text: &str, span: Option<std::ops::Range<usize>>) -> usize {
    let offset = span.map(|span| span.start).unwrap_or(0).min(text.len());
    text[..offset].bytes().filter(|byte| *byte == b'\n').count() + 1
}

/// Take Alloto's settings back out of a file, keeping every later edit.
///
/// The first managed field is the address, or in Codex the provider in use.
/// While it still holds Alloto's value
/// the client is connected through Alloto, so every managed field goes back to
/// its original value, including one changed since: Codex saves the model
/// picked in its own menu, and that model only exists at Alloto. Once the
/// address was changed the connection belongs to whoever changed it, and only
/// values that are still exactly Alloto's are taken out.
///
/// The original value comes from the immutable baseline document: a field that
/// existed before gets its original value back and any other field is removed.
///
/// `None` means the file goes away altogether.
pub(crate) fn restore_managed(
    format: ManagedFormat,
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    if managed.is_empty() {
        return Err(whole_file_changed());
    }
    match format {
        ManagedFormat::Jsonc => restore_jsonc(current, baseline, managed).map(Some),
        ManagedFormat::Toml => restore_toml(current, baseline, managed).map(Some),
        ManagedFormat::Yaml => super::dsh_restore::restore_managed(current, baseline, managed),
        ManagedFormat::Own => Ok(None),
        ManagedFormat::ProfileList => restore_profile_list(current, baseline),
        ManagedFormat::OpenCode => opencode::restore(current, baseline, managed),
        ManagedFormat::OpenClaw => openclaw::restore(current, baseline, managed),
        ManagedFormat::CodeBuddy | ManagedFormat::WorkBuddy => Err(whole_file_changed()),
        ManagedFormat::Pi => pi::restore(current, baseline, managed),
        ManagedFormat::Antigravity => antigravity::restore(current, baseline, managed),
        ManagedFormat::Zed => zed::restore(current, baseline, managed),
        ManagedFormat::CopilotCli => copilot::restore(current, baseline, managed),
        // Qwen Code, Grok Build and Kimi Code receipt-aware restores are
        // dispatched per file by the executor; these generic entries refuse
        // instead of guessing.
        ManagedFormat::QwenCode => qwen::restore(current, baseline, managed),
        ManagedFormat::GrokBuild => grok::restore(current, baseline, managed),
        ManagedFormat::KimiCode => kimi::restore(current, baseline, managed),
        ManagedFormat::HermesAgent => hermes::restore(current, baseline, managed),
        ManagedFormat::Omp => omp::restore(current, baseline, managed),
        ManagedFormat::Goose => goose::restore(current, baseline, managed),
        // ZCode's one entry needs the record's full-entry receipt; the
        // executor calls its receipt-aware entry point.
        ManagedFormat::ZCode => zcode::restore(current, baseline, managed),
        ManagedFormat::None => Err(whole_file_changed()),
    }
}

/// Re-prove a planned write's entry receipt against the exact bytes it would
/// write, before the executor reserves a stage or journals the mutation.
pub(super) fn validate_receipt_write(write: &PlannedWrite) -> Result<(), Issue> {
    match write.format {
        ManagedFormat::QwenCode => {
            let ownership = write
                .buddy_ownership
                .as_ref()
                .ok_or_else(qwen::missing_ownership)?;
            let after = super::fsops::hash_bytes(&write.bytes);
            if !qwen::ownership_record_valid(ownership, &write.managed, Some(after)) {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
            let file = super::store::FileRecord {
                path: write.path.display().to_string(),
                after_hash: Some(after.hex()),
                managed_format: write.format,
                managed: write.managed.clone(),
                buddy_ownership: write.buddy_ownership.clone(),
                ..super::store::FileRecord::default()
            };
            qwen::validate_file_applied(&write.bytes, &file)
        }
        ManagedFormat::GrokBuild => {
            let ownership = write
                .buddy_ownership
                .as_ref()
                .ok_or_else(grok::missing_ownership)?;
            let after = super::fsops::hash_bytes(&write.bytes);
            if !grok::ownership_record_valid(ownership, &write.managed, Some(after)) {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
            let file = super::store::FileRecord {
                path: write.path.display().to_string(),
                after_hash: Some(after.hex()),
                managed_format: write.format,
                managed: write.managed.clone(),
                buddy_ownership: write.buddy_ownership.clone(),
                ..super::store::FileRecord::default()
            };
            grok::validate_file_applied(&write.bytes, &file)
        }
        ManagedFormat::KimiCode => {
            let ownership = write
                .buddy_ownership
                .as_ref()
                .ok_or_else(kimi::missing_ownership)?;
            let after = super::fsops::hash_bytes(&write.bytes);
            if !kimi::ownership_record_valid(ownership, &write.managed, Some(after)) {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
            let file = super::store::FileRecord {
                path: write.path.display().to_string(),
                after_hash: Some(after.hex()),
                managed_format: write.format,
                managed: write.managed.clone(),
                buddy_ownership: write.buddy_ownership.clone(),
                ..super::store::FileRecord::default()
            };
            kimi::validate_file_applied(&write.bytes, &file)
        }
        ManagedFormat::Goose => {
            if !goose::managed_proof_valid(&write.managed) {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
            let after = super::fsops::hash_bytes(&write.bytes);
            let file = super::store::FileRecord {
                path: write.path.display().to_string(),
                after_hash: Some(after.hex()),
                managed_format: write.format,
                managed: write.managed.clone(),
                ..super::store::FileRecord::default()
            };
            goose::validate_file_applied(&write.bytes, &file)
        }
        ManagedFormat::ZCode => {
            let ownership = write
                .buddy_ownership
                .as_ref()
                .ok_or_else(zcode::missing_ownership)?;
            let after = super::fsops::hash_bytes(&write.bytes);
            if !zcode::ownership_record_valid(ownership, &write.managed, Some(after)) {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
            let file = super::store::FileRecord {
                path: write.path.display().to_string(),
                after_hash: Some(after.hex()),
                managed_format: write.format,
                managed: write.managed.clone(),
                buddy_ownership: write.buddy_ownership.clone(),
                ..super::store::FileRecord::default()
            };
            zcode::validate_file_applied(&write.bytes, &file)
        }
        _ => Ok(()),
    }
}

fn whole_file_changed() -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        "The configuration changed after Alloto wrote it; nothing was changed.",
    )
}

/// The managed fields that go back to their original value; see
/// [`restore_managed`]. A menu the user changed is theirs, connected or not.
fn fields_to_restore(
    managed: &[ManagedField],
    holds: impl Fn(&ManagedField) -> bool,
) -> Vec<&ManagedField> {
    let connected = managed.first().is_some_and(&holds);
    managed
        .iter()
        .filter(|field| {
            // A removed key is ours only while it is still absent; a value the
            // user put back later is theirs even while the connection is ours.
            if field.is_removed() {
                return holds(field);
            }
            let menu = [CLAUDE_CODE_MENU, CODEX_MENU].contains(&field.path.as_str());
            holds(field) || (connected && !menu)
        })
        .collect()
}

fn restore_jsonc(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Vec<u8>, Issue> {
    let text = decode_text(current)?;
    let mut doc = Doc::parse(&text).map_err(jsonc_parse_issue)?;
    let original = match baseline {
        Some(bytes) => Some(Doc::parse(&decode_text(bytes)?).map_err(jsonc_parse_issue)?),
        None => None,
    };
    for field in managed {
        field_path(&field.path)?;
    }
    let fields = fields_to_restore(managed, |field| {
        field_path(&field.path)
            .ok()
            .and_then(|path| jsonc_value_hash(&doc, &path))
            .is_some_and(|hash| hash == field.value_hash)
    });
    for field in fields {
        let path = field_path(&field.path)?;
        // The original goes back word for word, whatever kind of value it was.
        let existed = original
            .as_ref()
            .is_some_and(|doc| doc.get(&path).is_some());
        if existed && doc.get(&path).is_none() {
            doc.set(&path, &json!(null)).map_err(jsonc_parse_issue)?;
        }
        doc.put_back(&path, original.as_ref())
            .map_err(jsonc_parse_issue)?;
    }
    Ok(encode(&doc))
}

fn restore_toml(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Vec<u8>, Issue> {
    let (style, _) = TextStyle::detect(current);
    let body = decode_text_without_bom(current)?;
    let mut document = body
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| toml_issue(&body, error.span()))?;
    let original = match baseline {
        Some(bytes) => {
            let body = decode_text_without_bom(bytes)?;
            Some(
                body.parse::<toml_edit::DocumentMut>()
                    .map_err(|error| toml_issue(&body, error.span()))?,
            )
        }
        None => None,
    };
    for field in managed {
        if field_path(&field.path)?.len() > 2 {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
    }
    let fields = fields_to_restore(managed, |field| {
        if field.is_removed() {
            return toml_item(&document, &field.path).is_none();
        }
        // A provider table goes as a whole and is told by its address.
        toml_item(&document, &field.path)
            .and_then(|item| item.as_str().or_else(|| item.get("base_url")?.as_str()))
            .is_some_and(|value| managed_value_hash(value) == field.value_hash)
    });
    // Reclaim moved comments before other managed fields are removed with the
    // neighbour they were left on.
    let ordered: Vec<&ManagedField> = fields
        .iter()
        .copied()
        .filter(|field| field.is_removed())
        .chain(fields.iter().copied().filter(|field| !field.is_removed()))
        .collect();
    for field in ordered {
        if field.is_removed() {
            restore_removed_toml_key(&mut document, original.as_ref(), &field.path);
            continue;
        }
        let original_item = |path| {
            original
                .as_ref()
                .and_then(|document| toml_item(document, path))
        };
        if original_item(&field.path).is_some() && toml_item(&document, &field.path).is_none() {
            restore_removed_toml_key(&mut document, original.as_ref(), &field.path);
            continue;
        }
        let (parent, key) = match field.path.split_once('.') {
            Some((parent, key)) => (Some(parent), key),
            None => (None, field.path.as_str()),
        };
        if original_item(&field.path).is_none() {
            remove_toml_key(&mut document, &field.path);
            if let Some(parent) = parent
                && original_item(parent).is_none()
                && document
                    .get(parent)
                    .and_then(toml_edit::Item::as_table)
                    .is_some_and(toml_edit::Table::is_empty)
            {
                document.remove(parent);
            }
            continue;
        }
        let parent_inline = parent.is_some_and(|parent| {
            matches!(
                document.get(parent),
                Some(toml_edit::Item::Value(value)) if value.is_inline_table()
            )
        });
        let table: Option<&mut dyn toml_edit::TableLike> = match parent {
            Some(parent) => document
                .get_mut(parent)
                .and_then(|item| item.as_table_like_mut()),
            None => Some(document.as_table_mut()),
        };
        let Some(table) = table else { continue };
        if let Some(item) = original_item(&field.path) {
            let mut item = item.clone();
            if parent_inline {
                strip_trailing_comment(&mut item);
            }
            match table.get_mut(key) {
                // Not `insert`: that drops the comment above the key.
                Some(current) => *current = item,
                None => {
                    table.insert(key, item);
                }
            }
        }
    }
    Ok(style.encode(&document.to_string()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlParentShape {
    Root,
    Table,
    Dotted,
    Inline,
}

struct OriginalTomlField {
    key: toml_edit::Key,
    item: toml_edit::Item,
    shape: TomlParentShape,
    table_decor: Option<toml_edit::Decor>,
    table_implicit: bool,
    table_position: Option<usize>,
    inline_decor: Option<toml_edit::Decor>,
}

fn original_toml_field(document: &toml_edit::DocumentMut, path: &str) -> Option<OriginalTomlField> {
    match path.split_once('.') {
        None => {
            let table = document.as_table();
            Some(OriginalTomlField {
                key: table.key(path)?.clone(),
                item: table.get(path)?.clone(),
                shape: TomlParentShape::Root,
                table_decor: None,
                table_implicit: false,
                table_position: None,
                inline_decor: None,
            })
        }
        Some((parent, key)) => match document.get(parent)? {
            toml_edit::Item::Table(table) => Some(OriginalTomlField {
                key: table.key(key)?.clone(),
                item: table.get(key)?.clone(),
                shape: if table.is_dotted() {
                    TomlParentShape::Dotted
                } else {
                    TomlParentShape::Table
                },
                table_decor: Some(table.decor().clone()),
                table_implicit: table.is_implicit(),
                table_position: table.position(),
                inline_decor: None,
            }),
            toml_edit::Item::Value(value) => {
                let toml_edit::Value::InlineTable(table) = value else {
                    return None;
                };
                Some(OriginalTomlField {
                    key: table.key(key)?.clone(),
                    item: toml_edit::Item::Value(table.get(key)?.clone()),
                    shape: TomlParentShape::Inline,
                    table_decor: None,
                    table_implicit: false,
                    table_position: None,
                    inline_decor: Some(value.decor().clone()),
                })
            }
            _ => None,
        },
    }
}

fn original_comment_block(field: &OriginalTomlField) -> Option<String> {
    let prefix = field
        .key
        .leaf_decor()
        .prefix()
        .and_then(|prefix| prefix.as_str())
        .unwrap_or("");
    let trailing = trailing_comment_line(&field.item);
    moved_comment_block(prefix, trailing.as_deref())
}

fn strip_trailing_comment(item: &mut toml_edit::Item) {
    if let toml_edit::Item::Value(value) = item
        && value
            .decor()
            .suffix()
            .and_then(|suffix| suffix.as_str())
            .is_some_and(|suffix| suffix.contains('#'))
    {
        value.decor_mut().set_suffix("");
    }
}

fn insert_field_into_table(
    table: &mut toml_edit::Table,
    mut field: OriginalTomlField,
    plain: bool,
) -> bool {
    if table.contains_key(field.key.get()) {
        return false;
    }
    if plain {
        field.key.leaf_decor_mut().clear();
        field.key.dotted_decor_mut().clear();
        if let toml_edit::Item::Value(value) = &mut field.item {
            value.decor_mut().clear();
        }
    }
    table.insert_formatted(&field.key, field.item).is_none()
}

fn insert_field_into_inline(
    inline: &mut toml_edit::InlineTable,
    mut field: OriginalTomlField,
) -> bool {
    if inline.contains_key(field.key.get()) {
        return false;
    }
    field.key.leaf_decor_mut().clear();
    field.key.dotted_decor_mut().clear();
    let mut value = match field.item {
        toml_edit::Item::Value(value) => value,
        // A table from the original document still fits an inline parent.
        toml_edit::Item::Table(table) => toml_edit::Value::InlineTable(table.into_inline_table()),
        _ => return false,
    };
    value.decor_mut().clear();
    inline.insert_formatted(&field.key, value).is_none()
}

fn restore_removed_toml_key(
    document: &mut toml_edit::DocumentMut,
    original: Option<&toml_edit::DocumentMut>,
    path: &str,
) {
    let Some(original) = original else {
        return;
    };
    let Some(mut field) = original_toml_field(original, path) else {
        return;
    };
    if toml_item(document, path).is_some() {
        return;
    }
    let prefix_has_comment = field
        .key
        .leaf_decor()
        .prefix()
        .and_then(|prefix| prefix.as_str())
        .is_some_and(|prefix| {
            prefix
                .lines()
                .any(|line| line.trim_start().starts_with('#'))
        });
    let trailing_has_comment = trailing_comment_line(&field.item).is_some();
    let block = original_comment_block(&field);
    let comments_moved_back = block
        .as_deref()
        .is_some_and(|block| take_comment_block(document, original, path, block));
    if block.is_some() && !comments_moved_back {
        if prefix_has_comment {
            field.key.leaf_decor_mut().set_prefix("");
        }
        if trailing_has_comment {
            strip_trailing_comment(&mut field.item);
        }
    }
    let Some(parent) = path.split_once('.').map(|(parent, _)| parent) else {
        let plain = field.shape == TomlParentShape::Inline;
        insert_field_into_table(document.as_table_mut(), field, plain);
        return;
    };
    enum Place {
        Table,
        Inline,
        Missing,
        Conflict,
    }
    let place = match document.get(parent) {
        Some(toml_edit::Item::Table(_)) => Place::Table,
        Some(toml_edit::Item::Value(value)) if value.is_inline_table() => Place::Inline,
        Some(_) => Place::Conflict,
        None => Place::Missing,
    };
    match place {
        Place::Table => {
            let plain = field.shape == TomlParentShape::Inline;
            if let Some(toml_edit::Item::Table(table)) = document.get_mut(parent) {
                insert_field_into_table(table, field, plain);
            }
        }
        Place::Inline => {
            let inserted =
                if let Some(toml_edit::Item::Value(toml_edit::Value::InlineTable(table))) =
                    document.get_mut(parent)
                {
                    insert_field_into_inline(table, field)
                } else {
                    false
                };
            if inserted
                && comments_moved_back
                && let Some(block) = block.as_deref()
            {
                prepend_to_key_or_item(document.as_table_mut(), Some(parent), block);
            }
        }
        Place::Missing => {
            let mut attach_outside = false;
            let inserted = match field.shape {
                TomlParentShape::Table | TomlParentShape::Dotted => {
                    let mut table = toml_edit::Table::new();
                    if let Some(decor) = field.table_decor.clone() {
                        *table.decor_mut() = decor;
                    }
                    if field.shape == TomlParentShape::Dotted {
                        table.set_dotted(true);
                    } else if let Some(position) = field.table_position {
                        table.set_position(position);
                    }
                    table.set_implicit(field.table_implicit);
                    let inserted = insert_field_into_table(&mut table, field, false);
                    if inserted {
                        document
                            .as_table_mut()
                            .insert(parent, toml_edit::Item::Table(table));
                    }
                    inserted
                }
                TomlParentShape::Inline => {
                    let mut value = toml_edit::Value::InlineTable(toml_edit::InlineTable::new());
                    if let Some(decor) = field.inline_decor.clone() {
                        *value.decor_mut() = decor;
                    }
                    let inserted = match &mut value {
                        toml_edit::Value::InlineTable(table) => {
                            insert_field_into_inline(table, field)
                        }
                        _ => false,
                    };
                    if inserted {
                        document
                            .as_table_mut()
                            .insert(parent, toml_edit::Item::Value(value));
                        attach_outside = true;
                    }
                    inserted
                }
                TomlParentShape::Root => false,
            };
            if inserted
                && attach_outside
                && comments_moved_back
                && let Some(block) = block.as_deref()
            {
                prepend_to_key_or_item(document.as_table_mut(), Some(parent), block);
            }
        }
        Place::Conflict => {}
    }
}

fn field_path(path: &str) -> Result<Vec<&str>, Issue> {
    let parts: Vec<&str> = path.split('.').collect();
    if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(parts)
}

fn decode_text(bytes: &[u8]) -> Result<String, Issue> {
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        Issue::new(
            ErrorCode::InvalidConfig,
            "The existing file is not valid UTF-8.",
        )
    })
}

pub(super) fn decode_text_without_bom(bytes: &[u8]) -> Result<String, Issue> {
    String::from_utf8(bytes_without_bom(bytes).to_vec()).map_err(|_| {
        Issue::new(
            ErrorCode::InvalidConfig,
            "The existing file is not valid UTF-8.",
        )
    })
}

fn jsonc_parse_issue(error: super::jsonc::ParseError) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, error.message).at_line(error.line)
}

fn toml_issue(text: &str, span: Option<std::ops::Range<usize>>) -> Issue {
    Issue::new(
        ErrorCode::InvalidConfig,
        "The existing Codex config.toml is not valid TOML.",
    )
    .at_line(line_from_span(text, span))
}

/// A restore after which the file is still there.
#[cfg(test)]
pub(crate) fn restore(
    format: ManagedFormat,
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Vec<u8>, Issue> {
    restore_managed(format, current, baseline, managed).map(|bytes| bytes.expect("the file stays"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};

    fn key() -> ApiKey {
        ApiKey::parse("sk-test-synthetic-0123456789").unwrap()
    }

    fn models() -> Vec<Model> {
        vec![
            Model {
                id: "alloto-model-a".to_owned(),
                name: Some("Model A".to_owned()),
            },
            Model {
                id: "alloto-model-b".to_owned(),
                name: None,
            },
        ]
    }

    fn plan_for(client: &str, home: &Path, state: &Path) -> Result<Plan, Issue> {
        let context = test_context(client, home, state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let wire = Wire {
            key: &key,
            endpoint: &endpoint,
            models: &models,
            menu: None,
        };
        plan(&context, &wire)
    }

    fn write_fixture(home: &Path, relative: &str, fixture: &str) {
        let path = home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, fixture).unwrap();
    }

    fn plan_text(plan: &Plan, suffix: &str) -> String {
        let write = plan
            .writes
            .iter()
            .find(|write| {
                write
                    .path
                    .to_string_lossy()
                    .replace('\\', "/")
                    .ends_with(suffix)
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing write {suffix}: {:?}",
                    plan.writes.iter().map(|w| &w.path).collect::<Vec<_>>()
                )
            });
        String::from_utf8(write.bytes.clone()).unwrap()
    }

    const DESKTOP: &str = "Library/Application Support/Claude-3p/configLibrary";

    fn desktop_plan(home: &Path, model: &str) -> Result<Plan, Issue> {
        let context = test_context("claude-desktop", home, &home.join("state"), Platform::MacOs);
        let models = [Model {
            id: model.to_owned(),
            name: None,
        }];
        plan(
            &context,
            &Wire {
                key: &key(),
                endpoint: &Endpoint::production(),
                models: &models,
                menu: None,
            },
        )
    }

    #[test]
    fn claude_desktop_gets_a_profile_and_a_list_that_selects_it() {
        let temp = test_tempdir();
        let plan = desktop_plan(temp.path(), "claude-sonnet-5-5").unwrap();
        assert!(plan.writes.iter().all(|write| write.private));
        let names: Vec<_> = plan
            .writes
            .iter()
            .map(|write| write.path.file_name().unwrap().to_str().unwrap())
            .collect();
        let profile_name = format!("{CLAUDE_DESKTOP_PROFILE}.json");
        assert_eq!(names, ["key.sh", "key.seen", &profile_name, "_meta.json"]);
        let profile: serde_json::Value = serde_json::from_slice(&plan.writes[2].bytes).unwrap();
        assert_eq!(profile["inferenceProvider"], "gateway");
        assert_eq!(profile["inferenceGatewayBaseUrl"], "https://api.alloto.ai");
        // The key comes from the script and stays out of the profile.
        assert_eq!(profile["inferenceCredentialKind"], "helper-script");
        assert_eq!(profile["inferenceGatewayAuthScheme"], "x-api-key");
        assert!(!plan_text(&plan, &profile_name).contains(key().expose()));
        assert!(plan_text(&plan, "key.sh").contains(key().expose()));
        // Earlier sessions are only reachable through the app's import page.
        assert_eq!(
            profile["claudeAiImport"],
            json!({ "enabled": true, "bannerBehavior": "detect" })
        );
        assert_eq!(
            plan_text(&plan, "_meta.json"),
            format!(
                r#"{{
  "entries": [
    {{
      "id": "{CLAUDE_DESKTOP_PROFILE}",
      "name": "Alloto"
    }}
  ],
  "appliedId": "{CLAUDE_DESKTOP_PROFILE}"
}}
"#
            )
        );
    }

    #[test]
    fn claude_desktop_keeps_other_connections_and_never_lists_alloto_twice() {
        let temp = test_tempdir();
        let list = format!("{DESKTOP}/_meta.json");
        write_fixture(
            temp.path(),
            &list,
            r#"{"appliedId":"work","entries":[{"id":"work","name":"Work"}],"later":1}"#,
        );
        for _ in 0..2 {
            let plan = desktop_plan(temp.path(), "claude-sonnet-5-5").unwrap();
            let text = plan_text(&plan, "_meta.json");
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["appliedId"], CLAUDE_DESKTOP_PROFILE);
            assert_eq!(value["later"], 1);
            assert_eq!(value["entries"].as_array().unwrap().len(), 2);
            assert_eq!(value["entries"][0]["name"], "Work");
            write_fixture(temp.path(), &list, &text);
        }
    }

    #[test]
    fn claude_desktop_needs_a_claude_model_and_a_list_it_can_read() {
        let temp = test_tempdir();
        let error = desktop_plan(temp.path(), "other-model").unwrap_err();
        assert_eq!(error.code, ErrorCode::NoModels);

        write_fixture(
            temp.path(),
            &format!("{DESKTOP}/_meta.json"),
            r#"{"entries":{}}"#,
        );
        let error = desktop_plan(temp.path(), "claude-sonnet-5-5").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
    }

    #[test]
    fn claude_desktop_is_connected_only_through_the_chosen_profile() {
        let temp = test_tempdir();
        let home = temp.path();
        let context = test_context("claude-desktop", home, &home.join("state"), Platform::MacOs);
        assert!(!detect_configured(&context));
        write_fixture(
            home,
            &format!("{DESKTOP}/by-hand.json"),
            r#"{"inferenceGatewayBaseUrl":"https://api.alloto.ai/"}"#,
        );
        for (applied, connected) in [("by-hand", true), ("missing", false), ("../by-hand", false)] {
            write_fixture(
                home,
                &format!("{DESKTOP}/_meta.json"),
                &json!({ "appliedId": applied }).to_string(),
            );
            assert_eq!(detect_configured(&context), connected, "{applied}");
        }
    }

    #[test]
    fn only_apps_that_read_settings_at_start_ask_for_a_restart() {
        let temp = test_tempdir();
        let home = temp.path();
        let action = |client: &str| {
            default_action(&test_context(
                client,
                home,
                &home.join("state"),
                Platform::MacOs,
            ))
        };
        assert_eq!(action("claude-code"), None);
        assert_eq!(action("claude-desktop"), Some(NextAction::Restart));
        assert_eq!(action("codex"), None, "command line only");
        write_fixture(home, ".codex/.codex-global-state.json", "{}");
        assert_eq!(action("codex"), Some(NextAction::Restart));
        // Zed cannot be finished from Alloto: the user pastes the key in Zed.
        assert_eq!(action("zed"), Some(NextAction::ConfirmInClient));
        // A client without its own keychain hand-off has nothing left to do.
        assert_eq!(action("qwen-code"), None);
    }

    #[test]
    fn claude_code_plan_keeps_comments_and_only_manages_env_values() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let fixture = include_str!("../../../tests/fixtures/claude-code-settings.json");
        write_fixture(&home, ".claude/settings.json", fixture);

        let plan = plan_for("claude-code", &home, &state).unwrap();
        let write = &plan.writes[0];
        let text = plan_text(&plan, ".claude/settings.json");
        assert!(text.contains("// Kept from the user's existing settings."));
        assert!(text.contains("\"KEEP_ME\": \"1\""));
        assert!(text.contains("\"ANTHROPIC_MODEL\": \"old-model\""));
        assert!(text.contains("\"ANTHROPIC_BASE_URL\": \"https://api.alloto.ai\""));
        assert!(text.contains("\"ANTHROPIC_AUTH_TOKEN\": \"sk-test-synthetic-0123456789\""));
        assert!(text.contains("\"CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY\": \"1\""));
        assert!(text.contains("\"ALLOTO_MANAGED\": \"1\""));
        assert_eq!(write.format, ManagedFormat::Jsonc);
        assert_eq!(
            write
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                "env.ANTHROPIC_BASE_URL",
                "env.ANTHROPIC_AUTH_TOKEN",
                "env.CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY",
                "env.ALLOTO_MANAGED"
            ]
        );
        assert_eq!(
            std::fs::read_to_string(home.join(".claude/settings.json")).unwrap(),
            fixture,
            "planning must not write the target"
        );
    }

    #[test]
    fn claude_code_plan_creates_the_file_from_zero() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(&home).unwrap();
        let plan = plan_for("claude-code", &home, &state).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].input.is_none());
        let text = plan_text(&plan, ".claude/settings.json");
        assert!(text.contains("\"env\""));
        assert!(!home.join(".claude/settings.json").exists());
    }

    #[test]
    fn codex_plan_keeps_comments_and_unrelated_tables() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        // A Windows checkout has CRLF, which the plan would rightly keep.
        let fixture =
            include_str!("../../../tests/fixtures/codex-config.toml").replace("\r\n", "\n");
        write_fixture(&home, ".codex/config.toml", &fixture);

        let plan = plan_for("codex", &home, &state).unwrap();
        assert_eq!(
            plan_text(&plan, ".codex/config.toml"),
            r#"# user comment
model = "alloto-model-a"
approval_policy = "on-request"
model_provider = "alloto"

[model_providers.keep]
name = "Keep"
base_url = "https://keep.example/v1"

[model_providers.alloto]
name = "Alloto"
base_url = "https://api.alloto.ai/v1"
wire_api = "responses"
experimental_bearer_token = "sk-test-synthetic-0123456789"
"#
        );
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].private, "the file holds the key");
        assert_eq!(plan.writes[0].format, ManagedFormat::Toml);
        assert_eq!(
            std::fs::read_to_string(home.join(".codex/config.toml")).unwrap(),
            fixture,
            "planning must not write the target"
        );
    }

    #[test]
    fn codex_keeps_the_chatgpt_account_and_asks_nobody_else_for_one() {
        for (sign_in, account) in [
            (None, false),
            (Some("{}"), false),
            (Some("not json"), false),
            (Some(r#"{"OPENAI_API_KEY":"sk-other"}"#), false),
            (
                Some(r#"{"auth_mode":"apikey","OPENAI_API_KEY":"sk-other","tokens":null}"#),
                false,
            ),
            (
                Some(r#"{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"id_token":"x"}}"#),
                true,
            ),
            // Written before Codex had `auth_mode`.
            (
                Some(r#"{"OPENAI_API_KEY":null,"tokens":{"id_token":"x"}}"#),
                true,
            ),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            if let Some(sign_in) = sign_in {
                write_fixture(&home, ".codex/auth.json", sign_in);
            }
            let plan = plan_for("codex", &home, &temp.path().join("state")).unwrap();
            assert_eq!(plan.writes.len(), 1, "the sign-in is not written to");
            assert!(plan.opaque_moves.is_empty(), "nor moved");
            assert_eq!(
                plan_text(&plan, ".codex/config.toml").contains("requires_openai_auth = true"),
                account,
                "{sign_in:?}"
            );
        }
    }

    #[test]
    fn codex_can_be_taken_over_from_another_service() {
        for (fixture, kept) in [
            (
                "model_provider = \"other\"\nmodel = \"x\"\n\n[model_providers.other]\nbase_url = \"https://other.example/v1\"\n",
                "https://other.example/v1",
            ),
            (
                "model_provider = \"other\"\nmodel_providers = { other = { base_url = \"https://other.example/v1\" } }\n",
                "https://other.example/v1",
            ),
            (
                "model_provider = \"openai\"\nopenai_base_url = \"https://other.example/v1\"\n",
                "openai_base_url",
            ),
            // An entry of the same name is replaced as a whole.
            (
                "# mine\n[model_providers.alloto]\nbase_url = \"https://old.example/v1\"\nenv_key = \"OLD\"\n",
                "https://api.alloto.ai/v1",
            ),
        ] {
            let (result, on_disk) = plan_with_codex_fixture(fixture);
            let plan = result.unwrap();
            assert_eq!(on_disk, fixture, "planning must not write the target");
            let text = plan_text(&plan, ".codex/config.toml");
            assert!(text.contains(kept), "{text}");
            assert!(!text.contains("env_key"), "{text}");
            let document = text.parse::<toml_edit::DocumentMut>().unwrap();
            assert_eq!(toml_str(&document, "model_provider"), Some("alloto"));
            assert_eq!(
                toml_str(&document, "model_providers.alloto.base_url"),
                Some("https://api.alloto.ai/v1"),
                "{text}"
            );
            // And back again.
            let restored = restore(
                ManagedFormat::Toml,
                text.as_bytes(),
                Some(fixture.as_bytes()),
                &plan.writes[0].managed,
            )
            .unwrap();
            let restored = String::from_utf8(restored).unwrap();
            assert_eq!(restored.trim_end(), fixture.trim_end());
        }
    }

    #[test]
    fn a_chatgpt_sign_in_is_never_left_pointing_at_alloto() {
        const ACCOUNT: &str = r#"{"auth_mode":"chatgpt","tokens":{"id_token":"x"}}"#;
        const KEY: &str = r#"{"auth_mode":"apikey","OPENAI_API_KEY":"sk-other"}"#;
        const OURS: &str = "https://api.alloto.ai/v1";
        const OTHER: &str = "https://other.example/v1";
        for (sign_in, address, stays) in [
            (ACCOUNT, OURS, false),
            // Someone else's address is not ours to remove.
            (ACCOUNT, OTHER, true),
            // Signed in with a key, older chats still work through it.
            (KEY, OURS, true),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            write_fixture(&home, ".codex/auth.json", sign_in);
            write_fixture(
                &home,
                ".codex/config.toml",
                &format!("openai_base_url = \"{address}\"\nmodel = \"x\"\n"),
            );
            let plan = plan_for("codex", &home, &temp.path().join("state")).unwrap();
            let text = plan_text(&plan, ".codex/config.toml");
            assert_eq!(text.contains("openai_base_url"), stays, "{text}");
        }
    }

    fn plan_with_codex_fixture(fixture: &str) -> (Result<Plan, Issue>, String) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        write_fixture(&home, ".codex/config.toml", fixture);
        let result = plan_for("codex", &home, &state);
        let on_disk = std::fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        (result, on_disk)
    }

    #[test]
    fn codex_refuses_a_selected_profile_that_would_take_over() {
        for fixture in [
            "profile = \"work\"\n\n[profiles.work]\nmodel_provider = \"azure\"\n",
            "profile = \"work\"\n\n[profiles.work]\nmodel = \"gpt-5-mini\"\n",
            // Selected but not defined.
            "profile = \"work\"\nmodel = \"gpt-5\"\n",
            "profile = 1\n",
            "model_providers = 1\n",
        ] {
            let (result, on_disk) = plan_with_codex_fixture(fixture);
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{fixture}");
            assert!(!error.message.contains("azure"));
            assert_eq!(on_disk, fixture, "nothing may be written");
        }
    }

    #[test]
    fn codex_keeps_a_selected_profile_that_sets_other_things() {
        let fixture = "profile = \"work\"\nmodel = \"gpt-5\"\n\n[profiles.work]\napproval_policy = \"never\"\n";
        let (result, _) = plan_with_codex_fixture(fixture);
        let text = plan_text(&result.unwrap(), ".codex/config.toml");
        assert!(text.contains("profile = \"work\""), "{text}");
        assert!(
            text.contains("[profiles.work]\napproval_policy = \"never\""),
            "{text}"
        );
        assert!(text.contains("model_provider = \"alloto\""), "{text}");
    }

    #[test]
    fn malformed_json_reports_the_file_and_line_without_changing_bytes() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let original = "{\n  \"env\": {\n    bad\n  }\n}\n";
        write_fixture(&home, ".claude/settings.json", original);
        let error = plan_for("claude-code", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert!(matches!(error.line, Some(3..=4)));
        assert!(error.path.unwrap().contains("settings.json"));
        assert_eq!(
            std::fs::read_to_string(home.join(".claude/settings.json")).unwrap(),
            original
        );
    }

    #[test]
    fn malformed_toml_error_is_sanitized_to_a_fixed_message() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        write_fixture(&home, ".codex/config.toml", "model = [\n");
        let error = plan_for("codex", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert_eq!(
            error.message,
            "The existing Codex config.toml is not valid TOML."
        );
        assert!(error.line.is_some());
        assert!(!error.message.contains("model ="));
    }

    #[test]
    fn claude_code_plan_preserves_bom_and_crlf() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let path = home.join(".claude/settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            b"\xef\xbb\xbf{\r\n  \"env\": {\r\n    \"KEEP\": \"1\"\r\n  }\r\n}\r\n",
        )
        .unwrap();
        let plan = plan_for("claude-code", &home, &state).unwrap();
        let bytes = &plan.writes[0].bytes;
        assert!(bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("\r\n"));
        assert!(!text.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn an_explicit_client_directory_override_replaces_the_default() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let override_dir = temp.path().join("elsewhere/claude");
        std::fs::create_dir_all(&home).unwrap();
        let mut context = test_context("claude-code", &home, &state, Platform::MacOs);
        context
            .dirs
            .insert("claude-code", override_dir.join("claude"));
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let wire = Wire {
            key: &key,
            endpoint: &endpoint,
            models: &models,
            menu: None,
        };
        let plan = plan(&context, &wire).unwrap();
        assert_eq!(
            plan.writes[0].path,
            override_dir.join("claude").join("settings.json")
        );
    }

    #[test]
    fn kilo_fixture_is_what_the_kilo_plan_writes() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/setup-adapters/kilo-code-json-filename");
        let home = fixtures.join("before");
        let state = test_tempdir();
        let context = test_context(
            "kilo-code",
            &home,
            &state.path().join("state"),
            Platform::MacOs,
        );
        let key = ApiKey::parse("SYNTHETIC-NOT-A-KEY").unwrap();
        let endpoint = Endpoint::production();
        let models = [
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
        ];
        let plan = plan(
            &context,
            &Wire {
                key: &key,
                endpoint: &endpoint,
                models: &models,
                menu: None,
            },
        )
        .unwrap();
        assert_eq!(plan.writes.len(), 1, "kilo.json is updated in place");
        assert!(plan.writes[0].path.ends_with(".config/kilo/kilo.json"));
        assert!(
            !home.join(".config/kilo/kilo.jsonc").exists(),
            "the fixture directory must stay untouched"
        );
        let written: serde_json::Value = serde_json::from_slice(&plan.writes[0].bytes).unwrap();
        let expected_text =
            std::fs::read_to_string(fixtures.join("expected/.config/kilo/kilo.json"))
                .unwrap()
                .replace("https://api.example.invalid/v1", "https://api.alloto.ai/v1");
        let expected: serde_json::Value = serde_json::from_str(&expected_text).unwrap();
        assert_eq!(written, expected);
    }

    #[test]
    fn batch_one_clients_are_implemented() {
        let registry: Vec<&str> = crate::CLIENTS.iter().map(|client| client.id).collect();
        for id in ["kilo-code", "pi", "openclaw", "codebuddy", "workbuddy"] {
            let client = ClientId::parse(id).unwrap();
            assert!(implemented(&client), "{id}");
            assert_eq!(mode(&client), SetupMode::Automatic, "{id}");
            assert!(registry.contains(&id), "{id}");
        }
        assert!(IMPLEMENTED.iter().all(|id| registry.contains(id)));
    }

    #[test]
    fn batch_two_wired_clients_are_implemented_with_their_stable_ids_and_paths() {
        let registry: Vec<&str> = crate::CLIENTS.iter().map(|client| client.id).collect();
        for id in [
            "qwen-code",
            "copilot-cli",
            "grok-build",
            "kimi-code",
            "antigravity",
            "zed",
        ] {
            let client = ClientId::parse(id).unwrap();
            assert!(registry.contains(&id), "{id}");
            assert!(implemented(&client), "{id}");
        }
        assert!(IMPLEMENTED.iter().all(|id| registry.contains(id)));

        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let qwen = test_context("qwen-code", &home, &state, Platform::MacOs);
        assert_eq!(
            config_path(&qwen),
            Some(home.join(".qwen").join("settings.json"))
        );
        let grok = test_context("grok-build", &home, &state, Platform::MacOs);
        assert_eq!(
            config_path(&grok),
            Some(home.join(".grok").join("config.toml"))
        );
        let kimi = test_context("kimi-code", &home, &state, Platform::MacOs);
        assert_eq!(
            config_path(&kimi),
            Some(home.join(".kimi-code").join("config.toml"))
        );
        let mut copilot = test_context("copilot-cli", &home, &state, Platform::MacOs);
        assert_eq!(
            config_path(&copilot),
            Some(home.join(".copilot").join("providers.json"))
        );
        assert_eq!(
            potential_paths(&copilot),
            vec![
                home.join(".copilot").join("providers.json"),
                home.join(".copilot").join("settings.json"),
            ]
        );
        let custom = temp.path().join("elsewhere").join("custom-providers.json");
        copilot.dirs.insert(
            super::super::paths::COPILOT_PROVIDERS_CONFIG_KEY,
            custom.clone(),
        );
        assert_eq!(config_path(&copilot), Some(custom.clone()));
        assert_eq!(
            potential_paths(&copilot),
            vec![custom, home.join(".copilot").join("settings.json")],
            "only the exact providers file moves with the file override"
        );
    }

    #[test]
    fn batch_two_clients_have_their_modes_commands_and_install_markers() {
        let registry: Vec<&str> = crate::CLIENTS.iter().map(|client| client.id).collect();
        for (id, command, expected_mode) in [
            ("qwen-code", "qwen", SetupMode::Automatic),
            ("copilot-cli", "copilot", SetupMode::Automatic),
            ("antigravity", "agy", SetupMode::Automatic),
            ("zed", "zed", SetupMode::ConfirmInClient),
            ("kimi-code", "kimi", SetupMode::Automatic),
            ("grok-build", "grok", SetupMode::Automatic),
        ] {
            let client = ClientId::parse(id).unwrap();
            assert!(registry.contains(&id), "{id}");
            assert_eq!(mode(&client), expected_mode, "{id}");
            assert_eq!(commands(id), &[command], "{id}");
        }

        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        for (id, relative) in [
            ("qwen-code", ".qwen"),
            ("copilot-cli", ".copilot"),
            ("kimi-code", ".kimi-code"),
            ("grok-build", ".grok"),
        ] {
            let context = test_context(id, &home, &state, Platform::MacOs);
            let expected = home.join(relative);
            assert_eq!(install_markers(&context), vec![expected.clone()], "{id}");
            std::fs::create_dir_all(&expected).unwrap();
            assert!(installed(&context), "{id}");
        }
        for (id, app) in [("antigravity", "Antigravity.app"), ("zed", "Zed.app")] {
            let context = test_context(id, &home, &state, Platform::MacOs);
            let bundle = home.join("Applications").join(app);
            assert!(install_markers(&context).contains(&bundle), "{id}");
            std::fs::create_dir_all(&bundle).unwrap();
            assert!(installed(&context), "{id}");
        }

        // A directory override moves the install marker with the client.
        let override_dir = temp.path().join("custom-qwen");
        let mut context = test_context("qwen-code", &home, &state, Platform::MacOs);
        context.dirs.insert("qwen-code", override_dir.clone());
        assert_eq!(install_markers(&context), vec![override_dir]);
    }

    #[test]
    fn batch_three_wired_clients_are_implemented_with_their_paths_and_markers() {
        let registry: Vec<&str> = crate::CLIENTS.iter().map(|client| client.id).collect();
        for (id, command) in [
            ("hermes-agent", "hermes"),
            ("omp", "omp"),
            ("goose", "goose"),
            ("strix", "strix"),
        ] {
            let client = ClientId::parse(id).unwrap();
            assert!(registry.contains(&id), "{id}");
            assert!(implemented(&client), "{id}");
            assert_eq!(mode(&client), SetupMode::Automatic, "{id}");
            assert_eq!(commands(id), &[command], "{id}");
        }
        assert!(IMPLEMENTED.iter().all(|id| registry.contains(id)));

        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let hermes = test_context("hermes-agent", &home, &state, Platform::MacOs);
        assert_eq!(
            config_path(&hermes),
            Some(home.join(".hermes").join("config.yaml"))
        );
        assert_eq!(
            potential_paths(&hermes),
            vec![
                home.join(".hermes").join("config.yaml"),
                home.join(".hermes").join(".env"),
            ]
        );
        let omp = test_context("omp", &home, &state, Platform::MacOs);
        assert_eq!(
            config_path(&omp),
            Some(home.join(".omp").join("agent").join("models.yml"))
        );
        assert_eq!(
            potential_paths(&omp),
            vec![
                home.join(".omp").join("agent").join("models.yml"),
                home.join(".omp").join("agent").join("config.yml"),
            ]
        );
        let goose = test_context("goose", &home, &state, Platform::MacOs);
        assert_eq!(
            config_path(&goose),
            Some(home.join(".config").join("goose").join("config.yaml"))
        );
        assert_eq!(
            potential_paths(&goose),
            vec![
                home.join(".config").join("goose").join("config.yaml"),
                home.join(".config")
                    .join("goose")
                    .join("custom_providers")
                    .join("alloto.json"),
            ]
        );

        // Directory overrides chosen by the path layer move every client file.
        for (id, dir, relative) in [
            (
                "hermes-agent",
                temp.path().join("custom-hermes"),
                vec!["config.yaml", ".env"],
            ),
            (
                "omp",
                temp.path().join("custom-omp"),
                vec!["models.yml", "config.yml"],
            ),
            (
                "goose",
                temp.path().join("custom-goose"),
                vec!["config.yaml", "custom_providers/alloto.json"],
            ),
        ] {
            let mut context = test_context(id, &home, &state, Platform::MacOs);
            context.dirs.insert(
                match id {
                    "omp" => "omp",
                    "goose" => "goose",
                    id => id,
                },
                dir.clone(),
            );
            let expected: Vec<PathBuf> = relative.iter().map(|name| dir.join(name)).collect();
            assert_eq!(potential_paths(&context), expected, "{id}");
            assert_eq!(config_path(&context), Some(expected[0].clone()), "{id}");
        }

        for (id, relative) in [
            ("hermes-agent", ".hermes"),
            ("omp", ".omp/agent"),
            ("strix", ".strix"),
        ] {
            let context = test_context(id, &home, &state, Platform::MacOs);
            let expected = home.join(relative);
            assert_eq!(install_markers(&context), vec![expected.clone()], "{id}");
            std::fs::create_dir_all(&expected).unwrap();
            assert!(installed(&context), "{id}");
        }
        let goose_context = test_context("goose", &home, &state, Platform::MacOs);
        let goose_dir = home.join(".config").join("goose");
        assert!(install_markers(&goose_context).contains(&goose_dir));
        assert!(
            install_markers(&goose_context).contains(&home.join("Applications").join("Goose.app"))
        );
        std::fs::create_dir_all(&goose_dir).unwrap();
        assert!(installed(&goose_context));
    }

    #[test]
    fn batch_three_adapters_plan_private_writes_with_their_managed_formats() {
        for (client, expected) in [
            (
                "hermes-agent",
                vec![ManagedFormat::HermesAgent, ManagedFormat::HermesAgent],
            ),
            ("omp", vec![ManagedFormat::Omp, ManagedFormat::Omp]),
            ("goose", vec![ManagedFormat::Goose, ManagedFormat::None]),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            let plan = plan_for(client, &home, &state).unwrap();
            let formats: Vec<ManagedFormat> =
                plan.writes.iter().map(|write| write.format).collect();
            assert_eq!(formats, expected, "{client}");
            assert!(
                plan.writes.iter().all(|write| write.private),
                "{client}: files holding a key stay owner-only"
            );
            assert!(
                plan.writes.iter().all(|write| !write.path.exists()),
                "{client}: planning must not create a file"
            );
            for write in &plan.writes {
                if write.format == ManagedFormat::None {
                    assert!(write.managed.is_empty(), "{client}");
                } else {
                    assert!(!write.managed.is_empty(), "{client}");
                }
            }
            assert!(!state.exists(), "{client}: planning must not create state");
        }
    }

    #[test]
    fn batch_one_adapters_plan_private_writes_in_their_own_format() {
        for (client, format, expected_files) in [
            ("kilo-code", ManagedFormat::OpenCode, 1usize),
            ("pi", ManagedFormat::Pi, 2),
            ("openclaw", ManagedFormat::OpenClaw, 1),
            ("codebuddy", ManagedFormat::CodeBuddy, 2),
            ("workbuddy", ManagedFormat::WorkBuddy, 1),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let state = temp.path().join("state");
            if client == "workbuddy" {
                // An edition folder is the only signal that picks WorkBuddy's target.
                std::fs::create_dir_all(home.join(".workbuddy")).unwrap();
            }
            let plan = plan_for(client, &home, &state).unwrap();
            assert_eq!(plan.writes.len(), expected_files, "{client}");
            assert!(
                plan.writes.iter().all(|write| write.private),
                "{client}: files holding a key stay owner-only"
            );
            assert!(
                plan.writes.iter().all(|write| write.format == format),
                "{client}"
            );
            assert!(
                plan.writes.iter().all(|write| !write.path.exists()),
                "{client}: planning must not create a file"
            );
            assert!(
                !config_path(&test_context(client, &home, &state, Platform::MacOs))
                    .unwrap()
                    .exists(),
                "{client}"
            );
        }
    }

    #[test]
    fn codebuddy_install_preflight_recognizes_both_macos_bundles() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("codebuddy", &home, &state, Platform::MacOs);
        let markers = install_markers(&context);
        assert_eq!(markers.len(), 4, "{markers:?}");
        for expected in [
            PathBuf::from("/Applications/CodeBuddy.app"),
            home.join("Applications/CodeBuddy.app"),
            PathBuf::from("/Applications/CodeBuddy CN.app"),
            home.join("Applications/CodeBuddy CN.app"),
        ] {
            assert!(markers.contains(&expected), "{expected:?}");
        }
        let app = home.join("Applications/CodeBuddy CN.app");
        std::fs::create_dir_all(&app).unwrap();
        assert!(installed(&context));
        for platform in [Platform::Windows, Platform::Linux] {
            let context = test_context("codebuddy", &home, &state, platform);
            assert!(install_markers(&context).is_empty(), "{platform:?}");
        }
    }

    #[test]
    fn workbuddy_without_an_edition_is_an_actionable_no_write_conflict() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let error = plan_for("workbuddy", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(
            error.message.contains("WORKBUDDY_CONFIG_DIR"),
            "{}",
            error.message
        );
        assert!(!home.join(".workbuddy").exists());
        assert!(!home.join(".workbuddy-ai").exists());
    }

    #[cfg(unix)]
    #[test]
    fn openclaw_leaves_a_linked_config_untouched_and_reports_a_conflict() {
        use std::os::unix::fs::symlink;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".openclaw")).unwrap();
        let target = temp.path().join("real-openclaw.json");
        let original = "{ \"gateway\": { \"mode\": \"local\" } }\n";
        std::fs::write(&target, original).unwrap();
        let link = home.join(".openclaw/openclaw.json");
        symlink(&target, &link).unwrap();

        let error = plan_for("openclaw", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link itself stays as the user made it"
        );
        assert_eq!(
            std::fs::read_dir(home.join(".openclaw")).unwrap().count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn openclaw_still_refuses_a_symlinked_parent_folder() {
        use std::os::unix::fs::symlink;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join("real-openclaw")).unwrap();
        std::fs::write(home.join("real-openclaw/openclaw.json"), "{}\n").unwrap();
        symlink(home.join("real-openclaw"), home.join(".openclaw")).unwrap();

        let error = plan_for("openclaw", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(
            std::fs::read_to_string(home.join("real-openclaw/openclaw.json")).unwrap(),
            "{}\n"
        );
    }

    #[test]
    fn batch_four_manual_clients_are_registered_and_never_write_or_lock() {
        use crate::setup::Target;
        let registry: Vec<&str> = crate::CLIENTS.iter().map(|client| client.id).collect();
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");

        for id in ["openhands", "zoo-code", "qoder", "cursor", "cline"] {
            let client = ClientId::parse(id).unwrap();
            assert!(registry.contains(&id), "{id}");
            assert!(!implemented(&client), "{id}");
            assert_eq!(mode(&client), SetupMode::ManualSteps, "{id}");
            assert_eq!(
                crate::CLIENTS
                    .iter()
                    .find(|spec| spec.id == id)
                    .expect("registered manual client")
                    .setup_mode(),
                SetupMode::ManualSteps,
                "{id}"
            );
            let context = test_context(id, &home, &state, Platform::MacOs);
            assert_eq!(default_action(&context), None, "{id}");
            assert!(commands(id).is_empty(), "{id}");
            assert!(install_markers(&context).is_empty(), "{id}");
            assert!(potential_paths(&context).is_empty(), "{id}");
            assert!(config_path(&context).is_none(), "{id}");
            assert!(!detect_configured(&context), "{id}");
            assert!(!installed(&context), "{id}");
            let error = plan_for(id, &home, &state).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidConfig, "{id}");
            assert_eq!(
                crate::setup::supported(&Target::native(id).unwrap())
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidConfig,
                "{id}"
            );
            // No adapter means no client-native writer lock: acquiring one for
            // configure or undo is a no-op that creates nothing and reads no
            // auth file.
            lock_client(&context).unwrap();
            lock_client_for_configure(&context).unwrap();
            assert!(
                !state.exists(),
                "{id}: checking a manual client creates no state"
            );
            assert!(
                !home.exists(),
                "{id}: checking a manual client creates no home files"
            );
        }
        assert!(!state.exists(), "manual checks create no state");
        assert!(!home.exists(), "manual checks create no client folders");
    }
}

#[cfg(test)]
mod restore_tests {
    use super::*;

    #[test]
    fn a_file_that_is_all_alloto_goes_away_whatever_the_client_made_of_it() {
        let restored = restore_managed(
            ManagedFormat::Own,
            br#"{"inferenceGatewayApiKey":"__sealed__:v1:x"}"#,
            None,
            &[managed("inferenceGatewayBaseUrl", "https://api.alloto.ai")],
        );
        assert_eq!(restored.unwrap(), None);
    }

    #[test]
    fn the_claude_desktop_list_loses_only_alloto() {
        let ours = format!(r#"{{"id":"{CLAUDE_DESKTOP_PROFILE}","name":"Alloto"}}"#);
        let work = r#"{"id":"work","name":"Work"}"#;
        let home = r#"{"id":"home","name":"Home"}"#;
        let before = format!(r#"{{"appliedId":"work","entries":[{work}]}}"#);
        let undo = |current: String, before: Option<&str>| {
            restore_managed(
                ManagedFormat::ProfileList,
                current.as_bytes(),
                before.map(str::as_bytes),
                &[managed("appliedId", CLAUDE_DESKTOP_PROFILE)],
            )
            .unwrap()
            .map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).unwrap())
        };
        let list = |applied: &str, entries: &[&str]| {
            format!(
                r#"{{"appliedId":"{applied}","entries":[{}]}}"#,
                entries.join(",")
            )
        };
        let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();

        // Nothing was there before, and nothing else is there now.
        assert_eq!(undo(list(CLAUDE_DESKTOP_PROFILE, &[&ours]), None), None);
        // The earlier connection is chosen again, and a new one stays.
        assert_eq!(
            undo(
                list(CLAUDE_DESKTOP_PROFILE, &[work, &ours, home]),
                Some(&before)
            ),
            Some(json(&list("work", &[work, home])))
        );
        // It was deleted in the meantime: nothing is chosen.
        assert_eq!(
            undo(list(CLAUDE_DESKTOP_PROFILE, &[&ours, home]), Some(&before)),
            Some(json(&format!(r#"{{"entries":[{home}]}}"#)))
        );
        // Another one was chosen since: that choice stays.
        assert_eq!(
            undo(list("home", &[work, &ours, home]), Some(&before)),
            Some(json(&list("home", &[work, home])))
        );
    }

    fn field(path: &str, value: &str) -> ManagedField {
        ManagedField {
            path: path.to_owned(),
            value_hash: managed_value_hash(value),
        }
    }

    const JSON_BASELINE: &str = "{\n  // keep\n  \"env\": {\n    \"KEEP_ME\": \"1\",\n    \"ANTHROPIC_BASE_URL\": \"https://anthropic.example\"\n  }\n}\n";
    const JSON_APPLIED: &str = "{\n  // keep\n  \"env\": {\n    \"KEEP_ME\": \"1\",\n    \"ANTHROPIC_BASE_URL\": \"https://api.alloto.ai\",\n    \"ANTHROPIC_AUTH_TOKEN\": \"sk-test-synthetic-0123456789\",\n    \"ALLOTO_MANAGED\": \"1\"\n  }\n}\n";

    fn json_fields() -> Vec<ManagedField> {
        vec![
            field("env.ANTHROPIC_BASE_URL", "https://api.alloto.ai"),
            field("env.ANTHROPIC_AUTH_TOKEN", "sk-test-synthetic-0123456789"),
            field("env.ALLOTO_MANAGED", "1"),
        ]
    }

    #[test]
    fn jsonc_restores_managed_fields_and_keeps_later_edits() {
        let current = "{\n  // keep\n  \"editor\": { \"fontSize\": 14 },\n  \"env\": {\n    \"KEEP_ME\": \"1\",\n    \"ANTHROPIC_BASE_URL\": \"https://api.alloto.ai\",\n    \"ANTHROPIC_AUTH_TOKEN\": \"sk-test-synthetic-0123456789\",\n    \"ALLOTO_MANAGED\": \"1\"\n  }\n}\n";
        let restored = restore(
            ManagedFormat::Jsonc,
            current.as_bytes(),
            Some(JSON_BASELINE.as_bytes()),
            &json_fields(),
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\"fontSize\": 14"), "{text}");
        assert!(text.contains("// keep"));
        assert!(text.contains("\"KEEP_ME\": \"1\""));
        assert!(text.contains("\"ANTHROPIC_BASE_URL\": \"https://anthropic.example\""));
        assert!(!text.contains("ANTHROPIC_AUTH_TOKEN"));
        assert!(!text.contains("ALLOTO_MANAGED"));
        assert!(!text.contains("sk-test-synthetic-0123456789"));
    }

    #[test]
    fn jsonc_removes_introduced_fields_when_there_was_no_baseline() {
        let restored = restore(
            ManagedFormat::Jsonc,
            JSON_APPLIED.as_bytes(),
            None,
            &json_fields(),
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\"KEEP_ME\": \"1\""));
        assert!(!text.contains("ANTHROPIC_BASE_URL"));
        assert!(!text.contains("sk-test-synthetic-0123456789"));
        assert!(Doc::parse(&text).is_ok());
    }

    #[test]
    fn jsonc_keeps_another_address_and_still_takes_the_key_out() {
        let changed = JSON_APPLIED.replace("https://api.alloto.ai", "https://elsewhere.example");
        let text = String::from_utf8(
            restore(
                ManagedFormat::Jsonc,
                changed.as_bytes(),
                Some(JSON_BASELINE.as_bytes()),
                &json_fields(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(text.contains("https://elsewhere.example"), "{text}");
        assert!(!text.contains("sk-test-synthetic-0123456789"), "{text}");
        assert!(!text.contains("ALLOTO_MANAGED"), "{text}");
    }

    #[test]
    fn jsonc_restores_the_rest_when_one_managed_field_was_removed() {
        let removed = JSON_APPLIED.replace("    \"ALLOTO_MANAGED\": \"1\"\n", "");
        assert_ne!(removed, JSON_APPLIED);
        let text = String::from_utf8(
            restore(
                ManagedFormat::Jsonc,
                removed.as_bytes(),
                Some(JSON_BASELINE.as_bytes()),
                &json_fields(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(text.contains("https://anthropic.example"), "{text}");
        assert!(!text.contains("sk-test-synthetic-0123456789"), "{text}");
    }

    #[test]
    fn jsonc_requires_managed_metadata() {
        let error = restore(
            ManagedFormat::None,
            JSON_APPLIED.as_bytes(),
            Some(JSON_BASELINE.as_bytes()),
            &json_fields(),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        let error = restore(
            ManagedFormat::Jsonc,
            JSON_APPLIED.as_bytes(),
            Some(JSON_BASELINE.as_bytes()),
            &[],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
    }

    const TOML_BASELINE: &str =
        "# user comment\nmodel = \"gpt-5\"\napproval_policy = \"on-request\"\n";
    const TOML_APPLIED: &str = "# user comment\nmodel = \"alloto-model-a\"\nopenai_base_url = \"https://api.alloto.ai/v1\"\napproval_policy = \"on-request\"\n";

    fn toml_fields() -> Vec<ManagedField> {
        vec![
            field("openai_base_url", "https://api.alloto.ai/v1"),
            field("model", "alloto-model-a"),
        ]
    }

    #[test]
    fn toml_restores_managed_keys_and_keeps_later_edits() {
        let current = "# user comment\nmodel = \"alloto-model-a\"\nopenai_base_url = \"https://api.alloto.ai/v1\"\napproval_policy = \"on-request\"\n\n# later user table\n[tools]\nx = 1\n";
        let restored = restore(
            ManagedFormat::Toml,
            current.as_bytes(),
            Some(TOML_BASELINE.as_bytes()),
            &toml_fields(),
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("# user comment"));
        assert!(text.contains("model = \"gpt-5\""));
        assert!(!text.contains("openai_base_url"));
        assert!(text.contains("approval_policy = \"on-request\""));
        assert!(text.contains("[tools]"));
        assert!(text.contains("x = 1"));
        assert!(text.parse::<toml_edit::DocumentMut>().is_ok());
    }

    #[test]
    fn jsonc_restore_keeps_the_byte_order_mark() {
        let current = format!("\u{feff}{}", JSON_APPLIED.replace("\n", "\r\n"));
        let baseline = format!("\u{feff}{}", JSON_BASELINE.replace("\n", "\r\n"));
        let restored = restore(
            ManagedFormat::Jsonc,
            current.as_bytes(),
            Some(baseline.as_bytes()),
            &json_fields(),
        )
        .unwrap();
        assert!(restored.starts_with(&[0xef, 0xbb, 0xbf]));
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\r\n"));
        assert!(!text.replace("\r\n", "").contains('\n'));
        assert!(text.contains("https://anthropic.example"));
    }

    #[test]
    fn the_codex_provider_goes_with_the_key_even_after_another_was_chosen() {
        let fields = [
            field("model_provider", "alloto"),
            field("model_providers.alloto", "https://api.alloto.ai/v1"),
            field("model", "alloto-model-a"),
        ];
        let ours = "[model_providers.alloto]\nbase_url = \"https://api.alloto.ai/v1\"\nexperimental_bearer_token = \"sk-test\"\nrequires_openai_auth = true\n";
        let undo = |current: String, before: &str| {
            let bytes = restore(
                ManagedFormat::Toml,
                current.as_bytes(),
                Some(before.as_bytes()),
                &fields,
            )
            .unwrap();
            String::from_utf8(bytes).unwrap()
        };
        // Codex saved another model and a folder since.
        assert_eq!(
            undo(
                format!(
                    "model = \"alloto-model-b\"\nmodel_provider = \"alloto\"\n\n{ours}\n[projects.\"/work\"]\ntrust_level = \"trusted\"\n"
                ),
                "model = \"gpt-5\"\n",
            ),
            "model = \"gpt-5\"\n\n[projects.\"/work\"]\ntrust_level = \"trusted\"\n"
        );
        // Another provider was chosen since: it stays, and the key still goes.
        assert_eq!(
            undo(
                format!(
                    "model = \"x\"\nmodel_provider = \"other\"\n\n[model_providers.other]\nname = \"Other\"\n\n{ours}"
                ),
                "",
            ),
            "model = \"x\"\nmodel_provider = \"other\"\n\n[model_providers.other]\nname = \"Other\"\n"
        );
    }

    #[test]
    fn toml_restore_keeps_bom_and_crlf() {
        let current = format!("\u{feff}{}", TOML_APPLIED.replace("\n", "\r\n"));
        let baseline = format!("\u{feff}{}", TOML_BASELINE.replace("\n", "\r\n"));
        let restored = restore(
            ManagedFormat::Toml,
            current.as_bytes(),
            Some(baseline.as_bytes()),
            &toml_fields(),
        )
        .unwrap();
        assert!(restored.starts_with(&[0xef, 0xbb, 0xbf]));
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\r\n"));
        assert!(text.contains("model = \"gpt-5\""));
    }

    #[test]
    fn toml_restores_a_removed_model_setting_only_while_still_absent() {
        let baseline =
            "[agents]\n# note\ndefault_subagent_model = \"retired-model\"\nmax_threads = 2\n";
        let fields = vec![
            field("model_provider", "alloto"),
            ManagedField::removed("agents.default_subagent_model"),
        ];
        let restored = restore(
            ManagedFormat::Toml,
            b"model_provider = \"alloto\"\n[agents]\nmax_threads = 2\n",
            Some(baseline.as_bytes()),
            &fields,
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(
            text.contains("default_subagent_model = \"retired-model\""),
            "{text}"
        );
        assert!(text.contains("max_threads = 2"), "{text}");
        assert!(!text.contains("model_provider"), "{text}");

        // The key is present now, so it belongs to whoever set it: the
        // connected provider is restored without touching that value.
        let theirs = "model_provider = \"alloto\"\n[agents]\nmax_threads = 2\ndefault_subagent_model = \"their-model\"\n";
        let restored = restore(
            ManagedFormat::Toml,
            theirs.as_bytes(),
            Some(baseline.as_bytes()),
            &fields,
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(
            text.contains("default_subagent_model = \"their-model\""),
            "{text}"
        );
        assert!(!text.contains("retired-model"), "{text}");
        assert!(!text.contains("model_provider"), "{text}");
    }

    #[test]
    fn toml_leaves_a_removed_setting_out_when_an_old_baseline_never_had_it() {
        let baseline = "[agents]\nmax_threads = 2\n";
        let fields = vec![
            field("model_provider", "alloto"),
            ManagedField::removed("agents.default_subagent_reasoning_effort"),
        ];
        let restored = restore(
            ManagedFormat::Toml,
            b"model_provider = \"alloto\"\n[agents]\nmax_threads = 2\n",
            Some(baseline.as_bytes()),
            &fields,
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(
            !text.contains("default_subagent_reasoning_effort"),
            "{text}"
        );
        assert!(text.contains("max_threads = 2"), "{text}");
        assert!(!text.contains("model_provider"), "{text}");
    }

    #[test]
    fn toml_restores_a_dotted_setting_without_overwriting_other_values() {
        let baseline = "# note\nagents.default_subagent_model = \"retired-model\" # trail\napproval_policy = \"on-request\"\n";
        let mut current: toml_edit::DocumentMut = baseline.parse().unwrap();
        assert!(remove_toml_key(
            &mut current,
            "agents.default_subagent_model"
        ));
        current["model_provider"] = toml_edit::value("alloto");
        let current = format!("{current}\n[tools]\nx = 1\n");
        let fields = vec![
            field("model_provider", "alloto"),
            field("agents.default_subagent_model", "retired-model"),
        ];
        let restored = restore(
            ManagedFormat::Toml,
            current.as_bytes(),
            Some(baseline.as_bytes()),
            &fields,
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.parse::<toml_edit::DocumentMut>().is_ok(), "{text}");
        assert!(
            text.contains("agents.default_subagent_model = \"retired-model\" # trail"),
            "{text}"
        );
        assert!(text.contains("approval_policy = \"on-request\""), "{text}");
        assert!(text.contains("[tools]\nx = 1"), "{text}");
        assert!(!text.contains("model_provider"), "{text}");
        assert_eq!(
            text.lines().filter(|line| *line == "# note").count(),
            1,
            "{text}"
        );
    }

    #[test]
    fn toml_restores_a_field_into_an_inline_table_without_commenting_the_brace() {
        let baseline = "[agents]\n# note\ndefault_subagent_model = \"retired-model\" # trail\nmax_threads = 2\n";
        let current = "model_provider = \"alloto\"\nagents = { max_threads = 2 }\n";
        let fields = vec![
            field("model_provider", "alloto"),
            field("agents.default_subagent_model", "retired-model"),
        ];
        let restored = restore(
            ManagedFormat::Toml,
            current.as_bytes(),
            Some(baseline.as_bytes()),
            &fields,
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        let parsed: toml_edit::DocumentMut = text
            .parse()
            .unwrap_or_else(|_| panic!("inline table stays valid: {text}"));
        assert_eq!(
            parsed["agents"]["default_subagent_model"].as_str(),
            Some("retired-model"),
            "{text}"
        );
        assert_eq!(
            parsed["agents"]["max_threads"].as_integer(),
            Some(2),
            "{text}"
        );
        assert!(!text.contains("model_provider"), "{text}");
    }

    #[test]
    fn toml_restores_an_original_provider_table_inside_an_inline_parent() {
        let baseline = "approval_policy = \"on-request\"\n\n[model_providers.alloto]\nname = \"Mine\"\nbase_url = \"https://old.example/v1\"\nenv_key = \"OLD\"\n";
        let current = "model = \"alloto-model-a\"\nmodel_provider = \"alloto\"\napproval_policy = \"on-request\"\nmodel_providers = { other = { base_url = \"https://other.example/v1\" } }\n";
        let fields = vec![
            field("model_provider", "alloto"),
            field("model_providers.alloto", "https://api.alloto.ai/v1"),
            field("model", "alloto-model-a"),
        ];
        let restored = restore(
            ManagedFormat::Toml,
            current.as_bytes(),
            Some(baseline.as_bytes()),
            &fields,
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        let parsed: toml_edit::DocumentMut = text
            .parse()
            .unwrap_or_else(|_| panic!("inline parent must stay valid TOML: {text}"));
        assert_eq!(
            parsed["model_providers"]["alloto"]["base_url"].as_str(),
            Some("https://old.example/v1"),
            "{text}"
        );
        assert_eq!(
            parsed["model_providers"]["alloto"]["name"].as_str(),
            Some("Mine"),
            "{text}"
        );
        assert_eq!(
            parsed["model_providers"]["alloto"]["env_key"].as_str(),
            Some("OLD"),
            "{text}"
        );
        assert_eq!(
            parsed["model_providers"]["other"]["base_url"].as_str(),
            Some("https://other.example/v1"),
            "{text}"
        );
        assert_eq!(
            parsed["approval_policy"].as_str(),
            Some("on-request"),
            "{text}"
        );
        assert!(parsed.get("model_provider").is_none(), "{text}");
        assert!(parsed.get("model").is_none(), "{text}");
    }

    #[test]
    fn toml_puts_the_original_model_back_after_another_was_picked() {
        let picked = TOML_APPLIED.replace("alloto-model-a", "alloto-model-b");
        assert_ne!(picked, TOML_APPLIED);
        let text = String::from_utf8(
            restore(
                ManagedFormat::Toml,
                picked.as_bytes(),
                Some(TOML_BASELINE.as_bytes()),
                &toml_fields(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(text.contains("model = \"gpt-5\""), "{text}");
        assert!(!text.contains("openai_base_url"), "{text}");
    }

    #[test]
    fn toml_keeps_a_model_that_belongs_to_another_address() {
        let moved = TOML_APPLIED
            .replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1")
            .replace("alloto-model-a", "their-model");
        let restored = restore(
            ManagedFormat::Toml,
            moved.as_bytes(),
            Some(TOML_BASELINE.as_bytes()),
            &toml_fields(),
        )
        .unwrap();
        assert_eq!(String::from_utf8(restored).unwrap(), moved);
    }

    #[test]
    fn a_whole_file_without_managed_fields_conflicts_when_edited_instead_of_deleting() {
        let error = restore_managed(ManagedFormat::None, b"edited", Some(b"original"), &[])
            .expect_err("an edited file without managed fields must conflict");
        assert_eq!(error.code, ErrorCode::Conflict);
        let error = restore_managed(ManagedFormat::None, b"edited", None, &[]).expect_err(
            "even an Alloto-created file without managed fields must conflict when edited",
        );
        assert_eq!(error.code, ErrorCode::Conflict);
    }
}

#[cfg(test)]
mod wsl_bridge_tests {
    use super::*;
    use crate::setup::execute::test_tempdir;
    use crate::setup::paths::Platform;
    use crate::setup::paths::read_view::{AdapterReads, ProbeKind, ViewCapture, WorldReads};
    use crate::setup::types::{ApiKey, Catalog, ClientId, Endpoint, Model};
    use crate::setup::wsl::WslWorld;
    use crate::setup::wsl::synthetic::SyntheticWorld;
    use std::collections::BTreeMap;

    const HOME: &str = "/home/{{USERNAME_bridge_test_home_000001}}";
    const GUID: &str = "12345678-1234-5678-9abc-123456789abc";
    const KEY: &str = "alloto-synthetic-bridge-test-key-0001";

    fn fixture() -> (tempfile::TempDir, SyntheticWorld) {
        let temp = test_tempdir();
        let world = SyntheticWorld::new(temp.path());
        world.add_distro("Ubuntu", GUID, HOME, true);
        (temp, world)
    }

    fn context_at(client: &str, home: &Path, state: &Path) -> TargetContext {
        TargetContext {
            client: ClientId::parse(client).expect("client"),
            scope: Scope::wsl("Ubuntu").expect("scope"),
            home: home.to_path_buf(),
            state_root: state.to_path_buf(),
            platform: Platform::Linux,
            dirs: BTreeMap::new(),
            hosted: false,
        }
    }

    fn key() -> ApiKey {
        ApiKey::parse(KEY).expect("key")
    }

    fn catalog(key: &ApiKey) -> Catalog {
        Catalog::new(
            vec![Model {
                id: "claude-sonnet-4-5".to_owned(),
                name: None,
            }],
            Endpoint::production(),
            key,
        )
    }

    fn wire<'a>(key: &'a ApiKey, catalog: &'a Catalog) -> Wire<'a> {
        Wire {
            key,
            endpoint: catalog.endpoint(),
            models: catalog.models(),
            menu: None,
        }
    }

    struct FailingReads;
    impl AdapterReads for FailingReads {
        fn read_captured(&self, _path: &Path) -> Result<Option<ViewCapture>, Issue> {
            Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL read could not be proven; nothing was changed.",
            ))
        }
        fn probe(&self, _path: &Path) -> Result<Option<ProbeKind>, Issue> {
            Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL probe could not be proven; nothing was changed.",
            ))
        }
        fn list_files(&self, _dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue> {
            Err(Issue::code(ErrorCode::UnsupportedReplace))
        }
    }

    #[test]
    fn opencode_plan_is_routed_through_the_world_read_view_and_fails_closed() {
        let (temp, world) = fixture();
        let logical = format!("{HOME}/.config/opencode/opencode.json");
        let original = b"{\"theme\":\"dark\"}\n".to_vec();
        world.write_file("Ubuntu", &logical, &original, 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let ctx = context_at("opencode", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("opencode plan");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, world.view_path("Ubuntu", &logical));
        assert_eq!(
            plan.writes[0].expected,
            Some(super::super::fsops::hash_bytes(&original))
        );
        let body = String::from_utf8_lossy(&plan.writes[0].bytes).into_owned();
        assert!(body.contains("dark") && body.contains("alloto"));

        let error = plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("opencode unknown read must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);

        world.add_distro(
            "Debian",
            "abcdef01-2345-6789-abcd-ef0123456789",
            "/home/{{USERNAME_bridge_other_home_000002}}",
            true,
        );
        let other = world.distro("Debian", false).expect("other distro");
        let wrong = WorldReads::new(&world, &other);
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &wrong)
            .expect_err("opencode must not read outside the bound distro");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn kilo_code_reads_priority_files_and_restrictions_through_the_view() {
        let (temp, world) = fixture();
        let target = format!("{HOME}/.config/kilo/kilo.json");
        let original = b"{\"theme\":\"dark\"}\n".to_vec();
        world.write_file("Ubuntu", &target, &original, 0o600);
        world.write_file(
            "Ubuntu",
            &format!("{HOME}/.kilo/kilo.jsonc"),
            b"{\"theme\":\"dark\"}\n",
            0o600,
        );
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let ctx = context_at("kilo-code", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("kilo plan");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, world.view_path("Ubuntu", &target));
        assert_eq!(
            plan.writes[0].expected,
            Some(super::super::fsops::hash_bytes(&original))
        );

        // A higher-priority home config the world holds overrides the target.
        world.write_file(
            "Ubuntu",
            &format!("{HOME}/.kilo/kilo.jsonc"),
            b"{\"model\":\"other/one\"}\n",
            0o600,
        );
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &reads)
            .expect_err("higher priority model conflict");
        assert_eq!(error.code, ErrorCode::Conflict);

        let error = opencode::kilo_plan(&ReadContext::new(&ctx, &FailingReads), &wire(&k, &c))
            .expect_err("kilo unknown read must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("kilo unknown read must fail closed at the bridge");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn kilo_code_chooses_normal_and_alternate_files_through_the_view() {
        // Normal: the default kilo.jsonc is what the user has.
        let (temp, world) = fixture();
        let normal = format!("{HOME}/.config/kilo/kilo.jsonc");
        world.write_file("Ubuntu", &normal, b"{\"theme\":\"dark\"}\n", 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let ctx = context_at("kilo-code", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("kilo normal plan");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, world.view_path("Ubuntu", &normal));

        // Alternate: only a plain kilo.json exists, so it is edited in place.
        let (temp, world) = fixture();
        let alternate = format!("{HOME}/.config/kilo/kilo.json");
        world.write_file("Ubuntu", &alternate, b"{\"theme\":\"dark\"}\n", 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let ctx = context_at("kilo-code", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("kilo alternate plan");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, world.view_path("Ubuntu", &alternate));
        assert!(
            !world
                .view_path("Ubuntu", &format!("{HOME}/.config/kilo/kilo.jsonc"))
                .exists()
        );
    }

    #[test]
    fn omp_reads_file_preference_and_roles_through_the_view() {
        let (temp, world) = fixture();
        let logical = format!("{HOME}/.omp/agent/models.yaml");
        let original = b"theme: dark\n".to_vec();
        world.write_file("Ubuntu", &logical, &original, 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let ctx = context_at("omp", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("omp plan");
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(plan.writes[0].path, world.view_path("Ubuntu", &logical));
        assert_eq!(
            plan.writes[0].expected,
            Some(super::super::fsops::hash_bytes(&original))
        );
        assert!(plan.writes[1].path.ends_with("config.yml"));
        let config_body = String::from_utf8_lossy(&plan.writes[1].bytes).into_owned();
        assert!(config_body.contains("default: alloto/claude-sonnet-4-5"));

        let error = omp::plan(&ReadContext::new(&ctx, &FailingReads), &wire(&k, &c))
            .expect_err("omp unknown probe must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("omp unknown probe must fail closed at the bridge");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn omp_normal_paths_and_legacy_conflict_through_the_view() {
        // Normal: both default spellings exist and are edited in place.
        let (temp, world) = fixture();
        let models = format!("{HOME}/.omp/agent/models.yml");
        let config = format!("{HOME}/.omp/agent/config.yaml");
        world.write_file("Ubuntu", &models, b"theme: dark\n", 0o600);
        world.write_file(
            "Ubuntu",
            &config,
            b"modelRoles:\n  smol: other/small\n",
            0o600,
        );
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let ctx = context_at("omp", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("omp normal plan");
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(plan.writes[0].path, world.view_path("Ubuntu", &models));
        assert_eq!(plan.writes[1].path, world.view_path("Ubuntu", &config));
        assert!(
            !world
                .view_path("Ubuntu", &format!("{HOME}/.omp/agent/models.yaml"))
                .exists()
        );

        // An old legacy models.json blocks setup instead of reading as absent.
        let (temp, world) = fixture();
        let legacy = format!("{HOME}/.omp/agent/models.json");
        world.write_file("Ubuntu", &legacy, b"{\"providers\":{}}", 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let ctx = context_at("omp", &mirror_home, &temp.path().join("state"));
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &reads)
            .expect_err("legacy models.json must conflict");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            error.path.as_deref(),
            Some(
                world
                    .view_path("Ubuntu", &legacy)
                    .display()
                    .to_string()
                    .as_str()
            )
        );

        // A non-empty legacy settings.json blocks setup the same way.
        let (temp, world) = fixture();
        let legacy = format!("{HOME}/.omp/agent/settings.json");
        world.write_file("Ubuntu", &legacy, b"{\"theme\":\"dark\"}", 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let ctx = context_at("omp", &mirror_home, &temp.path().join("state"));
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &reads)
            .expect_err("legacy settings.json must conflict");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            error.path.as_deref(),
            Some(
                world
                    .view_path("Ubuntu", &legacy)
                    .display()
                    .to_string()
                    .as_str()
            )
        );
    }

    #[test]
    fn omp_wsl_potential_paths_list_every_candidate_without_host_probing() {
        let temp = test_tempdir();
        let home = temp.path().join("mirror-home");
        // A host file at one alternate spelling would narrow a host-probing
        // selection; the WSL candidate set stays complete and unprobed.
        std::fs::create_dir_all(home.join(".omp/agent")).unwrap();
        std::fs::write(home.join(".omp/agent/models.yaml"), b"theme: dark\n").unwrap();
        let ctx = TargetContext {
            client: ClientId::parse("omp").expect("client"),
            scope: Scope::wsl("Ubuntu").expect("scope"),
            home: home.clone(),
            state_root: temp.path().join("state"),
            platform: Platform::Linux,
            dirs: BTreeMap::new(),
            hosted: false,
        };
        assert_eq!(
            potential_paths(&ctx),
            vec![
                home.join(".omp/agent/models.yml"),
                home.join(".omp/agent/models.yaml"),
                home.join(".omp/agent/config.yml"),
                home.join(".omp/agent/config.yaml"),
            ]
        );
        // The native target keeps its existence-based choice.
        let native = TargetContext {
            scope: Scope::Native,
            ..ctx
        };
        assert_eq!(
            potential_paths(&native),
            vec![
                home.join(".omp/agent/models.yaml"),
                home.join(".omp/agent/config.yml"),
            ]
        );
    }

    #[test]
    fn omp_projected_pair_uses_only_the_exact_allowlisted_basenames() {
        let models = format!("{HOME}/.omp/agent/models.yaml");
        let roles = format!("{HOME}/.omp/agent/config.yml");
        let pair = omp::projected_pair_from_wsl_record([roles.as_str(), models.as_str()])
            .expect("exact pair");
        assert_eq!(pair, [models.as_str(), roles.as_str()]);
        assert!(omp::projected_pair_from_wsl_record([models.as_str()]).is_none());
        assert!(
            omp::projected_pair_from_wsl_record([
                format!("{HOME}/.omp/agent/models.json").as_str(),
                format!("{HOME}/.omp/agent/config.yml").as_str(),
            ])
            .is_none()
        );
        assert!(
            omp::projected_pair_from_wsl_record([
                models.as_str(),
                format!("{HOME}/.omp/agent/models.yml").as_str(),
                roles.as_str(),
            ])
            .is_none()
        );
    }

    #[test]
    fn openclaw_wsl_leaf_kind_is_routed_and_rejects_a_linked_config() {
        let k = key();
        let c = catalog(&k);

        // An ordinary existing config is planned through the world read view.
        let (temp, world) = fixture();
        let config = format!("{HOME}/.openclaw/openclaw.json");
        let original =
            b"{ // keep\n  models: { mode: 'merge' },\n  agents: { defaults: { model: 'keep/old' } },\n}\n"
                .to_vec();
        world.write_file("Ubuntu", &config, &original, 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let view_config = world.view_path("Ubuntu", &config);
        assert_eq!(reads.probe(&view_config).unwrap(), Some(ProbeKind::File));
        let ctx = context_at("openclaw", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("openclaw plan");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, view_config);
        assert_eq!(
            plan.writes[0].expected,
            Some(super::super::fsops::hash_bytes(&original))
        );
        let body = String::from_utf8_lossy(&plan.writes[0].bytes).into_owned();
        assert!(body.contains("// keep"), "{body}");
        assert!(body.contains("alloto/claude-sonnet-4-5"), "{body}");
        assert!(body.contains("api.alloto.ai"), "{body}");

        // A config file that is itself a symbolic link is a structured
        // conflict before any snapshot or write, and its target is untouched.
        let (temp, world) = fixture();
        let target = format!("{HOME}/real/openclaw.json");
        let original = b"{ \"theme\": \"dark\" }\n".to_vec();
        world.write_file("Ubuntu", &target, &original, 0o600);
        world.write_file("Ubuntu", &config, &original, 0o600);
        world.link("Ubuntu", &config, &target);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let view_config = world.view_path("Ubuntu", &config);
        assert_eq!(reads.probe(&view_config).unwrap(), Some(ProbeKind::Symlink));
        let ctx = context_at("openclaw", &mirror_home, &temp.path().join("state"));
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &reads)
            .expect_err("a linked config leaf must conflict");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            error.path.as_deref(),
            Some(view_config.display().to_string().as_str())
        );
        assert_eq!(world.read_file("Ubuntu", &config), Some(original.clone()));
        assert_eq!(world.read_file("Ubuntu", &target), Some(original));

        // An ordinary file behind an approved linked directory is allowed,
        // exactly like the original native rule (only the leaf's own link-ness
        // is refused).
        let (temp, world) = fixture();
        let real_dir = format!("{HOME}/.config/openclaw");
        let real_config = format!("{real_dir}/openclaw.json");
        let original = b"{ \"theme\": \"dark\" }\n".to_vec();
        world.write_file("Ubuntu", &real_config, &original, 0o600);
        world.link("Ubuntu", &format!("{HOME}/.openclaw"), &real_dir);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let view_config = world.view_path("Ubuntu", &config);
        assert_eq!(reads.probe(&view_config).unwrap(), Some(ProbeKind::File));
        let ctx = context_at("openclaw", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads)
            .expect("an ordinary file behind a linked directory is allowed");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, view_config);
        assert_eq!(
            plan.writes[0].expected,
            Some(super::super::fsops::hash_bytes(&original))
        );

        // An unprovable probe is an error, never treated as an absent config.
        let error = plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("openclaw unknown probe must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn routed_wsl_protective_adapters_use_the_view_and_unwired_delegates_fail_closed() {
        use crate::setup::wsl::{
            WslBackendKind, WslDirId, WslDistro, WslLocation, WslObjectRef, WslStat, WslWorld,
        };
        struct NoProtectiveWorld<'a>(&'a SyntheticWorld);
        impl WslWorld for NoProtectiveWorld<'_> {
            fn distro(&self, _name: &str, _action_may_start: bool) -> Result<WslDistro, Issue> {
                unimplemented!()
            }
            fn logical_of_view(&self, distro: &WslDistro, view: &Path) -> Result<String, Issue> {
                self.0.logical_of_view(distro, view)
            }
            fn location(
                &self,
                _distro: &WslDistro,
                _physical: &str,
                _backend: WslBackendKind,
            ) -> Result<WslLocation, Issue> {
                unimplemented!()
            }
            fn resolve(&self, distro: &WslDistro, logical: &str) -> Result<WslLocation, Issue> {
                self.0.resolve(distro, logical)
            }
            fn parents(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
            ) -> Result<Vec<WslDirId>, Issue> {
                unimplemented!()
            }
            fn stat(
                &self,
                distro: &WslDistro,
                location: &WslLocation,
            ) -> Result<Option<WslStat>, Issue> {
                self.0.stat(distro, location)
            }
            fn create_stage(
                &self,
                _distro: &WslDistro,
                _target: &WslLocation,
                _name: &str,
            ) -> Result<WslStat, Issue> {
                unimplemented!()
            }
            fn fill_stage(
                &self,
                _distro: &WslDistro,
                _stage: &WslObjectRef,
                _bytes: &[u8],
            ) -> Result<WslStat, Issue> {
                unimplemented!()
            }
            fn read(
                &self,
                distro: &WslDistro,
                location: &WslLocation,
                expected: &WslStat,
            ) -> Result<Vec<u8>, Issue> {
                self.0.read(distro, location, expected)
            }
            fn rename_no_replace(
                &self,
                _distro: &WslDistro,
                _from: &WslLocation,
                _to: &WslLocation,
                _expected: &WslStat,
            ) -> Result<(), Issue> {
                unimplemented!()
            }
            fn remove_if_match(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
                _expected: &WslStat,
            ) -> Result<(), Issue> {
                unimplemented!()
            }
            fn chmod_owner_only(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
                _expected: &WslStat,
            ) -> Result<WslStat, Issue> {
                unimplemented!()
            }
            fn sync_parent(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
            ) -> Result<(), Issue> {
                unimplemented!()
            }
            fn host_key(&self, _location: &WslLocation) -> String {
                unimplemented!()
            }
            fn native_key(&self, _path: &Path) -> Option<String> {
                unimplemented!()
            }
        }

        // Positive: the three protective adapters plan through the synthetic
        // world's operation-scoped proof delegates.
        let (temp, world) = fixture();
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);

        let ctx = context_at("antigravity", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("antigravity plan");
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].path.ends_with(".gemini/config/config.json"));

        let ctx = context_at("grok-build", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("grok plan");
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].path.ends_with(".grok/config.toml"));

        let ctx = context_at("goose", &mirror_home, &temp.path().join("state"));
        let plan = plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("goose plan");
        assert_eq!(plan.writes.len(), 2);

        // Negative: a world that inherits the fail-closed defaults for the
        // protective delegates stays refused; never host-read or absent.
        let no_protective = NoProtectiveWorld(&world);
        let reads = WorldReads::new(&no_protective, &distro);
        let ctx = context_at("antigravity", &mirror_home, &temp.path().join("state"));
        assert_eq!(
            plan_with_view(&ctx, &wire(&k, &c), None, &reads)
                .expect_err("antigravity admin/env not attestable")
                .code,
            ErrorCode::UnsupportedReplace
        );
        let ctx = context_at("grok-build", &mirror_home, &temp.path().join("state"));
        assert_eq!(
            plan_with_view(&ctx, &wire(&k, &c), None, &reads)
                .expect_err("grok system requirements not provable")
                .code,
            ErrorCode::Conflict
        );
        let ctx = context_at("goose", &mirror_home, &temp.path().join("state"));
        assert_eq!(
            plan_with_view(&ctx, &wire(&k, &c), None, &reads)
                .expect_err("goose folder listing unsupported")
                .code,
            ErrorCode::UnsupportedReplace
        );
    }
}
