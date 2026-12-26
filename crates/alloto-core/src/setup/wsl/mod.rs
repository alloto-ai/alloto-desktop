//! WSL2 client setup: scope policy, the bound record format and the scoped
//! transaction engine.
//!
//! A WSL target is a client inside one registered WSL2 distribution. Alloto
//! never reuses a native target for it and never lets a native record stand in
//! for it. In this change the Windows transport (share/drive metadata and
//! transfers, `wsl.exe` chmod, and the action-only probe/cache) is not wired
//! here: the engine is driven by a [`WslWorld`] supplied by the caller and the
//! production route refuses WSL explicitly instead of guessing or falling back
//! to the native profile.
//!
//! The record extension binds every mutation to the distribution's
//! registration GUID, the client, the logical Linux path and the freshly
//! resolved physical path and backend, the physical parent chain identities,
//! the source, stage, displaced and backup identities, modes and hashes. All
//! files of one mutation are validated together and recovery only completes or
//! reverses state that is proven with those bindings.

mod txn;

#[cfg(test)]
pub(crate) mod synthetic;

#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::fsops::{
    AntigravityGatewayEnvPresence, ContentHash, GooseProvidersListing, WindowsWslWorld,
};
use super::paths::TargetContext;
use super::paths::read_view::{AdapterReads, ProbeKind, ViewCapture};
use super::store::{FileRecord, Record};
use super::types::{ErrorCode, Issue, Scope, Target};

/// Command-line clients that may be configured inside a WSL2 distribution.
///
/// This is the settled scope: the command-line tools available at the time of
/// the task. Desktop applications, VS Code extensions, manual-step clients,
/// Claude Desktop, Zed, WorkBuddy and the desktop-only harness are excluded,
/// and the harness write path stays deferred because its desktop file
/// invariant is out of scope here. Antigravity is included for its
/// command-line `agy` shared config only, never the legacy desktop path.
pub(crate) const CLIENTS: [&str; 15] = [
    "claude-code",
    "codex",
    "opencode",
    "kilo-code",
    "openclaw",
    "codebuddy",
    "pi",
    "qwen-code",
    "copilot-cli",
    "antigravity",
    "kimi-code",
    "grok-build",
    "hermes-agent",
    "omp",
    "goose",
];

pub(crate) fn supports_client(client: &str) -> bool {
    CLIENTS.contains(&client)
}

/// Antigravity in WSL is the command-line `agy` shared config only. The
/// legacy desktop-only path is never part of a WSL plan or record.
pub(crate) fn antigravity_logical_allowed(logical: &str) -> bool {
    logical.ends_with("/.gemini/config/config.json") && !logical.contains("/.antigravity/")
}

/// Whether this build carries a WSL transport at all.
///
/// On Windows the production transport and action-only probe are the only
/// route: an explicit WSL action still has to pass the registered action
/// probe, the verified runtime proof and the operation-scoped adapter read
/// view, and a client whose reads are not routed fails closed. On every other
/// host an ordinary build has no transport and refuses a WSL target with a
/// structured `unsupported_replace` without ever falling back to native; only
/// the synthetic world (`cfg(test)`) and the compiled `test-endpoint`
/// acceptance build carry the scoped engine.
pub(crate) const fn transport_available() -> bool {
    cfg!(windows) || cfg!(test) || cfg!(feature = "test-endpoint")
}

pub(crate) fn unavailable() -> Issue {
    Issue::new(
        ErrorCode::UnsupportedReplace,
        "WSL setup is not available in this build; the native target was not changed.",
    )
}

/// Stable identity of one registered WSL2 distribution. The name is checked
/// by [`Scope::wsl`] and the registration GUID is the registry value that
/// names this exact registration; a distro re-registered under the same name
/// with another GUID is a different distribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WslDistroRef {
    pub name: String,
    pub registration_guid: String,
}

impl WslDistroRef {
    pub(crate) fn new(name: &str, registration_guid: &str) -> Result<Self, Issue> {
        let scope = Scope::wsl(name)?;
        if scope.distro() != Some(name) {
            return Err(Issue::code(ErrorCode::UnsafePath));
        }
        let guid = canonical_guid(registration_guid).ok_or_else(|| {
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The WSL distribution registration identity is not valid.",
            )
        })?;
        Ok(Self {
            name: name.to_owned(),
            registration_guid: guid,
        })
    }
}

/// Freshly resolved runtime identity of a running distro handed in by the
/// world/probe. `home` is the Linux `$HOME` in canonical logical form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WslDistro {
    pub name: String,
    pub registration_guid: String,
    pub home: String,
}

pub(crate) fn canonical_guid(raw: &str) -> Option<String> {
    let body = raw
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(raw);
    let parts: Vec<&str> = body.split('-').collect();
    let lengths = [8usize, 4, 4, 4, 12];
    if parts.len() != lengths.len()
        || parts
            .iter()
            .zip(lengths)
            .any(|(part, len)| part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(body.to_ascii_lowercase())
}

/// Where a resolved logical Linux path physically lives as Windows sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WslBackendKind {
    /// A Windows drive reached through a distribution link (`/mnt/c/...`):
    /// opened directly as a local Windows path, never through the share.
    WindowsDrive,
    /// Inside the distribution's own filesystem, opened through
    /// `\\wsl.localhost\<distro>` (falling back to `\\wsl$\<distro>`).
    WslShare,
}

impl WslBackendKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::WindowsDrive => "windows_drive",
            Self::WslShare => "wsl_share",
        }
    }
}

/// One freshly resolved location for a logical Linux path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WslLocation {
    pub logical: String,
    pub physical: String,
    pub backend: WslBackendKind,
}

/// Backend-provided metadata for one object. `id` is stable across a same-dir
/// rename (inode/file index); `mode` is the object's permission bits. Backends
/// must refuse an object owned by another user before returning it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WslStat {
    pub id: String,
    pub mode: u32,
}

impl WslStat {
    pub(crate) fn valid(&self) -> bool {
        valid_identity(&self.id) && self.mode <= 0o7777
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WslDirId {
    pub path: String,
    pub id: String,
}

impl WslDirId {
    pub(crate) fn valid(&self) -> bool {
        // The chain starts at the first real directory below the share root or
        // drive root and ends at the immediate parent; a bare root is refused.
        valid_host_path(&self.path) && valid_identity(&self.id)
    }
}

/// A physical sibling in the target's own directory (stage or retained
/// displaced source), bound by path, object identity and mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WslObjectRef {
    pub path: String,
    pub stat: WslStat,
}

impl WslObjectRef {
    pub(crate) fn valid(&self) -> bool {
        valid_host_path(&self.path) && self.stat.valid()
    }
}

fn valid_identity(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 160
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'.'))
}

/// A Windows path spelling: a local drive path `C:\...` or a WSL share path
/// `\\wsl.localhost\<distro>\...` / `\\wsl$\<distro>\...`. Both are validated
/// without touching the filesystem, so a record cannot smuggle `..` or a
/// device path into recovery.
pub(crate) fn valid_host_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return false;
    }
    if let Some(rest) = path
        .strip_prefix(r"\\wsl.localhost\")
        .or_else(|| path.strip_prefix(r"\\wsl$\"))
    {
        let Some((distro, tail)) = rest.split_once('\\') else {
            return false;
        };
        if Scope::wsl(distro).is_err() || tail.is_empty() {
            return false;
        }
        return valid_logical(&format!("/{}", tail.replace('\\', "/")));
    }
    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let mut any = false;
    for part in path[3..].split('\\') {
        if part.is_empty() || part == "." || part == ".." || part.contains(':') {
            return false;
        }
        any = true;
    }
    any
}

/// A canonical absolute Linux path: root-relative, no `.`/`..`, no empty
/// component, no backslash, no NUL and no trailing slash.
pub(crate) fn valid_logical(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && path.starts_with('/')
        && path != "/"
        && !path.contains('\\')
        && !path.contains('\0')
        && path
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != ".." && !part.contains('\0'))
}

/// Normalized canonical comparison key for a physical location. Windows paths
/// are case-insensitive; a share keeps the distro name and path lowercased for
/// the collision comparison only (the binding keeps the exact spelling).
pub(crate) fn location_key(location: &WslLocation) -> String {
    if let Some(rest) = location
        .physical
        .strip_prefix(r"\\wsl.localhost\")
        .or_else(|| location.physical.strip_prefix(r"\\wsl$\"))
        && let Some((distro, tail)) = rest.split_once('\\')
    {
        return format!(
            "share:{}:/{}",
            distro.to_ascii_lowercase(),
            tail.replace('\\', "/").to_ascii_lowercase()
        );
    }
    match location.backend {
        WslBackendKind::WindowsDrive => format!("drive:{}", location.physical.to_lowercase()),
        WslBackendKind::WslShare => format!("share:{}", location.physical.to_lowercase()),
    }
}

pub(crate) fn logical_key(distro: &str, logical: &str) -> String {
    format!("logical:{}:{}", distro.to_ascii_lowercase(), logical)
}

/// Whether a mode is closed to group and others and has no set-id/sticky bit.
pub(crate) fn owner_only_mode(mode: u32) -> bool {
    mode & 0o077 == 0 && mode & 0o7000 == 0
}

/// Whether a mode can be safely recorded on a file we did not create this
/// transaction (no set-id, sticky or foreign write).
pub(crate) fn safe_mode(mode: u32) -> bool {
    mode & 0o022 == 0 && mode & 0o7000 == 0
}

/// Suffix of a generated WSL stage or displaced name. A stage must never carry
/// a `.json` extension: while a stage exists beside Goose's provider files,
/// Goose's own directory enumeration sees the stage name as a sibling entry.
/// The suffix keeps every generated name out of `.json` enumeration while
/// still binding the exact target leaf into the generated name.
pub(crate) const GENERATED_SUFFIX: &str = ".part";

pub(crate) fn valid_generated_name(
    name: &str,
    prefix: &str,
    mutation_id: &str,
    index: usize,
    target_name: &str,
) -> bool {
    let expected_prefix = format!("{prefix}{mutation_id}-{index}-");
    let expected_leaf = format!("{target_name}{GENERATED_SUFFIX}");
    name.strip_prefix(&expected_prefix)
        .is_some_and(|leaf| leaf == expected_leaf && !leaf.is_empty() && !leaf.ends_with(".json"))
}

pub(crate) fn stage_name(mutation_id: &str, index: usize, leaf: &str) -> String {
    format!(".alloto-wsl-stage-{mutation_id}-{index}-{leaf}{GENERATED_SUFFIX}")
}

pub(crate) fn displaced_name(mutation_id: &str, index: usize, leaf: &str) -> String {
    format!(".alloto-wsl-displaced-{mutation_id}-{index}-{leaf}{GENERATED_SUFFIX}")
}

pub(crate) fn leaf_name(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
}

pub(crate) fn parent_of(path: &str) -> Option<&str> {
    let index = path.rfind(['/', '\\'])?;
    if index == 0 {
        return None;
    }
    Some(&path[..index])
}

/// One file's WSL binding. This is stored inside the journaled record and in
/// every pending journal line before any client bytes are published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WslFileBinding {
    pub logical: String,
    pub physical: String,
    pub backend: WslBackendKind,
    /// Physical parent chain from the filesystem root to the immediate parent,
    /// captured after the owner-only stage exists and bound to every rename.
    pub parents: Vec<WslDirId>,
    /// Object that occupied the target before this transaction, if any.
    pub source: Option<WslStat>,
    /// Owner-only stage reserved in the same physical directory.
    pub stage: Option<WslObjectRef>,
    /// Same-directory name that retains the displaced source across the
    /// publish window. Its identity is the source identity (rename keeps it).
    pub displaced: Option<WslObjectRef>,
    /// Published target object after the stage rename, proven by identity+mode.
    pub after: Option<WslStat>,
    /// Host private baseline copy (only with `FileRecord::backup`).
    pub backup: Option<WslBackupRef>,
    /// Host private rollback copy for undo/rollback (only with
    /// `FileRecord::rollback_backup`).
    pub rollback_backup: Option<WslBackupRef>,
    pub before_hash: Option<String>,
    pub after_hash: Option<String>,
    pub rollback_hash: Option<String>,
    pub pre_mode: Option<u32>,
    pub baseline_mode: Option<u32>,
    pub rollback_mode: Option<u32>,
    pub after_mode: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WslBackupRef {
    pub path: String,
    pub id: String,
}

impl WslBackupRef {
    pub(crate) fn valid(&self) -> bool {
        valid_identity(&self.id) && !self.path.is_empty()
    }
}

impl WslFileBinding {
    pub(crate) fn location(&self) -> WslLocation {
        WslLocation {
            logical: self.logical.clone(),
            physical: self.physical.clone(),
            backend: self.backend,
        }
    }
}

/// The WSL extension of a [`Record`]. Native records never carry one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WslRecordBinding {
    pub version: u8,
    pub distro: WslDistroRef,
    pub logical_home: String,
    pub files: Vec<WslFileBinding>,
}

pub(crate) fn hash_hex(bytes: &[u8]) -> String {
    super::fsops::hash_bytes(bytes).hex()
}

/// A small helper shared by the engine and the record validator: cross-check
/// the generic `FileRecord` hash fields against the WSL binding.
pub(crate) fn hashes_consistent(file: &FileRecord, binding: &WslFileBinding) -> bool {
    let same = |left: &Option<String>, right: &Option<String>| match (left, right) {
        (Some(a), Some(b)) => ContentHash::parse(a).is_some() && a == b,
        (None, None) => true,
        _ => false,
    };
    same(&file.before_hash, &binding.before_hash)
        && same(&file.after_hash, &binding.after_hash)
        && same(&file.rollback_hash, &binding.rollback_hash)
}

/// Syntax-only validation of the WSL extension (no filesystem access). The
/// store validator adds the field/receipt/ownership and state-root rules.
pub(crate) fn validate_binding(
    record: &Record,
    binding: &WslRecordBinding,
    state_root: &Path,
) -> Result<(), Issue> {
    let recovery = || Issue::code(ErrorCode::RecoveryRequired);
    if binding.version != 1
        || !record.is_v2()
        || record.schema_version != 2
        || !record.opaque.is_empty()
        || record.rollback_dir.is_some()
        || !supports_client(&record.client_id)
    {
        return Err(recovery());
    }
    let scope = Scope::wsl(binding.distro.name.clone())?;
    if record.scope != scope.as_string()
        || binding.distro
            != WslDistroRef::new(&binding.distro.name, &binding.distro.registration_guid)?
        || !valid_logical(&binding.logical_home)
        || !record
            .target_key
            .eq(&format!("{}@{}", record.client_id, record.scope))
    {
        return Err(recovery());
    }
    let home_prefix = format!("{}/", binding.logical_home);
    if binding.files.len() != record.files.len() || binding.files.is_empty() {
        return Err(recovery());
    }
    let mut logical_seen = BTreeSet::new();
    let mut physical_seen = BTreeSet::new();
    for (index, (file, bound)) in record.files.iter().zip(&binding.files).enumerate() {
        if !valid_logical(&bound.logical)
            || bound.logical != file.path
            || !bound.logical.starts_with(&home_prefix)
            || bound.logical.contains(".alloto-wsl-")
            || !valid_host_path(&bound.physical)
            || !logical_seen.insert(bound.logical.clone())
            || !physical_seen.insert(format!(
                "{}:{}",
                bound.backend.as_str(),
                bound.physical.to_lowercase()
            ))
        {
            return Err(recovery());
        }
        if !matches!(
            bound.backend,
            WslBackendKind::WindowsDrive | WslBackendKind::WslShare
        ) || (bound.backend == WslBackendKind::WslShare
            && !is_share_for(&bound.physical, &binding.distro.name))
        {
            return Err(recovery());
        }
        if record.client_id == "antigravity" && !antigravity_logical_allowed(&bound.logical) {
            // The legacy desktop settings path is never written in WSL.
            return Err(recovery());
        }
        if file.credential
            || !file.parents.is_empty()
            || !file.displacement_parents.is_empty()
            || file.stage_path.is_some()
            || file.stage_identity.is_some()
            || file.restore_stage_path.is_some()
            || file.restore_stage_identity.is_some()
            || file.before_identity.is_some()
            || file.after_identity.is_some()
            || file.rollback_identity.is_some()
            || file.mode.is_some()
            || file.pre_mode.is_some()
            || file.baseline_mode.is_some()
            || file.rollback_mode.is_some()
            || file.after_mode.is_some()
        {
            return Err(recovery());
        }
        if !hashes_consistent(file, bound)
            || bound.parents.is_empty()
            || !bound.parents.iter().all(WslDirId::valid)
            || bound.logical.len() > 4096
        {
            return Err(recovery());
        }
        // Source, pre-mode and rollback-mode always agree about whether an
        // object stood at the target before this transaction.
        let source_existed = bound.source.is_some();
        if source_existed == file.source_absent
            || source_existed != bound.pre_mode.is_some()
            || bound.rollback_mode != bound.pre_mode
            || bound.pre_mode.is_some_and(|mode| !safe_mode(mode))
            || bound.source.as_ref().is_some_and(|stat| !stat.valid())
        {
            return Err(recovery());
        }
        // Baseline existence and mode.
        if file.existed != (file.backup.is_some() && file.before_hash.is_some())
            || file.existed != (bound.backup.is_some() && bound.baseline_mode.is_some())
            || file.existed != file.backup_identity.is_some()
            || bound.baseline_mode.is_some_and(|mode| !safe_mode(mode))
        {
            return Err(recovery());
        }
        if !backup_matches(file.backup.as_deref(), bound.backup.as_ref(), state_root)
            || !backup_matches(
                file.rollback_backup.as_deref(),
                bound.rollback_backup.as_ref(),
                state_root,
            )
            || file.rollback_existed != bound.rollback_backup.is_some()
            || file.rollback_existed != bound.rollback_hash.is_some()
        {
            return Err(recovery());
        }
        if let Some(backup) = &bound.backup
            && file
                .backup_identity
                .as_ref()
                .and_then(fsops_identity_string)
                .as_deref()
                != Some(backup.id.as_str())
        {
            return Err(recovery());
        }
        if let Some(rollback) = &bound.rollback_backup
            && file
                .rollback_backup_identity
                .as_ref()
                .and_then(fsops_identity_string)
                .as_deref()
                != Some(rollback.id.as_str())
        {
            return Err(recovery());
        }
        // Stage, displaced and after objects are checked against the phase.
        let leaf = leaf_name(&bound.physical).ok_or_else(recovery)?;
        let mutation = &record.mutation_id;
        if let Some(stage) = &bound.stage {
            let name = leaf_name(&stage.path).ok_or_else(recovery)?;
            if !stage.valid()
                || parent_of(&stage.path) != parent_of(&bound.physical)
                || !valid_generated_name(name, ".alloto-wsl-stage-", mutation, index, leaf)
                || !owner_only_mode(stage.stat.mode)
                || !matches!(stage.stat.mode & 0o777, 0o600 | 0o400)
            {
                return Err(recovery());
            }
        }
        if let Some(displaced) = &bound.displaced {
            let name = leaf_name(&displaced.path).ok_or_else(recovery)?;
            let source = bound.source.as_ref().ok_or_else(recovery)?;
            if !displaced.valid()
                || parent_of(&displaced.path) != parent_of(&bound.physical)
                || !valid_generated_name(name, ".alloto-wsl-displaced-", mutation, index, leaf)
                || displaced.stat != *source
            {
                return Err(recovery());
            }
        }
        if bound.source.is_some() != bound.displaced.is_some() {
            return Err(recovery());
        }
        match record.operation.as_str() {
            "configure" => {
                if bound.after_hash.is_none() || bound.after_mode != Some(0o600) {
                    return Err(recovery());
                }
                match record.phase.as_str() {
                    "staged" => {
                        if bound.stage.is_none() || bound.after.is_some() {
                            return Err(recovery());
                        }
                    }
                    "written" => {
                        if bound.stage.is_none() || bound.after.is_some() {
                            return Err(recovery());
                        }
                    }
                    "applied" if record.is_applied() => {
                        let (stage, after) = match (&bound.stage, &bound.after) {
                            (Some(stage), Some(after)) => (stage, after),
                            _ => return Err(recovery()),
                        };
                        if after != &stage.stat || after.mode != 0o600 {
                            return Err(recovery());
                        }
                    }
                    _ => return Err(recovery()),
                }
            }
            "undo" => {
                if record.undo_of.is_none()
                    || !matches!(record.phase.as_str(), "staged" | "written")
                    || record.status != "pending"
                {
                    return Err(recovery());
                }
                if bound.after_hash.is_some() != bound.after_mode.is_some()
                    || bound.after_hash.is_none() && bound.stage.is_some()
                    || bound.after_hash.is_some() && bound.stage.is_none()
                {
                    return Err(recovery());
                }
                bound.after_mode.map_or(Ok(()), |mode| {
                    if safe_mode(mode) {
                        Ok(())
                    } else {
                        Err(recovery())
                    }
                })?;
                if bound.after.is_some() {
                    let (stage, after) = match (&bound.stage, &bound.after) {
                        (Some(stage), Some(after)) => (stage, after),
                        _ => return Err(recovery()),
                    };
                    if after != &stage.stat || Some(after.mode) != bound.after_mode {
                        return Err(recovery());
                    }
                }
            }
            _ => return Err(recovery()),
        }
    }
    Ok(())
}

fn is_share_for(physical: &str, distro: &str) -> bool {
    physical
        .strip_prefix(r"\\wsl.localhost\")
        .or_else(|| physical.strip_prefix(r"\\wsl$\"))
        .and_then(|rest| rest.split_once('\\'))
        .is_some_and(|(name, _)| name == distro)
}

fn backup_matches(
    file_path: Option<&str>,
    bound: Option<&WslBackupRef>,
    state_root: &Path,
) -> bool {
    match (file_path, bound) {
        (None, None) => true,
        (Some(path), Some(bound)) => {
            path == bound.path
                && bound.valid()
                && Path::new(path).starts_with(state_root.join("backups"))
                && !path.contains("..")
        }
        _ => false,
    }
}

fn fsops_identity_string(value: &serde_json::Value) -> Option<String> {
    let device = value.get("device")?.as_u64()?;
    let inode = value.get("inode")?.as_u64()?;
    Some(format!("{device}:{inode}"))
}

pub(crate) fn host_id_for_identity(value: &serde_json::Value) -> Option<String> {
    fsops_identity_string(value)
}

/// The world abstraction the WSL transaction engine is written against. The
/// Windows transport (share/drive transfer and metadata plus the chmod and
/// action-only probe) and the synthetic fixture implement the same contract.
pub(crate) trait WslWorld {
    /// Freshly resolve a registered distribution. Only an explicit per-row
    /// Replace/Undo or a named CLI action passes `action_may_start = true`;
    /// view, inventory, rescan, recovery and group undo never start it.
    fn distro(&self, name: &str, action_may_start: bool) -> Result<WslDistro, Issue>;

    /// The logical Linux path of an adapter-visible path.
    fn logical_of_view(&self, distro: &WslDistro, view: &Path) -> Result<String, Issue>;

    /// Fetch a fresh logical path for a named distro without starting it (view
    /// only). Used by status/inventory to bind cached rows; returns `None`
    /// when the distribution is not running or not registered.
    #[allow(dead_code)]
    fn cached_distro(&self, _name: &str) -> Option<WslDistro> {
        None
    }

    /// Build a location from an already resolved physical path and backend.
    fn location(
        &self,
        distro: &WslDistro,
        physical: &str,
        backend: WslBackendKind,
    ) -> Result<WslLocation, Issue>;

    /// Resolve one logical path freshly: symlinks inside the distribution are
    /// resolved to their real location, a Windows-drive link becomes a local
    /// drive location, and a path that cannot be resolved is refused.
    fn resolve(&self, distro: &WslDistro, logical: &str) -> Result<WslLocation, Issue>;

    /// Identity chain of the existing physical parent directories, root first.
    fn parents(&self, distro: &WslDistro, location: &WslLocation) -> Result<Vec<WslDirId>, Issue>;

    /// Metadata of an existing physical object, `None` when absent. Must
    /// refuse a non-owner object.
    fn stat(&self, distro: &WslDistro, location: &WslLocation) -> Result<Option<WslStat>, Issue>;

    /// Read-only logical leaf evidence for one exact adapter-visible Linux
    /// path, taken from the world's verified in-distribution proof. `Ok(None)`
    /// is returned only when the path is proven absent; a leaf that is itself
    /// a symbolic link is `ProbeKind::Symlink` even when it resolves to a safe
    /// file or is dangling, while an ordinary file or directory behind an
    /// approved linked directory is reported as its own kind.
    ///
    /// The default fails closed: a world that cannot attest the logical leaf
    /// never guesses a kind from host metadata, a host spelling or a resolved
    /// target, so a caller that needs leaf link evidence stays refused.
    fn probe_logical_leaf(
        &self,
        _distro: &WslDistro,
        _logical: &str,
    ) -> Result<Option<ProbeKind>, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL configuration file's own link status could not be proven; nothing was changed.",
        ))
    }

    /// One bounded, private proof of Goose's fixed provider folder
    /// `$HOME/.config/goose/custom_providers`: directory identity plus the
    /// validated `.json` leaves (name, kind, inode identity, mode and captured
    /// bytes for regular files). `Ok(None)` is a proven absence. The default
    /// fails closed so a world without the delegate never treats the folder as
    /// empty or absent.
    fn goose_custom_providers(
        &self,
        _distro: &WslDistro,
    ) -> Result<Option<GooseProvidersListing>, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL Goose provider folder could not be proven; nothing was changed.",
        ))
    }

    /// Bounded bytes of the fixed Grok enterprise policy
    /// `/etc/grok/requirements.toml` for the adapter's own parser, or a proven
    /// absence. The default fails closed.
    fn grok_system_requirements(&self, _distro: &WslDistro) -> Result<Option<Vec<u8>>, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL Grok system policy could not be proven; nothing was changed.",
        ))
    }

    /// Existence only of the fixed Antigravity administrator settings file
    /// `/etc/antigravity/admin_settings.json`; `Ok(false)` is a proven
    /// absence. The default fails closed.
    fn antigravity_admin_settings_present(&self, _distro: &WslDistro) -> Result<bool, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL Antigravity administrator settings could not be proven; nothing was changed.",
        ))
    }

    /// Nonsecret presence booleans of the two fixed `AGY_LLM_GATEWAY_*`
    /// overrides in the distribution's direct non-login environment. The
    /// default fails closed; only `Absent` is a proven absence.
    fn antigravity_gateway_env_presence(
        &self,
        _distro: &WslDistro,
    ) -> Result<AntigravityGatewayEnvPresence, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL Antigravity gateway environment could not be proven; nothing was changed.",
        ))
    }

    /// Create missing owner-only parent directories and reserve an empty
    /// owner-only stage file at the exact sibling name in the target's
    /// physical directory. Never follows a link at the final component.
    fn create_stage(
        &self,
        distro: &WslDistro,
        target: &WslLocation,
        name: &str,
    ) -> Result<WslStat, Issue>;

    /// Fill a reserved stage, proving it is still the exact recorded object,
    /// owns no foreign write and stays owner-only. Returns its metadata.
    fn fill_stage(
        &self,
        distro: &WslDistro,
        stage: &WslObjectRef,
        bytes: &[u8],
    ) -> Result<WslStat, Issue>;

    /// Read a file only after proving its identity, owner and hash (the caller
    /// compares the hash).
    fn read(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<Vec<u8>, Issue>;

    /// Same-directory atomic rename without replacing an existing name. The
    /// source must still have the recorded identity; the parent must be the
    /// same physical directory. Syncs the parent before returning.
    fn rename_no_replace(
        &self,
        distro: &WslDistro,
        from: &WslLocation,
        to: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue>;

    /// Remove one exact object only when its identity and owner match; never a
    /// directory and never across users.
    fn remove_if_match(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue>;

    /// Remove the user original a publish displaced, only while it is still
    /// the recorded object with the recorded bytes. This does not lock out a
    /// program inside the distribution that already holds the old file open:
    /// a write it makes between the check and the removal is lost, as it is
    /// with any editor that saves by renaming over a file.
    fn remove_retained(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        hash: ContentHash,
    ) -> Result<(), Issue> {
        if super::fsops::hash_bytes(&self.read(distro, location, expected)?) != hash {
            return Err(retained_changed(location));
        }
        self.remove_if_match(distro, location, expected)
    }

    /// Tighten a published file to owner-only (`chmod go-rwx` through WSL for
    /// share paths; never passing key material in argv). Returns the new stat.
    fn chmod_owner_only(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<WslStat, Issue>;

    /// Whether this backend can restore exactly `mode` on a published file.
    /// The transport's tightest proven operation is `chmod go-rwx`, so an undo
    /// that would need a group/other-readable original mode is refused before
    /// any stage exists rather than restored loosely.
    fn can_restore_mode(&self, mode: u32) -> bool {
        owner_only_mode(mode)
    }

    /// Set one published file to an exact recorded mode. The default only
    /// knows owner-only tightening; a backend that can restore any safe mode
    /// overrides this and [`Self::can_restore_mode`].
    fn chmod_mode(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        mode: u32,
    ) -> Result<WslStat, Issue> {
        if !safe_mode(mode) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        if expected.mode == mode {
            return Ok(expected.clone());
        }
        if owner_only_mode(mode) {
            return self.chmod_owner_only(distro, location, expected);
        }
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL backend cannot restore the recorded file mode; nothing was changed.",
        ))
    }

    /// Sync the physical parent directory.
    fn sync_parent(&self, distro: &WslDistro, location: &WslLocation) -> Result<(), Issue>;

    /// Canonical collision key for a physical location, including a target
    /// whose leaf does not exist yet (canonical parent + leaf).
    fn host_key(&self, location: &WslLocation) -> String;

    /// Collision key for a native host path, used to reject a WSL physical
    /// alias of an active/pending native record.
    fn native_key(&self, path: &Path) -> Option<String>;

    fn native_collision_keys(&self, path: &Path) -> Result<Vec<String>, Issue> {
        let key = self.native_key(path).ok_or_else(unproven_collision)?;
        #[allow(unused_mut)]
        let mut keys = vec![key];
        #[cfg(windows)]
        if keys[0].starts_with("drive:") {
            keys.extend(windows_parent_alias_keys(path)?);
        }
        Ok(keys)
    }

    /// Compare both ends of a drive mapping with the same alias proof.
    fn host_collision_keys(&self, location: &WslLocation) -> Result<Vec<String>, Issue> {
        if location.backend == WslBackendKind::WindowsDrive {
            if !valid_host_path(&location.physical) || location.physical.starts_with(r"\\") {
                return Err(unproven_collision());
            }
            self.native_collision_keys(Path::new(&location.physical))
        } else {
            Ok(vec![self.host_key(location)])
        }
    }

    /// Fixed native supported-client configuration paths under the correct
    /// native root. The default is the production host's native profile and
    /// Known Folders; synthetic and hosted worlds override it so no test or
    /// acceptance build consults a real profile.
    fn protected_native_paths(&self) -> Result<Vec<PathBuf>, Issue> {
        let platform = super::paths::Platform::current();
        let home = super::paths::native_home_public()?;
        let state = super::paths::state_root(&home, platform);
        protected_native_paths_for(&home, &state, platform, false)
    }
}

pub(super) fn retained_changed(location: &WslLocation) -> Issue {
    Issue::new(
        ErrorCode::RecoveryRequired,
        "The retained WSL original changed after publication; it was kept untouched and the target is pending recovery.",
    )
    .at_path(location.physical.clone())
}

/// Protect defaults and effective supported native overrides. The hosted
/// layout uses only its synthetic root and never asks for environment overrides
/// or native Known Folders.
pub(crate) fn protected_native_paths_for(
    home: &Path,
    state_root: &Path,
    platform: super::paths::Platform,
    hosted: bool,
) -> Result<Vec<PathBuf>, Issue> {
    protected_native_paths_with_env(home, state_root, platform, hosted, |name| {
        std::env::var_os(name)
    })
}

fn protected_native_paths_with_env(
    home: &Path,
    state_root: &Path,
    platform: super::paths::Platform,
    hosted: bool,
    variable_value: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<Vec<PathBuf>, Issue> {
    if platform != super::paths::Platform::Windows {
        // WSL DrvFS is a Windows-drive namespace; a non-Windows host has no
        // native Windows profile path that such a destination could alias.
        return Ok(Vec::new());
    }
    let mut paths = BTreeSet::new();
    for id in super::adapters::IMPLEMENTED {
        let client = super::types::ClientId::parse(id)?;
        let mut context = TargetContext {
            client,
            scope: Scope::Native,
            home: home.to_path_buf(),
            state_root: state_root.to_path_buf(),
            platform,
            dirs: BTreeMap::new(),
            hosted,
        };
        let mut protect = |context: &TargetContext| {
            if id == "omp" {
                // Protect every choice without inspecting the user's files.
                let folder = context.omp_agent_dir();
                for name in ["models.yml", "models.yaml", "config.yml", "config.yaml"] {
                    paths.insert(folder.join(name));
                }
            } else {
                paths.extend(super::adapters::potential_paths(context));
            }
        };
        protect(&context);
        if !hosted {
            context.dirs = super::paths::client_dirs_for(id, home, platform, &variable_value)?;
            protect(&context);
        }
    }
    Ok(paths.into_iter().collect())
}

/// Canonical collision key for a native host path, matching the world key
/// contract (case-insensitive local drive paths and the two WSL share hosts).
pub(crate) fn canonical_native_path_key(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return canonical_native_path_key(Path::new(&format!(r"\\{rest}")));
    }
    let trimmed = text.strip_prefix(r"\\?\").unwrap_or(text);
    let is_share = trimmed.starts_with(r"\\wsl.localhost\") || trimmed.starts_with(r"\\wsl$\");
    let bytes = trimmed.as_bytes();
    let is_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    if !is_share && !is_drive {
        return None;
    }
    Some(canonical_physical_key(trimmed))
}

/// Canonical collision key for a physical WSL spelling.
pub(crate) fn canonical_physical_key(physical: &str) -> String {
    if let Some(rest) = physical
        .strip_prefix(r"\\wsl.localhost\")
        .or_else(|| physical.strip_prefix(r"\\wsl$\"))
        && let Some((distro, tail)) = rest.split_once('\\')
    {
        return format!(
            "share:{}:/{}",
            distro.to_ascii_lowercase(),
            tail.replace('\\', "/").to_ascii_lowercase()
        );
    }
    let text = physical.strip_prefix(r"\\?\").unwrap_or(physical);
    let normalized = text.replace('/', "\\");
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(normalized.len());
        out.push((bytes[0] as char).to_ascii_uppercase());
        out.push(':');
        if bytes.len() >= 3 && bytes[2] == b'\\' {
            out.push('\\');
        }
        let rest = if bytes.len() >= 3 {
            &normalized[3..]
        } else {
            ""
        };
        let mut first = true;
        for part in rest.split('\\') {
            if part.is_empty() {
                continue;
            }
            if !first {
                out.push('\\');
            }
            out.push_str(part);
            first = false;
        }
        return format!("drive:{}", out.to_ascii_lowercase());
    }
    format!("drive:{}", normalized.to_ascii_lowercase())
}

/// Refuse a native write when any active or pending WSL authority in the same
/// private state owns one of its physical paths. The caller holds the global
/// setup lock for this state root.
pub(crate) fn check_native_paths_against_wsl(
    store: &super::store::Store,
    paths: &[PathBuf],
    _context: &TargetContext,
) -> Result<(), Issue> {
    check_native_paths_against_wsl_with(store, paths, |path| {
        #[cfg(windows)]
        {
            if _context.hosted {
                super::paths::ensure_safe_path(&_context.allowed_roots(), path)?;
            }
            windows_parent_alias_keys(path)
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Ok(Vec::new())
        }
    })
}

fn check_native_paths_against_wsl_with(
    store: &super::store::Store,
    paths: &[PathBuf],
    alias_keys: impl Fn(&Path) -> Result<Vec<String>, Issue>,
) -> Result<(), Issue> {
    let mut keys = BTreeSet::new();
    let mut drive_paths = Vec::new();
    for path in paths {
        if let Some(key) = canonical_native_path_key(path) {
            if key.starts_with("drive:") {
                drive_paths.push(path);
            }
            keys.insert(key);
        }
    }
    if keys.is_empty() {
        return Ok(());
    }
    let mut records = store.list_records()?;
    records.extend(store.pending_records()?);
    let mut drive_aliases = None;
    for record in records {
        if record.wsl.is_none() && !record.scope.starts_with("wsl:") {
            continue;
        }
        let Some(binding) = &record.wsl else {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "A WSL setup record has no path binding; nothing was changed.",
            ));
        };
        for bound in &binding.files {
            let direct = keys.contains(&canonical_physical_key(&bound.physical));
            let aliased = if !direct
                && bound.backend == WslBackendKind::WindowsDrive
                && !drive_paths.is_empty()
            {
                if !valid_host_path(&bound.physical) || bound.physical.starts_with(r"\\") {
                    return Err(unproven_collision());
                }
                if drive_aliases.is_none() {
                    let mut aliases = keys.clone();
                    for path in &drive_paths {
                        aliases.extend(alias_keys(path)?);
                    }
                    drive_aliases = Some(aliases);
                }
                let aliases = drive_aliases.as_ref().unwrap();
                alias_keys(Path::new(&bound.physical))?
                    .into_iter()
                    .chain([canonical_physical_key(&bound.physical)])
                    .any(|key| aliases.contains(&key))
            } else {
                false
            };
            if direct || aliased {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    format!(
                        "This path is owned by the WSL target {}; nothing was changed.",
                        record.target_key
                    ),
                )
                .at_path(bound.physical.clone()));
            }
        }
    }
    Ok(())
}

fn unproven_collision() -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        "A native or WSL configuration destination could not be compared safely; nothing was changed.",
    )
}

#[cfg(windows)]
fn windows_parent_alias_keys(path: &Path) -> Result<Vec<String>, Issue> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, VOLUME_NAME_GUID,
    };

    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cursor) {
            Ok(_) => {
                let file = std::fs::OpenOptions::new()
                    .access_mode(FILE_READ_ATTRIBUTES)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(&cursor)
                    .map_err(|_| unproven_collision())?;
                if !missing.is_empty()
                    && !file.metadata().map_err(|_| unproven_collision())?.is_dir()
                {
                    return Err(unproven_collision());
                }
                // Use the same resolved handle for volume-qualified name and
                // identity, including hard links and alternate drive letters.
                let mut final_name = vec![0; 32768];
                let name_len = unsafe {
                    GetFinalPathNameByHandleW(
                        file.as_raw_handle(),
                        final_name.as_mut_ptr(),
                        final_name.len() as u32,
                        VOLUME_NAME_GUID,
                    )
                } as usize;
                if name_len == 0 || name_len >= final_name.len() {
                    return Err(unproven_collision());
                }
                let mut identity = FILE_ID_INFO::default();
                if unsafe {
                    GetFileInformationByHandleEx(
                        file.as_raw_handle(),
                        FileIdInfo,
                        (&raw mut identity).cast(),
                        std::mem::size_of::<FILE_ID_INFO>() as u32,
                    )
                } == 0
                    || identity.FileId.Identifier == [0; 16]
                {
                    return Err(unproven_collision());
                }
                let mut destination = String::from_utf16(&final_name[..name_len])
                    .map_err(|_| unproven_collision())?
                    .trim_end_matches('\\')
                    .to_uppercase();
                let mut object = format!(
                    "object:{}:{:02x?}",
                    identity.VolumeSerialNumber, identity.FileId.Identifier
                );
                for part in missing.iter().rev() {
                    let part = part.to_str().ok_or_else(unproven_collision)?;
                    let part = part.trim_end_matches([' ', '.']).to_uppercase();
                    if !super::paths::wsl_paths::is_windows_safe_name(&part) {
                        return Err(unproven_collision());
                    }
                    for key in [&mut destination, &mut object] {
                        key.push('\\');
                        key.push_str(&part);
                    }
                }
                return Ok(vec![destination, object]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = cursor.file_name().ok_or_else(unproven_collision)?;
                missing.push(name.to_os_string());
                cursor = cursor
                    .parent()
                    .ok_or_else(unproven_collision)?
                    .to_path_buf();
            }
            Err(_) => return Err(unproven_collision()),
        }
    }
}

/// Build an offline context for validating or inventorying a WSL record
/// without starting or reading its distribution.
pub(crate) fn offline_context(
    record: &Record,
    state_root: &Path,
) -> Result<super::paths::TargetContext, Issue> {
    let client = super::types::ClientId::parse(&record.client_id)?;
    let scope = Scope::wsl(
        record
            .scope
            .strip_prefix("wsl:")
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?,
    )?;
    let home = record
        .wsl
        .as_ref()
        .map(|binding| Path::new(&binding.logical_home).to_path_buf())
        .unwrap_or_else(|| Path::new("/nonexistent").to_path_buf());
    Ok(super::paths::TargetContext {
        client,
        scope,
        home,
        state_root: state_root.to_path_buf(),
        platform: super::paths::Platform::Linux,
        dirs: Default::default(),
        hosted: false,
    })
}

/// Linux configuration defaults for one verified distribution and its explicit
/// target. The host or distribution environment never moves a WSL client
/// directory and the native context is never reused.
pub(crate) fn context_for(
    target: &Target,
    distro: &WslDistro,
    state_root: &Path,
) -> Result<TargetContext, Issue> {
    if target.scope.distro() != Some(distro.name.as_str()) {
        return Err(Issue::code(ErrorCode::UnsafePath));
    }
    let _ = WslDistroRef::new(&distro.name, &distro.registration_guid)?;
    if !valid_logical(&distro.home) {
        return Err(Issue::code(ErrorCode::UnsafePath));
    }
    Ok(TargetContext {
        client: target.client.clone(),
        scope: target.scope.clone(),
        home: PathBuf::from(&distro.home),
        state_root: state_root.to_path_buf(),
        platform: super::paths::Platform::Linux,
        dirs: Default::default(),
        hosted: false,
    })
}

fn action_issue(error: crate::wsl::action::ActionError) -> Issue {
    use crate::wsl::action::ActionError;
    let (code, message) = match error {
        ActionError::InvalidDistro => (
            ErrorCode::UnsafePath,
            "The WSL distribution name is not valid; nothing was changed.",
        ),
        ActionError::NotRegistered => (
            ErrorCode::UnsupportedReplace,
            "The WSL distribution is not registered; nothing was changed.",
        ),
        ActionError::Unavailable => (
            ErrorCode::UnsupportedReplace,
            "WSL setup is not available on this host; nothing was changed.",
        ),
        ActionError::ProbeTimedOut => (
            ErrorCode::Conflict,
            "The WSL distribution probe timed out; nothing was changed.",
        ),
        ActionError::ProbeFailed => (
            ErrorCode::Conflict,
            "The WSL distribution could not be probed; nothing was changed.",
        ),
        ActionError::ProbeInvalid => (
            ErrorCode::RecoveryRequired,
            "The WSL distribution probe returned an unexpected result; nothing was changed.",
        ),
    };
    Issue::new(code, message)
}

/// Type of the explicit-action world returned by [`explicit_world`]. In an
/// ordinary build it is the production Windows transport; in a compiled
/// `test-endpoint` acceptance build it is the fixture-bound world that only
/// ever acts on the unique authorized disposable fixture scope.
#[cfg(not(feature = "test-endpoint"))]
pub(crate) type ActionWorld = WindowsWslWorld;
#[cfg(feature = "test-endpoint")]
pub(crate) type ActionWorld = BoundWorld;

/// Build the production action world for one explicit named WSL target.
///
/// Only an explicit user-chosen Replace, Undo or exact restore reaches this;
/// the action-only probe is the one place a known stopped distribution may be
/// started. Passive status, inventory, rescan, group undo and recovery never
/// call it. The world pairs exactly that registered distribution's GUID and
/// fresh probe; every other distribution or path is refused.
///
/// In a compiled `test-endpoint` acceptance build this is the hosted fixture
/// route instead: the hosted root and the unique registered fixture scope are
/// proven before any distribution shell or share, the scope is bound again
/// after the fresh bootstrap probe and then held for the whole transaction.
pub(crate) fn explicit_world(distro: &str) -> Result<(ActionWorld, WslDistro), Issue> {
    #[cfg(feature = "test-endpoint")]
    {
        hosted_explicit_world(distro)
    }
    #[cfg(not(feature = "test-endpoint"))]
    {
        let action = crate::wsl::action::probe(distro).map_err(action_issue)?;
        let world = WindowsWslWorld::from_action_probe(action)?;
        let fresh = world.distro(distro, true)?;
        Ok((world, fresh))
    }
}

/// Fixed refusal for a hosted fixture scope that is not the authorized
/// disposable test distribution. Never echoes registry, path or input data.
fn fixture_refused() -> Issue {
    Issue::new(
        ErrorCode::UnsafePath,
        "The hosted WSL fixture registration is not the authorized disposable test distribution; nothing was changed.",
    )
}

#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
fn fixture_not_registered() -> Issue {
    Issue::new(
        ErrorCode::UnsupportedReplace,
        "The WSL fixture distribution is not registered; nothing was changed.",
    )
}

/// Suffix of a disposable hosted WSL fixture distribution name:
/// `alloto-wsl2-<6 ascii alphanumerics>`, matching the acceptance harness.
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
pub(crate) fn fixture_distro_suffix(name: &str) -> Option<&str> {
    let suffix = name.strip_prefix("alloto-wsl2-")?;
    (suffix.len() == 6
        && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && crate::wsl::valid_distro_id(name))
    .then_some(suffix)
}

/// Canonical comparison key for a local Windows drive path: upper-case drive
/// letter, backslash separators, lower-cased components and no trailing
/// separator. UNC shares, device namespaces, verbatim `\\?\` spellings,
/// relative paths, `.`/`..`, empty interior components and `:` in a component
/// are refused.
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
pub(crate) fn drive_key(text: &str) -> Option<String> {
    if text.is_empty() || text.len() > 4096 || text.contains('\0') {
        return None;
    }
    let normalized = text.replace('/', "\\");
    let bytes = normalized.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let trimmed = normalized[3..].trim_end_matches('\\');
    let mut parts = Vec::new();
    if !trimmed.is_empty() {
        for part in trimmed.split('\\') {
            if part.is_empty() || part == "." || part == ".." || part.contains(':') {
                return None;
            }
            parts.push(part.to_ascii_lowercase());
        }
    }
    let mut key = String::with_capacity(normalized.len());
    key.push((bytes[0] as char).to_ascii_uppercase());
    key.push_str(":\\");
    key.push_str(&parts.join("\\"));
    Some(key)
}

/// Whether canonical drive key `path` names an object strictly below `root`
/// (never the root itself and never a sibling sharing the root prefix).
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
fn key_strictly_within(root: &str, path: &str) -> bool {
    let Some(rest) = path.strip_prefix(root) else {
        return false;
    };
    let rest = if root.ends_with('\\') {
        rest
    } else {
        match rest.strip_prefix('\\') {
            Some(rest) => rest,
            None => return false,
        }
    };
    !rest.is_empty()
}

/// The one authorized disposable WSL fixture scope of a hosted
/// `test-endpoint` root: the uniquely registered V2 test distribution, its
/// exact registration key and canonical GUID, the private fixture workspace
/// that holds its install directory, and the fixture user's Linux home.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
pub(crate) struct FixtureScope {
    /// `runner_temp\alloto-wsl2-work-<suffix>`: the fixture workspace, an
    /// owner-only direct child of the validated runner temp.
    pub workspace: PathBuf,
    /// `alloto-wsl2-<suffix>`.
    pub distro: String,
    /// Raw `Lxss` registry subkey identity for the exact registration.
    pub registration_key: String,
    /// Canonical lower-case `8-4-4-4-12` registration GUID.
    pub registration_guid: String,
}

/// The fixture user's Linux home (`/home/<fixture user>`), matching the
/// acceptance harness fixture. The fixture home is never root.
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
pub(crate) const FIXTURE_HOME: &str = "/home/alloto";

/// Derive the authorized fixture scope from raw registry entries and the
/// validated runner temporary directory, without touching the filesystem.
///
/// * no registration at all is the harness's zero-registration state (`None`);
/// * anything other than exactly one WSL2 registration named
///   `alloto-wsl2-<6 alnum>`, with a canonical GUID key and a local `BasePath`
///   that is exactly `runner_temp\alloto-wsl2-work-<suffix>\distro`, is refused.
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
pub(crate) fn scope_from_registry(
    entries: &[crate::install::WslRegistryEntry],
    runner_temp: &Path,
) -> Result<Option<FixtureScope>, Issue> {
    if entries.is_empty() {
        return Ok(None);
    }
    if entries.len() != 1 {
        return Err(fixture_refused());
    }
    let entry = &entries[0];
    let Some(name) = entry.name.as_deref() else {
        return Err(fixture_refused());
    };
    let Some(suffix) = fixture_distro_suffix(name) else {
        return Err(fixture_refused());
    };
    if entry.version != Some(2) {
        return Err(fixture_refused());
    }
    let Some(registration_guid) = canonical_guid(&entry.key) else {
        return Err(fixture_refused());
    };
    let Some(base_path) = entry.base_path.as_deref() else {
        return Err(fixture_refused());
    };
    let Some(base_key) = drive_key(base_path) else {
        return Err(fixture_refused());
    };
    let Some(runner_key) = drive_key(&runner_temp.to_string_lossy()) else {
        return Err(fixture_refused());
    };
    // Compare on the canonical drive key so a trailing separator in the
    // runner temp or in the registered BasePath is the same exact directory.
    let expected_key = if runner_key.ends_with('\\') {
        format!(
            "{runner_key}alloto-wsl2-work-{}\\distro",
            suffix.to_ascii_lowercase()
        )
    } else {
        format!(
            "{runner_key}\\alloto-wsl2-work-{}\\distro",
            suffix.to_ascii_lowercase()
        )
    };
    if base_key != expected_key {
        return Err(fixture_refused());
    }
    let workspace = runner_temp.join(format!("alloto-wsl2-work-{suffix}"));
    Ok(Some(FixtureScope {
        workspace,
        distro: name.to_owned(),
        registration_key: entry.key.clone(),
        registration_guid,
    }))
}

/// Whether a canonical path the OS returned names `expected` (exactly on Unix;
/// on Windows after stripping the verbatim `\\?\` prefix and folding case).
fn same_canonical(expected: &Path, canonical: &Path) -> bool {
    #[cfg(windows)]
    {
        let text = canonical.to_string_lossy();
        let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
        match (drive_key(stripped), drive_key(&expected.to_string_lossy())) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        canonical == expected
    }
}

/// Prove the fixture workspace and its registered install directory on the
/// filesystem: the workspace is the exact direct child of the canonical runner
/// temporary directory, is its own canonical path (no link or junction in its
/// spelling), is owner-only private with no foreign write, and `distro` below
/// it is a real canonical directory (no reparse escape). Nothing is created or
/// chmodded here.
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
pub(crate) fn prove_workspace(scope: &FixtureScope, runner_temp: &Path) -> Result<(), Issue> {
    let Some(suffix) = fixture_distro_suffix(&scope.distro) else {
        return Err(fixture_refused());
    };
    let workspace = runner_temp.join(format!("alloto-wsl2-work-{suffix}"));
    if workspace != scope.workspace {
        return Err(fixture_refused());
    }
    let canonical_runner = std::fs::canonicalize(runner_temp).map_err(|_| fixture_refused())?;
    if !same_canonical(runner_temp, &canonical_runner) {
        return Err(fixture_refused());
    }
    let canonical_workspace = std::fs::canonicalize(&workspace).map_err(|_| fixture_refused())?;
    if !same_canonical(&workspace, &canonical_workspace) {
        return Err(fixture_refused());
    }
    let Some(parent) = canonical_workspace.parent() else {
        return Err(fixture_refused());
    };
    if !same_canonical(runner_temp, parent) {
        return Err(fixture_refused());
    }
    super::fsops::verify_private_directory(&workspace)?;
    let base = workspace.join("distro");
    let canonical_base = std::fs::canonicalize(&base).map_err(|_| fixture_refused())?;
    if !same_canonical(&base, &canonical_base) {
        return Err(fixture_refused());
    }
    let metadata = std::fs::symlink_metadata(&base).map_err(|_| fixture_refused())?;
    if !metadata.is_dir() || metadata.is_symlink() {
        return Err(fixture_refused());
    }
    Ok(())
}

/// Hosted fixture scope for raw registry entries: requires the validated
/// Windows hosted root, the uniquely named V2 fixture registration with its
/// exact GUID and `BasePath`, and the proven private fixture workspace. Never
/// runs `wsl.exe` or opens a share.
#[cfg(feature = "test-endpoint")]
pub(crate) fn hosted_fixture_scope(
    entries: &[crate::install::WslRegistryEntry],
) -> Result<Option<FixtureScope>, Issue> {
    let root = super::hosted::HostedRoot::validate()?;
    if root.platform() != super::paths::Platform::Windows {
        return Err(fixture_refused());
    }
    let Some(scope) = scope_from_registry(entries, root.runner_temp())? else {
        return Ok(None);
    };
    prove_workspace(&scope, root.runner_temp())?;
    Ok(Some(scope))
}

#[cfg(feature = "test-endpoint")]
fn hosted_registry_entries() -> Result<Vec<crate::install::WslRegistryEntry>, Issue> {
    crate::install::wsl_registry_entries().map_err(|_| unavailable())
}

/// Hosted `test-endpoint` preflight for one explicit named WSL target before
/// any standard input, model request, `wsl.exe` or share access. Only the
/// unique registered fixture distribution in its proven workspace is accepted;
/// registry or filesystem failures fail closed with fixed messages.
#[cfg(feature = "test-endpoint")]
pub(crate) fn hosted_fixture_preflight(distro: &str) -> Result<(), Issue> {
    let entries = hosted_registry_entries()?;
    let scope = hosted_fixture_scope(&entries)?;
    match scope {
        Some(scope) if scope.distro == distro => Ok(()),
        Some(_) => Err(Issue::new(
            ErrorCode::InvalidConfig,
            "The WSL distribution is not the registered hosted fixture distribution; nothing was changed.",
        )),
        None => Err(fixture_not_registered()),
    }
}

/// Hosted explicit-action world. The order is the trust gate:
///
/// 1. the hosted root and the unique fixture registration/GUID/BasePath/
///    workspace are proven (no shell, no share);
/// 2. only the named fixture distribution is probed/bootstrapped;
/// 3. the fresh probe must report the fixture's non-root Linux home, the root
///    and registration are re-proven unchanged, and the fresh distribution
///    identity must equal that exact registration;
/// 4. the bound world then holds that scope for every read, rename, chmod and
///    undo inside the transaction.
#[cfg(feature = "test-endpoint")]
fn hosted_explicit_world(distro: &str) -> Result<(BoundWorld, WslDistro), Issue> {
    let root = super::hosted::HostedRoot::validate()?;
    if root.platform() != super::paths::Platform::Windows {
        return Err(fixture_refused());
    }
    let before =
        hosted_fixture_scope(&hosted_registry_entries()?)?.ok_or_else(fixture_not_registered)?;
    if before.distro != distro {
        return Err(fixture_not_registered());
    }
    // Probe/bootstraps only the already proven unique fixture registration
    // through the action-only probe. It never runs the process-wide discovery
    // monitor, so no last-seen cache is written outside the hosted state.
    let registered =
        crate::wsl::RegisteredDistro::new(before.registration_key.clone(), before.distro.clone())
            .ok_or_else(fixture_refused)?;
    let action = crate::wsl::action::probe_registered(
        distro,
        std::slice::from_ref(&registered),
        &crate::wsl::ProcessRunner,
    )
    .map_err(action_issue)?;
    if action.probe.home != FIXTURE_HOME || action.probe.home_resolved != FIXTURE_HOME {
        return Err(fixture_refused());
    }
    let world = WindowsWslWorld::from_action_probe(action)?;
    let fresh = world.distro(distro, true)?;
    root.verify()?;
    let after =
        hosted_fixture_scope(&hosted_registry_entries()?)?.ok_or_else(fixture_not_registered)?;
    if after != before {
        return Err(fixture_refused());
    }
    if fresh.name != after.distro
        || canonical_guid(&fresh.registration_guid).as_deref()
            != Some(after.registration_guid.as_str())
        || fresh.home != FIXTURE_HOME
    {
        return Err(fixture_refused());
    }
    let native_home = root.home().to_path_buf();
    let native_state = root.core_state().to_path_buf();
    let native_platform = root.platform();
    Ok((
        BoundWorld {
            inner: world,
            scope: after,
            native_home,
            native_state,
            native_platform,
        },
        fresh,
    ))
}

/// The explicit-action world of a hosted `test-endpoint` build, bound to the
/// one proven fixture scope for the whole transaction. Every distribution and
/// physical location is checked against that scope before the inner transport
/// is called: only the fixture distribution's share spelling and local drive
/// paths that stay canonically inside the private fixture workspace are
/// allowed. Any other distribution, share host, drive path or workspace escape
/// fails closed with `unsafe_path` before the transport opens anything.
#[cfg(feature = "test-endpoint")]
pub(crate) struct BoundWorld {
    inner: WindowsWslWorld,
    scope: FixtureScope,
    native_home: PathBuf,
    native_state: PathBuf,
    native_platform: super::paths::Platform,
}

#[cfg(feature = "test-endpoint")]
impl BoundWorld {
    fn authorize_distro(&self, distro: &WslDistro) -> Result<(), Issue> {
        if distro.name != self.scope.distro
            || canonical_guid(&distro.registration_guid).as_deref()
                != Some(self.scope.registration_guid.as_str())
            || distro.home != FIXTURE_HOME
        {
            return Err(fixture_refused());
        }
        Ok(())
    }

    fn authorize_physical(&self, physical: &str) -> Result<(), Issue> {
        if let Some(rest) = physical
            .strip_prefix(r"\\wsl.localhost\")
            .or_else(|| physical.strip_prefix(r"\\wsl$\"))
        {
            let Some((host, tail)) = rest.split_once('\\') else {
                return Err(fixture_refused());
            };
            if !host.eq_ignore_ascii_case(&self.scope.distro)
                || tail.is_empty()
                || !valid_host_path(physical)
            {
                return Err(fixture_refused());
            }
            return Ok(());
        }
        let Some(path_key) = drive_key(physical) else {
            return Err(fixture_refused());
        };
        let Some(root_key) = drive_key(&self.scope.workspace.to_string_lossy()) else {
            return Err(fixture_refused());
        };
        if !key_strictly_within(&root_key, &path_key) {
            return Err(fixture_refused());
        }
        prove_drive_inside_workspace(&self.scope.workspace, physical)
    }

    fn authorize_location(&self, distro: &WslDistro, location: &WslLocation) -> Result<(), Issue> {
        self.authorize_distro(distro)?;
        if location.backend == WslBackendKind::WindowsDrive {
            if !valid_host_path(&location.physical) {
                return Err(fixture_refused());
            }
        } else if !location.physical.starts_with(r"\\wsl.localhost\")
            && !location.physical.starts_with(r"\\wsl$\")
        {
            return Err(fixture_refused());
        }
        self.authorize_physical(&location.physical)
    }

    fn authorize_object(&self, distro: &WslDistro, path: &str) -> Result<(), Issue> {
        self.authorize_distro(distro)?;
        if !valid_host_path(path) {
            return Err(fixture_refused());
        }
        self.authorize_physical(path)
    }
}

/// The local drive path must resolve (through its deepest existing ancestor)
/// to a real location strictly inside the canonical fixture workspace. A
/// junction or link that leaves the workspace fails closed. Drive paths only
/// exist on Windows.
#[cfg(all(feature = "test-endpoint", windows))]
fn prove_drive_inside_workspace(workspace: &Path, physical: &str) -> Result<(), Issue> {
    let root_canonical = std::fs::canonicalize(workspace).map_err(|_| fixture_refused())?;
    let text = root_canonical.to_string_lossy();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let root_key = drive_key(stripped).ok_or_else(fixture_refused)?;
    let mut candidate = Some(Path::new(physical));
    while let Some(path) = candidate {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let canonical = std::fs::canonicalize(path).map_err(|_| fixture_refused())?;
                let canonical_text = canonical.to_string_lossy();
                let canonical_stripped = canonical_text
                    .strip_prefix(r"\\?\")
                    .unwrap_or(&canonical_text);
                let key = drive_key(canonical_stripped).ok_or_else(fixture_refused)?;
                if !(key == root_key || key_strictly_within(&root_key, &key)) {
                    return Err(fixture_refused());
                }
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                candidate = path.parent();
            }
            Err(_) => return Err(fixture_refused()),
        }
    }
    Err(fixture_refused())
}

#[cfg(all(feature = "test-endpoint", not(windows)))]
fn prove_drive_inside_workspace(_workspace: &Path, _physical: &str) -> Result<(), Issue> {
    Err(fixture_refused())
}

#[cfg(feature = "test-endpoint")]
impl WslWorld for BoundWorld {
    fn distro(&self, name: &str, action_may_start: bool) -> Result<WslDistro, Issue> {
        if name != self.scope.distro {
            return Err(fixture_refused());
        }
        let distro = self.inner.distro(name, action_may_start)?;
        self.authorize_distro(&distro)?;
        Ok(distro)
    }

    fn logical_of_view(&self, distro: &WslDistro, view: &Path) -> Result<String, Issue> {
        self.authorize_distro(distro)?;
        self.inner.logical_of_view(distro, view)
    }

    fn cached_distro(&self, name: &str) -> Option<WslDistro> {
        if name != self.scope.distro {
            return None;
        }
        self.inner
            .cached_distro(name)
            .filter(|distro| self.authorize_distro(distro).is_ok())
    }

    fn location(
        &self,
        distro: &WslDistro,
        physical: &str,
        backend: WslBackendKind,
    ) -> Result<WslLocation, Issue> {
        self.authorize_distro(distro)?;
        self.authorize_physical(physical)?;
        let location = self.inner.location(distro, physical, backend)?;
        self.authorize_location(distro, &location)?;
        Ok(location)
    }

    fn resolve(&self, distro: &WslDistro, logical: &str) -> Result<WslLocation, Issue> {
        self.authorize_distro(distro)?;
        let location = self.inner.resolve(distro, logical)?;
        if location.logical != logical {
            return Err(fixture_refused());
        }
        self.authorize_location(distro, &location)?;
        Ok(location)
    }

    fn parents(&self, distro: &WslDistro, location: &WslLocation) -> Result<Vec<WslDirId>, Issue> {
        self.authorize_location(distro, location)?;
        self.inner.parents(distro, location)
    }

    fn stat(&self, distro: &WslDistro, location: &WslLocation) -> Result<Option<WslStat>, Issue> {
        self.authorize_location(distro, location)?;
        self.inner.stat(distro, location)
    }

    fn probe_logical_leaf(
        &self,
        distro: &WslDistro,
        logical: &str,
    ) -> Result<Option<ProbeKind>, Issue> {
        self.authorize_distro(distro)?;
        // The explicit leaf probe is scoped to one canonical logical path
        // inside the fixture user's verified home; anything else is refused
        // before the production transport is called.
        if !valid_logical(logical) || !logical.starts_with(&format!("{FIXTURE_HOME}/")) {
            return Err(fixture_refused());
        }
        self.inner.probe_logical_leaf(distro, logical)
    }

    fn goose_custom_providers(
        &self,
        distro: &WslDistro,
    ) -> Result<Option<GooseProvidersListing>, Issue> {
        self.authorize_distro(distro)?;
        // The only folder this query may enumerate is the fixed Goose provider
        // folder under the proven fixture home.
        let expected = format!("{FIXTURE_HOME}/.config/goose/custom_providers");
        match super::fsops::goose_custom_providers_logical_dir(distro) {
            Ok(logical) if logical == expected => {}
            _ => return Err(fixture_refused()),
        }
        self.inner.goose_custom_providers(distro)
    }

    fn grok_system_requirements(&self, distro: &WslDistro) -> Result<Option<Vec<u8>>, Issue> {
        self.authorize_distro(distro)?;
        // The fixed reserved system policy path is never redirected.
        if super::fsops::GROK_SYSTEM_REQUIREMENTS_PATH != "/etc/grok/requirements.toml" {
            return Err(fixture_refused());
        }
        self.inner.grok_system_requirements(distro)
    }

    fn antigravity_admin_settings_present(&self, distro: &WslDistro) -> Result<bool, Issue> {
        self.authorize_distro(distro)?;
        if super::fsops::ANTIGRAVITY_ADMIN_SETTINGS_PATH != "/etc/antigravity/admin_settings.json" {
            return Err(fixture_refused());
        }
        self.inner.antigravity_admin_settings_present(distro)
    }

    fn antigravity_gateway_env_presence(
        &self,
        distro: &WslDistro,
    ) -> Result<AntigravityGatewayEnvPresence, Issue> {
        self.authorize_distro(distro)?;
        self.inner.antigravity_gateway_env_presence(distro)
    }

    fn create_stage(
        &self,
        distro: &WslDistro,
        target: &WslLocation,
        name: &str,
    ) -> Result<WslStat, Issue> {
        self.authorize_location(distro, target)?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('\\')
            || name.contains('/')
            || name.contains('\0')
        {
            return Err(fixture_refused());
        }
        self.inner.create_stage(distro, target, name)
    }

    fn fill_stage(
        &self,
        distro: &WslDistro,
        stage: &WslObjectRef,
        bytes: &[u8],
    ) -> Result<WslStat, Issue> {
        self.authorize_object(distro, &stage.path)?;
        self.inner.fill_stage(distro, stage, bytes)
    }

    fn read(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<Vec<u8>, Issue> {
        self.authorize_location(distro, location)?;
        self.inner.read(distro, location, expected)
    }

    fn rename_no_replace(
        &self,
        distro: &WslDistro,
        from: &WslLocation,
        to: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        self.authorize_location(distro, from)?;
        self.authorize_location(distro, to)?;
        self.inner.rename_no_replace(distro, from, to, expected)
    }

    fn remove_if_match(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        self.authorize_location(distro, location)?;
        self.inner.remove_if_match(distro, location, expected)
    }

    fn remove_retained(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        hash: ContentHash,
    ) -> Result<(), Issue> {
        self.authorize_location(distro, location)?;
        self.inner.remove_retained(distro, location, expected, hash)
    }

    fn chmod_owner_only(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<WslStat, Issue> {
        self.authorize_location(distro, location)?;
        self.inner.chmod_owner_only(distro, location, expected)
    }

    fn can_restore_mode(&self, mode: u32) -> bool {
        self.inner.can_restore_mode(mode)
    }

    fn chmod_mode(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        mode: u32,
    ) -> Result<WslStat, Issue> {
        self.authorize_location(distro, location)?;
        self.inner.chmod_mode(distro, location, expected, mode)
    }

    fn sync_parent(&self, distro: &WslDistro, location: &WslLocation) -> Result<(), Issue> {
        self.authorize_location(distro, location)?;
        self.inner.sync_parent(distro, location)
    }

    fn host_key(&self, location: &WslLocation) -> String {
        self.inner.host_key(location)
    }

    fn native_key(&self, path: &Path) -> Option<String> {
        self.inner.native_key(path)
    }

    fn native_collision_keys(&self, path: &Path) -> Result<Vec<String>, Issue> {
        let roots = [self.native_home.clone(), self.native_state.clone()];
        super::paths::ensure_safe_path(&roots, path)?;
        self.inner.native_collision_keys(path)
    }

    fn host_collision_keys(&self, location: &WslLocation) -> Result<Vec<String>, Issue> {
        if location.backend == WslBackendKind::WindowsDrive {
            let path = Path::new(&location.physical);
            super::paths::ensure_safe_path(std::slice::from_ref(&self.scope.workspace), path)?;
        }
        self.inner.host_collision_keys(location)
    }

    fn protected_native_paths(&self) -> Result<Vec<PathBuf>, Issue> {
        protected_native_paths_for(
            &self.native_home,
            &self.native_state,
            self.native_platform,
            true,
        )
    }
}

/// One operation-scoped recorder around the adapter read backend. It records
/// every byte/existence read the planner performs for this transaction so the
/// transaction owner can prove the planning read set is unchanged immediately
/// before the first publish. Reads that cannot be proven fail closed in the
/// inner backend and are never recorded as an absence.
pub(crate) struct RecordingReads<'a> {
    inner: &'a dyn AdapterReads,
    files: RefCell<BTreeMap<PathBuf, Option<String>>>,
    probes: RefCell<BTreeMap<PathBuf, Option<ProbeKind>>>,
    goose: RefCell<BTreeMap<PathBuf, Option<GooseProvidersListing>>>,
    grok_system: RefCell<BTreeMap<PathBuf, Option<String>>>,
    admin: RefCell<BTreeMap<PathBuf, bool>>,
    gateway_env: RefCell<Option<AntigravityGatewayEnvPresence>>,
}

impl<'a> RecordingReads<'a> {
    pub(crate) fn new(inner: &'a dyn AdapterReads) -> Self {
        Self {
            inner,
            files: RefCell::new(BTreeMap::new()),
            probes: RefCell::new(BTreeMap::new()),
            goose: RefCell::new(BTreeMap::new()),
            grok_system: RefCell::new(BTreeMap::new()),
            admin: RefCell::new(BTreeMap::new()),
            gateway_env: RefCell::new(None),
        }
    }

    /// Re-run every recorded planning read through the same backend and require
    /// the exact same existence and bytes. Any change, or any read that can no
    /// longer be proven, fails with `Conflict` before any publish.
    pub(crate) fn revalidate(&self) -> Result<(), Issue> {
        self.revalidate_with_fresh_goose_dir(None)
    }

    /// Like [`Self::revalidate`], with the exact owned fresh-provider-folder
    /// exception: a Goose planning proof that proved the provider folder
    /// absent may see the folder created before publication only when the
    /// caller supplies the exact directory key and verified parent identity
    /// (`WslFileBinding::parents` last id) of the owned stage that created it,
    /// and the folder now contains no `.json` entries at all.
    pub(crate) fn revalidate_with_fresh_goose_dir(
        &self,
        fresh_goose_dir: Option<(&Path, &str)>,
    ) -> Result<(), Issue> {
        let changed = |path: &Path| {
            Issue::new(
                ErrorCode::Conflict,
                "A WSL file changed after Alloto read it; nothing was changed.",
            )
            .at_path(path.display().to_string())
        };
        for (path, recorded) in self.files.borrow().iter() {
            let current = match self.inner.read_captured(path)? {
                Some(capture) => Some(hash_hex(&capture.bytes)),
                None => None,
            };
            if current != *recorded {
                return Err(changed(path));
            }
        }
        for (path, recorded) in self.probes.borrow().iter() {
            let current = self.inner.probe(path)?;
            if current != *recorded {
                return Err(changed(path));
            }
        }
        for (dir, recorded) in self.goose.borrow().iter() {
            let current = self.inner.goose_custom_providers(dir)?;
            let same = match (recorded, &current) {
                (Some(recorded), Some(current)) => recorded == current,
                (None, None) => true,
                (None, Some(current)) => {
                    current.entries.is_empty()
                        && fresh_goose_dir.is_some_and(|(path, directory_id)| {
                            path == dir && current.directory_id == directory_id
                        })
                }
                (Some(_), None) => false,
            };
            if !same {
                return Err(changed(dir));
            }
        }
        for (path, recorded) in self.grok_system.borrow().iter() {
            let current = self
                .inner
                .grok_system_requirements(path)?
                .map(|bytes| hash_hex(&bytes));
            if current != *recorded {
                return Err(changed(path));
            }
        }
        for (path, recorded) in self.admin.borrow().iter() {
            let current = self.inner.antigravity_admin_settings_present(path)?;
            if current != *recorded {
                return Err(changed(path));
            }
        }
        if let Some(recorded) = *self.gateway_env.borrow()
            && self.inner.antigravity_gateway_env_presence()? != recorded
        {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "A WSL Antigravity gateway environment changed after Alloto read it; nothing was changed.",
            ));
        }
        Ok(())
    }
}

impl AdapterReads for RecordingReads<'_> {
    fn read_captured(&self, path: &Path) -> Result<Option<ViewCapture>, Issue> {
        let capture = self.inner.read_captured(path)?;
        let recorded = capture.as_ref().map(|captured| hash_hex(&captured.bytes));
        self.files.borrow_mut().insert(path.to_path_buf(), recorded);
        Ok(capture)
    }

    fn probe(&self, path: &Path) -> Result<Option<ProbeKind>, Issue> {
        let kind = self.inner.probe(path)?;
        self.probes.borrow_mut().insert(path.to_path_buf(), kind);
        Ok(kind)
    }

    fn list_files(&self, dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue> {
        self.inner.list_files(dir)
    }

    fn goose_custom_providers(&self, dir: &Path) -> Result<Option<GooseProvidersListing>, Issue> {
        let listing = self.inner.goose_custom_providers(dir)?;
        self.goose
            .borrow_mut()
            .insert(dir.to_path_buf(), listing.clone());
        Ok(listing)
    }

    fn grok_system_requirements(&self, path: &Path) -> Result<Option<Vec<u8>>, Issue> {
        let bytes = self.inner.grok_system_requirements(path)?;
        let digest = bytes.as_ref().map(|bytes| hash_hex(bytes));
        self.grok_system
            .borrow_mut()
            .insert(path.to_path_buf(), digest);
        Ok(bytes)
    }

    fn antigravity_admin_settings_present(&self, path: &Path) -> Result<bool, Issue> {
        let present = self.inner.antigravity_admin_settings_present(path)?;
        self.admin.borrow_mut().insert(path.to_path_buf(), present);
        Ok(present)
    }

    fn antigravity_gateway_env_presence(&self) -> Result<AntigravityGatewayEnvPresence, Issue> {
        let presence = self.inner.antigravity_gateway_env_presence()?;
        *self.gateway_env.borrow_mut() = Some(presence);
        Ok(presence)
    }
}

#[allow(unused_imports)]
pub(crate) use txn::{
    configure_world, configure_world_checked, recover_pending_world, restore_world, status_rows,
    undo_world,
};

#[cfg(test)]
mod fixture_policy_tests {
    use super::*;
    use crate::install::WslRegistryEntry;

    const GUID_BRACED: &str = "{0F1E2D3C-4B5A-6978-8A9B-0C1D2E3F4A5B}";
    const GUID_CANONICAL: &str = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b";
    const RUNNER: &str = r"D:\a\_temp";
    const NAME: &str = "alloto-wsl2-Ab12cd";
    const BASE: &str = r"D:\a\_temp\alloto-wsl2-work-Ab12cd\distro";

    fn entry(key: &str, name: &str, version: u32, base: &str) -> WslRegistryEntry {
        WslRegistryEntry {
            key: key.to_owned(),
            name: Some(name.to_owned()),
            version: Some(version),
            base_path: Some(base.to_owned()),
        }
    }

    fn valid() -> WslRegistryEntry {
        entry(GUID_BRACED, NAME, 2, BASE)
    }

    #[test]
    fn this_build_reports_a_transport_only_where_it_is_compiled() {
        assert!(transport_available());
    }

    #[test]
    fn fixture_distro_names_are_the_unique_disposable_shape() {
        assert_eq!(fixture_distro_suffix(NAME), Some("Ab12cd"));
        for bad in [
            "",
            "Ubuntu",
            "alloto-wsl2-",
            "alloto-wsl2-Ab12c",
            "alloto-wsl2-Ab12cde",
            "alloto-wsl2-Ab12c!",
            "alloto-wsl2-Ab12-d",
            "alloto-wsl2-work-Ab12cd",
            "alloto-wsl2-Ab12cd/evil",
            "-alloto-wsl2-Ab12cd",
        ] {
            assert!(fixture_distro_suffix(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn drive_keys_normalize_local_paths_and_refuse_other_spellings() {
        assert_eq!(drive_key(RUNNER).as_deref(), Some(r"D:\a\_temp"));
        assert_eq!(drive_key("d:/a/_temp/").as_deref(), Some(r"D:\a\_temp"));
        assert_eq!(drive_key("D:\\").as_deref(), Some(r"D:\"));
        assert_eq!(
            drive_key(BASE).as_deref(),
            Some(r"D:\a\_temp\alloto-wsl2-work-ab12cd\distro")
        );
        for bad in [
            "",
            r"\\server\share\distro",
            r"\\?\D:\a\_temp\distro",
            r"\\.\DISK\distro",
            r"D:a\_temp\distro",
            r"D:\a\..\_temp\distro",
            r"D:\a\.\_temp\distro",
            r"D:\a\\_temp\distro",
            r"D:\a\b:c\distro",
            "relative/distro",
        ] {
            assert!(drive_key(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn strictly_within_refuses_the_root_itself_and_prefix_siblings() {
        let root = drive_key(r"D:\a\_temp\alloto-wsl2-work-Ab12cd").unwrap();
        let inside =
            drive_key(r"D:\a\_temp\alloto-wsl2-work-Ab12cd\symlink\claude-real\settings.json")
                .unwrap();
        let sibling = drive_key(r"D:\a\_temp\alloto-wsl2-work-Ab12cdX\settings.json").unwrap();
        let outside = drive_key(r"D:\a\_temp\other\settings.json").unwrap();
        assert!(key_strictly_within(&root, &inside));
        assert!(!key_strictly_within(&root, &root));
        assert!(!key_strictly_within(&root, &sibling));
        assert!(!key_strictly_within(&root, &outside));
        let drive_root = drive_key("D:\\").unwrap();
        assert!(key_strictly_within(&drive_root, &outside));
    }

    #[test]
    fn fixture_scope_binds_the_unique_v2_registration_and_exact_base_path() {
        assert_eq!(scope_from_registry(&[], Path::new(RUNNER)).unwrap(), None);
        let scope = scope_from_registry(&[valid()], Path::new(RUNNER))
            .expect("valid fixture scope")
            .expect("one registration");
        assert_eq!(scope.distro, NAME);
        assert_eq!(scope.registration_guid, GUID_CANONICAL);
        assert_eq!(scope.registration_key, GUID_BRACED);
        assert_eq!(
            drive_key(&scope.workspace.to_string_lossy()).as_deref(),
            Some(r"D:\a\_temp\alloto-wsl2-work-ab12cd")
        );

        // Trailing separator, forward slashes and a lower-case drive letter
        // are the same exact local path.
        for equivalent in [
            r"D:\a\_temp\alloto-wsl2-work-Ab12cd\distro\\",
            "d:/a/_temp/alloto-wsl2-work-Ab12cd/distro/",
        ] {
            let scope = scope_from_registry(
                &[entry(GUID_BRACED, NAME, 2, equivalent)],
                Path::new(RUNNER),
            )
            .expect("equivalent spelling")
            .expect("one registration");
            assert_eq!(scope.distro, NAME);
        }
        let trailing_runner = scope_from_registry(&[valid()], Path::new(r"D:\a\_temp\"))
            .expect("trailing runner separator")
            .expect("one registration");
        assert_eq!(trailing_runner.distro, NAME);

        // A second registration of any kind breaks uniqueness.
        let other = entry(
            "{11111111-2222-3333-4444-555555555555}",
            "Ubuntu",
            2,
            r"C:\Users\x\Ubuntu",
        );
        assert!(scope_from_registry(&[valid(), other], Path::new(RUNNER)).is_err());

        // Only an exact named V2 fixture registration with a canonical GUID.
        for bad in [
            entry(GUID_BRACED, "Ubuntu", 2, BASE),
            entry(GUID_BRACED, "Ubuntu-24.04", 2, BASE),
            entry(GUID_BRACED, "alloto-wsl2-Ab12cdx", 2, BASE),
            entry(GUID_BRACED, NAME, 1, BASE),
            entry(GUID_BRACED, NAME, 3, BASE),
            entry("not-a-guid", NAME, 2, BASE),
            entry(GUID_BRACED, NAME, 2, r"C:\Users\x\distro"),
            entry(
                GUID_BRACED,
                NAME,
                2,
                r"D:\a\_temp\alloto-wsl2-work-Zz99zz\distro",
            ),
            entry(GUID_BRACED, NAME, 2, r"D:\a\_temp\alloto-wsl2-work-Ab12cd"),
            entry(
                GUID_BRACED,
                NAME,
                2,
                r"D:\a\_temp\alloto-wsl2-work-Ab12cd\distro\child",
            ),
            entry(GUID_BRACED, NAME, 2, r"D:\a\_temp\other\distro"),
            entry(GUID_BRACED, NAME, 2, r"\\server\share\distro"),
            entry(
                GUID_BRACED,
                NAME,
                2,
                r"\\?\D:\a\_temp\alloto-wsl2-work-Ab12cd\distro",
            ),
            entry(
                GUID_BRACED,
                NAME,
                2,
                r"D:\a\..\_temp\alloto-wsl2-work-Ab12cd\distro",
            ),
            entry(GUID_BRACED, NAME, 2, ""),
        ] {
            assert!(
                scope_from_registry(std::slice::from_ref(&bad), Path::new(RUNNER)).is_err(),
                "{bad:?}"
            );
        }
        let mut missing_base = valid();
        missing_base.base_path = None;
        assert!(scope_from_registry(&[missing_base], Path::new(RUNNER)).is_err());
        let mut missing_name = valid();
        missing_name.name = None;
        assert!(scope_from_registry(&[missing_name], Path::new(RUNNER)).is_err());
        let mut missing_version = valid();
        missing_version.version = None;
        assert!(scope_from_registry(&[missing_version], Path::new(RUNNER)).is_err());
    }

    /// The canonical scratch path as the runner spells it: without the
    /// verbatim prefix that Windows adds.
    fn canonical_runner(scratch: &tempfile::TempDir) -> PathBuf {
        let path = scratch.path().canonicalize().expect("canonical runner");
        let text = path.to_string_lossy();
        PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
    }

    fn layout_scope(runner: &Path) -> (FixtureScope, PathBuf) {
        let workspace = runner.join("alloto-wsl2-work-Ab12cd");
        super::super::fsops::ensure_private_dirs(&workspace).expect("owner-only fixture workspace");
        let distro = workspace.join("distro");
        std::fs::create_dir(&distro).expect("create fixture distro dir");
        let scope = FixtureScope {
            workspace: workspace.clone(),
            distro: NAME.to_owned(),
            registration_key: GUID_BRACED.to_owned(),
            registration_guid: GUID_CANONICAL.to_owned(),
        };
        (scope, workspace)
    }

    #[test]
    fn workspace_proof_requires_the_private_canonical_fixture_layout() {
        let temp = tempfile::tempdir().expect("scratch");
        let runner = canonical_runner(&temp);
        let (scope, workspace) = layout_scope(&runner);
        prove_workspace(&scope, &runner).expect("complete private fixture proves");

        // The registered distro directory must exist as a real directory.
        let distro = workspace.join("distro");
        std::fs::remove_dir(&distro).expect("remove distro dir");
        assert!(prove_workspace(&scope, &runner).is_err());
        std::fs::create_dir(&distro).expect("restore distro dir");
        prove_workspace(&scope, &runner).expect("restored fixture proves");

        // A scope for another suffix can never reuse this workspace.
        let mut wrong = scope.clone();
        wrong.distro = "alloto-wsl2-Zz99zz".to_owned();
        assert!(prove_workspace(&wrong, &runner).is_err());

        // A workspace outside the proven runner temp is refused.
        let elsewhere = tempfile::tempdir().expect("other scratch");
        let other_runner = canonical_runner(&elsewhere);
        assert!(prove_workspace(&scope, &other_runner).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn workspace_proof_refuses_foreign_writable_or_linked_workspace_and_install_dir() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::tempdir().expect("scratch");
        let runner = canonical_runner(&temp);
        let (scope, workspace) = layout_scope(&runner);

        // A group/other-writable workspace is not the private fixture root.
        std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o777))
            .expect("make workspace foreign-writable");
        assert!(prove_workspace(&scope, &runner).is_err());
        std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700))
            .expect("restore owner-only workspace");
        prove_workspace(&scope, &runner).expect("restored workspace proves");

        // A linked install directory that leaves the workspace fails closed.
        let distro = workspace.join("distro");
        std::fs::remove_dir(&distro).expect("remove distro dir");
        let outside = runner.join("outside");
        std::fs::create_dir(&outside).expect("create outside dir");
        symlink(&outside, &distro).expect("link the install dir");
        assert!(prove_workspace(&scope, &runner).is_err());
        std::fs::remove_file(&distro).expect("remove link");
        std::fs::create_dir(&distro).expect("restore distro dir");
        prove_workspace(&scope, &runner).expect("restored install dir proves");
    }

    #[cfg(feature = "test-endpoint")]
    fn bound(scope: FixtureScope) -> BoundWorld {
        BoundWorld {
            inner: WindowsWslWorld::new(),
            scope,
            native_home: PathBuf::from(r"C:\Users\fixture"),
            native_state: PathBuf::from(r"C:\fixture-state"),
            native_platform: crate::setup::paths::Platform::Windows,
        }
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn bound_fixture_world_only_allows_the_registered_fixture_share_and_workspace() {
        let scope = scope_from_registry(&[valid()], Path::new(RUNNER))
            .expect("scope")
            .expect("registration");
        let world = bound(scope);

        let distro = WslDistro {
            name: NAME.to_owned(),
            registration_guid: GUID_CANONICAL.to_owned(),
            home: FIXTURE_HOME.to_owned(),
        };
        assert!(world.authorize_distro(&distro).is_ok());
        for bad in [
            WslDistro {
                name: "Ubuntu".to_owned(),
                ..distro.clone()
            },
            WslDistro {
                registration_guid: "11111111-2222-3333-4444-555555555555".to_owned(),
                ..distro.clone()
            },
            WslDistro {
                home: "/root".to_owned(),
                ..distro.clone()
            },
        ] {
            assert!(world.authorize_distro(&bad).is_err(), "{bad:?}");
        }

        // The fixture distribution's own share is allowed; any other host or
        // spelling is refused before the transport is called.
        let user = &FIXTURE_HOME["/home/".len()..];
        let share = format!(r"\\wsl.localhost\{NAME}\home\{user}\.claude\settings.json");
        let legacy = format!(r"\\wsl$\{NAME}\home\{user}\.codex\config.toml");
        assert!(world.authorize_physical(&share).is_ok(), "{share}");
        assert!(world.authorize_physical(&legacy).is_ok(), "{legacy}");
        for bad in [
            r"\\wsl.localhost\Ubuntu\home\x\settings.json".to_owned(),
            format!(r"\\wsl.localhost\{NAME}\home\x\..\settings.json"),
            r"C:\Users\x\.claude\settings.json".to_owned(),
            r"D:\a\_temp\alloto-wsl2-work-Ab12cd\symlink\claude-real\settings.json".to_owned(),
            r"D:\a\_temp\other\settings.json".to_owned(),
            r"\\server\share\settings.json".to_owned(),
        ] {
            assert!(world.authorize_physical(&bad).is_err(), "must refuse {bad}");
        }
        // A drive path inside the authorized workspace is only accepted when
        // its canonical filesystem proof exists (Windows); elsewhere the bound
        // world fails closed.
        let inside = r"D:\a\_temp\alloto-wsl2-work-Ab12cd\symlink\claude-real\settings.json";
        #[cfg(not(windows))]
        assert!(world.authorize_physical(inside).is_err());
        #[cfg(windows)]
        {
            let _ = inside;
        }
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn bound_fixture_world_scopes_the_logical_leaf_probe_before_the_transport() {
        let scope = scope_from_registry(&[valid()], Path::new(RUNNER))
            .expect("scope")
            .expect("registration");
        let world = bound(scope);
        let distro = WslDistro {
            name: NAME.to_owned(),
            registration_guid: GUID_CANONICAL.to_owned(),
            home: FIXTURE_HOME.to_owned(),
        };
        let leaf = format!("{FIXTURE_HOME}/.openclaw/openclaw.json");
        // Another distribution identity, a non-canonical path and a path
        // outside the fixture home are refused before the transport is called.
        let wrong = WslDistro {
            name: "Ubuntu".to_owned(),
            ..distro.clone()
        };
        assert!(world.probe_logical_leaf(&wrong, &leaf).is_err());
        assert_eq!(
            world
                .probe_logical_leaf(&distro, &format!("{leaf}/"))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            world
                .probe_logical_leaf(&distro, "/etc/openclaw/openclaw.json")
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        // In scope the bound world delegates to the production transport; the
        // unpaired inner world refuses on every platform without a host read.
        assert_eq!(
            world.probe_logical_leaf(&distro, &leaf).unwrap_err().code,
            ErrorCode::UnsupportedReplace
        );
    }
}
