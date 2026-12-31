//! Private per-target records, immutable baselines, and the durable journal.
//!
//! Records contain path names and SHA-256 hashes only. They never contain an
//! API key, credential bytes, or a rendered client configuration. For each
//! managed configuration field Alloto records only a one-way hash of the value
//! it applied, which lets undo prove the field is still ours and revert it
//! without ever storing the user's key. Baseline copies are kept read-only
//! under the private state directory.

use std::fs;
#[cfg(not(windows))]
use std::fs::OpenOptions;
#[cfg(not(windows))]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::fsops::{self, ContentHash, FileIdentity};
use super::paths::TargetContext;
use super::types::{ErrorCode, Issue};

static MUTATION_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The document format that owns a file's managed fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedFormat {
    /// No field-level data; only whole-file restoration is safe.
    #[default]
    None,
    Jsonc,
    Toml,
    /// A source-spliced block YAML document whose managed paths are compared
    /// field by field. Untouched bytes and comments survive.
    Yaml,
    /// The whole file is Alloto's. The client may rewrite it, and undo
    /// deletes it whatever it holds by then.
    Own,
    /// Claude Desktop's list of connections. Alloto's part is its entry and
    /// the choice of that entry; the managed fields only name the entry.
    ProfileList,
    /// OpenCode's configuration. Alloto's part is its provider, told by its
    /// address, and a default model that belongs to that provider.
    OpenCode,
    /// OpenClaw's JSON5 configuration. Alloto's part is its provider, told by
    /// its address, the default model, and the allow-list entry it added.
    OpenClaw,
    /// CodeBuddy's `models.json` entries and command-line `settings.json`
    /// model, told apart by which managed field a file carries.
    CodeBuddy,
    /// WorkBuddy's `models.json` entries, in either edition folder.
    WorkBuddy,
    /// pi's `models.json` provider and `settings.json` default provider and
    /// model, told apart by which managed field a file carries.
    Pi,
    /// Qwen Code's `settings.json` provider groups, environment key, default
    /// model and auth selection.
    QwenCode,
    /// Copilot CLI's `providers.json` providers and models plus its
    /// `settings.json` default model.
    CopilotCli,
    /// Antigravity's gateway and model list, in either its shared desktop/CLI
    /// file or the older desktop-only settings file.
    Antigravity,
    /// Zed's `settings.json` provider and agent default model. Its API key is
    /// never part of the file and is never touched.
    Zed,
    /// Kimi Code's `config.toml` provider tables, model tables and default
    /// model.
    KimiCode,
    /// Grok Build's `config.toml` model tables and default model.
    GrokBuild,
    /// Hermes Agent's `config.yaml` provider and `model` selection, and its
    /// `.env` key line, told apart by which managed field a file carries.
    HermesAgent,
    /// omp's `models.yml` provider and `config.yml` default model role.
    Omp,
    /// Goose's `config.yaml` provider selection and model.
    Goose,
    /// ZCode's one provider rule in `provider_config.json`, proven as a whole
    /// entry by a receipt. It is never edited field by field.
    ZCode,
}

/// One configuration field Alloto wrote. `path` is an adapter-defined locator
/// (`env.ANTHROPIC_BASE_URL`, `model`) and `value_hash` is a one-way hash of
/// the applied string. A record never contains the value itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedField {
    pub path: String,
    pub value_hash: String,
}

impl ManagedField {
    /// A key Alloto removed, whose original value undo puts back while the key
    /// is still absent. Its hash is not any configuration value's hash.
    pub(crate) fn removed(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            value_hash: managed_removed_value_hash(),
        }
    }

    pub(crate) fn is_removed(&self) -> bool {
        self.value_hash == managed_removed_value_hash()
    }

    pub(crate) fn is_valid(&self) -> bool {
        !self.path.is_empty()
            && self.path.len() <= 128
            && !self.path.starts_with('.')
            && !self.path.ends_with('.')
            && !self.path.contains("..")
            && self
                .path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            && ContentHash::parse(&self.value_hash).is_some()
    }
}

/// The exact managed-field rule shared by the executor's pre-mutation guard
/// and `Record` validation: at most sixteen distinct, well-formed fields for any
/// format that records them, and none at all for `None`.
pub(crate) fn managed_fields_valid(format: ManagedFormat, managed: &[ManagedField]) -> bool {
    if format == ManagedFormat::None {
        return managed.is_empty();
    }
    if managed.is_empty() || managed.len() > 16 {
        return false;
    }
    let mut paths = std::collections::HashSet::new();
    managed
        .iter()
        .all(|field| field.is_valid() && paths.insert(field.path.as_str()))
}

/// Hash a managed value. The domain prefix keeps this digest from ever being
/// confused with a file hash.
pub fn managed_value_hash(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"alloto-managed-value-v1\0");
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The recorded state of a managed field Alloto removed. Domain-separated from
/// [`managed_value_hash`] so no configuration string can share its digest.
pub(crate) fn managed_removed_value_hash() -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(b"alloto-managed-removed-state-v1\0");
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Ownership of entries in one Buddy models.json, relative to its undo baseline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuddyOwnership {
    pub version: u8,
    pub entries: Vec<BuddyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuddyEntry {
    pub id_hash: String,
    pub entry_hash: String,
    pub added_available: bool,
}

impl BuddyOwnership {
    pub fn get(&self, id: &str) -> Option<&BuddyEntry> {
        let hash = managed_value_hash(id);
        let index = self
            .entries
            .binary_search_by(|entry| entry.id_hash.cmp(&hash))
            .ok()?;
        Some(&self.entries[index])
    }

    pub fn seal(&self, applied: ContentHash) -> String {
        let manifest = serde_json::to_string(self).expect("only digests, flags and a version");
        managed_value_hash(&format!("buddy-ownership\0{}\0{manifest}", applied.hex()))
    }
}

/// Version, full lowercase digests, and strict ordering (which also makes the
/// entry keys unique) shared by every entry receipt container.
fn receipt_entries_wellformed(ownership: &BuddyOwnership) -> bool {
    ownership.version == 1
        && ownership.entries.iter().all(|entry| {
            ContentHash::parse(&entry.id_hash).is_some()
                && ContentHash::parse(&entry.entry_hash).is_some()
                && !entry.id_hash.bytes().any(|b| b.is_ascii_uppercase())
                && !entry.entry_hash.bytes().any(|b| b.is_ascii_uppercase())
        })
        && ownership
            .entries
            .windows(2)
            .all(|pair| pair[0].id_hash < pair[1].id_hash)
}

/// A receipt-bearing configure record is bound to that client's one
/// configuration file and must carry a well-formed receipt with no added
/// available-model flag. The adapter's own validator then checks its seal and
/// required managed fields.
fn receipt_ownership_valid(record: &Record, file: &FileRecord, path: &Path) -> Option<bool> {
    let file_name = path.file_name();
    match (record.client_id.as_str(), file.managed_format) {
        ("qwen-code", ManagedFormat::QwenCode) => Some(
            file_name.is_some_and(|name| name == "settings.json")
                && receipt_well_formed(record, file)
                && super::adapters::qwen::ownership_record_valid(
                    file.buddy_ownership.as_ref().expect("checked"),
                    &file.managed,
                    file.after(),
                ),
        ),
        ("grok-build", ManagedFormat::GrokBuild) => Some(
            file_name.is_some_and(|name| name == "config.toml")
                && receipt_well_formed(record, file)
                && super::adapters::grok::ownership_record_valid(
                    file.buddy_ownership.as_ref().expect("checked"),
                    &file.managed,
                    file.after(),
                ),
        ),
        ("kimi-code", ManagedFormat::KimiCode) => Some(
            file_name.is_some_and(|name| name == "config.toml")
                && receipt_well_formed(record, file)
                && super::adapters::kimi::ownership_record_valid(
                    file.buddy_ownership.as_ref().expect("checked"),
                    &file.managed,
                    file.after(),
                ),
        ),
        ("zcode", ManagedFormat::ZCode) => Some(
            file_name.is_some_and(|name| name == "provider_config.json")
                && receipt_well_formed(record, file)
                && super::adapters::zcode::ownership_record_valid(
                    file.buddy_ownership.as_ref().expect("checked"),
                    &file.managed,
                    file.after(),
                ),
        ),
        _ => None,
    }
}

fn receipt_well_formed(record: &Record, file: &FileRecord) -> bool {
    record.operation == "configure"
        && file.buddy_ownership.as_ref().is_some_and(|ownership| {
            receipt_entries_wellformed(ownership)
                && ownership.entries.iter().all(|entry| !entry.added_available)
        })
}

fn buddy_ownership_valid(record: &Record, file: &FileRecord, path: &Path) -> bool {
    // Qwen Code, Grok Build, Kimi Code and ZCode never write without their
    // per-entry receipt: a configure record for the client's file must prove
    // every entry through the adapter's seal, and an undo record carries no
    // receipt or managed fields.
    if matches!(
        record.client_id.as_str(),
        "qwen-code" | "grok-build" | "kimi-code" | "zcode"
    ) {
        return match record.operation.as_str() {
            "configure" => receipt_ownership_valid(record, file, path).unwrap_or(false),
            _ => {
                file.buddy_ownership.is_none()
                    && file.managed_format == ManagedFormat::None
                    && file.managed.is_empty()
            }
        };
    }
    let is_buddy_format = matches!(
        (record.client_id.as_str(), file.managed_format),
        ("codebuddy", ManagedFormat::CodeBuddy) | ("workbuddy", ManagedFormat::WorkBuddy)
    );
    let is_buddy_models = record.operation == "configure"
        && path.file_name().is_some_and(|name| name == "models.json")
        && matches!(record.client_id.as_str(), "codebuddy" | "workbuddy");
    match &file.buddy_ownership {
        Some(ownership) => {
            is_buddy_models
                && is_buddy_format
                && receipt_entries_wellformed(ownership)
                && matches!(file.managed.as_slice(), [field] if field.path == "models"
                && file.after().is_some_and(|hash| ownership.seal(hash) == field.value_hash))
        }
        // Legacy URL/fingerprint records are readable, but never prove
        // ownership of individual entries.
        None => {
            !is_buddy_models
                || (is_buddy_format && !file.managed.iter().any(|field| field.path == "models"))
        }
    }
}

/// Goose's provider JSON is wholly owned with no managed fields, while its
/// `config.yaml` carries the complete per-layout proof. A configure record must
/// use exactly those two shapes for the two files; undo records stay generic.
fn goose_file_valid(record: &Record, file: &FileRecord, path: &Path) -> bool {
    if record.client_id.as_str() != "goose" || record.operation != "configure" {
        return true;
    }
    match path.file_name().and_then(|name| name.to_str()) {
        Some("config.yaml") => {
            file.managed_format == ManagedFormat::Goose
                && super::adapters::goose::managed_proof_valid(&file.managed)
        }
        Some("alloto.json") => {
            file.managed_format == ManagedFormat::None && file.managed.is_empty()
        }
        _ => false,
    }
}

/// Re-prove an applied Qwen Code record's manifest against the exact bytes on
/// disk before recovery or success trusts it.
fn verify_applied_receipt(file: &FileRecord) -> Result<(), Issue> {
    match file.managed_format {
        ManagedFormat::QwenCode
        | ManagedFormat::GrokBuild
        | ManagedFormat::KimiCode
        | ManagedFormat::Goose
        | ManagedFormat::ZCode => {}
        _ => return Ok(()),
    }
    let Some(bytes) = fsops::read_optional(&file.path())? else {
        return Err(recovery());
    };
    let checked = match file.managed_format {
        ManagedFormat::QwenCode => super::adapters::qwen::validate_file_applied(&bytes, file),
        ManagedFormat::GrokBuild => super::adapters::grok::validate_file_applied(&bytes, file),
        ManagedFormat::KimiCode => super::adapters::kimi::validate_file_applied(&bytes, file),
        ManagedFormat::Goose => super::adapters::goose::validate_file_applied(&bytes, file),
        ManagedFormat::ZCode => super::adapters::zcode::validate_file_applied(&bytes, file),
        _ => unreachable!("checked above"),
    };
    checked.map_err(|_| Issue::code(ErrorCode::RecoveryRequired).at_path(file.path.clone()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub private: bool,
    pub existed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_hash: Option<String>,
    /// The post-write hash this record expects. For an undo record this is the
    /// restored baseline hash; `None` means the file must be absent unless
    /// `after_identity` is present.
    pub after_hash: Option<String>,
    /// Sensitive files (the API-key `auth.json`) are verified by filesystem
    /// identity only. Their contents are never read or hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_identity: Option<serde_json::Value>,
    /// State immediately before this mutation, used to roll a partial or
    /// failed transaction back without reading a later file state.
    #[serde(default)]
    pub rollback_existed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_backup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_identity: Option<serde_json::Value>,
    /// This path is Codex's opaque credential and must never be opened, read
    /// or hashed by generic recovery, even before an identity exists.
    #[serde(default)]
    pub credential: bool,
    /// The client path itself was absent before this transaction. This is
    /// distinct from whether an immutable baseline copy exists.
    #[serde(default)]
    pub source_absent: bool,
    /// Object identity of the exact source inode captured with its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_identity: Option<serde_json::Value>,
    /// The empty stage reserved before any key-bearing bytes were written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_identity: Option<serde_json::Value>,
    /// Empty owner-only stage reserved for a crash-resumable rollback. It is
    /// filled only if rollback is needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_stage_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_stage_identity: Option<serde_json::Value>,
    /// Pinned chain from the filesystem root to the file's parent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<fsops::DirectoryIdentity>,
    /// Identity of the immutable baseline copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_identity: Option<serde_json::Value>,
    /// Identity of the rollback copy for a non-opaque file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_backup_identity: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// V2 only: exact mode of the immutable pre-Alloto baseline, captured from
    /// the descriptor whose bytes and identity were recorded. It never changes
    /// across a reconfigure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_mode: Option<u32>,
    /// V2 only: exact mode immediately before this transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_mode: Option<u32>,
    /// V2 only: mode a rollback must restore (the immediate pre-mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_mode: Option<u32>,
    /// V2 only: exact mode this transaction published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_mode: Option<u32>,
    /// V2 only: pinned chain of the private rollback directory holding this
    /// file's forward and reverse displacements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub displacement_parents: Vec<fsops::DirectoryIdentity>,
    #[serde(default)]
    pub managed_format: ManagedFormat,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed: Vec<ManagedField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buddy_ownership: Option<BuddyOwnership>,
}

impl FileRecord {
    pub fn after(&self) -> Option<ContentHash> {
        self.after_hash.as_deref().and_then(ContentHash::parse)
    }

    pub fn before(&self) -> Option<ContentHash> {
        self.before_hash.as_deref().and_then(ContentHash::parse)
    }

    pub fn after_identity(&self) -> Option<FileIdentity> {
        self.after_identity
            .as_ref()
            .and_then(FileIdentity::from_json)
    }

    pub fn expects_absent(&self) -> bool {
        !self.existed && self.after_hash.is_none() && self.after_identity.is_none()
    }

    pub fn rollback_backup_path(&self) -> Option<PathBuf> {
        self.rollback_backup.as_ref().map(PathBuf::from)
    }

    pub fn rollback_hash_value(&self) -> Option<ContentHash> {
        self.rollback_hash.as_deref().and_then(ContentHash::parse)
    }

    pub fn rollback_identity_value(&self) -> Option<FileIdentity> {
        self.rollback_identity
            .as_ref()
            .and_then(FileIdentity::from_json)
    }

    pub fn before_identity_value(&self) -> Option<fsops::ObjectIdentity> {
        self.before_identity
            .as_ref()
            .and_then(fsops::ObjectIdentity::from_json)
    }

    pub fn stage_identity_value(&self) -> Option<fsops::ObjectIdentity> {
        self.stage_identity
            .as_ref()
            .and_then(fsops::ObjectIdentity::from_json)
    }

    pub fn stage_path_path(&self) -> Option<PathBuf> {
        self.stage_path.as_ref().map(PathBuf::from)
    }

    pub fn restore_stage_path_path(&self) -> Option<PathBuf> {
        self.restore_stage_path.as_ref().map(PathBuf::from)
    }

    pub fn restore_stage_identity_value(&self) -> Option<fsops::ObjectIdentity> {
        self.restore_stage_identity
            .as_ref()
            .and_then(fsops::ObjectIdentity::from_json)
    }

    pub fn backup_identity_value(&self) -> Option<fsops::ObjectIdentity> {
        self.backup_identity
            .as_ref()
            .and_then(fsops::ObjectIdentity::from_json)
    }

    pub fn rollback_backup_identity_value(&self) -> Option<fsops::ObjectIdentity> {
        self.rollback_backup_identity
            .as_ref()
            .and_then(fsops::ObjectIdentity::from_json)
    }

    pub fn path(&self) -> PathBuf {
        PathBuf::from(&self.path)
    }

    pub fn backup_path(&self) -> Option<PathBuf> {
        self.backup.as_ref().map(PathBuf::from)
    }

    fn baseline_matches(&self) -> Result<bool, Issue> {
        match (
            self.backup_path(),
            self.backup_identity_value(),
            self.before(),
        ) {
            (Some(path), Some(identity), Some(hash)) => {
                fsops::verify_identity_and_hash(&path, identity, hash)
            }
            _ => Err(recovery()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpaqueRecord {
    pub path: String,
    pub backup: String,
    pub identity: serde_json::Value,
    #[serde(default)]
    pub restored: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<fsops::DirectoryIdentity>,
    /// V2 only: pinned chain of the private rollback directory that retains the
    /// official credential.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_parents: Vec<fsops::DirectoryIdentity>,
}

impl OpaqueRecord {
    pub fn identity(&self) -> Option<FileIdentity> {
        FileIdentity::from_json(&self.identity)
    }

    pub fn path(&self) -> PathBuf {
        PathBuf::from(&self.path)
    }

    pub fn backup_path(&self) -> PathBuf {
        PathBuf::from(&self.backup)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Record {
    pub schema_version: u32,
    pub target_key: String,
    pub client_id: String,
    pub scope: String,
    pub mutation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_of: Option<String>,
    pub operation: String,
    pub status: String,
    /// Durable transaction phase. An empty phase is a legacy record whose
    /// identity proof cannot be trusted; it is recovery-only.
    #[serde(default)]
    pub phase: String,
    pub created_at: u128,
    /// V2 only: the private `backups/<target>/<mutation>/rollback` directory
    /// that holds this transaction's forward, reverse and auth displacements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_dir: Option<String>,
    pub files: Vec<FileRecord>,
    #[serde(default)]
    pub opaque: Vec<OpaqueRecord>,
    /// WSL-only binding. Native records never carry one; a WSL record always
    /// does. It is part of every journal line and the applied record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl: Option<super::wsl::WslRecordBinding>,
}

impl Record {
    pub fn is_applied(&self) -> bool {
        self.operation == "configure" && self.status == "applied" && self.phase == "applied"
    }

    pub fn is_v2(&self) -> bool {
        self.schema_version >= 2
    }

    pub fn displaced_path(&self, file: &FileRecord) -> PathBuf {
        self.displacement_sibling(file, "forward")
    }

    fn rollback_displaced_path(&self, file: &FileRecord) -> PathBuf {
        self.displacement_sibling(file, "reverse")
    }

    fn displacement_sibling(&self, file: &FileRecord, role: &str) -> PathBuf {
        if let Some(directory) = &self.rollback_dir {
            let index = self
                .files
                .iter()
                .position(|candidate| candidate.path == file.path)
                .unwrap_or(0);
            return PathBuf::from(directory).join(format!("{role}-{index}"));
        }
        let path = file.path();
        let name = path.file_name().expect("validated target path");
        let phase = if role == "forward" {
            "forward"
        } else {
            "rollback"
        };
        path.with_file_name(format!(
            ".alloto-displaced-{}-{phase}-{}",
            self.mutation_id,
            name.to_string_lossy()
        ))
    }

    /// The pinned chain that contains this file's displacement. V1 records used
    /// a sibling beside the client file; v2 records use the private rollback
    /// directory chain captured with the transaction.
    pub(crate) fn displacement_parents<'a>(
        &'a self,
        file: &'a FileRecord,
    ) -> &'a [fsops::DirectoryIdentity] {
        if self.is_v2() {
            &file.displacement_parents
        } else {
            &file.parents
        }
    }

    pub(crate) fn opaque_backup_parents<'a>(
        &'a self,
        opaque: &'a OpaqueRecord,
    ) -> &'a [fsops::DirectoryIdentity] {
        if self.is_v2() {
            &opaque.backup_parents
        } else {
            &opaque.parents
        }
    }

    /// Whether this very transaction moved the official sign-in aside. Later
    /// writes only carry its backup forward.
    fn moved_aside_here(&self, opaque: &OpaqueRecord) -> bool {
        !self.is_v2()
            || self.rollback_dir.as_deref().is_some_and(|directory| {
                opaque.backup_path().parent() == Some(Path::new(directory))
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalLine {
    mutation_id: String,
    target_key: String,
    phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    record: Option<Record>,
}

pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(state_root: &Path) -> Self {
        Self {
            root: state_root.to_path_buf(),
        }
    }

    pub fn for_context(context: &TargetContext) -> Self {
        Self::new(&context.state_root)
    }

    pub fn validate_record(&self, context: &TargetContext, record: &Record) -> Result<(), Issue> {
        if record.wsl.is_some() || record.scope.starts_with("wsl:") {
            return self.validate_wsl_record(context, record);
        }
        if !matches!(record.schema_version, 1 | 2)
            || record.target_key != context.key()
            || context.state_root != self.root
            || record.client_id != context.client.as_str()
            || record.scope != context.scope.as_string()
            || !valid_id(&record.mutation_id)
            || !matches!(record.operation.as_str(), "configure" | "undo")
            || (record.operation == "undo" && !record.undo_of.as_deref().is_some_and(valid_id))
            || (record.operation == "configure" && record.undo_of.is_some())
            // An undo has nothing to write once the user removed every file.
            || (record.files.is_empty() && record.operation != "undo")
            || !(record.is_applied()
                || record.status == "pending"
                    && matches!(record.phase.as_str(), "staged" | "written"))
        {
            return Err(recovery());
        }
        if record.is_v2() {
            let Some(directory) = record.rollback_dir.as_deref() else {
                return Err(recovery());
            };
            let expected = self
                .backup_dir(&record.target_key, &record.mutation_id)
                .join("rollback");
            if Path::new(directory) != expected {
                return Err(recovery());
            }
            super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &expected)?;
        } else if record.rollback_dir.is_some()
            || record.files.iter().any(|file| {
                file.baseline_mode.is_some()
                    || file.pre_mode.is_some()
                    || file.rollback_mode.is_some()
                    || file.after_mode.is_some()
                    || !file.displacement_parents.is_empty()
            })
            || record
                .opaque
                .iter()
                .any(|opaque| !opaque.backup_parents.is_empty())
        {
            // A v1 record keeps strict sibling semantics; v2 metadata is never
            // grafted onto it during read or recovery.
            return Err(recovery());
        }
        let allowed = super::adapters::potential_paths(context);
        let auth = super::adapters::credential_path(context);
        let roots = context.allowed_roots();
        let hermes_configure =
            record.client_id == "hermes-agent" && record.operation == "configure";
        if record.client_id == "hermes-agent"
            && (!record.opaque.is_empty() || (hermes_configure && record.files.len() != 2))
        {
            return Err(recovery());
        }
        let mut paths = std::collections::HashSet::new();
        for (index, file) in record.files.iter().enumerate() {
            let path = file.path();
            if !allowed.contains(&path)
                || !paths.insert(path.clone())
                || !buddy_ownership_valid(record, file, &path)
                || !goose_file_valid(record, file, &path)
                || (hermes_configure
                    && (!file.private
                        || file.managed_format != ManagedFormat::HermesAgent
                        || !super::adapters::hermes::configure_fields_match(&path, &file.managed)))
            {
                return Err(recovery());
            }
            super::paths::ensure_safe_path(&roots, &path)?;
            if file.credential != (auth.as_ref() == Some(&path)) {
                return Err(recovery());
            }
            let source_existed = !file.source_absent;
            let before_ok = if file.credential {
                file.before_identity.is_none()
            } else if source_existed {
                file.before_identity_value().is_some()
            } else {
                file.before_identity.is_none()
            };
            if file.parents.is_empty()
                || !before_ok
                || (file.backup.is_some() && file.backup_identity_value().is_none())
                || (file.backup.is_none() && file.backup_identity.is_some())
            {
                return Err(recovery());
            }
            let needs_stage = record.operation == "configure" || file.after_hash.is_some();
            if needs_stage {
                let Some(stage) = file.stage_path_path() else {
                    return Err(recovery());
                };
                let Some(stage_name) = stage.file_name().and_then(|name| name.to_str()) else {
                    return Err(recovery());
                };
                if stage.parent() != path.parent()
                    || !valid_stage_name(stage_name, &stage_target_name(&path))
                    || file.stage_identity_value().is_none()
                {
                    return Err(recovery());
                }
                super::paths::ensure_generated_sibling_path(&path, &stage)?;
            } else if file.stage_path.is_some() || file.stage_identity.is_some() {
                return Err(recovery());
            }
            if file.credential || !file.rollback_existed {
                if file.restore_stage_path.is_some() || file.restore_stage_identity.is_some() {
                    return Err(recovery());
                }
            } else {
                let Some(restore) = file.restore_stage_path_path() else {
                    return Err(recovery());
                };
                let expected = self.restore_stage_path(&path, &record.mutation_id, index);
                if !fsops::same_path(&restore, &expected)
                    || file.restore_stage_identity_value().is_none()
                {
                    return Err(recovery());
                }
                super::paths::ensure_generated_sibling_path(&path, &restore)?;
            }
            if auth.as_ref() == Some(&path) {
                let undo = record.operation == "undo";
                let rollback = file.rollback_identity_value();
                // A sign-in carried from an earlier write says nothing about
                // this one: the user may have signed out in between.
                let had_official = !undo
                    && record
                        .opaque
                        .iter()
                        .any(|opaque| opaque.path() == path && record.moved_aside_here(opaque));
                let valid_after = if undo || record.phase == "staged" {
                    file.after_identity.is_none()
                } else {
                    file.after_identity().is_some_and(|after| {
                        file.stage_identity_value()
                            == Some(fsops::ObjectIdentity {
                                device: after.device,
                                inode: after.inode,
                            })
                    })
                };
                if !valid_after
                    || (undo && rollback.is_none())
                    || source_existed != (rollback.is_some() || had_official)
                    || file.rollback_existed != rollback.is_some()
                    || file.rollback_identity.is_some() != rollback.is_some()
                    || file.rollback_backup_identity.is_some()
                    || file.existed
                    || file.backup.is_some()
                    || file.before_hash.is_some()
                    || file.after_hash.is_some()
                    || file.rollback_hash.is_some()
                    || file.managed_format != ManagedFormat::None
                    || !file.managed.is_empty()
                {
                    return Err(recovery());
                }
                let backup = file.rollback_backup_path();
                if rollback.is_some() {
                    if record.is_v2() {
                        // V2 auth roles are validated against the private
                        // rollback directory in `validate_v2_file`.
                    } else {
                        let expected = self.opaque_rollback_path(&path, &record.mutation_id, index);
                        if backup.as_ref() != Some(&expected) {
                            return Err(recovery());
                        }
                        super::paths::ensure_safe_path(&roots, &expected)?;
                    }
                } else if backup.is_some() {
                    return Err(recovery());
                }
            } else {
                if file.after_identity.is_some()
                    || file.rollback_identity.is_some()
                    || source_existed != file.rollback_existed
                    || (record.operation == "undo" && !source_existed)
                    || (file.rollback_existed && file.rollback_backup_identity_value().is_none())
                    || (!file.rollback_existed && file.rollback_backup_identity.is_some())
                    || file.existed != (file.before().is_some() && file.backup.is_some())
                    || file.existed != file.backup.is_some()
                    || file.existed != file.before_hash.is_some()
                    || file.rollback_existed
                        != (file.rollback_hash_value().is_some() && file.rollback_backup.is_some())
                    || file.rollback_existed != file.rollback_backup.is_some()
                    || file.rollback_existed != file.rollback_hash.is_some()
                    || if record.operation == "configure" {
                        file.after().is_none()
                    } else {
                        // An undo record journals the hash of the bytes it
                        // actually wrote (an exact baseline or a field-level
                        // merge), so it is not required to equal `before`.
                        // Only a malformed hash, or restoring to "absent"
                        // for a file that existed, is rejected.
                        (file.after_hash.is_some() && file.after().is_none())
                            || (file.existed && file.after_hash.is_none())
                    }
                {
                    return Err(recovery());
                }
                let managed_valid = if record.operation == "configure" {
                    managed_fields_valid(file.managed_format, &file.managed)
                } else {
                    file.managed_format == ManagedFormat::None && file.managed.is_empty()
                };
                if !managed_valid {
                    return Err(recovery());
                }
                if let Some(backup) = file.backup_path() {
                    let dir = self.backups_dir().join(digest(&record.target_key));
                    let Some(components) = backup
                        .strip_prefix(dir)
                        .ok()
                        .map(|p| p.components().collect::<Vec<_>>())
                    else {
                        return Err(recovery());
                    };
                    if !matches!(components.as_slice(), [std::path::Component::Normal(id), std::path::Component::Normal(kind), std::path::Component::Normal(name)] if id.to_str().is_some_and(valid_id) && *kind == "files" && name.to_str().and_then(|name| name.strip_suffix(".baseline")).is_some_and(|n| n.parse::<usize>().is_ok()))
                    {
                        return Err(recovery());
                    }
                    super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &backup)?;
                }
                if let Some(backup) = file.rollback_backup_path() {
                    if backup
                        != self
                            .backup_dir(&record.target_key, &record.mutation_id)
                            .join("rollback")
                            .join(format!("{index}.rollback"))
                    {
                        return Err(recovery());
                    }
                    super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &backup)?;
                }
            }
            if record.is_v2() {
                self.validate_v2_file(record, file, index, source_existed)?;
            }
        }
        if record.opaque.len() > 1 {
            return Err(recovery());
        }
        for item in &record.opaque {
            let path = item.path();
            let backup = item.backup_path();
            let valid_name = backup
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix(".alloto-opaque-"))
                .and_then(|n| n.strip_suffix("-0-auth.json"))
                .is_some_and(valid_id);
            let v2_valid = if record.is_v2() {
                let name = backup.file_name().and_then(|n| n.to_str());
                name.is_some_and(|name| name.strip_prefix("official-").is_some_and(valid_id))
                    && item.backup_parents.last().is_some_and(|last| {
                        fsops::same_path(
                            Path::new(&last.path),
                            backup.parent().unwrap_or(Path::new("")),
                        )
                    })
                    && backup_components_valid(
                        &self.backups_dir(),
                        &record.target_key,
                        &backup,
                        "official",
                    )
            } else {
                true
            };
            if auth.as_ref() != Some(&path)
                // An undo after signing out has no credential file to take away.
                || (record.operation != "undo" && !paths.contains(&path))
                || item.identity().is_none()
                || item.parents.is_empty()
                || (if record.is_v2() {
                    !v2_valid || item.backup_parents.is_empty()
                } else {
                    backup.parent() != path.parent() || !valid_name
                })
            {
                return Err(recovery());
            }
            if record.is_v2() {
                super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &backup)?;
            } else {
                super::paths::ensure_safe_path(&roots, &backup)?;
            }
        }
        Ok(())
    }

    /// WSL records have their own bound shape and never pass through native
    /// path, parent-chain or rollback-directory validation. Every file is
    /// validated together before any file is trusted.
    fn validate_wsl_record(&self, context: &TargetContext, record: &Record) -> Result<(), Issue> {
        if context.state_root != self.root
            || context.key() != record.target_key
            || record.scope != context.scope.as_string()
            || record.client_id != context.client.as_str()
        {
            return Err(recovery());
        }
        let Some(binding) = &record.wsl else {
            return Err(recovery());
        };
        super::wsl::validate_binding(record, binding, &self.root)?;
        for file in &record.files {
            let path = Path::new(&file.path);
            if !managed_fields_valid(file.managed_format, &file.managed)
                || !buddy_ownership_valid(record, file, path)
                || !goose_file_valid(record, file, path)
            {
                return Err(recovery());
            }
        }
        if record.client_id == "hermes-agent"
            && record.operation == "configure"
            && (record.files.len() != 2
                || record.files.iter().any(|file| {
                    !file.private
                        || file.managed_format != ManagedFormat::HermesAgent
                        || !super::adapters::hermes::configure_fields_match(
                            Path::new(&file.path),
                            &file.managed,
                        )
                }))
        {
            return Err(recovery());
        }
        Ok(())
    }

    /// V2 metadata is versioned and explicit. A missing or inconsistent mode,
    /// a non-private displacement directory, or a mode that could not have
    /// passed retention makes the record recovery-only rather than guessed at.
    fn validate_v2_file(
        &self,
        record: &Record,
        file: &FileRecord,
        index: usize,
        source_existed: bool,
    ) -> Result<(), Issue> {
        let Some(directory) = record.rollback_dir.as_deref() else {
            return Err(recovery());
        };
        let directory = Path::new(directory);
        if file.displacement_parents.is_empty()
            || file
                .displacement_parents
                .last()
                .is_none_or(|last| !fsops::same_path(Path::new(&last.path), directory))
        {
            return Err(recovery());
        }
        for path in [
            record.displaced_path(file),
            record.rollback_displaced_path(file),
        ] {
            if path.parent() != Some(directory) {
                return Err(recovery());
            }
            super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &path)?;
        }
        if file.mode.is_some() {
            return Err(recovery());
        }
        let safe_mode = |mode: u32| mode & 0o022 == 0 && mode & 0o7000 == 0;
        if file.credential {
            if file.baseline_mode.is_some()
                || file.pre_mode.is_some()
                || file.rollback_mode.is_some()
                || file.after_mode.is_some()
            {
                return Err(recovery());
            }
            if let Some(backup) = file.rollback_backup_path() {
                let name = backup.file_name().and_then(|name| name.to_str());
                let valid_role = name.is_some_and(|name| {
                    (name.starts_with("prior-") || name.starts_with("new-"))
                        && name.ends_with(&format!("-{index}"))
                });
                if backup.parent() != Some(directory) || !valid_role {
                    return Err(recovery());
                }
            }
            return Ok(());
        }
        let baseline_ok = match file.baseline_mode {
            Some(mode) => file.existed && safe_mode(mode),
            None => !file.existed,
        };
        let pre_ok = match file.pre_mode {
            Some(mode) => source_existed && safe_mode(mode),
            None => !source_existed,
        };
        if !baseline_ok
            || !pre_ok
            || file.rollback_mode != file.pre_mode
            || file.rollback_mode.is_some_and(|mode| !safe_mode(mode))
            || if record.operation == "configure" {
                file.after_mode != Some(0o600)
            } else {
                file.after_hash.is_some() != file.after_mode.is_some()
                    || file.after_mode.is_some_and(|mode| !safe_mode(mode))
            }
        {
            return Err(recovery());
        }
        Ok(())
    }

    fn targets_dir(&self) -> PathBuf {
        self.root.join("targets")
    }

    fn backups_dir(&self) -> PathBuf {
        self.root.join("backups")
    }

    fn history_dir(&self) -> PathBuf {
        self.root.join("history")
    }

    pub(crate) fn journal_path(&self) -> PathBuf {
        self.root.join("journal.jsonl")
    }

    pub fn ensure_dirs(&self) -> Result<(), Issue> {
        super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &self.journal_path())?;
        for directory in [
            self.root.clone(),
            self.targets_dir(),
            self.backups_dir(),
            self.history_dir(),
            self.root.join("locks"),
        ] {
            super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &directory)?;
            fsops::ensure_private_dirs(&directory)?;
            fsops::protect_directory(&directory);
            // Windows cannot chmod an existing directory. Prove that every
            // state directory is owner-only before a record or journal byte is
            // written; an inherited ACL is refused, never widened or relaxed.
            #[cfg(windows)]
            fsops::verify_private_directory(&directory)?;
        }
        Ok(())
    }

    pub(crate) fn state_root_path(&self) -> &Path {
        &self.root
    }

    pub fn record_path(&self, target_key: &str) -> PathBuf {
        self.targets_dir()
            .join(format!("{}.json", digest(target_key)))
    }

    pub fn load_record(&self, target_key: &str) -> Result<Option<Record>, Issue> {
        let path = self.record_path(target_key);
        let Some(bytes) = fsops::read_optional(&path)? else {
            return Ok(None);
        };
        read_record(&bytes).map(Some).map_err(|error| {
            Issue::new(
                ErrorCode::RecoveryRequired,
                format!("The target record cannot be read: {error}"),
            )
            .at_path(path.display().to_string())
        })
    }

    pub fn list_records(&self) -> Result<Vec<Record>, Issue> {
        let directory = self.targets_dir();
        if !directory.exists() {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        for entry in fs::read_dir(&directory).map_err(|error| Issue::io(&directory, &error))? {
            let entry = entry.map_err(|error| Issue::io(&directory, &error))?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let bytes = fsops::read_private(&path)?;
            let record = read_record(&bytes).map_err(|error| {
                Issue::new(
                    ErrorCode::RecoveryRequired,
                    format!("A target record cannot be read: {error}"),
                )
                .at_path(path.display().to_string())
            })?;
            records.push(record);
        }
        records.sort_by(|left, right| left.target_key.cmp(&right.target_key));
        Ok(records)
    }

    /// Read each target record independently. A record that cannot be read or
    /// parsed is reported in the returned issues while the other records stay
    /// available; only the target directory itself failing to enumerate is a
    /// directory-level error. Display-only callers use this so one damaged
    /// target cannot hide the rest.
    pub fn list_records_collected(&self) -> Result<(Vec<Record>, Vec<Issue>), Issue> {
        let directory = self.targets_dir();
        if !directory.exists() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut records: Vec<Record> = Vec::new();
        let mut issues = Vec::new();
        for entry in fs::read_dir(&directory).map_err(|error| Issue::io(&directory, &error))? {
            let entry = entry.map_err(|error| Issue::io(&directory, &error))?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let parsed = fsops::read_private(&path).and_then(|bytes| {
                read_record(&bytes).map_err(|error| {
                    Issue::new(
                        ErrorCode::RecoveryRequired,
                        format!("A target record cannot be read: {error}"),
                    )
                    .at_path(path.display().to_string())
                })
            });
            match parsed {
                Ok(record) => records.push(record),
                Err(issue) => issues.push(issue),
            }
        }
        records.sort_by(|left, right| left.target_key.cmp(&right.target_key));
        Ok((records, issues))
    }

    /// Read-only list of unfinished journal records (complete lines only). A
    /// torn trailing append is refused like `pending_target_keys`; nothing is
    /// repaired or applied here.
    pub(crate) fn pending_records(&self) -> Result<Vec<Record>, Issue> {
        let path = self.journal_path();
        #[cfg(not(windows))]
        let Some(bytes) = fsops::read_optional(&path)? else {
            return Ok(Vec::new());
        };
        #[cfg(windows)]
        let Some(mut journal) = fsops::PrivateJournal::open_existing(&path, false)? else {
            return Ok(Vec::new());
        };
        #[cfg(windows)]
        let (bytes, _) = journal.read()?;
        let (unfinished, complete) = parse_journal(&bytes).map_err(|()| {
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The setup journal contains an unreadable line.",
            )
            .at_path(path.display().to_string())
        })?;
        if complete < bytes.len() {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The setup journal ends with an incomplete entry; nothing was changed.",
            )
            .at_path(path.display().to_string()));
        }
        Ok(unfinished
            .into_values()
            .filter_map(|line| line.record)
            .collect())
    }

    /// Journal targets with an unfinished mutation. This is a read-only probe:
    /// it never rewrites the journal, finalizes a transaction, or touches a
    /// client file. A caller deciding whether to restore an exact backup uses
    /// it to refuse a target whose state is still in flight.
    ///
    /// A trailing append without its final newline is refused rather than
    /// ignored: another writer may be in the middle of that record, so an
    /// exact restore must not decide the journal is settled. The tail is never
    /// truncated or repaired here; CLI recovery keeps its own path.
    pub fn pending_target_keys(&self) -> Result<std::collections::BTreeSet<String>, Issue> {
        let path = self.journal_path();
        #[cfg(not(windows))]
        let Some(bytes) = fsops::read_optional(&path)? else {
            return Ok(std::collections::BTreeSet::new());
        };
        #[cfg(windows)]
        let Some(mut journal) = fsops::PrivateJournal::open_existing(&path, false)? else {
            return Ok(std::collections::BTreeSet::new());
        };
        #[cfg(windows)]
        let (bytes, _) = journal.read()?;
        let (unfinished, complete) = parse_journal(&bytes).map_err(|()| {
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The setup journal contains an unreadable line.",
            )
            .at_path(path.display().to_string())
        })?;
        if complete < bytes.len() {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The setup journal ends with an incomplete entry; nothing was changed.",
            )
            .at_path(path.display().to_string()));
        }
        Ok(unfinished
            .values()
            .map(|line| line.target_key.clone())
            .collect())
    }

    /// Prove an applied record's immutable baseline and retained official
    /// credential are still exactly the recorded objects. This reads but never
    /// writes. `false` means the record is no longer eligible to list or
    /// restore; an error means the proof itself could not be read.
    pub fn verify_eligible_baseline(&self, record: &Record) -> Result<bool, Issue> {
        for file in &record.files {
            if file.existed && !file.baseline_matches()? {
                return Ok(false);
            }
            // A credential file is verified by its live object identity, never
            // by reading its bytes. If that proof is missing or the object was
            // replaced, the record is no longer eligible to list or restore.
            if file.credential {
                let Some(identity) = file.after_identity() else {
                    return Ok(false);
                };
                if !fsops::verify_pinned_opaque_file(&file.path(), &file.parents, identity)? {
                    return Ok(false);
                }
            }
        }
        for opaque in &record.opaque {
            let Some(identity) = opaque.identity() else {
                return Ok(false);
            };
            if !fsops::verify_retained_opaque_file(
                &opaque.backup_path(),
                record.opaque_backup_parents(opaque),
                identity,
                record.is_v2(),
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn save_record(&self, record: &Record) -> Result<(), Issue> {
        self.ensure_dirs()?;
        let bytes = record_bytes(record)?;
        let path = self.record_path(&record.target_key);
        fsops::replace_locked_state(&path, &bytes, fsops::file_hash(&path)?)
    }

    fn undo_archive_path(&self, undo: &Record) -> PathBuf {
        self.history_dir().join(format!(
            "{}-{}.json",
            digest(&undo.target_key),
            undo.mutation_id
        ))
    }

    fn matches_undo_source(undo: &Record, active: &Record) -> bool {
        active.is_applied()
            && active.operation == "configure"
            && active.target_key == undo.target_key
            && undo.undo_of.as_deref() == Some(active.mutation_id.as_str())
    }

    fn undo_archived(&self, undo: &Record) -> Result<bool, Issue> {
        let Some(bytes) = fsops::read_optional(&self.undo_archive_path(undo))? else {
            return Ok(false);
        };
        let active = read_record(&bytes).map_err(|_| recovery())?;
        if !Self::matches_undo_source(undo, &active)
            || self.load_record(&undo.target_key)?.is_some()
        {
            return Err(recovery());
        }
        Ok(true)
    }

    fn archive_record(&self, undo: &Record) -> Result<(), Issue> {
        fsops::archive_noclobber(
            &self.record_path(&undo.target_key),
            &self.undo_archive_path(undo),
            |bytes| {
                let active: Record = serde_json::from_slice(bytes).map_err(|_| recovery())?;
                Self::matches_undo_source(undo, &active)
                    .then_some(())
                    .ok_or_else(recovery)
            },
        )
    }

    pub fn finish_undo(&self, undo: &Record) -> Result<(), Issue> {
        let credential = credential_path_for(undo);
        verify_undo_terminal(undo, credential.as_deref())?;
        self.archive_record(undo)?;
        verify_undo_terminal(undo, credential.as_deref())?;
        self.journal_commit(&undo.mutation_id, &undo.target_key)
    }

    /// Archive the active record for one already terminal-verified WSL undo.
    /// The archive is no-clobber and only succeeds while the target still
    /// names the exact active generation the undo was planned against.
    pub(crate) fn archive_wsl_undo(&self, undo: &Record) -> Result<(), Issue> {
        if let Some(active) = self.load_record(&undo.target_key)?
            && Self::matches_undo_source(undo, &active)
        {
            self.archive_record(undo)?;
        }
        if !self.undo_archived(undo)? {
            return Err(recovery());
        }
        Ok(())
    }

    pub fn backup_dir(&self, target_key: &str, mutation_id: &str) -> PathBuf {
        self.backups_dir()
            .join(digest(target_key))
            .join(mutation_id)
    }

    /// The owner-only directory that holds every v2 displacement for one
    /// transaction. It is created and protected before any client file moves.
    pub fn prepare_rollback_dir(
        &self,
        target_key: &str,
        mutation_id: &str,
    ) -> Result<PathBuf, Issue> {
        let directory = self.backup_dir(target_key, mutation_id).join("rollback");
        super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &directory)?;
        fsops::ensure_private_dirs(&directory)?;
        // Never chmod an existing directory: prove the exact private state
        // through a pinned descriptor before any displaced file or byte copy
        // is placed here.
        fsops::verify_private_directory(&directory)?;
        Ok(directory)
    }

    /// Deterministic private displacement name for one transaction role.
    pub fn displacement_path(
        &self,
        target_key: &str,
        mutation_id: &str,
        role: &str,
        index: usize,
    ) -> PathBuf {
        self.backup_dir(target_key, mutation_id)
            .join("rollback")
            .join(format!("{role}-{index}"))
    }

    pub fn write_baseline(
        &self,
        target_key: &str,
        mutation_id: &str,
        index: usize,
        bytes: &[u8],
    ) -> Result<PathBuf, Issue> {
        let directory = self.backup_dir(target_key, mutation_id).join("files");
        super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &directory)?;
        let path = directory.join(format!("{index}.baseline"));
        fsops::write_private_bytes(&path, bytes)?;
        Ok(path)
    }

    /// Store the bytes needed to roll back a non-opaque config write.
    pub fn write_rollback(
        &self,
        target_key: &str,
        mutation_id: &str,
        index: usize,
        bytes: &[u8],
    ) -> Result<PathBuf, Issue> {
        let directory = self.prepare_rollback_dir(target_key, mutation_id)?;
        let path = directory.join(format!("{index}.rollback"));
        fsops::write_private_bytes(&path, bytes)?;
        Ok(path)
    }

    /// Keep the move on the source filesystem and leave a name for open handles.
    pub fn opaque_rollback_path(&self, source: &Path, mutation_id: &str, index: usize) -> PathBuf {
        let name = source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "auth.json".to_owned());
        source.with_file_name(format!(".alloto-rollback-{mutation_id}-{index}-{name}"))
    }

    #[allow(dead_code)]
    pub fn opaque_backup_path(&self, source: &Path, mutation_id: &str, index: usize) -> PathBuf {
        let name = source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "auth.json".to_owned());
        source.with_file_name(format!(".alloto-opaque-{mutation_id}-{index}-{name}"))
    }

    /// Durable, deterministic sibling used only to roll this mutation back.
    pub fn restore_stage_path(&self, source: &Path, mutation_id: &str, index: usize) -> PathBuf {
        let name = source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_owned());
        source.with_file_name(format!(".alloto-restore-{mutation_id}-{index}-{name}"))
    }

    pub fn journal_begin(&self, record: &Record) -> Result<(), Issue> {
        self.ensure_dirs()?;
        self.append_journal(&JournalLine {
            mutation_id: record.mutation_id.clone(),
            target_key: record.target_key.clone(),
            phase: "begin".to_owned(),
            record: Some(record.clone()),
        })
    }

    pub fn journal_commit(&self, mutation_id: &str, target_key: &str) -> Result<(), Issue> {
        self.append_journal(&JournalLine {
            mutation_id: mutation_id.to_owned(),
            target_key: target_key.to_owned(),
            phase: "commit".to_owned(),
            record: None,
        })
    }

    pub fn journal_abort(&self, mutation_id: &str, target_key: &str) -> Result<(), Issue> {
        self.append_journal(&JournalLine {
            mutation_id: mutation_id.to_owned(),
            target_key: target_key.to_owned(),
            phase: "abort".to_owned(),
            record: None,
        })
    }

    fn append_journal(&self, line: &JournalLine) -> Result<(), Issue> {
        let bytes = journal_bytes(line)?;
        #[cfg(windows)]
        return fsops::PrivateJournal::open_or_create(&self.journal_path())?.append(&bytes);
        #[cfg(not(windows))]
        {
            super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &self.journal_path())?;
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = options
                .open(self.journal_path())
                .map_err(|error| Issue::io(&self.journal_path(), &error))?;
            file.write_all(&bytes)
                .map_err(|error| Issue::io(&self.journal_path(), &error))?;
            file.sync_all()
                .map_err(|error| Issue::io(&self.journal_path(), &error))?;
            fsops::sync_directory(&self.root)
        }
    }

    #[cfg(not(windows))]
    fn discard_journal_tail(&self, bytes: &[u8], complete: usize) -> Result<(), Issue> {
        fsops::replace_locked_state(
            &self.journal_path(),
            &bytes[..complete],
            Some(fsops::hash_bytes(bytes)),
        )
    }

    /// Finalize demonstrable interrupted writes. Anything ambiguous is
    /// returned for its own target; unrelated targets are still processed.
    /// The caller holds the global setup lock for this state root.
    pub fn recover_target(&self, context: &TargetContext) -> Result<(), Issue> {
        let key = context.key();
        let report = self.recover_internal(Some(&key), |_| Ok(context.clone()))?;
        match report.target_issues.get(&key) {
            Some(issue) => Err(issue.clone()),
            None => Ok(()),
        }
    }

    /// Recover every target that is demonstrable, but do not let an ambiguous
    /// unrelated target block an enumeration-style operation.
    /// The caller holds the global setup lock for this state root.
    pub fn recover_all(
        &self,
        resolve: impl Fn(&Record) -> Result<TargetContext, Issue>,
    ) -> Result<std::collections::BTreeMap<String, Issue>, Issue> {
        Ok(self.recover_internal(None, resolve)?.target_issues)
    }

    fn recover_internal(
        &self,
        target: Option<&str>,
        resolve: impl Fn(&Record) -> Result<TargetContext, Issue>,
    ) -> Result<RecoverReport, Issue> {
        let path = self.journal_path();
        #[cfg(not(windows))]
        let Some(bytes) = fsops::read_optional(&path)? else {
            return Ok(RecoverReport::default());
        };
        #[cfg(windows)]
        let Some(mut journal) = fsops::PrivateJournal::open_existing(&path, true)? else {
            return Ok(RecoverReport::default());
        };
        #[cfg(windows)]
        let (bytes, version) = journal.read()?;
        let (unfinished, complete) = parse_journal(&bytes).map_err(|()| {
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The setup journal contains an unreadable line.",
            )
            .at_path(path.display().to_string())
        })?;
        if complete < bytes.len() {
            // The writer terminates every record with a newline before it
            // touches a client file, so the bytes after the last newline are a
            // torn append that cannot describe committed work. Drop exactly
            // those bytes so later appends start on a record boundary. A
            // complete but ambiguous entry is never rewritten: it is reported
            // per target below.
            #[cfg(not(windows))]
            self.discard_journal_tail(&bytes, complete)?;
            #[cfg(windows)]
            journal.discard_tail(version, complete)?;
        }
        let mut report = RecoverReport::default();
        for (mutation_id, event) in unfinished {
            if target.is_some_and(|target| event.target_key != target) {
                continue;
            }
            let Some(record) = event.record else {
                report.global = Some(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "An interrupted mutation has no recorded intent.",
                ));
                continue;
            };
            let outcome = (|| {
                if record.mutation_id != mutation_id
                    || record.target_key != event.target_key
                    || record.status != "pending"
                {
                    return Err(recovery());
                }
                if record.scope.starts_with("wsl:") {
                    // WSL recovery needs its world/binding proof and only runs
                    // from an explicit WSL action; generic recovery never
                    // starts a distribution or touches its files.
                    return Err(Issue::new(
                        ErrorCode::RecoveryRequired,
                        "A WSL change is pending; use an explicit WSL Replace or Undo to recover it.",
                    ));
                }
                let context = resolve(&record)?;
                self.validate_record(&context, &record)?;
                // Every recovery path that may touch a client's files holds
                // that client's own writer locks first.
                let _client_locks = super::adapters::lock_client(&context)?;
                let credential = super::adapters::credential_path(&context);
                // An archived active record proves undo completed, even if a client
                // subsequently changed a file before we could append the commit line.
                if record.operation == "undo"
                    && valid_id(&record.mutation_id)
                    && self.undo_archived(&record)?
                {
                    if record.phase != "written" {
                        return Err(recovery());
                    }
                    // An archived active record proves undo completed. Re-prove the full
                    // terminal file and official-auth state; a later edit or a
                    // missing auth proof leaves the journal pending instead of
                    // appending a commit.
                    verify_undo_terminal(&record, credential.as_deref())?;
                    if !hermes_recovery_pair(&context, &record)? {
                        return Err(recovery());
                    }
                    sync_record_parents(&record)?;
                    fsops::sync_directory(&self.targets_dir())?;
                    fsops::sync_directory(&self.history_dir())?;
                    return Ok(true);
                }
                if record.operation == "configure"
                    && let Some(active) = self.load_record(&record.target_key)?
                    && active.mutation_id == record.mutation_id
                {
                    self.validate_record(&context, &active)?;
                    if !active.is_applied() || record.phase != "written" {
                        return Err(recovery());
                    }
                    // A saved configure record is not trusted alone: re-prove
                    // every final file and retained official auth.
                    verify_configure_terminal(&active, credential.as_deref())?;
                    if !hermes_recovery_pair(&context, &active)? {
                        return Err(recovery());
                    }
                    sync_record_parents(&record)?;
                    fsops::sync_directory(&self.targets_dir())?;
                    return Ok(true);
                }
                // A native recovery write must not race an active or pending
                // WSL authority for the same physical path. The global setup
                // lock for this state root is held by the caller.
                let native_paths: Vec<PathBuf> = record
                    .files
                    .iter()
                    .map(|file| PathBuf::from(&file.path))
                    .chain(record.opaque.iter().map(|item| PathBuf::from(&item.path)))
                    .collect();
                super::wsl::check_native_paths_against_wsl(self, &native_paths, &context)?;
                self.try_finalize(&context, &record, credential.as_deref())
            })();
            match outcome {
                Ok(committed) => {
                    let line = JournalLine {
                        mutation_id,
                        target_key: event.target_key,
                        phase: if committed { "commit" } else { "abort" }.to_owned(),
                        record: None,
                    };
                    #[cfg(not(windows))]
                    self.append_journal(&line)?;
                    #[cfg(windows)]
                    journal.append(&journal_bytes(&line)?)?;
                }
                Err(issue) => {
                    report
                        .target_issues
                        .entry(event.target_key)
                        .or_insert(issue);
                }
            }
        }
        if let Some(issue) = report.global {
            return Err(issue);
        }
        Ok(report)
    }

    fn try_finalize(
        &self,
        context: &TargetContext,
        record: &Record,
        credential: Option<&Path>,
    ) -> Result<bool, Issue> {
        // A record journaled only as "staged" may have empty stage files but
        // no proof that its bytes reached the destination. Roll it back. A
        // legacy record without any phase is already rejected by validation.
        if record.phase == "staged" {
            rollback_record(record, credential)?;
            return Ok(false);
        }
        for file in &record.files {
            if file.parents.is_empty() {
                return Err(recovery());
            }
            fsops::verify_parent_chain(&file.parents)?;
            if record.is_v2() {
                fsops::verify_private_parent_chain(&file.displacement_parents)?;
            }
        }
        for opaque in &record.opaque {
            if record.is_v2() {
                fsops::verify_parent_chain(&opaque.backup_parents)?;
            }
        }
        if record.operation == "undo"
            && !self
                .load_record(&record.target_key)?
                .is_some_and(|active| Self::matches_undo_source(record, &active))
        {
            return Err(recovery());
        }
        // Re-prove a fully published Hermes pair before even repairing modes.
        // Partial publications follow the existing identity/hash-verified rollback.
        let pair_terminal = hermes_recovery_pair(context, record)?;
        let mut all_after = true;
        for file in &record.files {
            if record.is_v2()
                && !is_credential_for(file, credential)
                && let (Some(identity), Some(hash), Some(mode)) =
                    (file.stage_identity_value(), file.after(), file.after_mode)
                && matches!(
                    fsops::read_pinned_verified(&file.path(), &file.parents)?,
                    Some((current, current_hash))
                        if current == identity && current_hash == hash
                )
            {
                // Bytes and inode may already be committed when a crash landed
                // between publication and the mode application. Repair only
                // that missing mode; a changed object is left for rollback.
                fsops::ensure_verified_file_mode(
                    &file.path(),
                    &file.parents,
                    identity,
                    hash,
                    mode,
                )?;
            }
            all_after &= file_matches_after(record, file, credential)?;
        }
        // Non-credential files already at their terminal state must not be
        // rolled back because only the official-auth proof failed. Leave the
        // record pending for a later safe retry instead.
        let protected = client_files_terminal(record, credential)?;
        if all_after || protected {
            if !pair_terminal {
                return Err(recovery());
            }
            // Client files are already at the terminal state. From here on
            // any failure leaves the record pending: rolling back would
            // discard committed bytes or a later user edit.
            sync_record_parents(record)?;
            if record.operation == "configure" {
                verify_configure_terminal(record, credential)?;
                let mut applied = record.clone();
                applied.status = "applied".to_owned();
                applied.phase = "applied".to_owned();
                self.save_record(&applied)?;
                verify_configure_terminal(&applied, credential)?;
            } else {
                restore_official_auth(record)?;
                verify_undo_terminal(record, credential)?;
                self.archive_record(record)?;
                verify_undo_terminal(record, credential)?;
            }
            return Ok(true);
        }
        rollback_record(record, credential)?;
        Ok(false)
    }
}

/// A terminal Hermes recovery can only credit the exact journaled bytes and
/// missing siblings. This does not reinterpret a partial transaction's rollback.
fn hermes_recovery_pair(context: &TargetContext, record: &Record) -> Result<bool, Issue> {
    if record.client_id != "hermes-agent" {
        return Ok(true);
    }
    let paths = super::adapters::projected_pair_paths(context).ok_or_else(recovery)?;
    let mut bytes = [None, None];
    let mut files = [None, None];
    let mut terminal = true;
    for (index, path) in paths.iter().enumerate() {
        let Some(file) = record
            .files
            .iter()
            .find(|file| Path::new(&file.path) == path)
        else {
            // Undo omits a sibling the user already removed. A new file
            // there is not part of the journal's projection.
            super::paths::ensure_safe_path(&context.allowed_roots(), path)?;
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                _ => return Err(recovery().at_path(path.display().to_string())),
            }
        };
        files[index] = Some(file);
        let pinned = fsops::read_pinned_verified(path, &file.parents)?;
        if file.expects_absent() {
            terminal &= pinned.is_none();
        } else if let (Some((identity, hash)), Some(stage), Some(after)) =
            (pinned, file.stage_identity_value(), file.after())
            && (identity, hash) == (stage, after)
        {
            let Some((data, opened, actual)) = fsops::read_verified_bytes(path)? else {
                return Err(recovery());
            };
            if (opened, actual) != (identity, hash) {
                return Err(recovery());
            }
            bytes[index] = Some(data);
        } else {
            terminal = false;
        }
    }
    if !terminal {
        return Ok(false);
    }
    let paths = paths.each_ref().map(PathBuf::as_path);
    let bytes = bytes.each_ref().map(|bytes| bytes.as_deref());
    let result = if record.operation == "configure" {
        let ([Some(config), Some(env)], [Some(config_file), Some(env_file)]) = (bytes, files)
        else {
            return Err(recovery());
        };
        super::adapters::hermes::validate_applied_pair(
            paths,
            [config, env],
            [&config_file.managed, &env_file.managed],
        )
    } else {
        super::adapters::hermes::validate_undo_pair(paths, bytes)
    };
    result
        .map(|()| true)
        .map_err(|issue| Issue::new(ErrorCode::RecoveryRequired, issue.message))
}

fn record_bytes(record: &Record) -> Result<Vec<u8>, Issue> {
    serde_json::to_vec_pretty(record)
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))
}

/// Check the active-record encoding while the client files are still untouched.
/// The pending encodings are written and synced by `journal_begin` before publish.
pub(super) fn preflight_applied_storage(record: &Record) -> Result<(), Issue> {
    let mut applied = record.clone();
    applied.phase = "applied".to_owned();
    applied.status = "applied".to_owned();
    let bytes = record_bytes(&applied)?;
    serde_json::from_slice::<Record>(&bytes).map_err(|_| recovery())?;
    Ok(())
}

fn journal_bytes(line: &JournalLine) -> Result<Vec<u8>, Issue> {
    let mut bytes = serde_json::to_vec(line)
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Parse complete journal lines. Returns the unfinished mutations and the
/// length of the complete prefix; bytes after the final newline are an
/// incomplete append and are deliberately not interpreted.
fn parse_journal(
    bytes: &[u8],
) -> Result<(std::collections::BTreeMap<String, JournalLine>, usize), ()> {
    let mut unfinished = std::collections::BTreeMap::new();
    let mut complete = 0usize;
    let mut start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'\n' {
            continue;
        }
        let line = std::str::from_utf8(&bytes[start..index]).map_err(|_| ())?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        let event: JournalLine = serde_json::from_str(line).map_err(|_| ())?;
        match event.phase.as_str() {
            "begin" => {
                unfinished.insert(event.mutation_id.clone(), event);
            }
            "commit" | "abort" => {
                unfinished.remove(&event.mutation_id);
            }
            _ => return Err(()),
        }
        complete = index + 1;
        start = index + 1;
    }
    for event in unfinished.values_mut() {
        if let Some(record) = &mut event.record {
            refresh_devices(record);
        }
    }
    Ok((unfinished, complete))
}

fn read_record(bytes: &[u8]) -> Result<Record, serde_json::Error> {
    let mut record = serde_json::from_slice(bytes)?;
    let record_ref: &Record = &record;
    if record_ref
        .files
        .iter()
        .any(|file| !buddy_ownership_valid(record_ref, file, &file.path()))
    {
        return Err(serde::de::Error::custom("invalid Buddy model ownership"));
    }
    refresh_devices(&mut record);
    Ok(record)
}

/// Replace every saved device number by the number the same disk has now.
///
/// macOS and Linux number disks in the order they appear, so a number saved
/// before a restart may belong to another disk, or to none, afterwards. A disk
/// is recognised by folders in the record that are still the same object at the
/// same path. When folders disagree the saved number stays, and the ordinary
/// identity checks then refuse as before.
fn refresh_devices(record: &mut Record) {
    let mut today = std::collections::BTreeMap::new();
    let files = record.files.iter();
    let chains = files
        .flat_map(|file| [&file.parents, &file.displacement_parents])
        .chain(
            record
                .opaque
                .iter()
                .flat_map(|item| [&item.parents, &item.backup_parents]),
        );
    let mut seen = std::collections::HashSet::new();
    for chain in chains {
        let Some(folder) = chain.last().filter(|last| seen.insert(last.path.clone())) else {
            continue;
        };
        let Ok(live) = fsops::capture_directory_chain(Path::new(&folder.path)) else {
            continue;
        };
        for (saved, live) in chain.iter().zip(&live) {
            if saved.path == live.path && saved.inode == live.inode {
                today
                    .entry(saved.device)
                    .and_modify(|known| {
                        if *known != Some(live.device) {
                            *known = None;
                        }
                    })
                    .or_insert(Some(live.device));
            }
        }
    }
    let current = |device: u64| today.get(&device).copied().flatten().unwrap_or(device);
    let refresh = |identity: &mut serde_json::Value| {
        if let Some(device) = identity.get("device").and_then(serde_json::Value::as_u64) {
            identity["device"] = current(device).into();
        }
    };
    let refresh_chain = |chain: &mut Vec<fsops::DirectoryIdentity>| {
        for folder in chain {
            folder.device = current(folder.device);
        }
    };
    for file in &mut record.files {
        refresh_chain(&mut file.parents);
        refresh_chain(&mut file.displacement_parents);
        for identity in [
            &mut file.after_identity,
            &mut file.rollback_identity,
            &mut file.before_identity,
            &mut file.stage_identity,
            &mut file.restore_stage_identity,
            &mut file.backup_identity,
            &mut file.rollback_backup_identity,
        ] {
            identity.iter_mut().for_each(refresh);
        }
    }
    for item in &mut record.opaque {
        refresh_chain(&mut item.parents);
        refresh_chain(&mut item.backup_parents);
        refresh(&mut item.identity);
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// The stage name `fsops::stage_empty` generates for a target: its pid and
/// counter, then the exact target file name.
fn valid_stage_name(stage_name: &str, target_name: &str) -> bool {
    let Some(rest) = stage_name.strip_prefix(".alloto-stage-") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(&format!("-{target_name}")) else {
        return false;
    };
    let Some((pid, counter)) = rest.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && !counter.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && counter.bytes().all(|byte| byte.is_ascii_digit())
}

fn stage_target_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alloto".to_owned())
}

/// A v2 private displacement path: backups/<digest>/<mutation>/rollback/<role>-<index>.
fn backup_components_valid(backups: &Path, target_key: &str, path: &Path, role: &str) -> bool {
    let directory = backups.join(digest(target_key));
    let Some(components) = path
        .strip_prefix(directory)
        .ok()
        .map(|path| path.components().collect::<Vec<_>>())
    else {
        return false;
    };
    matches!(
        components.as_slice(),
        [
            std::path::Component::Normal(mutation),
            std::path::Component::Normal(kind),
            std::path::Component::Normal(name)
        ] if mutation.to_str().is_some_and(valid_id)
            && *kind == "rollback"
            && name
                .to_str()
                .and_then(|name| name.strip_prefix(role))
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|index| index.parse::<usize>().is_ok())
    )
}

fn recovery() -> Issue {
    Issue::code(ErrorCode::RecoveryRequired)
}

fn is_credential_for(file: &FileRecord, credential: Option<&Path>) -> bool {
    credential == Some(Path::new(&file.path))
}

fn file_matches_after(
    record: &Record,
    file: &FileRecord,
    credential: Option<&Path>,
) -> Result<bool, Issue> {
    if is_credential_for(file, credential) {
        if record.operation == "configure" {
            let identity = file.after_identity().ok_or_else(recovery)?;
            return fsops::verify_pinned_opaque_file(&file.path(), &file.parents, identity);
        }
        let rollback = file.rollback_identity_value().ok_or_else(recovery)?;
        let backup = file.rollback_backup_path().ok_or_else(recovery)?;
        let official = record
            .opaque
            .iter()
            .find(|opaque| opaque.path() == file.path)
            .and_then(OpaqueRecord::identity);
        return fsops::verify_pinned_opaque_pair_between(
            &backup,
            record.displacement_parents(file),
            rollback,
            &file.path(),
            &file.parents,
            official,
        );
    }
    if file.expects_absent() {
        // Absence alone does not prove that the undo moved the expected bytes.
        let identity = file.before_identity_value().ok_or_else(recovery)?;
        let hash = file.rollback_hash_value().ok_or_else(recovery)?;
        return fsops::verify_pinned_absent_and_file_between(
            &file.path(),
            &file.parents,
            &record.displaced_path(file),
            record.displacement_parents(file),
            identity,
            hash,
        );
    }
    if let (Some(identity), Some(hash)) = (file.stage_identity_value(), file.after()) {
        if record.is_v2() {
            let mode = file.after_mode.ok_or_else(recovery)?;
            return fsops::verify_pinned_file_mode(
                &file.path(),
                &file.parents,
                identity,
                hash,
                mode,
            );
        }
        return fsops::verify_pinned_file(&file.path(), &file.parents, identity, hash);
    }
    Err(recovery())
}

fn credential_path_for(record: &Record) -> Option<PathBuf> {
    record
        .files
        .iter()
        .find(|file| file.credential)
        .map(FileRecord::path)
}

/// Final proof before reporting configure success, or before saving an applied
/// record during recovery. Every file must still match its recorded after
/// state with its immutable baseline intact, and every official credential must
/// still have its retained backup with the recorded identity.
fn verify_configure_terminal(record: &Record, credential: Option<&Path>) -> Result<(), Issue> {
    for file in &record.files {
        if !file_matches_after(record, file, credential)? {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The configured file does not match its recorded final state.",
            )
            .at_path(file.path.clone()));
        }
        if file.existed && !file.baseline_matches()? {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The immutable baseline does not match its recorded identity and hash.",
            )
            .at_path(file.path.clone()));
        }
        verify_applied_receipt(file)?;
    }
    for opaque in &record.opaque {
        let identity = opaque.identity().ok_or_else(recovery)?;
        if !fsops::verify_retained_opaque_file(
            &opaque.backup_path(),
            record.opaque_backup_parents(opaque),
            identity,
            record.is_v2(),
        )? {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The retained official credential is not present with its recorded identity.",
            )
            .at_path(opaque.backup.clone()));
        }
    }
    Ok(())
}

/// The non-credential client files already at their recorded terminal state.
/// An auth proof failure after these are committed must leave the record
/// pending rather than rolling them back.
pub(crate) fn client_files_terminal(
    record: &Record,
    credential: Option<&Path>,
) -> Result<bool, Issue> {
    for file in record
        .files
        .iter()
        .filter(|file| !is_credential_for(file, credential))
    {
        if !file_matches_after(record, file, credential)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Re-prove a saved configure record's final files and retained official auth.
/// Used by the executor after `save_record` and before it reports success.
pub(crate) fn verify_applied_record(
    record: &Record,
    credential: Option<&Path>,
) -> Result<(), Issue> {
    verify_configure_terminal(record, credential)
}

/// Final proof before reporting undo success, or before archiving an undo
/// record during recovery. Restored files and baselines must match, and the
/// official credential must be back at its live name with the backup name gone
/// (or the live name absent when the transaction had no original credential).
fn verify_undo_terminal(record: &Record, credential: Option<&Path>) -> Result<(), Issue> {
    for file in &record.files {
        if !file_matches_after(record, file, credential)? {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The restored file does not match its recorded final state.",
            )
            .at_path(file.path.clone()));
        }
        if file.existed && !file.baseline_matches()? {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The immutable baseline does not match its recorded identity and hash.",
            )
            .at_path(file.path.clone()));
        }
    }
    verify_official_restored(record)
}

/// The terminal official-credential state after an undo or a configure
/// rollback. A recorded original must be present with its recorded identity and
/// its backup name must be gone. With no recorded original, the live credential
/// must be absent.
fn verify_official_restored(record: &Record) -> Result<(), Issue> {
    for opaque in &record.opaque {
        let identity = opaque.identity().ok_or_else(recovery)?;
        fsops::verify_opaque_restored_between(
            &opaque.path(),
            &opaque.parents,
            &opaque.backup_path(),
            record.opaque_backup_parents(opaque),
            identity,
        )?;
    }
    if record.opaque.is_empty()
        && let Some(file) = record.files.iter().find(|file| file.credential)
    {
        fsops::verify_opaque_absent(&file.path(), &file.parents)?;
    }
    Ok(())
}

pub(crate) fn rollback_record(record: &Record, credential: Option<&Path>) -> Result<(), Issue> {
    let mut first_error = None;
    // A config conflict or I/O error must not strand an independently proven auth move.
    for file in record
        .files
        .iter()
        .filter(|f| is_credential_for(f, credential))
        .chain(
            record
                .files
                .iter()
                .rev()
                .filter(|f| !is_credential_for(f, credential)),
        )
    {
        if let Err(issue) = rollback_file(record, file, credential) {
            first_error.get_or_insert(issue);
        }
    }
    if record.operation == "configure"
        && !record
            .files
            .iter()
            .any(|file| file.rollback_identity_value().is_some())
        && record
            .opaque
            .iter()
            .all(|opaque| record.moved_aside_here(opaque))
        && let Err(issue) = restore_official_auth(record)
    {
        first_error.get_or_insert(issue);
    }
    first_error.map_or_else(|| sync_record_parents(record), Err)
}

fn sync_record_parents(record: &Record) -> Result<(), Issue> {
    // Finding the expected names after a retry does not prove the previous
    // directory sync succeeded. Repeat it before recording a terminal event.
    for chain in record
        .files
        .iter()
        .map(|file| &file.parents)
        .chain(record.files.iter().flat_map(|file| {
            if record.is_v2() {
                Some(&file.displacement_parents)
            } else {
                None
            }
        }))
        .chain(record.opaque.iter().map(|opaque| &opaque.parents))
        .chain(record.opaque.iter().flat_map(|opaque| {
            if record.is_v2() {
                Some(&opaque.backup_parents)
            } else {
                None
            }
        }))
    {
        fsops::sync_parent_chain(chain)?;
    }
    Ok(())
}

/// A restore stage is ours alone. After rollback completes by another route,
/// remove only the exact inode so no key-bearing stage is orphaned.
fn cleanup_restore_stage(file: &FileRecord) {
    if let (Some(path), Some(identity)) = (
        file.restore_stage_path_path(),
        file.restore_stage_identity_value(),
    ) {
        let _ = fsops::remove_object_if_matches(&path, identity);
    }
}

/// Remove a journaled stage only while the path still names the inode Alloto
/// reserved. A successful commit already renamed it away.
fn cleanup_stage(file: &FileRecord) -> Result<(), Issue> {
    let (Some(path), Some(expected)) = (file.stage_path_path(), file.stage_identity_value()) else {
        return Ok(());
    };
    fsops::remove_object_if_matches(&path, expected)?;
    Ok(())
}

/// If the forward displacement already holds the pre-transaction object, put
/// the same inode back. This recognizes the sibling left by a crash between
/// displacement and publication.
fn restore_forward_sibling(record: &Record, file: &FileRecord) -> Result<bool, Issue> {
    let forward = record.displaced_path(file);
    let displacement_parents = record.displacement_parents(file);
    if fsops::verify_pinned_absent(&forward, displacement_parents)? {
        return Ok(false);
    }
    let Some(identity) = file.before_identity_value() else {
        return Err(unknown_rollback(file));
    };
    let Some(hash) = file.rollback_hash_value() else {
        return Err(unknown_rollback(file));
    };
    fsops::move_verified_between(
        &forward,
        displacement_parents,
        &file.path(),
        &file.parents,
        identity,
        hash,
        file.rollback_mode,
        if record.is_v2() {
            fsops::Retention::PrivateSource
        } else {
            fsops::Retention::LegacySibling
        },
    )
    .map_err(|issue| {
        if issue.code == ErrorCode::Conflict {
            unknown_rollback(file)
        } else {
            issue
        }
    })?;
    // Re-prove the restored name after the move; finding the expected sibling
    // is not itself proof that the live path now names the same object.
    if !fsops::verify_pinned_file(&file.path(), &file.parents, identity, hash)? {
        return Err(unknown_rollback(file));
    }
    Ok(true)
}

fn rollback_file(
    record: &Record,
    file: &FileRecord,
    credential: Option<&Path>,
) -> Result<(), Issue> {
    fsops::verify_parent_chain(&file.parents)?;
    if record.is_v2() {
        fsops::verify_private_parent_chain(record.displacement_parents(file))?;
    }
    cleanup_stage(file)?;
    if is_credential_for(file, credential) {
        if (file.after_identity.is_some() && file.after_identity().is_none())
            || file.after_hash.is_some()
            || (file.rollback_identity.is_some() && file.rollback_identity_value().is_none())
        {
            return Err(recovery());
        }
        let current_matches_after = if let Some(after_identity) = file.after_identity() {
            fsops::verify_pinned_opaque_file(&file.path(), &file.parents, after_identity)?
        } else if file.expects_absent() {
            fsops::verify_pinned_absent(&file.path(), &file.parents)?
        } else {
            false
        };
        if let Some(after_identity) = file.after_identity()
            && current_matches_after
        {
            fsops::retain_opaque_between(
                &file.path(),
                &file.parents,
                &record.rollback_displaced_path(file),
                record.displacement_parents(file),
                after_identity,
            )?;
        }
        if let Some(rollback_identity) = file.rollback_identity_value() {
            if fsops::verify_pinned_opaque_file(&file.path(), &file.parents, rollback_identity)? {
                let Some(backup) = file.rollback_backup_path() else {
                    return Err(Issue::new(
                        ErrorCode::RecoveryRequired,
                        "The credential rollback state has no backup name.",
                    )
                    .at_path(file.path.clone()));
                };
                if !fsops::verify_pinned_absent(&backup, record.displacement_parents(file))? {
                    return Err(Issue::new(
                        ErrorCode::RecoveryRequired,
                        "The credential rollback backup still exists after the restore.",
                    )
                    .at_path(backup.display().to_string()));
                }
                return Ok(());
            }
            if !fsops::verify_pinned_absent(&file.path(), &file.parents)? {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The credential file has an unknown state while rolling back.",
                )
                .at_path(file.path.clone()));
            }
            let Some(backup) = file.rollback_backup_path() else {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            };
            fsops::restore_opaque_between(
                &file.path(),
                &file.parents,
                &backup,
                record.displacement_parents(file),
                rollback_identity,
            )?;
        } else if !current_matches_after
            && !fsops::verify_pinned_absent(&file.path(), &file.parents)?
        {
            let official = record
                .opaque
                .iter()
                .find(|opaque| opaque.path() == file.path)
                .and_then(OpaqueRecord::identity);
            let Some(official) = official else {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The credential file has an unknown state while rolling back.",
                )
                .at_path(file.path.clone()));
            };
            if !fsops::verify_pinned_opaque_file(&file.path(), &file.parents, official)? {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The credential file has an unknown state while rolling back.",
                )
                .at_path(file.path.clone()));
            }
        }
        return Ok(());
    }

    let path = file.path();
    let source_hash = file
        .after()
        .or_else(|| {
            (file.after_hash.is_none() && file.rollback_existed)
                .then(|| file.rollback_hash_value())
                .flatten()
        })
        .ok_or_else(|| unknown_rollback(file))?;
    let source_identity = if file.after_hash.is_some() {
        file.stage_identity_value()
    } else {
        file.before_identity_value()
    }
    .ok_or_else(|| unknown_rollback(file))?;
    let restore_hash = file.rollback_hash_value();
    let restore_identity = file.restore_stage_identity_value();
    let current = fsops::read_pinned_verified(&path, &file.parents)?;
    let displacement_parents = record.displacement_parents(file);
    let restore_mode = if record.is_v2() {
        file.rollback_mode
    } else {
        // A v1 record has no descriptor-proven mode. Restore owner-only rather
        // than guessing a maybe-public historical mode.
        Some(0o600)
    };

    if file.rollback_existed {
        let (Some(restore_hash), Some(restore_identity), Some(restore_mode)) =
            (restore_hash, restore_identity, restore_mode)
        else {
            return Err(recovery());
        };
        if matches!(
            &current,
            Some((identity, hash)) if *identity == restore_identity && *hash == restore_hash
        ) {
            // The durable restore stage was already published.
            cleanup_restore_stage(file);
            if record.is_v2() {
                fsops::ensure_verified_file_mode(
                    &path,
                    &file.parents,
                    restore_identity,
                    restore_hash,
                    restore_mode,
                )?;
            } else if !fsops::verify_pinned_file(
                &path,
                &file.parents,
                restore_identity,
                restore_hash,
            )? {
                return Err(unknown_rollback(file));
            }
            return Ok(());
        }
        if matches!(
            &current,
            Some((identity, hash))
                if *hash == restore_hash
                    && Some(*identity) == file.before_identity_value()
        ) {
            // The mutation never published its output; the pre-transaction
            // source is still in place. A mode change here belongs to the user:
            // never chmod an untouched inode during recovery.
            cleanup_restore_stage(file);
            let identity = file.before_identity_value().ok_or_else(recovery)?;
            if !fsops::verify_pinned_file(&path, &file.parents, identity, restore_hash)? {
                return Err(unknown_rollback(file));
            }
            return Ok(());
        }
    }

    let mut reserved_restore = None;
    match current {
        Some((identity, hash)) if identity == source_identity && hash == source_hash => {
            if file.rollback_existed
                && fsops::verify_pinned_absent(&record.displaced_path(file), displacement_parents)?
            {
                // With no original inode to move back, prove the fallback
                // stage before displacing the live file.
                reserved_restore = Some(open_restore_stage(file, restore_mode)?);
            }
            let live_source_mode = if record.operation == "configure" {
                file.after_mode
            } else {
                file.pre_mode
            };
            fsops::move_verified_between(
                &path,
                &file.parents,
                &record.rollback_displaced_path(file),
                displacement_parents,
                source_identity,
                source_hash,
                live_source_mode,
                if record.is_v2() {
                    fsops::Retention::PrivateDestination
                } else {
                    fsops::Retention::LegacySibling
                },
            )?;
            if restore_forward_sibling(record, file)? {
                cleanup_restore_stage(file);
                return Ok(());
            }
        }
        None => {
            if restore_forward_sibling(record, file)? {
                cleanup_restore_stage(file);
                return Ok(());
            }
            let reverse = record.rollback_displaced_path(file);
            if !fsops::verify_pinned_absent(&reverse, displacement_parents)? {
                if !matches!(
                    fsops::read_retained_bytes(&reverse, displacement_parents, record.is_v2())?,
                    Some((_, identity, hash)) if identity == source_identity && hash == source_hash
                ) {
                    return Err(unknown_rollback(file));
                }
            } else if file.rollback_existed {
                return Err(unknown_rollback(file));
            }
        }
        Some(_) => {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "A competing save occupies the path; nothing was overwritten.",
            )
            .at_path(file.path.clone()));
        }
    }

    if !file.rollback_existed {
        cleanup_restore_stage(file);
        // The source was moved to the reverse sibling; prove the live name is
        // still absent before reporting the rollback complete.
        if fsops::read_pinned_verified(&path, &file.parents)?.is_some() {
            return Err(unknown_rollback(file));
        }
        return Ok(());
    }
    let (Some(restore_hash), Some(restore_identity)) = (restore_hash, restore_identity) else {
        return Err(recovery());
    };
    let Some(restore_mode) = restore_mode else {
        return Err(recovery());
    };
    let Some(backup) = file.rollback_backup_path() else {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    };
    let captured = if record.is_v2() {
        fsops::read_retained_bytes(&backup, displacement_parents, true)?
    } else {
        fsops::read_verified_bytes(&backup)?
    };
    let Some((bytes, backup_identity, backup_hash)) = captured else {
        return Err(recovery());
    };
    if backup_hash != restore_hash || Some(backup_identity) != file.rollback_backup_identity_value()
    {
        return Err(recovery());
    }
    let mut stage = match reserved_restore {
        Some(stage) => stage,
        None => open_restore_stage(file, Some(restore_mode))?,
    };
    fsops::fill_staged(&mut stage, &bytes)?;
    fsops::commit_staged(&stage, &path)?;
    stage.set_published_mode(restore_mode)?;
    if !fsops::verify_pinned_file_mode(
        &path,
        &file.parents,
        restore_identity,
        restore_hash,
        restore_mode,
    )? {
        return Err(unknown_rollback(file));
    }
    Ok(())
}

fn open_restore_stage(file: &FileRecord, mode: Option<u32>) -> Result<fsops::StagedFile, Issue> {
    let path = file.restore_stage_path_path().ok_or_else(recovery)?;
    let target = file.path();
    super::paths::ensure_safe_generated_sibling(std::slice::from_ref(&target), &target, &path)?;
    let identity = file.restore_stage_identity_value().ok_or_else(recovery)?;
    let mut stage = fsops::open_stage(
        &path,
        identity,
        &file.parents,
        file.private,
        mode.ok_or_else(recovery)?,
    )?;
    // Keep the stage for the next recovery if publishing is interrupted.
    stage.disarm();
    Ok(stage)
}

fn unknown_rollback(file: &FileRecord) -> Issue {
    Issue::new(
        ErrorCode::RecoveryRequired,
        "A file has an unknown state while rolling back; any displaced copies were retained beside the file.",
    )
    .at_path(file.path.clone())
}

pub(crate) fn restore_official_auth(record: &Record) -> Result<(), Issue> {
    if record.operation == "undo" {
        for file in record.files.iter().filter(|file| file.credential) {
            // A terminal config alone cannot authorize publishing official auth.
            if !file_matches_after(record, file, Some(Path::new(&file.path)))? {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The undo credential rollback state could not be verified; official auth was not moved.",
                )
                .at_path(file.path.clone()));
            }
        }
    }
    for opaque in &record.opaque {
        let identity = opaque.identity().ok_or_else(recovery)?;
        let backup_parents = record.opaque_backup_parents(opaque);
        match fsops::opaque_state_between(
            &opaque.path(),
            &opaque.parents,
            &opaque.backup_path(),
            backup_parents,
            identity,
        )? {
            fsops::OpaqueState::BackupPresent => {
                fsops::restore_opaque_between(
                    &opaque.path(),
                    &opaque.parents,
                    &opaque.backup_path(),
                    backup_parents,
                    identity,
                )?;
            }
            fsops::OpaqueState::LivePresent => {
                // Already restored; the pinned terminal check below re-proves
                // the exact object and the absent backup name.
            }
        }
    }
    verify_official_restored(record)
}

#[derive(Default)]
struct RecoverReport {
    global: Option<Issue>,
    target_issues: std::collections::BTreeMap<String, Issue>,
}

pub fn new_mutation_id() -> String {
    let counter = MUTATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}-{}-{counter:x}", std::process::id())
}

pub fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

fn digest(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{isolated_mutation_test_tempdir, test_context};
    use crate::setup::paths::Platform;

    /// The generated restore-stage name for record fixtures.
    fn test_restore_path(store: &Store, path: &Path, mutation_id: &str, index: usize) -> PathBuf {
        store.restore_stage_path(path, mutation_id, index)
    }

    #[test]
    #[ignore = "writes synthetic files; requires independently proven OS-level isolation"]
    fn undo_recovers_on_both_sides_of_archiving_the_active_record() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        for archived in [false, true] {
            let temp = isolated_mutation_test_tempdir();
            let context = test_context(
                "claude-code",
                temp.path(),
                &temp.path().join("state"),
                Platform::MacOs,
            );
            let store = Store::for_context(&context);
            let path = temp.path().join(".claude/settings.json");
            let _lock = super::super::lock::SetupLock::acquire(&context.state_root, [path.clone()])
                .unwrap();
            let parent = path.parent().unwrap();
            fs::create_dir_all(parent).unwrap();
            #[cfg(unix)]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
            let applied_hash = fsops::hash_bytes(b"alloto config").hex();
            let active = Record {
                schema_version: 1,
                target_key: context.key(),
                client_id: "claude-code".into(),
                scope: "native".into(),
                mutation_id: "original".into(),
                undo_of: None,
                status: "applied".into(),
                operation: "configure".into(),
                phase: "applied".into(),
                created_at: 0,
                rollback_dir: None,
                opaque: vec![],
                files: vec![FileRecord {
                    path: path.display().to_string(),
                    private: true,
                    existed: false,
                    backup: None,
                    before_hash: None,
                    after_hash: Some(applied_hash.clone()),
                    after_identity: None,
                    rollback_existed: false,
                    rollback_backup: None,
                    rollback_hash: None,
                    rollback_identity: None,
                    mode: None,
                    managed_format: ManagedFormat::None,
                    managed: Vec::new(),
                    ..Default::default()
                }],
                wsl: None,
            };
            store.save_record(&active).unwrap();
            let mut undo = active.clone();
            undo.mutation_id = "undo".into();
            undo.undo_of = Some(active.mutation_id);
            undo.status = "pending".into();
            undo.operation = "undo".into();
            undo.phase = "written".into();
            let file = &mut undo.files[0];
            file.after_hash = None;
            file.rollback_existed = true;
            file.rollback_hash = Some(applied_hash);
            let rollback = store
                .write_rollback(&undo.target_key, &undo.mutation_id, 0, b"alloto config")
                .unwrap();
            file.rollback_backup = Some(rollback.display().to_string());
            file.rollback_backup_identity =
                Some(fsops::object_identity(&rollback).unwrap().to_json());
            file.parents = fsops::capture_parent_chain(&path).unwrap();
            file.restore_stage_path = Some(
                test_restore_path(&store, &path, "undo", 0)
                    .display()
                    .to_string(),
            );
            file.restore_stage_identity = Some(
                fsops::ObjectIdentity {
                    device: 21,
                    inode: 22,
                }
                .to_json(),
            );
            fsops::write_private_bytes(&path, b"alloto config").unwrap();
            // Capture the real inode before journaling, so the durable begin
            // line carries the identity the forward sibling will name.
            undo.files[0].before_identity = Some(fsops::object_identity(&path).unwrap().to_json());
            store.journal_begin(&undo).unwrap();
            fsops::preserve_owned(
                &path,
                &undo.displaced_path(&undo.files[0]),
                fsops::hash_bytes(b"alloto config"),
            )
            .unwrap();
            if archived {
                store.archive_record(&undo).unwrap();
                // A client edit after completion differs from the recorded
                // terminal (absent) state and must leave the journal pending.
                fsops::write_private_bytes(&path, b"later user edit").unwrap();
                let error = store.recover_target(&context).unwrap_err();
                assert_eq!(error.code, ErrorCode::RecoveryRequired);
                assert_eq!(fs::read(&path).unwrap(), b"later user edit");
                assert!(
                    !fs::read_to_string(store.journal_path())
                        .unwrap()
                        .lines()
                        .last()
                        .unwrap()
                        .contains("\"phase\":\"commit\"")
                );
                // Leave the later edit alone; removing it restores the
                // recorded terminal state so the pending journal can commit.
                fs::remove_file(&path).unwrap();
            }
            store.recover_target(&context).unwrap();
            assert!(store.load_record(&context.key()).unwrap().is_none());
            assert!(store.undo_archived(&undo).unwrap());
            assert!(!path.exists());
            assert!(
                fs::read_to_string(store.journal_path())
                    .unwrap()
                    .lines()
                    .last()
                    .unwrap()
                    .contains("\"phase\":\"commit\"")
            );
        }
    }
}

#[cfg(test)]
mod journal_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_recovery_preserves_the_journal_object_when_discarding_a_torn_tail() {
        let dir = crate::setup::execute::test_tempdir();
        let store = Store::new(&dir.path().join("state"));
        assert!(store.pending_target_keys().unwrap().is_empty());
        assert!(!store.root.exists());
        store.ensure_dirs().unwrap();
        let path = store.journal_path();
        let complete = commit("m1", "codex@native");
        let torn = format!("{complete}{{");
        fsops::write_private_bytes(&path, torn.as_bytes()).unwrap();
        let before = fsops::identity(&path).unwrap();
        assert_eq!(
            store.pending_target_keys().unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(fs::read(&path).unwrap(), torn.as_bytes());
        assert!(store.recover_all(|_| unreachable!()).unwrap().is_empty());
        let after = fsops::identity(&path).unwrap();
        assert_eq!((before.device, before.inode), (after.device, after.inode));
        assert_eq!(fs::read(&path).unwrap(), complete.as_bytes());
    }

    fn record(mutation: &str, target: &str) -> Record {
        Record {
            schema_version: 1,
            target_key: target.to_owned(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id: mutation.to_owned(),
            undo_of: None,
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            created_at: 0,
            rollback_dir: None,
            files: Vec::new(),
            opaque: Vec::new(),
            wsl: None,
        }
    }

    fn begin(mutation: &str, target: &str) -> String {
        let line = JournalLine {
            mutation_id: mutation.to_owned(),
            target_key: target.to_owned(),
            phase: "begin".to_owned(),
            record: Some(record(mutation, target)),
        };
        format!("{}\n", serde_json::to_string(&line).unwrap())
    }

    fn commit(mutation: &str, target: &str) -> String {
        let line = JournalLine {
            mutation_id: mutation.to_owned(),
            target_key: target.to_owned(),
            phase: "commit".to_owned(),
            record: None,
        };
        format!("{}\n", serde_json::to_string(&line).unwrap())
    }

    #[test]
    fn complete_records_survive_a_truncated_trailing_append() {
        let mut text = begin("m1", "claude-code@native");
        text.push_str(&commit("m1", "claude-code@native"));
        let good = text.clone();
        text.push_str(&begin("m2", "codex@native")[..20]);
        let (unfinished, complete) = parse_journal(text.as_bytes()).unwrap();
        assert_eq!(complete, good.len());
        assert!(unfinished.is_empty(), "committed record must stay closed");
    }

    #[test]
    fn an_unfinished_begin_is_reported_without_the_torn_tail() {
        let text = format!(
            "{}{}",
            begin("m1", "claude-code@native"),
            &begin("m2", "codex@native")[..10]
        );
        let (unfinished, complete) = parse_journal(text.as_bytes()).unwrap();
        assert_eq!(complete, begin("m1", "claude-code@native").len());
        assert!(unfinished.contains_key("m1"));
        assert!(!unfinished.contains_key("m2"));
    }

    #[test]
    fn a_torn_tail_with_invalid_utf8_is_ignored_but_a_bad_line_is_not() {
        let mut text = begin("m1", "claude-code@native");
        text.push_str(&commit("m1", "claude-code@native"));
        let good = text.clone();
        let mut bytes = text.into_bytes();
        bytes.extend_from_slice(&[0xff, 0xfe, b'{']);
        let (unfinished, complete) = parse_journal(&bytes).unwrap();
        assert_eq!(complete, good.len());
        assert!(unfinished.is_empty());

        let bad = format!("not-json\n{good}");
        assert!(parse_journal(bad.as_bytes()).is_err());
    }

    #[test]
    fn a_complete_looking_commit_without_its_newline_does_not_close_the_begin() {
        let good = begin("m1", "claude-code@native");
        let commit = commit("m1", "claude-code@native");
        let text = format!("{good}{}", commit.trim_end_matches('\n'));
        let (unfinished, complete) = parse_journal(text.as_bytes()).unwrap();
        assert_eq!(complete, good.len());
        assert!(unfinished.contains_key("m1"));
    }

    #[test]
    fn a_disk_number_is_only_replaced_when_the_folders_agree() {
        let temp = super::super::execute::test_tempdir();
        let live = fsops::capture_directory_chain(temp.path()).unwrap();
        let saved = |devices: &[u64]| {
            let mut chain = live.clone();
            for (folder, device) in chain.iter_mut().zip(devices.iter().cycle()) {
                folder.device = *device;
            }
            Record {
                files: vec![FileRecord {
                    before_identity: Some(serde_json::json!({ "device": 7, "inode": 1 })),
                    parents: chain,
                    ..FileRecord::default()
                }],
                ..Record::default()
            }
        };
        let last = live.last().unwrap().device;

        let mut record = saved(&[7]);
        // Every folder said 7, so 7 is a disk only if they are all on one.
        let one_disk = live.iter().all(|folder| folder.device == last);
        refresh_devices(&mut record);
        let device = record.files[0].before_identity.as_ref().unwrap()["device"].clone();
        assert_eq!(device, if one_disk { last } else { 7 });

        // A folder that is another object now says nothing about its disk.
        let mut record = saved(&[7]);
        for folder in &mut record.files[0].parents {
            folder.inode += 1;
        }
        refresh_devices(&mut record);
        assert_eq!(
            record.files[0].before_identity.as_ref().unwrap()["device"],
            7
        );
    }

    #[test]
    fn managed_value_hashes_are_stable_and_domain_separated() {
        assert_eq!(managed_value_hash("model-a"), managed_value_hash("model-a"));
        assert_ne!(managed_value_hash("model-a"), managed_value_hash("model-b"));
        // Not the same digest as a plain SHA-256 of the value.
        let plain = fsops::hash_bytes(b"model-a").hex();
        assert_ne!(managed_value_hash("model-a"), plain);
    }

    #[test]
    fn a_removed_key_marker_is_a_valid_managed_field_apart_from_value_hashes() {
        let field = ManagedField::removed("agents.default_subagent_model");
        assert!(field.is_valid());
        assert!(field.is_removed());
        assert!(managed_fields_valid(
            ManagedFormat::Toml,
            std::slice::from_ref(&field)
        ));
        assert_ne!(field.value_hash, managed_value_hash("removed-model"));
        assert_ne!(field.value_hash, fsops::hash_bytes(b"removed-model").hex());
        let present = ManagedField {
            path: field.path.clone(),
            value_hash: managed_value_hash("present-model"),
        };
        assert!(!present.is_removed());
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::setup::execute::{isolated_mutation_test_tempdir, test_context, test_tempdir};
    use crate::setup::paths::Platform;

    /// The generated stage and restore-stage names for record fixtures.
    fn test_stage_path(path: &Path) -> PathBuf {
        let name = path.file_name().unwrap().to_string_lossy();
        path.with_file_name(format!(".alloto-stage-{}-0-{name}", std::process::id()))
    }

    fn test_restore_path(store: &Store, path: &Path, mutation_id: &str, index: usize) -> PathBuf {
        store.restore_stage_path(path, mutation_id, index)
    }

    fn hash_of(bytes: &[u8]) -> String {
        fsops::hash_bytes(bytes).hex()
    }

    /// A readonly-shaped undo record. `validate_record` only inspects paths and
    /// hashes, so building it touches no client file.
    fn undo_record(
        context: &TargetContext,
        store: &Store,
        path: &Path,
        existed: bool,
        after_hash: Option<String>,
    ) -> Record {
        let mutation_id = "m-undo-test".to_owned();
        let before = existed.then(|| hash_of(b"original"));
        let backup = existed.then(|| {
            store
                .backup_dir(&context.key(), "m-configure")
                .join("files")
                .join("0.baseline")
                .display()
                .to_string()
        });
        let rollback = store
            .backup_dir(&context.key(), &mutation_id)
            .join("rollback")
            .join("0.rollback")
            .display()
            .to_string();
        Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: context.client.as_str().to_owned(),
            scope: "native".to_owned(),
            mutation_id: mutation_id.clone(),
            undo_of: Some("m-configure".to_owned()),
            operation: "undo".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            created_at: 0,
            rollback_dir: None,
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed,
                backup,
                before_hash: before,
                after_hash,
                after_identity: None,
                rollback_existed: true,
                rollback_backup: Some(rollback),
                rollback_hash: Some(hash_of(b"current")),
                rollback_identity: None,
                credential: false,
                source_absent: false,
                before_identity: Some(
                    fsops::ObjectIdentity {
                        device: 3,
                        inode: 4,
                    }
                    .to_json(),
                ),
                stage_path: Some(test_stage_path(path).display().to_string()),
                stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 5,
                        inode: 6,
                    }
                    .to_json(),
                ),
                restore_stage_path: Some(
                    test_restore_path(store, path, &mutation_id, 0)
                        .display()
                        .to_string(),
                ),
                restore_stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 17,
                        inode: 18,
                    }
                    .to_json(),
                ),
                parents: vec![fsops::DirectoryIdentity {
                    path: path
                        .parent()
                        .map(|parent| parent.display().to_string())
                        .unwrap_or_default(),
                    device: 1,
                    inode: 2,
                }],
                backup_identity: existed.then(|| {
                    fsops::ObjectIdentity {
                        device: 7,
                        inode: 8,
                    }
                    .to_json()
                }),
                rollback_backup_identity: Some(
                    fsops::ObjectIdentity {
                        device: 9,
                        inode: 10,
                    }
                    .to_json(),
                ),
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
    fn version_two_records_require_explicit_private_modes_and_displacements() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mutation_id = "m-v2-test".to_owned();
        let rollback_dir = store
            .backup_dir(&context.key(), &mutation_id)
            .join("rollback");
        let baseline = store
            .backup_dir(&context.key(), "m-configure")
            .join("files")
            .join("0.baseline");
        let record = Record {
            schema_version: 2,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id: mutation_id.clone(),
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            rollback_dir: Some(rollback_dir.display().to_string()),
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: true,
                backup: Some(baseline.display().to_string()),
                before_hash: Some(hash_of(b"before")),
                after_hash: Some(hash_of(b"after")),
                after_identity: None,
                rollback_existed: true,
                rollback_backup: Some(rollback_dir.join("0.rollback").display().to_string()),
                rollback_hash: Some(hash_of(b"before")),
                rollback_identity: None,
                credential: false,
                source_absent: false,
                before_identity: Some(
                    fsops::ObjectIdentity {
                        device: 1,
                        inode: 2,
                    }
                    .to_json(),
                ),
                stage_path: Some(test_stage_path(&path).display().to_string()),
                stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 3,
                        inode: 4,
                    }
                    .to_json(),
                ),
                restore_stage_path: Some(
                    test_restore_path(&store, &path, &mutation_id, 0)
                        .display()
                        .to_string(),
                ),
                restore_stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 5,
                        inode: 6,
                    }
                    .to_json(),
                ),
                parents: vec![fsops::DirectoryIdentity {
                    path: path
                        .parent()
                        .map(|parent| parent.display().to_string())
                        .unwrap_or_default(),
                    device: 7,
                    inode: 8,
                }],
                backup_identity: Some(
                    fsops::ObjectIdentity {
                        device: 9,
                        inode: 10,
                    }
                    .to_json(),
                ),
                rollback_backup_identity: Some(
                    fsops::ObjectIdentity {
                        device: 11,
                        inode: 12,
                    }
                    .to_json(),
                ),
                mode: None,
                baseline_mode: Some(0o644),
                pre_mode: Some(0o644),
                rollback_mode: Some(0o644),
                after_mode: Some(0o600),
                displacement_parents: vec![fsops::DirectoryIdentity {
                    path: rollback_dir.display().to_string(),
                    device: 13,
                    inode: 14,
                }],
                managed_format: ManagedFormat::None,
                managed: Vec::new(),
                buddy_ownership: None,
            }],
            ..Default::default()
        };
        store.validate_record(&context, &record).unwrap();

        // A reconfigure may displace a file the user materialized even though
        // the baseline itself was absent. Source mode exists; baseline mode
        // must stay absent.
        let mut materialized = record.clone();
        materialized.files[0].existed = false;
        materialized.files[0].baseline_mode = None;
        materialized.files[0].backup = None;
        materialized.files[0].before_hash = None;
        materialized.files[0].backup_identity = None;
        store.validate_record(&context, &materialized).unwrap();
        let mut invented_baseline = materialized;
        invented_baseline.files[0].baseline_mode = Some(0o600);
        assert_eq!(
            store
                .validate_record(&context, &invented_baseline)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        // A mode that could not have passed retention is never restored.
        let mut unsafe_mode = record.clone();
        unsafe_mode.files[0].baseline_mode = Some(0o666);
        assert_eq!(
            store
                .validate_record(&context, &unsafe_mode)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        // The published mode is explicit, not inferred from the mode field.
        let mut missing_after = record;
        missing_after.files[0].after_mode = None;
        assert_eq!(
            store
                .validate_record(&context, &missing_after)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn version_two_opaque_auth_uses_the_private_directory() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let auth = super::super::adapters::credential_path(&context).unwrap();
        let mutation_id = "m-v2-auth".to_owned();
        let rollback_dir = store
            .backup_dir(&context.key(), &mutation_id)
            .join("rollback");
        let after = fsops::ObjectIdentity {
            device: 15,
            inode: 16,
        };
        let record = Record {
            schema_version: 2,
            target_key: context.key(),
            client_id: "codex".to_owned(),
            scope: "native".to_owned(),
            mutation_id,
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            rollback_dir: Some(rollback_dir.display().to_string()),
            files: vec![FileRecord {
                path: auth.display().to_string(),
                private: true,
                existed: false,
                after_identity: Some(
                    fsops::FileIdentity {
                        device: after.device,
                        inode: after.inode,
                        size: 17,
                        modified_nanos: 18,
                    }
                    .to_json(),
                ),
                credential: true,
                source_absent: false,
                stage_path: Some(test_stage_path(&auth).display().to_string()),
                stage_identity: Some(after.to_json()),
                parents: vec![fsops::DirectoryIdentity {
                    path: auth
                        .parent()
                        .map(|parent| parent.display().to_string())
                        .unwrap_or_default(),
                    device: 19,
                    inode: 20,
                }],
                displacement_parents: vec![fsops::DirectoryIdentity {
                    path: rollback_dir.display().to_string(),
                    device: 21,
                    inode: 22,
                }],
                ..Default::default()
            }],
            opaque: vec![OpaqueRecord {
                path: auth.display().to_string(),
                backup: rollback_dir.join("official-0").display().to_string(),
                identity: fsops::FileIdentity {
                    device: 23,
                    inode: 24,
                    size: 25,
                    modified_nanos: 26,
                }
                .to_json(),
                restored: false,
                parents: vec![fsops::DirectoryIdentity {
                    path: auth
                        .parent()
                        .map(|parent| parent.display().to_string())
                        .unwrap_or_default(),
                    device: 27,
                    inode: 28,
                }],
                backup_parents: vec![fsops::DirectoryIdentity {
                    path: rollback_dir.display().to_string(),
                    device: 29,
                    inode: 30,
                }],
            }],
            ..Default::default()
        };
        store.validate_record(&context, &record).unwrap();

        // Signed out, then written again: the sign-in an earlier write moved
        // aside is still kept, and there was no credential file this time.
        let mut signed_out = record.clone();
        signed_out.files[0].source_absent = true;
        assert!(store.validate_record(&context, &signed_out).is_err());
        let earlier = store
            .backup_dir(&context.key(), "m-earlier")
            .join("rollback");
        signed_out.opaque[0].backup = earlier.join("official-0").display().to_string();
        signed_out.opaque[0].backup_parents[0].path = earlier.display().to_string();
        store.validate_record(&context, &signed_out).unwrap();

        // Undoing after signing out has no credential file to take away.
        signed_out.files.clear();
        assert!(store.validate_record(&context, &signed_out).is_err());
        signed_out.operation = "undo".to_owned();
        signed_out.undo_of = Some("m-earlier".to_owned());
        store.validate_record(&context, &signed_out).unwrap();

        let mut legacy_sibling = record;
        legacy_sibling.opaque[0].backup = auth
            .with_file_name(".alloto-opaque-legacy-0-auth.json")
            .display()
            .to_string();
        assert_eq!(
            store
                .validate_record(&context, &legacy_sibling)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_directory_is_pinned_exact_and_never_chmodded() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        let context = test_context(
            "claude-code",
            temp.path(),
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let store = Store::for_context(&context);
        let directory = store
            .prepare_rollback_dir(&context.key(), "m-pinned")
            .unwrap();
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        let chain = fsops::capture_directory_chain(&directory).unwrap();
        assert_eq!(
            chain.last().map(|last| last.path.as_str()),
            Some(directory.display().to_string().as_str())
        );

        // An existing directory with a looser mode is refused unchanged; the
        // preparation path must never chmod it into eligibility.
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            store
                .prepare_rollback_dir(&context.key(), "m-pinned")
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    fn private_displacement_chain(
        temp: &Path,
        name: &str,
    ) -> (PathBuf, Vec<fsops::DirectoryIdentity>) {
        use std::os::unix::fs::PermissionsExt;
        let directory = temp.join(name);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        (
            directory.clone(),
            fsops::capture_directory_chain(&directory).unwrap(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn rollback_preserves_a_user_mode_change_on_an_untouched_source() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let path = home.join(".claude/settings.json");
        std::fs::write(&path, b"before").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = fsops::object_identity(&path).unwrap();
        let (rollback_dir, displacement_parents) =
            private_displacement_chain(temp.path(), "rollback-untouched");
        // A user changes the mode after capture but before the transaction
        // displaces anything. Recovery must not widen or narrow this inode.
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        let record = Record {
            schema_version: 2,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id: "m-untouched".to_owned(),
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            rollback_dir: Some(rollback_dir.display().to_string()),
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: true,
                before_hash: Some(hash_of(b"before")),
                after_hash: Some(hash_of(b"after")),
                rollback_existed: true,
                rollback_backup: Some(rollback_dir.join("0.rollback").display().to_string()),
                rollback_hash: Some(hash_of(b"before")),
                credential: false,
                source_absent: false,
                before_identity: Some(identity.to_json()),
                stage_path: Some(test_stage_path(&path).display().to_string()),
                stage_identity: Some(identity.to_json()),
                restore_stage_path: Some(
                    test_restore_path(&Store::new(&state), &path, "m-untouched", 0)
                        .display()
                        .to_string(),
                ),
                restore_stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 41,
                        inode: 42,
                    }
                    .to_json(),
                ),
                parents: fsops::capture_parent_chain(&path).unwrap(),
                mode: None,
                baseline_mode: Some(0o600),
                pre_mode: Some(0o600),
                rollback_mode: Some(0o600),
                after_mode: Some(0o600),
                displacement_parents,
                managed_format: ManagedFormat::None,
                managed: Vec::new(),
                ..Default::default()
            }],
            ..Default::default()
        };
        rollback_record(&record, None).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640,
            "an untouched source mode belongs to the user"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_of_an_absent_first_configure_needs_no_source_mode() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::for_context(&context);
        let path = home.join(".claude/settings.json");
        let rollback_dir = store
            .prepare_rollback_dir(&context.key(), "m-absent")
            .unwrap();
        let displacement_parents = fsops::capture_directory_chain(&rollback_dir).unwrap();
        let record = Record {
            schema_version: 2,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id: "m-absent".to_owned(),
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            rollback_dir: Some(rollback_dir.display().to_string()),
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: false,
                after_hash: Some(hash_of(b"after")),
                rollback_existed: false,
                credential: false,
                source_absent: true,
                stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 31,
                        inode: 32,
                    }
                    .to_json(),
                ),
                parents: fsops::capture_parent_chain(&path).unwrap(),
                mode: None,
                baseline_mode: None,
                pre_mode: None,
                rollback_mode: None,
                after_mode: Some(0o600),
                displacement_parents,
                managed_format: ManagedFormat::None,
                managed: Vec::new(),
                ..Default::default()
            }],
            ..Default::default()
        };
        rollback_record(&record, None).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn legacy_records_never_accept_version_two_layout() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mutation_id = "m-legacy-mixed".to_owned();
        let rollback_dir = store
            .backup_dir(&context.key(), &mutation_id)
            .join("rollback");
        let record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id,
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            rollback_dir: Some(rollback_dir.display().to_string()),
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: false,
                after_hash: Some(hash_of(b"after")),
                credential: false,
                source_absent: true,
                stage_path: Some(test_stage_path(&path).display().to_string()),
                stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 33,
                        inode: 34,
                    }
                    .to_json(),
                ),
                parents: vec![fsops::DirectoryIdentity {
                    path: path
                        .parent()
                        .map(|parent| parent.display().to_string())
                        .unwrap_or_default(),
                    device: 35,
                    inode: 36,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn undo_accepts_the_actual_field_level_merge_hash() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let record = undo_record(
            &context,
            &store,
            &path,
            true,
            Some(hash_of(b"merged-with-user-edit")),
        );
        assert_ne!(record.files[0].after_hash, record.files[0].before_hash);
        store.validate_record(&context, &record).unwrap();
    }

    #[test]
    fn record_rejects_inconsistent_status_and_phase() {
        let temp = test_tempdir();
        let context = test_context(
            "claude-code",
            temp.path(),
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let store = Store::for_context(&context);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mut record = undo_record(&context, &store, &path, true, Some(hash_of(b"restored")));
        for (status, phase) in [
            ("applied", "written"),
            ("pending", "applied"),
            ("applied", "applied"),
        ] {
            record.status = status.into();
            record.phase = phase.into();
            assert_eq!(
                store.validate_record(&context, &record).unwrap_err().code,
                ErrorCode::RecoveryRequired
            );
        }
    }

    #[test]
    fn configure_distinguishes_an_absent_baseline_from_an_existing_source() {
        let temp = test_tempdir();
        let context = test_context(
            "claude-code",
            temp.path(),
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let store = Store::for_context(&context);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mut record = undo_record(&context, &store, &path, false, Some(hash_of(b"new config")));
        record.operation = "configure".into();
        record.undo_of = None;
        store.validate_record(&context, &record).unwrap();

        record.files[0].source_absent = true;
        record.files[0].before_identity = None;
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn finalizing_auth_with_missing_proof_is_recovery_only() {
        let path = Path::new("/synthetic-unopened/auth.json");
        let record = Record {
            operation: "configure".into(),
            ..Default::default()
        };
        let file = FileRecord {
            path: path.display().to_string(),
            ..Default::default()
        };
        assert_eq!(
            file_matches_after(&record, &file, Some(path))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn undo_rejects_absent_for_a_file_that_existed_before() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let record = undo_record(&context, &store, &path, true, None);
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn a_legacy_record_without_identity_proof_is_recovery_only() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mut record = undo_record(
            &context,
            &store,
            &path,
            true,
            Some(hash_of(b"merged-with-user-edit")),
        );
        record.phase.clear();
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn a_record_without_the_captured_source_object_is_recovery_only() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mut record = undo_record(
            &context,
            &store,
            &path,
            true,
            Some(hash_of(b"merged-with-user-edit")),
        );
        record.files[0].before_identity = None;
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn a_stage_outside_the_target_parent_is_recovery_only() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mut record = undo_record(
            &context,
            &store,
            &path,
            true,
            Some(hash_of(b"merged-with-user-edit")),
        );
        record.files[0].stage_path =
            Some(home.join(".alloto-stage-elsewhere").display().to_string());
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn undo_rejects_a_malformed_after_hash() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let record = undo_record(&context, &store, &path, true, Some("zz".to_owned()));
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn openclaw_file_override_accepts_only_verified_generated_siblings() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let outside = temp.path().join("elsewhere");
        std::fs::create_dir_all(&outside).unwrap();
        let path = outside.join("openclaw.json");
        let mut context = test_context("openclaw", &home, &state, Platform::MacOs);
        context.dirs.insert(
            super::super::adapters::openclaw::CONFIG_PATH_KEY,
            path.clone(),
        );
        let store = Store::new(&state);
        let record = undo_record(
            &context,
            &store,
            &path,
            true,
            Some(hash_of(b"merged-with-user-edit")),
        );
        store
            .validate_record(&context, &record)
            .expect("the deterministic generated siblings of the file override validate");

        // The stage name must be the generated pid-counter-file form for this target.
        for wrong in [
            outside.join(".alloto-stage-test"),
            outside.join(".alloto-stage-1234-0-other.json"),
            outside.join(".alloto-stage-abc-0-openclaw.json"),
            outside.join(".alloto-stage-1234-openclaw.json"),
        ] {
            let mut changed = record.clone();
            changed.files[0].stage_path = Some(wrong.display().to_string());
            assert_eq!(
                store.validate_record(&context, &changed).unwrap_err().code,
                ErrorCode::RecoveryRequired,
                "{}",
                wrong.display()
            );
        }

        // A sibling outside the target's parent is never admitted, even with the right name.
        let mut elsewhere = record.clone();
        elsewhere.files[0].stage_path = Some(
            temp.path()
                .join(".alloto-stage-1234-0-openclaw.json")
                .display()
                .to_string(),
        );
        assert_eq!(
            store
                .validate_record(&context, &elsewhere)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let traversing = crate::setup::paths::traversing_sibling_path(
            &outside,
            ".alloto-stage-1234-0-openclaw.json",
        );
        let mut traversing_record = record.clone();
        traversing_record.files[0].stage_path = Some(traversing.display().to_string());
        assert!(store.validate_record(&context, &traversing_record).is_err());

        // The restore stage is exactly the deterministic path for this mutation and index.
        for wrong in [
            outside.join(".alloto-restore-test"),
            temp.path()
                .join(".alloto-restore-m-undo-test-0-openclaw.json"),
            outside.join(".alloto-restore-m-other-0-openclaw.json"),
        ] {
            let mut changed = record.clone();
            changed.files[0].restore_stage_path = Some(wrong.display().to_string());
            assert_eq!(
                store.validate_record(&context, &changed).unwrap_err().code,
                ErrorCode::RecoveryRequired,
                "{}",
                wrong.display()
            );
        }
    }

    #[test]
    fn configure_record_requires_at_most_sixteen_well_formed_managed_fields() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mut record = undo_record(&context, &store, &path, true, Some(hash_of(b"applied")));
        record.operation = "configure".into();
        record.undo_of = None;
        record.files[0].managed_format = ManagedFormat::Jsonc;
        let field = |index: usize| ManagedField {
            path: format!("field{index}"),
            value_hash: managed_value_hash("value"),
        };
        record.files[0].managed = (0..16).map(field).collect();
        store.validate_record(&context, &record).unwrap();

        record.files[0].managed.push(field(16));
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired,
            "a seventeenth managed field is refused"
        );
        record.files[0].managed.pop();

        let mut duplicate = record.clone();
        duplicate.files[0].managed[1].path = duplicate.files[0].managed[0].path.clone();
        assert_eq!(
            store
                .validate_record(&context, &duplicate)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let mut malformed_path = record.clone();
        malformed_path.files[0].managed[0].path = "bad..path".into();
        assert_eq!(
            store
                .validate_record(&context, &malformed_path)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let mut malformed_hash = record.clone();
        malformed_hash.files[0].managed[0].value_hash = "zz".into();
        assert_eq!(
            store
                .validate_record(&context, &malformed_hash)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn a_codex_auth_record_without_the_credential_marker_is_recovery_only() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let auth = super::super::adapters::credential_path(&context).unwrap();
        let record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "codex".to_owned(),
            scope: "native".to_owned(),
            mutation_id: "m-auth-test".to_owned(),
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            files: vec![FileRecord {
                path: auth.display().to_string(),
                private: true,
                existed: false,
                after_identity: Some(
                    fsops::FileIdentity {
                        device: 1,
                        inode: 2,
                        size: 3,
                        modified_nanos: 4,
                    }
                    .to_json(),
                ),
                credential: false,
                source_absent: true,
                stage_path: Some(test_stage_path(&auth).display().to_string()),
                stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 5,
                        inode: 6,
                    }
                    .to_json(),
                ),
                parents: vec![fsops::DirectoryIdentity {
                    path: auth
                        .parent()
                        .map(|parent| parent.display().to_string())
                        .unwrap_or_default(),
                    device: 7,
                    inode: 8,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn a_rollback_without_a_reserved_restore_stage_is_recovery_only() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = super::super::adapters::potential_paths(&context)[0].clone();
        let mut record = undo_record(
            &context,
            &store,
            &path,
            true,
            Some(hash_of(b"merged-with-user-edit")),
        );
        record.files[0].restore_stage_path = None;
        record.files[0].restore_stage_identity = None;
        assert_eq!(
            store.validate_record(&context, &record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    #[ignore = "writes synthetic files; requires independently proven OS-level isolation"]
    fn rollback_recreates_a_missing_target_only_from_its_verified_backup() {
        let _guard = isolated_mutation_test_tempdir();
        let (_temp, mut record, _forward, reverse) = rollback_record_fixture(true, false);
        let path = record.files[0].path();
        let backup = record.files[0].rollback_backup_path().unwrap();

        // The fixture seals the backup owner-read-only. Relax that seal only
        // long enough to replace the bytes in place, keeping the recorded
        // inode, then restore the seal before rollback reads it.
        let original_identity = fsops::object_identity(&backup).unwrap();
        assert_eq!(
            record.files[0].rollback_backup_identity_value(),
            Some(original_identity)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&backup, b"wrong bytes").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o400)).unwrap();
        }
        assert_eq!(fsops::object_identity(&backup).unwrap(), original_identity);
        assert_eq!(fs::read(&backup).unwrap(), b"wrong bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        assert_eq!(
            rollback_record(&record, None).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert!(!path.exists());
        assert_eq!(fs::read(&reverse).unwrap(), b"after");

        // Same bytes on a separately created private inode are still not the
        // recorded backup object. The atomic rename makes the inode genuinely
        // different from the one recorded above.
        let replacement = backup.with_file_name("1.rollback.replacement");
        fsops::write_private_bytes(&replacement, b"before").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&replacement).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        fs::rename(&replacement, &backup).unwrap();
        let replacement_identity = fsops::object_identity(&backup).unwrap();
        assert_ne!(replacement_identity, original_identity);
        assert_eq!(fs::read(&backup).unwrap(), b"before");
        assert_eq!(
            record.files[0].rollback_hash_value(),
            Some(fsops::hash_bytes(b"before"))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        assert_eq!(
            rollback_record(&record, None).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert!(!path.exists());
        assert_eq!(fs::read(&reverse).unwrap(), b"after");

        record.files[0].rollback_backup_identity = Some(replacement_identity.to_json());
        rollback_record(&record, None).unwrap();
        rollback_record(&record, None).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"before");
        assert_eq!(fs::read(&reverse).unwrap(), b"after");
    }

    fn rollback_record_fixture(
        reverse: bool,
        forward: bool,
    ) -> (tempfile::TempDir, Record, PathBuf, PathBuf) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        fsops::ensure_private_dirs(&home.join(".claude")).unwrap();
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let store = Store::new(&state);
        let path = home.join(".claude/settings.json");
        let mutation_id = "m-rollback-test".to_owned();
        let before = b"before";
        let after = b"after";
        let file = FileRecord {
            path: path.display().to_string(),
            private: true,
            existed: true,
            before_hash: Some(hash_of(before)),
            after_hash: Some(hash_of(after)),
            rollback_existed: true,
            rollback_hash: Some(hash_of(before)),
            credential: false,
            source_absent: false,
            before_identity: None,
            stage_identity: None,
            parents: fsops::capture_parent_chain(&path).unwrap(),
            restore_stage_path: None,
            restore_stage_identity: None,
            mode: Some(0o600),
            ..Default::default()
        };
        let record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id,
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            files: vec![file],
            ..Default::default()
        };
        let forward_path = record.displaced_path(&record.files[0]);
        let reverse_path = record.rollback_displaced_path(&record.files[0]);
        let mut record = record;
        let file = &mut record.files[0];
        if forward {
            fsops::write_private_bytes(&forward_path, before).unwrap();
            file.before_identity = Some(fsops::object_identity(&forward_path).unwrap().to_json());
        }
        if reverse {
            fsops::write_private_bytes(&reverse_path, after).unwrap();
            file.stage_identity = Some(fsops::object_identity(&reverse_path).unwrap().to_json());
        }
        let rollback = store
            .write_rollback(&record.target_key, &record.mutation_id, 0, before)
            .unwrap();
        file.rollback_backup = Some(rollback.display().to_string());
        file.rollback_backup_identity = Some(fsops::object_identity(&rollback).unwrap().to_json());
        let restore = store.restore_stage_path(&path, &record.mutation_id, 0);
        let restore_identity = fsops::reserve_empty(&restore).unwrap();
        file.restore_stage_path = Some(restore.display().to_string());
        file.restore_stage_identity = Some(restore_identity.to_json());
        (temp, record, forward_path, reverse_path)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn rollback_restores_the_forward_sibling_after_the_output_was_moved() {
        let (_temp, record, forward, reverse) = rollback_record_fixture(true, true);
        let path = record.files[0].path();
        rollback_record(&record, None).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"before");
        assert!(!forward.exists());
        assert_eq!(fs::read(&reverse).unwrap(), b"after");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn rollback_publishes_the_reserved_restore_stage_without_a_forward_sibling() {
        let (_temp, record, _forward, reverse) = rollback_record_fixture(true, false);
        let path = record.files[0].path();
        let restore_identity = record.files[0].restore_stage_identity_value().unwrap();
        rollback_record(&record, None).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"before");
        assert_eq!(fsops::object_identity(&path).unwrap(), restore_identity);
        assert_eq!(fs::read(&reverse).unwrap(), b"after");
    }

    /// On a platform without the pinned-parent primitives, rollback must refuse
    /// before touching anything: a structured fail-closed error, the target
    /// bytes unchanged, and no displacement or restore sibling created.
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    #[test]
    fn rollback_refuses_before_modifying_files_on_an_unsupported_platform() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let path = home.join(".claude/settings.json");
        fs::write(&path, b"before").unwrap();
        let record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "claude-code".to_owned(),
            scope: "native".to_owned(),
            mutation_id: "m-unsupported-rollback".to_owned(),
            operation: "configure".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: true,
                before_hash: Some(hash_of(b"before")),
                after_hash: Some(hash_of(b"after")),
                rollback_existed: true,
                rollback_hash: Some(hash_of(b"before")),
                credential: false,
                source_absent: false,
                parents: Vec::new(),
                mode: Some(0o600),
                ..Default::default()
            }],
            ..Default::default()
        };

        assert_eq!(
            rollback_record(&record, None).unwrap_err().code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            rollback_record(&record, None).unwrap_err().code,
            ErrorCode::UnsupportedReplace
        );

        assert_eq!(fs::read(&path).unwrap(), b"before");
        assert_eq!(fs::read_dir(home.join(".claude")).unwrap().count(), 1);
        assert!(!record.displaced_path(&record.files[0]).exists());
        assert!(!record.rollback_displaced_path(&record.files[0]).exists());
    }

    #[cfg(unix)]
    #[test]
    fn saved_configure_is_reproved_before_success() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::set_permissions(home.join(".claude"), fs::Permissions::from_mode(0o700)).unwrap();
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let path = home.join(".claude/settings.json");
        std::fs::write(&path, b"alloto").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "claude-code".into(),
            scope: "native".into(),
            mutation_id: "m-applied".into(),
            undo_of: None,
            operation: "configure".into(),
            status: "applied".into(),
            phase: "applied".into(),
            created_at: 0,
            rollback_dir: None,
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: false,
                after_hash: Some(hash_of(b"alloto")),
                credential: false,
                source_absent: true,
                stage_identity: Some(fsops::object_identity(&path).unwrap().to_json()),
                parents: fsops::capture_parent_chain(&path).unwrap(),
                ..Default::default()
            }],
            opaque: Vec::new(),
            wsl: None,
        };
        verify_applied_record(&record, None).unwrap();

        // Finding a saved record is not proof; a later edit must be detected.
        std::fs::write(&path, b"later user edit").unwrap();
        assert_eq!(
            verify_applied_record(&record, None).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn undo_terminal_auth_proof_requires_the_recorded_object_and_no_backup() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::set_permissions(home.join(".codex"), fs::Permissions::from_mode(0o700)).unwrap();
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let live = super::super::adapters::credential_path(&context).unwrap();
        std::fs::write(&live, b"official").unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = fsops::identity(&live).unwrap();
        let chain = fsops::capture_parent_chain(&live).unwrap();
        let backup = live.with_file_name(".alloto-opaque-test-auth.json");
        let mut record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "codex".into(),
            scope: "native".into(),
            mutation_id: "m-undo-terminal".into(),
            undo_of: Some("m-configure".into()),
            operation: "undo".into(),
            status: "pending".into(),
            phase: "written".into(),
            created_at: 0,
            rollback_dir: None,
            files: Vec::new(),
            opaque: vec![OpaqueRecord {
                path: live.display().to_string(),
                backup: backup.display().to_string(),
                identity: identity.to_json(),
                restored: false,
                parents: chain.clone(),
                backup_parents: Vec::new(),
            }],
            wsl: None,
        };
        verify_official_restored(&record).unwrap();

        // A retained backup still present is not terminal.
        std::fs::write(&backup, b"official").unwrap();
        std::fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            verify_official_restored(&record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        std::fs::remove_file(&backup).unwrap();

        // With no recorded original, the live credential must be absent.
        record.opaque.clear();
        record.files.push(FileRecord {
            path: live.display().to_string(),
            credential: true,
            parents: chain,
            ..Default::default()
        });
        assert_eq!(
            verify_official_restored(&record).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        std::fs::remove_file(&live).unwrap();
        verify_official_restored(&record).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn archived_undo_terminal_proof_rejects_a_later_edit() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::set_permissions(home.join(".claude"), fs::Permissions::from_mode(0o700)).unwrap();
        let context = test_context("claude-code", &home, &state, Platform::MacOs);
        let path = home.join(".claude/settings.json");
        std::fs::write(&path, b"alloto config").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = fsops::object_identity(&path).unwrap();
        let chain = fsops::capture_parent_chain(&path).unwrap();
        let forward = path.with_file_name(".alloto-displaced-m-undo-forward-settings.json");
        std::fs::rename(&path, &forward).unwrap();

        let record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "claude-code".into(),
            scope: "native".into(),
            mutation_id: "m-undo".into(),
            undo_of: Some("m-configure".into()),
            operation: "undo".into(),
            status: "pending".into(),
            phase: "written".into(),
            created_at: 0,
            rollback_dir: None,
            files: vec![FileRecord {
                path: path.display().to_string(),
                private: true,
                existed: false,
                after_hash: None,
                credential: false,
                source_absent: false,
                rollback_existed: true,
                rollback_hash: Some(hash_of(b"alloto config")),
                before_identity: Some(identity.to_json()),
                parents: chain,
                ..Default::default()
            }],
            opaque: Vec::new(),
            wsl: None,
        };

        // A later edit is a different terminal state: report recovery instead
        // of appending the archived undo's commit line.
        std::fs::write(&path, b"later user edit").unwrap();
        assert_eq!(
            verify_undo_terminal(&record, None).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(fs::read(&path).unwrap(), b"later user edit");
        assert_eq!(fs::read(&forward).unwrap(), b"alloto config");

        // Leaving the later edit alone and removing it restores the recorded
        // terminal (absent) state.
        std::fs::remove_file(&path).unwrap();
        verify_undo_terminal(&record, None).unwrap();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn undo_recovery_waits_for_the_recorded_credential_sibling() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        // `write_private_bytes` proves the fixture parent is exactly 0700; the
        // tempdir inherits the runner umask and is typically 0755.
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            fs::metadata(temp.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let store = Store::new(&temp.path().join("state"));
        let context = crate::setup::execute::test_context(
            "codex",
            temp.path(),
            &store.root,
            super::super::paths::Platform::current(),
        );
        let config = temp.path().join("config");
        let live = temp.path().join("credential");
        let official = temp.path().join("official-backup");
        let recorded = temp.path().join("recorded-local");
        let rollback = temp.path().join("rollback-sibling");
        fsops::write_private_bytes(&config, b"restored config").unwrap();
        fsops::write_private_bytes(&official, b"synthetic official").unwrap();
        fsops::write_private_bytes(&recorded, b"synthetic local").unwrap();
        let official_identity = fsops::identity(&official).unwrap();
        let rollback_identity = fsops::identity(&recorded).unwrap();
        let chain = fsops::capture_parent_chain(&live).unwrap();
        let active = Record {
            target_key: "codex@native".into(),
            mutation_id: "m-configure".into(),
            operation: "configure".into(),
            status: "applied".into(),
            phase: "applied".into(),
            ..Default::default()
        };
        store.save_record(&active).unwrap();
        let undo = Record {
            target_key: active.target_key.clone(),
            mutation_id: "m-undo".into(),
            undo_of: Some(active.mutation_id.clone()),
            operation: "undo".into(),
            status: "pending".into(),
            phase: "written".into(),
            files: vec![
                FileRecord {
                    path: config.display().to_string(),
                    after_hash: Some(hash_of(b"restored config")),
                    stage_identity: Some(fsops::object_identity(&config).unwrap().to_json()),
                    parents: chain.clone(),
                    ..Default::default()
                },
                FileRecord {
                    path: live.display().to_string(),
                    credential: true,
                    rollback_backup: Some(rollback.display().to_string()),
                    rollback_identity: Some(rollback_identity.to_json()),
                    parents: chain.clone(),
                    ..Default::default()
                },
            ],
            opaque: vec![OpaqueRecord {
                path: live.display().to_string(),
                backup: official.display().to_string(),
                identity: official_identity.to_json(),
                restored: false,
                parents: chain,
                backup_parents: Vec::new(),
            }],
            ..Default::default()
        };

        fsops::write_private_bytes(&rollback, b"other synthetic file").unwrap();
        let other = fsops::identity(&rollback).unwrap();
        for expected_sibling in [Some(other), None] {
            if expected_sibling.is_none() {
                fs::remove_file(&rollback).unwrap();
            }
            assert_eq!(
                store
                    .try_finalize(&context, &undo, Some(&live))
                    .unwrap_err()
                    .code,
                ErrorCode::RecoveryRequired
            );
            assert!(!live.exists());
            assert_eq!(fsops::identity(&official).unwrap(), official_identity);
            assert_eq!(fsops::identity(&rollback).ok(), expected_sibling);
            assert_eq!(fs::read(&config).unwrap(), b"restored config");
            assert!(store.load_record(&undo.target_key).unwrap().is_some());
            assert!(!store.undo_archive_path(&undo).exists());
        }

        fs::rename(&recorded, &rollback).unwrap();
        assert!(store.try_finalize(&context, &undo, Some(&live)).unwrap());
        assert_eq!(fsops::identity(&live).unwrap(), official_identity);
        assert!(!official.exists());
        assert_eq!(fsops::identity(&rollback).unwrap(), rollback_identity);
        assert!(store.undo_archived(&undo).unwrap());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_failed_write_after_signing_out_leaves_the_older_sign_in_aside() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let live = temp.path().join("credential");
        let earlier = temp.path().join("earlier");
        fs::create_dir(&earlier).unwrap();
        fs::set_permissions(&earlier, fs::Permissions::from_mode(0o700)).unwrap();
        let official = earlier.join("official-0");
        fsops::write_private_bytes(&official, b"synthetic official").unwrap();
        let mut record = Record {
            schema_version: 2,
            operation: "configure".into(),
            rollback_dir: Some(temp.path().join("now").display().to_string()),
            opaque: vec![OpaqueRecord {
                path: live.display().to_string(),
                backup: official.display().to_string(),
                identity: fsops::identity(&official).unwrap().to_json(),
                restored: false,
                parents: fsops::capture_parent_chain(&live).unwrap(),
                backup_parents: fsops::capture_directory_chain(&earlier).unwrap(),
            }],
            ..Default::default()
        };
        rollback_record(&record, Some(&live)).unwrap();
        assert!(official.exists() && !live.exists());

        // The write that moved it aside does bring it back.
        record.rollback_dir = Some(earlier.display().to_string());
        rollback_record(&record, Some(&live)).unwrap();
        assert!(!official.exists() && live.exists());
    }

    #[cfg(unix)]
    #[test]
    fn client_files_terminal_ignores_a_failed_auth_file() {
        use std::os::unix::fs::PermissionsExt;
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::set_permissions(home.join(".codex"), fs::Permissions::from_mode(0o700)).unwrap();
        let context = test_context("codex", &home, &state, Platform::MacOs);
        let config = home.join(".codex/config.toml");
        std::fs::write(&config, b"alloto").unwrap();
        std::fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let auth = home.join(".codex/auth.json");
        let chain = fsops::capture_parent_chain(&config).unwrap();
        let record = Record {
            schema_version: 1,
            target_key: context.key(),
            client_id: "codex".into(),
            scope: "native".into(),
            mutation_id: "m-applied".into(),
            undo_of: None,
            operation: "configure".into(),
            status: "applied".into(),
            phase: "applied".into(),
            created_at: 0,
            rollback_dir: None,
            files: vec![
                FileRecord {
                    path: config.display().to_string(),
                    private: true,
                    existed: false,
                    after_hash: Some(hash_of(b"alloto")),
                    credential: false,
                    source_absent: true,
                    stage_identity: Some(fsops::object_identity(&config).unwrap().to_json()),
                    parents: chain.clone(),
                    ..Default::default()
                },
                FileRecord {
                    path: auth.display().to_string(),
                    credential: true,
                    parents: chain,
                    ..Default::default()
                },
            ],
            opaque: Vec::new(),
            wsl: None,
        };
        assert!(client_files_terminal(&record, Some(auth.as_path())).unwrap());

        std::fs::write(&config, b"later user edit").unwrap();
        assert!(!client_files_terminal(&record, Some(auth.as_path())).unwrap());
    }

    #[test]
    fn batch_two_managed_formats_round_trip_and_accept_well_formed_fields() {
        for (format, name) in [
            (ManagedFormat::QwenCode, "qwen_code"),
            (ManagedFormat::CopilotCli, "copilot_cli"),
            (ManagedFormat::Antigravity, "antigravity"),
            (ManagedFormat::Zed, "zed"),
            (ManagedFormat::KimiCode, "kimi_code"),
            (ManagedFormat::GrokBuild, "grok_build"),
            (ManagedFormat::ZCode, "z_code"),
        ] {
            let serialized = serde_json::to_string(&format).unwrap();
            assert_eq!(serialized, format!("\"{name}\""));
            let parsed: ManagedFormat = serde_json::from_str(&serialized).unwrap();
            assert_eq!(parsed, format);
            let fields = [ManagedField {
                path: "model".to_owned(),
                value_hash: managed_value_hash("value"),
            }];
            assert!(managed_fields_valid(format, &fields), "{name}");
            assert!(!managed_fields_valid(format, &[]), "{name}");
            assert!(format != ManagedFormat::None, "{name}");
        }
    }

    #[test]
    fn batch_three_managed_formats_round_trip_and_require_fields_except_none() {
        for (format, name) in [
            (ManagedFormat::HermesAgent, "hermes_agent"),
            (ManagedFormat::Omp, "omp"),
            (ManagedFormat::Goose, "goose"),
        ] {
            let serialized = serde_json::to_string(&format).unwrap();
            assert_eq!(serialized, format!("\"{name}\""));
            let parsed: ManagedFormat = serde_json::from_str(&serialized).unwrap();
            assert_eq!(parsed, format);
            let fields = [ManagedField {
                path: "model.default".to_owned(),
                value_hash: managed_value_hash("value"),
            }];
            assert!(managed_fields_valid(format, &fields), "{name}");
            assert!(!managed_fields_valid(format, &[]), "{name}");
            assert!(format != ManagedFormat::None, "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn state_directories_are_created_private_and_inherited_ones_are_refused() {
        let temp = test_tempdir();
        let state = temp.path().join("state");
        let context = test_context("claude-code", temp.path(), &state, Platform::Windows);
        let store = Store::for_context(&context);
        store.ensure_dirs().unwrap();
        for directory in [
            state.clone(),
            state.join("targets"),
            state.join("backups"),
            state.join("history"),
            state.join("locks"),
        ] {
            fsops::verify_private_directory(&directory).unwrap();
        }

        let inherited = temp.path().join("inherited-state");
        std::fs::create_dir(&inherited).unwrap();
        let code = Store::new(&inherited).ensure_dirs().unwrap_err().code;
        assert!(matches!(
            code,
            ErrorCode::UnsafePath | ErrorCode::PermissionDenied
        ));
    }
}
