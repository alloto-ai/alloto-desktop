//! Private per-target records, immutable baselines, and the durable journal.
//!
//! Records contain path names and SHA-256 hashes only. They never contain an
//! API key, credential bytes, or a rendered client configuration. For each
//! managed configuration field Alloto records only a one-way hash of the value
//! it applied, which lets undo prove the field is still ours and revert it
//! without ever storing the user's key. Baseline copies are kept read-only
//! under the private state directory.

use std::fs::{self, OpenOptions};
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
    fn is_valid(&self) -> bool {
        !self.path.is_empty()
            && self.path.len() <= 128
            && !self.path.starts_with('.')
            && !self.path.ends_with('.')
            && !self.path.contains("..")
            && self
                .path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
            && ContentHash::parse(&self.value_hash).is_some()
    }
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
    #[serde(default)]
    pub managed_format: ManagedFormat,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed: Vec<ManagedField>,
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
    pub files: Vec<FileRecord>,
    #[serde(default)]
    pub opaque: Vec<OpaqueRecord>,
}

impl Record {
    pub fn is_applied(&self) -> bool {
        self.operation == "configure" && self.status == "applied" && self.phase == "applied"
    }

    pub fn displaced_path(&self, file: &FileRecord) -> PathBuf {
        self.displacement_sibling(file, "forward")
    }

    fn rollback_displaced_path(&self, file: &FileRecord) -> PathBuf {
        self.displacement_sibling(file, "rollback")
    }

    fn displacement_sibling(&self, file: &FileRecord, phase: &str) -> PathBuf {
        let path = file.path();
        let name = path.file_name().expect("validated target path");
        path.with_file_name(format!(
            ".alloto-displaced-{}-{phase}-{}",
            self.mutation_id,
            name.to_string_lossy()
        ))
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
        if record.schema_version != 1
            || record.target_key != context.key()
            || context.state_root != self.root
            || record.client_id != context.client.as_str()
            || record.scope != context.scope.as_string()
            || !valid_id(&record.mutation_id)
            || !matches!(record.operation.as_str(), "configure" | "undo")
            || (record.operation == "undo" && !record.undo_of.as_deref().is_some_and(valid_id))
            || (record.operation == "configure" && record.undo_of.is_some())
            || record.files.is_empty()
            || !(record.is_applied()
                || record.status == "pending"
                    && matches!(record.phase.as_str(), "staged" | "written"))
        {
            return Err(recovery());
        }
        let allowed = super::adapters::potential_paths(context);
        let auth = super::adapters::credential_path(context);
        let roots = context.allowed_roots();
        let mut paths = std::collections::HashSet::new();
        for (index, file) in record.files.iter().enumerate() {
            let path = file.path();
            if !allowed.contains(&path) || !paths.insert(path.clone()) {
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
                    || !stage_name.starts_with(".alloto-stage-")
                    || file.stage_identity_value().is_none()
                {
                    return Err(recovery());
                }
                super::paths::ensure_safe_path(&roots, &stage)?;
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
                let Some(restore_name) = restore.file_name().and_then(|name| name.to_str()) else {
                    return Err(recovery());
                };
                if restore.parent() != path.parent()
                    || !restore_name.starts_with(".alloto-restore-")
                    || file.restore_stage_identity_value().is_none()
                {
                    return Err(recovery());
                }
                super::paths::ensure_safe_path(&roots, &restore)?;
            }
            if auth.as_ref() == Some(&path) {
                let undo = record.operation == "undo";
                let rollback = file.rollback_identity_value();
                let had_official =
                    !undo && record.opaque.iter().any(|opaque| opaque.path() == path);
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
                    let expected = self.opaque_rollback_path(&path, &record.mutation_id, index);
                    if backup.as_ref() != Some(&expected) {
                        return Err(recovery());
                    }
                    super::paths::ensure_safe_path(&roots, &expected)?;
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
                let mut managed_paths = std::collections::HashSet::new();
                let managed_valid = if record.operation == "configure" {
                    if file.managed_format == ManagedFormat::None {
                        file.managed.is_empty()
                    } else {
                        !file.managed.is_empty()
                            && file.managed.len() <= 8
                            && file
                                .managed
                                .iter()
                                .all(|field| field.is_valid() && managed_paths.insert(&field.path))
                    }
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
            if auth.as_ref() != Some(&path)
                || !paths.contains(&path)
                || item.identity().is_none()
                || item.parents.is_empty()
                || backup.parent() != path.parent()
                || !valid_name
            {
                return Err(recovery());
            }
            super::paths::ensure_safe_path(&roots, &backup)?;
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
        }
        Ok(())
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
        serde_json::from_slice(&bytes).map(Some).map_err(|error| {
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
            let record: Record = serde_json::from_slice(&bytes).map_err(|error| {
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

    pub fn save_record(&self, record: &Record) -> Result<(), Issue> {
        self.ensure_dirs()?;
        let bytes = serde_json::to_vec_pretty(record)
            .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))?;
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
        let active: Record = serde_json::from_slice(&bytes).map_err(|_| recovery())?;
        if !Self::matches_undo_source(undo, &active)
            || self.load_record(&undo.target_key)?.is_some()
        {
            return Err(recovery());
        }
        Ok(true)
    }

    fn archive_record(&self, undo: &Record) -> Result<(), Issue> {
        let active = self.load_record(&undo.target_key)?.ok_or_else(recovery)?;
        if !Self::matches_undo_source(undo, &active) {
            return Err(recovery());
        }
        fsops::archive_noclobber(
            &self.record_path(&undo.target_key),
            &self.undo_archive_path(undo),
        )
    }

    pub fn finish_undo(&self, undo: &Record) -> Result<(), Issue> {
        let credential = credential_path_for(undo);
        verify_undo_terminal(undo, credential.as_deref())?;
        self.archive_record(undo)?;
        verify_undo_terminal(undo, credential.as_deref())?;
        self.journal_commit(&undo.mutation_id, &undo.target_key)
    }

    pub fn backup_dir(&self, target_key: &str, mutation_id: &str) -> PathBuf {
        self.backups_dir()
            .join(digest(target_key))
            .join(mutation_id)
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
        fsops::ensure_private_dirs(&directory)?;
        fsops::protect_directory(&directory);
        let path = directory.join(format!("{index}.baseline"));
        fsops::write_private_bytes(&path, bytes)?;
        fsops::protect_private_file(&path);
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
        let directory = self.backup_dir(target_key, mutation_id).join("rollback");
        super::paths::ensure_safe_path(std::slice::from_ref(&self.root), &directory)?;
        fsops::ensure_private_dirs(&directory)?;
        fsops::protect_directory(&directory);
        let path = directory.join(format!("{index}.rollback"));
        fsops::write_private_bytes(&path, bytes)?;
        fsops::protect_private_file(&path);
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
        let mut bytes = serde_json::to_vec(line)
            .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))?;
        bytes.push(b'\n');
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
        fsops::sync_directory(&self.root)?;
        Ok(())
    }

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
        let Some(bytes) = fsops::read_optional(&path)? else {
            return Ok(RecoverReport::default());
        };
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
            self.discard_journal_tail(&bytes, complete)?;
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
                let context = resolve(&record)?;
                self.validate_record(&context, &record)?;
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
                    sync_record_parents(&record)?;
                    fsops::sync_directory(&self.targets_dir())?;
                    return Ok(true);
                }
                self.try_finalize(&record, credential.as_deref())
            })();
            match outcome {
                Ok(true) => {
                    self.journal_commit(&mutation_id, &event.target_key)?;
                }
                Ok(false) => {
                    self.journal_abort(&mutation_id, &event.target_key)?;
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

    fn try_finalize(&self, record: &Record, credential: Option<&Path>) -> Result<bool, Issue> {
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
        }
        if record.operation == "undo"
            && !self
                .load_record(&record.target_key)?
                .is_some_and(|active| Self::matches_undo_source(record, &active))
        {
            return Err(recovery());
        }
        let mut all_after = true;
        for file in &record.files {
            all_after &= file_matches_after(record, file, credential)?;
        }
        // Non-credential files already at their terminal state must not be
        // rolled back because only the official-auth proof failed. Leave the
        // record pending for a later safe retry instead.
        let protected = client_files_terminal(record, credential)?;
        if all_after || protected {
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
    Ok((unfinished, complete))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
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
        return fsops::verify_pinned_opaque_pair(
            &backup,
            rollback,
            &file.path(),
            official,
            &file.parents,
        );
    }
    if file.expects_absent() {
        // Absence alone does not prove that the undo moved the expected bytes.
        let identity = file.before_identity_value().ok_or_else(recovery)?;
        let hash = file.rollback_hash_value().ok_or_else(recovery)?;
        return fsops::verify_pinned_absent_and_file(
            &file.path(),
            &record.displaced_path(file),
            &file.parents,
            identity,
            hash,
        );
    }
    if let (Some(identity), Some(hash)) = (file.stage_identity_value(), file.after()) {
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
    }
    for opaque in &record.opaque {
        let identity = opaque.identity().ok_or_else(recovery)?;
        if !fsops::verify_pinned_opaque_file(&opaque.backup_path(), &opaque.parents, identity)? {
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
        fsops::verify_opaque_restored(
            &opaque.path(),
            &opaque.backup_path(),
            identity,
            &opaque.parents,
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
        .chain(record.opaque.iter().map(|opaque| &opaque.parents))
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
    if fsops::verify_pinned_absent(&forward, &file.parents)? {
        return Ok(false);
    }
    let Some(identity) = file.before_identity_value() else {
        return Err(unknown_rollback(file));
    };
    let Some(hash) = file.rollback_hash_value() else {
        return Err(unknown_rollback(file));
    };
    if !fsops::verify_pinned_file(&forward, &file.parents, identity, hash)? {
        return Err(unknown_rollback(file));
    }
    fsops::move_verified(&forward, &file.path(), identity, hash, &file.parents)?;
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
            fsops::retain_opaque(
                &file.path(),
                &record.rollback_displaced_path(file),
                after_identity,
                &file.parents,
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
                if !fsops::verify_pinned_absent(&backup, &file.parents)? {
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
            fsops::restore_opaque(&file.path(), &backup, rollback_identity, &file.parents)?;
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

    if file.rollback_existed {
        let (Some(restore_hash), Some(restore_identity)) = (restore_hash, restore_identity) else {
            return Err(recovery());
        };
        if matches!(
            &current,
            Some((identity, hash)) if *identity == restore_identity && *hash == restore_hash
        ) {
            // The durable restore stage was already published.
            cleanup_restore_stage(file);
            if !fsops::verify_pinned_file(&path, &file.parents, restore_identity, restore_hash)? {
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
            // source is still in place.
            cleanup_restore_stage(file);
            let identity = file.before_identity_value().ok_or_else(recovery)?;
            if !fsops::verify_pinned_file(&path, &file.parents, identity, restore_hash)? {
                return Err(unknown_rollback(file));
            }
            return Ok(());
        }
    }

    match current {
        Some((identity, hash)) if identity == source_identity && hash == source_hash => {
            fsops::move_verified(
                &path,
                &record.rollback_displaced_path(file),
                source_identity,
                source_hash,
                &file.parents,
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
            if !fsops::verify_pinned_absent(&reverse, &file.parents)? {
                if !fsops::verify_pinned_file(
                    &reverse,
                    &file.parents,
                    source_identity,
                    source_hash,
                )? {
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
    let Some(backup) = file.rollback_backup_path() else {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    };
    let Some((bytes, backup_identity, backup_hash)) = fsops::read_verified_bytes(&backup)? else {
        return Err(recovery());
    };
    if backup_hash != restore_hash || Some(backup_identity) != file.rollback_backup_identity_value()
    {
        return Err(recovery());
    }
    let Some(stage_path) = file.restore_stage_path_path() else {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    };
    let mode = file
        .mode
        .unwrap_or(if file.private { 0o600 } else { 0o644 });
    let mut stage = fsops::open_stage(
        &stage_path,
        restore_identity,
        &file.parents,
        file.private,
        mode,
    )?;
    // Keep the stage for the next recovery if publishing is interrupted.
    stage.disarm();
    fsops::fill_staged(&mut stage, &bytes)?;
    fsops::commit_staged(&stage, &path)?;
    if !fsops::verify_pinned_file(&path, &file.parents, restore_identity, restore_hash)? {
        return Err(unknown_rollback(file));
    }
    Ok(())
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
        match fsops::opaque_state(
            &opaque.path(),
            &opaque.backup_path(),
            &opaque.parents,
            identity,
        )? {
            fsops::OpaqueState::BackupPresent => {
                fsops::restore_opaque(
                    &opaque.path(),
                    &opaque.backup_path(),
                    identity,
                    &opaque.parents,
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
                path.with_file_name(".alloto-restore-test")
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
            files: Vec::new(),
            opaque: Vec::new(),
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
    fn managed_value_hashes_are_stable_and_domain_separated() {
        assert_eq!(managed_value_hash("model-a"), managed_value_hash("model-a"));
        assert_ne!(managed_value_hash("model-a"), managed_value_hash("model-b"));
        // Not the same digest as a plain SHA-256 of the value.
        let plain = fsops::hash_bytes(b"model-a").hex();
        assert_ne!(managed_value_hash("model-a"), plain);
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use crate::setup::execute::{isolated_mutation_test_tempdir, test_context, test_tempdir};
    use crate::setup::paths::Platform;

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
            mutation_id,
            undo_of: Some("m-configure".to_owned()),
            operation: "undo".to_owned(),
            status: "pending".to_owned(),
            phase: "written".to_owned(),
            created_at: 0,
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
                stage_path: Some(
                    path.with_file_name(".alloto-stage-test")
                        .display()
                        .to_string(),
                ),
                stage_identity: Some(
                    fsops::ObjectIdentity {
                        device: 5,
                        inode: 6,
                    }
                    .to_json(),
                ),
                restore_stage_path: Some(
                    path.with_file_name(".alloto-restore-test")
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
            }],
            opaque: Vec::new(),
        }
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
                stage_path: Some(
                    auth.with_file_name(".alloto-stage-test")
                        .display()
                        .to_string(),
                ),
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
        fsops::protect_private_file(&backup);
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
        fsops::protect_private_file(&replacement);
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
        std::fs::create_dir_all(home.join(".claude")).unwrap();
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
            std::fs::write(&forward_path, before).unwrap();
            file.before_identity = Some(fsops::object_identity(&forward_path).unwrap().to_json());
        }
        if reverse {
            std::fs::write(&reverse_path, after).unwrap();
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
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
            files: Vec::new(),
            opaque: vec![OpaqueRecord {
                path: live.display().to_string(),
                backup: backup.display().to_string(),
                identity: identity.to_json(),
                restored: false,
                parents: chain.clone(),
            }],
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
        let temp = test_tempdir();
        let store = Store::new(&temp.path().join("state"));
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
                store.try_finalize(&undo, Some(&live)).unwrap_err().code,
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
        assert!(store.try_finalize(&undo, Some(&live)).unwrap());
        assert_eq!(fsops::identity(&live).unwrap(), official_identity);
        assert!(!official.exists());
        assert_eq!(fsops::identity(&rollback).unwrap(), rollback_identity);
        assert!(store.undo_archived(&undo).unwrap());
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
        };
        assert!(client_files_terminal(&record, Some(auth.as_path())).unwrap());

        std::fs::write(&config, b"later user edit").unwrap();
        assert!(!client_files_terminal(&record, Some(auth.as_path())).unwrap());
    }
}
