//! The durable preferences record and its independent file store.
//!
//! The file lives outside the installation directory so an automatic update or
//! an installer overwrite never touches it. The path is injected instead of
//! guessed: the platform binding stays disabled until the installer owner
//! confirms which directory it will never clean, and #17 remains the single
//! owner of its backup/state paths.
//!
//! The format is a small, versioned `key = value` document:
//!
//! ```text
//! version = 1
//! language = system
//! sync_new_models = false
//! auto_update = false
//! remember_key = false
//! selected_model = claude-sonnet-4
//! target_scope = native
//! ```
//!
//! Only the approved typed preferences are stored: language, the two switches,
//! the "remember this device" choice, the model ID the user explicitly chose,
//! and the target scope. No API key, key material, draft input, model catalog
//! response, or "last validated" authorization result is ever written here.
//!
//! The record is deliberately forward-compatible in both directions:
//!
//! - Fields added by a newer build default when an older file omits them.
//! - A file written by a newer format version is refused, not rewritten.
//! - Unknown same-version keys (and hand-written `#` comments) are preserved
//!   verbatim across an update, so another tool's data is not dropped.
//! - Keys reserved for credentials, catalog payloads, and validation results
//!   are refused instead of being preserved and rewritten.
//! - Disabled switches are written explicitly, so `false` is not confused with
//!   a missing field.
//!
//! Updates are field-level and serialized: a same-directory `.lock` file is
//! acquired before the latest record is read, held through validation, the
//! atomic replacement, and the directory sync, and released only at the end.
//! A caller therefore submits only the fields the user changed, and a
//! concurrent writer cannot have its newer model, scope, or unknown entries
//! overwritten by a stale snapshot.
//!
//! Writes are atomic and private: a fresh same-directory temporary file is
//! created with `0600`, flushed and synced, then renamed over the destination.
//! A missing immediate parent directory is created with `0700` and its own
//! parent is synced before the first record is acknowledged. A failed write
//! before the rename leaves the previous file untouched and removes the
//! temporary file. A failed sync after the rename is reported as an uncertain
//! commit, never as success. A read never writes.
//!
//! Replacement is Unix-only. On Windows and every other non-Unix target the
//! store is explicitly unavailable: reads and writes return
//! [`StoreError::UnsupportedPlatform`] without touching a file or directory,
//! until durable replacement and the inherited ACL behavior are tested.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use super::super::contract::Scope;
use super::super::copy::LanguageSetting;
use super::{PreferenceApi, PreferenceError, SettingsChanges, SettingsPreferences};

/// The format version this build writes and the newest it can read.
pub const FORMAT_VERSION: u32 = 1;

/// A preferences file larger than this is treated as corrupt instead of being
/// read into memory. The same bound applies to a record this build is about to
/// write, so a reader can never reject bytes this build just acknowledged.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;

const KEY_VERSION: &str = "version";
const KEY_LANGUAGE: &str = "language";
const KEY_SYNC_NEW_MODELS: &str = "sync_new_models";
const KEY_AUTO_UPDATE: &str = "auto_update";
const KEY_REMEMBER_KEY: &str = "remember_key";
const KEY_SELECTED_MODEL: &str = "selected_model";
const KEY_TARGET_SCOPE: &str = "target_scope";

/// Why a preferences file could not be read or safely replaced.
///
/// Every variant except [`StoreError::WriteUncertain`] is produced before the
/// destination changes, so the original file remains exactly as it was and the
/// UI can explain what happened and what to do next. No variant carries a
/// field value, so a diagnostic never echoes secret or catalog data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The file exists but could not be read, or was not valid UTF-8.
    Unreadable,
    /// The file is larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// The file is not a valid record. `line` is the 1-based physical line.
    Invalid { line: usize },
    /// A non-empty file has no `version` line.
    MissingVersion,
    /// The file was written by a newer format version. It is never rewritten.
    FutureVersion(u32),
    /// A line names a field this store must never persist (credential, model
    /// catalog, or validation material). `line` is the 1-based physical line;
    /// the value is deliberately not included in the error.
    ReservedField { line: usize },
    /// The bytes this build would write do not parse back to the same record
    /// (for example a scope value whose surrounding whitespace would be
    /// trimmed). The original file is untouched.
    NotRoundTrip,
    /// The rendered record would exceed [`MAX_FILE_BYTES`], so readers could
    /// reject it. The original file is untouched.
    RecordTooLarge,
    /// This platform has no tested durable replacement path. Nothing was read
    /// or written.
    UnsupportedPlatform,
    /// The record could not be written before it replaced the destination. Any
    /// existing file is untouched.
    WriteFailed,
    /// The rename replaced the destination, but syncing the directory entry
    /// failed. The new bytes may be visible but their durability after a crash
    /// is unconfirmed; callers must not assume the previous file is intact.
    WriteUncertain,
}

/// A field-level update applied to the latest record under the store lock.
///
/// `None` (and [`SelectedModelChange::Keep`]) means "keep what is on disk".
/// Callers must set only the fields the user actually changed; a stale snapshot
/// of another field is never rewritten.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreferenceChanges {
    /// The user's language choice.
    pub language: Option<LanguageSetting>,
    /// Check for new models automatically at launch.
    pub sync_new_models: Option<bool>,
    /// Check for signed updates automatically.
    pub auto_update: Option<bool>,
    /// Remember the API key on this device. This is the user's choice only;
    /// no key material is part of this record.
    pub remember_key: Option<bool>,
    /// How to treat the explicitly selected model ID.
    pub selected_model: SelectedModelChange,
    /// Where configuration is applied; the distribution name is part of a WSL
    /// target's identity.
    pub scope: Option<Scope>,
}

impl PreferenceChanges {
    fn apply_to(&self, record: &mut StoredPreferences) {
        if let Some(language) = self.language {
            record.language = language;
        }
        if let Some(sync_new_models) = self.sync_new_models {
            record.sync_new_models = sync_new_models;
        }
        if let Some(auto_update) = self.auto_update {
            record.auto_update = auto_update;
        }
        if let Some(remember_key) = self.remember_key {
            record.remember_key = remember_key;
        }
        match &self.selected_model {
            SelectedModelChange::Keep => {}
            SelectedModelChange::Clear => record.selected_model = None,
            SelectedModelChange::Select(model) => {
                record.selected_model = Some(model.clone());
            }
        }
        if let Some(scope) = &self.scope {
            record.scope = scope.clone();
        }
    }

    /// Reject an impossible submitted value before creating any directory or
    /// lock file. Validation is repeated on the merged record afterwards.
    fn validate_submitted(&self) -> Result<(), StoreError> {
        let mut probe = StoredPreferences::default();
        self.apply_to(&mut probe);
        validate_record(&probe)
    }
}

/// How a field-level update treats the explicitly selected model ID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SelectedModelChange {
    /// Keep the value currently on disk.
    #[default]
    Keep,
    /// Remove the explicit selection.
    Clear,
    /// Replace it with this model ID.
    Select(String),
}

/// Every approved persisted preference, plus preserved unknown lines.
///
/// This is the full on-disk shape. The UI still only consumes
/// [`SettingsPreferences`]; keeping the full record here lets a field-level
/// update preserve the language, model, scope, and unknown fields it did not
/// change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPreferences {
    /// The user's language choice; the system locale is the default.
    pub language: LanguageSetting,
    /// Check for new models automatically at launch.
    pub sync_new_models: bool,
    /// Check for signed updates automatically.
    pub auto_update: bool,
    /// Remember the API key on this device. This is the user's choice only;
    /// no key material is part of this record.
    pub remember_key: bool,
    /// The model ID the user explicitly selected, if any. This is the ID only,
    /// never a model-catalog response.
    pub selected_model: Option<String>,
    /// Where configuration is applied; the distribution name is part of a WSL
    /// target's identity.
    pub scope: Scope,
    unknown: Vec<String>,
}

impl Default for StoredPreferences {
    fn default() -> Self {
        Self {
            language: LanguageSetting::System,
            sync_new_models: false,
            auto_update: false,
            remember_key: false,
            selected_model: None,
            scope: Scope::Native,
            unknown: Vec::new(),
        }
    }
}

impl StoredPreferences {
    /// The subset the current UI reads and writes.
    pub fn settings(&self) -> SettingsPreferences {
        SettingsPreferences {
            sync_new_models: self.sync_new_models,
            auto_update: self.auto_update,
        }
    }

    /// Unknown same-version lines preserved from the file, in their original
    /// order, without line terminators.
    pub fn unknown_fields(&self) -> &[String] {
        &self.unknown
    }
}

/// A durable preferences store rooted at an injected file path.
///
/// The path is injected so callers (and tests) choose the directory. Production
/// wiring must wait for the installer owner to confirm a directory that neither
/// an automatic update nor a manual installer overwrite will clean. The chosen
/// directory must not be writable by other users: the store creates its lock
/// file and record inside it with owner-only permissions.
#[derive(Clone, Debug)]
pub struct FilePreferences {
    path: PathBuf,
}

impl FilePreferences {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The exact file this store reads and replaces.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read the full record. A missing file is a first launch and yields
    /// defaults; it is not created by this call.
    ///
    /// Non-Unix targets report [`StoreError::UnsupportedPlatform`] and touch
    /// nothing, because no durable replacement path has been tested there.
    pub fn load_record(&self) -> Result<StoredPreferences, StoreError> {
        if !cfg!(unix) {
            return Err(StoreError::UnsupportedPlatform);
        }
        match self.read_existing()? {
            Some(contents) => parse(&contents),
            None => Ok(StoredPreferences::default()),
        }
    }

    /// Apply only the submitted fields to the latest on-disk record.
    ///
    /// The same-directory lock is held from the latest read through the rename
    /// and directory sync, so a concurrent writer cannot lose a field this
    /// caller did not submit. A missing file starts from defaults. A corrupt or
    /// newer-format file is returned as an error and is left byte-for-byte
    /// untouched; this call never repairs or resets it silently.
    pub fn update(&self, changes: PreferenceChanges) -> Result<(), StoreError> {
        self.update_with_after_read(changes, || {})
    }

    fn update_with_after_read<H: FnOnce()>(
        &self,
        changes: PreferenceChanges,
        after_read: H,
    ) -> Result<(), StoreError> {
        if !cfg!(unix) {
            return Err(StoreError::UnsupportedPlatform);
        }
        changes.validate_submitted()?;
        let parent = prepare_parent(&self.path)?;
        let file_name = self.path.file_name().ok_or(StoreError::WriteFailed)?;
        let _lock = ParentLock::acquire(parent, file_name)?;

        let mut record = match self.read_existing()? {
            Some(contents) => parse(&contents)?,
            None => StoredPreferences::default(),
        };
        after_read();
        changes.apply_to(&mut record);
        validate_record(&record)?;
        let rendered = render_checked(&record)?;
        write_atomic(&self.path, parent, &rendered)
    }

    fn read_existing(&self) -> Result<Option<String>, StoreError> {
        // Bound the allocation before reading. The post-read check still runs
        // in case the file grew between the two calls.
        match fs::metadata(&self.path) {
            Ok(metadata) if metadata.len() > MAX_FILE_BYTES as u64 => {
                return Err(StoreError::TooLarge);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::Unreadable),
        }
        match fs::read(&self.path) {
            Ok(bytes) => {
                if bytes.len() > MAX_FILE_BYTES {
                    return Err(StoreError::TooLarge);
                }
                let contents = String::from_utf8(bytes).map_err(|_| StoreError::Unreadable)?;
                Ok(Some(contents))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(StoreError::Unreadable),
        }
    }
}

impl PreferenceApi for FilePreferences {
    fn load(&self) -> Result<SettingsPreferences, PreferenceError> {
        match self.load_record() {
            Ok(record) => Ok(record.settings()),
            Err(StoreError::UnsupportedPlatform) => Err(PreferenceError::Unavailable),
            Err(_) => Err(PreferenceError::ReadFailed),
        }
    }

    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError> {
        // The current UI owns exactly these two switches. A later wiring must
        // submit only the switch that actually changed through
        // `save_changes`; this compatibility method deliberately still submits
        // both and never rewrites any other field it did not see.
        let update = PreferenceChanges {
            sync_new_models: Some(preferences.sync_new_models),
            auto_update: Some(preferences.auto_update),
            ..PreferenceChanges::default()
        };
        self.update(update).map_err(preference_error)
    }

    fn save_changes(&self, changes: SettingsChanges) -> Result<(), PreferenceError> {
        let update = PreferenceChanges {
            sync_new_models: changes.sync_new_models,
            auto_update: changes.auto_update,
            ..PreferenceChanges::default()
        };
        self.update(update).map_err(preference_error)
    }
}

fn preference_error(error: StoreError) -> PreferenceError {
    match error {
        StoreError::UnsupportedPlatform => PreferenceError::Unavailable,
        StoreError::WriteUncertain => PreferenceError::WriteUncertain,
        _ => PreferenceError::WriteFailed,
    }
}

fn validate_record(record: &StoredPreferences) -> Result<(), StoreError> {
    // An empty model ID would round-trip as "no selection" and silently lose
    // the caller's intent. Refuse instead of normalizing.
    if record.selected_model.as_deref() == Some("") {
        return Err(StoreError::WriteFailed);
    }
    if let Scope::Wsl { distro } = &record.scope
        && distro.is_empty()
    {
        return Err(StoreError::WriteFailed);
    }
    Ok(())
}

/// Refuse fields that this store must never carry. Unknown third-party fields
/// are preserved, but a credential, catalog payload, or validation result is
/// not allowed to survive our rewrite.
fn is_reserved_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    const RESERVED: &[&str] = &[
        "api_key",
        "apikey",
        "authorization",
        "authorization_result",
        "catalog",
        "catalog_response",
        "credential",
        "credentials",
        "last_validated",
        "model_catalog",
        "models",
        "password",
        "passphrase",
        "secret",
        "token",
        "validated",
        "validation",
    ];
    RESERVED.contains(&normalized.as_str())
        || normalized.ends_with("_key")
        || normalized.contains("secret")
        || normalized.contains("token")
        || normalized.contains("password")
        || normalized.contains("credential")
        || normalized.contains("authorization")
        || normalized.contains("catalog")
        || normalized.contains("validated")
        || normalized.contains("validation")
}

fn parse(contents: &str) -> Result<StoredPreferences, StoreError> {
    // A UTF-8 BOM is not part of the format but is harmless to accept.
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    let mut record = StoredPreferences::default();
    let mut version = None;
    let mut seen: HashSet<&str> = HashSet::new();

    for (index, raw_line) in contents.split('\n').enumerate() {
        let line_number = index + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        if line.trim_start().starts_with('#') {
            record.unknown.push(line.to_owned());
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(StoreError::Invalid { line: line_number });
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.is_empty() {
            return Err(StoreError::Invalid { line: line_number });
        }

        let known = match key {
            KEY_VERSION => {
                reject_duplicate(&mut seen, KEY_VERSION, line_number)?;
                version = Some(parse_version(value, line_number)?);
                true
            }
            KEY_LANGUAGE => {
                reject_duplicate(&mut seen, KEY_LANGUAGE, line_number)?;
                record.language = parse_language(value, line_number)?;
                true
            }
            KEY_SYNC_NEW_MODELS => {
                reject_duplicate(&mut seen, KEY_SYNC_NEW_MODELS, line_number)?;
                record.sync_new_models = parse_bool(value, line_number)?;
                true
            }
            KEY_AUTO_UPDATE => {
                reject_duplicate(&mut seen, KEY_AUTO_UPDATE, line_number)?;
                record.auto_update = parse_bool(value, line_number)?;
                true
            }
            KEY_REMEMBER_KEY => {
                reject_duplicate(&mut seen, KEY_REMEMBER_KEY, line_number)?;
                record.remember_key = parse_bool(value, line_number)?;
                true
            }
            KEY_SELECTED_MODEL => {
                reject_duplicate(&mut seen, KEY_SELECTED_MODEL, line_number)?;
                record.selected_model = if value.is_empty() {
                    None
                } else {
                    Some(decode(value, line_number)?)
                };
                true
            }
            KEY_TARGET_SCOPE => {
                reject_duplicate(&mut seen, KEY_TARGET_SCOPE, line_number)?;
                record.scope = parse_scope(value, line_number)?;
                true
            }
            _ => false,
        };

        if !known {
            if is_reserved_key(key) {
                return Err(StoreError::ReservedField { line: line_number });
            }
            // Preserve another build's or another tool's line exactly. It is
            // never interpreted by this build.
            record.unknown.push(line.to_owned());
        }
    }

    let Some(version) = version else {
        return Err(StoreError::MissingVersion);
    };
    if version > FORMAT_VERSION {
        return Err(StoreError::FutureVersion(version));
    }
    Ok(record)
}

fn reject_duplicate(
    seen: &mut HashSet<&'static str>,
    key: &'static str,
    line: usize,
) -> Result<(), StoreError> {
    if seen.insert(key) {
        Ok(())
    } else {
        // A repeated known key is ambiguous. Refuse rather than let the last
        // line silently win.
        Err(StoreError::Invalid { line })
    }
}

fn parse_version(value: &str, line: usize) -> Result<u32, StoreError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(StoreError::Invalid { line });
    }
    let version = value
        .parse::<u32>()
        .map_err(|_| StoreError::Invalid { line })?;
    if version == 0 {
        return Err(StoreError::Invalid { line });
    }
    Ok(version)
}

fn parse_bool(value: &str, line: usize) -> Result<bool, StoreError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(StoreError::Invalid { line }),
    }
}

fn parse_language(value: &str, line: usize) -> Result<LanguageSetting, StoreError> {
    match value {
        "system" => Ok(LanguageSetting::System),
        "english" => Ok(LanguageSetting::English),
        "chinese" => Ok(LanguageSetting::Chinese),
        _ => Err(StoreError::Invalid { line }),
    }
}

fn parse_scope(value: &str, line: usize) -> Result<Scope, StoreError> {
    if value == "native" {
        return Ok(Scope::Native);
    }
    if let Some(distro) = value.strip_prefix("wsl:") {
        if distro.is_empty() {
            return Err(StoreError::Invalid { line });
        }
        return Ok(Scope::Wsl {
            distro: decode(distro, line)?,
        });
    }
    Err(StoreError::Invalid { line })
}

/// Escape the characters that would change the record's line structure. `=`
/// is left alone because values are split at the first `=` only.
fn encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => encoded.push_str("\\\\"),
            '\n' => encoded.push_str("\\n"),
            '\r' => encoded.push_str("\\r"),
            '\t' => encoded.push_str("\\t"),
            other => encoded.push(other),
        }
    }
    encoded
}

fn decode(value: &str, line: usize) -> Result<String, StoreError> {
    let mut decoded = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        match characters.next() {
            Some('\\') => decoded.push('\\'),
            Some('n') => decoded.push('\n'),
            Some('r') => decoded.push('\r'),
            Some('t') => decoded.push('\t'),
            _ => return Err(StoreError::Invalid { line }),
        }
    }
    Ok(decoded)
}

fn render(record: &StoredPreferences) -> String {
    let mut out = String::new();
    push_field(&mut out, KEY_VERSION, &FORMAT_VERSION.to_string());
    push_field(&mut out, KEY_LANGUAGE, language_name(record.language));
    push_field(
        &mut out,
        KEY_SYNC_NEW_MODELS,
        bool_name(record.sync_new_models),
    );
    push_field(&mut out, KEY_AUTO_UPDATE, bool_name(record.auto_update));
    push_field(&mut out, KEY_REMEMBER_KEY, bool_name(record.remember_key));
    let selected_model = record
        .selected_model
        .as_deref()
        .map(encode)
        .unwrap_or_default();
    push_field(&mut out, KEY_SELECTED_MODEL, &selected_model);
    let scope = match &record.scope {
        Scope::Native => "native".to_owned(),
        Scope::Wsl { distro } => format!("wsl:{}", encode(distro)),
    };
    push_field(&mut out, KEY_TARGET_SCOPE, &scope);
    for line in &record.unknown {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Render, then prove a reader of this same build would accept exactly the
/// bytes we are about to replace with. This rejects a record larger than the
/// read bound and values that would be normalized on the way back in (for
/// example a scope with leading or trailing whitespace).
fn render_checked(record: &StoredPreferences) -> Result<String, StoreError> {
    let rendered = render(record);
    if rendered.len() > MAX_FILE_BYTES {
        return Err(StoreError::RecordTooLarge);
    }
    if parse(&rendered)? != *record {
        return Err(StoreError::NotRoundTrip);
    }
    Ok(rendered)
}

fn push_field(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(" =");
    if !value.is_empty() {
        out.push(' ');
        out.push_str(value);
    }
    out.push('\n');
}

fn language_name(language: LanguageSetting) -> &'static str {
    match language {
        LanguageSetting::System => "system",
        LanguageSetting::English => "english",
        LanguageSetting::Chinese => "chinese",
    }
}

fn bool_name(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

#[cfg(unix)]
fn lock_path(parent: &Path, file_name: &std::ffi::OsStr) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(file_name);
    name.push(".lock");
    parent.join(name)
}

/// An exclusive same-directory lock held for one read-modify-replace cycle.
///
/// The lock lives in a sibling file so it survives replacing the record itself
/// (renaming over the record would leave a new inode unlocked). The file is
/// retained after release: unlinking it would let a later lock live on a
/// different inode than a waiter that already opened the old one.
struct ParentLock {
    file: File,
}

#[cfg(unix)]
impl ParentLock {
    fn acquire(parent: &Path, file_name: &std::ffi::OsStr) -> Result<Self, StoreError> {
        let path = lock_path(parent, file_name);
        for _ in 0..8 {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true).mode(0o600);
            let file = options.open(&path).map_err(|_| StoreError::WriteFailed)?;

            // The lock file must be our regular file, not a symlink or a
            // special file another writer could redirect. The parent is
            // expected to be private; this check keeps a caller-chosen
            // existing directory honest too.
            let opened = file.metadata().map_err(|_| StoreError::WriteFailed)?;
            let listed = fs::symlink_metadata(&path).map_err(|_| StoreError::WriteFailed)?;
            if !opened.is_file() || listed.file_type().is_symlink() || !same_file(&opened, &listed)
            {
                return Err(StoreError::WriteFailed);
            }

            file.lock().map_err(|_| StoreError::WriteFailed)?;

            // Re-check after locking. If another process replaced the lock
            // path in between, our lock is not the one the next writer will
            // take; retry on the current file.
            let relisted = fs::symlink_metadata(&path).map_err(|_| StoreError::WriteFailed)?;
            let held = file.metadata().map_err(|_| StoreError::WriteFailed)?;
            if relisted.file_type().is_symlink() || !same_file(&held, &relisted) {
                continue;
            }
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| StoreError::WriteFailed)?;
            return Ok(Self { file });
        }
        Err(StoreError::WriteFailed)
    }
}

#[cfg(not(unix))]
impl ParentLock {
    fn acquire(_parent: &Path, _file_name: &std::ffi::OsStr) -> Result<Self, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
}

impl Drop for ParentLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn write_atomic(path: &Path, parent: &Path, contents: &str) -> Result<(), StoreError> {
    write_atomic_with(
        path,
        parent,
        contents,
        |temporary, destination| fs::rename(temporary, destination),
        sync_directory,
    )
}

fn write_atomic_with<R, S>(
    path: &Path,
    parent: &Path,
    contents: &str,
    rename: R,
    sync_directory: S,
) -> Result<(), StoreError>
where
    R: FnOnce(&Path, &Path) -> std::io::Result<()>,
    S: FnOnce(&Path) -> std::io::Result<()>,
{
    let file_name = path.file_name().ok_or(StoreError::WriteFailed)?;

    let (mut file, temporary) = create_temporary(parent, file_name)?;
    let mut guard = TemporaryGuard {
        path: temporary.clone(),
        armed: true,
    };

    let write_result = (|| -> std::io::Result<()> {
        file.write_all(contents.as_bytes())?;
        file.flush()?;
        // A crash after this point still leaves the previous file intact: the
        // rename below is the only step that changes the destination.
        file.sync_all()?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    // Close before rename so Windows can replace the destination.
    drop(file);
    write_result.map_err(|_| StoreError::WriteFailed)?;

    rename(&temporary, path).map_err(|_| StoreError::WriteFailed)?;
    guard.armed = false;

    // The rename has replaced the destination. A directory sync failure means
    // the new bytes may not survive a crash, so it must not be reported as a
    // successful commit; the previous file is no longer guaranteed either.
    sync_directory(parent).map_err(|_| StoreError::WriteUncertain)?;
    Ok(())
}

fn prepare_parent(path: &Path) -> Result<&Path, StoreError> {
    prepare_parent_with(path, sync_directory)
}

#[cfg(unix)]
fn prepare_parent_with<S>(path: &Path, mut sync_directory: S) -> Result<&Path, StoreError>
where
    S: FnMut(&Path) -> std::io::Result<()>,
{
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or(StoreError::WriteFailed)?;
    if parent.exists() {
        return if parent.is_dir() {
            Ok(parent)
        } else {
            Err(StoreError::WriteFailed)
        };
    }

    // Find the deepest existing ancestor, then create each missing level from
    // the top down. Every created directory's parent is synced after the
    // creation, so the first record is not acknowledged until each new
    // directory entry is durable.
    let mut missing = Vec::new();
    let mut current = parent;
    loop {
        if current.exists() {
            if !current.is_dir() {
                return Err(StoreError::WriteFailed);
            }
            break;
        }
        missing.push(current);
        current = match current.parent() {
            Some(next) if !next.as_os_str().is_empty() => next,
            _ => Path::new("."),
        };
        if current.exists() {
            if !current.is_dir() {
                return Err(StoreError::WriteFailed);
            }
            break;
        }
    }

    let mut created = Vec::new();
    for directory in missing.iter().rev() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false).mode(0o700);
        match builder.create(directory) {
            Ok(()) => created.push(*directory),
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists && directory.is_dir() => {}
            Err(_) => {
                remove_created_directories(&created);
                return Err(StoreError::WriteFailed);
            }
        }
        // The mode above is still filtered by the process umask. Set the
        // directory explicitly so every umask gets 0700. A directory another
        // writer created in the same race is ours to tighten too.
        if fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).is_err() {
            remove_created_directories(&created);
            return Err(StoreError::WriteFailed);
        }

        let ancestor = match directory.parent() {
            Some(ancestor) if !ancestor.as_os_str().is_empty() => ancestor,
            _ => Path::new("."),
        };
        if sync_directory(ancestor).is_err() {
            // The record was not written yet, so this is a clean pre-rename
            // failure. Remove the directories whose entries we could not make
            // durable.
            remove_created_directories(&created);
            return Err(StoreError::WriteFailed);
        }
    }

    if parent.is_dir() {
        Ok(parent)
    } else {
        Err(StoreError::WriteFailed)
    }
}

#[cfg(unix)]
fn remove_created_directories(created: &[&Path]) {
    for directory in created.iter().rev() {
        let _ = fs::remove_dir(directory);
    }
}

#[cfg(not(unix))]
fn prepare_parent_with<S>(_path: &Path, _sync_directory: S) -> Result<&Path, StoreError>
where
    S: FnOnce(&Path) -> std::io::Result<()>,
{
    Err(StoreError::UnsupportedPlatform)
}

fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "directory sync is Unix-only",
        ))
    }
}

fn create_temporary(
    parent: &Path,
    file_name: &std::ffi::OsStr,
) -> Result<(File, PathBuf), StoreError> {
    static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

    for _ in 0..16 {
        let counter = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut temporary_name = OsString::from(".");
        temporary_name.push(file_name);
        temporary_name.push(format!(".tmp-{}-{counter}", std::process::id()));
        let temporary = parent.join(temporary_name);

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);

        match options.open(&temporary) {
            Ok(file) => return Ok((file, temporary)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(StoreError::WriteFailed),
        }
    }
    Err(StoreError::WriteFailed)
}

struct TemporaryGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TemporaryGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "alloto-preferences-store-unit-{}-{nanos}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).expect("create unit temporary tree");
            Self { root }
        }

        fn file(&self) -> PathBuf {
            self.root.join("data").join("preferences.conf")
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn concurrent_field_updates_keep_both_writers_changes() {
        let tree = TempTree::new();
        let path = tree.file();
        fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
        fs::write(
            &path,
            "version = 1\nselected_model = old\ntarget_scope = native\nkeep_me = yes\n",
        )
        .expect("seed record");

        let first_store = FilePreferences::new(&path);
        let second_store = first_store.clone();
        let (read_tx, read_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel();

        let first = std::thread::spawn(move || {
            let changes = PreferenceChanges {
                auto_update: Some(true),
                ..PreferenceChanges::default()
            };
            first_store
                .update_with_after_read(changes, || {
                    read_tx.send(()).expect("report first read");
                    go_rx.recv().expect("wait for second writer");
                })
                .expect("first update");
        });

        // The first writer has read the old record and is still holding the
        // lock. A second writer must wait rather than replace from its own
        // snapshot.
        read_rx.recv().expect("first writer read");
        let (done_tx, done_rx) = mpsc::channel();
        let second = std::thread::spawn(move || {
            let changes = PreferenceChanges {
                selected_model: SelectedModelChange::Select("chosen".to_owned()),
                scope: Some(Scope::wsl("Ubuntu-24.04")),
                ..PreferenceChanges::default()
            };
            let result = second_store.update(changes);
            done_tx.send(result).expect("report second update");
        });

        assert!(
            done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "a concurrent update must wait for the field-level lock"
        );

        go_tx.send(()).expect("release first writer");
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second writer completes")
            .expect("second update");
        first.join().expect("join first writer");
        second.join().expect("join second writer");

        let record = FilePreferences::new(&path)
            .load_record()
            .expect("load merged record");
        assert!(record.auto_update, "the first writer's field is present");
        assert_eq!(record.selected_model.as_deref(), Some("chosen"));
        assert_eq!(record.scope, Scope::wsl("Ubuntu-24.04"));
        assert_eq!(
            record.unknown_fields(),
            ["keep_me = yes"],
            "unknown entries survive both writers"
        );
    }

    #[test]
    fn preference_error_keeps_uncertain_and_unsupported_distinct() {
        assert_eq!(
            preference_error(StoreError::WriteUncertain),
            PreferenceError::WriteUncertain
        );
        assert_eq!(
            preference_error(StoreError::UnsupportedPlatform),
            PreferenceError::Unavailable
        );
        assert_eq!(
            preference_error(StoreError::WriteFailed),
            PreferenceError::WriteFailed
        );
        assert_eq!(
            preference_error(StoreError::FutureVersion(9)),
            PreferenceError::WriteFailed
        );
    }

    #[test]
    fn rename_failure_keeps_the_previous_record_and_removes_the_temporary() {
        let tree = TempTree::new();
        let parent = tree.root.clone();
        let path = parent.join("preferences.conf");
        fs::write(&path, "version = 1\n").expect("write previous record");

        let error = write_atomic_with(
            &path,
            &parent,
            "version = 1\nauto_update = true\n",
            |_temporary, _destination| Err(std::io::Error::other("injected rename failure")),
            |_directory| Ok(()),
        )
        .expect_err("rename failure");

        assert_eq!(error, StoreError::WriteFailed);
        assert_eq!(
            fs::read_to_string(&path).expect("read previous record"),
            "version = 1\n"
        );
        assert!(
            fs::read_dir(&parent)
                .expect("read parent")
                .all(|entry| !entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp-")),
            "the temporary file is removed after a pre-rename failure"
        );
    }

    #[test]
    fn directory_sync_failure_after_rename_is_uncertain_not_success() {
        let tree = TempTree::new();
        let parent = tree.root.clone();
        let path = parent.join("preferences.conf");
        fs::write(&path, "version = 1\n").expect("write previous record");

        let error = write_atomic_with(
            &path,
            &parent,
            "version = 1\nauto_update = true\n",
            |temporary, destination| fs::rename(temporary, destination),
            |_directory| Err(std::io::Error::other("injected directory sync failure")),
        )
        .expect_err("directory sync failure");

        assert_eq!(error, StoreError::WriteUncertain);
        assert_eq!(
            fs::read_to_string(&path).expect("read replaced record"),
            "version = 1\nauto_update = true\n",
            "the rename happened, so the previous file must not be reported as intact"
        );
    }

    #[test]
    fn first_directory_sync_failure_is_not_acknowledged() {
        let tree = TempTree::new();
        let path = tree.file();

        let error = prepare_parent_with(&path, |_directory| {
            Err(std::io::Error::other("injected first-create sync failure"))
        })
        .expect_err("first-create sync failure");

        assert_eq!(error, StoreError::WriteFailed);
        assert!(
            !path.parent().expect("parent").exists(),
            "a directory whose entry could not be synced is not left behind"
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_symlinked_lock_file_is_refused() {
        let tree = TempTree::new();
        let parent = tree.root.clone();
        let path = parent.join("preferences.conf");
        let lock = lock_path(&parent, path.file_name().expect("file name"));
        let target = parent.join("target");
        fs::write(&target, "keep").expect("write symlink target");
        std::os::unix::fs::symlink(&target, &lock).expect("create lock symlink");

        let error = FilePreferences::new(&path)
            .update(PreferenceChanges::default())
            .expect_err("symlinked lock file");

        assert_eq!(error, StoreError::WriteFailed);
        assert_eq!(fs::read_to_string(&target).expect("read target"), "keep");
        assert!(!path.exists());
    }
}
