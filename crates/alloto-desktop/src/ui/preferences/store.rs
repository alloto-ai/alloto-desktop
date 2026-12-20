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
//!   verbatim across a save, so another tool's data is not dropped.
//! - Disabled switches are written explicitly, so `false` is not confused with
//!   a missing field.
//!
//! Writes are atomic and private: a fresh same-directory temporary file is
//! created with `0600`, flushed and synced, then renamed over the destination.
//! A missing parent directory is created with `0700`. A failed write leaves the
//! previous file untouched and removes the temporary file. A read never writes.
//! The explicit modes are Unix guarantees; on Windows the record inherits the
//! ACL of the confirmed data directory chosen by the installer owner.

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
use super::{PreferenceApi, PreferenceError, SettingsPreferences};

/// The format version this build writes and the newest it can read.
pub const FORMAT_VERSION: u32 = 1;

/// A preferences file larger than this is treated as corrupt instead of being
/// read into memory. Real records are a few hundred bytes.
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
/// Every variant is produced before any write, so the original file remains
/// exactly as it was and the UI can explain what happened and what to do next.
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
    /// The record could not be written. Any existing file is untouched.
    WriteFailed,
}

/// Every approved persisted preference, plus preserved unknown lines.
///
/// This is the full on-disk shape. The UI still only consumes
/// [`SettingsPreferences`]; keeping the full record here lets a save of the two
/// switches preserve the language, model, scope, and unknown fields it did not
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

    /// Replace only the two switches the current UI owns, leaving every other
    /// field and every unknown line untouched.
    pub fn apply_settings(&mut self, settings: SettingsPreferences) {
        self.sync_new_models = settings.sync_new_models;
        self.auto_update = settings.auto_update;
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
/// an automatic update nor a manual installer overwrite will clean.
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
    pub fn load_record(&self) -> Result<StoredPreferences, StoreError> {
        match self.read_existing()? {
            Some(contents) => parse(&contents),
            None => Ok(StoredPreferences::default()),
        }
    }

    /// Atomically replace the record.
    ///
    /// If a file already exists it is parsed first. A corrupt or newer-format
    /// file is returned as an error and is left byte-for-byte untouched; this
    /// call never repairs or resets it silently.
    pub fn save_record(&self, record: &StoredPreferences) -> Result<(), StoreError> {
        validate_record(record)?;
        if let Some(existing) = self.read_existing()? {
            // Refuse to overwrite a file this build cannot understand. A
            // valid older same-version record is fine to normalize on save.
            parse(&existing)?;
        }
        write_atomic(&self.path, &render(record))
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
        self.load_record()
            .map(|record| record.settings())
            .map_err(|_| PreferenceError::ReadFailed)
    }

    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError> {
        // A failed read means the file is corrupt, unreadable, or from a newer
        // version. Writing a blank-based record would silently reset values
        // this run never saw, so fail without touching the file.
        let mut record = self
            .load_record()
            .map_err(|_| PreferenceError::WriteFailed)?;
        record.apply_settings(preferences);
        self.save_record(&record)
            .map_err(|_| PreferenceError::WriteFailed)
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

fn write_atomic(path: &Path, contents: &str) -> Result<(), StoreError> {
    let parent = prepare_parent(path)?;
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

    fs::rename(&temporary, path).map_err(|_| StoreError::WriteFailed)?;
    guard.armed = false;

    // Best-effort durability of the directory entry. A failure here cannot
    // corrupt the already-renamed record, so it does not turn a successful
    // save into an error.
    #[cfg(unix)]
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }

    Ok(())
}

fn prepare_parent(path: &Path) -> Result<&Path, StoreError> {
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

    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(parent)
            .map_err(|_| StoreError::WriteFailed)?;
        // The mode above is still filtered by the process umask. Set the
        // directory we just created explicitly so every umask gets 0700.
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|_| StoreError::WriteFailed)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(parent).map_err(|_| StoreError::WriteFailed)?;

    if parent.is_dir() {
        Ok(parent)
    } else {
        Err(StoreError::WriteFailed)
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
