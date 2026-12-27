//! The durable preferences record and its independent file store.
//!
//! The file lives outside the installation directory so an automatic update or
//! an installer overwrite never touches it. The ordinary macOS launch injects
//! the effective account's `Library/Application Support/Alloto/desktop` path;
//! the ordinary Windows launch injects the current user's
//! `LocalAppData\AllotoData\desktop` path, outside the NSIS install root; tests
//! inject a temporary path instead. #17 remains the single owner of its
//! backup/state paths.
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
//! - Unknown same-version boolean flags with lowercase identifier names are
//!   preserved verbatim. Comments, opaque extension values and reserved names
//!   are refused, leaving the original file untouched. Free-form text cannot
//!   safely be copied without knowing its schema.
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
//! Writes are atomic and private: the directory chain and the fresh private
//! temporary descriptor are checked before record bytes are written. On macOS
//! the checks are ownership, mode and ACL grants, missing directories are
//! created with `0700`, and every writer syncs their ancestors. On Windows the
//! checks reject symlinks/reparse points and non-regular files, every directory
//! in the checked chain is held open with sharing that denies delete/rename for
//! the whole operation, and the record inherits the current user's profile
//! ACLs. The temporary file is synced before it replaces the destination. A
//! failed write before the rename leaves the previous file untouched and
//! removes the temporary file. A failed macOS directory sync after the rename is
//! reported as an uncertain commit, never as success. A read never writes.
//!
//! The backend supports absolute, symlink-free paths on local macOS APFS with
//! ownership enforced, and absolute, reparse-point-free paths in the
//! current-user Windows profile. Windows has no portable way to sync a
//! directory entry through `std`, so there the atomic rename is the publication
//! guarantee and no `WriteUncertain` is reported after a successful rename.
//! Other platforms return [`StoreError::UnsupportedPlatform`] without touching
//! a file or directory.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

use super::super::contract::Scope;
use super::super::copy::LanguageSetting;
use super::{
    LoadedPreferences, PreferenceApi, PreferenceError, SettingsChanges, SettingsPreferences,
};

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
    /// A comment or an unknown field outside the safe boolean extension
    /// grammar. The diagnostic deliberately includes no name or value.
    OpaqueField { line: usize },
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
    /// Fill a genuinely absent remember-key field with this effective
    /// first-launch default. The store applies it only when the latest record
    /// (read under the same lock) has no `remember_key` line, so an explicit
    /// value written by another window, including an explicit `false`, always
    /// wins.
    pub seed_remember_key: Option<bool>,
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
            record.remember_key_present = true;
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
#[derive(Clone, Debug)]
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
    /// True when the parsed record actually carried a `remember_key` line.
    /// A genuinely absent field is not an explicit `false`, so a first-launch
    /// default may still fill it once. Rendering always emits the line, so
    /// this is deliberately excluded from equality: two records with the same
    /// values are the same record whether or not the field was present.
    remember_key_present: bool,
    unknown: Vec<String>,
}

impl PartialEq for StoredPreferences {
    fn eq(&self, other: &Self) -> bool {
        self.language == other.language
            && self.sync_new_models == other.sync_new_models
            && self.auto_update == other.auto_update
            && self.remember_key == other.remember_key
            && self.selected_model == other.selected_model
            && self.scope == other.scope
            && self.unknown == other.unknown
    }
}

impl Eq for StoredPreferences {}

impl Default for StoredPreferences {
    fn default() -> Self {
        let SettingsPreferences {
            sync_new_models,
            auto_update,
        } = SettingsPreferences::default();
        Self {
            language: LanguageSetting::System,
            sync_new_models,
            auto_update,
            remember_key: false,
            selected_model: None,
            scope: Scope::Native,
            remember_key_present: false,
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

    /// True when the parsed record carried an explicit remember-key line.
    /// A genuinely absent field (an older record) is not the same as an
    /// explicit `false`, so the first launch may still seed the effective
    /// default once.
    pub fn has_remember_key(&self) -> bool {
        self.remember_key_present
    }
}

/// A durable preferences store rooted at an injected file path.
///
/// The path is injected so callers (and tests) choose the directory. The
/// ordinary macOS launch passes the effective account's shared
/// `Alloto/desktop` path; the ordinary Windows launch passes
/// `LocalAppData\AllotoData\desktop`, outside the NSIS install root. Test
/// builders pass an explicit temporary file. On macOS the chosen directory
/// must be owned by the current user, no ancestor may grant other users write
/// access, and symlinks and ACL grants are not supported. On Windows reparse
/// points and non-regular files are refused.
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
    /// Targets other than macOS and Windows report
    /// [`StoreError::UnsupportedPlatform`] and touch nothing.
    pub fn load_record(&self) -> Result<StoredPreferences, StoreError> {
        if !cfg!(any(target_os = "macos", windows)) {
            return Err(StoreError::UnsupportedPlatform);
        }
        let Some(_checked) =
            checked_parent(&self.path, false, |_, _| Ok(())).map_err(|_| StoreError::Unreadable)?
        else {
            return Ok(StoredPreferences::default());
        };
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
        self.update_returning_remember_key(changes).map(drop)
    }

    fn update_returning_remember_key(
        &self,
        changes: PreferenceChanges,
    ) -> Result<bool, StoreError> {
        self.update_with(changes, sync_parent_directory, || {})
    }

    fn update_with(
        &self,
        changes: PreferenceChanges,
        sync_ancestor: impl FnMut(&Path, &File) -> std::io::Result<()>,
        after_read: impl FnOnce(),
    ) -> Result<bool, StoreError> {
        if !cfg!(any(target_os = "macos", windows)) {
            return Err(StoreError::UnsupportedPlatform);
        }
        changes.validate_submitted()?;
        let checked =
            checked_parent(&self.path, true, sync_ancestor)?.ok_or(StoreError::WriteFailed)?;
        let parent = self.path.parent().ok_or(StoreError::WriteFailed)?;
        let file_name = self.path.file_name().ok_or(StoreError::WriteFailed)?;
        let _lock = ParentLock::acquire(parent, file_name)?;

        let mut record = match self.read_existing()? {
            Some(contents) => parse(&contents)?,
            None => StoredPreferences::default(),
        };
        after_read();
        changes.apply_to(&mut record);
        // Fill the remember-key default only into a genuinely missing field.
        // This runs on the latest record read under the same lock, so an
        // explicit value another window already wrote (including an explicit
        // `false`) is present here and wins over this stale first-launch
        // default.
        if !record.remember_key_present
            && let Some(seed) = changes.seed_remember_key
        {
            record.remember_key = seed;
            record.remember_key_present = true;
        }
        validate_record(&record)?;
        let rendered = render_checked(&record)?;
        write_atomic_with(
            &self.path,
            parent,
            &rendered,
            |temporary, destination| fs::rename(temporary, destination),
            |directory_path| sync_parent_directory(directory_path, &checked.directory),
        )?;
        Ok(record.remember_key)
    }

    /// The account file beside the record. A build before it refuses a record
    /// with a line it does not know, so the account has a file of its own.
    fn account_file(&self) -> Self {
        Self::new(self.path.with_file_name("account"))
    }

    fn write_whole(&self, contents: &str) -> Result<(), StoreError> {
        let checked = checked_parent(&self.path, true, sync_parent_directory)?
            .ok_or(StoreError::WriteFailed)?;
        let parent = self.path.parent().ok_or(StoreError::WriteFailed)?;
        let file_name = self.path.file_name().ok_or(StoreError::WriteFailed)?;
        let _lock = ParentLock::acquire(parent, file_name)?;
        write_atomic_with(
            &self.path,
            parent,
            contents,
            |temporary, destination| fs::rename(temporary, destination),
            |directory_path| sync_parent_directory(directory_path, &checked.directory),
        )
    }

    #[cfg(target_os = "macos")]
    fn read_existing(&self) -> Result<Option<String>, StoreError> {
        use std::io::Read;
        let file = match macos::file_options().read(true).open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::Unreadable),
        };
        if macos::check_file(&file, false)
            .map_err(|_| StoreError::Unreadable)?
            .len()
            > MAX_FILE_BYTES as u64
        {
            return Err(StoreError::TooLarge);
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError::Unreadable)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(StoreError::TooLarge);
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| StoreError::Unreadable)
    }

    #[cfg(target_os = "windows")]
    fn read_existing(&self) -> Result<Option<String>, StoreError> {
        use std::io::Read;
        let file = match windows::open_file_read(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::Unreadable),
        };
        if windows::check_file(&file)
            .map_err(|_| StoreError::Unreadable)?
            .len()
            > MAX_FILE_BYTES as u64
        {
            return Err(StoreError::TooLarge);
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError::Unreadable)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(StoreError::TooLarge);
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| StoreError::Unreadable)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn read_existing(&self) -> Result<Option<String>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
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

    fn load_full(&self) -> Result<LoadedPreferences, PreferenceError> {
        let history = (|| -> Result<LoadedPreferences, StoreError> {
            if !cfg!(any(target_os = "macos", windows)) {
                return Err(StoreError::UnsupportedPlatform);
            }
            let Some(_checked) = checked_parent(&self.path, false, |_, _| Ok(()))
                .map_err(|_| StoreError::Unreadable)?
            else {
                return Ok(LoadedPreferences::default());
            };
            match self.read_existing()? {
                Some(contents) => {
                    let record = parse(&contents)?;
                    Ok(LoadedPreferences {
                        settings: record.settings(),
                        language: record.language,
                        // A genuinely absent field is `None`, not an explicit
                        // `false`, so the first change can seed the effective
                        // first-launch default.
                        remember_key: record.remember_key_present.then_some(record.remember_key),
                    })
                }
                None => Ok(LoadedPreferences::default()),
            }
        })();
        history.map_err(|error| match error {
            StoreError::UnsupportedPlatform => PreferenceError::Unavailable,
            _ => PreferenceError::ReadFailed,
        })
    }

    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError> {
        // Compatibility for callers that own exactly these two switches. The
        // UI submits only the switch that actually changed through
        // `save_changes`; this method still never rewrites any other field.
        let update = PreferenceChanges {
            sync_new_models: Some(preferences.sync_new_models),
            auto_update: Some(preferences.auto_update),
            ..PreferenceChanges::default()
        };
        self.update(update).map_err(preference_error)
    }

    fn save_changes(
        &self,
        changes: SettingsChanges,
        remember_key_seed: Option<bool>,
    ) -> Result<bool, PreferenceError> {
        let update = PreferenceChanges {
            sync_new_models: changes.sync_new_models,
            auto_update: changes.auto_update,
            seed_remember_key: remember_key_seed,
            ..PreferenceChanges::default()
        };
        self.update_returning_remember_key(update)
            .map_err(preference_error)
    }

    fn save_language(
        &self,
        language: LanguageSetting,
        remember_key_seed: Option<bool>,
    ) -> Result<bool, PreferenceError> {
        let update = PreferenceChanges {
            language: Some(language),
            seed_remember_key: remember_key_seed,
            ..PreferenceChanges::default()
        };
        self.update_returning_remember_key(update)
            .map_err(preference_error)
    }

    fn save_remember_key(&self, remember_key: bool) -> Result<(), PreferenceError> {
        let update = PreferenceChanges {
            remember_key: Some(remember_key),
            ..PreferenceChanges::default()
        };
        self.update(update).map_err(preference_error)
    }

    fn load_account(&self) -> Option<(String, String)> {
        let file = self.account_file();
        checked_parent(&file.path, false, |_, _| Ok(())).ok()??;
        let contents = file.read_existing().ok()??;
        let (key, email) = contents.trim_end().split_once(' ')?;
        Some((key.to_owned(), email.to_owned()))
    }

    fn save_account(&self, account: Option<&(String, String)>) -> Result<(), PreferenceError> {
        let file = self.account_file();
        let contents = match account {
            Some((key, email)) => format!("{key} {email}\n"),
            // A run that never signed in leaves no file behind.
            None if self.load_account().is_none() => return Ok(()),
            None => String::new(),
        };
        file.write_whole(&contents).map_err(preference_error)
    }
}

fn preference_error(error: StoreError) -> PreferenceError {
    match error {
        StoreError::UnsupportedPlatform => PreferenceError::Unavailable,
        StoreError::WriteUncertain => PreferenceError::WriteUncertain,
        _ => PreferenceError::WriteFailed,
    }
}

/// Sync the directory entry after the atomic rename.
///
/// macOS can flush the directory descriptor. Windows has no portable
/// directory sync through `std`, and `FlushFileBuffers` on a directory handle
/// is not the same guarantee, so the atomic rename is the publication point
/// there and this is a deliberate no-op.
fn sync_parent_directory(_parent: &Path, directory: &File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        directory.sync_all()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = directory;
        Ok(())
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
        "key",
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
            return Err(StoreError::OpaqueField { line: line_number });
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(StoreError::Invalid { line: line_number });
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.is_empty() || !seen.insert(key) {
            return Err(StoreError::Invalid { line: line_number });
        }

        let known = match key {
            KEY_VERSION => {
                let number = parse_version(value, line_number)?;
                if number > FORMAT_VERSION {
                    return Err(StoreError::FutureVersion(number));
                }
                version = Some(number);
                true
            }
            KEY_LANGUAGE => {
                record.language = parse_language(value, line_number)?;
                true
            }
            KEY_SYNC_NEW_MODELS => {
                record.sync_new_models = parse_bool(value, line_number)?;
                true
            }
            KEY_AUTO_UPDATE => {
                record.auto_update = parse_bool(value, line_number)?;
                true
            }
            KEY_REMEMBER_KEY => {
                record.remember_key = parse_bool(value, line_number)?;
                record.remember_key_present = true;
                true
            }
            KEY_SELECTED_MODEL => {
                record.selected_model = if value.is_empty() {
                    None
                } else {
                    Some(decode(value, line_number)?)
                };
                true
            }
            KEY_TARGET_SCOPE => {
                record.scope = parse_scope(value, line_number)?;
                true
            }
            _ => false,
        };

        if !known {
            if is_reserved_key(key) {
                return Err(StoreError::ReservedField { line: line_number });
            }
            if !is_safe_extension(line, key, value) {
                return Err(StoreError::OpaqueField { line: line_number });
            }
            record.unknown.push(line.to_owned());
        }
    }

    if version.is_none() {
        return Err(StoreError::MissingVersion);
    }
    Ok(record)
}

fn is_safe_extension(line: &str, key: &str, value: &str) -> bool {
    matches!(value, "true" | "false")
        && key.len() <= 64
        && key.as_bytes()[0].is_ascii_lowercase()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && line
            .bytes()
            .all(|byte| byte == b' ' || byte == b'\t' || byte.is_ascii_graphic())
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
    LanguageSetting::from_preference(value).ok_or(StoreError::Invalid { line })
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
    language.preference()
}

fn bool_name(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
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

#[cfg(target_os = "macos")]
impl ParentLock {
    fn acquire(parent: &Path, file_name: &std::ffi::OsStr) -> Result<Self, StoreError> {
        let path = lock_path(parent, file_name);
        let file = macos::file_options()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| StoreError::WriteFailed)?;
        macos::check_file(&file, true)?;
        file.lock().map_err(|_| StoreError::WriteFailed)?;
        Ok(Self { file })
    }
}

#[cfg(target_os = "windows")]
impl ParentLock {
    fn acquire(parent: &Path, file_name: &std::ffi::OsStr) -> Result<Self, StoreError> {
        let path = lock_path(parent, file_name);
        let file = windows::open_lock_file(&path).map_err(|_| StoreError::WriteFailed)?;
        windows::check_file(&file)?;
        file.lock().map_err(|_| StoreError::WriteFailed)?;
        Ok(Self { file })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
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

    write_temporary(&mut file, contents)?;
    drop(file);

    rename(&temporary, path).map_err(|_| StoreError::WriteFailed)?;
    guard.armed = false;

    // The rename has replaced the destination. A directory sync failure means
    // the new bytes may not survive a crash, so it must not be reported as a
    // successful commit; the previous file is no longer guaranteed either.
    sync_directory(parent).map_err(|_| StoreError::WriteUncertain)?;
    Ok(())
}

/// One validated directory chain for a store operation.
///
/// The immediate parent is retained so it cannot be removed while the lock and
/// temporary file are in use. On Windows every directory in the chain is
/// retained too, opened without following a reparse point and with sharing that
/// denies delete/rename, so no checked level can be swapped for the whole
/// operation.
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
struct CheckedParent {
    directory: File,
    #[cfg(target_os = "windows")]
    _ancestors: Vec<File>,
}

#[cfg(target_os = "macos")]
fn checked_parent(
    path: &Path,
    write: bool,
    mut sync_ancestor: impl FnMut(&Path, &File) -> std::io::Result<()>,
) -> Result<Option<CheckedParent>, StoreError> {
    use std::path::Component;
    let parent = path.parent().ok_or(StoreError::WriteFailed)?;
    if !path.is_absolute()
        || path.file_name().is_none()
        || parent.components().any(|part| part == Component::ParentDir)
    {
        return Err(StoreError::WriteFailed);
    }
    // Check each prefix before relying on a child name. Since no untrusted
    // user can replace an entry in a checked directory, path operations below
    // cannot be redirected by another user. The store never removes directories.
    let mut current = PathBuf::from("/");
    let mut opened = macos::open_directory(&current).map_err(|_| StoreError::WriteFailed)?;
    macos::check_directory(&opened, parent == current, write)?;
    for part in parent.components().skip(1) {
        let child = current.join(part);
        let file = match macos::open_directory(&child) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !write {
                    return Ok(None);
                }
                match fs::DirBuilder::new().mode(0o700).create(&child) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(StoreError::WriteFailed),
                }
                macos::open_directory(&child).map_err(|_| StoreError::WriteFailed)?
            }
            Err(_) => return Err(StoreError::WriteFailed),
        };
        macos::check_directory(&file, child == parent, write)?;
        if write {
            // Visibility does not prove that a competing creator synced the
            // entry. Sync every containing directory before opening the lock.
            sync_ancestor(&current, &opened).map_err(|_| StoreError::WriteFailed)?;
        }
        current = child;
        opened = file;
    }
    Ok(Some(CheckedParent { directory: opened }))
}

#[cfg(target_os = "windows")]
fn checked_parent(
    path: &Path,
    write: bool,
    _sync_ancestor: impl FnMut(&Path, &File) -> std::io::Result<()>,
) -> Result<Option<CheckedParent>, StoreError> {
    use std::path::{Component, Prefix};

    let parent = path.parent().ok_or(StoreError::WriteFailed)?;
    if !path.is_absolute()
        || path.file_name().is_none()
        || parent
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(StoreError::WriteFailed);
    }

    // Only a normal absolute local disk path has a chain this store can pin.
    // UNC, device and relative-prefix spellings would be resolved through a
    // redirector that cannot be held, so they are refused rather than followed.
    let mut leading = parent.components();
    let Some(Component::Prefix(prefix)) = leading.next() else {
        return Err(StoreError::WriteFailed);
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || !matches!(leading.next(), Some(Component::RootDir))
    {
        return Err(StoreError::WriteFailed);
    }

    // Open and retain one handle per normal directory component, from the
    // volume root down to the immediate parent. Each handle is opened without
    // following a reparse point, validated from the handle itself, and held
    // with sharing that denies delete/rename. Because every ancestor is pinned
    // before its child is resolved, no checked level can be swapped while the
    // lock and temporary file are in use.
    let mut current = PathBuf::new();
    let mut handles: Vec<File> = Vec::new();
    for component in parent.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                current.push(component.as_os_str());
                continue;
            }
            Component::Normal(name) => current.push(name),
            _ => return Err(StoreError::WriteFailed),
        }
        let file = match windows::open_pinned_directory(&current) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !write {
                    return Ok(None);
                }
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return Err(StoreError::WriteFailed),
                }
                windows::open_pinned_directory(&current).map_err(|_| StoreError::WriteFailed)?
            }
            Err(_) => return Err(StoreError::WriteFailed),
        };
        windows::check_directory(&file)?;
        handles.push(file);
    }

    // The volume root itself has no normal component. Open and validate it so
    // the parent chain is still pinned when the record sits directly below it.
    if handles.is_empty() {
        let root = windows::open_pinned_directory(&current).map_err(|_| StoreError::WriteFailed)?;
        windows::check_directory(&root)?;
        handles.push(root);
    }

    let directory = handles.pop().ok_or(StoreError::WriteFailed)?;
    Ok(Some(CheckedParent {
        directory,
        _ancestors: handles,
    }))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn checked_parent(
    _path: &Path,
    _write: bool,
    _sync_ancestor: impl FnMut(&Path, &File) -> std::io::Result<()>,
) -> Result<Option<CheckedParent>, StoreError> {
    Err(StoreError::UnsupportedPlatform)
}

#[cfg(target_os = "macos")]
fn write_temporary(file: &mut File, contents: &str) -> Result<(), StoreError> {
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| StoreError::WriteFailed)?;
    macos::check_file(file, true)?;
    file.write_all(contents.as_bytes())
        .map_err(|_| StoreError::WriteFailed)?;
    file.sync_all().map_err(|_| StoreError::WriteFailed)
}

#[cfg(target_os = "windows")]
fn write_temporary(file: &mut File, contents: &str) -> Result<(), StoreError> {
    windows::check_file(file)?;
    file.write_all(contents.as_bytes())
        .map_err(|_| StoreError::WriteFailed)?;
    file.sync_all().map_err(|_| StoreError::WriteFailed)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn write_temporary(_file: &mut File, _contents: &str) -> Result<(), StoreError> {
    Err(StoreError::UnsupportedPlatform)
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
        #[cfg(target_os = "macos")]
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

#[cfg(all(test, target_os = "macos"))]
mod test_tree;

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::test_tree::TempTree;
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn concurrent_field_updates_keep_both_writers_changes() {
        let tree = TempTree::new();
        let path = tree.existing_file();
        fs::write(
            &path,
            "version = 1\nselected_model = old\ntarget_scope = native\nkeep_me = true\n",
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
                .update_with(
                    changes,
                    |_, directory| directory.sync_all(),
                    || {
                        read_tx.send(()).expect("report first read");
                        go_rx.recv().expect("wait for second writer");
                    },
                )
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
            ["keep_me = true"],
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
        let path = tree.existing_file();
        let parent = path.parent().expect("parent").to_owned();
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
        let path = tree.existing_file();
        let parent = path.parent().expect("parent").to_owned();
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
        let store = FilePreferences::new(&path);
        let result = store.update_with(
            PreferenceChanges::default(),
            |ancestor, file| {
                if ancestor == tree.root {
                    Err(std::io::Error::other("injected first-create sync failure"))
                } else {
                    file.sync_all()
                }
            },
            || {},
        );
        assert_eq!(result, Err(StoreError::WriteFailed));
        // An empty directory may remain; removing it would race another writer.
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 0);
        store
            .update(PreferenceChanges::default())
            .expect("retry syncs the existing directory and saves");
    }

    #[test]
    fn a_visible_parent_is_not_proof_its_ancestor_was_synced() {
        let tree = TempTree::new();
        let path = tree.file();
        let creator = FilePreferences::new(&path);
        let observer = creator.clone();
        let (visible_tx, visible_rx) = mpsc::channel();
        let (sync_tx, sync_rx) = mpsc::channel();
        let root = tree.root.clone();
        let first = std::thread::spawn(move || {
            creator.update_with(
                PreferenceChanges::default(),
                |ancestor, file| {
                    if ancestor == root {
                        visible_tx.send(()).unwrap();
                        sync_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    }
                    file.sync_all()
                },
                || {},
            )
        });
        visible_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(path.parent().unwrap().is_dir());

        let result = observer.update_with(
            PreferenceChanges::default(),
            |ancestor, file| {
                if ancestor == tree.root {
                    Err(std::io::Error::other("injected ancestor sync failure"))
                } else {
                    file.sync_all()
                }
            },
            || {},
        );
        let entries = fs::read_dir(path.parent().unwrap()).unwrap().count();
        sync_tx.send(()).unwrap();
        first.join().unwrap().unwrap();
        assert_eq!(result, Err(StoreError::WriteFailed));
        assert_eq!(
            entries, 0,
            "second writer must not create a lock or a record"
        );
        assert!(path.is_file());
    }

    #[test]
    fn temporary_descriptor_with_an_acl_grant_receives_no_bytes() {
        let tree = TempTree::new();
        let (mut file, path) = create_temporary(&tree.root, "preferences.conf".as_ref()).unwrap();
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow read"])
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            write_temporary(&mut file, "version = 1\n"),
            Err(StoreError::WriteFailed)
        );
        assert_eq!(file.metadata().unwrap().len(), 0);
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

#[cfg(test)]
mod language_tests {
    use super::*;

    #[test]
    fn every_language_round_trips_in_existing_v1_records() {
        let mut record = parse("version = 1\nlanguage = chinese\nremember_key = true\nselected_model = sample-model\nfuture_flag = false\n").unwrap();
        assert_eq!(record.language, LanguageSetting::Chinese);
        for &setting in LanguageSetting::ALL {
            record.language = setting;
            let saved = render_checked(&record).unwrap();
            assert!(saved.contains("future_flag = false"));
            assert_eq!(parse(&saved).unwrap(), record);
        }
        assert_eq!(LanguageSetting::English.preference(), "english");
        assert_eq!(LanguageSetting::Chinese.preference(), "chinese");
        assert_eq!(LanguageSetting::System.preference(), "system");
        assert!(parse("version = 1\nlanguage = unsupported\n").is_err());
    }
}
