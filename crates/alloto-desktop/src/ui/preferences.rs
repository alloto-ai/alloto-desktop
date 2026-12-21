//! Persisted settings preferences.
//!
//! The two settings switches describe behavior that must survive a restart, so
//! a switch may only be shown as enabled when a real store is attached. The
//! durable store lives in [`store`]: a versioned, atomic, private file whose
//! path is injected by the caller. It keeps the approved typed preferences
//! (language, the two switches, the remember-key choice, the explicitly chosen
//! model ID, and the target scope) and never stores key material or a model
//! response.
//!
//! Writes are field-level and serialized by a same-directory cross-process
//! lock: callers submit only what changed, and the store applies it to the
//! latest on-disk record without overwriting other safe fields. The file
//! backend is limited to trusted local macOS APFS paths; on other targets it
//! is explicitly unavailable.
//!
//! The ordinary macOS launch binds [`FilePreferences`] to the effective
//! account's `Library/Application Support/Alloto/desktop/preferences`, resolved
//! without `HOME` or `CFFIXED_USER_HOME` (see [`platform_path`]). Test builders
//! never attach that path; they either leave the store unattached or inject an
//! explicit temporary file. Other targets keep the switches off and disabled
//! instead of pretending an in-memory value was saved.

pub mod platform_path;
mod store;

#[allow(unused_imports)]
pub use store::{
    FORMAT_VERSION, FilePreferences, MAX_FILE_BYTES, PreferenceChanges, SelectedModelChange,
    StoreError, StoredPreferences,
};

use std::sync::{Arc, Mutex};

use super::copy::LanguageSetting;

/// The two persisted settings switches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsPreferences {
    /// Check for new models automatically at launch.
    pub sync_new_models: bool,
    /// Check for signed updates automatically.
    pub auto_update: bool,
}

/// A secret-free preferences failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreferenceError {
    /// No durable store is available; nothing was read or written. This
    /// includes platforms whose durable replacement path is not tested.
    Unavailable,
    /// The stored value could not be read.
    ReadFailed,
    /// The new value could not be written before it replaced the old one.
    WriteFailed,
    /// The replacement may have happened, but its durability could not be
    /// confirmed. The caller must not assume the previous value is still there.
    WriteUncertain,
}

/// A change to one or both of the two persisted switches.
///
/// `None` keeps the stored value. A caller that owns one switch submits only
/// that field, so it cannot overwrite a concurrent change to the other one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsChanges {
    /// `Some` only when the user changed this switch.
    pub sync_new_models: Option<bool>,
    /// `Some` only when the user changed this switch.
    pub auto_update: Option<bool>,
}

/// Every UI-facing value restored at launch from the durable record.
///
/// `remember_key` is `None` only when no record exists yet. The UI can then
/// show the platform default without turning an explicit `false` back on, and
/// the first change writes the effective choice together with the change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadedPreferences {
    /// The two settings switches.
    pub settings: SettingsPreferences,
    /// The user's language choice.
    pub language: LanguageSetting,
    /// The remember-key choice, or `None` before the first record exists.
    pub remember_key: Option<bool>,
}

/// Blocking preference reads and writes. Production uses one durable store;
/// tests inject the in-memory fake so no user directory is touched.
pub trait PreferenceApi: Send + Sync {
    fn load(&self) -> Result<SettingsPreferences, PreferenceError>;

    /// Read the full UI-facing snapshot in one pass.
    ///
    /// The default is for a store that only keeps the two switches. The durable
    /// file store overrides it to return the language and the remember-key
    /// choice from the same record, and to report `None` before the first
    /// record exists.
    fn load_full(&self) -> Result<LoadedPreferences, PreferenceError> {
        Ok(LoadedPreferences {
            settings: self.load()?,
            ..LoadedPreferences::default()
        })
    }

    /// Save both switches. New callers that own only one switch use
    /// [`PreferenceApi::save_changes`] so they do not overwrite the other
    /// field with a stale value.
    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError>;

    /// Persist only the switches that changed.
    ///
    /// `remember_key_seed` fills a genuinely absent remember-key field with the
    /// effective first-launch default; an explicit value already on disk always
    /// wins. The file store applies both the seed and the patch to the latest
    /// record under its cross-process lock, so a stale first-launch default can
    /// never overwrite another window's explicit choice.
    ///
    /// The default implementation is for in-memory stores, which are not
    /// shared across processes.
    fn save_changes(
        &self,
        changes: SettingsChanges,
        remember_key_seed: Option<bool>,
    ) -> Result<(), PreferenceError> {
        if let Some(seed) = remember_key_seed
            && self.load_full()?.remember_key.is_none()
        {
            self.save_remember_key(seed)?;
        }
        let mut preferences = self.load()?;
        if let Some(sync_new_models) = changes.sync_new_models {
            preferences.sync_new_models = sync_new_models;
        }
        if let Some(auto_update) = changes.auto_update {
            preferences.auto_update = auto_update;
        }
        self.save(preferences)
    }

    /// Save only the language choice, preserving every other field.
    ///
    /// `remember_key_seed` has the same conditional, locked meaning as in
    /// [`PreferenceApi::save_changes`].
    fn save_language(
        &self,
        language: LanguageSetting,
        remember_key_seed: Option<bool>,
    ) -> Result<(), PreferenceError>;

    /// Save only the remember-key choice, preserving every other field.
    fn save_remember_key(&self, remember_key: bool) -> Result<(), PreferenceError>;
}

/// The provider the ordinary launch uses.
///
/// On macOS the record lives in the effective account's
/// `Library/Application Support/Alloto/desktop` root, so an application update
/// or installer overwrite never removes it. The path is resolved from Darwin's
/// account database, not `HOME`, and no directory is created until the first
/// write. Any resolution failure leaves the store unattached so the switches
/// stay off and disabled instead of guessing a path. Other targets have no
/// tested durable replacement path and return `None`.
pub fn platform_preferences() -> Option<Arc<dyn PreferenceApi>> {
    #[cfg(target_os = "macos")]
    {
        let path = platform_path::current_account_preferences_path().ok()?;
        Some(Arc::new(FilePreferences::new(path)))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// An in-memory, test-only preference API. It never touches disk, the user's
/// home, the network, or a credential store.
#[derive(Default)]
pub struct SyntheticPreferences {
    state: Mutex<SettingsPreferences>,
    language: Mutex<LanguageSetting>,
    remember: Mutex<Option<bool>>,
    fail_load: Mutex<bool>,
    fail_save: Mutex<bool>,
    fail_save_uncertain: Mutex<bool>,
    calls: Mutex<Vec<&'static str>>,
}

impl SyntheticPreferences {
    /// Start from an explicit stored value, as if a previous run saved it.
    pub fn with_value(preferences: SettingsPreferences) -> Self {
        let synthetic = Self::default();
        *synthetic.state.lock().expect("synthetic preferences") = preferences;
        synthetic
    }

    /// Make the next load fail without changing the stored value.
    pub fn fail_next_load(&self) {
        *self.fail_load.lock().expect("synthetic load failure") = true;
    }

    /// Make the next save fail without changing the stored value.
    pub fn fail_next_save(&self) {
        *self.fail_save.lock().expect("synthetic save failure") = true;
    }

    /// Make the next save report an uncertain result. Nothing is mutated, so a
    /// failing re-read leaves the caller unable to confirm either outcome.
    pub fn fail_next_save_uncertain(&self) {
        *self
            .fail_save_uncertain
            .lock()
            .expect("synthetic uncertain save") = true;
    }

    pub fn current(&self) -> SettingsPreferences {
        *self.state.lock().expect("synthetic preferences")
    }

    pub fn current_language(&self) -> LanguageSetting {
        *self.language.lock().expect("synthetic language")
    }

    pub fn current_remember_key(&self) -> Option<bool> {
        *self.remember.lock().expect("synthetic remember choice")
    }

    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().expect("synthetic calls").clone()
    }

    fn record_save(&self) -> Result<(), PreferenceError> {
        if std::mem::take(&mut *self.fail_save.lock().expect("synthetic save failure")) {
            return Err(PreferenceError::WriteFailed);
        }
        if std::mem::take(
            &mut *self
                .fail_save_uncertain
                .lock()
                .expect("synthetic uncertain save"),
        ) {
            return Err(PreferenceError::WriteUncertain);
        }
        Ok(())
    }

    /// Mirror the durable store's conditional seed: fill only a genuinely
    /// absent choice, so an explicit `false` another session wrote wins.
    fn seed_remember(&self, seed: Option<bool>) {
        let Some(seed) = seed else {
            return;
        };
        let mut remember = self.remember.lock().expect("synthetic remember choice");
        if remember.is_none() {
            *remember = Some(seed);
        }
    }
}

impl PreferenceApi for SyntheticPreferences {
    fn load(&self) -> Result<SettingsPreferences, PreferenceError> {
        self.calls.lock().expect("synthetic calls").push("load");
        if std::mem::take(&mut *self.fail_load.lock().expect("synthetic load failure")) {
            return Err(PreferenceError::ReadFailed);
        }
        Ok(self.current())
    }

    fn load_full(&self) -> Result<LoadedPreferences, PreferenceError> {
        Ok(LoadedPreferences {
            settings: self.load()?,
            language: self.current_language(),
            remember_key: self.current_remember_key(),
        })
    }

    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError> {
        self.calls.lock().expect("synthetic calls").push("save");
        self.record_save()?;
        *self.state.lock().expect("synthetic preferences") = preferences;
        Ok(())
    }

    fn save_changes(
        &self,
        changes: SettingsChanges,
        remember_key_seed: Option<bool>,
    ) -> Result<(), PreferenceError> {
        self.calls
            .lock()
            .expect("synthetic calls")
            .push("save_changes");
        self.record_save()?;
        self.seed_remember(remember_key_seed);
        let mut preferences = self.current();
        if let Some(sync_new_models) = changes.sync_new_models {
            preferences.sync_new_models = sync_new_models;
        }
        if let Some(auto_update) = changes.auto_update {
            preferences.auto_update = auto_update;
        }
        *self.state.lock().expect("synthetic preferences") = preferences;
        Ok(())
    }

    fn save_language(
        &self,
        language: LanguageSetting,
        remember_key_seed: Option<bool>,
    ) -> Result<(), PreferenceError> {
        self.calls
            .lock()
            .expect("synthetic calls")
            .push("save_language");
        self.record_save()?;
        self.seed_remember(remember_key_seed);
        *self.language.lock().expect("synthetic language") = language;
        Ok(())
    }

    fn save_remember_key(&self, remember_key: bool) -> Result<(), PreferenceError> {
        self.calls
            .lock()
            .expect("synthetic calls")
            .push("save_remember_key");
        self.record_save()?;
        *self.remember.lock().expect("synthetic remember choice") = Some(remember_key);
        Ok(())
    }
}
