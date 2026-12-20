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
//! latest on-disk record without rewriting fields it did not see. Replacement
//! is Unix-only until the Windows durable replace and ACL behavior are tested;
//! on other targets the file store is explicitly unavailable.
//!
//! The ordinary launch still has no platform provider: the data directory
//! cannot be chosen here because the installer owner must first confirm a
//! location that neither an automatic update nor a manual overwrite cleans
//! (and #17 owns its own backup/state paths). Until then the switches stay off
//! and disabled instead of pretending an in-memory value was saved. Nothing
//! here guesses or writes a real user directory; the synthetic implementation
//! below is test-only and the file store is exercised against injected
//! temporary paths.

mod store;

#[allow(unused_imports)]
pub use store::{
    FORMAT_VERSION, FilePreferences, MAX_FILE_BYTES, PreferenceChanges, SelectedModelChange,
    StoreError, StoredPreferences,
};

use std::sync::{Arc, Mutex};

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

/// Blocking preference reads and writes. Production uses one durable store;
/// tests inject the in-memory fake so no user directory is touched.
pub trait PreferenceApi: Send + Sync {
    fn load(&self) -> Result<SettingsPreferences, PreferenceError>;

    /// Save both switches. New callers that own only one switch use
    /// [`PreferenceApi::save_changes`] so they do not overwrite the other
    /// field with a stale value.
    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError>;

    /// Persist only the switches that changed.
    ///
    /// The default implementation is for in-memory stores. The file store
    /// overrides it to apply the patch to the latest record under its
    /// cross-process lock.
    fn save_changes(&self, changes: SettingsChanges) -> Result<(), PreferenceError> {
        let mut preferences = self.load()?;
        if let Some(sync_new_models) = changes.sync_new_models {
            preferences.sync_new_models = sync_new_models;
        }
        if let Some(auto_update) = changes.auto_update {
            preferences.auto_update = auto_update;
        }
        self.save(preferences)
    }
}

/// The provider the ordinary launch uses until a durable store is wired.
///
/// There is deliberately no fallback to memory or a guessed file path: the
/// platform data directory is still waiting for the installer owner and #17 to
/// confirm one that an upgrade never cleans. Returning `None` keeps every
/// switch disabled and off rather than claiming a saved setting or writing an
/// unconfirmed user directory. [`FilePreferences`] is ready for that binding
/// once the path is settled.
pub fn platform_preferences() -> Option<Arc<dyn PreferenceApi>> {
    None
}

/// An in-memory, test-only preference API. It never touches disk, the user's
/// home, the network, or a credential store.
#[derive(Default)]
pub struct SyntheticPreferences {
    state: Mutex<SettingsPreferences>,
    fail_load: Mutex<bool>,
    fail_save: Mutex<bool>,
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

    pub fn current(&self) -> SettingsPreferences {
        *self.state.lock().expect("synthetic preferences")
    }

    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().expect("synthetic calls").clone()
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

    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError> {
        self.calls.lock().expect("synthetic calls").push("save");
        if std::mem::take(&mut *self.fail_save.lock().expect("synthetic save failure")) {
            return Err(PreferenceError::WriteFailed);
        }
        *self.state.lock().expect("synthetic preferences") = preferences;
        Ok(())
    }
}
