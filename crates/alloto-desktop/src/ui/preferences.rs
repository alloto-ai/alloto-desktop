//! Persisted settings preferences.
//!
//! The two settings switches describe behavior that must survive a restart, so
//! a switch may only be shown as enabled when a real store is attached. The
//! ordinary launch has no preferences provider yet: its switches stay off and
//! disabled instead of pretending an in-memory value was saved. A future
//! provider supplies the durable store; nothing here writes a real user
//! directory, and the synthetic implementation below is test-only.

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
    /// No durable store is available; nothing was read or written.
    Unavailable,
    /// The stored value could not be read.
    ReadFailed,
    /// The new value could not be written.
    WriteFailed,
}

/// Blocking preference reads and writes. Production uses one durable store;
/// tests inject the in-memory fake so no user directory is touched.
pub trait PreferenceApi: Send + Sync {
    fn load(&self) -> Result<SettingsPreferences, PreferenceError>;
    fn save(&self, preferences: SettingsPreferences) -> Result<(), PreferenceError>;
}

/// The provider the ordinary launch uses until a durable store is wired.
///
/// There is deliberately no fallback to memory or a file: returning `None`
/// keeps every switch disabled and off rather than claiming a saved setting.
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
