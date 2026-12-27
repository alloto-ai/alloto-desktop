//! The GPUI desktop UI.
//!
//! The ordinary `alloto-desktop` launch opens this view through `main.rs` with
//! the honest core in `ordinary.rs`: real install evidence and every unwired
//! action disabled. The probe path keeps the D0 scaffold window for CI. Fake
//! data lives only in `mock.rs`, which is used by the explicitly marked preview
//! example and the tests.
//!
//! When remembering is enabled, the ordinary window tries one non-interactive
//! credential read. A recovered key opens Clients while the same read-only
//! model check used by Continue runs in the background. Client setup still
//! requires successful validation and an explicit user action.
//! After successful validation the sidebar also reads subscription usage
//! for the verified key on a background worker.

// The preview example intentionally exposes the whole slice while exercising
// only a subset of it. The production entry point and the tests use the rest.
#![allow(dead_code)]

pub mod app;
pub mod assets;
mod clipboard;
pub mod contract;
pub mod copy;
pub mod credential_recovery;
pub mod credentials;
pub mod import_link;
mod localization;
pub mod menu;
pub mod mock;
pub mod model;
pub mod motion;
pub mod ordinary;
pub mod preferences;
pub mod theme;

#[allow(unused_imports)]
pub use app::{AllotoApp, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, titlebar};
#[allow(unused_imports)]
pub use contract::{
    ApiKey, AvailableUpdate, Backup, Capabilities, Catalog, ClientId, ClientStatus,
    ConfigureMethod, CoreApi, ErrorCode, Issue, Model, NetworkState, OutcomeStatus, Report,
    ReportStats, Scope, Selection, StagedUpdate, Target, TargetOutcome, UpdateAvailability,
    UpdateBackend, UpdateCheck, UpdateProgress,
};
#[allow(unused_imports)]
pub use copy::{ButtonLabel, Copy, ErrorText, Language, LanguageSetting};
#[allow(unused_imports)]
pub use mock::{DEMO_TOKEN, FakeCore, Scenario};
#[allow(unused_imports)]
pub use model::{
    KeyState, Screen, UiSession, UiState, UpdateAttempt, UpdateCheckJob, UpdateDownloadJob,
    UpdateGate, UpdateJob, UpdateOutcome, UpdateRestartJob, UpdateState, UpdateStep,
};
#[allow(unused_imports)]
pub use ordinary::{OrdinaryCore, ordinary_session};
#[allow(unused_imports)]
pub use preferences::{
    LoadedPreferences, PreferenceApi, PreferenceError, SettingsPreferences, SyntheticPreferences,
    platform_preferences,
};
