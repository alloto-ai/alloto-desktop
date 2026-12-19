//! D2 GPUI UI trial.
//!
//! This module is intentionally not wired into `main.rs` yet. It owns the five
//! required screens and a fake core so it can be developed while D1 and D3 are
//! still changing shared files. The production integration adds `pub mod ui;`
//! to `lib.rs` and swaps `mock::FakeCore` for the D1 `alloto_core::setup`
//! implementation.
//!
//! Nothing in this module persists an API key, opens the OS keychain, performs
//! network I/O, writes a user configuration, or starts a client application.

// The preview example intentionally exposes the whole slice while exercising
// only a subset of it. The production entry point and the tests use the rest.
#![allow(dead_code)]

pub mod app;
pub mod contract;
pub mod copy;
pub mod mock;
pub mod model;
pub mod theme;

#[allow(unused_imports)]
pub use app::AllotoApp;
#[allow(unused_imports)]
pub use contract::{
    ApiKey, Backup, Catalog, ClientId, ClientStatus, ConfigureMethod, CoreApi, ErrorCode, Issue,
    Model, NetworkState, OutcomeStatus, Report, Scope, Selection, Target, TargetOutcome,
};
#[allow(unused_imports)]
pub use copy::{ButtonLabel, Copy, ErrorText, Language, LanguageSetting};
#[allow(unused_imports)]
pub use mock::{DEMO_TOKEN, FakeCore, Scenario};
#[allow(unused_imports)]
pub use model::{KeyState, Screen, UiSession, UiState, UpdateState};
