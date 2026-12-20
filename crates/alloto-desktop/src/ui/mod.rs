//! Five-screen GPUI desktop UI.
//!
//! The ordinary `alloto-desktop` launch opens this view through `main.rs`; the
//! probe path keeps the D0 scaffold window for CI. The screens still read the
//! fake core in `mock.rs` until the D1 adapter replaces it.
//!
//! Nothing in this module persists an API key, opens the OS keychain, performs
//! network I/O, writes a user configuration, or starts a client application.

// The preview example intentionally exposes the whole slice while exercising
// only a subset of it. The production entry point and the tests use the rest.
#![allow(dead_code)]

pub mod app;
pub mod assets;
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
