//! Setup core: model validation, safe client configuration, and undo.
//!
//! ```text
//! status() -> Report                                  (offline)
//! fetch_models(&ApiKey) -> Result<Catalog, Issue>     (exactly one GET /v1/models)
//! configure(&ApiKey, &Catalog, &[Target]) -> Report
//! undo(Selection) -> Report                           (offline)
//! ```
//!
//! This batch enables Claude Code and Codex only. Every other client is
//! reported as not supported yet, and a WSL target is a structured error, not
//! a native fallback. `Catalog` can only be built by `fetch_models`, and
//! `configure` rejects a catalog fetched with a different key. Reports never
//! contain the key or a rendered client configuration.

mod adapters;
mod execute;
mod fsops;
mod http;
mod jsonc;
mod lock;
mod paths;
mod store;
mod text;
mod types;

pub use execute::{configure, fetch_models, status, undo};
pub use paths::Platform;
pub use types::{
    ApiKey, Catalog, ClientId, ErrorCode, Issue, Model, NextAction, Report, Row, RowState,
    SCHEMA_VERSION, Scope, Selection, SetupMode, Target,
};

impl crate::ClientSpec {
    /// How Alloto configures this client.
    pub fn setup_mode(self) -> SetupMode {
        adapters::mode(&ClientId::parse(self.id).expect("registry id"))
    }
}
