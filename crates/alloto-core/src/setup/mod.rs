//! Setup core: model validation, safe client configuration, and undo.
//!
//! ```text
//! status() -> Report                                  (offline)
//! fetch_models(&ApiKey) -> Result<Catalog, Issue>     (exactly one GET /v1/models)
//! configure(&ApiKey, &Catalog, &[Target]) -> Report
//! undo(Selection) -> Report                           (offline)
//! backup_inventory() -> BackupInventory               (offline, read-only)
//! restore_selected(&[BackupRef]) -> Report            (offline, exact)
//! ```
//!
//! `configure` and `undo` are disabled in this build. The draft executor
//! targets Claude Code and Codex only. `Catalog` can only be built by
//! `fetch_models`. Reports never contain the key or a rendered client
//! configuration.

mod adapters;
mod codex_chats;
mod execute;
mod fsops;
#[cfg(feature = "test-endpoint")]
pub mod hosted;
mod jsonc;
mod lock;
mod paths;
mod store;
mod text;
mod types;

pub use codex_chats::{ChatSync, EarlierChats};
pub use execute::{
    ClientFile, backup_inventory, client_file, codex_chats, configure, fetch_models,
    follow_codex_chats, mutations_supported, restore_selected, status, supported, sync_codex_chats,
    undo,
};
#[cfg(feature = "test-endpoint")]
pub use execute::{configure_hosted, undo_hosted};
pub use paths::Platform;
pub use types::{
    ApiKey, BackupInventory, BackupRef, Catalog, ClientId, EligibleBackup, ErrorCode, Issue, Model,
    NextAction, Report, Row, RowState, SCHEMA_VERSION, Scope, Selection, SetupMode, Target,
};

impl crate::ClientSpec {
    /// How Alloto configures this client.
    pub fn setup_mode(self) -> SetupMode {
        adapters::mode(&ClientId::parse(self.id).expect("registry id"))
    }
}
