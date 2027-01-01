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
//! Configuration uses a key-bound catalog. File adapters keep recovery
//! records. Cherry Studio uses a private row receipt and a SQLite transaction.
//! Reports never contain the key or a rendered client configuration.

mod adapters;
mod cherry;
mod codex_chats;
mod codex_menu;
mod dsh_restore;
mod execute;
mod fsops;
#[cfg(feature = "test-endpoint")]
pub mod hosted;
mod jsonc;
mod lock;
mod menu;
mod paths;
mod store;
mod text;
mod types;
#[cfg_attr(not(windows), allow(dead_code))] // only Windows reaches WSL2
mod wsl;
mod yaml;

/// The registered client id of the harness adapter.
pub(crate) const DSH_CLIENT_ID: &str = adapters::dsh_ids::CLIENT_ID;

pub use adapters::dsh::default_model as dsh_default_model;
pub use codex_chats::{ChatSync, EarlierChats};
pub use execute::inspect::{
    ConfigStatus, ConnectionCheck, LoginStatus, OverrideSource, SettingOverride, inspect_connection,
};
pub use execute::preview::{
    RestoreAction, RestoreChange, RestoreItem, RestorePreview, confirm_restore,
    has_restore_preview, preview_restore,
};
pub use execute::{
    ClientFile, backup_inventory, client_file, codex_chats, configure, fetch_models, model_choice,
    mutations_supported, refresh_codex_menu, restore_selected, save_model_choice, status,
    supported, sync_codex_chats, undo,
};
#[cfg(feature = "test-endpoint")]
pub use execute::{configure_hosted, undo_hosted};
pub(crate) use fsops::ensure_private_dirs;
pub use menu::{ClientMenu, ModelChoice, client_menu, listed_models};
pub use paths::Platform;
pub use types::{
    ApiKey, BackupInventory, BackupRef, Catalog, ClientId, EligibleBackup, ErrorCode, Issue,
    IssueReason, Model, NextAction, Report, Row, RowState, SCHEMA_VERSION, Scope, Selection,
    SetupMode, Target,
};
#[cfg(test)]
pub(crate) use {execute::test_tempdir, fsops::verify_private_directory, lock::SetupLock};

impl crate::ClientSpec {
    /// How Alloto configures this client.
    pub fn setup_mode(self) -> SetupMode {
        adapters::mode(&ClientId::parse(self.id).expect("registry id"))
    }
}
