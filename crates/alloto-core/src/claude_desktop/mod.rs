//! Byte-preserving `inferenceModels` transactions for Claude Desktop 3P mode.
//!
//! Scope and boundaries:
//!
//! * Only the already-active `configLibrary` profile is touched. `_meta.json`
//!   must contain exactly one `appliedId`, that id must be a single safe path
//!   component, it must appear exactly once in `entries`, and `<id>.json` must
//!   be the canonical Alloto gateway profile. A missing, dangling, duplicate,
//!   managed-looking, or bootstrap profile is refused.
//! * Only `inferenceModels` is replaced or inserted. Every other byte in the
//!   profile is copied through, including an opaque wrapped
//!   `inferenceGatewayApiKey`. The key string is never decoded or compared.
//! * Rows are accepted already normalized and filtered by the caller. This
//!   contract still refuses an empty list, more than 200 rows, duplicate model
//!   names, and empty row fields. It never writes `supports1m`.
//! * A restore puts back the previous field only when the current field still
//!   equals the exact bytes this writer produced. Later edits to the field are
//!   retained, and unrelated edits never block a restore.
//! * The native writer is private, macOS-only, and not constructed by any
//!   caller. Windows and other hosts fail closed until an ACL plus atomic
//!   replacement proof exists. No default writer is active.
//!
//! The pure editor and the injected [`ConfigStore`] seam are testable without
//! touching a real home directory.

mod error;
mod json;
mod native;
mod profile;
mod transaction;

use std::path::PathBuf;

pub use error::{Error, ErrorCode};
pub use json::{
    EditedConfig, FieldSnapshot, INFERENCE_MODELS, RestoreOutcome, RestoredConfig,
    replace_inference_models, restore_inference_models,
};
pub use profile::{ALLOTO_GATEWAY_BASE_URL, META_FILE, valid_profile_id, validate_active_profile};
pub use transaction::{
    ActiveProfile, ApplyOutcome, ConfigStore, Receipt, apply_models, restore_models,
};

/// Claude Desktop's schema limit for `inferenceModels`.
pub const MAX_INFERENCE_MODELS: usize = 200;

/// One already-normalized model row.
///
/// The normalization worker owns Claude-only filtering, official-id handling,
/// and display names. This type only carries the three writable fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRow {
    pub name: String,
    pub behaves_as: Option<String>,
    pub label_override: Option<String>,
}

/// The two documented `configLibrary` locations.
///
/// Constructing a layout never reads the environment. The caller supplies the
/// already-resolved home or local-app-data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostLayout {
    MacOs { home: PathBuf },
    Windows { local_app_data: PathBuf },
}

impl HostLayout {
    /// A macOS home directory (`$HOME`).
    pub fn macos(home: impl Into<PathBuf>) -> Self {
        Self::MacOs { home: home.into() }
    }

    /// A Windows `%LOCALAPPDATA%` directory.
    pub fn windows(local_app_data: impl Into<PathBuf>) -> Self {
        Self::Windows {
            local_app_data: local_app_data.into(),
        }
    }

    /// The documented `Claude-3p/configLibrary` directory for this layout.
    ///
    /// macOS: `~/Library/Application Support/Claude-3p/configLibrary`.
    /// Windows: `%LOCALAPPDATA%/Claude-3p/configLibrary`.
    pub fn config_library(&self) -> PathBuf {
        match self {
            Self::MacOs { home } => home
                .join("Library")
                .join("Application Support")
                .join("Claude-3p")
                .join("configLibrary"),
            Self::Windows { local_app_data } => {
                local_app_data.join("Claude-3p").join("configLibrary")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn macos_library_is_the_documented_location() {
        let home = PathBuf::from("/Users/example");
        assert_eq!(
            HostLayout::macos(home.clone()).config_library(),
            home.join("Library")
                .join("Application Support")
                .join("Claude-3p")
                .join("configLibrary")
        );
    }

    #[test]
    fn windows_library_is_under_local_app_data() {
        let local = PathBuf::from(r"C:\Users\example\AppData\Local");
        assert_eq!(
            HostLayout::windows(local.clone()).config_library(),
            local.join("Claude-3p").join("configLibrary")
        );
    }

    #[test]
    fn profile_ids_remain_one_safe_component() {
        assert!(valid_profile_id("00000000-0000-4000-8000-000000157210"));
        assert!(valid_profile_id("active_profile"));
        for id in ["", ".", "..", "_meta", "../x", "a/b", r"a\b", "a.json"] {
            assert!(!valid_profile_id(id), "{id}");
        }
    }
}
