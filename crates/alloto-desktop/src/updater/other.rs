//! There is no release for other systems, so there is nothing to update.

use std::path::{Path, PathBuf};

use alloto_updater::Target;

use crate::ui::contract::{ErrorCode, Issue};

pub(super) fn installed() -> Option<PathBuf> {
    None
}

pub(super) fn folder() -> Option<PathBuf> {
    None
}

pub(super) fn target() -> Option<Target> {
    None
}

pub(super) fn install(_: &Path, _: &Path, _: &str) -> Result<(), Issue> {
    Err(Issue::new(ErrorCode::UnsupportedReplace))
}
