//! Shared fixtures for the macOS preference store tests.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// A group-friendly umask must not accidentally turn a parsing or persistence
// fixture into an untrusted-permissions case. Never change the process umask.
fn private_directory(path: &Path) {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .expect("create private test directory");
    assert_eq!(mode(path), 0o700);
}

pub(super) fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

/// A synthetic temporary tree that is removed even when an assertion fails.
pub(super) struct TempTree {
    pub(super) root: PathBuf,
}

impl TempTree {
    pub(super) fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let root = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp path")
            .join(format!(
                "alloto-preferences-store-{}-{nanos}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        private_directory(&root);
        Self { root }
    }

    pub(super) fn file(&self) -> PathBuf {
        self.root.join("data").join("preferences.conf")
    }

    // Only tests that need a pre-existing record use this helper. Keep file()
    // side-effect free so first-launch tests cover the real creation path.
    pub(super) fn existing_file(&self) -> PathBuf {
        let path = self.file();
        private_directory(path.parent().expect("parent"));
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("create private test record");
        assert_eq!(mode(&path), 0o600);
        path
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
