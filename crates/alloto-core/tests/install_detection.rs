//! Filesystem traversal tests for the install inventory.
//!
//! Every fixture lives in a unique temporary directory. The tests never read
//! the real `/Applications`, the real home directory or any client
//! configuration: they drive [`LocalHost`] with isolated roots, which is the
//! same code path the native host uses.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use alloto_core::install::{
    LocalHost, Platform, Report, SCOPE_NATIVE, linux_evidence, status_with,
};

struct TempTree {
    root: PathBuf,
}

impl TempTree {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "alloto-install-detection-{}-{}-{label}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).expect("create fixture home");
        fs::create_dir_all(root.join("Applications")).expect("create fixture Applications");
        Self { root }
    }

    fn dir(&self, relative: &str) -> PathBuf {
        let path = self.root.join(relative);
        fs::create_dir_all(&path).expect("create fixture directory");
        path
    }

    fn file(&self, relative: &str) -> PathBuf {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture parent");
        }
        fs::write(&path, b"fixture").expect("write fixture file");
        path
    }

    fn canonical(&self, relative: &str) -> PathBuf {
        fs::canonicalize(self.root.join(relative)).expect("canonical fixture root")
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn host(tree: &TempTree) -> LocalHost {
    LocalHost {
        app_roots: vec![tree.root.join("Applications")],
        path_dirs: vec![tree.root.join("home/.local/bin")],
        extension_roots: vec![tree.root.join("home/.vscode/extensions")],
        trusted_roots: vec![tree.canonical("home")],
    }
}

fn installed(report: &Report, client_id: &str, scope: &str) -> Option<bool> {
    report
        .results
        .iter()
        .find(|row| row.client_id == client_id && row.scope == scope)
        .map(|row| row.installed)
}

#[test]
fn isolated_roots_detect_bundles_commands_and_extensions_without_paths() {
    let tree = TempTree::new("combined");
    tree.dir("Applications/Cursor.app");
    tree.dir("Applications/Claude.app");
    tree.file("home/.local/bin/codex");
    tree.dir("home/.vscode/extensions/saoudrizwan.claude-dev-3.2.1");

    let report = status_with(Platform::MacOs, &host(&tree));
    assert_eq!(report.exit_code(), 0);
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "cursor", SCOPE_NATIVE), Some(true));
    assert_eq!(
        installed(&report, "claude-desktop", SCOPE_NATIVE),
        Some(true)
    );
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "cline", SCOPE_NATIVE), Some(true));
    // No command shim: the bundle alone must not mark the CLI client.
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "roo-code", SCOPE_NATIVE), Some(false));

    let json = report.to_json().expect("serialize");
    let root = tree.root.to_string_lossy();
    assert!(!json.contains(root.as_ref()), "{json}");
    assert!(!json.contains(".app"), "{json}");
}

#[cfg(unix)]
#[test]
fn symlinked_application_bundle_is_not_followed() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("symlink-bundle");
    let outside = tree.dir("outside/Claude.app");
    let link = tree.root.join("Applications/Claude.app");
    symlink(&outside, &link).expect("create symlink");
    assert!(
        fs::symlink_metadata(&link)
            .expect("lstat link")
            .file_type()
            .is_symlink()
    );

    let report = status_with(Platform::MacOs, &host(&tree));
    assert_eq!(
        installed(&report, "claude-desktop", SCOPE_NATIVE),
        Some(false)
    );
    assert_eq!(report.exit_code(), 0);
}

#[cfg(unix)]
#[test]
fn dangling_symlink_and_symlinked_extension_root_are_not_evidence() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("dangling");
    let dangling = tree.root.join("Applications/Cursor.app");
    symlink(tree.root.join("missing/Cursor.app"), &dangling).expect("create dangling link");

    let outside_extensions = tree.dir("outside/extensions/rooveterinaryinc.roo-cline-3.0.0");
    let extension_root = tree.root.join("home/.vscode/extensions");
    fs::create_dir_all(extension_root.parent().expect("parent")).expect("create extensions parent");
    symlink(
        outside_extensions.parent().expect("outside parent"),
        &extension_root,
    )
    .expect("create extension root link");

    let report = status_with(Platform::MacOs, &host(&tree));
    assert_eq!(installed(&report, "cursor", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "roo-code", SCOPE_NATIVE), Some(false));
}

#[test]
fn path_directory_outside_trusted_roots_is_ignored() {
    let tree = TempTree::new("path-trust");
    tree.file("home/.local/bin/claude");
    tree.file("outside/bin/codex");

    let mut host = host(&tree);
    host.path_dirs.push(tree.root.join("outside/bin"));

    let report = status_with(Platform::MacOs, &host);
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(false));
}

#[cfg(unix)]
#[test]
fn symlinked_path_directory_that_escapes_trusted_roots_is_ignored() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("path-escape");
    tree.file("outside/bin/codex");
    let link = tree.root.join("home/bin-link");
    symlink(tree.root.join("outside/bin"), &link).expect("create path symlink");

    let mut host = host(&tree);
    host.path_dirs = vec![link];

    let report = status_with(Platform::MacOs, &host);
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(false));
}

#[test]
fn linux_platform_does_not_use_application_bundles() {
    let tree = TempTree::new("linux-gating");
    tree.dir("Applications/Cursor.app");

    let report = status_with(Platform::Linux, &host(&tree));
    assert_eq!(installed(&report, "cursor", SCOPE_NATIVE), Some(false));
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn linux_root_evidence_walks_homes_and_system_bins() {
    let tree = TempTree::new("linux-root");
    tree.file("distro/home/alice/.local/bin/claude");
    tree.file("distro/home/bob/.local/bin/codex");
    tree.dir("distro/home/bob/.vscode/extensions/rooveterinaryinc.roo-cline-3.0.0");
    tree.file("distro/root/.local/bin/opencode");
    tree.file("distro/usr/local/bin/openclaw");
    // A symlinked home entry is not a user home and must not be traversed.
    tree.file("outside/user/.local/bin/hermes");

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        tree.root.join("outside/user"),
        tree.root.join("distro/home/linked"),
    )
    .expect("create home symlink");

    let (commands, extensions) = linux_evidence(&tree.root.join("distro")).expect("evidence");
    for command in ["claude", "codex", "opencode", "openclaw"] {
        assert!(commands.iter().any(|name| name == command), "{command}");
    }
    assert!(
        extensions
            .iter()
            .any(|name| name == "rooveterinaryinc.roo-cline-3.0.0")
    );

    #[cfg(unix)]
    assert!(!commands.iter().any(|name| name == "hermes"));
}

#[cfg(unix)]
#[test]
fn unreadable_extension_root_is_incomplete_not_absent() {
    use std::os::unix::fs::PermissionsExt;

    let tree = TempTree::new("permission");
    tree.dir("home/.vscode/extensions/saoudrizwan.claude-dev-3.2.1");
    let extensions = tree.root.join("home/.vscode/extensions");
    let host = host(&tree);

    fs::set_permissions(&extensions, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let mode = fs::symlink_metadata(&extensions)
        .expect("stat extensions")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o000, "fixture must really be unreadable");

    // The owner can bypass 0o000 in some environments (for example as root).
    // Report the skip instead of pretending the assertion ran.
    let unreadable = fs::read_dir(&extensions).is_err();
    let report = status_with(Platform::MacOs, &host);
    fs::set_permissions(&extensions, fs::Permissions::from_mode(0o755)).expect("restore mode");

    if !unreadable {
        eprintln!("skipping permission assertion: this environment ignores mode 0o000");
        return;
    }

    assert_eq!(report.exit_code(), 1);
    let error = report.error.as_ref().expect("detection is incomplete");
    assert!(
        error.message.contains("permission denied"),
        "{}",
        error.message
    );
    assert_eq!(installed(&report, "cline", SCOPE_NATIVE), None);
    assert_eq!(installed(&report, "roo-code", SCOPE_NATIVE), None);
    // Sources that were readable still produce rows.
    assert!(installed(&report, "claude-code", SCOPE_NATIVE).is_some());
    assert!(installed(&report, "cursor", SCOPE_NATIVE).is_some());
}
