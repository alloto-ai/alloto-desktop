//! Filesystem traversal tests for the install inventory.
//!
//! Every fixture lives in a unique temporary directory. The tests never read
//! the real `/Applications`, the real home directory or any client
//! configuration: they drive [`LocalHost`] with isolated roots, which is the
//! same code path the native host uses. Tests without a `cfg` gate run on
//! every host platform so the locality and executable rules stay deterministic
//! on Windows as well.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use alloto_core::install::{EvidenceError, InstallHost};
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
        // Some system temp paths are themselves aliases (for example /var on
        // macOS). Only the test harness resolves its privately created root.
        #[cfg(unix)]
        let root = fs::canonicalize(root).expect("resolve fixture path");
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

    /// A native command file. Windows needs an executable suffix; Unix needs
    /// an execute bit.
    fn command(&self, directory: &str, command: &str) -> PathBuf {
        let name = if cfg!(windows) {
            format!("{command}.cmd")
        } else {
            command.to_owned()
        };
        let path = self.file(&format!("{directory}/{name}"));
        make_executable(&path);
        path
    }

    /// A bare Linux command file, as seen inside a WSL2 distribution.
    fn linux_command(&self, directory: &str, command: &str) -> PathBuf {
        let path = self.file(&format!("{directory}/{command}"));
        make_executable(&path);
        path
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn make_executable(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod fixture");
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn host(tree: &TempTree, platform: Platform) -> LocalHost {
    LocalHost {
        platform,
        app_roots: vec![tree.root.join("Applications")],
        path_dirs: vec![tree.root.join("home/.local/bin")],
        extension_roots: vec![tree.root.join("home/.vscode/extensions")],
        trusted_roots: vec![tree.root.join("home"), tree.root.join("Applications")],
        home: None,
    }
}

/// What an app opened from Finder or the Dock sees: the system `PATH` only.
/// Folders outside the fixture are dropped, so this machine's own Homebrew
/// cannot decide a test.
fn opened_from_finder(tree: &TempTree) -> LocalHost {
    let mut host = LocalHost::for_user(
        Platform::current(),
        Some(tree.root.join("home")),
        ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .map(PathBuf::from)
            .to_vec(),
    );
    host.path_dirs
        .retain(|directory| directory.starts_with(&tree.root));
    host.app_roots.clear();
    host
}

#[test]
fn a_client_outside_the_system_path_is_found_in_its_usual_folder() {
    let folders: &[&str] = if cfg!(windows) {
        &[".local/bin"]
    } else {
        &[".local/bin", ".npm-global/bin", ".bun/bin", ".volta/bin"]
    };
    for folder in folders {
        let tree = TempTree::new("usual-folder");
        tree.command(&format!("home/{folder}"), "claude");
        let report = status_with(Platform::current(), &opened_from_finder(&tree));
        assert!(report.error.is_none(), "{folder}");
        assert_eq!(
            installed(&report, "claude-code", SCOPE_NATIVE),
            Some(true),
            "{folder}"
        );
        assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(false));
    }
}

#[test]
fn opencode_is_found_where_its_own_installer_puts_it() {
    let tree = TempTree::new("opencode-installer");
    tree.command("home/.opencode/bin", "opencode");
    let report = status_with(Platform::current(), &opened_from_finder(&tree));
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "opencode", SCOPE_NATIVE), Some(true));
}

#[test]
fn strix_is_found_where_its_own_installer_puts_it() {
    let tree = TempTree::new("strix-installer");
    tree.command("home/.strix/bin", "strix");
    let report = status_with(Platform::current(), &opened_from_finder(&tree));
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "strix", SCOPE_NATIVE), Some(true));
}

#[test]
fn pi_is_found_in_its_own_managed_folder() {
    let tree = TempTree::new("pi-installer");
    tree.command("home/.pi/agent/bin", "pi");
    let report = status_with(Platform::current(), &opened_from_finder(&tree));
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "pi", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "kilo-code", SCOPE_NATIVE), Some(false));
}

#[test]
fn batch_two_commands_are_found_in_usual_path_folders() {
    for (command, client_id) in [
        ("qwen", "qwen-code"),
        ("copilot", "copilot-cli"),
        ("agy", "antigravity"),
        ("zed", "zed"),
        ("kimi", "kimi-code"),
        ("grok", "grok-build"),
    ] {
        let tree = TempTree::new("batch-two-cli");
        tree.command("home/.local/bin", command);
        let report = status_with(Platform::current(), &opened_from_finder(&tree));
        assert!(report.error.is_none(), "{command}");
        assert_eq!(
            installed(&report, client_id, SCOPE_NATIVE),
            Some(true),
            "{command}"
        );
        assert_eq!(
            installed(&report, "cursor", SCOPE_NATIVE),
            Some(false),
            "{command}"
        );
    }
}

#[cfg(unix)]
#[test]
fn linux_evidence_collects_batch_two_commands() {
    let tree = TempTree::new("batch-two-linux");
    for command in ["qwen", "copilot", "agy", "zed", "kimi", "grok"] {
        tree.linux_command("distro/usr/local/bin", command);
    }
    let (commands, _) = linux_evidence(&tree.root.join("distro")).expect("evidence");
    for command in ["qwen", "copilot", "agy", "zed", "kimi", "grok"] {
        assert!(commands.iter().any(|name| name == command), "{command}");
    }
}

#[test]
fn batch_three_commands_are_found_in_usual_path_folders() {
    for (command, client_id) in [
        ("omp", "omp"),
        ("goose", "goose"),
        ("hermes", "hermes-agent"),
        ("strix", "strix"),
    ] {
        let tree = TempTree::new("batch-three-cli");
        tree.command("home/.local/bin", command);
        let report = status_with(Platform::current(), &opened_from_finder(&tree));
        assert!(report.error.is_none(), "{command}");
        assert_eq!(
            installed(&report, client_id, SCOPE_NATIVE),
            Some(true),
            "{command}"
        );
        assert_eq!(
            installed(&report, "cursor", SCOPE_NATIVE),
            Some(false),
            "{command}"
        );
    }
}

#[test]
fn batch_four_command_line_and_extension_evidence_is_detected() {
    // OpenHands' agent-canvas command and Qoder's global, China and package
    // compatibility-alias binaries are commands; Zoo Code is a VS Code extension only.
    for (command, client_id) in [
        ("agent-canvas", "openhands"),
        ("qoder", "qoder"),
        ("qodercli", "qoder"),
        ("qodercn", "qoder"),
        ("qoderclicn", "qoder"),
    ] {
        let tree = TempTree::new("batch-four-cli");
        tree.command("home/.local/bin", command);
        let report = status_with(Platform::current(), &opened_from_finder(&tree));
        assert!(report.error.is_none(), "{command}");
        assert_eq!(
            installed(&report, client_id, SCOPE_NATIVE),
            Some(true),
            "{command}"
        );
        assert_eq!(
            installed(&report, "cursor", SCOPE_NATIVE),
            Some(false),
            "{command}"
        );
        if client_id != "openhands" {
            assert_eq!(
                installed(&report, "openhands", SCOPE_NATIVE),
                Some(false),
                "{command}"
            );
        }
    }

    let tree = TempTree::new("batch-four-zoo");
    tree.dir("home/.vscode/extensions/ZooCodeOrganization.zoo-code-3.104.1");
    let report = status_with(Platform::current(), &host(&tree, Platform::current()));
    assert_eq!(installed(&report, "zoo-code", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "cline", SCOPE_NATIVE), Some(false));

    let tree = TempTree::new("batch-four-roo-gone");
    tree.dir("home/.vscode/extensions/rooveterinaryinc.roo-cline-3.54.0");
    let report = status_with(Platform::current(), &host(&tree, Platform::current()));
    assert!(!report.results.iter().any(|row| row.client_id == "roo-code"));
    assert_eq!(installed(&report, "zoo-code", SCOPE_NATIVE), Some(false));
}

#[cfg(target_os = "macos")]
#[test]
fn batch_four_app_bundles_openhands_agent_canvas_is_evidence() {
    let tree = TempTree::new("batch-four-bundles");
    tree.dir("Applications/OpenHands Agent Canvas.app");
    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "openhands", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "zoo-code", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "qoder", SCOPE_NATIVE), Some(false));
    // Bundle names are macOS-only evidence.
    let windows = status_with(Platform::Windows, &host(&tree, Platform::Windows));
    assert_eq!(installed(&windows, "openhands", SCOPE_NATIVE), Some(false));
}

#[cfg(unix)]
#[test]
fn linux_evidence_collects_batch_four_commands_and_zoo_extension() {
    let tree = TempTree::new("batch-four-linux");
    for command in ["agent-canvas", "qoder", "qodercli", "qodercn", "qoderclicn"] {
        tree.linux_command("distro/usr/local/bin", command);
    }
    tree.dir("distro/home/fixture/.vscode/extensions/ZooCodeOrganization.zoo-code-3.104.1");
    let (commands, extensions) = linux_evidence(&tree.root.join("distro")).expect("evidence");
    for command in ["agent-canvas", "qoder", "qodercli", "qodercn", "qoderclicn"] {
        assert!(commands.iter().any(|name| name == command), "{command}");
    }
    assert!(
        extensions
            .iter()
            .any(|name| name == "ZooCodeOrganization.zoo-code-3.104.1")
    );
    assert!(!commands.iter().any(|name| name == "roo"));
}

#[test]
fn zcode_command_is_found_from_a_finder_opened_app() {
    let tree = TempTree::new("zcode-command");
    tree.command("home/.local/bin", "zcode");
    let report = status_with(Platform::current(), &opened_from_finder(&tree));
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "zcode", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "qoder", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "strix", SCOPE_NATIVE), Some(false));
}

#[cfg(target_os = "macos")]
#[test]
fn zcode_app_bundle_is_evidence_on_macos_only() {
    let tree = TempTree::new("zcode-bundle");
    tree.dir("Applications/ZCode.app");
    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "zcode", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "goose", SCOPE_NATIVE), Some(false));
    let windows = status_with(Platform::Windows, &host(&tree, Platform::Windows));
    assert_eq!(installed(&windows, "zcode", SCOPE_NATIVE), Some(false));
}

#[test]
fn zcode_native_config_and_runtime_files_are_never_install_evidence() {
    // Detection does not open or count ZCode's own data, auth or runtime
    // files. Without an app bundle, command or uninstall entry, the client is
    // not reported as installed.
    let tree = TempTree::new("zcode-config-only");
    for file in [
        "home/.zcode/v2/provider_config.json",
        "home/.zcode/v2/setting.json",
        "home/.zcode/v2/config.json",
        "home/.zcode/auth.json",
        "home/.zcode/.lock",
    ] {
        tree.file(file);
    }
    tree.dir("home/.zcode/v2/provider_config.json.lock");
    let report = status_with(Platform::current(), &opened_from_finder(&tree));
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "zcode", SCOPE_NATIVE), Some(false));
    let json = report.to_json().unwrap();
    assert!(!json.contains(".zcode"));
}

#[cfg(target_os = "macos")]
#[test]
fn goose_app_bundle_is_install_evidence_on_macos_only() {
    let tree = TempTree::new("goose-bundle");
    tree.dir("Applications/Goose.app");
    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "goose", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "omp", SCOPE_NATIVE), Some(false));
}

#[cfg(unix)]
#[test]
fn linux_evidence_collects_batch_three_commands() {
    let tree = TempTree::new("batch-three-linux");
    for command in ["omp", "goose", "hermes"] {
        tree.linux_command("distro/usr/local/bin", command);
    }
    let (commands, _) = linux_evidence(&tree.root.join("distro")).expect("evidence");
    for command in ["omp", "goose", "hermes"] {
        assert!(commands.iter().any(|name| name == command), "{command}");
    }
}

#[test]
fn codebuddy_command_line_is_found_on_the_path() {
    let tree = TempTree::new("codebuddy-cli");
    tree.command("home/.local/bin", "codebuddy");
    let report = status_with(Platform::current(), &opened_from_finder(&tree));
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "codebuddy", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "workbuddy", SCOPE_NATIVE), Some(false));
}

#[test]
fn homebrew_is_searched_whatever_the_path_says() {
    for platform in [Platform::MacOs, Platform::Linux] {
        let host = LocalHost::for_user(platform, None, Vec::new());
        for folder in ["/opt/homebrew/bin", "/usr/local/bin"] {
            assert!(host.path_dirs.contains(&PathBuf::from(folder)), "{folder}");
        }
    }
    assert!(
        LocalHost::for_user(Platform::Windows, None, Vec::new())
            .path_dirs
            .is_empty()
    );
}

#[test]
fn a_file_from_the_first_run_is_evidence_but_an_empty_folder_is_not() {
    for (file, found, missing) in [
        (".claude.json", "claude-code", "codex"),
        (".codex/auth.json", "codex", "claude-code"),
        (".codex/config.toml", "codex", "claude-code"),
        (".codex/.codex-global-state.json", "codex", "claude-code"),
    ] {
        let tree = TempTree::new("first-run");
        // Skill managers create these folders without either client.
        tree.dir("home/.claude/skills");
        tree.dir("home/.codex/skills");
        let before = status_with(Platform::current(), &opened_from_finder(&tree));
        assert_eq!(installed(&before, found, SCOPE_NATIVE), Some(false));

        tree.file(&format!("home/{file}"));
        let after = status_with(Platform::current(), &opened_from_finder(&tree));
        assert!(after.error.is_none(), "{file}");
        assert_eq!(installed(&after, found, SCOPE_NATIVE), Some(true), "{file}");
        assert_eq!(installed(&after, missing, SCOPE_NATIVE), Some(false));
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
fn isolated_command_and_extension_roots_are_evidence_on_every_platform() {
    let tree = TempTree::new("combined");
    tree.command("home/.local/bin", "codex");
    tree.dir("home/.vscode/extensions/saoudrizwan.claude-dev-3.2.1");

    let platform = Platform::current();
    let report = status_with(platform, &host(&tree, platform));
    assert_eq!(report.exit_code(), 0);
    assert!(report.error.is_none());
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "cline", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "zoo-code", SCOPE_NATIVE), Some(false));

    let json = report.to_json().expect("serialize");
    let root = tree.root.to_string_lossy();
    assert!(!json.contains(root.as_ref()), "{json}");
    assert!(!json.contains(".app"), "{json}");
}

#[cfg(target_os = "macos")]
#[test]
fn isolated_application_bundle_is_evidence_on_macos() {
    let tree = TempTree::new("bundle");
    tree.dir("Applications/Cursor.app");
    tree.dir("Applications/Claude.app");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "cursor", SCOPE_NATIVE), Some(true));
    assert_eq!(
        installed(&report, "claude-desktop", SCOPE_NATIVE),
        Some(true)
    );
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(false));
}

#[cfg(target_os = "macos")]
#[test]
fn the_codex_app_is_told_apart_from_the_chat_app_of_the_same_name() {
    let tree = TempTree::new("codex-app");
    tree.dir("Applications/ChatGPT.app/Contents/Resources");
    let host = host(&tree, Platform::MacOs);
    let chat = status_with(Platform::MacOs, &host);
    assert_eq!(installed(&chat, "codex", SCOPE_NATIVE), Some(false));

    tree.dir("Applications/ChatGPT.app/Contents/Resources/codex-cli");
    let codex = status_with(Platform::MacOs, &host);
    assert_eq!(installed(&codex, "codex", SCOPE_NATIVE), Some(true));
}

/// Apps from the Microsoft Store leave no uninstall entry.
#[cfg(windows)]
#[test]
fn packaged_windows_apps_are_found_by_their_package_folder() {
    for (package, client) in [
        ("OpenAI.Codex_2p2nqsd0c76g0", "codex"),
        ("Claude_pzs8sxrjxfjjc", "claude-desktop"),
        ("AnthropicPBC.Claude_fnn82j28hfe8t", "claude-desktop"),
    ] {
        let tree = TempTree::new("package");
        let host = LocalHost::for_user(Platform::Windows, Some(tree.root.join("home")), Vec::new());
        assert!(!alloto_core::install::is_installed(
            Platform::Windows,
            &host,
            client
        ));
        tree.dir(&format!("home/AppData/Local/Packages/{package}"));
        assert!(alloto_core::install::is_installed(
            Platform::Windows,
            &host,
            client
        ));
    }
}

#[cfg(unix)]
#[test]
fn path_directory_outside_trusted_roots_is_ignored() {
    let tree = TempTree::new("path-trust");
    tree.command("home/.local/bin", "claude");
    tree.command("outside/bin", "codex");

    let mut host = host(&tree, Platform::MacOs);
    host.path_dirs.push(tree.root.join("outside/bin"));

    let report = status_with(Platform::MacOs, &host);
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(true));
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(false));
}

#[cfg(unix)]
#[test]
fn trusted_root_must_itself_be_an_ordinary_directory() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("root-alias");
    tree.command("home/tools/bin", "codex");
    let alias = tree.root.join("home/tools-alias");
    symlink(tree.root.join("home/tools"), &alias).expect("create fixture alias");
    let mut host = host(&tree, Platform::MacOs);
    host.path_dirs = vec![alias.join("bin")];
    host.trusted_roots = vec![alias];

    assert!(host.path_executables().expect("local evidence").is_empty());
}

#[cfg(unix)]
#[test]
fn symlinked_command_directory_inside_the_trusted_root_is_not_followed() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("path-symlink-component");
    tree.command("home/real-bin", "claude");
    let link = tree.root.join("home/.local/bin");
    fs::create_dir_all(link.parent().expect("parent")).expect("create parent");
    symlink(tree.root.join("home/real-bin"), &link).expect("create path symlink");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    // The directory resolves inside the trusted home, but its final component
    // is a link, so the conservative fallback is not to probe it.
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(false));
    assert_eq!(report.exit_code(), 0);
}

#[cfg(unix)]
#[test]
fn symlinked_command_outside_trusted_roots_is_not_evidence() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("path-escape");
    tree.command("outside/bin", "claude");
    let link = tree.root.join("home/.local/bin/claude");
    fs::create_dir_all(link.parent().expect("parent")).expect("create parent");
    symlink(tree.root.join("outside/bin/claude"), &link).expect("create command symlink");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(false));
}

#[cfg(unix)]
#[test]
fn ordinary_local_launcher_link_is_evidence() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("safe-launcher");
    tree.command("home/tools", "claude");
    let link = tree.root.join("home/.local/bin/claude");
    fs::create_dir_all(link.parent().expect("parent")).expect("create parent");
    symlink("../../tools/claude", &link).expect("create command symlink");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(true));
}

#[cfg(unix)]
#[test]
fn launcher_target_with_a_directory_alias_is_ignored() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("launcher-dir-alias");
    tree.command("home/tools", "claude");
    let bin = tree.dir("home/.local/bin");
    symlink("tools", tree.root.join("home/tools-alias")).expect("create fixture alias");
    symlink("../../tools-alias/claude", bin.join("claude")).expect("create launcher link");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(false));
    assert_eq!(report.exit_code(), 0);
}

#[cfg(unix)]
#[test]
fn stale_and_nonexecutable_command_entries_are_not_evidence() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tree = TempTree::new("stale-command");
    let bin = tree.dir("home/.local/bin");
    // A stale launcher link.
    symlink(tree.root.join("missing/codex"), bin.join("codex")).expect("create dangling link");
    // A non-executable regular file.
    let not_executable = tree.file("home/.local/bin/opencode");
    fs::set_permissions(&not_executable, fs::Permissions::from_mode(0o644))
        .expect("chmod non-executable");
    assert_eq!(
        fs::symlink_metadata(&not_executable)
            .expect("stat non-executable")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    // A link to a non-executable target.
    let target = tree.file("home/tools/hermes");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod target");
    symlink(&target, bin.join("hermes")).expect("create target link");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "opencode", SCOPE_NATIVE), Some(false));
    assert_eq!(
        installed(&report, "hermes-agent", SCOPE_NATIVE),
        Some(false)
    );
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

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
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

    let outside_extensions = tree.dir("outside/extensions/ZooCodeOrganization.zoo-code-3.104.1");
    let extension_root = tree.root.join("home/.vscode/extensions");
    fs::create_dir_all(extension_root.parent().expect("parent")).expect("create extensions parent");
    symlink(
        outside_extensions.parent().expect("outside parent"),
        &extension_root,
    )
    .expect("create extension root link");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "cursor", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "zoo-code", SCOPE_NATIVE), Some(false));
}

#[cfg(unix)]
#[test]
fn symlinked_extension_parent_inside_the_trusted_root_is_not_followed() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("extension-parent-link");
    tree.dir("home/real-vscode/extensions/saoudrizwan.claude-dev-3.2.1");
    symlink(
        tree.root.join("home/real-vscode"),
        tree.root.join("home/.vscode"),
    )
    .expect("create extension parent symlink");

    let report = status_with(Platform::MacOs, &host(&tree, Platform::MacOs));
    assert_eq!(installed(&report, "cline", SCOPE_NATIVE), Some(false));
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn linux_platform_does_not_use_application_bundles() {
    let tree = TempTree::new("linux-gating");
    tree.dir("Applications/Cursor.app");

    let report = status_with(Platform::Linux, &host(&tree, Platform::Linux));
    assert_eq!(installed(&report, "cursor", SCOPE_NATIVE), Some(false));
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn linux_root_evidence_walks_homes_and_system_bins() {
    let tree = TempTree::new("linux-root");
    tree.linux_command("distro/home/alice/.local/bin", "claude");
    tree.linux_command("distro/home/bob/.local/bin", "codex");
    tree.dir("distro/home/bob/.vscode/extensions/ZooCodeOrganization.zoo-code-3.104.1");
    tree.linux_command("distro/root/.local/bin", "opencode");
    tree.linux_command("distro/usr/local/bin", "openclaw");
    // A symlinked home entry is not a user home and must not be traversed.
    tree.linux_command("outside/user/.local/bin", "hermes");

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
            .any(|name| name == "ZooCodeOrganization.zoo-code-3.104.1")
    );

    #[cfg(unix)]
    assert!(!commands.iter().any(|name| name == "hermes"));
}

#[cfg(windows)]
#[test]
fn local_windows_drive_directory_outside_trusted_roots_is_probed() {
    let tree = TempTree::new("windows-drive");
    tree.command("outside/bin", "codex");

    let mut host = host(&tree, Platform::Windows);
    host.path_dirs = vec![tree.root.join("outside/bin")];

    let report = status_with(Platform::Windows, &host);
    // Temp lives on a proven local drive, so it is a probeable PATH root even
    // though it is outside the trusted home.
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(true));
}

#[cfg(windows)]
#[test]
fn windows_directory_reparse_point_is_not_traversed() {
    use std::os::windows::fs::symlink_dir;

    let tree = TempTree::new("windows-reparse");
    tree.command("home/target/bin", "codex");
    tree.command("home/ordinary/bin", "claude");
    let alias = tree.root.join("home/alias");
    if let Err(error) = symlink_dir(tree.root.join("home/target"), &alias) {
        if error.raw_os_error() == Some(1314) {
            eprintln!("skipping reparse fixture: Windows symlink privilege is unavailable");
            return;
        }
        panic!("create directory link: {error}");
    }
    let mut host = host(&tree, Platform::Windows);
    host.path_dirs = vec![alias.join("bin"), tree.root.join("home/ordinary/bin")];

    let report = status_with(Platform::Windows, &host);
    assert_eq!(installed(&report, "codex", SCOPE_NATIVE), Some(false));
    assert_eq!(installed(&report, "claude-code", SCOPE_NATIVE), Some(true));
}

#[cfg(unix)]
#[test]
fn wsl_launcher_links_are_not_evidence() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("wsl-link");
    tree.linux_command("distro/home/alice/tools", "claude");
    let link = tree.root.join("distro/home/alice/.local/bin");
    fs::create_dir_all(&link).expect("create bin");
    symlink(
        tree.root.join("distro/home/alice/tools/claude"),
        link.join("claude"),
    )
    .expect("create launcher link");

    let (commands, _) = linux_evidence(&tree.root.join("distro")).expect("evidence");
    // A Linux link target cannot be verified through the WSL mount.
    assert!(!commands.iter().any(|name| name == "claude"));
}

#[cfg(unix)]
#[test]
fn linux_evidence_requires_a_real_root_and_ignores_directory_aliases_below_it() {
    use std::os::unix::fs::symlink;

    let tree = TempTree::new("linux-dir-aliases");
    tree.linux_command("distro/usr/bin", "codex");
    tree.linux_command("distro/fixture/.local/bin", "claude");
    tree.dir("distro/fixture/.vscode/extensions/ZooCodeOrganization.zoo-code-3.104.1");
    symlink("fixture", tree.root.join("distro/home")).expect("create fixture home alias");
    symlink("distro", tree.root.join("distro-alias")).expect("create fixture root alias");

    assert_eq!(
        linux_evidence(&tree.root.join("distro-alias")),
        Err(EvidenceError::Unavailable),
    );
    let (commands, extensions) = linux_evidence(&tree.root.join("distro")).expect("evidence");
    assert_eq!(commands, ["codex"]);
    assert!(extensions.is_empty());
}

#[cfg(unix)]
#[test]
fn unreadable_extension_root_is_incomplete_not_absent() {
    use std::os::unix::fs::PermissionsExt;

    let tree = TempTree::new("permission");
    tree.dir("home/.vscode/extensions/saoudrizwan.claude-dev-3.2.1");
    let extensions = tree.root.join("home/.vscode/extensions");
    let host = host(&tree, Platform::MacOs);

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
    assert_eq!(installed(&report, "zoo-code", SCOPE_NATIVE), None);
    // Sources that were readable still produce rows.
    assert!(installed(&report, "claude-code", SCOPE_NATIVE).is_some());
    assert!(installed(&report, "cursor", SCOPE_NATIVE).is_some());
}
