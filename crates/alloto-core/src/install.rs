//! Read-only installation inventory for the thirteen D0 clients.
//!
//! This module is the D1 "install status" milestone only. It answers one
//! question per client: does this client appear to be installed? The answer uses
//! read-only metadata:
//!
//! * macOS: the client's app bundle in `/Applications` or `~/Applications`, and
//!   the command-line executable on `PATH`;
//! * Windows: the per-user/per-machine uninstall registry `DisplayName`, and the
//!   executable on `PATH`;
//! * other hosts (local Linux development builds): `PATH` only.
//!
//! It never reads a client configuration file, starts a client, reads a
//! credential, touches the network, or writes to disk. WSL2 inventory is
//! intentionally not implemented here (`unsupported_or_unverified`): it needs
//! the exact WSL2 distribution and namespace discovery that D4 verifies.
//!
//! Host facts sit behind [`InstallHost`] so tests can run against pure metadata
//! fixtures without touching the machine running them. The JSON report keeps the
//! D1 envelope ([`SCHEMA_VERSION`], `command`, `results`, optional `error`) and
//! never contains a raw path or a display label.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::CLIENTS;

/// Version of the JSON report envelope. Matches the D1 `status` contract.
pub const SCHEMA_VERSION: u32 = 1;

/// JSON scope value for the machine itself. WSL2 scopes are not reported in
/// this install-only milestone.
pub const SCOPE_NATIVE: &str = "native";

/// The host platform whose install conventions should be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Windows,
    Linux,
}

impl Platform {
    /// The platform this binary was built for.
    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(windows)]
        {
            Self::Windows
        }
        #[cfg(all(not(target_os = "macos"), not(windows)))]
        {
            Self::Linux
        }
    }
}

/// Read-only host facts used by the inventory.
///
/// The real implementation reads filesystem metadata, `PATH`, and (on Windows)
/// the uninstall registry. Tests implement this with in-memory fixtures.
pub trait InstallHost {
    /// Whether `path` exists. Only metadata is read, never file contents.
    fn path_exists(&self, path: &Path) -> bool;

    /// Whether an executable named `command` is found on `PATH`.
    fn command_on_path(&self, command: &str) -> bool;

    /// Installed-application display names from the Windows uninstall registry.
    /// Other platforms return an empty list.
    fn uninstall_display_names(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The host facts for the machine this binary is running on.
pub struct NativeHost;

impl InstallHost for NativeHost {
    fn path_exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn command_on_path(&self, command: &str) -> bool {
        let Some(path) = std::env::var_os("PATH") else {
            return false;
        };
        let names = {
            #[cfg(windows)]
            {
                let mut names = vec![command.to_owned()];
                let extensions =
                    std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_owned());
                for extension in extensions.split(';').filter(|value| !value.is_empty()) {
                    names.push(format!("{command}{extension}"));
                }
                names
            }
            #[cfg(not(windows))]
            {
                vec![command.to_owned()]
            }
        };
        std::env::split_paths(&path).any(|directory| {
            directory.is_absolute()
                && names
                    .iter()
                    .any(|name| std::fs::metadata(directory.join(name)).is_ok())
        })
    }

    #[cfg(windows)]
    fn uninstall_display_names(&self) -> Vec<String> {
        windows_uninstall::display_names()
    }
}

/// The native home directory used to find `~/Applications`, if known.
pub fn native_home() -> Option<PathBuf> {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// One native install row, keyed by the D0 client id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientInstall {
    pub client_id: String,
    /// Always [`SCOPE_NATIVE`]; WSL2 scopes are not reported here.
    pub scope: String,
    pub installed: bool,
}

/// Stable error codes for the JSON envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidConfig,
}

/// A safe, serializable error. It never carries a raw path or a secret.
#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub code: ErrorCode,
    pub message: String,
}

impl Issue {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// One JSON object for a `status` invocation.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub command: String,
    pub results: Vec<ClientInstall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Issue>,
}

impl Report {
    pub fn new(command: impl Into<String>, results: Vec<ClientInstall>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.into(),
            results,
            error: None,
        }
    }

    pub fn failed(command: impl Into<String>, issue: Issue) -> Self {
        Self {
            error: Some(issue),
            ..Self::new(command, Vec::new())
        }
    }

    /// The process exit status for the CLI: success means no top-level error.
    pub fn exit_code(&self) -> i32 {
        if self.error.is_some() { 1 } else { 0 }
    }

    /// Serialize the report as the single JSON object the CLI prints.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Build the install inventory for this machine. Read-only.
pub fn status() -> Report {
    status_with(Platform::current(), native_home().as_deref(), &NativeHost)
}

/// Build the install inventory from explicit host facts. Used by tests.
pub fn status_with<H: InstallHost + ?Sized>(
    platform: Platform,
    home: Option<&Path>,
    host: &H,
) -> Report {
    Report::new("status", inventory(platform, home, host))
}

/// One row per registered client, in the registry order.
pub fn inventory<H: InstallHost + ?Sized>(
    platform: Platform,
    home: Option<&Path>,
    host: &H,
) -> Vec<ClientInstall> {
    let uninstall = if platform == Platform::Windows {
        host.uninstall_display_names()
    } else {
        Vec::new()
    };
    CLIENTS
        .iter()
        .map(|client| ClientInstall {
            client_id: client.id.to_owned(),
            scope: SCOPE_NATIVE.to_owned(),
            installed: installed_with(platform, home, host, &uninstall, client.id),
        })
        .collect()
}

/// Whether one registered client id appears installed on the native host.
pub fn is_installed<H: InstallHost + ?Sized>(
    platform: Platform,
    home: Option<&Path>,
    host: &H,
    client_id: &str,
) -> bool {
    let uninstall = if platform == Platform::Windows {
        host.uninstall_display_names()
    } else {
        Vec::new()
    };
    installed_with(platform, home, host, &uninstall, client_id)
}

/// Convenience for the native host: whether `client_id` appears installed.
///
/// This only reads install metadata (`/Applications`, `PATH`, the Windows
/// uninstall registry). It never reads a client configuration or starts a
/// client.
pub fn is_installed_native(client_id: &str) -> bool {
    is_installed(
        Platform::current(),
        native_home().as_deref(),
        &NativeHost,
        client_id,
    )
}

fn installed_with<H: InstallHost + ?Sized>(
    platform: Platform,
    home: Option<&Path>,
    host: &H,
    uninstall: &[String],
    client_id: &str,
) -> bool {
    if app_markers(platform, home, client_id)
        .iter()
        .any(|path| host.path_exists(path))
    {
        return true;
    }
    if commands(client_id)
        .iter()
        .any(|&command| host.command_on_path(command))
    {
        return true;
    }
    platform == Platform::Windows
        && uninstall_names(client_id).iter().any(|&expected| {
            uninstall
                .iter()
                .any(|name| name.eq_ignore_ascii_case(expected))
        })
}

fn app_markers(platform: Platform, home: Option<&Path>, client_id: &str) -> Vec<PathBuf> {
    if platform != Platform::MacOs {
        return Vec::new();
    }
    let mut markers = Vec::new();
    for bundle in app_bundles(client_id) {
        markers.push(Path::new("/Applications").join(bundle));
        if let Some(home) = home {
            markers.push(home.join("Applications").join(bundle));
        }
    }
    markers
}

fn app_bundles(client: &str) -> &'static [&'static str] {
    match client {
        "claude-desktop" => &["Claude.app", "Claude Desktop.app"],
        "cursor" => &["Cursor.app"],
        "cherry-studio" => &["Cherry Studio.app"],
        "codebuddy" => &["CodeBuddy.app"],
        "workbuddy" => &["WorkBuddy.app", "WorkBuddy AI.app"],
        _ => &[],
    }
}

fn commands(client: &str) -> &'static [&'static str] {
    match client {
        "claude-code" => &["claude"],
        "codex" => &["codex"],
        "opencode" => &["opencode"],
        "kilo-code" => &["kilo"],
        "openclaw" => &["openclaw"],
        "hermes-agent" => &["hermes"],
        "codebuddy" => &["codebuddy"],
        "workbuddy" => &["workbuddy", "workbuddy-ai"],
        _ => &[],
    }
}

fn uninstall_names(client: &str) -> &'static [&'static str] {
    match client {
        "claude-desktop" => &["Claude", "Claude Desktop"],
        "cursor" => &["Cursor", "Cursor (User)", "Cursor (System)"],
        "cherry-studio" => &["Cherry Studio"],
        "codebuddy" => &["CodeBuddy", "Tencent CodeBuddy"],
        "workbuddy" => &["WorkBuddy", "WorkBuddyAI", "WorkBuddy AI"],
        "codex" => &["Codex"],
        _ => &[],
    }
}

#[cfg(windows)]
mod windows_uninstall {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    };

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    pub(super) fn display_names() -> Vec<String> {
        let mut names = Vec::new();
        let uninstall = wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        let display_name = wide("DisplayName");
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                let mut raw = null_mut();
                if unsafe { RegOpenKeyExW(hive, uninstall.as_ptr(), 0, KEY_READ | view, &mut raw) }
                    != ERROR_SUCCESS
                {
                    continue;
                }
                let key = Key(raw);
                let mut index = 0u32;
                loop {
                    let mut subkey = [0u16; 256]; // Maximum registry key name is 255 characters.
                    let mut len = subkey.len() as u32;
                    if unsafe {
                        RegEnumKeyExW(
                            key.0,
                            index,
                            subkey.as_mut_ptr(),
                            &mut len,
                            null(),
                            null_mut(),
                            null_mut(),
                            null_mut(),
                        )
                    } != ERROR_SUCCESS
                    {
                        break;
                    }
                    index += 1;
                    let mut value = [0u16; 512];
                    let mut bytes = std::mem::size_of_val(&value) as u32;
                    if unsafe {
                        RegGetValueW(
                            key.0,
                            subkey.as_ptr(),
                            display_name.as_ptr(),
                            RRF_RT_REG_SZ,
                            null_mut(),
                            value.as_mut_ptr().cast(),
                            &mut bytes,
                        )
                    } != ERROR_SUCCESS
                    {
                        continue;
                    }
                    let end = value.iter().position(|&c| c == 0).unwrap_or(value.len());
                    names.push(String::from_utf16_lossy(&value[..end]));
                }
            }
        }
        names
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[derive(Default)]
    struct FixtureHost {
        paths: BTreeSet<PathBuf>,
        commands: BTreeSet<String>,
        uninstall: Vec<String>,
    }

    impl FixtureHost {
        fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
            self.paths.insert(path.into());
            self
        }

        fn with_command(mut self, command: &str) -> Self {
            self.commands.insert(command.to_owned());
            self
        }

        fn with_uninstall(mut self, name: &str) -> Self {
            self.uninstall.push(name.to_owned());
            self
        }
    }

    impl InstallHost for FixtureHost {
        fn path_exists(&self, path: &Path) -> bool {
            self.paths.contains(path)
        }

        fn command_on_path(&self, command: &str) -> bool {
            self.commands.contains(command)
        }

        fn uninstall_display_names(&self) -> Vec<String> {
            self.uninstall.clone()
        }
    }

    fn ids(results: &[ClientInstall]) -> Vec<&str> {
        results.iter().map(|row| row.client_id.as_str()).collect()
    }

    #[test]
    fn inventory_covers_every_registered_client_once_in_native_scope() {
        let report = status_with(Platform::MacOs, None, &FixtureHost::default());
        let expected: Vec<&str> = CLIENTS.iter().map(|client| client.id).collect();
        assert_eq!(ids(&report.results), expected);
        assert_eq!(report.results.len(), 13);
        assert!(
            report
                .results
                .iter()
                .all(|row| row.scope == SCOPE_NATIVE && !row.installed)
        );
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert_eq!(report.command, "status");
        assert!(report.error.is_none());
    }

    #[test]
    fn macos_app_bundle_marks_gui_clients_installed() {
        let host = FixtureHost::default()
            .with_path("/Applications/Claude.app")
            .with_path("/Users/test/Applications/Cursor.app");
        let home = Path::new("/Users/test");
        assert!(is_installed(
            Platform::MacOs,
            Some(home),
            &host,
            "claude-desktop"
        ));
        assert!(is_installed(Platform::MacOs, Some(home), &host, "cursor"));
        assert!(!is_installed(
            Platform::MacOs,
            Some(home),
            &host,
            "cherry-studio"
        ));
        // The same bundle path is not evidence on Windows.
        assert!(!is_installed(
            Platform::Windows,
            Some(home),
            &host,
            "claude-desktop"
        ));
    }

    #[test]
    fn path_marks_command_line_clients_installed() {
        let host = FixtureHost::default()
            .with_command("codex")
            .with_command("workbuddy-ai");
        assert!(is_installed(Platform::MacOs, None, &host, "codex"));
        assert!(is_installed(Platform::Linux, None, &host, "workbuddy"));
        assert!(!is_installed(Platform::MacOs, None, &host, "opencode"));
    }

    #[test]
    fn windows_uninstall_registry_marks_desktop_clients_installed() {
        let host = FixtureHost::default()
            .with_uninstall("Cursor (User)")
            .with_uninstall("Tencent CodeBuddy");
        assert!(is_installed(Platform::Windows, None, &host, "cursor"));
        assert!(is_installed(Platform::Windows, None, &host, "codebuddy"));
        assert!(!is_installed(
            Platform::Windows,
            None,
            &host,
            "claude-desktop"
        ));
        // Registry names are not evidence on macOS.
        assert!(!is_installed(Platform::MacOs, None, &host, "cursor"));
    }

    #[test]
    fn configuration_file_alone_is_not_installation_evidence() {
        let home = Path::new("/Users/test");
        let host = FixtureHost::default()
            .with_path(home.join(".claude/settings.json"))
            .with_path(home.join(".codex/config.toml"));
        assert!(!is_installed(
            Platform::MacOs,
            Some(home),
            &host,
            "claude-code"
        ));
        assert!(!is_installed(Platform::MacOs, Some(home), &host, "codex"));
    }

    #[test]
    fn json_report_has_the_compatible_envelope_and_no_paths_or_labels() {
        let host = FixtureHost::default()
            .with_path("/Applications/Claude.app")
            .with_uninstall("Cursor");
        let report = status_with(Platform::MacOs, Some(Path::new("/Users/test")), &host);
        let json = report.to_json().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["schema_version"].as_u64(),
            Some(u64::from(SCHEMA_VERSION))
        );
        assert_eq!(value["command"], "status");
        assert!(value.get("error").is_none());
        let results = value["results"].as_array().unwrap();
        assert_eq!(results.len(), 13);
        assert!(results.iter().all(|row| row.get("client_id").is_some()));
        assert!(!json.contains("/Applications"));
        assert!(!json.contains("/Users"));
        assert!(!json.contains("桌面端"));
        assert!(!json.contains(".app"));
    }

    #[test]
    fn failed_report_keeps_the_envelope_and_sets_exit_code() {
        let report = Report::failed(
            "status",
            Issue::new(ErrorCode::InvalidConfig, "status takes no arguments."),
        );
        assert_eq!(report.exit_code(), 1);
        let json = report.to_json().unwrap();
        assert!(json.contains("\"error\":{\"code\":\"invalid_config\""));
        assert!(json.contains("\"results\":[]"));
    }
}
