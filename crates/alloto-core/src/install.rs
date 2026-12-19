//! Read-only installation inventory for the thirteen D0 clients.
//!
//! The only supported evidence is a recognized Windows uninstall registry
//! `DisplayName`. Filesystem discovery (PATH and application bundles) is
//! disabled on all platforms: it requires locality before any lookup and
//! no-follow, handle-anchored traversal through the final metadata read.
//! `installed: false` means no supported evidence, not a confirmed absence.
//!
//! There is no WSL2 or VS Code extension inventory. No client is started,
//! no file or credential is read, and nothing is written or sent to a server.
//! The JSON report contains client IDs, never raw paths or registry labels.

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

/// Read-only host facts used by the inventory. Tests supply in-memory data.
pub trait InstallHost {
    /// Installed-application display names from the Windows uninstall registry.
    /// The strings are compared only and are never used as paths or serialized.
    fn uninstall_display_names(&self) -> Vec<String>;
}

/// The host facts for the machine this binary is running on.
pub struct NativeHost;

impl InstallHost for NativeHost {
    fn uninstall_display_names(&self) -> Vec<String> {
        #[cfg(windows)]
        {
            windows_uninstall::display_names()
        }
        #[cfg(not(windows))]
        {
            Vec::new()
        }
    }
}

/// One native install row, keyed by the D0 client id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientInstall {
    pub client_id: String,
    /// Always [`SCOPE_NATIVE`]; WSL2 scopes are not reported here.
    pub scope: String,
    /// True only when supported native evidence was found. False means no
    /// supported evidence, not a confirmed absence.
    pub installed: bool,
}

/// Stable error codes for the JSON envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidConfig,
}

/// A safe, serializable error. It never carries a path, label or secret.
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
    status_with(Platform::current(), &NativeHost)
}

/// Build the install inventory from explicit host facts. Used by tests.
pub fn status_with<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Report {
    Report::new("status", inventory(platform, host))
}

/// One row per registered client, in the registry order.
pub fn inventory<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Vec<ClientInstall> {
    let uninstall = uninstall_evidence(platform, host);
    CLIENTS
        .iter()
        .map(|client| ClientInstall {
            client_id: client.id.to_owned(),
            scope: SCOPE_NATIVE.to_owned(),
            installed: installed_with(&uninstall, client.id),
        })
        .collect()
}

/// Whether one registered client id has supported native install evidence.
pub fn is_installed<H: InstallHost + ?Sized>(
    platform: Platform,
    host: &H,
    client_id: &str,
) -> bool {
    installed_with(&uninstall_evidence(platform, host), client_id)
}

/// Convenience for the native host: whether `client_id` has supported evidence.
pub fn is_installed_native(client_id: &str) -> bool {
    is_installed(Platform::current(), &NativeHost, client_id)
}

fn uninstall_evidence<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Vec<String> {
    if platform == Platform::Windows {
        host.uninstall_display_names()
    } else {
        Vec::new()
    }
}

fn installed_with(uninstall: &[String], client_id: &str) -> bool {
    uninstall_names(client_id).iter().any(|&expected| {
        uninstall
            .iter()
            .any(|name| name.eq_ignore_ascii_case(expected))
    })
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
        RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY, RegCloseKey, RegEnumKeyExW,
        RegGetValueW, RegOpenKeyExW,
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
        // Match the child-value view to the key view so the DisplayName read
        // cannot fall back to the other registry view.
        let views = [
            (KEY_WOW64_64KEY, RRF_SUBKEY_WOW6464KEY),
            (KEY_WOW64_32KEY, RRF_SUBKEY_WOW6432KEY),
        ];
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            for (view, subkey_view) in views {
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
                            RRF_RT_REG_SZ | subkey_view,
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
    use super::*;

    struct FixtureHost<'a>(&'a [&'a str]);

    impl InstallHost for FixtureHost<'_> {
        fn uninstall_display_names(&self) -> Vec<String> {
            self.0.iter().map(|&name| name.to_owned()).collect()
        }
    }

    #[test]
    fn non_windows_reports_no_supported_evidence_without_host_lookup() {
        struct NoLookup;
        impl InstallHost for NoLookup {
            fn uninstall_display_names(&self) -> Vec<String> {
                panic!("no host lookup is supported on this platform")
            }
        }

        for platform in [Platform::MacOs, Platform::Linux] {
            let report = status_with(platform, &NoLookup);
            let ids: Vec<&str> = report
                .results
                .iter()
                .map(|row| row.client_id.as_str())
                .collect();
            assert_eq!(ids, CLIENTS.map(|client| client.id));
            assert_eq!(report.results.len(), 13);
            assert!(report.results.iter().all(|row| !row.installed));
            assert!(!is_installed(platform, &NoLookup, "codex"));
            assert_eq!(report.exit_code(), 0);
        }
    }

    #[test]
    fn windows_uses_only_recognized_uninstall_labels_and_preserves_the_json_schema() {
        // These strings are fixture labels, not paths to resolve or inspect.
        let host = FixtureHost(&[
            "cUrSoR (uSeR)",
            "Tencent CodeBuddy",
            "WorkBuddy Installer",
            r"\\fixture.invalid\shared\Claude Desktop",
            r"C:Codex",
            "Cline",
            "Roo Code",
        ]);
        let report = status_with(Platform::Windows, &host);
        assert_eq!(report.exit_code(), 0);
        assert!(is_installed(Platform::Windows, &host, "cursor"));
        assert!(!is_installed(Platform::Windows, &host, "codex"));
        let json = report.to_json().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 3);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["command"], "status");
        let rows = value["results"].as_array().unwrap();
        assert_eq!(rows.len(), 13);
        for (row, client) in rows.iter().zip(&CLIENTS) {
            assert_eq!(row.as_object().unwrap().len(), 3);
            assert_eq!(row["client_id"], client.id);
            assert_eq!(row["scope"], "native");
            assert_eq!(
                row["installed"],
                matches!(client.id, "cursor" | "codebuddy")
            );
        }
        assert!(!json.contains("cUrSoR (uSeR)"));
        assert!(!json.contains("Tencent CodeBuddy"));
        assert!(!json.contains("fixture.invalid"));
        assert!(!json.contains("C:Codex"));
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
