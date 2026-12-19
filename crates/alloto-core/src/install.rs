//! Read-only installation inventory for the thirteen D0 clients.
//!
//! This module is the D1 "install status" milestone only. It answers one
//! question per client: is there supported evidence that this client is
//! installed? `installed: false` means no supported evidence was found; it is
//! not a confirmed absence.
//!
//! Evidence sources:
//!
//! * macOS: a real `.app` bundle in `/Applications` or `~/Applications`
//!   (`Contents/Info.plist` plus an executable entry in `Contents/MacOS`), and
//!   a regular executable on `PATH`;
//! * Windows: the per-user/per-machine uninstall registry `DisplayName`, and a
//!   regular executable of an expected type on `PATH`;
//! * other hosts (local Linux development builds): `PATH` only.
//!
//! PATH entries are fail-closed. On Windows, UNC/device/verbatim/WSL paths,
//! non-fixed drives, reparse points and unknown drive types are skipped before
//! any metadata is read. On macOS, symlinked components, known network roots
//! and paths whose longest mount point is not local are skipped; the mount
//! table is read from the kernel with `MNT_NOWAIT` and never contacts a server.
//! Linux is a development host only: it has the syntax and symlink checks but
//! no local-mount proof. Relative and traversal paths are rejected everywhere.
//! `PATH` is the only environment input; no client is started, no file contents
//! are opened, no credential is read, and nothing is written.
//! WSL2 inventory is intentionally not implemented here
//! (`unsupported_or_unverified`): it needs the exact WSL2 distribution and
//! namespace discovery that D4 verifies.
//!
//! Cline and Roo Code are VS Code extensions, not standalone applications or
//! commands. This install-only milestone has no verified extension inventory,
//! so they always report `installed: false` rather than inferring from VS Code
//! or a configuration directory.
//!
//! Host facts sit behind [`InstallHost`] so tests run against pure metadata
//! fixtures without touching the machine running them. The JSON report keeps the
//! D1 envelope ([`SCHEMA_VERSION`], `command`, `results`, optional `error`) and
//! never contains a raw path, registry label or display label.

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

/// The read-only kind of a filesystem entry. Symlinks and reparse points are
/// [`FileKind::Other`] because the host never follows them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Regular,
    Directory,
    Other,
}

/// Read-only metadata for one path. No contents are included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetadata {
    pub kind: FileKind,
    /// True for a regular Unix file with an execute bit. On Windows the
    /// executable-name filter decides the expected type instead.
    pub executable: bool,
}

/// Read-only host facts used by the inventory.
///
/// The real implementation reads filesystem metadata, `PATH`, and (on Windows)
/// the uninstall registry. Tests implement this with in-memory fixtures.
pub trait InstallHost {
    /// Metadata for an exact path. Must not follow a final symlink or reparse
    /// point and must not open file contents.
    fn metadata(&self, path: &Path) -> Option<FileMetadata>;

    /// Whether `path` is a trusted local location. Called before [`Self::metadata`].
    /// False means the location must be skipped, never probed further.
    fn is_safe_local_path(&self, path: &Path) -> bool;

    /// The directories from `PATH`, split with the platform separator.
    fn path_directories(&self) -> Vec<PathBuf>;

    /// Candidate executable file names for `command` (for example `codex` or
    /// `codex.exe`). These are names only; nothing is executed.
    fn executable_names(&self, command: &str) -> Vec<String>;

    /// Read-only entry names in a directory.
    fn directory_entry_names(&self, path: &Path) -> Vec<String> {
        let _ = path;
        Vec::new()
    }

    /// Installed-application display names from the Windows uninstall registry.
    /// Other platforms return an empty list. The names are compared only and
    /// are never serialized.
    fn uninstall_display_names(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The host facts for the machine this binary is running on.
pub struct NativeHost;

impl InstallHost for NativeHost {
    fn metadata(&self, path: &Path) -> Option<FileMetadata> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        let file_type = metadata.file_type();
        let kind = if file_type.is_file() {
            FileKind::Regular
        } else if file_type.is_dir() {
            FileKind::Directory
        } else {
            FileKind::Other
        };
        let executable = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                kind == FileKind::Regular && metadata.permissions().mode() & 0o111 != 0
            }
            #[cfg(windows)]
            {
                kind == FileKind::Regular
            }
            #[cfg(not(any(unix, windows)))]
            {
                false
            }
        };
        Some(FileMetadata { kind, executable })
    }

    fn is_safe_local_path(&self, path: &Path) -> bool {
        let Some(raw) = path.to_str() else {
            return false;
        };
        if !raw_path_is_local(raw, Platform::current()) {
            return false;
        }
        #[cfg(windows)]
        {
            windows_path_is_local(path)
        }
        #[cfg(unix)]
        {
            no_symlink_components(path) && path_on_local_mount(path)
        }
        #[cfg(not(any(unix, windows)))]
        {
            true
        }
    }

    fn path_directories(&self) -> Vec<PathBuf> {
        let Some(path) = std::env::var_os("PATH") else {
            return Vec::new();
        };
        std::env::split_paths(&path)
            .filter(|directory| !directory.as_os_str().is_empty())
            .collect()
    }

    fn executable_names(&self, command: &str) -> Vec<String> {
        #[cfg(windows)]
        {
            let extensions =
                std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_owned());
            let mut names: Vec<String> = extensions
                .split(';')
                .filter(|extension| !extension.is_empty())
                .filter(|extension| {
                    matches!(
                        extension.to_ascii_lowercase().as_str(),
                        ".exe" | ".com" | ".cmd" | ".bat"
                    )
                })
                .map(|extension| format!("{command}{extension}"))
                .collect();
            if names.is_empty() {
                names.push(format!("{command}.exe"));
            }
            names
        }
        #[cfg(not(windows))]
        {
            vec![command.to_owned()]
        }
    }

    fn directory_entry_names(&self, path: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect()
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

/// Whether one registered client id has supported native install evidence.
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

/// Convenience for the native host: whether `client_id` has supported evidence.
///
/// This only reads install metadata (`/Applications`, safe `PATH` locations,
/// the Windows uninstall registry). It never reads a client configuration or
/// starts a client.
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
    if app_bundle_candidates(platform, home, client_id)
        .iter()
        .any(|bundle| bundle_is_installed(host, bundle))
    {
        return true;
    }
    if commands(client_id)
        .iter()
        .any(|&command| command_on_path(host, command))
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

fn bundle_is_installed<H: InstallHost + ?Sized>(host: &H, bundle: &Path) -> bool {
    if !host.is_safe_local_path(bundle) {
        return false;
    }
    let contents = bundle.join("Contents");
    let info_plist = contents.join("Info.plist");
    if !host.is_safe_local_path(&info_plist)
        || !host
            .metadata(&info_plist)
            .is_some_and(|metadata| metadata.kind == FileKind::Regular)
    {
        return false;
    }
    let macos_dir = contents.join("MacOS");
    if !host.is_safe_local_path(&macos_dir)
        || !host
            .metadata(&macos_dir)
            .is_some_and(|metadata| metadata.kind == FileKind::Directory)
    {
        return false;
    }
    host.directory_entry_names(&macos_dir)
        .into_iter()
        .any(|name| {
            let entry = macos_dir.join(&name);
            host.is_safe_local_path(&entry)
                && host.metadata(&entry).is_some_and(|metadata| {
                    metadata.kind == FileKind::Regular && metadata.executable
                })
        })
}

fn command_on_path<H: InstallHost + ?Sized>(host: &H, command: &str) -> bool {
    let names = host.executable_names(command);
    host.path_directories().iter().any(|directory| {
        host.is_safe_local_path(directory)
            && names.iter().any(|name| {
                let candidate = directory.join(name);
                host.is_safe_local_path(&candidate)
                    && host.metadata(&candidate).is_some_and(|metadata| {
                        metadata.kind == FileKind::Regular && metadata.executable
                    })
            })
    })
}

fn app_bundle_candidates(platform: Platform, home: Option<&Path>, client_id: &str) -> Vec<PathBuf> {
    if platform != Platform::MacOs {
        return Vec::new();
    }
    let mut candidates = Vec::new();
    for bundle in app_bundles(client_id) {
        candidates.push(Path::new("/Applications").join(bundle));
        if let Some(home) = home {
            candidates.push(home.join("Applications").join(bundle));
        }
    }
    candidates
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

/// Fail-closed path syntax check shared by every platform and test fixture.
///
/// Rejects UNC/device/verbatim/VSS paths, WSL redirects, drive-relative paths,
/// alternate data streams, reserved Windows device names, dot components and
/// relative paths. macOS/Linux also reject the usual network/automount roots.
fn raw_path_is_local(raw: &str, platform: Platform) -> bool {
    if raw.is_empty() || raw.contains('\0') {
        return false;
    }
    // POSIX network root and Windows UNC/device/verbatim prefixes.
    if raw.starts_with("//") || raw.starts_with(r"\\") {
        return false;
    }
    let parts: Vec<&str> = raw.split(['/', '\\']).collect();
    if parts.iter().any(|part| *part == "." || *part == "..") {
        return false;
    }
    match platform {
        Platform::Windows => {
            if !is_windows_absolute(raw) {
                return false;
            }
            // Anything after the drive letter cannot be an alternate data
            // stream or a second drive-relative segment.
            if raw[2..].contains(':') {
                return false;
            }
            !parts
                .iter()
                .filter(|part| !part.is_empty())
                .any(|part| is_windows_unsafe_component(part))
        }
        Platform::MacOs | Platform::Linux => {
            if !raw.starts_with('/') {
                return false;
            }
            // Unproven network/automount roots. Other remote mounts are not
            // supported evidence in this milestone.
            if parts
                .iter()
                .find(|part| !part.is_empty())
                .is_some_and(|part| matches!(*part, "Volumes" | "Network" | "net"))
            {
                return false;
            }
            true
        }
    }
}

fn is_windows_absolute(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn is_windows_unsafe_component(part: &str) -> bool {
    if part.ends_with(['.', ' ']) {
        return true;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or(part)
        .trim_end_matches(['.', ' ']);
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    ["COM", "LPT"].iter().any(|&prefix| {
        upper.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

#[cfg(windows)]
fn windows_path_is_local(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

    let mut root = None;
    for component in path.components() {
        if let Component::Prefix(prefix) = component
            && let Prefix::Disk(drive) = prefix.kind()
        {
            root = Some(format!("{}:\\", drive as char));
        }
    }
    let Some(root) = root else {
        return false;
    };
    let root: Vec<u16> = root.encode_utf16().chain([0]).collect();
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return false;
    }
    no_reparse_components(path)
}

#[cfg(windows)]
fn no_reparse_components(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use std::path::Component;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let mut cursor = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                cursor.push(component.as_os_str());
                continue;
            }
            Component::Normal(_) => {}
            _ => return false,
        }
        cursor.push(component.as_os_str());
        match std::fs::symlink_metadata(&cursor) {
            Ok(metadata) => {
                if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return false;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        }
    }
    true
}

#[cfg(unix)]
fn no_symlink_components(path: &Path) -> bool {
    use std::path::Component;

    let mut cursor = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                cursor.push(component.as_os_str());
                continue;
            }
            Component::Normal(_) => {}
            _ => return false,
        }
        cursor.push(component.as_os_str());
        match std::fs::symlink_metadata(&cursor) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return false;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        }
    }
    true
}

/// Require the longest matching macOS mount point to be a local volume.
/// `getmntinfo(MNT_NOWAIT)` reads the kernel's cached mount table and never
/// contacts a server, so this check cannot trigger network I/O.
#[cfg(target_os = "macos")]
fn path_on_local_mount(path: &Path) -> bool {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let mut mounts: *mut libc::statfs = std::ptr::null_mut();
    let count = unsafe { libc::getmntinfo(&mut mounts, libc::MNT_NOWAIT) };
    if count <= 0 || mounts.is_null() {
        return false;
    }
    let mounts = unsafe { std::slice::from_raw_parts(mounts, count as usize) };
    let path = path.as_os_str().as_bytes();
    let mut best_len = 0;
    let mut best_flags = 0;
    for mount in mounts {
        let mount_point = unsafe { CStr::from_ptr(mount.f_mntonname.as_ptr()) }.to_bytes();
        let matches = path == mount_point
            || (path.starts_with(mount_point)
                && (mount_point == b"/" || path.get(mount_point.len()) == Some(&b'/')));
        if matches && mount_point.len() >= best_len {
            best_len = mount_point.len();
            best_flags = mount.f_flags;
        }
    }
    best_len > 0 && best_flags & libc::MNT_LOCAL as u32 != 0
}

/// Linux is a development host only. Local-mount proof is not implemented, so
/// the syntax, known-remote-root and symlink checks are the full fail-closed
/// gate there. Product builds are macOS and Windows.
#[cfg(all(unix, not(target_os = "macos")))]
fn path_on_local_mount(_path: &Path) -> bool {
    true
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
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    struct FixtureHost {
        platform: Platform,
        files: BTreeMap<PathBuf, FileMetadata>,
        directories: BTreeMap<PathBuf, Vec<String>>,
        path_dirs: Vec<PathBuf>,
        uninstall: Vec<String>,
        metadata_calls: RefCell<Vec<PathBuf>>,
    }

    impl FixtureHost {
        fn new(platform: Platform) -> Self {
            Self {
                platform,
                files: BTreeMap::new(),
                directories: BTreeMap::new(),
                path_dirs: Vec::new(),
                uninstall: Vec::new(),
                metadata_calls: RefCell::new(Vec::new()),
            }
        }

        fn with_metadata(mut self, path: impl Into<PathBuf>, metadata: FileMetadata) -> Self {
            self.files.insert(path.into(), metadata);
            self
        }

        fn with_directory(mut self, path: impl Into<PathBuf>, entries: &[&str]) -> Self {
            self.directories.insert(
                path.into(),
                entries.iter().map(|entry| (*entry).to_owned()).collect(),
            );
            self
        }

        fn with_path_dir(mut self, path: impl Into<PathBuf>) -> Self {
            self.path_dirs.push(path.into());
            self
        }

        fn with_uninstall(mut self, name: &str) -> Self {
            self.uninstall.push(name.to_owned());
            self
        }

        fn metadata_calls(&self) -> Vec<PathBuf> {
            self.metadata_calls.borrow().clone()
        }
    }

    impl InstallHost for FixtureHost {
        fn metadata(&self, path: &Path) -> Option<FileMetadata> {
            self.metadata_calls.borrow_mut().push(path.to_path_buf());
            self.files.get(path).copied()
        }

        fn is_safe_local_path(&self, path: &Path) -> bool {
            path.to_str()
                .is_some_and(|raw| raw_path_is_local(raw, self.platform))
        }

        fn path_directories(&self) -> Vec<PathBuf> {
            self.path_dirs.clone()
        }

        fn executable_names(&self, command: &str) -> Vec<String> {
            if self.platform == Platform::Windows {
                vec![format!("{command}.exe")]
            } else {
                vec![command.to_owned()]
            }
        }

        fn directory_entry_names(&self, path: &Path) -> Vec<String> {
            self.directories.get(path).cloned().unwrap_or_default()
        }

        fn uninstall_display_names(&self) -> Vec<String> {
            self.uninstall.clone()
        }
    }

    fn file(executable: bool) -> FileMetadata {
        FileMetadata {
            kind: FileKind::Regular,
            executable,
        }
    }

    fn dir() -> FileMetadata {
        FileMetadata {
            kind: FileKind::Directory,
            executable: false,
        }
    }

    fn ids(results: &[ClientInstall]) -> Vec<&str> {
        results.iter().map(|row| row.client_id.as_str()).collect()
    }

    fn claude_bundle() -> FixtureHost {
        let contents = Path::new("/Applications")
            .join("Claude.app")
            .join("Contents");
        let macos = contents.join("MacOS");
        FixtureHost::new(Platform::MacOs)
            .with_metadata(contents.join("Info.plist"), file(false))
            .with_metadata(macos.clone(), dir())
            .with_metadata(macos.join("Claude"), file(true))
            .with_directory(macos, &["Claude"])
    }

    #[test]
    fn inventory_covers_every_registered_client_once_in_native_scope() {
        let report = status_with(Platform::MacOs, None, &FixtureHost::new(Platform::MacOs));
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
    fn macos_bundle_structure_marks_gui_clients_installed() {
        let host = claude_bundle();
        let home = Path::new("/Users/test");
        assert!(is_installed(
            Platform::MacOs,
            Some(home),
            &host,
            "claude-desktop"
        ));
        assert!(!is_installed(Platform::MacOs, Some(home), &host, "cursor"));
        // The same bundle path is not evidence on Windows.
        assert!(!is_installed(
            Platform::Windows,
            Some(home),
            &host,
            "claude-desktop"
        ));
    }

    #[test]
    fn bundle_without_info_plist_or_executable_entry_is_not_installed() {
        let contents = Path::new("/Applications")
            .join("Cursor.app")
            .join("Contents");
        let macos = contents.join("MacOS");
        let info_plist = contents.join("Info.plist");

        let missing_plist = FixtureHost::new(Platform::MacOs)
            .with_metadata(macos.clone(), dir())
            .with_metadata(macos.join("Cursor"), file(true))
            .with_directory(macos.clone(), &["Cursor"]);
        assert!(!is_installed(
            Platform::MacOs,
            None,
            &missing_plist,
            "cursor"
        ));

        let non_executable = FixtureHost::new(Platform::MacOs)
            .with_metadata(info_plist.clone(), file(false))
            .with_metadata(macos.clone(), dir())
            .with_metadata(macos.join("Cursor"), file(false))
            .with_directory(macos.clone(), &["Cursor"]);
        assert!(!is_installed(
            Platform::MacOs,
            None,
            &non_executable,
            "cursor"
        ));

        let empty_macos = FixtureHost::new(Platform::MacOs)
            .with_metadata(info_plist, file(false))
            .with_metadata(macos.clone(), dir())
            .with_directory(macos, &[]);
        assert!(!is_installed(Platform::MacOs, None, &empty_macos, "cursor"));
    }

    #[test]
    fn path_marks_command_line_clients_only_with_a_regular_executable() {
        let host = FixtureHost::new(Platform::MacOs)
            .with_path_dir("/opt/homebrew/bin")
            .with_metadata("/opt/homebrew/bin/codex", file(true));
        assert!(is_installed(Platform::MacOs, None, &host, "codex"));

        let non_executable = FixtureHost::new(Platform::MacOs)
            .with_path_dir("/usr/local/bin")
            .with_metadata("/usr/local/bin/opencode", file(false));
        assert!(!is_installed(
            Platform::MacOs,
            None,
            &non_executable,
            "opencode"
        ));

        let directory = FixtureHost::new(Platform::MacOs)
            .with_path_dir("/usr/local/bin")
            .with_metadata("/usr/local/bin/kilo", dir());
        assert!(!is_installed(
            Platform::MacOs,
            None,
            &directory,
            "kilo-code"
        ));
    }

    #[test]
    fn unsafe_path_locations_are_skipped_before_any_metadata() {
        let unix = FixtureHost::new(Platform::MacOs)
            .with_path_dir(r"\\server\share\bin")
            .with_path_dir("/Volumes/remote/bin")
            .with_path_dir("/Network/remote/bin")
            .with_path_dir("/usr/local/../bin")
            .with_metadata("/usr/local/../bin/codex", file(true));
        assert!(!is_installed(Platform::MacOs, None, &unix, "codex"));
        assert!(unix.metadata_calls().is_empty());

        let windows = FixtureHost::new(Platform::Windows)
            .with_path_dir(r"\\server\share\bin")
            .with_path_dir(r"\\?\UNC\server\share\bin")
            .with_path_dir(r"\\.\pipe\bin")
            .with_path_dir(r"\\wsl.localhost\Ubuntu\home\tester\bin")
            .with_path_dir(r"\\wsl$\Ubuntu\bin")
            .with_path_dir(r"C:\Tools\..\bin")
            .with_metadata(
                r"\\wsl.localhost\Ubuntu\home\tester\bin\codex.exe",
                file(true),
            );
        assert!(!is_installed(Platform::Windows, None, &windows, "codex"));
        assert!(windows.metadata_calls().is_empty());
    }

    #[test]
    fn raw_path_syntax_rejects_unc_device_wsl_and_traversal() {
        use Platform::{Linux, MacOs, Windows};

        for raw in [
            r"\\server\share\bin",
            r"\\?\UNC\server\share\bin",
            r"\\?\C:\Windows",
            r"\\.\pipe\x",
            r"\\wsl.localhost\Ubuntu\bin",
            r"\\wsl$\Ubuntu\bin",
            r"C:\Windows\..\x",
            "C:relative",
            r"C:\CON",
            r"C:\NUL.txt",
            r"C:\ok:ads",
            r"\Windows",
        ] {
            assert!(!raw_path_is_local(raw, Windows), "accepted {raw}");
        }
        assert!(raw_path_is_local(r"C:\Windows", Windows));
        assert!(raw_path_is_local("C:/Windows", Windows));

        for raw in [
            "//server/share",
            "/Volumes/x/bin",
            "/Network/x",
            "/net/x",
            "/usr/../bin",
            "relative",
            "",
        ] {
            assert!(!raw_path_is_local(raw, MacOs), "accepted {raw}");
            assert!(!raw_path_is_local(raw, Linux), "accepted {raw}");
        }
        assert!(raw_path_is_local("/usr/bin", MacOs));
        assert!(raw_path_is_local("/usr/bin", Linux));
    }

    #[test]
    fn windows_uses_expected_executable_type_and_uninstall_names() {
        let tools = Path::new("C:/Tools");
        let host = FixtureHost::new(Platform::Windows)
            .with_path_dir(tools.to_path_buf())
            .with_metadata(tools.join("codex.exe"), file(true))
            .with_uninstall("Cursor (User)")
            .with_uninstall("Tencent CodeBuddy");
        assert!(is_installed(Platform::Windows, None, &host, "codex"));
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
        // Raw registry labels never appear in the report.
        let json = status_with(Platform::Windows, None, &host)
            .to_json()
            .expect("serialize");
        assert!(!json.contains("Cursor (User)"));
        assert!(!json.contains("Tencent CodeBuddy"));
    }

    #[test]
    fn configuration_file_alone_is_not_installation_evidence() {
        let home = Path::new("/Users/test");
        let host = FixtureHost::new(Platform::MacOs)
            .with_metadata(home.join(".claude/settings.json"), file(false))
            .with_metadata(home.join(".codex/config.toml"), file(false))
            .with_metadata(home.join(".vscode/extensions/roo-cline"), dir());
        assert!(!is_installed(
            Platform::MacOs,
            Some(home),
            &host,
            "claude-code"
        ));
        assert!(!is_installed(Platform::MacOs, Some(home), &host, "codex"));
        // Cline and Roo Code are extensions; this milestone has no verified
        // extension inventory and must not infer install from VS Code files.
        assert!(!is_installed(Platform::MacOs, Some(home), &host, "cline"));
        assert!(!is_installed(
            Platform::MacOs,
            Some(home),
            &host,
            "roo-code"
        ));
    }

    #[test]
    fn json_report_has_the_compatible_envelope_and_no_paths_or_labels() {
        let host = claude_bundle();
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
        let claude = results
            .iter()
            .find(|row| row["client_id"] == "claude-desktop")
            .expect("claude-desktop row");
        assert_eq!(claude["installed"], true);
        assert!(!json.contains("/Applications"));
        assert!(!json.contains("/Users"));
        assert!(!json.contains("桌面端"));
        assert!(!json.contains(".app"));
        assert!(!json.contains("Info.plist"));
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
