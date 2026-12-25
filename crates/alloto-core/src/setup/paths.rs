//! Platform paths and target resolution.
//!
//! Native home directories come from the OS (Known Folder API on Windows, so
//! OneDrive-redirected profiles still work). A client may point Alloto at an
//! explicit directory through the same environment variable the client itself
//! honours (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `DSH_HOME`, `OPENCODE_CONFIG_DIR`,
//! `KILO_CONFIG_DIR`, `PI_CODING_AGENT_DIR`, `OPENCLAW_STATE_DIR`,
//! `CODEBUDDY_CONFIG_DIR`, `WORKBUDDY_CONFIG_DIR`, `QWEN_HOME`,
//! `COPILOT_HOME`, `KIMI_CODE_HOME`, `GROK_HOME`), or at one configuration
//! file (`OPENCLAW_CONFIG_PATH`, `COPILOT_PROVIDERS_CONFIG`); such an override
//! must be an absolute path and becomes part of the target's allowed roots.
//!
//! WSL scopes are accepted as arguments but not resolved yet: setup returns a
//! structured `unsupported_replace` error and never falls back to native.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use super::adapters::dsh_ids::CLIENT_ID;
use super::types::{ClientId, ErrorCode, Issue, Scope, Target};

/// The client-owned directory environment variable, if the client documents
/// one. Only variables whose absolute value replaces the default client
/// directory are listed here. `DSH_HOME` additionally treats a blank value as
/// unset, expands a leading `~`, and refuses a non-blank relative value
/// because the harness resolves it against a startup directory Alloto cannot
/// know.
const CLIENT_DIR_VARS: [(&str, &str); 13] = [
    ("claude-code", "CLAUDE_CONFIG_DIR"),
    ("codex", "CODEX_HOME"),
    (CLIENT_ID, "DSH_HOME"),
    ("opencode", "OPENCODE_CONFIG_DIR"),
    ("kilo-code", "KILO_CONFIG_DIR"),
    ("pi", "PI_CODING_AGENT_DIR"),
    ("openclaw", "OPENCLAW_STATE_DIR"),
    ("codebuddy", "CODEBUDDY_CONFIG_DIR"),
    ("workbuddy", "WORKBUDDY_CONFIG_DIR"),
    ("qwen-code", "QWEN_HOME"),
    ("copilot-cli", "COPILOT_HOME"),
    ("kimi-code", "KIMI_CODE_HOME"),
    ("grok-build", "GROK_HOME"),
];

/// The key in [`TargetContext::dirs`] that holds the exact file named by
/// `COPILOT_PROVIDERS_CONFIG`. Copilot CLI's other settings still follow
/// `COPILOT_HOME` or the default folder.
pub(crate) const COPILOT_PROVIDERS_CONFIG_KEY: &str = "copilot-providers-config";

/// The client-owned variable that names one configuration file instead of a
/// directory, as the `dirs` key the adapter reads, the client, and the
/// variable. OpenClaw's config path is a file, so its exact value is kept in
/// `TargetContext::dirs` and joins the allowed roots like any other override.
const CLIENT_FILE_VARS: [(&str, &str, &str); 2] = [
    (
        super::adapters::openclaw::CONFIG_PATH_KEY,
        "openclaw",
        "OPENCLAW_CONFIG_PATH",
    ),
    (
        COPILOT_PROVIDERS_CONFIG_KEY,
        "copilot-cli",
        "COPILOT_PROVIDERS_CONFIG",
    ),
];
pub(crate) const KILO_XDG: &str = "kilo-xdg";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Windows,
    Linux,
}

impl Platform {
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

/// One resolved client + scope + filesystem roots.
#[derive(Debug, Clone)]
pub struct TargetContext {
    pub client: ClientId,
    pub scope: Scope,
    pub home: PathBuf,
    pub state_root: PathBuf,
    pub platform: Platform,
    /// Explicit client directories taken from the client's own environment
    /// variable, keyed by client id.
    pub(crate) dirs: BTreeMap<&'static str, PathBuf>,
    /// Whether this context was built from an already validated hosted root.
    /// A hosted context resolves every client and state path from the synthetic
    /// home only and must never consult a native Known Folder.
    pub(crate) hosted: bool,
}

impl TargetContext {
    pub fn resolve(target: &Target) -> Result<Self, Issue> {
        let platform = Platform::current();
        let native_home = native_home()?;
        let state_root = state_root(&native_home, platform);
        Self::resolve_with(target, &native_home, state_root, platform)
    }

    pub(crate) fn resolve_with(
        target: &Target,
        native_home: &Path,
        state_root: PathBuf,
        platform: Platform,
    ) -> Result<Self, Issue> {
        let home = scope_home(&target.scope, native_home)?;
        let dirs = client_dirs(native_home, platform, |name| std::env::var_os(name))?;
        Ok(Self {
            client: target.client.clone(),
            scope: target.scope.clone(),
            home,
            state_root,
            platform,
            dirs,
            hosted: false,
        })
    }

    /// Build a context for an explicit acceptance build from the already
    /// validated hosted root. Every path comes from the synthetic home and the
    /// rooted state directory; the process environment is not read again, so a
    /// client-directory override cannot redirect a write and no native Known
    /// Folder can stand in for the synthetic layout.
    ///
    /// A WSL scope is refused before any store, lock, journal, or recovery path
    /// is resolved, so a pending `undo --all` record can never make the hosted
    /// route touch a distribution interior. Native remains supported.
    #[cfg(any(test, feature = "test-endpoint"))]
    pub(crate) fn resolve_hosted(
        target: &Target,
        home: &Path,
        state_root: PathBuf,
        platform: Platform,
    ) -> Result<Self, Issue> {
        if matches!(target.scope, Scope::Wsl { .. }) {
            return Err(unsupported_wsl());
        }
        Ok(Self {
            client: target.client.clone(),
            scope: target.scope.clone(),
            home: home.to_path_buf(),
            state_root,
            platform,
            dirs: BTreeMap::new(),
            hosted: true,
        })
    }

    pub fn key(&self) -> String {
        format!("{}@{}", self.client.as_str(), self.scope.as_string())
    }

    /// The directory a client reads, after an explicit override.
    pub(crate) fn client_dir(&self, default: impl FnOnce() -> PathBuf) -> PathBuf {
        self.dirs
            .get(self.client.as_str())
            .cloned()
            .unwrap_or_else(default)
    }

    /// An exact file named by a client's file override, if one was supplied.
    #[allow(dead_code)] // wired when the batch 2 adapters are enabled
    pub(crate) fn file_override(&self, key: &str) -> Option<&Path> {
        self.dirs.get(key).map(PathBuf::as_path)
    }

    /// Zed's configuration folder. macOS reads `~/.config/zed`; Windows reads
    /// `%APPDATA%\Zed` (the synthetic profile when hosted); Linux follows
    /// `XDG_CONFIG_HOME` when it is absolute and falls back to `~/.config/zed`.
    #[allow(dead_code)] // wired when the batch 2 adapters are enabled
    pub(crate) fn zed_config_dir(&self) -> PathBuf {
        match self.platform {
            Platform::MacOs => self.home.join(".config").join("zed"),
            Platform::Windows => self.app_support().join("Zed"),
            Platform::Linux => self.client_dir(|| self.home.join(".config").join("zed")),
        }
    }

    #[allow(dead_code)] // wired when the batch 2 adapters are enabled
    pub(crate) fn zed_settings_path(&self) -> PathBuf {
        self.zed_config_dir().join("settings.json")
    }

    pub(crate) fn app_support(&self) -> PathBuf {
        match self.platform {
            Platform::MacOs => self.home.join("Library/Application Support"),
            Platform::Windows => windows_roaming_app_data(&self.home, !self.hosted && !cfg!(test)),
            Platform::Linux => self.home.join(".config"),
        }
    }

    pub(crate) fn local_app_data(&self) -> PathBuf {
        match self.platform {
            Platform::MacOs => self.home.join("Library/Application Support"),
            Platform::Windows => windows_local_app_data(&self.home, !self.hosted && !cfg!(test)),
            Platform::Linux => self.home.join(".local/share"),
        }
    }

    /// The roots a target may read and write. Explicit client-directory
    /// overrides are roots because the client itself uses them. A hosted
    /// context stays strictly inside its synthetic home and rooted state; it
    /// never adds a native Windows app-data Known Folder.
    pub(crate) fn allowed_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![self.home.clone(), self.state_root.clone()];
        roots.extend(
            self.dirs
                .iter()
                .filter(|(key, _)| **key != KILO_XDG)
                .map(|(_, path)| path.clone()),
        );
        if !self.hosted && self.scope == Scope::Native && self.platform == Platform::Windows {
            roots.extend([self.app_support(), self.local_app_data()]);
        }
        roots
    }
}

#[cfg(windows)]
fn native_home() -> Result<PathBuf, Issue> {
    windows_known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Profile)
        .ok_or_else(|| Issue::code(ErrorCode::PermissionDenied).at_path("Known Folder: Profile"))
}

/// Public read-only access used by status and undo enumeration.
pub fn native_home_public() -> Result<PathBuf, Issue> {
    native_home()
}

#[cfg(not(windows))]
fn native_home() -> Result<PathBuf, Issue> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| Issue::code(ErrorCode::PermissionDenied).at_path("HOME"))?;
    Ok(home)
}

#[cfg(windows)]
fn windows_known_folder(guid: &windows_sys::core::GUID) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

    let mut raw: *mut u16 = std::ptr::null_mut();
    let result = unsafe { SHGetKnownFolderPath(guid, 0, std::ptr::null_mut(), &mut raw) };
    if result < 0 || raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *raw.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(raw, len);
        let value = OsString::from_wide(slice);
        CoTaskMemFree(raw.cast());
        Some(PathBuf::from(value))
    }
}

#[cfg(windows)]
fn windows_local_app_data(home: &Path, native: bool) -> PathBuf {
    if native
        && let Some(path) =
            windows_known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
    {
        return path;
    }
    home.join("AppData").join("Local")
}

#[cfg(not(windows))]
fn windows_local_app_data(home: &Path, _native: bool) -> PathBuf {
    home.join("AppData").join("Local")
}

#[cfg(windows)]
fn windows_roaming_app_data(home: &Path, native: bool) -> PathBuf {
    if native
        && let Some(path) =
            windows_known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_RoamingAppData)
    {
        return path;
    }
    home.join("AppData").join("Roaming")
}

#[cfg(not(windows))]
fn windows_roaming_app_data(home: &Path, _native: bool) -> PathBuf {
    home.join("AppData").join("Roaming")
}

pub fn state_root(home: &Path, platform: Platform) -> PathBuf {
    match platform {
        Platform::MacOs => home
            .join("Library")
            .join("Application Support")
            .join("Alloto")
            .join("desktop"),
        Platform::Windows => {
            #[cfg(windows)]
            {
                if let Some(local) =
                    windows_known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
                {
                    return local.join("Alloto").join("desktop");
                }
            }
            home.join("AppData")
                .join("Local")
                .join("Alloto")
                .join("desktop")
        }
        Platform::Linux => home.join(".local").join("state").join("alloto-desktop"),
    }
}

/// The Core state directory under a synthetic hosted home.
///
/// This is the pure, OS-API-free derivation used by the `test-endpoint`
/// acceptance root. It deliberately never queries a Known Folder, so a hosted
/// Windows process cannot resolve state outside the validated synthetic home
/// even when `FOLDERID_LocalAppData` would name the real profile.
#[cfg(any(test, feature = "test-endpoint"))]
pub fn hosted_state_root(home: &Path, platform: Platform) -> PathBuf {
    match platform {
        Platform::MacOs => home
            .join("Library")
            .join("Application Support")
            .join("Alloto")
            .join("desktop"),
        Platform::Windows => home
            .join("AppData")
            .join("Local")
            .join("Alloto")
            .join("desktop"),
        Platform::Linux => home.join(".local").join("state").join("alloto-desktop"),
    }
}

pub(crate) fn scope_home(scope: &Scope, native_home: &Path) -> Result<PathBuf, Issue> {
    match scope {
        Scope::Native => Ok(native_home.to_path_buf()),
        Scope::Wsl { .. } => Err(unsupported_wsl()),
    }
}

/// The one structured error for a WSL scope. Shared by target resolution and
/// the pure support policy so a CLI front end can reject WSL before reading a
/// secret or a home directory, with the same code and message.
pub(crate) fn unsupported_wsl() -> Issue {
    Issue::new(
        ErrorCode::UnsupportedReplace,
        "WSL setup is not supported yet; the native target was not changed.",
    )
}

/// Read the client-directory overrides once per target. A relative value is
/// rejected by name; the value itself is never echoed.
fn client_dirs(
    native_home: &Path,
    platform: Platform,
    variable_value: impl Fn(&str) -> Option<OsString>,
) -> Result<BTreeMap<&'static str, PathBuf>, Issue> {
    let mut dirs = BTreeMap::new();
    for (client, variable) in CLIENT_DIR_VARS {
        let Some(raw) = variable_value(variable) else {
            continue;
        };
        let path = if client == CLIENT_ID {
            match raw.to_str() {
                Some(text) => match dsh_home_override(Some(text), native_home)? {
                    Some(path) => path,
                    None => continue,
                },
                // A non-UTF-8 value cannot carry a supported tilde prefix; it
                // is still checked as an absolute path below.
                None => PathBuf::from(&raw),
            }
        } else {
            if raw.is_empty() {
                continue;
            }
            PathBuf::from(raw)
        };
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                format!("{variable} must be an absolute path without '..'."),
            ));
        }
        dirs.insert(client, path);
    }
    // OpenCode and Kilo Code keep their folder in the XDG one on every system.
    // A relative value counts as none there. Zed only follows the XDG folder
    // on Linux; macOS and Windows use their own fixed locations.
    if let Some(base) = variable_value("XDG_CONFIG_HOME").map(PathBuf::from)
        && base.is_absolute()
    {
        dirs.entry("opencode")
            .or_insert_with(|| base.join("opencode"));
        let kilo = base.join("kilo");
        dirs.entry("kilo-code").or_insert_with(|| kilo.clone());
        dirs.insert(KILO_XDG, kilo);
        if platform == Platform::Linux {
            dirs.entry("zed").or_insert_with(|| base.join("zed"));
        }
    }
    for (key, _client, variable) in CLIENT_FILE_VARS {
        let Some(raw) = variable_value(variable) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let path = PathBuf::from(raw);
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                format!("{variable} must be an absolute path without '..'."),
            ));
        }
        dirs.insert(key, path);
    }
    Ok(dirs)
}

/// Resolve a `DSH_HOME` value the way the harness does, except that a
/// non-blank relative value is refused instead of being resolved against an
/// unknown startup directory. Returns `None` for unset or blank values.
pub(crate) fn dsh_home_override(
    raw: Option<&str>,
    native_home: &Path,
) -> Result<Option<PathBuf>, Issue> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let path = expand_tilde_path(raw, native_home);
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(Issue::new(
            ErrorCode::UnsafePath,
            "DSH_HOME must be an absolute path without '..'; a relative value is refused.",
        ));
    }
    Ok(Some(path))
}

fn expand_tilde_path(raw: &str, native_home: &Path) -> PathBuf {
    if raw == "~" {
        return native_home.to_path_buf();
    }
    let rest = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"));
    let Some(rest) = rest else {
        return PathBuf::from(raw);
    };
    let mut path = native_home.to_path_buf();
    for part in rest.split(['/', '\\']) {
        if !part.is_empty() {
            path.push(part);
        }
    }
    path
}

/// Confirm a path stays under an allowed root and does not traverse a symlink.
pub(crate) fn ensure_safe_path(roots: &[PathBuf], path: &Path) -> Result<(), Issue> {
    check_safe_path(roots, path, false)
}

/// Confirm a path stays under an allowed root and that none of its parent
/// folders is a symlink, while allowing the final component itself to be one.
/// Only an adapter's configure-time planning may use this so it can report a
/// linked client file as a structured conflict; the executor, record
/// validation, recovery and undo all use the strict [`ensure_safe_path`].
pub(crate) fn ensure_safe_path_allow_leaf_link(
    roots: &[PathBuf],
    path: &Path,
) -> Result<(), Issue> {
    check_safe_path(roots, path, true)
}

/// Confirm a generated sibling of an already validated target path. Alloto's
/// stage and restore-stage files live beside the client file; for a file-only
/// override (`OPENCLAW_CONFIG_PATH`) that file is the only allowed root, so its
/// parent folder is never admitted generally. This proves `sibling` has one
/// normal name in the target's exact parent (whose chain `target` already
/// passed). The occupant is checked separately when it is used.
/// The caller still proves the generated name belongs to the record.
pub(crate) fn ensure_generated_sibling_path(target: &Path, sibling: &Path) -> Result<(), Issue> {
    let Some(parent) = target.parent() else {
        return Err(Issue::code(ErrorCode::UnsafePath));
    };
    let Some(name) = sibling.file_name() else {
        return Err(Issue::code(ErrorCode::UnsafePath));
    };
    if !sibling.is_absolute()
        || sibling.parent() != Some(parent)
        || sibling != parent.join(name)
        || name.is_empty()
    {
        return Err(Issue::new(
            ErrorCode::UnsafePath,
            "A generated sibling must stay beside its target file.",
        )
        .at_path(sibling.display().to_string()));
    }
    Ok(())
}

pub(crate) fn ensure_safe_generated_sibling(
    roots: &[PathBuf],
    target: &Path,
    sibling: &Path,
) -> Result<(), Issue> {
    ensure_safe_path(roots, target)?;
    ensure_generated_sibling_path(target, sibling)?;
    match std::fs::symlink_metadata(sibling) {
        Ok(metadata) => {
            if is_link(&metadata) || !metadata.is_file() {
                return Err(Issue::new(
                    ErrorCode::UnsafePath,
                    "A generated sibling must be a regular file.",
                )
                .at_path(sibling.display().to_string()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() != 1 {
                    return Err(Issue::new(
                        ErrorCode::UnsafePath,
                        "A generated sibling must not be a hard link.",
                    )
                    .at_path(sibling.display().to_string()));
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Issue::io(sibling, &error)),
    }
    Ok(())
}

fn check_safe_path(roots: &[PathBuf], path: &Path, allow_leaf_link: bool) -> Result<(), Issue> {
    if !path.is_absolute()
        || !roots
            .iter()
            .any(|root| root.is_absolute() && path.starts_with(root))
    {
        return Err(Issue::code(ErrorCode::UnsafePath));
    }
    // Include the allowed root and its ancestors: a relocated home or state
    // directory must not silently make an older record point somewhere else.
    let mut cursor = PathBuf::new();
    let mut missing = false;
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                cursor.push(component);
                continue;
            }
            Component::Normal(_) => {}
            _ => return Err(Issue::code(ErrorCode::UnsafePath)),
        }
        let Component::Normal(name) = component else {
            unreachable!()
        };
        cursor.push(name);
        if missing {
            continue;
        }
        match std::fs::symlink_metadata(&cursor) {
            Ok(metadata) => {
                if is_link(&metadata) && !(allow_leaf_link && cursor == path) {
                    return Err(Issue::new(
                        ErrorCode::UnsafePath,
                        "A symlink is not allowed in a target path.",
                    )
                    .at_path(cursor.display().to_string()));
                }
                if !is_link(&metadata) && cursor != path && !metadata.is_dir() {
                    return Err(Issue::new(
                        ErrorCode::UnsafePath,
                        "A symlink is not allowed in a target path.",
                    )
                    .at_path(cursor.display().to_string()));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing = true,
            Err(error) => return Err(Issue::io(&cursor, &error)),
        }
    }
    Ok(())
}

pub(crate) fn is_link(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

/// Build a path beside `outside` spelled with a literal `..` component, without
/// going through `PathBuf::push`. Windows `push` normalizes `..` away under a
/// verbatim (`\\?\`) prefix, which is what `canonicalize` returns, so a test
/// fixture built with `join` would silently collapse back onto the sibling
/// instead of exercising traversal rejection.
#[cfg(test)]
pub(crate) fn traversing_sibling_path(outside: &Path, name: &str) -> PathBuf {
    let mut raw = outside.as_os_str().to_os_string();
    for part in ["..", "elsewhere", name] {
        raw.push(std::path::MAIN_SEPARATOR_STR);
        raw.push(part);
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_follows_its_own_variable_and_then_the_shared_one() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let folder = |own: &str, shared: &str| {
            client_dirs(Path::new("/home"), Platform::MacOs, |name| match name {
                "OPENCODE_CONFIG_DIR" => Some(own.into()),
                "XDG_CONFIG_HOME" => Some(shared.into()),
                _ => None,
            })
            .map(|dirs| dirs.get("opencode").cloned())
        };
        let own = format!("{root}own");
        let shared = format!("{root}shared");
        assert_eq!(folder(&own, &shared).unwrap(), Some(PathBuf::from(&own)));
        assert_eq!(
            folder("", &shared).unwrap(),
            Some(PathBuf::from(&shared).join("opencode"))
        );
        assert_eq!(folder("", "relative").unwrap(), None);
        assert_eq!(folder("", "").unwrap(), None);
        assert!(folder("relative", &shared).is_err());
    }

    #[test]
    fn batch_one_client_variables_resolve_their_directories_and_file() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let path = |name: &str| PathBuf::from(format!("{root}{name}"));
        let dirs = |vars: &[(&str, OsString)]| {
            client_dirs(Path::new("/home"), Platform::MacOs, |name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.clone())
            })
        };
        let all = dirs(&[
            ("PI_CODING_AGENT_DIR", path("pi-agent").into()),
            ("KILO_CONFIG_DIR", path("kilo").into()),
            ("XDG_CONFIG_HOME", path("xdg").into()),
            ("OPENCLAW_STATE_DIR", path("openclaw-state").into()),
            (
                "OPENCLAW_CONFIG_PATH",
                path("elsewhere/custom-openclaw.json").into(),
            ),
            ("CODEBUDDY_CONFIG_DIR", path("codebuddy").into()),
            ("WORKBUDDY_CONFIG_DIR", path("workbuddy").into()),
        ])
        .unwrap();
        assert_eq!(all.get("pi"), Some(&path("pi-agent")));
        // KILO_CONFIG_DIR is its own layer and wins over the shared XDG one.
        assert_eq!(all.get("kilo-code"), Some(&path("kilo")));
        assert_eq!(all.get(KILO_XDG), Some(&path("xdg").join("kilo")));
        assert_eq!(all.get("opencode"), Some(&path("xdg").join("opencode")));
        assert_eq!(all.get("openclaw"), Some(&path("openclaw-state")));
        assert_eq!(
            all.get(super::super::adapters::openclaw::CONFIG_PATH_KEY),
            Some(&path("elsewhere/custom-openclaw.json"))
        );
        assert_eq!(all.get("codebuddy"), Some(&path("codebuddy")));
        assert_eq!(all.get("workbuddy"), Some(&path("workbuddy")));

        // Without KILO_CONFIG_DIR, Kilo Code follows the shared XDG folder.
        let xdg = dirs(&[("XDG_CONFIG_HOME", path("xdg").into())]).unwrap();
        assert_eq!(xdg.get("kilo-code"), Some(&path("xdg").join("kilo")));
        assert_eq!(xdg.get("opencode"), Some(&path("xdg").join("opencode")));
        // An absent or blank file override leaves the state-directory fallback.
        for blank in [None, Some(OsString::new())] {
            let files = client_dirs(Path::new("/home"), Platform::MacOs, |name| {
                (name == "OPENCLAW_CONFIG_PATH")
                    .then(|| blank.clone())
                    .flatten()
            })
            .unwrap();
            assert!(!files.contains_key(super::super::adapters::openclaw::CONFIG_PATH_KEY));
            assert!(!files.contains_key("openclaw"));
        }
        // Relative or traversing overrides are refused without being echoed.
        for (variable, value) in [
            ("PI_CODING_AGENT_DIR", "relative-pi"),
            ("KILO_CONFIG_DIR", "relative-kilo"),
            ("OPENCLAW_STATE_DIR", "relative-openclaw"),
            ("OPENCLAW_CONFIG_PATH", "relative-openclaw.json"),
            ("CODEBUDDY_CONFIG_DIR", "relative-codebuddy"),
            ("WORKBUDDY_CONFIG_DIR", "relative-workbuddy"),
        ] {
            let error = client_dirs(Path::new("/home"), Platform::MacOs, |name| {
                (name == variable).then(|| OsString::from(value))
            })
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsafePath, "{variable}");
            assert!(!error.message.contains(value), "echoed {variable}");
        }
        let traversal = format!("{root}../escape");
        for variable in [
            "PI_CODING_AGENT_DIR",
            "KILO_CONFIG_DIR",
            "OPENCLAW_STATE_DIR",
            "OPENCLAW_CONFIG_PATH",
            "CODEBUDDY_CONFIG_DIR",
            "WORKBUDDY_CONFIG_DIR",
        ] {
            assert!(
                client_dirs(Path::new("/home"), Platform::MacOs, |name| {
                    (name == variable).then(|| OsString::from(traversal.as_str()))
                })
                .is_err(),
                "{variable}"
            );
        }
    }

    #[test]
    fn batch_two_client_directories_and_the_copilot_file_override_resolve() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let path = |name: &str| PathBuf::from(format!("{root}{name}"));
        let dirs = |platform: Platform, vars: &[(&str, OsString)]| {
            client_dirs(Path::new("/home"), platform, |name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.clone())
            })
        };
        let all = dirs(
            Platform::Linux,
            &[
                ("QWEN_HOME", path("qwen-home").into()),
                ("COPILOT_HOME", path("copilot-home").into()),
                (
                    "COPILOT_PROVIDERS_CONFIG",
                    path("elsewhere/providers.json").into(),
                ),
                ("KIMI_CODE_HOME", path("kimi-home").into()),
                ("GROK_HOME", path("grok-home").into()),
                ("XDG_CONFIG_HOME", path("xdg").into()),
            ],
        )
        .unwrap();
        assert_eq!(all.get("qwen-code"), Some(&path("qwen-home")));
        assert_eq!(all.get("copilot-cli"), Some(&path("copilot-home")));
        assert_eq!(
            all.get(COPILOT_PROVIDERS_CONFIG_KEY),
            Some(&path("elsewhere/providers.json"))
        );
        assert_eq!(all.get("kimi-code"), Some(&path("kimi-home")));
        assert_eq!(all.get("grok-build"), Some(&path("grok-home")));
        assert_eq!(all.get("zed"), Some(&path("xdg").join("zed")));

        // An absent, blank or relative XDG base never creates a Zed override.
        let no_xdg = dirs(Platform::Linux, &[]).unwrap();
        assert!(!no_xdg.contains_key("zed"));
        let relative_xdg = dirs(
            Platform::Linux,
            &[("XDG_CONFIG_HOME", OsString::from("relative-xdg"))],
        )
        .unwrap();
        assert!(!relative_xdg.contains_key("zed"));
        assert!(!relative_xdg.contains_key("kilo-code"));

        // Blank overrides leave the default location in use.
        for variable in [
            "QWEN_HOME",
            "COPILOT_HOME",
            "COPILOT_PROVIDERS_CONFIG",
            "KIMI_CODE_HOME",
            "GROK_HOME",
        ] {
            let blank = client_dirs(Path::new("/home"), Platform::MacOs, |name| {
                (name == variable).then(OsString::new)
            })
            .unwrap();
            assert!(blank.is_empty(), "{variable} blank value was accepted");
        }

        // Relative overrides are refused without echoing the value.
        for (variable, value) in [
            ("QWEN_HOME", "relative-qwen"),
            ("COPILOT_HOME", "relative-copilot"),
            ("COPILOT_PROVIDERS_CONFIG", "relative-copilot.json"),
            ("KIMI_CODE_HOME", "relative-kimi"),
            ("GROK_HOME", "relative-grok"),
        ] {
            let error = client_dirs(Path::new("/home"), Platform::MacOs, |name| {
                (name == variable).then(|| OsString::from(value))
            })
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsafePath, "{variable}");
            assert!(!error.message.contains(value), "echoed {variable}");
        }

        // A traversal spelling keeps its literal `..` component on every host.
        let mut raw = root.to_owned();
        raw.push_str("..");
        raw.push(std::path::MAIN_SEPARATOR);
        raw.push_str("elsewhere");
        let traversal = OsString::from(raw);
        assert!(
            PathBuf::from(&traversal)
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        );
        for variable in [
            "QWEN_HOME",
            "COPILOT_HOME",
            "COPILOT_PROVIDERS_CONFIG",
            "KIMI_CODE_HOME",
            "GROK_HOME",
        ] {
            let error = client_dirs(Path::new("/home"), Platform::MacOs, |name| {
                (name == variable).then(|| traversal.clone())
            })
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsafePath, "{variable}");
            assert!(!error.message.contains("elsewhere"), "echoed {variable}");
        }
    }

    #[test]
    fn zed_paths_follow_platform_rules_and_keep_the_copilot_file_root_exact() {
        let home = if cfg!(windows) {
            PathBuf::from(r"C:\Users\zed-fixture")
        } else {
            PathBuf::from("/home/zed-fixture")
        };
        let state = home.join("state");
        let target = Target::native("zed").unwrap();
        let context = |platform: Platform, dirs: BTreeMap<&'static str, PathBuf>| TargetContext {
            client: target.client.clone(),
            scope: Scope::Native,
            home: home.clone(),
            state_root: state.clone(),
            platform,
            dirs,
            hosted: false,
        };

        let xdg = if cfg!(windows) {
            PathBuf::from("C:\\xdg")
        } else {
            PathBuf::from("/xdg")
        };
        // macOS ignores XDG_CONFIG_HOME for Zed.
        let mut mac = client_dirs(&home, Platform::MacOs, |name| {
            (name == "XDG_CONFIG_HOME").then(|| OsString::from(xdg.as_os_str()))
        })
        .unwrap();
        mac.remove("opencode");
        mac.remove("kilo-code");
        mac.remove(KILO_XDG);
        assert!(!mac.contains_key("zed"));
        let mac = context(Platform::MacOs, mac);
        assert_eq!(
            mac.zed_settings_path(),
            home.join(".config").join("zed").join("settings.json")
        );

        // Linux uses an absolute XDG_CONFIG_HOME and otherwise ~/.config/zed.
        let linux = client_dirs(&home, Platform::Linux, |name| {
            (name == "XDG_CONFIG_HOME").then(|| OsString::from(xdg.as_os_str()))
        })
        .unwrap();
        let linux = context(Platform::Linux, linux);
        assert_eq!(linux.zed_config_dir(), xdg.join("zed"));
        assert_eq!(
            linux.zed_settings_path(),
            xdg.join("zed").join("settings.json")
        );
        let plain = client_dirs(&home, Platform::Linux, |_| None).unwrap();
        let plain = context(Platform::Linux, plain);
        assert_eq!(
            plain.zed_settings_path(),
            home.join(".config").join("zed").join("settings.json")
        );

        // Windows reads %APPDATA%\Zed, including under a hosted synthetic home.
        let windows = client_dirs(&home, Platform::Windows, |name| {
            (name == "XDG_CONFIG_HOME").then(|| OsString::from(xdg.as_os_str()))
        })
        .unwrap();
        assert!(!windows.contains_key("zed"));
        let windows = context(Platform::Windows, windows);
        assert_eq!(
            windows.zed_settings_path(),
            home.join("AppData")
                .join("Roaming")
                .join("Zed")
                .join("settings.json")
        );
        let hosted =
            TargetContext::resolve_hosted(&target, &home, state.clone(), Platform::Windows)
                .expect("hosted zed context");
        assert_eq!(hosted.zed_settings_path(), windows.zed_settings_path());
        assert_eq!(
            hosted.allowed_roots(),
            vec![home.clone(), hosted.state_root.clone()]
        );

        // The Copilot file override is its own allowed root, not its parent.
        let temp = crate::setup::execute::test_tempdir();
        let elsewhere = temp.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let providers = elsewhere.join("providers.json");
        let sibling = elsewhere.join("other.json");
        let mut context = context(Platform::MacOs, BTreeMap::new());
        context
            .dirs
            .insert(COPILOT_PROVIDERS_CONFIG_KEY, providers.clone());
        let roots = context.allowed_roots();
        ensure_safe_path(&roots, &providers).unwrap();
        assert_eq!(
            ensure_safe_path(&roots, &sibling).unwrap_err().code,
            ErrorCode::UnsafePath,
            "the file override never admits its parent folder"
        );
        ensure_safe_generated_sibling(&roots, &providers, &elsewhere.join(".alloto-stage-x"))
            .unwrap();
        let traversing = traversing_sibling_path(&elsewhere, "providers.json");
        assert!(
            traversing
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        );
        assert!(ensure_safe_path(&roots, &traversing).is_err());
    }

    #[test]
    fn hosted_batch_two_clients_stay_inside_the_synthetic_home() {
        let home = PathBuf::from("/runner/alloto-installed-smoke-Ab12cd/home");
        let state = hosted_state_root(&home, Platform::Windows);
        for id in [
            "qwen-code",
            "copilot-cli",
            "antigravity",
            "zed",
            "kimi-code",
            "grok-build",
        ] {
            let target = Target::native(id).expect("registered client");
            let context =
                TargetContext::resolve_hosted(&target, &home, state.clone(), Platform::Windows)
                    .expect("a hosted native context");
            assert!(context.dirs.is_empty(), "{id}");
            assert_eq!(
                context.allowed_roots(),
                vec![home.clone(), state.clone()],
                "{id} must not add a native app-data root"
            );
            assert!(
                context
                    .file_override(COPILOT_PROVIDERS_CONFIG_KEY)
                    .is_none()
            );
        }
        let zed = TargetContext::resolve_hosted(
            &Target::native("zed").unwrap(),
            &home,
            state.clone(),
            Platform::Windows,
        )
        .unwrap();
        let zed_path = zed.zed_settings_path();
        assert_eq!(
            zed_path,
            home.join("AppData")
                .join("Roaming")
                .join("Zed")
                .join("settings.json")
        );
        assert!(zed_path.starts_with(&home));
    }

    #[test]
    fn rejects_parent_traversal() {
        let root = PathBuf::from("/tmp/home");
        let error = ensure_safe_path(&[root], Path::new("/tmp/home/../etc")).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn file_override_root_admits_only_its_generated_sibling() {
        let temp = crate::setup::execute::test_tempdir();
        let outside = temp.path().join("elsewhere");
        std::fs::create_dir_all(&outside).unwrap();
        let target = outside.join("custom-openclaw.json");
        let roots = vec![target.clone()];
        let stage_name = ".alloto-stage-1234-0-custom-openclaw.json";
        let stage = outside.join(stage_name);
        ensure_safe_path(&roots, &target).unwrap();
        assert_eq!(
            ensure_safe_path(&roots, &stage).unwrap_err().code,
            ErrorCode::UnsafePath,
            "the file override never widens to its parent folder"
        );
        ensure_safe_generated_sibling(&roots, &target, &stage).unwrap();

        std::fs::write(&stage, b"").unwrap();
        ensure_safe_generated_sibling(&roots, &target, &stage).unwrap();

        // A sibling anywhere else, even with the same name, is not this target's sibling.
        let elsewhere = temp.path().join(stage_name);
        assert_eq!(
            ensure_safe_generated_sibling(&roots, &target, &elsewhere)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        // Traversal in the recorded spelling is refused rather than normalized.
        let traversing = traversing_sibling_path(&outside, stage_name);
        assert!(
            traversing
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        );
        assert_ne!(traversing, stage);
        assert!(ensure_safe_generated_sibling(&roots, &target, &traversing).is_err());

        // A directory cannot stand in for the generated file.
        std::fs::remove_file(&stage).unwrap();
        std::fs::create_dir(&stage).unwrap();
        assert_eq!(
            ensure_safe_generated_sibling(&roots, &target, &stage)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        std::fs::remove_dir(&stage).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sentinel = temp.path().join("sentinel");
            std::fs::write(&sentinel, b"outside").unwrap();
            symlink(&sentinel, &stage).unwrap();
            assert_eq!(
                ensure_safe_generated_sibling(&roots, &target, &stage)
                    .unwrap_err()
                    .code,
                ErrorCode::UnsafePath
            );
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"outside");
            std::fs::remove_file(&stage).unwrap();

            let source = temp.path().join("source");
            std::fs::write(&source, b"linked").unwrap();
            std::fs::hard_link(&source, &stage).unwrap();
            assert_eq!(
                ensure_safe_generated_sibling(&roots, &target, &stage)
                    .unwrap_err()
                    .code,
                ErrorCode::UnsafePath
            );
            assert_eq!(std::fs::read(&source).unwrap(), b"linked");
        }
    }

    #[test]
    fn wsl_scope_is_structured_unsupported_and_never_native() {
        let error = scope_home(
            &Scope::Wsl {
                distro: "Ubuntu-22.04".to_owned(),
            },
            Path::new("/tmp/home"),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
        assert_eq!(
            scope_home(&Scope::Native, Path::new("/tmp/home")).unwrap(),
            Path::new("/tmp/home")
        );
    }

    #[test]
    fn dsh_home_blank_tilde_and_relative_values_follow_the_settled_rules() {
        let home = if cfg!(windows) {
            PathBuf::from(r"C:\Users\tester")
        } else {
            PathBuf::from("/tmp/home")
        };
        assert_eq!(dsh_home_override(None, &home).unwrap(), None);
        assert_eq!(dsh_home_override(Some(""), &home).unwrap(), None);
        assert_eq!(dsh_home_override(Some("   "), &home).unwrap(), None);
        assert_eq!(dsh_home_override(Some("\t\n"), &home).unwrap(), None);
        assert_eq!(
            dsh_home_override(Some("~"), &home).unwrap(),
            Some(home.clone())
        );
        assert_eq!(
            dsh_home_override(Some("~/custom/dsh"), &home).unwrap(),
            Some(home.join("custom").join("dsh"))
        );
        assert_eq!(
            dsh_home_override(Some("~\\custom\\dsh"), &home).unwrap(),
            Some(home.join("custom").join("dsh"))
        );
        for relative in [
            "my-relative",
            "./local-dir",
            "~/../escape",
            "~/../escape\\local-dir",
        ] {
            let error = dsh_home_override(Some(relative), &home).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsafePath, "{relative}");
            assert!(!error.message.contains(relative), "echoed the value");
        }
        #[cfg(windows)]
        {
            assert_eq!(
                dsh_home_override(Some("C:\\dsh"), &home).unwrap(),
                Some(PathBuf::from("C:\\dsh"))
            );
            assert_eq!(
                dsh_home_override(Some("/opt/dsh-home"), &home)
                    .unwrap_err()
                    .code,
                ErrorCode::UnsafePath,
                "a drive-less rooted path is not absolute here"
            );
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                dsh_home_override(Some("/opt/dsh-home"), &home).unwrap(),
                Some(PathBuf::from("/opt/dsh-home"))
            );
            assert_eq!(
                dsh_home_override(Some("C:\\dsh"), &home).unwrap_err().code,
                ErrorCode::UnsafePath,
                "a Windows absolute path is not absolute here"
            );
        }
    }

    #[test]
    fn hosted_context_stays_inside_the_synthetic_home_only() {
        let home = PathBuf::from("/runner/alloto-installed-smoke-Ab12cd/home");
        let state = hosted_state_root(&home, Platform::Windows);
        assert_eq!(
            state,
            home.join("AppData")
                .join("Local")
                .join("Alloto")
                .join("desktop")
        );

        let target = Target::native("claude-code").expect("registered client");
        let context =
            TargetContext::resolve_hosted(&target, &home, state.clone(), Platform::Windows)
                .expect("a native hosted context");
        assert_eq!(context.home, home);
        assert_eq!(context.state_root, state);
        assert!(context.hosted);
        assert_eq!(
            context.allowed_roots(),
            vec![home.clone(), state],
            "a hosted Windows context never adds a native app-data Known Folder"
        );
        assert_eq!(
            context.client_dir(|| context.home.join(".claude")),
            home.join(".claude"),
            "no ambient client-directory override is consulted"
        );

        // A WSL scope is refused before any hosted store or recovery path.
        let error = TargetContext::resolve_hosted(
            &Target::wsl("codex", "Ubuntu").expect("registered client"),
            &home,
            context.state_root.clone(),
            Platform::Windows,
        )
        .expect_err("WSL has no hosted resolution");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);

        // The production resolver keeps the native Windows app-data roots.
        let native = TargetContext {
            client: target.client.clone(),
            scope: Scope::Native,
            home: home.clone(),
            state_root: context.state_root.clone(),
            platform: Platform::Windows,
            dirs: BTreeMap::new(),
            hosted: false,
        };
        assert!(
            native.allowed_roots().len() > 2,
            "the native resolution still carries its app-data roots"
        );
    }
}
