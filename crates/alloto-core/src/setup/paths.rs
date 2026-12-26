//! Platform paths and target resolution.
//!
//! Native home directories come from the OS (Known Folder API on Windows, so
//! OneDrive-redirected profiles still work). A client may point Alloto at an
//! explicit directory through the same environment variable the client itself
//! honours (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `DSH_HOME`, `OPENCODE_CONFIG_DIR`,
//! `KILO_CONFIG_DIR`, `PI_CODING_AGENT_DIR`, `HERMES_HOME`, `OPENCLAW_STATE_DIR`,
//! `CODEBUDDY_CONFIG_DIR`, `WORKBUDDY_CONFIG_DIR`, `QWEN_HOME`,
//! `COPILOT_HOME`, `KIMI_CODE_HOME`, `GROK_HOME`, `GOOSE_PATH_ROOT`), or at one
//! configuration file (`OPENCLAW_CONFIG_PATH`, `COPILOT_PROVIDERS_CONFIG`);
//! such an override must be an absolute path and becomes part of the target's
//! allowed roots. Hermes Agent also expands a leading `~` and the current-home
//! variables. omp resolves `OMP_PROFILE` (which wins over `PI_PROFILE`, even
//! when empty), `PI_CONFIG_DIR` (joined under the home folder the way its Node
//! runtime does and required to stay there) and its default profile's
//! `PI_CODING_AGENT_DIR` (an independent absolute override). ZCode reads only
//! the bootstrap `~/.zcode/v2/setting.json` `dataBaseDir` setting and otherwise
//! keeps `~/.zcode/v2/provider_config.json`; no environment variable moves it.
//!
//! Native targets are resolved from the OS. WSL scopes are only resolved from
//! an explicit verified snapshot in [`wsl_paths`]; the plain resolver keeps
//! returning a structured `unsupported_replace` error and never falls back to
//! native.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use super::adapters::dsh_ids::CLIENT_ID;
use super::types::{ClientId, ErrorCode, Issue, Scope, Target};

pub(crate) mod read_view;
#[cfg_attr(not(windows), allow(dead_code))] // only Windows reaches WSL2
pub(crate) mod wsl_paths;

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

/// The exact ZCode provider file, resolved from the bootstrap `setting.json`
/// `dataBaseDir` when present. It is its own allowed root; a moved folder is
/// never admitted as a whole.
pub(crate) const ZCODE_PROVIDER_CONFIG_KEY: &str = "zcode-provider-config";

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
        let dirs = client_dirs_for(target.client.as_str(), native_home, platform, |name| {
            std::env::var_os(name)
        })?;
        with_zcode_provider_path(Self {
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
        with_zcode_provider_path(Self {
            client: target.client.clone(),
            scope: target.scope.clone(),
            home: home.to_path_buf(),
            state_root,
            platform,
            dirs: BTreeMap::new(),
            hosted: true,
        })
    }

    /// ZCode's one exact provider config file, resolved from the bootstrap
    /// `setting.json` `dataBaseDir` when present, otherwise the home folder.
    pub(crate) fn zcode_provider_config_path(&self) -> PathBuf {
        self.dirs
            .get(ZCODE_PROVIDER_CONFIG_KEY)
            .cloned()
            .unwrap_or_else(|| {
                self.home
                    .join(".zcode")
                    .join("v2")
                    .join("provider_config.json")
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

    /// Hermes Agent's home folder: `HERMES_HOME` when supplied, otherwise
    /// `~/.hermes` (or `%LOCALAPPDATA%\hermes` on Windows). Only the default
    /// configuration is managed, never profiles under this folder.
    pub(crate) fn hermes_home(&self) -> PathBuf {
        self.client_dir(|| match self.platform {
            Platform::Windows => self.local_app_data().join("hermes"),
            Platform::MacOs | Platform::Linux => self.home.join(".hermes"),
        })
    }

    /// The agent folder omp reads: `<root>/agent` for the default profile,
    /// `<root>/profiles/<name>/agent` for a named profile, where the root is
    /// `PI_CONFIG_DIR` joined under the home when supplied and `~/.omp`
    /// otherwise. `PI_CODING_AGENT_DIR` moves only the default profile and is
    /// an independent absolute override.
    #[allow(dead_code)] // wired when the batch 3 adapters are enabled
    pub(crate) fn omp_agent_dir(&self) -> PathBuf {
        self.client_dir(|| self.home.join(".omp").join("agent"))
    }

    /// Goose's configuration folder: `GOOSE_PATH_ROOT/config` when supplied;
    /// otherwise `<XDG_CONFIG_HOME>/goose` on macOS and Linux when that
    /// variable is absolute (Goose's etcetera XDG strategy), `~/.config/goose`
    /// as the Unix default, or `%APPDATA%\Block\goose\config` on Windows.
    #[allow(dead_code)] // wired when the batch 3 adapters are enabled
    pub(crate) fn goose_config_dir(&self) -> PathBuf {
        self.client_dir(|| match self.platform {
            Platform::Windows => self
                .app_support()
                .join("Block")
                .join("goose")
                .join("config"),
            Platform::MacOs | Platform::Linux => self.home.join(".config").join("goose"),
        })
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

/// Attach ZCode's exact provider file to a freshly resolved context.
///
/// The bootstrap `~/.zcode/v2/setting.json` is validated as a link-free path
/// inside the home before the adapter reads its supported `dataBaseDir`
/// shape. Only the exact provider file becomes an allowed root, so a moved
/// data folder never admits its siblings. Hosted contexts stay inside their
/// synthetic home.
pub(crate) fn with_zcode_provider_path(mut context: TargetContext) -> Result<TargetContext, Issue> {
    if context.client.as_str() != super::adapters::zcode::CLIENT_ID {
        return Ok(context);
    }
    let settings = super::adapters::zcode::bootstrap_settings_path(&context);
    ensure_safe_path(std::slice::from_ref(&context.home), &settings)?;
    let path = super::adapters::zcode::resolve_provider_path(&context);
    let safe = path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        && !path.to_str().is_some_and(|text| text.contains('\0'));
    if !safe {
        return Err(Issue::new(
            ErrorCode::UnsafePath,
            "ZCode's provider configuration path is not a safe absolute file.",
        ));
    }
    if context.hosted && !path.starts_with(&context.home) {
        return Err(Issue::new(
            ErrorCode::UnsafePath,
            "ZCode's provider configuration must stay inside the hosted home directory.",
        ));
    }
    context.dirs.insert(ZCODE_PROVIDER_CONFIG_KEY, path);
    Ok(context)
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
///
/// The standalone form validates every legacy directory override; target
/// resolution uses [`client_dirs_for`] so Hermes Agent, omp and Goose overrides
/// are validated only for their own target.
#[cfg(test)]
fn client_dirs(
    native_home: &Path,
    platform: Platform,
    variable_value: impl Fn(&str) -> Option<OsString>,
) -> Result<BTreeMap<&'static str, PathBuf>, Issue> {
    client_dirs_for("", native_home, platform, variable_value)
}

pub(super) fn client_dirs_for(
    target_client: &str,
    native_home: &Path,
    platform: Platform,
    variable_value: impl Fn(&str) -> Option<OsString>,
) -> Result<BTreeMap<&'static str, PathBuf>, Issue> {
    let mut dirs = BTreeMap::new();
    for (client, variable) in CLIENT_DIR_VARS {
        // omp resolves the pi agent directory together with its profile rules
        // below; a named profile ignores it entirely.
        if target_client == "omp" && variable == "PI_CODING_AGENT_DIR" {
            continue;
        }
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
    if target_client == "hermes-agent"
        && let Some(path) = hermes_home_from_env(&variable_value, native_home)?
    {
        dirs.insert("hermes-agent", path);
    }
    if target_client == "omp" {
        dirs.insert(
            "omp",
            omp_agent_dir_from_env(&variable_value, native_home, platform)?,
        );
    }
    if target_client == "goose"
        && let Some(path) = goose_config_dir_from_env(&variable_value)?
    {
        dirs.insert("goose", path);
    }
    // OpenCode and Kilo Code keep their folder in the XDG one on every system.
    // A relative value counts as none there. Zed only follows the XDG folder
    // on Linux; macOS and Windows use their own fixed locations. Goose uses
    // etcetera's XDG strategy on macOS and Linux, so it follows an absolute XDG
    // folder on both unless GOOSE_PATH_ROOT already chose the folder.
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
        if target_client == "goose" && matches!(platform, Platform::MacOs | Platform::Linux) {
            dirs.entry("goose").or_insert_with(|| base.join("goose"));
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

/// A client directory variable that must be an absolute path without `..`.
/// Unset or empty leaves the default in place.
fn absolute_safe_override(raw: Option<OsString>, variable: &str) -> Result<Option<PathBuf>, Issue> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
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
    Ok(Some(path))
}

fn hermes_home_issue() -> Issue {
    Issue::new(
        ErrorCode::UnsafePath,
        "HERMES_HOME must expand to an absolute path without '..' or unresolved variables.",
    )
}

/// Resolve `HERMES_HOME` the way Hermes Agent v1.1.1 does, restricted to the
/// current home: a leading `~`, `$HOME`/`${HOME}` and
/// `%USERPROFILE%`/`%HOME%` expand to the trusted native home. Any other
/// substitution, a relative value, or `..` is refused rather than falling back
/// to the default folder.
fn hermes_home_from_env(
    variable_value: &impl Fn(&str) -> Option<OsString>,
    native_home: &Path,
) -> Result<Option<PathBuf>, Issue> {
    let Some(raw) = variable_value("HERMES_HOME") else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let path = match raw.to_str() {
        Some(text) => expand_hermes_value(text, native_home)?,
        None => PathBuf::from(&raw),
    };
    let path = normalized_components(&path);
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(hermes_home_issue());
    }
    Ok(Some(path))
}

fn normalized_components(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        normalized.push(component.as_os_str());
    }
    normalized
}

fn trusted_home_variable(name: &str) -> bool {
    name.eq_ignore_ascii_case("HOME") || name.eq_ignore_ascii_case("USERPROFILE")
}

fn expand_hermes_value(raw: &str, native_home: &Path) -> Result<PathBuf, Issue> {
    let home: String = native_home.to_string_lossy().into_owned();
    let mut text = raw.to_owned();
    if text == "~" {
        text = home.clone();
    } else if let Some(rest) = text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\")) {
        text = format!("{}/{}", home.trim_end_matches(['/', '\\']), rest);
    } else if text.starts_with('~') {
        return Err(hermes_home_issue());
    }
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < text.len() {
        let ch = text[index..].chars().next().ok_or_else(hermes_home_issue)?;
        match ch {
            '$' => {
                let rest = &text[index + 1..];
                let (name, consumed) = if let Some(braced) = rest.strip_prefix('{') {
                    let Some(end) = braced.find('}') else {
                        return Err(hermes_home_issue());
                    };
                    (&braced[..end], 2 + end + 1)
                } else {
                    let len = rest
                        .bytes()
                        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                        .count();
                    if len == 0 {
                        return Err(hermes_home_issue());
                    }
                    (&rest[..len], 1 + len)
                };
                if !trusted_home_variable(name) {
                    return Err(hermes_home_issue());
                }
                out.push_str(&home);
                index += consumed;
            }
            '%' => {
                let rest = &text[index + 1..];
                let Some(end) = rest.find('%') else {
                    return Err(hermes_home_issue());
                };
                let name = &rest[..end];
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    || !trusted_home_variable(name)
                {
                    return Err(hermes_home_issue());
                }
                out.push_str(&home);
                index += 1 + end + 1;
            }
            _ => {
                out.push(ch);
                index += ch.len_utf8();
            }
        }
    }
    if out.is_empty() {
        return Err(hermes_home_issue());
    }
    Ok(PathBuf::from(out))
}

fn omp_profile_issue() -> Issue {
    Issue::new(ErrorCode::UnsafePath, "The omp profile name is not valid.")
}

fn omp_config_dir_issue() -> Issue {
    Issue::new(
        ErrorCode::UnsafePath,
        "PI_CONFIG_DIR must resolve to a safe folder inside the home directory.",
    )
}

/// Mimic omp's Node `path.join(os.homedir(), PI_CONFIG_DIR || ".omp")` without
/// reading or changing the process environment, then require the joined root
/// to stay inside the native home. Node's join treats a later absolute POSIX
/// segment or root-relative Windows segment as relative to the home, so
/// `.omp-work` and `/custom/omp` both stay under home. Traversal that leaves
/// home, Windows device or reserved names, and drive-qualified paths fail
/// closed instead of trusting host-specific `PathBuf::join` replacement.
fn omp_config_root(
    platform: Platform,
    native_home: &Path,
    raw: Option<OsString>,
) -> Result<PathBuf, Issue> {
    let Some(raw) = raw else {
        return Ok(native_home.join(".omp"));
    };
    if raw.is_empty() {
        return Ok(native_home.join(".omp"));
    }
    let text = raw.to_str().ok_or_else(omp_config_dir_issue)?;
    if text.contains('\0') {
        return Err(omp_config_dir_issue());
    }
    let windows = platform == Platform::Windows;
    if windows {
        if text.starts_with("\\\\") || text.starts_with("//") {
            return Err(omp_config_dir_issue());
        }
        let bytes = text.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(omp_config_dir_issue());
        }
    }
    if !native_home.is_absolute()
        || native_home
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(omp_config_dir_issue());
    }
    let mut root = native_home.to_path_buf();
    let parts: Vec<&str> = if windows {
        text.split(['/', '\\']).collect()
    } else {
        text.split('/').collect()
    };
    for part in parts {
        match part {
            "" | "." => {}
            ".." => {
                root.pop();
            }
            name => {
                if windows {
                    validate_omp_windows_config_component(name)?;
                }
                root.push(name);
            }
        }
    }
    if !root.is_absolute() || !root.starts_with(native_home) {
        return Err(omp_config_dir_issue());
    }
    Ok(root)
}

fn validate_omp_windows_config_component(name: &str) -> Result<(), Issue> {
    if name
        .chars()
        .any(|ch| ch <= '\u{1f}' || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err(omp_config_dir_issue());
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(omp_config_dir_issue());
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    if matches!(
        stem.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "conin$"
            | "conout$"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    ) {
        return Err(omp_config_dir_issue());
    }
    Ok(())
}

/// Whether a profile name is the documented safe `^[a-z0-9][a-z0-9._-]{0,63}$`
/// single path component, excluding trailing dots and Windows reserved
/// basenames (with or without an extension).
fn valid_omp_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[1..].iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    }) {
        return false;
    }
    if name.ends_with('.') {
        return false;
    }
    let basename = name.split('.').next().unwrap_or(name);
    !matches!(
        basename,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Whether `path` is `<root>/profiles/<name>/agent`, the folder omp derives
/// for a named profile and that a parent process may leave in
/// `PI_CODING_AGENT_DIR`. The default profile must ignore such a stale value.
fn is_profile_derived_agent_dir(path: &Path, root: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => parts.push(name),
            _ => return false,
        }
    }
    let profiles = std::ffi::OsStr::new("profiles");
    let agent = std::ffi::OsStr::new("agent");
    matches!(
        parts.as_slice(),
        [first, name, last] if *first == profiles && *last == agent && !name.is_empty()
    )
}

/// Resolve omp's agent folder from `OMP_PROFILE`/`PI_PROFILE`, `PI_CONFIG_DIR`
/// and, for the default profile only, `PI_CODING_AGENT_DIR`.
fn omp_agent_dir_from_env(
    variable_value: &impl Fn(&str) -> Option<OsString>,
    native_home: &Path,
    platform: Platform,
) -> Result<PathBuf, Issue> {
    // OMP_PROFILE wins over PI_PROFILE even when it is present and empty.
    let profile_raw = match variable_value("OMP_PROFILE") {
        Some(value) => Some(value),
        None => variable_value("PI_PROFILE"),
    };
    let profile = match profile_raw {
        None => None,
        Some(raw) => {
            let text = raw.into_string().map_err(|_| omp_profile_issue())?;
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed == "default" {
                None
            } else {
                if !valid_omp_profile_name(trimmed) {
                    return Err(omp_profile_issue());
                }
                Some(trimmed.to_owned())
            }
        }
    };
    let config_root = omp_config_root(platform, native_home, variable_value("PI_CONFIG_DIR"))?;
    if let Some(name) = profile {
        // A named profile ignores PI_CODING_AGENT_DIR, even an invalid or
        // inherited value.
        return Ok(config_root.join("profiles").join(name).join("agent"));
    }
    let default_agent = config_root.join("agent");
    let Some(agent_override) =
        absolute_safe_override(variable_value("PI_CODING_AGENT_DIR"), "PI_CODING_AGENT_DIR")?
    else {
        return Ok(default_agent);
    };
    let default_root = native_home.join(".omp");
    if is_profile_derived_agent_dir(&agent_override, &config_root)
        || is_profile_derived_agent_dir(&agent_override, &default_root)
    {
        return Ok(default_agent);
    }
    Ok(agent_override)
}

fn goose_config_dir_from_env(
    variable_value: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<PathBuf>, Issue> {
    let Some(root) = absolute_safe_override(variable_value("GOOSE_PATH_ROOT"), "GOOSE_PATH_ROOT")?
    else {
        return Ok(None);
    };
    Ok(Some(root.join("config")))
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

    fn test_home() -> PathBuf {
        let separator = std::path::MAIN_SEPARATOR;
        if cfg!(windows) {
            PathBuf::from("C:")
                .join(format!("{separator}Users"))
                .join("fixture-user")
        } else {
            PathBuf::from("/home/fixture-user")
        }
    }

    fn test_context_for(
        id: &str,
        home: &Path,
        platform: Platform,
        dirs: BTreeMap<&'static str, PathBuf>,
    ) -> TargetContext {
        TargetContext {
            client: ClientId::parse(id).unwrap(),
            scope: Scope::Native,
            home: home.to_path_buf(),
            state_root: home.join("state"),
            platform,
            dirs,
            hosted: false,
        }
    }

    #[test]
    fn batch_three_hermes_home_expands_only_the_trusted_current_home() {
        let home = test_home();
        let resolve = |value: &str| {
            client_dirs_for("hermes-agent", &home, Platform::MacOs, |name| {
                (name == "HERMES_HOME").then(|| OsString::from(value))
            })
        };
        for (env, expected) in [
            ("~".to_owned(), home.clone()),
            (
                "~/custom/hermes".to_owned(),
                home.join("custom").join("hermes"),
            ),
            (
                "$HOME/custom/hermes".to_owned(),
                home.join("custom").join("hermes"),
            ),
            (
                "${HOME}/custom/hermes".to_owned(),
                home.join("custom").join("hermes"),
            ),
            (
                "%USERPROFILE%/custom/hermes".to_owned(),
                home.join("custom").join("hermes"),
            ),
        ] {
            let dirs = resolve(&env).unwrap_or_else(|error| panic!("{env}: {error:?}"));
            assert_eq!(dirs.get("hermes-agent"), Some(&expected), "{env}");
        }
        let bad_values: Vec<String> = vec![
            "relative/hermes".to_owned(),
            format!("{}/../escape", home.display()),
            "$OTHER/hermes".to_owned(),
            "${OTHER}/hermes".to_owned(),
            "%LOCALAPPDATA%/hermes".to_owned(),
            "~someone/hermes".to_owned(),
            "  ".to_owned(),
        ];
        for bad in &bad_values {
            let error = resolve(bad.as_str()).expect_err("unsafe HERMES_HOME must be refused");
            assert_eq!(error.code, ErrorCode::UnsafePath, "{bad}");
            assert!(!error.message.contains("escape"), "echoed {bad}");
            assert!(!error.message.contains("LOCALAPPDATA"), "echoed {bad}");
            assert!(!error.message.contains("OTHER"), "echoed {bad}");
        }

        // An invalid HERMES_HOME is local to the Hermes Agent target.
        let goose = client_dirs_for("goose", &home, Platform::MacOs, |name| {
            (name == "HERMES_HOME").then(|| OsString::from("relative/hermes"))
        })
        .expect("other targets ignore HERMES_HOME");
        assert!(!goose.contains_key("hermes-agent"));

        for (platform, expected) in [
            (Platform::MacOs, home.join(".hermes")),
            (Platform::Linux, home.join(".hermes")),
            (
                Platform::Windows,
                home.join("AppData").join("Local").join("hermes"),
            ),
        ] {
            let context = test_context_for("hermes-agent", &home, platform, BTreeMap::new());
            assert_eq!(context.hermes_home(), expected, "{platform:?}");
        }
        let hosted = TargetContext::resolve_hosted(
            &Target::native("hermes-agent").unwrap(),
            &home,
            home.join("state"),
            Platform::Windows,
        )
        .expect("hosted hermes context");
        assert!(hosted.dirs.is_empty());
        assert_eq!(
            hosted.hermes_home(),
            home.join("AppData").join("Local").join("hermes")
        );
        assert_eq!(
            hosted.allowed_roots(),
            vec![home.clone(), hosted.state_root.clone()]
        );
    }

    #[test]
    fn batch_three_omp_profiles_precedence_and_safe_directories() {
        let home = test_home();
        let resolve_on = |platform: Platform, vars: &[(&str, &str)]| {
            client_dirs_for("omp", &home, platform, |name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(*value))
            })
        };
        let resolve = |vars: &[(&str, &str)]| resolve_on(Platform::MacOs, vars);
        let omp_on = |platform: Platform, vars: &[(&str, &str)]| {
            resolve_on(platform, vars)
                .unwrap_or_else(|error| panic!("{vars:?}: {error:?}"))
                .get("omp")
                .cloned()
                .expect("omp always has a resolved agent directory")
        };
        let omp = |vars: &[(&str, &str)]| omp_on(Platform::MacOs, vars);
        let root = home.join(".omp");
        let custom_root = home.join("custom-omp-root");
        let agent = home.join("custom-agent-dir");

        assert_eq!(omp(&[]), root.join("agent"));
        assert_eq!(
            omp(&[("PI_PROFILE", "work")]),
            root.join("profiles").join("work").join("agent")
        );
        assert_eq!(
            omp(&[("OMP_PROFILE", " work "), ("PI_PROFILE", "other")]),
            root.join("profiles").join("work").join("agent")
        );
        // OMP_PROFILE wins over PI_PROFILE even when present and empty.
        for default_marker in ["", "   ", "default"] {
            assert_eq!(
                omp(&[("OMP_PROFILE", default_marker), ("PI_PROFILE", "work")]),
                root.join("agent"),
                "{default_marker:?}"
            );
        }
        let agent_text = agent.to_string_lossy().into_owned();
        let stale_profile = root
            .join("profiles")
            .join("work")
            .join("agent")
            .to_string_lossy()
            .into_owned();
        let stale_custom_profile = custom_root
            .join("profiles")
            .join("work")
            .join("agent")
            .to_string_lossy()
            .into_owned();
        // Node's path.join(home, PI_CONFIG_DIR) uses a relative spelling under
        // home for both the default and named profiles. An empty value keeps
        // the built-in ".omp" root.
        assert_eq!(
            omp(&[
                ("OMP_PROFILE", "work"),
                ("PI_CONFIG_DIR", "custom-omp-root")
            ]),
            custom_root.join("profiles").join("work").join("agent")
        );
        assert_eq!(
            omp(&[("PI_CONFIG_DIR", "custom-omp-root")]),
            custom_root.join("agent")
        );
        assert_eq!(
            omp(&[("PI_CONFIG_DIR", ".omp-work")]),
            home.join(".omp-work").join("agent")
        );
        assert_eq!(
            omp(&[("OMP_PROFILE", "work"), ("PI_CONFIG_DIR", ".omp-work"),]),
            home.join(".omp-work")
                .join("profiles")
                .join("work")
                .join("agent")
        );
        assert_eq!(omp(&[("PI_CONFIG_DIR", "")]), root.join("agent"));
        // On POSIX, path.join(home, "/custom/omp") strips the later leading
        // slash and stays inside home instead of replacing the root.
        assert_eq!(
            omp(&[("PI_CONFIG_DIR", "/custom/omp")]),
            home.join("custom").join("omp").join("agent")
        );
        assert_eq!(omp(&[("PI_CODING_AGENT_DIR", &agent_text)]), agent);
        // PI_CODING_AGENT_DIR remains an independent absolute override for the
        // default profile, even beside a relative PI_CONFIG_DIR.
        assert_eq!(
            omp(&[
                ("PI_CONFIG_DIR", ".omp-work"),
                ("PI_CODING_AGENT_DIR", &agent_text),
            ]),
            agent
        );
        // A named profile ignores PI_CODING_AGENT_DIR, even a stale or
        // relative inherited value.
        assert_eq!(
            omp(&[
                ("OMP_PROFILE", "work"),
                ("PI_CODING_AGENT_DIR", "relative-agent"),
            ]),
            root.join("profiles").join("work").join("agent")
        );
        assert_eq!(
            omp(&[
                ("OMP_PROFILE", "work"),
                ("PI_CODING_AGENT_DIR", &agent_text)
            ]),
            root.join("profiles").join("work").join("agent")
        );
        // The default profile ignores a stale inherited profile-derived
        // PI_CODING_AGENT_DIR and uses its own default agent folder.
        assert_eq!(
            omp(&[("PI_CODING_AGENT_DIR", &stale_profile)]),
            root.join("agent")
        );
        assert_eq!(
            omp(&[
                ("PI_CONFIG_DIR", "custom-omp-root"),
                ("PI_CODING_AGENT_DIR", &stale_custom_profile),
            ]),
            custom_root.join("agent")
        );
        let stale_relative = home
            .join(".omp-work")
            .join("profiles")
            .join("work")
            .join("agent")
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            omp(&[
                ("PI_CONFIG_DIR", ".omp-work"),
                ("PI_CODING_AGENT_DIR", &stale_relative),
            ]),
            home.join(".omp-work").join("agent")
        );

        // Windows joins both slash kinds under home and fails closed on
        // traversal, other drives, device syntax, reserved names and aliases.
        for (value, root) in [
            ("custom-omp-root", home.join("custom-omp-root")),
            (".omp-work", home.join(".omp-work")),
            (r"custom\omp", home.join("custom").join("omp")),
            ("/custom/omp", home.join("custom").join("omp")),
            (r"\custom\omp", home.join("custom").join("omp")),
        ] {
            assert_eq!(
                omp_on(Platform::Windows, &[("PI_CONFIG_DIR", value)]),
                root.join("agent"),
                "{value}"
            );
        }
        for value in [
            r"..\escape",
            r"a\..\..\escape",
            r"C:\custom\omp",
            r"D:\custom\omp",
            r"C:relative",
            r"\\server\share",
            r"\\?\C:\custom",
            r"\\.\pipe\custom",
            r"sub/CON",
            r"nul.txt",
            "bad:name",
            "trailing.",
            "trailing ",
            "bad?name",
            "bad*name",
            "bad|name",
        ] {
            let error = resolve_on(Platform::Windows, &[("PI_CONFIG_DIR", value)])
                .expect_err("unsafe Windows PI_CONFIG_DIR");
            assert_eq!(error.code, ErrorCode::UnsafePath, "{value}");
            assert!(!error.message.contains(value), "echoed {value}");
        }

        let long_profile = "a".repeat(65);
        for bad in [
            "Work",
            "-work",
            ".work",
            "_work",
            "work.",
            "work/escape",
            "../work",
            "con",
            "con.txt",
            "nul.backup",
            "lpt1.log",
            "com9",
            long_profile.as_str(),
            "工作",
            "work name",
        ] {
            let error = resolve(&[("OMP_PROFILE", bad)]).expect_err("invalid profile");
            assert_eq!(error.code, ErrorCode::UnsafePath, "{bad}");
            assert!(!error.message.contains(bad), "echoed {bad}");
        }
        for vars in [
            vec![("PI_PROFILE", "Work")],
            vec![("PI_CONFIG_DIR", "../escape")],
            vec![("PI_CONFIG_DIR", "a/../../escape")],
            vec![("PI_CODING_AGENT_DIR", "relative-agent")],
        ] {
            let error = resolve(&vars).expect_err("unsafe omp override");
            assert_eq!(error.code, ErrorCode::UnsafePath, "{vars:?}");
        }
        // Invalid omp variables do not break other targets.
        for other in ["pi", "goose", "hermes-agent"] {
            for vars in [
                vec![("OMP_PROFILE", "../work")],
                vec![("PI_CONFIG_DIR", "relative-config")],
            ] {
                client_dirs_for(other, &home, Platform::MacOs, |name| {
                    vars.iter()
                        .find(|(key, _)| *key == name)
                        .map(|(_, value)| OsString::from(*value))
                })
                .unwrap_or_else(|error| panic!("{other} {vars:?}: {error:?}"));
            }
        }
        let resolved = resolve(&[("OMP_PROFILE", "work")]).unwrap();
        assert!(!resolved.contains_key("pi"));
        let context = test_context_for("omp", &home, Platform::MacOs, resolved);
        assert_eq!(
            context.omp_agent_dir(),
            root.join("profiles").join("work").join("agent")
        );
        for platform in [Platform::MacOs, Platform::Linux, Platform::Windows] {
            let plain = test_context_for("omp", &home, platform, BTreeMap::new());
            assert_eq!(plain.omp_agent_dir(), root.join("agent"), "{platform:?}");
        }
        let hosted = TargetContext::resolve_hosted(
            &Target::native("omp").unwrap(),
            &home,
            home.join("state"),
            Platform::Windows,
        )
        .expect("hosted omp context");
        assert!(hosted.dirs.is_empty());
        assert_eq!(hosted.omp_agent_dir(), root.join("agent"));
        assert_eq!(
            hosted.allowed_roots(),
            vec![home.clone(), hosted.state_root.clone()]
        );
    }

    #[test]
    fn batch_three_goose_root_xdg_platform_defaults_and_hosted_isolation() {
        let home = test_home();
        let xdg = home.join("xdg-config");
        let root = home.join("goose-root");
        let resolve = |platform: Platform, vars: &[(&str, &str)]| {
            client_dirs_for("goose", &home, platform, |name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(*value))
            })
        };
        let xdg_text = xdg.to_string_lossy().into_owned();
        let root_text = root.to_string_lossy().into_owned();

        // GOOSE_PATH_ROOT maps to <root>/config on every platform and wins
        // over the macOS/Linux XDG folder.
        for platform in [Platform::MacOs, Platform::Linux, Platform::Windows] {
            let dirs = resolve(
                platform,
                &[
                    ("GOOSE_PATH_ROOT", &root_text),
                    ("XDG_CONFIG_HOME", &xdg_text),
                ],
            )
            .unwrap();
            assert_eq!(
                dirs.get("goose"),
                Some(&root.join("config")),
                "{platform:?}"
            );
        }
        // macOS and Linux follow an absolute XDG_CONFIG_HOME (Goose's etcetera
        // XDG strategy); Windows and relative values keep the fixed default.
        let mac = resolve(Platform::MacOs, &[("XDG_CONFIG_HOME", &xdg_text)]).unwrap();
        assert_eq!(mac.get("goose"), Some(&xdg.join("goose")));
        let linux = resolve(Platform::Linux, &[("XDG_CONFIG_HOME", &xdg_text)]).unwrap();
        assert_eq!(linux.get("goose"), Some(&xdg.join("goose")));
        let windows = resolve(Platform::Windows, &[("XDG_CONFIG_HOME", &xdg_text)]).unwrap();
        assert!(!windows.contains_key("goose"));
        for platform in [Platform::MacOs, Platform::Linux, Platform::Windows] {
            let relative = resolve(platform, &[("XDG_CONFIG_HOME", "relative-xdg")]).unwrap();
            assert!(!relative.contains_key("goose"), "{platform:?}");
        }
        let blank_root = resolve(Platform::MacOs, &[("GOOSE_PATH_ROOT", "")]).unwrap();
        assert!(!blank_root.contains_key("goose"));
        let blank_root_xdg = resolve(
            Platform::MacOs,
            &[("GOOSE_PATH_ROOT", ""), ("XDG_CONFIG_HOME", &xdg_text)],
        )
        .unwrap();
        assert_eq!(blank_root_xdg.get("goose"), Some(&xdg.join("goose")));

        // An invalid GOOSE_PATH_ROOT fails closed even when XDG is valid.
        for bad in [
            "relative-root".to_owned(),
            format!("{}/../escape", root.display()),
        ] {
            let error = resolve(
                Platform::MacOs,
                &[("GOOSE_PATH_ROOT", &bad), ("XDG_CONFIG_HOME", &xdg_text)],
            )
            .expect_err("unsafe GOOSE_PATH_ROOT");
            assert_eq!(error.code, ErrorCode::UnsafePath);
            assert!(!error.message.contains("escape"));
            assert!(!error.message.contains("relative-root"));
        }
        // An invalid GOOSE_PATH_ROOT is local to the Goose target.
        for id in ["omp", "hermes-agent"] {
            client_dirs_for(id, &home, Platform::MacOs, |name| {
                (name == "GOOSE_PATH_ROOT").then(|| OsString::from("relative-root"))
            })
            .expect("other targets ignore GOOSE_PATH_ROOT");
        }

        for (platform, expected) in [
            (Platform::MacOs, home.join(".config").join("goose")),
            (Platform::Linux, home.join(".config").join("goose")),
            (
                Platform::Windows,
                home.join("AppData")
                    .join("Roaming")
                    .join("Block")
                    .join("goose")
                    .join("config"),
            ),
        ] {
            let context = test_context_for("goose", &home, platform, BTreeMap::new());
            assert_eq!(context.goose_config_dir(), expected, "{platform:?}");
        }
        let mac_context = test_context_for("goose", &home, Platform::MacOs, mac);
        assert_eq!(mac_context.goose_config_dir(), xdg.join("goose"));
        assert!(mac_context.allowed_roots().contains(&xdg.join("goose")));
        let linux_context = test_context_for("goose", &home, Platform::Linux, linux);
        assert_eq!(linux_context.goose_config_dir(), xdg.join("goose"));
        let windows_context = test_context_for("goose", &home, Platform::Windows, windows);
        assert_eq!(
            windows_context.goose_config_dir(),
            home.join("AppData")
                .join("Roaming")
                .join("Block")
                .join("goose")
                .join("config")
        );
        let rooted = test_context_for(
            "goose",
            &home,
            Platform::MacOs,
            resolve(
                Platform::MacOs,
                &[
                    ("GOOSE_PATH_ROOT", &root_text),
                    ("XDG_CONFIG_HOME", &xdg_text),
                ],
            )
            .unwrap(),
        );
        assert_eq!(rooted.goose_config_dir(), root.join("config"));
        assert!(rooted.allowed_roots().contains(&root.join("config")));

        // Hosted resolution never consults XDG or GOOSE_PATH_ROOT and stays
        // inside the synthetic home and state on both supported platforms.
        for platform in [Platform::MacOs, Platform::Windows] {
            let state = hosted_state_root(&home, platform);
            let hosted = TargetContext::resolve_hosted(
                &Target::native("goose").unwrap(),
                &home,
                state.clone(),
                platform,
            )
            .expect("hosted goose context");
            assert!(hosted.dirs.is_empty(), "{platform:?}");
            let expected = match platform {
                Platform::MacOs => home.join(".config").join("goose"),
                Platform::Windows => home
                    .join("AppData")
                    .join("Roaming")
                    .join("Block")
                    .join("goose")
                    .join("config"),
                Platform::Linux => unreachable!(),
            };
            assert_eq!(hosted.goose_config_dir(), expected, "{platform:?}");
            assert_eq!(
                hosted.allowed_roots(),
                vec![home.clone(), state],
                "{platform:?}"
            );
        }
    }
}
