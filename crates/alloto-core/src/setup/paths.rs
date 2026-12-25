//! Platform paths and target resolution.
//!
//! Native home directories come from the OS (Known Folder API on Windows, so
//! OneDrive-redirected profiles still work). A client may point Alloto at an
//! explicit directory through the same environment variable the client itself
//! honours (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `DSH_HOME`, `OPENCODE_CONFIG_DIR`);
//! such an override must be an absolute path and becomes part of the target's
//! allowed roots.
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
const CLIENT_DIR_VARS: [(&str, &str); 4] = [
    ("claude-code", "CLAUDE_CONFIG_DIR"),
    ("codex", "CODEX_HOME"),
    (CLIENT_ID, "DSH_HOME"),
    ("opencode", "OPENCODE_CONFIG_DIR"),
];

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
        let dirs = client_dirs(native_home, |name| std::env::var_os(name))?;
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

    pub(crate) fn app_support(&self) -> PathBuf {
        match self.platform {
            Platform::MacOs => self.home.join("Library/Application Support"),
            Platform::Windows => windows_roaming_app_data(&self.home),
            Platform::Linux => self.home.join(".config"),
        }
    }

    pub(crate) fn local_app_data(&self) -> PathBuf {
        match self.platform {
            Platform::MacOs => self.home.join("Library/Application Support"),
            Platform::Windows => windows_local_app_data(&self.home),
            Platform::Linux => self.home.join(".local/share"),
        }
    }

    /// The roots a target may read and write. Explicit client-directory
    /// overrides are roots because the client itself uses them. A hosted
    /// context stays strictly inside its synthetic home and rooted state; it
    /// never adds a native Windows app-data Known Folder.
    pub(crate) fn allowed_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![self.home.clone(), self.state_root.clone()];
        roots.extend(self.dirs.values().cloned());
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
fn windows_local_app_data(home: &Path) -> PathBuf {
    windows_known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
        .unwrap_or_else(|| home.join("AppData").join("Local"))
}

#[cfg(not(windows))]
fn windows_local_app_data(home: &Path) -> PathBuf {
    home.join("AppData").join("Local")
}

#[cfg(windows)]
fn windows_roaming_app_data(home: &Path) -> PathBuf {
    windows_known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_RoamingAppData)
        .unwrap_or_else(|| home.join("AppData").join("Roaming"))
}

#[cfg(not(windows))]
fn windows_roaming_app_data(home: &Path) -> PathBuf {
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
    // OpenCode's folder is in the XDG one on every system. A relative value
    // counts as none there.
    if !dirs.contains_key("opencode")
        && let Some(base) = variable_value("XDG_CONFIG_HOME").map(PathBuf::from)
        && base.is_absolute()
    {
        dirs.insert("opencode", base.join("opencode"));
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
                if is_link(&metadata) || (cursor != path && !metadata.is_dir()) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_follows_its_own_variable_and_then_the_shared_one() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let folder = |own: &str, shared: &str| {
            client_dirs(Path::new("/home"), |name| match name {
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
    fn rejects_parent_traversal() {
        let root = PathBuf::from("/tmp/home");
        let error = ensure_safe_path(&[root], Path::new("/tmp/home/../etc")).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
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
