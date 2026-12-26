//! Hosted `test-endpoint` root validation.
//!
//! A build compiled with the explicit `test-endpoint` feature is only ever an
//! acceptance build. Before it reads install inventory, reads a key from
//! standard input, or performs a setup write it must prove that the process is
//! confined to the disposable installed-smoke root created by the #91 fixture:
//!
//! ```text
//! macOS/Linux shape (Linux is refused):
//! $R    = $RUNNER_TEMP/alloto-installed-smoke-XXXXXX
//! HOME  = CFFIXED_USER_HOME = $R/home
//! TMPDIR = $R/tmp[/]
//! XDG_{CONFIG,CACHE,DATA,STATE}_HOME = $R/app-state/{config,cache,data,state}
//!
//! Windows shape:
//! $R             = $RUNNER_TEMP/alloto-installed-smoke-XXXXXX
//! USERPROFILE    = $R/home            (HOME when present must match)
//! LOCALAPPDATA   = $R/home/AppData/Local
//! APPDATA        = $R/home/AppData/Roaming
//! TEMP           = $R/tmp             (TMP when present must match)
//! ```
//!
//! `RUNNER_TEMP` is absolute and canonical (no symlink component). `$R` is an
//! owned direct child named exactly by the fixture prefix plus six alphanumeric
//! characters. On macOS `$R`, `HOME` and `TMPDIR` are owner-only and the
//! app-state directories are owned with no group or other write and no ACL; on
//! Windows the synthetic profile's `AppData` root and both resolved `Local` and
//! `Roaming` children carry that same owned proof. No
//! `CLAUDE_CONFIG_DIR` or `CODEX_HOME` override may be supplied. The effective
//! Core state directory is derived from the synthetic home only:
//! `$HOME/Library/Application Support/Alloto/desktop` on macOS and
//! `$USERPROFILE/AppData/Local/Alloto/desktop` on Windows, so a test build
//! cannot fall back to the real home, a native Known Folder, or recover state
//! outside this root.
//!
//! The path contract is pure and tested with an injected environment. The
//! filesystem proof reuses [`super::fsops`]' pinned-descriptor ownership, mode
//! and native-ACL checks; it never creates, chmods or reads a client file. On
//! Windows those primitives are the separately validated transaction backend,
//! so this proof fails closed until that backend proves the synthetic
//! directories.
//!
//! The manual acceptance window passes its explicit `--manual-synthetic-home`
//! value to [`HostedRoot::validate_at`]. That only adds a canonical argument
//! check on top of [`HostedRoot::validate`]: the environment and filesystem
//! must already prove the same root, so the argument cannot widen or redirect
//! the confined home.

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use super::paths::{self, Platform};
use super::types::{ErrorCode, Issue};

/// The exact template the #91 installed-smoke fixture creates under
/// `RUNNER_TEMP`.
pub const SMOKE_PREFIX: &str = "alloto-installed-smoke-";
const SMOKE_SUFFIX_LEN: usize = 6;

const HOME: &str = "HOME";
const CFFIXED_USER_HOME: &str = "CFFIXED_USER_HOME";
const RUNNER_TEMP: &str = "RUNNER_TEMP";
const TMPDIR: &str = "TMPDIR";
const USERPROFILE: &str = "USERPROFILE";
const LOCALAPPDATA: &str = "LOCALAPPDATA";
const APPDATA: &str = "APPDATA";
const TEMP: &str = "TEMP";
const TMP: &str = "TMP";

/// Client directory overrides would move a target's allowed roots outside the
/// validated home, so any supplied value is refused, including an empty one.
const CLIENT_OVERRIDES: [&str; 20] = [
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "DSH_HOME",
    "OPENCODE_CONFIG_DIR",
    "KILO_CONFIG_DIR",
    "PI_CODING_AGENT_DIR",
    "PI_CONFIG_DIR",
    "PI_PROFILE",
    "OMP_PROFILE",
    "OPENCLAW_STATE_DIR",
    "OPENCLAW_CONFIG_PATH",
    "CODEBUDDY_CONFIG_DIR",
    "WORKBUDDY_CONFIG_DIR",
    "QWEN_HOME",
    "COPILOT_HOME",
    "COPILOT_PROVIDERS_CONFIG",
    "KIMI_CODE_HOME",
    "GROK_HOME",
    "HERMES_HOME",
    "GOOSE_PATH_ROOT",
];

const XDG: [(&str, &str); 4] = [
    ("XDG_CONFIG_HOME", "config"),
    ("XDG_CACHE_HOME", "cache"),
    ("XDG_DATA_HOME", "data"),
    ("XDG_STATE_HOME", "state"),
];

/// The two AppData children `LOCALAPPDATA` and `APPDATA` resolve to on the
/// Windows synthetic profile.
const WINDOWS_APPDATA_CHILDREN: [&str; 2] = ["Local", "Roaming"];

/// A validated hosted acceptance root. Created only by [`HostedRoot::validate`]
/// or [`HostedRoot::verify`]; every field is an exact, checked path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedRoot {
    platform: Platform,
    runner_temp: PathBuf,
    root: PathBuf,
    home: PathBuf,
    temp: PathBuf,
    app_state: PathBuf,
    core_state: PathBuf,
}

impl HostedRoot {
    /// Validate the real process environment and filesystem once, before any
    /// inventory read, standard input read, or setup IO.
    pub fn validate() -> Result<Self, Issue> {
        let root = Self::from_env(Platform::current(), &mut |name| std::env::var_os(name))?;
        root.prove()?;
        Ok(root)
    }

    /// Validate one explicit root argument against the same hosted contract.
    ///
    /// The manual `test-endpoint` window accepts `--manual-synthetic-home R`
    /// from the person running it. The argument must be the exact canonical
    /// root that the process environment and filesystem already prove, so a
    /// second path cannot select a different home. The comparison is on the
    /// raw `OsStr` bytes: `Path` equality normalizes an interior `.` or a
    /// repeated/trailing slash, so it would accept a spelling that is not the
    /// canonical proof. Nothing is created, read outside the proven layout, or
    /// mutated.
    pub fn validate_at(root: &Path) -> Result<Self, Issue> {
        let argument = exact_root_argument(root)?;
        let validated = Self::validate()?;
        if validated.root.as_os_str() != argument.as_os_str() {
            return Err(refused(
                "The manual synthetic home is not the validated hosted root.",
            ));
        }
        Ok(validated)
    }

    /// Re-prove the exact same root before a mutation. A changed environment,
    /// path, owner, mode, link, ACL, or Core state fails closed.
    pub fn verify(&self) -> Result<(), Issue> {
        let now = Self::from_env(Platform::current(), &mut |name| std::env::var_os(name))?;
        if &now != self {
            return Err(refused(
                "The hosted setup root changed after it was validated.",
            ));
        }
        now.prove()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The platform whose hosted layout was validated. The acceptance route
    /// resolves every client and state path from this platform and the fields
    /// below, never from a native Known Folder.
    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn temp(&self) -> &Path {
        &self.temp
    }

    /// The canonical runner temporary directory that contains this root. It is
    /// already proven canonical, absolute and symlink-free by [`Self::validate`]
    /// and [`Self::verify`]; the hosted WSL fixture scope is derived from it.
    pub(crate) fn runner_temp(&self) -> &Path {
        &self.runner_temp
    }

    pub fn app_state(&self) -> &Path {
        &self.app_state
    }

    /// The directory the setup core uses for its records and rollback state.
    pub fn core_state(&self) -> &Path {
        &self.core_state
    }

    fn from_env(
        platform: Platform,
        env: &mut impl FnMut(&str) -> Option<OsString>,
    ) -> Result<Self, Issue> {
        if CLIENT_OVERRIDES.iter().any(|name| env(name).is_some()) {
            return Err(refused(
                "A client directory override is not allowed in a hosted test build.",
            ));
        }

        // Only macOS and Windows have a validated hosted layout. Linux and any
        // other target fail closed before reading a home or state path.
        if !matches!(platform, Platform::MacOs | Platform::Windows) {
            return Err(refused("The hosted test build requires macOS or Windows."));
        }

        let runner_temp = absolute_env(env, platform, RUNNER_TEMP)?;
        let home = match platform {
            Platform::MacOs => {
                let home = absolute_env(env, platform, HOME)?;
                let fixed_home = absolute_env(env, platform, CFFIXED_USER_HOME)?;
                if home != fixed_home {
                    return Err(refused(
                        "HOME and CFFIXED_USER_HOME must name the same hosted root home.",
                    ));
                }
                home
            }
            Platform::Windows => {
                // The native process profile marker and, when present, `HOME`
                // must name the synthetic home. Both are validated as local
                // absolute paths before any comparison. Nothing may point a
                // child process or a known-folder fallback at the real profile.
                let home = absolute_env(env, platform, USERPROFILE)?;
                if let Some(raw) = env(HOME)
                    && checked_env_path(platform, raw)? != home
                {
                    return Err(refused(
                        "HOME and USERPROFILE must name the same hosted root home.",
                    ));
                }
                home
            }
            Platform::Linux => unreachable!("rejected above"),
        };

        // HOME/USERPROFILE must be $RUNNER_TEMP/alloto-installed-smoke-XXXXXX/home.
        // Deriving $R from it keeps the check on the path the Core will use.
        let relative = home
            .strip_prefix(&runner_temp)
            .map_err(|_| refused("HOME must be inside the runner temporary directory."))?;
        let mut parts = relative.components();
        let (Some(Component::Normal(child)), Some(Component::Normal(name))) =
            (parts.next(), parts.next())
        else {
            return Err(refused(
                "HOME must be $RUNNER_TEMP/alloto-installed-smoke-XXXXXX/home.",
            ));
        };
        if name != OsStr::new("home") || parts.next().is_some() || !smoke_child(child) {
            return Err(refused(
                "HOME must be $RUNNER_TEMP/alloto-installed-smoke-XXXXXX/home.",
            ));
        }
        let root = runner_temp.join(child);

        let temp = match platform {
            Platform::MacOs => {
                let temp = absolute_env(env, platform, TMPDIR)?;
                if temp != root.join("tmp") {
                    return Err(refused(
                        "TMPDIR must be $RUNNER_TEMP/alloto-installed-smoke-XXXXXX/tmp.",
                    ));
                }
                temp
            }
            Platform::Windows => {
                let temp = absolute_env(env, platform, TEMP)?;
                if temp != root.join("tmp") {
                    return Err(refused(
                        "TEMP must be $RUNNER_TEMP/alloto-installed-smoke-XXXXXX/tmp.",
                    ));
                }
                if let Some(raw) = env(TMP)
                    && checked_env_path(platform, raw)? != temp
                {
                    return Err(refused(
                        "TMP and TEMP must name the same hosted temporary directory.",
                    ));
                }
                temp
            }
            Platform::Linux => unreachable!("rejected above"),
        };

        let app_state = match platform {
            Platform::MacOs => {
                let app_state = root.join("app-state");
                for (variable, child) in XDG {
                    let value = absolute_env(env, platform, variable)?;
                    if value != app_state.join(child) {
                        return Err(refused(
                            "An XDG directory is not the hosted app-state path.",
                        ));
                    }
                }
                app_state
            }
            // The synthetic profile's application-data root. `LOCALAPPDATA`
            // and `APPDATA` below are pinned to its two children.
            Platform::Windows => home.join("AppData"),
            Platform::Linux => unreachable!("rejected above"),
        };

        if platform == Platform::Windows {
            if absolute_env(env, platform, LOCALAPPDATA)? != home.join("AppData").join("Local") {
                return Err(refused(
                    "LOCALAPPDATA must be the synthetic home's AppData/Local directory.",
                ));
            }
            if absolute_env(env, platform, APPDATA)? != home.join("AppData").join("Roaming") {
                return Err(refused(
                    "APPDATA must be the synthetic home's AppData/Roaming directory.",
                ));
            }
        }

        let core_state = paths::hosted_state_root(&home, platform);
        Ok(Self {
            platform,
            runner_temp,
            root,
            home,
            temp,
            app_state,
            core_state,
        })
    }

    fn prove(&self) -> Result<(), Issue> {
        // A symlinked ancestor would let RUNNER_TEMP resolve elsewhere after the
        // lexical contract passed, so require the canonical path itself.
        let canonical = std::fs::canonicalize(&self.runner_temp)
            .map_err(|error| Issue::io(&self.runner_temp, &error))?;
        if !same_canonical_path(&canonical, &self.runner_temp) {
            return Err(refused(
                "RUNNER_TEMP must be a canonical path with no symlink.",
            ));
        }

        super::fsops::verify_private_directory(&self.root)?;
        super::fsops::verify_private_directory(&self.home)?;
        super::fsops::verify_private_directory(&self.temp)?;
        super::fsops::verify_owned_directory(&self.app_state)?;
        if self.platform == Platform::Windows {
            // `LOCALAPPDATA` and `APPDATA` above were pinned to these exact
            // children. Prove both are present, owned and closed to foreign
            // writes through the same no-reparse directory check before any
            // hosted Configure, Undo, or state access resolves a path.
            for child in WINDOWS_APPDATA_CHILDREN {
                super::fsops::verify_owned_directory(&self.app_state.join(child))?;
            }
        } else {
            for (_, child) in XDG {
                super::fsops::verify_owned_directory(&self.app_state.join(child))?;
            }
        }

        // The Core state may not exist before the first write, but every
        // existing ancestor must stay under the validated home with no link and
        // no `..`, so recovery can never reach the real home.
        paths::ensure_safe_path(std::slice::from_ref(&self.home), &self.core_state)?;
        Ok(())
    }
}

/// Validate the disposable hosted WSL fixture scope declared by the raw `Lxss`
/// registry entries, against the already proven hosted root this process runs
/// in. Returns `None` when no distribution is registered (the zero-registration
/// acceptance state), the one authorized fixture scope for the unique named V2
/// test registration whose local `BasePath` is the fixture workspace install
/// directory, or a fixed refusal. It reads no distribution and runs no
/// `wsl.exe`; `crate::install` uses it so passive discovery can only ever see
/// the one authorized fixture registration.
#[cfg(feature = "test-endpoint")]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn wsl_fixture_from_registry(
    entries: &[crate::install::WslRegistryEntry],
) -> Result<Option<super::wsl::FixtureScope>, Issue> {
    super::wsl::hosted_fixture_scope(entries)
}

/// Hosted `test-endpoint` preflight for one explicit named WSL target before
/// any standard input, model request, `wsl.exe` or share access. Only the
/// unique registered fixture distribution in its proven workspace is accepted.
#[cfg(feature = "test-endpoint")]
pub(crate) fn preflight_wsl_fixture(distro: &str) -> Result<(), Issue> {
    super::wsl::hosted_fixture_preflight(distro)
}

/// Require the explicit root argument to be absolute, free of `.`/`..`, and
/// already canonical (so no symlink component can stand in for the proven
/// root). The raw `OsStr` bytes must equal the canonical path's bytes: `Path`
/// equality would normalize an interior `.`, a repeated slash, or a trailing
/// slash and accept a different spelling of the root. The argument itself is
/// never echoed into an issue.
fn exact_root_argument(root: &Path) -> Result<PathBuf, Issue> {
    if !root.is_absolute() {
        return Err(refused(
            "The manual synthetic home must be an absolute path.",
        ));
    }
    for component in root.components() {
        match component {
            Component::Prefix(prefix) => {
                if !is_local_disk_prefix(prefix.kind()) {
                    return Err(refused("The manual synthetic home must be a local path."));
                }
            }
            Component::RootDir | Component::Normal(_) => {}
            Component::CurDir | Component::ParentDir => {
                return Err(refused(
                    "The manual synthetic home must not contain '.' or '..'.",
                ));
            }
        }
    }
    let canonical = std::fs::canonicalize(root).map_err(|error| Issue::io(root, &error))?;
    if canonical.as_os_str() != root.as_os_str() {
        return Err(refused(
            "The manual synthetic home must be its own canonical path.",
        ));
    }
    Ok(canonical)
}

/// Read one required environment path.
fn absolute_env(
    env: &mut impl FnMut(&str) -> Option<OsString>,
    platform: Platform,
    name: &'static str,
) -> Result<PathBuf, Issue> {
    let raw =
        env(name).ok_or_else(|| refused("A required hosted environment value is missing."))?;
    checked_env_path(platform, raw)
}

/// Validate one supplied environment path without touching the filesystem. It
/// must be absolute, free of `.`/`..`, and on Windows use only a local drive
/// prefix. UNC shares, DOS device namespaces and verbatim caller spellings are
/// refused here, before any normalize, canonicalize or `open`, so a marker
/// cannot reach a remote share or a device. The OS may still return a verbatim
/// `\\?\C:\...` path from `canonicalize`; only that derived output is allowed
/// later. The value itself is never echoed into an issue.
fn checked_env_path(platform: Platform, raw: OsString) -> Result<PathBuf, Issue> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(refused("A hosted environment path must be absolute."));
    }
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                if platform != Platform::Windows || !is_local_disk_prefix(prefix.kind()) {
                    return Err(refused("A hosted environment path must be a local path."));
                }
            }
            Component::RootDir | Component::Normal(_) => {}
            Component::CurDir | Component::ParentDir => {
                return Err(refused(
                    "A hosted environment path must not contain '.' or '..'.",
                ));
            }
        }
    }
    Ok(path)
}

/// Only a local drive prefix is a hosted path. UNC shares (`\\server\share`),
/// verbatim (`\\?\...`), device (`\\.\...`) and DOS-device namespaces are not
/// the local synthetic profile and are refused as caller input.
fn is_local_disk_prefix(prefix: std::path::Prefix<'_>) -> bool {
    matches!(prefix, std::path::Prefix::Disk(_))
}

/// Compare a canonical path with the spelling the process supplied.
///
/// `std::fs::canonicalize` returns a verbatim `\\?\` path on Windows, so a
/// normal `D:\...` RUNNER_TEMP never compares equal to its own canonical form.
/// Strip exactly that prefix before comparing; every other difference still
/// fails closed. On macOS and Linux the comparison stays exact.
fn same_canonical_path(canonical: &Path, supplied: &Path) -> bool {
    #[cfg(windows)]
    {
        let text = canonical.as_os_str().to_string_lossy();
        let stripped = text
            .strip_prefix(r"\\?\")
            .map(Path::new)
            .unwrap_or(canonical);
        stripped == supplied
    }
    #[cfg(not(windows))]
    {
        canonical == supplied
    }
}

/// The direct child name must be exactly the fixture prefix plus six
/// alphanumeric characters, as `mktemp -d` produces.
fn smoke_child(name: &OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    let Some(suffix) = text.strip_prefix(SMOKE_PREFIX) else {
        return false;
    };
    suffix.len() == SMOKE_SUFFIX_LEN && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn refused(message: &'static str) -> Issue {
    Issue::new(ErrorCode::UnsafePath, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[cfg(windows)]
    const RUNNER: &str = "X:/runner";
    #[cfg(not(windows))]
    const RUNNER: &str = "/runner";

    fn fixture_root() -> String {
        format!("{RUNNER}/alloto-installed-smoke-Ab12cd")
    }

    // The macOS layout is spelled with POSIX absolute paths. A Windows host
    // cannot present one: a drive path carries a prefix the macOS branch
    // refuses, and `\runner` is rooted but not absolute. These fixtures and the
    // assertions that consume them therefore compile only on a host that can
    // represent the macOS layout. The Windows layout and its local-drive
    // refusal rules below still run on every host.
    #[cfg(not(windows))]
    fn valid() -> BTreeMap<String, OsString> {
        let root = fixture_root();
        BTreeMap::from([
            ("RUNNER_TEMP".to_owned(), OsString::from(RUNNER)),
            ("HOME".to_owned(), OsString::from(format!("{root}/home"))),
            (
                "CFFIXED_USER_HOME".to_owned(),
                OsString::from(format!("{root}/home")),
            ),
            ("TMPDIR".to_owned(), OsString::from(format!("{root}/tmp/"))),
            (
                "XDG_CONFIG_HOME".to_owned(),
                OsString::from(format!("{root}/app-state/config")),
            ),
            (
                "XDG_CACHE_HOME".to_owned(),
                OsString::from(format!("{root}/app-state/cache")),
            ),
            (
                "XDG_DATA_HOME".to_owned(),
                OsString::from(format!("{root}/app-state/data")),
            ),
            (
                "XDG_STATE_HOME".to_owned(),
                OsString::from(format!("{root}/app-state/state")),
            ),
        ])
    }

    #[cfg(not(windows))]
    fn layout(map: &BTreeMap<String, OsString>) -> Result<HostedRoot, Issue> {
        HostedRoot::from_env(Platform::MacOs, &mut |name| map.get(name).cloned())
    }

    fn with(
        map: &BTreeMap<String, OsString>,
        name: &str,
        value: &str,
    ) -> BTreeMap<String, OsString> {
        let mut copy = map.clone();
        copy.insert(name.to_owned(), OsString::from(value));
        copy
    }

    fn without(map: &BTreeMap<String, OsString>, name: &str) -> BTreeMap<String, OsString> {
        let mut copy = map.clone();
        copy.remove(name);
        copy
    }

    #[cfg(not(windows))]
    #[test]
    fn accepts_the_exact_installed_smoke_layout() {
        let root = layout(&valid()).expect("the fixture layout is valid");
        let expected = PathBuf::from(fixture_root());
        assert_eq!(root.root(), expected);
        assert_eq!(root.home(), expected.join("home"));
        assert_eq!(root.temp(), expected.join("tmp"));
        assert_eq!(root.app_state(), expected.join("app-state"));
        assert_eq!(
            root.core_state(),
            expected.join("home/Library/Application Support/Alloto/desktop")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn accepts_an_optional_trailing_slash_on_tmpdir() {
        let root = fixture_root();
        let map = with(&valid(), "TMPDIR", &format!("{root}/tmp"));
        assert!(layout(&map).is_ok());
        let map = with(&valid(), "TMPDIR", &format!("{root}/tmp/"));
        assert!(layout(&map).is_ok());
    }

    #[cfg(not(windows))]
    #[test]
    fn refuses_any_client_directory_override() {
        for name in [
            "QWEN_HOME",
            "COPILOT_HOME",
            "COPILOT_PROVIDERS_CONFIG",
            "KIMI_CODE_HOME",
            "GROK_HOME",
        ] {
            assert!(CLIENT_OVERRIDES.contains(&name), "{name}");
        }
        for name in [
            "HERMES_HOME",
            "GOOSE_PATH_ROOT",
            "OMP_PROFILE",
            "PI_PROFILE",
            "PI_CONFIG_DIR",
        ] {
            assert!(CLIENT_OVERRIDES.contains(&name), "{name}");
        }
        for name in CLIENT_OVERRIDES {
            assert_eq!(
                layout(&with(&valid(), name, &format!("{RUNNER}/elsewhere")))
                    .expect_err("absolute override is refused")
                    .code,
                ErrorCode::UnsafePath
            );
            assert_eq!(
                layout(&with(&valid(), name, ""))
                    .expect_err("an empty override is still supplied")
                    .code,
                ErrorCode::UnsafePath
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn refuses_missing_relative_or_traversing_paths() {
        for name in [
            "RUNNER_TEMP",
            "HOME",
            "CFFIXED_USER_HOME",
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
        ] {
            assert!(
                layout(&without(&valid(), name)).is_err(),
                "{name} must be required"
            );
        }
        let root = fixture_root();
        for (name, value) in [
            ("RUNNER_TEMP", "runner"),
            ("RUNNER_TEMP", &format!("{RUNNER}/../elsewhere")),
            ("HOME", &format!("{root}/home/../home")),
        ] {
            let map = with(&valid(), name, value);
            assert!(layout(&map).is_err(), "{name}={value:?} must be refused");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn refuses_a_home_outside_the_smoke_child() {
        let root = fixture_root();
        for home in [
            format!("{root}/elsewhere"),
            format!("{RUNNER}/web/alloto-installed-smoke-Ab12cd/home"),
            root,
            format!("{RUNNER}/alloto-installed-smoke-short/home"),
            format!("{RUNNER}/alloto-installed-smoke-Ab12c!/home"),
            format!("{RUNNER}/other-Ab12cd/home"),
        ] {
            let map = with(&valid(), "HOME", &home);
            let map = with(&map, "CFFIXED_USER_HOME", &home);
            assert!(layout(&map).is_err(), "HOME={home:?} must be refused");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn refuses_mismatched_or_redirected_roots() {
        let root = fixture_root();
        let map = with(
            &valid(),
            "CFFIXED_USER_HOME",
            &format!("{RUNNER}/other/home"),
        );
        assert!(layout(&map).is_err(), "the two home names must match");

        let map = with(&valid(), "TMPDIR", &format!("{root}/not-tmp"));
        assert!(layout(&map).is_err(), "TMPDIR must be $R/tmp");

        for (name, value) in [
            ("XDG_CONFIG_HOME", format!("{root}/app-state/other")),
            ("XDG_CACHE_HOME", format!("{root}/elsewhere/cache")),
            ("XDG_DATA_HOME", format!("{RUNNER}/elsewhere/data")),
            ("XDG_STATE_HOME", format!("{root}/app-state/state/..")),
        ] {
            let map = with(&valid(), name, &value);
            assert!(layout(&map).is_err(), "{name} must stay in app-state");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn manual_root_argument_needs_an_exact_canonical_path() {
        // `.`/`..` and relative values are refused before the environment or
        // filesystem proof runs, so a bad argument cannot reach a store.
        for refused in [
            Path::new("alloto-installed-smoke-Ab12cd"),
            Path::new("../alloto-installed-smoke-Ab12cd"),
            Path::new("/runner/other/../alloto-installed-smoke-Ab12cd"),
        ] {
            assert_eq!(
                exact_root_argument(refused)
                    .expect_err("a non-exact root argument is refused")
                    .code,
                ErrorCode::UnsafePath,
                "{refused:?} must be refused"
            );
        }
        let scratch = tempfile::tempdir().expect("private scratch directory");
        let parent = scratch
            .path()
            .canonicalize()
            .expect("canonical scratch directory");
        let canonical = parent.join("home");
        std::fs::create_dir(&canonical).expect("create synthetic directory");
        assert_eq!(
            exact_root_argument(&canonical).expect("a canonical directory is accepted"),
            canonical
        );

        // These spellings exist and canonicalize to `canonical`, but they are
        // not the exact raw OsStr path. `Path` equality would treat them as
        // equal (it normalizes `.` and repeated/trailing slashes), so the
        // raw-byte comparison is what refuses them.
        let dotted = parent.join("./home");
        let mut trailing = canonical.as_os_str().to_os_string();
        trailing.push("/");
        let mut repeated = parent.as_os_str().to_os_string();
        repeated.push("//home");
        for variant in [dotted, PathBuf::from(trailing), PathBuf::from(repeated)] {
            assert_ne!(variant.as_os_str(), canonical.as_os_str());
            assert_eq!(variant.canonicalize().expect("resolves"), canonical);
            assert_eq!(
                exact_root_argument(&variant)
                    .expect_err("a non-raw-canonical spelling is refused")
                    .code,
                ErrorCode::UnsafePath,
                "{variant:?} must be refused even though it resolves to the same directory"
            );
        }
    }

    #[test]
    fn refuses_platforms_without_a_validated_hosted_layout() {
        // The effective platform is what the Core will actually use. Linux has
        // no hosted layout and fails closed before reading a marker. A Windows
        // layout is refused when its process profile marker is missing.
        assert_eq!(
            HostedRoot::from_env(Platform::Linux, &mut |_| None)
                .expect_err("Linux has no hosted layout")
                .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            windows_layout(&without(&windows_valid(), "USERPROFILE"))
                .expect_err("the Windows process profile is required")
                .code,
            ErrorCode::UnsafePath
        );
    }

    fn windows_valid() -> BTreeMap<String, OsString> {
        let root = fixture_root();
        let home = format!("{root}/home");
        BTreeMap::from([
            ("RUNNER_TEMP".to_owned(), OsString::from(RUNNER)),
            ("USERPROFILE".to_owned(), OsString::from(home.clone())),
            ("HOME".to_owned(), OsString::from(home.clone())),
            (
                "LOCALAPPDATA".to_owned(),
                OsString::from(format!("{home}/AppData/Local")),
            ),
            (
                "APPDATA".to_owned(),
                OsString::from(format!("{home}/AppData/Roaming")),
            ),
            ("TEMP".to_owned(), OsString::from(format!("{root}/tmp"))),
            ("TMP".to_owned(), OsString::from(format!("{root}/tmp"))),
        ])
    }

    fn windows_layout(map: &BTreeMap<String, OsString>) -> Result<HostedRoot, Issue> {
        HostedRoot::from_env(Platform::Windows, &mut |name| map.get(name).cloned())
    }

    #[test]
    fn accepts_the_exact_windows_hosted_profile_layout() {
        let root = windows_layout(&windows_valid()).expect("the Windows fixture layout is valid");
        let expected = PathBuf::from(fixture_root());
        assert_eq!(root.platform(), Platform::Windows);
        assert_eq!(root.root(), expected);
        assert_eq!(root.home(), expected.join("home"));
        assert_eq!(root.temp(), expected.join("tmp"));
        assert_eq!(root.app_state(), expected.join("home").join("AppData"));
        assert_eq!(
            root.core_state(),
            expected
                .join("home")
                .join("AppData")
                .join("Local")
                .join("Alloto")
                .join("desktop"),
            "the Windows Core state never resolves through Known Folders"
        );

        // HOME is optional on Windows but must match USERPROFILE when present.
        let without_home = without(&windows_valid(), "HOME");
        assert!(windows_layout(&without_home).is_ok());
        // TMP is optional but must match TEMP when present.
        let without_tmp = without(&windows_valid(), "TMP");
        assert!(windows_layout(&without_tmp).is_ok());
    }

    #[test]
    fn only_a_local_drive_prefix_is_accepted_as_caller_input() {
        use std::path::Prefix;
        assert!(is_local_disk_prefix(Prefix::Disk(b'C')));
        for prefix in [
            Prefix::UNC(OsStr::new("server"), OsStr::new("share")),
            Prefix::Verbatim(OsStr::new(r"\\?\C:\x")),
            Prefix::VerbatimDisk(b'C'),
            Prefix::DeviceNS(OsStr::new(r".\DISK")),
        ] {
            assert!(!is_local_disk_prefix(prefix), "{prefix:?} is not local");
        }
    }

    #[test]
    fn refuses_nonlocal_runner_and_marker_spellings_before_any_io() {
        // These are inert strings: `from_env` rejects them before any
        // canonicalize, open, or network lookup. On Windows a UNC share or a
        // device namespace is absolute but must still be refused.
        for value in [r"\\server\share", r"\\?\C:\runner", r"\\.\DISK"] {
            for name in ["RUNNER_TEMP", "USERPROFILE", "LOCALAPPDATA", "TEMP"] {
                let map = with(&windows_valid(), name, value);
                assert!(
                    windows_layout(&map).is_err(),
                    "{name}={value:?} must be refused"
                );
            }
        }
    }

    #[test]
    fn refuses_a_windows_marker_outside_the_synthetic_profile() {
        let root = fixture_root();
        let home = format!("{root}/home");
        for (name, value) in [
            ("LOCALAPPDATA", format!("{RUNNER}/elsewhere/Local")),
            ("LOCALAPPDATA", format!("{home}/AppData/Roaming")),
            ("APPDATA", format!("{RUNNER}/elsewhere/Roaming")),
            ("TEMP", format!("{root}/not-tmp")),
            ("TMP", format!("{RUNNER}/elsewhere/tmp")),
            ("USERPROFILE", format!("{RUNNER}/elsewhere/home")),
            ("HOME", format!("{RUNNER}/elsewhere/home")),
        ] {
            let map = with(&windows_valid(), name, &value);
            assert!(
                windows_layout(&map).is_err(),
                "{name}={value:?} must be refused"
            );
        }
        for name in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP"] {
            assert!(
                windows_layout(&without(&windows_valid(), name)).is_err(),
                "{name} must be required on Windows"
            );
        }
    }

    /// The ordinary local spelling of a canonical fixture path. On Windows
    /// `canonicalize` returns a verbatim `\\?\` path, which is never valid
    /// caller input; the guard accepts the local-drive spelling and strips that
    /// same prefix when it compares the canonical proof.
    fn caller_spelling(path: &Path) -> OsString {
        #[cfg(windows)]
        {
            let text = path.as_os_str().to_string_lossy();
            if let Some(local) = text.strip_prefix(r"\\?\") {
                return OsString::from(local);
            }
        }
        path.as_os_str().to_os_string()
    }

    /// An inert Windows-shaped hosted fixture under a private temporary
    /// directory. Only `prove` is exercised; no client, store, or stdin path is
    /// touched. Every directory is created by the product's existing private
    /// directory primitive, so the fixture carries the real platform ACLs.
    fn windows_proof_fixture() -> (tempfile::TempDir, HostedRoot) {
        let scratch = tempfile::tempdir().expect("private scratch directory");
        let runner = scratch
            .path()
            .canonicalize()
            .expect("canonical scratch directory");
        let runner = PathBuf::from(caller_spelling(&runner));
        let root = runner.join(format!("{SMOKE_PREFIX}Ab12cd"));
        let home = root.join("home");
        let temp = root.join("tmp");
        let app_data = home.join("AppData");
        let local = app_data.join("Local");
        let roaming = app_data.join("Roaming");
        for path in [&root, &home, &temp, &app_data, &local, &roaming] {
            super::super::fsops::ensure_private_dirs(path)
                .expect("create the private hosted fixture directory");
        }
        let map = BTreeMap::from([
            ("RUNNER_TEMP".to_owned(), caller_spelling(&runner)),
            ("USERPROFILE".to_owned(), home.clone().into_os_string()),
            ("HOME".to_owned(), home.clone().into_os_string()),
            ("LOCALAPPDATA".to_owned(), local.into_os_string()),
            ("APPDATA".to_owned(), roaming.into_os_string()),
            ("TEMP".to_owned(), temp.clone().into_os_string()),
            ("TMP".to_owned(), temp.into_os_string()),
        ]);
        let hosted = windows_layout(&map).expect("the Windows fixture layout is valid");
        (scratch, hosted)
    }

    #[cfg(unix)]
    fn owner_only(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("set the fixture directory owner-only");
    }

    #[test]
    fn windows_hosted_proof_requires_the_local_and_roaming_appdata_children() {
        let (_scratch, hosted) = windows_proof_fixture();
        hosted
            .prove()
            .expect("the complete Windows fixture is proven");

        let app_data = hosted.app_state().to_path_buf();
        for child in WINDOWS_APPDATA_CHILDREN {
            let path = app_data.join(child);
            std::fs::remove_dir(&path).expect("remove the AppData child");
            assert!(
                hosted.prove().is_err(),
                "a missing AppData/{child} child must fail the hosted proof"
            );
            super::super::fsops::ensure_private_dirs(&path)
                .expect("recreate the private AppData child");
            hosted
                .prove()
                .expect("the restored Windows fixture is proven");
        }
    }

    #[cfg(unix)]
    #[test]
    fn windows_hosted_proof_refuses_a_foreign_writable_or_linked_appdata_child() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let (_scratch, hosted) = windows_proof_fixture();
        let local = hosted.app_state().join("Local");

        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o777))
            .expect("make the Local child foreign-writable");
        assert!(
            hosted.prove().is_err(),
            "a group/other-writable AppData child must fail the hosted proof"
        );
        owner_only(&local);
        hosted.prove().expect("the owner-only child is proven");

        std::fs::remove_dir(&local).expect("remove the Local child");
        let roaming = hosted.app_state().join("Roaming");
        symlink(&roaming, &local).expect("link the Local child");
        assert!(
            hosted.prove().is_err(),
            "a linked AppData child must fail the hosted proof"
        );
    }

    #[test]
    fn hosted_valid_windows_root_proves_its_complete_layout() {
        // A complete Windows hosted root proves; a missing or shadowed child
        // fails closed elsewhere.
        let (_scratch, hosted) = windows_proof_fixture();
        hosted
            .prove()
            .expect("a complete Windows hosted root proves");
        assert_eq!(hosted.platform(), Platform::Windows);
        assert_eq!(hosted.home(), hosted.root().join("home"));
        assert_eq!(hosted.temp(), hosted.root().join("tmp"));
    }

    #[cfg(unix)]
    #[test]
    fn windows_hosted_proof_refuses_a_shadow_path_outside_the_root() {
        use std::os::unix::fs::symlink;

        let (scratch, hosted) = windows_proof_fixture();
        // A path spelled under the hosted root that resolves to an outside
        // directory through a link (shadow path) must fail the proof.
        let runner = scratch
            .path()
            .canonicalize()
            .expect("canonical scratch directory");
        let outside = runner.join("outside-tmp");
        super::super::fsops::ensure_private_dirs(&outside)
            .expect("create the outside shadow directory");
        let temp = hosted.temp.clone();
        std::fs::remove_dir(&temp).expect("remove the hosted temp directory");
        symlink(&outside, &temp).expect("shadow the hosted temp directory");
        assert!(
            hosted.prove().is_err(),
            "a shadowed hosted path outside the root must fail the proof"
        );
        std::fs::remove_file(&temp).expect("remove the shadow link");
        super::super::fsops::ensure_private_dirs(&temp).expect("restore the hosted temp directory");
        hosted.prove().expect("the restored hosted root is proven");
    }
}
