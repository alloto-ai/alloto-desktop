//! Read-only installation inventory for the thirteen D0 clients.
//!
//! Supported evidence, by platform:
//!
//! * Windows: uninstall registry `DisplayName` values, command shims, VS Code
//!   family extension directories, and WSL2 registration status.
//! * macOS: application bundles directly inside `/Applications` and
//!   `~/Applications`, command shims, and VS Code family extension
//!   directories.
//! * Linux: command shims and VS Code family extension directories.
//!   Native desktop bundles are not detected on Linux.
//!
//! Command shims are looked up in `PATH`, and in the folders where installers
//! usually put them: an app opened from Finder or the Dock gets only the system
//! `PATH`, without `~/.local/bin` or Homebrew. A file Claude Code or Codex
//! creates on its first run also counts, which covers version managers with
//! folders of their own.
//!
//! Every location is fixed by this module; nothing is accepted from the
//! request. Locality is checked before looking up paths. Directory traversal
//! starts at the volume root and opens one ordinary directory at a time,
//! without following links or Windows reparse points.
//!
//! A command is evidence only when it is a regular executable file, or a
//! Unix launcher link whose target can be checked without following directory
//! links or leaving a trusted root. WSL2 evidence is command-only for the CLI
//! clients in scope: a bounded discovery cycle reads the non-starting
//! `wsl.exe -l --running -q` list and probes a distribution at most once only
//! when that fresh successful list names it as running (see [`crate::wsl`]).
//! The window's [`detect`] path uses the nonblocking cached snapshot; the
//! CLI's [`status`] path completes one bounded cycle synchronously so a cold
//! invocation returns actual rows. A stopped or list-failed distribution runs
//! no shell, opens no share and shows only retained GUID-cached client ids;
//! one never probed contributes no rows rather than fabricated evidence.
//! Retained ids are display-only and never authorize writes or a wake.
//!
//! No client is started, no client configuration or credential is read, and
//! nothing is written or sent to a server. The JSON report contains client ids
//! and scope labels, never raw paths or registry labels.
//!
//! `installed: false` means no supported evidence, not a confirmed absence.
//! When a host source cannot be read at all, the clients that depend on it are
//! omitted and the report carries an `error`, so "detection incomplete" is
//! never confused with "not found". WSL2 evidence is reported per distribution:
//! one unreadable distribution omits only its own rows and keeps the healthy
//! scopes.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::CLIENTS;

mod local_fs;
use local_fs::Directory;

/// Version of the JSON report envelope. Matches the D1 `status` contract.
pub const SCHEMA_VERSION: u32 = 1;

/// JSON scope value for the machine itself.
pub const SCOPE_NATIVE: &str = "native";

/// JSON scope value for one WSL2 distribution.
pub fn wsl_scope(distribution: &str) -> String {
    format!("wsl:{distribution}")
}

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

/// Why an install evidence source could not be read.
///
/// The variants are deliberately distinct: a permission problem needs a
/// different next step than an unavailable source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceError {
    /// The location exists but this process may not read it.
    PermissionDenied,
    /// The location exists but could not be read for another reason.
    Unavailable,
}

impl EvidenceError {
    fn from_io(error: &std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            Self::PermissionDenied
        } else {
            Self::Unavailable
        }
    }

    /// The stable error code used in the `status` JSON envelope.
    pub fn code(self) -> ErrorCode {
        match self {
            Self::PermissionDenied => ErrorCode::PermissionDenied,
            Self::Unavailable => ErrorCode::Unavailable,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission denied",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Command and extension evidence found inside one WSL2 distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslEvidence {
    /// Command file names found in the distribution.
    pub path_executables: Vec<String>,
    /// VS Code family extension directory names found in the distribution.
    pub extension_directories: Vec<String>,
}

/// One registered WSL2 distribution and its per-distribution outcome.
///
/// A readable distribution carries its evidence. An unreadable or
/// unclassifiable one carries an error and no rows, while the other
/// distributions in the same run keep their scopes. `name` is known only when
/// the registry name was readable and passed [`valid_distribution_name`]; it is
/// used as a path component and serialized into a scope label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistribution {
    pub name: Option<String>,
    pub evidence: Result<WslEvidence, EvidenceError>,
}

/// Read-only host facts used by the inventory.
///
/// Production uses [`NativeHost`]. Tests supply in-memory or isolated
/// filesystem data. Every method is read-only; implementations must not start
/// a client, read client configuration or credentials, or use the network.
pub trait InstallHost {
    /// Installed-application display names from the Windows uninstall
    /// registry. The strings are compared only and are never used as paths or
    /// serialized.
    fn uninstall_display_names(&self) -> Result<Vec<String>, EvidenceError> {
        Ok(Vec::new())
    }

    /// Names of installed apps: bundle directories found directly inside the
    /// allowed macOS application roots, or the per-user folders Windows keeps
    /// for packaged apps. Only real directories are evidence.
    fn application_bundles(&self) -> Result<Vec<String>, EvidenceError> {
        Ok(Vec::new())
    }

    /// Executable file names found in the allowed `PATH` directories.
    fn path_executables(&self) -> Result<Vec<String>, EvidenceError> {
        Ok(Vec::new())
    }

    /// VS Code family extension directory names.
    fn extension_directories(&self) -> Result<Vec<String>, EvidenceError> {
        Ok(Vec::new())
    }

    /// WSL2 distributions and the install evidence found inside each one.
    fn wsl_distributions(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
        Ok(Vec::new())
    }

    /// WSL2 distributions for a cold, bounded CLI status scan. The default
    /// delegates to [`Self::wsl_distributions`]; [`NativeHost`] completes one
    /// bounded synchronous discovery cycle so a cold `status` returns actual
    /// rows instead of an empty pre-refresh snapshot. The window's
    /// nonblocking [`detect`] path uses [`Self::wsl_distributions`] instead.
    fn wsl_distributions_blocking(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
        self.wsl_distributions()
    }
}

/// A filesystem-backed host with explicit roots.
///
/// [`LocalHost::from_environment`] reads the real environment once. Tests build
/// the same struct from isolated temporary directories, so the traversal rules
/// run against real files without touching user data.
#[derive(Debug, Clone)]
pub struct LocalHost {
    /// The platform whose executable conventions apply.
    pub platform: Platform,
    /// Directories whose real child directories are bundle evidence.
    pub app_roots: Vec<PathBuf>,
    /// `PATH` directories to inspect for the fixed command names.
    pub path_dirs: Vec<PathBuf>,
    /// Directories whose real child directories are extension evidence.
    pub extension_roots: Vec<PathBuf>,
    /// On Unix, evidence directories must lie under one of these roots before
    /// any lookup. A launcher link must stay within its own trusted root.
    pub trusted_roots: Vec<PathBuf>,
    /// The home directory to look for [`FIRST_RUN_FILES`] in.
    pub home: Option<PathBuf>,
}

impl LocalHost {
    /// Build the host from the process environment without probing any paths.
    pub fn from_environment(platform: Platform) -> Self {
        let path_dirs = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        Self::for_user(platform, home_directory(), path_dirs)
    }

    /// Build the host for one home directory and `PATH`, without probing any
    /// paths.
    pub fn for_user(
        platform: Platform,
        home: Option<PathBuf>,
        mut path_dirs: Vec<PathBuf>,
    ) -> Self {
        path_dirs.extend(usual_command_dirs(platform, home.as_deref()));

        let mut app_roots = Vec::new();
        if platform == Platform::MacOs {
            app_roots.push(PathBuf::from("/Applications"));
            if let Some(home) = &home {
                app_roots.push(home.join("Applications"));
            }
        }
        // A packaged Windows app has no uninstall entry. Windows creates this
        // folder with the app and removes it with the app.
        if platform == Platform::Windows
            && let Some(home) = &home
        {
            app_roots.push(home.join("AppData/Local/Packages"));
        }

        let mut extension_roots = Vec::new();
        if let Some(home) = &home {
            for relative in [
                ".vscode/extensions",
                ".vscode-insiders/extensions",
                ".vscode-server/extensions",
                ".cursor/extensions",
                ".windsurf/extensions",
            ] {
                extension_roots.push(home.join(relative));
            }
        }

        #[cfg(windows)]
        let system_roots: [&str; 0] = [];
        #[cfg(not(windows))]
        let system_roots = [
            "/usr",
            "/bin",
            "/sbin",
            "/opt",
            "/Applications",
            "/System/Applications",
        ];
        let trusted_roots = home
            .iter()
            .cloned()
            .chain(system_roots.into_iter().map(PathBuf::from))
            .collect();

        Self {
            platform,
            app_roots,
            path_dirs,
            extension_roots,
            trusted_roots,
            home,
        }
    }

    fn executable_kind(&self) -> ExecutableKind {
        match self.platform {
            Platform::Windows => ExecutableKind::WindowsSuffix,
            Platform::MacOs | Platform::Linux => ExecutableKind::UnixMode,
        }
    }

    fn bundle_names(&self) -> Result<Vec<String>, EvidenceError> {
        let mut bundles = Vec::new();
        for root in &self.app_roots {
            let Some(root) = self.checked_directory(root)? else {
                continue;
            };
            let names = root.real_dir_names()?;
            // The Codex app carries the name of the older chat app, which has
            // no command-line tool inside.
            if names.iter().any(|name| name == "ChatGPT.app")
                && root
                    .below("ChatGPT.app/Contents/Resources/codex-cli")?
                    .is_some()
            {
                bundles.push("Codex.app".to_owned());
            }
            bundles.extend(names);
        }
        Ok(bundles)
    }

    fn command_names(&self) -> Result<Vec<String>, EvidenceError> {
        let mut executables = Vec::new();
        for path in &self.path_dirs {
            let Some(directory) = self.checked_directory(path)? else {
                continue;
            };
            executables.extend(commands_in_dir(
                &directory,
                self.executable_kind(),
                self.trusted_root(path),
            )?);
        }
        let home = self
            .home
            .as_deref()
            .map(|home| self.checked_directory(home));
        if let Some(home) = home.transpose()?.flatten() {
            for (folder, file, command) in FIRST_RUN_FILES {
                let present = if folder.is_empty() {
                    home.command(OsStr::new(file), ExecutableKind::AnyFile, None)?
                } else {
                    home.below(folder)?
                        .map(|folder| {
                            folder.command(OsStr::new(file), ExecutableKind::AnyFile, None)
                        })
                        .transpose()?
                        .unwrap_or(false)
                };
                if present {
                    executables.push((*command).to_owned());
                }
            }
        }
        Ok(executables)
    }

    fn extension_names(&self) -> Result<Vec<String>, EvidenceError> {
        let mut extensions = Vec::new();
        for root in &self.extension_roots {
            let Some(root) = self.checked_directory(root)? else {
                continue;
            };
            extensions.extend(root.real_dir_names()?);
        }
        Ok(extensions)
    }

    fn checked_directory(&self, directory: &Path) -> Result<Option<Directory>, EvidenceError> {
        #[cfg(unix)]
        if self.trusted_root(directory).is_none() {
            return Ok(None);
        }
        Directory::open(directory)
    }

    fn trusted_root(&self, path: &Path) -> Option<&Path> {
        self.trusted_roots
            .iter()
            .filter(|root| root.is_absolute() && path.starts_with(root))
            .max_by_key(|root| root.as_os_str().len())
            .map(PathBuf::as_path)
    }
}

/// A [`LocalHost`] can be used as an [`InstallHost`] directly, which lets
/// tests drive the real traversal rules against isolated directories.
impl InstallHost for LocalHost {
    fn application_bundles(&self) -> Result<Vec<String>, EvidenceError> {
        self.bundle_names()
    }

    fn path_executables(&self) -> Result<Vec<String>, EvidenceError> {
        self.command_names()
    }

    fn extension_directories(&self) -> Result<Vec<String>, EvidenceError> {
        self.extension_names()
    }
}

/// The host facts for the machine this binary is running on.
#[derive(Debug, Clone)]
pub struct NativeHost {
    platform: Platform,
    local: LocalHost,
}

impl NativeHost {
    pub fn new(platform: Platform) -> Self {
        Self {
            platform,
            local: LocalHost::from_environment(platform),
        }
    }
}

impl InstallHost for NativeHost {
    fn uninstall_display_names(&self) -> Result<Vec<String>, EvidenceError> {
        #[cfg(windows)]
        {
            if self.platform == Platform::Windows {
                return windows::uninstall_display_names();
            }
        }
        let _ = self.platform;
        Ok(Vec::new())
    }

    fn application_bundles(&self) -> Result<Vec<String>, EvidenceError> {
        self.local.bundle_names()
    }

    fn path_executables(&self) -> Result<Vec<String>, EvidenceError> {
        self.local.command_names()
    }

    fn extension_directories(&self) -> Result<Vec<String>, EvidenceError> {
        self.local.extension_names()
    }

    fn wsl_distributions(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
        #[cfg(windows)]
        {
            if self.platform != Platform::Windows {
                return Ok(Vec::new());
            }
            NativeHost::wsl_inventory()
        }
        #[cfg(not(windows))]
        {
            let _ = self.platform;
            Ok(Vec::new())
        }
    }

    fn wsl_distributions_blocking(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
        #[cfg(windows)]
        {
            if self.platform != Platform::Windows {
                return Ok(Vec::new());
            }
            NativeHost::wsl_inventory_blocking()
        }
        #[cfg(not(windows))]
        {
            let _ = self.platform;
            Ok(Vec::new())
        }
    }
}

impl NativeHost {
    /// Map the registry's WSL2 entries through the nonblocking WSL discovery
    /// snapshot used by the window. With no usable WSL2 registration, no
    /// `wsl.exe` process is run: the registry itself is the gate. This is
    /// never called by [`is_installed_native`] or [`is_installed`].
    #[cfg(windows)]
    fn wsl_inventory() -> Result<Vec<WslDistribution>, EvidenceError> {
        let registrations = windows::wsl_registrations()?;
        Ok(wsl_inventory_from(registrations, |registered| {
            crate::wsl::production_status(registered).distributions
        }))
    }

    /// Map the registry's WSL2 entries through one bounded synchronous
    /// discovery cycle for a cold CLI status. The window never calls this
    /// flavor. With no usable WSL2 registration, no `wsl.exe` runs.
    #[cfg(windows)]
    fn wsl_inventory_blocking() -> Result<Vec<WslDistribution>, EvidenceError> {
        let registrations = windows::wsl_registrations()?;
        Ok(wsl_inventory_from(registrations, |registered| {
            crate::wsl::production_detect(registered).distributions
        }))
    }
}

/// Turn filtered registry entries into install distributions. The snapshot
/// callback is the only place a non-starting WSL scan can run, and it is
/// called only when at least one usable WSL2 registration exists: zero
/// registrations (or only undetermined entries) means no `wsl.exe` process.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn wsl_inventory_from<F>(
    registrations: Vec<(String, WslRegistration)>,
    snapshot: F,
) -> Vec<WslDistribution>
where
    F: FnOnce(&[crate::wsl::RegisteredDistro]) -> Vec<crate::wsl::WslDistroStatus>,
{
    let mut undetermined = Vec::new();
    let mut registered = Vec::new();
    for (registration, entry) in registrations {
        match entry {
            WslRegistration::Wsl2(name) => {
                match crate::wsl::RegisteredDistro::new(registration, name) {
                    Some(distro) => registered.push(distro),
                    None => undetermined.push(WslDistribution {
                        name: None,
                        evidence: Err(EvidenceError::Unavailable),
                    }),
                }
            }
            WslRegistration::Undetermined { name, error } => {
                undetermined.push(WslDistribution {
                    name: name.filter(|name| valid_distribution_name(name)),
                    evidence: Err(error),
                });
            }
        }
    }
    if registered.is_empty() {
        return undetermined;
    }
    let mut out = undetermined;
    for status in snapshot(&registered) {
        if let Some(distribution) = wsl_distribution_from_status(&status) {
            out.push(distribution);
        }
    }
    out
}

/// Convert a WSL discovery snapshot entry into the install inventory's
/// per-distribution evidence. A distribution the fresh running list names and
/// that was probed in this cycle carries its fresh probe commands (without
/// paths). Stopped, unprobed or unknown-list entries with retained GUID-cached
/// client ids from a successful probe show those ids as display-only command
/// evidence. The cache never authorizes exec, UNC access, a wake or a write.
/// Entries with no live probe or retained ids are omitted instead of producing
/// fabricated or error evidence.
#[cfg_attr(not(windows), allow(dead_code))]
fn wsl_distribution_from_status(status: &crate::wsl::WslDistroStatus) -> Option<WslDistribution> {
    let name = valid_distribution_name(&status.id).then(|| status.id.clone());
    let evidence = if status.state == crate::wsl::WslRunState::Running
        && let Some(probe) = status.live.as_ref()
    {
        // Fresh discovery probe from the current cycle: command names only.
        WslEvidence {
            path_executables: probe.commands.keys().cloned().collect(),
            extension_directories: Vec::new(),
        }
    } else {
        // Stopped, unprobed, failed-probe or unknown-list rows carry only
        // retained ids from a successful prior probe. The UI labels these as
        // last-known rather than a fresh read, and they never permit writes.
        let clients = status.last_known.as_ref()?;
        WslEvidence {
            path_executables: clients
                .iter()
                .filter_map(|client| crate::wsl::primary_command(client).map(str::to_owned))
                .collect(),
            extension_directories: Vec::new(),
        }
    };
    Some(WslDistribution {
        name,
        evidence: Ok(evidence),
    })
}

/// One install row, keyed by the D0 client id and a scope label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientInstall {
    pub client_id: String,
    /// [`SCOPE_NATIVE`] or a [`wsl_scope`] label.
    pub scope: String,
    /// True only when supported evidence was found. False means no supported
    /// evidence, not a confirmed absence.
    pub installed: bool,
}

/// Stable error codes for the JSON envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidConfig,
    PermissionDenied,
    Unavailable,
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

    /// Wrap a detection result in the v1 envelope. Every distinct source
    /// failure keeps its own sentence, and a permission problem wins the
    /// machine-readable code.
    pub fn from_detection(command: impl Into<String>, detection: Detection) -> Self {
        let error = if detection.issues.is_empty() {
            None
        } else {
            let code = if detection
                .issues
                .iter()
                .any(|issue| issue.code == ErrorCode::PermissionDenied)
            {
                ErrorCode::PermissionDenied
            } else {
                detection.issues[0].code
            };
            let message = detection
                .issues
                .iter()
                .map(|issue| issue.message.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            Some(Issue::new(code, message))
        };
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.into(),
            results: detection.rows,
            error,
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

/// The shared detection result for the CLI and the window.
///
/// `rows` contains only clients whose state could be determined. A client that
/// depends on an unreadable source is omitted instead of being reported as
/// `installed: false`, and `issues` explains why. The window layer can render
/// `issues` next to the remaining rows; the CLI folds them into `error`.
#[derive(Debug, Clone)]
pub struct Detection {
    pub rows: Vec<ClientInstall>,
    pub issues: Vec<Issue>,
    /// Whether the ChatGPT app, which has Codex inside, is on this computer.
    /// `None` when that could not be determined.
    pub chatgpt_app: Option<bool>,
}

impl Detection {
    /// True when every applicable source was read.
    pub fn complete(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Which WSL2 discovery flavor an inventory scan uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WslScan {
    /// Nonblocking cached snapshot plus one background cycle; the window
    /// path never waits on `wsl.exe`.
    Snapshot,
    /// One bounded synchronous discovery cycle; a cold CLI `status` finishes
    /// actual detection instead of exiting before a background refresh.
    Blocking,
}

/// Build the install inventory for this machine. Read-only.
///
/// The CLI `status` path uses the bounded synchronous WSL discovery flavor so
/// a cold invocation returns the actual running distributions and their
/// probes within the agreed list/probe timeouts. The window uses
/// [`detect`], which stays nonblocking.
pub fn status() -> Report {
    let platform = Platform::current();
    let host = NativeHost::new(platform);
    let sources = collect_sources(platform, &host, WslScan::Blocking);
    Report::from_detection("status", detect_sources(platform, &sources))
}

/// Build the install inventory from explicit host facts. Used by tests.
pub fn status_with<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Report {
    let sources = collect_sources(platform, host, WslScan::Blocking);
    Report::from_detection("status", detect_sources(platform, &sources))
}

/// Detect install evidence without wrapping it in the CLI envelope.
///
/// This is the window's nonblocking flavor: WSL2 rows come from the cached
/// discovery snapshot and at most one background cycle is started.
pub fn detect<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Detection {
    let sources = collect_sources(platform, host, WslScan::Snapshot);
    detect_sources(platform, &sources)
}

fn detect_sources(platform: Platform, sources: &Sources) -> Detection {
    let (mut rows, mut issues) = native_detection(platform, sources);

    if platform == Platform::Windows
        && let Ok(distributions) = &sources.wsl
    {
        for distribution in distributions {
            let evidence = match &distribution.evidence {
                Ok(evidence) => evidence,
                Err(error) => {
                    // Per-distribution failure: omit only this scope, keep the
                    // healthy distributions, and report the cause distinctly
                    // from an absent distribution.
                    let message = match distribution.name.as_deref() {
                        Some(name) => format!(
                            "WSL2 distribution {name} could not be read ({}); its rows are omitted.",
                            error.reason()
                        ),
                        None => format!(
                            "a registered WSL2 distribution could not be read ({}); its rows are omitted.",
                            error.reason()
                        ),
                    };
                    issues.push(Issue::new(error.code(), message));
                    continue;
                }
            };
            let Some(name) = distribution
                .name
                .as_deref()
                .filter(|name| valid_distribution_name(name))
            else {
                // A readable evidence set without a usable name cannot be
                // represented as a scope; treat it as undetermined.
                issues.push(Issue::new(
                    ErrorCode::Unavailable,
                    "a registered WSL2 distribution had no usable name; its rows are omitted.",
                ));
                continue;
            };
            for client in &CLIENTS {
                if !crate::wsl::is_wsl_scope_client(client.id) {
                    // Desktop apps, VS Code extensions and manual-guide
                    // clients are not WSL2 scopes.
                    continue;
                }
                let names = client_evidence(client.id);
                if names.commands.is_empty() {
                    continue;
                }
                // WSL2 scope evidence is command-only: an executable found in
                // the distribution and not on a Windows drive.
                let installed = commands_match(&evidence.path_executables, names.commands);
                rows.push(row(client.id, &wsl_scope(name), installed));
            }
        }
    }

    // Keep allocation order deterministic for callers that diff reports.
    Detection {
        rows,
        issues,
        chatgpt_app: chatgpt_app(platform, sources),
    }
}

fn native_detection(platform: Platform, sources: &Sources) -> (Vec<ClientInstall>, Vec<Issue>) {
    let mut rows = Vec::new();
    for client in &CLIENTS {
        let names = client_evidence(client.id);
        let classes = classes_for(platform, &names);
        if classes.is_empty() {
            rows.push(row(client.id, SCOPE_NATIVE, false));
            continue;
        }
        let mut installed = false;
        let mut unknown = false;
        for class in &classes {
            match source(sources, *class) {
                Ok(found) => {
                    installed |= matches_found(*class, found, &names);
                }
                Err(_) => unknown = true,
            }
        }
        if installed {
            // One readable source is enough to prove the client is present,
            // even when a second source could not be read.
            rows.push(row(client.id, SCOPE_NATIVE, true));
        } else if unknown {
            // Not determined: do not claim the client is absent.
            continue;
        } else {
            rows.push(row(client.id, SCOPE_NATIVE, false));
        }
    }
    let issues = source_issues(platform, sources);
    (rows, issues)
}

fn chatgpt_app(platform: Platform, sources: &Sources) -> Option<bool> {
    let names = client_evidence("codex");
    let mut all_read = true;
    for class in classes_for(platform, &names) {
        if matches!(class, EvidenceClass::Commands | EvidenceClass::Extensions) {
            continue;
        }
        match source(sources, class) {
            Ok(found) if matches_found(class, found, &names) => return Some(true),
            Ok(_) => {}
            Err(_) => all_read = false,
        }
    }
    all_read.then_some(false)
}

/// One row per registered client for the native scope, plus WSL rows.
pub fn inventory<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Vec<ClientInstall> {
    detect(platform, host).rows
}

/// Whether one registered client has supported native install evidence.
///
/// Returns false when detection was incomplete for that client; use
/// [`detect`] to distinguish "not found" from "not determined". This never
/// queries WSL2, so calling it cannot run `wsl.exe`.
pub fn is_installed<H: InstallHost + ?Sized>(
    platform: Platform,
    host: &H,
    client_id: &str,
) -> bool {
    if !CLIENTS.iter().any(|client| client.id == client_id) {
        return false;
    }
    let sources = collect_native_sources(platform, host);
    let (rows, _) = native_detection(platform, &sources);
    rows.iter()
        .any(|row| row.scope == SCOPE_NATIVE && row.client_id == client_id && row.installed)
}

/// Convenience for the native host: whether `client_id` has supported native
/// evidence. Never scans or starts WSL2.
pub fn is_installed_native(client_id: &str) -> bool {
    let platform = Platform::current();
    is_installed(platform, &NativeHost::new(platform), client_id)
}

/// Whether the native Windows uninstall registry names exactly this display
/// name. Other platforms have no uninstall registry and answer false.
pub(crate) fn native_uninstall_has(label: &str) -> bool {
    #[cfg(windows)]
    {
        windows::uninstall_display_names()
            .map(|names| labels_match(&names, &[label]))
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = label;
        false
    }
}

fn row(client_id: &str, scope: &str, installed: bool) -> ClientInstall {
    ClientInstall {
        client_id: client_id.to_owned(),
        scope: scope.to_owned(),
        installed,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvidenceClass {
    Uninstall,
    Applications,
    Packages,
    Commands,
    Extensions,
}

struct Sources {
    uninstall: Result<Vec<String>, EvidenceError>,
    applications: Result<Vec<String>, EvidenceError>,
    commands: Result<Vec<String>, EvidenceError>,
    extensions: Result<Vec<String>, EvidenceError>,
    wsl: Result<Vec<WslDistribution>, EvidenceError>,
}

fn collect_sources<H: InstallHost + ?Sized>(
    platform: Platform,
    host: &H,
    wsl_scan: WslScan,
) -> Sources {
    // Sources that a platform does not use are never queried, so a platform
    // cannot accidentally depend on another platform's host facts.
    let mut sources = collect_native_sources(platform, host);
    sources.wsl = if platform == Platform::Windows {
        match wsl_scan {
            WslScan::Snapshot => host.wsl_distributions(),
            WslScan::Blocking => host.wsl_distributions_blocking(),
        }
    } else {
        Ok(Vec::new())
    };
    sources
}

/// Native-only sources. `wsl_distributions()` is deliberately never called,
/// so native-only queries cannot run `wsl.exe` or start a distribution.
fn collect_native_sources<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Sources {
    Sources {
        uninstall: if platform == Platform::Windows {
            host.uninstall_display_names()
        } else {
            Ok(Vec::new())
        },
        applications: if platform == Platform::Linux {
            Ok(Vec::new())
        } else {
            host.application_bundles()
        },
        commands: host.path_executables(),
        extensions: host.extension_directories(),
        wsl: Ok(Vec::new()),
    }
}

fn source(sources: &Sources, class: EvidenceClass) -> &Result<Vec<String>, EvidenceError> {
    match class {
        EvidenceClass::Uninstall => &sources.uninstall,
        EvidenceClass::Applications | EvidenceClass::Packages => &sources.applications,
        EvidenceClass::Commands => &sources.commands,
        EvidenceClass::Extensions => &sources.extensions,
    }
}

fn classes_for(platform: Platform, names: &ClientEvidence) -> Vec<EvidenceClass> {
    let mut classes = Vec::new();
    if platform == Platform::Windows && !names.uninstall.is_empty() {
        classes.push(EvidenceClass::Uninstall);
    }
    if platform == Platform::Windows && !names.packages.is_empty() {
        classes.push(EvidenceClass::Packages);
    }
    if platform == Platform::MacOs && !names.applications.is_empty() {
        classes.push(EvidenceClass::Applications);
    }
    if !names.commands.is_empty() {
        classes.push(EvidenceClass::Commands);
    }
    if !names.extensions.is_empty() {
        classes.push(EvidenceClass::Extensions);
    }
    classes
}

fn matches_found(class: EvidenceClass, found: &[String], names: &ClientEvidence) -> bool {
    match class {
        EvidenceClass::Uninstall => labels_match(found, names.uninstall),
        EvidenceClass::Applications => labels_match(found, names.applications),
        EvidenceClass::Packages => labels_match(found, names.packages),
        EvidenceClass::Commands => commands_match(found, names.commands),
        EvidenceClass::Extensions => extensions_match(found, names.extensions),
    }
}

fn source_issues(platform: Platform, sources: &Sources) -> Vec<Issue> {
    let mut issues = Vec::new();
    let mut add = |class: EvidenceClass, location: &str, suffix: &str| {
        let Err(error) = source(sources, class) else {
            return;
        };
        issues.push(Issue::new(
            error.code(),
            format!(
                "{location} could not be read ({}); {suffix}",
                error.reason()
            ),
        ));
    };

    if platform == Platform::Windows {
        add(
            EvidenceClass::Uninstall,
            "the Windows uninstall registry",
            "affected clients are omitted.",
        );
    }
    if platform == Platform::Windows {
        add(
            EvidenceClass::Packages,
            "Windows app packages",
            "affected clients are omitted.",
        );
    }
    if platform == Platform::MacOs {
        add(
            EvidenceClass::Applications,
            "macOS application locations",
            "affected clients are omitted.",
        );
    }
    add(
        EvidenceClass::Commands,
        "command locations on PATH",
        "affected clients are omitted.",
    );
    add(
        EvidenceClass::Extensions,
        "VS Code extension locations",
        "affected clients are omitted.",
    );
    if platform == Platform::Windows
        && let Err(error) = &sources.wsl
    {
        issues.push(Issue::new(
            error.code(),
            format!(
                "WSL2 distributions could not be read ({}); WSL rows are omitted.",
                error.reason()
            ),
        ));
    }

    issues
}

/// Fixed install evidence per client id. These tables are the only names the
/// detector trusts; they are never built from host input.
#[derive(Debug, Clone, Copy, Default)]
struct ClientEvidence {
    uninstall: &'static [&'static str],
    applications: &'static [&'static str],
    /// Package families of apps that Windows installs without an uninstall
    /// entry, for example from the Microsoft Store.
    packages: &'static [&'static str],
    commands: &'static [&'static str],
    extensions: &'static [&'static str],
}

fn client_evidence(client_id: &str) -> ClientEvidence {
    let (uninstall, applications, commands, extensions): (
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    ) = match client_id {
        "claude-code" => (&[], &[], &["claude"], &[]),
        "claude-desktop" => (&["Claude", "Claude Desktop"], &["Claude.app"], &[], &[]),
        "codex" => (&["Codex"], &["Codex.app"], &["codex"], &[]),
        id if id == crate::setup::DSH_CLIENT_ID => (
            &["DeepSeek Harness"],
            &["DeepSeek Harness.app"],
            &["dsh", "DeepSeek Harness"],
            &[],
        ),
        "opencode" => (&["OpenCode"], &["OpenCode.app"], &["opencode"], &[]),
        "kilo-code" => (&[], &[], &["kilo"], &["kilocode.kilo-code"]),
        "cline" => (&[], &[], &["cline"], &["saoudrizwan.claude-dev"]),
        "cursor" => (
            &["Cursor", "Cursor (User)", "Cursor (System)"],
            &["Cursor.app"],
            &[],
            &[],
        ),
        "cherry-studio" => (&["Cherry Studio"], &["Cherry Studio.app"], &[], &[]),
        "openclaw" => (&[], &[], &["openclaw"], &[]),
        "hermes-agent" => (&[], &[], &["hermes"], &[]),
        "codebuddy" => (
            &["CodeBuddy", "Tencent CodeBuddy"],
            &["CodeBuddy.app", "CodeBuddy CN.app"],
            &["codebuddy"],
            &[],
        ),
        "workbuddy" => (
            &["WorkBuddy", "WorkBuddyAI", "WorkBuddy AI"],
            &["WorkBuddy.app", "WorkBuddy AI.app", "WorkBuddyAI.app"],
            &[],
            &[],
        ),
        "pi" => (&[], &[], &["pi"], &[]),
        "qwen-code" => (&[], &[], &["qwen"], &[]),
        "copilot-cli" => (&[], &[], &["copilot"], &[]),
        "antigravity" => (&["Antigravity"], &["Antigravity.app"], &["agy"], &[]),
        "zed" => (&["Zed"], &["Zed.app"], &["zed"], &[]),
        "kimi-code" => (&[], &[], &["kimi"], &[]),
        "grok-build" => (&[], &[], &["grok"], &[]),
        "omp" => (&[], &[], &["omp"], &[]),
        "goose" => (&["Goose"], &["Goose.app"], &["goose"], &[]),
        "openhands" => (
            &["OpenHands Agent Canvas"],
            &["OpenHands Agent Canvas.app"],
            &["agent-canvas"],
            &[],
        ),
        "zoo-code" => (&[], &[], &[], &["ZooCodeOrganization.zoo-code"]),
        "qoder" => (
            &[],
            &[],
            &["qoder", "qodercli", "qodercn", "qoderclicn"],
            &[],
        ),
        "strix" => (&[], &[], &["strix"], &[]),
        // Native ZCode install evidence only: the macOS app bundle, the
        // Windows uninstall label and the `zcode` command. ZCode's own data
        // folder, auth files and runtime config are never inspected.
        "zcode" => (&["ZCode"], &["ZCode.app"], &["zcode"], &[]),
        _ => (&[], &[], &[], &[]),
    };
    let packages: &'static [&'static str] = match client_id {
        "claude-desktop" => &["Claude_pzs8sxrjxfjjc", "AnthropicPBC.Claude_fnn82j28hfe8t"],
        "codex" => &["OpenAI.Codex_2p2nqsd0c76g0"],
        _ => &[],
    };
    ClientEvidence {
        uninstall,
        applications,
        packages,
        commands,
        extensions,
    }
}

/// The only command names the detector looks for. A `PATH` directory is never
/// listed; these fixed names are stat'ed one by one.
const COMMAND_NAMES: &[&str] = &[
    "claude",
    "codex",
    "dsh",
    "DeepSeek Harness",
    "opencode",
    "openclaw",
    "hermes",
    "kilo",
    "cline",
    "codebuddy",
    "pi",
    "qwen",
    "copilot",
    "agy",
    "zed",
    "kimi",
    "grok",
    "omp",
    "goose",
    "agent-canvas",
    "qoder",
    "qodercli",
    "qodercn",
    "qoderclicn",
    "strix",
    "zcode",
];

/// Files a client creates the first time it runs: folder below the home
/// directory, file name, and the command they stand for. Only their presence is
/// checked; they are never opened.
const FIRST_RUN_FILES: &[(&str, &str, &str)] = &[
    ("", ".claude.json", "claude"),
    (".codex", "auth.json", "codex"),
    (".codex", "config.toml", "codex"),
    // Written by the Codex app, which has no command of its own on `PATH`.
    (".codex", ".codex-global-state.json", "codex"),
];

/// Where client installers and package managers put commands, whether or not
/// this process has the folder on its `PATH`.
pub(crate) fn usual_command_dirs(platform: Platform, home: Option<&Path>) -> Vec<PathBuf> {
    let in_home: &[&str] = match platform {
        Platform::Windows => &[".local/bin", ".opencode/bin", ".pi/agent/bin", ".strix/bin"],
        Platform::MacOs | Platform::Linux => &[
            ".local/bin",
            ".claude/local",
            ".opencode/bin",
            ".pi/agent/bin",
            ".strix/bin",
            ".npm-global/bin",
            ".bun/bin",
            ".volta/bin",
            ".asdf/shims",
            ".local/share/mise/shims",
            ".local/share/pnpm",
            "Library/pnpm",
        ],
    };
    let shared: &[&str] = match platform {
        Platform::Windows => &[],
        Platform::MacOs | Platform::Linux => &["/opt/homebrew/bin", "/usr/local/bin"],
    };
    home.into_iter()
        .flat_map(|home| in_home.iter().map(|folder| home.join(folder)))
        .chain(shared.iter().map(PathBuf::from))
        .collect()
}

/// Windows command shims keep their suffix; the matcher strips it.
const COMMAND_SUFFIXES: &[&str] = &[".exe", ".cmd", ".bat", ".ps1"];

fn labels_match(found: &[String], expected: &[&str]) -> bool {
    expected
        .iter()
        .any(|expected| found.iter().any(|name| name.eq_ignore_ascii_case(expected)))
}

fn commands_match(found: &[String], expected: &[&str]) -> bool {
    expected.iter().any(|expected| {
        found
            .iter()
            .any(|name| command_name(name).eq_ignore_ascii_case(expected))
    })
}

fn command_name(file_name: &str) -> &str {
    for suffix in COMMAND_SUFFIXES {
        let split = file_name.len().saturating_sub(suffix.len());
        if let (Some(stem), Some(tail)) = (file_name.get(..split), file_name.get(split..))
            && tail.eq_ignore_ascii_case(suffix)
            && !stem.is_empty()
        {
            return stem;
        }
    }
    file_name
}

fn extensions_match(found: &[String], expected: &[&str]) -> bool {
    expected.iter().any(|expected| {
        found
            .iter()
            .any(|directory| extension_matches(directory, expected))
    })
}

/// A VS Code extension directory is `<publisher>.<name>-<version>`.
fn extension_matches(directory: &str, extension_id: &str) -> bool {
    let Some(prefix) = directory.get(..extension_id.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(extension_id) {
        return false;
    }
    matches!(directory.as_bytes().get(extension_id.len()), Some(b'-'))
        && directory.len() > extension_id.len() + 1
}

/// How a command file must look to count as executable evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutableKind {
    /// Native macOS/Linux: a regular file with any execute bit (following a
    /// verified launcher link).
    UnixMode,
    /// Native Windows: a file with an executable suffix.
    WindowsSuffix,
    /// In the local Linux-filesystem walker, never follow launcher links.
    LinuxName,
    /// Not a command: any regular file, for [`FIRST_RUN_FILES`].
    AnyFile,
}

fn commands_in_dir(
    directory: &Directory,
    kind: ExecutableKind,
    trusted_root: Option<&Path>,
) -> Result<Vec<String>, EvidenceError> {
    let mut names = Vec::new();
    for command in COMMAND_NAMES {
        for candidate in command_candidates(command) {
            if kind == ExecutableKind::WindowsSuffix && !has_executable_suffix(&candidate) {
                continue;
            }
            if directory.command(OsStr::new(&candidate), kind, trusted_root)? {
                names.push(candidate);
            }
        }
    }
    Ok(names)
}

fn has_executable_suffix(candidate: &str) -> bool {
    COMMAND_SUFFIXES.iter().any(|suffix| {
        candidate.len() > suffix.len()
            && candidate
                .get(candidate.len() - suffix.len()..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
    })
}

fn command_candidates(command: &str) -> Vec<String> {
    let mut candidates = Vec::with_capacity(COMMAND_SUFFIXES.len() + 1);
    candidates.push(command.to_owned());
    for suffix in COMMAND_SUFFIXES {
        candidates.push(format!("{command}{suffix}"));
    }
    candidates
}

/// Install evidence in a local directory shaped like a WSL2 filesystem.
/// Only fixed directories and one level of `/home` entries are inspected;
/// UNC roots are not accepted and this never starts a distribution.
///
/// Command evidence is limited to regular files; launcher links are skipped.
pub fn linux_evidence(root: &Path) -> Result<(Vec<String>, Vec<String>), EvidenceError> {
    let root = Directory::open(root)?.ok_or(EvidenceError::Unavailable)?;
    let mut executables = Vec::new();
    let mut extensions = Vec::new();

    let mut homes = Vec::new();
    if let Some(home_root) = root.below("home")? {
        for name in home_root.real_dir_names()? {
            homes.extend(home_root.below(&name)?);
        }
    }
    homes.extend(root.below("root")?);

    for home in &homes {
        for bin in [".local/bin", ".npm-global/bin", ".bun/bin"] {
            if let Some(directory) = home.below(bin)? {
                executables.extend(commands_in_dir(
                    &directory,
                    ExecutableKind::LinuxName,
                    None,
                )?);
            }
        }
        for extensions_dir in [
            ".vscode/extensions",
            ".vscode-server/extensions",
            ".cursor/extensions",
        ] {
            if let Some(directory) = home.below(extensions_dir)? {
                extensions.extend(directory.real_dir_names()?);
            }
        }
    }
    for bin in ["usr/local/bin", "usr/bin"] {
        if let Some(directory) = root.below(bin)? {
            executables.extend(commands_in_dir(
                &directory,
                ExecutableKind::LinuxName,
                None,
            )?);
        }
    }

    Ok((executables, extensions))
}

fn home_directory() -> Option<PathBuf> {
    #[cfg(windows)]
    let variable = "USERPROFILE";
    #[cfg(not(windows))]
    let variable = "HOME";

    let value = std::env::var_os(variable)?;
    if value.is_empty() {
        return None;
    }
    Some(PathBuf::from(value))
}

/// Distribution names are used as a path component and in the JSON scope, so
/// separators, traversal segments and control characters are refused.
pub fn valid_distribution_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.chars().any(char::is_control)
        && !name.chars().any(|character| {
            matches!(
                character,
                '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        })
}

/// One raw `Lxss` registry registration: the subkey GUID, the distribution
/// name, the WSL version value and the registered install `BasePath`.
///
/// The hosted `test-endpoint` WSL fixture proof needs the registration key,
/// the version and the actual install directory together; a probe-only view
/// cannot prove that the unique registration belongs to the disposable fixture
/// workspace. A missing value is `None` and fails that proof closed. Reading
/// the registry never runs `wsl.exe` and never starts a distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslRegistryEntry {
    /// The `Lxss` subkey identity (the registration GUID spelling).
    pub key: String,
    pub name: Option<String>,
    pub version: Option<u32>,
    pub base_path: Option<String>,
}

/// All raw WSL registry registrations, for the hosted fixture proof only.
/// Off Windows there is no such registry and the list is empty.
#[cfg_attr(not(feature = "test-endpoint"), allow(dead_code))]
pub(crate) fn wsl_registry_entries() -> Result<Vec<WslRegistryEntry>, EvidenceError> {
    #[cfg(windows)]
    {
        windows::wsl_registry_entries()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Registry WSL2 registrations used by the explicit action/export paths.
/// Reading the registry never runs `wsl.exe` and never starts a distribution.
///
/// In a compiled `test-endpoint` acceptance build the list is confined to the
/// one authorized hosted fixture registration: with no registration it is
/// empty, and any registry that does not prove the unique named V2 fixture
/// with its local `BasePath` inside the proven fixture workspace yields an
/// unavailable error instead of exposing another distribution.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn wsl_registered_distros() -> Result<Vec<crate::wsl::RegisteredDistro>, EvidenceError> {
    #[cfg(windows)]
    {
        #[cfg(feature = "test-endpoint")]
        {
            let entries = windows::wsl_registry_entries()?;
            if entries.is_empty() {
                return Ok(Vec::new());
            }
            let scope = crate::setup::hosted::wsl_fixture_from_registry(&entries)
                .map_err(|_| EvidenceError::Unavailable)?
                .ok_or(EvidenceError::Unavailable)?;
            let distro = crate::wsl::RegisteredDistro::new(scope.registration_key, scope.distro)
                .ok_or(EvidenceError::Unavailable)?;
            Ok(vec![distro])
        }
        #[cfg(not(feature = "test-endpoint"))]
        {
            let mut out = Vec::new();
            for (guid, entry) in windows::wsl_registrations()? {
                if let WslRegistration::Wsl2(name) = entry
                    && let Some(distro) = crate::wsl::RegisteredDistro::new(guid, name)
                {
                    out.push(distro);
                }
            }
            Ok(out)
        }
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Minimal public preflight for an explicit WSL CLI action, for the setup CLI
/// to call after the target was parsed and before standard input is read, a
/// model list fetched, or any `wsl.exe`/share access happens.
///
/// It applies the shared pure support policy ([`crate::setup::supported`]) and
/// then proves the named distribution's registration only:
///
/// * an ordinary Windows build reads the registry (no `wsl.exe`): the exact
///   name must have exactly one WSL2 registration with a canonical
///   registration GUID;
/// * a compiled `test-endpoint` acceptance build re-proves the hosted root and
///   accepts only the unique registered disposable fixture distribution
///   (fixture name, exact V2 registration GUID, local `BasePath` and install
///   directory inside the proven fixture workspace, expected fixture home);
/// * every other host refuses a WSL target with its structured unsupported
///   error and never falls back to the native profile.
///
/// No key, standard input, network request, distribution shell, share or UNC
/// path is read or opened here, and no distribution is started. The returned
/// error messages are fixed and never echo the distribution name.
pub fn preflight_wsl_target(target: &crate::setup::Target) -> Result<(), crate::setup::Issue> {
    use crate::setup::{ErrorCode, Issue, Scope};
    let Scope::Wsl { distro } = &target.scope else {
        return Err(Issue::new(
            ErrorCode::InvalidConfig,
            "An explicit WSL preflight requires a WSL scope; nothing was changed.",
        ));
    };
    crate::setup::supported(target)?;
    #[cfg(feature = "test-endpoint")]
    {
        crate::setup::hosted::preflight_wsl_fixture(distro)
    }
    #[cfg(all(not(feature = "test-endpoint"), windows))]
    {
        let entries = wsl_registry_entries().map_err(|_| {
            Issue::new(
                ErrorCode::UnsupportedReplace,
                "WSL distributions could not be read on this computer; nothing was changed.",
            )
        })?;
        registry_preflight(&entries, distro)
    }
    #[cfg(all(not(feature = "test-endpoint"), not(windows)))]
    {
        let _ = distro;
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "WSL setup is not available in this build; the native target was not changed.",
        ))
    }
}

/// Pure production registration preflight for one explicit named distribution:
/// exactly one registry entry with that exact name, WSL version 2 and a
/// canonical registration GUID. Duplicate, non-V2 or unreadable registrations
/// fail closed; an unknown name is reported as an invalid selection.
#[cfg_attr(
    any(
        all(not(windows), not(test)),
        all(feature = "test-endpoint", not(test))
    ),
    allow(dead_code)
)]
fn registry_preflight(
    entries: &[WslRegistryEntry],
    distro: &str,
) -> Result<(), crate::setup::Issue> {
    use crate::setup::{ErrorCode, Issue};
    let named: Vec<&WslRegistryEntry> = entries
        .iter()
        .filter(|entry| entry.name.as_deref() == Some(distro))
        .collect();
    let Some(entry) = named.first() else {
        return Err(Issue::new(
            ErrorCode::InvalidConfig,
            "The WSL distribution is not registered on this computer; nothing was changed.",
        ));
    };
    if named.len() != 1
        || entry.version != Some(2)
        || canonical_registration_guid(&entry.key).is_none()
    {
        return Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL distribution registration is not usable; nothing was changed.",
        ));
    }
    Ok(())
}

/// Canonical `8-4-4-4-12` registration GUID spelling (optionally braced,
/// lower-case hex). Anything else is not a usable WSL registration identity.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn canonical_registration_guid(raw: &str) -> Option<String> {
    let body = raw
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(raw);
    let parts: Vec<&str> = body.split('-').collect();
    let lengths = [8usize, 4, 4, 4, 12];
    if parts.len() != lengths.len()
        || parts
            .iter()
            .zip(lengths)
            .any(|(part, len)| part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(body.to_ascii_lowercase())
}

/// One registered WSL distribution after the `Version` filter.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum WslRegistration {
    /// A registered WSL2 distribution with a readable name.
    Wsl2(String),
    /// The name or version could not be read (or the version is not a WSL2
    /// version), so its rows must stay undetermined.
    Undetermined {
        name: Option<String>,
        error: EvidenceError,
    },
}

/// Classify one `Lxss` registry entry. Only version 2 is WSL2; version 1 and
/// any other known version is not WSL2 and is skipped. A name or version that
/// cannot be read is undetermined rather than absent.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn classify_wsl_registration(
    name: Result<String, EvidenceError>,
    version: Result<u32, EvidenceError>,
) -> Option<WslRegistration> {
    match version {
        Ok(2) => match name {
            Ok(name) => Some(WslRegistration::Wsl2(name)),
            Err(error) => Some(WslRegistration::Undetermined { name: None, error }),
        },
        Ok(_) => None,
        Err(error) => Some(WslRegistration::Undetermined {
            name: name.ok(),
            error,
        }),
    }
}

#[cfg(windows)]
mod windows {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY, RegCloseKey,
        RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    };

    use super::{EvidenceError, WslRegistration, classify_wsl_registration};

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    pub(super) fn uninstall_display_names() -> Result<Vec<String>, EvidenceError> {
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
                match unsafe {
                    RegOpenKeyExW(hive, uninstall.as_ptr(), 0, KEY_READ | view, &mut raw)
                } {
                    ERROR_SUCCESS => {}
                    ERROR_FILE_NOT_FOUND => continue,
                    ERROR_ACCESS_DENIED => return Err(EvidenceError::PermissionDenied),
                    _ => return Err(EvidenceError::Unavailable),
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
                    match unsafe {
                        RegGetValueW(
                            key.0,
                            subkey.as_ptr(),
                            display_name.as_ptr(),
                            RRF_RT_REG_SZ | subkey_view,
                            null_mut(),
                            value.as_mut_ptr().cast(),
                            &mut bytes,
                        )
                    } {
                        ERROR_SUCCESS => {}
                        ERROR_FILE_NOT_FOUND => continue,
                        ERROR_ACCESS_DENIED => return Err(EvidenceError::PermissionDenied),
                        _ => continue,
                    }
                    let end = value.iter().position(|&c| c == 0).unwrap_or(value.len());
                    names.push(String::from_utf16_lossy(&value[..end]));
                }
            }
        }
        Ok(names)
    }

    /// Every raw `Lxss` registration with its name, version and install
    /// `BasePath`, read from the same 64-bit HKCU view as the discovery list.
    /// A value that is missing or unreadable is `None` (fail closed for the
    /// fixture proof). Never runs `wsl.exe`.
    pub(super) fn wsl_registry_entries() -> Result<Vec<super::WslRegistryEntry>, EvidenceError> {
        let lxss = wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss");
        let distribution_name = wide("DistributionName");
        let version_name = wide("Version");
        let base_path_name = wide("BasePath");
        let mut raw = null_mut();
        match unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                lxss.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut raw,
            )
        } {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => return Ok(Vec::new()),
            ERROR_ACCESS_DENIED => return Err(EvidenceError::PermissionDenied),
            _ => return Err(EvidenceError::Unavailable),
        }
        let key = Key(raw);
        let mut entries = Vec::new();
        let mut index = 0u32;
        loop {
            let mut subkey = [0u16; 256];
            let mut len = subkey.len() as u32;
            match unsafe {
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
            } {
                ERROR_SUCCESS => {}
                ERROR_NO_MORE_ITEMS => break,
                ERROR_ACCESS_DENIED => return Err(EvidenceError::PermissionDenied),
                _ => return Err(EvidenceError::Unavailable),
            }
            index += 1;
            let key_name = String::from_utf16_lossy(&subkey[..len as usize]);
            let name = read_registry_string(key.0, subkey.as_ptr(), distribution_name.as_ptr())?;
            let version = read_registry_dword(key.0, subkey.as_ptr(), version_name.as_ptr())?;
            let base_path =
                read_registry_string_long(key.0, subkey.as_ptr(), base_path_name.as_ptr())?;
            entries.push(super::WslRegistryEntry {
                key: key_name,
                name,
                version,
                base_path,
            });
        }
        Ok(entries)
    }

    pub(super) fn wsl_registrations() -> Result<Vec<(String, WslRegistration)>, EvidenceError> {
        #[cfg(feature = "test-endpoint")]
        {
            // The acceptance build can only ever see its own unique fixture
            // registration: no registration means no distribution and no
            // `wsl.exe`; any other registry content fails closed instead of
            // exposing a real user distribution to discovery or probes.
            let entries = wsl_registry_entries()?;
            if entries.is_empty() {
                return Ok(Vec::new());
            }
            let scope = crate::setup::hosted::wsl_fixture_from_registry(&entries)
                .map_err(|_| EvidenceError::Unavailable)?
                .ok_or(EvidenceError::Unavailable)?;
            Ok(vec![(
                scope.registration_key,
                WslRegistration::Wsl2(scope.distro),
            )])
        }
        #[cfg(not(feature = "test-endpoint"))]
        {
            wsl_registrations_unfiltered()
        }
    }

    #[cfg_attr(feature = "test-endpoint", allow(dead_code))]
    fn wsl_registrations_unfiltered() -> Result<Vec<(String, WslRegistration)>, EvidenceError> {
        let lxss = wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss");
        let distribution_name = wide("DistributionName");
        let version_name = wide("Version");
        let mut raw = null_mut();
        match unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                lxss.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut raw,
            )
        } {
            ERROR_SUCCESS => {}
            // WSL is not installed: no distributions, not an error.
            ERROR_FILE_NOT_FOUND => return Ok(Vec::new()),
            ERROR_ACCESS_DENIED => return Err(EvidenceError::PermissionDenied),
            _ => return Err(EvidenceError::Unavailable),
        }
        let key = Key(raw);
        let mut registrations = Vec::new();
        let mut index = 0u32;
        loop {
            let mut subkey = [0u16; 256];
            let mut len = subkey.len() as u32;
            match unsafe {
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
            } {
                ERROR_SUCCESS => {}
                ERROR_NO_MORE_ITEMS => break,
                ERROR_ACCESS_DENIED => return Err(EvidenceError::PermissionDenied),
                _ => return Err(EvidenceError::Unavailable),
            }
            index += 1;
            let guid = String::from_utf16_lossy(&subkey[..len as usize]);

            // Read both values independently: one unreadable value leaves the
            // distribution undetermined, while a readable non-2 version means
            // it is not a WSL2 distribution and is filtered out.
            let name = read_registry_string(key.0, subkey.as_ptr(), distribution_name.as_ptr())
                .and_then(|name| name.ok_or(EvidenceError::Unavailable));
            let version = read_registry_dword(key.0, subkey.as_ptr(), version_name.as_ptr())
                .and_then(|version| version.ok_or(EvidenceError::Unavailable));
            if let Some(registration) = classify_wsl_registration(name, version) {
                registrations.push((guid, registration));
            }
        }
        Ok(registrations)
    }

    /// Read one registry string with a buffer large enough for a real
    /// install path; a value that does not fit is treated as unreadable so a
    /// truncated path can never compare equal to the fixture workspace.
    fn read_registry_string_long(
        key: HKEY,
        subkey: *const u16,
        name: *const u16,
    ) -> Result<Option<String>, EvidenceError> {
        const CAPACITY: usize = 8192;
        let mut value = vec![0u16; CAPACITY];
        let mut bytes = (CAPACITY * std::mem::size_of::<u16>()) as u32;
        match unsafe {
            RegGetValueW(
                key,
                subkey,
                name,
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                value.as_mut_ptr().cast(),
                &mut bytes,
            )
        } {
            ERROR_SUCCESS => {
                let end = value.iter().position(|&c| c == 0).unwrap_or(value.len());
                Ok(Some(String::from_utf16_lossy(&value[..end])))
            }
            ERROR_FILE_NOT_FOUND => Ok(None),
            ERROR_ACCESS_DENIED => Err(EvidenceError::PermissionDenied),
            _ => Ok(None),
        }
    }

    fn read_registry_string(
        key: HKEY,
        subkey: *const u16,
        name: *const u16,
    ) -> Result<Option<String>, EvidenceError> {
        let mut value = [0u16; 256];
        let mut bytes = std::mem::size_of_val(&value) as u32;
        match unsafe {
            RegGetValueW(
                key,
                subkey,
                name,
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                value.as_mut_ptr().cast(),
                &mut bytes,
            )
        } {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => return Ok(None),
            ERROR_ACCESS_DENIED => return Err(EvidenceError::PermissionDenied),
            _ => return Err(EvidenceError::Unavailable),
        }
        let end = value.iter().position(|&c| c == 0).unwrap_or(value.len());
        Ok(Some(String::from_utf16_lossy(&value[..end])))
    }

    fn read_registry_dword(
        key: HKEY,
        subkey: *const u16,
        name: *const u16,
    ) -> Result<Option<u32>, EvidenceError> {
        let mut value: u32 = 0;
        let mut bytes = std::mem::size_of_val(&value) as u32;
        match unsafe {
            RegGetValueW(
                key,
                subkey,
                name,
                RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                (&mut value as *mut u32).cast(),
                &mut bytes,
            )
        } {
            ERROR_SUCCESS => Ok(Some(value)),
            ERROR_FILE_NOT_FOUND => Ok(None),
            ERROR_ACCESS_DENIED => Err(EvidenceError::PermissionDenied),
            _ => Err(EvidenceError::Unavailable),
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fixture {
        uninstall: Option<Result<Vec<String>, EvidenceError>>,
        applications: Option<Result<Vec<String>, EvidenceError>>,
        commands: Option<Result<Vec<String>, EvidenceError>>,
        extensions: Option<Result<Vec<String>, EvidenceError>>,
        wsl: Option<Result<Vec<WslDistribution>, EvidenceError>>,
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    impl Fixture {
        fn apps(mut self, items: &[&str]) -> Self {
            self.applications = Some(Ok(strings(items)));
            self
        }

        fn commands(mut self, items: &[&str]) -> Self {
            self.commands = Some(Ok(strings(items)));
            self
        }

        fn extensions(mut self, items: &[&str]) -> Self {
            self.extensions = Some(Ok(strings(items)));
            self
        }

        fn uninstall(mut self, items: &[&str]) -> Self {
            self.uninstall = Some(Ok(strings(items)));
            self
        }

        fn wsl(mut self, distributions: Vec<WslDistribution>) -> Self {
            self.wsl = Some(Ok(distributions));
            self
        }

        fn fail_apps(mut self, error: EvidenceError) -> Self {
            self.applications = Some(Err(error));
            self
        }

        fn fail_commands(mut self, error: EvidenceError) -> Self {
            self.commands = Some(Err(error));
            self
        }

        fn fail_extensions(mut self, error: EvidenceError) -> Self {
            self.extensions = Some(Err(error));
            self
        }

        fn fail_wsl(mut self, error: EvidenceError) -> Self {
            self.wsl = Some(Err(error));
            self
        }
    }

    impl InstallHost for Fixture {
        fn uninstall_display_names(&self) -> Result<Vec<String>, EvidenceError> {
            self.uninstall.clone().unwrap_or_else(|| Ok(Vec::new()))
        }

        fn application_bundles(&self) -> Result<Vec<String>, EvidenceError> {
            self.applications.clone().unwrap_or_else(|| Ok(Vec::new()))
        }

        fn path_executables(&self) -> Result<Vec<String>, EvidenceError> {
            self.commands.clone().unwrap_or_else(|| Ok(Vec::new()))
        }

        fn extension_directories(&self) -> Result<Vec<String>, EvidenceError> {
            self.extensions.clone().unwrap_or_else(|| Ok(Vec::new()))
        }

        fn wsl_distributions(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
            self.wsl.clone().unwrap_or_else(|| Ok(Vec::new()))
        }
    }

    #[test]
    fn non_windows_reports_no_supported_evidence_without_uninstall_lookup() {
        struct NoUninstallLookup;
        impl InstallHost for NoUninstallLookup {
            fn uninstall_display_names(&self) -> Result<Vec<String>, EvidenceError> {
                panic!("the uninstall registry is Windows-only")
            }
        }

        for platform in [Platform::MacOs, Platform::Linux] {
            let report = status_with(platform, &NoUninstallLookup);
            let ids: Vec<&str> = report
                .results
                .iter()
                .map(|row| row.client_id.as_str())
                .collect();
            assert_eq!(ids, CLIENTS.map(|client| client.id));
            assert_eq!(report.results.len(), CLIENTS.len());
            assert!(report.results.iter().all(|row| !row.installed));
            assert!(report.error.is_none());
            assert!(!is_installed(platform, &NoUninstallLookup, "codex"));
            assert_eq!(report.exit_code(), 0);
        }
    }

    /// Codex is in the ChatGPT app and on its own. Only the evidence of an app
    /// says which, and evidence that could not be read says neither.
    #[test]
    fn codex_on_the_command_line_is_not_the_chatgpt_app() {
        let app = |platform, host: &Fixture| detect(platform, host).chatgpt_app;
        let command = || Fixture::default().commands(&["codex"]);

        assert_eq!(app(Platform::MacOs, &command()), Some(false));
        assert_eq!(app(Platform::Windows, &command()), Some(false));
        assert!(is_installed(Platform::MacOs, &command(), "codex"));

        // `application_bundles` names the ChatGPT app with Codex inside this way.
        let both = command().apps(&["Codex.app"]);
        assert_eq!(app(Platform::MacOs, &both), Some(true));
        let both = command().uninstall(&["Codex"]);
        assert_eq!(app(Platform::Windows, &both), Some(true));

        let unread = command().fail_apps(EvidenceError::PermissionDenied);
        assert_eq!(app(Platform::MacOs, &unread), None);
    }

    #[test]
    fn dsh_is_detected_from_its_command_app_bundle_and_windows_uninstall_label() {
        let client = crate::setup::DSH_CLIENT_ID;
        let command = Fixture::default().commands(&["dsh"]);
        assert!(is_installed(Platform::MacOs, &command, client));
        assert!(is_installed(Platform::Linux, &command, client));
        assert!(is_installed(Platform::Windows, &command, client));

        let app = Fixture::default().apps(&["DeepSeek Harness.app"]);
        assert!(is_installed(Platform::MacOs, &app, client));
        assert!(!is_installed(Platform::Windows, &app, client));

        let label = Fixture::default().uninstall(&["DeepSeek Harness"]);
        assert!(is_installed(Platform::Windows, &label, client));
        assert!(!is_installed(Platform::MacOs, &label, client));
        assert!(!is_installed(Platform::MacOs, &Fixture::default(), client));
    }

    #[test]
    fn windows_uses_only_recognized_uninstall_labels_and_preserves_the_json_schema() {
        // These strings are fixture labels, not paths to resolve or inspect.
        let host = Fixture::default().uninstall(&[
            "cUrSoR (uSeR)",
            "Tencent CodeBuddy",
            "WorkBuddy Installer",
            r"\\fixture.invalid\shared\Claude Desktop",
            r"C:Codex",
            "Cline",
            "Zoo Code",
        ]);
        let report = status_with(Platform::Windows, &host);
        assert_eq!(report.exit_code(), 0);
        assert!(is_installed(Platform::Windows, &host, "cursor"));
        assert!(is_installed(Platform::Windows, &host, "codebuddy"));
        assert!(!is_installed(Platform::Windows, &host, "codex"));
        // Cline and Zoo Code are VS Code extensions; a same-named uninstall
        // label is not their extension evidence.
        assert!(!is_installed(Platform::Windows, &host, "cline"));
        assert!(!is_installed(Platform::Windows, &host, "zoo-code"));
        let json = report.to_json().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 3);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["command"], "status");
        let rows = value["results"].as_array().unwrap();
        assert_eq!(rows.len(), CLIENTS.len());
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
    fn macos_application_bundles_detect_desktop_clients() {
        let host = Fixture::default().apps(&[
            "Claude.app",
            "Cursor.app",
            "Cherry Studio.app",
            "CodeBuddy.app",
            "WorkBuddy.app",
            "WorkBuddy AI.app",
            "OpenCode.app",
        ]);
        let report = status_with(Platform::MacOs, &host);
        assert_eq!(report.exit_code(), 0);
        assert!(report.error.is_none());
        for client_id in [
            "claude-desktop",
            "cursor",
            "cherry-studio",
            "codebuddy",
            "workbuddy",
            "opencode",
        ] {
            assert!(
                is_installed(Platform::MacOs, &host, client_id),
                "{client_id}"
            );
        }
        for client_id in ["claude-code", "codex", "cline", "zoo-code", "qoder", "pi"] {
            assert!(
                !is_installed(Platform::MacOs, &host, client_id),
                "{client_id}"
            );
        }
    }

    #[test]
    fn codebuddy_cn_app_bundle_detects_the_same_codebuddy_row_on_macos() {
        let host = Fixture::default().apps(&["CodeBuddy CN.app"]);
        assert!(is_installed(Platform::MacOs, &host, "codebuddy"));
        assert!(!is_installed(Platform::Windows, &host, "codebuddy"));
        let json = status_with(Platform::MacOs, &host).to_json().unwrap();
        assert!(json.contains(r#""client_id":"codebuddy","scope":"native","installed":true"#));
        assert!(!json.contains("CodeBuddy CN.app"));
    }

    #[test]
    fn command_line_path_detects_cli_clients_with_or_without_windows_suffixes() {
        let host = Fixture::default().commands(&[
            "claude",
            "Codex.CMD",
            "opencode.exe",
            "openclaw",
            "hermes",
            "kilo",
            "cline.ps1",
            "codebuddy",
            "pi",
            "not-a-client",
        ]);
        for client_id in [
            "claude-code",
            "codex",
            "opencode",
            "openclaw",
            "hermes-agent",
            "kilo-code",
            "cline",
            "codebuddy",
            "pi",
        ] {
            assert!(
                is_installed(Platform::MacOs, &host, client_id),
                "{client_id}"
            );
        }
        assert!(!is_installed(Platform::MacOs, &host, "cursor"));
        // A suffix is stripped for matching, but the report never echoes it.
        let json = status_with(Platform::MacOs, &host).to_json().unwrap();
        assert!(!json.contains("Codex.CMD"));
        assert!(!json.contains("opencode.exe"));
    }

    #[test]
    fn batch_two_clients_are_detected_from_commands_and_mac_bundles_only() {
        let host = Fixture::default()
            .commands(&["qwen.CMD", "copilot", "agy.exe", "zed", "kimi.ps1", "grok"]);
        for client_id in [
            "qwen-code",
            "copilot-cli",
            "antigravity",
            "zed",
            "kimi-code",
            "grok-build",
        ] {
            assert!(
                is_installed(Platform::MacOs, &host, client_id),
                "{client_id}"
            );
            assert!(
                is_installed(Platform::Windows, &host, client_id),
                "{client_id}"
            );
            assert!(
                is_installed(Platform::Linux, &host, client_id),
                "{client_id}"
            );
        }
        assert!(!is_installed(Platform::MacOs, &host, "cursor"));

        let apps = Fixture::default().apps(&["Antigravity.app", "Zed.app"]);
        for client_id in ["antigravity", "zed"] {
            assert!(
                is_installed(Platform::MacOs, &apps, client_id),
                "{client_id}"
            );
            assert!(
                !is_installed(Platform::Windows, &apps, client_id),
                "{client_id}"
            );
        }
        for client_id in ["qwen-code", "copilot-cli", "kimi-code", "grok-build"] {
            assert!(
                !is_installed(Platform::MacOs, &apps, client_id),
                "{client_id}"
            );
        }
        // A same-named uninstall label is evidence only for the desktop apps.
        let labels =
            Fixture::default().uninstall(&["Qwen Code", "Copilot CLI", "Zed", "Antigravity"]);
        for client_id in ["antigravity", "zed"] {
            assert!(
                is_installed(Platform::Windows, &labels, client_id),
                "{client_id}"
            );
            assert!(
                !is_installed(Platform::MacOs, &labels, client_id),
                "{client_id}"
            );
        }
        for client_id in ["qwen-code", "copilot-cli", "kimi-code", "grok-build"] {
            assert!(
                !is_installed(Platform::Windows, &labels, client_id),
                "{client_id}"
            );
        }
    }

    #[test]
    fn batch_three_clients_are_detected_from_their_commands_and_goose_app_only() {
        let host = Fixture::default().commands(&["omp", "Goose.CMD"]);
        for client_id in ["omp", "goose"] {
            for platform in [Platform::MacOs, Platform::Windows, Platform::Linux] {
                assert!(
                    is_installed(platform, &host, client_id),
                    "{client_id} on {platform:?}"
                );
            }
        }
        assert!(!is_installed(Platform::MacOs, &host, "hermes-agent"));

        let apps = Fixture::default().apps(&["Goose.app"]);
        assert!(is_installed(Platform::MacOs, &apps, "goose"));
        assert!(!is_installed(Platform::MacOs, &apps, "omp"));
        assert!(!is_installed(Platform::Windows, &apps, "goose"));
        assert!(!is_installed(Platform::Linux, &apps, "goose"));

        let labels = Fixture::default().uninstall(&["Goose"]);
        assert!(is_installed(Platform::Windows, &labels, "goose"));
        assert!(!is_installed(Platform::MacOs, &labels, "goose"));
        assert!(!is_installed(Platform::Windows, &labels, "omp"));
    }

    #[test]
    fn batch_four_windows_names_and_qoder_binaries_are_detected() {
        // Electron's productName is the Windows uninstall label for OpenHands
        // Agent Canvas.
        let labels = Fixture::default().uninstall(&["OpenHands Agent Canvas", "Qoder", "Zoo Code"]);
        assert!(is_installed(Platform::Windows, &labels, "openhands"));
        // Qoder and Zoo Code are command/extension evidence only.
        assert!(!is_installed(Platform::Windows, &labels, "qoder"));
        assert!(!is_installed(Platform::Windows, &labels, "zoo-code"));

        let apps = Fixture::default().apps(&["OpenHands Agent Canvas.app"]);
        assert!(is_installed(Platform::MacOs, &apps, "openhands"));
        assert!(!is_installed(Platform::Windows, &apps, "openhands"));
        assert!(!is_installed(Platform::MacOs, &apps, "qoder"));

        let commands = Fixture::default().commands(&[
            "AGENT-CANVAS.exe",
            "qoder",
            "qodercli.cmd",
            "qodercn.EXE",
            "qoderclicn.ps1",
        ]);
        for client in ["openhands", "qoder"] {
            assert!(
                is_installed(Platform::Windows, &commands, client),
                "{client}"
            );
        }
        assert!(!is_installed(Platform::Windows, &commands, "zoo-code"));
        // Roo Code was removed; its old command is not evidence for any client.
        let roo = Fixture::default().commands(&["roo"]);
        for client in ["openhands", "zoo-code", "qoder", "cursor"] {
            assert!(!is_installed(Platform::Windows, &roo, client), "{client}");
        }
    }

    #[test]
    fn zcode_is_detected_from_its_app_bundle_command_and_windows_label_only() {
        let apps = Fixture::default().apps(&["ZCode.app"]);
        assert!(is_installed(Platform::MacOs, &apps, "zcode"));
        assert!(!is_installed(Platform::Windows, &apps, "zcode"));
        assert!(!is_installed(Platform::Linux, &apps, "zcode"));
        let near_apps = Fixture::default().apps(&["ZCode Helper.app", "Codex.app"]);
        assert!(!is_installed(Platform::MacOs, &near_apps, "zcode"));

        let labels = Fixture::default().uninstall(&["ZCode"]);
        assert!(is_installed(Platform::Windows, &labels, "zcode"));
        assert!(!is_installed(Platform::MacOs, &labels, "zcode"));
        assert!(!is_installed(Platform::Linux, &labels, "zcode"));
        let near_labels = Fixture::default().uninstall(&["ZCode Updater", "ZCode Helper"]);
        assert!(!is_installed(Platform::Windows, &near_labels, "zcode"));
        // A same-named uninstall label is not command evidence.
        assert!(!is_installed(Platform::Windows, &labels, "cursor"));

        let commands = Fixture::default().commands(&["zcode", "ZCode.CMD"]);
        for platform in [Platform::MacOs, Platform::Windows, Platform::Linux] {
            assert!(is_installed(platform, &commands, "zcode"), "{platform:?}");
        }
        let near_commands = Fixture::default().commands(&["zcode-helper", "zcode2"]);
        assert!(!is_installed(Platform::MacOs, &near_commands, "zcode"));

        let json = status_with(Platform::Windows, &labels).to_json().unwrap();
        assert!(json.contains(r#""client_id":"zcode","scope":"native","installed":true"#));
        assert!(!json.contains("ZCode"));
    }

    #[test]
    fn cline_and_zoo_code_extensions_match_id_and_version_only() {
        let host = Fixture::default().extensions(&[
            "saoudrizwan.claude-dev-3.2.1",
            "ZooCodeOrganization.zoo-code-3.104.1",
            "kilocode.kilo-code-4.1.0",
            // Missing version, near-miss publisher and extension name.
            "saoudrizwan.claude-dev",
            "saoudrizwan.claude-devx-1.0.0",
            "someone.saoudrizwan.claude-dev-1.0.0",
            "ZooCodeOrganization.zoo-code-",
            "ZooCodeOrganization.zoo-codex-3.104.1",
            "RooCodeOrganization.roo-code-3.54.0",
        ]);
        assert!(is_installed(Platform::MacOs, &host, "cline"));
        assert!(is_installed(Platform::MacOs, &host, "zoo-code"));
        assert!(is_installed(Platform::MacOs, &host, "kilo-code"));
        assert!(!is_installed(Platform::MacOs, &host, "cursor"));
        // Roo Code was removed from the registry; a leftover extension is not
        // reported as any current client.
        assert!(!is_installed(Platform::MacOs, &host, "roo-code"));
        assert_eq!(status_with(Platform::MacOs, &host).exit_code(), 0);
    }

    #[test]
    fn platform_gating_never_uses_another_platforms_sources() {
        let host = Fixture::default()
            .apps(&["Cursor.app", "Claude.app"])
            .uninstall(&["Cursor"])
            .commands(&["codex"])
            .extensions(&["saoudrizwan.claude-dev-1.0.0"]);

        assert!(is_installed(Platform::MacOs, &host, "cursor"));
        assert!(!is_installed(Platform::Linux, &host, "cursor"));
        assert!(!is_installed(Platform::Linux, &host, "claude-desktop"));
        assert!(is_installed(Platform::Linux, &host, "codex"));
        assert!(is_installed(Platform::Linux, &host, "cline"));

        let windows = Fixture::default().apps(&["Cursor.app"]);
        assert!(!is_installed(Platform::Windows, &windows, "cursor"));
    }

    #[test]
    fn permission_denied_is_reported_instead_of_claiming_not_found() {
        let host = Fixture::default().fail_apps(EvidenceError::PermissionDenied);
        let report = status_with(Platform::MacOs, &host);
        assert_eq!(report.exit_code(), 1);
        let error = report
            .error
            .as_ref()
            .expect("detection is incomplete")
            .clone();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.message.contains("permission denied"), "{error:?}");

        let json = report.to_json().unwrap();
        for client_id in [
            "claude-desktop",
            "cursor",
            "cherry-studio",
            "codebuddy",
            "workbuddy",
            "codex",
            "opencode",
        ] {
            assert!(
                !json.contains(&format!("\"client_id\":\"{client_id}\"")),
                "undetermined client {client_id} must be omitted"
            );
        }
        // Clients that do not depend on application bundles are still present.
        assert!(json.contains("\"client_id\":\"claude-code\""));
        assert!(json.contains("\"client_id\":\"kilo-code\""));
        assert!(!json.contains("fixture"));
    }

    #[test]
    fn unavailable_is_distinct_from_permission_denied_and_names_its_source() {
        let host = Fixture::default().fail_commands(EvidenceError::Unavailable);
        let report = status_with(Platform::MacOs, &host);
        let error = report
            .error
            .as_ref()
            .expect("detection is incomplete")
            .clone();
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert!(
            error.message.contains("command locations on PATH"),
            "{}",
            error.message
        );
        assert!(error.message.contains("unavailable"));
        let json = report.to_json().unwrap();
        assert!(!json.contains("\"client_id\":\"codex\""));
        assert!(json.contains("\"client_id\":\"cursor\""));

        let both = Fixture::default()
            .fail_apps(EvidenceError::PermissionDenied)
            .fail_extensions(EvidenceError::Unavailable);
        let report = status_with(Platform::MacOs, &both);
        let error = report
            .error
            .as_ref()
            .expect("detection is incomplete")
            .clone();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.message.contains("permission denied"));
        assert!(error.message.contains("VS Code extension locations"));
    }

    #[test]
    fn wsl_distributions_get_their_own_scopes_and_keep_native_rows() {
        let host = Fixture::default().commands(&["claude", "codex"]).wsl(vec![
            WslDistribution {
                name: Some("Ubuntu-22.04".to_owned()),
                evidence: Ok(WslEvidence {
                    path_executables: strings(&["claude", "codex"]),
                    extension_directories: strings(&["saoudrizwan.claude-dev-3.2.1"]),
                }),
            },
            WslDistribution {
                name: Some("Debian".to_owned()),
                evidence: Ok(WslEvidence {
                    path_executables: strings(&["claude"]),
                    extension_directories: Vec::new(),
                }),
            },
        ]);
        let detection = detect(Platform::Windows, &host);
        assert!(detection.issues.is_empty());
        let native = detection
            .rows
            .iter()
            .filter(|row| row.scope == SCOPE_NATIVE)
            .count();
        assert_eq!(native, CLIENTS.len());
        let wsl_rows: Vec<&ClientInstall> = detection
            .rows
            .iter()
            .filter(|row| row.scope != SCOPE_NATIVE)
            .collect();
        let wsl_clients = CLIENTS
            .iter()
            .filter(|client| crate::wsl::is_wsl_scope_client(client.id))
            .count();
        assert_eq!(
            wsl_clients, 16,
            "15 writable CLI clients plus detect-only dsh"
        );
        assert_eq!(wsl_rows.len(), wsl_clients * 2);
        assert!(
            wsl_rows
                .iter()
                .all(|row| row.scope == "wsl:Ubuntu-22.04" || row.scope == "wsl:Debian")
        );
        let rows_for = |client_id: &str, scope: &str| {
            detection
                .rows
                .iter()
                .find(|row| row.client_id == client_id && row.scope == scope)
                .unwrap_or_else(|| panic!("missing {client_id} in {scope}"))
                .installed
        };
        // The same tool on the machine and in two distributions is three rows.
        assert!(rows_for("claude-code", SCOPE_NATIVE));
        assert!(rows_for("claude-code", "wsl:Ubuntu-22.04"));
        assert!(rows_for("claude-code", "wsl:Debian"));
        assert!(rows_for("codex", SCOPE_NATIVE));
        assert!(rows_for("codex", "wsl:Ubuntu-22.04"));
        assert!(!rows_for("codex", "wsl:Debian"));
        // WSL2 scope evidence is command-only for CLI clients: a VS Code
        // extension inside the distribution is not a WSL row.
        assert!(
            !detection
                .rows
                .iter()
                .any(|row| row.client_id == "cline" && row.scope != SCOPE_NATIVE)
        );

        let json = status_with(Platform::Windows, &host).to_json().unwrap();
        assert!(json.contains("wsl:Ubuntu-22.04"));
        assert!(!json.contains("wsl.localhost"));
        assert!(!json.contains("\\\\wsl"));
    }

    #[test]
    fn wsl_enumeration_failure_is_incomplete_not_absent() {
        let host = Fixture::default().fail_wsl(EvidenceError::Unavailable);
        let detection = detect(Platform::Windows, &host);
        assert!(!detection.complete());
        assert_eq!(detection.rows.len(), CLIENTS.len());
        assert!(detection.rows.iter().all(|row| row.scope == SCOPE_NATIVE));
        let report = status_with(Platform::Windows, &host);
        let error = report
            .error
            .as_ref()
            .expect("detection is incomplete")
            .clone();
        assert!(error.message.contains("WSL2 distributions"));
    }

    #[test]
    fn one_unreadable_wsl_distribution_keeps_healthy_scopes_and_marks_the_failure() {
        let host = Fixture::default().wsl(vec![
            WslDistribution {
                name: Some("Ubuntu-22.04".to_owned()),
                evidence: Ok(WslEvidence {
                    path_executables: strings(&["claude"]),
                    extension_directories: Vec::new(),
                }),
            },
            WslDistribution {
                name: Some("Debian".to_owned()),
                evidence: Err(EvidenceError::PermissionDenied),
            },
            WslDistribution {
                name: None,
                evidence: Err(EvidenceError::Unavailable),
            },
        ]);
        let detection = detect(Platform::Windows, &host);
        let wsl_clients = CLIENTS
            .iter()
            .filter(|client| crate::wsl::is_wsl_scope_client(client.id))
            .count();
        assert_eq!(
            detection
                .rows
                .iter()
                .filter(|row| row.scope == "wsl:Ubuntu-22.04")
                .count(),
            wsl_clients
        );
        assert!(detection.rows.iter().all(|row| row.scope != "wsl:Debian"));
        assert!(
            detection
                .rows
                .iter()
                .all(|row| { row.scope == SCOPE_NATIVE || row.scope == "wsl:Ubuntu-22.04" })
        );
        assert_eq!(detection.issues.len(), 2);
        assert!(
            detection
                .issues
                .iter()
                .any(|issue| issue.code == ErrorCode::PermissionDenied
                    && issue.message.contains("Debian"))
        );
        assert!(
            detection
                .issues
                .iter()
                .any(|issue| issue.message.contains("registered WSL2 distribution"))
        );

        let report = status_with(Platform::Windows, &host);
        assert_eq!(report.exit_code(), 1);
        let error = report.error.as_ref().expect("detection is incomplete");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.message.contains("Debian"));
        assert!(error.message.contains("permission denied"));
        // Healthy native and Ubuntu rows survive in the v1 envelope.
        let json = report.to_json().unwrap();
        assert!(json.contains("\"client_id\":\"claude-desktop\""));
        assert!(json.contains("wsl:Ubuntu-22.04"));
        assert!(!json.contains("wsl:Debian"));
    }

    #[test]
    fn only_registered_wsl2_versions_are_detected() {
        assert_eq!(
            classify_wsl_registration(Ok("Ubuntu".to_owned()), Ok(2)),
            Some(WslRegistration::Wsl2("Ubuntu".to_owned()))
        );
        // A known non-WSL2 version is filtered, not undetermined.
        assert_eq!(
            classify_wsl_registration(Ok("Legacy".to_owned()), Ok(1)),
            None
        );
        assert_eq!(
            classify_wsl_registration(Ok("Future".to_owned()), Ok(3)),
            None
        );
        // An unreadable or missing version leaves the distribution unknown.
        assert_eq!(
            classify_wsl_registration(Ok("Ubuntu".to_owned()), Err(EvidenceError::Unavailable)),
            Some(WslRegistration::Undetermined {
                name: Some("Ubuntu".to_owned()),
                error: EvidenceError::Unavailable,
            })
        );
        // An unreadable name for a WSL2 entry is unknown too.
        assert_eq!(
            classify_wsl_registration(Err(EvidenceError::PermissionDenied), Ok(2)),
            Some(WslRegistration::Undetermined {
                name: None,
                error: EvidenceError::PermissionDenied,
            })
        );
    }

    #[test]
    fn windows_uninstall_failure_keeps_healthy_path_and_extension_rows() {
        let host = Fixture::default()
            .commands(&["codex"])
            .extensions(&["saoudrizwan.claude-dev-3.2.1"]);
        // No uninstall source result means the fixture returns an empty list;
        // simulate an unreadable registry by failing it explicitly.
        let host = {
            let mut host = host;
            host.uninstall = Some(Err(EvidenceError::PermissionDenied));
            host
        };
        let report = status_with(Platform::Windows, &host);
        assert_eq!(report.exit_code(), 1);
        let error = report.error.as_ref().expect("detection is incomplete");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.message.contains("Windows uninstall registry"));
        assert!(error.message.contains("permission denied"));
        // Uninstall-only clients are omitted; PATH/extension evidence stays.
        assert!(!is_installed(Platform::Windows, &host, "cursor"));
        assert!(is_installed(Platform::Windows, &host, "codex"));
        assert!(is_installed(Platform::Windows, &host, "cline"));
        let json = report.to_json().unwrap();
        assert!(!json.contains("\"client_id\":\"cursor\""));
        assert!(json.contains("\"client_id\":\"codex\""));
    }

    #[test]
    fn detection_exposes_issues_and_completeness_for_the_window_layer() {
        let complete = detect(Platform::MacOs, &Fixture::default());
        assert!(complete.complete());
        assert!(complete.issues.is_empty());
        assert_eq!(complete.rows.len(), CLIENTS.len());

        let incomplete = detect(
            Platform::MacOs,
            &Fixture::default().fail_extensions(EvidenceError::PermissionDenied),
        );
        assert!(!incomplete.complete());
        assert_eq!(incomplete.issues.len(), 1);
        assert_eq!(incomplete.issues[0].code, ErrorCode::PermissionDenied);
        // Only the extension clients are omitted.
        let ids: Vec<&str> = incomplete
            .rows
            .iter()
            .map(|row| row.client_id.as_str())
            .collect();
        assert!(!ids.contains(&"cline"));
        assert!(!ids.contains(&"zoo-code"));
        assert!(!ids.contains(&"kilo-code"));
        assert!(ids.contains(&"claude-code"));
    }

    #[test]
    fn readable_installed_evidence_wins_over_an_unreadable_secondary_source() {
        // Cline is both a command and an extension: a readable command shim
        // proves it is present, while the unreadable extension tree only
        // leaves the extension-only clients undetermined.
        let host = Fixture::default()
            .commands(&["cline"])
            .fail_extensions(EvidenceError::PermissionDenied);
        let detection = detect(Platform::MacOs, &host);
        assert!(!detection.complete());
        let cline = detection
            .rows
            .iter()
            .find(|row| row.client_id == "cline")
            .expect("installed evidence keeps the row");
        assert!(cline.installed);
        assert!(!detection.rows.iter().any(|row| row.client_id == "zoo-code"));
    }

    #[test]
    fn distribution_names_that_could_escape_the_wsl_root_are_refused() {
        for name in ["Ubuntu-22.04", "Debian", "Ubuntu 24.04 LTS"] {
            assert!(valid_distribution_name(name), "{name}");
        }
        for name in [
            "",
            ".",
            "..",
            "../outside",
            r"..\outside",
            r"\\server\share",
            "C:",
            "a/b",
            "a\\b",
            "nul\u{0}byte",
            "tab\tcharacter",
        ] {
            assert!(!valid_distribution_name(name), "{name:?}");
        }
    }

    #[test]
    fn wsl_scope_rows_are_command_only_for_in_scope_cli_clients() {
        let host = Fixture::default().wsl(vec![WslDistribution {
            name: Some("Ubuntu".to_owned()),
            evidence: Ok(WslEvidence {
                path_executables: strings(&["kilo", "dsh"]),
                extension_directories: strings(&[
                    "kilocode.kilo-code-4.1.0",
                    "saoudrizwan.claude-dev-3.2.1",
                    "ZooCodeOrganization.zoo-code-3.104.1",
                ]),
            }),
        }]);
        let detection = detect(Platform::Windows, &host);
        assert!(detection.issues.is_empty());
        let wsl_rows: Vec<&ClientInstall> = detection
            .rows
            .iter()
            .filter(|row| row.scope == "wsl:Ubuntu")
            .collect();
        let wsl_clients = CLIENTS
            .iter()
            .filter(|client| crate::wsl::is_wsl_scope_client(client.id))
            .count();
        assert_eq!(wsl_rows.len(), wsl_clients);
        assert!(
            !detection
                .rows
                .iter()
                .any(|row| matches!(row.client_id.as_str(), "cline" | "zoo-code")
                    && row.scope != SCOPE_NATIVE),
            "extension evidence and manual clients never create WSL rows"
        );
        // Desktop apps are not WSL scopes either.
        assert!(
            !detection
                .rows
                .iter()
                .any(|row| row.client_id == "claude-desktop" && row.scope != SCOPE_NATIVE)
        );
        let installed: Vec<&str> = wsl_rows
            .iter()
            .filter(|row| row.installed)
            .map(|row| row.client_id.as_str())
            .collect();
        assert_eq!(installed, vec!["deepseek-harness", "kilo-code"]);
    }

    #[test]
    fn native_only_queries_never_call_the_wsl_host() {
        struct NoWslLookup;
        impl InstallHost for NoWslLookup {
            fn path_executables(&self) -> Result<Vec<String>, EvidenceError> {
                Ok(strings(&["codex"]))
            }
            fn wsl_distributions(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
                panic!("native-only queries must not run or scan WSL")
            }
        }
        assert!(is_installed(Platform::Windows, &NoWslLookup, "codex"));
        assert!(!is_installed(
            Platform::Windows,
            &NoWslLookup,
            "claude-code"
        ));
        assert!(!is_installed(
            Platform::Windows,
            &NoWslLookup,
            "not-a-client"
        ));
    }

    #[test]
    fn wsl_status_mapping_uses_live_commands_or_retained_ids_without_paths() {
        let live_probe = crate::wsl::WslProbe {
            home: "/home/me".to_owned(),
            home_resolved: "/home/me".to_owned(),
            paths: std::collections::BTreeMap::new(),
            mounts: Vec::new(),
            commands: std::collections::BTreeMap::from([
                (
                    "claude".to_owned(),
                    vec!["/home/me/.local/bin/claude".to_owned()],
                ),
                ("codex".to_owned(), vec!["/usr/local/bin/codex".to_owned()]),
            ]),
            path_errors: Vec::new(),
        };
        let running = wsl_distribution_from_status(&crate::wsl::WslDistroStatus {
            registration: "{11111111-1111-1111-1111-111111111111}".to_owned(),
            id: "Ubuntu".to_owned(),
            state: crate::wsl::WslRunState::Running,
            reason: None,
            live: Some(live_probe),
            last_known: Some(vec!["claude-code".to_owned(), "codex".to_owned()]),
        })
        .expect("explicit fixture probe still maps");
        assert_eq!(running.name.as_deref(), Some("Ubuntu"));
        let evidence = running.evidence.unwrap();
        assert_eq!(evidence.path_executables, strings(&["claude", "codex"]));
        assert!(evidence.extension_directories.is_empty());

        let stopped = wsl_distribution_from_status(&crate::wsl::WslDistroStatus {
            registration: "{11111111-1111-1111-1111-111111111111}".to_owned(),
            id: "Ubuntu".to_owned(),
            state: crate::wsl::WslRunState::Stopped,
            reason: Some(crate::wsl::WslReason::NotRunning),
            live: None,
            last_known: Some(vec![
                "claude-code".to_owned(),
                "deepseek-harness".to_owned(),
            ]),
        })
        .expect("stopped cached distribution still maps");
        let evidence = stopped.evidence.unwrap();
        assert_eq!(evidence.path_executables, strings(&["claude", "dsh"]));
        assert!(evidence.extension_directories.is_empty());

        // Display-only rows: a running/unprobed or unknown-list distribution
        // with retained cached ids still shows them as last-known display
        // evidence instead of vanishing; it never authorizes a write.
        for (state, reason) in [
            (
                crate::wsl::WslRunState::Running,
                crate::wsl::WslReason::NotProbed,
            ),
            (
                crate::wsl::WslRunState::Unknown,
                crate::wsl::WslReason::ListFailed,
            ),
        ] {
            let cached = wsl_distribution_from_status(&crate::wsl::WslDistroStatus {
                registration: "{11111111-1111-1111-1111-111111111111}".to_owned(),
                id: "Ubuntu".to_owned(),
                state,
                reason: Some(reason),
                live: None,
                last_known: Some(vec!["claude-code".to_owned(), "codex".to_owned()]),
            })
            .expect("cached passive distribution still maps for display");
            assert_eq!(cached.name.as_deref(), Some("Ubuntu"));
            let evidence = cached.evidence.unwrap();
            assert_eq!(evidence.path_executables, strings(&["claude", "codex"]));
            assert!(evidence.extension_directories.is_empty());
        }

        // Uncached entries carry no evidence: omit them instead of
        // fabricating rows or error evidence.
        for (state, last_known) in [
            (crate::wsl::WslRunState::Stopped, None),
            (crate::wsl::WslRunState::Unknown, None),
            (crate::wsl::WslRunState::Running, None),
        ] {
            let mapped = wsl_distribution_from_status(&crate::wsl::WslDistroStatus {
                registration: "{11111111-1111-1111-1111-111111111111}".to_owned(),
                id: "Ubuntu".to_owned(),
                state,
                reason: Some(crate::wsl::WslReason::NotRunning),
                live: None,
                last_known,
            });
            assert!(
                mapped.is_none(),
                "{state:?} must be omitted, not fabricated"
            );
        }
    }

    #[test]
    fn cold_uncached_wsl_entries_omit_rows_and_leave_native_detection_intact() {
        let registrations = vec![(
            "{11111111-1111-1111-1111-111111111111}".to_owned(),
            WslRegistration::Wsl2("Ubuntu".to_owned()),
        )];
        let distributions = wsl_inventory_from(registrations, |registered| {
            registered
                .iter()
                .map(|distro| crate::wsl::WslDistroStatus {
                    registration: distro.registration.clone(),
                    id: distro.id.clone(),
                    // Passive status: running list claim only, no live probe
                    // and no cached client ids.
                    state: crate::wsl::WslRunState::Running,
                    reason: Some(crate::wsl::WslReason::NotProbed),
                    live: None,
                    last_known: None,
                })
                .collect()
        });
        assert!(
            distributions.is_empty(),
            "uncached distribution contributes no rows"
        );
        let host = Fixture::default()
            .commands(&["claude", "codex"])
            .wsl(distributions);
        let detection = detect(Platform::Windows, &host);
        assert!(
            detection.issues.is_empty(),
            "a cold cache is not an install error"
        );
        assert_eq!(
            detection
                .rows
                .iter()
                .filter(|row| row.scope == SCOPE_NATIVE)
                .count(),
            CLIENTS.len(),
            "native rows are unaffected by the cold WSL cache"
        );
        assert!(detection.rows.iter().all(|row| row.scope == SCOPE_NATIVE));
        assert!(
            detection
                .rows
                .iter()
                .any(|row| row.client_id == "claude-code" && row.installed),
            "native installed evidence still works"
        );
    }

    #[test]
    fn warm_cached_running_and_stopped_rows_survive_and_uncached_running_rows_are_omitted() {
        let registrations = vec![
            (
                "{11111111-1111-1111-1111-111111111111}".to_owned(),
                WslRegistration::Wsl2("Ubuntu".to_owned()),
            ),
            (
                "{22222222-2222-2222-2222-222222222222}".to_owned(),
                WslRegistration::Wsl2("Debian".to_owned()),
            ),
            (
                "{33333333-3333-3333-3333-333333333333}".to_owned(),
                WslRegistration::Wsl2("Alpine".to_owned()),
            ),
        ];
        let distributions = wsl_inventory_from(registrations, |registered| {
            registered
                .iter()
                .map(|distro| {
                    let (state, reason, last_known) = match distro.id.as_str() {
                        // Passive warm running: explicit-prior cached ids only.
                        "Ubuntu" => (
                            crate::wsl::WslRunState::Running,
                            crate::wsl::WslReason::NotProbed,
                            Some(vec!["claude-code".to_owned()]),
                        ),
                        "Debian" => (
                            crate::wsl::WslRunState::Stopped,
                            crate::wsl::WslReason::NotRunning,
                            Some(vec!["codex".to_owned()]),
                        ),
                        _ => (
                            crate::wsl::WslRunState::Running,
                            crate::wsl::WslReason::NotProbed,
                            None,
                        ),
                    };
                    crate::wsl::WslDistroStatus {
                        registration: distro.registration.clone(),
                        id: distro.id.clone(),
                        state,
                        reason: Some(reason),
                        live: None,
                        last_known,
                    }
                })
                .collect()
        });
        let host = Fixture::default()
            .commands(&["claude", "codex"])
            .wsl(distributions);
        let detection = detect(Platform::Windows, &host);
        assert!(
            detection.issues.is_empty(),
            "a warm cache is not an install error"
        );
        assert_eq!(
            detection
                .rows
                .iter()
                .filter(|row| row.scope == SCOPE_NATIVE)
                .count(),
            CLIENTS.len(),
            "native rows are unaffected by cached WSL rows"
        );
        let rows_for = |client_id: &str, scope: &str| {
            detection
                .rows
                .iter()
                .find(|row| row.client_id == client_id && row.scope == scope)
                .unwrap_or_else(|| panic!("missing {client_id} in {scope}"))
                .installed
        };
        assert!(rows_for("claude-code", "wsl:Ubuntu"));
        assert!(!rows_for("codex", "wsl:Ubuntu"));
        assert!(!rows_for("claude-code", "wsl:Debian"));
        assert!(rows_for("codex", "wsl:Debian"));
        assert!(
            !detection.rows.iter().any(|row| row.scope == "wsl:Alpine"),
            "uncached running distribution contributes no rows"
        );
        assert!(detection.rows.iter().all(|row| row.scope != "wsl:Alpine"));
        let json = status_with(Platform::Windows, &host).to_json().unwrap();
        assert!(!json.contains("wsl.localhost"));
        assert!(!json.contains("\\\\wsl"));
    }

    #[test]
    fn zero_wsl2_registrations_never_invoke_the_wsl_scan() {
        let out = wsl_inventory_from(Vec::new(), |_| {
            panic!("zero registrations must not run wsl.exe")
        });
        assert!(out.is_empty());

        let only_undetermined = vec![(
            "{11111111-1111-1111-1111-111111111111}".to_owned(),
            WslRegistration::Undetermined {
                name: Some("Maybe".to_owned()),
                error: EvidenceError::PermissionDenied,
            },
        )];
        let out = wsl_inventory_from(only_undetermined, |_| {
            panic!("an undetermined registration must not run wsl.exe")
        });
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence, Err(EvidenceError::PermissionDenied));

        // A WSL2 registration with an unsafe name is also not passed to wsl.exe.
        let unsafe_name = vec![(
            "{11111111-1111-1111-1111-111111111111}".to_owned(),
            WslRegistration::Wsl2("-Ubuntu".to_owned()),
        )];
        let out = wsl_inventory_from(unsafe_name, |_| {
            panic!("an unsafe name must not run wsl.exe")
        });
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence, Err(EvidenceError::Unavailable));

        let one = vec![
            (
                "{22222222-2222-2222-2222-222222222222}".to_owned(),
                WslRegistration::Wsl2("Debian".to_owned()),
            ),
            (
                "{11111111-1111-1111-1111-111111111111}".to_owned(),
                WslRegistration::Wsl2("Ubuntu".to_owned()),
            ),
        ];
        let out = wsl_inventory_from(one, |registered| {
            assert_eq!(registered.len(), 2);
            assert_eq!(registered[0].id, "Debian");
            assert_eq!(registered[1].id, "Ubuntu");
            registered
                .iter()
                .map(|distro| crate::wsl::WslDistroStatus {
                    registration: distro.registration.clone(),
                    id: distro.id.clone(),
                    state: crate::wsl::WslRunState::Stopped,
                    reason: Some(crate::wsl::WslReason::NotRunning),
                    live: None,
                    last_known: Some(vec!["claude-code".to_owned()]),
                })
                .collect()
        });
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0].evidence.as_ref().unwrap().path_executables,
            strings(&["claude"])
        );
        assert_eq!(out[1].name.as_deref(), Some("Ubuntu"));
    }

    #[test]
    fn status_uses_the_blocking_wsl_flavor_and_window_detect_stays_nonblocking() {
        struct FlavorHost {
            calls: std::cell::RefCell<Vec<&'static str>>,
        }
        impl InstallHost for FlavorHost {
            fn path_executables(&self) -> Result<Vec<String>, EvidenceError> {
                Ok(strings(&["codex"]))
            }
            fn wsl_distributions(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
                self.calls.borrow_mut().push("snapshot");
                Ok(vec![WslDistribution {
                    name: Some("Ubuntu".to_owned()),
                    evidence: Ok(WslEvidence {
                        path_executables: strings(&["claude"]),
                        extension_directories: Vec::new(),
                    }),
                }])
            }
            fn wsl_distributions_blocking(&self) -> Result<Vec<WslDistribution>, EvidenceError> {
                self.calls.borrow_mut().push("blocking");
                Ok(vec![WslDistribution {
                    name: Some("Ubuntu".to_owned()),
                    evidence: Ok(WslEvidence {
                        path_executables: strings(&["claude"]),
                        extension_directories: Vec::new(),
                    }),
                }])
            }
        }
        let host = FlavorHost {
            calls: std::cell::RefCell::new(Vec::new()),
        };
        // The window's detect() keeps the nonblocking snapshot flavor.
        let detection = detect(Platform::Windows, &host);
        assert!(detection.complete());
        assert_eq!(*host.calls.borrow(), vec!["snapshot"]);
        // The CLI status flavor completes the bounded synchronous scan.
        let report = status_with(Platform::Windows, &host);
        assert!(report.error.is_none());
        assert_eq!(*host.calls.borrow(), vec!["snapshot", "blocking"]);
        let claude = report
            .results
            .iter()
            .find(|row| row.scope == "wsl:Ubuntu" && row.client_id == "claude-code")
            .expect("claude-code WSL row");
        assert!(claude.installed);
        let codex = report
            .results
            .iter()
            .find(|row| row.scope == "wsl:Ubuntu" && row.client_id == "codex")
            .expect("codex WSL row");
        assert!(!codex.installed);
        // Native-only queries never call either WSL flavor.
        assert!(is_installed(Platform::Windows, &host, "codex"));
        assert_eq!(*host.calls.borrow(), vec!["snapshot", "blocking"]);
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

#[cfg(test)]
mod wsl_preflight_tests {
    use super::*;
    use crate::setup::{ErrorCode, Target};

    const GUID: &str = "{0F1E2D3C-4B5A-6978-8A9B-0C1D2E3F4A5B}";

    fn entry(key: &str, name: &str, version: u32, base: &str) -> WslRegistryEntry {
        WslRegistryEntry {
            key: key.to_owned(),
            name: Some(name.to_owned()),
            version: Some(version),
            base_path: Some(base.to_owned()),
        }
    }

    #[test]
    fn production_registry_preflight_requires_one_registered_wsl2_with_a_guid() {
        let ubuntu = entry(
            GUID,
            "Ubuntu",
            2,
            r"C:\Users\x\AppData\Local\Packages\Ubuntu",
        );
        let debian = entry(
            "{11111111-2222-3333-4444-555555555555}",
            "Debian",
            2,
            r"C:\Users\x\Debian",
        );
        assert!(registry_preflight(&[ubuntu.clone(), debian.clone()], "Ubuntu").is_ok());

        // An unknown name is selected against, never guessed.
        let unknown = registry_preflight(std::slice::from_ref(&ubuntu), "Missing-Distro")
            .expect_err("an unregistered name is refused");
        assert_eq!(unknown.code, ErrorCode::InvalidConfig);
        assert!(!unknown.message.contains("Missing-Distro"));

        // Two entries for the same exact name are not a unique registration.
        let duplicate = entry(
            "{11111111-2222-3333-4444-555555555555}",
            "Ubuntu",
            2,
            r"C:\Users\x\Ubuntu2",
        );
        let error = registry_preflight(&[ubuntu.clone(), duplicate], "Ubuntu")
            .expect_err("duplicate registrations are refused");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);

        // Only WSL2 registrations are accepted.
        let old = entry(GUID, "Ubuntu", 1, r"C:\Users\x\Ubuntu");
        assert_eq!(
            registry_preflight(&[old], "Ubuntu")
                .expect_err("version 1 is not WSL2")
                .code,
            ErrorCode::UnsupportedReplace
        );
        let mut unreadable = ubuntu.clone();
        unreadable.version = None;
        assert!(registry_preflight(&[unreadable], "Ubuntu").is_err());

        // The registration GUID key must be a canonical 8-4-4-4-12 spelling.
        let mut bad_guid = ubuntu.clone();
        bad_guid.key = "not a registration guid!".to_owned();
        let error = registry_preflight(&[bad_guid], "Ubuntu")
            .expect_err("an untrusted registration key is refused");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
        assert!(!error.message.contains("not a registration guid"));

        // An empty registry has no entry for any name.
        assert_eq!(
            registry_preflight(&[], "Ubuntu")
                .expect_err("empty registry")
                .code,
            ErrorCode::InvalidConfig
        );
    }

    #[test]
    fn registration_guid_canonicalization_is_exact() {
        assert_eq!(
            canonical_registration_guid(GUID).as_deref(),
            Some("0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b")
        );
        assert_eq!(
            canonical_registration_guid("0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b").as_deref(),
            Some("0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b")
        );
        for bad in [
            "",
            "not a guid",
            "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5",
            "{0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
            "zf1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
        ] {
            assert!(canonical_registration_guid(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn public_preflight_rejects_native_and_non_windows_wsl_targets_before_any_io() {
        let native = Target::native("codex").expect("native target");
        let error = preflight_wsl_target(&native).expect_err("native is not a WSL preflight");
        assert_eq!(error.code, ErrorCode::InvalidConfig);

        let wsl = Target::wsl("claude-code", "Ubuntu").expect("WSL target");
        #[cfg(all(not(windows), not(feature = "test-endpoint")))]
        {
            let error = preflight_wsl_target(&wsl).expect_err("no transport on this host");
            assert_eq!(error.code, ErrorCode::UnsupportedReplace);
            assert!(!error.message.contains("Ubuntu"));
        }
        #[cfg(all(not(windows), feature = "test-endpoint"))]
        {
            // A hosted root cannot exist for this inert target in the test
            // process, so the preflight fails closed before any WSL access.
            let error = preflight_wsl_target(&wsl).expect_err("closed hosted guard");
            assert!(!error.message.contains("Ubuntu"));
        }
        #[cfg(windows)]
        {
            let _ = wsl;
        }
    }
}
