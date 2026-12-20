//! Read-only installation inventory for the thirteen D0 clients.
//!
//! Supported evidence, by platform:
//!
//! * Windows: uninstall registry `DisplayName` values, `PATH` command shims,
//!   VS Code family extension directories, and every registered WSL2
//!   distribution.
//! * macOS: application bundles directly inside `/Applications` and
//!   `~/Applications`, `PATH` command shims, and VS Code family extension
//!   directories.
//! * Linux: `PATH` command shims and VS Code family extension directories.
//!   Native desktop bundles are not detected on Linux.
//!
//! Every location is fixed by this module; nothing is accepted from the
//! request. Directory entries are inspected one level deep with `lstat`
//! semantics: symlinked directories and Windows reparse points are never
//! traversed, and `PATH` directories are accepted only after they resolve
//! inside a proven local root whose path components below that root are real
//! directories. On Windows a drive is trusted only when the system reports a
//! local drive type, so mapped and remote drives are never probed.
//!
//! A command is evidence only when it is a regular executable file, or a
//! launcher link whose resolved target is a regular executable file inside a
//! proven local root. Stale links and non-executable files are not evidence.
//! WSL2 command evidence is limited to regular files because a Linux link
//! target cannot be verified through the mount; that conservative fallback is
//! documented in [`linux_evidence`].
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

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::CLIENTS;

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

    /// Application bundle directory names found directly inside the allowed
    /// macOS application roots. Only real directories are evidence.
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
    /// A `PATH` directory is used only when it resolves inside one of these
    /// proven local roots. A launcher link target must resolve inside one of
    /// them too (or on a proven local Windows drive).
    pub trusted_roots: Vec<PathBuf>,
}

/// A proven local root in both the form it was written and its resolved form.
struct TrustedAnchor {
    raw: PathBuf,
    canonical: PathBuf,
}

impl LocalHost {
    /// Build the host from the process environment. Only the home directory is
    /// canonicalized here; install locations are inspected when the host is
    /// queried.
    pub fn from_environment(platform: Platform) -> Self {
        let raw_home = home_directory();
        let home = raw_home
            .as_ref()
            .map(|home| fs::canonicalize(home).unwrap_or_else(|_| home.clone()));
        let path_dirs = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();

        let mut app_roots = Vec::new();
        if platform == Platform::MacOs {
            app_roots.push(PathBuf::from("/Applications"));
            if let Some(home) = &home {
                app_roots.push(home.join("Applications"));
            }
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

        let mut trusted_roots = Vec::new();
        if let Some(raw_home) = &raw_home {
            trusted_roots.push(raw_home.clone());
        }
        if let Some(home) = &home
            && raw_home.as_ref() != Some(home)
        {
            trusted_roots.push(home.clone());
        }
        #[cfg(not(windows))]
        for prefix in [
            "/usr",
            "/bin",
            "/sbin",
            "/opt",
            "/Applications",
            "/System/Applications",
        ] {
            trusted_roots.push(PathBuf::from(prefix));
        }

        Self {
            platform,
            app_roots,
            path_dirs,
            extension_roots,
            trusted_roots,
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
            bundles.extend(real_dir_names(&root)?);
        }
        Ok(bundles)
    }

    fn command_names(&self) -> Result<Vec<String>, EvidenceError> {
        let mut executables = Vec::new();
        for directory in &self.path_dirs {
            // The directory itself must resolve inside a proven local root and
            // every component below that root must be a real directory, so a
            // child is never probed through a link or a reparse point.
            let Some(directory) = self.checked_directory(directory)? else {
                continue;
            };
            executables.extend(commands_in_dir(
                &directory,
                self.executable_kind(),
                &|target| self.target_is_trusted(target),
            )?);
        }
        Ok(executables)
    }

    fn extension_names(&self) -> Result<Vec<String>, EvidenceError> {
        let mut extensions = Vec::new();
        for root in &self.extension_roots {
            let Some(root) = self.checked_directory(root)? else {
                continue;
            };
            extensions.extend(real_dir_names(&root)?);
        }
        Ok(extensions)
    }

    fn checked_directory(&self, directory: &Path) -> Result<Option<PathBuf>, EvidenceError> {
        let canonical = match fs::canonicalize(directory) {
            Ok(canonical) => canonical,
            // A `PATH` entry that does not exist, or that cannot be resolved,
            // is not evidence of anything.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(EvidenceError::from_io(&error)),
        };
        if !canonical.is_dir() {
            return Ok(None);
        }
        let Some(anchor) = self.anchor_for(directory, &canonical) else {
            // No proven local root covers this directory: do not probe it.
            return Ok(None);
        };

        if let Ok(relative) = directory.strip_prefix(&anchor.raw) {
            // Walk the directory as written and reject the first component
            // whose resolved form differs from the anchor-relative path. That
            // is a link or reparse point below the proven root, even when it
            // resolves back inside the root.
            let mut raw_prefix = anchor.raw.clone();
            let mut expected_prefix = anchor.canonical.clone();
            for component in relative.components() {
                raw_prefix.push(component.as_os_str());
                expected_prefix.push(component.as_os_str());

                let canonical_prefix = match fs::canonicalize(&raw_prefix) {
                    Ok(canonical_prefix) => canonical_prefix,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(None);
                    }
                    Err(error) => return Err(EvidenceError::from_io(&error)),
                };
                if canonical_prefix != expected_prefix {
                    return Ok(None);
                }
                let metadata = match fs::symlink_metadata(&raw_prefix) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(None);
                    }
                    Err(error) => return Err(EvidenceError::from_io(&error)),
                };
                if !metadata.file_type().is_dir() || is_reparse_point(&metadata) {
                    return Ok(None);
                }
            }
            if canonical == expected_prefix {
                return Ok(Some(canonical));
            }
            Ok(None)
        } else if directory == canonical {
            // Fully resolved already: there is no link component to follow.
            Ok(Some(canonical))
        } else {
            // Cannot place the link components relative to the proven root:
            // strict fallback, do not probe.
            Ok(None)
        }
    }

    fn anchor_for(&self, directory: &Path, canonical: &Path) -> Option<TrustedAnchor> {
        #[cfg(not(windows))]
        let _ = directory;
        let mut best: Option<TrustedAnchor> = None;
        for root in &self.trusted_roots {
            let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            if canonical.starts_with(&canonical_root)
                && best.as_ref().is_none_or(|best| {
                    canonical_root.as_os_str().len() > best.canonical.as_os_str().len()
                })
            {
                best = Some(TrustedAnchor {
                    raw: root.clone(),
                    canonical: canonical_root,
                });
            }
        }
        #[cfg(windows)]
        if best.is_none()
            && is_local_windows_path(canonical)
            && let Some(raw) = raw_volume_root(directory)
        {
            let canonical_root = fs::canonicalize(&raw).unwrap_or_else(|_| raw.clone());
            if canonical.starts_with(&canonical_root) {
                best = Some(TrustedAnchor {
                    raw,
                    canonical: canonical_root,
                });
            }
        }
        best
    }

    fn target_is_trusted(&self, canonical: &Path) -> bool {
        if self.trusted_roots.iter().any(|root| {
            let root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            canonical.starts_with(root)
        }) {
            return true;
        }
        is_local_windows_path(canonical)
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
            let mut distributions = Vec::new();
            for registration in windows::wsl_registrations()? {
                match registration {
                    WslRegistration::Wsl2(name) => {
                        if !valid_distribution_name(&name) {
                            // The name is not safe to use as a path component
                            // or scope label; keep the distribution
                            // undetermined instead of dropping it silently.
                            distributions.push(WslDistribution {
                                name: None,
                                evidence: Err(EvidenceError::Unavailable),
                            });
                            continue;
                        }
                        let evidence = match wsl_filesystem_root(&name) {
                            Ok(root) => linux_evidence(&root).map(
                                |(path_executables, extension_directories)| WslEvidence {
                                    path_executables,
                                    extension_directories,
                                },
                            ),
                            Err(error) => Err(error),
                        };
                        distributions.push(WslDistribution {
                            name: Some(name),
                            evidence,
                        });
                    }
                    WslRegistration::Undetermined { name, error } => {
                        distributions.push(WslDistribution {
                            name: name.filter(|name| valid_distribution_name(name)),
                            evidence: Err(error),
                        });
                    }
                }
            }
            Ok(distributions)
        }
        #[cfg(not(windows))]
        {
            let _ = self.platform;
            Ok(Vec::new())
        }
    }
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
}

impl Detection {
    /// True when every applicable source was read.
    pub fn complete(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Build the install inventory for this machine. Read-only.
pub fn status() -> Report {
    let platform = Platform::current();
    status_with(platform, &NativeHost::new(platform))
}

/// Build the install inventory from explicit host facts. Used by tests.
pub fn status_with<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Report {
    Report::from_detection("status", detect(platform, host))
}

/// Detect install evidence without wrapping it in the CLI envelope.
pub fn detect<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Detection {
    let sources = collect_sources(platform, host);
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
            match source(&sources, *class) {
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

    let mut issues = source_issues(platform, &sources);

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
                let names = client_evidence(client.id);
                if names.commands.is_empty() && names.extensions.is_empty() {
                    // Desktop application bundles are not a WSL concept.
                    continue;
                }
                let installed = commands_match(&evidence.path_executables, names.commands)
                    || extensions_match(&evidence.extension_directories, names.extensions);
                rows.push(row(client.id, &wsl_scope(name), installed));
            }
        }
    }

    // Keep allocation order deterministic for callers that diff reports.
    Detection { rows, issues }
}

/// One row per registered client for the native scope, plus WSL rows.
pub fn inventory<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Vec<ClientInstall> {
    detect(platform, host).rows
}

/// Whether one registered client has supported native install evidence.
///
/// Returns false when detection was incomplete for that client; use
/// [`detect`] to distinguish "not found" from "not determined".
pub fn is_installed<H: InstallHost + ?Sized>(
    platform: Platform,
    host: &H,
    client_id: &str,
) -> bool {
    detect(platform, host)
        .rows
        .iter()
        .any(|row| row.scope == SCOPE_NATIVE && row.client_id == client_id && row.installed)
}

/// Convenience for the native host: whether `client_id` has supported evidence.
pub fn is_installed_native(client_id: &str) -> bool {
    let platform = Platform::current();
    is_installed(platform, &NativeHost::new(platform), client_id)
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

fn collect_sources<H: InstallHost + ?Sized>(platform: Platform, host: &H) -> Sources {
    // Sources that a platform does not use are never queried, so a platform
    // cannot accidentally depend on another platform's host facts.
    Sources {
        uninstall: if platform == Platform::Windows {
            host.uninstall_display_names()
        } else {
            Ok(Vec::new())
        },
        applications: if platform == Platform::MacOs {
            host.application_bundles()
        } else {
            Ok(Vec::new())
        },
        commands: host.path_executables(),
        extensions: host.extension_directories(),
        wsl: if platform == Platform::Windows {
            host.wsl_distributions()
        } else {
            Ok(Vec::new())
        },
    }
}

fn source(sources: &Sources, class: EvidenceClass) -> &Result<Vec<String>, EvidenceError> {
    match class {
        EvidenceClass::Uninstall => &sources.uninstall,
        EvidenceClass::Applications => &sources.applications,
        EvidenceClass::Commands => &sources.commands,
        EvidenceClass::Extensions => &sources.extensions,
    }
}

fn classes_for(platform: Platform, names: &ClientEvidence) -> Vec<EvidenceClass> {
    let mut classes = Vec::new();
    if platform == Platform::Windows && !names.uninstall.is_empty() {
        classes.push(EvidenceClass::Uninstall);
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
        "codex" => (&["Codex"], &[], &["codex"], &[]),
        "opencode" => (&["OpenCode"], &[], &["opencode"], &[]),
        "kilo-code" => (&[], &[], &["kilo"], &["kilocode.kilo-code"]),
        "cline" => (&[], &[], &["cline"], &["saoudrizwan.claude-dev"]),
        "roo-code" => (&[], &[], &["roo"], &["rooveterinaryinc.roo-cline"]),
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
            &["CodeBuddy.app"],
            &[],
            &[],
        ),
        "workbuddy" => (
            &["WorkBuddy", "WorkBuddyAI", "WorkBuddy AI"],
            &["WorkBuddy.app"],
            &[],
            &[],
        ),
        _ => (&[], &[], &[], &[]),
    };
    ClientEvidence {
        uninstall,
        applications,
        commands,
        extensions,
    }
}

/// The only command names the detector looks for. A `PATH` directory is never
/// listed; these fixed names are stat'ed one by one.
const COMMAND_NAMES: &[&str] = &[
    "claude", "codex", "opencode", "openclaw", "hermes", "kilo", "cline", "roo",
];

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

fn real_dir_names(root: &Path) -> Result<Vec<String>, EvidenceError> {
    match fs::symlink_metadata(root) {
        Ok(metadata) => {
            // The root itself must be a real directory. A symlinked root could
            // point at another volume, so it is not followed.
            if !metadata.file_type().is_dir() || is_reparse_point(&metadata) {
                return Ok(Vec::new());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(EvidenceError::from_io(&error)),
    }

    let entries = fs::read_dir(root).map_err(|error| EvidenceError::from_io(&error))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| EvidenceError::from_io(&error))?;
        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(EvidenceError::from_io(&error)),
        };
        if !metadata.file_type().is_dir() || is_reparse_point(&metadata) {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// How a command file must look to count as executable evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutableKind {
    /// Native macOS/Linux: a regular file with any execute bit (following a
    /// verified launcher link).
    UnixMode,
    /// Native Windows: a file with an executable suffix.
    WindowsSuffix,
    /// Inside a WSL2 filesystem: a regular file only. A Linux link target
    /// cannot be verified through the mount, so links are a conservative
    /// non-evidence fallback.
    LinuxName,
}

fn commands_in_dir(
    directory: &Path,
    kind: ExecutableKind,
    target_is_trusted: &dyn Fn(&Path) -> bool,
) -> Result<Vec<String>, EvidenceError> {
    let mut names = Vec::new();
    for command in COMMAND_NAMES {
        for candidate in command_candidates(command) {
            let path = directory.join(&candidate);
            match command_evidence(&path, &candidate, kind, target_is_trusted) {
                Ok(true) => names.push(candidate),
                Ok(false) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(names)
}

fn command_evidence(
    path: &Path,
    candidate: &str,
    kind: ExecutableKind,
    target_is_trusted: &dyn Fn(&Path) -> bool,
) -> Result<bool, EvidenceError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(EvidenceError::from_io(&error)),
    };
    if metadata.file_type().is_symlink() {
        if kind == ExecutableKind::LinuxName {
            // The Linux target cannot be verified through the WSL mount.
            return Ok(false);
        }
        // Resolve an ordinary launcher link once and verify the target: a
        // stale link, a non-executable target or a target outside a proven
        // local root is not evidence.
        let target = match fs::canonicalize(path) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(EvidenceError::from_io(&error)),
        };
        let target_metadata = match fs::metadata(&target) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(EvidenceError::from_io(&error)),
        };
        if !target_metadata.is_file() || !is_executable(&target_metadata, candidate, kind) {
            return Ok(false);
        }
        return Ok(target_is_trusted(&target));
    }
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Ok(false);
    }
    Ok(is_executable(&metadata, candidate, kind))
}

fn is_executable(metadata: &fs::Metadata, candidate: &str, kind: ExecutableKind) -> bool {
    match kind {
        ExecutableKind::WindowsSuffix => has_executable_suffix(candidate),
        ExecutableKind::UnixMode => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                metadata.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                let _ = metadata;
                false
            }
        }
        ExecutableKind::LinuxName => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                metadata.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                // Linux mode bits are not exposed through the WSL mount.
                let _ = metadata;
                true
            }
        }
    }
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

/// True when `directory` is a real directory and every component between it and
/// `anchor` is also a real directory, never a link or reparse point.
fn real_directory_below(anchor: &Path, directory: &Path) -> Result<bool, EvidenceError> {
    let mut current = directory;
    loop {
        let metadata = match fs::symlink_metadata(current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(EvidenceError::from_io(&error)),
        };
        if !metadata.file_type().is_dir() || is_reparse_point(&metadata) {
            return Ok(false);
        }
        if current == anchor {
            return Ok(true);
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => return Ok(false),
        }
    }
}

/// Install evidence inside one mounted Linux filesystem, shaped like a WSL2
/// distribution. Only fixed directories and one level of `/home` entries are
/// inspected; every probed directory must be a real directory below `root`.
///
/// Command evidence is limited to regular files named exactly after the fixed
/// command. Ordinary Linux launcher links cannot be resolved and verified
/// through the WSL mount without executing them, so they are deliberately not
/// evidence (the strict fallback for missing safe support).
///
/// This is public so the WSL2 host facts and the isolated tests share exactly
/// one walker.
pub fn linux_evidence(root: &Path) -> Result<(Vec<String>, Vec<String>), EvidenceError> {
    let mut executables = Vec::new();
    let mut extensions = Vec::new();
    let target_is_trusted = |target: &Path| target.starts_with(root);

    let home_root = root.join("home");
    let mut homes = Vec::new();
    for name in real_dir_names(&home_root)? {
        homes.push(home_root.join(name));
    }
    homes.push(root.join("root"));

    for home in &homes {
        for bin in [".local/bin", ".npm-global/bin", ".bun/bin"] {
            let directory = home.join(bin);
            if real_directory_below(root, &directory)? {
                executables.extend(commands_in_dir(
                    &directory,
                    ExecutableKind::LinuxName,
                    &target_is_trusted,
                )?);
            }
        }
        for extensions_dir in [
            ".vscode/extensions",
            ".vscode-server/extensions",
            ".cursor/extensions",
        ] {
            let directory = home.join(extensions_dir);
            if real_directory_below(root, &directory)? {
                extensions.extend(real_dir_names(&directory)?);
            }
        }
    }
    for bin in ["usr/local/bin", "usr/bin"] {
        let directory = root.join(bin);
        if real_directory_below(root, &directory)? {
            executables.extend(commands_in_dir(
                &directory,
                ExecutableKind::LinuxName,
                &target_is_trusted,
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

/// The WSL2 filesystem for a distribution. A registered distribution whose
/// filesystem cannot be located is undetermined, not absent, and an access or
/// mount error keeps its own cause.
#[cfg(windows)]
fn wsl_filesystem_root(distribution: &str) -> Result<PathBuf, EvidenceError> {
    for base in [r"\\wsl.localhost", r"\\wsl$"] {
        let candidate = PathBuf::from(format!("{base}\\{distribution}"));
        match fs::metadata(&candidate) {
            Ok(metadata) if metadata.is_dir() => return Ok(candidate),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(EvidenceError::from_io(&error)),
        }
    }
    // Registered as WSL2 but not mountable: unknown, not "not installed".
    Err(EvidenceError::Unavailable)
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    /// `FILE_ATTRIBUTE_REPARSE_POINT`.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

/// Trusted-root check for `PATH` directories and launcher targets after
/// canonicalization on Windows: a proven local drive path is fine, a UNC,
/// device or mapped/remote drive path is not.
#[cfg(windows)]
fn is_local_windows_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};

    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => drive_is_local(letter),
        _ => false,
    }
}

/// Conservative drive check. `GetDriveTypeW` is declared directly so this
/// stays a small, self-contained Win32 call with no new crate feature. A local
/// fixed, removable or RAM disk is trusted; mapped/remote (`DRIVE_REMOTE`),
/// unknown and rootless drives are not. If the type cannot be determined the
/// directory is simply not probed.
#[cfg(windows)]
fn drive_is_local(letter: u8) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_RAMDISK: u32 = 6;

    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    matches!(kind, DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_RAMDISK)
}

/// The volume root for a proven local Windows path, used as the anchor for the
/// no-follow component check.
#[cfg(windows)]
fn raw_volume_root(path: &Path) -> Option<PathBuf> {
    use std::path::{Component, Prefix};

    match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) => Some(PathBuf::from(format!("{}:\\", char::from(letter)))),
            Prefix::VerbatimDisk(letter) => {
                Some(PathBuf::from(format!(r"\\?\{}:\", char::from(letter))))
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(not(windows))]
fn is_local_windows_path(_path: &Path) -> bool {
    false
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

    pub(super) fn wsl_registrations() -> Result<Vec<WslRegistration>, EvidenceError> {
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

            // Read both values independently: one unreadable value leaves the
            // distribution undetermined, while a readable non-2 version means
            // it is not a WSL2 distribution and is filtered out.
            let name = read_registry_string(key.0, subkey.as_ptr(), distribution_name.as_ptr())
                .and_then(|name| name.ok_or(EvidenceError::Unavailable));
            let version = read_registry_dword(key.0, subkey.as_ptr(), version_name.as_ptr())
                .and_then(|version| version.ok_or(EvidenceError::Unavailable));
            if let Some(registration) = classify_wsl_registration(name, version) {
                registrations.push(registration);
            }
        }
        Ok(registrations)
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
            assert_eq!(report.results.len(), 13);
            assert!(report.results.iter().all(|row| !row.installed));
            assert!(report.error.is_none());
            assert!(!is_installed(platform, &NoUninstallLookup, "codex"));
            assert_eq!(report.exit_code(), 0);
        }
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
            "Roo Code",
        ]);
        let report = status_with(Platform::Windows, &host);
        assert_eq!(report.exit_code(), 0);
        assert!(is_installed(Platform::Windows, &host, "cursor"));
        assert!(is_installed(Platform::Windows, &host, "codebuddy"));
        assert!(!is_installed(Platform::Windows, &host, "codex"));
        // Cline and Roo Code are VS Code extensions; a same-named uninstall
        // label is not their extension evidence.
        assert!(!is_installed(Platform::Windows, &host, "cline"));
        assert!(!is_installed(Platform::Windows, &host, "roo-code"));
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
    fn macos_application_bundles_detect_desktop_clients() {
        let host = Fixture::default().apps(&[
            "Claude.app",
            "Cursor.app",
            "Cherry Studio.app",
            "CodeBuddy.app",
            "WorkBuddy.app",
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
        ] {
            assert!(
                is_installed(Platform::MacOs, &host, client_id),
                "{client_id}"
            );
        }
        for client_id in ["claude-code", "codex", "opencode", "cline", "roo-code"] {
            assert!(
                !is_installed(Platform::MacOs, &host, client_id),
                "{client_id}"
            );
        }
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
            "roo",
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
            "roo-code",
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
    fn cline_and_roo_code_extensions_match_id_and_version_only() {
        let host = Fixture::default().extensions(&[
            "saoudrizwan.claude-dev-3.2.1",
            "rooveterinaryinc.roo-cline-3.0.0",
            "kilocode.kilo-code-4.1.0",
            // Missing version, near-miss publisher and extension name.
            "saoudrizwan.claude-dev",
            "saoudrizwan.claude-devx-1.0.0",
            "someone.saoudrizwan.claude-dev-1.0.0",
            "rooveterinaryinc.roo-cline-",
        ]);
        assert!(is_installed(Platform::MacOs, &host, "cline"));
        assert!(is_installed(Platform::MacOs, &host, "roo-code"));
        assert!(is_installed(Platform::MacOs, &host, "kilo-code"));
        assert!(!is_installed(Platform::MacOs, &host, "cursor"));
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
        ] {
            assert!(
                !json.contains(&format!("\"client_id\":\"{client_id}\"")),
                "undetermined client {client_id} must be omitted"
            );
        }
        // Clients that do not depend on application bundles are still present.
        assert!(json.contains("\"client_id\":\"claude-code\""));
        assert!(json.contains("\"client_id\":\"codex\""));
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
        assert_eq!(native, 13);
        let wsl_rows: Vec<&ClientInstall> = detection
            .rows
            .iter()
            .filter(|row| row.scope != SCOPE_NATIVE)
            .collect();
        assert_eq!(wsl_rows.len(), 8 * 2);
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
        assert!(rows_for("cline", "wsl:Ubuntu-22.04"));
        assert!(!rows_for("cline", "wsl:Debian"));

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
        assert_eq!(detection.rows.len(), 13);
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
        assert_eq!(
            detection
                .rows
                .iter()
                .filter(|row| row.scope == "wsl:Ubuntu-22.04")
                .count(),
            8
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
        assert_eq!(complete.rows.len(), 13);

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
        assert!(!ids.contains(&"roo-code"));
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
        assert!(!detection.rows.iter().any(|row| row.client_id == "roo-code"));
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

    #[cfg(windows)]
    #[test]
    fn windows_locality_rejects_unc_and_accepts_a_local_drive() {
        assert!(!is_local_windows_path(Path::new(r"\\server\share\bin")));
        assert!(!is_local_windows_path(Path::new(
            r"\\?\UNC\server\share\bin"
        )));
        assert!(is_local_windows_path(Path::new(r"C:\Windows")));
        assert_eq!(
            raw_volume_root(Path::new(r"C:\Windows")),
            Some(PathBuf::from(r"C:\"))
        );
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
