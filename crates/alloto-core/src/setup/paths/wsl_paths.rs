//! Verified WSL2 path mapping.
//!
//! A [`WslRuntimeProof`] is built from one out-of-band snapshot of a running
//! distribution: its registry GUID, the Linux home directory, the Windows drive
//! mounts, and the canonical physical resolution of the client folder and file
//! that the scan asked the distribution for. Nothing here starts a distribution,
//! reads a client file, or guesses a physical target.
//!
//! Linux paths are validated as strings rather than `std::path::Path`s, so the
//! same proof maps identically on every build host. A canonical physical target
//! on a verified Windows drive mount maps straight to the native `C:\...`
//! spelling; every other target maps through the distribution share, trying
//! `\\wsl.localhost\<distro>` first and `\\wsl$\<distro>` second with a bounded
//! probe. A resolved target on an unverified mount or a pseudo filesystem is
//! refused rather than written through a guessed spelling.

#[cfg(test)]
use std::collections::BTreeMap;
use std::fmt;
#[cfg(test)]
use std::path::PathBuf;
use std::time::Duration;

#[cfg(test)]
use super::super::types::Target;
use super::super::types::{ErrorCode, Issue, Scope};
#[cfg(test)]
use super::{Platform, TargetContext};

/// How long one UNC share root probe may take before the next spelling is tried.
pub(crate) const WSL_SHARE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The two Windows share spellings for one distribution, in probe order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum WslShareKind {
    Localhost,
    LegacyDollar,
}

impl WslShareKind {
    pub(crate) const ORDER: [Self; 2] = [Self::Localhost, Self::LegacyDollar];

    pub(crate) fn host(self) -> &'static str {
        match self {
            Self::Localhost => "wsl.localhost",
            Self::LegacyDollar => "wsl$",
        }
    }

    pub(crate) fn root_unc(self, distro: &str) -> String {
        format!(r"\\{}\{}", self.host(), distro)
    }
}

/// A canonical absolute path inside a distribution, always spelled with `/`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct LinuxPath(String);

impl fmt::Debug for LinuxPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl fmt::Display for LinuxPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn path_issue(message: &str) -> Issue {
    Issue::new(ErrorCode::UnsafePath, message)
}

fn has_control(text: &str) -> bool {
    text.chars()
        .any(|ch| ch == '\0' || (ch as u32) < 0x20 || ch == '\u{7f}')
}

fn valid_linux_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name.contains('/')
        && !name.contains('\\')
        && !has_control(name)
}

impl LinuxPath {
    pub(crate) fn parse(raw: &str) -> Result<Self, Issue> {
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(path_issue("A WSL path must be an absolute Linux path."));
        }
        if has_control(raw) || raw.contains('\\') {
            return Err(path_issue(
                "A WSL path contains a control character or a Windows separator.",
            ));
        }
        if raw.len() > 1 && raw.ends_with('/') {
            return Err(path_issue(
                "A WSL path must be canonical without a trailing slash.",
            ));
        }
        if raw != "/" {
            for component in raw[1..].split('/') {
                if !valid_linux_component(component) {
                    return Err(path_issue(
                        "A WSL path contains an empty, relative or oversized component.",
                    ));
                }
            }
        }
        Ok(Self(raw.to_owned()))
    }

    pub(crate) fn root() -> Self {
        Self("/".to_owned())
    }

    /// Convert a default configuration path built from a Linux home through
    /// `std::path::PathBuf` on the Windows host. Adapter defaults never contain
    /// a literal backslash, so a host separator is normalized back to `/`
    /// before the strict syntax check. Explicit snapshot paths must use
    /// [`LinuxPath::parse`] directly and are never normalized.
    #[cfg(test)]
    pub(crate) fn from_adapter_path(path: &std::path::Path) -> Result<Self, Issue> {
        let text = path
            .to_str()
            .ok_or_else(|| path_issue("A WSL configuration path is not valid UTF-8."))?;
        let normalized = text.replace('\\', "/");
        Self::parse(&normalized)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn is_windows_safe(&self) -> bool {
        windows_safe_linux_path(self).is_ok()
    }

    pub(crate) fn components(&self) -> std::vec::IntoIter<&str> {
        let text = self.0.strip_prefix('/').unwrap_or("");
        let parts: Vec<&str> = if text.is_empty() {
            Vec::new()
        } else {
            text.split('/').collect()
        };
        parts.into_iter()
    }

    pub(crate) fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub(crate) fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rfind('/') {
            Some(0) => Some(Self::root()),
            Some(index) => Some(Self(self.0[..index].to_owned())),
            None => None,
        }
    }

    pub(crate) fn join_relative(&self, relative: &str) -> Result<Self, Issue> {
        if relative.is_empty() {
            return Ok(self.clone());
        }
        let mut out = self.0.clone();
        for component in relative.split('/') {
            if !valid_linux_component(component) {
                return Err(path_issue(
                    "A WSL relative path is not a safe component list.",
                ));
            }
            if !out.ends_with('/') {
                out.push('/');
            }
            out.push_str(component);
        }
        Ok(Self(out))
    }

    pub(crate) fn starts_with_path(&self, prefix: &Self) -> bool {
        if prefix.is_root() {
            return true;
        }
        self.0 == prefix.0
            || (self.0.starts_with(&prefix.0)
                && self.0.as_bytes().get(prefix.0.len()) == Some(&b'/'))
    }

    /// The relative slash-separated suffix under `prefix`, with no leading `/`.
    pub(crate) fn strip_prefix_path(&self, prefix: &Self) -> Option<&str> {
        if self.0 == prefix.0 {
            return Some("");
        }
        if prefix.is_root() {
            return self.0.strip_prefix('/');
        }
        let rest = self.0.strip_prefix(&prefix.0)?;
        rest.strip_prefix('/')
    }
}

fn is_reserved_windows_stem(stem: &str) -> bool {
    let stem = stem.to_ascii_lowercase();
    if matches!(
        stem.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) {
        return true;
    }
    let bytes = stem.as_bytes();
    bytes.len() == 4
        && (bytes.starts_with(b"com") || bytes.starts_with(b"lpt"))
        && (b'1'..=b'9').contains(&bytes[3])
}

/// One name a Windows path parser would reinterpret, alias, or refuse.
pub(crate) fn is_windows_safe_name(name: &str) -> bool {
    windows_safe_component(name)
}

fn windows_safe_component(name: &str) -> bool {
    if !valid_linux_component(name) {
        return false;
    }
    if name
        .chars()
        .any(|ch| matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name);
    !is_reserved_windows_stem(stem)
}

pub(crate) fn windows_safe_linux_path(path: &LinuxPath) -> Result<(), Issue> {
    if path.components().any(|name| !windows_safe_component(name)) {
        return Err(path_issue(
            "A WSL path component cannot be addressed faithfully through Windows.",
        ));
    }
    Ok(())
}

/// One verified WSL mount of a Windows drive, e.g. `/mnt/c` for `C:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslDriveMount {
    linux: LinuxPath,
    drive: char,
}

impl WslDriveMount {
    pub(crate) fn new(linux_mount: &str, drive: char) -> Result<Self, Issue> {
        let drive = drive.to_ascii_uppercase();
        if !drive.is_ascii_uppercase() {
            return Err(path_issue("A WSL drive mount must name one Windows drive."));
        }
        let linux = LinuxPath::parse(linux_mount)?;
        if linux.is_root() {
            return Err(path_issue("A WSL drive mount cannot be the distro root."));
        }
        windows_safe_linux_path(&linux)?;
        let first = linux.components().next().unwrap_or("");
        if matches!(first, "proc" | "sys" | "dev" | "run" | "host" | "host_mnt") {
            return Err(path_issue(
                "A WSL drive mount cannot name a pseudo filesystem or host share.",
            ));
        }
        Ok(Self { linux, drive })
    }

    #[cfg(test)]
    pub(crate) fn linux(&self) -> &LinuxPath {
        &self.linux
    }

    #[cfg(test)]
    pub(crate) fn drive(&self) -> char {
        self.drive
    }
}

/// Role of one proven mount-table record in the distribution namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WslMountRole {
    /// A verified whole-drive Windows DriveFs mount for this drive letter.
    WindowsDrive(char),
    /// Vetted distribution root storage mounted at `/`.
    DistroRoot,
    /// Any other mount: bind mount, nested filesystem, pseudo filesystem or
    /// unverified record. Paths at or beneath it are refused.
    Unmapped,
}

/// One proven mount record: a canonical mount point and its proven role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslMountEntry {
    linux: LinuxPath,
    role: WslMountRole,
}

impl WslMountEntry {
    /// A verified whole-drive Windows drive mount. Uses the same validation as
    /// [`WslDriveMount::new`]: a canonical non-root, Windows-safe mount point
    /// that is not a pseudo filesystem or host share.
    pub(crate) fn drive(linux_mount: &str, drive: char) -> Result<Self, Issue> {
        let mount = WslDriveMount::new(linux_mount, drive)?;
        Ok(Self {
            linux: mount.linux,
            role: WslMountRole::WindowsDrive(mount.drive),
        })
    }

    /// The vetted distribution root mount at `/`.
    pub(crate) fn distro_root() -> Self {
        Self {
            linux: LinuxPath::root(),
            role: WslMountRole::DistroRoot,
        }
    }

    /// A mount point with no verified Windows mapping. The distribution root
    /// is accepted here too: an unvetted root blocks distro-share mapping.
    pub(crate) fn unmapped(linux_mount: &str) -> Result<Self, Issue> {
        let linux = LinuxPath::parse(linux_mount)?;
        Ok(Self {
            linux,
            role: WslMountRole::Unmapped,
        })
    }

    #[cfg(test)]
    pub(crate) fn role(&self) -> WslMountRole {
        self.role
    }
}

/// How the effective deepest mount of a physical path may be used.
enum MountUse<'a> {
    Drive { linux: &'a LinuxPath, drive: char },
    DistroRoot,
}

fn mount_role_rank(role: WslMountRole) -> (u8, char) {
    match role {
        WslMountRole::WindowsDrive(drive) => (0, drive),
        WslMountRole::DistroRoot => (1, '\0'),
        WslMountRole::Unmapped => (2, '\0'),
    }
}

fn sort_mount_entries(entries: &mut [WslMountEntry]) {
    entries.sort_by(|left, right| {
        left.linux
            .as_str()
            .cmp(right.linux.as_str())
            .then_with(|| mount_role_rank(left.role).cmp(&mount_role_rank(right.role)))
    });
}

fn normalize_uuid(raw: &str) -> Option<String> {
    let text = raw
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .unwrap_or(raw);
    if text.len() != 36 {
        return None;
    }
    for (index, ch) in text.chars().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if ch != '-' {
                    return None;
                }
            }
            _ => {
                if !ch.is_ascii_hexdigit() {
                    return None;
                }
            }
        }
    }
    Some(text.to_ascii_lowercase())
}

/// Validate the distribution identity and logical Linux home shared by every
/// proof constructor.
fn prove_identity(
    distro: &str,
    distro_guid: &str,
    linux_home: &str,
) -> Result<(String, LinuxPath), Issue> {
    Scope::wsl(distro.to_owned())?;
    if !windows_safe_component(distro) {
        return Err(path_issue(
            "The WSL distribution name cannot be addressed through Windows.",
        ));
    }
    let distro_guid = normalize_uuid(distro_guid)
        .ok_or_else(|| path_issue("The WSL distribution GUID is not valid."))?;
    let linux_home = LinuxPath::parse(linux_home)?;
    if linux_home.is_root() {
        return Err(path_issue(
            "The WSL Linux home directory cannot be the root.",
        ));
    }
    Ok((distro_guid, linux_home))
}

/// The verified runtime facts one snapshot produces for a distribution: the
/// distribution identity, the logical and resolved homes, and the proven mount
/// layout that decides the effective mount for every physical path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslRuntimeProof {
    distro: String,
    distro_guid: String,
    linux_home: LinuxPath,
    /// Canonical resolved home (`readlink -f "$HOME"`), kept separately from
    /// the logical `$HOME` spelling used for adapter paths.
    linux_home_resolved: LinuxPath,
    mounts: Vec<WslMountEntry>,
    running: bool,
}

impl WslRuntimeProof {
    /// Build a proof for a trusted synthetic mount set: verified whole-drive
    /// mounts plus an implicit vetted distro root and no other mounts. Real
    /// probes must use [`Self::from_entries`] with the complete proven layout.
    /// Duplicate drive mount points are rejected outright.
    #[cfg(test)]
    pub(crate) fn new(
        distro: &str,
        distro_guid: &str,
        linux_home: &str,
        mounts: Vec<WslDriveMount>,
        running: bool,
    ) -> Result<Self, Issue> {
        let (distro_guid, linux_home) = prove_identity(distro, distro_guid, linux_home)?;
        // Reject any duplicate spelling outright, even with the same drive, so
        // one snapshot cannot carry contradictory mount facts.
        let mut unique = BTreeMap::new();
        for mount in &mounts {
            if unique
                .insert(mount.linux.as_str().to_owned(), mount.drive)
                .is_some()
            {
                return Err(path_issue(
                    "Two WSL drive mounts claim the same Linux mount point.",
                ));
            }
        }
        let mut entries = Vec::with_capacity(mounts.len() + 1);
        entries.push(WslMountEntry::distro_root());
        for mount in mounts {
            entries.push(WslMountEntry {
                linux: mount.linux,
                role: WslMountRole::WindowsDrive(mount.drive),
            });
        }
        sort_mount_entries(&mut entries);
        Ok(Self {
            distro: distro.to_owned(),
            distro_guid,
            linux_home_resolved: linux_home.clone(),
            linux_home,
            mounts: entries,
            running,
        })
    }

    /// Build a proof from the complete mount layout proven by a fresh probe:
    /// the distribution root mount record (vetted or not), every verified
    /// whole-drive Windows DriveFs mount and every other mount point as an
    /// unmapped boundary. Stacked records are kept so the effective-mount
    /// proof refuses their mount point as ambiguous. A layout without any
    /// record at `/` is unproven and refused.
    pub(crate) fn from_entries(
        distro: &str,
        distro_guid: &str,
        linux_home: &str,
        mut mounts: Vec<WslMountEntry>,
        running: bool,
    ) -> Result<Self, Issue> {
        let (distro_guid, linux_home) = prove_identity(distro, distro_guid, linux_home)?;
        if !mounts.iter().any(|entry| entry.linux.is_root()) {
            return Err(path_issue(
                "The WSL mount layout does not prove the distribution root mount.",
            ));
        }
        sort_mount_entries(&mut mounts);
        Ok(Self {
            distro: distro.to_owned(),
            distro_guid,
            linux_home_resolved: linux_home.clone(),
            linux_home,
            mounts,
            running,
        })
    }

    /// Record the canonical resolved home from the same verified probe.
    /// A resolved home must be an absolute non-root Linux path, and its
    /// effective deepest mount must be a verified Windows drive mount or
    /// vetted distro root storage that is not a pseudo filesystem.
    pub(crate) fn with_resolved_home(mut self, resolved_home: &str) -> Result<Self, Issue> {
        let resolved = LinuxPath::parse(resolved_home)?;
        if resolved.is_root() {
            return Err(path_issue(
                "The WSL resolved home directory cannot be the root.",
            ));
        }
        windows_safe_linux_path(&resolved)?;
        match self.effective_mount(&resolved)? {
            MountUse::Drive { .. } => {}
            MountUse::DistroRoot => {
                let first = resolved.components().next().unwrap_or("");
                if matches!(
                    first,
                    "proc" | "sys" | "dev" | "run" | "mnt" | "media" | "host" | "host_mnt"
                ) {
                    return Err(path_issue(
                        "The WSL resolved home directory is on a mount with no verified Windows mapping.",
                    ));
                }
            }
        }
        self.linux_home_resolved = resolved;
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn distro(&self) -> &str {
        &self.distro
    }

    pub(crate) fn distro_guid(&self) -> &str {
        &self.distro_guid
    }

    #[cfg(test)]
    pub(crate) fn linux_home(&self) -> &LinuxPath {
        &self.linux_home
    }

    /// Canonical home as resolved inside the distribution.
    #[cfg(test)]
    pub(crate) fn resolved_linux_home(&self) -> &LinuxPath {
        &self.linux_home_resolved
    }

    #[cfg(test)]
    pub(crate) fn mounts(&self) -> Vec<WslDriveMount> {
        self.mounts
            .iter()
            .filter_map(|entry| match entry.role {
                WslMountRole::WindowsDrive(drive) => Some(WslDriveMount {
                    linux: entry.linux.clone(),
                    drive,
                }),
                _ => None,
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn entries(&self) -> &[WslMountEntry] {
        &self.mounts
    }

    #[cfg(test)]
    pub(crate) fn is_running(&self) -> bool {
        self.running
    }

    /// Ordinary reads never start a stopped distribution. An explicit user
    /// action starts it first and then presents a fresh proof here.
    pub(crate) fn require_running(&self) -> Result<(), Issue> {
        if self.running {
            Ok(())
        } else {
            Err(Issue::new(
                ErrorCode::FileBusy,
                "The WSL distribution is not running; it was not started.",
            ))
        }
    }

    /// A fresh snapshot taken after an action-only start must describe the same
    /// distribution instance, home, verified drive mounts and root mount
    /// vetting.
    pub(crate) fn ensure_same_runtime(&self, fresh: &Self) -> Result<(), Issue> {
        let same = self.distro.eq_ignore_ascii_case(&fresh.distro)
            && self.distro_guid == fresh.distro_guid
            && self.linux_home == fresh.linux_home
            && self.linux_home_resolved == fresh.linux_home_resolved
            && self.drive_signature() == fresh.drive_signature()
            && self.root_signature() == fresh.root_signature();
        if same {
            Ok(())
        } else {
            Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The WSL distribution changed after it was inspected; nothing was changed. Inspect it again.",
            ))
        }
    }

    fn drive_signature(&self) -> Vec<(&str, char)> {
        let mut drives: Vec<(&str, char)> = self
            .mounts
            .iter()
            .filter_map(|entry| match entry.role {
                WslMountRole::WindowsDrive(drive) => Some((entry.linux.as_str(), drive)),
                _ => None,
            })
            .collect();
        drives.sort_unstable();
        drives
    }

    fn root_signature(&self) -> Vec<(u8, char)> {
        let mut roles: Vec<(u8, char)> = self
            .mounts
            .iter()
            .filter(|entry| entry.linux.is_root())
            .map(|entry| mount_role_rank(entry.role))
            .collect();
        roles.sort_unstable();
        roles
    }

    /// The effective deepest mount record for a canonical physical path. The
    /// mountinfo parser grants roles only to records with proven ancestry. A
    /// mount point claimed by more than one record is stacked and ambiguous,
    /// so it is refused instead of guessing which record is visible. A path
    /// whose effective mount is not a verified whole-drive Windows drive or
    /// vetted distro root is refused rather than mapped across the boundary.
    fn effective_mount(&self, path: &LinuxPath) -> Result<MountUse<'_>, Issue> {
        let mut best: Option<&WslMountEntry> = None;
        let mut ambiguous = false;
        for entry in &self.mounts {
            if !path.starts_with_path(&entry.linux) {
                continue;
            }
            match best {
                None => {
                    best = Some(entry);
                    ambiguous = false;
                }
                Some(current) if entry.linux.as_str().len() > current.linux.as_str().len() => {
                    best = Some(entry);
                    ambiguous = false;
                }
                Some(current) if entry.linux.as_str().len() == current.linux.as_str().len() => {
                    ambiguous = true;
                }
                Some(_) => {}
            }
        }
        if ambiguous {
            return Err(path_issue(
                "The WSL path resolves through stacked or ambiguous mounts.",
            ));
        }
        let entry = best.ok_or_else(|| {
            path_issue("The WSL path has no proven mount in the distribution mount layout.")
        })?;
        match entry.role {
            WslMountRole::WindowsDrive(drive) => Ok(MountUse::Drive {
                linux: &entry.linux,
                drive,
            }),
            WslMountRole::DistroRoot => Ok(MountUse::DistroRoot),
            WslMountRole::Unmapped => Err(path_issue(
                "The WSL path resolves to a mount with no verified Windows mapping.",
            )),
        }
    }

    /// A physical path is authorized only when its effective deepest mount is
    /// a verified whole-drive Windows drive mount or vetted distro root
    /// storage, and a distro-root path is neither root itself nor a pseudo
    /// filesystem path. Bind mounts, nested filesystems, stacked mounts and
    /// pseudo filesystems are refused.
    fn authorize_physical(&self, path: &LinuxPath) -> Result<(), Issue> {
        match self.effective_mount(path)? {
            MountUse::Drive { .. } => Ok(()),
            MountUse::DistroRoot => {
                let first = path.components().next().unwrap_or("");
                if matches!(
                    first,
                    "proc" | "sys" | "dev" | "run" | "mnt" | "media" | "host" | "host_mnt"
                ) {
                    return Err(path_issue(
                        "The WSL path resolves to a mount with no verified Windows mapping.",
                    ));
                }
                if path.is_root() {
                    return Err(path_issue(
                        "The WSL target cannot be the distribution root.",
                    ));
                }
                Ok(())
            }
        }
    }

    fn location_for(
        &self,
        physical: LinuxPath,
        parent: LinuxPath,
    ) -> Result<WslFileLocation, Issue> {
        windows_safe_linux_path(&physical)?;
        windows_safe_linux_path(&parent)?;
        let mount = match self.effective_mount(&physical)? {
            MountUse::Drive { linux, drive } => {
                let relative = physical
                    .strip_prefix_path(linux)
                    .ok_or_else(|| path_issue("The WSL drive mount mapping is ambiguous."))?;
                if relative.is_empty() {
                    return Err(path_issue("The WSL target cannot be a drive mount point."));
                }
                let mut windows = format!("{drive}:\\");
                windows.push_str(&relative.split('/').collect::<Vec<_>>().join("\\"));
                WslHostMount::WindowsDrive { windows, drive }
            }
            MountUse::DistroRoot => {
                let relative = physical
                    .strip_prefix_path(&LinuxPath::root())
                    .filter(|relative| !relative.is_empty())
                    .ok_or_else(|| path_issue("The WSL target cannot be the distribution root."))?;
                let relative = relative.split('/').collect::<Vec<_>>().join("\\");
                WslHostMount::DistroShare { relative }
            }
        };
        Ok(WslFileLocation {
            distro: self.distro.clone(),
            distro_guid: self.distro_guid.clone(),
            #[cfg(test)]
            physical,
            #[cfg(test)]
            parent,
            mount,
        })
    }

    /// Map one logical adapter target to its verified physical target.
    pub(crate) fn resolve_target(
        &self,
        resolved: &WslResolvedTarget,
    ) -> Result<WslTargetPath, Issue> {
        if !resolved.logical_dir.starts_with_path(&self.linux_home) {
            return Err(path_issue(
                "The WSL client folder is not under the verified Linux home directory.",
            ));
        }
        if resolved.logical == resolved.logical_dir
            || !resolved.logical.starts_with_path(&resolved.logical_dir)
        {
            return Err(path_issue(
                "The WSL configuration file is not under its verified client folder.",
            ));
        }
        let relative = resolved
            .logical
            .strip_prefix_path(&resolved.logical_dir)
            .ok_or_else(|| {
                path_issue("The WSL configuration file is outside its client folder.")
            })?;
        windows_safe_linux_path(&resolved.logical)?;
        windows_safe_linux_path(&resolved.physical_dir)?;
        if resolved.physical_dir.is_root() {
            return Err(path_issue(
                "The WSL physical client folder cannot be the distribution root.",
            ));
        }
        self.authorize_physical(&resolved.physical_dir)?;
        let physical = match &resolved.physical_file {
            Some(file) => {
                windows_safe_linux_path(file)?;
                self.authorize_physical(file)?;
                if file.is_root() {
                    return Err(path_issue(
                        "The WSL target cannot be the distribution root.",
                    ));
                }
                file.clone()
            }
            None => {
                let physical = resolved.physical_dir.join_relative(relative)?;
                windows_safe_linux_path(&physical)?;
                self.authorize_physical(&physical)?;
                physical
            }
        };
        let parent = physical
            .parent()
            .ok_or_else(|| path_issue("The WSL target has no parent folder."))?;
        if parent.is_root() {
            return Err(path_issue(
                "A WSL configuration file cannot sit at the distribution root.",
            ));
        }
        let location = self.location_for(physical, parent)?;
        Ok(WslTargetPath {
            #[cfg(test)]
            logical: resolved.logical.clone(),
            location,
        })
    }

    /// Linux configuration defaults for this verified distribution: Linux
    /// platform home and no client-directory overrides from the host or distro.
    #[cfg(test)]
    pub(crate) fn target_context(
        &self,
        target: &Target,
        state_root: PathBuf,
    ) -> Result<TargetContext, Issue> {
        let Some(distro) = target.scope.distro() else {
            return Err(path_issue("A WSL context requires a WSL scope."));
        };
        if !distro.eq_ignore_ascii_case(&self.distro) {
            return Err(path_issue(
                "The WSL target does not match the verified distribution.",
            ));
        }
        Ok(TargetContext {
            client: target.client.clone(),
            scope: target.scope.clone(),
            home: PathBuf::from(self.linux_home.as_str()),
            state_root,
            platform: Platform::Linux,
            dirs: BTreeMap::new(),
            hosted: false,
        })
    }
}

#[cfg(test)]
impl TargetContext {
    /// Build a WSL context from an explicit verified snapshot. The Windows
    /// state root and all native resolution paths are unchanged.
    pub(crate) fn resolve_wsl(
        proof: &WslRuntimeProof,
        target: &Target,
        state_root: PathBuf,
    ) -> Result<Self, Issue> {
        proof.target_context(target, state_root)
    }
}

/// The canonical physical resolution the scan obtained from the distribution.
/// Constructing this type does not verify the link chain; it records what the
/// in-distribution `realpath` step proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslResolvedTarget {
    logical_dir: LinuxPath,
    logical: LinuxPath,
    physical_dir: LinuxPath,
    physical_file: Option<LinuxPath>,
}

impl WslResolvedTarget {
    pub(crate) fn new(
        logical_dir: &str,
        logical: &str,
        physical_dir: &str,
        physical_file: Option<&str>,
    ) -> Result<Self, Issue> {
        let logical_dir = LinuxPath::parse(logical_dir)?;
        let logical = LinuxPath::parse(logical)?;
        let physical_dir = LinuxPath::parse(physical_dir)?;
        let physical_file = match physical_file {
            Some(file) => Some(LinuxPath::parse(file)?),
            None => None,
        };
        if logical_dir.is_root() {
            return Err(path_issue("A WSL client folder cannot be the root."));
        }
        if physical_dir.is_root() {
            return Err(path_issue(
                "A WSL physical client folder cannot be the root.",
            ));
        }
        Ok(Self {
            logical_dir,
            logical,
            physical_dir,
            physical_file,
        })
    }
}

/// How a physical WSL path is reached from Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WslHostMount {
    /// A relative path under the distribution share root, backslash-separated.
    DistroShare { relative: String },
    /// A native Windows drive spelling, e.g. `C:\Users\...\config.toml`.
    WindowsDrive { windows: String, drive: char },
}

/// The canonical mount form recorded with a transaction.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum WslMountForm {
    DistroShare { distro: String, distro_guid: String },
    WindowsDrive { drive: char },
}

/// One concrete host spelling of a distribution share path.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslSharePath {
    pub(crate) kind: WslShareKind,
    pub(crate) unc: String,
}

/// A physical file or sibling in a verified distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslFileLocation {
    distro: String,
    distro_guid: String,
    #[cfg(test)]
    physical: LinuxPath,
    #[cfg(test)]
    parent: LinuxPath,
    mount: WslHostMount,
}

impl WslFileLocation {
    #[cfg(test)]
    pub(crate) fn physical(&self) -> &LinuxPath {
        &self.physical
    }

    #[cfg(test)]
    pub(crate) fn physical_str(&self) -> &str {
        self.physical.as_str()
    }

    #[cfg(test)]
    pub(crate) fn parent(&self) -> &LinuxPath {
        &self.parent
    }

    pub(crate) fn mount(&self) -> &WslHostMount {
        &self.mount
    }

    #[cfg(test)]
    pub(crate) fn mount_form(&self) -> WslMountForm {
        match &self.mount {
            WslHostMount::DistroShare { .. } => WslMountForm::DistroShare {
                distro: self.distro.clone(),
                distro_guid: self.distro_guid.clone(),
            },
            WslHostMount::WindowsDrive { drive, .. } => {
                WslMountForm::WindowsDrive { drive: *drive }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn windows_drive_path(&self) -> Option<&str> {
        match &self.mount {
            WslHostMount::WindowsDrive { windows, .. } => Some(windows),
            WslHostMount::DistroShare { .. } => None,
        }
    }

    pub(crate) fn share_relative(&self) -> Option<&str> {
        match &self.mount {
            WslHostMount::DistroShare { relative } => Some(relative),
            WslHostMount::WindowsDrive { .. } => None,
        }
    }

    /// Primary `\\wsl.localhost` then fallback `\\wsl$` spelling, in that order.
    #[cfg(test)]
    pub(crate) fn share_candidates(&self) -> Result<[WslSharePath; 2], Issue> {
        let Some(relative) = self.share_relative() else {
            return Err(path_issue(
                "A Windows-drive WSL target has no distribution share spelling.",
            ));
        };
        let build = |kind: WslShareKind| WslSharePath {
            kind,
            unc: format!(r"{}\{}", kind.root_unc(&self.distro), relative),
        };
        Ok([
            build(WslShareKind::Localhost),
            build(WslShareKind::LegacyDollar),
        ])
    }

    /// A generated sibling in the same verified physical directory, e.g. a
    /// same-directory stage or displaced original. The name must be one safe
    /// path component; no caller-supplied path is joined when it is not.
    #[cfg(test)]
    pub(crate) fn sibling(&self, name: &str) -> Result<Self, Issue> {
        if !windows_safe_component(name) || name.contains('/') || name.contains('\\') {
            return Err(path_issue(
                "A WSL sibling name must be one Windows-safe path component.",
            ));
        }
        let physical = self.parent.join_relative(name)?;
        let mount = match &self.mount {
            WslHostMount::DistroShare { relative } => {
                let prefix = match relative.rfind('\\') {
                    Some(index) => &relative[..=index],
                    None => "",
                };
                WslHostMount::DistroShare {
                    relative: format!("{prefix}{name}"),
                }
            }
            WslHostMount::WindowsDrive { windows, drive } => {
                let parent_windows = windows
                    .rsplit_once('\\')
                    .map(|(parent, _)| parent)
                    .ok_or_else(|| path_issue("The Windows drive target has no parent."))?;
                WslHostMount::WindowsDrive {
                    windows: format!("{parent_windows}\\{name}"),
                    drive: *drive,
                }
            }
        };
        Ok(Self {
            distro: self.distro.clone(),
            distro_guid: self.distro_guid.clone(),
            physical,
            parent: self.parent.clone(),
            mount,
        })
    }

    #[cfg(test)]
    pub(crate) fn collision_key(&self) -> WslCollisionKey {
        match &self.mount {
            WslHostMount::DistroShare { .. } => WslCollisionKey::DistroShare {
                distro_guid: self.distro_guid.clone(),
                physical: self.physical.as_str().to_owned(),
            },
            WslHostMount::WindowsDrive { windows, .. } => WslCollisionKey::WindowsDrive {
                windows: windows.to_ascii_lowercase(),
            },
        }
    }

    /// Which permission proof applies: an owner-only Linux stage and verified
    /// `chmod go-rwx` on the real Linux path, or the approved native Windows
    /// DACL proof for a file on a Windows drive with no fabricated Unix mode.
    #[cfg(test)]
    pub(crate) fn permission_plan(&self) -> WslPermissionPlan {
        match &self.mount {
            WslHostMount::DistroShare { .. } => WslPermissionPlan::LinuxOwnerOnly {
                physical: self.physical.clone(),
            },
            WslHostMount::WindowsDrive { windows, .. } => WslPermissionPlan::WindowsDaclOnly {
                windows: windows.clone(),
                linux_projection: self.physical.clone(),
            },
        }
    }
}

/// The mapped target: adapter logical path plus verified physical location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslTargetPath {
    #[cfg(test)]
    logical: LinuxPath,
    location: WslFileLocation,
}

impl WslTargetPath {
    #[cfg(test)]
    pub(crate) fn logical(&self) -> &LinuxPath {
        &self.logical
    }

    pub(crate) fn location(&self) -> &WslFileLocation {
        &self.location
    }

    #[cfg(test)]
    pub(crate) fn physical(&self) -> &LinuxPath {
        self.location.physical()
    }

    #[cfg(test)]
    pub(crate) fn physical_str(&self) -> &str {
        self.location.physical_str()
    }

    #[cfg(test)]
    pub(crate) fn parent(&self) -> &LinuxPath {
        self.location.parent()
    }

    #[cfg(test)]
    pub(crate) fn mount_form(&self) -> WslMountForm {
        self.location.mount_form()
    }

    #[cfg(test)]
    pub(crate) fn collision_key(&self) -> WslCollisionKey {
        self.location.collision_key()
    }

    #[cfg(test)]
    pub(crate) fn permission_plan(&self) -> WslPermissionPlan {
        self.location.permission_plan()
    }

    #[cfg(test)]
    pub(crate) fn windows_drive_path(&self) -> Option<&str> {
        self.location.windows_drive_path()
    }

    #[cfg(test)]
    pub(crate) fn share_candidates(&self) -> Result<[WslSharePath; 2], Issue> {
        self.location.share_candidates()
    }

    #[cfg(test)]
    pub(crate) fn sibling(&self, name: &str) -> Result<WslFileLocation, Issue> {
        self.location.sibling(name)
    }
}

/// Where a verified WSL target's permission proof comes from.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WslPermissionPlan {
    LinuxOwnerOnly {
        physical: LinuxPath,
    },
    WindowsDaclOnly {
        windows: String,
        linux_projection: LinuxPath,
    },
}

/// A canonical collision identity. Share paths are matched exactly inside one
/// GUID-bound distribution; drive paths collide with the same native Windows
/// file case-insensitively so a native row and a WSL row never alias unnoticed.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub(crate) enum WslCollisionKey {
    DistroShare {
        distro_guid: String,
        physical: String,
    },
    WindowsDrive {
        windows: String,
    },
}

#[cfg(test)]
impl WslCollisionKey {
    pub(crate) fn collides_with(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::DistroShare {
                    distro_guid: left_guid,
                    physical: left,
                },
                Self::DistroShare {
                    distro_guid: right_guid,
                    physical: right,
                },
            ) => left_guid == right_guid && left == right,
            (Self::WindowsDrive { windows: left }, Self::WindowsDrive { windows: right }) => {
                left.eq_ignore_ascii_case(right)
            }
            _ => false,
        }
    }

    pub(crate) fn as_storage_key(&self) -> String {
        match self {
            Self::DistroShare {
                distro_guid,
                physical,
            } => format!("wsl-share:{distro_guid}:{physical}"),
            Self::WindowsDrive { windows } => format!("native:{windows}"),
        }
    }
}

/// The native collision spelling for a Windows drive path, so native and
/// Windows-drive WSL scopes share one lock/collision key. Accepts `\` or `/`.
#[cfg(test)]
pub(crate) fn native_collision_key(windows: &str) -> Result<WslCollisionKey, Issue> {
    let bytes = windows.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return Err(path_issue(
            "A native collision key requires a drive-qualified Windows path.",
        ));
    }
    let mut normalized = String::with_capacity(windows.len());
    normalized.push(bytes[0].to_ascii_uppercase() as char);
    normalized.push(':');
    normalized.push('\\');
    let rest = &windows[3..];
    for component in rest.split(['\\', '/']) {
        if component.is_empty() {
            continue;
        }
        if !component.is_empty() {
            if !normalized.ends_with('\\') {
                normalized.push('\\');
            }
            normalized.push_str(component);
        }
    }
    Ok(WslCollisionKey::WindowsDrive {
        windows: normalized.to_ascii_lowercase(),
    })
}

/// Which share spelling actually answered for one snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WslShareRoot {
    distro: String,
    distro_guid: String,
    #[cfg(test)]
    kind: WslShareKind,
    root_unc: String,
}

impl WslShareRoot {
    #[cfg(test)]
    pub(crate) fn kind(&self) -> WslShareKind {
        self.kind
    }

    pub(crate) fn root_unc(&self) -> &str {
        &self.root_unc
    }

    /// Host path of `location` under this chosen share root. A location from a
    /// different distribution, GUID, or a Windows drive is refused.
    pub(crate) fn host_path(&self, location: &WslFileLocation) -> Result<String, Issue> {
        if location.distro != self.distro || location.distro_guid != self.distro_guid {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The WSL location belongs to a different verified distribution.",
            ));
        }
        let Some(relative) = location.share_relative() else {
            return Err(path_issue(
                "A Windows-drive WSL target must use the native Windows backend.",
            ));
        };
        if relative.is_empty() {
            return Err(path_issue("The WSL share path is empty."));
        }
        Ok(format!(r"{}\{}", self.root_unc, relative))
    }
}

/// Try the primary share, then the fallback, through a caller-supplied bounded
/// probe. A stopped distribution is refused before any probe runs.
pub(crate) fn resolve_share_root_with<F>(
    proof: &WslRuntimeProof,
    mut probe: F,
) -> Result<WslShareRoot, Issue>
where
    F: FnMut(&str) -> Result<bool, Issue>,
{
    proof.require_running()?;
    let mut busy = false;
    for kind in WslShareKind::ORDER {
        let root = kind.root_unc(&proof.distro);
        match probe(&root) {
            Ok(true) => {
                return Ok(WslShareRoot {
                    distro: proof.distro.clone(),
                    distro_guid: proof.distro_guid.clone(),
                    #[cfg(test)]
                    kind,
                    root_unc: root,
                });
            }
            Ok(false) => {}
            Err(issue) => {
                if issue.code == ErrorCode::FileBusy {
                    busy = true;
                }
            }
        }
    }
    let message = if busy {
        "The WSL distribution shares did not answer within five seconds; nothing was read or changed."
    } else {
        "The WSL distribution files could not be reached through either Windows share; nothing was read or changed."
    };
    Err(Issue::new(
        if busy {
            ErrorCode::FileBusy
        } else {
            ErrorCode::PermissionDenied
        },
        message,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/home/alice";
    const DISTRO: &str = "Ubuntu-22.04";
    const GUID: &str = "12345678-1234-5678-9abc-123456789abc";
    const OTHER_GUID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    fn mounts() -> Vec<WslDriveMount> {
        vec![
            WslDriveMount::new("/mnt/c", 'C').unwrap(),
            WslDriveMount::new("/mnt/d", 'D').unwrap(),
        ]
    }

    fn proof() -> WslRuntimeProof {
        WslRuntimeProof::new(DISTRO, GUID, HOME, mounts(), true).unwrap()
    }

    fn resolved(
        logical_dir: &str,
        logical: &str,
        physical_dir: &str,
        physical_file: Option<&str>,
    ) -> WslResolvedTarget {
        WslResolvedTarget::new(logical_dir, logical, physical_dir, physical_file).unwrap()
    }

    #[test]
    fn maps_home_file_to_primary_and_legacy_share_candidates() {
        let proof = proof();
        let target = proof
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                None,
            ))
            .unwrap();
        assert_eq!(
            target.logical(),
            &LinuxPath::parse("/home/alice/.claude/settings.json").unwrap()
        );
        assert_eq!(
            target.physical(),
            &LinuxPath::parse("/home/alice/.claude/settings.json").unwrap()
        );
        assert_eq!(
            target.parent(),
            &LinuxPath::parse("/home/alice/.claude").unwrap()
        );
        assert_eq!(
            target.location().share_relative(),
            Some(r"home\alice\.claude\settings.json")
        );
        let candidates = target.share_candidates().unwrap();
        assert_eq!(candidates[0].kind, WslShareKind::Localhost);
        assert_eq!(
            candidates[0].unc,
            r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\settings.json"
        );
        assert_eq!(candidates[1].kind, WslShareKind::LegacyDollar);
        assert_eq!(
            candidates[1].unc,
            r"\\wsl$\Ubuntu-22.04\home\alice\.claude\settings.json"
        );
        assert_eq!(
            target.mount_form(),
            WslMountForm::DistroShare {
                distro: DISTRO.to_owned(),
                distro_guid: GUID.to_owned(),
            }
        );
        assert_eq!(target.windows_drive_path(), None);
        assert_eq!(
            target.permission_plan(),
            WslPermissionPlan::LinuxOwnerOnly {
                physical: LinuxPath::parse("/home/alice/.claude/settings.json").unwrap()
            }
        );
        let stage = target.sibling(".alloto-stage-1-settings.json").unwrap();
        assert_eq!(
            stage.physical_str(),
            "/home/alice/.claude/.alloto-stage-1-settings.json"
        );
        assert_eq!(
            stage.share_relative(),
            Some(r"home\alice\.claude\.alloto-stage-1-settings.json")
        );
        assert_ne!(stage.collision_key(), target.collision_key());

        // An existing file whose realpath is its default location maps the same way.
        let existing = proof
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                Some("/home/alice/.claude/settings.json"),
            ))
            .unwrap();
        assert_eq!(existing, target);
    }

    #[test]
    fn symlink_to_a_windows_drive_maps_directly_to_native_drive_spelling() {
        let proof = proof();
        let target = proof
            .resolve_target(&resolved(
                "/home/alice/.codex",
                "/home/alice/.codex/config.toml",
                "/mnt/c/Users/alice/.codex",
                None,
            ))
            .unwrap();
        assert_eq!(
            target.logical(),
            &LinuxPath::parse("/home/alice/.codex/config.toml").unwrap()
        );
        assert_eq!(
            target.physical(),
            &LinuxPath::parse("/mnt/c/Users/alice/.codex/config.toml").unwrap()
        );
        assert_eq!(
            target.parent(),
            &LinuxPath::parse("/mnt/c/Users/alice/.codex").unwrap()
        );
        assert_eq!(
            target.windows_drive_path(),
            Some(r"C:\Users\alice\.codex\config.toml")
        );
        assert!(target.share_candidates().is_err());
        assert_eq!(
            target.mount_form(),
            WslMountForm::WindowsDrive { drive: 'C' }
        );
        assert_eq!(
            target.permission_plan(),
            WslPermissionPlan::WindowsDaclOnly {
                windows: r"C:\Users\alice\.codex\config.toml".to_owned(),
                linux_projection: LinuxPath::parse("/mnt/c/Users/alice/.codex/config.toml")
                    .unwrap(),
            }
        );
        // Native and WSL rows collide on the same Windows file regardless of case
        // or separator spelling, while a different drive letter does not.
        let native = native_collision_key(r"C:\Users\alice\.codex\config.toml").unwrap();
        let native_alt = native_collision_key("c:/USERS/ALICE/.codex/Config.TOML").unwrap();
        let other_drive = native_collision_key(r"D:\Users\alice\.codex\config.toml").unwrap();
        let key = target.collision_key();
        assert!(key.collides_with(&native));
        assert!(key.collides_with(&native_alt));
        assert!(!key.collides_with(&other_drive));
        assert_eq!(key, native);
        assert_eq!(
            key.as_storage_key(),
            r"native:c:\users\alice\.codex\config.toml"
        );

        let displaced = target.sibling(".alloto-displaced-1-config.toml").unwrap();
        assert_eq!(
            displaced.windows_drive_path(),
            Some(r"C:\Users\alice\.codex\.alloto-displaced-1-config.toml")
        );
        assert_eq!(
            displaced.physical_str(),
            "/mnt/c/Users/alice/.codex/.alloto-displaced-1-config.toml"
        );
        assert_ne!(displaced.collision_key(), key);

        // A leaf symlink on the distro side pointing to a Windows drive resolves
        // to the leaf's physical parent, not the logical client folder.
        let leaf = proof
            .resolve_target(&resolved(
                "/home/alice/.config/opencode",
                "/home/alice/.config/opencode/opencode.json",
                "/home/alice/.config/opencode",
                Some("/mnt/d/keys/opencode.json"),
            ))
            .unwrap();
        assert_eq!(leaf.physical_str(), "/mnt/d/keys/opencode.json");
        assert_eq!(leaf.parent().as_str(), "/mnt/d/keys");
        assert_eq!(leaf.windows_drive_path(), Some(r"D:\keys\opencode.json"));
        let sibling = leaf.sibling("opencode.json.alloto").unwrap();
        assert_eq!(
            sibling.windows_drive_path(),
            Some(r"D:\keys\opencode.json.alloto")
        );
    }

    #[test]
    fn symlink_elsewhere_in_the_distro_uses_the_physical_share_path() {
        let proof = proof();
        let target = proof
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/tools/claude",
                None,
            ))
            .unwrap();
        assert_eq!(
            target.logical().as_str(),
            "/home/alice/.claude/settings.json"
        );
        assert_eq!(
            target.physical().as_str(),
            "/opt/tools/claude/settings.json"
        );
        assert_eq!(
            target.location().share_relative(),
            Some(r"opt\tools\claude\settings.json")
        );
        let candidates = target.share_candidates().unwrap();
        assert_eq!(
            candidates[0].unc,
            r"\\wsl.localhost\Ubuntu-22.04\opt\tools\claude\settings.json"
        );
        assert_eq!(
            target.permission_plan(),
            WslPermissionPlan::LinuxOwnerOnly {
                physical: LinuxPath::parse("/opt/tools/claude/settings.json").unwrap()
            }
        );

        // Two logical folders resolving to the same physical file collide, even
        // when the link spellings differ.
        let alias = proof
            .resolve_target(&resolved(
                "/home/alice/.claude-alt",
                "/home/alice/.claude-alt/settings.json",
                "/opt/tools/claude",
                Some("/opt/tools/claude/settings.json"),
            ))
            .unwrap();
        assert_ne!(alias.logical(), target.logical());
        assert_eq!(alias.physical(), target.physical());
        assert_eq!(alias.collision_key(), target.collision_key());
        assert!(alias.collision_key().collides_with(&target.collision_key()));

        // A leaf symlink to a distro-internal location also opens at the real
        // leaf's parent.
        let leaf = proof
            .resolve_target(&resolved(
                "/home/alice/.codex",
                "/home/alice/.codex/config.toml",
                "/home/alice/.codex",
                Some("/srv/keys/codex.toml"),
            ))
            .unwrap();
        assert_eq!(leaf.physical_str(), "/srv/keys/codex.toml");
        assert_eq!(leaf.parent().as_str(), "/srv/keys");
        assert_eq!(
            leaf.location().share_relative(),
            Some(r"srv\keys\codex.toml")
        );
        let sibling = leaf.sibling(".alloto-stage-1-codex.toml").unwrap();
        assert_eq!(
            sibling.share_relative(),
            Some(r"srv\keys\.alloto-stage-1-codex.toml")
        );
        assert_eq!(
            sibling.physical_str(),
            "/srv/keys/.alloto-stage-1-codex.toml"
        );
    }

    #[test]
    fn rejects_ambiguous_unverified_or_unrepresentable_paths() {
        // Duplicate or impossible mount facts.
        let duplicate = WslRuntimeProof::new(
            DISTRO,
            GUID,
            HOME,
            vec![
                WslDriveMount::new("/mnt/c", 'C').unwrap(),
                WslDriveMount::new("/mnt/c", 'D').unwrap(),
            ],
            true,
        );
        assert_eq!(duplicate.unwrap_err().code, ErrorCode::UnsafePath);
        let same_twice = WslRuntimeProof::new(
            DISTRO,
            GUID,
            HOME,
            vec![
                WslDriveMount::new("/mnt/c", 'C').unwrap(),
                WslDriveMount::new("/mnt/c", 'C').unwrap(),
            ],
            true,
        );
        assert!(same_twice.is_err());
        for (mount, drive) in [
            ("/", 'C'),
            ("/proc/c", 'C'),
            ("/sys/c", 'C'),
            ("/dev/c", 'C'),
            ("/run/c", 'C'),
            ("/host/c", 'C'),
            ("relative/c", 'C'),
            ("/mnt/c/../c", 'C'),
            (r"/mnt/c\d", 'C'),
            ("/mnt/CON", 'C'),
            ("/mnt/c", '1'),
            ("/mnt/c", '/'),
        ] {
            assert!(
                WslDriveMount::new(mount, drive).is_err(),
                "accepted mount {mount:?} drive {drive:?}"
            );
        }
        assert_eq!(
            WslDriveMount::new("/mnt/c", 'c').unwrap().drive(),
            'C',
            "drive letters are normalized to uppercase"
        );

        // Invalid runtime facts.
        for (distro, guid, home) in [
            ("Ubuntu/evil", GUID, HOME),
            ("-Ubuntu", GUID, HOME),
            ("CON", GUID, HOME),
            (DISTRO, "not-a-guid", HOME),
            (DISTRO, GUID, "/"),
            (DISTRO, GUID, "home/alice"),
            (DISTRO, GUID, "/home/../etc"),
            (DISTRO, GUID, "/home//alice"),
            (DISTRO, GUID, "/home/alice/"),
            (DISTRO, GUID, "/home\\alice"),
            (DISTRO, GUID, "/home/alice\0"),
        ] {
            assert!(
                WslRuntimeProof::new(distro, guid, home, mounts(), true).is_err(),
                "accepted {distro:?} {guid:?} {home:?}"
            );
        }
        assert!(WslRuntimeProof::new(DISTRO, &format!("{{{GUID}}}"), HOME, mounts(), true).is_ok());

        let proof = proof();
        let bad_targets = [
            // Logical paths outside the verified home or client folder.
            (
                "/opt/tools/claude",
                "/opt/tools/claude/settings.json",
                "/opt/tools/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.other/settings.json",
                "/home/alice/.claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude",
                "/home/alice/.claude",
                None,
            ),
            (
                "/home/alice",
                "/home/bob/settings.json",
                "/home/alice",
                None,
            ),
            // Unverified or pseudo mounts.
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/mnt/e/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/mnt/cd/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/mnt/c2/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/media/usb/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/mnt/wsl/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/proc/self/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/sys/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/dev/shm/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/run/user/1000/claude",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/mnt/c",
                Some("/mnt/c"),
            ),
            // Leaf links to unverified places.
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                Some("/proc/1/environ"),
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                Some("/mnt/e/keys"),
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                Some("/settings.json"),
            ),
            // Components Windows would reinterpret or refuse.
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/a:b",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/CON",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/NUL.txt",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/COM1",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/trail.",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/trail ",
                None,
            ),
            (
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/star*",
                None,
            ),
        ];
        for (logical_dir, logical, physical_dir, physical_file) in bad_targets {
            let input = resolved(logical_dir, logical, physical_dir, physical_file);
            let error = proof.resolve_target(&input).unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::UnsafePath,
                "accepted {logical_dir} {logical} {physical_dir} {physical_file:?}"
            );
        }

        // A drive-spelled component must not be treated as an unbounded mount prefix.
        let cfile = proof
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/opt/compiler",
                None,
            ))
            .unwrap();
        assert_eq!(
            cfile.location().share_relative(),
            Some(r"opt\compiler\settings.json")
        );

        // A home directory Windows cannot spell fails mapping, not silently aliases.
        let odd_home = WslRuntimeProof::new(DISTRO, GUID, "/home/a:b", mounts(), true).unwrap();
        let input = resolved(
            "/home/a:b/.claude",
            "/home/a:b/.claude/settings.json",
            "/home/a:b/.claude",
            None,
        );
        assert!(odd_home.resolve_target(&input).is_err());

        // Sibling names are single Windows-safe components only.
        let base = proof
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                None,
            ))
            .unwrap();
        for name in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            r"a\b",
            "CON",
            "nul.json",
            "trail.",
            "trail ",
            "a:b",
            "a*b",
        ] {
            assert!(base.sibling(name).is_err(), "accepted sibling {name:?}");
        }
        assert!(base.sibling("plain-settings.json").is_ok());
    }

    #[test]
    fn share_fallback_tries_localhost_then_legacy_with_a_bounded_probe() {
        let proof = proof();
        let mut calls = Vec::new();
        let root = resolve_share_root_with(&proof, |root| {
            calls.push(root.to_owned());
            Ok(root.contains("wsl$"))
        })
        .unwrap();
        assert_eq!(
            calls,
            vec![
                r"\\wsl.localhost\Ubuntu-22.04".to_owned(),
                r"\\wsl$\Ubuntu-22.04".to_owned(),
            ]
        );
        assert_eq!(root.kind(), WslShareKind::LegacyDollar);
        assert_eq!(root.root_unc(), r"\\wsl$\Ubuntu-22.04");
        let target = proof
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                None,
            ))
            .unwrap();
        assert_eq!(
            root.host_path(target.location()).unwrap(),
            r"\\wsl$\Ubuntu-22.04\home\alice\.claude\settings.json"
        );

        // A reachable primary is used immediately and the fallback is never probed.
        let mut calls = Vec::new();
        let root = resolve_share_root_with(&proof, |root| {
            calls.push(root.to_owned());
            Ok(true)
        })
        .unwrap();
        assert_eq!(calls, vec![r"\\wsl.localhost\Ubuntu-22.04".to_owned()]);
        assert_eq!(root.kind(), WslShareKind::Localhost);

        // A timed-out primary falls back, and both timing out is reported busy.
        let mut calls = 0;
        let root = resolve_share_root_with(&proof, |root| {
            calls += 1;
            if root.contains("wsl$") {
                Ok(true)
            } else {
                Err(Issue::code(ErrorCode::FileBusy))
            }
        })
        .unwrap();
        assert_eq!(root.kind(), WslShareKind::LegacyDollar);
        assert_eq!(calls, 2);
        let error =
            resolve_share_root_with(&proof, |_| Err(Issue::code(ErrorCode::FileBusy))).unwrap_err();
        assert_eq!(error.code, ErrorCode::FileBusy);
        let error = resolve_share_root_with(&proof, |_| Ok(false)).unwrap_err();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(error.message.contains("either Windows share"));

        // A stopped distribution is refused before any probe could start it.
        let stopped = WslRuntimeProof::new(DISTRO, GUID, HOME, mounts(), false).unwrap();
        let mut called = false;
        let error = resolve_share_root_with(&stopped, |_| {
            called = true;
            Ok(true)
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::FileBusy);
        assert!(!called, "a stopped distro must not be probed");
        assert_eq!(
            stopped.require_running().unwrap_err().code,
            ErrorCode::FileBusy
        );
    }

    #[test]
    fn snapshot_races_and_cross_distro_locations_are_refused() {
        let proof = proof();
        let started = WslRuntimeProof::new(DISTRO, GUID, HOME, mounts(), false).unwrap();
        assert!(
            proof.ensure_same_runtime(&started).is_ok(),
            "running flag may change"
        );
        for fresh in [
            WslRuntimeProof::new(DISTRO, OTHER_GUID, HOME, mounts(), true).unwrap(),
            WslRuntimeProof::new(DISTRO, GUID, "/home/alice2", mounts(), true).unwrap(),
            WslRuntimeProof::new(
                DISTRO,
                GUID,
                HOME,
                vec![WslDriveMount::new("/mnt/c", 'C').unwrap()],
                true,
            )
            .unwrap(),
            WslRuntimeProof::new("Debian", GUID, HOME, mounts(), true).unwrap(),
        ] {
            assert_eq!(
                proof.ensure_same_runtime(&fresh).unwrap_err().code,
                ErrorCode::RecoveryRequired
            );
        }

        let target = proof
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                None,
            ))
            .unwrap();
        let mut calls = 0;
        let root = resolve_share_root_with(&proof, |_| {
            calls += 1;
            Ok(true)
        })
        .unwrap();
        assert_eq!(calls, 1);
        let other = WslRuntimeProof::new(DISTRO, OTHER_GUID, HOME, mounts(), true).unwrap();
        let other_target = other
            .resolve_target(&resolved(
                "/home/alice/.claude",
                "/home/alice/.claude/settings.json",
                "/home/alice/.claude",
                None,
            ))
            .unwrap();
        assert_eq!(
            root.host_path(other_target.location()).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        assert_ne!(target.collision_key(), other_target.collision_key());
        assert!(
            !target
                .collision_key()
                .collides_with(&other_target.collision_key())
        );

        // A drive location is never accepted by a distribution share root.
        let drive = proof
            .resolve_target(&resolved(
                "/home/alice/.codex",
                "/home/alice/.codex/config.toml",
                "/mnt/c/Users/alice/.codex",
                None,
            ))
            .unwrap();
        assert!(root.host_path(drive.location()).is_err());
    }

    #[test]
    fn wsl_context_uses_linux_defaults_and_ignores_host_overrides() {
        let proof = proof();
        let target = Target::wsl("claude-code", DISTRO).unwrap();
        let state = PathBuf::from("/host/state/alloto");
        let context = TargetContext::resolve_wsl(&proof, &target, state.clone()).unwrap();
        assert_eq!(context.platform, Platform::Linux);
        assert_eq!(context.home, PathBuf::from(HOME));
        assert_eq!(context.state_root, state);
        assert_eq!(
            context.scope,
            Scope::Wsl {
                distro: DISTRO.to_owned()
            }
        );
        assert_eq!(context.key(), format!("claude-code@wsl:{DISTRO}"));
        assert!(
            context.dirs.is_empty(),
            "distro/host directory overrides are ignored"
        );
        assert!(!context.hosted);
        let default = PathBuf::from("/home/alice/.claude");
        assert_eq!(context.client_dir(|| default.clone()), default);
        assert_eq!(
            context.allowed_roots(),
            vec![PathBuf::from(HOME), state],
            "a WSL context never adds native Windows app-data roots"
        );

        // A native target cannot be resolved as WSL, and a mismatched distro is refused.
        let native = Target::native("claude-code").unwrap();
        assert!(TargetContext::resolve_wsl(&proof, &native, PathBuf::from("/state")).is_err());
        let other = Target::wsl("claude-code", "Debian").unwrap();
        assert!(TargetContext::resolve_wsl(&proof, &other, PathBuf::from("/state")).is_err());

        // Adapter paths joined on Windows may carry a host separator; explicit
        // proof paths may not.
        let adapter = LinuxPath::from_adapter_path(std::path::Path::new(
            r"/home/alice\.claude\settings.json",
        ))
        .unwrap();
        assert_eq!(adapter.as_str(), "/home/alice/.claude/settings.json");
        assert!(LinuxPath::parse(r"/home/alice\.claude").is_err());
        assert_eq!(
            LinuxPath::parse("/home/alice/.claude").unwrap().parent(),
            Some(LinuxPath::parse("/home/alice").unwrap())
        );
        assert_eq!(
            LinuxPath::parse("/home").unwrap().parent(),
            Some(LinuxPath::root())
        );
        assert_eq!(LinuxPath::root().parent(), None);
        assert!(
            !LinuxPath::parse("/home/alice2")
                .unwrap()
                .starts_with_path(&LinuxPath::parse("/home/alice").unwrap())
        );
    }

    #[test]
    fn native_collision_keys_require_a_drive_qualified_path() {
        let key = native_collision_key(r"C:\Users\alice\config.toml").unwrap();
        assert_eq!(key.as_storage_key(), r"native:c:\users\alice\config.toml");
        let alt = native_collision_key("C:/Users/alice/config.toml").unwrap();
        assert!(key.collides_with(&alt));
        let drive = WslCollisionKey::WindowsDrive {
            windows: r"c:\users\alice\config.toml".to_owned(),
        };
        assert!(key.collides_with(&drive));
        assert!(native_collision_key(r"\\wsl.localhost\Ubuntu\home\alice").is_err());
        assert!(native_collision_key(r"C:relative").is_err());
        assert!(native_collision_key("relative\\path").is_err());
        let share = WslCollisionKey::DistroShare {
            distro_guid: GUID.to_owned(),
            physical: "/home/alice/config.toml".to_owned(),
        };
        assert!(!share.collides_with(&WslCollisionKey::DistroShare {
            distro_guid: GUID.to_owned(),
            physical: "/home/Alice/config.toml".to_owned(),
        }));
        assert_eq!(
            share.as_storage_key(),
            format!("wsl-share:{GUID}:/home/alice/config.toml")
        );
    }

    #[test]
    fn resolved_home_is_bound_to_the_runtime_identity() {
        let resolved_proof = proof().with_resolved_home("/opt/real-home").unwrap();
        assert_eq!(
            resolved_proof.resolved_linux_home(),
            &LinuxPath::parse("/opt/real-home").unwrap()
        );
        assert_eq!(
            resolved_proof.linux_home(),
            &LinuxPath::parse(HOME).unwrap(),
            "logical home spelling is preserved for adapter paths"
        );
        let same = proof().with_resolved_home("/opt/real-home").unwrap();
        assert!(resolved_proof.ensure_same_runtime(&same).is_ok());

        // A changed resolved home is a different runtime even when `$HOME` is
        // unchanged; a symlinked home that retargets must be refused.
        let changed = proof().with_resolved_home("/opt/other-home").unwrap();
        assert_eq!(
            resolved_proof
                .ensure_same_runtime(&changed)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        // Root, relative, pseudo and unverified-mount resolved homes fail.
        for bad in [
            "/",
            "home/alice",
            "/proc/self",
            "/mnt/e/Users/alice",
            "/opt/CON",
        ] {
            assert!(proof().with_resolved_home(bad).is_err(), "accepted {bad}");
        }
        // A resolved home on a verified drive mount is accepted.
        let mapped = proof().with_resolved_home("/mnt/c/Users/alice").unwrap();
        assert_eq!(mapped.resolved_linux_home().as_str(), "/mnt/c/Users/alice");
    }

    #[test]
    fn mount_alias_spellings_collide_on_the_same_windows_file() {
        // Two Linux mount points that map the same Windows drive are aliases of
        // one host file. Their collision keys must match even though the Linux
        // physical paths differ.
        let proof = WslRuntimeProof::new(
            DISTRO,
            GUID,
            HOME,
            vec![
                WslDriveMount::new("/mnt/c", 'C').unwrap(),
                WslDriveMount::new("/mnt/win", 'C').unwrap(),
            ],
            true,
        )
        .unwrap();
        let first = proof
            .resolve_target(&resolved(
                "/home/alice/.codex",
                "/home/alice/.codex/config.toml",
                "/mnt/c/Users/alice/.codex",
                None,
            ))
            .unwrap();
        let alias = proof
            .resolve_target(&resolved(
                "/home/alice/.codex",
                "/home/alice/.codex/config.toml",
                "/mnt/win/Users/alice/.codex",
                None,
            ))
            .unwrap();
        assert_ne!(first.physical(), alias.physical());
        assert_eq!(
            first.windows_drive_path(),
            Some(r"C:\Users\alice\.codex\config.toml")
        );
        assert_eq!(first.windows_drive_path(), alias.windows_drive_path());
        assert_eq!(first.collision_key(), alias.collision_key());
        assert!(first.collision_key().collides_with(&alias.collision_key()));
        let native = native_collision_key(r"c:\users\alice\.codex\config.toml").unwrap();
        assert!(first.collision_key().collides_with(&native));

        // A nested longer mount wins deterministically: a second mount alias
        // below /mnt/c still maps to the same C: file and collides.
        let nested = WslRuntimeProof::new(
            DISTRO,
            GUID,
            HOME,
            vec![
                WslDriveMount::new("/mnt/c", 'C').unwrap(),
                WslDriveMount::new("/mnt/c/nested", 'C').unwrap(),
            ],
            true,
        )
        .unwrap();
        let nested_target = nested
            .resolve_target(&resolved(
                "/home/alice/.codex",
                "/home/alice/.codex/config.toml",
                "/mnt/c/nested/Users/alice/.codex",
                None,
            ))
            .unwrap();
        assert_eq!(
            nested_target.windows_drive_path(),
            Some(r"C:\Users\alice\.codex\config.toml")
        );
        assert_eq!(nested_target.collision_key(), first.collision_key());
    }

    #[test]
    fn unmapped_home_on_a_windows_mount_is_refused_without_a_mount_record() {
        let proof =
            WslRuntimeProof::new(DISTRO, GUID, "/mnt/c/Users/alice", Vec::new(), true).unwrap();
        let input = resolved(
            "/mnt/c/Users/alice/.claude",
            "/mnt/c/Users/alice/.claude/settings.json",
            "/mnt/c/Users/alice/.claude",
            None,
        );
        assert_eq!(
            proof.resolve_target(&input).unwrap_err().code,
            ErrorCode::UnsafePath
        );

        // With the verified mount record the same home resolves through C:.
        let mapped = WslRuntimeProof::new(
            DISTRO,
            GUID,
            "/mnt/c/Users/alice",
            vec![WslDriveMount::new("/mnt/c", 'C').unwrap()],
            true,
        )
        .unwrap();
        let target = mapped.resolve_target(&input).unwrap();
        assert_eq!(
            target.windows_drive_path(),
            Some(r"C:\Users\alice\.claude\settings.json")
        );
    }

    fn entry_drive(linux: &str, drive: char) -> WslMountEntry {
        WslMountEntry::drive(linux, drive).unwrap()
    }

    fn layout_proof(entries: Vec<WslMountEntry>) -> WslRuntimeProof {
        WslRuntimeProof::from_entries(DISTRO, GUID, HOME, entries, true).unwrap()
    }

    #[test]
    fn layout_entries_require_and_record_the_complete_proven_mount_table() {
        // A layout without any record at `/` is unproven and refused.
        let error = WslRuntimeProof::from_entries(
            DISTRO,
            GUID,
            HOME,
            vec![entry_drive("/mnt/c", 'C')],
            true,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);

        // Entries are sorted deterministically by mount point and role, and a
        // full probe layout keeps the root, drive and unmapped boundaries.
        let proof = layout_proof(vec![
            WslMountEntry::unmapped("/proc").unwrap(),
            entry_drive("/mnt/c", 'C'),
            WslMountEntry::distro_root(),
            WslMountEntry::unmapped("/home/alice/.claude").unwrap(),
        ]);
        assert_eq!(
            proof.entries(),
            &[
                WslMountEntry::distro_root(),
                WslMountEntry::unmapped("/home/alice/.claude").unwrap(),
                entry_drive("/mnt/c", 'C'),
                WslMountEntry::unmapped("/proc").unwrap(),
            ]
        );
        assert_eq!(proof.mounts().len(), 1);
        assert_eq!(proof.mounts()[0].drive(), 'C');
        assert_eq!(proof.mounts()[0].linux().as_str(), "/mnt/c");
        assert_eq!(proof.entries()[1].role(), WslMountRole::Unmapped);

        // The drive entry constructor mirrors the drive-mount validation.
        for (mount, drive) in [
            ("/", 'C'),
            ("/proc/c", 'C'),
            ("/proc", 'C'),
            ("relative/c", 'C'),
            ("/mnt/c", '1'),
        ] {
            assert!(
                WslMountEntry::drive(mount, drive).is_err(),
                "accepted drive entry {mount:?} {drive:?}"
            );
        }
        assert!(WslMountEntry::unmapped("relative").is_err());
        assert!(WslMountEntry::unmapped("/mnt/c/../c").is_err());
    }

    #[test]
    fn effective_mount_refuses_bind_nested_stacked_and_unvetted_layouts() {
        let claude_dir = "/home/alice/.claude";
        let claude_file = "/home/alice/.claude/settings.json";
        let drive_dir = "/mnt/c/Users/alice/.claude";
        let drive_file = "/mnt/c/Users/alice/.claude/settings.json";

        // Normal WSL2 layout: vetted ext4 root, whole-drive DRVFS mounts and
        // regular unmapped system mounts.
        let normal = layout_proof(vec![
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
            entry_drive("/mnt/d", 'D'),
            WslMountEntry::unmapped("/proc").unwrap(),
            WslMountEntry::unmapped("/usr/lib/wsl/lib").unwrap(),
        ]);
        let distro_target = normal
            .resolve_target(&resolved(claude_dir, claude_file, claude_dir, None))
            .unwrap();
        assert_eq!(
            distro_target.share_candidates().unwrap()[0].unc,
            r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\settings.json"
        );
        let drive_target = normal
            .resolve_target(&resolved(claude_dir, claude_file, drive_dir, None))
            .unwrap();
        assert_eq!(
            drive_target.windows_drive_path(),
            Some(r"C:\Users\alice\.claude\settings.json")
        );
        assert_eq!(
            drive_target.collision_key(),
            native_collision_key(r"C:\Users\alice\.claude\settings.json").unwrap()
        );
        let leaf_target = normal
            .resolve_target(&resolved(
                "/home/alice/.config/opencode",
                "/home/alice/.config/opencode/opencode.json",
                claude_dir,
                Some("/mnt/d/keys/opencode.json"),
            ))
            .unwrap();
        assert_eq!(
            leaf_target.windows_drive_path(),
            Some(r"D:\keys\opencode.json")
        );

        // A Windows subdirectory bind mount beneath a drive mount shadows C:
        // for the bound subtree only; the rest of the drive still maps.
        let bind_under_drive = layout_proof(vec![
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
            WslMountEntry::unmapped(drive_dir).unwrap(),
        ]);
        assert_eq!(
            bind_under_drive
                .resolve_target(&resolved(claude_dir, claude_file, drive_dir, None))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            bind_under_drive
                .resolve_target(&resolved(
                    claude_dir,
                    claude_file,
                    drive_dir,
                    Some(drive_file),
                ))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        let sibling = bind_under_drive
            .resolve_target(&resolved(
                claude_dir,
                claude_file,
                "/mnt/c/Users/alice/.config/opencode",
                None,
            ))
            .unwrap();
        assert_eq!(
            sibling.windows_drive_path(),
            Some(r"C:\Users\alice\.config\opencode\settings.json")
        );

        // A nested filesystem or bind subset beneath a distro path (either the
        // client folder itself or a linked physical folder) is refused rather
        // than mapped through the distro share.
        let nested_distro = layout_proof(vec![
            WslMountEntry::distro_root(),
            WslMountEntry::unmapped(claude_dir).unwrap(),
            WslMountEntry::unmapped("/opt/relocated").unwrap(),
        ]);
        assert_eq!(
            nested_distro
                .resolve_target(&resolved(claude_dir, claude_file, claude_dir, None))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            nested_distro
                .resolve_target(&resolved(
                    claude_dir,
                    claude_file,
                    claude_dir,
                    Some("/opt/relocated/settings.json"),
                ))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // An unvetted root mount refuses distro-share mapping while verified
        // whole-drive mounts below it keep mapping.
        let unvetted_root = layout_proof(vec![
            WslMountEntry::unmapped("/").unwrap(),
            entry_drive("/mnt/c", 'C'),
        ]);
        assert_eq!(
            unvetted_root
                .resolve_target(&resolved(claude_dir, claude_file, claude_dir, None))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            unvetted_root
                .resolve_target(&resolved(claude_dir, claude_file, drive_dir, None))
                .unwrap()
                .windows_drive_path(),
            Some(r"C:\Users\alice\.claude\settings.json")
        );

        // Stacked records at the effective deepest mount point are ambiguous
        // and refused; a stack elsewhere does not poison other paths.
        let stacked_drive = layout_proof(vec![
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
            WslMountEntry::unmapped("/mnt/c").unwrap(),
        ]);
        assert_eq!(
            stacked_drive
                .resolve_target(&resolved(claude_dir, claude_file, drive_dir, None))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert!(
            stacked_drive
                .resolve_target(&resolved(claude_dir, claude_file, claude_dir, None))
                .is_ok()
        );
        let stacked_root = layout_proof(vec![
            WslMountEntry::distro_root(),
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
        ]);
        assert_eq!(
            stacked_root
                .resolve_target(&resolved(claude_dir, claude_file, claude_dir, None))
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert!(
            stacked_root
                .resolve_target(&resolved(claude_dir, claude_file, drive_dir, None))
                .is_ok()
        );
        let stacked_elsewhere = layout_proof(vec![
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
            WslMountEntry::unmapped("/proc").unwrap(),
            WslMountEntry::unmapped("/proc").unwrap(),
        ]);
        assert!(
            stacked_elsewhere
                .resolve_target(&resolved(claude_dir, claude_file, claude_dir, None))
                .is_ok()
        );
        assert!(
            stacked_elsewhere
                .resolve_target(&resolved(claude_dir, claude_file, drive_dir, None))
                .is_ok()
        );

        // A resolved home on an unmapped nested mount is refused too.
        let nested_home = WslRuntimeProof::from_entries(
            DISTRO,
            GUID,
            HOME,
            vec![
                WslMountEntry::distro_root(),
                WslMountEntry::unmapped("/opt/other-home").unwrap(),
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            nested_home
                .with_resolved_home("/opt/other-home")
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
    }

    #[test]
    fn fresh_runtime_refuses_changed_root_vetting_and_drive_layout() {
        let base = layout_proof(vec![
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
        ]);
        let same = layout_proof(vec![
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
        ]);
        assert!(base.ensure_same_runtime(&same).is_ok());
        let unvetted = layout_proof(vec![
            WslMountEntry::unmapped("/").unwrap(),
            entry_drive("/mnt/c", 'C'),
        ]);
        assert_eq!(
            base.ensure_same_runtime(&unvetted).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        let stacked_root = layout_proof(vec![
            WslMountEntry::distro_root(),
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'C'),
        ]);
        assert_eq!(
            base.ensure_same_runtime(&stacked_root).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
        let changed_drive = layout_proof(vec![
            WslMountEntry::distro_root(),
            entry_drive("/mnt/c", 'D'),
        ]);
        assert_eq!(
            base.ensure_same_runtime(&changed_drive).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }
}
