//! WSL2 transport world for the setup transaction engine.
//!
//! [`WindowsWslWorld`] implements the transaction engine's [`WslWorld`]
//! contract with the real Windows transport:
//!
//! * Paths are resolved only from a freshly probed snapshot in [`crate::wsl`]
//!   and the verified mapping in [`super::super::paths::wsl_paths`]. The
//!   initial `ActionProbe` context is a runtime identity baseline only: every
//!   `resolve` takes a new probe, re-reads the actual registry registration
//!   GUID, and re-proves the resolved Linux home, target, mount and parent
//!   chain immediately before a meaningful read, undo or publish. A physical
//!   target on a verified Windows drive mount is opened directly as `C:\...`
//!   with the existing native Windows owner-only DACL proofs and atomic
//!   target protection; a target inside the distribution is opened through
//!   `\\wsl.localhost\<distro>`, falling back to `\\wsl$\<distro>` only when
//!   the primary share root is missing or does not answer within five seconds.
//! * Share stages are created owner-only in the distribution before any secret
//!   bytes are written, flushed and re-read, then published by a same-directory
//!   no-replace rename. Each share operation re-proves the owner/write-safe
//!   Linux parent directory, the exact owner-only object identity and mode
//!   before and after the operation, and compares the state around publication.
//!   The renaming code never routes a share path through the native private
//!   `ReplaceFileW` backend, whose persistent-ACL and local volume proofs do
//!   not exist on the 9p share. A timed-out primary UNC probe is retained in a
//!   bounded worker pool so the fallback spelling is independently probed
//!   without stacking unbounded threads; a passive world rechecks the
//!   non-starting running observation before the fallback attempt too.
//! * Permission tightening for a share target runs `chmod go-rwx` through
//!   `wsl.exe -d <distro> -e chmod go-rwx <path>` and verifies the real Linux
//!   mode and owner afterwards. Only paths and static options appear in argv;
//!   configuration bytes and key material never do.
//! * A Windows-drive target has no Unix permission step: its protection is the
//!   approved native DACL proof, and its recorded mode is the same virtual
//!   owner-only marker the native Windows backend records.
//!
//! An action world is paired through [`WindowsWslWorld::from_action_probe`]
//! with one freshly verified `action::probe` context (taken only after the
//! user chose Replace or Undo for that exact row); every other name is refused.
//! A passive world is paired through
//! [`WindowsWslWorld::from_running_observation`] with the scanner's fresh
//! `RunningObservation` (at most three seconds old) and never knowingly starts
//! a stopped distribution. Only the explicit action mode may start a stopped
//! distribution, and only through a fresh registered action probe.
//!
//! Known transport limits, reported rather than guessed around:
//!
//! * Win32 share operations are path-based; there is no descriptor-relative
//!   rename on a UNC share. Every operation opens the exact leaf without
//!   following a reparse point, re-verifies the parent directory identities
//!   and the source/stage object identities before and after the operation,
//!   and the transaction journal retains the displaced original. This is the
//!   defensible path-based proof available through the share API; live 9p
//!   atomicity on a Windows 2025 runner has not been executed here and is not
//!   claimed by local synthetic tests. A provider that cannot satisfy the
//!   proof returns a conflict or recovery error instead of publishing.
//! * Windows offers no directory `FlushFileBuffers` guarantee over this share.
//!   File bytes are flushed before the rename and identity plus hash are
//!   verified after it; directory metadata durability is left to the
//!   distribution and sync errors that the share reports as unsupported are
//!   treated as unavailable rather than retried forever.

use std::path::Path;

use super::super::paths::read_view::ProbeKind;
use super::super::paths::wsl_paths::{
    LinuxPath, WslMountEntry, WslResolvedTarget, WslRuntimeProof, WslShareKind, WslTargetPath,
};
use super::super::types::{ErrorCode, Issue};
use super::super::wsl::{
    WslDirId, WslDistro, WslDistroRef, WslLocation, WslObjectRef, WslStat, WslWorld,
    canonical_guid, valid_host_path, valid_logical,
};

#[cfg(windows)]
mod win;

mod linux_meta;
mod probe;
mod protective;

#[allow(unused_imports)]
pub(crate) use protective::{
    ANTIGRAVITY_ADMIN_SETTINGS_PATH, AntigravityGatewayEnvPresence,
    GOOSE_CUSTOM_PROVIDERS_RELATIVE, GROK_SYSTEM_REQUIREMENTS_PATH, GooseProviderKind,
    GooseProviderLeaf, GooseProvidersListing, MAX_GOOSE_PROVIDER_ENTRIES,
    MAX_GOOSE_PROVIDER_FILE_BYTES, MAX_GOOSE_PROVIDER_NAME_BYTES, MAX_GOOSE_PROVIDER_TOTAL_BYTES,
    MAX_GROK_REQUIREMENTS_BYTES, goose_custom_providers_logical_dir,
};

#[cfg(not(windows))]
fn transport_issue() -> Issue {
    Issue::new(
        ErrorCode::UnsupportedReplace,
        "WSL file access is only available on Windows; nothing was read or changed.",
    )
}

fn path_issue(message: &str) -> Issue {
    Issue::new(ErrorCode::UnsafePath, message)
}

/// The production WSL transport. One instance may serve one scoped operation;
/// it does not reuse a probe's path map, and caches only the chosen share root
/// bound to the verified distribution GUID.
pub(crate) struct WindowsWslWorld {
    #[cfg(windows)]
    inner: win::WorldState,
}

impl WindowsWslWorld {
    /// An unpaired world: every distribution and path operation is refused.
    /// Passive status never uses this type.
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(windows)]
            inner: win::WorldState::new(),
        }
    }

    /// Pair one freshly verified action-only probe with the selected
    /// registration. The trusted executor calls `crate::wsl::action::probe`
    /// only after the user chose Replace or Undo for that exact row; this
    /// constructor performs no process or share access of its own beyond
    /// reading the registration list for the selected name.
    pub(crate) fn from_action_probe(probe: crate::wsl::action::ActionProbe) -> Result<Self, Issue> {
        #[cfg(windows)]
        {
            Ok(Self {
                inner: win::WorldState::from_action_probe(probe)?,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = probe;
            Err(transport_issue())
        }
    }

    /// Pair a passive world with the scanner's fresh running confirmation.
    /// Passive operations never start a stopped distribution; if the
    /// observation has gone stale they recheck only the non-starting running
    /// list before any probe or read. The action constructor above is the only
    /// route that may start a stopped distribution.
    #[allow(dead_code)]
    pub(crate) fn from_running_observation(
        name: &str,
        observation: &crate::wsl::RunningObservation,
    ) -> Result<Self, Issue> {
        #[cfg(windows)]
        {
            Ok(Self {
                inner: win::WorldState::from_running_observation(name, observation)?,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (name, observation);
            Err(transport_issue())
        }
    }
}

impl Default for WindowsWslWorld {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsWslWorld {
    /// Explicit read-only logical leaf evidence from the freshest verified
    /// distribution probe. The answer comes only from the in-distribution
    /// probe metadata for `logical`: whether the leaf itself is a symbolic
    /// link and, when it is not, what kind of object the leaf is against its
    /// resolved path. It never reads the host filesystem, never falls back to
    /// a native path and is never inferred from a host spelling. `Ok(None)`
    /// means the probe proved the path absent; an unproven, unresolved or
    /// out-of-home path is an error.
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    pub(crate) fn probe_logical_leaf(
        &self,
        distro: &WslDistro,
        logical: &str,
    ) -> Result<Option<ProbeKind>, Issue> {
        #[cfg(windows)]
        {
            self.inner.probe_logical_leaf(distro, logical)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, logical);
            Err(transport_issue())
        }
    }

    /// Enumerate Goose's one fixed default provider folder
    /// `$HOME/.config/goose/custom_providers` from the freshest verified
    /// distribution snapshot. `Ok(None)` means the directory was proven absent;
    /// `Err` means the answer is unknown and must never be treated as absent.
    /// Only `.json` leaves are returned, each with its validated name, object
    /// kind, Linux inode identity, mode and — for regular files only — bounded
    /// captured bytes from a no-reparse share handle, so the caller can drive
    /// the existing sibling content hash verification. A symlink or aliased
    /// folder, an unsafe/oversized name, entry count or content, or a folder
    /// whose identity/resolution changed during the listing or reads is
    /// refused. There is no caller-supplied path parameter.
    #[allow(dead_code)]
    pub(crate) fn goose_custom_providers(
        &self,
        distro: &WslDistro,
    ) -> Result<Option<GooseProvidersListing>, Issue> {
        #[cfg(windows)]
        {
            self.inner.goose_custom_providers(distro)
        }
        #[cfg(not(windows))]
        {
            let _ = distro;
            Err(transport_issue())
        }
    }

    /// Existence only for the fixed Antigravity administrator file
    /// `/etc/antigravity/admin_settings.json`. The file is never read. `Ok(false)`
    /// is a proven absence; an unknown or unsafe answer is an error.
    #[allow(dead_code)]
    pub(crate) fn antigravity_admin_settings_present(
        &self,
        distro: &WslDistro,
    ) -> Result<bool, Issue> {
        #[cfg(windows)]
        {
            self.inner.antigravity_admin_settings_present(distro)
        }
        #[cfg(not(windows))]
        {
            let _ = distro;
            Err(transport_issue())
        }
    }

    /// Nonsecret presence of the two fixed `AGY_LLM_GATEWAY_*` overrides in
    /// the environment a direct, non-login `sh` in the verified default user
    /// inherits. Only exact boolean presence flags are returned, never values;
    /// a defined-but-empty variable counts as present. This is not a login or
    /// profile-sourced view, and an error or unknown answer is never absence.
    #[allow(dead_code)]
    pub(crate) fn antigravity_gateway_env_presence(
        &self,
        distro: &WslDistro,
    ) -> Result<AntigravityGatewayEnvPresence, Issue> {
        #[cfg(windows)]
        {
            self.inner.antigravity_gateway_env_presence(distro)
        }
        #[cfg(not(windows))]
        {
            let _ = distro;
            Err(transport_issue())
        }
    }

    /// Read the fixed, bounded Grok enterprise policy
    /// `/etc/grok/requirements.toml`: `Ok(None)` for a proven absence, or the
    /// bounded bytes of a proven regular, non-symlink, safe file for the
    /// adapter's own parser. The transport never parses, logs or includes the
    /// contents in diagnostics.
    #[allow(dead_code)]
    pub(crate) fn grok_system_requirements(
        &self,
        distro: &WslDistro,
    ) -> Result<Option<Vec<u8>>, Issue> {
        #[cfg(windows)]
        {
            self.inner.grok_system_requirements(distro)
        }
        #[cfg(not(windows))]
        {
            let _ = distro;
            Err(transport_issue())
        }
    }
}

impl WslWorld for WindowsWslWorld {
    fn distro(&self, name: &str, action_may_start: bool) -> Result<WslDistro, Issue> {
        #[cfg(windows)]
        {
            self.inner.distro(name, action_may_start)
        }
        #[cfg(not(windows))]
        {
            let _ = (name, action_may_start);
            Err(transport_issue())
        }
    }

    fn logical_of_view(&self, distro: &WslDistro, view: &Path) -> Result<String, Issue> {
        logical_of_view_path(distro, view)
    }

    fn cached_distro(&self, name: &str) -> Option<WslDistro> {
        #[cfg(windows)]
        {
            self.inner.cached_distro(name)
        }
        #[cfg(not(windows))]
        {
            let _ = name;
            None
        }
    }

    fn location(
        &self,
        distro: &WslDistro,
        physical: &str,
        backend: super::super::wsl::WslBackendKind,
    ) -> Result<WslLocation, Issue> {
        location_of_host_path(distro, physical, backend)
    }

    fn resolve(&self, distro: &WslDistro, logical: &str) -> Result<WslLocation, Issue> {
        #[cfg(windows)]
        {
            self.inner.resolve(distro, logical)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, logical);
            Err(transport_issue())
        }
    }

    fn parents(&self, distro: &WslDistro, location: &WslLocation) -> Result<Vec<WslDirId>, Issue> {
        #[cfg(windows)]
        {
            self.inner.parents(distro, location)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location);
            Err(transport_issue())
        }
    }

    fn stat(&self, distro: &WslDistro, location: &WslLocation) -> Result<Option<WslStat>, Issue> {
        #[cfg(windows)]
        {
            self.inner.stat(distro, location)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location);
            Err(transport_issue())
        }
    }

    fn probe_logical_leaf(
        &self,
        distro: &WslDistro,
        logical: &str,
    ) -> Result<Option<ProbeKind>, Issue> {
        WindowsWslWorld::probe_logical_leaf(self, distro, logical)
    }

    fn goose_custom_providers(
        &self,
        distro: &WslDistro,
    ) -> Result<Option<GooseProvidersListing>, Issue> {
        WindowsWslWorld::goose_custom_providers(self, distro)
    }

    fn grok_system_requirements(&self, distro: &WslDistro) -> Result<Option<Vec<u8>>, Issue> {
        WindowsWslWorld::grok_system_requirements(self, distro)
    }

    fn antigravity_admin_settings_present(&self, distro: &WslDistro) -> Result<bool, Issue> {
        WindowsWslWorld::antigravity_admin_settings_present(self, distro)
    }

    fn antigravity_gateway_env_presence(
        &self,
        distro: &WslDistro,
    ) -> Result<AntigravityGatewayEnvPresence, Issue> {
        WindowsWslWorld::antigravity_gateway_env_presence(self, distro)
    }

    fn create_stage(
        &self,
        distro: &WslDistro,
        target: &WslLocation,
        name: &str,
    ) -> Result<WslStat, Issue> {
        #[cfg(windows)]
        {
            self.inner.create_stage(distro, target, name)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, target, name);
            Err(transport_issue())
        }
    }

    fn fill_stage(
        &self,
        distro: &WslDistro,
        stage: &WslObjectRef,
        bytes: &[u8],
    ) -> Result<WslStat, Issue> {
        #[cfg(windows)]
        {
            self.inner.fill_stage(distro, stage, bytes)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, stage, bytes);
            Err(transport_issue())
        }
    }

    fn read(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<Vec<u8>, Issue> {
        #[cfg(windows)]
        {
            self.inner.read(distro, location, expected)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location, expected);
            Err(transport_issue())
        }
    }

    fn rename_no_replace(
        &self,
        distro: &WslDistro,
        from: &WslLocation,
        to: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        #[cfg(windows)]
        {
            self.inner.rename_no_replace(distro, from, to, expected)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, from, to, expected);
            Err(transport_issue())
        }
    }

    fn remove_if_match(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        #[cfg(windows)]
        {
            self.inner.remove_if_match(distro, location, expected)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location, expected);
            Err(transport_issue())
        }
    }

    fn remove_retained(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        hash: super::ContentHash,
    ) -> Result<(), Issue> {
        #[cfg(windows)]
        {
            self.inner.remove_retained(distro, location, expected, hash)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location, expected, hash);
            Err(transport_issue())
        }
    }

    fn chmod_owner_only(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<WslStat, Issue> {
        #[cfg(windows)]
        {
            self.inner.chmod_owner_only(distro, location, expected)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location, expected);
            Err(transport_issue())
        }
    }

    fn can_restore_mode(&self, mode: u32) -> bool {
        // A Linux-backed share restores any mode without group/other write or
        // special bits. A Windows-drive location only ever records the native
        // virtual 0o600 marker, so a request for that marker is provable too.
        crate::setup::wsl::safe_mode(mode)
    }

    fn chmod_mode(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        mode: u32,
    ) -> Result<WslStat, Issue> {
        #[cfg(windows)]
        {
            self.inner.chmod_mode(distro, location, expected, mode)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location, expected, mode);
            Err(transport_issue())
        }
    }

    fn sync_parent(&self, distro: &WslDistro, location: &WslLocation) -> Result<(), Issue> {
        #[cfg(windows)]
        {
            self.inner.sync_parent(distro, location)
        }
        #[cfg(not(windows))]
        {
            let _ = (distro, location);
            Err(transport_issue())
        }
    }

    fn host_key(&self, location: &WslLocation) -> String {
        canonical_host_key(&location.physical)
    }

    fn native_key(&self, path: &Path) -> Option<String> {
        canonical_native_key(path)
    }
}

/// Turn an adapter-visible path (built around the Linux home through a host
/// `PathBuf`) back into its canonical logical Linux spelling. Windows host
/// separators introduced by `PathBuf::join` are normalized; `.` and `..` are
/// never resolved and a path outside the Linux home is refused.
pub(crate) fn logical_of_view_path(distro: &WslDistro, view: &Path) -> Result<String, Issue> {
    let text = view
        .to_str()
        .ok_or_else(|| path_issue("A WSL configuration path is not valid UTF-8."))?;
    let home = LinuxPath::parse(&distro.home)?;
    if home.is_root() {
        return Err(path_issue(
            "The WSL Linux home directory cannot be the root.",
        ));
    }
    let normalized = text.replace('\\', "/");
    if !normalized.starts_with('/') {
        return Err(path_issue("A WSL configuration path must be absolute."));
    }
    let mut parts = Vec::new();
    for (index, part) in normalized.split('/').enumerate() {
        if index == 0 && part.is_empty() {
            continue;
        }
        if part.is_empty() || part == "." || part == ".." || part.contains('\0') {
            return Err(path_issue(
                "A WSL configuration path contains a relative or empty component.",
            ));
        }
        parts.push(part);
    }
    let logical = format!("/{}", parts.join("/"));
    if !valid_logical(&logical) {
        return Err(path_issue("A WSL configuration path is not canonical."));
    }
    let prefix = format!("{}/", home.as_str());
    if !logical.starts_with(&prefix) {
        return Err(Issue::new(
            ErrorCode::UnsafePath,
            "The WSL configuration path is outside the verified Linux home directory.",
        ));
    }
    Ok(logical)
}

/// Validate a host path and wrap it as a location whose logical spelling is
/// intentionally empty (the engine fills logical paths from `resolve`).
pub(crate) fn location_of_host_path(
    distro: &WslDistro,
    physical: &str,
    backend: super::super::wsl::WslBackendKind,
) -> Result<WslLocation, Issue> {
    use super::super::wsl::WslBackendKind;
    if !valid_host_path(physical) {
        return Err(path_issue(
            "The WSL physical path is not a valid Windows path.",
        ));
    }
    match backend {
        WslBackendKind::WslShare => {
            let kind = share_kind_of(physical)
                .ok_or_else(|| path_issue("A WSL share path must use a WSL share prefix."))?;
            let _ = kind;
            let (name, _) = split_share_host(physical)?;
            if !name.eq_ignore_ascii_case(&distro.name) {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The WSL share path belongs to a different distribution.",
                ));
            }
        }
        WslBackendKind::WindowsDrive => {
            if !is_windows_drive_path(physical) {
                return Err(path_issue(
                    "A Windows-drive WSL path must be drive-qualified.",
                ));
            }
        }
    }
    Ok(WslLocation {
        logical: String::new(),
        physical: physical.to_owned(),
        backend,
    })
}

fn share_kind_of(physical: &str) -> Option<WslShareKind> {
    if physical.starts_with(r"\\wsl.localhost\") {
        Some(WslShareKind::Localhost)
    } else if physical.starts_with(r"\\wsl$\") {
        Some(WslShareKind::LegacyDollar)
    } else {
        None
    }
}

/// Split `\\wsl.localhost\<distro>\<rest>` into the distro name and the
/// backslash-separated tail. The tail is never empty.
fn split_share_host(physical: &str) -> Result<(String, &str), Issue> {
    let rest = physical
        .strip_prefix(r"\\wsl.localhost\")
        .or_else(|| physical.strip_prefix(r"\\wsl$\"))
        .ok_or_else(|| path_issue("The WSL path does not use a WSL share prefix."))?;
    let (distro, tail) = rest
        .split_once('\\')
        .ok_or_else(|| path_issue("The WSL share path does not name a distribution path."))?;
    if distro.is_empty() || tail.is_empty() {
        return Err(path_issue("The WSL share path is incomplete."));
    }
    Ok((distro.to_owned(), tail))
}

fn is_windows_drive_path(physical: &str) -> bool {
    let bytes = physical.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && bytes[3..].iter().any(|byte| *byte != b'\\')
}

/// Canonical collision key for a host spelling. A share key is bound to the
/// distribution name and its lower-cased Linux tail, independent of which of
/// the two share hosts answered. A drive key matches native Windows paths
/// case-insensitively.
pub(crate) fn canonical_host_key(physical: &str) -> String {
    if let Ok((distro, tail)) = split_share_host(physical) {
        return format!(
            "share:{}:{}",
            distro.to_ascii_lowercase(),
            format!("/{}", tail.replace('\\', "/")).to_ascii_lowercase()
        );
    }
    format!("drive:{}", normalize_drive_spelling(physical))
}

fn normalize_drive_spelling(physical: &str) -> String {
    let text = physical.strip_prefix(r"\\?\").unwrap_or(physical);
    let normalized = text.replace('/', "\\");
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(normalized.len());
        out.push((bytes[0] as char).to_ascii_uppercase());
        out.push(':');
        if bytes.len() >= 3 && bytes[2] == b'\\' {
            out.push('\\');
        }
        let rest = if bytes.len() >= 3 {
            &normalized[3..]
        } else {
            ""
        };
        let mut first = true;
        for part in rest.split('\\') {
            if part.is_empty() {
                continue;
            }
            if !first {
                out.push('\\');
            }
            out.push_str(part);
            first = false;
        }
        return out.to_ascii_lowercase();
    }
    normalized.to_ascii_lowercase()
}

pub(crate) fn canonical_native_key(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let trimmed = text.strip_prefix(r"\\?\").unwrap_or(text);
    let is_absolute = share_kind_of(trimmed).is_some() || {
        let bytes = trimmed.as_bytes();
        bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
    };
    if !is_absolute {
        return None;
    }
    Some(canonical_host_key(trimmed))
}

/// Build a `WslRuntimeProof` from a fresh probe of one distribution. The
/// logical `$HOME`, resolved Linux home, registry GUID and complete proven
/// mount layout (verified whole-drive Windows drives, vetted or unvetted root
/// mount and every unmapped mount boundary) all come from that same fresh
/// probe. Every mount record in the probe carry its proven role; a drive
/// record must name one drive letter and an unmapped record no drive.
pub(crate) fn runtime_proof_for(
    distro: &WslDistro,
    probe: &crate::wsl::WslProbe,
) -> Result<WslRuntimeProof, Issue> {
    if probe.home != distro.home {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The WSL Linux home directory changed after it was inspected; nothing was changed.",
        ));
    }
    let mut mounts = Vec::with_capacity(probe.mounts.len());
    for mount in &probe.mounts {
        let entry = match mount.kind {
            crate::wsl::WslMountKind::WindowsDrive => {
                let bytes = mount.drive.as_bytes();
                if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
                    return Err(path_issue("A probed WSL drive mount is not valid."));
                }
                WslMountEntry::drive(&mount.linux, bytes[0] as char)?
            }
            crate::wsl::WslMountKind::DistroRoot => {
                if mount.linux != "/" || !mount.drive.is_empty() {
                    return Err(path_issue("A probed WSL root mount is not valid."));
                }
                WslMountEntry::distro_root()
            }
            crate::wsl::WslMountKind::Unmapped => {
                if !mount.drive.is_empty() {
                    return Err(path_issue("A probed WSL mount record is not valid."));
                }
                WslMountEntry::unmapped(&mount.linux)?
            }
        };
        mounts.push(entry);
    }
    let guid = canonical_guid(&distro.registration_guid)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    let proof = WslRuntimeProof::from_entries(&distro.name, &guid, &probe.home, mounts, true)?;
    proof.with_resolved_home(&probe.home_resolved)
}

/// Verify a fresh probe immediately before a meaningful read, undo or publish.
/// The actual registry GUID must still bind the same distribution, and the
/// fresh probe's logical home, resolved home and mounts must match the
/// runtime proof established when the operation began. A changed GUID, home,
/// resolved home or mount set is refused instead of using stale facts.
pub(crate) fn verify_fresh_runtime(
    initial: &WslRuntimeProof,
    distro: &WslDistro,
    fresh_probe: &crate::wsl::WslProbe,
    actual_registration_guid: &str,
) -> Result<WslRuntimeProof, Issue> {
    let expected = canonical_guid(&distro.registration_guid)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    let actual = canonical_guid(actual_registration_guid)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    if actual != expected {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The WSL distribution registration changed; nothing was changed.",
        ));
    }
    let fresh = runtime_proof_for(distro, fresh_probe)?;
    initial.ensure_same_runtime(&fresh)?;
    Ok(fresh)
}

/// Re-prove one logical target from a fresh probe. This is the pure target
/// link proof shared by the Windows transport and local synthetic tests; it
/// never uses an earlier `ActionProbe` paths map. Symlinks are resolved from
/// the fresh probe only, the target must stay under the verified Linux home
/// and every physical component, mount and parent must be addressable.
pub(crate) fn prove_fresh_target(
    distro: &WslDistro,
    fresh_probe: &crate::wsl::WslProbe,
    logical: &str,
) -> Result<(WslRuntimeProof, WslTargetPath), Issue> {
    if !valid_logical(logical) {
        return Err(path_issue("The WSL logical path is not canonical."));
    }
    let home = LinuxPath::parse(&distro.home)?;
    if home.is_root() {
        return Err(path_issue(
            "The WSL Linux home directory cannot be the root.",
        ));
    }
    let prefix = format!("{}/", distro.home);
    let relative = logical.strip_prefix(&prefix).ok_or_else(|| {
        path_issue("The WSL logical path is outside the verified Linux home directory.")
    })?;
    if relative.is_empty() {
        return Err(path_issue(
            "The WSL logical path names the home directory only.",
        ));
    }
    if fresh_probe
        .path_errors
        .iter()
        .any(|error| error.relative == relative)
    {
        return Err(path_issue(
            "The WSL path could not be resolved inside the distribution; nothing was changed.",
        ));
    }
    let info = fresh_probe.paths.get(relative).ok_or_else(|| {
        Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL path was not part of the verified distribution probe; nothing was changed.",
        )
    })?;
    let physical_linux = info.resolved.as_deref().ok_or_else(|| {
        path_issue("The WSL path has no verified physical resolution; nothing was changed.")
    })?;
    let physical_linux = LinuxPath::parse(physical_linux)?;
    let physical_parent = physical_linux
        .parent()
        .ok_or_else(|| path_issue("The WSL physical target has no parent directory."))?;
    if physical_parent.is_root() {
        return Err(path_issue(
            "A WSL configuration file cannot sit at the distribution root.",
        ));
    }
    let logical_parent = logical
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .filter(|parent| parent.starts_with(&distro.home) && parent.starts_with('/'))
        .ok_or_else(|| path_issue("The WSL logical target has no client folder."))?;
    let resolved = WslResolvedTarget::new(
        logical_parent,
        logical,
        physical_parent.as_str(),
        Some(physical_linux.as_str()),
    )?;
    let proof = runtime_proof_for(distro, fresh_probe)?;
    let target = proof.resolve_target(&resolved)?;
    Ok((proof, target))
}

/// Explicit read-only logical leaf evidence from one freshly verified probe.
/// This is the transport-owned, platform-neutral core of
/// [`WindowsWslWorld::probe_logical_leaf`]: it only reads the probe metadata
/// for the logical leaf and never consults the host filesystem or a native
/// path spelling.
///
/// * A leaf that is itself a symbolic link is always `ProbeKind::Symlink`,
///   even when the link resolves to a safe regular file or a directory, and
///   even when the link is dangling.
/// * A regular file or directory behind a symlinked configuration directory
///   is reported as its own kind: only the leaf's own link-ness is evidence,
///   so a file behind a linked folder is `ProbeKind::File`.
/// * `Ok(None)` is returned only when the probe proved the path absent.
///   Unresolved link evidence, a path the fixed probe did not report,
///   contradictory metadata or a non-canonical/out-of-home spelling is an
///   error and never a false absence.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn logical_leaf_kind(
    distro: &WslDistro,
    probe: &crate::wsl::WslProbe,
    logical: &str,
) -> Result<Option<ProbeKind>, Issue> {
    if !valid_logical(logical) {
        return Err(path_issue("The WSL logical path is not canonical."));
    }
    let home = LinuxPath::parse(&distro.home)?;
    if home.is_root() {
        return Err(path_issue(
            "The WSL Linux home directory cannot be the root.",
        ));
    }
    // The probe snapshot itself must be the verified runtime for this
    // distribution (logical/resolved home and mount facts) before its leaf
    // metadata is used as evidence.
    runtime_proof_for(distro, probe)?;
    let prefix = format!("{}/", distro.home);
    let relative = logical.strip_prefix(&prefix).ok_or_else(|| {
        path_issue("The WSL logical path is outside the verified Linux home directory.")
    })?;
    if relative.is_empty() {
        return Err(path_issue(
            "The WSL logical path names the home directory only.",
        ));
    }
    if probe
        .path_errors
        .iter()
        .any(|error| error.relative == relative)
    {
        return Err(path_issue(
            "The WSL path could not be resolved inside the distribution; nothing was changed.",
        ));
    }
    let info = probe.paths.get(relative).ok_or_else(|| {
        Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL path was not part of the verified distribution probe; nothing was changed.",
        )
    })?;
    // A probe entry without a resolved path is unresolved evidence, not an
    // absent one, regardless of the reported existence flag.
    let resolved = info.resolved.as_deref().ok_or_else(|| {
        path_issue("The WSL path has no verified physical resolution; nothing was changed.")
    })?;
    // The probe's `kind` follows links, so it describes the resolved target.
    // A leaf that is not itself a link must resolve to its own logical leaf
    // name; anything else means the leaf evidence disagrees with the resolved
    // path and is refused rather than guessed. An ancestor directory link is
    // fine: it changes the resolved folder, not the leaf name.
    let leaf = relative.rsplit('/').next().unwrap_or(relative);
    let resolved_leaf = resolved.rsplit('/').next().unwrap_or(resolved);
    if !info.symlink && resolved_leaf != leaf {
        return Err(path_issue(
            "The WSL leaf did not resolve to its own logical name; nothing was changed.",
        ));
    }
    if info.symlink {
        return Ok(Some(ProbeKind::Symlink));
    }
    if !info.exists {
        return Ok(None);
    }
    match info.kind {
        crate::wsl::WslPathKind::File => Ok(Some(ProbeKind::File)),
        crate::wsl::WslPathKind::Directory => Ok(Some(ProbeKind::Directory)),
        crate::wsl::WslPathKind::Other => Ok(Some(ProbeKind::Other)),
        crate::wsl::WslPathKind::Missing => Err(path_issue(
            "The WSL probe reported an existing leaf with missing metadata; nothing was changed.",
        )),
    }
}

/// Compare the canonical distribution identity of a physical path with the
/// freshly probed distribution before any host operation.
pub(crate) fn ensure_share_distro(distro: &WslDistro, physical: &str) -> Result<(), Issue> {
    let (name, _) = split_share_host(physical)?;
    if !name.eq_ignore_ascii_case(&distro.name) {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The WSL share path belongs to a different distribution.",
        ));
    }
    let reference = WslDistroRef::new(&distro.name, &distro.registration_guid)?;
    let _ = reference;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::wsl::WslBackendKind;
    use super::*;
    use std::path::PathBuf;

    fn distro() -> WslDistro {
        WslDistro {
            name: "Ubuntu-22.04".to_owned(),
            registration_guid: "12345678-1234-5678-9abc-123456789abc".to_owned(),
            home: "/home/alice".to_owned(),
        }
    }

    #[test]
    fn adapter_view_paths_normalize_windows_join_separators_back_to_linux() {
        let distro = distro();
        for view in [
            "/home/alice/.claude/settings.json",
            r"/home/alice\.claude\settings.json",
            r"/home/alice\.config\opencode/opencode.json",
        ] {
            let logical = logical_of_view_path(&distro, Path::new(view)).unwrap();
            assert!(logical.starts_with("/home/alice/"));
            assert!(!logical.contains('\\'));
            assert!(valid_logical(&logical));
        }
        assert_eq!(
            logical_of_view_path(&distro, Path::new(r"/home/alice\.codex\config.toml")).unwrap(),
            "/home/alice/.codex/config.toml"
        );
        for bad in [
            "/home/alice/.claude/../escape",
            "/home/alice/.claude/./settings.json",
            "/home/alice/../other/settings.json",
            "/home/bob/.claude/settings.json",
            "/home/alice",
            "/home/alice//.claude/settings.json",
            "relative/.claude/settings.json",
            r"C:\home\alice\.claude",
        ] {
            assert!(
                logical_of_view_path(&distro, Path::new(bad)).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn host_location_validation_matches_the_distribution_and_backend() {
        let distro = distro();
        let share = r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\settings.json";
        let location = location_of_host_path(&distro, share, WslBackendKind::WslShare).unwrap();
        assert!(location.logical.is_empty());
        assert_eq!(location.physical, share);
        let legacy = r"\\wsl$\Ubuntu-22.04\home\alice\.claude\settings.json";
        location_of_host_path(&distro, legacy, WslBackendKind::WslShare).unwrap();
        assert!(location_of_host_path(&distro, share, WslBackendKind::WindowsDrive).is_err());
        assert!(
            location_of_host_path(
                &distro,
                r"C:\Users\alice\.codex\config.toml",
                WslBackendKind::WindowsDrive
            )
            .is_ok()
        );
        assert!(
            location_of_host_path(
                &distro,
                r"C:\Users\alice\.codex\config.toml",
                WslBackendKind::WslShare
            )
            .is_err()
        );
        assert!(
            location_of_host_path(
                &distro,
                r"\\wsl.localhost\Debian\home\x",
                WslBackendKind::WslShare
            )
            .is_err()
        );
        assert!(
            location_of_host_path(
                &distro,
                r"\\wsl.localhost\Ubuntu-22.04\",
                WslBackendKind::WslShare
            )
            .is_err()
        );
    }

    #[test]
    fn share_and_native_collision_keys_are_canonical() {
        let a =
            canonical_host_key(r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\settings.json");
        let b = canonical_host_key(r"\\wsl$\Ubuntu-22.04\home\alice\.claude\settings.json");
        assert_eq!(a, b, "the fallback share host is the same physical file");
        assert_eq!(a, "share:ubuntu-22.04:/home/alice/.claude/settings.json");
        assert_ne!(
            a,
            canonical_host_key(r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\other.json")
        );
        assert_ne!(
            a,
            canonical_host_key(r"\\wsl.localhost\Ubuntu-22.04\home\bob\.claude\settings.json")
        );

        let native = canonical_host_key(r"C:\Users\Alice\.codex\config.toml");
        let native_alt = canonical_host_key("c:/users/alice/.codex/Config.TOML");
        assert_eq!(native, native_alt);
        assert_eq!(native, "drive:c:\\users\\alice\\.codex\\config.toml");
        assert_ne!(
            native,
            canonical_host_key(r"D:\Users\Alice\.codex\config.toml")
        );
        assert_ne!(native, a);
        assert_eq!(
            canonical_native_key(Path::new(r"C:\Users\Alice\.codex\config.toml")),
            Some(native.clone())
        );
        assert_eq!(
            canonical_native_key(Path::new(
                r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\settings.json"
            )),
            Some(a)
        );
        assert_eq!(canonical_native_key(Path::new("relative\\path")), None);
        // A verbatim drive path maps to the same native key as its plain spelling.
        assert_eq!(
            canonical_native_key(Path::new(r"\\?\C:\Users\Alice\.codex\config.toml")),
            Some(native)
        );
    }

    #[test]
    fn runtime_proof_uses_only_verified_probe_mounts() {
        let distro = distro();
        let mut paths = std::collections::BTreeMap::new();
        let _ = &mut paths;
        let probe = crate::wsl::WslProbe {
            home: "/home/alice".to_owned(),
            home_resolved: "/home/alice".to_owned(),
            paths,
            mounts: vec![
                crate::wsl::WslMount {
                    linux: "/".to_owned(),
                    drive: String::new(),
                    kind: crate::wsl::WslMountKind::DistroRoot,
                },
                crate::wsl::WslMount {
                    linux: "/mnt/c".to_owned(),
                    drive: "C:".to_owned(),
                    kind: crate::wsl::WslMountKind::WindowsDrive,
                },
            ],
            commands: std::collections::BTreeMap::new(),
            path_errors: Vec::new(),
        };
        let proof = runtime_proof_for(&distro, &probe).unwrap();
        assert_eq!(proof.distro(), "Ubuntu-22.04");
        assert_eq!(proof.distro_guid(), "12345678-1234-5678-9abc-123456789abc");
        assert_eq!(proof.mounts().len(), 1);
        assert_eq!(proof.mounts()[0].drive(), 'C');
        assert_eq!(proof.mounts()[0].linux().as_str(), "/mnt/c");
        assert!(proof.is_running());
        let mut bad = probe.clone();
        bad.mounts[0].drive = "CC:".to_owned();
        assert!(runtime_proof_for(&distro, &bad).is_err());
    }

    #[test]
    fn an_unpaired_world_refuses_without_probing_or_starting_anything() {
        let world = WindowsWslWorld::new();
        // Neither a passive status call nor an explicit-looking call can start
        // or probe a distribution without a paired action context.
        assert_eq!(world.cached_distro("Ubuntu-22.04"), None);
        for action_may_start in [false, true] {
            let error = WslWorld::distro(&world, "Ubuntu-22.04", action_may_start).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsupportedReplace);
        }
        assert_eq!(world.native_key(Path::new(r"relative\path")), None);

        // Pure path helpers still work without touching a distribution.
        let location = location_of_host_path(
            &distro(),
            r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\settings.json",
            WslBackendKind::WslShare,
        )
        .unwrap();
        assert_eq!(
            WslWorld::host_key(&world, &location),
            "share:ubuntu-22.04:/home/alice/.claude/settings.json"
        );
        let drive = location_of_host_path(
            &distro(),
            r"C:\Users\alice\.codex\config.toml",
            WslBackendKind::WindowsDrive,
        )
        .unwrap();
        let drive_key = WslWorld::host_key(&world, &drive);
        assert_eq!(drive_key, r"drive:c:\users\alice\.codex\config.toml");
        assert_eq!(
            WslWorld::native_key(&world, Path::new(r"C:\Users\alice\.codex\config.toml")),
            Some(drive_key)
        );
    }

    fn probe_with(
        resolved: Option<&str>,
        home_resolved: &str,
        mounts: &[(&str, &str)],
        path_error: Option<&str>,
    ) -> crate::wsl::WslProbe {
        let relative = ".claude/settings.json";
        let mut paths = std::collections::BTreeMap::new();
        paths.insert(
            relative.to_owned(),
            crate::wsl::WslPathInfo {
                relative: relative.to_owned(),
                exists: resolved.is_some(),
                kind: if resolved.is_some() {
                    crate::wsl::WslPathKind::File
                } else {
                    crate::wsl::WslPathKind::Missing
                },
                symlink: false,
                resolved: resolved.map(str::to_owned),
            },
        );
        crate::wsl::WslProbe {
            home: "/home/alice".to_owned(),
            home_resolved: home_resolved.to_owned(),
            paths,
            mounts: {
                let mut records = vec![crate::wsl::WslMount {
                    linux: "/".to_owned(),
                    drive: String::new(),
                    kind: crate::wsl::WslMountKind::DistroRoot,
                }];
                for (linux, drive) in mounts {
                    records.push(crate::wsl::WslMount {
                        linux: (*linux).to_owned(),
                        drive: (*drive).to_ascii_uppercase(),
                        kind: crate::wsl::WslMountKind::WindowsDrive,
                    });
                }
                records
            },
            commands: std::collections::BTreeMap::new(),
            path_errors: path_error
                .map(|relative| {
                    vec![crate::wsl::WslPathError {
                        relative: relative.to_owned(),
                        kind: crate::wsl::WslPathErrorKind::Unresolved,
                    }]
                })
                .unwrap_or_default(),
        }
    }

    #[test]
    fn fresh_runtime_proves_registration_home_resolved_home_and_mounts() {
        let distro = distro();
        let base = probe_with(
            Some("/home/alice/.claude/settings.json"),
            "/home/alice",
            &[("/mnt/c", "C:")],
            None,
        );
        let initial = runtime_proof_for(&distro, &base).unwrap();
        assert_eq!(initial.resolved_linux_home().as_str(), "/home/alice");
        let fresh = verify_fresh_runtime(
            &initial,
            &distro,
            &base,
            "12345678-1234-5678-9abc-123456789abc",
        )
        .unwrap();
        assert_eq!(fresh.distro_guid(), initial.distro_guid());

        // The actual registry GUID must still bind the same registration.
        let other = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        assert_eq!(
            verify_fresh_runtime(&initial, &distro, &base, other)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        // A changed resolved home (for example a retargeted `$HOME` symlink)
        // is a runtime change even though the logical home spelling is stable.
        let retargeted_home = probe_with(
            Some("/home/alice/.claude/settings.json"),
            "/opt/elsewhere",
            &[("/mnt/c", "C:")],
            None,
        );
        assert_eq!(
            verify_fresh_runtime(
                &initial,
                &distro,
                &retargeted_home,
                "12345678-1234-5678-9abc-123456789abc"
            )
            .unwrap_err()
            .code,
            ErrorCode::RecoveryRequired
        );

        // A changed logical home or a changed mount set is refused too.
        let mut changed_home = base.clone();
        changed_home.home = "/home/bob".to_owned();
        assert_eq!(
            verify_fresh_runtime(
                &initial,
                &distro,
                &changed_home,
                "12345678-1234-5678-9abc-123456789abc"
            )
            .unwrap_err()
            .code,
            ErrorCode::RecoveryRequired
        );
        let changed_mounts = probe_with(
            Some("/home/alice/.claude/settings.json"),
            "/home/alice",
            &[("/mnt/c", "C:"), ("/mnt/d", "D:")],
            None,
        );
        assert_eq!(
            verify_fresh_runtime(
                &initial,
                &distro,
                &changed_mounts,
                "12345678-1234-5678-9abc-123456789abc"
            )
            .unwrap_err()
            .code,
            ErrorCode::RecoveryRequired
        );

        // A fresh probe with a root or unverified resolved home fails closed.
        for bad_home in ["/", "/mnt/e/Users/alice"] {
            let bad = probe_with(
                Some("/home/alice/.claude/settings.json"),
                bad_home,
                &[],
                None,
            );
            assert!(
                runtime_proof_for(&distro, &bad).is_err(),
                "accepted home {bad_home}"
            );
        }
    }

    #[test]
    fn fresh_target_proof_detects_retargeted_links_and_unverified_mounts() {
        let distro = distro();
        let logical = "/home/alice/.claude/settings.json";
        let before = probe_with(
            Some("/home/alice/.claude/settings.json"),
            "/home/alice",
            &[("/mnt/c", "C:")],
            None,
        );
        let (_, first) = prove_fresh_target(&distro, &before, logical).unwrap();
        assert_eq!(first.physical_str(), "/home/alice/.claude/settings.json");
        assert_eq!(
            first.location().share_relative(),
            Some(r"home\alice\.claude\settings.json")
        );

        // The same logical path resolving elsewhere is a retarget, not a
        // cached result. The transaction compares the two physical locations
        // before publishing, so the link is never followed blindly.
        let after = probe_with(
            Some("/opt/relocated/settings.json"),
            "/home/alice",
            &[("/mnt/c", "C:")],
            None,
        );
        let (_, second) = prove_fresh_target(&distro, &after, logical).unwrap();
        assert_eq!(second.physical_str(), "/opt/relocated/settings.json");
        assert_ne!(first.physical(), second.physical());
        assert_ne!(first.collision_key(), second.collision_key());

        // A leaf link to a verified Windows drive maps through the fresh
        // target; a link to an unverified mount fails closed.
        let drive = probe_with(
            Some("/mnt/c/Users/alice/.claude/settings.json"),
            "/home/alice",
            &[("/mnt/c", "C:")],
            None,
        );
        let (_, drive_target) = prove_fresh_target(&distro, &drive, logical).unwrap();
        assert_eq!(
            drive_target.windows_drive_path(),
            Some(r"C:\Users\alice\.claude\settings.json")
        );
        let unverified = probe_with(
            Some("/mnt/e/keys/settings.json"),
            "/home/alice",
            &[("/mnt/c", "C:")],
            None,
        );
        assert_eq!(
            prove_fresh_target(&distro, &unverified, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // A probe resolution error, missing resolution or a Windows-unsafe
        // component is refused rather than guessed.
        let errored = probe_with(
            Some("/home/alice/.claude/settings.json"),
            "/home/alice",
            &[("/mnt/c", "C:")],
            Some(".claude/settings.json"),
        );
        assert_eq!(
            prove_fresh_target(&distro, &errored, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        let unresolved = probe_with(None, "/home/alice", &[], None);
        assert_eq!(
            prove_fresh_target(&distro, &unresolved, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        let unsafe_component = probe_with(Some("/opt/CON/settings.json"), "/home/alice", &[], None);
        assert_eq!(
            prove_fresh_target(&distro, &unsafe_component, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        for bad in [
            "/home/alice/../etc/settings.json",
            "/home/alice/.claude/../settings.json",
            "/home/bob/.claude/settings.json",
        ] {
            assert!(
                prove_fresh_target(&distro, &before, bad).is_err(),
                "accepted {bad}"
            );
        }
    }

    fn path_info(
        relative: &str,
        exists: bool,
        kind: crate::wsl::WslPathKind,
        symlink: bool,
        resolved: Option<&str>,
    ) -> crate::wsl::WslPathInfo {
        crate::wsl::WslPathInfo {
            relative: relative.to_owned(),
            exists,
            kind,
            symlink,
            resolved: resolved.map(str::to_owned),
        }
    }

    fn probe_for(paths: Vec<crate::wsl::WslPathInfo>, errors: &[&str]) -> crate::wsl::WslProbe {
        let mut map = std::collections::BTreeMap::new();
        for info in paths {
            map.insert(info.relative.clone(), info);
        }
        crate::wsl::WslProbe {
            home: "/home/alice".to_owned(),
            home_resolved: "/home/alice".to_owned(),
            paths: map,
            mounts: vec![
                crate::wsl::WslMount {
                    linux: "/".to_owned(),
                    drive: String::new(),
                    kind: crate::wsl::WslMountKind::DistroRoot,
                },
                crate::wsl::WslMount {
                    linux: "/mnt/c".to_owned(),
                    drive: "C:".to_owned(),
                    kind: crate::wsl::WslMountKind::WindowsDrive,
                },
            ],
            commands: std::collections::BTreeMap::new(),
            path_errors: errors
                .iter()
                .map(|relative| crate::wsl::WslPathError {
                    relative: (*relative).to_owned(),
                    kind: crate::wsl::WslPathErrorKind::Unresolved,
                })
                .collect(),
        }
    }

    #[test]
    fn logical_leaf_kind_reports_a_leaf_link_even_when_the_target_is_safe() {
        use crate::wsl::WslPathKind;
        let distro = distro();
        let leaf = "/home/alice/.openclaw/openclaw.json";
        // The link resolves to an ordinary safe regular file in the verified
        // home, and the probe's kind (which follows links) says `file`. The
        // leaf itself is a link, so the answer is still `Symlink`.
        let linked = probe_for(
            vec![
                path_info(
                    ".openclaw",
                    true,
                    WslPathKind::Directory,
                    false,
                    Some("/home/alice/.openclaw"),
                ),
                path_info(
                    ".openclaw/openclaw.json",
                    true,
                    WslPathKind::File,
                    true,
                    Some("/home/alice/real/openclaw.json"),
                ),
            ],
            &[],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &linked, leaf).unwrap(),
            Some(ProbeKind::Symlink)
        );

        // A dangling leaf link is a link too; it must not read as absent.
        let dangling = probe_for(
            vec![path_info(
                ".openclaw/openclaw.json",
                true,
                WslPathKind::Missing,
                true,
                Some("/home/alice/gone/openclaw.json"),
            )],
            &[],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &dangling, leaf).unwrap(),
            Some(ProbeKind::Symlink)
        );
    }

    #[test]
    fn logical_leaf_kind_keeps_a_file_behind_a_linked_directory_a_file() {
        use crate::wsl::WslPathKind;
        let distro = distro();
        let leaf = "/home/alice/.openclaw/openclaw.json";
        let dir = "/home/alice/.openclaw";
        // `.openclaw` is a symlink to a directory on a verified Windows
        // mount; the leaf itself is a regular file there. The ancestor link
        // is allowed and the leaf kind is `File`, not `Symlink`.
        let behind_link = probe_for(
            vec![
                path_info(
                    ".openclaw",
                    true,
                    WslPathKind::Directory,
                    true,
                    Some("/mnt/c/Users/alice/state"),
                ),
                path_info(
                    ".openclaw/openclaw.json",
                    true,
                    WslPathKind::File,
                    false,
                    Some("/mnt/c/Users/alice/state/openclaw.json"),
                ),
            ],
            &[],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &behind_link, leaf).unwrap(),
            Some(ProbeKind::File)
        );
        // The directory symlink leaf itself is still reported as a link.
        assert_eq!(
            logical_leaf_kind(&distro, &behind_link, dir).unwrap(),
            Some(ProbeKind::Symlink)
        );

        // Ordinary file, directory and other leaves map to their own kinds.
        let plain = probe_for(
            vec![
                path_info(
                    ".openclaw",
                    true,
                    WslPathKind::Directory,
                    false,
                    Some("/home/alice/.openclaw"),
                ),
                path_info(
                    ".openclaw/openclaw.json",
                    true,
                    WslPathKind::File,
                    false,
                    Some("/home/alice/.openclaw/openclaw.json"),
                ),
                path_info(
                    ".openclaw/socket",
                    true,
                    WslPathKind::Other,
                    false,
                    Some("/home/alice/.openclaw/socket"),
                ),
            ],
            &[],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &plain, dir).unwrap(),
            Some(ProbeKind::Directory)
        );
        assert_eq!(
            logical_leaf_kind(&distro, &plain, leaf).unwrap(),
            Some(ProbeKind::File)
        );
        assert_eq!(
            logical_leaf_kind(&distro, &plain, "/home/alice/.openclaw/socket").unwrap(),
            Some(ProbeKind::Other)
        );
    }

    #[test]
    fn logical_leaf_kind_is_absent_only_when_the_probe_proved_it_absent() {
        use crate::wsl::WslPathKind;
        let distro = distro();
        let leaf = "/home/alice/.openclaw/openclaw.json";
        let missing = probe_for(
            vec![path_info(
                ".openclaw/openclaw.json",
                false,
                WslPathKind::Missing,
                false,
                Some("/home/alice/.openclaw/openclaw.json"),
            )],
            &[],
        );
        assert_eq!(logical_leaf_kind(&distro, &missing, leaf).unwrap(), None);

        // A relative path with unresolved link evidence is an error, even
        // when the probe also says it does not exist.
        let unresolved_missing = probe_for(
            vec![path_info(
                ".openclaw/openclaw.json",
                false,
                WslPathKind::Missing,
                false,
                Some("/home/alice/.openclaw/openclaw.json"),
            )],
            &[".openclaw/openclaw.json"],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &unresolved_missing, leaf)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // No resolution at all is unresolved evidence too, with or without a
        // path-error entry or a reported absence.
        let no_resolution = probe_for(
            vec![path_info(
                ".openclaw/openclaw.json",
                false,
                WslPathKind::Missing,
                false,
                None,
            )],
            &[],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &no_resolution, leaf)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // A path the fixed probe never reported is unproven, not absent.
        let unreported = probe_for(vec![], &[]);
        assert_eq!(
            logical_leaf_kind(&distro, &unreported, leaf)
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedReplace
        );

        // Contradictory evidence (existing but missing kind) and a leaf whose
        // resolved path names another leaf both fail closed.
        let contradictory = probe_for(
            vec![path_info(
                ".openclaw/openclaw.json",
                true,
                WslPathKind::Missing,
                false,
                Some("/home/alice/.openclaw/openclaw.json"),
            )],
            &[],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &contradictory, leaf)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        let mismatched = probe_for(
            vec![path_info(
                ".openclaw/openclaw.json",
                true,
                WslPathKind::File,
                false,
                Some("/home/alice/elsewhere/other.json"),
            )],
            &[],
        );
        assert_eq!(
            logical_leaf_kind(&distro, &mismatched, leaf)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // A non-canonical path, a path outside the verified home, the home
        // itself and a probe for another home are all refused.
        for bad in [
            "/home/alice/.openclaw/../openclaw.json",
            "/home/alice/.openclaw/openclaw.json/",
            "/home/other/.openclaw/openclaw.json",
            "/etc/openclaw/openclaw.json",
            "relative/.openclaw/openclaw.json",
            "/home/alice",
        ] {
            assert!(
                logical_leaf_kind(&distro, &missing, bad).is_err(),
                "accepted {bad}"
            );
        }
        let mut other_home = missing.clone();
        other_home.home = "/home/other".to_owned();
        assert_eq!(
            logical_leaf_kind(&distro, &other_home, leaf)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn unpaired_world_never_answers_a_logical_leaf_from_the_host() {
        // An unpaired transport refuses the explicit leaf probe: no native
        // fallback ever answers a Linux logical path.
        let world = WindowsWslWorld::new();
        let leaf = "/home/alice/.openclaw/openclaw.json";
        let error = world.probe_logical_leaf(&distro(), leaf).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
    }

    #[test]
    fn unpaired_world_refuses_every_scoped_protective_query() {
        // Each fixed protective read requires a paired, verified distribution
        // context; an unpaired world never reads the host filesystem and never
        // reports a false absence or unsupported environment answer.
        let world = WindowsWslWorld::new();
        let distro = distro();
        assert_eq!(
            world.goose_custom_providers(&distro).unwrap_err().code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            world
                .antigravity_admin_settings_present(&distro)
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            world
                .antigravity_gateway_env_presence(&distro)
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedReplace
        );
        assert_eq!(
            world.grok_system_requirements(&distro).unwrap_err().code,
            ErrorCode::UnsupportedReplace
        );
    }

    #[test]
    fn location_paths_keep_their_exact_spelling_in_a_location() {
        let distro = distro();
        let physical = r"C:\Users\alice\.codex\config.toml";
        let location =
            location_of_host_path(&distro, physical, WslBackendKind::WindowsDrive).unwrap();
        assert_eq!(location.physical, physical);
        assert_eq!(location.backend, WslBackendKind::WindowsDrive);
        let _ = PathBuf::new();
    }

    /// Build a probe output whose `.claude/settings.json` logical leaf
    /// resolves to `resolved_settings` and whose mount table is the supplied
    /// mountinfo fixture lines.
    fn layout_probe_output(resolved_settings: &str, mountinfo: &[&str]) -> Vec<u8> {
        let home = "/home/alice";
        let mut out = String::new();
        out.push_str(&format!("home\t{home}\n"));
        out.push_str(&format!("home_resolved\t{home}\n"));
        for relative in crate::wsl::PROBE_PATHS {
            if *relative == ".claude/settings.json" {
                out.push_str(&format!(
                    "path\t{relative}\t1\tfile\t1\t{resolved_settings}\n"
                ));
            } else {
                out.push_str(&format!(
                    "path\t{relative}\t0\tmissing\t0\t{home}/{relative}\n"
                ));
            }
        }
        for line in mountinfo {
            out.push_str(&format!("mi\t{line}\n"));
        }
        out.push_str("ok\t1\n");
        out.into_bytes()
    }

    #[test]
    fn mount_layout_refuses_a_shadowed_drive_for_existing_and_missing_targets() {
        let root = "10 1 8:64 / / rw - ext4 /dev/sde rw";
        let cover = "20 10 0:18 / /mnt rw - tmpfs tmpfs rw";
        let hidden = r"30 10 0:185 / /mnt/c rw - 9p C:\134 rw,aname=drvfs;path=C:\";
        let visible = r"30 20 0:185 / /mnt/c rw - 9p C:\134 rw,aname=drvfs;path=C:\";
        let stacked = "21 20 0:19 / /mnt rw - tmpfs tmpfs rw";
        let logical = "/home/alice/.claude/settings.json";
        let physical = "/mnt/c/config/settings.json";
        let distro = distro();
        for (mounts, expected_drive) in [
            (vec![hidden, root], true),
            (vec![cover, visible, root], true),
            (vec![hidden, root, cover], false),
            (vec![cover, visible, root, stacked], false),
        ] {
            for exists in [true, false] {
                let mut probe =
                    crate::wsl::parse_probe_output(&layout_probe_output(physical, &mounts))
                        .unwrap();
                if !exists {
                    let leaf = probe.paths.get_mut(".claude/settings.json").unwrap();
                    leaf.exists = false;
                    leaf.kind = crate::wsl::WslPathKind::Missing;
                    leaf.symlink = false;
                }
                let result = prove_fresh_target(&distro, &probe, logical);
                if expected_drive {
                    assert_eq!(
                        result.unwrap().1.windows_drive_path(),
                        Some(r"C:\config\settings.json")
                    );
                } else {
                    assert_eq!(result.unwrap_err().code, ErrorCode::UnsafePath);
                    assert!(probe.windows_path(physical).is_none());
                }
            }
            let probe =
                crate::wsl::parse_probe_output(&layout_probe_output(logical, &mounts)).unwrap();
            assert_eq!(
                prove_fresh_target(&distro, &probe, logical)
                    .unwrap()
                    .1
                    .location()
                    .share_relative(),
                Some(r"home\alice\.claude\settings.json")
            );
        }
    }

    #[test]
    fn mount_layout_proof_maps_normal_targets_and_refuses_bind_nested_or_stacked_layouts() {
        use crate::setup::paths::wsl_paths::native_collision_key;
        use crate::wsl::parse_probe_output;

        let distro = distro();
        let home = "/home/alice";
        let logical = "/home/alice/.claude/settings.json";
        let drive_file = "/mnt/c/Users/alice/.claude/settings.json";
        let root = r"1095 920 8:64 / / rw,relatime - ext4 /dev/sde rw,discard,errors=remount-ro,data=ordered";
        let mnt_wsl = r"1096 1095 0:18 / /mnt/wsl rw,relatime shared:1 - tmpfs tmpfs rw";
        let proc = r"1404 1095 0:176 / /proc rw,nosuid,nodev,noexec,noatime - proc proc rw";
        let wsl_lib = r"1413 1095 0:184 / /usr/lib/wsl/lib ro,nosuid,nodev,noatime - 9p lib ro,dirsync,aname=lib;fmask=222;dmask=222,mmap,access=client,msize=65536,trans=fd,rfd=4,wfd=4";
        let mnt_c = r"1517 1095 0:185 / /mnt/c rw,noatime - 9p C:\134 rw,dirsync,aname=drvfs;path=C:\;uid=1000;gid=1001;symlinkroot=/mnt/,mmap,access=client,msize=65536,trans=fd,rfd=8,wfd=8";
        let mnt_d = r"1518 1095 0:186 / /mnt/d rw,noatime - 9p D:\134 rw,dirsync,aname=drvfs;path=D:\;uid=1000;gid=1001;symlinkroot=/mnt/,mmap,access=client,msize=65536,trans=fd,rfd=8,wfd=8";
        let docker = r"3196 80 0:172 / /Docker/host rw,noatime - 9p C:\134Program\040Files\134Docker\134Docker\134resources rw,aname=drvfs;path=C:\Program Files\Docker\Docker\resources;symlinkroot=/mnt/,cache=5,access=client,msize=65536,trans=fd,rfd=3,wfd=3";
        let standard = [root, mnt_wsl, proc, wsl_lib, mnt_c, mnt_d, docker];

        // Normal WSL2 layout: distro-internal target stays on the distro share.
        let probe = parse_probe_output(&layout_probe_output(logical, &standard)).unwrap();
        let (_, target) = prove_fresh_target(&distro, &probe, logical).unwrap();
        assert_eq!(target.physical_str(), logical);
        assert_eq!(
            target.location().share_relative(),
            Some(r"home\alice\.claude\settings.json")
        );
        // A symlink to the verified Windows drive maps natively and collides
        // with the same native Windows file.
        let probe = parse_probe_output(&layout_probe_output(drive_file, &standard)).unwrap();
        let (_, drive) = prove_fresh_target(&distro, &probe, logical).unwrap();
        assert_eq!(
            drive.windows_drive_path(),
            Some(r"C:\Users\alice\.claude\settings.json")
        );
        assert_eq!(
            drive.collision_key(),
            native_collision_key(r"C:\Users\alice\.claude\settings.json").unwrap()
        );
        let probe =
            parse_probe_output(&layout_probe_output("/mnt/d/keys/settings.json", &standard))
                .unwrap();
        let (_, ddrive) = prove_fresh_target(&distro, &probe, logical).unwrap();
        assert_eq!(ddrive.windows_drive_path(), Some(r"D:\keys\settings.json"));

        // A Windows subdirectory bind mount beneath the drive mount shadows
        // the bound subtree: neither the mounted folder nor its file maps C:.
        let bind = format!(
            r"1700 1095 8:64 {home}/proj /mnt/c/Users/alice/.claude rw,relatime - ext4 /dev/sde rw,discard,errors=remount-ro,data=ordered"
        );
        let probe =
            parse_probe_output(&layout_probe_output(drive_file, &[root, mnt_c, &bind])).unwrap();
        assert_eq!(
            prove_fresh_target(&distro, &probe, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // A bind subset of the drive (nonzero mount root) linked from the
        // distro side is refused rather than mapped through C: or the share.
        let subset = format!(
            r"1701 1095 0:185 /Users/alice/proj {home}/.claude rw,noatime - 9p C:\134 rw,dirsync,aname=drvfs;path=C:\;uid=1000;gid=1000;symlinkroot=/mnt/"
        );
        let probe =
            parse_probe_output(&layout_probe_output(logical, &[root, mnt_c, &subset])).unwrap();
        assert_eq!(
            prove_fresh_target(&distro, &probe, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // A nested tmpfs mounted over the distro client folder is refused.
        let nested_tmpfs = format!(r"1703 1095 0:18 / {home}/.claude rw,relatime - tmpfs tmpfs rw");
        let probe =
            parse_probe_output(&layout_probe_output(logical, &[root, mnt_c, &nested_tmpfs]))
                .unwrap();
        assert_eq!(
            prove_fresh_target(&distro, &probe, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // Stacked mounts on /mnt/c are ambiguous and refused.
        let stacked = r"1704 1095 0:200 / /mnt/c rw,relatime - tmpfs tmpfs rw";
        let probe =
            parse_probe_output(&layout_probe_output(drive_file, &[root, mnt_c, stacked])).unwrap();
        assert_eq!(
            prove_fresh_target(&distro, &probe, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );

        // An unvetted (non-block) root is never distro root storage: the
        // resolved home on that root no longer proves, so no target maps.
        let tmpfs_root = r"1 0 0:18 / / rw - tmpfs rootfs rw";
        let probe =
            parse_probe_output(&layout_probe_output(logical, &[tmpfs_root, mnt_c])).unwrap();
        assert_eq!(
            prove_fresh_target(&distro, &probe, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        let probe =
            parse_probe_output(&layout_probe_output(drive_file, &[tmpfs_root, mnt_c])).unwrap();
        assert_eq!(
            prove_fresh_target(&distro, &probe, logical)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
    }
}
