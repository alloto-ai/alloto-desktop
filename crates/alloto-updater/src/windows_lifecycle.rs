//! Dormant, app-owned Windows NSIS install/restart lifecycle.
//!
//! # Scope
//!
//! This module is the pure decision model for the next Windows slice. It
//! describes the exact guarded handoff the application may make to a
//! differently named helper executable, and the helper's fixed lifecycle:
//!
//! 1. the application holds a [`VerifiedWindowsUpdate`] (one pinned key, the
//!    exact verified NSIS installer bytes, the authenticated binding, and the
//!    expected new target-version installed-EXE digest), the accepted catalog
//!    identity, the pinned per-user install facts, and the exact running
//!    process identity;
//! 2. the authenticated binding must declare the future installer capability
//!    that guarantees the pinned actual HKCU target and busy refusal without
//!    termination by image name. The current signed NSIS installer is
//!    manual-only: it may restore a different destination from
//!    `HKCU\Software\Alloto\Alloto` and terminate running processes by image
//!    name, so it never reaches helper readiness or old-app exit;
//! 3. the pinned per-user NSIS install location, the bound HKCU package
//!    install directory (the same saved-location value and registry view the
//!    stock NSIS installer uses), current executable, architecture, and
//!    version must all match before anything is prepared; an ambiguous or
//!    mismatched registry value gives manual official reinstall guidance;
//! 4. the private handoff lives outside the installer-owned install directory
//!    and uses a differently named helper executable;
//! 5. the old application exits cleanly only after the exact launched helper
//!    process handle/identity reports ready over the private handoff channel
//!    for this transaction, holds the serialization/competing-process lock,
//!    and owns the exact old-application process handle bound to this
//!    transaction; another instance of the same signed helper cannot claim
//!    readiness;
//! 6. only after that owned handle is signaled may the installer run, through
//!    an absolute `CreateProcessW` with the fixed non-elevating current-user
//!    `/S /NS` switches and no shell, `runas`, or general command interface;
//! 7. the installer must exit successfully and the signed NEW target-version
//!    executable digest must be read from the exact same installed path before
//!    the new ordinary application process may start;
//! 8. partial install or unknown identity produces explicit manual official
//!    reinstall guidance that preserves settings and the saved Key and makes
//!    no automatic-rollback or unrelated-mutation claim.
//!
//! # Explicitly unavailable in this build
//!
//! [`windows_lifecycle_availability`] reports the real build state. Production
//! update trust is absent, Windows directory-entry durability remains
//! fail-closed (`DIRECTORY_DURABILITY_PROVEN=false`), and no differently named
//! helper binary is packaged yet, so the lifecycle is explicitly unavailable.
//! The current signed NSIS installer is also manual-only even in the pure
//! model. This module never executes an installer, launches a helper, writes to
//! the real install location, or reaches a real account. The native Windows
//! primitives in the child module are compile-checked for the Windows target
//! but are not wired to the application in this slice.

use std::fmt;

use semver::Version;

use crate::{
    Arch, CatalogState, KeyIdentity, Os, Sha256Digest, UpdatePlan, VerifiedWindowsUpdate,
    WindowsInstallerCapability,
};

/// Pinned per-user NSIS install directory name (`%LOCALAPPDATA%\Alloto`).
pub const WINDOWS_INSTALL_DIRECTORY_NAME: &str = "Alloto";

/// Pinned installed executable name produced by the Windows package.
pub const WINDOWS_INSTALLED_EXECUTABLE_NAME: &str = "alloto-desktop.exe";

/// Differently named helper executable; it never shares the installed name.
pub const WINDOWS_UPDATE_HELPER_NAME: &str = "alloto-update-helper.exe";

/// Fixed non-elevating current-user NSIS switches: silent and no-start.
pub const WINDOWS_NSIS_SILENT_ARGS: [&str; 2] = ["/S", "/NS"];

/// Private updater handoff components below the current user's LocalAppData.
/// This stays outside the installer-owned `%LOCALAPPDATA%\Alloto` directory.
pub const WINDOWS_PRIVATE_HANDOFF_COMPONENTS: [&str; 4] =
    ["AllotoData", "desktop", "updater", "handoff"];

/// Stock NSIS saved-location key whose default value restores the previous
/// `$INSTDIR` (`HKCU\Software\Alloto\Alloto`).
pub const WINDOWS_PACKAGE_INSTALL_REGISTRY_KEY: &str = r"Software\Alloto\Alloto";

/// No differently named helper executable is packaged in this slice.
const WINDOWS_HELPER_PACKAGED: bool = false;

/// Why the Windows lifecycle is not available in this build or host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsLifecycleUnavailable {
    /// No build-time production update trust key is provisioned.
    ProductionTrustAbsent,
    /// Non-elevated Windows directory-entry durability is not proven.
    DirectoryDurabilityUnproven,
    /// The differently named helper executable is not shipped/packaged.
    HelperNotShipped,
}

impl fmt::Display for WindowsLifecycleUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ProductionTrustAbsent => "production update trust is absent",
            Self::DirectoryDurabilityUnproven => "Windows directory-entry durability is not proven",
            Self::HelperNotShipped => "the differently named update helper is not packaged",
        })
    }
}

/// The build and host facts required before any Windows lifecycle may start.
///
/// This is pure model input for the decision layer. The production entry point
/// is [`windows_lifecycle_availability`], which derives these facts from the
/// build-time key constant, the real Windows durability gate, and whether the
/// helper is packaged; this build reports an explicit unavailable reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsLifecycleEnvironment {
    pub production_trust: bool,
    pub directory_durability_proven: bool,
    pub helper_shipped: bool,
}

impl WindowsLifecycleEnvironment {
    /// Check the gates in a fixed fail-closed order.
    pub fn check(self) -> Result<(), WindowsLifecycleUnavailable> {
        if !self.production_trust {
            return Err(WindowsLifecycleUnavailable::ProductionTrustAbsent);
        }
        if !self.directory_durability_proven {
            return Err(WindowsLifecycleUnavailable::DirectoryDurabilityUnproven);
        }
        if !self.helper_shipped {
            return Err(WindowsLifecycleUnavailable::HelperNotShipped);
        }
        Ok(())
    }
}

/// Availability of the Windows lifecycle in this exact build.
///
/// Production trust is the build-time constant, durability is the real
/// Windows fail-closed gate, and the helper is not packaged yet. This returns
/// an explicit unavailable reason instead of pretending reachability.
pub fn windows_lifecycle_availability() -> Result<(), WindowsLifecycleUnavailable> {
    WindowsLifecycleEnvironment {
        production_trust: crate::trusted_update_key().is_available(),
        directory_durability_proven: crate::fsutil::directory_durability_proven(),
        helper_shipped: WINDOWS_HELPER_PACKAGED,
    }
    .check()
}

/// A safety refusal. The application keeps running and no helper is started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsLifecycleRefusal {
    NonWindowsTarget,
    CatalogGenerationMismatch,
    KeyIdentityMismatch,
    NotNewerVersion,
    InvalidLocalAppData,
    InstallLocationMismatch,
    PackageInstallDirectoryMismatch,
    CurrentExecutableMismatch,
    ArchitectureMismatch,
    InstalledVersionMismatch,
    InvalidProcessIdentity,
    ProcessImageMismatch,
    ProcessIdentityMismatch,
    HelperNameCollision,
    InvalidHandoffPath,
    HandoffPathOverlapsInstall,
    InvalidInstallerName,
    InvalidHelperPin,
    InvalidHandoffIdentity,
    SerializationNotHeld,
    CompetingProcessDetected,
    HelperIdentityMismatch,
    HelperChannelMismatch,
    TransactionMismatch,
    ProcessHandleNotOwned,
    OutOfOrderEvent,
    InstallerHandleNotPinned,
    InstallerIdentityMismatch,
    InstallerLaunchFailed,
    InstalledExecutableHandleNotPinned,
}

impl WindowsLifecycleRefusal {
    /// Whether this refusal is an observed install-identity mismatch that
    /// should be reported as manual official reinstall guidance instead of a
    /// programmer/safety refusal.
    pub fn is_install_identity_mismatch(self) -> bool {
        matches!(
            self,
            Self::InvalidLocalAppData
                | Self::InstallLocationMismatch
                | Self::PackageInstallDirectoryMismatch
                | Self::CurrentExecutableMismatch
                | Self::ArchitectureMismatch
                | Self::InstalledVersionMismatch
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NonWindowsTarget => "the update target is not Windows",
            Self::CatalogGenerationMismatch => {
                "the accepted catalog identity does not match the selected plan generation"
            }
            Self::KeyIdentityMismatch => {
                "the binding and verified update were authenticated by different keys"
            }
            Self::NotNewerVersion => "the selected release is not strictly newer",
            Self::InvalidLocalAppData => "the LocalAppData root is not an absolute drive path",
            Self::InstallLocationMismatch => {
                "the install location is not the pinned per-user Alloto directory"
            }
            Self::PackageInstallDirectoryMismatch => {
                "the HKCU package install directory is missing, ambiguous, or does not match the pinned per-user install location"
            }
            Self::CurrentExecutableMismatch => {
                "the current executable is not the pinned installed executable"
            }
            Self::ArchitectureMismatch => {
                "the running architecture does not match the selected target"
            }
            Self::InstalledVersionMismatch => {
                "the running version does not match the trusted installed version"
            }
            Self::InvalidProcessIdentity => {
                "the process identity is missing a pid, creation time, or canonical image path"
            }
            Self::ProcessImageMismatch => {
                "the process image is not the pinned installed executable"
            }
            Self::ProcessIdentityMismatch => {
                "the process handle does not name the exact pinned old application process"
            }
            Self::HelperNameCollision => {
                "the helper executable must have a different name from the installed executable"
            }
            Self::InvalidHandoffPath => "the private handoff path is not canonical",
            Self::HandoffPathOverlapsInstall => {
                "the private handoff must stay outside the installer-owned directory"
            }
            Self::InvalidInstallerName => {
                "the installer file name is not a safe, distinct .exe component"
            }
            Self::InvalidHelperPin => "the helper executable digest is not pinned",
            Self::InvalidHandoffIdentity => {
                "a handoff transaction, channel, or handle identity is zero"
            }
            Self::SerializationNotHeld => "the update serialization lock is not held",
            Self::CompetingProcessDetected => "another update or helper process is already running",
            Self::HelperIdentityMismatch => {
                "the ready process is not the exact launched pinned helper executable"
            }
            Self::HelperChannelMismatch => {
                "readiness did not arrive over the private handoff channel for this launch"
            }
            Self::TransactionMismatch => "readiness is not bound to this handoff transaction",
            Self::ProcessHandleNotOwned => {
                "the helper does not own the exact bound OS handle to the old application process"
            }
            Self::OutOfOrderEvent => "the lifecycle event is not valid in this phase",
            Self::InstallerHandleNotPinned => {
                "the verified installer handle is not pinned against replacement"
            }
            Self::InstallerIdentityMismatch => {
                "the installer evidence does not match the bound installer"
            }
            Self::InstallerLaunchFailed => "the installer process could not be started",
            Self::InstalledExecutableHandleNotPinned => {
                "the installed executable handle is not pinned to the exact path against replacement"
            }
        }
    }
}

impl fmt::Display for WindowsLifecycleRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Why manual official reinstall guidance is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualReinstallReason {
    /// The authenticated installer does not guarantee the pinned target and
    /// safe busy handling (the current signed NSIS installer).
    UnsupportedInstaller,
    /// The observed installation or HKCU package install directory does not
    /// match the pinned per-user identity.
    UnknownInstallIdentity,
    /// The installer started but the resulting identity is partial or unknown.
    PartialInstall,
    /// The installer process exited unsuccessfully or could not finish.
    InstallerFailed,
    /// The new executable at the exact path did not match the signed digest.
    InstalledExecutableMismatch,
    /// The verified new ordinary process could not be started from the path.
    RelaunchFailed,
}

/// Clear manual official reinstall guidance.
///
/// It never claims an automatic rollback and never claims that unrelated files
/// or the user's settings/Key are modified or removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualReinstallGuidance {
    reason: ManualReinstallReason,
}

impl ManualReinstallGuidance {
    pub const fn new(reason: ManualReinstallReason) -> Self {
        Self { reason }
    }

    pub const fn reason(self) -> ManualReinstallReason {
        self.reason
    }

    pub const fn preserves_settings_and_key(self) -> bool {
        true
    }

    pub const fn automatic_rollback_claimed(self) -> bool {
        false
    }

    pub const fn modifies_unrelated_files(self) -> bool {
        false
    }

    pub const fn message(self) -> &'static str {
        match self.reason {
            ManualReinstallReason::UnsupportedInstaller => {
                "Automatic update is unavailable because this installer cannot guarantee the pinned Alloto install location and safe handling of a running Alloto. Download and run the official Alloto installer for Windows from the official Alloto release source to update manually. Your settings and saved Key remain in the separate Alloto user-data folder and are not changed by this updater. This updater does not roll back automatically and does not modify unrelated files."
            }
            ManualReinstallReason::UnknownInstallIdentity => {
                "Automatic update is unavailable for this installation because it does not match the pinned per-user Alloto install location, HKCU package install directory, executable, architecture, and version. Download and run the official Alloto installer for Windows from the official Alloto release source to reinstall manually. Your settings and saved Key remain in the separate Alloto user-data folder and are not changed by this updater."
            }
            ManualReinstallReason::PartialInstall
            | ManualReinstallReason::InstallerFailed
            | ManualReinstallReason::InstalledExecutableMismatch
            | ManualReinstallReason::RelaunchFailed => {
                "Automatic update did not complete. Download and run the official Alloto installer for Windows from the official Alloto release source to reinstall manually. Your settings and saved Key remain in the separate Alloto user-data folder and are not changed by this updater. This updater does not roll back automatically and does not modify unrelated files."
            }
        }
    }
}

/// The HKCU package install directory observed from the stock NSIS
/// saved-location value (`HKCU\Software\Alloto\Alloto` default value in the
/// installer's registry view).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsPackageInstallDirectory {
    /// The observed registry views agree on this value.
    Present(String),
    /// The saved-location value is absent.
    Missing,
    /// The registry views disagree, the value is not a string, or it cannot be
    /// read unambiguously.
    Ambiguous,
}

/// Observed facts about the currently installed Windows application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsInstallFacts {
    /// Current user's shell LocalAppData known-folder path.
    pub local_app_data: String,
    /// Observed directory containing the running executable.
    pub install_location: String,
    /// Observed running process image path.
    pub current_executable: String,
    /// The bound HKCU package install directory read from the same value the
    /// stock NSIS installer uses to restore `$INSTDIR`.
    pub package_install_directory: WindowsPackageInstallDirectory,
    /// Running/process architecture.
    pub arch: Arch,
    /// Installed/running application version.
    pub version: Version,
}

/// The pinned per-user installation identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsInstallPin {
    install_location: String,
    current_executable: String,
    arch: Arch,
    version: Version,
}

impl WindowsInstallPin {
    /// Pin the exact per-user NSIS install location, executable, architecture,
    /// and version for one selected Windows plan.
    pub fn pin(
        facts: &WindowsInstallFacts,
        plan: &UpdatePlan,
        current_version: &Version,
    ) -> Result<Self, WindowsLifecycleRefusal> {
        let artifact = plan.artifact();
        if artifact.os != Os::Windows {
            return Err(WindowsLifecycleRefusal::NonWindowsTarget);
        }
        if plan.version() <= current_version {
            return Err(WindowsLifecycleRefusal::NotNewerVersion);
        }
        if facts.arch != artifact.arch {
            return Err(WindowsLifecycleRefusal::ArchitectureMismatch);
        }
        if facts.version != *current_version {
            return Err(WindowsLifecycleRefusal::InstalledVersionMismatch);
        }
        let local_app_data = canonical_windows_absolute_path(&facts.local_app_data)
            .ok_or(WindowsLifecycleRefusal::InvalidLocalAppData)?;
        let install_location = canonical_windows_absolute_path(&facts.install_location)
            .ok_or(WindowsLifecycleRefusal::InstallLocationMismatch)?;
        let expected_install = child_path(&local_app_data, WINDOWS_INSTALL_DIRECTORY_NAME);
        if !install_location.eq_ignore_ascii_case(&expected_install) {
            return Err(WindowsLifecycleRefusal::InstallLocationMismatch);
        }
        let package_install_directory = match &facts.package_install_directory {
            WindowsPackageInstallDirectory::Present(raw) => canonical_windows_absolute_path(raw)
                .ok_or(WindowsLifecycleRefusal::PackageInstallDirectoryMismatch)?,
            WindowsPackageInstallDirectory::Missing | WindowsPackageInstallDirectory::Ambiguous => {
                return Err(WindowsLifecycleRefusal::PackageInstallDirectoryMismatch);
            }
        };
        if !package_install_directory.eq_ignore_ascii_case(&expected_install)
            || !package_install_directory.eq_ignore_ascii_case(&install_location)
        {
            return Err(WindowsLifecycleRefusal::PackageInstallDirectoryMismatch);
        }
        let current_executable = canonical_windows_absolute_path(&facts.current_executable)
            .ok_or(WindowsLifecycleRefusal::CurrentExecutableMismatch)?;
        let expected_executable = child_path(&expected_install, WINDOWS_INSTALLED_EXECUTABLE_NAME);
        if !current_executable.eq_ignore_ascii_case(&expected_executable) {
            return Err(WindowsLifecycleRefusal::CurrentExecutableMismatch);
        }
        Ok(Self {
            install_location: expected_install,
            current_executable: expected_executable,
            arch: artifact.arch,
            version: current_version.clone(),
        })
    }

    pub fn install_location(&self) -> &str {
        &self.install_location
    }

    pub fn current_executable(&self) -> &str {
        &self.current_executable
    }

    pub const fn arch(&self) -> Arch {
        self.arch
    }

    pub fn version(&self) -> &Version {
        &self.version
    }
}

/// The safe private handoff layout for the helper and the bound installer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsHandoffLayout {
    handoff_root: String,
    helper_path: String,
    installer_path: String,
}

impl WindowsHandoffLayout {
    /// Pin a private handoff outside the installer-owned install directory.
    ///
    /// The helper always has the differently named
    /// [`WINDOWS_UPDATE_HELPER_NAME`]; the installer keeps the signed plan's
    /// file name and must be a distinct `.exe` component.
    pub fn pin(
        facts: &WindowsInstallFacts,
        installer_file_name: &str,
    ) -> Result<Self, WindowsLifecycleRefusal> {
        if WINDOWS_UPDATE_HELPER_NAME.eq_ignore_ascii_case(WINDOWS_INSTALLED_EXECUTABLE_NAME) {
            return Err(WindowsLifecycleRefusal::HelperNameCollision);
        }
        let local_app_data = canonical_windows_absolute_path(&facts.local_app_data)
            .ok_or(WindowsLifecycleRefusal::InvalidLocalAppData)?;
        let install_location = canonical_windows_absolute_path(&facts.install_location)
            .ok_or(WindowsLifecycleRefusal::InstallLocationMismatch)?;
        if !is_safe_windows_file_name(installer_file_name)
            || !installer_file_name.ends_with(".exe")
            || installer_file_name.len() <= ".exe".len()
            || installer_file_name.eq_ignore_ascii_case(WINDOWS_UPDATE_HELPER_NAME)
            || installer_file_name.eq_ignore_ascii_case(WINDOWS_INSTALLED_EXECUTABLE_NAME)
        {
            return Err(WindowsLifecycleRefusal::InvalidInstallerName);
        }
        let mut handoff_root = local_app_data;
        for component in WINDOWS_PRIVATE_HANDOFF_COMPONENTS {
            handoff_root = child_path(&handoff_root, component);
        }
        if canonical_windows_absolute_path(&handoff_root).is_none() {
            return Err(WindowsLifecycleRefusal::InvalidHandoffPath);
        }
        let helper_path = child_path(&handoff_root, WINDOWS_UPDATE_HELPER_NAME);
        let installer_path = child_path(&handoff_root, installer_file_name);
        if path_is_within(&handoff_root, &install_location)
            || path_is_within(&helper_path, &install_location)
            || path_is_within(&installer_path, &install_location)
        {
            return Err(WindowsLifecycleRefusal::HandoffPathOverlapsInstall);
        }
        Ok(Self {
            handoff_root,
            helper_path,
            installer_path,
        })
    }

    pub fn handoff_root(&self) -> &str {
        &self.handoff_root
    }

    pub fn helper_path(&self) -> &str {
        &self.helper_path
    }

    pub fn installer_path(&self) -> &str {
        &self.installer_path
    }
}

/// Exact identity of one OS process: pid, creation time, and canonical image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsProcessIdentity {
    pid: u32,
    creation_time: u64,
    image_path: String,
}

impl WindowsProcessIdentity {
    pub fn new(
        pid: u32,
        creation_time: u64,
        image_path: &str,
    ) -> Result<Self, WindowsLifecycleRefusal> {
        if pid == 0 || creation_time == 0 {
            return Err(WindowsLifecycleRefusal::InvalidProcessIdentity);
        }
        let image_path = canonical_windows_absolute_path(image_path)
            .ok_or(WindowsLifecycleRefusal::InvalidProcessIdentity)?;
        Ok(Self {
            pid,
            creation_time,
            image_path,
        })
    }

    pub const fn pid(&self) -> u32 {
        self.pid
    }

    pub const fn creation_time(&self) -> u64 {
        self.creation_time
    }

    pub fn image_path(&self) -> &str {
        &self.image_path
    }

    pub fn matches_executable(&self, expected: &str) -> bool {
        same_windows_path(&self.image_path, expected)
    }

    /// Compare process identity, including the exact creation time so PID
    /// reuse can never match another process.
    pub fn is_same_process(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.creation_time == other.creation_time
            && same_windows_path(&self.image_path, &other.image_path)
    }
}

/// Nonzero identity of one OS handle owned for a Windows update handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsHandleIdentity(u64);

impl WindowsHandleIdentity {
    pub fn new(value: u64) -> Result<Self, WindowsLifecycleRefusal> {
        if value == 0 {
            return Err(WindowsLifecycleRefusal::InvalidHandoffIdentity);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Nonzero identifier of one private app-to-helper handoff transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsLifecycleTransaction(u64);

impl WindowsLifecycleTransaction {
    pub fn new(value: u64) -> Result<Self, WindowsLifecycleRefusal> {
        if value == 0 {
            return Err(WindowsLifecycleRefusal::InvalidHandoffIdentity);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Nonzero identifier of the private channel created for one helper launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsPrivateChannel(u64);

impl WindowsPrivateChannel {
    pub fn new(value: u64) -> Result<Self, WindowsLifecycleRefusal> {
        if value == 0 {
            return Err(WindowsLifecycleRefusal::InvalidHandoffIdentity);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// App-owned handoff identities bound to one lifecycle request.
///
/// The transaction and private channel are minted for this single lifecycle;
/// the old-application handle is the exact OS handle the app owns and hands to
/// the launched helper. Readiness evidence must echo all three, so another
/// signed helper instance cannot claim readiness for this transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsHandoffBinding {
    transaction: WindowsLifecycleTransaction,
    private_channel: WindowsPrivateChannel,
    old_app_process_handle: WindowsHandleIdentity,
}

impl WindowsHandoffBinding {
    pub const fn new(
        transaction: WindowsLifecycleTransaction,
        private_channel: WindowsPrivateChannel,
        old_app_process_handle: WindowsHandleIdentity,
    ) -> Self {
        Self {
            transaction,
            private_channel,
            old_app_process_handle,
        }
    }

    pub const fn transaction(&self) -> WindowsLifecycleTransaction {
        self.transaction
    }

    pub const fn private_channel(&self) -> WindowsPrivateChannel {
        self.private_channel
    }

    pub const fn old_app_process_handle(&self) -> WindowsHandleIdentity {
        self.old_app_process_handle
    }
}

/// The exact launched helper process handle and identity the app retains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsLaunchedHelper {
    /// Owned OS process handle retained by the app for this launch.
    pub process_handle: WindowsHandleIdentity,
    /// Exact process identity read through that retained handle.
    pub process: WindowsProcessIdentity,
}

/// What the caller is allowed to start the lifecycle from.
#[derive(Debug)]
pub enum WindowsLifecycleEntry {
    /// The lifecycle is disabled for this build/host; nothing may run.
    Disabled(WindowsLifecycleUnavailable),
    /// Both trusted hosts returned 404 for the selected artifact.
    ArtifactUnavailable,
    /// Tampered bytes, digest/signature failure, or binding mismatch.
    IntegrityFailure,
    /// Exact verified installer and authenticated binding for one pinned key.
    Verified(Box<VerifiedWindowsUpdate>),
}

/// Why no helper or installer lifecycle was prepared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsLifecycleNotStarted {
    Disabled(WindowsLifecycleUnavailable),
    ArtifactUnavailable,
    IntegrityFailure,
    ManualReinstall(ManualReinstallGuidance),
}

/// Result of preparing the lifecycle before any helper launch or app exit.
#[derive(Debug)]
pub enum WindowsLifecycleStart {
    NotStarted(WindowsLifecycleNotStarted),
    Prepared(Box<WindowsLifecycleRequest>),
}

/// Exact guarded inputs for one prepared Windows lifecycle.
///
/// The constructor is private to this module; values come only from
/// [`prepare_windows_lifecycle`] after the environment gate, one pinned key,
/// the accepted catalog generation, the bound installer, pinned install facts,
/// and the exact old application process all match.
pub struct WindowsLifecycleRequest {
    bound: VerifiedWindowsUpdate,
    key_identity: KeyIdentity,
    acceptance: CatalogState,
    pin: WindowsInstallPin,
    layout: WindowsHandoffLayout,
    process: WindowsProcessIdentity,
    handoff: WindowsHandoffBinding,
    helper_sha256: Sha256Digest,
}

impl fmt::Debug for WindowsLifecycleRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsLifecycleRequest")
            .field("version", self.version())
            .field("arch", &self.pin.arch)
            .field("acceptance", &self.acceptance)
            .field("install_pin", &self.pin)
            .field("handoff_layout", &self.layout)
            .field("process", &self.process)
            .field("handoff", &self.handoff)
            .field("helper_sha256", &self.helper_sha256)
            .finish_non_exhaustive()
    }
}

impl WindowsLifecycleRequest {
    pub fn version(&self) -> &Version {
        self.bound.version()
    }

    pub fn arch(&self) -> Arch {
        self.pin.arch
    }

    pub fn generation(&self) -> u64 {
        self.bound.plan().generation()
    }

    pub fn acceptance(&self) -> CatalogState {
        self.acceptance
    }

    pub fn install_pin(&self) -> &WindowsInstallPin {
        &self.pin
    }

    pub fn handoff_layout(&self) -> &WindowsHandoffLayout {
        &self.layout
    }

    pub fn old_app_process(&self) -> &WindowsProcessIdentity {
        &self.process
    }

    pub fn handoff_binding(&self) -> &WindowsHandoffBinding {
        &self.handoff
    }

    pub fn transaction(&self) -> WindowsLifecycleTransaction {
        self.handoff.transaction()
    }

    pub fn private_channel(&self) -> WindowsPrivateChannel {
        self.handoff.private_channel()
    }

    pub fn old_app_process_handle(&self) -> WindowsHandleIdentity {
        self.handoff.old_app_process_handle()
    }

    pub fn installer_capability(&self) -> WindowsInstallerCapability {
        self.bound.installer_capability()
    }

    pub fn helper_sha256(&self) -> Sha256Digest {
        self.helper_sha256
    }

    pub fn installer_size(&self) -> u64 {
        self.bound.binding().installer_size()
    }

    pub fn installer_sha256(&self) -> Sha256Digest {
        self.bound.binding().installer_sha256()
    }

    pub fn expected_installed_exe_sha256(&self) -> Sha256Digest {
        self.bound.expected_installed_exe_sha256()
    }

    pub fn bound_update(&self) -> &VerifiedWindowsUpdate {
        &self.bound
    }

    /// The narrow metadata snapshot the differently named helper uses.
    pub fn helper_plan(&self) -> WindowsHelperPlan {
        WindowsHelperPlan {
            version: self.version().clone(),
            arch: self.pin.arch,
            generation: self.generation(),
            install_location: self.pin.install_location.clone(),
            current_executable: self.pin.current_executable.clone(),
            helper_path: self.layout.helper_path.clone(),
            installer_path: self.layout.installer_path.clone(),
            installer_size: self.installer_size(),
            installer_sha256: self.installer_sha256(),
            expected_installed_exe_sha256: self.expected_installed_exe_sha256(),
            helper_sha256: self.helper_sha256,
            old_app_process: self.process.clone(),
            transaction: self.handoff.transaction(),
            private_channel: self.handoff.private_channel(),
            old_app_handle: self.handoff.old_app_process_handle(),
            key_identity: self.key_identity,
        }
    }
}

/// Inputs for [`prepare_windows_lifecycle`].
pub struct WindowsLifecycleInputs<'a> {
    pub environment: WindowsLifecycleEnvironment,
    pub acceptance: CatalogState,
    pub current_version: &'a Version,
    pub facts: &'a WindowsInstallFacts,
    pub process: &'a WindowsProcessIdentity,
    /// App-owned transaction, private channel, and old-process handle bound to
    /// this one lifecycle.
    pub handoff: &'a WindowsHandoffBinding,
    pub helper_sha256: Sha256Digest,
}

/// Prepare the dormant lifecycle from a pre-lifecycle outcome.
///
/// Disabled, 404, tamper, pinned-identity mismatch, and invalid handoff states
/// all return [`WindowsLifecycleStart::NotStarted`] or a refusal; none creates
/// a request, starts a helper, exits the app, or runs an installer.
pub fn prepare_windows_lifecycle(
    entry: WindowsLifecycleEntry,
    inputs: &WindowsLifecycleInputs<'_>,
) -> Result<WindowsLifecycleStart, WindowsLifecycleRefusal> {
    let bound = match entry {
        WindowsLifecycleEntry::Disabled(reason) => {
            return Ok(WindowsLifecycleStart::NotStarted(
                WindowsLifecycleNotStarted::Disabled(reason),
            ));
        }
        WindowsLifecycleEntry::ArtifactUnavailable => {
            return Ok(WindowsLifecycleStart::NotStarted(
                WindowsLifecycleNotStarted::ArtifactUnavailable,
            ));
        }
        WindowsLifecycleEntry::IntegrityFailure => {
            return Ok(WindowsLifecycleStart::NotStarted(
                WindowsLifecycleNotStarted::IntegrityFailure,
            ));
        }
        WindowsLifecycleEntry::Verified(bound) => *bound,
    };
    if let Err(reason) = inputs.environment.check() {
        return Ok(WindowsLifecycleStart::NotStarted(
            WindowsLifecycleNotStarted::Disabled(reason),
        ));
    }
    if inputs
        .helper_sha256
        .as_bytes()
        .iter()
        .all(|byte| *byte == 0)
    {
        return Err(WindowsLifecycleRefusal::InvalidHelperPin);
    }

    let plan = bound.plan();
    if plan.artifact().os != Os::Windows {
        return Err(WindowsLifecycleRefusal::NonWindowsTarget);
    }
    if inputs.acceptance.generation() != plan.generation() {
        return Err(WindowsLifecycleRefusal::CatalogGenerationMismatch);
    }
    if bound.binding().key_identity() != bound.key_identity() {
        return Err(WindowsLifecycleRefusal::KeyIdentityMismatch);
    }
    // The current signed NSIS installer may restore a different destination
    // from HKCU and terminate running processes by image name. Automatic
    // handoff is fail-closed unless the authenticated binding declares the
    // future installer capability.
    if bound.installer_capability() != WindowsInstallerCapability::PinnedTargetBusyRefusalNoNameKill
    {
        return Ok(WindowsLifecycleStart::NotStarted(
            WindowsLifecycleNotStarted::ManualReinstall(ManualReinstallGuidance::new(
                ManualReinstallReason::UnsupportedInstaller,
            )),
        ));
    }
    let pin = match WindowsInstallPin::pin(inputs.facts, plan, inputs.current_version) {
        Ok(pin) => pin,
        Err(error) if error.is_install_identity_mismatch() => {
            return Ok(WindowsLifecycleStart::NotStarted(
                WindowsLifecycleNotStarted::ManualReinstall(ManualReinstallGuidance::new(
                    ManualReinstallReason::UnknownInstallIdentity,
                )),
            ));
        }
        Err(error) => return Err(error),
    };
    if !inputs.process.matches_executable(pin.current_executable()) {
        return Err(WindowsLifecycleRefusal::ProcessImageMismatch);
    }
    let layout = WindowsHandoffLayout::pin(inputs.facts, &plan.artifact().file_name)?;
    let request = WindowsLifecycleRequest {
        key_identity: bound.key_identity(),
        bound,
        acceptance: inputs.acceptance,
        pin,
        layout,
        process: inputs.process.clone(),
        handoff: *inputs.handoff,
        helper_sha256: inputs.helper_sha256,
    };
    Ok(WindowsLifecycleStart::Prepared(Box::new(request)))
}

/// Evidence from the exact launched helper process that it is ready to take
/// over.
///
/// The evidence must arrive over the private handoff channel for this exact
/// transaction, name the exact retained launched helper process identity, and
/// carry the exact owned old-application process handle and identity. A
/// different instance of the same signed helper cannot satisfy these bindings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsHelperReadyEvidence {
    pub transaction: WindowsLifecycleTransaction,
    pub private_channel: WindowsPrivateChannel,
    pub helper_process: WindowsProcessIdentity,
    pub helper_sha256: Sha256Digest,
    pub old_app_handle: WindowsOldAppHandleEvidence,
    pub holds_serialization: bool,
    pub competing_processes: bool,
}

/// The app-side action. The app exits cleanly only for [`Self::ExitCleanly`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsAppAction {
    WaitForExactHelperReady,
    ExitCleanly {
        helper_process: WindowsProcessIdentity,
    },
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsAppHandoffState {
    WaitingForExactHelperReady,
    ExitCleanly,
    Aborted,
}

/// The application's side of the handoff.
#[derive(Debug)]
pub struct WindowsAppHandoff {
    request: WindowsLifecycleRequest,
    state: WindowsAppHandoffState,
    launched_helper: Option<WindowsLaunchedHelper>,
    exit_helper: Option<WindowsProcessIdentity>,
}

impl WindowsAppHandoff {
    pub fn prepare(request: WindowsLifecycleRequest) -> Self {
        Self {
            request,
            state: WindowsAppHandoffState::WaitingForExactHelperReady,
            launched_helper: None,
            exit_helper: None,
        }
    }

    pub fn state(&self) -> WindowsAppHandoffState {
        self.state
    }

    pub fn request(&self) -> &WindowsLifecycleRequest {
        &self.request
    }

    pub fn launched_helper(&self) -> Option<&WindowsLaunchedHelper> {
        self.launched_helper.as_ref()
    }

    pub fn action(&self) -> WindowsAppAction {
        match (&self.state, &self.exit_helper) {
            (WindowsAppHandoffState::ExitCleanly, Some(helper_process)) => {
                WindowsAppAction::ExitCleanly {
                    helper_process: helper_process.clone(),
                }
            }
            (WindowsAppHandoffState::Aborted, _) => WindowsAppAction::Aborted,
            _ => WindowsAppAction::WaitForExactHelperReady,
        }
    }

    /// Record the exact helper process the app just launched and retained an
    /// owned OS handle to.
    ///
    /// Readiness is accepted only from this exact launched handle/identity
    /// over the private channel and transaction bound at preparation.
    pub fn helper_launched(
        &mut self,
        launched: &WindowsLaunchedHelper,
    ) -> Result<(), WindowsLifecycleRefusal> {
        if self.state != WindowsAppHandoffState::WaitingForExactHelperReady
            || self.launched_helper.is_some()
        {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        let layout = self.request.handoff_layout();
        if !launched.process.matches_executable(layout.helper_path())
            || launched.process.pid() == self.request.old_app_process().pid()
            || launched
                .process
                .is_same_process(self.request.old_app_process())
        {
            return Err(WindowsLifecycleRefusal::HelperIdentityMismatch);
        }
        self.launched_helper = Some(launched.clone());
        Ok(())
    }

    /// Accept helper readiness only from the exact launched and retained
    /// helper process handle/identity over this transaction's private channel,
    /// carrying the exact owned old-application process handle and identity.
    ///
    /// The helper must also hold serialization and see no competing process.
    /// Any other evidence is refused and the app stays running.
    pub fn helper_ready(
        &mut self,
        ready: &WindowsHelperReadyEvidence,
    ) -> Result<WindowsAppAction, WindowsLifecycleRefusal> {
        if self.state != WindowsAppHandoffState::WaitingForExactHelperReady {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        let Some(launched) = self.launched_helper.as_ref() else {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        };
        let handoff = self.request.handoff_binding();
        if ready.transaction != handoff.transaction() {
            return Err(WindowsLifecycleRefusal::TransactionMismatch);
        }
        if ready.private_channel != handoff.private_channel() {
            return Err(WindowsLifecycleRefusal::HelperChannelMismatch);
        }
        let layout = self.request.handoff_layout();
        if ready.helper_sha256 != self.request.helper_sha256()
            || ready.helper_process.pid() == self.request.old_app_process().pid()
            || !ready.helper_process.is_same_process(&launched.process)
            || !ready
                .helper_process
                .matches_executable(layout.helper_path())
        {
            return Err(WindowsLifecycleRefusal::HelperIdentityMismatch);
        }
        if !ready.old_app_handle.owned_handle
            || !ready.old_app_handle.wait_uses_handle_only
            || ready.old_app_handle.handle != handoff.old_app_process_handle()
        {
            return Err(WindowsLifecycleRefusal::ProcessHandleNotOwned);
        }
        if !ready
            .old_app_handle
            .identity
            .is_same_process(self.request.old_app_process())
        {
            return Err(WindowsLifecycleRefusal::ProcessIdentityMismatch);
        }
        if !ready.holds_serialization {
            return Err(WindowsLifecycleRefusal::SerializationNotHeld);
        }
        if ready.competing_processes {
            return Err(WindowsLifecycleRefusal::CompetingProcessDetected);
        }
        self.state = WindowsAppHandoffState::ExitCleanly;
        self.exit_helper = Some(launched.process.clone());
        Ok(self.action())
    }

    /// Abort before the clean-exit decision. Once exit is authorized it cannot
    /// be undone.
    pub fn abort(&mut self) -> Result<WindowsAppAction, WindowsLifecycleRefusal> {
        if self.state != WindowsAppHandoffState::WaitingForExactHelperReady {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        self.state = WindowsAppHandoffState::Aborted;
        Ok(WindowsAppAction::Aborted)
    }
}

/// Metadata snapshot passed to the differently named helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsHelperPlan {
    version: Version,
    arch: Arch,
    generation: u64,
    install_location: String,
    current_executable: String,
    helper_path: String,
    installer_path: String,
    installer_size: u64,
    installer_sha256: Sha256Digest,
    expected_installed_exe_sha256: Sha256Digest,
    helper_sha256: Sha256Digest,
    old_app_process: WindowsProcessIdentity,
    transaction: WindowsLifecycleTransaction,
    private_channel: WindowsPrivateChannel,
    old_app_handle: WindowsHandleIdentity,
    key_identity: KeyIdentity,
}

impl WindowsHelperPlan {
    pub fn version(&self) -> &Version {
        &self.version
    }

    pub const fn arch(&self) -> Arch {
        self.arch
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn install_location(&self) -> &str {
        &self.install_location
    }

    pub fn current_executable(&self) -> &str {
        &self.current_executable
    }

    pub fn helper_path(&self) -> &str {
        &self.helper_path
    }

    pub fn installer_path(&self) -> &str {
        &self.installer_path
    }

    pub const fn installer_size(&self) -> u64 {
        self.installer_size
    }

    pub const fn installer_sha256(&self) -> Sha256Digest {
        self.installer_sha256
    }

    pub const fn expected_installed_exe_sha256(&self) -> Sha256Digest {
        self.expected_installed_exe_sha256
    }

    pub const fn helper_sha256(&self) -> Sha256Digest {
        self.helper_sha256
    }

    pub fn old_app_process(&self) -> &WindowsProcessIdentity {
        &self.old_app_process
    }

    pub const fn transaction(&self) -> WindowsLifecycleTransaction {
        self.transaction
    }

    pub const fn private_channel(&self) -> WindowsPrivateChannel {
        self.private_channel
    }

    pub const fn old_app_handle(&self) -> WindowsHandleIdentity {
        self.old_app_handle
    }
}

/// Evidence that the helper read the bound installer through a pinned handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsInstallerEvidence {
    pub installer_path: String,
    pub installer_size: u64,
    pub installer_sha256: Sha256Digest,
    pub read_from_exact_path_handle: bool,
    pub pinned_against_replacement: bool,
}

/// Evidence that the helper owns the exact bound OS handle to the old app
/// process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsOldAppHandleEvidence {
    /// The exact old-application process handle identity bound to this
    /// transaction.
    pub handle: WindowsHandleIdentity,
    pub identity: WindowsProcessIdentity,
    pub owned_handle: bool,
    pub wait_uses_handle_only: bool,
}

/// Evidence required before the helper signals readiness and waits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsHelperArming {
    pub holds_serialization: bool,
    pub competing_processes: bool,
    pub old_app_handle: WindowsOldAppHandleEvidence,
}

/// Observation that the owned old-application handle became signaled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsOldAppExitObservation {
    /// The exact old-application process handle identity bound to this
    /// transaction.
    pub handle: WindowsHandleIdentity,
    pub identity: WindowsProcessIdentity,
    pub wait_returned_from_owned_handle: bool,
}

/// Installer process exit status. Only exit code 0 is success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsInstallerExit {
    pub exit_code: u32,
}

impl WindowsInstallerExit {
    pub const fn success(self) -> bool {
        self.exit_code == 0
    }
}

/// Evidence read from the exact installed path after a successful installer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsInstalledExecutableEvidence {
    pub executable_path: String,
    /// `None` when the file is missing, unreadable, or identity is unknown.
    pub sha256: Option<Sha256Digest>,
    pub read_from_exact_path_handle: bool,
    pub pinned_against_replacement: bool,
}

/// Evidence about the new ordinary application process start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsStartedProcessEvidence {
    pub process: WindowsProcessIdentity,
    pub launched_from_verified_path: bool,
}

/// Terminal lifecycle outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsLifecycleOutcome {
    Updated { version: Version },
    ManualReinstall(ManualReinstallGuidance),
    StoppedBeforeInstall(WindowsLifecycleRefusal),
}

/// The next fixed helper action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsHelperStep {
    SignalReady {
        transaction: WindowsLifecycleTransaction,
        private_channel: WindowsPrivateChannel,
        old_app_process: WindowsProcessIdentity,
        old_app_handle: WindowsHandleIdentity,
    },
    RunInstaller {
        installer_path: String,
        silent_args: [&'static str; 2],
    },
    VerifyInstalledExecutable {
        executable_path: String,
    },
    StartOrdinaryProcess {
        executable_path: String,
    },
    Finished(WindowsLifecycleOutcome),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsHelperPhase {
    HandoffVerified,
    ReadySignaled,
    InstallerRunning,
    InstallerExited,
    NewExecutableVerified,
    Completed,
    ManualReinstall,
    Stopped,
}

/// The helper-side fixed lifecycle.
#[derive(Debug)]
pub struct WindowsHelperLifecycle {
    plan: WindowsHelperPlan,
    phase: WindowsHelperPhase,
}

impl WindowsHelperLifecycle {
    /// Verify the helper's own image and the exact bound installer handle.
    pub fn begin(
        plan: WindowsHelperPlan,
        helper_process: &WindowsProcessIdentity,
        installer: &WindowsInstallerEvidence,
    ) -> Result<Self, WindowsLifecycleRefusal> {
        if !helper_process.matches_executable(&plan.helper_path)
            || helper_process.pid() == plan.old_app_process.pid()
        {
            return Err(WindowsLifecycleRefusal::HelperIdentityMismatch);
        }
        if !same_windows_path(&installer.installer_path, &plan.installer_path)
            || installer.installer_size != plan.installer_size
            || installer.installer_sha256 != plan.installer_sha256
        {
            return Err(WindowsLifecycleRefusal::InstallerIdentityMismatch);
        }
        if !installer.read_from_exact_path_handle || !installer.pinned_against_replacement {
            return Err(WindowsLifecycleRefusal::InstallerHandleNotPinned);
        }
        Ok(Self {
            plan,
            phase: WindowsHelperPhase::HandoffVerified,
        })
    }

    pub fn phase(&self) -> WindowsHelperPhase {
        self.phase
    }

    pub fn plan(&self) -> &WindowsHelperPlan {
        &self.plan
    }

    /// Acquire the serialization/competing-process checks and the owned old
    /// application handle, then signal exact helper readiness.
    pub fn arm(
        &mut self,
        arming: &WindowsHelperArming,
    ) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if self.phase != WindowsHelperPhase::HandoffVerified {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        if !arming.holds_serialization {
            return Err(WindowsLifecycleRefusal::SerializationNotHeld);
        }
        if arming.competing_processes {
            return Err(WindowsLifecycleRefusal::CompetingProcessDetected);
        }
        if !arming.old_app_handle.owned_handle
            || !arming.old_app_handle.wait_uses_handle_only
            || arming.old_app_handle.handle != self.plan.old_app_handle
        {
            return Err(WindowsLifecycleRefusal::ProcessHandleNotOwned);
        }
        if !arming
            .old_app_handle
            .identity
            .is_same_process(&self.plan.old_app_process)
        {
            return Err(WindowsLifecycleRefusal::ProcessIdentityMismatch);
        }
        self.phase = WindowsHelperPhase::ReadySignaled;
        Ok(WindowsHelperStep::SignalReady {
            transaction: self.plan.transaction,
            private_channel: self.plan.private_channel,
            old_app_process: self.plan.old_app_process.clone(),
            old_app_handle: self.plan.old_app_handle,
        })
    }

    /// The owned handle to the old application is signaled. Only now may the
    /// bound installer run, with the fixed `/S /NS` switches.
    pub fn old_app_exited(
        &mut self,
        observation: &WindowsOldAppExitObservation,
    ) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if self.phase != WindowsHelperPhase::ReadySignaled {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        if observation.handle != self.plan.old_app_handle
            || !observation.wait_returned_from_owned_handle
        {
            return Err(WindowsLifecycleRefusal::ProcessHandleNotOwned);
        }
        if !observation
            .identity
            .is_same_process(&self.plan.old_app_process)
        {
            return Err(WindowsLifecycleRefusal::ProcessIdentityMismatch);
        }
        self.phase = WindowsHelperPhase::InstallerRunning;
        Ok(WindowsHelperStep::RunInstaller {
            installer_path: self.plan.installer_path.clone(),
            silent_args: WINDOWS_NSIS_SILENT_ARGS,
        })
    }

    /// The installer process could not be started. No file was changed.
    pub fn installer_launch_failed(
        &mut self,
    ) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if self.phase != WindowsHelperPhase::InstallerRunning {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        self.phase = WindowsHelperPhase::Stopped;
        Ok(WindowsHelperStep::Finished(
            WindowsLifecycleOutcome::StoppedBeforeInstall(
                WindowsLifecycleRefusal::InstallerLaunchFailed,
            ),
        ))
    }

    /// Require successful installer exit (code 0) before checking the exact
    /// installed path.
    pub fn installer_exited(
        &mut self,
        exit: WindowsInstallerExit,
    ) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if self.phase != WindowsHelperPhase::InstallerRunning {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        if !exit.success() {
            return Ok(self.finish_manual(ManualReinstallReason::InstallerFailed));
        }
        self.phase = WindowsHelperPhase::InstallerExited;
        Ok(WindowsHelperStep::VerifyInstalledExecutable {
            executable_path: self.plan.current_executable.clone(),
        })
    }

    /// Require the signed NEW target-version digest read from the exact same
    /// installed path through a handle pinned against replacement before the
    /// new ordinary process may start.
    pub fn installed_executable_observed(
        &mut self,
        evidence: &WindowsInstalledExecutableEvidence,
    ) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if self.phase != WindowsHelperPhase::InstallerExited {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        if !evidence.read_from_exact_path_handle || !evidence.pinned_against_replacement {
            return Err(WindowsLifecycleRefusal::InstalledExecutableHandleNotPinned);
        }
        if !same_windows_path(&evidence.executable_path, &self.plan.current_executable) {
            return Ok(self.finish_manual(ManualReinstallReason::PartialInstall));
        }
        match evidence.sha256 {
            None => Ok(self.finish_manual(ManualReinstallReason::PartialInstall)),
            Some(actual) if actual != self.plan.expected_installed_exe_sha256 => {
                Ok(self.finish_manual(ManualReinstallReason::InstalledExecutableMismatch))
            }
            Some(_) => {
                self.phase = WindowsHelperPhase::NewExecutableVerified;
                Ok(WindowsHelperStep::StartOrdinaryProcess {
                    executable_path: self.plan.current_executable.clone(),
                })
            }
        }
    }

    /// The new ordinary process could not be started after the new executable
    /// was verified.
    pub fn relaunch_failed(&mut self) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if self.phase != WindowsHelperPhase::NewExecutableVerified {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        Ok(self.finish_manual(ManualReinstallReason::RelaunchFailed))
    }

    /// The new ordinary process started from the exact verified path.
    pub fn ordinary_process_started(
        &mut self,
        evidence: &WindowsStartedProcessEvidence,
    ) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if self.phase != WindowsHelperPhase::NewExecutableVerified {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        if !evidence.launched_from_verified_path
            || !evidence
                .process
                .matches_executable(&self.plan.current_executable)
        {
            return Ok(self.finish_manual(ManualReinstallReason::RelaunchFailed));
        }
        self.phase = WindowsHelperPhase::Completed;
        Ok(WindowsHelperStep::Finished(
            WindowsLifecycleOutcome::Updated {
                version: self.plan.version.clone(),
            },
        ))
    }

    /// A partial install or unknown identity was observed after the installer
    /// started. Report clear manual official reinstall guidance.
    pub fn partial_or_unknown_identity(
        &mut self,
    ) -> Result<WindowsHelperStep, WindowsLifecycleRefusal> {
        if !matches!(
            self.phase,
            WindowsHelperPhase::InstallerRunning
                | WindowsHelperPhase::InstallerExited
                | WindowsHelperPhase::NewExecutableVerified
        ) {
            return Err(WindowsLifecycleRefusal::OutOfOrderEvent);
        }
        Ok(self.finish_manual(ManualReinstallReason::PartialInstall))
    }

    fn finish_manual(&mut self, reason: ManualReinstallReason) -> WindowsHelperStep {
        self.phase = WindowsHelperPhase::ManualReinstall;
        WindowsHelperStep::Finished(WindowsLifecycleOutcome::ManualReinstall(
            ManualReinstallGuidance::new(reason),
        ))
    }
}

/// Canonicalize an absolute local drive path into `X:\component\...`.
///
/// Rejects relative, UNC, device/verbatim, alternate-data-stream, traversal,
/// forward-slash, wildcard, control, and trailing-dot/space spellings so a
/// pinned path cannot alias another location.
pub(crate) fn canonical_windows_absolute_path(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() < 4 || bytes.len() > 4096 {
        return None;
    }
    let drive = bytes[0];
    if !drive.is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let mut output = String::with_capacity(path.len());
    output.push(drive.to_ascii_uppercase() as char);
    output.push_str(":\\");
    let mut first = true;
    for component in path[3..].split('\\') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.ends_with('.')
            || component.ends_with(' ')
            || is_reserved_windows_device_name(component)
            || component.chars().any(|character| {
                character.is_control()
                    || matches!(character, '<' | '>' | '"' | '|' | '?' | '*' | ':' | '/')
            })
        {
            return None;
        }
        if !first {
            output.push('\\');
        }
        first = false;
        output.push_str(component);
    }
    Some(output)
}

pub(crate) fn same_windows_path(left: &str, right: &str) -> bool {
    match (
        canonical_windows_absolute_path(left),
        canonical_windows_absolute_path(right),
    ) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(&right),
        _ => false,
    }
}

fn child_path(parent: &str, component: &str) -> String {
    format!("{parent}\\{component}")
}

fn path_is_within(path: &str, root: &str) -> bool {
    let Some(path) = canonical_windows_absolute_path(path) else {
        return false;
    };
    let Some(root) = canonical_windows_absolute_path(root) else {
        return false;
    };
    path.eq_ignore_ascii_case(&root)
        || (path.len() > root.len()
            && path.as_bytes()[root.len()] == b'\\'
            && path[..root.len()].eq_ignore_ascii_case(&root))
}

fn is_safe_windows_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && !is_reserved_windows_device_name(name)
        && !name.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '\\' | '/' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
                )
        })
}

fn is_reserved_windows_device_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'))
}

/// Build the exact Windows command line for one absolute executable and fixed
/// arguments. Returns `None` unless the application path is a canonical
/// absolute drive path.
#[cfg(any(windows, test))]
pub(crate) fn build_windows_command_line(application: &str, args: &[&str]) -> Option<String> {
    let application = canonical_windows_absolute_path(application)?;
    let mut line = quote_windows_argument(&application);
    for arg in args {
        if arg.contains('\0') {
            return None;
        }
        line.push(' ');
        if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
            line.push_str(arg);
        } else {
            line.push_str(&quote_windows_argument(arg));
        }
    }
    Some(line)
}

#[cfg(any(windows, test))]
fn quote_windows_argument(argument: &str) -> String {
    let mut output = String::with_capacity(argument.len() + 2);
    output.push('"');
    let mut backslashes = 0_usize;
    for character in argument.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..=backslashes * 2 {
                    output.push('\\');
                }
                output.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    output.push('\\');
                }
                backslashes = 0;
                output.push(other);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        output.push('\\');
    }
    output.push('"');
    output
}

#[cfg(windows)]
mod native;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_paths_refuse_aliases_and_relative_spellings() {
        assert_eq!(
            canonical_windows_absolute_path(r"c:\Users\name\AppData\Local\Alloto"),
            Some(r"C:\Users\name\AppData\Local\Alloto".to_owned())
        );
        for bad in [
            "",
            r"Alloto",
            r"c:Alloto",
            r"\Alloto",
            r"\\server\share\Alloto",
            r"\\?\C:\Alloto",
            r"\\.\C:\Alloto",
            r"C:\Alloto\..\Other",
            r"C:\Alloto\.",
            r"C:\Alloto\",
            r"C:\Alloto\\exe",
            r"C:\Alloto\file.exe.",
            r"C:\Alloto\file.exe ",
            r"C:\Alloto\file:stream",
            r"C:\Alloto\sub/child",
            r"C:\Alloto\*.exe",
            r"C:\Alloto\bad<name",
            r"C:\Alloto\CON",
            r"C:\Alloto\nul.txt",
            r"C:\Alloto\COM1",
        ] {
            assert!(
                canonical_windows_absolute_path(bad).is_none(),
                "must refuse {bad:?}"
            );
        }
    }

    #[test]
    fn command_line_is_exactly_quoted_absolute_and_fixed() {
        let installer = r"C:\Users\name\AppData\Local\AllotoData\desktop\updater\handoff\Alloto-windows-x86_64.exe";
        let line = build_windows_command_line(installer, &WINDOWS_NSIS_SILENT_ARGS)
            .expect("absolute installer command line");
        assert_eq!(line, format!("\"{installer}\" /S /NS"));
        assert_eq!(
            build_windows_command_line(r"relative\installer.exe", &WINDOWS_NSIS_SILENT_ARGS),
            None
        );
        assert_eq!(
            build_windows_command_line(r"\\server\share\installer.exe", &WINDOWS_NSIS_SILENT_ARGS),
            None
        );
        assert_eq!(build_windows_command_line(installer, &["bad\0arg"]), None);
        assert_eq!(quote_windows_argument(r#"a "b" c\"#), r#""a \"b\" c\\""#);
    }
}
