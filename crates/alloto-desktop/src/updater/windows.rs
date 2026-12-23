//! Replacing the app on Windows is the installer's job: it closes the old
//! version, writes the new one to the same folder and opens it again.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use alloto_updater::{Os, OsVersion, Target};
use windows_sys::{
    Wdk::System::SystemServices::RtlGetVersion, Win32::System::SystemInformation::OSVERSIONINFOW,
};

use super::{ARCH, io_issue};
use crate::ui::{contract::Issue, preferences::platform_path::current_account_local_app_data};

/// The folder this process runs from, when the installer put it there.
pub(super) fn installed() -> Option<PathBuf> {
    let folder = std::env::current_exe().ok()?.parent()?.to_path_buf();
    folder.join("uninstall.exe").is_file().then_some(folder)
}

pub(super) fn folder() -> Option<PathBuf> {
    // Outside the installer's own folder, next to the saved settings.
    let base = current_account_local_app_data().ok()?;
    Some(base.join("AllotoData").join("updater"))
}

pub(super) fn target() -> Option<Target> {
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: the structure is writable and states its own size.
    let status = unsafe { RtlGetVersion(&mut info) };
    let version = OsVersion::new(
        info.dwMajorVersion,
        info.dwMinorVersion,
        info.dwBuildNumber,
        0,
    );
    (status == 0).then(|| Target::new(Os::Windows, ARCH, version))
}

/// `/P` shows only a progress bar, `/R` opens the app afterwards, and `/NS`
/// does not bring back shortcuts the user removed.
pub(super) fn install(_: &Path, package: &Path, _: &str) -> Result<(), Issue> {
    Command::new(package)
        .args(["/P", "/R", "/NS"])
        .spawn()
        .map(drop)
        .map_err(io_issue)
}
