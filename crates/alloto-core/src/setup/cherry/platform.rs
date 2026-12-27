//! Check the native installation without opening an import URL or running Cherry.
use super::super::{paths::TargetContext, types::Issue};
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
use super::busy;
use super::layout;

pub(super) fn check(ctx: &TargetContext) -> Result<(), Issue> {
    // Explicit test-endpoint worlds must never inspect native installs.
    if ctx.hosted {
        return Ok(());
    }
    native(ctx)
}

#[cfg(target_os = "macos")]
fn native(ctx: &TargetContext) -> Result<(), Issue> {
    use std::{path::Path, process::Command};
    let status = Command::new("/usr/bin/pgrep")
        .args(["-x", "Cherry Studio"])
        .env_clear()
        .output()
        .map_err(|_| busy())?
        .status;
    if status.code() != Some(1) {
        return Err(busy());
    }
    let candidates = [
        Path::new("/Applications/Cherry Studio.app").to_owned(),
        ctx.home.join("Applications/Cherry Studio.app"),
    ];
    let mut apps = candidates.iter().filter(|path| path.exists());
    let app = apps.next().ok_or_else(layout)?;
    if apps.next().is_some() || !app.join("Contents/MacOS/Cherry Studio").is_file() {
        return Err(layout());
    }
    for (key, expected) in [
        ("CFBundleShortVersionString", "2.2.12"),
        ("CFBundleIdentifier", "com.kangfenmao.CherryStudio"),
    ] {
        let info = Command::new("/usr/bin/plutil")
            .args(["-extract", key, "raw", "-o", "-"])
            .arg(app.join("Contents/Info.plist"))
            .env_clear()
            .output()
            .map_err(|_| layout())?;
        if !info.status.success() || info.stdout.trim_ascii() != expected.as_bytes() {
            return Err(layout());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn native(ctx: &TargetContext) -> Result<(), Issue> {
    use std::{
        mem::{size_of, zeroed},
        os::windows::ffi::OsStrExt,
        path::PathBuf,
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
        },
        System::Diagnostics::ToolHelp::*,
    };
    // SAFETY: the snapshot is closed after enumeration. The process entry
    // contains no borrowed storage, and szExeFile is bounded by MAX_PATH.
    let clear = unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(busy());
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry) != 0;
        while ok {
            let name = &entry.szExeFile;
            let size = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            if String::from_utf16_lossy(&name[..size]).eq_ignore_ascii_case("Cherry Studio.exe") {
                ok = false;
                break;
            }
            if Process32NextW(snapshot, &mut entry) == 0 {
                ok = GetLastError() == ERROR_NO_MORE_FILES;
                break;
            }
        }
        CloseHandle(snapshot);
        ok
    };
    if !clear {
        return Err(busy());
    }
    let roots = [
        Some(ctx.local_app_data().join("Programs")),
        std::env::var_os("ProgramFiles").map(PathBuf::from),
    ];
    let mut apps = roots
        .into_iter()
        .flatten()
        .flat_map(|root| {
            ["Cherry Studio", "cherry-studio"].map(|name| root.join(name).join("Cherry Studio.exe"))
        })
        .filter(|p| p.is_file() && p.is_absolute());
    let app = apps.next().ok_or_else(layout)?;
    if apps.next().is_some() {
        return Err(layout());
    }
    let path: Vec<u16> = app.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: each buffer has the length supplied to version.dll. The fixed
    // block returned by VerQueryValueW lives inside data until we copy it.
    unsafe {
        let bytes = GetFileVersionInfoSizeW(path.as_ptr(), null_mut());
        if !(1..=4_194_304).contains(&bytes) {
            return Err(layout());
        }
        let mut data = vec![0u8; bytes as usize];
        let mut value = null_mut();
        let mut len = 0;
        if GetFileVersionInfoW(path.as_ptr(), 0, bytes, data.as_mut_ptr().cast()) == 0
            || VerQueryValueW(
                data.as_ptr().cast(),
                [92u16, 0].as_ptr(),
                &mut value,
                &mut len,
            ) == 0
            || value.is_null()
            || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            return Err(layout());
        }
        let info = value.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        if info.dwSignature != 0xfeef04bd
            || info.dwProductVersionMS != 0x00020002
            || info.dwProductVersionLS != 0x000c0000
        {
            return Err(layout());
        }
    }
    Ok(())
}

// Only the x64 Debian layout has been exercised. Do not opt AppImages,
// Flatpaks or non-default configuration roots into native database writes.
#[cfg(target_os = "linux")]
fn native(ctx: &TargetContext) -> Result<(), Issue> {
    use std::{path::Path, process::Command};
    if std::env::var_os("XDG_CONFIG_HOME")
        .is_some_and(|value| !value.is_empty() && Path::new(&value) != ctx.app_support())
        || !Path::new("/opt/Cherry Studio/CherryStudio").is_file()
    {
        return Err(layout());
    }
    let version = Command::new("/usr/bin/dpkg-query")
        .env_clear()
        .args([
            "-W",
            "-f=${Status} ${Version} ${Architecture}",
            "cherrystudio",
        ])
        .output()
        .map_err(|_| layout())?;
    if !version.status.success() || version.stdout != b"install ok installed 2.2.12 amd64" {
        return Err(layout());
    }
    let status = Command::new("/usr/bin/pgrep")
        .env_clear()
        .args(["-x", "Cherry ?Studio"])
        .output()
        .map_err(|_| busy())?
        .status;
    if status.code() != Some(1) {
        return Err(busy());
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn native(_: &TargetContext) -> Result<(), Issue> {
    Err(layout())
}
