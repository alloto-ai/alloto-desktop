//! Native location of the desktop preferences record.
//!
//! The record is one file in the shared Alloto desktop data root that the setup
//! core owns:
//!
//! ```text
//! macOS:   <account home>/Library/Application Support/Alloto/desktop/preferences
//! Windows: <FOLDERID_LocalAppData>\AllotoData\desktop\preferences
//! ```
//!
//! On Windows `AllotoData` is deliberately not `Alloto`: the pinned per-user
//! NSIS template installs the application under `%LOCALAPPDATA%\Alloto`, and
//! user preferences must stay outside that installer-owned directory.
//!
//! Keeping it below `Application Support` or the per-user `LocalAppData`
//! profile means an application update or an installer overwrite of
//! `Alloto.app` or the NSIS install root never removes the user's settings.
//! On macOS the record stays in the same `Alloto/desktop` root as the setup
//! state, beside the target records, backup index, journal and undo data. On
//! Windows it uses the documented `AllotoData/desktop` private-data root, which
//! is outside the installer-owned `%LOCALAPPDATA%\Alloto` directory; this
//! module adds no data root inside the installer.
//!
//! This module only resolves the path. It does not create a directory, read or
//! write a file, inspect a credential, or decide whether persistence is
//! available. The durable file store takes this exact file path: on a write it
//! creates missing parent directories, refuses symlinks and reparse points,
//! and keeps its sibling `.preferences.lock` in the `desktop` directory.
//!
//! The account home comes from Darwin's account database for the effective
//! user (`geteuid` plus `getpwuid_r`). It deliberately does not use `HOME` or
//! Foundation's Application Support lookup:
//!
//! - Foundation honours `CFFIXED_USER_HOME`, so a launching wrapper could
//!   redirect the settings file; the effective account cannot be redirected by
//!   an environment variable.
//! - The durable store checks directory ownership against the effective uid.
//!   Resolving the same uid's account home keeps the path and that check in
//!   agreement, instead of accepting a `HOME` inherited across a privilege
//!   change.
//!
//! On Windows the local app data directory comes from the shell known-folder
//! API (`FOLDERID_LocalAppData`), not the inherited `LOCALAPPDATA` variable, so
//! a redirected or stale environment variable cannot move the settings file.
//! Other targets return [`PathResolveError::UnsupportedPlatform`]; no guessed
//! path or fallback is substituted.

use std::path::{Component, Path, PathBuf};

/// The preferences record's file name inside the platform desktop data root.
pub const PREFERENCES_FILE_NAME: &str = "preferences";

/// The directories between the macOS account home and
/// [`PREFERENCES_FILE_NAME`].
const DATA_ROOT_COMPONENTS: [&str; 4] = ["Library", "Application Support", "Alloto", "desktop"];

/// The directories between the Windows local app data profile and
/// [`PREFERENCES_FILE_NAME`].
const WINDOWS_DATA_ROOT_COMPONENTS: [&str; 2] = ["AllotoData", "desktop"];

/// A path could not be resolved without guessing.
///
/// No variant contains a path, account name, or other user value, so a
/// diagnostic cannot echo the account it was resolving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathResolveError {
    /// This target or this lookup has no native current-account preferences
    /// location.
    ///
    /// The variant stays in the target-independent API so callers need no
    /// target-specific match; for example, the Windows LocalAppData lookup
    /// returns it on macOS.
    #[allow(dead_code)]
    UnsupportedPlatform,
    /// The native account database or known-folder API did not return a usable
    /// location for the effective user.
    AccountUnavailable,
    /// The supplied account home or local app data directory is not a usable
    /// absolute path without `..`.
    InvalidHome,
}

impl std::fmt::Display for PathResolveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedPlatform => formatter.write_str(
                "the native current-account preferences path is not available on this platform",
            ),
            Self::AccountUnavailable => formatter
                .write_str("the effective account's preferences location could not be resolved"),
            Self::InvalidHome => formatter.write_str(
                "the account home or local app data directory is not an absolute path without '..'",
            ),
        }
    }
}

impl std::error::Error for PathResolveError {}

/// Resolve the effective account's home directory through the native account
/// database, without reading `HOME` or any other environment variable.
///
/// macOS uses Darwin's account database and Windows uses the `Profile` shell
/// known folder. This is a read-only lookup. It does not check that the
/// directory exists, is on APFS, or has safe ownership and ACLs; the durable
/// store performs those checks when it reads or writes the record.
pub fn current_account_home() -> Result<PathBuf, PathResolveError> {
    #[cfg(target_os = "macos")]
    {
        let home = native::account_home()?;
        validate_base(&home)?;
        Ok(home)
    }
    #[cfg(windows)]
    {
        let home = native::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Profile)?;
        validate_base(&home)?;
        Ok(home)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Err(PathResolveError::UnsupportedPlatform)
    }
}

/// Resolve the effective account's local app data directory on Windows.
///
/// The directory comes from the shell known-folder API, not the inherited
/// `LOCALAPPDATA` environment variable. It does not create or inspect a
/// directory.
pub fn current_account_local_app_data() -> Result<PathBuf, PathResolveError> {
    #[cfg(windows)]
    {
        let local_app_data =
            native::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)?;
        validate_base(&local_app_data)?;
        Ok(local_app_data)
    }
    #[cfg(not(windows))]
    {
        Err(PathResolveError::UnsupportedPlatform)
    }
}

/// Resolve the exact preferences file for the effective account.
///
/// macOS uses the account home; Windows uses the current-user LocalAppData
/// profile. The result is the file path, not a directory, and is intended for
/// the durable preferences store. The file need not exist yet.
pub fn current_account_preferences_path() -> Result<PathBuf, PathResolveError> {
    #[cfg(target_os = "macos")]
    {
        preferences_path_in_home(&current_account_home()?)
    }
    #[cfg(windows)]
    {
        preferences_path_in_local_app_data(&current_account_local_app_data()?)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Err(PathResolveError::UnsupportedPlatform)
    }
}

/// Build the exact preferences file path below an already resolved macOS
/// account home.
///
/// This helper is available on every target so the path contract can be tested
/// without the native lookup, but only macOS has a production caller. It does
/// not canonicalize, create, read, or otherwise touch the path. The home must
/// be absolute, must not be the root directory, and must not contain `..`
/// components.
pub fn preferences_path_in_home(home: &Path) -> Result<PathBuf, PathResolveError> {
    validate_base(home)?;
    let mut path = home.to_path_buf();
    for component in DATA_ROOT_COMPONENTS {
        path.push(component);
    }
    path.push(PREFERENCES_FILE_NAME);
    Ok(path)
}

/// Build the exact preferences file path below an already resolved Windows
/// local app data directory.
///
/// The result stays outside the per-user NSIS install root and survives an
/// installer overwrite. This helper does not canonicalize, create, read, or
/// otherwise touch the path.
pub fn preferences_path_in_local_app_data(
    local_app_data: &Path,
) -> Result<PathBuf, PathResolveError> {
    validate_base(local_app_data)?;
    let mut path = local_app_data.to_path_buf();
    for component in WINDOWS_DATA_ROOT_COMPONENTS {
        path.push(component);
    }
    path.push(PREFERENCES_FILE_NAME);
    Ok(path)
}

fn validate_base(home: &Path) -> Result<(), PathResolveError> {
    if !home.is_absolute() || home.parent().is_none() {
        return Err(PathResolveError::InvalidHome);
    }
    if home
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(PathResolveError::InvalidHome);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if home.as_os_str().as_bytes().contains(&0) {
            return Err(PathResolveError::InvalidHome);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        if home.as_os_str().encode_wide().any(|unit| unit == 0) {
            return Err(PathResolveError::InvalidHome);
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::{CStr, OsStr, c_char, c_int};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr;

    use super::PathResolveError;

    // Darwin's `struct passwd` from <pwd.h>. All supported macOS targets are
    // 64-bit, so `time_t` is `i64`; the SDK layout is 72 bytes with `pw_dir` at
    // byte 48. The fields must stay in this order and type.
    #[repr(C)]
    struct Passwd {
        pw_name: *mut c_char,
        pw_passwd: *mut c_char,
        pw_uid: u32,
        pw_gid: u32,
        pw_change: i64,
        pw_class: *mut c_char,
        pw_gecos: *mut c_char,
        pw_dir: *mut c_char,
        pw_shell: *mut c_char,
        pw_expire: i64,
    }

    unsafe extern "C" {
        fn geteuid() -> u32;
        fn getpwuid_r(
            uid: u32,
            entry: *mut Passwd,
            buffer: *mut c_char,
            buffer_len: usize,
            result: *mut *mut Passwd,
        ) -> c_int;
    }

    // Darwin <sys/errno.h>. Account records are far smaller than this bound;
    // the growth loop only protects against an unusually long directory entry.
    const ERANGE: c_int = 34;
    const INITIAL_BUFFER_BYTES: usize = 4096;
    const MAX_BUFFER_BYTES: usize = 64 * 1024;

    pub(super) fn account_home() -> Result<PathBuf, PathResolveError> {
        // SAFETY: geteuid takes no arguments, cannot fail, and reads no memory.
        let uid = unsafe { geteuid() };
        let mut buffer = vec![0u8; INITIAL_BUFFER_BYTES];

        loop {
            let mut entry = MaybeUninit::<Passwd>::zeroed();
            let mut result: *mut Passwd = ptr::null_mut();
            // SAFETY: entry and buffer are valid, writable, non-overlapping
            // allocations of the sizes passed; result is a valid out-pointer
            // to a null pointer. getpwuid_r either leaves result null or points
            // it at entry.
            let status = unsafe {
                getpwuid_r(
                    uid,
                    entry.as_mut_ptr(),
                    buffer.as_mut_ptr().cast::<c_char>(),
                    buffer.len(),
                    &mut result,
                )
            };
            if status == ERANGE && buffer.len() < MAX_BUFFER_BYTES {
                buffer.resize(buffer.len() * 2, 0);
                continue;
            }
            if status != 0 || result.is_null() {
                return Err(PathResolveError::AccountUnavailable);
            }

            // SAFETY: a non-null result points at the initialized entry. On
            // success pw_dir is either null or a NUL-terminated string that
            // getpwuid_r stored inside buffer, which is still alive here.
            let directory = unsafe { (*result).pw_dir };
            if directory.is_null() {
                return Err(PathResolveError::AccountUnavailable);
            }
            // SAFETY: directory is the NUL-terminated string described above.
            let bytes = unsafe { CStr::from_ptr(directory) }.to_bytes();
            if bytes.is_empty() {
                return Err(PathResolveError::AccountUnavailable);
            }
            return Ok(PathBuf::from(OsStr::from_bytes(bytes)));
        }
    }
}

#[cfg(windows)]
mod native {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;

    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

    use super::PathResolveError;

    /// Read one shell known folder for the current user.
    ///
    /// The lookup is read-only and never falls back to an environment
    /// variable. `SHGetKnownFolderPath` returns a `CoTaskMemAlloc` string that
    /// must be freed with `CoTaskMemFree`, including when it is empty.
    pub(super) fn known_folder(
        guid: &windows_sys::core::GUID,
    ) -> Result<PathBuf, PathResolveError> {
        let mut raw: *mut u16 = std::ptr::null_mut();
        // SAFETY: guid is a valid known-folder identifier constant, the token
        // is the current user (null), and raw is a valid out-pointer.
        let result = unsafe { SHGetKnownFolderPath(guid, 0, std::ptr::null_mut(), &mut raw) };
        if result < 0 || raw.is_null() {
            if !raw.is_null() {
                // SAFETY: a non-null out value is CoTaskMemAlloc-owned even if
                // the call reported a failure.
                unsafe { CoTaskMemFree(raw.cast()) };
            }
            return Err(PathResolveError::AccountUnavailable);
        }

        // SAFETY: a successful call returns a non-null NUL-terminated UTF-16
        // string allocated with CoTaskMemAlloc. It is read once and freed
        // exactly once below.
        let value = unsafe {
            let mut len = 0usize;
            while *raw.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(raw, len);
            let value = OsString::from_wide(slice);
            CoTaskMemFree(raw.cast());
            value
        };
        if value.is_empty() {
            return Err(PathResolveError::AccountUnavailable);
        }
        Ok(PathBuf::from(value))
    }
}
