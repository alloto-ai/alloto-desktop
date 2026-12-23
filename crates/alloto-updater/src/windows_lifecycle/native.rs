//! Native Windows primitives for the dormant app-owned NSIS lifecycle.
//!
//! These primitives are deliberately narrow. They accept only canonical
//! absolute drive paths, never use a shell, `ShellExecute`, `runas`, or a
//! general command interface, and never elevate. They are compiled for the
//! Windows target but are not reachable from the ordinary application in this
//! slice: `windows_lifecycle_availability` reports the lifecycle unavailable
//! until production trust, directory durability, and the packaged helper
//! exist.

// These primitives are intentionally dormant until the packaged-helper and app
// wiring slice exists; nothing here is reachable from the ordinary launch.
#![allow(dead_code)]

use std::{
    fs::File,
    io::{self, Read as _, Seek as _, SeekFrom},
    mem::size_of,
    os::windows::{
        fs::MetadataExt as _,
        io::{AsRawHandle as _, FromRawHandle as _},
    },
    ptr::{null, null_mut},
};

use semver::Version;
use sha2::{Digest as _, Sha256};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, FILETIME,
        GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, GetFinalPathNameByHandleW, OPEN_EXISTING,
        SYNCHRONIZE,
    },
    System::{
        Com::CoTaskMemFree,
        Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS,
            REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateMutexW, CreateProcessW,
            GetCurrentProcessId, GetExitCodeProcess, GetProcessId, GetProcessTimes, INFINITE,
            OpenProcess, PROCESS_INFORMATION, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, ReleaseMutex,
            STARTUPINFOW, WaitForSingleObject,
        },
    },
    UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath},
};

use super::{
    Arch, WINDOWS_NSIS_SILENT_ARGS, WindowsInstallFacts, WindowsPackageInstallDirectory,
    WindowsProcessIdentity, build_windows_command_line, canonical_windows_absolute_path,
    same_windows_path,
};

const UPDATE_MUTEX_NAME: &str = "Local\\AllotoDesktopUpdateLifecycle";

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the handle exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// An owned OS process handle verified against one exact process identity.
///
/// Waiting is always on this handle, never on a pid, so PID reuse cannot
/// match another process.
pub(crate) struct PinnedProcessHandle {
    handle: OwnedHandle,
    identity: WindowsProcessIdentity,
}

impl PinnedProcessHandle {
    pub(crate) fn open_current() -> io::Result<Self> {
        // SAFETY: GetCurrentProcessId has no preconditions.
        let pid = unsafe { GetCurrentProcessId() };
        let handle = open_process(pid)?;
        let identity = process_identity(handle.raw())?;
        Ok(Self { handle, identity })
    }

    pub(crate) fn open_exact(expected: &WindowsProcessIdentity) -> io::Result<Self> {
        let handle = open_process(expected.pid())?;
        let identity = process_identity(handle.raw())?;
        if !identity.is_same_process(expected) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "process identity changed before the handle was opened",
            ));
        }
        Ok(Self { handle, identity })
    }

    pub(crate) fn identity(&self) -> &WindowsProcessIdentity {
        &self.identity
    }

    pub(crate) fn wait_for_exit(&self, timeout_ms: u32) -> io::Result<bool> {
        // SAFETY: the handle is valid and owned for the call.
        match unsafe { WaitForSingleObject(self.handle.raw(), timeout_ms) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

fn open_process(pid: u32) -> io::Result<OwnedHandle> {
    if pid == 0 {
        return Err(invalid("process id is zero"));
    }
    // SAFETY: OpenProcess takes a pid and returns a new owned handle or null.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    OwnedHandle::new(handle)
}

fn process_identity(handle: HANDLE) -> io::Result<WindowsProcessIdentity> {
    // SAFETY: the handle is a valid process handle for this call.
    let pid = unsafe { GetProcessId(handle) };
    if pid == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut image = [0_u16; 1024];
    let mut image_len = image.len() as u32;
    // SAFETY: image is a writable buffer of image_len UTF-16 units.
    if unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            image.as_mut_ptr(),
            &mut image_len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let image = String::from_utf16(&image[..image_len as usize])
        .map_err(|_| invalid("process image path is not valid UTF-16"))?;
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: all four out-pointers are valid for GetProcessTimes.
    if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let creation_time =
        (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    WindowsProcessIdentity::new(pid, creation_time, &image)
        .map_err(|_| invalid("process identity is not a canonical absolute path"))
}

/// One-per-session serialization and competing-process check.
///
/// The fixed local mutex name is held for the helper's lifetime. A second
/// lifecycle (or a competing process) finds the object already present and is
/// refused instead of interleaving.
pub(crate) struct UpdateSerializationMutex {
    handle: OwnedHandle,
}

impl UpdateSerializationMutex {
    pub(crate) fn acquire() -> io::Result<Self> {
        let name: Vec<u16> = UPDATE_MUTEX_NAME.encode_utf16().chain([0]).collect();
        // SAFETY: name is a NUL-terminated UTF-16 string and the initial owner
        // is requested for this thread.
        let handle = unsafe { CreateMutexW(null(), 1, name.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedHandle(handle);
        // SAFETY: GetLastError is read immediately after CreateMutexW.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "another Alloto update lifecycle is already active",
            ));
        }
        Ok(Self { handle: owned })
    }
}

impl Drop for UpdateSerializationMutex {
    fn drop(&mut self) {
        // SAFETY: this handle owns the mutex acquired above.
        unsafe {
            ReleaseMutex(self.handle.raw());
        }
    }
}

/// An owned process handle for one started child process.
pub(crate) struct OwnedProcess {
    handle: OwnedHandle,
    pid: u32,
}

impl OwnedProcess {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn wait(&self) -> io::Result<u32> {
        // SAFETY: the handle is a valid owned process handle.
        if unsafe { WaitForSingleObject(self.handle.raw(), INFINITE) } != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0_u32;
        // SAFETY: the process handle is signaled and code is a valid out-pointer.
        if unsafe { GetExitCodeProcess(self.handle.raw(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(code)
    }

    pub(crate) fn identity(&self) -> io::Result<WindowsProcessIdentity> {
        process_identity(self.handle.raw())
    }
}

/// Start the bound NSIS installer silently as the current, non-elevated user.
///
/// `lpApplicationName` is the exact canonical absolute installer path and the
/// only arguments are the fixed `/S /NS` switches. There is no shell, no
/// `runas`, no inherited handles, and no caller-supplied command string.
pub(crate) fn start_silent_installer(installer_path: &str) -> io::Result<OwnedProcess> {
    create_process_absolute(
        installer_path,
        &WINDOWS_NSIS_SILENT_ARGS,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
    )
}

/// Start the new ordinary application from the exact verified installed path.
pub(crate) fn start_installed_application(executable_path: &str) -> io::Result<OwnedProcess> {
    create_process_absolute(executable_path, &[], CREATE_UNICODE_ENVIRONMENT)
}

fn create_process_absolute(
    application: &str,
    args: &[&str],
    creation_flags: u32,
) -> io::Result<OwnedProcess> {
    let canonical = canonical_windows_absolute_path(application)
        .ok_or_else(|| invalid("CreateProcessW requires a canonical absolute drive path"))?;
    let command_line = build_windows_command_line(&canonical, args)
        .ok_or_else(|| invalid("invalid Windows command line"))?;
    let application_wide: Vec<u16> = canonical.encode_utf16().chain([0]).collect();
    let mut command_wide: Vec<u16> = command_line.encode_utf16().chain([0]).collect();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..STARTUPINFOW::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: both wide strings are NUL-terminated and outlive the call;
    // STARTUPINFOW and PROCESS_INFORMATION are valid writable structures.
    // Handles are not inherited and no shell or elevated token is involved.
    let created = unsafe {
        CreateProcessW(
            application_wide.as_ptr(),
            command_wide.as_mut_ptr(),
            null(),
            null(),
            0,
            creation_flags,
            null(),
            null(),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    if !info.hThread.is_null() {
        // SAFETY: CreateProcessW returned a thread handle we do not retain.
        unsafe {
            CloseHandle(info.hThread);
        }
    }
    let process = OwnedHandle::new(info.hProcess)?;
    let owned = OwnedProcess {
        handle: process,
        pid: info.dwProcessId,
    };
    let identity = owned.identity()?;
    if !identity.matches_executable(&canonical) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "started process image is not the exact absolute application path",
        ));
    }
    Ok(owned)
}

/// Open one exact regular file read-only without following reparse points and
/// with sharing that omits write/delete so it cannot be replaced while held.
pub(crate) fn open_pinned_readonly_file(path: &str) -> io::Result<File> {
    let canonical = canonical_windows_absolute_path(path)
        .ok_or_else(|| invalid("pinned file requires a canonical absolute drive path"))?;
    let wide: Vec<u16> = canonical.encode_utf16().chain([0]).collect();
    // SAFETY: wide is a NUL-terminated UTF-16 path. FILE_SHARE_READ only keeps
    // other readers (including CreateProcessW loading the image) working while
    // denying write/delete sharing that could replace the checked bytes.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a newly owned handle.
    let file = unsafe { File::from_raw_handle(handle) };
    let metadata = file.metadata()?;
    if metadata.file_attributes() & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(invalid("pinned file is not a plain regular file"));
    }
    let final_path = final_path_by_handle(&file)?;
    if !same_windows_path(&final_path, &canonical) {
        return Err(invalid("opened file is not the exact pinned path"));
    }
    Ok(file)
}

fn final_path_by_handle(file: &File) -> io::Result<String> {
    let mut capacity = 512_usize;
    loop {
        let mut buffer = vec![0_u16; capacity];
        // SAFETY: buffer is writable for its full capacity and the handle is valid.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let needed = length as usize;
        if needed < buffer.len() {
            let text = String::from_utf16(&buffer[..needed])
                .map_err(|_| invalid("final path is not valid UTF-16"))?;
            let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
            return canonical_windows_absolute_path(stripped)
                .ok_or_else(|| invalid("final path is not a canonical drive path"));
        }
        capacity = needed.saturating_add(1);
        if capacity > 32_768 {
            return Err(invalid("final path is too long"));
        }
    }
}

/// Hash the exact bytes of an already pinned regular file handle.
pub(crate) fn hash_pinned_file(file: &File) -> io::Result<super::Sha256Digest> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(super::Sha256Digest::from_bytes(digest))
}

/// Open and verify the exact pinned installer or installed executable. The
/// returned handle stays open and keeps the verified file pinned against
/// replacement until the caller drops it.
pub(crate) fn open_verified_pinned_file(
    path: &str,
    expected_size: Option<u64>,
    expected_sha256: super::Sha256Digest,
) -> io::Result<File> {
    let file = open_pinned_readonly_file(path)?;
    if let Some(expected_size) = expected_size {
        let actual = file.metadata()?.len();
        if actual != expected_size {
            return Err(invalid("pinned file size differs from the signed plan"));
        }
    }
    if hash_pinned_file(&file)? != expected_sha256 {
        return Err(invalid("pinned file digest differs from the signed plan"));
    }
    Ok(file)
}

/// Current user's shell LocalAppData known folder, never an inherited
/// environment variable.
pub(crate) fn current_local_app_data() -> io::Result<String> {
    let mut raw: *mut u16 = null_mut();
    // SAFETY: FOLDERID_LocalAppData is a valid known-folder id, the token is
    // the current user (null), and raw is a valid out-pointer.
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, null_mut(), &mut raw) };
    if result < 0 || raw.is_null() {
        if !raw.is_null() {
            // SAFETY: a non-null out value is CoTaskMemAlloc-owned even on failure.
            unsafe {
                CoTaskMemFree(raw.cast());
            }
        }
        return Err(io::Error::other("LocalAppData known folder is unavailable"));
    }
    // SAFETY: a successful call returns a non-null NUL-terminated UTF-16
    // string owned by CoTaskMemAlloc; it is read once and freed once.
    let value = unsafe {
        let mut length = 0_usize;
        while *raw.add(length) != 0 {
            length += 1;
        }
        let slice = std::slice::from_raw_parts(raw, length);
        let value = String::from_utf16(slice);
        CoTaskMemFree(raw.cast());
        value
    }
    .map_err(|_| invalid("LocalAppData path is not valid UTF-16"))?;
    canonical_windows_absolute_path(&value)
        .ok_or_else(|| invalid("LocalAppData path is not a canonical drive path"))
}

/// Stock NSIS saved-location key whose default value restores `$INSTDIR`.
const PACKAGE_SAVED_LOCATION_KEY: &str = r"Software\Alloto\Alloto";

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the key handle exactly once.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

/// Read the stock NSIS saved install location from one registry view.
///
/// `Ok(None)` means the key or default value is absent. Any other error,
/// non-string type, empty value, or malformed size is `Err(())` so the caller
/// fails closed to manual guidance.
fn read_saved_install_location(view: REG_SAM_FLAGS) -> Result<Option<String>, ()> {
    let subkey: Vec<u16> = PACKAGE_SAVED_LOCATION_KEY
        .encode_utf16()
        .chain([0])
        .collect();
    let mut raw: HKEY = null_mut();
    // SAFETY: subkey is NUL-terminated, raw is a valid out-pointer, and the
    // requested access is read-only in the explicitly selected view.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_READ | view,
            &mut raw,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS || raw.is_null() {
        return Err(());
    }
    let key = RegKey(raw);
    let default_value_name = [0_u16; 1];
    let mut value_type: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;
    // SAFETY: the key handle is valid, the value name is the empty default
    // name, and a null data pointer with a size out-pointer queries the size.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            default_value_name.as_ptr(),
            null(),
            &mut value_type,
            null_mut(),
            &mut size,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS || value_type != REG_SZ || size == 0 || size % 2 != 0 || size > 8192
    {
        return Err(());
    }
    let mut buffer = vec![0_u16; (size as usize) / 2];
    let mut actual = size;
    // SAFETY: buffer is writable for `size` bytes and actual is the matching
    // capacity; the key handle remains valid for the call.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            default_value_name.as_ptr(),
            null(),
            &mut value_type,
            buffer.as_mut_ptr().cast(),
            &mut actual,
        )
    };
    if status != ERROR_SUCCESS
        || value_type != REG_SZ
        || actual == 0
        || actual % 2 != 0
        || actual > size
    {
        return Err(());
    }
    let mut units = (actual as usize) / 2;
    if buffer.get(units.saturating_sub(1)) != Some(&0) {
        return Err(());
    }
    units -= 1;
    if units == 0 {
        return Err(());
    }
    String::from_utf16(&buffer[..units])
        .map(Some)
        .map_err(|_| ())
}

/// Read the HKCU package install directory from the same value the stock NSIS
/// installer restores (`HKCU\Software\Alloto\Alloto` default value).
///
/// The stock NSIS installer is a 32-bit process, so its default registry view
/// is the WOW64 32-bit view; the default and 64-bit views are cross-checked
/// too. Absent views are skipped, but any disagreement, read failure, or
/// non-string value is reported as ambiguous so the model fails closed.
pub(crate) fn read_package_install_directory() -> WindowsPackageInstallDirectory {
    let mut agreed: Option<String> = None;
    for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY, 0] {
        match read_saved_install_location(view) {
            Ok(Some(raw)) => {
                let Some(canonical) = canonical_windows_absolute_path(&raw) else {
                    return WindowsPackageInstallDirectory::Ambiguous;
                };
                if let Some(previous) = &agreed {
                    if !same_windows_path(previous, &canonical) {
                        return WindowsPackageInstallDirectory::Ambiguous;
                    }
                } else {
                    agreed = Some(canonical);
                }
            }
            Ok(None) => {}
            Err(()) => return WindowsPackageInstallDirectory::Ambiguous,
        }
    }
    match agreed {
        Some(value) => WindowsPackageInstallDirectory::Present(value),
        None => WindowsPackageInstallDirectory::Missing,
    }
}

/// Observe the current process facts used by the pure pinned-install check.
///
/// This is read-only: it opens the current process handle, queries its exact
/// image and creation time, resolves the shell LocalAppData known folder, and
/// reads the bound HKCU package install directory.
pub(crate) fn observe_current_install(version: Version) -> io::Result<WindowsInstallFacts> {
    let process = PinnedProcessHandle::open_current()?;
    let current_executable = process.identity().image_path().to_owned();
    let split = current_executable
        .rfind('\\')
        .ok_or_else(|| invalid("current executable has no parent directory"))?;
    let install_location = canonical_windows_absolute_path(&current_executable[..split])
        .ok_or_else(|| invalid("install location is not a canonical drive path"))?;
    Ok(WindowsInstallFacts {
        local_app_data: current_local_app_data()?,
        install_location,
        current_executable,
        package_install_directory: read_package_install_directory(),
        arch: compiled_arch(),
        version,
    })
}

fn compiled_arch() -> Arch {
    #[cfg(target_arch = "aarch64")]
    {
        Arch::Aarch64
    }
    #[cfg(target_arch = "x86_64")]
    {
        Arch::X86_64
    }
}
