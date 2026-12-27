//! Windows transaction backend.
//!
//! Windows has no `openat`/`renameat`. This module opens the directory chain
//! from the local volume device with `NtOpenFile` relative to the previous
//! handle, refuses every reparse point, and then performs all creates, opens,
//! deletes and renames relative to the retained directory handles. A rename is
//! `NtSetInformationFile(FileRenameInformation)` on the opened source handle,
//! with the destination directory supplied as the root, so neither the source
//! nor the destination is re-resolved by path between the proof and the move.
//!
//! New stages and the private rollback directory carry a protected, single-ACE
//! DACL for the current user. Every proof reads the owner and DACL from the
//! same handle used for the operation, and refuses inherited or writable ACEs
//! that would let another principal change the object. Owner-controlled
//! proofs for a user's existing configuration file or folder also accept the
//! exact BUILTIN\Administrators and LocalSystem owners that an elevated
//! official tool creates; owner-only private Alloto objects and hosted roots
//! stay bound to the current token user.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io::{self, Read};
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use std::sync::Arc;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
    FileRenameInformation, NtCreateFile, NtFlushBuffersFile, NtOpenFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS,
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED,
    ERROR_SHARING_VIOLATION, GENERIC_ALL, GENERIC_WRITE, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE,
    OBJ_DONT_REPARSE, RtlNtStatusToDosError, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY,
    STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_REPARSE_POINT_ENCOUNTERED, STATUS_SHARING_VIOLATION,
    STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetSecurityDescriptorControl, GetTokenInformation, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid,
    WinCreatorOwnerSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS,
    FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    FileDispositionInfo, FileDispositionInfoEx, GetDriveTypeW, GetFileInformationByHandle,
    GetVolumeInformationByHandleW, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
    WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

use super::{
    CapturedRead, DirectoryIdentity, ErrorCode, FileIdentity, Issue, ObjectIdentity, SecurityProof,
};

// Directory handles are never opened with DELETE or MAXIMUM_ALLOWED.
// `FILE_RENAME_INFORMATION` documents the rename root as `traverse |
// read-attribute`, and the I/O manager then opens the target directory again
// relative to it with `FILE_WRITE_DATA | SYNCHRONIZE` while sharing read and
// write only (no delete). A retained directory handle that also holds DELETE
// therefore collides with that second open (`STATUS_SHARING_VIOLATION`);
// `MAXIMUM_ALLOWED` silently grants DELETE on an owner-controlled directory.
// Ancestors only need to be traversed and identified. The retained parent also
// reads its owner/DACL and creates files and private subdirectories;
// `FILE_ADD_FILE` is `FILE_WRITE_DATA`, which `NtFlushBuffersFile` also
// requires to flush the directory after a rename.
const DIR_TRAVERSE_ACCESS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const DIR_PARENT_ACCESS: u32 =
    DIR_TRAVERSE_ACCESS | READ_CONTROL | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
// A directory created only to return its verified handle never resolves
// children or creates entries through it.
const DIR_CREATED_ACCESS: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
const OBJECT_INHERIT_ACE: u8 = 0x01;
const CONTAINER_INHERIT_ACE: u8 = 0x02;
const INHERIT_ONLY_ACE: u8 = 0x08;
// READ_CONTROL and SYNCHRONIZE are shared by generic read and write. Neither
// right grants mutation, so only test the actual write-specific rights.
const WRITE_ACCESS_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_ADD_FILE
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
// Exclude existing and future data writers (including writable mappings)
// and delete handles throughout the checked operation.
const SHARE_STABLE: u32 = FILE_SHARE_READ;
const DIR_OPTIONS: u32 =
    FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
const FILE_OPTIONS: u32 =
    FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
const FILE_READ_WRITE: u32 = FILE_READ_DATA
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_READ_ATTRIBUTES
    | FILE_WRITE_ATTRIBUTES
    | FILE_READ_EA
    | FILE_WRITE_EA
    | READ_CONTROL
    | SYNCHRONIZE
    | DELETE;
const FILE_READ: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
const FILE_METADATA: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// The current process user's SID. `TOKEN_USER` stores a SID pointer into the
/// same allocation, so the buffer lives on the heap through an owning `Box`.
/// Moving this value moves only the box pointer; the SID pointer remains valid
/// for as long as the allocation is retained.
struct UserSid {
    buffer: Box<[usize; 32]>,
}

impl UserSid {
    fn sid(&self) -> PSID {
        // SAFETY: `buffer` is a stable heap allocation, pointer-aligned and
        // filled by GetTokenInformation(TokenUser) before construction. The
        // box owns it for the whole lifetime of `self`.
        unsafe { (*self.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

fn current_user_sid() -> Result<UserSid, Issue> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(denied("The process user could not be read."));
    }
    // Allocate before the query so the SID pointer written by Windows points
    // into this allocation, not a stack buffer that later moves.
    let mut buffer = Box::new([0usize; 32]);
    let mut needed = 0;
    let queried = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&*buffer) as u32,
            &mut needed,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if queried == 0 {
        return Err(denied("The process user could not be read."));
    }
    Ok(UserSid { buffer })
}

fn denied(message: &str) -> Issue {
    Issue::new(ErrorCode::PermissionDenied, message)
}

fn security_denied(path: &Path) -> Issue {
    Issue::new(
        ErrorCode::UnsafePath,
        "The object is not provably private to its owner.",
    )
    .at_path(path.display().to_string())
}

fn unsafe_path(path: &Path) -> Issue {
    Issue::new(
        ErrorCode::UnsafePath,
        "A link or non-directory is not allowed in a client path.",
    )
    .at_path(path.display().to_string())
}

fn status_issue(path: &Path, status: NTSTATUS) -> Issue {
    let raw = unsafe { RtlNtStatusToDosError(status) };
    let code = match status {
        STATUS_FILE_IS_A_DIRECTORY | STATUS_NOT_A_DIRECTORY | STATUS_REPARSE_POINT_ENCOUNTERED => {
            ErrorCode::UnsafePath
        }
        STATUS_SHARING_VIOLATION => ErrorCode::FileBusy,
        _ => match raw {
            ERROR_SHARING_VIOLATION => ErrorCode::FileBusy,
            ERROR_ACCESS_DENIED => ErrorCode::PermissionDenied,
            _ => ErrorCode::PermissionDenied,
        },
    };
    Issue::new(code, io::Error::from_raw_os_error(raw as i32).to_string())
        .at_path(path.display().to_string())
}

fn missing(status: NTSTATUS) -> bool {
    matches!(
        status,
        STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND
    )
}

fn rename_issue(path: &Path, error: &io::Error) -> Issue {
    let code = match error.raw_os_error() {
        Some(raw) if raw == ERROR_ALREADY_EXISTS as i32 || raw == ERROR_FILE_EXISTS as i32 => {
            ErrorCode::Conflict
        }
        Some(raw) if raw == ERROR_SHARING_VIOLATION as i32 => ErrorCode::FileBusy,
        Some(raw) if raw == ERROR_ACCESS_DENIED as i32 => ErrorCode::PermissionDenied,
        Some(raw) if raw == ERROR_NOT_SAME_DEVICE as i32 => ErrorCode::UnsupportedReplace,
        _ => ErrorCode::UnsupportedReplace,
    };
    Issue::new(code, error.to_string()).at_path(path.display().to_string())
}

fn nt_name(name: &OsStr, path: &Path) -> Result<(Vec<u16>, u16), Issue> {
    let units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty()
        || units.iter().any(|unit| {
            *unit == 0 || *unit == b'\\' as u16 || *unit == b'/' as u16 || *unit == b':' as u16
        })
        || matches!(units.last(), Some(32 | 46))
    {
        return Err(unsafe_path(path));
    }
    let bytes = u16::try_from(units.len().saturating_mul(2)).map_err(|_| unsafe_path(path))?;
    Ok((units, bytes))
}

fn absolute_nt_name(name: &OsStr) -> Option<(Vec<u16>, u16)> {
    let units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty() || units.contains(&0) {
        return None;
    }
    let bytes = u16::try_from(units.len().checked_mul(2)?).ok()?;
    Some((units, bytes))
}

fn nt_open(
    parent: Option<&File>,
    name: &OsStr,
    access: u32,
    options: u32,
) -> Result<File, NTSTATUS> {
    nt_open_shared(parent, name, access, options, SHARE_ALL)
}

fn nt_open_shared(
    parent: Option<&File>,
    name: &OsStr,
    access: u32,
    options: u32,
    share: u32,
) -> Result<File, NTSTATUS> {
    let (mut units, bytes) = match parent {
        Some(_) => {
            let Ok((units, bytes)) = nt_name(name, Path::new("")) else {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            };
            (units, bytes)
        }
        None => absolute_nt_name(name).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?,
    };
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.map_or(null_mut(), File::as_raw_handle),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe { NtOpenFile(&mut handle, access, &attributes, &mut iosb, share, options) };
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

#[allow(clippy::too_many_arguments)]
fn nt_create(
    parent: &File,
    name: &OsStr,
    path: &Path,
    access: u32,
    file_attributes: u32,
    options: u32,
    disposition: u32,
    descriptor: *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR,
    share: u32,
) -> Result<File, NTSTATUS> {
    let Ok((mut units, bytes)) = nt_name(name, path) else {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor,
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut iosb,
            null(),
            file_attributes,
            share,
            disposition,
            options,
            null(),
            0,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn handle_info(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION, Issue> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(Issue::io(Path::new(""), &io::Error::last_os_error()));
    }
    Ok(info)
}

fn file_attributes_ok(info: &BY_HANDLE_FILE_INFORMATION, path: &Path) -> Result<(), Issue> {
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(unsafe_path(path));
    }
    Ok(())
}

fn directory_identity(path: &Path, file: &File) -> Result<ObjectIdentity, Issue> {
    let info = handle_info(file).map_err(|issue| issue.at_path(path.display().to_string()))?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(unsafe_path(path));
    }
    file_attributes_ok(&info, path)?;
    Ok(ObjectIdentity {
        device: info.dwVolumeSerialNumber as u64,
        inode: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
    })
}

pub(super) fn identity_from_handle(file: &File, path: &Path) -> Result<FileIdentity, Issue> {
    let info = handle_info(file).map_err(|issue| issue.at_path(path.display().to_string()))?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(unsafe_path(path));
    }
    file_attributes_ok(&info, path)?;
    let written = ((info.ftLastWriteTime.dwHighDateTime as u64) << 32)
        | info.ftLastWriteTime.dwLowDateTime as u64;
    let identity = FileIdentity {
        device: info.dwVolumeSerialNumber as u64,
        inode: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        size: ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64,
        modified_nanos: (written as u128).saturating_mul(100),
    };
    if identity.device == 0 || identity.inode == 0 {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The file has no reliable identity on this filesystem.",
        )
        .at_path(path.display().to_string()));
    }
    Ok(identity)
}

pub(super) fn object_identity_from_handle(
    file: &File,
    path: &Path,
) -> Result<ObjectIdentity, Issue> {
    let identity = identity_from_handle(file, path)?;
    Ok(ObjectIdentity {
        device: identity.device,
        inode: identity.inode,
    })
}

fn single_link(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
    info.nNumberOfLinks == 1
}

fn volume_has_persistent_acls(file: &File) -> bool {
    let mut flags = 0;
    unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        ) != 0
            && flags & FILE_PERSISTENT_ACLS != 0
    }
}

struct SecurityInfo {
    _descriptor: Local,
    owner: PSID,
    dacl: *mut ACL,
    control: u16,
}

fn security_info(file: &File) -> Option<SecurityInfo> {
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if result != 0 || descriptor.is_null() || owner.is_null() {
        return None;
    }
    let descriptor = Local(descriptor.cast());
    let mut control = 0;
    let mut revision = 0;
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0 {
        return None;
    }
    Some(SecurityInfo {
        _descriptor: descriptor,
        owner,
        dacl,
        control,
    })
}

fn matches_well_known_sid(sid: PSID, kind: WELL_KNOWN_SID_TYPE) -> bool {
    // A SID is 4-byte aligned; keep the stack buffer aligned for ARM64.
    let mut buffer = [0u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize];
    let mut length = SECURITY_MAX_SID_SIZE;
    let created =
        unsafe { CreateWellKnownSid(kind, null_mut(), buffer.as_mut_ptr().cast(), &mut length) };
    created != 0 && unsafe { EqualSid(sid, buffer.as_mut_ptr().cast()) } != 0
}

fn is_privileged(sid: PSID) -> bool {
    // SYSTEM and Administrators can already change any object. CREATOR OWNER
    // and OWNER RIGHTS are evaluated against the owner, which is the current
    // user or an accepted privileged owner above.
    [
        WinLocalSystemSid,
        WinBuiltinAdministratorsSid,
        WinCreatorOwnerSid,
        WinCreatorOwnerRightsSid,
    ]
    .into_iter()
    .any(|kind| matches_well_known_sid(sid, kind))
}

/// Exact owners accepted in addition to the current token user for an existing
/// user configuration file or folder. CREATOR OWNER and OWNER RIGHTS are not
/// accepted as owners here.
fn is_privileged_owner(owner: PSID) -> bool {
    [WinBuiltinAdministratorsSid, WinLocalSystemSid]
        .into_iter()
        .any(|kind| matches_well_known_sid(owner, kind))
}

fn ace_sid(ace: *mut c_void) -> PSID {
    // SAFETY: `ace` was returned by GetAce for an ACCESS_ALLOWED or
    // ACCESS_DENIED ACE, whose SID starts at SidStart.
    unsafe {
        (&raw const (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
            .cast_mut()
            .cast()
    }
}

fn owner_is_current(owner: PSID, user: &UserSid) -> bool {
    unsafe { EqualSid(owner, user.sid()) != 0 }
}

fn is_owner_only(security: &SecurityInfo, user: &UserSid) -> bool {
    if !owner_is_current(security.owner, user)
        || security.control & SE_DACL_PROTECTED == 0
        || security.dacl.is_null()
    {
        return false;
    }
    let dacl = unsafe { &*security.dacl };
    if dacl.AceCount != 1 {
        return false;
    }
    let mut ace = null_mut();
    if unsafe { GetAce(dacl, 0, &mut ace) } == 0 || ace.is_null() {
        return false;
    }
    // SAFETY: GetAce returned an ACE; an allowed ACE has the layout below.
    let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
    let inherit_flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    u32::from(allowed.Header.AceType) == ACCESS_ALLOWED_ACE_TYPE
        && (allowed.Header.AceFlags == 0 || allowed.Header.AceFlags == inherit_flags)
        && allowed.Mask == FILE_ALL_ACCESS
        && unsafe { EqualSid(ace_sid(ace), user.sid()) != 0 }
}

fn is_owner_controlled(
    security: &SecurityInfo,
    user: &UserSid,
    allow_privileged_owner: bool,
) -> bool {
    controlled_access(security, user, allow_privileged_owner, WRITE_ACCESS_MASK)
}

fn controlled_access(
    security: &SecurityInfo,
    user: &UserSid,
    allow_privileged_owner: bool,
    mask: u32,
) -> bool {
    let owner_ok = owner_is_current(security.owner, user)
        || (allow_privileged_owner && is_privileged_owner(security.owner));
    if !owner_ok || security.dacl.is_null() {
        return false;
    }
    let dacl = unsafe { &*security.dacl };
    for index in 0..dacl.AceCount {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index as u32, &mut ace) } == 0 || ace.is_null() {
            return false;
        }
        // SAFETY: GetAce returned an ACE from the inspected DACL.
        let header = unsafe { *ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        if header.AceFlags & INHERIT_ONLY_ACE != 0 {
            // An inherit-only entry grants nothing to this object.
            continue;
        }
        let ace_type = u32::from(header.AceType);
        if ace_type == ACCESS_DENIED_ACE_TYPE {
            // Deny entries only restrict access.
            continue;
        }
        if ace_type != ACCESS_ALLOWED_ACE_TYPE {
            // Object, callback, audit and unknown ACEs are not interpreted.
            return false;
        }
        let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        if allowed.Mask & mask == 0 {
            continue;
        }
        let sid = ace_sid(ace);
        if unsafe { EqualSid(sid, user.sid()) } == 0 && !is_privileged(sid) {
            return false;
        }
    }
    true
}

fn verify_handle_security(file: &File, path: &Path, proof: SecurityProof) -> Result<(), Issue> {
    let info = handle_info(file).map_err(|issue| issue.at_path(path.display().to_string()))?;
    file_attributes_ok(&info, path)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(unsafe_path(path));
    }
    if !single_link(&info) {
        return Err(security_denied(path));
    }
    verify_security(file, path, proof)
}

fn verify_security(file: &File, path: &Path, proof: SecurityProof) -> Result<(), Issue> {
    let info = handle_info(file).map_err(|issue| issue.at_path(path.display().to_string()))?;
    file_attributes_ok(&info, path)?;
    if !volume_has_persistent_acls(file) {
        return Err(security_denied(path));
    }
    let user = current_user_sid().map_err(|_| security_denied(path))?;
    let Some(security) = security_info(file) else {
        return Err(security_denied(path));
    };
    let ok = match proof {
        SecurityProof::OwnerOnly => is_owner_only(&security, &user),
        SecurityProof::OwnerControlled => is_owner_controlled(&security, &user, false),
        SecurityProof::ExistingConfig => is_owner_controlled(&security, &user, true),
    };
    if ok {
        Ok(())
    } else {
        Err(security_denied(path))
    }
}

/// The same private proof used for a newly created or retained stage.
pub(super) fn verify_private_file(file: &File, path: &Path) -> Result<(), Issue> {
    verify_handle_security(file, path, SecurityProof::OwnerOnly)
}

pub(super) fn retention_eligible(file: &File, path: &Path, private: bool) -> Result<(), Issue> {
    let proof = if private {
        SecurityProof::OwnerOnly
    } else {
        SecurityProof::ExistingConfig
    };
    verify_handle_security(file, path, proof)
}

pub(super) fn read_private_version(
    file: &mut File,
    path: &Path,
) -> Result<(Vec<u8>, FileIdentity), Issue> {
    verify_private_file(file, path)?;
    let version = identity_from_handle(file, path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| Issue::io(path, &error))?;
    if version.size != bytes.len() as u64 || version != identity_from_handle(file, path)? {
        return Err(Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()));
    }
    Ok((bytes, version))
}

fn private_descriptor(user: &UserSid, inheritable: bool) -> Result<Local, Issue> {
    descriptor(user, inheritable, "")
}

fn descriptor(user: &UserSid, inheritable: bool, extra_ace: &str) -> Result<Local, Issue> {
    let mut sid_string = null_mut();
    if unsafe { ConvertSidToStringSidW(user.sid(), &mut sid_string) } == 0 {
        return Err(denied("The process user could not be formatted."));
    }
    let _sid_string = Local(sid_string.cast());
    let len = (0..)
        .find(|&index| unsafe { *sid_string.add(index) } == 0)
        .ok_or_else(|| denied("The process user could not be formatted."))?;
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_string, len) });
    // A private directory must hand the same owner-only full-control ACE to
    // children created without an explicit descriptor (the journal and lock
    // files). Without inheritance those children would receive an empty DACL.
    let flags = if inheritable { "OICI" } else { "" };
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;{flags};FA;;;{sid}){extra_ace}")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = Local(null_mut());
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            null_mut(),
        )
    } == 0
    {
        return Err(denied(
            "The private security descriptor could not be built.",
        ));
    }
    Ok(descriptor)
}

/// Create a directory through its pinned parent with the owner-only protected
/// DACL, then prove it through the returned handle.
pub(super) fn create_private_directory(path: &Path) -> Result<(), Issue> {
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let parent = PinnedParent::open(parent_path)?;
    let user = current_user_sid()?;
    let descriptor = private_descriptor(&user, true)?;
    let directory = nt_create(
        &parent.dir,
        name,
        path,
        DIR_CREATED_ACCESS,
        FILE_ATTRIBUTE_NORMAL,
        FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        FILE_CREATE,
        descriptor.0.cast(),
        SHARE_ALL,
    )
    .map_err(|status| {
        if status == STATUS_OBJECT_NAME_COLLISION {
            Issue::code(ErrorCode::Conflict).at_path(path.display().to_string())
        } else {
            status_issue(path, status)
        }
    })?;
    verify_security(&directory, path, SecurityProof::OwnerOnly)
}

fn mark_delete(file: &File, path: &Path) -> Result<(), Issue> {
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } != 0
    {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    let retry = matches!(
        error.raw_os_error(),
        Some(raw)
            if raw == ERROR_INVALID_PARAMETER as i32
                || raw == ERROR_NOT_SUPPORTED as i32
                || raw == ERROR_INVALID_FUNCTION as i32
    );
    if retry {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } != 0
        {
            return Ok(());
        }
    }
    Err(Issue::io(path, &io::Error::last_os_error()))
}

fn rename_handle(
    file: &File,
    source: &Path,
    target: &PinnedParent,
    to: &OsStr,
    replace: bool,
) -> Result<(), Issue> {
    let info = handle_info(file).map_err(|issue| issue.at_path(source.display().to_string()))?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(unsafe_path(source));
    }
    let path = target.path.join(to);
    if info.dwVolumeSerialNumber != handle_info(&target.dir)?.dwVolumeSerialNumber {
        return Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(path.display().to_string()));
    }
    let (units, bytes) = nt_name(to, &path)?;
    // The NT API requires the full struct size plus the UTF-16 byte length,
    // not just the offset of FileName plus the length.
    let total = size_of::<FILE_RENAME_INFORMATION>() + bytes as usize;
    let words = total.div_ceil(size_of::<usize>());
    let mut buffer = vec![0usize; words];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `buffer` is pointer-aligned and large enough for the fixed
    // header plus the name, which is copied into the FileName field below.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = replace;
        (*info).RootDirectory = target.dir.as_raw_handle();
        (*info).FileNameLength = bytes as u32;
        let name = buffer
            .as_mut_ptr()
            .cast::<u8>()
            .add(offset_of!(FILE_RENAME_INFORMATION, FileName))
            .cast::<u16>();
        std::ptr::copy_nonoverlapping(units.as_ptr(), name, units.len());
    }
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut iosb,
            buffer.as_ptr().cast(),
            total as u32,
            FileRenameInformation,
        )
    };
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        let raw = unsafe { RtlNtStatusToDosError(status) };
        Err(rename_issue(
            &path,
            &io::Error::from_raw_os_error(raw as i32),
        ))
    }
}

fn normal_components(parts: std::path::Components<'_>) -> bool {
    parts.into_iter().all(|part| match part {
        Component::Normal(name) => {
            !name.encode_wide().any(|unit| {
                unit == 0 || unit == b':' as u16 || unit == b'/' as u16 || unit == b'\\' as u16
            }) && !matches!(name.encode_wide().last(), Some(32 | 46))
        }
        _ => false,
    })
}

fn disk_path(path: &Path) -> Option<(u8, PathBuf, PathBuf)> {
    let mut parts = path.components();
    let Component::Prefix(prefix) = parts.next()? else {
        return None;
    };
    let letter = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
        _ => return None,
    };
    if parts.next()? != Component::RootDir || !normal_components(parts.clone()) {
        return None;
    }
    let mut root = PathBuf::new();
    root.push(prefix.as_os_str());
    root.push(Component::RootDir.as_os_str());
    Some((letter, root, parts.as_path().to_path_buf()))
}

fn local_volume(letter: u8) -> Option<String> {
    let drive = [u16::from(letter), u16::from(b':'), 0];
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    let mut buffer = [0u16; 1024];
    let length = unsafe {
        windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW(
            drive.as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };
    let mapping = buffer.get(..length as usize)?;
    let end = mapping.iter().position(|unit| *unit == 0)?;
    let mapping = String::from_utf16(&mapping[..end]).ok()?;
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return None;
    }
    let number = mapping.strip_prefix(r"\Device\HarddiskVolume")?;
    (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| format!("{mapping}\\"))
}

pub(super) struct PinnedParent {
    dir: File,
    path: PathBuf,
    chain: Vec<DirectoryIdentity>,
}

impl PinnedParent {
    pub(super) fn open(path: &Path) -> Result<Self, Issue> {
        Self::open_optional(path)?.ok_or_else(|| status_issue(path, STATUS_OBJECT_PATH_NOT_FOUND))
    }

    pub(super) fn open_optional(path: &Path) -> Result<Option<Self>, Issue> {
        let Some((letter, root_path, relative)) = disk_path(path) else {
            return Err(unsafe_path(path));
        };
        let device_root = local_volume(letter).ok_or_else(|| unsafe_path(path))?;
        let mut dir = nt_open(
            None,
            OsStr::new(&device_root),
            DIR_TRAVERSE_ACCESS,
            DIR_OPTIONS,
        )
        .map_err(|status| status_issue(path, status))?;
        let mut chain = Vec::new();
        let mut current = root_path;
        let root = directory_identity(path, &dir)?;
        chain.push(DirectoryIdentity {
            path: current.display().to_string(),
            device: root.device,
            inode: root.inode,
        });
        let mut components = relative.components().peekable();
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                return Err(unsafe_path(path));
            };
            // Only the retained directory is used to create entries and prove
            // its owner; every ancestor is traversed and identified.
            let access = if components.peek().is_none() {
                DIR_PARENT_ACCESS
            } else {
                DIR_TRAVERSE_ACCESS
            };
            let next = match nt_open(Some(&dir), name, access, DIR_OPTIONS) {
                Ok(next) => next,
                Err(status) if missing(status) => return Ok(None),
                Err(status) => return Err(status_issue(path, status)),
            };
            let identity = directory_identity(path, &next)?;
            current.push(name);
            chain.push(DirectoryIdentity {
                path: current.display().to_string(),
                device: identity.device,
                inode: identity.inode,
            });
            dir = next;
        }
        Ok(Some(Self {
            dir,
            path: path.to_path_buf(),
            chain,
        }))
    }

    pub(super) fn open_checked(chain: &[DirectoryIdentity]) -> Result<Self, Issue> {
        let last = chain
            .last()
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
        let parent = Self::open(Path::new(&last.path))?;
        if parent.chain != chain {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        Ok(parent)
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn chain(&self) -> &[DirectoryIdentity] {
        &self.chain
    }

    pub(super) fn same_device(&self, other: &Self) -> bool {
        match (handle_info(&self.dir), handle_info(&other.dir)) {
            (Ok(left), Ok(right)) => left.dwVolumeSerialNumber == right.dwVolumeSerialNumber,
            _ => false,
        }
    }

    pub(super) fn sync(&self) -> Result<(), Issue> {
        let mut iosb = IO_STATUS_BLOCK::default();
        let status = unsafe { NtFlushBuffersFile(self.dir.as_raw_handle(), &mut iosb) };
        match status {
            STATUS_SUCCESS | STATUS_INVALID_DEVICE_REQUEST | STATUS_NOT_SUPPORTED => Ok(()),
            _ => Err(status_issue(&self.path, status)),
        }
    }

    /// A database contains credentials. Even read-only grants to other
    /// accounts are unacceptable, including on its containing directories.
    pub(super) fn verify_restricted(&self, name: Option<&OsStr>) -> Result<(), Issue> {
        let user = current_user_sid()?;
        let check = |file: &File| {
            if !volume_has_persistent_acls(file)
                || !security_info(file)
                    .is_some_and(|info| controlled_access(&info, &user, true, u32::MAX))
            {
                return Err(security_denied(&self.path));
            }
            Ok(())
        };
        check(&self.dir)?;
        if let Some(name) = name {
            check(&self.open_metadata(name)?)?;
        }
        Ok(())
    }

    pub(super) fn verify_private(&self) -> Result<(), Issue> {
        verify_security(&self.dir, &self.path, SecurityProof::OwnerOnly)
    }

    /// Strict owner-controlled proof for the hosted root: the current token
    /// user must own it, with no privileged-owner exception.
    #[cfg(any(feature = "test-endpoint", test))]
    pub(super) fn verify_owned(&self) -> Result<(), Issue> {
        verify_security(&self.dir, &self.path, SecurityProof::OwnerControlled)
    }

    /// Owner-controlled proof for an existing user configuration folder.
    pub(super) fn verify_owned_config(&self) -> Result<(), Issue> {
        verify_security(&self.dir, &self.path, SecurityProof::ExistingConfig)
    }

    pub(super) fn create(&self, name: &OsStr, _mode: u32) -> Result<(File, ObjectIdentity), Issue> {
        let path = self.path.join(name);
        let user = current_user_sid()?;
        let descriptor = private_descriptor(&user, false)?;
        let file = match nt_create(
            &self.dir,
            name,
            &path,
            FILE_READ_WRITE,
            FILE_ATTRIBUTE_NORMAL,
            FILE_OPTIONS,
            FILE_CREATE,
            descriptor.0.cast(),
            SHARE_ALL,
        ) {
            Ok(file) => file,
            Err(STATUS_OBJECT_NAME_COLLISION) => return Err(Issue::code(ErrorCode::Conflict)),
            Err(status) => return Err(status_issue(&path, status)),
        };
        if let Err(issue) = verify_private_file(&file, &path) {
            let _ = mark_delete(&file, &path);
            return Err(issue);
        }
        let identity = object_identity_from_handle(&file, &path)?;
        Ok((file, identity))
    }

    pub(super) fn open_existing_rdwr(&self, name: &OsStr) -> Result<File, Issue> {
        let path = self.path.join(name);
        nt_open(Some(&self.dir), name, FILE_READ_WRITE, FILE_OPTIONS)
            .map_err(|status| status_issue(&path, status))
    }

    /// Open an existing private file, or create it with the owner-only
    /// protected descriptor. The returned handle is the one whose type, link
    /// count, ownership and DACL were verified; callers never reopen by path.
    pub(super) fn open_or_create_private_rdwr(&self, name: &OsStr) -> Result<File, Issue> {
        self.open_or_create_private(name, FILE_READ_WRITE, SHARE_ALL)
    }

    pub(super) fn open_or_create_journal(&self, name: &OsStr) -> Result<File, Issue> {
        self.open_or_create_private(name, FILE_READ_WRITE & !DELETE, SHARE_STABLE)
    }

    pub(super) fn open_existing_journal(
        &self,
        name: &OsStr,
        writable: bool,
    ) -> Result<Option<File>, Issue> {
        let path = self.path.join(name);
        let access = if writable {
            FILE_READ_WRITE & !DELETE
        } else {
            FILE_READ
        };
        match nt_open_shared(Some(&self.dir), name, access, FILE_OPTIONS, SHARE_STABLE) {
            Ok(file) => {
                verify_private_file(&file, &path)?;
                Ok(Some(file))
            }
            Err(status) if missing(status) => Ok(None),
            Err(status) => Err(status_issue(&path, status)),
        }
    }

    fn open_or_create_private(&self, name: &OsStr, access: u32, share: u32) -> Result<File, Issue> {
        let path = self.path.join(name);
        let user = current_user_sid()?;
        let descriptor = private_descriptor(&user, false)?;
        let file = nt_create(
            &self.dir,
            name,
            &path,
            access,
            FILE_ATTRIBUTE_NORMAL,
            FILE_OPTIONS,
            FILE_OPEN_IF,
            descriptor.0.cast(),
            share,
        )
        .map_err(|status| status_issue(&path, status))?;
        verify_private_file(&file, &path)?;
        Ok(file)
    }

    pub(super) fn open_metadata(&self, name: &OsStr) -> Result<File, Issue> {
        let path = self.path.join(name);
        let file = nt_open(Some(&self.dir), name, FILE_METADATA, FILE_OPTIONS)
            .map_err(|status| status_issue(&path, status))?;
        let info = handle_info(&file).map_err(|issue| issue.at_path(path.display().to_string()))?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(unsafe_path(&path));
        }
        file_attributes_ok(&info, &path)?;
        Ok(file)
    }

    pub(super) fn read_captured(&self, name: &OsStr) -> Result<Option<CapturedRead>, Issue> {
        let path = self.path.join(name);
        let mut file = match nt_open(Some(&self.dir), name, FILE_READ, FILE_OPTIONS) {
            Ok(file) => file,
            Err(
                STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND,
            ) => {
                return Ok(None);
            }
            Err(status) => return Err(status_issue(&path, status)),
        };
        let metadata = file.metadata().map_err(|error| Issue::io(&path, &error))?;
        let info = handle_info(&file).map_err(|issue| issue.at_path(path.display().to_string()))?;
        if !metadata.is_file() || super::super::paths::is_link(&metadata) || !single_link(&info) {
            return Err(unsafe_path(&path));
        }
        let identity = object_identity_from_handle(&file, &path)?;
        let mode = super::mode_from_metadata(&metadata);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|error| Issue::io(&path, &error))?;
        Ok(Some(CapturedRead {
            file: Arc::new(file),
            bytes,
            identity,
            mode,
        }))
    }

    pub(super) fn set_mode(&self, _file: &File, mode: u32) -> io::Result<()> {
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a Windows stage cannot be made group or other accessible",
            ));
        }
        Ok(())
    }

    pub(super) fn object_identity(&self, name: &OsStr) -> Result<Option<ObjectIdentity>, Issue> {
        let path = self.path.join(name);
        let file = match nt_open(Some(&self.dir), name, FILE_METADATA, FILE_OPTIONS) {
            Ok(file) => file,
            Err(
                STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND,
            ) => {
                return Ok(None);
            }
            Err(status) => return Err(status_issue(&path, status)),
        };
        Ok(Some(object_identity_from_handle(&file, &path)?))
    }

    pub(super) fn file_identity(&self, name: &OsStr) -> Result<Option<FileIdentity>, Issue> {
        let path = self.path.join(name);
        let file = match nt_open(Some(&self.dir), name, FILE_METADATA, FILE_OPTIONS) {
            Ok(file) => file,
            Err(
                STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND,
            ) => {
                return Ok(None);
            }
            Err(status) => return Err(status_issue(&path, status)),
        };
        Ok(Some(identity_from_handle(&file, &path)?))
    }

    pub(super) fn unlink_if_object(
        &self,
        name: &OsStr,
        expected: ObjectIdentity,
    ) -> Result<bool, Issue> {
        let path = self.path.join(name);
        let file = match nt_open(
            Some(&self.dir),
            name,
            DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_OPTIONS,
        ) {
            Ok(file) => file,
            Err(
                STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND,
            ) => {
                return Ok(false);
            }
            Err(status) => return Err(status_issue(&path, status)),
        };
        let identity = object_identity_from_handle(&file, &path)?;
        if identity != expected {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "A staged path no longer names the inode Alloto created; it was left in place.",
            )
            .at_path(path.display().to_string()));
        }
        mark_delete(&file, &path)?;
        Ok(true)
    }

    /// DrvFS targets are files on the pinned local Windows volume, not a
    /// distro UNC share. DrvFS I/O on the host file goes through that same
    /// filesystem's share-access checks.
    pub(super) fn unlink_wsl_retained(
        &self,
        name: &OsStr,
        expected: ObjectIdentity,
        hash: super::ContentHash,
    ) -> Result<(), Issue> {
        let path = self.path.join(name);
        let changed = || {
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The retained WSL original no longer matches the recorded file; it was not removed.",
            )
            .at_path(path.display().to_string())
        };
        let mut file = nt_open_shared(
            Some(&self.dir),
            name,
            FILE_READ | DELETE,
            FILE_OPTIONS,
            SHARE_STABLE,
        )
        .map_err(|status| status_issue(&path, status))?;
        if object_identity_from_handle(&file, &path)? != expected {
            return Err(changed());
        }
        retention_eligible(&file, &path, false)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|error| Issue::io(&path, &error))?;
        if super::hash_bytes(&bytes) != hash {
            return Err(changed());
        }
        mark_delete(&file, &path)?;
        drop(file);
        self.sync()
    }

    fn open_delete(&self, name: &OsStr) -> Result<(File, PathBuf), Issue> {
        let path = self.path.join(name);
        let file = nt_open(
            Some(&self.dir),
            name,
            DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_OPTIONS,
        )
        .map_err(|status| status_issue(&path, status))?;
        Ok((file, path))
    }

    fn verify_rename_source(
        &self,
        file: &File,
        path: &Path,
        expected: Option<(ObjectIdentity, SecurityProof)>,
    ) -> Result<(), Issue> {
        if let Some((expected, proof)) = expected {
            let current = object_identity_from_handle(file, path)?;
            if current != expected {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    "The source path no longer names the captured object; nothing was moved.",
                )
                .at_path(path.display().to_string()));
            }
            verify_handle_security(file, path, proof)?;
        }
        Ok(())
    }

    pub(super) fn rename_noclobber_to(
        &self,
        from: &OsStr,
        to_parent: &PinnedParent,
        to: &OsStr,
        expected: Option<(ObjectIdentity, SecurityProof)>,
    ) -> Result<(), Issue> {
        let (file, path) = self.open_delete(from)?;
        self.verify_rename_source(&file, &path, expected)?;
        rename_handle(&file, &path, to_parent, to, false)
    }

    pub(super) fn rename_opaque_to(
        &self,
        from: &OsStr,
        to_parent: &Self,
        to: &OsStr,
        expected: FileIdentity,
        proof: SecurityProof,
    ) -> Result<(), Issue> {
        let path = self.path.join(from);
        let changed = || {
            Issue::new(
                ErrorCode::Conflict,
                "The opaque credential changed before the move.",
            )
            .at_path(path.display().to_string())
        };
        let file = nt_open_shared(
            Some(&self.dir),
            from,
            FILE_METADATA | DELETE,
            FILE_OPTIONS,
            SHARE_STABLE,
        )
        .map_err(|status| {
            if missing(status) {
                changed()
            } else {
                status_issue(&path, status)
            }
        })?;
        if identity_from_handle(&file, &path)? != expected {
            return Err(changed());
        }
        verify_handle_security(&file, &path, proof)?;
        rename_handle(&file, &path, to_parent, to, false)?;
        let target = to_parent.path.join(to);
        if identity_from_handle(&file, &target)? != expected {
            return Err(
                Issue::code(ErrorCode::RecoveryRequired).at_path(target.display().to_string())
            );
        }
        self.sync()?;
        to_parent.sync()
    }

    pub(super) fn archive_private_record_to(
        &self,
        from: &OsStr,
        to_parent: &Self,
        to: &OsStr,
        validate: impl FnOnce(&[u8]) -> Result<(), Issue>,
    ) -> Result<(), Issue> {
        self.verify_private()?;
        to_parent.verify_private()?;
        let path = self.path.join(from);
        let mut file = nt_open_shared(
            Some(&self.dir),
            from,
            FILE_READ | DELETE,
            FILE_OPTIONS,
            SHARE_STABLE,
        )
        .map_err(|status| {
            if missing(status) {
                Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string())
            } else {
                status_issue(&path, status)
            }
        })?;
        let (bytes, version) = read_private_version(&mut file, &path)?;
        validate(&bytes)?;
        verify_private_file(&file, &path)?;
        if identity_from_handle(&file, &path)? != version {
            return Err(
                Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string())
            );
        }
        rename_handle(&file, &path, to_parent, to, false)?;
        self.sync()?;
        if self.chain != to_parent.chain {
            to_parent.sync()?;
        }
        Ok(())
    }

    pub(super) fn rename_replace_to(
        &self,
        from: &OsStr,
        to_parent: &PinnedParent,
        to: &OsStr,
        expected: Option<(ObjectIdentity, SecurityProof)>,
    ) -> Result<(), Issue> {
        let (file, path) = self.open_delete(from)?;
        self.verify_rename_source(&file, &path, expected)?;
        rename_handle(&file, &path, to_parent, to, true)
    }
}

// Give synthetic fixtures an explicit token owner and a known non-owner ACE;
// the runner's defaults need not match the current token's user/DACL.
#[cfg(test)]
pub(super) fn create_retention_fixture(path: &Path, writable_by_others: bool) -> File {
    let parent = PinnedParent::open(path.parent().unwrap()).unwrap();
    let extra_ace = if writable_by_others {
        "(A;;FW;;;WD)"
    } else {
        "(A;;FR;;;WD)"
    };
    let security = descriptor(&current_user_sid().unwrap(), false, extra_ace).unwrap();
    nt_create(
        &parent.dir,
        path.file_name().unwrap(),
        path,
        FILE_READ_WRITE,
        FILE_ATTRIBUTE_NORMAL,
        FILE_OPTIONS,
        FILE_CREATE,
        security.0.cast(),
        SHARE_ALL,
    )
    .unwrap()
}

#[cfg(test)]
pub(super) fn create_retention_directory_fixture(path: &Path, writable_by_others: bool) -> File {
    let parent = PinnedParent::open(path.parent().unwrap()).unwrap();
    let extra_ace = if writable_by_others {
        "(A;;FW;;;WD)"
    } else {
        "(A;;FR;;;WD)"
    };
    let security = descriptor(&current_user_sid().unwrap(), false, extra_ace).unwrap();
    nt_create(
        &parent.dir,
        path.file_name().unwrap(),
        path,
        DIR_CREATED_ACCESS,
        FILE_ATTRIBUTE_NORMAL,
        DIR_OPTIONS,
        FILE_CREATE,
        security.0.cast(),
        SHARE_ALL,
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, WinBuiltinGuestsSid,
        WinBuiltinUsersSid, WinWorldSid,
    };

    #[test]
    fn wsl_retained_delete_refuses_open_writer_and_changed_contents() {
        let tmp = crate::setup::execute::test_tempdir();
        let name = OsStr::new("retained");
        let path = tmp.path().join(name);
        let parent = PinnedParent::open(tmp.path()).unwrap();
        let mut writer = create_retention_fixture(&path, false);
        writer.write_all(b"original").unwrap();
        let identity = object_identity_from_handle(&writer, &path).unwrap();
        let original = super::super::hash_bytes(b"original");
        assert!(
            parent
                .unlink_wsl_retained(name, identity, original)
                .is_err()
        );
        writer.set_len(0).unwrap();
        std::io::Seek::rewind(&mut writer).unwrap();
        writer.write_all(b"modified").unwrap();
        drop(writer);
        assert!(
            parent
                .unlink_wsl_retained(name, identity, original)
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"modified");
        let modified = super::super::hash_bytes(b"modified");
        parent
            .unlink_wsl_retained(name, identity, modified)
            .unwrap();
        assert!(!path.exists());
    }

    fn well_known_sid(
        kind: WELL_KNOWN_SID_TYPE,
    ) -> [u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize] {
        let mut buffer = [0u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize];
        let mut length = SECURITY_MAX_SID_SIZE;
        assert_ne!(
            unsafe {
                CreateWellKnownSid(kind, null_mut(), buffer.as_mut_ptr().cast(), &mut length)
            },
            0,
            "well-known SID {kind} must be created"
        );
        buffer
    }

    fn sid_string(sid: PSID) -> String {
        let mut string = null_mut();
        assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut string) }, 0);
        let _owned = Local(string.cast());
        let len = (0..)
            .find(|&index| unsafe { *string.add(index) } == 0)
            .unwrap();
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string, len) })
    }

    fn synthetic_security(sddl: &str) -> SecurityInfo {
        let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = Local(null_mut());
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor.0,
                    null_mut(),
                )
            },
            0,
            "{sddl}"
        );
        let mut owner = null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) },
            0,
            "{sddl}"
        );
        let mut present = 0;
        let mut dacl = null_mut();
        assert_ne!(
            unsafe {
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
            },
            0,
            "{sddl}"
        );
        let mut control = 0;
        let mut revision = 0;
        assert_ne!(
            unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) },
            0,
            "{sddl}"
        );
        assert!(!owner.is_null() && present != 0, "{sddl}");
        SecurityInfo {
            _descriptor: descriptor,
            owner,
            dacl,
            control,
        }
    }

    #[test]
    fn owner_controlled_accepts_exact_administrators_and_local_system_owners() {
        let user = current_user_sid().unwrap();
        let current = sid_string(user.sid());
        let current_security = synthetic_security(&format!("O:{current}D:P(A;;FA;;;{current})"));
        assert!(is_owner_only(&current_security, &user));
        assert!(is_owner_controlled(&current_security, &user, false));
        assert!(is_owner_controlled(&current_security, &user, true));

        for sddl in ["O:BAD:P(A;;FA;;;BA)", "O:SYD:P(A;;FA;;;SY)"] {
            let security = synthetic_security(sddl);
            assert!(is_owner_controlled(&security, &user, true), "{sddl}");
            // On an ordinary token these privileged owners are refused by the
            // strict proof and never satisfy the owner-only proof.
            let current = owner_is_current(security.owner, &user);
            assert_eq!(
                is_owner_controlled(&security, &user, false),
                current,
                "{sddl}"
            );
            assert_eq!(is_owner_only(&security, &user), current, "{sddl}");
        }
    }

    #[test]
    fn owner_controlled_refuses_foreign_owners_and_writable_foreign_aces() {
        let user = current_user_sid().unwrap();
        for sddl in [
            "O:BUD:P(A;;FA;;;BU)",
            "O:BGD:P(A;;FA;;;BG)",
            "O:WDD:P(A;;FA;;;WD)",
            "O:COD:P(A;;FA;;;CO)",
            "O:OWD:P(A;;FA;;;OW)",
        ] {
            let security = synthetic_security(sddl);
            assert!(!is_owner_controlled(&security, &user, true), "{sddl}");
        }
        for sddl in [
            "O:BAD:P(A;;FA;;;BA)(A;;FW;;;WD)",
            "O:BAD:P(A;;FA;;;BA)(A;;FW;;;BU)",
            "O:SYD:P(A;;FA;;;SY)(A;;FW;;;WD)",
        ] {
            let security = synthetic_security(sddl);
            assert!(!is_owner_controlled(&security, &user, true), "{sddl}");
        }
        for sddl in [
            "O:BAD:P(A;;FA;;;BA)(A;;FR;;;WD)",
            "O:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)",
        ] {
            let security = synthetic_security(sddl);
            assert!(is_owner_controlled(&security, &user, true), "{sddl}");
        }
    }

    #[test]
    fn privileged_owner_matches_only_exact_administrators_and_local_system_sids() {
        for (kind, expected) in [
            (WinBuiltinAdministratorsSid, true),
            (WinLocalSystemSid, true),
            (WinBuiltinUsersSid, false),
            (WinBuiltinGuestsSid, false),
            (WinWorldSid, false),
            (WinCreatorOwnerSid, false),
            (WinCreatorOwnerRightsSid, false),
        ] {
            let mut sid = well_known_sid(kind);
            assert_eq!(
                is_privileged_owner(sid.as_mut_ptr().cast()),
                expected,
                "SID {kind}"
            );
        }
    }

    #[test]
    fn rejects_non_local_path_spellings() {
        for path in [
            r"\\server\share\file",
            r"\\?\UNC\server\share",
            r"\\.\C:\file",
            r"C:file",
            r"\file",
            r"C:\dir\..\file",
            r"C:\dir\file.",
            r"C:\dir\file ",
        ] {
            assert!(disk_path(Path::new(path)).is_none(), "{path}");
        }
        assert_eq!(
            disk_path(Path::new(r"C:\dir\file")),
            Some((b'C', PathBuf::from(r"C:\"), PathBuf::from(r"dir\file")))
        );
    }

    #[test]
    fn directory_masks_never_request_delete_or_maximum_allowed() {
        // A rename target open shares read and write only, so a retained
        // directory handle that holds DELETE turns the rename into a sharing
        // violation. MAXIMUM_ALLOWED would grant DELETE on an owner's folder.
        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        for (name, mask) in [
            ("traverse", DIR_TRAVERSE_ACCESS),
            ("parent", DIR_PARENT_ACCESS),
            ("created", DIR_CREATED_ACCESS),
        ] {
            assert_eq!(mask & (DELETE | MAXIMUM_ALLOWED), 0, "{name}");
            assert_eq!(mask & SYNCHRONIZE, SYNCHRONIZE, "{name}");
            assert_eq!(mask & FILE_READ_ATTRIBUTES, FILE_READ_ATTRIBUTES, "{name}");
        }
        // Relative opens need traverse; the retained parent also creates files
        // and private subdirectories and reads its owner and DACL.
        assert_eq!(DIR_TRAVERSE_ACCESS & FILE_TRAVERSE, FILE_TRAVERSE);
        let parent = FILE_TRAVERSE | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | READ_CONTROL;
        assert_eq!(DIR_PARENT_ACCESS & parent, parent);
        assert_eq!(DIR_CREATED_ACCESS & READ_CONTROL, READ_CONTROL);
        assert_eq!(
            DIR_CREATED_ACCESS & (FILE_TRAVERSE | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY),
            0,
            "a created directory handle cannot create children"
        );
    }

    #[test]
    fn user_sid_pointer_stays_inside_its_owned_buffer_after_a_move() {
        let user = current_user_sid().unwrap();
        // Moving out of an outer Box forces a real move of the value rather
        // than an in-place return optimization. An inline buffer would leave
        // TOKEN_USER.User.Sid pointing at the consumed outer allocation.
        let boxed = Box::new(user);
        let moved = *boxed;
        let sid = moved.sid();
        let start = moved.buffer.as_ptr() as usize;
        let end = start + size_of_val(&*moved.buffer);
        assert!(!sid.is_null(), "the token user SID is present");
        let sid = sid as usize;
        assert!(
            (start..end).contains(&sid),
            "the SID pointer must stay inside the owned allocation after a move"
        );
    }
}
