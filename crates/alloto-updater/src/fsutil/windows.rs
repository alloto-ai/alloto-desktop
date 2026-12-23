//! Windows scoped updater storage.
//!
//! Every path is resolved from the local fixed volume's device root through
//! `NtOpenFile` with `OBJ_DONT_REPARSE`. Junctions, symlinks and other reparse
//! points, UNC or redirected paths, alternate data streams, trailing-dot/space
//! spellings, and non-directory entries are refused. Created directories and
//! temporary/lock files carry an owner-only protected DACL; existing private
//! storage must prove that same owner-only DACL through its opened handle.
//!
//! Reads, writes, renames, deletes, and directory enumeration use retained
//! directory handles and single-component names, so a checked path component
//! cannot be swapped for a reparse point between the check and the operation.
//! Atomic replacement writes and flushes a private temporary file in the same
//! directory, renames it relative to the retained directory handle, and then
//! flushes the directory.
//!
//! # Durability fail-closed
//!
//! Directory-entry durability is only claimed on a pinned local NTFS volume
//! with a checked successful `NtFlushBuffersFile`, including the parent entry
//! flush for newly created private directories and the post-rename flush.
//! Public Windows documentation does not establish a supported non-elevated
//! directory-flush/parent-entry durability contract, so production durable
//! writes fail closed with `Unsupported` until a hosted native Windows proof
//! is recorded and [`DIRECTORY_DURABILITY_PROVEN`] is enabled. Unsupported
//! flush statuses are errors, never coerced to success.

use std::{
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io::{self, Write as _},
    mem::{offset_of, size_of, size_of_val},
    os::windows::{
        ffi::{OsStrExt as _, OsStringExt as _},
        io::{AsRawHandle as _, FromRawHandle as _},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
    sync::atomic::{AtomicU64, Ordering},
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DIRECTORY_INFORMATION, FILE_NON_DIRECTORY_FILE,
            FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
            FILE_SYNCHRONOUS_IO_NONALERT, FileDirectoryInformation, FileRenameInformation,
            NtCreateFile, NtFlushBuffersFile, NtOpenFile, NtQueryDirectoryFile,
            NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            CloseHandle, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
            GENERIC_ALL, GENERIC_WRITE, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE,
            OBJ_DONT_REPARSE, RtlNtStatusToDosError, STATUS_ACCESS_DENIED,
            STATUS_FILE_IS_A_DIRECTORY, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE,
            STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
            STATUS_OBJECT_PATH_NOT_FOUND, STATUS_REPARSE_POINT_ENCOUNTERED, STATUS_SUCCESS,
            UNICODE_STRING,
        },
        Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        Security::{
            ACCESS_ALLOWED_ACE, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid,
            GetAce, GetSecurityDescriptorControl, GetTokenInformation, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_DESCRIPTOR,
            SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE,
            WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinCreatorOwnerSid,
            WinLocalSystemSid,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
            FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_DISPOSITION_FLAG_DELETE,
            FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
            FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
            FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileDispositionInfo,
            FileDispositionInfoEx, GetDriveTypeW, GetFileInformationByHandle,
            GetVolumeInformationByHandleW, QueryDosDeviceW, READ_CONTROL, SYNCHRONIZE,
            SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            SystemServices::{
                ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
            },
            Threading::{GetCurrentProcess, OpenProcessToken},
            WindowsProgramming::DRIVE_FIXED,
        },
    },
};

use super::PrivateRoot;

const DIR_TRAVERSE_ACCESS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
// The device root is never inspected for an owner/DACL, so it only needs
// traversal rights.
const ROOT_TRAVERSE_ACCESS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
// Directory handles never request DELETE: a retained handle with DELETE access
// collides with the I/O manager's second open of a rename target directory.
const DIR_ACCESS: u32 =
    DIR_TRAVERSE_ACCESS | FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
const DIR_OPTIONS: u32 =
    FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
const FILE_OPTIONS: u32 =
    FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
// Directory handles are pinned against rename/delete while held; children can
// still be created and removed through them.
const SHARE_PIN: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
const FILE_READ: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
const FILE_METADATA: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
const FILE_DELETE: u32 = DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
const FILE_READ_WRITE: u32 = FILE_READ_DATA
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_READ_ATTRIBUTES
    | FILE_WRITE_ATTRIBUTES
    | FILE_READ_EA
    | FILE_WRITE_EA
    | READ_CONTROL
    | SYNCHRONIZE;
// A temporary replacement file is renamed over its destination and may need
// deletion on failure, so only this handle requests DELETE access.
const FILE_WRITE_TEMP: u32 = FILE_READ_WRITE | DELETE;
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

static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// The only local filesystem whose directory flush semantics this backend
/// pins. Other filesystems are refused before any durable write.
const SUPPORTED_FILESYSTEM: &str = "NTFS";

/// Whether a hosted native Windows proof and documented non-elevated contract
/// establish that the directory flushes below make replay-state and
/// parent-entry publication durable. Public Microsoft documentation does not
/// define a supported non-administrative directory-flush/parent-entry sequence
/// (`FlushFileBuffers` requires `GENERIC_WRITE`; MS-FSA does not scope parent
/// name bindings), and no hosted Windows proof is recorded in this tree.
/// Keeping this false makes production fail closed with `Unsupported` rather
/// than claim durability from a best-effort directory flush.
const DIRECTORY_DURABILITY_PROVEN: bool = false;

/// One directory handle opened without following reparse points. All child
/// operations are relative to this handle.
#[derive(Debug)]
pub(crate) struct ScopedDir(File);

impl ScopedDir {
    pub(crate) fn open(absolute: &Path) -> io::Result<Self> {
        let Some((letter, relative)) = disk_path(absolute) else {
            return Err(invalid(
                "scoped storage requires an absolute local disk path",
            ));
        };
        let device_root = local_volume(letter)
            .ok_or_else(|| invalid("scoped storage requires a local fixed disk volume"))?;
        let root_access = if relative.as_os_str().is_empty() {
            DIR_ACCESS
        } else {
            ROOT_TRAVERSE_ACCESS
        };
        let mut directory = nt_open(
            None,
            OsStr::new(&device_root),
            root_access,
            DIR_OPTIONS,
            SHARE_PIN,
        )
        .map_err(status_error)?;
        check_directory(&directory)?;
        let mut components = relative.components().peekable();
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                return Err(invalid("scoped storage refuses parent traversal"));
            };
            let access = if components.peek().is_none() {
                DIR_ACCESS
            } else {
                DIR_TRAVERSE_ACCESS
            };
            let next = nt_open(Some(&directory), name, access, DIR_OPTIONS, SHARE_PIN)
                .map_err(status_error)?;
            check_directory(&next)?;
            directory = next;
        }
        require_supported_filesystem(&directory)?;
        Ok(Self(directory))
    }

    pub(crate) fn open_private(expected: &Path, mode: PrivateRoot) -> io::Result<Self> {
        let Some((letter, relative)) = disk_path(expected) else {
            return Err(invalid(
                "private storage requires an absolute local disk path",
            ));
        };
        if relative.as_os_str().is_empty() {
            return Err(invalid("private storage requires a named directory"));
        }
        if mode != PrivateRoot::Existing {
            ensure_directory_durability_supported()?;
        }
        let device_root = local_volume(letter)
            .ok_or_else(|| invalid("private storage requires a local fixed disk volume"))?;
        let mut directory = nt_open(
            None,
            OsStr::new(&device_root),
            ROOT_TRAVERSE_ACCESS,
            DIR_OPTIONS,
            SHARE_PIN,
        )
        .map_err(status_error)?;
        check_directory(&directory)?;
        let components: Vec<OsString> = relative
            .components()
            .map(|component| match component {
                Component::Normal(name) => name.to_os_string(),
                _ => unreachable!("disk_path validated normal components"),
            })
            .collect();
        let count = components.len();
        for (index, name) in components.iter().enumerate() {
            let last = index + 1 == count;
            let (next, created) = if last && mode == PrivateRoot::Fresh {
                let user = current_user_sid()?;
                let descriptor = private_descriptor(&user, true)?;
                (
                    nt_create(
                        &directory,
                        name,
                        DIR_ACCESS,
                        FILE_ATTRIBUTE_NORMAL,
                        DIR_OPTIONS,
                        FILE_CREATE,
                        descriptor.0.cast(),
                        SHARE_PIN,
                    )
                    .map_err(status_error)?,
                    true,
                )
            } else {
                match open_existing_directory(&directory, name) {
                    Ok(next) => (next, false),
                    Err(status) if is_missing(status) && mode == PrivateRoot::CreateMissing => {
                        let user = current_user_sid()?;
                        let descriptor = private_descriptor(&user, true)?;
                        match nt_create(
                            &directory,
                            name,
                            DIR_ACCESS,
                            FILE_ATTRIBUTE_NORMAL,
                            DIR_OPTIONS,
                            FILE_CREATE,
                            descriptor.0.cast(),
                            SHARE_PIN,
                        ) {
                            Ok(next) => (next, true),
                            Err(STATUS_OBJECT_NAME_COLLISION) => (
                                open_existing_directory(&directory, name).map_err(status_error)?,
                                false,
                            ),
                            Err(status) => return Err(status_error(status)),
                        }
                    }
                    Err(status) => return Err(status_error(status)),
                }
            };
            check_directory(&next)?;
            verify_handle_security(&next, last)?;
            if created {
                // A new child name is an entry in the parent directory; the
                // parent handle must be flushed before the creation is
                // treated as durable.
                flush_directory(&directory)?;
            }
            directory = next;
        }
        Ok(Self(directory))
    }

    pub(crate) fn verify_private(&self, expected: &Path) -> io::Result<()> {
        check_directory(&self.0)?;
        verify_handle_security(&self.0, true)?;
        let reopened = Self::open(expected)?;
        if !self.same_directory(&reopened)? {
            return Err(invalid(
                "updater storage is not at a safe, canonical directory",
            ));
        }
        Ok(())
    }

    pub(crate) fn child(&self, name: &OsStr) -> io::Result<Self> {
        let name = component(name)?;
        let directory = nt_open(Some(&self.0), name, DIR_ACCESS, DIR_OPTIONS, SHARE_PIN)
            .map_err(status_error)?;
        check_directory(&directory)?;
        Ok(Self(directory))
    }

    pub(crate) fn create_child(&self, name: &OsStr) -> io::Result<Self> {
        let name = component(name)?;
        ensure_directory_durability_supported()?;
        require_supported_filesystem(&self.0)?;
        let user = current_user_sid()?;
        let descriptor = private_descriptor(&user, true)?;
        let directory = nt_create(
            &self.0,
            name,
            DIR_ACCESS,
            FILE_ATTRIBUTE_NORMAL,
            DIR_OPTIONS,
            FILE_CREATE,
            descriptor.0.cast(),
            SHARE_PIN,
        )
        .map_err(status_error)?;
        check_directory(&directory)?;
        verify_handle_security(&directory, true)?;
        // The new child name lives in the parent directory entry table.
        flush_directory(&self.0)?;
        Ok(Self(directory))
    }

    pub(crate) fn same_directory(&self, other: &Self) -> io::Result<bool> {
        let left = handle_info(&self.0)?;
        let right = handle_info(&other.0)?;
        Ok(left.dwVolumeSerialNumber == right.dwVolumeSerialNumber
            && left.nFileIndexHigh == right.nFileIndexHigh
            && left.nFileIndexLow == right.nFileIndexLow)
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        flush_directory(&self.0)
    }

    pub(crate) fn open_regular(&self, name: &OsStr, lock: bool) -> io::Result<File> {
        let name = component(name)?;
        let file = if lock {
            ensure_directory_durability_supported()?;
            require_supported_filesystem(&self.0)?;
            let user = current_user_sid()?;
            let descriptor = private_descriptor(&user, false)?;
            nt_create(
                &self.0,
                name,
                FILE_READ_WRITE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_OPTIONS,
                FILE_OPEN_IF,
                descriptor.0.cast(),
                SHARE_ALL,
            )
            .map_err(status_error)?
        } else {
            nt_open(Some(&self.0), name, FILE_READ, FILE_OPTIONS, SHARE_ALL)
                .map_err(status_error)?
        };
        check_regular(&file)?;
        Ok(file)
    }

    /// Open an existing regular file for read/write without creating it.
    /// Windows `FlushFileBuffers` needs write access, so the staged-payload
    /// durability proof uses this handle instead of a read-only one.
    pub(crate) fn open_regular_writable(&self, name: &OsStr) -> io::Result<File> {
        let name = component(name)?;
        let file = nt_open(
            Some(&self.0),
            name,
            FILE_READ_WRITE,
            FILE_OPTIONS,
            SHARE_ALL,
        )
        .map_err(status_error)?;
        check_regular(&file)?;
        Ok(file)
    }

    pub(crate) fn check_regular_or_missing(&self, name: &OsStr) -> io::Result<()> {
        let name = component(name)?;
        match nt_open(Some(&self.0), name, FILE_METADATA, FILE_OPTIONS, SHARE_ALL) {
            Ok(file) => check_regular(&file),
            Err(status) if is_missing(status) => Ok(()),
            Err(status) => Err(status_error(status)),
        }
    }

    pub(crate) fn write_atomic(&self, name: &OsStr, contents: &[u8]) -> io::Result<()> {
        let name = component(name)?;
        ensure_directory_durability_supported()?;
        require_supported_filesystem(&self.0)?;
        self.check_regular_or_missing(name)?;
        for _ in 0..8 {
            let temporary = format!(
                ".alloto-{}-{}.tmp",
                std::process::id(),
                NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
            );
            let user = current_user_sid()?;
            let descriptor = private_descriptor(&user, false)?;
            let file = match nt_create(
                &self.0,
                OsStr::new(&temporary),
                FILE_WRITE_TEMP,
                FILE_ATTRIBUTE_NORMAL,
                FILE_OPTIONS,
                FILE_CREATE,
                descriptor.0.cast(),
                SHARE_ALL,
            ) {
                Ok(file) => file,
                Err(STATUS_OBJECT_NAME_COLLISION) => continue,
                Err(status) => return Err(status_error(status)),
            };
            let written = (|| -> io::Result<()> {
                (&file).write_all(contents)?;
                file.sync_all()?;
                rename_handle(&file, &self.0, name, true)
            })();
            if let Err(error) = written {
                let _ = mark_delete(&file);
                return Err(error);
            }
            return self.sync();
        }
        Err(io::Error::other("could not create a unique temporary file"))
    }

    /// Nonrecursive cleanup: refuse unexpected entries instead of descending
    /// into anything beneath the version directory.
    pub(crate) fn remove_payload_directory(&self, name: &OsStr) -> io::Result<()> {
        let name = component(name)?;
        ensure_directory_durability_supported()?;
        require_supported_filesystem(&self.0)?;
        let directory = match nt_open(
            Some(&self.0),
            name,
            DIR_ACCESS | DELETE,
            DIR_OPTIONS,
            SHARE_ALL,
        ) {
            Ok(directory) => directory,
            Err(status) if is_missing(status) => return Ok(()),
            Err(status) => return Err(status_error(status)),
        };
        check_directory(&directory)?;
        for leaf in list_file_names(&directory)? {
            let leaf = component(&leaf)?;
            let file = nt_open(Some(&directory), leaf, FILE_DELETE, FILE_OPTIONS, SHARE_ALL)
                .map_err(status_error)?;
            check_regular(&file)?;
            mark_delete(&file)?;
        }
        mark_delete(&directory)?;
        drop(directory);
        self.sync()
    }
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

pub(super) const fn directory_durability_proven() -> bool {
    DIRECTORY_DURABILITY_PROVEN
}

pub(super) fn ensure_directory_durability_supported() -> io::Result<()> {
    if DIRECTORY_DURABILITY_PROVEN {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows directory-entry durability is not proven for non-elevated storage; durable Windows storage is unavailable",
        ))
    }
}

fn require_supported_filesystem(file: &File) -> io::Result<()> {
    let mut flags = 0_u32;
    let mut name = [0_u16; 32];
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(invalid(
            "updater storage is not on a volume with persistent ACLs",
        ));
    }
    let length = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    let filesystem = String::from_utf16(&name[..length])
        .map_err(|_| invalid("updater storage filesystem name is invalid"))?;
    if filesystem != SUPPORTED_FILESYSTEM {
        return Err(invalid(
            "updater storage requires a pinned supported local filesystem (NTFS)",
        ));
    }
    Ok(())
}

fn flush_status_succeeded(status: NTSTATUS, iosb_status: NTSTATUS) -> bool {
    status == STATUS_SUCCESS && iosb_status == STATUS_SUCCESS
}

fn flush_directory(file: &File) -> io::Result<()> {
    require_supported_filesystem(file)?;
    ensure_directory_durability_supported()?;
    // The retained directory handle is opened with FILE_ADD_FILE and
    // FILE_ADD_SUBDIRECTORY (the directory forms of write/append access), so
    // this is a writable directory handle. Both the returned NTSTATUS and the
    // I/O status block must report success; unsupported statuses are errors.
    let mut iosb = IO_STATUS_BLOCK::default();
    let status = unsafe { NtFlushBuffersFile(file.as_raw_handle(), &mut iosb) };
    // SAFETY: `iosb` was initialized by `NtFlushBuffersFile` before reading
    // the status union member.
    let iosb_status = unsafe { iosb.Anonymous.Status };
    if flush_status_succeeded(status, iosb_status) {
        Ok(())
    } else if status != STATUS_SUCCESS {
        Err(status_error(status))
    } else {
        Err(status_error(iosb_status))
    }
}

/// Open an existing directory for a private-root walk. Write access is wanted
/// so a missing child can be created under it, but an ancestor that is only
/// traversable (for example `C:\Users`) is still opened for the security proof.
fn open_existing_directory(parent: &File, name: &OsStr) -> Result<File, NTSTATUS> {
    match nt_open(Some(parent), name, DIR_ACCESS, DIR_OPTIONS, SHARE_PIN) {
        Err(STATUS_ACCESS_DENIED) => nt_open(
            Some(parent),
            name,
            DIR_TRAVERSE_ACCESS,
            DIR_OPTIONS,
            SHARE_PIN,
        ),
        result => result,
    }
}

fn is_missing(status: NTSTATUS) -> bool {
    matches!(
        status,
        STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND
    )
}

fn status_error(status: NTSTATUS) -> io::Error {
    match status {
        STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => {
            io::Error::from(io::ErrorKind::NotFound)
        }
        STATUS_OBJECT_NAME_COLLISION => io::Error::from(io::ErrorKind::AlreadyExists),
        STATUS_REPARSE_POINT_ENCOUNTERED | STATUS_FILE_IS_A_DIRECTORY | STATUS_NOT_A_DIRECTORY => {
            invalid("symlink, reparse point, or unexpected path type")
        }
        _ => {
            let raw = unsafe { RtlNtStatusToDosError(status) };
            io::Error::from_raw_os_error(raw as i32)
        }
    }
}

fn component(name: &OsStr) -> io::Result<&OsStr> {
    let mut components = Path::new(name).components();
    let Some(Component::Normal(single)) = components.next() else {
        return Err(invalid("expected a single scoped path component"));
    };
    if single != name || components.next().is_some() {
        return Err(invalid("expected a single scoped path component"));
    }
    let units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty()
        || units.iter().any(|unit| {
            *unit == 0 || *unit == b'\\' as u16 || *unit == b'/' as u16 || *unit == b':' as u16
        })
        || matches!(units.last(), Some(32 | 46))
    {
        return Err(invalid("expected a canonical single path component"));
    }
    Ok(name)
}

fn wide_name(name: &OsStr) -> io::Result<(Vec<u16>, u16)> {
    let units: Vec<u16> = name.encode_wide().collect();
    let bytes =
        u16::try_from(units.len().saturating_mul(2)).map_err(|_| invalid("name is too long"))?;
    Ok((units, bytes))
}

fn absolute_wide_name(name: &OsStr) -> io::Result<(Vec<u16>, u16)> {
    let units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty() || units.contains(&0) {
        return Err(invalid("invalid absolute device path"));
    }
    let bytes = u16::try_from(
        units
            .len()
            .checked_mul(2)
            .ok_or_else(|| invalid("name is too long"))?,
    )
    .map_err(|_| invalid("name is too long"))?;
    Ok((units, bytes))
}

fn nt_open(
    parent: Option<&File>,
    name: &OsStr,
    access: u32,
    options: u32,
    share: u32,
) -> Result<File, NTSTATUS> {
    let (mut units, bytes) = match parent {
        Some(_) => match wide_name(name) {
            Ok(wide) => wide,
            Err(_) => return Err(STATUS_OBJECT_NAME_NOT_FOUND),
        },
        None => match absolute_wide_name(name) {
            Ok(wide) => wide,
            Err(_) => return Err(STATUS_OBJECT_NAME_NOT_FOUND),
        },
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
    access: u32,
    file_attributes: u32,
    options: u32,
    disposition: u32,
    descriptor: *const SECURITY_DESCRIPTOR,
    share: u32,
) -> Result<File, NTSTATUS> {
    let Ok((mut units, bytes)) = wide_name(name) else {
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

fn handle_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn check_directory(file: &File) -> io::Result<()> {
    let info = handle_info(file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(invalid("not a plain directory"));
    }
    Ok(())
}

fn check_regular(file: &File) -> io::Result<()> {
    let info = handle_info(file)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(invalid("not a plain, singly linked file"));
    }
    Ok(())
}

fn normal_components(parts: std::path::Components<'_>) -> bool {
    parts.into_iter().all(|part| match part {
        Component::Normal(name) => {
            let units: Vec<u16> = name.encode_wide().collect();
            !units.is_empty()
                && !units.iter().any(|unit| {
                    *unit == 0
                        || *unit == b':' as u16
                        || *unit == b'/' as u16
                        || *unit == b'\\' as u16
                })
                && !matches!(units.last(), Some(32 | 46))
        }
        _ => false,
    })
}

fn disk_path(path: &Path) -> Option<(u8, PathBuf)> {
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
    Some((letter, parts.as_path().to_path_buf()))
}

fn local_volume(letter: u8) -> Option<String> {
    let drive = [u16::from(letter), u16::from(b':'), 0];
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    let mut buffer = [0u16; 1024];
    let length =
        unsafe { QueryDosDeviceW(drive.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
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

fn rename_handle(file: &File, target: &File, to: &OsStr, replace: bool) -> io::Result<()> {
    let info = handle_info(file)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(invalid("only plain files can be renamed"));
    }
    if info.dwVolumeSerialNumber != handle_info(target)?.dwVolumeSerialNumber {
        return Err(invalid("rename must stay on one volume"));
    }
    let to = component(to)?;
    let (units, bytes) = wide_name(to)?;
    // The NT API requires the full struct size plus the UTF-16 byte length,
    // not just the offset of FileName plus the length.
    let total = size_of::<FILE_RENAME_INFORMATION>() + bytes as usize;
    let words = total.div_ceil(size_of::<usize>());
    let mut buffer = vec![0usize; words];
    let rename = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `buffer` is pointer-aligned and large enough for the fixed
    // header plus the name, which is copied into FileName below.
    unsafe {
        (*rename).Anonymous.ReplaceIfExists = replace;
        (*rename).RootDirectory = target.as_raw_handle();
        (*rename).FileNameLength = bytes as u32;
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
        Err(status_error(status))
    }
}

fn mark_delete(file: &File) -> io::Result<()> {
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
    Err(io::Error::last_os_error())
}

fn list_file_names(directory: &File) -> io::Result<Vec<OsString>> {
    // One entry at a time, from the checked handle (never a path lookup). The
    // buffer is aligned for FILE_DIRECTORY_INFORMATION and fits any single
    // name on a Windows disk.
    let mut names = Vec::new();
    let mut buffer = [0u64; 128];
    let mut restart = true;
    loop {
        let mut iosb = IO_STATUS_BLOCK::default();
        // SAFETY: the synchronous directory handle and writable buffers
        // remain valid until the call returns.
        let status = unsafe {
            NtQueryDirectoryFile(
                directory.as_raw_handle(),
                null_mut(),
                None,
                null(),
                &mut iosb,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                FileDirectoryInformation,
                true,
                null(),
                restart,
            )
        };
        match status {
            STATUS_NO_MORE_FILES | STATUS_NO_SUCH_FILE => return Ok(names),
            STATUS_SUCCESS => restart = false,
            _ => return Err(status_error(status)),
        }
        const NAME_OFFSET: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileName);
        if !(NAME_OFFSET..=size_of_val(&buffer)).contains(&iosb.Information) {
            return Err(io::Error::other(
                "directory enumeration returned an invalid entry size",
            ));
        }
        // SAFETY: the aligned, zero-initialized buffer is large enough for the
        // fixed header, which contains only integers and a WCHAR.
        let entry = unsafe { &*buffer.as_ptr().cast::<FILE_DIRECTORY_INFORMATION>() };
        let bytes = entry.FileNameLength as usize;
        if !bytes.is_multiple_of(2) || bytes > iosb.Information - NAME_OFFSET {
            return Err(io::Error::other(
                "directory enumeration returned an invalid name",
            ));
        }
        // SAFETY: NAME_OFFSET is WCHAR-aligned and the returned size was
        // checked against the initialized buffer above.
        let units = unsafe {
            std::slice::from_raw_parts(
                buffer.as_ptr().cast::<u8>().add(NAME_OFFSET).cast::<u16>(),
                bytes / 2,
            )
        };
        let name = OsString::from_wide(units);
        if name != OsStr::new(".") && name != OsStr::new("..") {
            names.push(name);
        }
    }
}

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
struct UserSid {
    buffer: Box<[usize; 32]>,
}

impl UserSid {
    fn sid(&self) -> PSID {
        // SAFETY: `buffer` is a stable heap allocation, pointer-aligned and
        // filled by GetTokenInformation(TokenUser) before construction.
        unsafe { (*self.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

fn current_user_sid() -> io::Result<UserSid> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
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
    let error = (queried == 0).then(io::Error::last_os_error);
    unsafe {
        CloseHandle(token);
    }
    if let Some(error) = error {
        return Err(error);
    }
    Ok(UserSid { buffer })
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

/// `NT SERVICE\TrustedInstaller`, the owner Windows setup assigns to system
/// directories. It has the same system-level authority as SYSTEM and
/// Administrators, so an existing ancestor owned by it is not a foreign user.
fn is_trusted_installer_sid(sid: PSID) -> bool {
    const TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    let text: Vec<u16> = TRUSTED_INSTALLER.encode_utf16().chain([0]).collect();
    let mut trusted = null_mut();
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut trusted) } == 0 || trusted.is_null() {
        return false;
    }
    let trusted = Local(trusted.cast());
    unsafe { EqualSid(sid, trusted.0) != 0 }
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
        || is_trusted_installer_sid(sid)
}

fn is_privileged_owner(owner: PSID) -> bool {
    [WinBuiltinAdministratorsSid, WinLocalSystemSid]
        .into_iter()
        .any(|kind| matches_well_known_sid(owner, kind))
        || is_trusted_installer_sid(owner)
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

fn is_owner_controlled(security: &SecurityInfo, user: &UserSid) -> bool {
    let owner_ok = owner_is_current(security.owner, user) || is_privileged_owner(security.owner);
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
        if allowed.Mask & WRITE_ACCESS_MASK == 0 {
            continue;
        }
        let sid = ace_sid(ace);
        if unsafe { EqualSid(sid, user.sid()) } == 0 && !is_privileged(sid) {
            return false;
        }
    }
    true
}

fn verify_handle_security(file: &File, private: bool) -> io::Result<()> {
    check_directory(file)?;
    require_supported_filesystem(file)?;
    let user = current_user_sid()?;
    let Some(security) = security_info(file) else {
        return Err(invalid("updater storage security could not be read"));
    };
    let ok = if private {
        is_owner_only(&security, &user)
    } else {
        is_owner_controlled(&security, &user)
    };
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "updater storage is not owned and protected for this user",
        ))
    }
}

fn private_descriptor(user: &UserSid, inheritable: bool) -> io::Result<Local> {
    let mut sid_string = null_mut();
    if unsafe { ConvertSidToStringSidW(user.sid(), &mut sid_string) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _sid_string = Local(sid_string.cast());
    let len = (0..)
        .find(|&index| unsafe { *sid_string.add(index) } == 0)
        .ok_or_else(|| io::Error::other("user SID text is not terminated"))?;
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_string, len) });
    // A private directory hands the same owner-only full-control ACE to
    // children created without an explicit descriptor.
    let flags = if inheritable { "OICI" } else { "" };
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;{flags};FA;;;{sid})")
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
        return Err(io::Error::last_os_error());
    }
    Ok(descriptor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_directory_flush_statuses_are_never_success() {
        use windows_sys::Win32::Foundation::{STATUS_INVALID_DEVICE_REQUEST, STATUS_NOT_SUPPORTED};

        assert!(flush_status_succeeded(STATUS_SUCCESS, STATUS_SUCCESS));
        assert!(!flush_status_succeeded(
            STATUS_INVALID_DEVICE_REQUEST,
            STATUS_SUCCESS
        ));
        assert!(!flush_status_succeeded(
            STATUS_SUCCESS,
            STATUS_INVALID_DEVICE_REQUEST
        ));
        assert!(!flush_status_succeeded(
            STATUS_NOT_SUPPORTED,
            STATUS_SUCCESS
        ));
        assert!(!flush_status_succeeded(
            STATUS_SUCCESS,
            STATUS_NOT_SUPPORTED
        ));
    }

    #[test]
    fn scoped_paths_require_a_local_drive_and_normal_components() {
        assert!(disk_path(Path::new(r"\\server\share\dir")).is_none());
        assert!(disk_path(Path::new(r"\\?\UNC\server\share")).is_none());
        assert!(disk_path(Path::new(r"\\.\C:\dir")).is_none());
        assert!(disk_path(Path::new(r"C:dir")).is_none());
        assert!(disk_path(Path::new(r"\dir")).is_none());
        assert!(disk_path(Path::new(r"C:\dir\..\other")).is_none());
        assert!(disk_path(Path::new(r"C:\dir\file.")).is_none());
        assert_eq!(
            disk_path(Path::new(r"C:\Work\Alloto\stage")),
            Some((b'C', PathBuf::from(r"Work\Alloto\stage")))
        );
        assert!(component(OsStr::new("state.json")).is_ok());
        assert!(component(OsStr::new(".install-trial.lock")).is_ok());
        for bad in [
            "",
            ".",
            "..",
            r"a\b",
            "a/b",
            "a:b",
            "trailing.",
            "trailing ",
        ] {
            assert!(component(OsStr::new(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn windows_scoped_storage_fails_closed_without_proven_directory_durability() {
        let parent = std::env::temp_dir().join(format!(
            "alloto-updater-windows-scoped-{}-{}",
            std::process::id(),
            NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&parent).expect("create temporary parent");
        let parent = std::fs::canonicalize(&parent).expect("canonicalize temporary parent");
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(parent.clone());

        let root = ScopedDir::open(&parent).expect("open temporary parent on pinned NTFS");
        let error = root
            .create_child(OsStr::new("trial"))
            .expect_err("child creation must fail closed without proven directory durability");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error:?}");
        assert!(!parent.join("trial").exists());

        let error = root
            .write_atomic(OsStr::new("state.json"), b"{}")
            .expect_err("atomic writes must fail closed without proven directory durability");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error:?}");
        assert!(!parent.join("state.json").exists());

        let error = root
            .open_regular(OsStr::new(".lock"), true)
            .expect_err("lock-file creation must fail closed without proven durability");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error:?}");
        assert!(!parent.join(".lock").exists());

        let private_path = parent.join("private");
        let error = ScopedDir::open_private(&private_path, PrivateRoot::Fresh)
            .expect_err("private root creation must fail closed without proven durability");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error:?}");
        assert!(!private_path.exists());
    }
}
