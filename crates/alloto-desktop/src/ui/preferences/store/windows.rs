//! Windows file checks for the durable preferences record.
//!
//! The record lives in the current user's `LocalAppData` profile. Windows does
//! not expose Unix ownership and mode bits, so this module rejects reparse
//! points (symlinks and junctions) and non-regular files instead. Access is
//! bounded by the current-user profile ACLs that the new file inherits; this
//! module does not add a separate ACL and does not claim app-bound isolation.
//!
//! Every directory in the checked chain is opened with
//! `FILE_FLAG_OPEN_REPARSE_POINT` (so the object itself is inspected rather
//! than followed), validated from the handle, and held with sharing that omits
//! `FILE_SHARE_DELETE`. The handles are retained for the whole store
//! operation, so no checked level can be renamed or swapped for a reparse point
//! during a read or write. The fixed lock file is opened the same way, so it
//! cannot be replaced while held.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_ALWAYS, OPEN_EXISTING,
};

use super::StoreError;

pub(super) fn open_file_read(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Open the fixed lock, creating it only when it does not exist.
///
/// Sharing deliberately omits `FILE_SHARE_DELETE`: once this handle exists the
/// lock cannot be renamed or replaced by another process while it is held. The
/// final component is opened as a reparse point rather than followed; the
/// caller rejects it if it is one.
pub(super) fn open_lock_file(path: &Path) -> io::Result<File> {
    create_file(
        path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
    )
}

/// Open one directory in the preferences chain without following a reparse
/// point, denying delete/rename for as long as the handle is retained.
pub(super) fn open_pinned_directory(path: &Path) -> io::Result<File> {
    create_file(
        path,
        // Attribute-only opens do not participate in Windows share checks.
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
}

fn create_file(
    path: &Path,
    access: u32,
    share: u32,
    disposition: u32,
    flags_and_attributes: u32,
) -> io::Result<File> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call;
    // the optional security attributes and template are null for this
    // synchronous open.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            std::ptr::null(),
            disposition,
            flags_and_attributes,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful `CreateFileW` transfers a newly owned handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn check_directory(file: &File) -> Result<Metadata, StoreError> {
    let metadata = file.metadata().map_err(|_| StoreError::WriteFailed)?;
    if !metadata.is_dir() || is_reparse_point(&metadata) {
        return Err(StoreError::WriteFailed);
    }
    Ok(metadata)
}

pub(super) fn check_file(file: &File) -> Result<Metadata, StoreError> {
    let metadata = file.metadata().map_err(|_| StoreError::WriteFailed)?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(StoreError::WriteFailed);
    }
    Ok(metadata)
}

pub(super) fn is_reparse_point(metadata: &Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}
