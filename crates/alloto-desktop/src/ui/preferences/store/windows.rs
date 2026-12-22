//! Windows file checks for the durable preferences record.
//!
//! The record lives in the current user's `LocalAppData` profile. Windows does
//! not expose Unix ownership and mode bits, so this module rejects reparse
//! points (symlinks and junctions) and non-regular files instead. Access is
//! bounded by the current-user profile ACLs that the new file inherits; this
//! module does not add a separate ACL and does not claim app-bound isolation.
//!
//! Files and directories are opened with `FILE_FLAG_OPEN_REPARSE_POINT` where
//! the store must prove the object itself is not a reparse point, rather than
//! silently following it. Directories use `FILE_FLAG_BACKUP_SEMANTICS` so the
//! final parent can be held open while the lock and temporary file are used.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
};

use super::StoreError;

pub(super) fn open_file_read(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn open_lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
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
