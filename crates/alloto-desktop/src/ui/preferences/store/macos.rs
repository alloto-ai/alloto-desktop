//! Darwin checks that cannot be inferred from Unix mode bits alone.

use std::ffi::{c_int, c_void};
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::ptr;

use super::StoreError;

const O_NONBLOCK: c_int = 0x0000_0004;
const O_NOFOLLOW: c_int = 0x0000_0100;
const O_DIRECTORY: c_int = 0x0010_0000;
const MNT_LOCAL: u32 = 0x0000_1000;
const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;
const ACL_TYPE_EXTENDED: c_int = 0x100;
const ACL_EXTENDED_DENY: u32 = 2;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ENOENT: i32 = 2;
const EINVAL: i32 = 22;

// Darwin's inode64 statfs layout (sys/mount.h). Windows and other Unix
// layouts must not be used here.
#[repr(C)]
struct StatFs {
    block_size: u32,
    io_size: i32,
    blocks: [u64; 5],
    fs_id: [i32; 2],
    owner: u32,
    fs_type: u32,
    flags: u32,
    fs_subtype: u32,
    fs_type_name: [u8; 16],
    mount_on: [u8; 1024],
    mount_from: [u8; 1024],
    flags_ext: u32,
    reserved: [u32; 7],
}

unsafe extern "C" {
    #[cfg_attr(target_arch = "x86_64", link_name = "fstatfs$INODE64")]
    fn fstatfs(fd: c_int, result: *mut StatFs) -> c_int;
    fn geteuid() -> u32;
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_valid(acl: *mut c_void) -> c_int;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut u32) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

pub(super) fn file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    options
}

pub(super) fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_DIRECTORY)
        .open(path)
}

pub(super) fn check_directory(file: &File, immediate: bool, write: bool) -> Result<(), StoreError> {
    let metadata = file.metadata().map_err(|_| StoreError::WriteFailed)?;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let owner = metadata.uid() == unsafe { geteuid() };
    if !metadata.is_dir()
        || !(owner || !immediate && metadata.uid() == 0)
        || metadata.mode() & 0o022 != 0
        || (write && immediate && metadata.mode() & 0o300 != 0o300)
        || !local_apfs(file)
        || !has_no_acl_grants(file)
    {
        return Err(StoreError::WriteFailed);
    }
    Ok(())
}

pub(super) fn check_file(file: &File, private: bool) -> Result<Metadata, StoreError> {
    let metadata = file.metadata().map_err(|_| StoreError::WriteFailed)?;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    if !metadata.is_file()
        || metadata.uid() != unsafe { geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
        || (private && metadata.mode() & 0o777 != 0o600)
        || !has_no_acl_grants(file)
    {
        return Err(StoreError::WriteFailed);
    }
    Ok(metadata)
}

fn local_apfs(file: &File) -> bool {
    let mut stat = MaybeUninit::<StatFs>::zeroed();
    // SAFETY: file owns a live descriptor and stat has the Darwin statfs
    // layout, space and alignment required by fstatfs.
    if unsafe { fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: fstatfs succeeded and the backing buffer was zero-initialized.
    let stat = unsafe { stat.assume_init() };
    stat.flags & (MNT_LOCAL | MNT_IGNORE_OWNERSHIP) == MNT_LOCAL
        && stat.fs_type_name.starts_with(b"apfs\0")
}

fn has_no_acl_grants(file: &File) -> bool {
    // SAFETY: file owns a live descriptor; ACL_TYPE_EXTENDED is Darwin's ACL
    // type. A non-null result is owned and freed exactly once below.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        return io::Error::last_os_error().raw_os_error() == Some(ENOENT);
    }
    // SAFETY: acl is live throughout traversal. Successful entries borrow from
    // it and are only read before it is freed. Failure never accesses entry.
    unsafe {
        let mut valid = acl_valid(acl) == 0;
        let mut index = ACL_FIRST_ENTRY;
        while valid {
            let mut entry = ptr::null_mut();
            if acl_get_entry(acl, index, &mut entry) != 0 {
                // On Darwin EINVAL denotes the end of a validated ACL.
                valid = io::Error::last_os_error().raw_os_error() == Some(EINVAL);
                break;
            }
            let mut tag = 0;
            // Deny-only ACLs (e.g. the default home ACL) cannot grant access.
            valid = acl_get_tag_type(entry, &mut tag) == 0 && tag == ACL_EXTENDED_DENY;
            index = ACL_NEXT_ENTRY;
        }
        acl_free(acl);
        valid
    }
}
