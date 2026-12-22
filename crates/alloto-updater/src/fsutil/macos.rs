//! Descriptor checks for private product updater storage on Darwin.

use std::{
    ffi::{CStr, c_void},
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd as _, RawFd},
        unix::{ffi::OsStrExt as _, fs::MetadataExt as _},
    },
    path::{Path, PathBuf},
    ptr,
};

use super::{PrivateRoot, ScopedDir, platform::invalid};

impl ScopedDir {
    pub(crate) fn open_private(expected: &Path, mode: PrivateRoot) -> io::Result<Self> {
        let relative = expected.as_os_str().as_bytes().strip_prefix(b"/");
        let names = relative
            .ok_or_else(|| invalid("private storage requires an absolute path"))?
            .split(|&byte| byte == b'/');
        // Validate the entire spelling before creating any missing component.
        if names
            .clone()
            .any(|name| matches!(name, b"" | b"." | b"..") || name.contains(&0))
        {
            return Err(invalid("private storage requires a canonical path"));
        }
        let mut path = PathBuf::from("/");
        let mut directory = Self::open(&path)?;
        directory.verify_directory(&path, false)?;
        let mut names = names.peekable();
        while let Some(name) = names.next() {
            let name = std::ffi::OsStr::from_bytes(name);
            let last = names.peek().is_none();
            path.push(name);
            directory = if last && mode == PrivateRoot::Fresh {
                directory.create_child(name)?
            } else {
                match directory.child(name) {
                    Err(error)
                        if error.kind() == io::ErrorKind::NotFound
                            && mode == PrivateRoot::CreateMissing =>
                    {
                        match directory.create_child(name) {
                            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                                directory.child(name)?
                            }
                            result => result?,
                        }
                    }
                    result => result?,
                }
            };
            directory.verify_directory(&path, last)?;
        }
        Ok(directory)
    }

    pub(crate) fn verify_private(&self, expected: &Path) -> io::Result<()> {
        self.verify_directory(expected, true)
    }

    fn verify_directory(&self, expected: &Path, private: bool) -> io::Result<()> {
        let file = self.file();
        let metadata = file.metadata()?;
        let fd = file.as_raw_fd();
        // SAFETY: geteuid has no preconditions, and fd is live throughout.
        let user = unsafe { libc::geteuid() };
        let mode = metadata.mode() & 0o7777;
        let safe_mode = if private {
            mode == 0o700
        } else {
            mode & 0o022 == 0
        };
        let safe_owner = metadata.uid() == user || !private && metadata.uid() == 0;
        if !metadata.is_dir()
            || !safe_mode
            || !safe_owner
            || !ownership_enforced(fd)
            || !has_no_acl_grants(fd)
            || !path_is_exact(fd, expected)
        {
            return Err(invalid(
                "updater storage is not at a safe, canonical directory",
            ));
        }
        Ok(())
    }
}

fn ownership_enforced(fd: RawFd) -> bool {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes stat on success; fd is a live descriptor.
    unsafe {
        libc::fstatfs(fd, stat.as_mut_ptr()) == 0
            && stat.assume_init().f_flags & (libc::MNT_LOCAL | libc::MNT_IGNORE_OWNERSHIP) as u32
                == libc::MNT_LOCAL as u32
    }
}

fn path_is_exact(fd: RawFd, expected: &Path) -> bool {
    let mut path = [0u8; libc::MAXPATHLEN as usize];
    // SAFETY: F_GETPATH takes a writable MAXPATHLEN-byte buffer and fd is live.
    if unsafe { libc::fcntl(fd, libc::F_GETPATH, path.as_mut_ptr()) } != 0 {
        return false;
    }
    CStr::from_bytes_until_nul(&path)
        .is_ok_and(|path| path.to_bytes() == expected.as_os_str().as_bytes())
}

const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
const ACL_EXTENDED_DENY: libc::c_int = 2;
const ACL_FIRST_ENTRY: libc::c_int = 0;
const ACL_NEXT_ENTRY: libc::c_int = -1;

unsafe extern "C" {
    fn acl_get_fd_np(fd: RawFd, kind: libc::c_int) -> *mut c_void;
    fn acl_valid(acl: *mut c_void) -> libc::c_int;
    fn acl_get_entry(acl: *mut c_void, index: libc::c_int, entry: *mut *mut c_void) -> libc::c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut libc::c_int) -> libc::c_int;
    fn acl_free(acl: *mut c_void) -> libc::c_int;
}

fn has_no_acl_grants(fd: RawFd) -> bool {
    // As in the platform preferences check, a deny-only ACL grants no access.
    // SAFETY: fd is live, the returned ACL is owned, and entries borrow it.
    unsafe {
        let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
        if acl.is_null() {
            return io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
        }
        let mut valid = acl_valid(acl) == 0;
        let mut index = ACL_FIRST_ENTRY;
        while valid {
            let mut entry = ptr::null_mut();
            if acl_get_entry(acl, index, &mut entry) != 0 {
                valid = io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
                break;
            }
            let mut tag = 0;
            valid = acl_get_tag_type(entry, &mut tag) == 0 && tag == ACL_EXTENDED_DENY;
            index = ACL_NEXT_ENTRY;
        }
        acl_free(acl);
        valid
    }
}
