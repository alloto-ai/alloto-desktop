//! Deterministic cross-process locking for setup mutations.
//!
//! Alloto uses OS advisory locks on private lock files under its state
//! directory. Every mutation first takes the single global setup lock and then
//! one lock per target path, sorted by a stable digest to avoid lock-order
//! deadlocks. A credential manager or another Alloto process that takes the
//! same lock cannot interleave a write.

use std::collections::BTreeSet;
use std::fs::File;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use super::types::{ErrorCode, Issue};

pub struct FileLock {
    file: File,
}

impl FileLock {
    pub fn try_acquire(path: &Path) -> Result<Self, Issue> {
        super::paths::ensure_safe_path(&[path.to_owned()], path)?;
        #[cfg(windows)]
        let file = super::fsops::open_private_lock_file(path)?;
        #[cfg(not(windows))]
        let file = {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|error| Issue::io(parent, &error))?;
            }
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
                .map_err(|error| Issue::io(path, &error))?
        };
        try_lock(&file).map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                Issue::new(
                    ErrorCode::FileBusy,
                    "Another Alloto or client operation is using this path.",
                )
                .at_path(path.display().to_string())
            } else {
                Issue::io(path, &error)
            }
        })?;
        Ok(Self { file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        unlock(&self.file);
    }
}

#[cfg(unix)]
fn try_lock(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn unlock(file: &File) {
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(windows)]
fn try_lock(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        } else {
            Err(error)
        }
    }
}

#[cfg(windows)]
fn unlock(file: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    unsafe {
        UnlockFileEx(file.as_raw_handle() as _, 0, 1, 0, &mut overlapped);
    }
}

/// One held setup transaction. The global lock is acquired first; path locks
/// can be added after lookup but before any read that informs planning. The
/// global lock is exclusive, so adding paths later cannot deadlock against
/// another Alloto process.
pub struct SetupLock {
    lock_dir: PathBuf,
    _global: FileLock,
    path_locks: Vec<FileLock>,
    locked: BTreeSet<String>,
}

impl SetupLock {
    pub fn acquire(
        state_root: &Path,
        paths: impl IntoIterator<Item = PathBuf>,
    ) -> Result<Self, Issue> {
        let lock_dir = state_root.join("locks");
        super::paths::ensure_safe_path(&[state_root.to_owned()], &lock_dir)?;
        // Create a missing state/locks chain owner-only. Windows cannot prove
        // an inherited ACL private, and the lock file must not be opened before
        // the directory that holds it has passed that proof.
        super::fsops::ensure_private_dirs(&lock_dir)?;
        let global = FileLock::try_acquire(&lock_dir.join("setup.lock"))?;
        let mut lock = Self {
            lock_dir,
            _global: global,
            path_locks: Vec::new(),
            locked: BTreeSet::new(),
        };
        lock.add_paths(paths)?;
        Ok(lock)
    }

    pub fn add_paths(&mut self, paths: impl IntoIterator<Item = PathBuf>) -> Result<(), Issue> {
        let mut keys: Vec<_> = paths
            .into_iter()
            .map(|path| (digest_path(&path), path))
            .collect();
        keys.sort_by(|left, right| left.0.cmp(&right.0));
        for (digest, _path) in keys {
            if !self.locked.insert(digest.clone()) {
                continue;
            }
            self.path_locks.push(FileLock::try_acquire(
                &self.lock_dir.join(format!("path-{digest}.lock")),
            )?);
        }
        Ok(())
    }
}

fn digest_path(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(path.as_os_str().to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_lock_file_is_private_and_exclusive() {
        let dir = super::super::execute::test_tempdir();
        let path = dir.path().join("locks").join("setup.lock");
        let first = FileLock::try_acquire(&path).unwrap();
        let error = match FileLock::try_acquire(&path) {
            Ok(_) => panic!("a second lock must not be acquired"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::FileBusy);
        drop(first);
        FileLock::try_acquire(&path).unwrap();
    }
}
