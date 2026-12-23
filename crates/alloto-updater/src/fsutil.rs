//! Scoped updater storage. Paths are resolved component by component; after
//! opening a directory, only single-component names are used relative to it.

use std::{
    fs::File,
    io::{self, Read as _},
    path::Path,
};

pub(crate) fn parent_directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Return up to one byte over the limit so the caller can detect overflow.
pub(crate) fn read_bounded(file: &File, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(not(windows))]
pub(crate) use platform::ScopedDir;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::ScopedDir;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrivateRoot {
    Existing,
    CreateMissing,
    Fresh,
}

#[cfg(target_os = "macos")]
mod macos;

/// Whether durable updater writes are supported on this host.
///
/// Unix scoped storage supports them. Windows scoped storage implements the
/// handle-relative write path but gates durable writes fail-closed until
/// non-elevated directory-entry durability has a hosted native proof. Other
/// hosts do not implement scoped storage at all.
pub(crate) fn ensure_durable_state_writes_supported() -> io::Result<()> {
    #[cfg(unix)]
    {
        Ok(())
    }
    #[cfg(windows)]
    {
        windows::ensure_directory_durability_supported()
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "durable updater storage is unavailable on this host",
        ))
    }
}

/// Whether this build can prove durable Windows directory-entry writes.
/// Always `false` until the separate hosted native durability proof exists.
pub(crate) const fn directory_durability_proven() -> bool {
    #[cfg(windows)]
    {
        windows::directory_durability_proven()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
impl ScopedDir {
    pub(crate) fn open_private(_: &Path, _: PrivateRoot) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn verify_private(&self, _: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(unix)]
mod platform {
    use std::{
        ffi::OsStr,
        fs::File,
        io::{self, Write as _},
        os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _},
        path::{Component, Path},
        sync::atomic::{AtomicU64, Ordering},
    };

    use rustix::{
        fs::{self, AtFlags, Dir, FileType, Mode, OFlags},
        io::Errno,
    };

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW);
    const LEAF: OFlags = OFlags::CLOEXEC
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK);
    static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

    #[derive(Debug)]
    pub(crate) struct ScopedDir(File);

    impl ScopedDir {
        pub(crate) fn open(absolute: &Path) -> io::Result<Self> {
            let mut components = absolute.components();
            if components.next() != Some(Component::RootDir) {
                return Err(invalid("scoped storage requires an absolute path"));
            }
            let mut dir = Self(fs::open("/", DIR, Mode::empty())?.into());
            for component in components {
                match component {
                    Component::Normal(name) => dir = dir.child(name)?,
                    _ => return Err(invalid("scoped storage refuses parent traversal")),
                }
            }
            Ok(dir)
        }

        pub(crate) fn child(&self, name: &OsStr) -> io::Result<Self> {
            let fd = fs::openat(&self.0, component(name)?, DIR, Mode::empty()).map_err(scope)?;
            Ok(Self(fd.into()))
        }

        pub(crate) fn create_child(&self, name: &OsStr) -> io::Result<Self> {
            fs::mkdirat(&self.0, component(name)?, Mode::RWXU)?;
            self.child(name)
        }

        pub(crate) fn same_directory(&self, other: &Self) -> io::Result<bool> {
            let left = self.0.metadata()?;
            let right = other.0.metadata()?;
            Ok((left.dev(), left.ino()) == (right.dev(), right.ino()))
        }

        pub(crate) fn file(&self) -> &File {
            &self.0
        }

        pub(crate) fn sync(&self) -> io::Result<()> {
            self.0.sync_all()
        }

        pub(crate) fn open_regular(&self, name: &OsStr, lock: bool) -> io::Result<File> {
            self.check_regular_or_missing(name)?;
            let name = component(name)?;
            let access = if lock { OFlags::RDWR } else { OFlags::RDONLY };
            let open = || fs::openat(&self.0, name, LEAF | access, Mode::empty());
            let fd = match open() {
                Err(Errno::NOENT) if lock => match fs::openat(
                    &self.0,
                    name,
                    LEAF | access | OFlags::CREATE | OFlags::EXCL,
                    Mode::RUSR | Mode::WUSR,
                ) {
                    Err(Errno::EXIST) => open(),
                    result => result,
                },
                result => result,
            }
            .map_err(scope)?;
            let file = File::from(fd);
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.nlink() > 1 || (lock && metadata.nlink() == 0) {
                return Err(invalid("not a plain, singly linked file"));
            }
            Ok(file)
        }

        /// Open an existing regular file for the staged-payload durability
        /// proof. Unix can flush a read-only descriptor, so this is the same
        /// read-only open as [`Self::open_regular`].
        pub(crate) fn open_regular_writable(&self, name: &OsStr) -> io::Result<File> {
            self.open_regular(name, false)
        }

        pub(crate) fn check_regular_or_missing(&self, name: &OsStr) -> io::Result<()> {
            match fs::statat(&self.0, component(name)?, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat)
                    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                        && stat.st_nlink == 1 =>
                {
                    Ok(())
                }
                Err(Errno::NOENT) => Ok(()),
                Err(error) => Err(error.into()),
                Ok(_) => Err(invalid("not a plain, singly linked file")),
            }
        }

        pub(crate) fn write_atomic(&self, name: &OsStr, contents: &[u8]) -> io::Result<()> {
            let name = component(name)?;
            for _ in 0..8 {
                let temporary = format!(
                    ".alloto-{}-{}.tmp",
                    std::process::id(),
                    NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
                );
                let fd = match fs::openat(
                    &self.0,
                    temporary.as_str(),
                    LEAF | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                    Mode::RUSR | Mode::WUSR,
                ) {
                    Ok(fd) => fd,
                    Err(Errno::EXIST) => continue,
                    Err(error) => return Err(error.into()),
                };
                let mut file = File::from(fd);
                let written = (|| -> io::Result<()> {
                    file.write_all(contents)?;
                    file.sync_all()?;
                    fs::renameat(&self.0, temporary.as_str(), &self.0, name)?;
                    Ok(())
                })();
                if written.is_err() {
                    let _ = fs::unlinkat(&self.0, temporary.as_str(), AtFlags::empty());
                }
                written?;
                #[cfg(test)]
                super::fault::after_rename(name)?;
                return self.sync();
            }
            Err(io::Error::other("could not create a unique temporary file"))
        }

        /// Nonrecursive cleanup: refuse unexpected entries instead of descending
        /// into anything beneath the version directory.
        pub(crate) fn remove_payload_directory(&self, name: &OsStr) -> io::Result<()> {
            let directory = match self.child(name) {
                Ok(directory) => directory,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            let mut files = Vec::new();
            for entry in Dir::read_from(&directory.0)? {
                let entry = entry?;
                let leaf = OsStr::from_bytes(entry.file_name().to_bytes());
                if leaf != "." && leaf != ".." {
                    directory.check_regular_or_missing(leaf)?;
                    files.push(leaf.to_os_string());
                }
            }
            for file in files {
                // Unlink the entry itself; even a concurrent link is not followed.
                fs::unlinkat(&directory.0, file.as_os_str(), AtFlags::empty())?;
            }
            directory.sync()?;
            if !directory.same_directory(&self.child(name)?)? {
                return Err(invalid("payload directory changed during cleanup"));
            }
            fs::unlinkat(&self.0, component(name)?, AtFlags::REMOVEDIR).map_err(scope)?;
            self.sync()
        }
    }

    fn component(name: &OsStr) -> io::Result<&OsStr> {
        match Path::new(name).components().next() {
            Some(Component::Normal(single)) if name == single => Ok(name),
            _ => Err(invalid("expected a single scoped path component")),
        }
    }

    pub(super) fn invalid(reason: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, reason)
    }

    fn scope(error: Errno) -> io::Error {
        match error {
            Errno::LOOP | Errno::NOTDIR => invalid("symlink or unexpected path type"),
            _ => error.into(),
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use std::{ffi::OsStr, fs::File, io, path::Path};

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "descriptor-relative scoped storage is unavailable on this host",
        ))
    }

    #[derive(Debug)]
    pub(crate) struct ScopedDir(File);

    impl ScopedDir {
        pub(crate) fn open(_: &Path) -> io::Result<Self> {
            unsupported()
        }
        pub(crate) fn child(&self, _: &OsStr) -> io::Result<Self> {
            unsupported()
        }
        pub(crate) fn create_child(&self, _: &OsStr) -> io::Result<Self> {
            unsupported()
        }
        pub(crate) fn same_directory(&self, _: &Self) -> io::Result<bool> {
            unsupported()
        }
        pub(crate) fn file(&self) -> &File {
            &self.0
        }
        pub(crate) fn sync(&self) -> io::Result<()> {
            unsupported()
        }
        pub(crate) fn open_regular(&self, _: &OsStr, _: bool) -> io::Result<File> {
            unsupported()
        }
        pub(crate) fn check_regular_or_missing(&self, _: &OsStr) -> io::Result<()> {
            unsupported()
        }
        pub(crate) fn write_atomic(&self, _: &OsStr, _: &[u8]) -> io::Result<()> {
            unsupported()
        }
        pub(crate) fn remove_payload_directory(&self, _: &OsStr) -> io::Result<()> {
            unsupported()
        }
    }
}

#[cfg(all(test, unix))]
pub(crate) mod fault {
    use std::{cell::Cell, ffi::OsStr, io};

    thread_local! {
        pub(crate) static FAIL_SYNC_AFTER_RENAME: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    pub(super) fn after_rename(name: &OsStr) -> io::Result<()> {
        FAIL_SYNC_AFTER_RENAME.with(|fault| {
            if fault.get().is_some_and(|target| name == target) {
                fault.set(None);
                return Err(io::Error::other(
                    "synthetic directory sync failure after rename",
                ));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_file_name_uses_the_current_directory() {
        assert_eq!(parent_directory(Path::new("state.json")), Path::new("."));
        assert_eq!(parent_directory(Path::new("./state.json")), Path::new("."));
    }
}
