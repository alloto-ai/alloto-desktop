use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fd::OwnedFd;
use rustix::fs::{self, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::super::{EvidenceError, ExecutableKind};

pub(in crate::install) struct Directory {
    fd: OwnedFd,
    path: PathBuf,
    #[cfg(target_os = "macos")]
    mounts: std::sync::Arc<mounts::Mounts>,
}

impl Directory {
    pub(in crate::install) fn open(path: &Path) -> Result<Option<Self>, EvidenceError> {
        let Ok(relative) = path.strip_prefix("/") else {
            return Ok(None);
        };
        if !normal_components(relative) {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        if !local_linux_root(
            &std::fs::read_to_string("/proc/self/mountinfo")
                .map_err(|error| EvidenceError::from_io(&error))?,
        ) {
            return Err(EvidenceError::Unavailable);
        }
        #[cfg(target_os = "macos")]
        let mounts = std::sync::Arc::new(mounts::Mounts::new()?);
        let root = Self {
            fd: fs::open("/", dir_flags(), Mode::empty()).map_err(evidence_error)?,
            path: PathBuf::from("/"),
            #[cfg(target_os = "macos")]
            mounts,
        };
        if relative.as_os_str().is_empty() {
            return Ok(Some(root));
        }
        root.below(relative)
    }

    pub(in crate::install) fn below(
        &self,
        relative: impl AsRef<Path>,
    ) -> Result<Option<Self>, EvidenceError> {
        let relative = relative.as_ref();
        if !normal_components(relative) {
            return Ok(None);
        }
        let mut directory = None;
        for component in relative.components() {
            let parent = directory.as_ref().unwrap_or(self);
            let Some(child) = parent.child(component.as_os_str())? else {
                return Ok(None);
            };
            directory = Some(child);
        }
        Ok(directory)
    }

    fn child(&self, name: &OsStr) -> Result<Option<Self>, EvidenceError> {
        if !self.allowed_child(name)? {
            return Ok(None);
        }
        Ok(
            optional(open_child(&self.fd, name, dir_flags()))?.map(|fd| Self {
                fd,
                path: self.path.join(name),
                #[cfg(target_os = "macos")]
                mounts: self.mounts.clone(),
            }),
        )
    }

    pub(in crate::install) fn real_dir_names(&self) -> Result<Vec<String>, EvidenceError> {
        let mut names = Vec::new();
        for entry in Dir::read_from(&self.fd).map_err(evidence_error)? {
            let entry = entry.map_err(evidence_error)?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if matches!(name, "." | "..") {
                continue;
            }
            if self
                .stat(OsStr::new(name))?
                .is_some_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory)
            {
                names.push(name.to_owned());
            }
        }
        Ok(names)
    }

    fn stat(&self, name: &OsStr) -> Result<Option<Stat>, EvidenceError> {
        if !self.allowed_child(name)? {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        let stat = open_child(
            &self.fd,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        )
        .and_then(fs::fstat);
        #[cfg(not(target_os = "linux"))]
        let stat = fs::statat(&self.fd, name, fs::AtFlags::SYMLINK_NOFOLLOW);
        optional(stat)
    }

    pub(in crate::install) fn command(
        &self,
        name: &OsStr,
        kind: ExecutableKind,
        trusted: Option<&Path>,
    ) -> Result<bool, EvidenceError> {
        let Some(stat) = self.stat(name)? else {
            return Ok(false);
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => Ok(matches!(
                kind,
                ExecutableKind::WindowsSuffix | ExecutableKind::AnyFile
            ) || stat.st_mode & 0o111 != 0),
            FileType::Symlink if kind == ExecutableKind::UnixMode => {
                let Some(trusted) = trusted else {
                    return Ok(false);
                };
                self.launcher_target(name, trusted)
            }
            _ => Ok(false),
        }
    }

    fn launcher_target(&self, name: &OsStr, trusted: &Path) -> Result<bool, EvidenceError> {
        let mut next: Option<(Self, OsString)> = None;
        for _ in 0..8 {
            let (dir, name) = next
                .as_ref()
                .map_or((self, name), |(dir, name)| (dir, name.as_os_str()));
            let Some(link) = dir.read_launcher_link(name)? else {
                return Ok(false);
            };
            let Some(target) = link_target(
                trusted,
                &dir.path,
                Path::new(OsStr::from_bytes(link.to_bytes())),
            ) else {
                return Ok(false);
            };
            let Some((parent, name)) = target.parent().zip(target.file_name()) else {
                return Ok(false);
            };
            let Some(parent) = Self::open(parent)? else {
                return Ok(false);
            };
            let Some(stat) = parent.stat(name)? else {
                return Ok(false);
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => return Ok(stat.st_mode & 0o111 != 0),
                FileType::Symlink => next = Some((parent, name.to_owned())),
                _ => return Ok(false),
            }
        }
        Ok(false)
    }

    fn read_launcher_link(&self, name: &OsStr) -> Result<Option<CString>, EvidenceError> {
        if !self.allowed_child(name)? {
            return Ok(None);
        }
        // Read the link itself, never its target. On Linux hold the link fd
        // so a second lookup cannot cross a newly installed mount.
        #[cfg(target_os = "linux")]
        let link = open_child(
            &self.fd,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        )
        .and_then(|fd| fs::readlinkat(fd, "", Vec::new()));
        #[cfg(not(target_os = "linux"))]
        let link = fs::readlinkat(&self.fd, name, Vec::new());
        Ok(link.ok())
    }

    #[cfg(target_os = "macos")]
    fn allowed_child(&self, name: &OsStr) -> Result<bool, EvidenceError> {
        self.mounts.allows(&self.fd, &self.path, name)
    }

    #[cfg(not(target_os = "macos"))]
    fn allowed_child(&self, _: &OsStr) -> Result<bool, EvidenceError> {
        Ok(true)
    }
}

fn normal_components(path: &Path) -> bool {
    path.components()
        .all(|part| matches!(part, Component::Normal(_)))
}

fn link_target(trusted: &Path, parent: &Path, target: &Path) -> Option<PathBuf> {
    // Refuse directory suffixes discarded by Path::components. Interpret only
    // leading `..`: the launcher's own parent was already walked.
    let bytes = target.as_os_str().as_bytes();
    if bytes.ends_with(b"/") || bytes.ends_with(b"/.") {
        return None;
    }
    let target = if target.is_absolute() {
        target.to_owned()
    } else {
        let mut path = parent.to_owned();
        let mut parts = target.components().peekable();
        while let Some(part) =
            parts.next_if(|part| matches!(part, Component::CurDir | Component::ParentDir))
        {
            if part == Component::ParentDir && (!path.pop() || !path.starts_with(trusted)) {
                return None;
            }
        }
        if parts.peek().is_none()
            || !parts
                .clone()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return None;
        }
        path.extend(parts);
        path
    };
    // Check before opening even the parent.
    if normal_components(target.strip_prefix(trusted).ok()?)
        && target.parent()?.starts_with(trusted)
    {
        Some(target)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn local_linux_root(mountinfo: &str) -> bool {
    // Kernel mount metadata, not filesystem probes. Only known local root
    // filesystem types count; openat2 then refuses all nested mount crossings.
    let mut root = false;
    for entry in mountinfo.lines() {
        let Some((mount, filesystem)) = entry.split_once(" - ") else {
            return false;
        };
        if mount.split_ascii_whitespace().nth(4) == Some("/") {
            if !matches!(
                filesystem.split_ascii_whitespace().next(),
                Some("ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs" | "tmpfs" | "zfs")
            ) {
                return false;
            }
            root = true;
        }
    }
    root
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

#[cfg(target_os = "linux")]
fn open_child(parent: &OwnedFd, name: &OsStr, flags: OFlags) -> Result<OwnedFd, Errno> {
    // Even a local-looking child may be a network or automount mountpoint.
    fs::openat2(
        parent,
        name,
        flags,
        Mode::empty(),
        fs::ResolveFlags::NO_XDEV | fs::ResolveFlags::NO_SYMLINKS,
    )
}

#[cfg(not(target_os = "linux"))]
fn open_child(parent: &OwnedFd, name: &OsStr, flags: OFlags) -> Result<OwnedFd, Errno> {
    fs::openat(parent, name, flags, Mode::empty())
}

fn evidence_error(error: Errno) -> EvidenceError {
    EvidenceError::from_io(&error.into())
}

fn optional<T>(result: Result<T, Errno>) -> Result<Option<T>, EvidenceError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => Ok(None),
        Err(error) => Err(evidence_error(error)),
    }
}

#[cfg(target_os = "macos")]
mod mounts;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_root_rejects_unknown_or_remote_filesystems() {
        assert!(local_linux_root("1 0 8:1 / / rw - ext4 /dev/sda1 rw"));
        assert!(!local_linux_root("1 0 0:1 / / rw - nfs example:/ rw"));
        assert!(!local_linux_root("1 0 8:1 / /home rw - ext4 /dev/sda1 rw"));
    }
}
