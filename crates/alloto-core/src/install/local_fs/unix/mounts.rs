use std::ffi::OsStr;
use std::mem::{MaybeUninit, size_of};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fd::OwnedFd;

use super::EvidenceError;

/// Darwin has no equivalent of RESOLVE_NO_XDEV. Use the kernel's cached mount
/// table (no filesystem stats or automount lookups) before descending.
/// This is a topology snapshot, not a lock against concurrent mounts.
pub(super) struct Mounts(Vec<PathBuf>);

impl Mounts {
    pub(super) fn new() -> Result<Self, EvidenceError> {
        // SAFETY: a null buffer requests the number of mounts only.
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if count <= 0 {
            return Err(EvidenceError::Unavailable);
        }
        let count = count as usize + 8;
        let mut buf = vec![MaybeUninit::<libc::statfs>::uninit(); count];
        let bytes = i32::try_from(size_of::<libc::statfs>() * count)
            .map_err(|_| EvidenceError::Unavailable)?;
        // SAFETY: the buffer is writable for `bytes` bytes; successful
        // getfsstat initializes one record for each mount it reports.
        let len = unsafe { libc::getfsstat(buf.as_mut_ptr().cast(), bytes, libc::MNT_NOWAIT) };
        if len <= 0 || len as usize >= count {
            return Err(EvidenceError::Unavailable);
        }
        let mut blocked = Vec::new();
        let mut local_root = false;
        for record in &buf[..len as usize] {
            // SAFETY: this record is within the initialized result range.
            let record = unsafe { record.assume_init_ref() };
            let mount = field(&record.f_mntonname)?;
            let kind = field(&record.f_fstypename)?;
            let path = Path::new(OsStr::from_bytes(&mount));
            let local = record.f_flags & libc::MNT_LOCAL as u32 != 0
                && record.f_flags & libc::MNT_AUTOMOUNTED as u32 == 0
                && kind != b"autofs";
            if path == Path::new("/") && local {
                local_root = true;
            }
            if !local {
                if !path.is_absolute() {
                    return Err(EvidenceError::Unavailable);
                }
                blocked.push(path.to_owned());
                if let Ok(firmlink_path) = path.strip_prefix("/System/Volumes/Data") {
                    blocked.push(Path::new("/").join(firmlink_path));
                }
            }
        }
        if !local_root || blocked.iter().any(|path| path == Path::new("/")) {
            return Err(EvidenceError::Unavailable);
        }
        Ok(Self(blocked))
    }

    pub(super) fn allows(
        &self,
        fd: &OwnedFd,
        path: &Path,
        child: &OsStr,
    ) -> Result<bool, EvidenceError> {
        if self.0.is_empty() {
            return Ok(true);
        }
        // Compare both the supplied path and the opened parent's kernel name
        // (e.g. when reached through a system APFS firmlink).
        let real_path = rustix::fs::getpath(fd).map_err(super::evidence_error)?;
        let real_path = Path::new(OsStr::from_bytes(real_path.to_bytes()));
        Ok([path, real_path].into_iter().all(|path| {
            let path = path.join(child);
            self.0.iter().all(|mount| !could_be_below(&path, mount))
        }))
    }
}

fn field(chars: &[libc::c_char]) -> Result<Vec<u8>, EvidenceError> {
    let len = chars
        .iter()
        .position(|c| *c == 0)
        .ok_or(EvidenceError::Unavailable)?;
    // A mount path that might have been truncated is not a usable boundary.
    if len == chars.len() - 1 {
        return Err(EvidenceError::Unavailable);
    }
    Ok(chars[..len].iter().map(|c| *c as u8).collect())
}

fn could_be_below(path: &Path, mount: &Path) -> bool {
    let mut parts = path.components();
    mount.components().all(|mount_part| {
        parts.next().is_some_and(|part| {
            let path = part.as_os_str().as_bytes();
            let mount = mount_part.as_os_str().as_bytes();
            // An APFS/HFS volume may use case/Unicode-equivalent names. If
            // ASCII comparison isn't enough to rule it out, skip the probe.
            !path.is_ascii() || !mount.is_ascii() || path.eq_ignore_ascii_case(mount)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_mount_matches_case_aliases_but_not_siblings() {
        let mount = Path::new("/Volumes/Example");
        assert!(could_be_below(Path::new("/volumes/EXAMPLE/bin"), mount));
        assert!(!could_be_below(Path::new("/Volumes/Examples/bin"), mount));
        assert!(!could_be_below(Path::new("/Volumes"), mount));
    }
}
