//! Small filesystem helpers shared by the durable catalog state and the
//! install-trial seam.
//!
//! Writes go to a uniquely named temporary file in the destination directory,
//! are flushed, and are then renamed over the destination. Readers reject
//! symlinks and require a regular file, and always bound the bytes they consume
//! instead of trusting metadata.
//!
//! Durability note: on Unix the destination directory is flushed after the
//! rename, so the replacement itself is durable. On Windows the flushed
//! temporary file is renamed atomically, but std exposes no directory handle to
//! flush, so durability of the directory entry across a crash is **not
//! proven**; the replacement is atomic, not guaranteed durable.

use std::{
    fs,
    io::{self, Read as _, Write as _},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// The directory that contains `path`.
///
/// A bare file name has an empty parent; normalize it to `.` so directory
/// flushes and temporary files target the process working directory instead of
/// the empty path.
pub(crate) fn parent_directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Read at most `limit` bytes from a regular file, without following symlinks.
///
/// A symlink, a directory, or any other non-regular file is refused before any
/// byte is read. A returned buffer longer than `limit` (at most one byte longer)
/// means the file is oversized.
pub(crate) fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file (symlinks are not followed)",
        ));
    }

    let file = fs::File::open(path)?;
    // Close the check/open race on Unix: the opened handle must be the same
    // file that was checked, so a swap to a symlink is detected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let opened = file.metadata()?;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "file changed while it was opened (symlinks are not followed)",
            ));
        }
    }

    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Atomically replace `path` with `contents`.
///
/// The temporary file is created with `create_new` (never following a symlink)
/// and mode `0600` on Unix. The rename is atomic within the destination
/// directory and replaces a symlink at `path` itself rather than its target; on
/// Unix the directory is then flushed so the replacement is durable. A failure
/// before the rename leaves the destination untouched. A rename error is
/// reported to the caller, which must treat the outcome as ambiguous and
/// confirm the durable value before trusting in-memory state.
pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = parent_directory(path);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination path has no usable file name",
            )
        })?;

    let mut created = None;
    for _ in 0..8 {
        let temporary = parent.join(format!(
            ".{name}.{}.{}.tmp",
            std::process::id(),
            NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(&temporary) {
            Ok(file) => {
                created = Some((temporary, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }

    let Some((temporary, mut file)) = created else {
        return Err(io::Error::other(
            "could not create a unique temporary file for the atomic write",
        ));
    };

    let written = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();

    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }

    #[cfg(unix)]
    {
        // Flush the directory entry too, so the rename is durable.
        fs::File::open(parent)?.sync_all()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_file_name_uses_the_current_directory() {
        assert_eq!(parent_directory(Path::new("state.json")), Path::new("."));
        assert_eq!(parent_directory(Path::new("./state.json")), Path::new("."));
        assert_eq!(
            parent_directory(Path::new("/tmp/alloto/state.json")),
            Path::new("/tmp/alloto")
        );
    }
}
