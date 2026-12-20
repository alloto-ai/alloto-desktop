//! Small filesystem helpers shared by the durable catalog state and the
//! install-trial seam.
//!
//! Writes go to a uniquely named temporary file in the destination directory,
//! are flushed, and are then renamed over the destination. Readers always bound
//! the bytes they consume instead of trusting metadata.

use std::{
    fs,
    io::{self, Read as _, Write as _},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// Read at most `limit` bytes. A returned buffer longer than `limit` (at most
/// one byte longer) means the file is oversized.
pub(crate) fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Atomically replace `path` with `contents`.
///
/// The temporary file is created with `create_new` (never following a symlink)
/// and mode `0600` on Unix. The rename is atomic within the destination
/// directory; on Unix the directory is then flushed so the replacement is
/// durable. A failure before the rename leaves the destination untouched.
pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path has no parent directory",
        )
    })?;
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
