//! Evidence lookups use opened parent directories, not re-resolved paths.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(super) use unix::Directory;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::Directory;
