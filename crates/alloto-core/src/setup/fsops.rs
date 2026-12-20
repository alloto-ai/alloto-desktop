//! Filesystem primitives used by the setup executor.
//!
//! Client writes use same-directory, no-replace renames. Displaced files stay
//! named because a client may still write to the old inode through an open
//! handle. Codex's `auth.json` is moved and checked by metadata only.
//!
//! A retained sibling can contain credentials and edits saved later through an
//! editor's open handle. Retention is therefore refused unless the existing
//! file and its directory are owned by the effective user with no group or
//! other permission bits. Modes are never changed to make a file eligible, and
//! no retained file is removed automatically.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::types::{ErrorCode, Issue};

#[cfg(windows)]
mod private_win32;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Fixed refusal for a credential-bearing sibling that cannot be proven
/// private. It never contains file contents, a credential, a mode or an owner.
const RETENTION_UNPROVEN: &str = "Retained copies can contain secrets or later edits, but this file and its folder are not provably private to their owner. Nothing was changed.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentHash(pub [u8; 32]);

impl ContentHash {
    pub fn hex(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    pub fn parse(value: &str) -> Option<Self> {
        if value.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let start = index * 2;
            let text = value.get(start..start + 2)?;
            *byte = u8::from_str_radix(text, 16).ok()?;
        }
        Some(Self(bytes))
    }
}

pub fn hash_bytes(bytes: &[u8]) -> ContentHash {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    ContentHash(hasher.finalize().into())
}

pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, Issue> {
    check_path(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Issue::io(path, &error)),
    };
    let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
    if !metadata.is_file() || super::paths::is_link(&metadata) || !single_link(&file, &metadata) {
        return Err(Issue::code(ErrorCode::UnsafePath).at_path(path.display().to_string()));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| Issue::io(path, &error))?;
    Ok(Some(bytes))
}

fn check_path(path: &Path) -> Result<(), Issue> {
    super::paths::ensure_safe_path(&[path.to_owned()], path)
}

#[cfg(unix)]
fn single_link(_file: &File, metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() == 1
}

#[cfg(windows)]
fn single_link(file: &File, _metadata: &fs::Metadata) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    (unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) }) != 0
        && info.nNumberOfLinks == 1
}

#[cfg(not(any(unix, windows)))]
fn single_link(_file: &File, _metadata: &fs::Metadata) -> bool {
    false
}

pub fn file_hash(path: &Path) -> Result<Option<ContentHash>, Issue> {
    Ok(read_optional(path)?.map(|bytes| hash_bytes(&bytes)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modified_nanos: u128,
}

impl FileIdentity {
    pub fn to_json(self) -> serde_json::Value {
        serde_json::json!({
            "device": self.device,
            "inode": self.inode,
            "size": self.size,
            "modified_nanos": self.modified_nanos.to_string(),
        })
    }

    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        Some(Self {
            device: value.get("device")?.as_u64()?,
            inode: value.get("inode")?.as_u64()?,
            size: value.get("size")?.as_u64()?,
            modified_nanos: value.get("modified_nanos")?.as_str()?.parse().ok()?,
        })
    }
}

pub fn identity(path: &Path) -> Result<FileIdentity, Issue> {
    check_path(path)?;
    let metadata = fs::symlink_metadata(path).map_err(|error| Issue::io(path, &error))?;
    if super::paths::is_link(&metadata) {
        return Err(Issue::new(
            ErrorCode::UnsafePath,
            "A symlink cannot be used as an opaque credential file.",
        )
        .at_path(path.display().to_string()));
    }
    if !metadata.is_file() {
        return Err(Issue::new(
            ErrorCode::UnsafePath,
            "The opaque credential path is not a regular file.",
        )
        .at_path(path.display().to_string()));
    }
    let identity = identity_platform(path, &metadata)?;
    if identity.device == 0 || identity.inode == 0 {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The opaque credential file has no reliable identity on this filesystem.",
        )
        .at_path(path.display().to_string()));
    }
    Ok(identity)
}

#[cfg(unix)]
fn identity_from_metadata(metadata: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        size: metadata.size(),
        modified_nanos: metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos())
            .unwrap_or(0),
    }
}

#[cfg(windows)]
fn identity_platform(path: &Path, _metadata: &fs::Metadata) -> Result<FileIdentity, Issue> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // Attributes-only handle: no data read, and reparse points are inspected
    // as links rather than followed.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The credential file could not be opened for metadata.",
        )
        .at_path(path.display().to_string()));
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The credential file identity could not be read.",
        )
        .at_path(path.display().to_string()));
    }
    let written = ((info.ftLastWriteTime.dwHighDateTime as u64) << 32)
        | info.ftLastWriteTime.dwLowDateTime as u64;
    Ok(FileIdentity {
        device: info.dwVolumeSerialNumber as u64,
        inode: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        size: ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64,
        modified_nanos: (written as u128).saturating_mul(100),
    })
}

#[cfg(not(windows))]
fn identity_platform(_path: &Path, metadata: &fs::Metadata) -> Result<FileIdentity, Issue> {
    Ok(identity_from_metadata(metadata))
}

#[cfg(not(any(unix, windows)))]
fn identity_from_metadata(metadata: &fs::Metadata) -> FileIdentity {
    FileIdentity {
        device: 0,
        inode: 0,
        size: metadata.len(),
        modified_nanos: 0,
    }
}

#[derive(Debug, Clone)]
pub struct StagedWrite {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub private: bool,
    pub expected: Option<ContentHash>,
}

pub struct StagedFile {
    pub temp: PathBuf,
    pub identity: FileIdentity,
}

/// Stage sensitive bytes in the target directory before the journal begins.
/// The staged inode is the one that will appear at the destination, so its
/// identity can be recorded without ever reading the destination later.
pub fn stage_bytes(path: &Path, bytes: &[u8], private: bool) -> Result<StagedFile, Issue> {
    let temp = stage_new(path, bytes, private)?;
    let identity = identity(&temp)?;
    Ok(StagedFile { temp, identity })
}

fn stage_new(path: &Path, bytes: &[u8], private: bool) -> Result<PathBuf, Issue> {
    check_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    fs::create_dir_all(parent).map_err(|error| Issue::io(parent, &error))?;
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alloto".to_owned());
    let temp = parent.join(format!(
        ".alloto-stage-{}-{counter}-{file_name}",
        std::process::id()
    ));
    write_new(&temp, path, bytes, private)?;
    Ok(temp)
}

/// Commit a staged file only when the destination is still absent. Used for
/// the API-key `auth.json` Alloto creates after moving official auth aside.
pub fn commit_staged(staged: &StagedFile, path: &Path) -> Result<(), Issue> {
    if path.exists() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The destination appeared while Alloto staged the new file.",
        )
        .at_path(path.display().to_string()));
    }
    rename_noclobber(&staged.temp, path)?;
    if let Some(parent) = path.parent() {
        sync_parent(parent);
    }
    Ok(())
}

pub fn identity_matches(path: &Path, expected: FileIdentity) -> Result<bool, Issue> {
    if !path.try_exists().map_err(|error| Issue::io(path, &error))? {
        return Ok(false);
    }
    match identity(path) {
        Ok(current) => Ok(current == expected),
        Err(issue) => Err(issue),
    }
}

/// Refuse to retain a credential-bearing sibling unless this process owns the
/// existing file and its directory and neither grants any group or other
/// permission. The check is metadata-only: the file is never opened, no bytes
/// are read, and its mode is never changed. A missing file, a link in the path,
/// another owner, a directory with group/other access, or a platform without
/// POSIX owner and mode bits (including Windows) is refused.
pub fn ensure_retention_eligible(path: &Path) -> Result<(), Issue> {
    // Use one fixed, redacted refusal for every unsafe path, ownership or mode
    // rather than echoing a more specific path diagnostic.
    check_path(path).map_err(|_| retention_refused(path))?;
    let parent = path.parent().ok_or_else(|| retention_refused(path))?;
    let parent_metadata = fs::symlink_metadata(parent).map_err(|_| retention_refused(path))?;
    let file_metadata = fs::symlink_metadata(path).map_err(|_| retention_refused(path))?;
    if super::paths::is_link(&parent_metadata)
        || !parent_metadata.is_dir()
        || super::paths::is_link(&file_metadata)
        || !file_metadata.is_file()
    {
        return Err(retention_refused(path));
    }
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() } as u32;
        if !private_metadata(&parent_metadata, euid) || !private_metadata(&file_metadata, euid) {
            return Err(retention_refused(path));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (parent_metadata, file_metadata);
        Err(retention_refused(path))
    }
}

#[cfg(unix)]
fn private_metadata(metadata: &fs::Metadata, euid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.uid() == euid && metadata.mode() & 0o077 == 0
}

fn retention_refused(path: &Path) -> Issue {
    Issue::new(ErrorCode::UnsafePath, RETENTION_UNPROVEN).at_path(path.display().to_string())
}

/// Place staged bytes without overwriting a concurrent save at the live path.
///
/// `displaced` is the transaction's reserved sibling for the old file.
/// `None` for the expected hash requires the target to remain absent.
pub fn write_atomic(write: &StagedWrite, displaced: &Path) -> Result<(), Issue> {
    let path = &write.path;
    if file_hash(path)? != write.expected {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto read it.",
        )
        .at_path(path.display().to_string()));
    }
    // Check before staging so a refusal cannot leave a secret-bearing temp file
    // in the client directory.
    if write.private && write.expected.is_some() {
        ensure_retention_eligible(path)?;
    }

    let temp = stage_new(path, &write.bytes, write.private)?;
    if let Some(expected) = write.expected {
        displace_verified(path, displaced, expected)?;
    }
    // No-replace also protects a new file created after the displacement.
    archive_noclobber(&temp, path).map_err(|mut issue| {
        if write.expected.is_some() {
            issue
                .message
                .push_str(" The displaced file was retained beside the target.");
            issue.path = Some(displaced.display().to_string());
        }
        issue
    })
}

pub fn preserve_owned(
    path: &Path,
    displaced: &Path,
    expected: ContentHash,
    private: bool,
) -> Result<(), Issue> {
    if file_hash(path)? != Some(expected) {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto wrote it; nothing was moved.",
        )
        .at_path(path.display().to_string()));
    }
    if private {
        ensure_retention_eligible(path)?;
    }
    displace_verified(path, displaced, expected)
}

fn displace_verified(path: &Path, displaced: &Path, expected: ContentHash) -> Result<(), Issue> {
    archive_noclobber(path, displaced)?;
    let moved = match file_hash(displaced) {
        Ok(hash) => hash,
        Err(_) => {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The previous file contents could not be verified after being displaced; they were preserved beside the file.",
            )
            .at_path(displaced.display().to_string()));
        }
    };
    if moved != Some(expected) {
        // An external save landed after preflight. Put exactly those bytes
        // back when the name is still free; never overwrite anything.
        let restored = archive_noclobber(displaced, path).is_ok();
        return Err(if restored {
            Issue::new(
                ErrorCode::Conflict,
                "The file was saved by another program while Alloto replaced it; the newer contents were kept.",
            )
            .at_path(path.display().to_string())
        } else {
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The file was saved by another program and could not be moved back; those contents were preserved beside the file.",
            )
            .at_path(displaced.display().to_string())
        });
    }
    // A matching hash cannot prove that the displaced inode has no writers.
    Ok(())
}

/// Only for internal state, under the global setup lock. Unlike client files,
/// this must never have a replacement window in which the live path is absent.
pub fn replace_locked_state(
    path: &Path,
    bytes: &[u8],
    expected: Option<ContentHash>,
) -> Result<(), Issue> {
    let temp = stage_new(path, bytes, true)?;
    if file_hash(path)? != expected {
        return Err(Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()));
    }
    fs::rename(&temp, path).map_err(|error| Issue::io(path, &error))?;
    if let Some(parent) = path.parent() {
        sync_parent(parent);
    }
    Ok(())
}

#[cfg(unix)]
fn desired_mode(target: &Path, private: bool) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    if private {
        0o600
    } else {
        fs::metadata(target)
            .ok()
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or(0o644)
    }
}

fn write_new(path: &Path, target: &Path, bytes: &[u8], private: bool) -> Result<(), Issue> {
    check_path(path)?;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(desired_mode(target, private))
            .open(path)
            .map_err(|error| Issue::io(path, &error))?
    };
    #[cfg(windows)]
    let mut file = {
        let _ = (target, private);
        // Even ordinary config baselines/replacements can contain secrets.
        private_win32::create(path)?
    };
    #[cfg(not(any(unix, windows)))]
    let mut file: File = return Err(Issue::code(ErrorCode::UnsupportedReplace));
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| Issue::io(path, &error))
}

fn sync_parent(parent: &Path) {
    #[cfg(unix)]
    {
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    let _ = parent;
}

/// Move an existing opaque credential file out of the way. The file is never
/// opened, parsed, hashed, or copied. The backup name is unique and must not
/// already exist; the move stays on the same filesystem.
pub fn move_opaque(source: &Path, backup: &Path, expected: FileIdentity) -> Result<(), Issue> {
    check_path(backup)?;
    if !identity_matches(source, expected)? || source.parent() != backup.parent() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The opaque credential changed before the move.",
        )
        .at_path(source.display().to_string()));
    }
    rename_noclobber(source, backup).map_err(|mut issue| {
        issue.message = format!(
            "The opaque credential file could not be moved safely: {}",
            issue.message
        );
        issue
    })?;
    if !matches!(identity_matches(backup, expected), Ok(true)) {
        // Put it back if the move changed identity; this should be
        // impossible on the same filesystem, so fail closed without touching
        // bytes.
        let _ = rename_noclobber(backup, source);
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The opaque credential file identity changed during the move.",
        )
        .at_path(source.display().to_string()));
    }
    if let Some(parent) = source.parent() {
        sync_parent(parent);
    }
    Ok(())
}

/// Move a credential file to a retained sibling only when that sibling can be
/// proven private. Restoring a previously retained file uses [`move_opaque`]
/// directly: the retention decision was already made.
pub fn retain_opaque(source: &Path, backup: &Path, expected: FileIdentity) -> Result<(), Issue> {
    ensure_retention_eligible(source)?;
    move_opaque(source, backup, expected)
}

/// Restore an opaque credential file without overwriting anything. The target
/// must still be absent and the backup must still have the recorded identity.
pub fn restore_opaque(target: &Path, backup: &Path, expected: FileIdentity) -> Result<(), Issue> {
    check_path(target)?;
    if target.exists() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "A new credential file exists; the old one was not restored.",
        )
        .at_path(target.display().to_string()));
    }
    let current = identity(backup)?;
    if current != expected {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The opaque credential backup no longer matches its recorded identity.",
        )
        .at_path(backup.display().to_string()));
    }
    move_opaque(backup, target, expected).map_err(|mut issue| {
        issue.message = format!(
            "The opaque credential file could not be restored safely: {}",
            issue.message
        );
        issue
    })?;
    Ok(())
}

pub fn archive_noclobber(from: &Path, to: &Path) -> Result<(), Issue> {
    check_path(from)?;
    check_path(to)?;
    rename_noclobber(from, to)?;
    for parent in [from.parent(), to.parent()].into_iter().flatten() {
        sync_parent(parent);
    }
    Ok(())
}

/// Rename without replacing an existing destination. This is the only move
/// used for Codex's opaque auth file: the source inode is preserved and no
/// bytes are read or copied.
#[cfg(target_os = "macos")]
fn rename_noclobber(from: &Path, to: &Path) -> Result<(), Issue> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from_c = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| Issue::code(ErrorCode::UnsafePath))?;
    let to_c =
        CString::new(to.as_os_str().as_bytes()).map_err(|_| Issue::code(ErrorCode::UnsafePath))?;
    let result = unsafe { libc::renamex_np(from_c.as_ptr(), to_c.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        let code = if error.kind() == std::io::ErrorKind::AlreadyExists {
            ErrorCode::Conflict
        } else {
            ErrorCode::UnsupportedReplace
        };
        Err(Issue::new(code, error.to_string()).at_path(to.display().to_string()))
    }
}

#[cfg(target_os = "linux")]
fn rename_noclobber(from: &Path, to: &Path) -> Result<(), Issue> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from_c = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| Issue::code(ErrorCode::UnsafePath))?;
    let to_c =
        CString::new(to.as_os_str().as_bytes()).map_err(|_| Issue::code(ErrorCode::UnsafePath))?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from_c.as_ptr(),
            libc::AT_FDCWD,
            to_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        let code = if error.kind() == std::io::ErrorKind::AlreadyExists {
            ErrorCode::Conflict
        } else {
            ErrorCode::UnsupportedReplace
        };
        Err(Issue::new(code, error.to_string()).at_path(to.display().to_string()))
    }
}

#[cfg(windows)]
fn rename_noclobber(from: &Path, to: &Path) -> Result<(), Issue> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let wide = |path: &Path| -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let to_display = to.display().to_string();
    let from = wide(from);
    let to = wide(to);
    // No MOVEFILE_REPLACE_EXISTING: this fails when the destination exists.
    let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) };
    if ok != 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        let code = if error.kind() == std::io::ErrorKind::AlreadyExists {
            ErrorCode::Conflict
        } else {
            ErrorCode::UnsupportedReplace
        };
        Err(Issue::new(code, error.to_string()).at_path(to_display))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn rename_noclobber(_from: &Path, to: &Path) -> Result<(), Issue> {
    Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(to.display().to_string()))
}

pub fn protect_directory(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    let _ = path;
}

pub fn protect_private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o400));
    }
    let _ = path;
}

pub fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<(), Issue> {
    check_path(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| Issue::io(parent, &error))?;
        protect_directory(parent);
    }
    write_new(path, path, bytes, true)?;
    if let Some(parent) = path.parent() {
        sync_parent(parent);
    }
    Ok(())
}

pub fn read_private(path: &Path) -> Result<Vec<u8>, Issue> {
    read_optional(path)?
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "writes files; runs only with proven OS-level isolation"]
    fn displacement_preserves_and_verifies_bytes_without_overwrite() {
        let dir = super::super::execute::isolated_mutation_test_tempdir();
        let target = dir.path().join("settings.json");
        let displaced = dir.path().join(".alloto-displaced-test");
        std::fs::write(&target, b"previous").unwrap();
        rename_noclobber(&target, &displaced).unwrap();
        assert!(!target.exists());
        assert_eq!(std::fs::read(&displaced).unwrap(), b"previous");
        std::fs::write(&target, b"editor save").unwrap();
        // Restoring must never overwrite the name the editor recreated.
        assert!(rename_noclobber(&displaced, &target).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"editor save");
        assert_eq!(std::fs::read(&displaced).unwrap(), b"previous");
    }

    #[test]
    #[ignore = "writes files; runs only with proven OS-level isolation"]
    fn a_changed_file_is_never_overwritten_by_a_stale_expected_hash() {
        let dir = super::super::execute::isolated_mutation_test_tempdir();
        let target = dir.path().join("settings.json");
        std::fs::write(&target, b"editor save").unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"previous")),
        };
        let error = write_atomic(&write, &dir.path().join(".alloto-displaced-test")).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&target).unwrap(), b"editor save");
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "writes synthetic files; requires independently proven OS-level isolation"]
    fn a_completed_replacement_keeps_saves_made_through_an_open_handle() {
        let dir = super::super::execute::isolated_mutation_test_tempdir();
        let target = dir.path().join("settings.json");
        let displaced = dir.path().join(".alloto-displaced-test");
        std::fs::write(&target, b"previous").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut editor = OpenOptions::new().append(true).open(&target).unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"previous")),
        };
        write_atomic(&write, &displaced).unwrap();
        editor.write_all(b" and a later save").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"alloto");
        assert_eq!(
            std::fs::read(&displaced).unwrap(),
            b"previous and a later save"
        );
    }

    #[cfg(unix)]
    fn synthetic_private_file(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("settings.json");
        std::fs::write(&path, b"sk-synthetic-secret").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn retention_requires_owner_only_file_and_directory_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let path = synthetic_private_file(dir.path());
        assert!(ensure_retention_eligible(&path).is_ok());

        for mode in [0o400, 0o600, 0o700] {
            std::fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(ensure_retention_eligible(&path).is_ok(), "mode {mode:o}");
        }

        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        for mode in [0o640, 0o604, 0o660, 0o644] {
            std::fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let error = ensure_retention_eligible(&path).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsafePath, "mode {mode:o}");
            assert_eq!(error.message, RETENTION_UNPROVEN, "mode {mode:o}");
            // The fixed failure never repeats the synthetic file body.
            let serialized = serde_json::to_string(&error).unwrap();
            assert!(!serialized.contains("sk-synthetic-secret"));
        }

        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        for mode in [0o750, 0o705, 0o770, 0o755] {
            std::fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            let error = ensure_retention_eligible(&path).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsafePath, "dir mode {mode:o}");
            assert_eq!(error.message, RETENTION_UNPROVEN, "dir mode {mode:o}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn retention_requires_the_effective_owner() {
        let dir = super::super::execute::test_tempdir();
        let path = synthetic_private_file(dir.path());
        let metadata = fs::symlink_metadata(&path).unwrap();
        let euid = unsafe { libc::geteuid() } as u32;
        assert!(private_metadata(&metadata, euid));
        assert!(!private_metadata(&metadata, euid.wrapping_add(1)));
    }

    #[cfg(unix)]
    #[test]
    fn retention_refuses_a_symlink_without_following_it() {
        use std::os::unix::fs::symlink;
        let dir = super::super::execute::test_tempdir();
        let real = synthetic_private_file(dir.path());
        let link = dir.path().join("linked-settings.json");
        symlink(&real, &link).unwrap();
        let error = ensure_retention_eligible(&link).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
        // The target file was not changed or removed.
        assert!(real.exists());
    }

    #[test]
    fn retention_refuses_a_missing_file_with_a_fixed_failure() {
        let dir = super::super::execute::test_tempdir();
        let missing = dir.path().join("missing-settings.json");
        let error = ensure_retention_eligible(&missing).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
    }

    #[cfg(unix)]
    #[test]
    fn an_ineligible_secret_is_refused_before_staging_or_displacing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let path = dir.path().join("settings.json");
        let secret = b"sk-synthetic-secret";
        std::fs::write(&path, secret).unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let displaced = dir.path().join(".alloto-displaced-test");
        let write = StagedWrite {
            path: path.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(secret)),
        };

        let error = write_atomic(&write, &displaced).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
        assert_eq!(std::fs::read(&path).unwrap(), secret);
        assert!(!displaced.exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".alloto-stage-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged a secret after refusing: {leftovers:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn retain_opaque_refuses_an_ineligible_credential_before_moving_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let path = dir.path().join("auth.json");
        std::fs::write(&path, b"sk-synthetic-secret").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let identity = identity(&path).unwrap();
        let retained = dir.path().join(".alloto-opaque-test-auth.json");

        let error = retain_opaque(&path, &retained, identity).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
        assert!(path.exists());
        assert!(!retained.exists());
    }

    #[cfg(not(unix))]
    #[test]
    fn retention_is_refused_where_private_ownership_cannot_be_proven() {
        let dir = super::super::execute::test_tempdir();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, b"sk-synthetic-secret").unwrap();
        let error = ensure_retention_eligible(&path).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
    }
}
