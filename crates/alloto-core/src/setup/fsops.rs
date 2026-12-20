//! Filesystem primitives used by the setup executor.
//!
//! Client writes use same-directory, no-replace renames. Displaced files stay
//! named because a client may still write to the old inode through an open
//! handle. Codex's `auth.json` is moved and checked by metadata only.
//!
//! A retained sibling can contain credentials and edits saved later through an
//! editor's open handle. Retention is therefore refused unless the existing
//! file and its directory are owned by the effective user with no group or
//! other permission bits and their effective native ACL is absent. Both are
//! opened and checked through pinned descriptors; macOS extended ACLs and
//! Linux POSIX ACLs are inspected. Platforms or paths where that cannot be
//! proven are refused. Modes are never changed to make a file eligible, and no
//! retained file is removed automatically.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::types::{ErrorCode, Issue};

#[cfg(windows)]
mod private_win32;

#[cfg(target_os = "macos")]
mod macos_acl {
    use std::ffi::c_void;
    use std::os::fd::RawFd;

    pub const ACL_TYPE_EXTENDED: i32 = 0x0000_0100;
    pub type AclT = *mut c_void;

    unsafe extern "C" {
        pub fn acl_get_fd_np(fd: RawFd, acl_type: i32) -> AclT;
        pub fn acl_free(obj: *mut c_void) -> i32;
    }
}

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

impl Drop for StagedFile {
    fn drop(&mut self) {
        // Successful commits rename the stage away. Any other path must not
        // leave credential-bearing bytes behind; only remove the exact inode
        // Alloto staged.
        if matches!(identity(&self.temp), Ok(current) if current == self.identity) {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

struct StagedTemp {
    path: PathBuf,
    identity: FileIdentity,
}

/// Stage sensitive bytes in the target directory before the journal begins.
/// The staged inode is the one that will appear at the destination, so its
/// identity can be recorded without ever reading the destination later.
pub fn stage_bytes(path: &Path, bytes: &[u8], private: bool) -> Result<StagedFile, Issue> {
    let staged = stage_new(path, bytes, private)?;
    Ok(StagedFile {
        temp: staged.path,
        identity: staged.identity,
    })
}

fn stage_new(path: &Path, bytes: &[u8], private: bool) -> Result<StagedTemp, Issue> {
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
    match identity(&temp) {
        Ok(identity) => Ok(StagedTemp {
            path: temp,
            identity,
        }),
        Err(mut issue) => {
            // The stage was just created with `create_new`; a failure to read
            // its identity must not leave key-bearing bytes behind.
            if fs::remove_file(&temp).is_err() && temp.exists() {
                issue
                    .message
                    .push_str(" A staged copy could not be removed and needs review.");
                issue.path = Some(temp.display().to_string());
            }
            Err(issue)
        }
    }
}

/// Remove a staged file only while it is still the inode Alloto created. A
/// mismatched or unreadable path is left untouched and reported, so user
/// content is never deleted.
fn discard_staged(staged: &StagedTemp, mut issue: Issue) -> Issue {
    let removed = match identity(&staged.path) {
        Ok(current) if current == staged.identity => fs::remove_file(&staged.path).is_ok(),
        Ok(_) => false,
        Err(_) if !staged.path.exists() => true,
        Err(_) => false,
    };
    if !removed {
        issue
            .message
            .push_str(" A staged copy could not be removed and needs review.");
        issue.path = Some(staged.path.display().to_string());
    }
    issue
}

/// Commit a staged file only when the destination is still absent. Used for
/// the API-key `auth.json` Alloto creates after moving official auth aside.
pub fn commit_staged(staged: &StagedFile, path: &Path) -> Result<(), Issue> {
    let cleanup = StagedTemp {
        path: staged.temp.clone(),
        identity: staged.identity,
    };
    if path.exists() {
        return Err(discard_staged(
            &cleanup,
            Issue::new(
                ErrorCode::Conflict,
                "The destination appeared while Alloto staged the new file.",
            )
            .at_path(path.display().to_string()),
        ));
    }
    if let Err(issue) = rename_noclobber(&staged.temp, path) {
        return Err(discard_staged(&cleanup, issue));
    }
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
/// existing file and its directory, neither grants any group or other
/// permission, and neither has an effective native ACL. The file is opened
/// without following a final link so its metadata and ACL come from the same
/// pinned inode; no bytes are read and no mode is changed. A missing file, a
/// link in the path, another owner, a directory with group/other access, an
/// extended ACL, or a platform/path where the ACL cannot be inspected is
/// refused.
pub fn ensure_retention_eligible(path: &Path) -> Result<(), Issue> {
    // Use one fixed, redacted refusal for every unsafe path, ownership, mode or
    // ACL rather than echoing a more specific diagnostic.
    check_path(path).map_err(|_| retention_refused(path))?;
    let parent = path.parent().ok_or_else(|| retention_refused(path))?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::fd::AsRawFd;

        let file = open_pinned(path, false).map_err(|_| retention_refused(path))?;
        let directory = open_pinned(parent, true).map_err(|_| retention_refused(path))?;
        let file_metadata = file.metadata().map_err(|_| retention_refused(path))?;
        let directory_metadata = directory.metadata().map_err(|_| retention_refused(path))?;
        let euid = unsafe { libc::geteuid() } as u32;
        if !file_metadata.is_file()
            || !directory_metadata.is_dir()
            || !private_metadata(&file_metadata, euid)
            || !private_metadata(&directory_metadata, euid)
            || !native_acl_is_clear(file.as_raw_fd())
            || !native_acl_is_clear(directory.as_raw_fd())
        {
            return Err(retention_refused(path));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = parent;
        Err(retention_refused(path))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn open_pinned(path: &Path, directory: bool) -> std::io::Result<File> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let name = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    #[cfg(target_os = "macos")]
    // O_EVTONLY pins the inode for metadata/ACL inspection without requiring
    // read permission and without reading any bytes.
    let mut flags = libc::O_EVTONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    #[cfg(target_os = "linux")]
    let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    let fd = unsafe { libc::open(name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(target_os = "macos")]
fn native_acl_is_clear(fd: std::os::fd::RawFd) -> bool {
    // macOS exposes ACLs only through the extended (NFSv4-style) type. A
    // missing ACL is reported as NULL/ENOENT; any other result means an ACL is
    // present or could not be inspected, so it is not provably clear.
    let acl = unsafe { macos_acl::acl_get_fd_np(fd, macos_acl::ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
    }
    unsafe {
        macos_acl::acl_free(acl);
    }
    false
}

#[cfg(target_os = "linux")]
fn native_acl_is_clear(fd: std::os::fd::RawFd) -> bool {
    // Any access ACL is a risk we do not try to reinterpret. ENODATA is the
    // only proof that no POSIX access ACL exists; other errors are refusals.
    const ACCESS_ACL: &[u8] = b"system.posix_acl_access\0";
    let size = unsafe { libc::fgetxattr(fd, ACCESS_ACL.as_ptr().cast(), std::ptr::null_mut(), 0) };
    if size >= 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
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
    // in the client directory. Every displaced config is validated, whether or
    // not Alloto's replacement bytes are marked private.
    if write.expected.is_some() {
        ensure_retention_eligible(path)?;
    }

    let staged = stage_new(path, &write.bytes, write.private)?;
    let result = (|| {
        if let Some(expected) = write.expected {
            displace_verified(path, displaced, expected)?;
        }
        // No-replace also protects a new file created after the displacement.
        archive_noclobber(&staged.path, path).map_err(|mut issue| {
            if write.expected.is_some() {
                issue
                    .message
                    .push_str(" The displaced file was retained beside the target.");
                issue.path = Some(displaced.display().to_string());
            }
            issue
        })
    })();
    result.map_err(|issue| discard_staged(&staged, issue))
}

pub fn preserve_owned(path: &Path, displaced: &Path, expected: ContentHash) -> Result<(), Issue> {
    if file_hash(path)? != Some(expected) {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto wrote it; nothing was moved.",
        )
        .at_path(path.display().to_string()));
    }
    ensure_retention_eligible(path)?;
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
    let staged = stage_new(path, bytes, true)?;
    let current = match file_hash(path) {
        Ok(current) => current,
        Err(issue) => return Err(discard_staged(&staged, issue)),
    };
    if current != expected {
        return Err(discard_staged(
            &staged,
            Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()),
        ));
    }
    if let Err(error) = fs::rename(&staged.path, path) {
        return Err(discard_staged(&staged, Issue::io(path, &error)));
    }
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
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let mut issue = Issue::io(path, &error);
        // The file did not exist before this `create_new`; remove the partial
        // stage rather than leaving secret bytes behind.
        if fs::remove_file(path).is_err() && path.exists() {
            issue
                .message
                .push_str(" A staged copy could not be removed and needs review.");
        }
        return Err(issue);
    }
    Ok(())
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

    #[cfg(any(target_os = "macos", target_os = "linux"))]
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
    fn assert_no_staged_leftovers(dir: &Path) {
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".alloto-stage-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "a staged secret survived the failure: {leftovers:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failure_after_staging_removes_only_its_stage_and_keeps_user_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let path = synthetic_private_file(dir.path());
        let secret = std::fs::read(&path).unwrap();
        let displaced = dir.path().join(".alloto-displaced-test");
        std::fs::write(&displaced, b"user's displaced content").unwrap();
        std::fs::set_permissions(&displaced, fs::Permissions::from_mode(0o600)).unwrap();
        let write = StagedWrite {
            path: path.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(&secret)),
        };

        assert!(write_atomic(&write, &displaced).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), secret);
        assert_eq!(
            std::fs::read(&displaced).unwrap(),
            b"user's displaced content"
        );
        assert_no_staged_leftovers(dir.path());
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_credential_is_removed_when_its_destination_appears() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        std::fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("auth.json");
        let staged = stage_bytes(&path, b"sk-synthetic-secret", true).unwrap();
        std::fs::write(&path, b"user content").unwrap();

        assert!(commit_staged(&staged, &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"user content");
        assert!(!staged.temp.exists());
        assert_no_staged_leftovers(dir.path());
    }

    #[cfg(target_os = "macos")]
    fn add_native_acl(path: &Path) {
        let status = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read"])
            .arg(path)
            .status()
            .expect("run chmod");
        assert!(status.success(), "add a synthetic ACL to a temp path");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn retention_refuses_a_native_acl_on_the_file() {
        let dir = super::super::execute::test_tempdir();
        let path = synthetic_private_file(dir.path());
        assert!(ensure_retention_eligible(&path).is_ok());
        add_native_acl(&path);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let error = ensure_retention_eligible(&path).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn retention_refuses_a_native_acl_on_the_directory() {
        let dir = super::super::execute::test_tempdir();
        let path = synthetic_private_file(dir.path());
        assert!(ensure_retention_eligible(&path).is_ok());
        add_native_acl(dir.path());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let error = ensure_retention_eligible(&path).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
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
