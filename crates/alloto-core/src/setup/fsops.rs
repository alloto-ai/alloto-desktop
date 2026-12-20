//! Filesystem primitives used by the setup executor.
//!
//! Every replacement is staged in the target's own directory and committed
//! with an atomic rename. Before the rename Alloto re-reads the target and
//! compares its identity and content hash with the preflight snapshot. Codex's
//! `auth.json` is never opened: it is only moved by rename and checked with
//! filesystem metadata.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::types::{ErrorCode, Issue};

#[cfg(windows)]
mod private_win32;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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
        Ok(identity) => Ok(StagedFile { temp, identity }),
        Err(issue) => {
            let _ = fs::remove_file(&temp);
            Err(issue)
        }
    }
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

/// Remove abandoned staging files in directories this mutation owns. Alloto
/// holds the global setup lock here, so no live setup process owns these
/// names. Contents are never read.
pub fn cleanup_stale_temps(paths: &[PathBuf]) {
    let mut seen = std::collections::BTreeSet::new();
    for path in paths {
        let Some(parent) = path.parent() else {
            continue;
        };
        if !seen.insert(parent.to_path_buf()) {
            continue;
        }
        // Only names belonging to one of these targets: another client may
        // share the directory and still need its own preserved copy.
        let file_names: Vec<String> = paths
            .iter()
            .filter(|candidate| candidate.parent() == Some(parent))
            .filter_map(|candidate| candidate.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        let Ok(entries) = fs::read_dir(parent) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let generated = [".alloto-stage-", ".alloto-tmp-", ".alloto-displaced-"]
                .iter()
                .any(|prefix| {
                    file_names
                        .iter()
                        .any(|file_name| generated_name_matches(&name, prefix, file_name))
                });
            if generated {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

pub fn discard_staged(staged: &StagedFile) {
    let _ = fs::remove_file(&staged.temp);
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

/// Replace an existing file without ever overwriting a concurrent save.
///
/// The commit displaces the current file first (an atomic no-replace rename),
/// verifies the exact displaced bytes, and only then places the staged file
/// with another no-replace rename. If another program saves in either window,
/// its bytes are never overwritten: the commit fails closed and the displaced
/// copy is preserved beside the file.
///
/// Every supported platform provides the required primitive (atomic
/// rename-into-a-new-name): `renamex_np(RENAME_EXCL)` on macOS,
/// `renameat2(RENAME_NOREPLACE)` on Linux, `MoveFileExW` without
/// `MOVEFILE_REPLACE_EXISTING` on Windows, and a hard-link/unlink fallback
/// elsewhere. A filesystem that cannot do this fails closed.
///
/// `expected` is the hash observed during preflight. `None` means the path
/// must still be absent and is committed with a single no-replace rename.
pub fn write_atomic(write: &StagedWrite) -> Result<ContentHash, Issue> {
    let path = &write.path;
    check_path(path)?;
    let parent = path.parent().ok_or_else(|| {
        Issue::new(
            ErrorCode::UnsafePath,
            "The target file has no parent directory.",
        )
        .at_path(path.display().to_string())
    })?;
    fs::create_dir_all(parent).map_err(|error| Issue::io(parent, &error))?;

    // Fast, common-case check before staging. The authoritative check is the
    // verification of the displaced bytes below.
    let current = file_hash(path)?;
    if current != write.expected {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto read it.",
        )
        .at_path(path.display().to_string()));
    }

    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alloto".to_owned());
    let temp = parent.join(format!(
        ".alloto-tmp-{}-{counter}-{file_name}",
        std::process::id()
    ));
    write_new(&temp, path, &write.bytes, write.private)?;
    let result = commit_staged_write(&temp, path, write.expected);
    if result.is_err() {
        // Only remove the temp when it still holds Alloto's staged bytes.
        // After a failed restore it may hold an external writer's bytes and
        // must be preserved.
        if file_hash(&temp).ok().flatten() == Some(hash_bytes(&write.bytes)) {
            let _ = fs::remove_file(&temp);
        }
    }
    result?;
    sync_parent(parent);
    Ok(hash_bytes(&write.bytes))
}

fn commit_staged_write(
    temp: &Path,
    path: &Path,
    expected: Option<ContentHash>,
) -> Result<(), Issue> {
    let Some(expected) = expected else {
        // A path Alloto may create: the no-replace rename cannot overwrite a
        // file that appears concurrently.
        return rename_noclobber(temp, path);
    };
    let displaced = displaced_path(path);
    // Displace the current file atomically. Nothing is overwritten here; a
    // file that vanishes first is a conflict, not a reason to create one.
    if rename_noclobber(path, &displaced).is_err() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed while Alloto replaced it; nothing was overwritten.",
        )
        .at_path(path.display().to_string()));
    }
    let moved = match file_hash(&displaced) {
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
        let restored = rename_noclobber(&displaced, path).is_ok();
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
    // The displaced bytes are exactly what preflight read. Placing the staged
    // file with a no-replace rename fails closed if a writer recreated the
    // name in the meantime.
    if rename_noclobber(temp, path).is_err() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "Another program created the file while Alloto replaced it; the newer contents were kept and the earlier contents were preserved beside the file.",
        )
        .at_path(displaced.display().to_string()));
    }
    // Verified and placed; removing the displaced copy cannot lose a later
    // save because a later save would have recreated the name above.
    let _ = fs::remove_file(&displaced);
    Ok(())
}

/// Match `.{prefix}-{pid}-{counter}-{file_name}` exactly, so a neighbour
/// whose name merely ends with ours is never treated as this target's file.
fn generated_name_matches(name: &str, prefix: &str, file_name: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    let mut parts = rest.splitn(3, '-');
    let (Some(pid), Some(counter)) = (parts.next(), parts.next()) else {
        return false;
    };
    parts.next() == Some(file_name)
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && counter.bytes().all(|byte| byte.is_ascii_digit())
}

fn displaced_path(path: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alloto".to_owned());
    path.with_file_name(format!(
        ".alloto-displaced-{}-{counter}-{file_name}",
        std::process::id()
    ))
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
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(path);
        return Err(Issue::io(path, &error));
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

/// Put back a copy Alloto displaced before a crash, but only when the target
/// name is still free and the displaced bytes hash to the recorded value. This
/// never overwrites a file another program created.
pub fn restore_displaced(path: &Path, expected: ContentHash) -> Result<bool, Issue> {
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    let Some(file_name) = path.file_name() else {
        return Ok(false);
    };
    let file_name = file_name.to_string_lossy();
    let Ok(entries) = fs::read_dir(parent) else {
        return Ok(false);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !generated_name_matches(&name, ".alloto-displaced-", &file_name) {
            continue;
        }
        let candidate = entry.path();
        if file_hash(&candidate)? != Some(expected) {
            continue;
        }
        match rename_noclobber(&candidate, path) {
            Ok(()) => return Ok(true),
            // The name is occupied again: keep the preserved copy and let the
            // caller report the unknown state.
            Err(issue) if issue.code == ErrorCode::Conflict => return Ok(false),
            Err(issue) => return Err(issue),
        }
    }
    Ok(false)
}

pub fn remove_owned_identity(path: &Path, expected: FileIdentity) -> Result<(), Issue> {
    if !identity_matches(path, expected)? {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The owned file changed after Alloto wrote it; nothing was removed.",
        )
        .at_path(path.display().to_string()));
    }
    let parent = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alloto".to_owned());
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tombstone = parent.join(format!(
        ".alloto-del-{}-{counter}-{file_name}",
        std::process::id()
    ));
    rename_noclobber(path, &tombstone)?;
    if !identity_matches(&tombstone, expected)? {
        if !path.exists() {
            let _ = rename_noclobber(&tombstone, path);
        }
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The owned file changed while it was being removed.",
        )
        .at_path(path.display().to_string()));
    }
    fs::remove_file(&tombstone).map_err(|error| Issue::io(&tombstone, &error))?;
    sync_parent(parent);
    Ok(())
}

pub fn remove_owned(path: &Path, expected: ContentHash) -> Result<(), Issue> {
    let current = file_hash(path)?;
    if current != Some(expected) {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto wrote it; nothing was removed.",
        )
        .at_path(path.display().to_string()));
    }
    // Move the owned file to a private sibling first. A concurrent writer that
    // recreates the original name cannot be deleted by this undo; only the
    // inode we verified is removed.
    let parent = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alloto".to_owned());
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tombstone = parent.join(format!(
        ".alloto-del-{}-{counter}-{file_name}",
        std::process::id()
    ));
    rename_noclobber(path, &tombstone)?;
    let moved_hash = file_hash(&tombstone)?;
    if moved_hash != Some(expected) {
        // Put it back only if nobody else created the original name.
        if !path.exists() {
            let _ = rename_noclobber(&tombstone, path);
        }
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The owned file changed while it was being removed.",
        )
        .at_path(path.display().to_string()));
    }
    fs::remove_file(&tombstone).map_err(|error| Issue::io(&tombstone, &error))?;
    sync_parent(parent);
    Ok(())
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
fn rename_noclobber(from: &Path, to: &Path) -> Result<(), Issue> {
    // Hard-link + unlink preserves the inode and never copies bytes. It also
    // fails rather than replacing an existing destination.
    fs::hard_link(from, to)
        .map_err(|error| Issue::new(ErrorCode::UnsupportedReplace, error.to_string()))?;
    fs::remove_file(from)
        .map_err(|error| Issue::new(ErrorCode::RecoveryRequired, error.to_string()))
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
    fn generated_names_match_one_exact_file_not_a_suffix_neighbour() {
        assert!(generated_name_matches(
            ".alloto-tmp-42-7-settings.json",
            ".alloto-tmp-",
            "settings.json"
        ));
        assert!(generated_name_matches(
            ".alloto-displaced-42-7-user-settings.json",
            ".alloto-displaced-",
            "user-settings.json"
        ));
        // A neighbour whose name ends with ours must not match.
        assert!(!generated_name_matches(
            ".alloto-displaced-42-7-user-settings.json",
            ".alloto-displaced-",
            "settings.json"
        ));
        // The pid/counter segments must be decimal.
        assert!(!generated_name_matches(
            ".alloto-tmp-x-7-settings.json",
            ".alloto-tmp-",
            "settings.json"
        ));
        assert!(!generated_name_matches(
            ".alloto-tmp-42-7-other.json",
            ".alloto-tmp-",
            "settings.json"
        ));
        assert!(!generated_name_matches(
            "settings.json",
            ".alloto-tmp-",
            "settings.json"
        ));
    }

    #[test]
    #[ignore = "writes files; runs only with proven OS-level isolation"]
    fn displacement_preserves_and_verifies_bytes_without_overwrite() {
        let dir = tempfile::tempdir().unwrap();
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
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("settings.json");
        std::fs::write(&target, b"editor save").unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"previous")),
        };
        let error = write_atomic(&write).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&target).unwrap(), b"editor save");
    }

    #[test]
    #[ignore = "writes files; runs only with proven OS-level isolation"]
    fn a_completed_replacement_keeps_the_staged_bytes_and_removes_the_displaced_copy() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("settings.json");
        std::fs::write(&target, b"previous").unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"previous")),
        };
        write_atomic(&write).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"alloto");
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".alloto-"))
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    }
}
