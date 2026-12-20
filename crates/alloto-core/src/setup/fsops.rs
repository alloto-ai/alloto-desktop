//! Filesystem primitives used by the setup executor.
//!
//! Client writes use same-directory, no-replace renames. The parent chain is
//! reopened from the filesystem root with no-follow directory descriptors and
//! every move is descriptor-relative, so a swapped parent path cannot redirect
//! a staged publish or a retained sibling. Displaced files stay named because
//! a client may still write to the old inode through an open handle. Codex's
//! `auth.json` is moved and checked by metadata only.
//!
//! New stages are created owner-only through the pinned parent; an inherited
//! ACL is stripped before any key-bearing bytes are written. Records persist
//! the source, stage and backup object identities plus the parent chain, and a
//! legacy record without that proof is recovery-only rather than being trusted
//! through a path or a hash alone.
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
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::types::{ErrorCode, Issue};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::fd::{AsRawFd, OwnedFd};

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
        pub fn acl_set_fd_np(fd: RawFd, acl: AclT, acl_type: i32) -> i32;
        pub fn acl_init(count: i32) -> AclT;
        pub fn acl_get_entry(acl: AclT, entry_id: i32, entry: *mut AclT) -> i32;
        pub fn acl_free(obj: *mut c_void) -> i32;
    }

    pub const ACL_FIRST_ENTRY: i32 = 0;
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

/// Stable identity of one filesystem object. It deliberately excludes size and
/// timestamps: a stage's bytes change after its identity is recorded, while the
/// inode that will be renamed into place does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectIdentity {
    pub device: u64,
    pub inode: u64,
}

impl ObjectIdentity {
    pub fn to_json(self) -> serde_json::Value {
        serde_json::json!({
            "device": self.device,
            "inode": self.inode,
        })
    }

    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        Some(Self {
            device: value.get("device")?.as_u64()?,
            inode: value.get("inode")?.as_u64()?,
        })
    }
}

/// One directory in the pinned parent chain from the filesystem root to a
/// client file's immediate parent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectoryIdentity {
    pub path: String,
    pub device: u64,
    pub inode: u64,
}

pub fn object_identity(path: &Path) -> Result<ObjectIdentity, Issue> {
    let identity = identity(path)?;
    Ok(ObjectIdentity {
        device: identity.device,
        inode: identity.inode,
    })
}

pub fn object_identity_matches(path: &Path, expected: ObjectIdentity) -> Result<bool, Issue> {
    if !path.try_exists().map_err(|error| Issue::io(path, &error))? {
        return Ok(false);
    }
    match object_identity(path) {
        Ok(current) => Ok(current == expected),
        Err(issue) => Err(issue),
    }
}

pub fn capture_parent_chain(path: &Path) -> Result<Vec<DirectoryIdentity>, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let parent = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        Ok(PinnedParent::open(parent)?.chain)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

/// Remove exactly the recorded object, through a pinned parent. A path that now
/// names another inode is left untouched and reported for recovery.
pub fn remove_object_if_matches(path: &Path, expected: ObjectIdentity) -> Result<bool, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        check_path(path)?;
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        PinnedParent::open(parent_path)?.unlink_if_object(name, expected)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (path, expected);
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

pub fn verify_parent_chain(chain: &[DirectoryIdentity]) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        PinnedParent::open_checked(chain).map(drop)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = chain;
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

pub fn sync_parent_chain(chain: &[DirectoryIdentity]) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        PinnedParent::open_checked(chain)?.sync()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = chain;
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

pub struct CapturedRead {
    pub file: Arc<File>,
    pub bytes: Vec<u8>,
    pub identity: ObjectIdentity,
}

pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, Issue> {
    Ok(read_optional_captured(path)?.map(|captured| captured.bytes))
}

/// Read a file through a no-follow descriptor and retain the exact descriptor
/// whose identity and bytes were captured.
pub fn read_optional_captured(path: &Path) -> Result<Option<CapturedRead>, Issue> {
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
    let identity = identity_platform(path, &metadata)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| Issue::io(path, &error))?;
    Ok(Some(CapturedRead {
        file: Arc::new(file),
        bytes,
        identity: ObjectIdentity {
            device: identity.device,
            inode: identity.inode,
        },
    }))
}

pub fn read_optional_with_identity(
    path: &Path,
) -> Result<Option<(Vec<u8>, ObjectIdentity)>, Issue> {
    Ok(read_optional_captured(path)?.map(|captured| (captured.bytes, captured.identity)))
}

fn hash_descriptor(file: &File, path: &Path) -> Result<(ObjectIdentity, ContentHash), Issue> {
    let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
    let identity = object_identity_from_metadata(&metadata);
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let length = metadata.len() as usize;
        let mut bytes = vec![0u8; length];
        let mut offset = 0usize;
        while offset < length {
            let read = file
                .read_at(&mut bytes[offset..], offset as u64)
                .map_err(|error| Issue::io(path, &error))?;
            if read == 0 {
                break;
            }
            offset += read;
        }
        bytes.truncate(offset);
        Ok((identity, hash_bytes(&bytes)))
    }
    #[cfg(not(unix))]
    {
        let _ = identity;
        Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(path.display().to_string()))
    }
}

/// Read bytes, object identity and hash from one no-follow descriptor. Two
/// separately opened files with identical bytes are not interchangeable.
pub fn read_verified_bytes(
    path: &Path,
) -> Result<Option<(Vec<u8>, ObjectIdentity, ContentHash)>, Issue> {
    let Some((bytes, identity)) = read_optional_with_identity(path)? else {
        return Ok(None);
    };
    let hash = hash_bytes(&bytes);
    Ok(Some((bytes, identity, hash)))
}

pub fn read_verified(path: &Path) -> Result<Option<(ObjectIdentity, ContentHash)>, Issue> {
    Ok(read_verified_bytes(path)?.map(|(_, identity, hash)| (identity, hash)))
}

pub fn verify_identity_and_hash(
    path: &Path,
    expected_identity: ObjectIdentity,
    expected_hash: ContentHash,
) -> Result<bool, Issue> {
    Ok(matches!(
        read_verified(path)?,
        Some((identity, hash)) if identity == expected_identity && hash == expected_hash
    ))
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
    #[cfg_attr(not(test), allow(dead_code))]
    pub bytes: Vec<u8>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub private: bool,
    pub expected: Option<ContentHash>,
    /// Object identity captured from the exact source inode read by the
    /// adapter. A hash alone cannot prove the same object was displaced.
    pub expected_identity: Option<ObjectIdentity>,
    /// The exact source descriptor retained from capture. Its identity and
    /// bytes are used for preflight and post-move verification.
    pub source_file: Option<Arc<File>>,
}

pub struct StagedFile {
    pub temp: PathBuf,
    /// Stable identity of the stage inode, recorded before any secret bytes
    /// are written into it.
    pub object: ObjectIdentity,
    /// Full identity after the bytes were written; used for opaque writes.
    pub file_identity: Option<FileIdentity>,
    /// Hash of the bytes actually written into the stage, if known.
    pub hash: Option<ContentHash>,
    parent: PinnedParent,
    name: std::ffi::OsString,
    private: bool,
    final_mode: u32,
    /// The exact descriptor returned by owner-only creation. All writes,
    /// fsyncs and identity checks go through this descriptor; the path is
    /// never reopened with O_TRUNC.
    file: File,
    /// A rollback stage must survive an interrupted rollback so recovery can
    /// verify and resume it.
    persist: bool,
}

impl StagedFile {
    pub fn parent_chain(&self) -> &[DirectoryIdentity] {
        self.parent.chain()
    }

    pub fn written_identity(&self) -> Result<FileIdentity, Issue> {
        self.file_identity.ok_or_else(|| {
            Issue::code(ErrorCode::RecoveryRequired).at_path(self.temp.display().to_string())
        })
    }

    pub fn disarm(&mut self) {
        self.persist = true;
    }

    fn read_bytes(&self) -> Result<Vec<u8>, Issue> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            let length = self
                .file
                .metadata()
                .map_err(|error| Issue::io(&self.temp, &error))?
                .len() as usize;
            let mut bytes = vec![0u8; length];
            let mut offset = 0usize;
            while offset < length {
                let read = self
                    .file
                    .read_at(&mut bytes[offset..], offset as u64)
                    .map_err(|error| Issue::io(&self.temp, &error))?;
                if read == 0 {
                    break;
                }
                offset += read;
            }
            bytes.truncate(offset);
            Ok(bytes)
        }
        #[cfg(not(unix))]
        {
            Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(self.temp.display().to_string()))
        }
    }

    fn verify_retained_identity(&self) -> Result<(), Issue> {
        let metadata = self
            .file
            .metadata()
            .map_err(|error| Issue::io(&self.temp, &error))?;
        let expected = self.written_identity()?;
        if object_identity_from_metadata(&metadata) != self.object
            || identity_platform(&self.temp, &metadata)? != expected
        {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged descriptor no longer names the inode Alloto created.",
            )
            .at_path(self.temp.display().to_string()));
        }
        verify_private_stage(&self.temp, &self.file, &metadata)
    }

    fn verify_retained(&self) -> Result<(), Issue> {
        let metadata = self
            .file
            .metadata()
            .map_err(|error| Issue::io(&self.temp, &error))?;
        if object_identity_from_metadata(&metadata) != self.object {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged descriptor no longer names the inode Alloto created.",
            )
            .at_path(self.temp.display().to_string()));
        }
        if self.private {
            verify_private_stage(&self.temp, &self.file, &metadata)?;
        }
        if let Some(expected) = self.hash
            && hash_bytes(&self.read_bytes()?) != expected
        {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged bytes and their identity disagree.",
            )
            .at_path(self.temp.display().to_string()));
        }
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if self.persist {
            return;
        }
        // Successful commits rename the stage away. Any other path must not
        // leave credential-bearing bytes behind; only remove the exact inode
        // Alloto staged, through the pinned parent descriptor.
        let _ = self.parent.unlink_if_object(&self.name, self.object);
    }
}

/// Stage an empty, owner-only file in the target directory. Its identity is
/// durable before any key-bearing bytes are written into it.
pub fn stage_empty(path: &Path, private: bool) -> Result<StagedFile, Issue> {
    check_path(path)?;
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    ensure_private_dirs(parent_path)?;
    let parent = PinnedParent::open(parent_path)?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alloto".to_owned());
    let final_mode = desired_mode(path, private);
    for _ in 0..32 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = std::ffi::OsString::from(format!(
            ".alloto-stage-{}-{counter}-{file_name}",
            std::process::id()
        ));
        match parent.create(&name, 0o600) {
            Ok((file, object)) => {
                parent.sync()?;
                return Ok(StagedFile {
                    temp: parent_path.join(&name),
                    object,
                    file_identity: None,
                    hash: None,
                    parent,
                    name,
                    private,
                    final_mode,
                    file,
                    persist: false,
                });
            }
            Err(issue) if issue.code == ErrorCode::Conflict => continue,
            Err(issue) => return Err(issue),
        }
    }
    Err(Issue::new(
        ErrorCode::FileBusy,
        "A staged file name could not be reserved.",
    )
    .at_path(path.display().to_string()))
}

/// Reserve an empty, owner-only file at an exact sibling name. The file has no
/// cleanup guard: it is the durable rollback stage recorded in the journal.
pub fn reserve_empty(path: &Path) -> Result<ObjectIdentity, Issue> {
    check_path(path)?;
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    ensure_private_dirs(parent_path)?;
    let parent = PinnedParent::open(parent_path)?;
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let (_file, object) = parent.create(name, 0o600)?;
    parent.sync()?;
    Ok(object)
}

/// Re-open a previously reserved stage through its pinned parent. The
/// descriptor is verified against the recorded identity before any data is
/// touched; no O_TRUNC happens before that check.
pub fn open_stage(
    path: &Path,
    expected: ObjectIdentity,
    chain: &[DirectoryIdentity],
    private: bool,
    final_mode: u32,
) -> Result<StagedFile, Issue> {
    check_path(path)?;
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let parent = PinnedParent::open(parent_path)?;
    if parent.chain() != chain {
        return Err(Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()));
    }
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let file = parent.open_existing_rdwr(name)?;
    let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
    if object_identity_from_metadata(&metadata) != expected {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The reserved stage path no longer names the inode Alloto created.",
        )
        .at_path(path.display().to_string()));
    }
    verify_private_stage(path, &file, &metadata)?;
    Ok(StagedFile {
        temp: path.to_path_buf(),
        object: expected,
        file_identity: None,
        hash: None,
        parent,
        name: name.to_owned(),
        private,
        final_mode,
        file,
        persist: false,
    })
}

/// Write the actual bytes into an already journaled empty stage. The retained
/// creation descriptor's identity is checked first; only then is the file
/// truncated and filled. A swapped path is never truncated.
pub fn fill_staged(staged: &mut StagedFile, bytes: &[u8]) -> Result<(), Issue> {
    fill_staged_with_proof(staged, bytes, false)
}

pub fn fill_staged_identity_only(staged: &mut StagedFile, bytes: &[u8]) -> Result<(), Issue> {
    fill_staged_with_proof(staged, bytes, true)
}

fn fill_staged_with_proof(staged: &mut StagedFile, bytes: &[u8], opaque: bool) -> Result<(), Issue> {
    let metadata = staged
        .file
        .metadata()
        .map_err(|error| Issue::io(&staged.temp, &error))?;
    let current = object_identity_from_metadata(&metadata);
    if current != staged.object {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The staged descriptor identity changed before its bytes were written.",
        )
        .at_path(staged.temp.display().to_string()));
    }
    match staged.parent.object_identity(&staged.name) {
        Ok(Some(current)) if current == staged.object => {}
        Ok(_) => {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged path no longer names the descriptor Alloto reserved.",
            )
            .at_path(staged.temp.display().to_string()));
        }
        Err(issue) => return Err(issue),
    }
    verify_private_stage(&staged.temp, &staged.file, &metadata)?;
    staged
        .file
        .set_len(0)
        .and_then(|()| staged.file.seek(SeekFrom::Start(0)).map(|_| ()))
        .and_then(|()| staged.file.write_all(bytes))
        .and_then(|()| staged.file.sync_all())
        .map_err(|error| Issue::io(&staged.temp, &error))?;
    if !staged.private {
        staged
            .parent
            .set_mode(&staged.file, staged.final_mode)
            .map_err(|error| Issue::io(&staged.temp, &error))?;
    }
    let metadata = staged
        .file
        .metadata()
        .map_err(|error| Issue::io(&staged.temp, &error))?;
    staged.file_identity = Some(identity_platform(&staged.temp, &metadata)?);
    staged.hash = (!opaque).then(|| hash_bytes(bytes));
    Ok(())
}

/// Stage sensitive bytes. The journaled transaction uses [`stage_empty`] and
/// [`fill_staged`] separately so the stage identity exists before secrets do.
pub fn stage_bytes(path: &Path, bytes: &[u8], private: bool) -> Result<StagedFile, Issue> {
    let mut staged = stage_empty(path, private)?;
    fill_staged(&mut staged, bytes)?;
    Ok(staged)
}

/// Remove a staged file only while it is still the inode Alloto created. A
/// mismatched or unreadable path is left untouched and reported, so user
/// content is never deleted.
fn discard_staged(staged: &StagedFile, mut issue: Issue) -> Issue {
    if staged.persist {
        return issue;
    }
    let removed = staged
        .parent
        .unlink_if_object(&staged.name, staged.object)
        .is_ok();
    if !removed {
        issue
            .message
            .push_str(" A staged copy could not be removed and needs review.");
        issue.path = Some(staged.temp.display().to_string());
    }
    issue
}

/// Commit a staged file only when the destination is still absent. Used for
/// the API-key `auth.json` Alloto creates after moving official auth aside.
pub fn commit_staged(staged: &StagedFile, path: &Path) -> Result<(), Issue> {
    let to_parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let to_name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if let Err(issue) = staged.verify_retained() {
        return Err(discard_staged(staged, issue));
    }
    if staged.hash.is_none() {
        return Err(discard_staged(
            staged,
            Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()),
        ));
    }
    match staged.parent.object_identity(&staged.name) {
        Ok(Some(current)) if current == staged.object => {}
        Ok(_) => {
            return Err(discard_staged(
                staged,
                Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The staged path no longer names the descriptor Alloto reserved.",
                )
                .at_path(staged.temp.display().to_string()),
            ));
        }
        Err(issue) => return Err(discard_staged(staged, issue)),
    }
    if to_parent_path != staged.parent.path() {
        return Err(discard_staged(
            staged,
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged file and its destination are not in the same directory.",
            )
            .at_path(path.display().to_string()),
        ));
    }
    if staged
        .parent
        .object_identity(to_name)
        .map_err(|issue| discard_staged(staged, issue))?
        .is_some()
    {
        return Err(discard_staged(
            staged,
            Issue::new(
                ErrorCode::Conflict,
                "The destination appeared while Alloto staged the new file.",
            )
            .at_path(path.display().to_string()),
        ));
    }
    if let Err(issue) = staged
        .parent
        .rename_noclobber_to(&staged.name, &staged.parent, to_name)
    {
        return Err(discard_staged(staged, issue));
    }
    staged.verify_retained()?;
    if staged.parent.object_identity(to_name)? != Some(staged.object) {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The published file identity and bytes do not match the reserved stage.",
        )
        .at_path(path.display().to_string()));
    }
    staged.parent.sync()
}

/// Publish an opaque credential without reading its bytes. Only the retained
/// descriptor identity, the linked name and the destination absence are
/// checked.
pub fn commit_staged_identity_only(staged: &StagedFile, path: &Path) -> Result<(), Issue> {
    let to_parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let to_name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if to_parent_path != staged.parent.path() {
        return Err(discard_staged(
            staged,
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged credential and its destination are not in the same directory.",
            )
            .at_path(path.display().to_string()),
        ));
    }
    if let Err(issue) = staged.verify_retained_identity() {
        return Err(discard_staged(staged, issue));
    }
    match staged.parent.object_identity(&staged.name) {
        Ok(Some(current)) if current == staged.object => {}
        Ok(_) => {
            return Err(discard_staged(
                staged,
                Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The staged path no longer names the descriptor Alloto reserved.",
                )
                .at_path(staged.temp.display().to_string()),
            ));
        }
        Err(issue) => return Err(discard_staged(staged, issue)),
    }
    if staged
        .parent
        .object_identity(to_name)
        .map_err(|issue| discard_staged(staged, issue))?
        .is_some()
    {
        return Err(discard_staged(
            staged,
            Issue::new(
                ErrorCode::Conflict,
                "The destination appeared while Alloto staged the new credential.",
            )
            .at_path(path.display().to_string()),
        ));
    }
    if let Err(issue) = staged
        .parent
        .rename_noclobber_to(&staged.name, &staged.parent, to_name)
    {
        return Err(discard_staged(staged, issue));
    }
    staged.verify_retained_identity()?;
    match staged.parent.object_identity(to_name) {
        Ok(Some(current)) if current == staged.object => {}
        Ok(_) => {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The published credential did not keep its object identity.",
            )
            .at_path(path.display().to_string()));
        }
        Err(issue) => return Err(issue),
    }
    staged.parent.sync()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug)]
struct PinnedParent {
    dir: OwnedFd,
    path: PathBuf,
    chain: Vec<DirectoryIdentity>,
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
#[derive(Debug)]
struct PinnedParent {
    path: PathBuf,
    chain: Vec<DirectoryIdentity>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl PinnedParent {
    fn open_checked(chain: &[DirectoryIdentity]) -> Result<Self, Issue> {
        let last = chain.last().ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
        let parent = Self::open(Path::new(&last.path))?;
        if parent.chain != chain {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        Ok(parent)
    }

    fn sync(&self) -> Result<(), Issue> {
        rustix::fs::fsync(&self.dir).map_err(|error| io_issue(&self.path, error))
    }

    fn open(path: &Path) -> Result<Self, Issue> {
        use rustix::fs::{FileType, Mode, OFlags};
        use std::path::Component;

        if !path.is_absolute() {
            return Err(Issue::code(ErrorCode::UnsafePath));
        }
        let relative = path
            .strip_prefix("/")
            .map_err(|_| Issue::code(ErrorCode::UnsafePath))?;
        if relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(Issue::code(ErrorCode::UnsafePath));
        }
        let root = rustix::fs::open("/", OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
            .map_err(|error| io_issue(path, error))?;
        let root_stat = rustix::fs::fstat(&root).map_err(|error| io_issue(path, error))?;
        let mut chain = vec![DirectoryIdentity {
            path: "/".to_owned(),
            device: root_stat.st_dev as u64,
            inode: root_stat.st_ino,
        }];
        let mut dir = root;
        let mut current = PathBuf::from("/");
        for component in relative.components() {
            let Component::Normal(name) = component else {
                unreachable!()
            };
            let next = rustix::fs::openat(
                &dir,
                name,
                OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| io_issue(path, error))?;
            let stat = rustix::fs::fstat(&next).map_err(|error| io_issue(path, error))?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
                return Err(Issue::code(ErrorCode::UnsafePath));
            }
            current.push(name);
            chain.push(DirectoryIdentity {
                path: current.display().to_string(),
                device: stat.st_dev as u64,
                inode: stat.st_ino,
            });
            dir = next;
        }
        Ok(Self {
            dir,
            path: path.to_path_buf(),
            chain,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn chain(&self) -> &[DirectoryIdentity] {
        &self.chain
    }

    fn create(&self, name: &std::ffi::OsStr, mode: u32) -> Result<(File, ObjectIdentity), Issue> {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::openat(
            &self.dir,
            name,
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(mode as u16),
        )
        .map_err(|error| {
            if error == rustix::io::Errno::EXIST {
                Issue::code(ErrorCode::Conflict)
            } else {
                io_issue(&self.path.join(name), error)
            }
        })?;
        let file = File::from(fd);
        let metadata = file
            .metadata()
            .map_err(|error| Issue::io(&self.path.join(name), &error))?;
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() } as u32;
        let private = metadata.is_file()
            && metadata.uid() == euid
            && metadata.mode() & 0o077 == 0
            && metadata.nlink() == 1;
        #[cfg(target_os = "macos")]
        let acl_clear = private && clear_inherited_acl(file.as_raw_fd());
        #[cfg(target_os = "linux")]
        let acl_clear = private && native_acl_is_clear(file.as_raw_fd());
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let acl_clear = private;
        if !acl_clear {
            let _ = rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty());
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "A new private file could not be created owner-only without an inherited ACL.",
            )
            .at_path(self.path.join(name).display().to_string()));
        }
        Ok((
            file,
            ObjectIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
        ))
    }

    fn open_existing_rdwr(&self, name: &std::ffi::OsStr) -> Result<File, Issue> {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::openat(
            &self.dir,
            name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| io_issue(&self.path.join(name), error))?;
        Ok(File::from(fd))
    }

    fn set_mode(&self, file: &File, mode: u32) -> std::io::Result<()> {
        use rustix::fs::Mode;
        rustix::fs::fchmod(file, Mode::from_bits_truncate(mode as u16))
            .map_err(|error| std::io::Error::from_raw_os_error(error.raw_os_error()))
    }

    fn object_identity(&self, name: &std::ffi::OsStr) -> Result<Option<ObjectIdentity>, Issue> {
        use rustix::fs::{AtFlags, FileType};
        match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(Issue::code(ErrorCode::UnsafePath));
                }
                Ok(Some(ObjectIdentity {
                    device: stat.st_dev as u64,
                    inode: stat.st_ino,
                }))
            }
            Err(error) if error == rustix::io::Errno::NOENT => Ok(None),
            Err(error) => Err(io_issue(&self.path.join(name), error)),
        }
    }

    fn unlink_if_object(
        &self,
        name: &std::ffi::OsStr,
        expected: ObjectIdentity,
    ) -> Result<bool, Issue> {
        match self.object_identity(name)? {
            Some(current) if current == expected => {
                rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty())
                    .map_err(|error| io_issue(&self.path.join(name), error))?;
                Ok(true)
            }
            Some(_) => Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "A staged path no longer names the inode Alloto created; it was left in place.",
            )
            .at_path(self.path.join(name).display().to_string())),
            None => Ok(false),
        }
    }

    fn rename_noclobber_to(
        &self,
        from: &std::ffi::OsStr,
        to_parent: &PinnedParent,
        to: &std::ffi::OsStr,
    ) -> Result<(), Issue> {
        rustix::fs::renameat_with(
            &self.dir,
            from,
            &to_parent.dir,
            to,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|error| rename_issue(&to_parent.path.join(to), error))
    }

    fn rename_replace_to(
        &self,
        from: &std::ffi::OsStr,
        to_parent: &PinnedParent,
        to: &std::ffi::OsStr,
    ) -> Result<(), Issue> {
        rustix::fs::renameat(&self.dir, from, &to_parent.dir, to)
            .map_err(|error| rename_issue(&to_parent.path.join(to), error))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl PinnedParent {
    fn sync(&self) -> Result<(), Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn open(path: &Path) -> Result<Self, Issue> {
        Ok(Self {
            path: path.to_path_buf(),
            chain: Vec::new(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn chain(&self) -> &[DirectoryIdentity] {
        &self.chain
    }

    fn create(&self, _name: &std::ffi::OsStr, _mode: u32) -> Result<(File, ObjectIdentity), Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn open_existing_rdwr(&self, _name: &std::ffi::OsStr) -> Result<File, Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn set_mode(&self, _file: &File, _mode: u32) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "private staged writes are not supported on this platform",
        ))
    }

    fn object_identity(&self, _name: &std::ffi::OsStr) -> Result<Option<ObjectIdentity>, Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn unlink_if_object(
        &self,
        _name: &std::ffi::OsStr,
        _expected: ObjectIdentity,
    ) -> Result<bool, Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn rename_noclobber_to(
        &self,
        _from: &std::ffi::OsStr,
        _to_parent: &PinnedParent,
        _to: &std::ffi::OsStr,
    ) -> Result<(), Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn rename_replace_to(
        &self,
        _from: &std::ffi::OsStr,
        _to_parent: &PinnedParent,
        _to: &std::ffi::OsStr,
    ) -> Result<(), Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn object_identity_from_metadata(metadata: &fs::Metadata) -> ObjectIdentity {
    use std::os::unix::fs::MetadataExt;
    ObjectIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn object_identity_from_metadata(_metadata: &fs::Metadata) -> ObjectIdentity {
    ObjectIdentity {
        device: 0,
        inode: 0,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn io_issue(path: &Path, error: rustix::io::Errno) -> Issue {
    let raw = error.raw_os_error();
    if raw == libc::ELOOP || raw == libc::ENOTDIR {
        return Issue::new(
            ErrorCode::UnsafePath,
            "A link or non-directory is not allowed in a client path.",
        )
        .at_path(path.display().to_string());
    }
    Issue::io(path, &std::io::Error::from_raw_os_error(raw))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn rename_issue(path: &Path, error: rustix::io::Errno) -> Issue {
    let raw = error.raw_os_error();
    let code = if raw == libc::EEXIST || raw == libc::ENOTEMPTY {
        ErrorCode::Conflict
    } else {
        ErrorCode::UnsupportedReplace
    };
    Issue::new(code, error.to_string()).at_path(path.display().to_string())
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
    // missing ACL is reported as NULL/ENOENT; an ACL with no entries grants
    // nothing and is as safe as absent. Any entry is a refusal.
    acl_is_empty_or_missing(fd)
}

/// A newly created file may inherit an ACL from its parent directory. Strip it
/// before any key-bearing bytes are written; an empty ACL is accepted.
#[cfg(target_os = "macos")]
fn clear_inherited_acl(fd: std::os::fd::RawFd) -> bool {
    if acl_is_empty_or_missing(fd) {
        return true;
    }
    let empty = unsafe { macos_acl::acl_init(0) };
    if empty.is_null() {
        return false;
    }
    let result = unsafe { macos_acl::acl_set_fd_np(fd, empty, macos_acl::ACL_TYPE_EXTENDED) };
    unsafe {
        macos_acl::acl_free(empty);
    }
    result == 0 && acl_is_empty_or_missing(fd)
}

#[cfg(target_os = "macos")]
fn acl_is_empty_or_missing(fd: std::os::fd::RawFd) -> bool {
    let acl = unsafe { macos_acl::acl_get_fd_np(fd, macos_acl::ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
    }
    let mut entry: macos_acl::AclT = std::ptr::null_mut();
    let first = unsafe { macos_acl::acl_get_entry(acl, macos_acl::ACL_FIRST_ENTRY, &mut entry) };
    let error = std::io::Error::last_os_error();
    unsafe {
        macos_acl::acl_free(acl);
    }
    // An empty ACL reports EINVAL for its first entry; a real entry returns 0.
    first != 0 && error.raw_os_error() == Some(libc::EINVAL)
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

fn verify_private_stage(path: &Path, file: &File, metadata: &fs::Metadata) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if metadata.is_file()
        && single_link(file, metadata)
        && private_metadata(metadata, unsafe { libc::geteuid() })
        && native_acl_is_clear(file.as_raw_fd())
    {
        return Ok(());
    }
    let _ = (file, metadata);
    Err(retention_refused(path))
}

/// Place staged bytes without overwriting a concurrent save at the live path.
///
/// `displaced` is the transaction's reserved sibling for the old file.
/// `None` for the expected hash requires the target to remain absent.
fn verify_retained_source(write: &StagedWrite, staged: &StagedFile) -> Result<(), Issue> {
    let Some(source) = &write.source_file else {
        return verify_source(write, &write.path);
    };
    let (identity, hash) = hash_descriptor(source, &write.path)?;
    if Some(hash) != write.expected
        || write
            .expected_identity
            .is_some_and(|expected| identity != expected)
    {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The retained source descriptor identity or bytes changed; nothing was changed.",
        )
        .at_path(write.path.display().to_string()));
    }
    let name = write
        .path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if staged.parent.object_identity(name)? != Some(identity) {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The source path no longer names the retained source object; nothing was changed.",
        )
        .at_path(write.path.display().to_string()));
    }
    Ok(())
}

fn verify_source(write: &StagedWrite, path: &Path) -> Result<(), Issue> {
    match read_verified(path)? {
        Some((identity, hash))
            if Some(hash) == write.expected
                && write
                    .expected_identity
                    .is_none_or(|expected| identity == expected) =>
        {
            Ok(())
        }
        Some(_) => Err(Issue::new(
            ErrorCode::Conflict,
            "The file identity or bytes changed after Alloto read them; nothing was changed.",
        )
        .at_path(path.display().to_string())),
        None if write.expected.is_none() => Ok(()),
        None => Err(Issue::new(
            ErrorCode::Conflict,
            "The file disappeared after Alloto read it; nothing was changed.",
        )
        .at_path(path.display().to_string())),
    }
}

#[cfg(test)]
pub fn write_atomic(write: &StagedWrite, displaced: &Path) -> Result<(), Issue> {
    // Refuse before staging whenever possible, so a failed preflight cannot
    // leave key-bearing bytes in the client directory.
    verify_source(write, &write.path)?;
    if write.expected.is_some() {
        ensure_retention_eligible(&write.path)?;
    }
    let mut staged = stage_empty(&write.path, write.private)?;
    fill_staged(&mut staged, &write.bytes)?;
    write_atomic_prepared(write, &staged, displaced)
}

/// Place an already journaled stage without overwriting a concurrent save at
/// the live path. The captured source object identity, not only its hash, is
/// checked before and after the displacement.
pub fn write_atomic_prepared(
    write: &StagedWrite,
    staged: &StagedFile,
    displaced: &Path,
) -> Result<(), Issue> {
    let path = &write.path;
    if staged.parent.path() != path.parent().unwrap_or_else(|| Path::new("")) {
        return Err(discard_staged(
            staged,
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged file is not beside its destination.",
            )
            .at_path(path.display().to_string()),
        ));
    }
    if let Err(issue) = verify_retained_source(write, staged) {
        return Err(discard_staged(staged, issue));
    }
    // Check before publishing so a refusal cannot leave a secret-bearing temp
    // file in the client directory. Every displaced config is validated,
    // whether or not Alloto's replacement bytes are marked private.
    if write.expected.is_some()
        && let Err(issue) = ensure_retention_eligible(path)
    {
        return Err(discard_staged(staged, issue));
    }

    let result = (|| {
        if let Some(expected) = write.expected {
            displace_verified(
                path,
                displaced,
                expected,
                write.expected_identity,
                write.source_file.as_deref(),
                Some(&staged.parent),
            )?;
        }
        // No-replace also protects a new file created after the displacement.
        commit_staged(staged, path).map_err(|mut issue| {
            if write.expected.is_some() {
                issue
                    .message
                    .push_str(" The displaced file was retained beside the target.");
                issue.path = Some(displaced.display().to_string());
            }
            issue
        })
    })();
    result.map_err(|issue| discard_staged(staged, issue))
}

#[cfg(test)]
pub fn preserve_owned(path: &Path, displaced: &Path, expected: ContentHash) -> Result<(), Issue> {
    preserve_owned_verified(path, displaced, expected, None)
}

/// Move exactly the captured object to a sibling. The source identity and hash
/// are read from one descriptor before the move, and the moved object is
/// verified again after the no-replace rename.
pub fn move_verified(
    from: &Path,
    to: &Path,
    expected_identity: ObjectIdentity,
    expected_hash: ContentHash,
) -> Result<(), Issue> {
    let Some((_, identity, hash)) = read_verified_bytes(from)? else {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file disappeared before it could be moved.",
        )
        .at_path(from.display().to_string()));
    };
    if identity != expected_identity || hash != expected_hash {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file identity or bytes changed before the move; it was left in place.",
        )
        .at_path(from.display().to_string()));
    }
    archive_noclobber(from, to)?;
    if !verify_identity_and_hash(to, expected_identity, expected_hash)? {
        let restored = archive_noclobber(to, from).is_ok();
        return Err(if restored {
            Issue::new(
                ErrorCode::Conflict,
                "The moved file did not keep the captured identity; it was put back.",
            )
            .at_path(from.display().to_string())
        } else {
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The moved file did not keep the captured identity; it was preserved beside the file.",
            )
            .at_path(to.display().to_string())
        });
    }
    Ok(())
}

pub fn preserve_owned_verified(
    path: &Path,
    displaced: &Path,
    expected: ContentHash,
    expected_identity: Option<ObjectIdentity>,
) -> Result<(), Issue> {
    let Some((identity, hash)) = read_verified(path)? else {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file disappeared after Alloto wrote it; nothing was moved.",
        )
        .at_path(path.display().to_string()));
    };
    if hash != expected || expected_identity.is_some_and(|expected| identity != expected) {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto wrote it; nothing was moved.",
        )
        .at_path(path.display().to_string()));
    }
    ensure_retention_eligible(path)?;
    displace_verified(path, displaced, expected, expected_identity, None, None)
}

fn displace_verified(
    path: &Path,
    displaced: &Path,
    expected: ContentHash,
    expected_identity: Option<ObjectIdentity>,
    source_file: Option<&File>,
    parent: Option<&PinnedParent>,
) -> Result<(), Issue> {
    let (captured_identity, captured_hash) = if let Some(file) = source_file {
        hash_descriptor(file, path)?
    } else {
        let Some(captured) = read_verified(path)? else {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The file disappeared after Alloto captured it; nothing was moved.",
            )
            .at_path(path.display().to_string()));
        };
        captured
    };
    if captured_hash != expected
        || expected_identity.is_some_and(|expected| captured_identity != expected)
    {
        // A competing save is still in place. Its bytes and the captured
        // baseline copy are both preserved; nothing is renamed.
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto captured it; the newer contents were kept.",
        )
        .at_path(path.display().to_string()));
    }
    if let Some(parent) = parent {
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if parent.object_identity(name)? != Some(captured_identity) {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The source path no longer names the retained source object; nothing was moved.",
            )
            .at_path(path.display().to_string()));
        }
    }
    archive_noclobber(path, displaced)?;
    let verified = if let Some(file) = source_file {
        let (identity, hash) = hash_descriptor(file, displaced)?;
        let displaced_parent = displaced
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let displaced_name = displaced
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        identity == captured_identity
            && hash == captured_hash
            && PinnedParent::open(displaced_parent)?.object_identity(displaced_name)?
                == Some(captured_identity)
    } else {
        matches!(
            read_verified(displaced),
            Ok(Some((identity, hash)))
                if identity == captured_identity && hash == captured_hash
        )
    };
    if !verified {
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
    Ok(())
}

/// Only for internal state, under the global setup lock. Unlike client files,
/// this must never have a replacement window in which the live path is absent.
pub fn replace_locked_state(
    path: &Path,
    bytes: &[u8],
    expected: Option<ContentHash>,
) -> Result<(), Issue> {
    let mut staged = stage_empty(path, true)?;
    fill_staged(&mut staged, bytes)?;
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
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if parent_path != staged.parent.path() {
        return Err(discard_staged(
            &staged,
            Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()),
        ));
    }
    if let Err(issue) = staged.verify_retained() {
        return Err(discard_staged(&staged, issue));
    }
    if let Err(issue) = staged
        .parent
        .rename_replace_to(&staged.name, &staged.parent, name)
    {
        return Err(discard_staged(&staged, issue));
    }
    let Some(hash) = staged.hash else {
        return Err(Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()));
    };
    if !verify_identity_and_hash(path, staged.object, hash)? {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The internal state identity and bytes changed before they became visible.",
        )
        .at_path(path.display().to_string()));
    }
    sync_parent(parent_path)?;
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
    if let Some(parent) = target.parent() {
        ensure_private_dirs(parent)?;
    }
    // `stage_bytes` creates the file owner-only and only then writes the
    // key-bearing bytes. The final rename refuses to replace an existing name.
    let staged = stage_bytes(path, bytes, private)?;
    commit_staged(&staged, path)
}

pub(crate) fn sync_directory(path: &Path) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        PinnedParent::open(path)?.sync()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    sync_parent(path)
}

fn sync_parent(parent: &Path) -> Result<(), Issue> {
    #[cfg(unix)]
    {
        let directory = File::open(parent).map_err(|error| Issue::io(parent, &error))?;
        directory
            .sync_all()
            .map_err(|error| Issue::io(parent, &error))?;
    }
    let _ = parent;
    Ok(())
}

/// Create only missing client directories owner-only. Existing directories are
/// left at their current mode; every component is checked as a real directory.
pub(crate) fn ensure_private_dirs(path: &Path) -> Result<(), Issue> {
    if !path.is_absolute() {
        return Err(Issue::code(ErrorCode::UnsafePath));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut cursor = PathBuf::new();
        for component in path.components() {
            match component {
                std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                    cursor.push(component);
                    continue;
                }
                std::path::Component::Normal(name) => cursor.push(name),
                _ => return Err(Issue::code(ErrorCode::UnsafePath)),
            }
            match fs::symlink_metadata(&cursor) {
                Ok(metadata) => {
                    if super::paths::is_link(&metadata) || !metadata.is_dir() {
                        return Err(Issue::new(
                            ErrorCode::UnsafePath,
                            "A symlink or non-directory is not allowed in a client path.",
                        )
                        .at_path(cursor.display().to_string()));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&cursor)
                        .map_err(|error| Issue::io(&cursor, &error))?;
                    if let Some(parent) = cursor.parent() {
                        sync_parent(parent)?;
                    }
                }
                Err(error) => return Err(Issue::io(&cursor, &error)),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path).map_err(|error| Issue::io(path, &error))
    }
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
        sync_parent(parent)?;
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
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let from_parent = from
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let to_parent = to
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let from_name = from
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let to_name = to
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let from_pinned = PinnedParent::open(from_parent)?;
        let to_pinned = PinnedParent::open(to_parent)?;
        from_pinned.rename_noclobber_to(from_name, &to_pinned, to_name)?;
        from_pinned.sync()?;
        if from_pinned.chain != to_pinned.chain {
            to_pinned.sync()?;
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        rename_noclobber(from, to)?;
        for parent in [from.parent(), to.parent()].into_iter().flatten() {
            sync_parent(parent)?;
        }
        Ok(())
    }
}

/// Rename without replacing an existing destination. This is the only move
/// used for Codex's opaque auth file: the source inode is preserved and no
/// bytes are read or copied. On Unix the parents are opened as pinned
/// descriptors and the move is `renameat`-relative, so a swapped parent path
/// cannot redirect it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn rename_noclobber(from: &Path, to: &Path) -> Result<(), Issue> {
    let from_parent = from
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let to_parent = to
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let from_name = from
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let to_name = to
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    PinnedParent::open(from_parent)?.rename_noclobber_to(
        from_name,
        &PinnedParent::open(to_parent)?,
        to_name,
    )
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
        ensure_private_dirs(parent)?;
        protect_directory(parent);
    }
    write_new(path, path, bytes, true)?;
    if let Some(parent) = path.parent() {
        sync_parent(parent)?;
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
            expected_identity: None,
            source_file: None,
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
            expected_identity: None,
            source_file: None,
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
            expected_identity: None,
            source_file: None,
        };

        assert!(write_atomic(&write, &displaced).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), secret);
        assert_eq!(
            std::fs::read(&displaced).unwrap(),
            b"user's displaced content"
        );
        assert_no_staged_leftovers(dir.path());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_descriptor_relative_move_never_replaces_an_existing_destination() {
        let dir = super::super::execute::test_tempdir();
        let from = dir.path().join("from");
        let to = dir.path().join("to");
        std::fs::write(&from, b"original").unwrap();
        std::fs::write(&to, b"destination").unwrap();

        assert_eq!(
            rename_noclobber(&from, &to).unwrap_err().code,
            ErrorCode::Conflict
        );
        assert_eq!(std::fs::read(&from).unwrap(), b"original");
        assert_eq!(std::fs::read(&to).unwrap(), b"destination");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_pinned_parent_refuses_a_symlinked_component() {
        use std::os::unix::fs::symlink;
        let dir = super::super::execute::test_tempdir();
        let link = dir.path().join("linked-dir");
        symlink(dir.path(), &link).unwrap();
        let error = PinnedParent::open(&link).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[cfg(unix)]
    #[test]
    fn a_swapped_stage_name_is_never_filled() {
        let dir = super::super::execute::test_tempdir();
        let target = dir.path().join("settings.json");
        let mut staged = stage_empty(&target, true).unwrap();
        let original = staged.temp.clone();
        let moved = dir.path().join(".moved-stage");
        std::fs::rename(&original, &moved).unwrap();
        std::fs::write(&original, b"keep").unwrap();

        let error = fill_staged(&mut staged, b"sk-synthetic-secret").unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(&original).unwrap(), b"keep");
        assert_eq!(std::fs::read(&moved).unwrap(), b"");
    }

    #[cfg(unix)]
    #[test]
    fn a_swapped_stage_name_is_never_published() {
        let dir = super::super::execute::test_tempdir();
        let target = dir.path().join("settings.json");
        let staged = stage_bytes(&target, b"alloto", true).unwrap();
        let original = staged.temp.clone();
        let moved = dir.path().join(".moved-stage");
        std::fs::rename(&original, &moved).unwrap();
        std::fs::write(&original, b"keep").unwrap();

        assert!(commit_staged(&staged, &target).is_err());
        assert!(!target.exists());
        assert_eq!(std::fs::read(&original).unwrap(), b"keep");
        assert_eq!(std::fs::read(&moved).unwrap(), b"alloto");
    }

    #[cfg(unix)]
    #[test]
    fn identical_bytes_on_a_new_inode_are_not_the_captured_source() {
        let dir = super::super::execute::test_tempdir();
        let target = dir.path().join("settings.json");
        std::fs::write(&target, b"same").unwrap();
        let (identity, hash) = read_verified(&target).unwrap().unwrap();
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"same").unwrap();
        std::fs::rename(&replacement, &target).unwrap();
        let (new_identity, new_hash) = read_verified(&target).unwrap().unwrap();
        assert_eq!(new_hash, hash);
        assert_ne!(new_identity, identity);

        let staged = stage_bytes(&target, b"alloto", true).unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash),
            expected_identity: Some(identity),
            source_file: None,
        };
        let displaced = dir.path().join(".alloto-displaced-test");
        let error = write_atomic_prepared(&write, &staged, &displaced).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&target).unwrap(), b"same");
        assert!(!displaced.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_replaced_source_with_a_retained_descriptor_is_not_displaced() {
        let dir = super::super::execute::test_tempdir();
        let target = dir.path().join("settings.json");
        std::fs::write(&target, b"same").unwrap();
        let captured = read_optional_captured(&target).unwrap().unwrap();
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"same").unwrap();
        std::fs::rename(&replacement, &target).unwrap();

        let staged = stage_bytes(&target, b"alloto", true).unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"same")),
            expected_identity: Some(captured.identity),
            source_file: Some(captured.file),
        };
        let displaced = dir.path().join(".alloto-displaced-test");
        let error = write_atomic_prepared(&write, &staged, &displaced).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&target).unwrap(), b"same");
        assert!(!displaced.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_stage_object_identity_is_stable_across_writing_bytes() {
        let dir = super::super::execute::test_tempdir();
        let path = dir.path().join("settings.json");
        let mut staged = stage_empty(&path, true).unwrap();
        let before = staged.object;
        fill_staged(&mut staged, b"sk-synthetic-secret").unwrap();
        assert_eq!(staged.object, before);
        assert_eq!(object_identity(&staged.temp).unwrap(), before);
        assert!(staged.temp.exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn reopened_restore_stage_requires_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let path = dir.path().join("empty-stage");
        let identity = reserve_empty(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let parents = capture_parent_chain(&path).unwrap();
        let Err(issue) = open_stage(&path, identity, &parents, true, 0o600) else {
            panic!("recovery accepted a non-private stage");
        };
        assert_eq!(issue.code, ErrorCode::UnsafePath);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_inherited_acl_is_cleared_before_key_bytes_are_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let status = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit"])
            .arg(dir.path())
            .status()
            .expect("run chmod");
        assert!(status.success(), "add a synthetic inheritable ACL");
        let path = dir.path().join("settings.json");
        let mut staged = stage_empty(&path, true).unwrap();
        let acl_clear = {
            use std::os::fd::AsRawFd;
            let file = File::open(&staged.temp).unwrap();
            acl_is_empty_or_missing(file.as_raw_fd())
        };
        assert!(acl_clear, "a new stage must not inherit an ACL");
        fill_staged(&mut staged, b"sk-synthetic-secret").unwrap();
        let metadata = fs::metadata(&staged.temp).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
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
            expected_identity: None,
            source_file: None,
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
