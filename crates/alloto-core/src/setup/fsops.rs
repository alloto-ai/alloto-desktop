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
//! editor's open handle. Legacy siblings require an owner-private file and
//! directory. With a private rollback destination, ordinary configurations may
//! be `0644` in an owned `0755` directory; group/other write, special mode bits
//! and native ACLs are still refused, and existing modes are not changed.
//! Both are opened and checked through pinned descriptors; macOS extended ACLs
//! and Linux POSIX ACLs are inspected. Platforms or paths where that cannot be
//! proven are refused. Modes are never changed to make a file eligible, and no
//! retained file is removed automatically.
//!
//! New transactions displace client files into the owner-only rollback
//! directory under the private state root instead of leaving them beside the
//! client. Every such move is an exclusive, descriptor-relative rename between
//! two pinned parents on the same filesystem; source and destination identity,
//! mode and both directory chains are proven and synced. No copy/delete
//! fallback exists, so a cross-device move is refused before any rename.
//!
//! Sibling, live and official-auth reproof runs through the recorded parent
//! chain as well. Opaque auth checks use metadata only; credential bytes are
//! never read.

#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
#[cfg(not(windows))]
use std::io::Read;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::types::{ErrorCode, Issue};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::fd::{AsRawFd, OwnedFd};

#[cfg(windows)]
mod private_win32;

#[cfg_attr(not(windows), allow(dead_code))] // only Windows reaches WSL2
mod wsl;
pub(crate) use wsl::{
    ANTIGRAVITY_ADMIN_SETTINGS_PATH, AntigravityGatewayEnvPresence, GROK_SYSTEM_REQUIREMENTS_PATH,
    GooseProviderKind, GooseProvidersListing, WindowsWslWorld, goose_custom_providers_logical_dir,
};
#[cfg(test)]
pub(crate) use wsl::{
    GooseProviderLeaf, MAX_GOOSE_PROVIDER_ENTRIES, MAX_GOOSE_PROVIDER_FILE_BYTES,
    MAX_GOOSE_PROVIDER_NAME_BYTES, MAX_GOOSE_PROVIDER_TOTAL_BYTES, MAX_GROK_REQUIREMENTS_BYTES,
};

#[cfg(windows)]
use private_win32::PinnedParent;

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
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        Ok(PinnedParent::open(parent)?.chain().to_vec())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = path;
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

/// Capture the pinned chain including the directory itself, not its parent.
/// Used for the private rollback directory that receives displaced files.
pub fn capture_directory_chain(path: &Path) -> Result<Vec<DirectoryIdentity>, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        Ok(PinnedParent::open(path)?.chain().to_vec())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = path;
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

/// Verify, through one pinned descriptor, that a directory itself is owned by
/// the effective user with exactly `0700` and no native ACL. Existing
/// directories are never chmodded to make this pass.
pub fn verify_private_directory(path: &Path) -> Result<(), Issue> {
    PinnedParent::open(path)?.verify_private()
}

/// Verify, through one pinned descriptor, an existing directory that may be
/// group/other-readable (an owned `0755` product directory). It must be owned
/// by the effective user, grant no group or other write, carry no setuid,
/// setgid or sticky bit, and have no native ACL. The path is opened without
/// following a symlink in any component and is never chmodded.
#[cfg(feature = "test-endpoint")]
pub fn verify_owned_directory(path: &Path) -> Result<(), Issue> {
    PinnedParent::open(path)?.verify_owned()
}

pub fn verify_private_parent_chain(chain: &[DirectoryIdentity]) -> Result<(), Issue> {
    PinnedParent::open_checked(chain)?.verify_private()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl PinnedParent {
    fn verify_private(&self) -> Result<(), Issue> {
        self.verify_directory(true)
    }

    #[cfg(feature = "test-endpoint")]
    fn verify_owned(&self) -> Result<(), Issue> {
        self.verify_directory(false)
    }

    fn verify_directory(&self, owner_only: bool) -> Result<(), Issue> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let stat =
                rustix::fs::fstat(&self.dir).map_err(|error| io_issue(self.path(), error))?;
            let euid = unsafe { libc::geteuid() } as u32;
            let mode = stat.st_mode & 0o7777;
            let mode_ok = if owner_only {
                mode == 0o700
            } else {
                mode & 0o022 == 0 && mode & 0o7000 == 0
            };
            if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::Directory
                || stat.st_uid != euid
                || !mode_ok
                || !native_acl_is_clear(self.dir.as_raw_fd())
                || !default_acl_is_clear(self.dir.as_raw_fd())
            {
                return Err(Issue::new(
                    ErrorCode::UnsafePath,
                    if owner_only {
                        "The private rollback directory is not owner-only with no ACL."
                    } else {
                        "The directory is not owned safely with no ACL."
                    },
                )
                .at_path(self.path().display().to_string()));
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = owner_only;
            Err(Issue::code(ErrorCode::UnsupportedReplace))
        }
    }
}

/// Remove exactly the recorded object, through a pinned parent. A path that now
/// names another inode is left untouched and reported for recovery.
pub fn remove_object_if_matches(path: &Path, expected: ObjectIdentity) -> Result<bool, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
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
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (path, expected);
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

pub fn verify_parent_chain(chain: &[DirectoryIdentity]) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        PinnedParent::open_checked(chain).map(drop)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = chain;
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

pub fn sync_parent_chain(chain: &[DirectoryIdentity]) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        PinnedParent::open_checked(chain)?.sync()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = chain;
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

pub struct CapturedRead {
    pub file: Arc<File>,
    pub bytes: Vec<u8>,
    pub identity: ObjectIdentity,
    /// Permission bits taken from the exact descriptor whose bytes and identity
    /// were captured. Mode is never inferred from the path later.
    pub mode: u32,
}

/// Where the official credential currently is, proven through one checked
/// parent descriptor without reading bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueState {
    /// The retained backup name is present and the live name is absent.
    BackupPresent,
    /// The recorded object is already back at the live name.
    LivePresent,
}

pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, Issue> {
    Ok(read_optional_captured(path)?.map(|captured| captured.bytes))
}

/// Read a file through a no-follow descriptor and retain the exact descriptor
/// whose identity and bytes were captured.
pub fn read_optional_captured(path: &Path) -> Result<Option<CapturedRead>, Issue> {
    check_path(path)?;
    #[cfg(windows)]
    {
        read_optional_captured_pinned(path)
    }
    #[cfg(not(windows))]
    {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Issue::io(path, &error)),
        };
        let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
        if !metadata.is_file() || super::paths::is_link(&metadata) || !single_link(&file, &metadata)
        {
            return Err(Issue::code(ErrorCode::UnsafePath).at_path(path.display().to_string()));
        }
        let identity = identity_platform(path, &metadata)?;
        let mode = mode_from_metadata(&metadata);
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
            mode,
        }))
    }
}

/// Open the containing directory relative to the volume device and read the
/// entry through that handle. A missing parent means the entry is absent; any
/// other parent failure is reported rather than re-resolved by path.
#[cfg(windows)]
fn read_optional_captured_pinned(path: &Path) -> Result<Option<CapturedRead>, Issue> {
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    match PinnedParent::open(parent_path) {
        Ok(parent) => parent.read_captured(name),
        Err(issue) => match std::fs::symlink_metadata(parent_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(issue),
        },
    }
}

pub fn read_optional_with_identity(
    path: &Path,
) -> Result<Option<(Vec<u8>, ObjectIdentity)>, Issue> {
    Ok(read_optional_captured(path)?.map(|captured| (captured.bytes, captured.identity)))
}

fn hash_descriptor(file: &File, path: &Path) -> Result<(ObjectIdentity, ContentHash), Issue> {
    let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
    let identity = object_identity_of_descriptor(file, path, &metadata)?;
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let length = metadata.len() as usize;
        let mut bytes = vec![0u8; length];
        let mut offset = 0usize;
        while offset < length {
            let read = file
                .seek_read(&mut bytes[offset..], offset as u64)
                .map_err(|error| Issue::io(path, &error))?;
            if read == 0 {
                break;
            }
            offset += read;
        }
        bytes.truncate(offset);
        Ok((identity, hash_bytes(&bytes)))
    }
    #[cfg(not(any(unix, windows)))]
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

/// Compare a recorded spelling with a live path. Windows accepts either
/// separator and is case-insensitive; the pinned chain still proves the
/// object identity, so this check only needs to agree on the same directory.
pub(crate) fn same_path(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut left = left.components();
        let mut right = right.components();
        loop {
            match (left.next(), right.next()) {
                (None, None) => return true,
                (Some(left), Some(right)) => {
                    let left = left.as_os_str().to_string_lossy();
                    let right = right.as_os_str().to_string_lossy();
                    if !left.eq_ignore_ascii_case(&right) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

#[cfg(unix)]
fn single_link(_file: &File, metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() == 1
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
    #[cfg(windows)]
    let identity = {
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open(parent_path)?;
        let file = parent.open_metadata(name)?;
        private_win32::identity_from_handle(&file, path)?
    };
    #[cfg(not(windows))]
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
fn identity_of_descriptor(
    file: &File,
    path: &Path,
    _metadata: &fs::Metadata,
) -> Result<FileIdentity, Issue> {
    private_win32::identity_from_handle(file, path)
}

#[cfg(not(windows))]
fn identity_of_descriptor(
    _file: &File,
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<FileIdentity, Issue> {
    identity_platform(path, metadata)
}

fn object_identity_of_descriptor(
    file: &File,
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<ObjectIdentity, Issue> {
    let identity = identity_of_descriptor(file, path, metadata)?;
    Ok(ObjectIdentity {
        device: identity.device,
        inode: identity.inode,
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
    /// Exact permission bits captured from that same source descriptor.
    pub expected_mode: Option<u32>,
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

    /// A stage is an Alloto object: its rename proof never accepts the
    /// existing-configuration privileged-owner exception.
    fn rename_proof(&self) -> SecurityProof {
        if self.private {
            SecurityProof::OwnerOnly
        } else {
            SecurityProof::OwnerControlled
        }
    }

    pub fn written_identity(&self) -> Result<FileIdentity, Issue> {
        self.file_identity.ok_or_else(|| {
            Issue::code(ErrorCode::RecoveryRequired).at_path(self.temp.display().to_string())
        })
    }

    pub fn disarm(&mut self) {
        self.persist = true;
    }

    /// Apply an exact mode through the retained publication descriptor, never
    /// through a pathname. Used for the original proven mode after an exact
    /// undo and for the immediate pre-transaction mode after a rollback.
    pub fn set_published_mode(&self, mode: u32) -> Result<(), Issue> {
        #[cfg(unix)]
        {
            let metadata = self
                .file
                .metadata()
                .map_err(|error| Issue::io(&self.temp, &error))?;
            if !metadata.is_file() || object_identity_from_metadata(&metadata) != self.object {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The published descriptor no longer names the inode Alloto created.",
                )
                .at_path(self.temp.display().to_string()));
            }
            self.parent
                .set_mode(&self.file, mode)
                .map_err(|error| Issue::io(&self.temp, &error))?;
            self.file
                .sync_all()
                .map_err(|error| Issue::io(&self.temp, &error))?;
            let metadata = self
                .file
                .metadata()
                .map_err(|error| Issue::io(&self.temp, &error))?;
            if mode_from_metadata(&metadata) != mode {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The published file mode does not match the recorded mode.",
                )
                .at_path(self.temp.display().to_string()));
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            // Windows modes are a virtual private marker; the ACL is the real
            // protection. Every staged file already passed the owner-only
            // proof through its creation descriptor.
            let metadata = self
                .file
                .metadata()
                .map_err(|error| Issue::io(&self.temp, &error))?;
            if !metadata.is_file()
                || object_identity_of_descriptor(&self.file, &self.temp, &metadata)? != self.object
            {
                return Err(Issue::new(
                    ErrorCode::RecoveryRequired,
                    "The published descriptor no longer names the inode Alloto created.",
                )
                .at_path(self.temp.display().to_string()));
            }
            if mode & 0o077 != 0 {
                return Err(
                    Issue::code(ErrorCode::UnsafePath).at_path(self.temp.display().to_string())
                );
            }
            private_win32::verify_private_file(&self.file, &self.temp)
                .map_err(|_| retention_refused(&self.temp))?;
            self.file
                .sync_all()
                .map_err(|error| Issue::io(&self.temp, &error))?;
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = mode;
            Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(self.temp.display().to_string()))
        }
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
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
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
                    .seek_read(&mut bytes[offset..], offset as u64)
                    .map_err(|error| Issue::io(&self.temp, &error))?;
                if read == 0 {
                    break;
                }
                offset += read;
            }
            bytes.truncate(offset);
            Ok(bytes)
        }
        #[cfg(not(any(unix, windows)))]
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
        if object_identity_of_descriptor(&self.file, &self.temp, &metadata)? != self.object
            || identity_of_descriptor(&self.file, &self.temp, &metadata)? != expected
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
        if object_identity_of_descriptor(&self.file, &self.temp, &metadata)? != self.object {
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
    stage_empty_in(path, private, parent)
}

fn stage_empty_in(path: &Path, private: bool, parent: PinnedParent) -> Result<StagedFile, Issue> {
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
                    temp: parent.path().join(&name),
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
    if object_identity_of_descriptor(&file, path, &metadata)? != expected {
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

fn fill_staged_with_proof(
    staged: &mut StagedFile,
    bytes: &[u8],
    opaque: bool,
) -> Result<(), Issue> {
    let metadata = staged
        .file
        .metadata()
        .map_err(|error| Issue::io(&staged.temp, &error))?;
    let current = object_identity_of_descriptor(&staged.file, &staged.temp, &metadata)?;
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
    staged.file_identity = Some(identity_of_descriptor(
        &staged.file,
        &staged.temp,
        &metadata,
    )?);
    staged.hash = (!opaque).then(|| hash_bytes(bytes));
    Ok(())
}

/// Stage sensitive bytes. The journaled transaction uses [`stage_empty`] and
/// [`fill_staged`] separately so the stage identity exists before secrets do.
#[cfg(test)]
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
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
    commit_staged_in(staged, path, false)
}

fn commit_staged_in(staged: &StagedFile, path: &Path, private_parent: bool) -> Result<(), Issue> {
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
    if private_parent {
        staged
            .parent
            .verify_private()
            .map_err(|issue| discard_staged(staged, issue))?;
    }
    if let Err(issue) = staged.parent.rename_noclobber_to(
        &staged.name,
        &staged.parent,
        to_name,
        Some((staged.object, staged.rename_proof())),
    ) {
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
    if let Err(issue) = staged.parent.rename_noclobber_to(
        &staged.name,
        &staged.parent,
        to_name,
        Some((staged.object, staged.rename_proof())),
    ) {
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

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
#[derive(Debug)]
struct PinnedParent {
    path: PathBuf,
    chain: Vec<DirectoryIdentity>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl PinnedParent {
    fn open_checked(chain: &[DirectoryIdentity]) -> Result<Self, Issue> {
        let last = chain
            .last()
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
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
            device: device_from_stat(&root_stat),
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
                device: device_from_stat(&stat),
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
            Mode::from_bits_truncate(mode as _),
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

    /// Open an existing file for metadata and ACL inspection without reading
    /// any bytes. The descriptor is relative to this pinned directory; on
    /// macOS `O_EVTONLY` also avoids requiring read permission.
    fn open_pinned_file(&self, name: &std::ffi::OsStr) -> std::io::Result<File> {
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;

        let name = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        #[cfg(target_os = "macos")]
        let flags = libc::O_EVTONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        #[cfg(target_os = "linux")]
        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        let fd = unsafe { libc::openat(self.dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Read a file relative to this pinned directory and retain the exact
    /// descriptor whose identity and bytes were captured. A swapped path
    /// component cannot redirect this read.
    fn read_captured(&self, name: &std::ffi::OsStr) -> Result<Option<CapturedRead>, Issue> {
        use rustix::fs::{Mode, OFlags};
        let path = self.path.join(name);
        let fd = match rustix::fs::openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(error) if error == rustix::io::Errno::NOENT => return Ok(None),
            Err(error) => return Err(io_issue(&path, error)),
        };
        let mut file = File::from(fd);
        let metadata = file.metadata().map_err(|error| Issue::io(&path, &error))?;
        if !metadata.is_file() || super::paths::is_link(&metadata) || !single_link(&file, &metadata)
        {
            return Err(Issue::code(ErrorCode::UnsafePath).at_path(path.display().to_string()));
        }
        let identity = identity_platform(&path, &metadata)?;
        let mode = mode_from_metadata(&metadata);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|error| Issue::io(&path, &error))?;
        Ok(Some(CapturedRead {
            file: Arc::new(file),
            bytes,
            identity: ObjectIdentity {
                device: identity.device,
                inode: identity.inode,
            },
            mode,
        }))
    }

    fn set_mode(&self, file: &File, mode: u32) -> std::io::Result<()> {
        use rustix::fs::Mode;
        rustix::fs::fchmod(file, Mode::from_bits_truncate(mode as _))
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
                    device: device_from_stat(&stat),
                    inode: stat.st_ino,
                }))
            }
            Err(error) if error == rustix::io::Errno::NOENT => Ok(None),
            Err(error) => Err(io_issue(&self.path.join(name), error)),
        }
    }

    /// Metadata-only identity of a file in this pinned directory. No bytes are
    /// read; rename preserves the inode, size and modification time.
    fn file_identity(&self, name: &std::ffi::OsStr) -> Result<Option<FileIdentity>, Issue> {
        use rustix::fs::{AtFlags, FileType};
        match rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(Issue::code(ErrorCode::UnsafePath));
                }
                let modified = stat.st_mtime as i128 * 1_000_000_000 + stat.st_mtime_nsec as i128;
                Ok(Some(FileIdentity {
                    device: device_from_stat(&stat),
                    inode: stat.st_ino,
                    size: stat.st_size as u64,
                    modified_nanos: u128::try_from(modified).unwrap_or(0),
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
        expected: Option<(ObjectIdentity, SecurityProof)>,
    ) -> Result<(), Issue> {
        let _ = expected;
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
        expected: Option<(ObjectIdentity, SecurityProof)>,
    ) -> Result<(), Issue> {
        let _ = expected;
        rustix::fs::renameat(&self.dir, from, &to_parent.dir, to)
            .map_err(|error| rename_issue(&to_parent.path.join(to), error))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
impl PinnedParent {
    fn open_checked(_chain: &[DirectoryIdentity]) -> Result<Self, Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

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

    #[allow(dead_code)]
    fn file_identity(&self, _name: &std::ffi::OsStr) -> Result<Option<FileIdentity>, Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn read_captured(&self, _name: &std::ffi::OsStr) -> Result<Option<CapturedRead>, Issue> {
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
        _expected: Option<(ObjectIdentity, SecurityProof)>,
    ) -> Result<(), Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }

    fn rename_replace_to(
        &self,
        _from: &std::ffi::OsStr,
        _to_parent: &PinnedParent,
        _to: &std::ffi::OsStr,
        _expected: Option<(ObjectIdentity, SecurityProof)>,
    ) -> Result<(), Issue> {
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn same_parent_device(left: &PinnedParent, right: &PinnedParent) -> bool {
    // A rename across devices fails with EXDEV. Refuse it explicitly before
    // touching either name: no copy/delete fallback is permitted.
    match (rustix::fs::fstat(&left.dir), rustix::fs::fstat(&right.dir)) {
        (Ok(left), Ok(right)) => device_from_stat(&left) == device_from_stat(&right),
        _ => false,
    }
}

#[cfg(windows)]
fn same_parent_device(left: &PinnedParent, right: &PinnedParent) -> bool {
    left.same_device(right)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn same_parent_device(_left: &PinnedParent, _right: &PinnedParent) -> bool {
    // Replacing one entry with another is unsupported on this platform, and
    // this check refuses before any rename is attempted.
    false
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn object_identity_from_metadata(metadata: &fs::Metadata) -> ObjectIdentity {
    use std::os::unix::fs::MetadataExt;
    ObjectIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

#[cfg(target_os = "macos")]
fn device_from_stat(stat: &rustix::fs::Stat) -> u64 {
    stat.st_dev as u64
}

#[cfg(target_os = "linux")]
fn device_from_stat(stat: &rustix::fs::Stat) -> u64 {
    stat.st_dev
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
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

#[cfg_attr(
    any(target_os = "macos", target_os = "linux", windows),
    allow(dead_code)
)]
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
/// existing file and its directory, neither grants group or other write access,
/// neither carries a setuid, setgid or sticky bit, and neither has an effective
/// native ACL. Ordinary `0600`/`0644` files in owned `0700`/`0755` directories
/// are supported and their exact modes are preserved. On Windows, an existing
/// configuration file and folder may also be owned by the exact
/// BUILTIN\Administrators or LocalSystem SID that an elevated official tool
/// creates; the DACL allow/deny checks are unchanged. The file is opened
/// without following a final link so its metadata and ACL come from the same
/// pinned inode; no bytes are read and no mode is changed. A missing file, a
/// link in the path, another owner, a writable or special directory, an
/// extended ACL, or a platform/path where the ACL cannot be inspected is
/// refused.
pub fn ensure_retention_eligible(path: &Path) -> Result<(), Issue> {
    ensure_retention(path, false)
}

pub fn ensure_legacy_retention_eligible(path: &Path) -> Result<(), Issue> {
    ensure_retention(path, true)
}

fn ensure_retention(path: &Path, legacy: bool) -> Result<(), Issue> {
    // Use one fixed, redacted refusal for every unsafe path, ownership, mode or
    // ACL rather than echoing a more specific diagnostic.
    check_path(path).map_err(|_| retention_refused(path))?;
    let parent_path = path.parent().ok_or_else(|| retention_refused(path))?;
    let name = path.file_name().ok_or_else(|| retention_refused(path))?;
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent = PinnedParent::open(parent_path).map_err(|_| retention_refused(path))?;
        verify_retention_eligible_in(&parent, name, legacy)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (parent_path, name, legacy);
        Err(retention_refused(path))
    }
}

/// Check the default SQLite profile before opening it. On Unix, do not
/// reopen/close the file once SQLite holds process-scoped record locks.
pub(super) fn verify_profile_database(profile: &Path, path: &Path) -> Result<(), Issue> {
    let dir = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let parent = PinnedParent::open(dir)?;
    verify_retention_eligible_in(&parent, name, false)?;
    #[cfg(not(windows))]
    verify_private_directory(profile)?;
    #[cfg(windows)]
    {
        PinnedParent::open(profile)?.verify_restricted(None)?;
        parent.verify_restricted(Some(name))?;
    }
    Ok(())
}

/// The same retention proof, but through a parent descriptor the caller will
/// keep using for the move. No path component is re-resolved between the
/// eligibility check and the rename.
fn verify_retention_eligible_in(
    parent: &PinnedParent,
    name: &std::ffi::OsStr,
    legacy: bool,
) -> Result<(), Issue> {
    let path = parent.path().join(name);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::fd::AsRawFd;

        let file = parent
            .open_pinned_file(name)
            .map_err(|_| retention_refused(&path))?;
        let file_metadata = file.metadata().map_err(|_| retention_refused(&path))?;
        let directory = rustix::fs::fstat(&parent.dir).map_err(|_| retention_refused(&path))?;
        let euid = unsafe { libc::geteuid() } as u32;
        let directory_retainable = rustix::fs::FileType::from_raw_mode(directory.st_mode)
            == rustix::fs::FileType::Directory
            && directory.st_uid == euid
            && directory.st_mode & 0o022 == 0
            && directory.st_mode & 0o7000 == 0;
        if !file_metadata.is_file()
            || !single_link(&file, &file_metadata)
            || !retainable_metadata(&file_metadata, euid)
            || !directory_retainable
            || (legacy
                && (directory.st_mode & 0o077 != 0 || !private_metadata(&file_metadata, euid)))
            || !native_acl_is_clear(file.as_raw_fd())
            || !native_acl_is_clear(parent.dir.as_raw_fd())
        {
            return Err(retention_refused(&path));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let file = parent
            .open_metadata(name)
            .map_err(|_| retention_refused(&path))?;
        private_win32::retention_eligible(&file, &path, legacy)
            .map_err(|_| retention_refused(&path))?;
        if legacy {
            parent.verify_private()
        } else {
            parent.verify_owned_config()
        }
        .map_err(|_| retention_refused(&path))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = legacy;
        Err(retention_refused(&path))
    }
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
    linux_acl_is_absent(fd, c"system.posix_acl_access")
}

#[cfg(target_os = "macos")]
fn default_acl_is_clear(_fd: std::os::fd::RawFd) -> bool {
    true // Inheritance entries are already covered by the extended ACL check.
}

#[cfg(target_os = "linux")]
fn default_acl_is_clear(fd: std::os::fd::RawFd) -> bool {
    linux_acl_is_absent(fd, c"system.posix_acl_default")
}

#[cfg(target_os = "linux")]
fn linux_acl_is_absent(fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> bool {
    let size = unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) };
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

/// A file or directory whose bytes may be retained: owned by the effective
/// user, with no group or other write bit and no setuid/setgid/sticky bit.
/// Read access for group or other is allowed because an ordinary `0644`
/// configuration in an owned `0755` directory is a supported product case.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn retainable_metadata(metadata: &fs::Metadata, euid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.uid() == euid && metadata.mode() & 0o022 == 0 && metadata.mode() & 0o7000 == 0
}

/// Permission bits from one metadata value. Only the ordinary permission bits
/// and special bits are kept; callers compare exact modes.
#[cfg(unix)]
fn mode_from_metadata(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o7777
}

#[cfg(windows)]
fn mode_from_metadata(_metadata: &fs::Metadata) -> u32 {
    // Windows has no POSIX mode. The journal records this single virtual
    // private mode; the owner-only protected ACL is the enforced protection.
    0o600
}

#[cfg(not(any(unix, windows)))]
fn mode_from_metadata(_metadata: &fs::Metadata) -> u32 {
    0
}

/// Mode bits of an already-verified descriptor. This is the only way a mode is
/// captured for a new transaction; the path is never consulted afterwards.
pub fn descriptor_mode(file: &File, path: &Path) -> Result<u32, Issue> {
    #[cfg(unix)]
    {
        let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
        if !metadata.is_file() {
            return Err(Issue::code(ErrorCode::UnsafePath).at_path(path.display().to_string()));
        }
        Ok(mode_from_metadata(&metadata))
    }
    #[cfg(windows)]
    {
        let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
        if !metadata.is_file() {
            return Err(Issue::code(ErrorCode::UnsafePath).at_path(path.display().to_string()));
        }
        Ok(mode_from_metadata(&metadata))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(path.display().to_string()))
    }
}

/// Object identity of an already-verified descriptor, so a captured mode and
/// the bytes/hash naming it come from the same inode.
pub fn descriptor_identity(file: &File, path: &Path) -> Result<ObjectIdentity, Issue> {
    let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
    if !metadata.is_file() {
        return Err(Issue::code(ErrorCode::UnsafePath).at_path(path.display().to_string()));
    }
    object_identity_of_descriptor(file, path, &metadata)
}

fn retention_refused(path: &Path) -> Issue {
    Issue::new(ErrorCode::UnsafePath, RETENTION_UNPROVEN).at_path(path.display().to_string())
}

/// Ownership proof required for an existing directory or rename source.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecurityProof {
    /// Protected single-ACE DACL owned by the current user only.
    OwnerOnly,
    /// Owner-controlled DACL owned by the current user only.
    OwnerControlled,
    /// Owner-controlled DACL for an existing user configuration file or folder;
    /// exact BUILTIN\Administrators and LocalSystem owners are also accepted.
    ExistingConfig,
}

#[derive(Clone, Copy)]
pub enum Retention {
    LegacySibling,
    PrivateSource,
    PrivateDestination,
}

impl Retention {
    fn reversed(self) -> Self {
        match self {
            Self::LegacySibling => Self::LegacySibling,
            Self::PrivateSource => Self::PrivateDestination,
            Self::PrivateDestination => Self::PrivateSource,
        }
    }
}

fn retention_proof(retention: Retention) -> SecurityProof {
    // A legacy sibling requires the file itself to be owner-only. A retained
    // private source or destination is protected by its private directory; its
    // file only needs the owner-controlled proof that the retention policy
    // applies, because an opaque credential keeps its original file ACL.
    match retention {
        Retention::LegacySibling => SecurityProof::OwnerOnly,
        Retention::PrivateSource | Retention::PrivateDestination => SecurityProof::ExistingConfig,
    }
}

fn rename_retained(
    parent: &PinnedParent,
    from: &std::ffi::OsStr,
    target: &PinnedParent,
    to: &std::ffi::OsStr,
    retention: Retention,
    expected: Option<ObjectIdentity>,
) -> Result<(), Issue> {
    // Check the exact descriptors handed to renameat below, not a
    // fresh lookup of either pathname. Move-back swaps the protected role.
    match retention {
        Retention::LegacySibling => {
            if parent.chain() != target.chain() {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
            verify_retention_eligible_in(parent, from, true)?;
        }
        Retention::PrivateSource => {
            parent.verify_private()?;
            #[cfg(windows)]
            {
                target.verify_owned_config()?;
            }
        }
        Retention::PrivateDestination => target.verify_private()?,
    }
    // On Windows the rename handle is reopened relative to the pinned parent.
    // Require that exact delete-capable handle to name the recorded object and
    // carry the same ownership/DACL proof before it can be moved.
    parent.rename_noclobber_to(
        from,
        target,
        to,
        expected.map(|identity| (identity, retention_proof(retention))),
    )
}

fn verify_retained_entry(
    parent: &PinnedParent,
    name: &std::ffi::OsStr,
    private: bool,
) -> Result<(), Issue> {
    if private {
        parent.verify_private()
    } else {
        verify_retention_eligible_in(parent, name, true)
    }
}

/// Read a displacement (or a sealed rollback copy) only after checking its
/// retention location on the descriptor used for the read.
pub fn read_retained_bytes(
    path: &Path,
    chain: &[DirectoryIdentity],
    private: bool,
) -> Result<Option<(Vec<u8>, ObjectIdentity, ContentHash)>, Issue> {
    let parent = PinnedParent::open_checked(chain)?;
    if !path
        .parent()
        .is_some_and(|path| same_path(parent.path(), path))
    {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    verify_retained_entry(&parent, name, private)?;
    Ok(parent.read_captured(name)?.map(|captured| {
        let hash = hash_bytes(&captured.bytes);
        (captured.bytes, captured.identity, hash)
    }))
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
    #[cfg(windows)]
    if metadata.is_file() && private_win32::verify_private_file(file, path).is_ok() {
        return Ok(());
    }
    let _ = (file, metadata);
    Err(retention_refused(path))
}

/// Preflight for the test-only [`write_atomic`] helper. Production journaled
/// writes re-check the retained descriptor through the pinned parent inside
/// [`displace_verified`].
#[cfg(test)]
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
/// checked before and after the displacement. Precheck, the no-clobber rename,
/// the postcheck, any move back and every fsync all use the same pinned parent
/// descriptor carried by the stage.
#[cfg_attr(not(test), allow(dead_code))]
pub fn write_atomic_prepared(
    write: &StagedWrite,
    staged: &StagedFile,
    displaced: &Path,
) -> Result<(), Issue> {
    write_atomic_prepared_at(write, staged, displaced, staged.parent_chain())
}

/// The same publication, but the displaced name may live in another pinned
/// directory (the owner-only rollback directory). Legacy and synthetic callers
/// pass the stage's own chain, which keeps the descriptor used for staging and
/// publication identical.
pub fn write_atomic_prepared_at(
    write: &StagedWrite,
    staged: &StagedFile,
    displaced: &Path,
    displaced_chain: &[DirectoryIdentity],
) -> Result<(), Issue> {
    let path = &write.path;
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if !same_path(staged.parent.path(), parent_path) {
        return Err(discard_staged(
            staged,
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The staged file is not beside its destination.",
            )
            .at_path(path.display().to_string()),
        ));
    }
    if displaced.parent() != Some(parent_path) && displaced_chain == staged.parent_chain() {
        return Err(discard_staged(
            staged,
            Issue::code(ErrorCode::RecoveryRequired).at_path(displaced.display().to_string()),
        ));
    }
    let destination = if displaced_chain == staged.parent.chain() {
        None
    } else {
        match PinnedParent::open_checked(displaced_chain) {
            Ok(parent) => Some(parent),
            Err(issue) => return Err(discard_staged(staged, issue)),
        }
    };
    let destination = destination.as_ref().unwrap_or(&staged.parent);
    if displaced.parent() != Some(destination.path()) {
        return Err(discard_staged(
            staged,
            Issue::new(
                ErrorCode::RecoveryRequired,
                "The displaced name is not beside its pinned destination directory.",
            )
            .at_path(displaced.display().to_string()),
        ));
    }
    // The pinned-parent precheck inside `displace_verified` compares the
    // captured identity, bytes and mode before the retention proof, the rename,
    // the postcheck, any move back and the fsync. All of them use the same
    // pinned descriptors.
    let result = (|| {
        if let Some(expected) = write.expected {
            displace_verified(
                &staged.parent,
                destination,
                path,
                displaced,
                expected,
                write.expected_identity,
                write.expected_mode,
                write.source_file.as_deref(),
            )?;
        }
        // No-replace also protects a new file created after the displacement.
        commit_staged(staged, path).map_err(|mut issue| {
            if write.expected.is_some() {
                issue.message.push_str(
                    " The displaced file was retained in the private rollback directory.",
                );
                issue.path = Some(displaced.display().to_string());
            }
            issue
        })
    })();
    result.map_err(|issue| discard_staged(staged, issue))
}

#[cfg(test)]
pub fn preserve_owned(path: &Path, displaced: &Path, expected: ContentHash) -> Result<(), Issue> {
    let chain = capture_parent_chain(path)?;
    preserve_owned_verified(path, displaced, expected, None, &chain)
}

/// Move exactly the captured object to a sibling. The source identity and hash
/// are read from one retained descriptor before the move; the no-clobber
/// rename, postcheck, move back and fsync use one pinned parent descriptor.
#[allow(dead_code)]
pub fn move_verified(
    from: &Path,
    to: &Path,
    expected_identity: ObjectIdentity,
    expected_hash: ContentHash,
    chain: &[DirectoryIdentity],
) -> Result<(), Issue> {
    let parent_path = from
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if to.parent() != Some(parent_path) {
        return Err(Issue::code(ErrorCode::UnsafePath).at_path(to.display().to_string()));
    }
    move_verified_between(
        from,
        chain,
        to,
        chain,
        expected_identity,
        expected_hash,
        None,
        Retention::LegacySibling,
    )
}

/// Move one exactly captured object between two pinned parent directories on
/// the same filesystem. Source identity, hash and (when recorded) mode must
/// still match; the destination name must be absent. A failed postcheck moves
/// the proven inode back through the same descriptors. A cross-device move is
/// refused before any rename, never emulated by copy/delete.
#[allow(clippy::too_many_arguments)]
pub fn move_verified_between(
    from: &Path,
    from_chain: &[DirectoryIdentity],
    to: &Path,
    to_chain: &[DirectoryIdentity],
    expected_identity: ObjectIdentity,
    expected_hash: ContentHash,
    expected_mode: Option<u32>,
    retention: Retention,
) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = from
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let target_path = to
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(from_chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(
                Issue::code(ErrorCode::RecoveryRequired).at_path(from.display().to_string())
            );
        }
        let target = if to_chain == from_chain {
            PinnedParent::open_checked(from_chain)?
        } else {
            PinnedParent::open_checked(to_chain)?
        };
        if !same_path(target.path(), target_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired).at_path(to.display().to_string()));
        }
        if !same_parent_device(&parent, &target) {
            return Err(
                Issue::code(ErrorCode::UnsupportedReplace).at_path(to.display().to_string())
            );
        }
        let from_name = from
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let to_name = to
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if !matches!(retention, Retention::PrivateDestination) {
            verify_retained_entry(
                &parent,
                from_name,
                matches!(retention, Retention::PrivateSource),
            )?;
        }
        let Some(captured) = parent.read_captured(from_name)? else {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The file disappeared before it could be moved.",
            )
            .at_path(from.display().to_string()));
        };
        let captured_hash = hash_bytes(&captured.bytes);
        if captured.identity != expected_identity
            || captured_hash != expected_hash
            || expected_mode.is_some_and(|mode| captured.mode != mode)
        {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The file identity, bytes or mode changed before the move; it was left in place.",
            )
            .at_path(from.display().to_string()));
        }
        if parent.object_identity(from_name)? != Some(expected_identity) {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The source path no longer names the captured object; it was left in place.",
            )
            .at_path(from.display().to_string()));
        }
        if target.object_identity(to_name)?.is_some() {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The destination already exists; nothing was moved.",
            )
            .at_path(to.display().to_string()));
        }
        rename_retained(
            &parent,
            from_name,
            &target,
            to_name,
            retention,
            Some(expected_identity),
        )?;
        let postcheck = (|| -> Result<bool, Issue> {
            let (moved_identity, moved_hash) = hash_descriptor(&captured.file, to)?;
            Ok(moved_identity == expected_identity
                && moved_hash == expected_hash
                && expected_mode.is_none_or(|mode| captured.mode == mode)
                && target.object_identity(to_name)? == Some(expected_identity))
        })();
        match postcheck {
            Ok(true) => {
                parent.sync()?;
                target.sync()?;
                Ok(())
            }
            Ok(false) | Err(_) => Err(postrename_moveback_between(
                &parent,
                from_name,
                &target,
                to_name,
                expected_identity,
                from,
                to,
                retention,
            )),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (
            from,
            from_chain,
            to,
            to_chain,
            expected_identity,
            expected_hash,
            expected_mode,
            retention,
        );
        Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(to.display().to_string()))
    }
}

/// A failed postcheck may reflect a changed object or just changed bytes.
/// Move back only when the source is free and the destination is proven to
/// name the captured object. Otherwise leave both names alone for recovery.
#[cfg_attr(
    any(not(any(target_os = "macos", target_os = "linux")), not(test)),
    allow(dead_code)
)]
fn postrename_moveback(
    parent: &PinnedParent,
    from: &std::ffi::OsStr,
    to: &std::ffi::OsStr,
    expected: ObjectIdentity,
    source: &Path,
    displaced: &Path,
) -> Issue {
    postrename_moveback_between(
        parent,
        from,
        parent,
        to,
        expected,
        source,
        displaced,
        Retention::LegacySibling,
    )
}

#[allow(clippy::too_many_arguments)]
fn postrename_moveback_between(
    from_parent: &PinnedParent,
    from: &std::ffi::OsStr,
    to_parent: &PinnedParent,
    to: &std::ffi::OsStr,
    expected: ObjectIdentity,
    source: &Path,
    displaced: &Path,
    retention: Retention,
) -> Issue {
    let safe = matches!(from_parent.object_identity(from), Ok(None))
        && matches!(
            to_parent.object_identity(to),
            Ok(Some(current)) if current == expected
        );
    if safe
        && rename_retained(
            to_parent,
            to,
            from_parent,
            from,
            retention.reversed(),
            Some(expected),
        )
        .is_ok()
    {
        let _ = from_parent.sync();
        let _ = to_parent.sync();
        Issue::new(
            ErrorCode::RecoveryRequired,
            "The post-move check failed; the captured entry was moved back.",
        )
        .at_path(source.display().to_string())
    } else {
        Issue::new(
            ErrorCode::RecoveryRequired,
            "The post-move check failed; no entry was moved back.",
        )
        .at_path(displaced.display().to_string())
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
fn opaque_postrename_moveback(
    parent: &PinnedParent,
    from: &std::ffi::OsStr,
    to: &std::ffi::OsStr,
    expected: FileIdentity,
    source: &Path,
    displaced: &Path,
) -> Issue {
    opaque_postrename_moveback_between(
        parent,
        from,
        parent,
        to,
        expected,
        source,
        displaced,
        Retention::LegacySibling,
    )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn opaque_postrename_moveback_between(
    from_parent: &PinnedParent,
    from: &std::ffi::OsStr,
    to_parent: &PinnedParent,
    to: &std::ffi::OsStr,
    expected: FileIdentity,
    source: &Path,
    displaced: &Path,
    retention: Retention,
) -> Issue {
    let safe = matches!(from_parent.object_identity(from), Ok(None))
        && matches!(
            to_parent.file_identity(to),
            Ok(Some(current)) if current == expected
        );
    if safe
        && rename_retained(
            to_parent,
            to,
            from_parent,
            from,
            retention.reversed(),
            Some(ObjectIdentity {
                device: expected.device,
                inode: expected.inode,
            }),
        )
        .is_ok()
    {
        let _ = from_parent.sync();
        let _ = to_parent.sync();
        Issue::new(
            ErrorCode::RecoveryRequired,
            "The post-move check failed; the captured credential was moved back.",
        )
        .at_path(source.display().to_string())
    } else {
        Issue::new(
            ErrorCode::RecoveryRequired,
            "The post-move check failed; no credential was moved back.",
        )
        .at_path(displaced.display().to_string())
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn preserve_owned_verified(
    path: &Path,
    displaced: &Path,
    expected: ContentHash,
    expected_identity: Option<ObjectIdentity>,
    chain: &[DirectoryIdentity],
) -> Result<(), Issue> {
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if displaced.parent() != Some(parent_path) {
        return Err(Issue::code(ErrorCode::UnsafePath).at_path(displaced.display().to_string()));
    }
    let parent = PinnedParent::open_checked(chain)?;
    if !same_path(parent.path(), parent_path) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    displace_verified(
        &parent,
        &parent,
        path,
        displaced,
        expected,
        expected_identity,
        None,
        None,
    )
}

/// Displace one file into another pinned directory. The retained source
/// descriptor (or one captured here) is read before and after the rename, so a
/// competing save is never overwritten; a failed postcheck can only move a
/// proven inode back through the same descriptors.
pub fn preserve_owned_between(
    path: &Path,
    path_chain: &[DirectoryIdentity],
    displaced: &Path,
    displaced_chain: &[DirectoryIdentity],
    expected: ContentHash,
    expected_identity: Option<ObjectIdentity>,
    expected_mode: Option<u32>,
) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(path_chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let target = if displaced_chain == path_chain {
            PinnedParent::open_checked(path_chain)?
        } else {
            PinnedParent::open_checked(displaced_chain)?
        };
        if !displaced
            .parent()
            .is_some_and(|path| same_path(target.path(), path))
        {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        displace_verified(
            &parent,
            &target,
            path,
            displaced,
            expected,
            expected_identity,
            expected_mode,
            None,
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (
            path,
            path_chain,
            displaced,
            displaced_chain,
            expected,
            expected_identity,
            expected_mode,
        );
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

/// Displace one file between pinned directories. The source mode may be
/// checked when a transaction recorded it; the destination identity, bytes and
/// mode are re-proven through the retained descriptor after the rename.
#[allow(clippy::too_many_arguments)]
fn displace_verified(
    parent: &PinnedParent,
    displaced_parent: &PinnedParent,
    path: &Path,
    displaced: &Path,
    expected: ContentHash,
    expected_identity: Option<ObjectIdentity>,
    expected_mode: Option<u32>,
    source_file: Option<&File>,
) -> Result<(), Issue> {
    let parent_path = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let displaced_path = displaced
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    if !same_path(parent.path(), parent_path) || !same_path(displaced_parent.path(), displaced_path)
    {
        return Err(Issue::new(
            ErrorCode::RecoveryRequired,
            "The displaced name is not beside its pinned destination directory.",
        )
        .at_path(displaced.display().to_string()));
    }
    let from_name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let to_name = displaced
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;

    let owned;
    let captured_file: &File = match source_file {
        Some(file) => file,
        None => {
            let Some(captured) = parent.read_captured(from_name)? else {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    "The file disappeared after Alloto captured it; nothing was moved.",
                )
                .at_path(path.display().to_string()));
            };
            owned = captured;
            owned.file.as_ref()
        }
    };
    let (captured_identity, captured_hash) = hash_descriptor(captured_file, path)?;
    let captured_mode = descriptor_mode(captured_file, path)?;
    if captured_hash != expected
        || expected_identity.is_some_and(|expected| captured_identity != expected)
        || expected_mode.is_some_and(|mode| captured_mode != mode)
    {
        // A competing save is still in place. Its bytes and the captured
        // baseline copy are both preserved; nothing is renamed.
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed after Alloto captured it; the newer contents were kept.",
        )
        .at_path(path.display().to_string()));
    }
    if parent.object_identity(from_name)? != Some(captured_identity) {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The source path no longer names the retained source object; nothing was moved.",
        )
        .at_path(path.display().to_string()));
    }
    let retention = if parent.chain() == displaced_parent.chain() {
        Retention::LegacySibling
    } else {
        verify_retention_eligible_in(parent, from_name, false)?;
        Retention::PrivateDestination
    };
    if displaced_parent.object_identity(to_name)?.is_some() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The displaced name already exists; nothing was moved.",
        )
        .at_path(displaced.display().to_string()));
    }
    if !same_parent_device(parent, displaced_parent) {
        return Err(
            Issue::code(ErrorCode::UnsupportedReplace).at_path(displaced.display().to_string())
        );
    }
    rename_retained(
        parent,
        from_name,
        displaced_parent,
        to_name,
        retention,
        Some(captured_identity),
    )?;
    let postcheck = (|| -> Result<bool, Issue> {
        let (moved_identity, moved_hash) = hash_descriptor(captured_file, displaced)?;
        Ok(moved_identity == captured_identity
            && moved_hash == captured_hash
            && descriptor_mode(captured_file, displaced)? == captured_mode
            && displaced_parent.object_identity(to_name)? == Some(captured_identity))
    })();
    match postcheck {
        Ok(true) => {
            parent.sync()?;
            displaced_parent.sync()?;
            Ok(())
        }
        Ok(false) | Err(_) => Err(postrename_moveback_between(
            parent,
            from_name,
            displaced_parent,
            to_name,
            captured_identity,
            path,
            displaced,
            retention,
        )),
    }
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
    if let Err(issue) = staged.parent.rename_replace_to(
        &staged.name,
        &staged.parent,
        name,
        Some((staged.object, staged.rename_proof())),
    ) {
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
fn desired_mode(_target: &Path, _private: bool) -> u32 {
    // Every configure write is staged and published owner-only. A later exact
    // undo applies the original proven mode through the same descriptor; a
    // merged undo and any rollback keep the private mode.
    0o600
}

#[cfg(windows)]
fn desired_mode(_target: &Path, _private: bool) -> u32 {
    0o600
}

#[cfg(not(any(unix, windows)))]
fn desired_mode(_target: &Path, _private: bool) -> u32 {
    0
}

pub(crate) fn sync_directory(path: &Path) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        PinnedParent::open(path)?.sync()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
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
    #[cfg(windows)]
    {
        PinnedParent::open(parent)?.sync()?;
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
    #[cfg(windows)]
    {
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
                    private_win32::create_private_directory(&cursor)?;
                    if let Some(parent) = cursor.parent() {
                        sync_parent(parent)?;
                    }
                }
                Err(error) => return Err(Issue::io(&cursor, &error)),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir_all(path).map_err(|error| Issue::io(path, &error))
    }
}

/// Move a credential file to a retained sibling only when its file and
/// directory are provably retainable. The retention proof and the move share
/// the same pinned parent descriptor.
#[cfg_attr(
    any(not(any(target_os = "macos", target_os = "linux")), not(test)),
    allow(dead_code)
)]
pub fn retain_opaque(
    source: &Path,
    backup: &Path,
    expected: FileIdentity,
    chain: &[DirectoryIdentity],
) -> Result<(), Issue> {
    move_opaque_impl(
        source,
        chain,
        backup,
        chain,
        expected,
        true,
        "The opaque credential backup already exists.",
    )
}

/// The same credential move, but the destination has its own pinned chain in
/// the private rollback directory. Source and destination must be on one
/// filesystem; no copy/delete fallback is used and no credential bytes are read.
pub fn retain_opaque_between(
    source: &Path,
    source_chain: &[DirectoryIdentity],
    backup: &Path,
    backup_chain: &[DirectoryIdentity],
    expected: FileIdentity,
) -> Result<(), Issue> {
    move_opaque_impl(
        source,
        source_chain,
        backup,
        backup_chain,
        expected,
        true,
        "The opaque credential backup already exists.",
    )
}

/// Restore an opaque credential file without overwriting anything. The target
/// must still be absent and the backup must still have the recorded identity.
pub fn restore_opaque_between(
    target: &Path,
    target_chain: &[DirectoryIdentity],
    backup: &Path,
    backup_chain: &[DirectoryIdentity],
    expected: FileIdentity,
) -> Result<(), Issue> {
    move_opaque_impl(
        backup,
        backup_chain,
        target,
        target_chain,
        expected,
        false,
        "A new credential file exists; the old one was not restored.",
    )
    .map_err(|mut issue| {
        issue.message = format!(
            "The opaque credential file could not be restored safely: {}",
            issue.message
        );
        issue
    })
}

#[allow(clippy::too_many_arguments)]
fn move_opaque_impl(
    source: &Path,
    source_chain: &[DirectoryIdentity],
    backup: &Path,
    backup_chain: &[DirectoryIdentity],
    expected: FileIdentity,
    check_retention: bool,
    destination_exists: &str,
) -> Result<(), Issue> {
    check_path(source)?;
    check_path(backup)?;
    let parent_path = source
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let backup_parent_path = backup
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let from_name = source
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let to_name = backup
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent = PinnedParent::open_checked(source_chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let target = if backup_chain == source_chain {
            PinnedParent::open_checked(source_chain)?
        } else {
            PinnedParent::open_checked(backup_chain)?
        };
        if !same_path(target.path(), backup_parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        if parent.file_identity(from_name)? != Some(expected) {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The opaque credential changed before the move.",
            )
            .at_path(source.display().to_string()));
        }
        if target.file_identity(to_name)?.is_some() {
            return Err(Issue::new(ErrorCode::Conflict, destination_exists)
                .at_path(backup.display().to_string()));
        }
        if !same_parent_device(&parent, &target) {
            return Err(
                Issue::code(ErrorCode::UnsupportedReplace).at_path(backup.display().to_string())
            );
        }
        let retention = if source_chain == backup_chain {
            Retention::LegacySibling
        } else if check_retention {
            #[cfg(not(windows))]
            verify_retention_eligible_in(&parent, from_name, false)?;
            Retention::PrivateDestination
        } else {
            Retention::PrivateSource
        };
        #[cfg(not(windows))]
        let moved = rename_retained(
            &parent,
            from_name,
            &target,
            to_name,
            retention,
            Some(ObjectIdentity {
                device: expected.device,
                inode: expected.inode,
            }),
        );
        #[cfg(windows)]
        let moved = {
            match retention {
                Retention::LegacySibling => parent.verify_private()?,
                Retention::PrivateSource => {
                    parent.verify_private()?;
                    target.verify_owned_config()?;
                }
                Retention::PrivateDestination => {
                    parent.verify_owned_config()?;
                    target.verify_private()?;
                }
            }
            parent.rename_opaque_to(
                from_name,
                &target,
                to_name,
                expected,
                retention_proof(retention),
            )
        };
        moved.map_err(|mut issue| {
            issue.message = format!(
                "The opaque credential file could not be moved safely: {}",
                issue.message
            );
            issue
        })?;
        #[cfg(windows)]
        return Ok(());
        #[cfg(not(windows))]
        match target.file_identity(to_name) {
            Ok(Some(current)) if current == expected => {
                parent.sync()?;
                target.sync()
            }
            Ok(_) => Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The opaque credential could not be verified after the move; no credential was moved back.",
            )
            .at_path(backup.display().to_string())),
            Err(_) => Err(opaque_postrename_moveback_between(
                &parent, from_name, &target, to_name, expected, source, backup, retention,
            )),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (
            from_name,
            to_name,
            destination_exists,
            source_chain,
            backup_chain,
            expected,
            check_retention,
            parent_path,
            backup_parent_path,
        );
        Err(Issue::code(ErrorCode::UnsupportedReplace))
    }
}

/// Terminal undo proof for one official credential: the live path names the
/// recorded object and the retained backup name is gone. One pinned parent; no
/// bytes are read.
#[cfg_attr(
    any(not(any(target_os = "macos", target_os = "linux")), not(test)),
    allow(dead_code)
)]
pub fn verify_opaque_restored(
    source: &Path,
    backup: &Path,
    expected: FileIdentity,
    chain: &[DirectoryIdentity],
) -> Result<(), Issue> {
    verify_opaque_restored_between(source, chain, backup, chain, expected)
}

/// The same terminal proof when the retained official credential lived in the
/// private rollback directory with its own pinned chain.
pub fn verify_opaque_restored_between(
    source: &Path,
    source_chain: &[DirectoryIdentity],
    backup: &Path,
    backup_chain: &[DirectoryIdentity],
    expected: FileIdentity,
) -> Result<(), Issue> {
    check_path(source)?;
    check_path(backup)?;
    let parent_path = source
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let backup_parent_path = backup
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent = PinnedParent::open_checked(source_chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let backup_parent = if backup_chain == source_chain {
            PinnedParent::open_checked(source_chain)?
        } else {
            PinnedParent::open_checked(backup_chain)?
        };
        if !same_path(backup_parent.path(), backup_parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        if backup_chain != source_chain {
            backup_parent.verify_private()?;
        }
        let source_name = source
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let backup_name = backup
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if parent.file_identity(source_name)? != Some(expected) {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The official credential is not present with its recorded identity.",
            )
            .at_path(source.display().to_string()));
        }
        if backup_parent.file_identity(backup_name)?.is_some() {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The official credential backup still exists after the restore.",
            )
            .at_path(backup.display().to_string()));
        }
        parent.sync()?;
        backup_parent.sync()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (source_chain, backup_chain, backup_parent_path);
        if backup.parent() != Some(parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        if !identity_matches(source, expected)? {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The official credential is not present with its recorded identity.",
            )
            .at_path(source.display().to_string()));
        }
        if backup
            .try_exists()
            .map_err(|error| Issue::io(backup, &error))?
        {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The official credential backup still exists after the restore.",
            )
            .at_path(backup.display().to_string()));
        }
        Ok(())
    }
}

/// Terminal proof that a transaction with no original official credential left
/// none at `source`. One pinned parent; no bytes are read.
pub fn verify_opaque_absent(source: &Path, chain: &[DirectoryIdentity]) -> Result<(), Issue> {
    check_path(source)?;
    let parent_path = source
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent = PinnedParent::open_checked(chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let name = source
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if parent.file_identity(name)?.is_some() {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "A credential file exists where there was no original.",
            )
            .at_path(source.display().to_string()));
        }
        parent.sync()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (chain, parent_path);
        if source
            .try_exists()
            .map_err(|error| Issue::io(source, &error))?
        {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "A credential file exists where there was no original.",
            )
            .at_path(source.display().to_string()));
        }
        Ok(())
    }
}

/// Read a file and its identity through one checked, recorded directory.
/// Used for sibling, live and rollback reproof so a swapped path cannot
/// redirect the check.
pub fn read_pinned_verified(
    path: &Path,
    chain: &[DirectoryIdentity],
) -> Result<Option<(ObjectIdentity, ContentHash)>, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        Ok(parent
            .read_captured(name)?
            .map(|captured| (captured.identity, hash_bytes(&captured.bytes))))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = chain;
        read_verified(path)
    }
}

/// Prove a file's captured identity and bytes through its checked directory.
pub fn verify_pinned_file(
    path: &Path,
    chain: &[DirectoryIdentity],
    identity: ObjectIdentity,
    hash: ContentHash,
) -> Result<bool, Issue> {
    Ok(matches!(
        read_pinned_verified(path, chain)?,
        Some((current, current_hash)) if current == identity && current_hash == hash
    ))
}

/// Prove a file's captured identity, bytes and exact mode through its checked
/// directory. Mode is read from the same descriptor as the bytes.
pub fn verify_pinned_file_mode(
    path: &Path,
    chain: &[DirectoryIdentity],
    identity: ObjectIdentity,
    hash: ContentHash,
    mode: u32,
) -> Result<bool, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        Ok(matches!(
            parent.read_captured(name)?,
            Some(captured)
                if captured.identity == identity
                    && hash_bytes(&captured.bytes) == hash
                    && captured.mode == mode
        ))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (chain, mode);
        verify_identity_and_hash(path, identity, hash)
    }
}

/// Apply a recorded mode through a freshly verified pinned descriptor. Used
/// only when an interrupted recovery already published the exact bytes and
/// inode but not its mode.
pub fn set_verified_file_mode(
    path: &Path,
    chain: &[DirectoryIdentity],
    identity: ObjectIdentity,
    mode: u32,
) -> Result<(), Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let file = parent.open_existing_rdwr(name)?;
        let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
        if object_identity_of_descriptor(&file, path, &metadata)? != identity {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The file no longer names the inode Alloto published.",
            )
            .at_path(path.display().to_string()));
        }
        parent
            .set_mode(&file, mode)
            .map_err(|error| Issue::io(path, &error))?;
        file.sync_all().map_err(|error| Issue::io(path, &error))?;
        let metadata = file.metadata().map_err(|error| Issue::io(path, &error))?;
        if mode_from_metadata(&metadata) != mode {
            return Err(Issue::new(
                ErrorCode::RecoveryRequired,
                "The published file mode does not match the recorded mode.",
            )
            .at_path(path.display().to_string()));
        }
        parent.sync()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (chain, identity, mode);
        Err(Issue::code(ErrorCode::UnsupportedReplace).at_path(path.display().to_string()))
    }
}

/// Verify bytes and identity first, then repair only a missing mode. A changed
/// object or byte stream is never chmodded.
pub fn ensure_verified_file_mode(
    path: &Path,
    chain: &[DirectoryIdentity],
    identity: ObjectIdentity,
    hash: ContentHash,
    mode: u32,
) -> Result<(), Issue> {
    if verify_pinned_file_mode(path, chain, identity, hash, mode)? {
        return Ok(());
    }
    if !verify_pinned_file(path, chain, identity, hash)? {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The file changed before its recorded mode could be restored.",
        )
        .at_path(path.display().to_string()));
    }
    set_verified_file_mode(path, chain, identity, mode)
}

/// Prove a name is absent through its checked directory.
pub fn verify_pinned_absent(path: &Path, chain: &[DirectoryIdentity]) -> Result<bool, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        Ok(parent.object_identity(name)?.is_none())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = chain;
        Ok(!path.try_exists().map_err(|error| Issue::io(path, &error))?)
    }
}

/// One checked-directory proof for an absent live name and the exact sibling
/// that holds the pre-transaction object.
#[allow(dead_code)]
pub fn verify_pinned_absent_and_file(
    live: &Path,
    sibling: &Path,
    chain: &[DirectoryIdentity],
    identity: ObjectIdentity,
    hash: ContentHash,
) -> Result<bool, Issue> {
    verify_pinned_absent_and_file_between(live, chain, sibling, chain, identity, hash)
}

/// The same proof when the retained pre-transaction object lives in the
/// private rollback directory with its own pinned chain.
pub fn verify_pinned_absent_and_file_between(
    live: &Path,
    live_chain: &[DirectoryIdentity],
    sibling: &Path,
    sibling_chain: &[DirectoryIdentity],
    identity: ObjectIdentity,
    hash: ContentHash,
) -> Result<bool, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = live
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let sibling_parent_path = sibling
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(live_chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let sibling_parent = if sibling_chain == live_chain {
            PinnedParent::open_checked(live_chain)?
        } else {
            PinnedParent::open_checked(sibling_chain)?
        };
        if !same_path(sibling_parent.path(), sibling_parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let live_name = live
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if parent.object_identity(live_name)?.is_some() {
            return Ok(false);
        }
        let sibling_name = sibling
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if sibling_parent.object_identity(sibling_name)?.is_none() {
            return Ok(false);
        }
        verify_retained_entry(&sibling_parent, sibling_name, sibling_chain != live_chain)?;
        Ok(matches!(
            sibling_parent.read_captured(sibling_name)?,
            Some(captured) if captured.identity == identity && hash_bytes(&captured.bytes) == hash
        ))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (live_chain, sibling_chain);
        if sibling.parent() != live.parent() {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        Ok(read_verified(live)?.is_none() && verify_identity_and_hash(sibling, identity, hash)?)
    }
}

/// Prove an opaque official file is present with its recorded identity through
/// one checked directory. No bytes are read.
pub fn verify_pinned_opaque_file(
    path: &Path,
    chain: &[DirectoryIdentity],
    expected: FileIdentity,
) -> Result<bool, Issue> {
    verify_pinned_opaque_entry(path, chain, expected, None)
}

pub fn verify_retained_opaque_file(
    path: &Path,
    chain: &[DirectoryIdentity],
    expected: FileIdentity,
    private: bool,
) -> Result<bool, Issue> {
    verify_pinned_opaque_entry(path, chain, expected, Some(private))
}

fn verify_pinned_opaque_entry(
    path: &Path,
    chain: &[DirectoryIdentity],
    expected: FileIdentity,
    private: Option<bool>,
) -> Result<bool, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if parent.file_identity(name)? != Some(expected) {
            return Ok(false);
        }
        if let Some(private) = private {
            verify_retained_entry(&parent, name, private)?;
        }
        Ok(true)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = chain;
        if private.is_some() {
            return Err(Issue::code(ErrorCode::UnsupportedReplace));
        }
        identity_matches(path, expected)
    }
}

/// One checked-directory proof for an opaque rollback file and the live name.
/// Metadata only; no credential bytes are read.
#[allow(dead_code)]
pub fn verify_pinned_opaque_pair(
    sibling: &Path,
    sibling_identity: FileIdentity,
    live: &Path,
    official: Option<FileIdentity>,
    chain: &[DirectoryIdentity],
) -> Result<bool, Issue> {
    verify_pinned_opaque_pair_between(sibling, chain, sibling_identity, live, chain, official)
}

/// The same proof when the rollback file lives in the private directory with
/// its own pinned chain.
pub fn verify_pinned_opaque_pair_between(
    sibling: &Path,
    sibling_chain: &[DirectoryIdentity],
    sibling_identity: FileIdentity,
    live: &Path,
    live_chain: &[DirectoryIdentity],
    official: Option<FileIdentity>,
) -> Result<bool, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = live
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let sibling_parent_path = sibling
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(live_chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let sibling_parent = if sibling_chain == live_chain {
            PinnedParent::open_checked(live_chain)?
        } else {
            PinnedParent::open_checked(sibling_chain)?
        };
        if !same_path(sibling_parent.path(), sibling_parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let sibling_name = sibling
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if sibling_parent.file_identity(sibling_name)? != Some(sibling_identity) {
            return Ok(false);
        }
        verify_retained_entry(&sibling_parent, sibling_name, sibling_chain != live_chain)?;
        let live_name = live
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        match parent.file_identity(live_name)? {
            None => Ok(true),
            Some(current) => Ok(official == Some(current)),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (sibling_chain, live_chain);
        if sibling.parent() != live.parent() {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        if !identity_matches(sibling, sibling_identity)? {
            return Ok(false);
        }
        if !live.try_exists().map_err(|error| Issue::io(live, &error))? {
            return Ok(true);
        }
        match official {
            Some(official) => identity_matches(live, official),
            None => Ok(false),
        }
    }
}

/// Recognize the official-credential state through checked directories:
/// retained backup with live absent, or the recorded object back at live.
#[cfg_attr(
    any(not(any(target_os = "macos", target_os = "linux")), not(test)),
    allow(dead_code)
)]
pub fn opaque_state(
    live: &Path,
    backup: &Path,
    chain: &[DirectoryIdentity],
    expected: FileIdentity,
) -> Result<OpaqueState, Issue> {
    opaque_state_between(live, chain, backup, chain, expected)
}

pub fn opaque_state_between(
    live: &Path,
    live_chain: &[DirectoryIdentity],
    backup: &Path,
    backup_chain: &[DirectoryIdentity],
    expected: FileIdentity,
) -> Result<OpaqueState, Issue> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        let parent_path = live
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let backup_parent_path = backup
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let parent = PinnedParent::open_checked(live_chain)?;
        if !same_path(parent.path(), parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let backup_parent = if backup_chain == live_chain {
            PinnedParent::open_checked(live_chain)?
        } else {
            PinnedParent::open_checked(backup_chain)?
        };
        if !same_path(backup_parent.path(), backup_parent_path) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let backup_name = backup
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let live_name = live
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        if backup_chain != live_chain {
            backup_parent.verify_private()?;
        }
        match (
            backup_parent.file_identity(backup_name)?,
            parent.file_identity(live_name)?,
        ) {
            (Some(current), None) if current == expected => Ok(OpaqueState::BackupPresent),
            (None, Some(current)) if current == expected => Ok(OpaqueState::LivePresent),
            _ => Err(Issue::code(ErrorCode::RecoveryRequired)),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (live_chain, backup_chain);
        if backup.parent() != live.parent() {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let backup_present = backup
            .try_exists()
            .map_err(|error| Issue::io(backup, &error))?;
        let live_present = live.try_exists().map_err(|error| Issue::io(live, &error))?;
        if backup_present && !live_present && identity_matches(backup, expected)? {
            Ok(OpaqueState::BackupPresent)
        } else if !backup_present && live_present && identity_matches(live, expected)? {
            Ok(OpaqueState::LivePresent)
        } else {
            Err(Issue::code(ErrorCode::RecoveryRequired))
        }
    }
}

pub fn archive_noclobber(
    from: &Path,
    to: &Path,
    validate: impl FnOnce(&[u8]) -> Result<(), Issue>,
) -> Result<(), Issue> {
    check_path(from)?;
    check_path(to)?;
    #[cfg(not(windows))]
    validate(&read_private(from)?)?;
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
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
        #[cfg(windows)]
        return from_pinned.archive_private_record_to(from_name, &to_pinned, to_name, validate);
        #[cfg(not(windows))]
        {
            from_pinned.rename_noclobber_to(from_name, &to_pinned, to_name, None)?;
            from_pinned.sync()?;
            if from_pinned.chain() != to_pinned.chain() {
                to_pinned.sync()?;
            }
            Ok(())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
        None,
    )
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

pub fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<(), Issue> {
    check_path(path)?;
    let directory = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    ensure_private_dirs(directory)?;
    let parent = PinnedParent::open(directory)?;
    parent.verify_private()?;
    let mut stage = stage_empty_in(path, true, parent)?;
    stage.parent.verify_private()?;
    fill_staged(&mut stage, bytes)?;
    stage.set_published_mode(0o400)?;
    commit_staged_in(&stage, path, true)
}

/// Open the existing private parent, prove it, then open or create one child
/// through that retained directory handle. Windows never opens the child by an
/// absolute path.
#[cfg(windows)]
fn private_child_parent(path: &Path) -> Result<(PinnedParent, &std::ffi::OsStr), Issue> {
    check_path(path)?;
    let directory = path
        .parent()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    let name = path
        .file_name()
        .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
    ensure_private_dirs(directory)?;
    let parent = PinnedParent::open(directory)?;
    parent.verify_private()?;
    Ok((parent, name))
}

/// Open or create a lock file relative to its verified private directory. The
/// returned handle is the exact one whose type, link count, owner and DACL were
/// proven before LockFileEx is applied.
#[cfg(windows)]
pub(crate) fn open_private_lock_file(path: &Path) -> Result<File, Issue> {
    let (parent, name) = private_child_parent(path)?;
    parent.open_or_create_private_rdwr(name)
}

#[cfg(windows)]
pub(super) struct PrivateJournal {
    file: File,
    parent: PinnedParent,
    path: PathBuf,
}

#[cfg(windows)]
impl PrivateJournal {
    /// Probe or recover an existing journal without creating it or its parent.
    pub(super) fn open_existing(path: &Path, writable: bool) -> Result<Option<Self>, Issue> {
        let directory = path
            .parent()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let name = path
            .file_name()
            .ok_or_else(|| Issue::code(ErrorCode::UnsafePath))?;
        let Some(parent) = PinnedParent::open_optional(directory)? else {
            return Ok(None);
        };
        parent.verify_private()?;
        Ok(parent
            .open_existing_journal(name, writable)?
            .map(|file| Self {
                file,
                parent,
                path: path.to_path_buf(),
            }))
    }

    pub(super) fn open_or_create(path: &Path) -> Result<Self, Issue> {
        let (parent, name) = private_child_parent(path)?;
        let file = parent.open_or_create_journal(name)?;
        Ok(Self {
            file,
            parent,
            path: path.to_path_buf(),
        })
    }

    pub(super) fn read(&mut self) -> Result<(Vec<u8>, FileIdentity), Issue> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|error| Issue::io(&self.path, &error))?;
        private_win32::read_private_version(&mut self.file, &self.path)
    }

    pub(super) fn discard_tail(
        &self,
        expected: FileIdentity,
        complete: usize,
    ) -> Result<(), Issue> {
        self.verify_private()?;
        let complete = complete as u64;
        if private_win32::identity_from_handle(&self.file, &self.path)? != expected
            || complete >= expected.size
        {
            return Err(
                Issue::code(ErrorCode::RecoveryRequired).at_path(self.path.display().to_string())
            );
        }
        self.file
            .set_len(complete)
            .map_err(|error| Issue::io(&self.path, &error))?;
        self.sync()
    }

    pub(super) fn append(&mut self, bytes: &[u8]) -> Result<(), Issue> {
        self.verify_private()?;
        self.file
            .seek(SeekFrom::End(0))
            .and_then(|_| self.file.write_all(bytes))
            .map_err(|error| Issue::io(&self.path, &error))?;
        self.sync()
    }

    fn verify_private(&self) -> Result<(), Issue> {
        self.parent.verify_private()?;
        private_win32::verify_private_file(&self.file, &self.path)
    }

    fn sync(&self) -> Result<(), Issue> {
        self.file
            .sync_all()
            .map_err(|error| Issue::io(&self.path, &error))?;
        self.parent.sync()
    }
}

/// A row receipt can authorize deletes. Check both the pinned state
/// directory and the exact descriptor whose bytes are being trusted.
pub(super) fn read_private_receipt(path: &Path) -> Result<Option<Vec<u8>>, Issue> {
    const LIMIT: u64 = 4096;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Issue::io(path, &e)),
        Ok(meta) if !meta.is_file() || meta.len() > LIMIT => return Err(retention_refused(path)),
        Ok(_) => (),
    }
    let parent = PinnedParent::open(path.parent().ok_or_else(|| retention_refused(path))?)?;
    parent.verify_private()?;
    let name = path.file_name().ok_or_else(|| retention_refused(path))?;
    let read = parent
        .read_captured(name)?
        .ok_or_else(|| retention_refused(path))?;
    let meta = read.file.metadata().map_err(|e| Issue::io(path, &e))?;
    verify_private_stage(path, &read.file, &meta)?;
    if read.bytes.len() as u64 > LIMIT {
        return Err(retention_refused(path));
    }
    Ok(Some(read.bytes))
}

pub fn read_private(path: &Path) -> Result<Vec<u8>, Issue> {
    read_optional(path)?
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired).at_path(path.display().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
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
            expected_mode: None,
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
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::isolated_mutation_test_tempdir();
        // Legacy sibling retention requires an owner-only fixture parent; the
        // tempdir inherits the runner umask and is typically group/other
        // readable (0755).
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let target = dir.path().join("settings.json");
        let displaced = dir.path().join(".alloto-displaced-test");
        std::fs::write(&target, b"previous").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let mut editor = OpenOptions::new().append(true).open(&target).unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"previous")),
            expected_identity: None,
            expected_mode: None,
            source_file: None,
        };
        let staged = stage_bytes(&target, b"alloto", true).unwrap();
        assert_eq!(
            write_atomic_prepared(&write, &staged, &displaced)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert!(!displaced.exists());

        let rollback = dir.path().join("rollback");
        ensure_private_dirs(&rollback).unwrap();
        let rollback_chain = capture_directory_chain(&rollback).unwrap();
        fs::set_permissions(&rollback, fs::Permissions::from_mode(0o755)).unwrap();
        let private_displacement = rollback.join("forward-0");
        let staged = stage_bytes(&target, b"alloto", true).unwrap();
        assert_eq!(
            write_atomic_prepared_at(&write, &staged, &private_displacement, &rollback_chain)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        assert!(!private_displacement.exists());
        let live_chain = capture_parent_chain(&target).unwrap();
        assert_eq!(
            move_verified_between(
                &target,
                &live_chain,
                &private_displacement,
                &rollback_chain,
                object_identity(&target).unwrap(),
                hash_bytes(b"previous"),
                Some(0o644),
                Retention::PrivateDestination
            )
            .unwrap_err()
            .code,
            ErrorCode::UnsafePath
        );
        assert_eq!(
            retain_opaque_between(
                &target,
                &live_chain,
                &private_displacement,
                &rollback_chain,
                identity(&target).unwrap()
            )
            .unwrap_err()
            .code,
            ErrorCode::UnsafePath
        );
        assert!(!private_displacement.exists());
        assert_eq!(fs::read(&target).unwrap(), b"previous");

        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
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
    fn retention_accepts_owned_modes_without_group_or_other_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let path = synthetic_private_file(dir.path());
        assert!(ensure_retention_eligible(&path).is_ok());

        // Existing stricter modes and ordinary configurations both work.
        for mode in [0o400, 0o600, 0o640, 0o604, 0o644, 0o700] {
            std::fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(ensure_retention_eligible(&path).is_ok(), "mode {mode:o}");
            assert_eq!(
                ensure_legacy_retention_eligible(&path).is_ok(),
                matches!(mode, 0o400 | 0o600 | 0o700),
                "legacy source mode {mode:o}"
            );
        }

        // Group or other write access and special bits are refused.
        for mode in [0o660, 0o666, 0o664, 0o4600, 0o2600, 0o1600] {
            std::fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let error = ensure_retention_eligible(&path).unwrap_err();
            assert_eq!(error.code, ErrorCode::UnsafePath, "mode {mode:o}");
            assert_eq!(error.message, RETENTION_UNPROVEN, "mode {mode:o}");
            // The fixed failure never repeats the synthetic file body.
            let serialized = serde_json::to_string(&error).unwrap();
            assert!(!serialized.contains("sk-synthetic-secret"));
        }

        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        for mode in [0o700, 0o755, 0o555] {
            std::fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                ensure_retention_eligible(&path).is_ok(),
                "dir mode {mode:o}"
            );
            assert_eq!(
                ensure_legacy_retention_eligible(&path).is_ok(),
                mode == 0o700,
                "legacy parent mode {mode:o}"
            );
        }
        for mode in [0o770, 0o775, 0o757, 0o777, 0o1700, 0o2700, 0o4700] {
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

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn sealed_copy_refuses_a_nonprivate_parent_without_changing_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("sealed-copy");
        let result = write_private_bytes(&path, b"");
        assert_eq!(result.unwrap_err().code, ErrorCode::UnsafePath);
        assert!(!path.exists());
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777,
            0o755
        );
    }

    #[cfg(any(unix, windows))]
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
            expected_mode: None,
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
            expected_mode: None,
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
            expected_mode: None,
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
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        let displaced = dir.path().join(".alloto-displaced-test");
        let write = StagedWrite {
            path: path.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(secret)),
            expected_identity: None,
            expected_mode: None,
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
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        let identity = identity(&path).unwrap();
        let retained = dir.path().join(".alloto-opaque-test-auth.json");
        let chain = capture_parent_chain(&path).unwrap();

        let error = retain_opaque(&path, &retained, identity, &chain).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        // `rename_retained` now owns the retention proof, so its fixed refusal
        // is surfaced through the move wrapper; the security text is intact.
        assert!(
            error.message.ends_with(RETENTION_UNPROVEN),
            "unexpected message: {}",
            error.message
        );
        assert!(path.exists());
        assert!(!retained.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_later_edit_between_capture_and_displacement_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let target = dir.path().join("settings.json");
        std::fs::write(&target, b"before").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let identity = object_identity(&target).unwrap();
        let staged = stage_bytes(&target, b"alloto", true).unwrap();

        // The editor saves to the same inode after the adapter captured it.
        std::fs::write(&target, b"user edit").unwrap();
        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"before")),
            expected_identity: Some(identity),
            expected_mode: None,
            source_file: None,
        };
        let displaced = dir.path().join(".alloto-displaced-test");
        let error = write_atomic_prepared(&write, &staged, &displaced).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&target).unwrap(), b"user edit");
        assert!(!displaced.exists());
    }

    #[cfg(unix)]
    #[test]
    fn displacement_uses_the_recorded_parent_after_its_path_is_swapped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("client");
        std::fs::create_dir(&live).unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        let target = live.join("settings.json");
        std::fs::write(&target, b"previous").unwrap();
        std::fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let expected_identity = object_identity(&target).unwrap();
        let staged = stage_bytes(&target, b"alloto", true).unwrap();

        // Swap the directory name under the recorded path. The stage still
        // names the original directory descriptor.
        let moved = dir.path().join("client-moved");
        std::fs::rename(&live, &moved).unwrap();
        std::fs::create_dir(&live).unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        let decoy = live.join("settings.json");
        std::fs::write(&decoy, b"decoy").unwrap();
        std::fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();

        let write = StagedWrite {
            path: target.clone(),
            bytes: b"alloto".to_vec(),
            private: true,
            expected: Some(hash_bytes(b"previous")),
            expected_identity: Some(expected_identity),
            expected_mode: None,
            source_file: None,
        };
        let displaced = live.join(".alloto-displaced-test");
        write_atomic_prepared(&write, &staged, &displaced).unwrap();

        assert_eq!(
            std::fs::read(moved.join("settings.json")).unwrap(),
            b"alloto"
        );
        assert_eq!(
            std::fs::read(moved.join(".alloto-displaced-test")).unwrap(),
            b"previous"
        );
        assert_eq!(std::fs::read(&decoy).unwrap(), b"decoy");
        assert!(!live.join(".alloto-displaced-test").exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn opaque_move_refuses_a_swapped_recorded_parent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("client");
        std::fs::create_dir(&live).unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        let auth = live.join("auth.json");
        std::fs::write(&auth, b"secret").unwrap();
        std::fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();
        let expected = identity(&auth).unwrap();
        let chain = capture_parent_chain(&auth).unwrap();

        let moved = dir.path().join("client-moved");
        std::fs::rename(&live, &moved).unwrap();
        std::fs::create_dir(&live).unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        let decoy = live.join("auth.json");
        std::fs::write(&decoy, b"decoy").unwrap();
        std::fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();

        let backup = live.join(".alloto-opaque-test-auth.json");
        let error = retain_opaque(&decoy, &backup, expected, &chain).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(moved.join("auth.json")).unwrap(), b"secret");
        assert!(!moved.join(".alloto-opaque-test-auth.json").exists());
        assert_eq!(std::fs::read(&decoy).unwrap(), b"decoy");
        assert!(!backup.exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn opaque_restore_moves_by_identity_without_reading_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let private = dir.path().join("rollback");
        ensure_private_dirs(&private).unwrap();
        let backup = private.join("official");
        std::fs::write(&backup, b"secret").unwrap();
        std::fs::set_permissions(&backup, fs::Permissions::from_mode(0o000)).unwrap();
        let expected = identity(&backup).unwrap();
        let target = dir.path().join("auth.json");

        restore_opaque_between(
            &target,
            &capture_parent_chain(&target).unwrap(),
            &backup,
            &capture_parent_chain(&backup).unwrap(),
            expected,
        )
        .unwrap();
        assert_eq!(identity(&target).unwrap(), expected);
        assert!(!backup.exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn opaque_terminal_proof_requires_live_identity_and_no_backup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("auth.json");
        std::fs::write(&live, b"official").unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o600)).unwrap();
        let expected = identity(&live).unwrap();
        let chain = capture_parent_chain(&live).unwrap();
        let backup = dir.path().join(".alloto-opaque-test-auth.json");

        verify_opaque_restored(&live, &backup, expected, &chain).unwrap();
        assert_eq!(
            verify_opaque_absent(&live, &chain).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );

        std::fs::write(&backup, b"official").unwrap();
        std::fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            verify_opaque_restored(&live, &backup, expected, &chain)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        std::fs::remove_file(&live).unwrap();
        verify_opaque_absent(&live, &chain).unwrap();
        assert_eq!(
            verify_opaque_restored(&live, &backup, expected, &chain)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn pinned_reproof_refuses_a_swapped_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("client");
        std::fs::create_dir(&live).unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        let path = live.join("settings.json");
        std::fs::write(&path, b"captured").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let (identity, hash) = read_verified(&path).unwrap().unwrap();
        let chain = capture_parent_chain(&path).unwrap();

        let moved = dir.path().join("client-moved");
        std::fs::rename(&live, &moved).unwrap();
        std::fs::create_dir(&live).unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&path, b"decoy").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let error = verify_pinned_file(&path, &chain, identity, hash).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert_eq!(
            std::fs::read(moved.join("settings.json")).unwrap(),
            b"captured"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"decoy");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn postrename_io_failure_moves_back_the_captured_object() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        // Legacy sibling retention proves the parent is owner-only; the tempdir
        // inherits the runner umask and is typically group/other readable (0755).
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let parent = PinnedParent::open(dir.path()).unwrap();
        let live = dir.path().join("live");
        let displaced = dir.path().join("displaced");
        std::fs::write(&displaced, b"captured").unwrap();
        fs::set_permissions(&displaced, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = object_identity(&displaced).unwrap();

        let issue = postrename_moveback(
            &parent,
            std::ffi::OsStr::new("live"),
            std::ffi::OsStr::new("displaced"),
            identity,
            &live,
            &displaced,
        );
        assert_eq!(issue.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(&live).unwrap(), b"captured");
        // Move-back must name the exact captured object, not a copy.
        assert_eq!(object_identity(&live).unwrap(), identity);
        assert!(!displaced.exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn postrename_io_failure_preserves_a_contested_destination() {
        let dir = super::super::execute::test_tempdir();
        let parent = PinnedParent::open(dir.path()).unwrap();
        let live = dir.path().join("live");
        let displaced = dir.path().join("displaced");
        std::fs::write(&displaced, b"captured").unwrap();
        std::fs::write(&live, b"competitor").unwrap();
        let identity = object_identity(&displaced).unwrap();

        let issue = postrename_moveback(
            &parent,
            std::ffi::OsStr::new("live"),
            std::ffi::OsStr::new("displaced"),
            identity,
            &live,
            &displaced,
        );
        assert_eq!(issue.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(&live).unwrap(), b"competitor");
        assert_eq!(std::fs::read(&displaced).unwrap(), b"captured");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn moveback_requires_the_captured_destination_identity() {
        let dir = super::super::execute::test_tempdir();
        let parent = PinnedParent::open(dir.path()).unwrap();
        let live = dir.path().join("live");
        let displaced = dir.path().join("displaced");
        let recorded = dir.path().join("recorded");
        std::fs::write(&recorded, b"captured").unwrap();
        let object = object_identity(&recorded).unwrap();
        let metadata = identity(&recorded).unwrap();

        for absent in [true, false] {
            if !absent {
                std::fs::write(&displaced, b"unrelated").unwrap();
            }
            let from = live.file_name().unwrap();
            let to = displaced.file_name().unwrap();
            for issue in [
                postrename_moveback(&parent, from, to, object, &live, &displaced),
                opaque_postrename_moveback(&parent, from, to, metadata, &live, &displaced),
            ] {
                assert_eq!(issue.code, ErrorCode::RecoveryRequired);
            }
            assert!(!live.exists());
            if absent {
                assert!(!displaced.exists());
            } else {
                assert_eq!(std::fs::read(&displaced).unwrap(), b"unrelated");
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn opaque_state_is_proven_through_the_recorded_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("auth.json");
        std::fs::write(&live, b"official").unwrap();
        std::fs::set_permissions(&live, fs::Permissions::from_mode(0o600)).unwrap();
        let expected = identity(&live).unwrap();
        let chain = capture_parent_chain(&live).unwrap();
        let backup = dir.path().join(".alloto-opaque-test-auth.json");

        assert_eq!(
            opaque_state(&live, &backup, &chain, expected).unwrap(),
            OpaqueState::LivePresent
        );
        std::fs::rename(&live, &backup).unwrap();
        assert_eq!(
            opaque_state(&live, &backup, &chain, expected).unwrap(),
            OpaqueState::BackupPresent
        );
    }

    #[cfg(not(any(unix, windows)))]
    #[test]
    fn retention_is_refused_where_private_ownership_cannot_be_proven() {
        let dir = super::super::execute::test_tempdir();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, b"sk-synthetic-secret").unwrap();
        let error = ensure_retention_eligible(&path).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
    }

    #[cfg(windows)]
    #[test]
    fn windows_stage_publish_move_and_no_clobber_keep_the_captured_handle() {
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("client");
        ensure_private_dirs(&live).unwrap();
        let target = live.join("settings.json");
        let mut staged = stage_empty(&target, true).unwrap();
        fill_staged(&mut staged, b"alloto").unwrap();
        commit_staged(&staged, &target).unwrap();
        assert_eq!(read_optional(&target).unwrap().unwrap(), b"alloto");
        let identity = object_identity(&target).unwrap();
        let hash = file_hash(&target).unwrap().unwrap();
        let chain = capture_parent_chain(&target).unwrap();
        assert!(verify_pinned_file(&target, &chain, identity, hash).unwrap());

        let displaced = live.join(".alloto-displaced-test");
        move_verified_between(
            &target,
            &chain,
            &displaced,
            &chain,
            identity,
            hash,
            Some(0o600),
            Retention::LegacySibling,
        )
        .unwrap();
        assert!(!target.exists());
        assert_eq!(object_identity(&displaced).unwrap(), identity);

        // A publication racing the same name is refused and only its stage is
        // removed; the proven displaced object stays where it is.
        let other = live.join("other.json");
        let staged = stage_bytes(&other, b"next", true).unwrap();
        assert_eq!(
            commit_staged(&staged, &displaced).unwrap_err().code,
            ErrorCode::Conflict
        );
        assert_eq!(read_optional(&displaced).unwrap().unwrap(), b"alloto");
        assert!(!other.exists());

        move_verified_between(
            &displaced,
            &chain,
            &target,
            &chain,
            identity,
            hash,
            Some(0o600),
            Retention::LegacySibling,
        )
        .unwrap();
        assert_eq!(read_optional(&target).unwrap().unwrap(), b"alloto");
        assert!(!displaced.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_rollback_directory_and_retained_bytes_are_proven() {
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("client");
        ensure_private_dirs(&live).unwrap();
        let target = live.join("settings.json");
        let staged = stage_bytes(&target, b"before", true).unwrap();
        commit_staged(&staged, &target).unwrap();
        let live_chain = capture_parent_chain(&target).unwrap();
        let identity = object_identity(&target).unwrap();
        let hash = file_hash(&target).unwrap().unwrap();

        let rollback = dir.path().join("state").join("rollback");
        ensure_private_dirs(&rollback).unwrap();
        verify_private_directory(&rollback).unwrap();
        let rollback_chain = capture_directory_chain(&rollback).unwrap();
        let displaced = rollback.join("forward-0");
        move_verified_between(
            &target,
            &live_chain,
            &displaced,
            &rollback_chain,
            identity,
            hash,
            Some(0o600),
            Retention::PrivateDestination,
        )
        .unwrap();
        assert!(!target.exists());
        assert_eq!(
            read_retained_bytes(&displaced, &rollback_chain, true)
                .unwrap()
                .map(|(bytes, _, _)| bytes)
                .unwrap(),
            b"before"
        );

        move_verified_between(
            &displaced,
            &rollback_chain,
            &target,
            &live_chain,
            identity,
            hash,
            Some(0o600),
            Retention::PrivateSource,
        )
        .unwrap();
        assert_eq!(read_optional(&target).unwrap().unwrap(), b"before");
        assert!(!displaced.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_source_restores_require_the_owned_live_folder() {
        let dir = super::super::execute::test_tempdir();
        let prepare_rollback = |name: &str, bytes: &[u8]| {
            let rollback = dir.path().join(name);
            ensure_private_dirs(&rollback).unwrap();
            verify_private_directory(&rollback).unwrap();
            let backup = rollback.join("forward-0");
            let staged = stage_bytes(&backup, bytes, true).unwrap();
            commit_staged(&staged, &backup).unwrap();
            let chain = capture_directory_chain(&rollback).unwrap();
            (backup, chain)
        };

        // An existing live folder owned by the current user with a read-only
        // foreign ACE still accepts both private-source restores.
        let live = dir.path().join("client");
        drop(private_win32::create_retention_directory_fixture(
            &live, false,
        ));
        let live_chain = capture_directory_chain(&live).unwrap();
        let target = live.join("settings.json");
        let (backup, rollback_chain) = prepare_rollback("state", b"before");
        let backup_identity = object_identity(&backup).unwrap();
        move_verified_between(
            &backup,
            &rollback_chain,
            &target,
            &live_chain,
            backup_identity,
            hash_bytes(b"before"),
            Some(0o600),
            Retention::PrivateSource,
        )
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"before");
        assert!(!backup.exists());

        let auth_target = live.join("auth.json");
        let (auth_backup, auth_chain) = prepare_rollback("state-auth", b"official");
        let expected = identity(&auth_backup).unwrap();
        restore_opaque_between(
            &auth_target,
            &live_chain,
            &auth_backup,
            &auth_chain,
            expected,
        )
        .unwrap();
        assert_eq!(std::fs::read(&auth_target).unwrap(), b"official");
        assert!(!auth_backup.exists());

        // A foreign writable ACE on the live folder refuses before either
        // restore rename changes anything.
        let writable = dir.path().join("writable-client");
        drop(private_win32::create_retention_directory_fixture(
            &writable, true,
        ));
        let writable_chain = capture_directory_chain(&writable).unwrap();
        let refused_target = writable.join("settings.json");
        let (refused_backup, refused_chain) = prepare_rollback("state-refused", b"before");
        let refused_identity = object_identity(&refused_backup).unwrap();
        let error = move_verified_between(
            &refused_backup,
            &refused_chain,
            &refused_target,
            &writable_chain,
            refused_identity,
            hash_bytes(b"before"),
            Some(0o600),
            Retention::PrivateSource,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(std::fs::read(&refused_backup).unwrap(), b"before");
        assert!(!refused_target.exists());

        let refused_auth = writable.join("auth.json");
        let (refused_auth_backup, refused_auth_chain) =
            prepare_rollback("state-auth-refused", b"official");
        let expected = identity(&refused_auth_backup).unwrap();
        let error = restore_opaque_between(
            &refused_auth,
            &writable_chain,
            &refused_auth_backup,
            &refused_auth_chain,
            expected,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(std::fs::read(&refused_auth_backup).unwrap(), b"official");
        assert!(!refused_auth.exists());

        // The retained private backup source still requires its strict
        // owner-only DACL even when the live folder is approved.
        let nonprivate = dir.path().join("nonprivate-rollback");
        drop(private_win32::create_retention_directory_fixture(
            &nonprivate,
            false,
        ));
        let nonprivate_chain = capture_directory_chain(&nonprivate).unwrap();
        let nonprivate_backup = nonprivate.join("forward-0");
        drop(private_win32::create_retention_fixture(
            &nonprivate_backup,
            false,
        ));
        let expected = identity(&nonprivate_backup).unwrap();
        let error = restore_opaque_between(
            &live.join("never.json"),
            &live_chain,
            &nonprivate_backup,
            &nonprivate_chain,
            expected,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert!(nonprivate_backup.exists());
        assert!(!live.join("never.json").exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_lock_and_journal_files_are_created_through_the_private_parent() {
        let dir = super::super::execute::test_tempdir();
        let state = dir.path().join("state");
        ensure_private_dirs(&state).unwrap();

        let journal = state.join("journal.jsonl");
        {
            let mut pinned = PrivateJournal::open_or_create(&journal).unwrap();
            pinned.append(b"one\n").unwrap();
        }
        {
            let mut pinned = PrivateJournal::open_existing(&journal, true)
                .unwrap()
                .unwrap();
            let (_, mut stale) = pinned.read().unwrap();
            stale.size += 1;
            assert_eq!(
                pinned.discard_tail(stale, 0).unwrap_err().code,
                ErrorCode::RecoveryRequired
            );
            assert_eq!(pinned.read().unwrap().0, b"one\n");
            pinned.append(b"two\n").unwrap();
        }
        assert_eq!(read_private(&journal).unwrap(), b"one\ntwo\n");

        let lock = state.join("setup.lock");
        let lock_file = open_private_lock_file(&lock).unwrap();
        private_win32::verify_private_file(&lock_file, &lock).unwrap();
        // The journal and lock descriptors name their exact entries; reopening
        // through the pinned parent keeps both private and append/lock safe.
        assert_eq!(read_private(&journal).unwrap(), b"one\ntwo\n");
    }

    #[cfg(windows)]
    #[test]
    fn windows_private_directory_never_widens_an_existing_acl() {
        let dir = super::super::execute::test_tempdir();
        let inherited = dir.path().join("inherited");
        std::fs::create_dir(&inherited).unwrap();
        assert!(matches!(
            verify_private_directory(&inherited).unwrap_err().code,
            ErrorCode::UnsafePath | ErrorCode::PermissionDenied
        ));
        // An existing directory is checked, never re-ACLed into passing.
        ensure_private_dirs(&inherited).unwrap();
        assert!(matches!(
            verify_private_directory(&inherited).unwrap_err().code,
            ErrorCode::UnsafePath | ErrorCode::PermissionDenied
        ));

        let private = dir.path().join("private");
        ensure_private_dirs(&private).unwrap();
        verify_private_directory(&private).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_retention_accepts_an_owned_file_and_refuses_legacy_without_a_private_acl() {
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("client");
        ensure_private_dirs(&live).unwrap();
        let path = live.join("settings.json");
        private_win32::create_retention_fixture(&path, false)
            .write_all(b"inert fixture payload")
            .unwrap();

        ensure_retention_eligible(&path).unwrap();
        let error = ensure_legacy_retention_eligible(&path).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);
        assert!(
            !serde_json::to_string(&error)
                .unwrap()
                .contains("inert fixture payload")
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"inert fixture payload");

        let writable = live.join("writable-fixture");
        drop(private_win32::create_retention_fixture(&writable, true));
        assert_eq!(
            ensure_retention_eligible(&writable).unwrap_err().code,
            ErrorCode::UnsafePath
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_retention_checks_existing_folder_and_file_dacls() {
        let dir = super::super::execute::test_tempdir();
        let live = dir.path().join("client");
        drop(private_win32::create_retention_directory_fixture(
            &live, false,
        ));
        let parent = PinnedParent::open(&live).unwrap();
        parent.verify_owned().unwrap();
        parent.verify_owned_config().unwrap();
        assert_eq!(
            parent.verify_private().unwrap_err().code,
            ErrorCode::UnsafePath
        );
        let path = live.join("settings.json");
        private_win32::create_retention_fixture(&path, false)
            .write_all(b"inert fixture payload")
            .unwrap();
        ensure_retention_eligible(&path).unwrap();
        let error = ensure_legacy_retention_eligible(&path).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsafePath);
        assert_eq!(error.message, RETENTION_UNPROVEN);

        // A foreign writable ACE on the existing folder still refuses even
        // though the file is retainable and owned by the current user.
        let writable_dir = dir.path().join("writable-client");
        drop(private_win32::create_retention_directory_fixture(
            &writable_dir,
            true,
        ));
        let inside = writable_dir.join("settings.json");
        private_win32::create_retention_fixture(&inside, false)
            .write_all(b"inert fixture payload")
            .unwrap();
        assert_eq!(
            ensure_retention_eligible(&inside).unwrap_err().code,
            ErrorCode::UnsafePath
        );

        // The same refusal applies to a foreign writable ACE on the file.
        let writable_file = live.join("writable-fixture");
        drop(private_win32::create_retention_fixture(
            &writable_file,
            true,
        ));
        assert_eq!(
            ensure_retention_eligible(&writable_file).unwrap_err().code,
            ErrorCode::UnsafePath
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_opaque_rename_requires_the_expected_version_on_the_move_handle() {
        use std::ffi::OsStr;

        let dir = super::super::execute::test_tempdir();
        let state = dir.path().join("state");
        ensure_private_dirs(&state).unwrap();
        let from = OsStr::new("a");
        let to = OsStr::new("b");
        let path = state.join(from);
        write_private_bytes(&path, b"inert payload").unwrap();
        let expected = identity(&path).unwrap();
        let parent = PinnedParent::open(&state).unwrap();
        let stale = FileIdentity {
            size: expected.size + 1,
            ..expected
        };
        assert_eq!(
            parent
                .rename_opaque_to(from, &parent, to, stale, SecurityProof::OwnerOnly)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        assert_eq!(identity(&path).unwrap(), expected);
        assert!(!state.join(to).exists());
        let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(
            parent
                .rename_opaque_to(from, &parent, to, expected, SecurityProof::OwnerOnly)
                .unwrap_err()
                .code,
            ErrorCode::FileBusy
        );
        assert!(path.exists());
        assert!(!state.join(to).exists());
        drop(writer);
        parent
            .rename_opaque_to(from, &parent, to, expected, SecurityProof::OwnerOnly)
            .unwrap();
        assert_eq!(identity(&state.join(to)).unwrap(), expected);
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_archive_validates_the_record_before_moving_the_same_object() {
        let dir = super::super::execute::test_tempdir();
        let from = dir.path().join("active").join("record");
        let to = dir.path().join("archive").join("record");
        ensure_private_dirs(to.parent().unwrap()).unwrap();
        write_private_bytes(&from, b"inert record").unwrap();
        let expected = identity(&from).unwrap();
        let error = archive_noclobber(&from, &to, |_| {
            Err(Issue::code(ErrorCode::RecoveryRequired))
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert!(from.exists());
        assert!(!to.exists());
        archive_noclobber(&from, &to, |bytes| {
            assert_eq!(bytes, b"inert record");
            Ok(())
        })
        .unwrap();
        assert_eq!(identity(&to).unwrap(), expected);
        assert!(!from.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_state_replacement_is_atomic_and_checks_the_expected_hash() {
        let dir = super::super::execute::test_tempdir();
        let state = dir.path().join("state");
        ensure_private_dirs(&state).unwrap();
        let path = state.join("journal.jsonl");
        replace_locked_state(&path, b"one", None).unwrap();
        assert_eq!(read_private(&path).unwrap(), b"one");
        let hash = file_hash(&path).unwrap().unwrap();
        replace_locked_state(&path, b"two", Some(hash)).unwrap();
        assert_eq!(read_private(&path).unwrap(), b"two");

        let stale = hash_bytes(b"stale");
        assert_eq!(
            replace_locked_state(&path, b"three", Some(stale))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(read_private(&path).unwrap(), b"two");
        assert_no_staged_leftovers(&state);
    }
}
