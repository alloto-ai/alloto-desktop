//! Private native profile storage.
//!
//! This module is intentionally not reachable from the public API and is not
//! constructed by any caller. It exists so the transaction contract can be
//! wired once an isolated write test proves the host boundary.
//!
//! * The library directory is opened one component at a time from `/` with
//!   `O_NOFOLLOW`, `O_DIRECTORY`, and `O_CLOEXEC`.
//! * `_meta.json` and `<id>.json` are opened with `O_NOFOLLOW`, must be regular
//!   files with a single link, and are read with a fixed byte limit.
//! * The previous `inferenceModels` field is written to a private backup file
//!   first. The backup is field-only, not a whole-profile copy.
//! * The profile is replaced by a fresh `0600` temporary file, `fsync`, rename,
//!   and directory `fsync`.
//! * Every platform other than the proven macOS path fails closed. Windows
//!   needs an ACL and atomic-replacement proof before it may be enabled.

#![allow(dead_code)]

use std::path::Path;

#[cfg(target_os = "macos")]
use std::ffi::OsStr;
#[cfg(target_os = "macos")]
use std::fs::File;
#[cfg(target_os = "macos")]
use std::io::{Read, Write};
#[cfg(target_os = "macos")]
use std::path::Component;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_os = "macos")]
use rustix::fd::OwnedFd;
#[cfg(target_os = "macos")]
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
#[cfg(target_os = "macos")]
use rustix::io::Errno;

use super::json::FieldSnapshot;
#[cfg(target_os = "macos")]
use super::profile;
use super::transaction::{ActiveProfile, ConfigStore};
use super::{Error, ErrorCode};

#[cfg(target_os = "macos")]
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
#[cfg(target_os = "macos")]
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
#[cfg(target_os = "macos")]
const WRITE_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
#[cfg(target_os = "macos")]
const MAX_META_BYTES: usize = 1024 * 1024;
#[cfg(target_os = "macos")]
const MAX_PROFILE_BYTES: usize = 16 * 1024 * 1024;
#[cfg(target_os = "macos")]
const BACKUP_MAGIC: &[u8] = b"ALLOTO-CLAUDE-INFERENCE-BACKUP-1\n";
#[cfg(target_os = "macos")]
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// An already-opened `configLibrary` directory.
#[cfg(target_os = "macos")]
pub(crate) struct NativeLibrary {
    directory: OwnedFd,
}

#[cfg(target_os = "macos")]
impl NativeLibrary {
    /// Open an allowlisted library directory without following any component.
    ///
    /// There is no default path and no environment lookup here. The caller must
    /// pass the documented library path explicitly.
    pub(crate) fn open(path: &Path) -> Result<Self, Error> {
        Ok(Self {
            directory: open_directory(path)?,
        })
    }
}

#[cfg(target_os = "macos")]
impl ConfigStore for NativeLibrary {
    fn read_active(&self) -> Result<ActiveProfile, Error> {
        let meta = read_bounded(
            &self.directory,
            OsStr::new(profile::META_FILE),
            MAX_META_BYTES,
        )?;
        let id = profile::parse_meta(&meta)?;
        let file_name = profile_file_name(&id);
        let bytes = read_bounded(&self.directory, OsStr::new(&file_name), MAX_PROFILE_BYTES)?;
        profile::validate_profile(&bytes)?;
        Ok(ActiveProfile { id, bytes })
    }

    fn replace_active(
        &mut self,
        expected: &ActiveProfile,
        new_bytes: &[u8],
        previous_field: &FieldSnapshot,
    ) -> Result<(), Error> {
        let current = self.read_active()?;
        if current != *expected {
            return Err(Error::new(ErrorCode::StaleProfile));
        }
        profile::validate_profile(new_bytes)?;
        let backup = backup_bytes(&current.id, previous_field);
        write_atomic(
            &self.directory,
            OsStr::new(&backup_name(&current.id)),
            &backup,
        )?;
        write_atomic(
            &self.directory,
            OsStr::new(&profile_file_name(&current.id)),
            new_bytes,
        )
    }
}

#[cfg(target_os = "macos")]
fn profile_file_name(id: &str) -> String {
    // `parse_meta` has already restricted the id to one safe component.
    format!("{id}.json")
}

#[cfg(target_os = "macos")]
fn backup_name(id: &str) -> String {
    format!(".alloto-{id}.inference-models.backup")
}

#[cfg(target_os = "macos")]
fn backup_bytes(id: &str, previous: &FieldSnapshot) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(BACKUP_MAGIC);
    bytes.extend_from_slice(id.as_bytes());
    bytes.push(b'\n');
    if previous.present {
        bytes.extend_from_slice(b"present\n");
        bytes.extend_from_slice(previous.bytes.len().to_string().as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(&previous.bytes);
    } else {
        bytes.extend_from_slice(b"absent\n0\n");
    }
    bytes
}

#[cfg(target_os = "macos")]
fn open_directory(path: &Path) -> Result<OwnedFd, Error> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(Error::new(ErrorCode::UnsupportedHost));
    }
    let mut directory =
        fs::open(Path::new("/"), DIRECTORY_FLAGS, Mode::empty()).map_err(io_error)?;
    for component in components {
        match component {
            Component::Normal(name) => {
                directory = fs::openat(&directory, name, DIRECTORY_FLAGS, Mode::empty())
                    .map_err(io_error)?;
            }
            Component::CurDir => {}
            _ => return Err(Error::new(ErrorCode::UnsupportedHost)),
        }
    }
    Ok(directory)
}

#[cfg(target_os = "macos")]
fn read_bounded(directory: &OwnedFd, name: &OsStr, limit: usize) -> Result<Vec<u8>, Error> {
    let fd = fs::openat(directory, name, FILE_FLAGS, Mode::empty()).map_err(io_error)?;
    let file = File::from(fd);
    let stat = fs::fstat(&file).map_err(io_error)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
        return Err(Error::new(ErrorCode::UnsupportedHost));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::new(ErrorCode::Io))?;
    if bytes.len() > limit {
        return Err(Error::new(ErrorCode::Io));
    }
    Ok(bytes)
}

#[cfg(target_os = "macos")]
fn write_atomic(directory: &OwnedFd, name: &OsStr, contents: &[u8]) -> Result<(), Error> {
    for _ in 0..8 {
        let temporary = format!(
            ".alloto-{}-{}.tmp",
            std::process::id(),
            NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
        );
        let fd = match fs::openat(
            directory,
            temporary.as_str(),
            WRITE_FLAGS,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => continue,
            Err(error) => return Err(io_error(error)),
        };
        let mut file = File::from(fd);
        let written = (|| -> std::io::Result<()> {
            file.write_all(contents)?;
            file.sync_all()
        })();
        if written.is_err() {
            let _ = fs::unlinkat(directory, temporary.as_str(), AtFlags::empty());
            return Err(Error::new(ErrorCode::Io));
        }
        if let Err(error) = fs::renameat(directory, temporary.as_str(), directory, name) {
            let _ = fs::unlinkat(directory, temporary.as_str(), AtFlags::empty());
            return Err(io_error(error));
        }
        fs::fsync(directory).map_err(io_error)?;
        return Ok(());
    }
    Err(Error::new(ErrorCode::Io))
}

#[cfg(target_os = "macos")]
fn io_error(error: Errno) -> Error {
    match error {
        Errno::NOENT => Error::new(ErrorCode::MissingProfileFile),
        Errno::LOOP | Errno::NOTDIR | Errno::PERM | Errno::ACCESS => {
            Error::new(ErrorCode::UnsupportedHost)
        }
        _ => Error::new(ErrorCode::Io),
    }
}

/// A host without a proven native writer fails closed.
#[cfg(not(target_os = "macos"))]
pub(crate) struct NativeLibrary;

#[cfg(not(target_os = "macos"))]
impl NativeLibrary {
    pub(crate) fn open(_path: &Path) -> Result<Self, Error> {
        Err(Error::new(ErrorCode::UnsupportedHost))
    }
}

#[cfg(not(target_os = "macos"))]
impl ConfigStore for NativeLibrary {
    fn read_active(&self) -> Result<ActiveProfile, Error> {
        Err(Error::new(ErrorCode::UnsupportedHost))
    }

    fn replace_active(
        &mut self,
        _expected: &ActiveProfile,
        _new_bytes: &[u8],
        _previous_field: &FieldSnapshot,
    ) -> Result<(), Error> {
        Err(Error::new(ErrorCode::UnsupportedHost))
    }
}

// These are deliberately ignored. Do not run a filesystem-writing test until
// an independent isolation proof covers this writer.
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::claude_desktop::ModelRow;
    use crate::claude_desktop::json;

    #[test]
    #[ignore = "requires independent isolation proof before any filesystem write test"]
    fn native_writer_round_trip_in_an_isolated_directory() {
        let root = std::env::temp_dir().join(format!(
            "alloto-claude-d-native-{}-{}",
            std::process::id(),
            NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).expect("isolated directory");
        let meta = br#"{"appliedId":"active","entries":[{"id":"active","name":"Default"}]}"#;
        let profile = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped",
  "inferenceGatewayBaseUrl": "https://api.alloto.ai",
  "inferenceProvider": "gateway"
}"#;
        std::fs::write(root.join("_meta.json"), meta).expect("meta");
        std::fs::write(root.join("active.json"), profile).expect("profile");

        let mut library = NativeLibrary::open(&root).expect("open library");
        let active = library.read_active().expect("read active");
        assert_eq!(active.id, "active");
        let rows = [ModelRow {
            name: "claude-opus-5-5".to_owned(),
            behaves_as: None,
            label_override: None,
        }];
        let edited = json::replace_inference_models(&active.bytes, &rows).expect("edit");
        library
            .replace_active(&active, &edited.bytes, &edited.previous)
            .expect("replace");

        let backup = root.join(".alloto-active.inference-models.backup");
        assert!(backup.is_file());
        assert_eq!(
            std::fs::metadata(&backup)
                .expect("backup metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(root.join("active.json"))
                .expect("profile metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        std::fs::remove_dir_all(&root).expect("cleanup");
    }
}
