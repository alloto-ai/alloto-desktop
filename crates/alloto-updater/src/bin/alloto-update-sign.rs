//! Local, non-activating key generation and signing helper for the D3 updater
//! wire format.
//!
//! This is a packaging-owner tool, not an application or release component. It
//! never uses the network, uploads anything, creates releases or tags, or reads
//! a production secret. It generates a new Ed25519 seed with the operating
//! system CSPRNG, signs the exact catalog payload bytes with the domain
//! separator, and signs exact artifact bytes with a raw detached signature.
//!
//! Private-key operations are macOS-only. On any other platform every command
//! fails closed before a key file is read or created. On macOS, the private
//! path is resolved through trusted directory file descriptors (`openat` with
//! `O_NOFOLLOW`). Every ancestor must be owned by the effective user or root,
//! must not be writable by group or others, and must have no allow ACL entries.
//! The explicit key directory must be owner-only. The key file itself is
//! checked through the same opened file descriptor for owner, mode, and the
//! absence of allow ACL entries. Deny-only ACL entries are accepted. Each
//! opened directory and key file must be on a mount that enforces ownership.
//!
//! The private seed is written only to an explicit absolute path. It is never
//! printed. Only the raw 32-byte public key in standard padded base64 goes to
//! stdout, with an explicit write and flush check. If the key file is saved but
//! stdout delivery fails, the error says so.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use alloto_updater::{
    CATALOG_SCHEMA, CATALOG_SIGNING_CONTEXT, CatalogPayload, ENVELOPE_SCHEMA, MAX_ARTIFACT_BYTES,
    MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES, Sha256Digest, UpdateAvailability, trusted_update_key,
    validate_payload,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
#[cfg(target_os = "macos")]
use rand_core::{OsRng, RngCore as _};

#[cfg(target_os = "macos")]
use std::{
    ffi::CString,
    os::fd::{AsRawFd as _, FromRawFd as _},
    os::unix::ffi::OsStrExt as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
};

/// Ed25519 seeds and raw public keys are both 32 bytes.
#[cfg(target_os = "macos")]
const KEY_BYTES: usize = 32;

/// Fixed budget for the private-key text file. A 32-byte seed is 44 base64
/// characters plus one newline.
#[cfg(target_os = "macos")]
const MAX_KEY_FILE_BYTES: u64 = 128;

/// Local signing budget for an artifact. The wire format allows 4 GiB, but
/// Ed25519 signing needs the whole message in memory, so this tool refuses
/// larger files rather than risking an unbounded allocation.
const MAX_SIGNING_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Budget for path components before opening the private path.
#[cfg(target_os = "macos")]
const MAX_PATH_COMPONENTS: usize = 128;

#[cfg(not(target_os = "macos"))]
const UNSUPPORTED_PLATFORM_ERROR: &str =
    "private-key operations are supported only on macOS; nothing was read or written";

#[cfg(target_os = "macos")]
const PRIVATE_KEY_PATH_ERROR: &str = "the private key path is not acceptable";

#[cfg(target_os = "macos")]
const PRIVATE_KEY_SECURITY_ERROR: &str = "the private key file and its parent directories must be owner-controlled, not writable by group or others, and free of allow ACL entries";

#[cfg(target_os = "macos")]
const PRIVATE_KEY_FORMAT_ERROR: &str =
    "the private key file is not a valid owner-only Ed25519 seed";

#[cfg(target_os = "macos")]
const PRIVATE_KEY_READ_ERROR: &str = "could not read the private key securely";

#[cfg(target_os = "macos")]
const PRIVATE_KEY_CREATE_ERROR: &str = "could not create the private key securely";

#[cfg(target_os = "macos")]
const PRIVATE_KEY_WRITE_ERROR: &str = "could not write the private key securely";

#[cfg(target_os = "macos")]
const PRIVATE_KEY_CLEANUP_ERROR: &str = "the private key operation failed and the partial file could not be removed; inspect the destination directory";

#[cfg(target_os = "macos")]
const PUBLIC_KEY_DELIVERY_ERROR: &str =
    "the private key file was saved, but the public key could not be delivered to stdout";

const HELP: &str = "\
alloto-update-sign: local macOS Ed25519 signing helper for alloto-updater

Usage:
  alloto-update-sign keygen --private-key-out <ABSOLUTE_PATH>
  alloto-update-sign sign-catalog --key <PATH> --payload <PATH> --out <PATH>
  alloto-update-sign sign-artifact --key <PATH> --artifact <PATH> --out <PATH>
  alloto-update-sign check-key --key <PATH>
  alloto-update-sign --help

keygen generates a new Ed25519 seed with the OS CSPRNG and writes it as one
line of standard padded base64 to an explicit absolute path. On macOS the
destination and all of its parent directories are opened and verified through
directory file descriptors; the key file is created with O_EXCL and mode 0600
before its contents are written. Existing paths and symlinks are refused. Only
the raw 32-byte public key (standard padded base64) is printed.

Warning: never put the private seed itself on a command line. Pass only a path
to a seed file; process listings and shell history can expose arguments.

sign-catalog signs \"alloto-desktop-update-catalog/v1\\0\" followed by the exact
payload bytes and writes a standard-base64 envelope. sign-artifact signs the
exact artifact bytes with a raw detached signature and writes standard-base64
64-byte output.

check-key succeeds only when the seed belongs to the public key built into the
app. Installed apps refuse updates signed by any other key.

Private-key operations are supported only on macOS and fail closed elsewhere
before any key file is read or created. This is a local, non-activating
packaging-owner tool. It does not publish, upload, create releases or tags, or
read production secrets.
";

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("alloto-update-sign: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: impl Iterator<Item = OsString>) -> Result<(), ToolError> {
    let mut args = args.map(|arg| {
        arg.into_string()
            .map_err(|_| ToolError::usage("an argument is not valid UTF-8"))
    });
    let Some(command) = args.next().transpose()? else {
        return Err(ToolError::usage(
            "missing command; run alloto-update-sign --help",
        ));
    };

    match command.as_str() {
        "keygen" => keygen(parse_flags(args, &["--private-key-out"])?),
        "sign-catalog" => sign_catalog(parse_flags(args, &["--key", "--payload", "--out"])?),
        "sign-artifact" => sign_artifact(parse_flags(args, &["--key", "--artifact", "--out"])?),
        "check-key" => check_key(parse_flags(args, &["--key"])?),
        "-h" | "--help" | "help" => {
            if args.next().transpose()?.is_some() {
                return Err(ToolError::usage("help does not accept arguments"));
            }
            print!("{HELP}");
            Ok(())
        }
        _ => Err(ToolError::usage(
            "unknown command; run alloto-update-sign --help",
        )),
    }
}

#[cfg(target_os = "macos")]
fn keygen(flags: Flags) -> Result<(), ToolError> {
    let private_path = flags.required("--private-key-out")?;
    let destination = open_trusted_parent(private_path)?;
    if private_key_exists(&destination)? {
        return Err(ToolError::message(PRIVATE_KEY_CREATE_ERROR));
    }

    let mut seed = [0_u8; KEY_BYTES];
    let mut rng = OsRng;
    rng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    seed.fill(0);

    let public_key = signing_key.verifying_key().to_bytes();
    let mut private_seed = signing_key.to_bytes();
    let encoded_private = STANDARD.encode(private_seed);
    private_seed.fill(0);

    let mut file = create_private_file_at(&destination)?;
    let write_result = (|| -> Result<(), ToolError> {
        ensure_ownership_enforced(file.as_raw_fd())?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| ToolError::message(PRIVATE_KEY_SECURITY_ERROR))?;
        validate_private_file(&file)?;
        file.write_all(encoded_private.as_bytes())
            .map_err(|_| ToolError::message(PRIVATE_KEY_WRITE_ERROR))?;
        file.write_all(b"\n")
            .map_err(|_| ToolError::message(PRIVATE_KEY_WRITE_ERROR))?;
        file.sync_all()
            .map_err(|_| ToolError::message(PRIVATE_KEY_WRITE_ERROR))?;
        Ok(())
    })();

    if let Err(error) = write_result {
        drop(file);
        if unlink_private_file(&destination).is_err() {
            return Err(ToolError::message(PRIVATE_KEY_CLEANUP_ERROR));
        }
        return Err(error);
    }
    drop(file);
    let _ = destination.dir.sync_all();

    let public_key_text = STANDARD.encode(public_key);
    let mut stdout = std::io::stdout().lock();
    deliver_public_key(&mut stdout, &public_key_text)?;

    eprintln!("wrote a new Ed25519 private seed to the requested path; it was not printed");
    eprintln!("back it up offline and never put the seed itself on a command line");
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn keygen(_flags: Flags) -> Result<(), ToolError> {
    Err(ToolError::message(UNSUPPORTED_PLATFORM_ERROR))
}

fn sign_catalog(flags: Flags) -> Result<(), ToolError> {
    ensure_secure_key_io_supported()?;

    let key_path = flags.required("--key")?;
    let payload_path = flags.required("--payload")?;
    let out_path = flags.required("--out")?;

    let key = load_signing_key(key_path)?;
    let payload_bytes =
        read_public_file_bounded(payload_path, MAX_PAYLOAD_BYTES as u64, "catalog payload")?;

    if payload_bytes.is_empty() {
        return Err(ToolError::message("the catalog payload is empty"));
    }
    if payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ToolError::message(format!(
            "the catalog payload exceeds the {MAX_PAYLOAD_BYTES}-byte signing budget"
        )));
    }

    // Validate the exact bytes before signing so a typo does not produce an
    // envelope that the client must reject.
    let payload: CatalogPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ToolError::message("the catalog payload is not valid JSON"))?;
    validate_payload(&payload)
        .map_err(|_| ToolError::message("the catalog payload is not a valid update catalog"))?;
    if payload.schema != CATALOG_SCHEMA {
        // validate_payload checks this too; keep the contract local and clear.
        return Err(ToolError::message(
            "the catalog payload schema is not supported",
        ));
    }

    let mut message = Vec::with_capacity(CATALOG_SIGNING_CONTEXT.len() + payload_bytes.len());
    message.extend_from_slice(CATALOG_SIGNING_CONTEXT);
    message.extend_from_slice(&payload_bytes);
    let signature = key.sign(&message).to_bytes();

    let envelope = serde_json::json!({
        "schema": ENVELOPE_SCHEMA,
        "payload": STANDARD.encode(&payload_bytes),
        "signature": STANDARD.encode(signature),
    });
    let mut envelope_bytes = serde_json::to_vec_pretty(&envelope)
        .map_err(|_| ToolError::message("could not serialize the signed envelope"))?;
    envelope_bytes.push(b'\n');

    if envelope_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(ToolError::message(format!(
            "the signed envelope exceeds the {MAX_ENVELOPE_BYTES}-byte signing budget"
        )));
    }

    write_new_file(out_path, &envelope_bytes, "signed envelope")?;
    eprintln!("wrote a signed envelope");
    Ok(())
}

fn sign_artifact(flags: Flags) -> Result<(), ToolError> {
    ensure_secure_key_io_supported()?;

    let key_path = flags.required("--key")?;
    let artifact_path = flags.required("--artifact")?;
    let out_path = flags.required("--out")?;

    let key = load_signing_key(key_path)?;
    let artifact = read_public_file_bounded(artifact_path, MAX_SIGNING_ARTIFACT_BYTES, "artifact")?;
    if artifact.is_empty() {
        return Err(ToolError::message("the artifact is empty"));
    }
    if artifact.len() as u64 > MAX_ARTIFACT_BYTES {
        return Err(ToolError::message(format!(
            "the artifact exceeds the {MAX_ARTIFACT_BYTES}-byte wire limit"
        )));
    }

    let signature = key.sign(&artifact).to_bytes();

    let mut output = STANDARD.encode(signature).into_bytes();
    output.push(b'\n');
    write_new_file(out_path, &output, "detached signature")?;

    eprintln!("artifact size: {}", artifact.len());
    eprintln!("artifact sha256: {}", Sha256Digest::of(&artifact));
    eprintln!("wrote a detached Ed25519 signature");
    Ok(())
}

fn check_key(flags: Flags) -> Result<(), ToolError> {
    ensure_secure_key_io_supported()?;
    let key = load_signing_key(flags.required("--key")?)?;
    ensure_app_trusts(&key, &trusted_update_key())?;
    eprintln!("the key belongs to the public key built into the app");
    Ok(())
}

fn ensure_app_trusts(key: &SigningKey, trust: &UpdateAvailability) -> Result<(), ToolError> {
    let public_key = STANDARD.encode(key.verifying_key().to_bytes());
    if trust.key().is_some_and(|key| key.to_base64() == public_key) {
        Ok(())
    } else {
        Err(ToolError::message(
            "the key does not belong to the public key built into the app",
        ))
    }
}

fn ensure_secure_key_io_supported() -> Result<(), ToolError> {
    #[cfg(target_os = "macos")]
    {
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(ToolError::message(UNSUPPORTED_PLATFORM_ERROR))
    }
}

#[cfg(target_os = "macos")]
fn load_signing_key(path: &Path) -> Result<SigningKey, ToolError> {
    let parent = open_trusted_parent(path)?;
    let mut file = open_private_file_at(&parent)?;
    ensure_ownership_enforced(file.as_raw_fd())?;
    validate_private_file(&file)?;

    let metadata = file
        .metadata()
        .map_err(|_| ToolError::message(PRIVATE_KEY_READ_ERROR))?;
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(ToolError::message(PRIVATE_KEY_FORMAT_ERROR));
    }

    let bytes = read_bounded(&mut file, MAX_KEY_FILE_BYTES).map_err(|error| match error {
        BoundedReadError::TooLarge { .. } => ToolError::message(PRIVATE_KEY_FORMAT_ERROR),
        BoundedReadError::Io(_) => ToolError::message(PRIVATE_KEY_READ_ERROR),
    })?;
    parse_private_seed(&bytes)
}

#[cfg(not(target_os = "macos"))]
fn load_signing_key(_path: &Path) -> Result<SigningKey, ToolError> {
    Err(ToolError::message(UNSUPPORTED_PLATFORM_ERROR))
}

#[cfg(target_os = "macos")]
fn parse_private_seed(bytes: &[u8]) -> Result<SigningKey, ToolError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| ToolError::message(PRIVATE_KEY_FORMAT_ERROR))?;
    let text = text.trim();
    let mut decoded = STANDARD
        .decode(text.as_bytes())
        .map_err(|_| ToolError::message(PRIVATE_KEY_FORMAT_ERROR))?;
    if decoded.len() != KEY_BYTES {
        return Err(ToolError::message(PRIVATE_KEY_FORMAT_ERROR));
    }

    let Ok(seed) = <[u8; KEY_BYTES]>::try_from(decoded.as_slice()) else {
        return Err(ToolError::message(PRIVATE_KEY_FORMAT_ERROR));
    };
    decoded.fill(0);
    Ok(SigningKey::from_bytes(&seed))
}

#[derive(Debug)]
enum BoundedReadError {
    Io(io::Error),
    TooLarge { limit: u64 },
}

fn read_bounded(reader: &mut impl Read, limit: u64) -> Result<Vec<u8>, BoundedReadError> {
    let mut bytes = Vec::new();
    let read_limit = limit.saturating_add(1);
    reader
        .by_ref()
        .take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::Io)?;

    if bytes.len() as u64 > limit {
        return Err(BoundedReadError::TooLarge { limit });
    }
    Ok(bytes)
}

fn read_public_file_bounded(
    path: &Path,
    limit: u64,
    description: &str,
) -> Result<Vec<u8>, ToolError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "macos")]
    options.custom_flags(libc::O_NONBLOCK);
    let mut file = options
        .open(path)
        .map_err(|_| ToolError::message(format!("could not read the {description}")))?;
    let metadata = file
        .metadata()
        .map_err(|_| ToolError::message(format!("could not inspect the {description}")))?;
    if !metadata.is_file() {
        return Err(ToolError::message(format!(
            "the {description} is not a regular file"
        )));
    }
    read_verified_public_file(&mut file, metadata.len(), limit, description)
}

fn read_verified_public_file(
    file: &mut File,
    verified_len: u64,
    limit: u64,
    description: &str,
) -> Result<Vec<u8>, ToolError> {
    if verified_len > limit {
        return Err(ToolError::message(format!(
            "the {description} exceeds the {limit}-byte signing budget"
        )));
    }

    let bytes = read_bounded(file, limit).map_err(|error| match error {
        BoundedReadError::TooLarge { limit } => ToolError::message(format!(
            "the {description} exceeds the {limit}-byte signing budget"
        )),
        BoundedReadError::Io(source) => ToolError::message(format!(
            "could not read the {description} ({})",
            source.kind()
        )),
    })?;
    let final_len = file
        .metadata()
        .map_err(|_| ToolError::message(format!("could not inspect the {description}")))?
        .len();
    if bytes.len() as u64 != verified_len || final_len != verified_len {
        return Err(ToolError::message(format!(
            "the {description} changed size while being read"
        )));
    }
    Ok(bytes)
}

#[cfg(target_os = "macos")]
fn write_public_key(writer: &mut impl Write, public_key: &str) -> io::Result<()> {
    writer.write_all(public_key.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

#[cfg(target_os = "macos")]
fn deliver_public_key(writer: &mut impl Write, public_key: &str) -> Result<(), ToolError> {
    write_public_key(writer, public_key).map_err(|_| ToolError::message(PUBLIC_KEY_DELIVERY_ERROR))
}

#[cfg(target_os = "macos")]
struct TrustedParent {
    dir: File,
    file_name: CString,
}

#[cfg(target_os = "macos")]
fn open_trusted_parent(path: &Path) -> Result<TrustedParent, ToolError> {
    // Inspect the raw spelling; Path::components erases interior dots and empty components.
    let Some(relative) = path.as_os_str().as_bytes().strip_prefix(b"/") else {
        return Err(ToolError::message(PRIVATE_KEY_PATH_ERROR));
    };

    let mut directories = Vec::new();
    for name in relative.split(|&byte| byte == b'/') {
        if matches!(name, b"" | b"." | b"..") || directories.len() == MAX_PATH_COMPONENTS {
            return Err(ToolError::message(PRIVATE_KEY_PATH_ERROR));
        }
        directories
            .push(CString::new(name).map_err(|_| ToolError::message(PRIVATE_KEY_PATH_ERROR))?);
    }
    let Some(file_name) = directories.pop() else {
        return Err(ToolError::message(PRIVATE_KEY_PATH_ERROR));
    };

    let mut current = open_root()?;
    validate_trusted_directory(&current, directories.is_empty())?;
    for (index, name) in directories.iter().enumerate() {
        let child = open_directory_at(&current, name)?;
        let is_final_parent = index + 1 == directories.len();
        validate_trusted_directory(&child, is_final_parent)?;
        current = child;
    }

    Ok(TrustedParent {
        dir: current,
        file_name,
    })
}

#[cfg(target_os = "macos")]
fn open_root() -> Result<File, ToolError> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c"/".as_ptr(), flags) };
    file_from_fd(fd, PRIVATE_KEY_PATH_ERROR)
}

#[cfg(target_os = "macos")]
fn open_directory_at(parent: &File, name: &CString) -> Result<File, ToolError> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    file_from_fd(fd, PRIVATE_KEY_PATH_ERROR)
}

#[cfg(target_os = "macos")]
fn open_private_file_at(parent: &TrustedParent) -> Result<File, ToolError> {
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let fd = unsafe { libc::openat(parent.dir.as_raw_fd(), parent.file_name.as_ptr(), flags) };
    file_from_fd(fd, PRIVATE_KEY_READ_ERROR)
}

#[cfg(target_os = "macos")]
fn create_private_file_at(parent: &TrustedParent) -> Result<File, ToolError> {
    ensure_ownership_enforced(parent.dir.as_raw_fd())?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let fd = unsafe {
        libc::openat(
            parent.dir.as_raw_fd(),
            parent.file_name.as_ptr(),
            flags,
            0o600 as libc::c_uint,
        )
    };
    file_from_fd(fd, PRIVATE_KEY_CREATE_ERROR)
}

#[cfg(target_os = "macos")]
fn file_from_fd(fd: libc::c_int, error: &'static str) -> Result<File, ToolError> {
    if fd < 0 {
        Err(ToolError::message(error))
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[cfg(target_os = "macos")]
fn private_key_exists(parent: &TrustedParent) -> Result<bool, ToolError> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::fstatat(
            parent.dir.as_raw_fd(),
            parent.file_name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        Ok(true)
    } else {
        let errno = unsafe { *libc::__error() };
        if errno == libc::ENOENT {
            Ok(false)
        } else {
            Err(ToolError::message(PRIVATE_KEY_PATH_ERROR))
        }
    }
}

#[cfg(target_os = "macos")]
fn unlink_private_file(parent: &TrustedParent) -> io::Result<()> {
    let result = unsafe { libc::unlinkat(parent.dir.as_raw_fd(), parent.file_name.as_ptr(), 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn validate_trusted_directory(dir: &File, is_final_parent: bool) -> Result<(), ToolError> {
    ensure_ownership_enforced(dir.as_raw_fd())?;
    let metadata = dir
        .metadata()
        .map_err(|_| ToolError::message(PRIVATE_KEY_SECURITY_ERROR))?;
    if !metadata.is_dir() {
        return Err(ToolError::message(PRIVATE_KEY_SECURITY_ERROR));
    }

    let euid = unsafe { libc::geteuid() };
    let owner = metadata.uid();
    if owner != euid && owner != 0 {
        return Err(ToolError::message(PRIVATE_KEY_SECURITY_ERROR));
    }

    let mode = metadata.mode() & 0o777;
    let forbidden = if is_final_parent { 0o077 } else { 0o022 };
    if mode & forbidden != 0 {
        return Err(ToolError::message(PRIVATE_KEY_SECURITY_ERROR));
    }

    ensure_no_allow_acl(dir.as_raw_fd())
}

#[cfg(target_os = "macos")]
fn validate_private_file(file: &File) -> Result<(), ToolError> {
    let metadata = file
        .metadata()
        .map_err(|_| ToolError::message(PRIVATE_KEY_SECURITY_ERROR))?;
    if !metadata.is_file() {
        return Err(ToolError::message(PRIVATE_KEY_SECURITY_ERROR));
    }

    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(ToolError::message(PRIVATE_KEY_SECURITY_ERROR));
    }

    let mode = metadata.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(ToolError::message(PRIVATE_KEY_SECURITY_ERROR));
    }

    ensure_no_allow_acl(file.as_raw_fd())
}

#[cfg(target_os = "macos")]
fn ensure_ownership_enforced(fd: libc::c_int) -> Result<(), ToolError> {
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    let result = unsafe { libc::fstatfs(fd, &mut info) };
    validate_mount_ownership(result, info.f_flags)
}

#[cfg(target_os = "macos")]
fn validate_mount_ownership(result: libc::c_int, flags: u32) -> Result<(), ToolError> {
    if result != 0 || flags & libc::MNT_IGNORE_OWNERSHIP as u32 != 0 {
        return Err(ToolError::message(
            "could not verify that the private key filesystem enforces ownership",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn ensure_no_allow_acl(fd: libc::c_int) -> Result<(), ToolError> {
    macos_acl::ensure_no_allow_entries(fd)
        .map_err(|_| ToolError::message(PRIVATE_KEY_SECURITY_ERROR))
}

#[cfg(target_os = "macos")]
mod macos_acl {
    use std::{ffi::c_void, ptr};

    type Acl = *mut c_void;
    type AclEntry = *mut c_void;

    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    const ACL_EXTENDED_ALLOW: libc::c_int = 1;
    const ACL_EXTENDED_DENY: libc::c_int = 2;
    // A page-sized extended ACL holds at most this many entries on macOS.
    const ACL_MAX_ENTRIES: libc::c_int = 128;

    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> Acl;
        fn acl_valid(acl: Acl) -> libc::c_int;
        fn acl_get_entry(acl: Acl, entry_id: libc::c_int, entry_p: *mut AclEntry) -> libc::c_int;
        fn acl_get_tag_type(entry: AclEntry, tag_p: *mut libc::c_int) -> libc::c_int;
        fn acl_free(object: *mut c_void) -> libc::c_int;
    }

    /// Accept no ACL, or an ACL made only of deny entries. Any allow entry, an
    /// unknown entry type, an invalid ACL, an ACL read error other than the
    /// normal "no extended ACL" result, or an over-budget entry count is a
    /// fail-closed error.
    pub(super) fn ensure_no_allow_entries(fd: libc::c_int) -> Result<(), ()> {
        let acl = unsafe {
            *libc::__error() = 0;
            acl_get_fd_np(fd, ACL_TYPE_EXTENDED)
        };
        if acl.is_null() {
            let errno = unsafe { *libc::__error() };
            // macOS reports ENOENT when the object has no extended ACL.
            return if errno == libc::ENOENT {
                Ok(())
            } else {
                Err(())
            };
        }

        let result = unsafe {
            if acl_valid(acl) != 0 {
                Err(())
            } else {
                let mut result = Ok(());
                let mut saw_end = false;
                for index in 0..=ACL_MAX_ENTRIES {
                    let mut entry: AclEntry = ptr::null_mut();
                    *libc::__error() = 0;
                    let got = acl_get_entry(acl, index, &mut entry);
                    if got != 0 {
                        let errno = *libc::__error();
                        // EINVAL after the last entry is the normal end.
                        if errno == libc::EINVAL {
                            saw_end = true;
                        } else {
                            result = Err(());
                        }
                        break;
                    }

                    let mut tag: libc::c_int = 0;
                    if acl_get_tag_type(entry, &mut tag) != 0 {
                        result = Err(());
                        break;
                    }
                    match tag {
                        ACL_EXTENDED_DENY => {}
                        ACL_EXTENDED_ALLOW => {
                            result = Err(());
                            break;
                        }
                        _ => {
                            result = Err(());
                            break;
                        }
                    }
                }
                if !saw_end {
                    result = Err(());
                }
                result
            }
        };

        unsafe {
            acl_free(acl);
        }
        result
    }
}

fn write_new_file(path: &Path, contents: &[u8], description: &str) -> Result<(), ToolError> {
    ensure_new_file(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| ToolError::message(format!("could not create the {description}")))?;
    let result = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if result.is_err() {
        let _ = fs::remove_file(path);
        return Err(ToolError::message(format!(
            "could not write the {description}"
        )));
    }
    Ok(())
}

fn ensure_new_file(path: &Path) -> Result<(), ToolError> {
    if path.as_os_str().is_empty() {
        return Err(ToolError::message("an output path must not be empty"));
    }

    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(ToolError::message(
                "refusing to use an existing output path; remove it first",
            ));
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(ToolError::message("could not inspect the output path"));
        }
    }

    let parent = parent_dir(path);
    let metadata = fs::metadata(parent)
        .map_err(|_| ToolError::message("could not inspect the output directory"))?;
    if !metadata.is_dir() {
        return Err(ToolError::message(
            "the output directory is not a directory",
        ));
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

struct Flags {
    values: BTreeMap<String, PathBuf>,
}

impl Flags {
    fn required(&self, flag: &str) -> Result<&Path, ToolError> {
        let value = self
            .values
            .get(flag)
            .ok_or_else(|| ToolError::usage(format!("missing required {flag} <PATH>")))?;
        if value.as_os_str().is_empty() {
            return Err(ToolError::usage(format!(
                "{flag} must not be an empty path"
            )));
        }
        Ok(value.as_path())
    }
}

fn parse_flags(
    args: impl IntoIterator<Item = Result<String, ToolError>>,
    allowed: &[&str],
) -> Result<Flags, ToolError> {
    let mut values = BTreeMap::new();
    let mut args = args.into_iter();

    while let Some(flag) = args.next().transpose()? {
        if !allowed.contains(&flag.as_str()) {
            return Err(ToolError::usage(
                "an unrecognized option was provided; run alloto-update-sign --help",
            ));
        }
        let Some(value) = args.next().transpose()? else {
            return Err(ToolError::usage(format!("missing value for {flag}")));
        };
        let previous = values.insert(flag.clone(), PathBuf::from(value));
        if previous.is_some() {
            return Err(ToolError::usage(format!(
                "{flag} was provided more than once"
            )));
        }
    }

    Ok(Flags { values })
}

#[derive(Debug, thiserror::Error)]
enum ToolError {
    #[error("{0}")]
    Usage(String),

    #[error("{0}")]
    Message(String),
}

impl ToolError {
    fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    fn message(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloto_updater::{UnavailableReason, UpdateKey};
    use std::io::Cursor;
    #[cfg(target_os = "macos")]
    use std::io::Write;

    #[test]
    fn bounded_reads_accept_the_limit_and_reject_limit_plus_one() {
        let exact = vec![7_u8; 16];
        let mut reader = Cursor::new(exact.clone());
        assert_eq!(
            read_bounded(&mut reader, 16).expect("exact limit is accepted"),
            exact
        );

        let mut reader = Cursor::new(vec![7_u8; 17]);
        assert!(matches!(
            read_bounded(&mut reader, 16),
            Err(BoundedReadError::TooLarge { limit: 16 })
        ));
    }

    #[test]
    fn only_the_key_built_into_the_app_may_sign_a_release() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let trusts = |bytes: [u8; 32]| {
            UpdateAvailability::Available(UpdateKey::from_bytes(bytes).expect("a public key"))
        };
        let own = trusts(key.verifying_key().to_bytes());
        let other = trusts(SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes());
        let none = UpdateAvailability::Unavailable(UnavailableReason::ProductionKeyMissing);

        assert!(ensure_app_trusts(&key, &own).is_ok());
        assert!(ensure_app_trusts(&key, &other).is_err());
        assert!(ensure_app_trusts(&key, &none).is_err());
        assert!(
            ensure_app_trusts(&key, &trusted_update_key()).is_err(),
            "a test key must never be the released one"
        );
    }

    #[test]
    fn verified_artifact_length_must_match_the_bounded_read() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample-artifact.bin");
        let expected = include_bytes!("../../fixtures/sample-artifact.bin");
        let actual_len = expected.len() as u64;
        let limit = actual_len + 1;
        let mut file = File::open(&path).expect("open inert artifact");
        assert_eq!(
            read_verified_public_file(&mut file, actual_len, limit, "artifact").unwrap(),
            expected
        );

        // Simulate both growth and truncation after metadata was verified, without a race.
        for stale_len in [actual_len - 1, actual_len + 1] {
            let mut file = File::open(&path).expect("open inert artifact");
            let result = read_verified_public_file(&mut file, stale_len, limit, "artifact");
            assert_eq!(
                result.expect_err("reject a changed length").to_string(),
                "the artifact changed size while being read"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ownership_checks_fail_closed_for_ignored_or_unknown_mount_ownership() {
        assert!(validate_mount_ownership(0, libc::MNT_RDONLY as u32).is_ok());
        assert!(validate_mount_ownership(0, libc::MNT_IGNORE_OWNERSHIP as u32).is_err());
        assert_eq!(
            ensure_ownership_enforced(-1)
                .expect_err("fstatfs on an invalid descriptor fails closed")
                .to_string(),
            "could not verify that the private key filesystem enforces ownership"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn public_key_delivery_reports_write_and_flush_failures() {
        struct WriteFails;
        impl Write for WriteFails {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "test"))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct FlushFails {
            wrote: bool,
        }
        impl Write for FlushFails {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.wrote = true;
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "test"))
            }
        }

        let mut output = Vec::new();
        write_public_key(&mut output, "abc").expect("vec accepts public key");
        assert_eq!(output, b"abc\n");

        let mut write_fails = WriteFails;
        assert!(write_public_key(&mut write_fails, "abc").is_err());
        assert_eq!(
            deliver_public_key(&mut write_fails, "abc")
                .expect_err("write failure must be reported")
                .to_string(),
            PUBLIC_KEY_DELIVERY_ERROR
        );

        let mut flush_fails = FlushFails { wrote: false };
        assert!(write_public_key(&mut flush_fails, "abc").is_err());
        assert!(flush_fails.wrote, "the key bytes were written before flush");
        assert_eq!(
            deliver_public_key(&mut flush_fails, "abc")
                .expect_err("flush failure must be reported")
                .to_string(),
            PUBLIC_KEY_DELIVERY_ERROR
        );
        assert!(
            PUBLIC_KEY_DELIVERY_ERROR.contains("private key file was saved"),
            "the error must explicitly say the private file was saved"
        );
    }
}
