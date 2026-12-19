//! Local, non-activating key generation and signing helper for the D3 updater
//! wire format.
//!
//! This is a packaging-owner tool, not an application or release component. It
//! never uses the network, uploads anything, creates releases or tags, or reads
//! a production secret. It generates a new Ed25519 seed with the operating
//! system CSPRNG, signs the exact catalog payload bytes with the domain
//! separator, and signs exact artifact bytes with a raw detached signature.
//!
//! The private seed is written only to an explicit absolute path. On Unix the
//! file is created with mode 0600 before any bytes are written and the parent
//! directory must not be group/world writable. Existing paths and symlinks are
//! refused. The seed is never printed; only the raw 32-byte public key in
//! standard padded base64 goes to stdout.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use alloto_updater::{
    CATALOG_SCHEMA, CATALOG_SIGNING_CONTEXT, CatalogPayload, ENVELOPE_SCHEMA, MAX_ARTIFACT_BYTES,
    MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES, Sha256Digest, validate_payload,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use rand_core::{OsRng, RngCore as _};

/// Ed25519 seeds and raw public keys are both 32 bytes.
const KEY_BYTES: usize = 32;

const HELP: &str = "\
alloto-update-sign: local Ed25519 signing helper for alloto-updater

Usage:
  alloto-update-sign keygen --private-key-out <ABSOLUTE_PATH>
  alloto-update-sign sign-catalog --key <PATH> --payload <PATH> --out <PATH>
  alloto-update-sign sign-artifact --key <PATH> --artifact <PATH> --out <PATH>
  alloto-update-sign --help

keygen generates a new Ed25519 seed with the OS CSPRNG and writes it as one
line of standard padded base64 to an explicit absolute path. On Unix the file is
created with mode 0600 before its contents are written. Existing paths and
symlinks are refused. Only the raw 32-byte public key (standard padded base64)
is printed.

sign-catalog signs \"alloto-desktop-update-catalog/v1\\0\" followed by the exact
payload bytes and writes a standard-base64 envelope. sign-artifact signs the
exact artifact bytes with a raw detached signature and writes standard-base64
64-byte output.

This is a local, non-activating packaging-owner tool. It does not publish,
upload, create releases or tags, or read production secrets.
";

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("alloto-update-sign: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: impl Iterator<Item = String>) -> Result<(), ToolError> {
    let Some(command) = args.next() else {
        return Err(ToolError::usage(
            "missing command; run alloto-update-sign --help",
        ));
    };

    match command.as_str() {
        "keygen" => keygen(parse_flags(args, &["--private-key-out"])?),
        "sign-catalog" => sign_catalog(parse_flags(args, &["--key", "--payload", "--out"])?),
        "sign-artifact" => sign_artifact(parse_flags(args, &["--key", "--artifact", "--out"])?),
        "-h" | "--help" | "help" => {
            print!("{HELP}");
            Ok(())
        }
        other => Err(ToolError::usage(format!(
            "unknown command {other:?}; run alloto-update-sign --help"
        ))),
    }
}

fn keygen(flags: Flags) -> Result<(), ToolError> {
    let private_path = flags.required("--private-key-out")?;
    ensure_private_key_destination(private_path)?;

    let mut seed = [0_u8; KEY_BYTES];
    let mut rng = OsRng;
    rng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    seed.fill(0);

    let public_key = signing_key.verifying_key().to_bytes();
    let mut private_seed = signing_key.to_bytes();
    let encoded_private = STANDARD.encode(private_seed);
    private_seed.fill(0);

    write_private_key(private_path, encoded_private.as_bytes())?;

    // Public data only. The seed above is never printed or logged.
    println!("{}", STANDARD.encode(public_key));
    eprintln!(
        "wrote a new Ed25519 private seed to {}",
        private_path.display()
    );
    eprintln!("back it up offline; it was not printed");
    Ok(())
}

fn sign_catalog(flags: Flags) -> Result<(), ToolError> {
    let key_path = flags.required("--key")?;
    let payload_path = flags.required("--payload")?;
    let out_path = flags.required("--out")?;

    let key = load_signing_key(key_path)?;
    let payload_bytes = fs::read(payload_path).map_err(|source| {
        ToolError::io(
            format!("could not read payload {}", payload_path.display()),
            source,
        )
    })?;

    if payload_bytes.is_empty() {
        return Err(ToolError::message("catalog payload must not be empty"));
    }
    if payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ToolError::message(format!(
            "catalog payload is {} bytes; the wire limit is {MAX_PAYLOAD_BYTES}",
            payload_bytes.len()
        )));
    }

    // Validate the exact bytes before signing so a typo does not produce an
    // envelope that the client must reject.
    let payload: CatalogPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|source| ToolError::message(format!("catalog payload is invalid: {source}")))?;
    validate_payload(&payload)
        .map_err(|source| ToolError::message(format!("catalog payload is invalid: {source}")))?;
    if payload.schema != CATALOG_SCHEMA {
        // validate_payload checks this too; keep the contract local and clear.
        return Err(ToolError::message("catalog payload schema is invalid"));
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
        .map_err(|source| ToolError::message(format!("could not serialize envelope: {source}")))?;
    envelope_bytes.push(b'\n');

    if envelope_bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(ToolError::message(format!(
            "signed envelope is {} bytes; the wire limit is {MAX_ENVELOPE_BYTES}",
            envelope_bytes.len()
        )));
    }

    write_new_file(out_path, &envelope_bytes, "signed envelope")?;
    eprintln!(
        "wrote a signed envelope for generation {} to {}",
        payload.generation,
        out_path.display()
    );
    Ok(())
}

fn sign_artifact(flags: Flags) -> Result<(), ToolError> {
    let key_path = flags.required("--key")?;
    let artifact_path = flags.required("--artifact")?;
    let out_path = flags.required("--out")?;

    let key = load_signing_key(key_path)?;
    let metadata = fs::metadata(artifact_path).map_err(|source| {
        ToolError::io(
            format!("could not inspect artifact {}", artifact_path.display()),
            source,
        )
    })?;
    if !metadata.is_file() {
        return Err(ToolError::message(format!(
            "artifact {} is not a regular file",
            artifact_path.display()
        )));
    }
    let size = metadata.len();
    if size == 0 || size > MAX_ARTIFACT_BYTES {
        return Err(ToolError::message(format!(
            "artifact size {size} is outside the wire bounds (1..={MAX_ARTIFACT_BYTES})"
        )));
    }

    let artifact = fs::read(artifact_path).map_err(|source| {
        ToolError::io(
            format!("could not read artifact {}", artifact_path.display()),
            source,
        )
    })?;
    if artifact.len() as u64 != size {
        return Err(ToolError::message(format!(
            "artifact {} changed while it was being read",
            artifact_path.display()
        )));
    }
    let signature = key.sign(&artifact).to_bytes();

    let mut output = STANDARD.encode(signature).into_bytes();
    output.push(b'\n');
    write_new_file(out_path, &output, "detached signature")?;

    eprintln!("artifact size: {}", artifact.len());
    eprintln!("artifact sha256: {}", Sha256Digest::of(&artifact));
    eprintln!(
        "wrote a detached Ed25519 signature to {}",
        out_path.display()
    );
    Ok(())
}

fn load_signing_key(path: &Path) -> Result<SigningKey, ToolError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| {
        ToolError::io(
            format!("could not inspect private key {}", path.display()),
            source,
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(ToolError::message(format!(
            "refusing to read a private key through a symlink: {}",
            path.display()
        )));
    }
    if !metadata.is_file() {
        return Err(ToolError::message(format!(
            "private key {} is not a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ToolError::message(format!(
                "private key {} must be owner-only (mode 0600), found {mode:03o}",
                path.display()
            )));
        }
    }

    let text = fs::read_to_string(path).map_err(|source| {
        ToolError::io(
            format!("could not read private key {}", path.display()),
            source,
        )
    })?;
    let mut decoded = STANDARD.decode(text.trim().as_bytes()).map_err(|source| {
        ToolError::message(format!(
            "private key {} is not standard base64: {source}",
            path.display()
        ))
    })?;
    if decoded.len() != KEY_BYTES {
        let actual = decoded.len();
        return Err(ToolError::message(format!(
            "private key {} must be {KEY_BYTES} bytes, found {actual}",
            path.display()
        )));
    }

    let Ok(seed) = <[u8; KEY_BYTES]>::try_from(decoded.as_slice()) else {
        return Err(ToolError::message(format!(
            "private key {} could not be decoded",
            path.display()
        )));
    };
    decoded.fill(0);
    Ok(SigningKey::from_bytes(&seed))
}

fn write_private_key(path: &Path, encoded: &[u8]) -> Result<(), ToolError> {
    let mut file = create_private_file(path)?;
    let result = file
        .write_all(encoded)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = result {
        let _ = fs::remove_file(path);
        return Err(ToolError::io(
            format!("could not write private key {}", path.display()),
            source,
        ));
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File, ToolError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    let file = options.open(path).map_err(|source| {
        ToolError::io(
            format!("could not create private key {}", path.display()),
            source,
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(source) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(ToolError::io(
                format!("could not set owner-only permissions on {}", path.display()),
                source,
            ));
        }
        if let Err(error) = verify_owner_only(&file, path) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(error);
        }
    }

    Ok(file)
}

#[cfg(unix)]
fn verify_owner_only(file: &File, path: &Path) -> Result<(), ToolError> {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = file.metadata().map_err(|source| {
        ToolError::io(
            format!(
                "could not verify permissions on newly created {}",
                path.display()
            ),
            source,
        )
    })?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(ToolError::message(format!(
            "new private key {} has mode {mode:03o}, not owner-only (0600); refusing to write",
            path.display()
        )));
    }
    Ok(())
}

fn write_new_file(path: &Path, contents: &[u8], description: &str) -> Result<(), ToolError> {
    ensure_new_file(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| {
            ToolError::io(
                format!("could not create {description} {}", path.display()),
                source,
            )
        })?;
    let result = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = result {
        let _ = fs::remove_file(path);
        return Err(ToolError::io(
            format!("could not write {description} {}", path.display()),
            source,
        ));
    }
    Ok(())
}

fn ensure_private_key_destination(path: &Path) -> Result<(), ToolError> {
    if !path.is_absolute() {
        return Err(ToolError::usage(
            "--private-key-out must be an explicit absolute path",
        ));
    }
    ensure_new_file(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let parent = parent_dir(path);
        let metadata = fs::metadata(parent).map_err(|source| {
            ToolError::io(
                format!(
                    "could not inspect private key directory {}",
                    parent.display()
                ),
                source,
            )
        })?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(ToolError::message(format!(
                "private key directory {} is group/world writable (mode {mode:03o}); choose a private directory",
                parent.display()
            )));
        }
    }

    Ok(())
}

fn ensure_new_file(path: &Path) -> Result<(), ToolError> {
    if path.as_os_str().is_empty() {
        return Err(ToolError::usage("an output path must not be empty"));
    }

    match fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(ToolError::message(format!(
                "refusing to use existing path {}; remove it first",
                path.display()
            )));
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ToolError::io(
                format!("could not inspect output path {}", path.display()),
                source,
            ));
        }
    }

    let parent = parent_dir(path);
    let metadata = fs::metadata(parent).map_err(|source| {
        ToolError::io(
            format!("could not inspect output directory {}", parent.display()),
            source,
        )
    })?;
    if !metadata.is_dir() {
        return Err(ToolError::message(format!(
            "output directory {} is not a directory",
            parent.display()
        )));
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
    args: impl IntoIterator<Item = String>,
    allowed: &[&str],
) -> Result<Flags, ToolError> {
    let mut values = BTreeMap::new();
    let mut args = args.into_iter();

    while let Some(flag) = args.next() {
        if !allowed.contains(&flag.as_str()) {
            return Err(ToolError::usage(format!(
                "unrecognized option {flag:?}; run alloto-update-sign --help"
            )));
        }
        let Some(value) = args.next() else {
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

    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
}

impl ToolError {
    fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    fn message(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
