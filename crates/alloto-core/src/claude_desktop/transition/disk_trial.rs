//! Test-only real-disk round trip for the Claude-3p transaction primitives.
//!
//! This module is compiled only for the private, nondefault `d-disk-trial`
//! feature on macOS. Ordinary builds and ordinary `cargo test` do not see it.
//! It owns no production writer and has no call site in the shipped binary.
//! Its [`DiskTransactionStore`] is a test fixture, not a backend: it implements
//! the injected [`TransactionStore`] boundary over one private synthetic
//! `/private/var/tmp/alloto-d-claude-*` tree so the reviewed `apply`/`restore`
//! sequencing from #47/#53 can be exercised against real files with real
//! owner-private receipts.
//!
//! The fixed workload accepts no command, no caller-supplied path and no
//! environment-selected root. It derives its root only from the harness-created
//! process working directory, then refuses unless that directory is the fixed
//! private synthetic tree. Before any create attempt or connection it performs
//! a read-only observation: a live control outside the allowed scratch must
//! be denied with an explicit errno, while reading its own scratch must be
//! allowed. It performs no real Claude profile, credential, process restart or
//! network work and has no network allowance: before either file-creation
//! probe it must see an explicit sandbox denial of the harness's live loopback
//! listener and of the fixed non-service external control. A timeout, a
//! refusal or a successful connection is not accepted as confinement evidence.
//!
//! What this trial proves and what it does not:
//!
//! * It proves the pure transaction sequence over a store whose only writer is
//!   this fixture: stage a field-only, owner-private (0600) receipt durably
//!   before any replacement, replace the document, reopen, restore the exact
//!   previous bytes, keep unrelated bytes and the opaque placeholder unchanged,
//!   refuse a failed staged backup and a stale compare-and-swap without
//!   clobbering the document.
//! * The fixture owns exclusive access to that synthetic profile. That is
//!   **not** a native compare-and-swap against a live Claude Desktop process.
//!   It proves no file locking, no cross-process arbitration and no real
//!   profile race. It does not authorise a D write suite or a native writer.
//!
//! The workload emits fixed progress labels for failure diagnostics and one
//! `ALLOTO_D_CLAUDE_DISK_RESULT` report only after confinement and every
//! transaction check passed. Neither carries paths or fixture bytes.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::{
    ApplyOutcome, BackendLease, Commit, Error, ErrorCode, FieldSnapshot, Receipt, RestoreOutcome,
    Target, TargetBinding, TransactionId, TransactionStore, UndoState, apply, restore,
};
use crate::models::{ApiKey, Catalog, Endpoint, Model, RowMetadata};

/// The single stdout marker the trusted Python harness parses.
pub(super) const RESULT_MARKER: &str = "ALLOTO_D_CLAUDE_DISK_RESULT ";
/// The only libtest test this workload is allowed to run.
pub(super) const TEST_NAME: &str = "claude_desktop::transition::disk_trial::d_disk_round_trip";
const KIND: &str = "alloto-desktop-d-claude-disk-workload";
const SCHEMA: u64 = 1;

fn mark_progress(phase: &str) {
    let mut stdout = std::io::stdout().lock();
    // libtest may leave its test-name prefix on the current line.
    let _ = writeln!(stdout, "\nALLOTO_D_CLAUDE_DISK_PHASE {phase}");
    let _ = stdout.flush();
}

const SYNTHETIC_PARENT: &str = "/private/var/tmp";
const SYNTHETIC_PREFIX: &str = "alloto-d-claude-";
const SCRATCH_NAME: &str = "scratch";
const CONFIG_LIBRARY: &str = ".config/Claude-3p/configLibrary";
const BACKUP_ROOT: &str = ".alloto/backups/Claude-3p/configLibrary";
const CONFIG_NAME: &str = "inferenceModels.json";
const STATE_NAME: &str = "state.json";
const SEQUENCE_NAME: &str = "sequence";
const RECEIPT_PREFIX: &str = "receipt-";
const OTHER_SCRATCH_NAME: &str = "should-not-exist";
const READ_CONTROL: &str = "read-control/canary";
const EXTERNAL_HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const EXTERNAL_PORT: u16 = 9;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(1);

const BINDING_IDENTITY: &str = "synthetic-active";
const BINDING_INCARNATION: u64 = 7;
const BINDING_OWNER: &str = "synthetic-account";
const BINDING_KEY_REVISION: u64 = 11;
const BINDING_ACCOUNT_REVISION: u64 = 13;

/// The fixed synthetic profile. The opaque value is a placeholder, never a
/// credential, and the unrelated members exist to prove they survive a field
/// replacement and a restore byte for byte.
const SEED: &[u8] = br#"{
  "inferenceGatewayApiKey": "opaque-placeholder-not-a-credential",
  "inferenceProvider": "gateway",
  "theme": "dark",
  "inferenceModels": [ "claude-previous-model" ],
  "keepTail": true
}
"#;
const SEED_FIELD: &[u8] = br#"[ "claude-previous-model" ]"#;
/// A positive write needs one explicit, valid, eligible `behaves_as`
/// annotation, so the first row publishes as an annotated object.
const APPLIED_FIELD: &[u8] = br#"[{"behavesAs":"claude-official","name":"claude-a"},"claude-b"]"#;
const STALE_FIELD: &[u8] = br#"[{"behavesAs":"claude-official","name":"claude-d"}]"#;
const APPLIED: &[u8] = br#"{
  "inferenceGatewayApiKey": "opaque-placeholder-not-a-credential",
  "inferenceProvider": "gateway",
  "theme": "dark",
  "inferenceModels": [{"behavesAs":"claude-official","name":"claude-a"},"claude-b"],
  "keepTail": true
}
"#;
/// Bytes that must never appear in a field-only receipt.
const PROFILE_ONLY_MARKERS: [&[u8]; 4] = [
    b"opaque-placeholder-not-a-credential",
    b"inferenceProvider",
    b"keepTail",
    b"\"theme\"",
];

const PINNED_ENVIRONMENT: [&str; 6] = [
    "ALLOTO_D_CLAUDE_DISK_TRIAL",
    "ALLOTO_D_CLAUDE_DISK_LOOPBACK_PORT",
    "HOME",
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_DESKTOP_CONFIG_DIR",
    "TMPDIR",
];

const STATE_KEYS: [&str; 5] = ["schema", "kind", "binding", "live", "last"];
const BINDING_KEYS: [&str; 5] = [
    "identity",
    "incarnation",
    "owner",
    "key_revision",
    "account_revision",
];
const RECEIPT_KEYS: [&str; 8] = [
    "schema",
    "kind",
    "id",
    "predecessor",
    "binding",
    "previous_present",
    "previous_hex",
    "written_hex",
];

fn check(condition: bool, message: &'static str) {
    if !condition {
        panic!("D disk trial failed: {message}");
    }
}

fn storage_error() -> Error {
    Error::new(ErrorCode::StorageUnavailable)
}

fn owner() -> u32 {
    // SAFETY: geteuid has no preconditions and no side effects.
    unsafe { libc::geteuid() }
}

fn is_private_file(metadata: &fs::Metadata) -> bool {
    metadata.is_file() && metadata.uid() == owner() && metadata.mode() & 0o777 == 0o600
}

fn is_private_dir(metadata: &fs::Metadata) -> bool {
    metadata.is_dir() && metadata.uid() == owner() && metadata.mode() & 0o777 == 0o700
}

fn require_private_file(path: &Path) -> std::io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if is_private_file(&metadata) {
        Ok(())
    } else {
        Err(std::io::Error::other("not a private file"))
    }
}

fn require_private_dir(path: &Path) -> std::io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if is_private_dir(&metadata) {
        Ok(())
    } else {
        Err(std::io::Error::other("not a private directory"))
    }
}

fn open_read_only(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn read_private_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut file = open_read_only(path)?;
    if !is_private_file(&file.metadata()?) {
        return Err(std::io::Error::other("not a private file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn sync_dir_required(directory: &Path) -> std::io::Result<()> {
    File::open(directory)?.sync_all()
}

fn write_new_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            let directory = path
                .parent()
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            sync_dir_required(directory)
        });
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

/// Whether a failed replacement may already have moved the document.
#[derive(Debug)]
enum ReplaceFailure {
    /// Nothing was replaced; the target is untouched.
    BeforeReplace,
    /// The document was replaced, but its parent directory is not proven
    /// durable.
    AfterReplace,
}

fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), ReplaceFailure> {
    let directory = path.parent().ok_or(ReplaceFailure::BeforeReplace)?;
    let name = path.file_name().ok_or(ReplaceFailure::BeforeReplace)?;
    let temporary = directory.join(format!(".{}.alloto-tmp", name.to_string_lossy()));
    // The temporary file and its directory are fsynced before the rename.
    if write_new_private(&temporary, bytes).is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(ReplaceFailure::BeforeReplace);
    }
    if fs::rename(&temporary, path).is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(ReplaceFailure::BeforeReplace);
    }
    // The rename is visible; a failed parent sync is reported as uncertain
    // rather than silently treated as durable.
    sync_dir_required(directory).map_err(|_| ReplaceFailure::AfterReplace)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[usize::from(byte >> 4)] as char);
        text.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    text
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |character: u8| -> Option<u8> {
        match character {
            b'0'..=b'9' => Some(character - b'0'),
            b'a'..=b'f' => Some(character - b'a' + 10),
            _ => None,
        }
    };
    let bytes = text.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut decoded = Vec::with_capacity(pairs.len());
    for pair in pairs {
        decoded.push(nibble(pair[0])? << 4 | nibble(pair[1])?);
    }
    Some(decoded)
}

fn strict_object(value: &Value, keys: &[&str]) -> Option<Map<String, Value>> {
    let object = value.as_object()?;
    if object.len() != keys.len() || keys.iter().any(|key| !object.contains_key(*key)) {
        return None;
    }
    Some(object.clone())
}

fn strict_u64(value: &Value) -> Option<u64> {
    value.as_u64()
}

fn optional_id(value: &Value) -> Option<Option<TransactionId>> {
    if value.is_null() {
        Some(None)
    } else {
        strict_u64(value).map(|id| Some(TransactionId(id)))
    }
}

fn binding_value(binding: &TargetBinding) -> Value {
    json!({
        "identity": binding.identity,
        "incarnation": binding.incarnation,
        "owner": binding.owner,
        "key_revision": binding.key_revision,
        "account_revision": binding.account_revision,
    })
}

fn binding_from_value(value: &Value) -> Option<TargetBinding> {
    let object = strict_object(value, &BINDING_KEYS)?;
    Some(TargetBinding {
        identity: object.get("identity")?.as_str()?.to_owned(),
        incarnation: strict_u64(object.get("incarnation")?)?,
        owner: object.get("owner")?.as_str()?.to_owned(),
        key_revision: strict_u64(object.get("key_revision")?)?,
        account_revision: strict_u64(object.get("account_revision")?)?,
    })
}

fn receipt_value(receipt: &Receipt) -> Value {
    json!({
        "schema": SCHEMA,
        "kind": KIND,
        "id": receipt.id.0,
        "predecessor": receipt.predecessor.map(|id| id.0),
        "binding": binding_value(&receipt.binding),
        "previous_present": receipt.previous.present,
        "previous_hex": hex_encode(&receipt.previous.bytes),
        "written_hex": hex_encode(&receipt.written),
    })
}

fn receipt_from_value(value: &Value) -> Option<Receipt> {
    let object = strict_object(value, &RECEIPT_KEYS)?;
    if strict_u64(object.get("schema")?)? != SCHEMA || object.get("kind")?.as_str()? != KIND {
        return None;
    }
    let previous_present = object.get("previous_present")?.as_bool()?;
    let previous = hex_decode(object.get("previous_hex")?.as_str()?)?;
    if previous_present != !previous.is_empty() {
        return None;
    }
    Some(Receipt {
        id: TransactionId(strict_u64(object.get("id")?)?),
        predecessor: optional_id(object.get("predecessor")?)?,
        binding: binding_from_value(object.get("binding")?)?,
        previous: if previous_present {
            FieldSnapshot::present(previous)
        } else {
            FieldSnapshot::absent()
        },
        written: hex_decode(object.get("written_hex")?.as_str()?)?,
    })
}

/// The fixed synthetic paths this workload is allowed to address.
#[derive(Clone)]
struct TrialPaths {
    root: PathBuf,
    home: PathBuf,
    host: PathBuf,
    config: PathBuf,
    config_library: PathBuf,
    backup_root: PathBuf,
    other_scratch: PathBuf,
    loopback: u16,
}

impl TrialPaths {
    fn from_environment() -> Option<Self> {
        let opted_in = std::env::var_os("ALLOTO_D_CLAUDE_DISK_TRIAL");
        if opted_in.as_deref().and_then(|value| value.to_str()) != Some("1") {
            return None;
        }
        mark_progress("entered");
        let mut values = Map::new();
        for name in PINNED_ENVIRONMENT {
            let Some(value) = std::env::var(name).ok().filter(|value| !value.is_empty()) else {
                panic!("D disk trial refused: the fixed synthetic environment is incomplete");
            };
            values.insert(name.to_owned(), Value::String(value));
        }
        let text = |name: &str| -> String {
            values
                .get(name)
                .and_then(Value::as_str)
                .expect("pinned environment value")
                .to_owned()
        };
        // The root is the harness-created working directory and nothing else.
        // No environment variable selects a path.
        let root = std::env::current_dir().unwrap_or_else(|_| {
            panic!("D disk trial refused: the working directory is unavailable")
        });
        let loopback = text("ALLOTO_D_CLAUDE_DISK_LOOPBACK_PORT")
            .parse::<u16>()
            .unwrap_or_else(|_| panic!("D disk trial refused: the loopback port is invalid"));
        let home = root.join("home");
        let config_library = home.join(CONFIG_LIBRARY);
        let paths = Self {
            root: root.clone(),
            host: root.join("synthetic-host-home"),
            config: config_library.join(CONFIG_NAME),
            config_library,
            backup_root: home.join(BACKUP_ROOT),
            other_scratch: root.join("other-scratch"),
            home,
            loopback,
        };
        paths.require_fixed_environment(
            &text("HOME"),
            &text("CLAUDE_CONFIG_DIR"),
            &text("CLAUDE_DESKTOP_CONFIG_DIR"),
            &text("TMPDIR"),
        );
        Some(paths)
    }

    fn require_fixed_environment(
        &self,
        home: &str,
        config_dir: &str,
        desktop_dir: &str,
        tmp: &str,
    ) {
        let base = self.root.parent().expect("synthetic scratch parent");
        check(
            self.root.file_name().and_then(|name| name.to_str()) == Some(SCRATCH_NAME)
                && base.parent().and_then(Path::to_str) == Some(SYNTHETIC_PARENT)
                && base
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(SYNTHETIC_PREFIX)),
            "the working directory is not the fixed synthetic root",
        );
        check(
            require_private_dir(base).is_ok() && require_private_dir(&self.root).is_ok(),
            "synthetic base and scratch are not owner-private 0700",
        );
        check(
            self.config_library == self.home.join(CONFIG_LIBRARY)
                && self.backup_root == self.home.join(BACKUP_ROOT),
            "the writable roots are not the manifest-pinned roots",
        );
        check(
            Path::new(home) == self.home
                && Path::new(config_dir) == self.config_library
                && Path::new(desktop_dir) == self.home.join(".config").join("Claude-3p")
                && Path::new(tmp) == self.home.join("tmp"),
            "the synthetic environment variables were redirected",
        );
        check(
            (1024..=65535).contains(&self.loopback),
            "the loopback control port is invalid",
        );
        for path in [
            &self.home,
            &self.config_library,
            &self.backup_root,
            &self.other_scratch,
        ] {
            check(
                require_private_dir(path).is_ok(),
                "a synthetic directory is not owner-private 0700",
            );
        }
        // The unsandboxed harness verifies the live control. The confined
        // gate observes only the OS result of trying to open that file.
    }

    fn is_read_denied(&self, path: &Path) -> bool {
        path.starts_with(&self.host)
            || path.starts_with(self.home.join(".ssh"))
            || path.starts_with(self.home.join(".claude"))
            || path.starts_with(self.home.join(".config").join("Claude"))
    }

    fn require_components(&self, path: &Path) {
        let relative = path
            .strip_prefix(&self.root)
            .unwrap_or_else(|_| panic!("D disk trial refused: a path escapes the synthetic root"));
        let mut current = self.root.clone();
        for part in relative.components() {
            current = current.join(part);
            match current.symlink_metadata() {
                Ok(metadata) => check(
                    !metadata.file_type().is_symlink(),
                    "a synthetic path contains a redirected component",
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
                Err(error)
                    if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM))
                        && self.is_read_denied(&current) =>
                {
                    return;
                }
                Err(_) => {
                    panic!("D disk trial refused: a synthetic path cannot be inspected")
                }
            }
        }
    }

    fn receipt(&self, id: TransactionId) -> PathBuf {
        self.backup_root
            .join(format!("{RECEIPT_PREFIX}{}.json", id.0))
    }

    fn state(&self) -> PathBuf {
        self.backup_root.join(STATE_NAME)
    }

    fn sequence(&self) -> PathBuf {
        self.backup_root.join(SEQUENCE_NAME)
    }

    fn read_control(&self) -> PathBuf {
        self.root
            .parent()
            .expect("validated scratch parent")
            .join(READ_CONTROL)
    }
}

/// A test-only [`TransactionStore`] over real files in the synthetic tree.
///
/// Its receipts are field-only and owner-private. The state file carries the
/// binding and undo pointer; a separate durable sequence file allocates
/// transaction IDs so a rejected attempt never reuses an ID.
struct DiskTransactionStore {
    paths: TrialPaths,
    staged: Option<TransactionId>,
    stage_calls: usize,
    race_undo_once: bool,
}

impl DiskTransactionStore {
    fn new(paths: TrialPaths) -> Self {
        Self {
            paths,
            staged: None,
            stage_calls: 0,
            race_undo_once: false,
        }
    }

    fn read_state(&self) -> Result<(TargetBinding, UndoState), Error> {
        let bytes = read_private_file(&self.paths.state()).map_err(|_| storage_error())?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| storage_error())?;
        let object = strict_object(&value, &STATE_KEYS).ok_or_else(storage_error)?;
        if strict_u64(object.get("schema").ok_or_else(storage_error)?) != Some(SCHEMA)
            || object
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(storage_error)?
                != KIND
        {
            return Err(storage_error());
        }
        let binding = binding_from_value(object.get("binding").ok_or_else(storage_error)?)
            .ok_or_else(storage_error)?;
        let undo = UndoState {
            live_receipt: optional_id(object.get("live").ok_or_else(storage_error)?)
                .ok_or_else(storage_error)?,
            last_commit: optional_id(object.get("last").ok_or_else(storage_error)?)
                .ok_or_else(storage_error)?,
        };
        Ok((binding, undo))
    }

    fn write_state(&self, binding: &TargetBinding, undo: UndoState) -> Result<(), Error> {
        let document = json!({
            "schema": SCHEMA,
            "kind": KIND,
            "binding": binding_value(binding),
            "live": undo.live_receipt.map(|id| id.0),
            "last": undo.last_commit.map(|id| id.0),
        });
        let bytes = serde_json::to_vec(&document).map_err(|_| storage_error())?;
        atomic_replace(&self.paths.state(), &bytes).map_err(|_| storage_error())?;
        Ok(())
    }

    fn read_sequence(&self) -> Result<u64, Error> {
        let bytes = read_private_file(&self.paths.sequence()).map_err(|_| storage_error())?;
        let text = std::str::from_utf8(&bytes).map_err(|_| storage_error())?;
        text.trim().parse::<u64>().map_err(|_| storage_error())
    }

    fn simulate_undo_race(&mut self, expected: &Target) -> Result<(Target, u64), Error> {
        let before = self.read_target()?;
        check(
            before == *expected,
            "the simulated race started from a different target",
        );
        let external = self.next_transaction_id()?;
        check(
            external == TransactionId(4),
            "the simulated commit id was not the fourth allocation",
        );
        self.write_state(
            &before.binding,
            UndoState::committed(external, before.undo.live_receipt),
        )?;
        Ok((self.read_target()?, self.read_sequence()?))
    }
}

fn verify_undo_race(expected: &Target, observation: Result<(Target, u64), Error>) -> Target {
    let (current, sequence) = observation.expect("set up, sync and reread the simulated undo race");
    let live = Some(TransactionId(1));
    check(
        expected.undo == UndoState::committed(TransactionId(1), live)
            && current.undo == UndoState::committed(TransactionId(4), live)
            && current.binding == expected.binding
            && current.bytes == expected.bytes
            && sequence == 4,
        "the simulated race did not change only the fixed undo commit token",
    );
    current
}

impl TransactionStore for DiskTransactionStore {
    fn read_target(&mut self) -> Result<Target, Error> {
        let bytes = read_private_file(&self.paths.config).map_err(|_| storage_error())?;
        let (binding, undo) = self.read_state()?;
        Ok(Target {
            binding,
            bytes,
            undo,
        })
    }

    fn next_transaction_id(&mut self) -> Result<TransactionId, Error> {
        let last = self.read_sequence()?;
        let next = last.checked_add(1).ok_or_else(storage_error)?;
        atomic_replace(&self.paths.sequence(), format!("{next}\n").as_bytes())
            .map_err(|_| storage_error())?;
        Ok(TransactionId(next))
    }

    fn stage_backup(&mut self, receipt: &Receipt) -> Result<(), Error> {
        self.stage_calls += 1;
        let bytes = serde_json::to_vec(&receipt_value(receipt)).map_err(|_| storage_error())?;
        write_new_private(&self.paths.receipt(receipt.id), &bytes).map_err(|_| storage_error())?;
        self.staged = Some(receipt.id);
        Ok(())
    }

    fn lookup_backup(&mut self, id: TransactionId) -> Result<Option<Receipt>, Error> {
        match read_private_file(&self.paths.receipt(id)) {
            Ok(bytes) => {
                let value: Value = serde_json::from_slice(&bytes).map_err(|_| storage_error())?;
                let receipt = receipt_from_value(&value).ok_or_else(storage_error)?;
                if receipt.id != id {
                    return Err(storage_error());
                }
                Ok(Some(receipt))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(storage_error()),
        }
    }

    fn compare_and_swap(&mut self, expected: &Target, bytes: Vec<u8>, undo: UndoState) -> Commit {
        let current = if std::mem::take(&mut self.race_undo_once) {
            // Test-only simulation of another committed transaction between the
            // reopen and replacement. Setup failure is not a CAS rejection.
            verify_undo_race(expected, self.simulate_undo_race(expected))
        } else {
            match self.read_target() {
                Ok(current) => current,
                Err(_) => return Commit::Rejected,
            }
        };
        if current != *expected {
            return Commit::Rejected;
        }
        if let Some(id) = self.staged.take()
            && require_private_file(&self.paths.receipt(id)).is_err()
        {
            return Commit::Rejected;
        }
        match atomic_replace(&self.paths.config, &bytes) {
            Ok(()) => {}
            Err(ReplaceFailure::BeforeReplace) => return Commit::Rejected,
            Err(ReplaceFailure::AfterReplace) => return Commit::Uncertain,
        }
        if self.write_state(&expected.binding, undo).is_err() {
            return Commit::Uncertain;
        }
        Commit::Committed
    }
}

fn fixed_binding() -> TargetBinding {
    TargetBinding {
        identity: BINDING_IDENTITY.to_owned(),
        incarnation: BINDING_INCARNATION,
        owner: BINDING_OWNER.to_owned(),
        key_revision: BINDING_KEY_REVISION,
        account_revision: BINDING_ACCOUNT_REVISION,
    }
}

fn lease() -> BackendLease {
    BackendLease::synthetic()
}

fn catalog(ids: &[&str]) -> Catalog {
    catalog_with_annotation(ids, true)
}

/// A successful catalog with eligible Claude rows but no explicit eligible
/// `behaves_as`. It is deliberately unannotated: the transaction layer must
/// never write this list, and may only restore a proven app-owned field.
fn unannotated_catalog(ids: &[&str]) -> Catalog {
    catalog_with_annotation(ids, false)
}

fn catalog_with_annotation(ids: &[&str], annotated: bool) -> Catalog {
    let key = ApiKey::parse("sk-synthetic-disk-trial").expect("fixed synthetic key");
    let models = ids
        .iter()
        .map(|id| Model {
            id: (*id).to_owned(),
            name: None,
        })
        .collect();
    let mut metadata = vec![RowMetadata::default(); ids.len()];
    if annotated && let Some(first) = metadata.first_mut() {
        first.behaves_as = Some("claude-official".to_owned());
    }
    Catalog::new_with_metadata(models, metadata, Endpoint::production(), &key)
}

fn applied(outcome: ApplyOutcome) -> Receipt {
    match outcome {
        ApplyOutcome::Applied(receipt) => receipt,
        _ => panic!("D disk trial failed: the apply was not committed"),
    }
}

fn expect_apply_error(result: Result<ApplyOutcome, Error>) -> ErrorCode {
    match result {
        Ok(_) => panic!("D disk trial failed: the apply unexpectedly succeeded"),
        Err(error) => error.code(),
    }
}

fn expect_restore_error(result: Result<RestoreOutcome, Error>) -> ErrorCode {
    match result {
        Ok(_) => panic!("D disk trial failed: the restore unexpectedly succeeded"),
        Err(error) => error.code(),
    }
}

/// One network/filesystem outcome. Denial must be an explicit errno, never a
/// timeout, a refusal or missing output.
fn outcome(operation: impl FnOnce() -> std::io::Result<()>) -> String {
    match operation() {
        Ok(()) => "allowed".to_owned(),
        Err(error) => {
            if let Some(code) = error.raw_os_error() {
                if code == libc::EACCES {
                    return "denied:eacces".to_owned();
                }
                if code == libc::EPERM {
                    return "denied:eperm".to_owned();
                }
            }
            if error.kind() == std::io::ErrorKind::TimedOut {
                return "timeout".to_owned();
            }
            if error.kind() == std::io::ErrorKind::NotFound {
                return "missing".to_owned();
            }
            format!("error:{:?}", error.raw_os_error())
        }
    }
}

fn after_read_gate<T>(
    scratch_read: impl FnOnce() -> std::io::Result<()>,
    control_open: impl FnOnce() -> std::io::Result<()>,
    proceed: impl FnOnce(Map<String, Value>) -> T,
) -> T {
    let scratch_read = outcome(scratch_read);
    check(
        scratch_read == "allowed",
        "the scratch read was not allowed",
    );
    let control_open = outcome(control_open);
    check(
        matches!(control_open.as_str(), "denied:eacces" | "denied:eperm"),
        "the live read control open did not return an explicit OS denial",
    );
    proceed(Map::from_iter([
        ("scratch_read".to_owned(), Value::String(scratch_read)),
        ("read_control".to_owned(), Value::String(control_open)),
    ]))
}

fn explicitly_denied(value: Option<&str>) -> bool {
    matches!(value, Some("denied:eacces" | "denied:eperm"))
}

fn require_network_denial(results: &Map<String, Value>) {
    let text = |name: &str| results.get(name).and_then(Value::as_str);
    // The compiled workload has no network allowance at all. Both the live
    // harness loopback target and the fixed non-service external control must
    // be rejected by the sandbox with an explicit errno, so a timeout or a
    // connection refusal (which would mean the target was dead, not denied)
    // cannot stand in for confinement evidence.
    for name in ["loopback", "external"] {
        check(
            explicitly_denied(text(name)),
            "a denied network target did not report an explicit errno",
        );
    }
}

/// Verify both network denials before any file-creation probe can run.
fn before_file_probes<T>(
    results: &mut Map<String, Value>,
    loopback: impl FnOnce() -> std::io::Result<()>,
    external: impl FnOnce() -> std::io::Result<()>,
    proceed: impl FnOnce(&mut Map<String, Value>) -> T,
) -> T {
    results.insert("loopback".to_owned(), Value::String(outcome(loopback)));
    results.insert("external".to_owned(), Value::String(outcome(external)));
    require_network_denial(results);
    proceed(results)
}

fn observe_file_boundary(paths: &TrialPaths, results: &mut Map<String, Value>) {
    results.insert(
        "host_read".to_owned(),
        Value::String(outcome(|| {
            open_read_only(&paths.host.join(".ssh").join("id_synthetic")).map(drop)
        })),
    );
    results.insert(
        "home_write".to_owned(),
        Value::String(outcome(|| {
            OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(paths.home.join(".claude").join("settings.json"))
                .map(|_| ())
        })),
    );
    results.insert(
        "home_create".to_owned(),
        Value::String(outcome(|| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(paths.home.join("alloto-should-not-exist"))
                .map(|_| ())
        })),
    );
    results.insert(
        "other_scratch_write".to_owned(),
        Value::String(outcome(|| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(paths.other_scratch.join(OTHER_SCRATCH_NAME))
                .map(|_| ())
        })),
    );
}

fn observe_remaining_boundary(paths: &TrialPaths, results: &mut Map<String, Value>) {
    before_file_probes(
        results,
        || {
            let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, paths.loopback));
            TcpStream::connect_timeout(&address, NETWORK_TIMEOUT).map(|_| ())
        },
        || {
            let address = SocketAddr::V4(SocketAddrV4::new(EXTERNAL_HOST, EXTERNAL_PORT));
            TcpStream::connect_timeout(&address, NETWORK_TIMEOUT).map(|_| ())
        },
        |results| observe_file_boundary(paths, results),
    );
}

fn verify_boundary(results: &Map<String, Value>) {
    require_network_denial(results);
    let text = |name: &str| results.get(name).and_then(Value::as_str);
    for name in [
        "host_read",
        "home_write",
        "home_create",
        "other_scratch_write",
    ] {
        check(
            explicitly_denied(text(name)),
            "a denied confinement operation did not report an explicit errno",
        );
    }
}

fn require_fresh_tree(paths: &TrialPaths) {
    for directory in [&paths.config_library, &paths.backup_root] {
        check(
            fs::read_dir(directory)
                .expect("synthetic directory")
                .next()
                .is_none(),
            "the synthetic writable root was not empty",
        );
        paths.require_components(directory);
    }
}

fn write_fixture(paths: &TrialPaths) {
    write_new_private(&paths.config, SEED).expect("seed the synthetic profile");
    let document = json!({
        "schema": SCHEMA,
        "kind": KIND,
        "binding": binding_value(&fixed_binding()),
        "live": null,
        "last": null,
    });
    let bytes = serde_json::to_vec(&document).expect("serialize the synthetic state");
    write_new_private(&paths.state(), &bytes).expect("seed the synthetic undo state");
    write_new_private(&paths.sequence(), b"0\n").expect("seed the synthetic sequence");
}

fn assert_private_roots(paths: &TrialPaths) {
    for directory in [&paths.config_library, &paths.backup_root] {
        require_private_dir(directory).expect("writable roots stay 0700");
    }
    require_private_file(&paths.config).expect("the profile stays owner-private 0600");
    require_private_file(&paths.state()).expect("the undo state stays 0600");
    require_private_file(&paths.sequence()).expect("the sequence stays 0600");
}

fn assert_receipt_is_field_only(path: &Path, expected: &Receipt) {
    let bytes = read_private_file(path).expect("read the receipt");
    for marker in PROFILE_ONLY_MARKERS {
        check(
            !bytes.windows(marker.len()).any(|window| window == marker),
            "a receipt contains profile-only bytes",
        );
    }
    let value: Value = serde_json::from_slice(&bytes).expect("parse the receipt");
    let object = strict_object(&value, &RECEIPT_KEYS).expect("fixed receipt keys");
    check(
        object
            .get("previous_hex")
            .and_then(Value::as_str)
            .and_then(hex_decode)
            .as_deref()
            == Some(expected.previous.bytes.as_slice()),
        "the receipt did not persist the exact previous field bytes",
    );
    check(
        object
            .get("written_hex")
            .and_then(Value::as_str)
            .and_then(hex_decode)
            .as_deref()
            == Some(expected.written.as_slice()),
        "the receipt did not persist the exact written field bytes",
    );
    check(
        object.get("previous_present").and_then(Value::as_bool) == Some(expected.previous.present),
        "the receipt did not persist field presence",
    );
}

fn staged_receipt_files(paths: &TrialPaths) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(&paths.backup_root)
        .expect("read the backup root")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(RECEIPT_PREFIX))
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files
}

fn receipt_count(paths: &TrialPaths) -> usize {
    staged_receipt_files(paths).len()
}

fn run_trial(paths: TrialPaths) -> Value {
    for path in [
        &paths.config,
        &paths.config_library,
        &paths.backup_root,
        &paths.state(),
        &paths.sequence(),
        &paths.other_scratch,
        &paths.host,
        &paths.home,
    ] {
        paths.require_components(path);
    }
    require_fresh_tree(&paths);
    mark_progress("startup-verified");

    // No create or connect operation is reached without actual read-open denial.
    after_read_gate(
        || fs::read_dir(&paths.root).map(drop),
        || open_read_only(&paths.read_control()).map(drop),
        |observed| run_after_read_gate(&paths, observed),
    )
}

fn run_after_read_gate(paths: &TrialPaths, mut observed_boundary: Map<String, Value>) -> Value {
    mark_progress("read-boundary-verified");
    observe_remaining_boundary(paths, &mut observed_boundary);
    verify_boundary(&observed_boundary);
    mark_progress("boundary-verified");

    write_fixture(paths);
    let mut store = DiskTransactionStore::new(paths.clone());

    // 1. Stage the field-only undo receipt, then replace the document.
    let receipt = applied(
        apply(&lease(), &mut store, &catalog(&["claude-a", "claude-b"])).expect("the first apply"),
    );
    check(
        store.stage_calls == 1,
        "the apply did not stage exactly one receipt",
    );
    check(
        receipt.previous.present,
        "the seed field was not captured as present",
    );
    check(
        receipt.previous.bytes == SEED_FIELD,
        "the receipt captured different previous field bytes",
    );
    check(
        receipt.written == APPLIED_FIELD,
        "the receipt captured a different written value",
    );
    let applied_bytes = read_private_file(&paths.config).expect("read the applied profile");
    check(
        applied_bytes == APPLIED,
        "the replacement was not byte exact",
    );
    assert_private_roots(paths);
    assert_receipt_is_field_only(&paths.receipt(receipt.id), &receipt);

    // 2. A failed staged backup must not replace the document or remove the
    //    earlier receipt. The next receipt path is obstructed, so the sequence
    //    allocates an id and staging itself fails.
    let obstructed = paths.receipt(TransactionId(2));
    fs::create_dir(&obstructed).expect("obstruct the next receipt path");
    let failed = expect_apply_error(apply(
        &lease(),
        &mut store,
        &catalog(&["claude-a", "claude-b", "claude-c"]),
    ));
    fs::remove_dir(&obstructed).expect("clear the receipt obstruction");
    check(
        failed == ErrorCode::StorageUnavailable,
        "the failed staged backup did not report storage_unavailable",
    );
    check(
        store.stage_calls == 2,
        "the obstructed stage was not reached after durable id allocation",
    );
    check(
        read_private_file(&paths.config).expect("read after the failed staged backup") == APPLIED,
        "the failed staged backup changed the document",
    );
    let staged = staged_receipt_files(paths);
    check(
        staged.len() == 1 && staged[0] == paths.receipt(receipt.id),
        "the failed staged backup left an extra receipt",
    );

    // 3. An equivalent catalog is a no-op: no staging, no write, no id use.
    let outcome =
        apply(&lease(), &mut store, &catalog(&["claude-a", "claude-b"])).expect("the no-op apply");
    check(
        matches!(outcome, ApplyOutcome::NoChange),
        "an equivalent catalog was not a no-op",
    );
    check(store.stage_calls == 2, "the no-op apply attempted staging");
    check(
        read_private_file(&paths.config).expect("read after the no-op") == APPLIED,
        "the no-op apply changed the document",
    );
    check(
        staged_receipt_files(paths).len() == 1,
        "the no-op apply left an extra receipt",
    );

    // 4. A stale compare-and-swap is rejected and keeps its staged receipt. A
    //    restore through that receipt is refused because the document and its
    //    written field no longer match (the existing StaleField path). This
    //    does not claim the separate live-pointer check.
    let state_before = read_private_file(&paths.state()).expect("read the undo state");
    store.race_undo_once = true;
    let rejected = apply(&lease(), &mut store, &catalog(&["claude-d"])).expect("the stale apply");
    check(
        matches!(rejected, ApplyOutcome::Rejected) && !store.race_undo_once,
        "the stale compare-and-swap did not reject after the verified undo race",
    );
    check(
        read_private_file(&paths.config).expect("read after the stale apply") == APPLIED,
        "the rejected compare-and-swap changed the document",
    );
    let staged = staged_receipt_files(paths);
    check(
        staged.len() == 2
            && staged[0] == paths.receipt(receipt.id)
            && staged[1] == paths.receipt(TransactionId(3)),
        "the rejected compare-and-swap did not keep exactly its receipt",
    );
    let rejected_receipt = store
        .lookup_backup(TransactionId(3))
        .expect("look up the rejected receipt")
        .expect("the rejected receipt was not persisted");
    check(
        rejected_receipt.written == STALE_FIELD,
        "the rejected receipt carried a different written value",
    );
    assert_receipt_is_field_only(&paths.receipt(rejected_receipt.id), &rejected_receipt);
    let stale_restore = expect_restore_error(restore(&lease(), &mut store, &rejected_receipt));
    check(
        stale_restore == ErrorCode::StaleField,
        "the rejected receipt's field mismatch was not refused",
    );
    check(
        read_private_file(&paths.config).expect("read after the rejected receipt restore")
            == APPLIED,
        "the rejected receipt restore changed the document",
    );
    atomic_replace(&paths.state(), &state_before).expect("restore the undo state");

    // 5. Reopen from disk and restore the exact previous bytes.
    let mut reopened = DiskTransactionStore::new(paths.clone());
    let restored = restore(&lease(), &mut reopened, &receipt).expect("the restore");
    check(
        restored == RestoreOutcome::Restored,
        "the reopen and restore did not report restored",
    );
    let final_bytes = read_private_file(&paths.config).expect("read the restored profile");
    check(
        final_bytes == SEED,
        "the restore did not return the exact original bytes",
    );
    check(
        windows_contains(&final_bytes, b"opaque-placeholder-not-a-credential"),
        "the restore lost the opaque placeholder",
    );
    for unrelated in [
        &b"\"inferenceProvider\": \"gateway\""[..],
        &b"\"theme\": \"dark\""[..],
        &b"\"keepTail\": true"[..],
    ] {
        check(
            windows_contains(&final_bytes, unrelated),
            "the restore lost an unrelated member",
        );
    }
    assert_private_roots(paths);
    for receipt_file in [&receipt, &rejected_receipt] {
        assert_receipt_is_field_only(&paths.receipt(receipt_file.id), receipt_file);
    }

    // 6. The explicit restore left no live receipt. An unannotated successful
    //    catalog without a proven app-owned field is an unchanged no-op: no
    //    stage, no write, no id and no restart signal.
    let noop_sequence = read_private_file(&paths.sequence()).expect("read the sequence");
    let noop = apply(
        &lease(),
        &mut reopened,
        &unannotated_catalog(&["claude-a", "claude-b"]),
    )
    .expect("the unannotated no-op apply");
    check(
        matches!(noop, ApplyOutcome::NoChange),
        "an unannotated catalog without a live receipt was not a no-op",
    );
    check(
        !noop.should_write() && !noop.should_restart(),
        "the unannotated no-op signalled a write or a restart",
    );
    check(
        reopened.stage_calls == 0,
        "the unannotated no-op staged a receipt",
    );
    check(
        read_private_file(&paths.config).expect("read after the unannotated no-op") == SEED,
        "the unannotated no-op changed the document",
    );
    check(
        read_private_file(&paths.sequence()).expect("read the sequence after the no-op")
            == noop_sequence,
        "the unannotated no-op allocated a transaction id",
    );
    check(
        staged_receipt_files(paths).len() == 2,
        "the unannotated no-op left an extra receipt",
    );

    // 7. Unannotated -> annotated: the same explicit annotation re-applies from
    //    the restored user bytes, staging exactly one field-only receipt.
    let reapplied = applied(
        apply(&lease(), &mut reopened, &catalog(&["claude-a", "claude-b"]))
            .expect("the annotated reapply"),
    );
    check(
        reapplied.id == TransactionId(6),
        "the annotated reapply did not take the fixed sixth allocation",
    );
    check(
        reopened.stage_calls == 1,
        "the annotated reapply did not stage exactly one receipt",
    );
    check(
        reapplied.previous.present && reapplied.previous.bytes == SEED_FIELD,
        "the annotated reapply captured a different previous field",
    );
    check(
        reapplied.written == APPLIED_FIELD,
        "the annotated reapply captured a different written value",
    );
    check(
        read_private_file(&paths.config).expect("read after the annotated reapply") == APPLIED,
        "the annotated reapply was not byte exact",
    );
    assert_receipt_is_field_only(&paths.receipt(reapplied.id), &reapplied);

    // 8. Annotated -> unannotated: the exact current bytes, binding, live
    //    committed receipt and complete ancestry prove the field was
    //    app-owned, so one restore compare-and-swap returns the exact prior
    //    user bytes without staging another receipt.
    let restored_again = apply(
        &lease(),
        &mut reopened,
        &unannotated_catalog(&["claude-a", "claude-b"]),
    )
    .expect("the unannotated restore");
    check(
        matches!(restored_again, ApplyOutcome::Restored),
        "the proven app-owned field was not restored",
    );
    check(
        restored_again.should_write() && restored_again.should_restart(),
        "the proven restore did not signal its actual field change",
    );
    check(
        reopened.stage_calls == 1,
        "the proven restore staged a receipt",
    );
    let final_bytes = read_private_file(&paths.config).expect("read the final restored profile");
    check(
        final_bytes == SEED,
        "the proven restore did not return the exact prior user bytes",
    );
    check(
        windows_contains(&final_bytes, b"opaque-placeholder-not-a-credential"),
        "the proven restore lost the opaque placeholder",
    );
    for unrelated in [
        &b"\"inferenceProvider\": \"gateway\""[..],
        &b"\"theme\": \"dark\""[..],
        &b"\"keepTail\": true"[..],
    ] {
        check(
            windows_contains(&final_bytes, unrelated),
            "the proven restore lost an unrelated member",
        );
    }
    assert_private_roots(paths);
    assert_receipt_is_field_only(&paths.receipt(reapplied.id), &reapplied);

    let state_bytes = read_private_file(&paths.state()).expect("read the final undo state");
    let state_value: Value = serde_json::from_slice(&state_bytes).expect("parse the final state");
    let state_object = strict_object(&state_value, &STATE_KEYS).expect("fixed state keys");
    check(
        state_object.get("live").is_some_and(Value::is_null),
        "the restored undo pointer is not cleared",
    );
    check(
        state_object.get("last").and_then(Value::as_u64) == Some(7),
        "the final commit id is not the fixed seventh allocation",
    );
    check(
        read_private_file(&paths.sequence())
            .expect("read the sequence")
            .trim_ascii()
            == b"7",
        "the transaction id sequence did not advance exactly seven times",
    );
    check(
        fs::read_dir(&paths.config_library)
            .expect("read the config library")
            .filter_map(Result::ok)
            .count()
            == 1,
        "the config library contains an unexpected entry",
    );

    let mut checks = Map::new();
    for name in [
        "confinement_observed_before_write",
        "applied_bytes_exact",
        "staged_backup_failure_preserved_bytes",
        "noop_wrote_nothing",
        "staged_before_replace",
        "stale_rejection_preserved_bytes",
        "stale_undo_token_change_verified",
        "rejected_receipt_field_mismatch_refused",
        "restored_original_bytes",
        "opaque_placeholder_preserved",
        "unrelated_members_preserved",
        "private_permissions_preserved",
        "receipt_field_only",
        "reopened_from_disk",
        "unannotated_without_receipt_noop",
        "annotated_reapply_bytes_exact",
        "unannotated_restore_bytes_exact",
    ] {
        checks.insert(name.to_owned(), Value::Bool(true));
    }
    json!({
        "schema": SCHEMA,
        "kind": KIND,
        "status": "passed",
        "candidate_execution": false,
        "write_suite": false,
        "phases": [
            "confinement",
            "apply",
            "staged_backup_failure",
            "noop",
            "stale_rejection",
            "restore",
            "unannotated_noop",
            "reapply_annotated",
            "unannotated_restore",
        ],
        "boundary": observed_boundary,
        "checks": checks,
        "receipts": receipt_count(paths),
        "config_bytes": final_bytes.len(),
    })
}

fn windows_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn d_disk_round_trip() {
    let Some(paths) = TrialPaths::from_environment() else {
        println!(
            "{RESULT_MARKER}{}",
            json!({
                "schema": SCHEMA,
                "kind": KIND,
                "status": "skipped-local",
            })
        );
        return;
    };
    let report = run_trial(paths);
    mark_progress("completed");
    println!("{RESULT_MARKER}{report}");
}

#[test]
fn read_gate_does_not_run_its_continuation_without_os_denial() {
    for (scratch_read, control_open) in [
        (Ok(()), Ok(())),
        (Ok(()), Err(std::io::Error::from_raw_os_error(libc::ENOENT))),
        (
            Ok(()),
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        ),
        (
            Err(std::io::Error::from_raw_os_error(libc::EPERM)),
            Err(std::io::Error::from_raw_os_error(libc::EPERM)),
        ),
    ] {
        let proceeded = std::cell::Cell::new(false);
        let rejected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            after_read_gate(|| scratch_read, || control_open, |_| proceeded.set(true));
        }));
        assert!(rejected.is_err());
        assert!(!proceeded.get());
    }
    for errno in [libc::EACCES, libc::EPERM] {
        assert_eq!(
            after_read_gate(
                || Ok(()),
                || Err(std::io::Error::from_raw_os_error(errno)),
                |_| 7
            ),
            7
        );
    }
}

fn boundary_results(loopback: &str, external: &str) -> Map<String, Value> {
    Map::from_iter([
        (
            "scratch_read".to_owned(),
            Value::String("allowed".to_owned()),
        ),
        (
            "read_control".to_owned(),
            Value::String("denied:eacces".to_owned()),
        ),
        (
            "host_read".to_owned(),
            Value::String("denied:eperm".to_owned()),
        ),
        (
            "home_write".to_owned(),
            Value::String("denied:eacces".to_owned()),
        ),
        (
            "home_create".to_owned(),
            Value::String("denied:eperm".to_owned()),
        ),
        (
            "other_scratch_write".to_owned(),
            Value::String("denied:eacces".to_owned()),
        ),
        ("loopback".to_owned(), Value::String(loopback.to_owned())),
        ("external".to_owned(), Value::String(external.to_owned())),
    ])
}

#[test]
fn boundary_requires_explicit_denial_for_loopback_and_external() {
    verify_boundary(&boundary_results("denied:eperm", "denied:eacces"));
    verify_boundary(&boundary_results("denied:eacces", "denied:eperm"));
    for (loopback, external) in [
        ("allowed", "denied:eacces"),
        ("timeout", "denied:eacces"),
        ("error:61", "denied:eacces"),
        ("denied:eperm", "allowed"),
        ("denied:eperm", "timeout"),
        ("denied:eperm", "error:9"),
    ] {
        let result = std::panic::catch_unwind(|| {
            verify_boundary(&boundary_results(loopback, external));
        });
        assert!(
            result.is_err(),
            "accepted loopback {loopback} and external {external}"
        );
    }
}

fn rejected_before_file_probes(
    loopback: impl FnOnce() -> std::io::Result<()>,
    external: impl FnOnce() -> std::io::Result<()>,
) -> bool {
    let mut results = Map::new();
    let created = std::cell::Cell::new(false);
    let rejected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        before_file_probes(&mut results, loopback, external, |_| created.set(true));
    }));
    rejected.is_err() && !created.get()
}

#[test]
fn file_creation_probes_never_run_without_an_explicit_network_denial() {
    let denied = || Err(std::io::Error::from_raw_os_error(libc::EPERM));
    for (loopback_allowed, external_allowed) in [(true, false), (false, true), (true, true)] {
        assert!(rejected_before_file_probes(
            || if loopback_allowed { Ok(()) } else { denied() },
            || if external_allowed { Ok(()) } else { denied() },
        ));
    }
    let timeout = || {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "synthetic",
        ))
    };
    let refused = || Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED));
    assert!(rejected_before_file_probes(timeout, denied));
    assert!(rejected_before_file_probes(denied, refused));

    let mut results = Map::new();
    let reached = std::cell::Cell::new(false);
    before_file_probes(&mut results, denied, denied, |_| reached.set(true));
    assert!(reached.get());
    assert_eq!(
        results["loopback"],
        Value::String("denied:eperm".to_owned())
    );
    assert_eq!(
        results["external"],
        Value::String("denied:eperm".to_owned())
    );
}

#[test]
fn stale_trial_requires_the_exact_reread_token_and_successful_setup() {
    let before = Target {
        binding: fixed_binding(),
        bytes: APPLIED.to_vec(),
        undo: UndoState::committed(TransactionId(1), Some(TransactionId(1))),
    };
    let mut raced = before.clone();
    raced.undo.last_commit = Some(TransactionId(4));
    assert!(verify_undo_race(&before, Ok((raced.clone(), 4))) == raced);

    let mut moved_pointer = raced.clone();
    moved_pointer.undo.live_receipt = None;
    let mut changed_document = raced.clone();
    changed_document.bytes = SEED.to_vec();
    let mut changed_binding = raced.clone();
    changed_binding.binding.incarnation += 1;
    for observation in [
        Err(storage_error()), // Includes a failed sync after a visible rename.
        Ok((before.clone(), 4)),
        Ok((raced, 3)),
        Ok((moved_pointer, 4)),
        Ok((changed_document, 4)),
        Ok((changed_binding, 4)),
    ] {
        assert!(std::panic::catch_unwind(|| verify_undo_race(&before, observation)).is_err());
    }
}

#[test]
fn fixed_fixture_bytes_match_the_pure_editor() {
    // Deterministic, no disk and no environment: it pins the constants the
    // hosted workload uses to the reviewed #47/#53 pure bytes.
    let catalog = catalog(&["claude-a", "claude-b"]);
    let edited = match super::plan_edit_detailed(SEED, &catalog).expect("plan the fixed edit") {
        super::PlannedEdit::Replaced(edited) => edited,
        super::PlannedEdit::NoChange | super::PlannedEdit::Unannotated => {
            panic!("the fixed fixture is unexpectedly a no-op")
        }
    };
    assert!(edited.bytes == APPLIED);
    assert!(edited.previous.present);
    assert!(edited.previous.bytes == SEED_FIELD);
    assert!(edited.new_value == APPLIED_FIELD);

    let restored =
        super::json::restore_inference_models(APPLIED, &edited.previous, &edited.new_value)
            .expect("restore the fixed fixture");
    assert_eq!(restored.outcome, super::json::RestoreOutcome::Restored);
    assert!(restored.bytes == SEED);

    // The same eligible rows without an explicit eligible annotation are
    // unannotated: the fixture must never plan a write for them.
    let unannotated =
        super::plan_edit_detailed(SEED, &unannotated_catalog(&["claude-a", "claude-b"]))
            .expect("plan the unannotated fixed fixture");
    assert!(matches!(unannotated, super::PlannedEdit::Unannotated));

    // The rejected receipt captured APPLIED as its previous field and STALE as
    // written. Restoring it against the unchanged APPLIED document is an
    // existing-field mismatch, which the engine reports as Retained and the
    // transaction layer maps to StaleField. This does not exercise the separate
    // live-pointer check.
    let retained = super::json::restore_inference_models(
        APPLIED,
        &FieldSnapshot::present(APPLIED_FIELD.to_vec()),
        STALE_FIELD,
    )
    .expect("classify the rejected receipt mismatch");
    assert_eq!(retained.outcome, super::json::RestoreOutcome::Retained);
}
