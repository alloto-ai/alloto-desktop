//! Signed, loopback-only trial for the manual update check and handoff.
//!
//! This is the integration trial the desktop app's update entry point will
//! rely on. It joins the pieces that until now were only tested separately:
//!
//! * the standard Ed25519 library the packaging tool uses mints an ephemeral
//!   test key in process and signs the exact synthetic artifact bytes and
//!   the catalog payload built from those bytes. The seed lives only in this
//!   process's memory, in the tool's envelope format, and is never compiled
//!   into the binary; this build still reports updates as unavailable because
//!   it ships no production key;
//! * two loopback TLS origins serve the fixed `dl.alloto.ai` catalog and
//!   artifact paths, plus a `github.com` fallback that answers 404;
//! * the production [`ReqwestTransport`] is the only client, through the
//!   test-only fixture root and a loopback DNS map. No proxy, environment, or
//!   public hostname is used, and a name outside the map fails closed;
//! * `check_update_persisted` is the manual check: it records the accepted
//!   manifest identity but requests no artifact. Only the explicit confirmed
//!   download after a reopened state store fetches the artifact, and only the
//!   real verifier's output becomes a [`VerifiedUpdate`];
//! * the manual check survives a simulated application restart, an exact
//!   replay is idempotent, and an older generation or a different payload under
//!   the accepted generation is refused without lowering the record;
//! * invalid, missing, tampered, and offline results stay distinct and never
//!   become an installable handoff.
//!
//! No installer runs, no release is activated, no subprocess runs, and no
//! production or test key is requested over the network. The module is
//! macOS-only because it signs with the crate's macOS-only OS CSPRNG
//! dependency; the packaging helper's own key handling is covered by its
//! separate integration tests.

use std::{
    collections::BTreeMap,
    env, fs, io,
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use rand_core::{OsRng, RngCore as _};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use semver::Version;

use super::{CertMaterial, READ_TIMEOUT, Response, parse_head, read_head, write_response};
use crate::{
    Arch, Artifact, CATALOG_SCHEMA, CATALOG_SIGNING_CONTEXT, CatalogPayload, CatalogStateStore,
    CheckError, CheckOutcome, CheckStatus, DownloadError, ENVELOPE_SCHEMA, Error as VerifyError,
    HandoffOutcome, InstallTrial, MACOS_MINIMUM, Os, PRODUCTION_UPDATE_PUBLIC_KEY, Release,
    ReleaseSources, ReqwestTransport, Sha256Digest, StageOutcome, TRIAL_MAX_IN_MEMORY_BYTES,
    Target, TransportConfig, UpdateKey, VerifiedUpdate, check_and_download_update_persisted,
    check_update_persisted, verify_catalog,
};

const TRIAL_RELEASE: &str = "0.2.0";
const TRIAL_INSTALLED: &str = "0.1.0";
const ARTIFACT_FILE: &str = "Alloto-0.2.0.dmg";

/// Explicit opt-in for the real-DMG trial. Nothing runs without it, and it is
/// additionally `#[ignore]` so the normal test suite never starts it.
const REAL_DMG_OPT_IN_ENV: &str = "ALLOTO_MACOS_SIGNED_TRIAL";
/// The disposable Tart guest marker used by the macOS overlay harness.
const TART_GUEST_ENV: &str = "TART_CI";
const REAL_DMG_PATH_ENV: &str = "ALLOTO_SIGNED_TRIAL_DMG";
const REAL_DMG_SOURCE_ENV: &str = "ALLOTO_SIGNED_TRIAL_SOURCE_SHA256";
const REAL_DMG_WORKSPACE_ENV: &str = "ALLOTO_SIGNED_TRIAL_WORKSPACE";
const REAL_DMG_EXPECTED_ENV: &str = "ALLOTO_SIGNED_TRIAL_EXPECTED_VERSION";
const REAL_DMG_INSTALLED_ENV: &str = "ALLOTO_SIGNED_TRIAL_INSTALLED_VERSION";
const REAL_DMG_JSON_PREFIX: &str = "ALLOTO_SIGNED_TRIAL_JSON:";
const REAL_DMG_REPORT_FILE: &str = "signed-trial.json";

static NEXT_TRIAL: AtomicU64 = AtomicU64::new(0);

/// A unique owner-only directory for one trial. It is removed on drop.
struct TrialDir {
    path: PathBuf,
}

impl TrialDir {
    fn new() -> Self {
        let nonce = NEXT_TRIAL.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after the Unix epoch")
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "alloto-updater-signed-trial-{}-{nanos}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create the trial directory");
        // macOS /var is a symlink to /private/var and the signing helper
        // refuses symlinked ancestors, so work with the resolved real path.
        let path = fs::canonicalize(&path).expect("canonicalize the trial directory");

        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("the trial directory is owner-only");

        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TrialDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArtifactReply {
    Exact,
    Missing,
    Tampered,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Request {
    host: &'static str,
    path: String,
}

struct OriginState {
    catalog: Vec<u8>,
    artifact: Vec<u8>,
    tampered_artifact: Vec<u8>,
    artifact_url_path: String,
    artifact_reply: ArtifactReply,
    requests: Vec<Request>,
}

impl OriginState {
    fn new(artifact_path: &str, catalog: Vec<u8>, artifact: Vec<u8>) -> Self {
        let mut tampered_artifact = artifact.clone();
        tampered_artifact[0] ^= 0xff;
        Self {
            catalog,
            artifact,
            tampered_artifact,
            artifact_url_path: format!("/desktop/{artifact_path}"),
            artifact_reply: ArtifactReply::Exact,
            requests: Vec::new(),
        }
    }
}

/// One loopback TLS origin. Both origins share the request log and reply state.
struct Origin {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Origin {
    fn start(
        host: &'static str,
        material: &CertMaterial,
        state: Arc<Mutex<OriginState>>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let config = material.server_config(host);
        let stop = Arc::new(AtomicBool::new(false));
        let handlers = Arc::new(Mutex::new(Vec::new()));

        let loop_stop = Arc::clone(&stop);
        let loop_handlers = Arc::clone(&handlers);
        let accept = thread::Builder::new()
            .name(format!("signed-trial-{host}"))
            .spawn(move || {
                while !loop_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let config = Arc::clone(&config);
                            let state = Arc::clone(&state);
                            let handler =
                                thread::spawn(move || handle(stream, config, host, state));
                            loop_handlers
                                .lock()
                                .expect("trial handler list")
                                .push(handler);
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            addr,
            stop,
            accept: Some(accept),
            handlers,
        })
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        let handlers = {
            let mut guard = self.handlers.lock().expect("trial handler list");
            std::mem::take(&mut *guard)
        };
        for handler in handlers {
            let _ = handler.join();
        }
    }
}

fn handle(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    host: &'static str,
    state: Arc<Mutex<OriginState>>,
) {
    // Accepted sockets can inherit the listener's nonblocking flag on macOS.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));

    let Ok(connection) = ServerConnection::new(config) else {
        return;
    };
    let mut tls = StreamOwned::new(connection, stream);
    let Ok(head) = read_head(&mut tls) else {
        return;
    };
    let Some((request_line, _headers)) = parse_head(&head) else {
        return;
    };
    let path = request_line
        .split(' ')
        .nth(1)
        .unwrap_or_default()
        .to_owned();

    let response = {
        let mut state = state.lock().expect("trial origin state");
        state.requests.push(Request {
            host,
            path: path.clone(),
        });

        if host == "github.com" {
            Response::new(404, "Not Found", Vec::new())
        } else if path == "/desktop/latest.json" {
            let mut response = Response::new(200, "OK", state.catalog.clone());
            response.content_type = Some("application/json");
            response
        } else if path == state.artifact_url_path {
            match state.artifact_reply {
                ArtifactReply::Exact => {
                    let mut response = Response::new(200, "OK", state.artifact.clone());
                    response.content_type = Some("application/octet-stream");
                    response
                }
                ArtifactReply::Missing => Response::new(404, "Not Found", Vec::new()),
                ArtifactReply::Tampered => {
                    let mut response = Response::new(200, "OK", state.tampered_artifact.clone());
                    response.content_type = Some("application/octet-stream");
                    response
                }
            }
        } else {
            Response::new(404, "Not Found", Vec::new())
        }
    };

    let _ = write_response(&mut tls, &response);
}

/// The signed material, loopback origins, and durable-state location for one
/// trial. The ephemeral signing key lives only in this process and is dropped
/// with the trial.
struct SignedTrial {
    dir: TrialDir,
    material: CertMaterial,
    dl: Origin,
    gh: Origin,
    origin: Arc<Mutex<OriginState>>,
    key: UpdateKey,
    public_key: String,
    artifact: Vec<u8>,
    artifact_path: String,
    envelope: Vec<u8>,
    stale_envelope: Vec<u8>,
    conflict_envelope: Vec<u8>,
    tampered_envelope: Vec<u8>,
    sources: ReleaseSources,
    release: Version,
    file_name: String,
}

impl SignedTrial {
    fn new() -> Self {
        Self::with_artifact(
            b"signed alloto loopback trial artifact bytes".to_vec(),
            TRIAL_RELEASE,
            ARTIFACT_FILE,
        )
    }

    /// Build the same signed loopback world around an explicitly supplied
    /// artifact. The caller owns the bytes; nothing is written outside `dir`.
    fn with_artifact(artifact: Vec<u8>, release: &str, file_name: &str) -> Self {
        let dir = TrialDir::new();

        let signing_key = ephemeral_signing_key();
        let public_key = STANDARD.encode(signing_key.verifying_key().to_bytes());
        let key = UpdateKey::from_base64(&public_key)
            .expect("the ephemeral trial key is a valid Ed25519 public key");

        let signature = sign_artifact(&signing_key, &artifact);

        let envelope = sign_catalog(
            &signing_key,
            &catalog_payload(2, release, file_name, &artifact, &signature),
        );
        let stale_envelope = sign_catalog(
            &signing_key,
            &catalog_payload(1, release, file_name, &artifact, &signature),
        );
        let conflict_envelope = sign_catalog(
            &signing_key,
            &catalog_payload(2, "0.2.1", "Alloto-0.2.1.dmg", &artifact, &signature),
        );
        let tampered_envelope = tamper_catalog_signature(&envelope);

        let artifact_path = artifact_path_in_catalog(release, file_name);
        let origin = Arc::new(Mutex::new(OriginState::new(
            &artifact_path,
            envelope.clone(),
            artifact.clone(),
        )));
        let material = CertMaterial::generate();
        let dl = Origin::start("dl.alloto.ai", &material, Arc::clone(&origin))
            .expect("start the trial catalog origin");
        let gh = Origin::start("github.com", &material, Arc::clone(&origin))
            .expect("start the trial mirror origin");

        Self {
            dir,
            material,
            dl,
            gh,
            origin,
            key,
            public_key,
            artifact,
            artifact_path,
            envelope,
            stale_envelope,
            conflict_envelope,
            tampered_envelope,
            sources: ReleaseSources::new("alloto-labs", "alloto-desktop")
                .expect("valid trial release sources"),
            release: Version::parse(release).expect("valid trial release version"),
            file_name: file_name.to_owned(),
        }
    }

    fn config(&self) -> TransportConfig {
        TransportConfig {
            connect_timeout: Duration::from_secs(4),
            request_timeout: Duration::from_secs(10),
            user_agent: "alloto-updater-signed-loopback-trial".to_owned(),
        }
    }

    fn target(&self) -> Target {
        Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM)
    }

    fn store(&self) -> CatalogStateStore {
        CatalogStateStore::new(self.dir.join("update-state.json"))
    }

    fn transport(&self) -> ReqwestTransport {
        let resolver =
            LoopbackDns::new([("dl.alloto.ai", self.dl.addr), ("github.com", self.gh.addr)]);
        ReqwestTransport::new_with_extra_root_platform_and_dns(
            &self.config(),
            self.material.ca_der.as_ref(),
            crate::proxy::PlatformProxySettings::default(),
            Arc::new(resolver),
        )
        .expect("build the signed loopback trial transport")
    }

    fn acceptance(&self) -> crate::LastAcceptedCatalog {
        verify_catalog(&self.envelope, &self.key)
            .expect("the signed trial envelope verifies")
            .acceptance()
    }

    fn requests(&self) -> Vec<Request> {
        self.origin
            .lock()
            .expect("trial origin state")
            .requests
            .clone()
    }

    fn clear_requests(&self) {
        self.origin
            .lock()
            .expect("trial origin state")
            .requests
            .clear();
    }

    fn set_catalog(&self, envelope: &[u8]) {
        self.origin.lock().expect("trial origin state").catalog = envelope.to_vec();
    }

    fn set_artifact_reply(&self, reply: ArtifactReply) {
        self.origin
            .lock()
            .expect("trial origin state")
            .artifact_reply = reply;
    }

    fn artifact_request(&self) -> Request {
        Request {
            host: "dl.alloto.ai",
            path: format!("/desktop/{}", self.artifact_path),
        }
    }

    fn mirror_request(&self) -> Request {
        Request {
            host: "github.com",
            path: format!(
                "/alloto-labs/alloto-desktop/releases/download/v{}/{}",
                self.release, self.file_name
            ),
        }
    }

    fn stop_origins(&mut self) {
        self.dl.stop();
        self.gh.stop();
    }
}

impl Drop for SignedTrial {
    fn drop(&mut self) {
        self.stop_origins();
    }
}

/// A loopback-only resolver. Any name outside the map fails before a public
/// address could be used.
struct LoopbackDns {
    map: BTreeMap<String, Vec<SocketAddr>>,
}

impl LoopbackDns {
    fn new(entries: impl IntoIterator<Item = (&'static str, SocketAddr)>) -> Self {
        let map = entries
            .into_iter()
            .map(|(name, address)| (name.to_ascii_lowercase(), vec![address]))
            .collect();
        Self { map }
    }
}

impl reqwest::dns::Resolve for LoopbackDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let key = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        match self.map.get(&key) {
            Some(addresses) => {
                let addresses: Box<dyn Iterator<Item = SocketAddr> + Send> =
                    Box::new(addresses.clone().into_iter());
                Box::pin(std::future::ready(Ok(addresses)))
            }
            None => {
                let error: Box<dyn std::error::Error + Send + Sync> =
                    Box::new(io::Error::other("signed trial DNS name is not allowlisted"));
                Box::pin(std::future::ready(Err(error)))
            }
        }
    }
}

fn catalog_request() -> Request {
    Request {
        host: "dl.alloto.ai",
        path: "/desktop/latest.json".to_owned(),
    }
}

fn installed() -> Version {
    Version::parse(TRIAL_INSTALLED).expect("valid trial installed version")
}

fn release_version() -> Version {
    Version::parse(TRIAL_RELEASE).expect("valid trial release version")
}

/// Inputs for the explicitly opted-in, disposable real-DMG trial.
struct RealDmgTrial {
    dmg: PathBuf,
    source_sha256: Option<Sha256Digest>,
    workspace: PathBuf,
    expected: Version,
    installed: Version,
}

/// Parse the opt-in trial inputs without reading the DMG.
///
/// The test is `#[ignore]` and additionally returns `None` unless the explicit
/// opt-in marker is set, so an ordinary `cargo test` never reaches this code.
/// An explicitly opted-in run on the wrong host shape fails instead of silently
/// skipping, because that run cannot produce disposable-guest evidence.
fn real_dmg_trial_config() -> Option<RealDmgTrial> {
    if env::var_os(REAL_DMG_OPT_IN_ENV).is_none() {
        eprintln!("{REAL_DMG_OPT_IN_ENV} is not set; skipping the real-DMG signed trial");
        return None;
    }
    if env::var(TART_GUEST_ENV).as_deref() != Ok("1") {
        panic!("the real-DMG signed trial requires {TART_GUEST_ENV}=1 in a disposable Tart guest");
    }
    if std::env::consts::ARCH != "aarch64" {
        panic!("the real-DMG signed trial requires an ARM64 host");
    }

    let dmg = require_absolute_regular_file(
        Path::new(
            &env::var_os(REAL_DMG_PATH_ENV)
                .unwrap_or_else(|| panic!("{REAL_DMG_PATH_ENV} must name the approved DMG")),
        ),
        "staged DMG input",
    );
    let source_sha256 = env::var(REAL_DMG_SOURCE_ENV).ok().map(|value| {
        Sha256Digest::from_hex(&value).unwrap_or_else(|_| {
            panic!("{REAL_DMG_SOURCE_ENV} must be 64 lowercase hexadecimal characters")
        })
    });
    let workspace = require_absolute_directory(
        Path::new(&env::var_os(REAL_DMG_WORKSPACE_ENV).unwrap_or_else(|| {
            panic!("{REAL_DMG_WORKSPACE_ENV} must name a disposable, owner-only workspace")
        })),
        "workspace",
    );
    let expected = parse_stable_version(
        &env::var(REAL_DMG_EXPECTED_ENV)
            .unwrap_or_else(|_| panic!("{REAL_DMG_EXPECTED_ENV} must name the DMG version")),
        "expected version",
    );
    let installed = env::var(REAL_DMG_INSTALLED_ENV)
        .map(|value| parse_stable_version(&value, "installed version"))
        .unwrap_or_else(|_| {
            Version::parse(TRIAL_INSTALLED).expect("valid trial installed version")
        });
    assert!(
        installed < expected,
        "the real-DMG trial requires installed {installed} to be older than expected {expected}"
    );

    Some(RealDmgTrial {
        dmg,
        source_sha256,
        workspace,
        expected,
        installed,
    })
}

fn parse_stable_version(value: &str, label: &str) -> Version {
    let version =
        Version::parse(value).unwrap_or_else(|_| panic!("{label} is not SemVer: {value}"));
    assert!(
        version.pre.is_empty() && version.build.is_empty(),
        "{label} must be a stable SemVer release: {value}"
    );
    version
}

fn require_absolute_regular_file(path: &Path, label: &str) -> PathBuf {
    assert!(
        path.is_absolute(),
        "{label} must be an absolute path: {path:?}"
    );
    let metadata = fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("{label} cannot be inspected: {error}"));
    assert!(
        metadata.file_type().is_file(),
        "{label} must be a regular file, not a symlink or directory: {path:?}"
    );
    fs::canonicalize(path).unwrap_or_else(|error| panic!("{label} cannot be resolved: {error}"))
}

fn require_absolute_directory(path: &Path, label: &str) -> PathBuf {
    assert!(
        path.is_absolute(),
        "{label} must be an absolute path: {path:?}"
    );
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            assert!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "{label} must be a plain directory: {path:?}"
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path)
                .unwrap_or_else(|error| panic!("{label} cannot be created: {error}"));
        }
        Err(error) => panic!("{label} cannot be inspected: {error}"),
    }
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|error| panic!("{label} cannot be made owner-only: {error}"));
    fs::canonicalize(path).unwrap_or_else(|error| panic!("{label} cannot be resolved: {error}"))
}

fn is_safe_trial_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Write the ready report exactly once, owner-only and flushed. A prior report
/// is never overwritten, so a reused workspace fails instead of acknowledging a
/// stale result.
fn write_trial_report(path: &Path, report: &serde_json::Value) {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options
        .open(path)
        .unwrap_or_else(|error| panic!("cannot create the signed-trial report: {error}"));
    let mut bytes = serde_json::to_vec_pretty(report).expect("serialize the signed-trial report");
    bytes.push(b'\n');
    file.write_all(&bytes)
        .unwrap_or_else(|error| panic!("cannot write the signed-trial report: {error}"));
    file.sync_all()
        .unwrap_or_else(|error| panic!("cannot flush the signed-trial report: {error}"));
}

fn artifact_path_in_catalog(version: &str, file_name: &str) -> String {
    format!("v{version}/macos/aarch64/{file_name}")
}

fn catalog_payload(
    generation: u64,
    release: &str,
    file_name: &str,
    artifact: &[u8],
    signature: &str,
) -> CatalogPayload {
    CatalogPayload {
        schema: CATALOG_SCHEMA.to_owned(),
        generation,
        releases: vec![Release {
            version: Version::parse(release).expect("valid trial release version"),
            artifacts: vec![Artifact {
                os: Os::Macos,
                arch: Arch::Aarch64,
                minimum_os: MACOS_MINIMUM,
                path: artifact_path_in_catalog(release, file_name),
                size: artifact.len() as u64,
                sha256: Sha256Digest::of(artifact).to_hex(),
                signature: signature.to_owned(),
            }],
        }],
    }
}

/// Mint an ephemeral Ed25519 signing key with the OS CSPRNG.
///
/// The packaging tool generates the same kind of seed and signs with the same
/// standard library; this trial only needs the signing half, so no private
/// seed is written to disk, printed, or compiled in.
fn ephemeral_signing_key() -> SigningKey {
    let mut seed = [0_u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}

/// The raw detached artifact signature in the tool's standard-base64 form.
fn sign_artifact(key: &SigningKey, artifact: &[u8]) -> String {
    STANDARD.encode(key.sign(artifact).to_bytes())
}

/// Sign the exact payload bytes into the tool's JSON envelope format.
///
/// The signed message is [`CATALOG_SIGNING_CONTEXT`] followed by the payload
/// bytes, and the envelope carries those exact bytes, so the verifier sees
/// what a package owner would publish.
fn sign_catalog(key: &SigningKey, payload: &CatalogPayload) -> Vec<u8> {
    let payload_bytes =
        serde_json::to_vec_pretty(payload).expect("serialize the trial catalog payload");
    let mut message = Vec::with_capacity(CATALOG_SIGNING_CONTEXT.len() + payload_bytes.len());
    message.extend_from_slice(CATALOG_SIGNING_CONTEXT);
    message.extend_from_slice(&payload_bytes);
    let signature = key.sign(&message).to_bytes();

    let envelope = serde_json::json!({
        "schema": ENVELOPE_SCHEMA,
        "payload": STANDARD.encode(&payload_bytes),
        "signature": STANDARD.encode(signature),
    });
    let mut envelope_bytes =
        serde_json::to_vec_pretty(&envelope).expect("serialize the signed trial envelope");
    envelope_bytes.push(b'\n');
    envelope_bytes
}

fn tamper_catalog_signature(envelope: &[u8]) -> Vec<u8> {
    let mut value: serde_json::Value =
        serde_json::from_slice(envelope).expect("the signed trial envelope is JSON");
    let signature = value["signature"]
        .as_str()
        .expect("the signed trial envelope has a signature");
    let mut bytes = STANDARD
        .decode(signature.as_bytes())
        .expect("the envelope signature is standard base64");
    bytes[0] ^= 0xff;
    value["signature"] = serde_json::Value::String(STANDARD.encode(bytes));
    serde_json::to_vec(&value).expect("serialize the tampered trial envelope")
}

#[test]
fn manual_check_records_replay_state_and_only_the_confirmed_download_verifies() {
    let trial = SignedTrial::new();
    let config = trial.config();
    let target = trial.target();
    let store = trial.store();

    // The ephemeral trial key is minted at runtime in this process; it is never
    // compiled in as the build's production key.
    assert_ne!(
        PRODUCTION_UPDATE_PUBLIC_KEY,
        Some(trial.public_key.as_str())
    );

    // A manual check verifies the signed catalog, records the accepted
    // identity, and requests no artifact.
    let check = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        installed(),
        &store,
    )
    .expect("the manual check completes");
    let CheckStatus::Available(plan) = check else {
        panic!("expected an available trial update, got {check:?}");
    };
    assert_eq!(plan.version(), &release_version());
    assert_eq!(plan.generation(), 2);
    assert_eq!(trial.requests(), vec![catalog_request()]);

    let accepted = trial.acceptance();
    assert_eq!(
        store
            .load()
            .expect("load the trial state")
            .expect("the manual check records an accepted manifest")
            .last_accepted(),
        accepted
    );
    let recorded_state = fs::read(store.path()).expect("read the recorded trial state");

    // Simulate the application restarting between the manual check and the
    // user's confirmation: a new store and a new transport read the record,
    // and only now is the artifact requested.
    let store = trial.store();
    let outcome = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        installed(),
        &store,
    )
    .expect("the confirmed download completes");
    match &outcome {
        CheckOutcome::ArtifactReady { plan, bytes } => {
            assert_eq!(plan.version(), &release_version());
            assert_eq!(bytes, &trial.artifact);
        }
        other => panic!("expected the confirmed download to verify, got {other:?}"),
    }
    assert_eq!(
        trial.requests(),
        vec![
            catalog_request(),
            catalog_request(),
            trial.artifact_request()
        ],
        "only the confirmed download may fetch the artifact, and it re-verifies the catalog first"
    );

    // The guarded handoff is built from the real verifier's outcome and carries
    // the exact tested bytes and plan.
    let handoff = VerifiedUpdate::from_outcome(outcome, &trial.key)
        .expect("the verified outcome is a handoff");
    let HandoffOutcome::Verified(update) = handoff else {
        panic!("expected a verified trial update, got {handoff:?}");
    };
    assert_eq!(update.version(), &release_version());
    assert_eq!(update.generation(), 2);
    assert_eq!(update.bytes(), trial.artifact.as_slice());
    assert_eq!(update.plan().artifact().path, trial.artifact_path);
    assert_eq!(
        update.plan().artifact().sha256,
        Sha256Digest::of(&trial.artifact)
    );

    // The download neither lowers nor rewrites the accepted identity.
    assert_eq!(
        fs::read(store.path()).expect("read the recorded trial state"),
        recorded_state
    );
    assert_eq!(
        trial
            .store()
            .load()
            .expect("load the trial state")
            .expect("the accepted manifest survives the download")
            .last_accepted(),
        accepted
    );

    // The installed release is current: no artifact request and no downgrade.
    trial.clear_requests();
    let current = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        release_version(),
        &trial.store(),
    )
    .expect("the current-version check completes");
    assert!(
        matches!(current, CheckStatus::UpToDate),
        "expected the installed release to be current, got {current:?}"
    );
    assert_eq!(trial.requests(), vec![catalog_request()]);

    // An exact replay of the accepted manifest is idempotent.
    trial.clear_requests();
    let replay = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        installed(),
        &trial.store(),
    )
    .expect("the exact replay completes");
    assert!(
        matches!(replay, CheckStatus::Available(_)),
        "expected the exact replay to stay available, got {replay:?}"
    );
    assert_eq!(trial.requests(), vec![catalog_request()]);
    assert_eq!(
        fs::read(store.path()).expect("read the recorded trial state"),
        recorded_state
    );

    // An older generation is refused before any artifact request and never
    // lowers the record, even after an application rollback to 0.1.0.
    trial.set_catalog(&trial.stale_envelope);
    trial.clear_requests();
    let error = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        installed(),
        &trial.store(),
    )
    .expect_err("the stale catalog must be rejected");
    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::Replay {
                generation: 1,
                last_accepted: 2
            })
        ),
        "{error:?}"
    );
    assert_eq!(trial.requests(), vec![catalog_request()]);
    assert_eq!(
        fs::read(store.path()).expect("read the recorded trial state"),
        recorded_state
    );

    // A different valid manifest under the accepted generation is a conflict.
    trial.set_catalog(&trial.conflict_envelope);
    trial.clear_requests();
    let error = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        installed(),
        &trial.store(),
    )
    .expect_err("the conflicting catalog must be rejected");
    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ReplayConflict { generation: 2 })
        ),
        "{error:?}"
    );
    assert_eq!(trial.requests(), vec![catalog_request()]);
    assert_eq!(
        fs::read(store.path()).expect("read the recorded trial state"),
        recorded_state
    );
}

#[test]
fn verified_download_stages_exact_bytes_and_the_catalog_record_survives_rollback() {
    let trial = SignedTrial::new();
    let config = trial.config();
    let target = trial.target();
    let store = trial.store();
    let staging_root = trial.dir.join("install-trial");

    // This trial build still ships no production trust.
    assert!(PRODUCTION_UPDATE_PUBLIC_KEY.is_none());

    // The manual check records the accepted manifest and requests no artifact.
    let check = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        installed(),
        &store,
    )
    .expect("the manual check completes");
    let CheckStatus::Available(plan) = check else {
        panic!("expected an available trial update, got {check:?}");
    };
    assert_eq!(plan.version(), &release_version());
    assert_eq!(plan.generation(), 2);
    assert_eq!(trial.requests(), vec![catalog_request()]);
    assert!(
        !staging_root.exists(),
        "a check must not create an install-trial root or stage anything"
    );

    // Only the explicit confirmed download requests and verifies the artifact.
    let outcome = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        installed(),
        &store,
    )
    .expect("the confirmed download completes");
    let handoff = VerifiedUpdate::from_outcome(outcome, &trial.key)
        .expect("the verified outcome is a handoff");
    let HandoffOutcome::Verified(update) = handoff else {
        panic!("expected a verified trial update, got {handoff:?}");
    };
    assert_eq!(update.bytes(), trial.artifact.as_slice());
    assert_eq!(
        trial.requests(),
        vec![
            catalog_request(),
            catalog_request(),
            trial.artifact_request()
        ]
    );
    assert!(
        !staging_root.exists(),
        "the download verifies bytes but must not stage them by itself"
    );

    // The guarded handoff is the only input the install-trial seam accepts.
    let mut install = InstallTrial::create(&staging_root).expect("create the staging root");
    let StageOutcome::Staged(staged) = install.stage(&update).expect("stage the verified update")
    else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert!(!staged.already_staged);
    assert_eq!(staged.version, release_version());
    assert_eq!(staged.generation, 2);
    assert_eq!(staged.file_name, ARTIFACT_FILE);
    assert_eq!(staged.size, trial.artifact.len() as u64);
    assert_eq!(staged.sha256, Sha256Digest::of(&trial.artifact));
    assert_eq!(
        fs::read(&staged.payload_path).expect("read the staged payload"),
        trial.artifact,
        "staging must write the exact verified artifact bytes"
    );
    assert_eq!(install.state().active, None);
    assert_eq!(
        install
            .state()
            .pending
            .as_ref()
            .expect("the update is pending")
            .version,
        release_version()
    );

    let accepted = store
        .load()
        .expect("load the trial state")
        .expect("the manifest is accepted")
        .last_accepted();
    assert_eq!(accepted.generation, 2);

    // A synthetic failed startup rolls the install back without touching the
    // catalog acceptance record, so a later catalog cannot be older than 2.
    let rollback = install
        .rollback_failed_startup()
        .expect("a failed startup may be rolled back");
    assert_eq!(rollback.restored, None);
    assert_eq!(rollback.cleared_pending.version, release_version());
    assert_eq!(install.state().pending, None);
    assert_eq!(
        store
            .load()
            .expect("load the trial state")
            .expect("the acceptance record survives a rollback")
            .last_accepted(),
        accepted
    );

    // The same verified update can be staged again after the failure.
    let StageOutcome::Staged(retried) = install.stage(&update).expect("retry the verified update")
    else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert_eq!(retried.version, staged.version);
    assert_eq!(retried.sha256, staged.sha256);
    assert_eq!(
        fs::read(&retried.payload_path).expect("read the retried payload"),
        trial.artifact
    );
}

#[test]
#[ignore = "opt-in macOS ARM64 disposable real-DMG trial; see README"]
fn signed_real_dmg_trial_stages_a_verified_update_for_the_installer() {
    let Some(inputs) = real_dmg_trial_config() else {
        return;
    };

    let metadata = fs::symlink_metadata(&inputs.dmg).expect("inspect the DMG input");
    let size = metadata.len();
    assert!(size > 0, "the DMG input is empty");
    assert!(
        size <= TRIAL_MAX_IN_MEMORY_BYTES,
        "the DMG input exceeds the trial in-memory budget"
    );
    let bytes = fs::read(&inputs.dmg).expect("read the approved DMG input");
    assert_eq!(
        bytes.len() as u64,
        size,
        "the DMG input changed while reading"
    );
    let file_name = inputs
        .dmg
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the DMG file name is UTF-8");
    assert!(
        is_safe_trial_file_name(file_name),
        "the DMG file name is not a safe immutable artifact name: {file_name:?}"
    );
    let sha256 = Sha256Digest::of(&bytes);
    if let Some(approved) = inputs.source_sha256 {
        assert_eq!(
            sha256, approved,
            "the DMG input does not match the pinned historical #63 digest"
        );
    }
    let expected = inputs.expected.to_string();

    // The ephemeral loopback key is minted in process. This build still ships
    // no production trust, so production updates remain disabled.
    assert!(PRODUCTION_UPDATE_PUBLIC_KEY.is_none());
    let trial = SignedTrial::with_artifact(bytes.clone(), &expected, file_name);
    let config = trial.config();
    let target = trial.target();
    let store = trial.store();
    let staging_root = inputs.workspace.join("staged-trial");
    assert!(
        !staging_root.exists(),
        "the disposable workspace must not already contain a staging root: {staging_root:?}"
    );

    // Step 1: the manual check records the accepted manifest and fetches no
    // artifact. It must not create or stage anything.
    let check = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        inputs.installed.clone(),
        &store,
    )
    .expect("the manual signed check completes");
    let CheckStatus::Available(plan) = check else {
        panic!("expected the real DMG release to be available, got {check:?}");
    };
    assert_eq!(plan.version(), &inputs.expected);
    assert_eq!(trial.requests(), vec![catalog_request()]);
    assert!(!staging_root.exists(), "a check must not stage anything");

    // Step 2: only the explicit confirmed download requests and verifies the
    // artifact. The bytes still do not become an installable file yet.
    let outcome = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        inputs.installed.clone(),
        &store,
    )
    .expect("the confirmed signed download completes");
    let handoff = VerifiedUpdate::from_outcome(outcome, &trial.key)
        .expect("the verified outcome is a handoff");
    let HandoffOutcome::Verified(update) = handoff else {
        panic!("expected the signed DMG to verify, got {handoff:?}");
    };
    assert_eq!(update.version(), &inputs.expected);
    assert_eq!(update.bytes(), bytes.as_slice());
    assert_eq!(
        trial.requests(),
        vec![
            catalog_request(),
            catalog_request(),
            trial.artifact_request()
        ]
    );
    assert!(
        !staging_root.exists(),
        "a verified download must not stage before the caller asks"
    );

    // Step 3: the guarded VerifiedUpdate is staged into the disposable root.
    let mut install = InstallTrial::create(&staging_root).expect("create the staging root");
    let StageOutcome::Staged(staged) = install.stage(&update).expect("stage the signed DMG") else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert_eq!(staged.version, inputs.expected);
    assert_eq!(staged.generation, 2);
    assert_eq!(staged.file_name, file_name);
    assert_eq!(staged.size, size);
    assert_eq!(staged.sha256, sha256);
    assert_eq!(
        fs::read(&staged.payload_path).expect("read the staged DMG"),
        bytes,
        "the staged DMG must be byte-for-byte the approved input"
    );

    let accepted = store
        .load()
        .expect("load the durable catalog state")
        .expect("the real signed catalog is accepted")
        .last_accepted();
    assert_eq!(accepted.generation, 2);
    assert_eq!(
        accepted.payload_sha256,
        trial.acceptance().payload_sha256,
        "the accepted manifest is the signed loopback catalog"
    );

    // Step 4: a synthetic failed startup must not lower or clear the accepted
    // catalog generation; the same verified DMG can then be staged again.
    install
        .rollback_failed_startup()
        .expect("a failed startup may be rolled back");
    assert_eq!(install.state().pending, None);
    assert_eq!(
        store
            .load()
            .expect("load the durable catalog state")
            .expect("the catalog record survives the rollback")
            .last_accepted(),
        accepted
    );

    let StageOutcome::Staged(ready) = install.stage(&update).expect("restage the signed DMG")
    else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert_eq!(ready.version, inputs.expected);
    assert_eq!(ready.sha256, sha256);
    assert_eq!(
        fs::read(&ready.payload_path).expect("read the restaged DMG"),
        bytes
    );

    // The helper handoff carries only staging evidence: no installer ran, no
    // PID exists yet, and no host or user data was written.
    let report = serde_json::json!({
        "schema": "alloto-macos-signed-trial/v1",
        "status": "ready",
        "source": "signed-loopback-real-dmg",
        "version": ready.version.to_string(),
        "expected_version": ready.version.to_string(),
        "generation": ready.generation,
        "file_name": ready.file_name,
        "staged_dmg": ready.payload_path.display().to_string(),
        "staged_sha256": ready.sha256.to_hex(),
        "staged_size": ready.size,
        "workspace": inputs.workspace.display().to_string(),
        "trial_root": staging_root.display().to_string(),
        "installed_version": inputs.installed.to_string(),
        "catalog_payload_sha256": accepted.payload_sha256.to_hex(),
        "source_sha256": sha256.to_hex(),
        "source_sha256_pinned": inputs.source_sha256.is_some(),
        "payload_reverified": true,
        "installer_executed": false,
        "host_data_written": false
    });
    let report_path = inputs.workspace.join(REAL_DMG_REPORT_FILE);
    write_trial_report(&report_path, &report);
    println!(
        "{REAL_DMG_JSON_PREFIX}{}",
        serde_json::to_string(&report).expect("serialize the ready report")
    );
}

#[test]
fn invalid_missing_and_offline_results_stay_distinct_and_keep_the_accepted_manifest() {
    let mut trial = SignedTrial::new();
    let config = trial.config();
    let target = trial.target();
    let store = trial.store();

    // A tampered catalog signature is terminal before a record or an artifact.
    trial.set_catalog(&trial.tampered_envelope);
    let error = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        installed(),
        &store,
    )
    .expect_err("a tampered catalog signature must be rejected");
    assert!(
        matches!(error, CheckError::Verify(VerifyError::SignatureInvalid)),
        "{error:?}"
    );
    assert_eq!(trial.requests(), vec![catalog_request()]);
    assert!(
        store.load().expect("load the trial state").is_none(),
        "a rejected catalog must not be recorded"
    );

    // Both trusted hosts returning 404 is an unavailable artifact, distinct
    // from "current" and from an offline error. The signed catalog is accepted
    // first and the non-installable handoff keeps the selected plan only.
    trial.set_catalog(&trial.envelope);
    trial.set_artifact_reply(ArtifactReply::Missing);
    trial.clear_requests();
    let outcome = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        installed(),
        &store,
    )
    .expect("both hosts missing the artifact is a completed check");
    let CheckOutcome::ArtifactUnavailable { plan } = &outcome else {
        panic!("expected an unavailable artifact, got {outcome:?}");
    };
    assert_eq!(plan.version(), &release_version());
    assert_eq!(
        trial.requests(),
        vec![
            catalog_request(),
            trial.artifact_request(),
            trial.mirror_request()
        ]
    );
    let handoff = VerifiedUpdate::from_outcome(outcome, &trial.key)
        .expect("the missing artifact is a handoff");
    let HandoffOutcome::ArtifactUnavailable { plan } = handoff else {
        panic!("expected an unavailable handoff, got {handoff:?}");
    };
    assert_eq!(plan.version(), &release_version());

    let accepted = trial.acceptance();
    let recorded = store
        .load()
        .expect("load the trial state")
        .expect("the signed catalog is accepted before the missing artifact");
    assert_eq!(recorded.last_accepted(), accepted);
    let recorded_state = fs::read(store.path()).expect("read the recorded trial state");

    // A tampered artifact fails the digest check, is not retried on the mirror,
    // and leaves the accepted manifest and the installed version alone.
    trial.set_artifact_reply(ArtifactReply::Tampered);
    trial.clear_requests();
    let error = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        installed(),
        &store,
    )
    .expect_err("a tampered artifact must be rejected");
    assert!(
        matches!(
            error,
            CheckError::Verify(VerifyError::ArtifactDigestMismatch)
        ),
        "{error:?}"
    );
    assert_eq!(
        trial.requests(),
        vec![catalog_request(), trial.artifact_request()],
        "tampering is terminal and must not be retried on the mirror"
    );
    assert_eq!(
        fs::read(store.path()).expect("read the recorded trial state"),
        recorded_state
    );

    // Offline is an error, never "up to date" or "artifact unavailable", and
    // the replay record is unchanged.
    trial.stop_origins();
    let error = check_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        target,
        installed(),
        &trial.store(),
    )
    .expect_err("an unreachable host must be an error");
    assert!(
        matches!(error, CheckError::Download(DownloadError::Transport(_))),
        "{error:?}"
    );
    assert_eq!(
        fs::read(store.path()).expect("read the recorded trial state"),
        recorded_state
    );
}
