//! Signed, loopback-only trial for the manual update check and handoff.
//!
//! This is the integration trial the desktop app's update entry point will
//! rely on. It joins the pieces that until now were only tested separately:
//!
//! * the local `alloto-update-sign` helper mints an ephemeral test key, signs
//!   the exact synthetic artifact bytes, and signs the catalog payload built
//!   from those bytes. The key exists only in a temporary directory and is
//!   never compiled into the binary; this build still reports updates as
//!   unavailable because it ships no production key;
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
//! No installer runs, no release is activated, and no production or test key
//! is requested over the network. The module exists only on macOS because the
//! signing helper's private-key operations are macOS-only.

use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    fs, io,
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use semver::Version;

use super::{CertMaterial, READ_TIMEOUT, Response, parse_head, read_head, write_response};
use crate::{
    Arch, Artifact, CATALOG_SCHEMA, CatalogPayload, CatalogStateStore, CheckError, CheckOutcome,
    CheckStatus, DownloadError, Error as VerifyError, HandoffOutcome, MACOS_MINIMUM, Os,
    PRODUCTION_UPDATE_PUBLIC_KEY, Release, ReleaseSources, ReqwestTransport, Sha256Digest, Target,
    TransportConfig, UpdateKey, VerifiedUpdate, check_and_download_update_persisted,
    check_update_persisted, verify_catalog,
};

const TRIAL_RELEASE: &str = "0.2.0";
const TRIAL_INSTALLED: &str = "0.1.0";
const ARTIFACT_FILE: &str = "Alloto-0.2.0.dmg";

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
/// trial. The private seed lives only in `dir` and is removed on drop.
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
}

impl SignedTrial {
    fn new() -> Self {
        let dir = TrialDir::new();

        let key_path = dir.join("release.key");
        let public_key = keygen(&key_path);
        let key = UpdateKey::from_base64(&public_key)
            .expect("the signing helper printed a valid Ed25519 public key");

        let artifact = b"signed alloto loopback trial artifact bytes".to_vec();
        let artifact_file = dir.join(ARTIFACT_FILE);
        fs::write(&artifact_file, &artifact).expect("write the trial artifact");
        let signature_path = dir.join("Alloto-0.2.0.dmg.sig");
        let signature = sign_artifact(&key_path, &artifact_file, &signature_path);

        let envelope = sign_catalog(
            &key_path,
            &dir,
            "latest.json",
            &catalog_payload(2, TRIAL_RELEASE, ARTIFACT_FILE, &artifact, &signature),
        );
        let stale_envelope = sign_catalog(
            &key_path,
            &dir,
            "stale.json",
            &catalog_payload(1, TRIAL_RELEASE, ARTIFACT_FILE, &artifact, &signature),
        );
        let conflict_envelope = sign_catalog(
            &key_path,
            &dir,
            "conflict.json",
            &catalog_payload(2, "0.2.1", "Alloto-0.2.1.dmg", &artifact, &signature),
        );
        let tampered_envelope = tamper_catalog_signature(&envelope);

        let artifact_path = artifact_path_in_catalog(TRIAL_RELEASE, ARTIFACT_FILE);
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
                "/alloto-labs/alloto-desktop/releases/download/v{TRIAL_RELEASE}/{ARTIFACT_FILE}"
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

fn signing_binary() -> PathBuf {
    let name = format!("alloto-update-sign{}", std::env::consts::EXE_SUFFIX);
    if let Some(path) = env::var_os("CARGO_BIN_EXE_alloto-update-sign") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return path;
        }
    }

    let executable = env::current_exe().expect("current test executable");
    for ancestor in executable.ancestors().skip(1) {
        let candidate = ancestor.join(&name);
        if candidate.is_file() {
            return candidate;
        }
    }

    let candidate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/debug")
        .join(&name);
    assert!(
        candidate.is_file(),
        "the local signing helper is not built at {}; run `cargo test --locked \
         --manifest-path crates/alloto-updater/Cargo.toml` (not `--lib`) so the \
         binary target is built",
        candidate.display()
    );
    candidate
}

fn run_signer(label: &str, args: &[&OsStr]) -> Output {
    // The install-trial second-handle test holds an advisory directory lock;
    // `fork` duplicates it into the child until `exec`. Serialize test-only
    // forks with that test so a transiently inherited lock cannot look like a
    // live second handle. See `install_trial::FORK_SENSITIVE_TEST_LOCK`.
    let _fork_guard = crate::install_trial::FORK_SENSITIVE_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let output = Command::new(signing_binary())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("could not run the signing helper for {label}: {error}"));
    assert!(
        output.status.success(),
        "{label} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn keygen(key: &Path) -> String {
    let output = run_signer(
        "keygen",
        &[
            OsStr::new("keygen"),
            OsStr::new("--private-key-out"),
            key.as_os_str(),
        ],
    );
    String::from_utf8(output.stdout)
        .expect("the public key is UTF-8")
        .trim()
        .to_owned()
}

fn sign_artifact(key: &Path, artifact: &Path, signature: &Path) -> String {
    run_signer(
        "sign-artifact",
        &[
            OsStr::new("sign-artifact"),
            OsStr::new("--key"),
            key.as_os_str(),
            OsStr::new("--artifact"),
            artifact.as_os_str(),
            OsStr::new("--out"),
            signature.as_os_str(),
        ],
    );
    fs::read_to_string(signature)
        .expect("read the detached artifact signature")
        .trim()
        .to_owned()
}

fn sign_catalog(key: &Path, dir: &TrialDir, name: &str, payload: &CatalogPayload) -> Vec<u8> {
    let payload_path = dir.join(&format!("{name}.payload.json"));
    fs::write(
        &payload_path,
        serde_json::to_vec_pretty(payload).expect("serialize the trial catalog payload"),
    )
    .expect("write the trial catalog payload");

    let envelope_path = dir.join(name);
    run_signer(
        "sign-catalog",
        &[
            OsStr::new("sign-catalog"),
            OsStr::new("--key"),
            key.as_os_str(),
            OsStr::new("--payload"),
            payload_path.as_os_str(),
            OsStr::new("--out"),
            envelope_path.as_os_str(),
        ],
    );
    fs::read(&envelope_path).expect("read the signed trial envelope")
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

    // The ephemeral trial key is minted at runtime in the temporary directory;
    // it is never compiled in as the build's production key.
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
