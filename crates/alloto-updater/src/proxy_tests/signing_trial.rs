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
/// Positive GitHub-hosted runner markers. Every one must agree before a hosted
/// run is accepted; a local shell cannot opt in by setting a single variable.
const GITHUB_ACTIONS_ENV: &str = "GITHUB_ACTIONS";
const RUNNER_ENVIRONMENT_ENV: &str = "RUNNER_ENVIRONMENT";
const RUNNER_OS_ENV: &str = "RUNNER_OS";
const RUNNER_ARCH_ENV: &str = "RUNNER_ARCH";
const GITHUB_REPOSITORY_ENV: &str = "GITHUB_REPOSITORY";
const HOSTED_REPOSITORY: &str = "alloto-ai/alloto-desktop";
const REAL_DMG_PATH_ENV: &str = "ALLOTO_SIGNED_TRIAL_DMG";
const REAL_DMG_SOURCE_ENV: &str = "ALLOTO_SIGNED_TRIAL_SOURCE_SHA256";
const REAL_DMG_WORKSPACE_ENV: &str = "ALLOTO_SIGNED_TRIAL_WORKSPACE";
const REAL_DMG_EXPECTED_ENV: &str = "ALLOTO_SIGNED_TRIAL_EXPECTED_VERSION";
const REAL_DMG_INSTALLED_ENV: &str = "ALLOTO_SIGNED_TRIAL_INSTALLED_VERSION";
const REAL_DMG_JSON_PREFIX: &str = "ALLOTO_SIGNED_TRIAL_JSON:";
const REAL_DMG_REPORT_FILE: &str = "signed-trial.json";

/// SHA-256 of the historical #63 macOS ARM64 test DMG. This trial consumes only
/// those exact bytes; a caller-supplied digest is accepted only when it matches
/// this pin, and there is no fallback to an arbitrary local package.
const REAL_DMG_KNOWN_SHA256: &str =
    "535991b14ef4cc9d6517ab0350dff7abea7008b1727a05e46b92d043517776c7";
/// Stable version carried by the known historical #63 test DMG.
const REAL_DMG_KNOWN_VERSION: &str = "0.1.1";

/// Explicit opt-in for the trusted newer-build `.app.tar.gz` trial. It is
/// separate from the historical DMG trial so the existing fixture is unchanged.
const REAL_ARCHIVE_OPT_IN_ENV: &str = "ALLOTO_MACOS_SIGNED_ARCHIVE_TRIAL";
const REAL_ARCHIVE_PATH_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_TRIAL_ARCHIVE";
const REAL_ARCHIVE_SOURCE_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_TRIAL_SOURCE_SHA256";
const REAL_ARCHIVE_SIZE_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_TRIAL_SIZE";
const REAL_ARCHIVE_WORKSPACE_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_TRIAL_WORKSPACE";
const REAL_ARCHIVE_EXPECTED_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_TRIAL_EXPECTED_VERSION";
const REAL_ARCHIVE_INSTALLED_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_TRIAL_INSTALLED_VERSION";
const REAL_ARCHIVE_JSON_PREFIX: &str = "ALLOTO_SIGNED_ARCHIVE_TRIAL_JSON:";
const REAL_ARCHIVE_REPORT_FILE: &str = "signed-archive-trial.json";

/// SHA-256, size, version, and executable identity of the shipped-format
/// `Alloto_0.1.72_aarch64.app.tar.gz` payload produced in isolated scratch from
/// the approved new bundle at `0a8c74bd95e721a84d4cab3c0bef606118d9ece9a831fdbaebe3e32edaf67a5f`
/// with the trusted `COPYFILE_DISABLE=1 /usr/bin/tar -czf - Alloto.app` recipe.
///
/// This is the only archive this trial accepts. The unrelated 0.1.0 archive is
/// not an update and is refused by the file-name, size, digest, and version
/// pins instead of being used as a stand-in. No published artifact is claimed.
const REAL_ARCHIVE_KNOWN_SHA256: &str =
    "3e0236dfda0d93f9c7ac2ca397768eac278a4517fec228db14f9905ae1de9009";
const REAL_ARCHIVE_KNOWN_SIZE: u64 = 6_401_259;
const REAL_ARCHIVE_KNOWN_VERSION: &str = "0.1.72";
const REAL_ARCHIVE_KNOWN_FILE: &str = "Alloto_0.1.72_aarch64.app.tar.gz";
const REAL_ARCHIVE_KNOWN_EXECUTABLE_SHA256: &str =
    "2b0b5f3db0c5b23506bfcb404a8946080231966ca8423d970c05e1b33e5d938d";
const REAL_ARCHIVE_KNOWN_SOURCE_COMMIT: &str =
    "0a8c74bd95e721a84d4cab3c0bef606118d9ece9a831fdbaebe3e32edaf67a5f";
const REAL_ARCHIVE_DEFAULT_INSTALLED: &str = "0.1.64";

/// Explicit opt-in for the workflow-facts archive staging trial. It is separate
/// from the historical archive pin so #85's trusted fixture and this
/// archive-only hosted input cannot silently substitute for each other.
const REAL_ARCHIVE_FACTS_OPT_IN_ENV: &str = "ALLOTO_MACOS_SIGNED_ARCHIVE_FACTS_TRIAL";
const REAL_ARCHIVE_FACTS_PATH_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_FACTS_PATH";
const REAL_ARCHIVE_FACTS_SHA256_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_FACTS_SHA256";
const REAL_ARCHIVE_FACTS_SIZE_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_FACTS_SIZE";
const REAL_ARCHIVE_FACTS_WORKSPACE_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_FACTS_WORKSPACE";
const REAL_ARCHIVE_FACTS_VERSION_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_FACTS_VERSION";
const REAL_ARCHIVE_FACTS_INSTALLED_ENV: &str = "ALLOTO_SIGNED_ARCHIVE_FACTS_INSTALLED_VERSION";
const REAL_ARCHIVE_FACTS_JSON_PREFIX: &str = "ALLOTO_SIGNED_ARCHIVE_FACTS_TRIAL_JSON:";
const REAL_ARCHIVE_FACTS_REPORT_FILE: &str = "signed-archive-facts-trial.json";
const REAL_ARCHIVE_FACTS_RECEIPT_KIND: &str = "alloto-macos-signed-archive-staging/v1";
const REAL_ARCHIVE_FACTS_RECEIPT_SOURCE: &str = "signed-loopback-archive-facts";

/// The native Mach-O slice this test process was built for. The historical
/// arm64 catalog and the macOS x86_64 runner use the same wire name as the
/// artifact path (`aarch64` / `x86_64`); no universal or cross-built fixture is
/// accepted by the workflow.
const TRIAL_ARCH: Arch = if cfg!(target_arch = "x86_64") {
    Arch::X86_64
} else {
    Arch::Aarch64
};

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
        Target::new(Os::Macos, TRIAL_ARCH, MACOS_MINIMUM)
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
    source_sha256: Sha256Digest,
    /// The caller-supplied approved scratch parent. It is never modified.
    scratch_parent: PathBuf,
    /// The fresh, private child that receives all staging and the ready report.
    workspace: PathBuf,
    expected: Version,
    installed: Version,
}

/// Approved disposable host for the opt-in real-* trials.
///
/// The historical path is a disposable Tart guest. A GitHub-hosted macOS
/// runner is also accepted, but only when every hosted marker and this
/// repository's identity agree and the Tart marker is absent. ``RUNNER_ARCH``
/// is ``ARM64`` or ``X64``; the caller checks that it agrees with the native
/// test process. A local shell cannot satisfy either branch, and contradictory
/// markers are refused rather than guessed.
fn approved_trial_host(
    tart_ci: Option<&str>,
    github_actions: Option<&str>,
    runner_environment: Option<&str>,
    runner_os: Option<&str>,
    runner_arch: Option<&str>,
    repository: Option<&str>,
) -> Result<&'static str, &'static str> {
    let tart = tart_ci == Some("1");
    let hosted = github_actions == Some("true")
        && runner_environment == Some("github-hosted")
        && runner_os == Some("macOS")
        && matches!(runner_arch, Some("ARM64") | Some("X64"))
        && repository == Some(HOSTED_REPOSITORY);
    match (tart, hosted) {
        (true, false) => Ok("disposable Tart guest"),
        (false, true) => Ok("GitHub-hosted macOS runner"),
        (true, true) => Err("refuses ambiguous Tart and GitHub-hosted host markers"),
        (false, false) => Err("requires TART_CI=1 in a disposable Tart guest or positive \
             GitHub-hosted macOS ARM64 or X64 runner markers"),
    }
}

/// Prove the approved disposable host from the current environment.
fn require_approved_trial_host(kind: &str) {
    let runner_arch = env::var(RUNNER_ARCH_ENV).ok();
    match approved_trial_host(
        env::var(TART_GUEST_ENV).ok().as_deref(),
        env::var(GITHUB_ACTIONS_ENV).ok().as_deref(),
        env::var(RUNNER_ENVIRONMENT_ENV).ok().as_deref(),
        env::var(RUNNER_OS_ENV).ok().as_deref(),
        runner_arch.as_deref(),
        env::var(GITHUB_REPOSITORY_ENV).ok().as_deref(),
    ) {
        Ok(host) => {
            if host.starts_with("GitHub-hosted") {
                let expected = match runner_arch.as_deref() {
                    Some("ARM64") => "aarch64",
                    Some("X64") => "x86_64",
                    _ => unreachable!("the hosted marker check requires ARM64 or X64"),
                };
                assert_eq!(
                    std::env::consts::ARCH,
                    expected,
                    "the {kind} signed trial runner marker {runner_arch:?} does not match \
                     this native test process"
                );
            }
        }
        Err(reason) => panic!("the {kind} signed trial {reason}"),
    }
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
    require_approved_trial_host("real-DMG");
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
    let source_sha256 = pinned_source_digest(env::var(REAL_DMG_SOURCE_ENV).ok().as_deref())
        .unwrap_or_else(|reason| panic!("{REAL_DMG_SOURCE_ENV} {reason}"));

    // The caller approves a scratch parent; this test never changes its mode or
    // contents. All writes go to a fresh private child, which is reported back.
    let scratch_parent = require_absolute_plain_directory(
        Path::new(&env::var_os(REAL_DMG_WORKSPACE_ENV).unwrap_or_else(|| {
            panic!("{REAL_DMG_WORKSPACE_ENV} must name an approved scratch parent")
        })),
        "scratch parent",
    );
    require_no_user_data_parent(&scratch_parent);

    let expected = parse_stable_version(
        &env::var(REAL_DMG_EXPECTED_ENV)
            .unwrap_or_else(|_| panic!("{REAL_DMG_EXPECTED_ENV} must name the DMG version")),
        "expected version",
    );
    assert_eq!(
        expected,
        known_real_dmg_version(),
        "the real-DMG trial only accepts the known historical #63 fixture version"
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

    // Only create the actual workspace after every input has validated, so a
    // rejected invocation leaves the approved parent untouched.
    let workspace = create_fresh_private_workspace(&scratch_parent);

    Some(RealDmgTrial {
        dmg,
        source_sha256,
        scratch_parent,
        workspace,
        expected,
        installed,
    })
}

fn known_real_dmg_version() -> Version {
    Version::parse(REAL_DMG_KNOWN_VERSION).expect("valid known real-DMG version")
}

/// Inputs for the explicitly opted-in trial of the pinned trusted newer-build
/// `.app.tar.gz` update payload.
struct RealArchiveTrial {
    archive: PathBuf,
    source_sha256: Sha256Digest,
    source_size: u64,
    scratch_parent: PathBuf,
    workspace: PathBuf,
    expected: Version,
    installed: Version,
}

/// Parse the opt-in archive trial inputs without reading the archive.
///
/// The test is `#[ignore]` and returns `None` unless the explicit archive
/// opt-in marker is set, so an ordinary `cargo test` never reaches this code.
/// An opted-in run on the wrong host shape fails instead of silently skipping.
fn real_archive_trial_config() -> Option<RealArchiveTrial> {
    if env::var_os(REAL_ARCHIVE_OPT_IN_ENV).is_none() {
        eprintln!("{REAL_ARCHIVE_OPT_IN_ENV} is not set; skipping the real-archive signed trial");
        return None;
    }
    require_approved_trial_host("real-archive");
    if std::env::consts::ARCH != "aarch64" {
        panic!("the real-archive signed trial requires an ARM64 host");
    }

    let archive =
        require_absolute_regular_file(
            Path::new(&env::var_os(REAL_ARCHIVE_PATH_ENV).unwrap_or_else(|| {
                panic!("{REAL_ARCHIVE_PATH_ENV} must name the approved archive")
            })),
            "staged .app.tar.gz input",
        );
    let file_name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the archive file name is UTF-8");
    assert_eq!(
        file_name, REAL_ARCHIVE_KNOWN_FILE,
        "the archive trial only accepts the pinned trusted #64/#72 .app.tar.gz"
    );
    let source_sha256 = pinned_archive_digest(env::var(REAL_ARCHIVE_SOURCE_ENV).ok().as_deref())
        .unwrap_or_else(|reason| panic!("{REAL_ARCHIVE_SOURCE_ENV} {reason}"));
    let source_size = pinned_archive_size(env::var(REAL_ARCHIVE_SIZE_ENV).ok().as_deref())
        .unwrap_or_else(|reason| panic!("{REAL_ARCHIVE_SIZE_ENV} {reason}"));

    let scratch_parent = require_absolute_plain_directory(
        Path::new(&env::var_os(REAL_ARCHIVE_WORKSPACE_ENV).unwrap_or_else(|| {
            panic!("{REAL_ARCHIVE_WORKSPACE_ENV} must name an approved scratch parent")
        })),
        "scratch parent",
    );
    require_no_user_data_parent(&scratch_parent);

    let expected = parse_stable_version(
        &env::var(REAL_ARCHIVE_EXPECTED_ENV).unwrap_or_else(|_| {
            panic!("{REAL_ARCHIVE_EXPECTED_ENV} must name the archive version")
        }),
        "expected version",
    );
    assert_eq!(
        expected,
        known_real_archive_version(),
        "the archive trial only accepts the trusted newer #64/#72 build version"
    );
    let installed = env::var(REAL_ARCHIVE_INSTALLED_ENV)
        .map(|value| parse_stable_version(&value, "installed version"))
        .unwrap_or_else(|_| {
            Version::parse(REAL_ARCHIVE_DEFAULT_INSTALLED)
                .expect("valid default installed archive-trial version")
        });
    assert!(
        installed < expected,
        "the archive trial requires installed {installed} to be older than expected {expected}"
    );

    let workspace = create_fresh_private_workspace(&scratch_parent);

    Some(RealArchiveTrial {
        archive,
        source_sha256,
        source_size,
        scratch_parent,
        workspace,
        expected,
        installed,
    })
}

fn known_real_archive_version() -> Version {
    Version::parse(REAL_ARCHIVE_KNOWN_VERSION).expect("valid known real-archive version")
}

/// Inputs for the opt-in trial that stages the archive the trusted workflow
/// selected from its reviewed regular older/newer build pair.
struct RealArchiveFactsTrial {
    archive: PathBuf,
    sha256: Sha256Digest,
    size: u64,
    scratch_parent: PathBuf,
    workspace: PathBuf,
    version: Version,
    installed: Version,
}

fn stable_facts_version(value: &str, label: &'static str) -> Result<Version, &'static str> {
    let parsed = Version::parse(value).map_err(|_| label)?;
    if !parsed.pre.is_empty() || !parsed.build.is_empty() {
        return Err(label);
    }
    Ok(parsed)
}

/// Validate archive facts without reading the archive.
///
/// The trusted workflow computes these facts from the reviewed regular build
/// pair. No test endpoint and no signing trust is implied: the callers still
/// prove the file bytes and the signed-loopback staging path.
fn archive_facts_identity(
    file_name: &str,
    sha256: &str,
    size: &str,
    version: &str,
    installed: &str,
) -> Result<(Version, Sha256Digest, u64, Version), &'static str> {
    if !file_name.ends_with(".app.tar.gz") || !is_safe_trial_file_name(file_name) {
        return Err("must be a safe .app.tar.gz file name");
    }
    let version = stable_facts_version(
        version,
        "the archive version must be a stable SemVer release",
    )?;
    let installed = stable_facts_version(
        installed,
        "the installed version must be a stable SemVer release",
    )?;
    if installed >= version {
        return Err("the installed version must be older than the archive version");
    }
    let sha256 = Sha256Digest::from_hex(sha256)
        .map_err(|_| "the archive digest must be 64 lowercase hexadecimal characters")?;
    let size: u64 = size
        .parse()
        .map_err(|_| "the archive size must be a decimal byte count")?;
    if size == 0 || size > TRIAL_MAX_IN_MEMORY_BYTES {
        return Err("the archive size is outside the trial in-memory bounds");
    }
    Ok((version, sha256, size, installed))
}

/// Parse the opt-in archive-facts inputs without reading the archive.
fn real_archive_facts_config() -> Option<RealArchiveFactsTrial> {
    if env::var_os(REAL_ARCHIVE_FACTS_OPT_IN_ENV).is_none() {
        eprintln!(
            "{REAL_ARCHIVE_FACTS_OPT_IN_ENV} is not set; skipping the archive-facts signed trial"
        );
        return None;
    }
    require_approved_trial_host("real-archive-facts");
    if !matches!(std::env::consts::ARCH, "aarch64" | "x86_64") {
        panic!("the real-archive-facts signed trial requires a native arm64 or x86_64 host");
    }

    let archive = require_absolute_regular_file(
        Path::new(
            &env::var_os(REAL_ARCHIVE_FACTS_PATH_ENV).unwrap_or_else(|| {
                panic!("{REAL_ARCHIVE_FACTS_PATH_ENV} must name the reviewed archive")
            }),
        ),
        "staged .app.tar.gz input",
    );
    let file_name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the archive file name is UTF-8");
    let (version, sha256, size, installed) = archive_facts_identity(
        file_name,
        &env::var(REAL_ARCHIVE_FACTS_SHA256_ENV).unwrap_or_else(|_| {
            panic!("{REAL_ARCHIVE_FACTS_SHA256_ENV} must name the archive digest")
        }),
        &env::var(REAL_ARCHIVE_FACTS_SIZE_ENV)
            .unwrap_or_else(|_| panic!("{REAL_ARCHIVE_FACTS_SIZE_ENV} must name the archive size")),
        &env::var(REAL_ARCHIVE_FACTS_VERSION_ENV).unwrap_or_else(|_| {
            panic!("{REAL_ARCHIVE_FACTS_VERSION_ENV} must name the archive version")
        }),
        &env::var(REAL_ARCHIVE_FACTS_INSTALLED_ENV).unwrap_or_else(|_| {
            panic!("{REAL_ARCHIVE_FACTS_INSTALLED_ENV} must name the installed version")
        }),
    )
    .unwrap_or_else(|reason| panic!("the archive facts input {reason}"));

    let scratch_parent = require_absolute_plain_directory(
        Path::new(
            &env::var_os(REAL_ARCHIVE_FACTS_WORKSPACE_ENV).unwrap_or_else(|| {
                panic!("{REAL_ARCHIVE_FACTS_WORKSPACE_ENV} must name an approved scratch parent")
            }),
        ),
        "scratch parent",
    );
    require_no_user_data_parent(&scratch_parent);

    // Only create the actual workspace after every fact has validated, so a
    // rejected invocation leaves the approved parent untouched.
    let workspace = create_fresh_private_workspace(&scratch_parent);

    Some(RealArchiveFactsTrial {
        archive,
        sha256,
        size,
        scratch_parent,
        workspace,
        version,
        installed,
    })
}

/// Return the pinned trusted archive digest. A supplied digest is validated and
/// must match the known newer-build archive; it is never a substitute identity.
fn pinned_archive_digest(supplied: Option<&str>) -> Result<Sha256Digest, &'static str> {
    let known = Sha256Digest::from_hex(REAL_ARCHIVE_KNOWN_SHA256)
        .expect("the pinned trusted archive digest is valid");
    let Some(value) = supplied else {
        return Ok(known);
    };
    let supplied =
        Sha256Digest::from_hex(value).map_err(|_| "must be 64 lowercase hexadecimal characters")?;
    if supplied != known {
        return Err("does not match the pinned trusted #64/#72 archive digest");
    }
    Ok(known)
}

/// Return the pinned trusted archive size. A supplied size must match exactly.
fn pinned_archive_size(supplied: Option<&str>) -> Result<u64, &'static str> {
    let Some(value) = supplied else {
        return Ok(REAL_ARCHIVE_KNOWN_SIZE);
    };
    let size: u64 = value.parse().map_err(|_| "must be a decimal byte count")?;
    if size != REAL_ARCHIVE_KNOWN_SIZE {
        return Err("does not match the pinned trusted #64/#72 archive size");
    }
    Ok(size)
}

/// Return the pinned real-DMG digest. A supplied digest is validated and must
/// match the known fixture; it is never accepted as a substitute identity.
fn pinned_source_digest(supplied: Option<&str>) -> Result<Sha256Digest, &'static str> {
    let known = Sha256Digest::from_hex(REAL_DMG_KNOWN_SHA256)
        .expect("the pinned historical #63 test DMG digest is valid");
    let Some(value) = supplied else {
        return Ok(known);
    };
    let supplied =
        Sha256Digest::from_hex(value).map_err(|_| "must be 64 lowercase hexadecimal characters")?;
    if supplied != known {
        return Err("does not match the pinned historical #63 test DMG digest");
    }
    Ok(known)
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

/// Validate a caller-owned directory without changing it. In particular, this
/// never chmods (or creates) the caller's path.
fn require_absolute_plain_directory(path: &Path, label: &str) -> PathBuf {
    assert!(
        path.is_absolute(),
        "{label} must be an absolute path: {path:?}"
    );
    let metadata = fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("{label} cannot be inspected: {error}"));
    assert!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "{label} must be an existing plain directory: {path:?}"
    );
    fs::canonicalize(path).unwrap_or_else(|error| panic!("{label} cannot be resolved: {error}"))
}

/// Refuse a scratch parent that is a system root or a protected user-data tree.
/// A disposable child under an ordinary scratch directory is allowed.
fn is_forbidden_user_data_parent(parent: &Path) -> bool {
    // Exact system roots are refused, but ordinary scratch directories below
    // `/Users/<name>` and the system temporary trees are allowed.
    const EXACT: &[&str] = &[
        "/",
        "/Users",
        "/Volumes",
        "/private",
        "/private/tmp",
        "/private/var",
        "/private/var/folders",
        "/tmp",
        "/var",
    ];
    const PREFIX: &[&str] = &[
        "/Applications",
        "/Library",
        "/System",
        "/bin",
        "/etc",
        "/sbin",
        "/usr",
    ];

    if EXACT.iter().any(|root| parent == Path::new(root))
        || PREFIX.iter().any(|root| parent.starts_with(root))
    {
        return true;
    }
    let Some(home) = env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|home| fs::canonicalize(home).ok())
    else {
        return false;
    };
    if parent == home {
        return true;
    }
    [
        "Library",
        "Documents",
        "Desktop",
        "Downloads",
        "Movies",
        "Music",
        "Pictures",
        "Public",
        ".ssh",
        ".config",
        ".claude",
        ".codex",
    ]
    .iter()
    .any(|name| {
        let protected = home.join(name);
        parent == protected || parent.starts_with(&protected)
    })
}

fn require_no_user_data_parent(parent: &Path) {
    assert!(
        !is_forbidden_user_data_parent(parent),
        "the scratch parent must not be a system or user-data tree: {parent:?}"
    );
}

/// Create the actual workspace as a fresh `0700` child of the approved parent.
/// The parent's mode and contents are left untouched, and the child is reported
/// to the installer handoff.
fn create_fresh_private_workspace(parent: &Path) -> PathBuf {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    let nonce = NEXT_TRIAL.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after the Unix epoch")
        .as_nanos();
    let path = parent.join(format!(
        "alloto-signed-trial-{}-{nanos}-{nonce}",
        std::process::id()
    ));
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&path)
        .unwrap_or_else(|error| panic!("the fresh workspace cannot be created: {error}"));
    let path = fs::canonicalize(&path)
        .unwrap_or_else(|error| panic!("the fresh workspace cannot be resolved: {error}"));
    let metadata = fs::symlink_metadata(&path).expect("inspect the fresh workspace");
    assert!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "the fresh workspace must be a plain directory: {path:?}"
    );
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        0o700,
        "the fresh workspace must be owner-only: {path:?}"
    );
    assert!(
        fs::read_dir(&path)
            .expect("read the fresh workspace")
            .next()
            .is_none(),
        "the fresh workspace must start empty: {path:?}"
    );
    path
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

/// Flush the staged payload and its directory before the ready receipt can be
/// published. Staging already syncs, but the handoff must not rely on that
/// alone.
fn sync_staged_payload(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Publish the ready report exactly once, owner-only and flushed.
///
/// The report is first written to a unique dot file and flushed. It then
/// becomes visible at `path` only through an exclusive hard link, so a consumer
/// can never observe a partial report, and a prior report fails instead of
/// being replaced. The parent directory entry is flushed after publication.
fn publish_trial_report(path: &Path, report: &serde_json::Value) -> io::Result<()> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};

    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the signed-trial report path has no parent",
        )
    })?;
    let nonce = NEXT_TRIAL.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".{REAL_DMG_REPORT_FILE}.{}-{nonce}.tmp",
        std::process::id()
    ));
    let mut bytes = serde_json::to_vec_pretty(report).map_err(io::Error::other)?;
    bytes.push(b'\n');

    let written = (|| -> io::Result<()> {
        // Open the directory before publication so no post-publication open can
        // leave a ready report behind on failure.
        let directory = fs::File::open(parent)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);

        // Exclusive publication: an existing ready report (or symlink) wins and
        // this run fails instead of replacing a stale acknowledgement.
        match fs::hard_link(&temporary, path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "a ready report already exists at {}; use a fresh workspace",
                        path.display()
                    ),
                ));
            }
            Err(error) => return Err(error),
        }
        if let Err(error) = directory.sync_all() {
            let _ = fs::remove_file(path);
            return Err(error);
        }
        Ok(())
    })();
    let _ = fs::remove_file(&temporary);
    written
}

fn write_trial_report(path: &Path, report: &serde_json::Value) {
    publish_trial_report(path, report).unwrap_or_else(|error| {
        panic!("cannot publish the signed-trial ready report: {error}");
    });
}

fn artifact_path_in_catalog(version: &str, file_name: &str) -> String {
    format!("v{version}/macos/{}/{file_name}", TRIAL_ARCH.as_str())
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
                arch: TRIAL_ARCH,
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
fn scratch_parent_mode_is_preserved_and_the_workspace_is_a_private_child() {
    use std::os::unix::fs::PermissionsExt as _;

    let parent = TrialDir::new();
    fs::set_permissions(&parent.path, fs::Permissions::from_mode(0o755))
        .expect("make the test parent non-private");
    let before = fs::symlink_metadata(&parent.path)
        .expect("inspect the test parent")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(before, 0o755);

    let child = create_fresh_private_workspace(&parent.path);

    let after = fs::symlink_metadata(&parent.path)
        .expect("reinspect the test parent")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        after, before,
        "the caller-owned scratch parent must never be chmodded"
    );
    assert_eq!(child.parent(), Some(parent.path.as_path()));
    assert_eq!(
        fs::symlink_metadata(&child)
            .expect("inspect the fresh child")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::read_dir(&child).expect("read the fresh child").count(),
        0,
        "the fresh workspace must start empty"
    );
}

#[test]
fn ready_report_is_published_once_without_a_partial_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TrialDir::new();
    let path = dir.join(REAL_DMG_REPORT_FILE);
    let ready = serde_json::json!({
        "schema": "alloto-macos-signed-trial/v1",
        "status": "ready"
    });
    write_trial_report(&path, &ready);

    let metadata = fs::symlink_metadata(&path).expect("inspect the published report");
    assert!(metadata.file_type().is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &fs::read(&path).expect("read the published report")
        )
        .expect("the published report is complete JSON"),
        ready
    );
    let names: Vec<String> = fs::read_dir(&dir.path)
        .expect("read the report directory")
        .map(|entry| {
            entry
                .expect("read a report directory entry")
                .file_name()
                .into_string()
                .expect("the report directory names are UTF-8")
        })
        .collect();
    assert_eq!(names, vec![REAL_DMG_REPORT_FILE.to_owned()]);

    let error = publish_trial_report(&path, &serde_json::json!({"status": "stale"}))
        .expect_err("a second ready report must be refused");
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &fs::read(&path).expect("read the original report")
        )
        .expect("the original report is unchanged"),
        ready
    );
}

#[test]
fn the_real_dmg_source_digest_is_pinned_to_the_known_fixture() {
    let known = Sha256Digest::from_hex(REAL_DMG_KNOWN_SHA256)
        .expect("the pinned #63 fixture digest is valid");
    assert_eq!(pinned_source_digest(None), Ok(known));
    assert_eq!(pinned_source_digest(Some(REAL_DMG_KNOWN_SHA256)), Ok(known));

    let substitute = "0".repeat(64);
    assert!(
        pinned_source_digest(Some(&substitute)).is_err(),
        "a caller-selected digest must never replace the known fixture"
    );
    assert!(pinned_source_digest(Some("not-a-digest")).is_err());
    assert_eq!(known_real_dmg_version(), Version::parse("0.1.1").unwrap());
}

#[test]
fn real_trial_hosts_are_exactly_tart_or_positive_github_hosted() {
    let hosted = |actions: Option<&str>,
                  environment: Option<&str>,
                  os: Option<&str>,
                  arch: Option<&str>,
                  repository: Option<&str>| {
        approved_trial_host(None, actions, environment, os, arch, repository)
    };
    assert_eq!(
        approved_trial_host(Some("1"), None, None, None, None, None),
        Ok("disposable Tart guest")
    );
    assert_eq!(
        hosted(
            Some("true"),
            Some("github-hosted"),
            Some("macOS"),
            Some("ARM64"),
            Some(HOSTED_REPOSITORY),
        ),
        Ok("GitHub-hosted macOS runner")
    );
    assert_eq!(
        hosted(
            Some("true"),
            Some("github-hosted"),
            Some("macOS"),
            Some("X64"),
            Some(HOSTED_REPOSITORY),
        ),
        Ok("GitHub-hosted macOS runner")
    );

    let refusals = [
        (
            "github actions off",
            hosted(
                Some("false"),
                Some("github-hosted"),
                Some("macOS"),
                Some("ARM64"),
                Some(HOSTED_REPOSITORY),
            ),
        ),
        (
            "self-hosted environment",
            hosted(
                Some("true"),
                Some("self-hosted"),
                Some("macOS"),
                Some("ARM64"),
                Some(HOSTED_REPOSITORY),
            ),
        ),
        (
            "wrong operating system",
            hosted(
                Some("true"),
                Some("github-hosted"),
                Some("Linux"),
                Some("ARM64"),
                Some(HOSTED_REPOSITORY),
            ),
        ),
        (
            "wrong architecture",
            hosted(
                Some("true"),
                Some("github-hosted"),
                Some("macOS"),
                Some("POWERPC"),
                Some(HOSTED_REPOSITORY),
            ),
        ),
        (
            "foreign repository",
            hosted(
                Some("true"),
                Some("github-hosted"),
                Some("macOS"),
                Some("ARM64"),
                Some("someone/else"),
            ),
        ),
    ];
    for (label, candidate) in refusals {
        assert!(candidate.is_err(), "must refuse {label}");
    }
    assert!(
        approved_trial_host(
            Some("1"),
            Some("true"),
            Some("github-hosted"),
            Some("macOS"),
            Some("ARM64"),
            Some(HOSTED_REPOSITORY),
        )
        .is_err(),
        "contradictory markers are refused, not guessed"
    );
    assert!(
        approved_trial_host(Some("0"), None, None, None, None, None).is_err(),
        "a non-Tart value of the Tart variable is not a host marker"
    );
}

#[test]
fn scratch_parent_rejects_system_and_user_data_roots_but_allows_scratch() {
    for forbidden in [
        Path::new("/"),
        Path::new("/Users"),
        Path::new("/private/var/folders"),
        Path::new("/Applications/Alloto.app"),
        Path::new("/Library/Application Support"),
        Path::new("/System/Library"),
        Path::new("/usr/local"),
    ] {
        assert!(
            is_forbidden_user_data_parent(forbidden),
            "must refuse a system root: {forbidden:?}"
        );
    }
    for allowed in [
        Path::new("/private/var/folders/ab/T/opencode"),
        Path::new("/tmp/alloto-signed-trial"),
        Path::new("/Users/someone/ci-work"),
    ] {
        assert!(
            !is_forbidden_user_data_parent(allowed),
            "must allow an ordinary scratch directory: {allowed:?}"
        );
    }
    if let Some(home) = env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|home| fs::canonicalize(home).ok())
    {
        assert!(is_forbidden_user_data_parent(&home));
        assert!(is_forbidden_user_data_parent(&home.join("Documents/trial")));
        assert!(is_forbidden_user_data_parent(&home.join(".claude/trial")));
        assert!(!is_forbidden_user_data_parent(&home.join("ci-work/trial")));
    }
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
    assert_eq!(
        sha256, inputs.source_sha256,
        "the DMG input does not match the pinned historical #63 digest"
    );
    let expected = inputs.expected.to_string();

    // The ephemeral loopback key is minted in process. This build still ships
    // no production trust, so production updates remain disabled.
    assert!(PRODUCTION_UPDATE_PUBLIC_KEY.is_none());

    // The test owns a fresh private child of the approved scratch parent. Only
    // that child is written and reported; the caller-owned parent is untouched.
    use std::os::unix::fs::PermissionsExt as _;
    let workspace_mode = fs::symlink_metadata(&inputs.workspace)
        .expect("inspect the fresh workspace")
        .permissions()
        .mode();
    assert_eq!(
        workspace_mode & 0o777,
        0o700,
        "the actual workspace must be owner-only"
    );
    assert_eq!(
        inputs.workspace.parent().map(Path::to_path_buf),
        Some(inputs.scratch_parent.clone()),
        "the actual workspace must be a direct child of the approved parent"
    );
    assert_eq!(
        fs::read_dir(&inputs.workspace)
            .expect("read the fresh workspace")
            .count(),
        0,
        "the actual workspace must start empty"
    );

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
    // The ready receipt is only published after the exact staged bytes and
    // their directory are flushed.
    sync_staged_payload(&ready.payload_path).expect("flush the staged DMG before ready");
    assert_eq!(
        fs::read_dir(&inputs.workspace)
            .expect("read the actual workspace")
            .count(),
        1,
        "before the ready report the fresh workspace holds only the staging root"
    );

    // The helper handoff carries only staging evidence: no installer ran, no
    // PID exists yet, and this test writes only inside the fresh workspace.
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
        "workspace_parent": inputs.scratch_parent.display().to_string(),
        "trial_root": staging_root.display().to_string(),
        "installed_version": inputs.installed.to_string(),
        "catalog_payload_sha256": accepted.payload_sha256.to_hex(),
        "source_sha256": sha256.to_hex(),
        "source_sha256_pinned": true,
        "source_sha256_known": true,
        "production_key_absent": true,
        "user_data_written": false,
        "payload_reverified": true,
        "installer_executed": false,
        "host_data_written": false,
        "trial_exit_required": 0
    });
    let report_path = inputs.workspace.join(REAL_DMG_REPORT_FILE);

    // Release the install handle and the loopback world before the handoff is
    // published, so the consuming helper only sees a ready receipt after every
    // fallible staging step and the test's own cleanup have completed.
    drop(update);
    drop(install);
    drop(trial);

    // Print the machine line first, then publish the report as the final
    // fallible action. A zero test-process exit is therefore the precondition
    // for consuming the ready receipt.
    println!(
        "{REAL_DMG_JSON_PREFIX}{}",
        serde_json::to_string(&report).expect("serialize the ready report")
    );
    write_trial_report(&report_path, &report);
}

#[test]
fn the_real_archive_source_is_pinned_to_the_trusted_newer_build() {
    let known = Sha256Digest::from_hex(REAL_ARCHIVE_KNOWN_SHA256)
        .expect("the pinned trusted archive digest is valid");
    assert_eq!(pinned_archive_digest(None), Ok(known));
    assert_eq!(
        pinned_archive_digest(Some(REAL_ARCHIVE_KNOWN_SHA256)),
        Ok(known)
    );
    assert!(
        pinned_archive_digest(Some(&"0".repeat(64))).is_err(),
        "a caller-selected digest must never replace the trusted archive"
    );
    assert!(pinned_archive_digest(Some("not-a-digest")).is_err());

    assert_eq!(pinned_archive_size(None), Ok(REAL_ARCHIVE_KNOWN_SIZE));
    assert_eq!(
        pinned_archive_size(Some(&REAL_ARCHIVE_KNOWN_SIZE.to_string())),
        Ok(REAL_ARCHIVE_KNOWN_SIZE)
    );
    assert!(pinned_archive_size(Some("1")).is_err());
    assert!(pinned_archive_size(Some("not-a-size")).is_err());

    assert_eq!(
        known_real_archive_version(),
        Version::parse(REAL_ARCHIVE_KNOWN_VERSION).unwrap()
    );
    assert!(
        known_real_archive_version()
            > Version::parse(TRIAL_INSTALLED).expect("valid trial installed version"),
        "the pinned archive must be an update, not the unrelated 0.1.0 archive"
    );
    assert!(REAL_ARCHIVE_KNOWN_FILE.ends_with(".app.tar.gz"));
    assert!(is_safe_trial_file_name(REAL_ARCHIVE_KNOWN_FILE));
}

#[test]
fn archive_facts_input_must_be_a_bounded_distinct_update() {
    let digest = "a".repeat(64);
    let file = "Alloto_0.1.72_aarch64.app.tar.gz";
    let accepted = archive_facts_identity(file, &digest, "6401259", "0.1.72", "0.1.64")
        .expect("a bounded archive and older version are accepted");
    assert_eq!(accepted.0, Version::parse("0.1.72").unwrap());
    assert_eq!(accepted.2, 6_401_259);
    assert_eq!(accepted.3, Version::parse("0.1.64").unwrap());

    for (label, name, sha, size, version, installed) in [
        (
            "suffix",
            "Alloto_0.1.72_aarch64.dmg",
            digest.as_str(),
            "1",
            "0.1.72",
            "0.1.64",
        ),
        (
            "hidden",
            ".Alloto.app.tar.gz",
            digest.as_str(),
            "1",
            "0.1.72",
            "0.1.64",
        ),
        (
            "upper-sha",
            file,
            "A".repeat(64).as_str(),
            "1",
            "0.1.72",
            "0.1.64",
        ),
        ("zero", file, digest.as_str(), "0", "0.1.72", "0.1.64"),
        (
            "oversize",
            file,
            digest.as_str(),
            "134217729",
            "0.1.72",
            "0.1.64",
        ),
        (
            "prerelease",
            file,
            digest.as_str(),
            "1",
            "0.1.72-beta.1",
            "0.1.64",
        ),
        ("equal", file, digest.as_str(), "1", "0.1.72", "0.1.72"),
        ("newer-old", file, digest.as_str(), "1", "0.1.72", "0.2.0"),
    ] {
        assert!(
            archive_facts_identity(name, sha, size, version, installed).is_err(),
            "{label} must be refused"
        );
    }
}

#[test]
#[ignore = "opt-in macOS ARM64 disposable real-.app.tar.gz trial; see README"]
fn signed_real_archive_trial_stages_the_trusted_newer_archive_for_the_installer() {
    let Some(inputs) = real_archive_trial_config() else {
        return;
    };

    let metadata = fs::symlink_metadata(&inputs.archive).expect("inspect the archive input");
    let size = metadata.len();
    assert!(size > 0, "the archive input is empty");
    assert_eq!(
        size, inputs.source_size,
        "the archive input does not match the pinned trusted #64/#72 size"
    );
    assert!(
        size <= TRIAL_MAX_IN_MEMORY_BYTES,
        "the archive input exceeds the trial in-memory budget"
    );
    let bytes = fs::read(&inputs.archive).expect("read the approved archive input");
    assert_eq!(
        bytes.len() as u64,
        size,
        "the archive input changed while reading"
    );
    let file_name = inputs
        .archive
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the archive file name is UTF-8");
    assert_eq!(file_name, REAL_ARCHIVE_KNOWN_FILE);
    assert!(
        is_safe_trial_file_name(file_name),
        "the archive file name is not a safe immutable artifact name: {file_name:?}"
    );
    let sha256 = Sha256Digest::of(&bytes);
    assert_eq!(
        sha256, inputs.source_sha256,
        "the archive input does not match the pinned trusted #64/#72 digest"
    );
    let expected = inputs.expected.to_string();

    // This build still ships no production trust, so production updates remain
    // disabled. The loopback key is minted only in this process.
    assert!(PRODUCTION_UPDATE_PUBLIC_KEY.is_none());

    use std::os::unix::fs::PermissionsExt as _;
    let workspace_mode = fs::symlink_metadata(&inputs.workspace)
        .expect("inspect the fresh workspace")
        .permissions()
        .mode();
    assert_eq!(
        workspace_mode & 0o777,
        0o700,
        "the actual workspace must be owner-only"
    );
    assert_eq!(
        inputs.workspace.parent().map(Path::to_path_buf),
        Some(inputs.scratch_parent.clone()),
        "the actual workspace must be a direct child of the approved parent"
    );
    assert_eq!(
        fs::read_dir(&inputs.workspace)
            .expect("read the fresh workspace")
            .count(),
        0,
        "the actual workspace must start empty"
    );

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
        panic!("expected the trusted archive release to be available, got {check:?}");
    };
    assert_eq!(plan.version(), &inputs.expected);
    assert_eq!(trial.requests(), vec![catalog_request()]);
    assert!(!staging_root.exists(), "a check must not stage anything");

    // Step 2: only the explicit confirmed download requests and verifies the
    // archive. The bytes still do not become an installable file yet.
    let outcome = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        inputs.installed.clone(),
        &store,
    )
    .expect("the confirmed signed archive download completes");
    let handoff = VerifiedUpdate::from_outcome(outcome, &trial.key)
        .expect("the verified outcome is a handoff");
    let HandoffOutcome::Verified(update) = handoff else {
        panic!("expected the trusted archive to verify, got {handoff:?}");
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
    let StageOutcome::Staged(staged) = install.stage(&update).expect("stage the trusted archive")
    else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert_eq!(staged.version, inputs.expected);
    assert_eq!(staged.generation, 2);
    assert_eq!(staged.file_name, file_name);
    assert_eq!(staged.size, size);
    assert_eq!(staged.sha256, sha256);
    assert_eq!(
        fs::read(&staged.payload_path).expect("read the staged archive"),
        bytes,
        "the staged archive must be byte-for-byte the approved input"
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
    let recorded_state = fs::read(store.path()).expect("read the recorded catalog state");

    // Step 4: an explicit synthetic pending-state rollback must not lower or
    // clear the accepted catalog generation, and the exact catalog record must
    // survive it. This does not claim a native app startup, failure, or
    // restoration. The same verified archive can then be staged again.
    install
        .rollback_failed_startup()
        .expect("a synthetic pending state may be rolled back");
    assert_eq!(install.state().pending, None);
    assert_eq!(
        fs::read(store.path()).expect("read the recorded catalog state"),
        recorded_state,
        "the synthetic rollback must not rewrite the accepted catalog record"
    );
    assert_eq!(
        store
            .load()
            .expect("load the durable catalog state")
            .expect("the catalog record survives the rollback")
            .last_accepted(),
        accepted
    );

    let StageOutcome::Staged(ready) = install.stage(&update).expect("restage the trusted archive")
    else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert_eq!(ready.version, inputs.expected);
    assert_eq!(ready.sha256, sha256);
    assert_eq!(
        fs::read(&ready.payload_path).expect("read the restaged archive"),
        bytes
    );
    sync_staged_payload(&ready.payload_path).expect("flush the staged archive before ready");
    assert_eq!(
        fs::read_dir(&inputs.workspace)
            .expect("read the actual workspace")
            .count(),
        1,
        "before the ready report the fresh workspace holds only the staging root"
    );

    let report = serde_json::json!({
        "schema": "alloto-macos-signed-trial/v1",
        "status": "ready",
        "source": "signed-loopback-real-archive",
        "artifact_kind": "app.tar.gz",
        "archive": file_name,
        "source_commit": REAL_ARCHIVE_KNOWN_SOURCE_COMMIT,
        "version": ready.version.to_string(),
        "expected_version": ready.version.to_string(),
        "generation": ready.generation,
        "file_name": ready.file_name,
        "staged_archive": ready.payload_path.display().to_string(),
        "staged_sha256": ready.sha256.to_hex(),
        "staged_size": ready.size,
        "workspace": inputs.workspace.display().to_string(),
        "workspace_parent": inputs.scratch_parent.display().to_string(),
        "trial_root": staging_root.display().to_string(),
        "installed_version": inputs.installed.to_string(),
        "catalog_payload_sha256": accepted.payload_sha256.to_hex(),
        "source_sha256": sha256.to_hex(),
        "source_size": size,
        "source_sha256_pinned": true,
        "source_size_pinned": true,
        "source_version_pinned": true,
        // The archive digest/size are proven here; this executable identity is
        // the trusted-build pin checked by the archive validator on the bundle.
        "pinned_app_executable_sha256": REAL_ARCHIVE_KNOWN_EXECUTABLE_SHA256,
        "production_key_absent": true,
        "user_data_written": false,
        "payload_reverified": true,
        "catalog_acceptance_unchanged_after_synthetic_pending_rollback": true,
        "installer_executed": false,
        "host_data_written": false,
        "trial_exit_required": 0
    });
    let report_path = inputs.workspace.join(REAL_ARCHIVE_REPORT_FILE);

    drop(update);
    drop(install);
    drop(trial);

    println!(
        "{REAL_ARCHIVE_JSON_PREFIX}{}",
        serde_json::to_string(&report).expect("serialize the ready report")
    );
    write_trial_report(&report_path, &report);
}

#[test]
#[ignore = "opt-in macOS native arm64/x86_64 workflow-facts .app.tar.gz staging trial; see README"]
fn signed_archive_facts_trial_stages_the_workflow_facts_for_the_installer() {
    let Some(inputs) = real_archive_facts_config() else {
        return;
    };

    let metadata = fs::symlink_metadata(&inputs.archive).expect("inspect the archive input");
    assert_eq!(
        metadata.len(),
        inputs.size,
        "the archive input does not match the trusted workflow size"
    );
    let bytes = fs::read(&inputs.archive).expect("read the reviewed archive input");
    assert_eq!(
        bytes.len() as u64,
        inputs.size,
        "the archive input changed while reading"
    );
    let file_name = inputs
        .archive
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the archive file name is UTF-8");
    let sha256 = Sha256Digest::of(&bytes);
    assert_eq!(
        sha256, inputs.sha256,
        "the archive input does not match the trusted workflow digest"
    );
    let expected = inputs.version.to_string();

    // This build ships no production trust; the loopback key is transient and
    // minted only in this process.
    assert!(PRODUCTION_UPDATE_PUBLIC_KEY.is_none());
    assert_eq!(
        fs::read_dir(&inputs.workspace)
            .expect("read the fresh workspace")
            .count(),
        0,
        "the actual workspace must start empty"
    );

    let trial = SignedTrial::with_artifact(bytes.clone(), &expected, file_name);
    let config = trial.config();
    let target = trial.target();
    let store = trial.store();
    let staging_root = inputs.workspace.join("staged-trial");
    assert!(
        !staging_root.exists(),
        "the disposable workspace must not already contain a staging root: {staging_root:?}"
    );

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
        panic!("expected the workflow archive release to be available, got {check:?}");
    };
    assert_eq!(plan.version(), &inputs.version);
    assert!(!staging_root.exists(), "a check must not stage anything");

    let outcome = check_and_download_update_persisted(
        &trial.transport(),
        &config,
        &trial.key,
        &trial.sources,
        target,
        inputs.installed.clone(),
        &store,
    )
    .expect("the confirmed signed archive download completes");
    let handoff = VerifiedUpdate::from_outcome(outcome, &trial.key)
        .expect("the verified outcome is a handoff");
    let HandoffOutcome::Verified(update) = handoff else {
        panic!("expected the workflow archive to verify, got {handoff:?}");
    };
    assert_eq!(update.version(), &inputs.version);
    assert_eq!(update.bytes(), bytes.as_slice());
    assert!(
        !staging_root.exists(),
        "a verified download must not stage before the caller asks"
    );

    let mut install = InstallTrial::create(&staging_root).expect("create the staging root");
    let StageOutcome::Staged(staged) = install.stage(&update).expect("stage the workflow archive")
    else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert_eq!(staged.version, inputs.version);
    assert_eq!(staged.file_name, file_name);
    assert_eq!(staged.size, inputs.size);
    assert_eq!(staged.sha256, sha256);
    assert_eq!(
        fs::read(&staged.payload_path).expect("read the staged archive"),
        bytes,
        "the staged archive must be byte-for-byte the reviewed input"
    );

    // An explicit synthetic pending-state rollback is separate from any native
    // install or recovery evidence; this test never starts the application.
    install
        .rollback_failed_startup()
        .expect("a synthetic pending state may be rolled back");
    assert_eq!(install.state().pending, None);

    let StageOutcome::Staged(ready) = install
        .stage(&update)
        .expect("restage the workflow archive")
    else {
        panic!("macOS staging must return a transaction-capable outcome");
    };
    assert_eq!(ready.version, inputs.version);
    assert_eq!(ready.sha256, sha256);
    assert_eq!(
        fs::read(&ready.payload_path).expect("read the restaged archive"),
        bytes
    );
    sync_staged_payload(&ready.payload_path).expect("flush the staged archive before ready");
    assert_eq!(
        fs::read_dir(&inputs.workspace)
            .expect("read the actual workspace")
            .count(),
        1,
        "before the ready receipt the fresh workspace holds only the staging root"
    );

    let report = serde_json::json!({
        "schema": "alloto-macos-signed-trial/v1",
        "kind": REAL_ARCHIVE_FACTS_RECEIPT_KIND,
        "status": "ready",
        "source": REAL_ARCHIVE_FACTS_RECEIPT_SOURCE,
        "artifact_kind": "app.tar.gz",
        "archive": file_name,
        "version": ready.version.to_string(),
        "expected_version": ready.version.to_string(),
        "generation": ready.generation,
        "file_name": ready.file_name,
        "staged_archive": ready.payload_path.display().to_string(),
        "staged_sha256": ready.sha256.to_hex(),
        "staged_size": ready.size,
        "workspace": inputs.workspace.display().to_string(),
        "workspace_parent": inputs.scratch_parent.display().to_string(),
        "trial_root": staging_root.display().to_string(),
        "installed_version": inputs.installed.to_string(),
        "source_sha256": sha256.to_hex(),
        "source_size": ready.size,
        "source_facts_from_workflow": true,
        "production_key_absent": true,
        "user_data_written": false,
        "payload_reverified": true,
        "catalog_pending_rollback_is_synthetic": true,
        "installer_executed": false,
        "host_data_written": false,
        "trial_exit_required": 0
    });
    let report_path = inputs.workspace.join(REAL_ARCHIVE_FACTS_REPORT_FILE);

    // Release the install handle and the loopback world before the receipt is
    // published, so a consumer only sees ready after every fallible staging
    // step and this test's own cleanup have completed.
    drop(update);
    drop(install);
    drop(trial);

    println!(
        "{REAL_ARCHIVE_FACTS_JSON_PREFIX}{}",
        serde_json::to_string(&report).expect("serialize the ready receipt")
    );
    write_trial_report(&report_path, &report);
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
