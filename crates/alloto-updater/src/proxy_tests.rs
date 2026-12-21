//! Loopback-only integration test for the real blocking transport's proxy use.
//!
//! The test never contacts a production host:
//!
//! * a parent process mints an ephemeral test CA and leaf certificates with
//!   `rcgen`, starts a plain HTTP `CONNECT` proxy and several `rustls` origins
//!   on `127.0.0.1`, then re-executes this test binary as a child with a
//!   sanitized environment;
//! * the child runs the real [`ReqwestTransport`] against the fixed catalog and
//!   GitHub hosts; the proxy tunnels every `CONNECT` to a loopback origin, so
//!   DNS for the public names is never used. The test-only transport also
//!   installs a deny-all DNS resolver, so even a proxy-selection regression
//!   cannot reach a public address by resolving a fixed hostname;
//! * the first scenarios prove the configured proxy is actually used before
//!   any fixed hostname is requested, so a regression fails closed instead of
//!   falling back to the internet.
//!
//! The child is a separate process because `reqwest` snapshots proxy settings
//! from the process environment when the client is built, and mutating the
//! environment of a multi-threaded test runner is unsound. The parent sets the
//! environment with `Command` instead.
//!
//! Native macOS/Windows proxy discovery is the narrow resolver in
//! `src/proxy.rs`, built on the mature OS backends. The parent injects
//! native-shaped platform values (including separate username/password pairs)
//! into that same resolver through the test-only transport constructor, so the
//! system path, `NO_PROXY`, environment precedence, CGI scoping, invalid-proxy
//! errors, proxy authentication on `CONNECT` only, native bypass semantics, and
//! redirect header isolation are exercised without reading the machine's real
//! settings.

use std::{
    collections::BTreeMap,
    env,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::{
    Arch, HttpRequest, HttpTransport, MACOS_MINIMUM, Os, ReleaseSources, ReqwestTransport, Target,
    TransportConfig, UpdateKey, UpdateTrust, check_and_download_update, fetch_verified_artifact,
    proxy::{PlatformProxySettings, ProxyEndpoint},
    select_update, verify_catalog,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use semver::Version;

const CHILD_ENV: &str = "ALLOTO_PROXY_TEST_CHILD";
const SCENARIO_ENV: &str = "ALLOTO_PROXY_TEST_SCENARIO";
const CA_ENV: &str = "ALLOTO_PROXY_TEST_CA_B64";
const DIRECT_PORT_ENV: &str = "ALLOTO_PROXY_TEST_DIRECT_PORT";
const PROXY_PORT_ENV: &str = "ALLOTO_PROXY_TEST_PROXY_PORT";

/// A reserved `.invalid` name (RFC 2606) that never resolves. Only the local
/// proxy maps it to the direct origin, so a missing proxy fails before any
/// public hostname is touched.
const SYSTEM_HOST: &str = "system-proxy.invalid";

const CHILD_TEST_NAME: &str = "proxy_tests::child_harness";
const SENTINEL: &str = "ALLOTO_PROXY_TEST_CHILD_OK";

const SYNTHETIC_USER: &str = "alloto-proxy-test";
const SYNTHETIC_PASS: &str = "loopback-test-credential";
const LITERAL_USER: &str = "user%2F";
const LITERAL_PASS: &str = "pass%40";
const LITERAL_AUTH: &str = "Basic dXNlciUyRjpwYXNzJTQw";
const SYNTHETIC_HTTP_USER: &str = "alloto-proxy-http";
const SYNTHETIC_HTTP_PASS: &str = "{{SECRET_jcx6v2e4pdlmhwrw76tgosxra}}";

const ENVELOPE: &[u8] = include_bytes!("../fixtures/sample-envelope.json");
const ARTIFACT: &[u8] = include_bytes!("../fixtures/sample-artifact.bin");
const PUBLIC_KEY: &str = include_str!("../fixtures/test-public-key.txt");

const READ_TIMEOUT: Duration = Duration::from_secs(5);
const CHILD_TIMEOUT: Duration = Duration::from_secs(40);

/// Proxy-related variables are removed from the inherited child environment so
/// a developer's real proxy settings and credentials never reach the test.
const INHERITED_ENV_KEYS: &[&str] = &[
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "REQUEST_METHOD",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    ProxyUsed,
    Tunnel,
    Redirect,
    ExplicitRedirect { native_bypass: bool },
    NoProxy,
    SystemProxy,
    SystemNoProxy,
    SystemEnvNoProxy,
    EnvOverSystem,
    AllProxyOverSystem,
    EnvSeparateAuth,
    CgiHttps,
    CgiNative,
    InvalidProxy,
    DirectDenied,
}

impl Scenario {
    fn as_str(self) -> &'static str {
        match self {
            Self::ProxyUsed => "proxy-used",
            Self::Tunnel => "tunnel",
            Self::Redirect => "redirect",
            Self::ExplicitRedirect {
                native_bypass: false,
            } => "explicit-redirect",
            Self::ExplicitRedirect {
                native_bypass: true,
            } => "native-bypass-redirect",
            Self::NoProxy => "no-proxy",
            Self::SystemProxy => "system-proxy",
            Self::SystemNoProxy => "system-no-proxy",
            Self::SystemEnvNoProxy => "system-env-no-proxy",
            Self::EnvOverSystem => "env-over-system",
            Self::AllProxyOverSystem => "all-proxy-over-system",
            Self::EnvSeparateAuth => "env-separate-auth",
            Self::CgiHttps => "cgi-https",
            Self::CgiNative => "cgi-native",
            Self::InvalidProxy => "invalid-proxy",
            Self::DirectDenied => "direct-denied",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "proxy-used" => Some(Self::ProxyUsed),
            "tunnel" => Some(Self::Tunnel),
            "redirect" => Some(Self::Redirect),
            "explicit-redirect" => Some(Self::ExplicitRedirect {
                native_bypass: false,
            }),
            "native-bypass-redirect" => Some(Self::ExplicitRedirect {
                native_bypass: true,
            }),
            "no-proxy" => Some(Self::NoProxy),
            "system-proxy" => Some(Self::SystemProxy),
            "system-no-proxy" => Some(Self::SystemNoProxy),
            "system-env-no-proxy" => Some(Self::SystemEnvNoProxy),
            "env-over-system" => Some(Self::EnvOverSystem),
            "all-proxy-over-system" => Some(Self::AllProxyOverSystem),
            "env-separate-auth" => Some(Self::EnvSeparateAuth),
            "cgi-https" => Some(Self::CgiHttps),
            "cgi-native" => Some(Self::CgiNative),
            "invalid-proxy" => Some(Self::InvalidProxy),
            "direct-denied" => Some(Self::DirectDenied),
            _ => None,
        }
    }

    fn needs_proxy_auth(self) -> bool {
        // ExplicitRedirect checks the recorded header after serving the redirect,
        // so an auth mismatch fails at the byte-for-byte assertion, not at 407.
        matches!(
            self,
            Self::Tunnel
                | Self::Redirect
                | Self::NoProxy
                | Self::SystemProxy
                | Self::SystemNoProxy
                | Self::SystemEnvNoProxy
                | Self::EnvOverSystem
                | Self::AllProxyOverSystem
                | Self::EnvSeparateAuth
                | Self::CgiHttps
                | Self::CgiNative
        )
    }
}

#[derive(Clone, Copy)]
enum OriginRole {
    CatalogAndArtifact,
    NotFound,
    GitHubRedirect,
    Artifact,
    Direct,
}

struct Response {
    status: u16,
    reason: &'static str,
    content_type: Option<&'static str>,
    location: Option<&'static str>,
    body: Vec<u8>,
}

impl Response {
    fn new(status: u16, reason: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type: None,
            location: None,
            body,
        }
    }
}

#[derive(Clone)]
struct ConnectRecord {
    authority: String,
    proxy_authorization: Option<String>,
    /// The response status the loopback proxy actually returned, or `None` if
    /// the client disconnected before a response could be written. The native
    /// harness prints only the authority and this status, never headers.
    response_status: Option<u16>,
}

#[derive(Clone)]
struct OriginRecord {
    host: &'static str,
    path: String,
    headers: Vec<(String, String)>,
}

#[derive(Default)]
struct Records {
    connects: Vec<ConnectRecord>,
    origins: Vec<OriginRecord>,
    first_connect_id: usize,
}

impl Records {
    fn clear(&mut self) {
        // In-flight writes may finish after a clear. Never reuse their IDs.
        self.first_connect_id += self.connects.len();
        self.connects.clear();
        self.origins.clear();
    }
}

struct CertMaterial {
    ca_der: CertificateDer<'static>,
    leaves: BTreeMap<&'static str, (CertificateDer<'static>, Vec<u8>)>,
}

impl CertMaterial {
    fn generate() -> Self {
        let mut ca_params = CertificateParams::new(Vec::new()).expect("empty CA SAN list");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "alloto loopback test CA");
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca_key = KeyPair::generate().expect("generate CA key");
        let ca_der = ca_params
            .self_signed(&ca_key)
            .expect("self-sign CA")
            .der()
            .clone();
        let issuer: Issuer<'static, KeyPair> = Issuer::new(ca_params, ca_key);

        let mut leaves = BTreeMap::new();
        for host in [
            "dl.alloto.ai",
            "github.com",
            "objects.githubusercontent.com",
            "127.0.0.1",
        ] {
            // The loopback origin also answers the reserved system-proxy name
            // so the same listener can prove a simulated native proxy is used.
            let mut names = vec![host.to_string()];
            if host == "127.0.0.1" {
                names.push(SYSTEM_HOST.to_owned());
            }
            let mut params = CertificateParams::new(names).expect("leaf subject alternative name");
            params.distinguished_name.push(DnType::CommonName, host);
            params.use_authority_key_identifier_extension = true;
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth);
            let key = KeyPair::generate().expect("generate leaf key");
            let cert = params
                .signed_by(&key, &issuer)
                .expect("sign leaf certificate");
            leaves.insert(host, (cert.der().clone(), key.serialize_der()));
        }

        Self { ca_der, leaves }
    }

    fn server_config(&self, host: &'static str) -> Arc<ServerConfig> {
        let (cert, key) = self
            .leaves
            .get(host)
            .unwrap_or_else(|| panic!("missing leaf for {host}"));
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone()));
        // reqwest selects the ring provider for this build (there is no
        // aws-lc-rs in the dependency graph), and rustls still marks the ring
        // default provider as deprecated only because it has no post-quantum
        // key exchange. Matching reqwest's own fallback keeps the test server
        // on the exact provider the client will negotiate with.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("safe protocol versions")
            .with_no_client_auth()
            // The ephemeral issuer may not be discoverable by a native chain
            // builder. Sending it makes it a candidate, not a trust anchor.
            .with_single_cert(vec![cert.clone(), self.ca_der.clone()], key)
            .expect("valid server certificate and key");
        Arc::new(config)
    }

    /// The exact leaf certificate the loopback TLS server presents for `host`.
    fn leaf_der(&self, host: &str) -> Option<&CertificateDer<'static>> {
        self.leaves.get(host).map(|(cert, _)| cert)
    }
}

struct World {
    proxy_addr: SocketAddr,
    direct_port: u16,
    dl_addr: SocketAddr,
    records: Arc<Mutex<Records>>,
    stop: Arc<AtomicBool>,
    accept_handles: Vec<JoinHandle<()>>,
    handler_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    expected_auth: String,
}

impl World {
    fn start(scenario: Scenario, material: &CertMaterial) -> io::Result<Self> {
        Self::start_scoped(scenario, material, false)
    }

    /// The native harness changes the host-wide system proxy, so unrelated
    /// runner processes also reach this loopback proxy. Route only the fixture
    /// catalog host there; every other target keeps the proxy's 502 denial and
    /// can never become ambient tunnel evidence.
    fn start_native(scenario: Scenario, material: &CertMaterial) -> io::Result<Self> {
        Self::start_scoped(scenario, material, true)
    }

    fn start_scoped(
        scenario: Scenario,
        material: &CertMaterial,
        fixture_only: bool,
    ) -> io::Result<Self> {
        let dl = TcpListener::bind("127.0.0.1:0")?;
        let gh = TcpListener::bind("127.0.0.1:0")?;
        let obj = TcpListener::bind("127.0.0.1:0")?;
        let direct = TcpListener::bind("127.0.0.1:0")?;
        let proxy = TcpListener::bind("127.0.0.1:0")?;

        let proxy_addr = proxy.local_addr()?;
        let direct_port = direct.local_addr()?.port();
        let dl_addr = dl.local_addr()?;

        let fixture_host = "dl.alloto.ai";
        let mut routes = BTreeMap::from([
            (fixture_host.to_owned(), dl.local_addr()?),
            ("github.com".to_owned(), gh.local_addr()?),
            (
                "objects.githubusercontent.com".to_owned(),
                obj.local_addr()?,
            ),
            ("127.0.0.1".to_owned(), direct.local_addr()?),
            (SYSTEM_HOST.to_owned(), direct.local_addr()?),
        ]);
        if fixture_only {
            routes.retain(|host, _| host == fixture_host);
        }

        let records = Arc::new(Mutex::new(Records::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let handlers = Arc::new(Mutex::new(Vec::new()));
        let expected_auth = match scenario {
            Scenario::ExplicitRedirect { .. } => LITERAL_AUTH.to_owned(),
            _ => format!(
                "Basic {}",
                STANDARD.encode(format!("{SYNTHETIC_USER}:{SYNTHETIC_PASS}"))
            ),
        };

        let dl_role = match scenario {
            Scenario::Redirect | Scenario::ExplicitRedirect { .. } => OriginRole::NotFound,
            _ => OriginRole::CatalogAndArtifact,
        };

        let mut accept_handles = Vec::new();
        for (listener, role, host) in [
            (dl, dl_role, "dl.alloto.ai"),
            (gh, OriginRole::GitHubRedirect, "github.com"),
            (obj, OriginRole::Artifact, "objects.githubusercontent.com"),
            (direct, OriginRole::Direct, "127.0.0.1"),
        ] {
            let config = material.server_config(host);
            accept_handles.push(spawn_origin(
                listener,
                config,
                role,
                host,
                Arc::clone(&records),
                Arc::clone(&stop),
                Arc::clone(&handlers),
            )?);
        }

        accept_handles.push(spawn_proxy(
            proxy,
            routes,
            scenario.needs_proxy_auth(),
            expected_auth.clone(),
            Arc::clone(&records),
            Arc::clone(&stop),
            Arc::clone(&handlers),
        )?);

        Ok(Self {
            proxy_addr,
            direct_port,
            dl_addr,
            records,
            stop,
            accept_handles,
            handler_handles: handlers,
            expected_auth,
        })
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.accept_handles.drain(..) {
            let _ = handle.join();
        }
        let handlers = {
            let mut guard = self.handler_handles.lock().expect("handler list");
            std::mem::take(&mut *guard)
        };
        for handle in handlers {
            let _ = handle.join();
        }
    }

    fn assert_observations(&self, scenario: Scenario) -> Result<(), String> {
        let records = self.records.lock().expect("records");
        for origin in &records.origins {
            for (name, _) in &origin.headers {
                if matches!(
                    name.as_str(),
                    "authorization" | "cookie" | "proxy-authorization"
                ) {
                    return Err(format!(
                        "origin {} received forbidden {name} header",
                        origin.host
                    ));
                }
            }
        }

        match scenario {
            Scenario::ProxyUsed => {
                if records.connects.len() != 1 {
                    return Err(format!(
                        "expected exactly one CONNECT, saw {:?}",
                        records
                            .connects
                            .iter()
                            .map(|c| c.authority.as_str())
                            .collect::<Vec<_>>()
                    ));
                }
                if records.connects[0].proxy_authorization.is_some() {
                    return Err(
                        "unexpected Proxy-Authorization without configured credentials".into(),
                    );
                }
                if !records
                    .connects
                    .iter()
                    .any(|c| c.authority == format!("127.0.0.1:{}", self.direct_port))
                {
                    return Err("CONNECT was not sent to the loopback destination".into());
                }
                require_origin(&records.origins, "127.0.0.1", "/probe")?;
            }
            Scenario::Tunnel => {
                require_connect(&records.connects, "dl.alloto.ai:443")?;
                if records.connects.len() < 2 {
                    return Err("expected catalog and artifact CONNECTs".into());
                }
                for connect in &records.connects {
                    if connect.proxy_authorization.as_deref() != Some(&self.expected_auth) {
                        return Err(format!(
                            "CONNECT {} did not carry the configured Proxy-Authorization",
                            connect.authority
                        ));
                    }
                }
                require_origin(&records.origins, "dl.alloto.ai", "/desktop/latest.json")?;
                if !records
                    .origins
                    .iter()
                    .any(|o| o.host == "dl.alloto.ai" && o.path != "/desktop/latest.json")
                {
                    return Err("artifact was not requested over the tunnel".into());
                }
            }
            Scenario::Redirect | Scenario::ExplicitRedirect { .. } => {
                require_connect(&records.connects, "github.com:443")?;
                require_connect(&records.connects, "objects.githubusercontent.com:443")?;
                require_connect(&records.connects, "dl.alloto.ai:443")?;
                for connect in &records.connects {
                    if connect.proxy_authorization.as_deref() != Some(&self.expected_auth) {
                        return Err(format!(
                            "CONNECT {} did not carry the configured Proxy-Authorization",
                            connect.authority
                        ));
                    }
                }
                if !records
                    .origins
                    .iter()
                    .any(|o| o.host == "github.com" && o.path.contains("/releases/download/"))
                {
                    return Err("the GitHub fallback was not requested".into());
                }
                if !records
                    .origins
                    .iter()
                    .any(|o| o.host == "objects.githubusercontent.com")
                {
                    return Err("the redirected asset host was not requested".into());
                }
            }
            Scenario::NoProxy => {
                if !records.connects.is_empty() {
                    return Err(format!(
                        "NO_PROXY did not bypass the proxy: {:?}",
                        records
                            .connects
                            .iter()
                            .map(|c| c.authority.as_str())
                            .collect::<Vec<_>>()
                    ));
                }
                require_origin(&records.origins, "127.0.0.1", "/probe")?;
            }
            Scenario::SystemProxy => {
                require_connect(&records.connects, &format!("{SYSTEM_HOST}:443"))?;
                require_connect(&records.connects, "dl.alloto.ai:443")?;
                if records.connects.len() < 3 {
                    return Err(format!(
                        "expected a system-proxy guard plus catalog and artifact CONNECTs, saw {:?}",
                        records
                            .connects
                            .iter()
                            .map(|c| c.authority.as_str())
                            .collect::<Vec<_>>()
                    ));
                }
                for connect in &records.connects {
                    if connect.proxy_authorization.as_deref() != Some(&self.expected_auth) {
                        return Err(format!(
                            "system CONNECT {} did not carry the configured Proxy-Authorization",
                            connect.authority
                        ));
                    }
                }
                require_origin(&records.origins, "dl.alloto.ai", "/desktop/latest.json")?;
                if !records
                    .origins
                    .iter()
                    .any(|o| o.host == "dl.alloto.ai" && o.path != "/desktop/latest.json")
                {
                    return Err("artifact was not requested over the system proxy".into());
                }
            }
            Scenario::SystemNoProxy | Scenario::SystemEnvNoProxy => {
                if !records.connects.is_empty() {
                    return Err(format!(
                        "NO_PROXY did not bypass the system proxy: {:?}",
                        records
                            .connects
                            .iter()
                            .map(|c| c.authority.as_str())
                            .collect::<Vec<_>>()
                    ));
                }
                require_origin(&records.origins, "127.0.0.1", "/probe")?;
            }
            Scenario::EnvOverSystem
            | Scenario::AllProxyOverSystem
            | Scenario::EnvSeparateAuth
            | Scenario::CgiHttps
            | Scenario::CgiNative => {
                if records.connects.len() != 1 {
                    return Err(format!(
                        "expected exactly one proxied guard CONNECT, saw {:?}",
                        records
                            .connects
                            .iter()
                            .map(|c| c.authority.as_str())
                            .collect::<Vec<_>>()
                    ));
                }
                require_connect(&records.connects, &format!("{SYSTEM_HOST}:443"))?;
                if records.connects[0].proxy_authorization.as_deref() != Some(&self.expected_auth) {
                    return Err("guard CONNECT did not carry the selected HTTPS auth".into());
                }
                require_origin(&records.origins, "127.0.0.1", "/probe")?;
            }
            Scenario::DirectDenied => {
                if !records.connects.is_empty() {
                    return Err(format!(
                        "a direct connection bypassed the proxy: {:?}",
                        records
                            .connects
                            .iter()
                            .map(|c| c.authority.as_str())
                            .collect::<Vec<_>>()
                    ));
                }
                if !records.origins.is_empty() {
                    return Err("a direct connection reached a fixture origin".into());
                }
            }
            Scenario::InvalidProxy => unreachable!("setup-only scenario has no servers"),
        }

        Ok(())
    }
}

fn require_connect(connects: &[ConnectRecord], authority: &str) -> Result<(), String> {
    if connects.iter().any(|c| c.authority == authority) {
        Ok(())
    } else {
        Err(format!(
            "missing CONNECT {authority}; saw {:?}",
            connects
                .iter()
                .map(|c| c.authority.as_str())
                .collect::<Vec<_>>()
        ))
    }
}

fn require_origin(origins: &[OriginRecord], host: &str, path: &str) -> Result<(), String> {
    if origins.iter().any(|o| o.host == host && o.path == path) {
        Ok(())
    } else {
        Err(format!("missing request {host}{path}"))
    }
}

fn spawn_origin(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    role: OriginRole,
    host: &'static str,
    records: Arc<Mutex<Records>>,
    stop: Arc<AtomicBool>,
    handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) -> io::Result<JoinHandle<()>> {
    listener.set_nonblocking(true)?;
    thread::Builder::new()
        .name(format!("origin-{host}"))
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let config = Arc::clone(&config);
                        let records = Arc::clone(&records);
                        let handler = thread::spawn(move || {
                            handle_origin(stream, config, role, host, records);
                        });
                        handlers.lock().expect("handler list").push(handler);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
}

fn spawn_proxy(
    listener: TcpListener,
    routes: BTreeMap<String, SocketAddr>,
    require_auth: bool,
    expected_auth: String,
    records: Arc<Mutex<Records>>,
    stop: Arc<AtomicBool>,
    handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) -> io::Result<JoinHandle<()>> {
    listener.set_nonblocking(true)?;
    thread::Builder::new()
        .name("loopback-proxy".to_owned())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let routes = routes.clone();
                        let expected_auth = expected_auth.clone();
                        let records = Arc::clone(&records);
                        let handler = thread::spawn(move || {
                            handle_proxy(stream, &routes, require_auth, &expected_auth, &records);
                        });
                        handlers.lock().expect("handler list").push(handler);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
}

fn handle_origin(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    role: OriginRole,
    host: &'static str,
    records: Arc<Mutex<Records>>,
) {
    // macOS can propagate the listener's nonblocking flag to an accepted
    // socket; force blocking I/O before the TLS handshake.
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
    let Some((request_line, headers)) = parse_head(&head) else {
        return;
    };
    let path = request_line
        .split(' ')
        .nth(1)
        .unwrap_or_default()
        .to_owned();

    records.lock().expect("records").origins.push(OriginRecord {
        host,
        path: path.clone(),
        headers,
    });

    let response = match role {
        OriginRole::CatalogAndArtifact => {
            if path == "/desktop/latest.json" {
                let mut response = Response::new(200, "OK", ENVELOPE.to_vec());
                response.content_type = Some("application/json");
                response
            } else {
                let mut response = Response::new(200, "OK", ARTIFACT.to_vec());
                response.content_type = Some("application/octet-stream");
                response
            }
        }
        OriginRole::NotFound => Response::new(404, "Not Found", Vec::new()),
        OriginRole::GitHubRedirect => {
            let mut response = Response::new(302, "Found", Vec::new());
            response.location = Some("https://objects.githubusercontent.com/alloto-test/artifact");
            response
        }
        OriginRole::Artifact => {
            let mut response = Response::new(200, "OK", ARTIFACT.to_vec());
            response.content_type = Some("application/octet-stream");
            response
        }
        OriginRole::Direct => Response::new(200, "OK", b"direct".to_vec()),
    };

    let _ = write_response(&mut tls, &response);
}

fn write_response(
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
    response: &Response,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.reason,
        response.body.len()
    );
    if let Some(content_type) = response.content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if let Some(location) = response.location {
        head.push_str(&format!("Location: {location}\r\n"));
    }
    head.push_str("\r\n");

    tls.write_all(head.as_bytes())?;
    tls.write_all(&response.body)?;
    tls.flush()?;
    tls.conn.send_close_notify();
    tls.flush()
}

fn handle_proxy(
    mut client: TcpStream,
    routes: &BTreeMap<String, SocketAddr>,
    require_auth: bool,
    expected_auth: &str,
    records: &Arc<Mutex<Records>>,
) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(READ_TIMEOUT));
    let _ = client.set_write_timeout(Some(READ_TIMEOUT));

    let Ok(head) = read_head(&mut client) else {
        return;
    };
    let Some((request_line, headers)) = parse_head(&head) else {
        write_status(&mut client, 400, "Bad Request");
        return;
    };
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default().to_owned();
    let proxy_authorization = header_value(&headers, "proxy-authorization");

    let record_id = record_connect(
        records,
        ConnectRecord {
            authority: authority.clone(),
            proxy_authorization: proxy_authorization.clone(),
            response_status: None,
        },
    );

    if method != "CONNECT" {
        if write_status(&mut client, 405, "Method Not Allowed") {
            set_connect_status(records, record_id, 405);
        }
        return;
    }

    if require_auth && proxy_authorization.as_deref() != Some(expected_auth) {
        if write_status(&mut client, 407, "Proxy Authentication Required") {
            set_connect_status(records, record_id, 407);
        }
        return;
    }

    let host = authority
        .rsplit_once(':')
        .map_or(authority.as_str(), |(host, _)| host);
    let Some(target) = routes.get(host) else {
        if write_status(&mut client, 502, "Bad Gateway") {
            set_connect_status(records, record_id, 502);
        }
        return;
    };

    let Ok(mut upstream) = TcpStream::connect(target) else {
        if write_status(&mut client, 502, "Bad Gateway") {
            set_connect_status(records, record_id, 502);
        }
        return;
    };
    let _ = upstream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(READ_TIMEOUT));

    // Record `200` only after the proxy actually wrote the established
    // response. A recorded code is routing evidence, never TLS evidence.
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    set_connect_status(records, record_id, 200);

    let (mut client_reader, mut upstream_writer) = match (client.try_clone(), upstream.try_clone())
    {
        (Ok(client_reader), Ok(upstream_writer)) => (client_reader, upstream_writer),
        _ => return,
    };
    let reader = thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = reader.join();
}

fn record_connect(records: &Mutex<Records>, record: ConnectRecord) -> usize {
    let mut records = records.lock().expect("records");
    records.connects.push(record);
    records.first_connect_id + records.connects.len() - 1
}

fn set_connect_status(records: &Mutex<Records>, id: usize, status: u16) {
    let mut records = records.lock().expect("records");
    if let Some(index) = id.checked_sub(records.first_connect_id)
        && let Some(record) = records.connects.get_mut(index)
    {
        record.response_status = Some(status);
    }
}

#[test]
fn late_connect_status_does_not_update_a_reused_slot() {
    let records = Arc::new(Mutex::new(Records::default()));
    let record = || ConnectRecord {
        authority: "fixture.invalid:443".to_owned(),
        proxy_authorization: None,
        response_status: None,
    };
    let old = record_connect(&records, record());
    records.lock().unwrap().clear();
    let current = record_connect(&records, record());
    set_connect_status(&records, old, 200);
    assert_eq!(records.lock().unwrap().connects[0].response_status, None);
    set_connect_status(&records, current, 502);
    assert_eq!(
        records.lock().unwrap().connects[0].response_status,
        Some(502)
    );
}

fn write_status(stream: &mut TcpStream, status: u16, reason: &str) -> bool {
    stream
        .write_all(
            format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .is_ok()
}

fn read_head(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                head.extend_from_slice(&chunk[..read]);
                if head.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
                if head.len() > 64 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request head too large",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(head)
}

fn parse_head(bytes: &[u8]) -> Option<(String, Vec<(String, String)>)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?.to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Some((request_line, headers))
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(header, _)| header == name)
        .map(|(_, value)| value.clone())
}

#[test]
fn fixture_origin_sends_the_ephemeral_issuer_on_the_wire() {
    let material = CertMaterial::generate();
    let mut world = World::start(Scenario::ProxyUsed, &material).expect("start loopback origin");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let connect = |root: Option<CertificateDer<'static>>| {
        // This wire test uses an in-memory store, never the local OS trust settings.
        let mut roots = rustls::RootCertStore::empty();
        if let Some(root) = root {
            roots.add(root).expect("add in-memory trust anchor");
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("safe protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            Arc::new(config),
            "dl.alloto.ai".try_into().expect("valid server name"),
        )
        .expect("create TLS client");
        let mut stream = TcpStream::connect(world.dl_addr).expect("connect to loopback origin");
        stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(READ_TIMEOUT)).unwrap();
        client.complete_io(&mut stream)?;
        Ok::<_, io::Error>(client)
    };

    let client =
        connect(Some(material.ca_der.clone())).expect("handshake with the trusted fixture");
    let chain = client
        .peer_certificates()
        .expect("server certificate chain");
    assert_eq!(chain.len(), 2, "the origin must send its leaf and issuer");
    assert_eq!(chain.first(), material.leaf_der("dl.alloto.ai"));
    assert_eq!(chain.get(1), Some(&material.ca_der));

    let error =
        connect(None).expect_err("receiving the issuer on the wire must not make it trusted");
    assert!(
        matches!(
            error.get_ref().and_then(|error| error.downcast_ref()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ),
        "expected an unknown issuer, got {error:?}"
    );
    world.stop();
}

#[test]
fn real_transport_honours_configured_proxy_and_tls() {
    // This process is the child when the parent re-executed us with a scenario.
    if env::var_os(CHILD_ENV).is_some() {
        return;
    }

    run_scenario(Scenario::ProxyUsed)
        .unwrap_or_else(|error| panic!("proxy-used scenario failed: {error}"));
    // Fixed public hostnames are only requested after the proxy is proven to be
    // used, so a regression fails before any production hostname is resolved.
    run_scenario(Scenario::Tunnel)
        .unwrap_or_else(|error| panic!("tunnel scenario failed: {error}"));
    run_scenario(Scenario::Redirect)
        .unwrap_or_else(|error| panic!("redirect scenario failed: {error}"));
    run_scenario(Scenario::NoProxy)
        .unwrap_or_else(|error| panic!("no-proxy scenario failed: {error}"));
    run_scenario(Scenario::EnvSeparateAuth)
        .unwrap_or_else(|error| panic!("env-separate-auth scenario failed: {error}"));
    run_scenario(Scenario::CgiHttps)
        .unwrap_or_else(|error| panic!("cgi-https scenario failed: {error}"));
    run_scenario(Scenario::DirectDenied)
        .unwrap_or_else(|error| panic!("direct-denied scenario failed: {error}"));
}

#[test]
fn simulated_native_system_proxy_download_and_bypass() {
    if env::var_os(CHILD_ENV).is_some() {
        return;
    }

    // The guard uses a reserved `.invalid` name that only the local proxy can
    // map, so a resolver regression fails before any public hostname is used.
    run_scenario(Scenario::SystemProxy)
        .unwrap_or_else(|error| panic!("system-proxy scenario failed: {error}"));
    run_scenario(Scenario::SystemNoProxy)
        .unwrap_or_else(|error| panic!("system-no-proxy scenario failed: {error}"));
    run_scenario(Scenario::SystemEnvNoProxy)
        .unwrap_or_else(|error| panic!("system-env-no-proxy scenario failed: {error}"));
    run_scenario(Scenario::EnvOverSystem)
        .unwrap_or_else(|error| panic!("env-over-system scenario failed: {error}"));
    run_scenario(Scenario::AllProxyOverSystem)
        .unwrap_or_else(|error| panic!("all-proxy-over-system scenario failed: {error}"));
    run_scenario(Scenario::CgiNative)
        .unwrap_or_else(|error| panic!("cgi-native scenario failed: {error}"));
}

#[test]
fn plain_proxy_preserves_explicit_auth_across_https_redirects() {
    run_scenario(Scenario::ExplicitRedirect {
        native_bypass: false,
    })
    .unwrap();
}

#[test]
fn native_bypass_proxy_preserves_explicit_auth_across_https_redirects() {
    run_scenario(Scenario::ExplicitRedirect {
        native_bypass: true,
    })
    .unwrap();
}

#[test]
fn invalid_injected_proxy_is_a_redacted_setup_error() {
    run_scenario(Scenario::InvalidProxy).unwrap();
}

#[test]
fn child_harness() {
    if env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let scenario = env::var(SCENARIO_ENV)
        .ok()
        .and_then(|value| Scenario::parse(&value))
        .expect("child scenario");
    child_run(scenario).unwrap_or_else(|error| panic!("{error}"));
    println!("{SENTINEL}");
}

fn run_scenario(scenario: Scenario) -> Result<(), String> {
    let material = CertMaterial::generate();
    let mut command =
        Command::new(env::current_exe().map_err(|error| format!("current_exe: {error}"))?);
    command
        .arg("--exact")
        .arg(CHILD_TEST_NAME)
        .arg("--nocapture")
        .arg("--test-threads=1");
    for key in INHERITED_ENV_KEYS {
        command.env_remove(key);
    }
    command.env(CHILD_ENV, "1");
    command.env(SCENARIO_ENV, scenario.as_str());
    command.env(CA_ENV, STANDARD.encode(material.ca_der.as_ref()));
    if scenario == Scenario::InvalidProxy {
        return assert_child_success(spawn_and_wait(command)?);
    }

    let mut world = World::start(scenario, &material)
        .map_err(|error| format!("could not start loopback servers: {error}"))?;
    command.env(DIRECT_PORT_ENV, world.direct_port.to_string());
    command.env(PROXY_PORT_ENV, world.proxy_addr.port().to_string());

    let proxy_url = format!(
        "http://{SYNTHETIC_USER}:{SYNTHETIC_PASS}@127.0.0.1:{}",
        world.proxy_addr.port()
    );
    match scenario {
        Scenario::ProxyUsed => {
            command.env(
                "HTTPS_PROXY",
                format!("http://127.0.0.1:{}", world.proxy_addr.port()),
            );
            command.env("NO_PROXY", "example.invalid");
        }
        Scenario::Tunnel | Scenario::Redirect => {
            command.env("HTTPS_PROXY", proxy_url);
            command.env("NO_PROXY", "example.invalid");
        }
        Scenario::NoProxy => {
            command.env("HTTPS_PROXY", proxy_url);
            command.env("NO_PROXY", "127.0.0.1");
        }
        // No proxy environment at all: the child injects the native-shaped
        // platform value that the production resolver consumes.
        Scenario::SystemProxy | Scenario::SystemNoProxy | Scenario::ExplicitRedirect { .. } => {}
        // An environment NO_PROXY must bypass an injected platform proxy.
        Scenario::SystemEnvNoProxy => {
            command.env("NO_PROXY", "127.0.0.1");
        }
        // An environment proxy must win over an injected platform proxy.
        Scenario::EnvOverSystem => {
            command.env("HTTPS_PROXY", &proxy_url);
        }
        // ALL_PROXY is the scheme fallback and must also beat the platform.
        Scenario::AllProxyOverSystem => {
            command.env("ALL_PROXY", &proxy_url);
        }
        // Separate HTTP and HTTPS credential pairs must not be mixed.
        Scenario::EnvSeparateAuth => {
            command.env(
                "HTTP_PROXY",
                format!(
                    "http://{SYNTHETIC_HTTP_USER}:{SYNTHETIC_HTTP_PASS}@127.0.0.1:{}",
                    world.proxy_addr.port()
                ),
            );
            command.env("HTTPS_PROXY", &proxy_url);
        }
        // Use just one HTTP_PROXY spelling on Windows: the two names alias.
        Scenario::CgiHttps => {
            command.env("REQUEST_METHOD", "GET");
            command.env("HTTP_PROXY", "http://127.0.0.1:1");
            #[cfg(not(windows))]
            command.env("http_proxy", "http://127.0.0.1:2");
            command.env("HTTPS_PROXY", &proxy_url);
        }
        // Native settings must still apply in a CGI-like process.
        Scenario::CgiNative => {
            command.env("REQUEST_METHOD", "GET");
            command.env("HTTP_PROXY", "http://127.0.0.1:1");
        }
        // No proxy: the test DNS resolver must deny the fixed host.
        Scenario::DirectDenied => {}
        Scenario::InvalidProxy => unreachable!("setup-only scenario has no servers"),
    }

    let output = spawn_and_wait(command);
    world.stop();
    assert_child_success(output?)?;
    world.assert_observations(scenario)
}

fn assert_child_success(output: Output) -> Result<(), String> {
    if !output.status.success() {
        return Err(format!(
            "child exited with {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if !String::from_utf8_lossy(&output.stdout).contains(SENTINEL) {
        return Err(format!(
            "child did not report success\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    Ok(())
}

fn spawn_and_wait(mut command: Command) -> Result<Output, String> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| format!("spawn: {error}"))?;

    let deadline = Instant::now() + CHILD_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("child timed out".to_owned());
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(format!("wait: {error}")),
        }
    }

    child
        .wait_with_output()
        .map_err(|error| format!("child output: {error}"))
}

fn child_run(scenario: Scenario) -> Result<(), String> {
    let ca = env::var(CA_ENV).map_err(|_| "missing test CA".to_owned())?;
    let ca = STANDARD
        .decode(ca.trim())
        .map_err(|error| format!("test CA is not base64: {error}"))?;
    let config = TransportConfig {
        connect_timeout: Duration::from_secs(4),
        request_timeout: Duration::from_secs(10),
        user_agent: "alloto-updater-proxy-test".to_owned(),
    };
    if scenario == Scenario::InvalidProxy {
        return check_invalid_proxy_setup(&config, &ca);
    }

    let proxy_port: u16 = env::var(PROXY_PORT_ENV)
        .map_err(|_| "missing proxy port".to_owned())?
        .parse()
        .map_err(|_| "proxy port is not a number".to_owned())?;
    let platform = platform_settings(scenario, proxy_port);
    assert_cgi_resolution(scenario, &platform)?;

    let transport = ReqwestTransport::new_with_extra_root_and_platform(&config, &ca, platform)
        .map_err(|error| format!("transport: {error}"))?;

    match scenario {
        Scenario::ProxyUsed
        | Scenario::NoProxy
        | Scenario::SystemNoProxy
        | Scenario::SystemEnvNoProxy => {
            probe(&transport, &direct_probe_url()?)?;
        }
        Scenario::SystemProxy => {
            // Guard: only the local proxy can resolve this reserved name, so a
            // resolver regression fails before the update check runs.
            probe(&transport, &format!("https://{SYSTEM_HOST}/probe"))?;
            check_fixture_update(&transport, &config)?;
        }
        Scenario::EnvOverSystem
        | Scenario::AllProxyOverSystem
        | Scenario::EnvSeparateAuth
        | Scenario::CgiHttps
        | Scenario::CgiNative => {
            probe(&transport, &format!("https://{SYSTEM_HOST}/probe"))?;
        }
        Scenario::Tunnel => check_fixture_update(&transport, &config)?,
        Scenario::Redirect | Scenario::ExplicitRedirect { .. } => {
            check_fixture_redirect(&transport, &config)?;
        }
        Scenario::DirectDenied => {
            probe_denied(&transport, "https://dl.alloto.ai/desktop/latest.json")?;
        }
        Scenario::InvalidProxy => unreachable!("setup-only scenario makes no requests"),
    }

    Ok(())
}

fn assert_cgi_resolution(
    scenario: Scenario,
    platform: &PlatformProxySettings,
) -> Result<(), String> {
    let resolved = crate::proxy::resolve_proxy(platform.clone());
    match scenario {
        Scenario::CgiHttps => {
            #[cfg(windows)]
            if resolved.http.is_some() {
                return Err("CGI HTTP_PROXY was read through a Windows case alias".to_owned());
            }
            #[cfg(not(windows))]
            if resolved.http.as_ref().map(|http| http.url.as_str()) != Some("http://127.0.0.1:2") {
                return Err("CGI did not select lowercase http_proxy over uppercase".to_owned());
            }
            if resolved.https.is_none() {
                return Err("CGI HTTPS_PROXY was not honored".to_owned());
            }
        }
        Scenario::CgiNative => {
            if resolved.http != platform.http || resolved.http.is_none() {
                return Err("CGI native HTTP proxy was not honored".to_owned());
            }
            let https = resolved
                .https
                .ok_or_else(|| "CGI native HTTPS proxy was not honored".to_owned())?;
            if https.username.as_deref() != Some(SYNTHETIC_USER) {
                return Err("CGI native HTTPS credentials were not preserved".to_owned());
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_invalid_proxy_setup(config: &TransportConfig, ca: &[u8]) -> Result<(), String> {
    for url in ["http://[invalid", "http://invalid`host:8080"] {
        for no_proxy in [None, Some("example.invalid".to_owned())] {
            let platform = PlatformProxySettings {
                https: Some(ProxyEndpoint {
                    url: url.to_owned(),
                    username: Some("user-name".to_owned()),
                    password: Some("secret-pass".to_owned()),
                }),
                no_proxy,
                ..PlatformProxySettings::default()
            };
            let err = ReqwestTransport::new_with_extra_root_and_platform(config, ca, platform)
                .err()
                .ok_or_else(|| "an invalid injected proxy did not fail setup".to_owned())?;
            assert_eq!(err.to_string(), "proxy configuration is invalid");
            let debug = format!("{err:?}");
            assert!(!debug.contains("invalid"));
            assert!(!debug.contains("user-name"));
            assert!(!debug.contains("secret-pass"));
        }
    }
    Ok(())
}

fn probe_denied(transport: &ReqwestTransport, url: &str) -> Result<(), String> {
    let request = HttpRequest {
        url: url.to_owned(),
        headers: Vec::new(),
    };
    match transport.get(request) {
        Ok(_) => Err("direct egress to a fixed hostname was allowed".to_owned()),
        Err(_) => Ok(()),
    }
}

fn proxy_endpoint(port: u16, username: &str, password: &str) -> ProxyEndpoint {
    ProxyEndpoint {
        url: format!("127.0.0.1:{port}"),
        username: Some(username.to_owned()),
        password: Some(password.to_owned()),
    }
}

fn platform_settings(scenario: Scenario, proxy_port: u16) -> PlatformProxySettings {
    let https = proxy_endpoint(proxy_port, SYNTHETIC_USER, SYNTHETIC_PASS);
    match scenario {
        Scenario::ExplicitRedirect { native_bypass } => PlatformProxySettings {
            https: Some(proxy_endpoint(proxy_port, LITERAL_USER, LITERAL_PASS)),
            no_proxy: native_bypass.then(|| "example.invalid".to_owned()),
            ..PlatformProxySettings::default()
        },
        Scenario::SystemProxy => PlatformProxySettings {
            // A separate HTTP pair proves credentials are not mixed between
            // schemes; the transport only makes HTTPS requests.
            http: Some(proxy_endpoint(
                proxy_port,
                SYNTHETIC_HTTP_USER,
                SYNTHETIC_HTTP_PASS,
            )),
            https: Some(https),
            no_proxy: Some("example.invalid".to_owned()),
        },
        Scenario::SystemNoProxy => PlatformProxySettings {
            http: None,
            https: Some(https),
            no_proxy: Some("127.0.0.1".to_owned()),
        },
        Scenario::SystemEnvNoProxy => PlatformProxySettings {
            http: None,
            https: Some(https),
            // The environment NO_PROXY must win over this non-matching native
            // bypass list; otherwise the request would be proxied.
            no_proxy: Some("example.invalid".to_owned()),
        },
        Scenario::EnvOverSystem | Scenario::AllProxyOverSystem => PlatformProxySettings {
            http: None,
            // Deliberately dead: only the environment proxy makes this pass.
            https: Some(ProxyEndpoint {
                url: "127.0.0.1:1".to_owned(),
                username: None,
                password: None,
            }),
            no_proxy: Some("example.invalid".to_owned()),
        },
        Scenario::CgiNative => PlatformProxySettings {
            http: Some(proxy_endpoint(
                proxy_port,
                SYNTHETIC_HTTP_USER,
                SYNTHETIC_HTTP_PASS,
            )),
            https: Some(https),
            no_proxy: Some("example.invalid".to_owned()),
        },
        _ => PlatformProxySettings::default(),
    }
}

fn direct_probe_url() -> Result<String, String> {
    let port: u16 = env::var(DIRECT_PORT_ENV)
        .map_err(|_| "missing direct port".to_owned())?
        .parse()
        .map_err(|_| "direct port is not a number".to_owned())?;
    Ok(format!("https://127.0.0.1:{port}/probe"))
}

fn probe(transport: &ReqwestTransport, url: &str) -> Result<(), String> {
    let request = HttpRequest {
        url: url.to_owned(),
        headers: Vec::new(),
    };
    let mut response = transport
        .get(request)
        .map_err(|error| format!("GET {url}: {error}"))?;
    if response.status != 200 {
        return Err(format!("{url} status {}", response.status));
    }
    let mut body = Vec::new();
    response
        .body
        .read_to_end(&mut body)
        .map_err(|error| format!("read {url} body: {error}"))?;
    if body != b"direct" {
        return Err(format!("unexpected body from {url}"));
    }
    Ok(())
}

fn check_fixture_update<T: HttpTransport + ?Sized>(
    transport: &T,
    config: &TransportConfig,
) -> Result<(), String> {
    let key = fixture_key()?;
    let sources = ReleaseSources::new("alloto-labs", "alloto-desktop")
        .map_err(|error| format!("sources: {error}"))?;
    let trust = UpdateTrust::new(
        Version::parse("0.1.0").map_err(|error| format!("version: {error}"))?,
        None,
    );
    let outcome = check_and_download_update(
        transport,
        config,
        &key,
        &sources,
        Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM),
        &trust,
        |_| Ok(()),
    )
    .map_err(|error| format!("update check: {error}"))?;

    match outcome {
        crate::CheckOutcome::ArtifactReady { bytes, .. } => {
            if bytes != ARTIFACT {
                return Err("tunneled artifact bytes differ from the fixture".to_owned());
            }
        }
        crate::CheckOutcome::UpToDate => {
            return Err("tunneled update check found no newer release".to_owned());
        }
        crate::CheckOutcome::NoCompatibleRelease => {
            return Err("tunneled update check found no compatible release".to_owned());
        }
        crate::CheckOutcome::ArtifactUnavailable { plan } => {
            return Err(format!(
                "tunneled update artifact {} was missing from both hosts",
                plan.version()
            ));
        }
    }
    Ok(())
}

fn check_fixture_redirect(
    transport: &ReqwestTransport,
    config: &TransportConfig,
) -> Result<(), String> {
    let key = fixture_key()?;
    let sources = ReleaseSources::new("alloto-labs", "alloto-desktop")
        .map_err(|error| format!("sources: {error}"))?;
    let catalog =
        verify_catalog(ENVELOPE, &key).map_err(|error| format!("fixture catalog: {error}"))?;
    let trust = UpdateTrust::new(
        Version::parse("0.1.0").map_err(|error| format!("version: {error}"))?,
        None,
    );
    let plan = select_update(
        &catalog,
        Target::new(Os::Macos, Arch::Aarch64, MACOS_MINIMUM),
        &trust,
    )
    .map_err(|error| format!("selection: {error}"))?
    .ok_or_else(|| "fixture has no update".to_owned())?;

    match fetch_verified_artifact(&plan, &sources, transport, config, &key)
        .map_err(|error| format!("redirected artifact: {error}"))?
    {
        crate::ArtifactDownload::Verified(bytes) => {
            if bytes != ARTIFACT {
                return Err("redirected artifact bytes differ from the fixture".to_owned());
            }
        }
        crate::ArtifactDownload::MissingFromBoth => {
            return Err("redirected artifact was missing from both hosts".to_owned());
        }
    }
    Ok(())
}

fn fixture_key() -> Result<UpdateKey, String> {
    UpdateKey::from_base64(PUBLIC_KEY.trim()).map_err(|error| format!("fixture key: {error}"))
}

mod native_platform_tests;

// The signed trial drives the local signing helper, whose private-key
// operations are macOS-only; the inert loopback transport tests above stay
// available on every platform.
#[cfg(target_os = "macos")]
mod signing_trial;
