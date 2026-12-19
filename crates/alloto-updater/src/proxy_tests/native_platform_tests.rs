//! Native macOS/Windows trust and proxy integration coverage.
//!
//! This module is intentionally inert unless the GitHub Actions workflow opts
//! in. It mutates only ephemeral, explicitly snapshotted host state:
//!
//! * the active service's HTTPS proxy and bypass list through `networksetup`
//!   (`sudo -n networksetup`) on macOS;
//! * `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
//!   `ProxyEnable`/`ProxyServer`/`ProxyOverride` on Windows;
//! * one temporary keychain and admin trust entry on macOS
//!   (`sudo -n security add-trusted-cert -d`), or the CurrentUser Root store on
//!   Windows (`certutil -user`, with exact presence checked through Crypt32).
//!
//! The macOS proxy values are snapshotted as typed SystemConfiguration
//! preferences and rolled back through the same SCPreferences schema with
//! `sudo -n scutil --prefs`; `networksetup` is retained only for applying the
//! actual test proxy and exceptions. Windows stores the untouched raw registry
//! value type and bytes.
//!
//! The TLS and CONNECT servers live on loopback only. The child process uses
//! the production platform verifier with rustls's independent hostname check,
//! plus the production platform proxy reader. A test-only loopback DNS map lets
//! the fixed catalog host reach the fixture, and the proxied phase denies
//! direct origin DNS. No test root, proxy value, PAC/WPAD setting, or
//! credential-store entry is injected into the native path.
//!
//! The opt-in is deliberately checked before any snapshot or command runs.
//! Normal local `cargo test` therefore only exercises the module's pure parser
//! helpers, a loopback routing check, and an untrusted-fixture rejection check;
//! it never snapshots or changes the developer's proxy, keychain,
//! certificate-store, authorization, or registry state.

use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    HttpRequest, HttpTransport, ReqwestTransport, TransportConfig,
    proxy::{NoProxySource, PlatformProxySettings, ProxyEndpoint, ResolvedProxy},
};

use super::{
    ARTIFACT, CertMaterial, INHERITED_ENV_KEYS, Scenario, World, check_fixture_update,
    spawn_and_wait,
};

const OPT_IN_ENV: &str = "ALLOTO_NATIVE_PLATFORM_TEST";
const CHILD_ENV: &str = "ALLOTO_NATIVE_PLATFORM_CHILD";
const PHASE_ENV: &str = "ALLOTO_NATIVE_PLATFORM_PHASE";
const DL_PORT_ENV: &str = "ALLOTO_NATIVE_PLATFORM_DL_PORT";
const PROXY_PORT_ENV: &str = "ALLOTO_NATIVE_PLATFORM_PROXY_PORT";
const CHILD_TEST_NAME: &str = "proxy_tests::native_platform_tests::native_child";
const SENTINEL: &str = "ALLOTO_NATIVE_PLATFORM_CHILD_OK";

const NATIVE_HOST: &str = "dl.alloto.ai";
const NATIVE_PROBE: &str = "https://dl.alloto.ai/probe";
const MISMATCH_HOST: &str = "wrong-host.invalid";
const MISMATCH_PROBE: &str = "https://wrong-host.invalid/probe";
const NON_MATCHING_BYPASS: &str = "example.invalid";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Untrusted,
    Proxied,
    Bypass,
    HostnameMismatch,
    PostDelete,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Proxied => "proxied",
            Self::Bypass => "bypass",
            Self::HostnameMismatch => "hostname-mismatch",
            Self::PostDelete => "post-delete",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "untrusted" => Some(Self::Untrusted),
            "proxied" => Some(Self::Proxied),
            "bypass" => Some(Self::Bypass),
            "hostname-mismatch" => Some(Self::HostnameMismatch),
            "post-delete" => Some(Self::PostDelete),
            _ => None,
        }
    }
}

/// The single mutating entry point. It refuses to run outside the exact
/// GitHub-hosted context the workflow opts in to.
fn require_hosted_opt_in() -> Result<(), String> {
    if env::var_os(OPT_IN_ENV).is_none() {
        return Err(format!(
            "{OPT_IN_ENV} is not set; native platform mutation is disabled"
        ));
    }
    if env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        return Err("native platform mutation requires GITHUB_ACTIONS=true".to_owned());
    }
    if env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted") {
        return Err(
            "native platform mutation requires RUNNER_ENVIRONMENT=github-hosted".to_owned(),
        );
    }
    Ok(())
}

fn opted_in() -> bool {
    env::var_os(OPT_IN_ENV).is_some()
}

#[test]
fn hosted_native_platform_trust_and_proxy() {
    if !opted_in() {
        eprintln!("{OPT_IN_ENV} not set; skipping native platform mutation");
        return;
    }
    if env::var_os(CHILD_ENV).is_some() {
        return;
    }

    require_hosted_opt_in().unwrap_or_else(|error| panic!("{error}"));
    run_hosted().unwrap_or_else(|error| panic!("native platform scenario failed: {error}"));
}

#[test]
fn loopback_dns_mapping_keeps_the_ephemeral_port() {
    let material = CertMaterial::generate();
    let mut world =
        World::start(Scenario::ProxyUsed, &material).expect("start loopback proxy/origin");
    let config = TransportConfig {
        connect_timeout: Duration::from_secs(4),
        request_timeout: Duration::from_secs(10),
        user_agent: "alloto-updater-native-routing-test".to_owned(),
    };
    let resolver = Arc::new(LoopbackDns::new([(NATIVE_HOST, world.dl_addr)]));
    let transport = ReqwestTransport::new_with_extra_root_platform_and_dns(
        &config,
        material.ca_der.as_ref(),
        PlatformProxySettings::default(),
        resolver,
    )
    .expect("build test transport");

    let request = HttpRequest {
        url: "https://dl.alloto.ai/probe".to_owned(),
        headers: Vec::new(),
    };
    let mut response = transport.get(request).expect("direct mapped GET");
    assert_eq!(response.status, 200);
    let mut body = Vec::new();
    response.body.read_to_end(&mut body).expect("read body");
    assert_eq!(body, ARTIFACT);

    {
        let records = world.records.lock().expect("records");
        assert!(records.connects.is_empty());
        assert!(
            records
                .origins
                .iter()
                .any(|origin| origin.host == NATIVE_HOST && origin.path == "/probe")
        );
    }
    world.stop();
}

#[test]
fn platform_verifier_rejects_a_fixture_signed_by_a_different_ca() {
    let server_material = CertMaterial::generate();
    let wrong_ca = CertMaterial::generate();
    let mut world =
        World::start(Scenario::ProxyUsed, &server_material).expect("start loopback proxy/origin");
    let config = TransportConfig {
        connect_timeout: Duration::from_secs(4),
        request_timeout: Duration::from_secs(10),
        user_agent: "alloto-updater-native-untrusted-test".to_owned(),
    };
    let resolver = Arc::new(LoopbackDns::new([(NATIVE_HOST, world.dl_addr)]));
    let transport = ReqwestTransport::new_with_extra_root_platform_and_dns(
        &config,
        wrong_ca.ca_der.as_ref(),
        PlatformProxySettings::default(),
        resolver,
    )
    .expect("build test transport");

    let request = HttpRequest {
        url: NATIVE_PROBE.to_owned(),
        headers: Vec::new(),
    };
    let message = transport
        .get_with_error_chain(request)
        .expect_err("a certificate signed by a different CA was accepted");
    assert!(
        is_certificate_verification_failure(&message),
        "untrusted fixture did not fail certificate verification: {message}"
    );
    assert!(world.records.lock().expect("records").connects.is_empty());
    world.stop();
}

#[test]
fn native_child() {
    if env::var_os(CHILD_ENV).is_none() {
        return;
    }
    child_run().unwrap_or_else(|error| panic!("{error}"));
    println!("{SENTINEL}");
}

fn settle() {
    // Let the OS publish a just-changed proxy/trust value to a fresh child.
    thread::sleep(Duration::from_millis(250));
}

fn run_hosted() -> Result<(), String> {
    let material = CertMaterial::generate();
    let mut world = World::start(Scenario::ProxyUsed, &material)
        .map_err(|error| format!("could not start loopback proxy/origin: {error}"))?;

    let temp = TempDir::new()?;
    let mut proxy = ProxyMutation::snapshot()?;
    let mut trust: Option<TrustMutation> = None;

    let result = (|| {
        // The first request is direct (all hosts bypass while untrusted) but
        // untrusted. It must fail in TLS verification, not DNS or proxy status.
        // A wildcard bypass also keeps unrelated runner traffic off the
        // loopback proxy during this short phase.
        proxy.set(world.proxy_addr.port(), &["*"])?;
        settle();
        run_child(
            Phase::Untrusted,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )?;

        let installed = TrustMutation::install(&material.ca_der, &temp)?;
        trust = Some(installed);
        settle();

        proxy.set(world.proxy_addr.port(), &[NON_MATCHING_BYPASS])?;
        settle();
        clear_records(&world);
        run_child(
            Phase::Proxied,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )?;
        assert_proxied(&world)?;

        proxy.set(world.proxy_addr.port(), &[NATIVE_HOST])?;
        settle();
        clear_records(&world);
        run_child(Phase::Bypass, world.dl_addr.port(), world.proxy_addr.port())?;
        assert_bypassed(&world)?;

        // Restore the wildcard bypass before removing trust so the final
        // check is direct and unrelated runner traffic stays off the loopback
        // proxy while cleanup completes.
        proxy.set(world.proxy_addr.port(), &["*"])?;
        settle();

        // The same platform-trusted chain must still fail because the leaf is
        // for dl.alloto.ai while the requested name is different.
        run_child(
            Phase::HostnameMismatch,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )?;

        let trust = trust.as_mut().expect("trust installed");
        trust.remove()?;
        settle();

        // A fresh child process and client must reject the same fixture after
        // the only trust entry is gone.
        run_child(
            Phase::PostDelete,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )
    })();

    let cleanup = cleanup_all(&mut trust, &mut proxy, &mut world);

    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(format!("cleanup failed: {error}")),
        (Err(error), Err(cleanup)) => Err(format!("{error}; cleanup also failed: {cleanup}")),
    }
}

fn clear_records(world: &World) {
    let mut records = world.records.lock().expect("records");
    records.connects.clear();
    records.origins.clear();
}

fn assert_proxied(world: &World) -> Result<(), String> {
    let records = world.records.lock().expect("records");
    let authority = format!("{NATIVE_HOST}:443");
    if records.connects.len() < 2 {
        return Err(format!(
            "expected catalog and artifact CONNECTs, saw {:?}",
            records
                .connects
                .iter()
                .map(|connect| connect.authority.as_str())
                .collect::<Vec<_>>()
        ));
    }
    if records
        .connects
        .iter()
        .any(|connect| connect.authority != authority)
    {
        return Err("a CONNECT escaped the fixed catalog host".to_owned());
    }
    require_origin(&records.origins, NATIVE_HOST, "/desktop/latest.json")?;
    if !records
        .origins
        .iter()
        .any(|origin| origin.host == NATIVE_HOST && origin.path != "/desktop/latest.json")
    {
        return Err("the signed artifact was not requested over CONNECT".to_owned());
    }
    Ok(())
}

fn assert_bypassed(world: &World) -> Result<(), String> {
    let records = world.records.lock().expect("records");
    if !records.connects.is_empty() {
        return Err(format!(
            "the native exception still used the proxy: {:?}",
            records
                .connects
                .iter()
                .map(|connect| connect.authority.as_str())
                .collect::<Vec<_>>()
        ));
    }
    require_origin(&records.origins, NATIVE_HOST, "/desktop/latest.json")?;
    if !records
        .origins
        .iter()
        .any(|origin| origin.host == NATIVE_HOST && origin.path != "/desktop/latest.json")
    {
        return Err("the signed artifact was not requested directly".to_owned());
    }
    Ok(())
}

fn require_origin(origins: &[super::OriginRecord], host: &str, path: &str) -> Result<(), String> {
    if origins
        .iter()
        .any(|origin| origin.host == host && origin.path == path)
    {
        Ok(())
    } else {
        Err(format!("missing direct origin request {host}{path}"))
    }
}

fn cleanup_all(
    trust: &mut Option<TrustMutation>,
    proxy: &mut ProxyMutation,
    world: &mut World,
) -> Result<(), String> {
    let mut errors = Vec::new();
    if let Some(trust) = trust
        && let Err(error) = trust.cleanup()
    {
        errors.push(error);
    }
    if let Err(error) = proxy.restore() {
        errors.push(error);
    }
    world.stop();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn run_child(phase: Phase, dl_port: u16, proxy_port: u16) -> Result<(), String> {
    let executable = env::current_exe().map_err(|error| format!("current_exe: {error}"))?;
    let mut command = Command::new(executable);
    command
        .arg("--exact")
        .arg(CHILD_TEST_NAME)
        .arg("--nocapture")
        .arg("--test-threads=1");
    for key in INHERITED_ENV_KEYS {
        command.env_remove(key);
    }
    command
        .env(CHILD_ENV, "1")
        .env(PHASE_ENV, phase.as_str())
        .env(DL_PORT_ENV, dl_port.to_string())
        .env(PROXY_PORT_ENV, proxy_port.to_string());

    let output = spawn_and_wait(command)?;
    if !output.status.success() {
        return Err(format!(
            "{} child exited with {}\nstdout:\n{}\nstderr:\n{}",
            phase.as_str(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if !String::from_utf8_lossy(&output.stdout).contains(SENTINEL) {
        return Err(format!(
            "{} child did not report success\nstdout:\n{}\nstderr:\n{}",
            phase.as_str(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn child_run() -> Result<(), String> {
    require_hosted_opt_in()?;

    let phase = env::var(PHASE_ENV)
        .ok()
        .and_then(|value| Phase::parse(&value))
        .ok_or_else(|| "missing native test phase".to_owned())?;
    let port: u16 = env::var(DL_PORT_ENV)
        .map_err(|_| "missing loopback origin port".to_owned())?
        .parse()
        .map_err(|_| "loopback origin port is not a number".to_owned())?;
    let proxy_port: u16 = env::var(PROXY_PORT_ENV)
        .map_err(|_| "missing loopback proxy port".to_owned())?
        .parse()
        .map_err(|_| "loopback proxy port is not a number".to_owned())?;

    let config = TransportConfig {
        connect_timeout: Duration::from_secs(4),
        request_timeout: Duration::from_secs(10),
        user_agent: "alloto-updater-native-platform-test".to_owned(),
    };
    let platform = crate::proxy::discover_platform_settings();
    let resolved = crate::proxy::resolve_proxy(platform);
    validate_native_proxy(&resolved, phase, proxy_port)?;

    let mapping = match phase {
        Phase::Proxied => LoopbackDns::deny_all(),
        Phase::Untrusted | Phase::Bypass | Phase::PostDelete => {
            LoopbackDns::new([(NATIVE_HOST, SocketAddr::from(([127, 0, 0, 1], port)))])
        }
        Phase::HostnameMismatch => {
            LoopbackDns::new([(MISMATCH_HOST, SocketAddr::from(([127, 0, 0, 1], port)))])
        }
    };
    let transport = ReqwestTransport::new_with_resolved_proxy_and_loopback(
        &config,
        resolved,
        Arc::new(mapping),
    )
    .map_err(|error| format!("transport: {error}"))?;

    match phase {
        Phase::Untrusted | Phase::PostDelete | Phase::HostnameMismatch => {
            let url = if phase == Phase::HostnameMismatch {
                MISMATCH_PROBE
            } else {
                NATIVE_PROBE
            };
            let request = HttpRequest {
                url: url.to_owned(),
                headers: Vec::new(),
            };
            let message = transport
                .get_with_error_chain(request)
                .err()
                .ok_or_else(|| {
                    format!(
                        "{} fixture was accepted without a native trust entry",
                        phase.as_str()
                    )
                })?;
            if !is_certificate_verification_failure(&message) {
                return Err(format!(
                    "{} did not fail in certificate verification: {message}",
                    phase.as_str()
                ));
            }
        }
        Phase::Proxied | Phase::Bypass => check_fixture_update(&transport, &config)?,
    }
    Ok(())
}

/// Only an actual certificate verification failure satisfies the untrusted
/// phase. A DNS or proxy failure is not enough.
fn is_certificate_verification_failure(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("certificate")
        || message.contains("unknownissuer")
        || message.contains("unknown issuer")
        || message.contains("invalid peer certificate")
}

fn validate_native_proxy(
    resolved: &ResolvedProxy,
    phase: Phase,
    proxy_port: u16,
) -> Result<(), String> {
    let expected_url = format!("http://127.0.0.1:{proxy_port}");
    let https = resolved
        .https
        .as_ref()
        .ok_or_else(|| "the native HTTPS proxy was not discovered".to_owned())?;
    if https.url != expected_url {
        return Err(format!(
            "the native HTTPS proxy is not the fixture loopback endpoint: {}",
            https.url
        ));
    }
    if https.username.is_some() || https.password.is_some() {
        return Err("the native HTTPS proxy carried credentials".to_owned());
    }
    if let Some(http) = &resolved.http
        && (http.username.is_some() || http.password.is_some())
    {
        return Err("the native HTTP proxy carried credentials".to_owned());
    }

    let value = match &resolved.no_proxy {
        Some(NoProxySource::Platform(value)) => value,
        Some(NoProxySource::Environment(_)) => {
            return Err("an environment NO_PROXY reached the native child".to_owned());
        }
        None => return Err("the native proxy exception was not discovered".to_owned()),
    };
    let should_bypass = matches!(
        phase,
        Phase::Untrusted | Phase::Bypass | Phase::HostnameMismatch | Phase::PostDelete
    );
    if crate::proxy::native_bypass_matches(value, NATIVE_HOST) != should_bypass {
        return Err(format!(
            "the native proxy exception does not have the expected routing semantics: {value}"
        ));
    }
    if phase == Phase::Bypass
        && !value
            .split([';', ','])
            .map(str::trim)
            .any(|entry| entry.eq_ignore_ascii_case(NATIVE_HOST))
    {
        return Err(format!(
            "the native proxy exception does not contain the fixture host: {value}"
        ));
    }
    Ok(())
}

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

    fn deny_all() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }
}

impl reqwest::dns::Resolve for LoopbackDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let key = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        match self.map.get(&key) {
            Some(addresses) => {
                let addresses = addresses.clone().into_iter();
                let addresses: Box<dyn Iterator<Item = SocketAddr> + Send> = Box::new(addresses);
                Box::pin(std::future::ready(Ok(addresses)))
            }
            None => {
                let error: Box<dyn std::error::Error + Send + Sync> =
                    Box::new(io::Error::other("native test DNS name is not allowlisted"));
                Box::pin(std::future::ready(Err(error)))
            }
        }
    }
}

#[cfg(target_os = "macos")]
struct ProxyMutation {
    state: macos::MacProxyState,
    restored: bool,
}

#[cfg(target_os = "macos")]
impl ProxyMutation {
    fn snapshot() -> Result<Self, String> {
        Ok(Self {
            state: macos::snapshot()?,
            restored: false,
        })
    }

    fn set(&mut self, port: u16, bypass: &[&str]) -> Result<(), String> {
        require_hosted_opt_in()?;
        macos::set(self.state.service(), port, bypass)
    }

    fn restore(&mut self) -> Result<(), String> {
        if self.restored {
            return Ok(());
        }
        macos::restore(&self.state)?;
        self.restored = true;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Drop for ProxyMutation {
    fn drop(&mut self) {
        if !self.restored
            && let Err(error) = macos::restore(&self.state)
        {
            eprintln!("native proxy cleanup failed: {error}");
        }
    }
}

#[cfg(windows)]
struct ProxyMutation {
    state: windows::WinProxyState,
    restored: bool,
}

#[cfg(windows)]
impl ProxyMutation {
    fn snapshot() -> Result<Self, String> {
        Ok(Self {
            state: windows::snapshot()?,
            restored: false,
        })
    }

    fn set(&mut self, port: u16, bypass: &[&str]) -> Result<(), String> {
        require_hosted_opt_in()?;
        windows::set(port, bypass)
    }

    fn restore(&mut self) -> Result<(), String> {
        if self.restored {
            return Ok(());
        }
        windows::restore(&self.state)?;
        self.restored = true;
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for ProxyMutation {
    fn drop(&mut self) {
        if !self.restored
            && let Err(error) = windows::restore(&self.state)
        {
            eprintln!("native proxy cleanup failed: {error}");
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
struct ProxyMutation;

#[cfg(not(any(target_os = "macos", windows)))]
impl ProxyMutation {
    fn snapshot() -> Result<Self, String> {
        Err("native proxy tests are implemented only on macOS and Windows".to_owned())
    }

    fn set(&mut self, _port: u16, _bypass: &[&str]) -> Result<(), String> {
        Err("native proxy tests are implemented only on macOS and Windows".to_owned())
    }

    fn restore(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
struct TrustMutation {
    state: macos::MacTrustState,
    removed: bool,
    cleaned: bool,
}

#[cfg(target_os = "macos")]
impl TrustMutation {
    fn install(ca_der: &[u8], temp: &TempDir) -> Result<Self, String> {
        require_hosted_opt_in()?;
        Ok(Self {
            state: macos::install_trust(ca_der, temp)?,
            removed: false,
            cleaned: false,
        })
    }

    fn remove(&mut self) -> Result<(), String> {
        if self.removed {
            return Ok(());
        }
        macos::remove_trust(&mut self.state)?;
        self.removed = true;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<(), String> {
        if self.cleaned {
            return Ok(());
        }
        macos::cleanup_installed_trust(&mut self.state)?;
        self.removed = true;
        self.cleaned = true;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Drop for TrustMutation {
    fn drop(&mut self) {
        if !self.cleaned
            && let Err(error) = self.cleanup()
        {
            eprintln!("native trust cleanup failed: {error}");
        }
    }
}

#[cfg(windows)]
struct TrustMutation {
    state: windows::WinTrustState,
    removed: bool,
    cleaned: bool,
}

#[cfg(windows)]
impl TrustMutation {
    fn install(ca_der: &[u8], temp: &TempDir) -> Result<Self, String> {
        require_hosted_opt_in()?;
        Ok(Self {
            state: windows::install_trust(ca_der, temp)?,
            removed: false,
            cleaned: false,
        })
    }

    fn remove(&mut self) -> Result<(), String> {
        if self.removed {
            return Ok(());
        }
        windows::remove_trust(&mut self.state)?;
        self.removed = true;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<(), String> {
        if self.cleaned {
            return Ok(());
        }
        self.remove()?;
        self.cleaned = true;
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for TrustMutation {
    fn drop(&mut self) {
        if !self.cleaned
            && let Err(error) = self.cleanup()
        {
            eprintln!("native trust cleanup failed: {error}");
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
struct TrustMutation;

#[cfg(not(any(target_os = "macos", windows)))]
impl TrustMutation {
    fn install(_ca_der: &[u8], _temp: &TempDir) -> Result<Self, String> {
        Err("native trust tests are implemented only on macOS and Windows".to_owned())
    }

    fn remove(&mut self) -> Result<(), String> {
        Err("native trust tests are implemented only on macOS and Windows".to_owned())
    }

    fn cleanup(&mut self) -> Result<(), String> {
        Ok(())
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Result<Self, String> {
        let base = env::var_os("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir);
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("system clock: {error}"))?
            .as_nanos();
        let path = base.join(format!(
            "alloto-native-platform-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&path).map_err(|error| format!("create {}: {error}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_command(program: &str, args: &[&str]) -> Result<Output, String> {
    run_command_with_input(program, args, None)
}

fn run_checked(program: &str, args: &[&str]) -> Result<Output, String> {
    let output = run_command(program, args)?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(command_failure(program, &output))
    }
}

fn run_checked_stdout(program: &str, args: &[&str]) -> Result<String, String> {
    let output = run_checked(program, args)?;
    String::from_utf8(output.stdout)
        .map_err(|error| format!("{program} output is not UTF-8: {error}"))
}

fn run_checked_with_input(program: &str, args: &[&str], input: &[u8]) -> Result<Output, String> {
    let output = run_command_with_input(program, args, Some(input))?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(command_failure(program, &output))
    }
}

fn command_failure(program: &str, output: &Output) -> String {
    format!(
        "{program} exited with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run_command_with_input(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
) -> Result<Output, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("spawn {program}: {error}"))?;

    if let Some(input) = input {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("{program} stdin unavailable"))?;
        stdin
            .write_all(input)
            .map_err(|error| format!("{program} stdin: {error}"))?;
    }

    let deadline = Instant::now() + COMMAND_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program} timed out"));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(format!("wait {program}: {error}")),
        }
    }

    child
        .wait_with_output()
        .map_err(|error| format!("{program} output: {error}"))
}

#[cfg(target_os = "macos")]
mod macos {
    use system_configuration::core_foundation::{
        array::CFArray,
        base::{CFType, CFTypeRef, TCFType},
        boolean::CFBoolean,
        dictionary::{CFDictionary, CFDictionaryRef},
        number::CFNumber,
        string::{CFString, CFStringRef},
    };
    use system_configuration::{
        network_configuration::SCNetworkService,
        preferences::SCPreferences,
        sys::{
            network_configuration::SCNetworkServiceGetName,
            preferences::{SCPreferencesGetValue, SCPreferencesSynchronize},
            schema_definitions::{
                kSCEntNetProxies, kSCPrefNetworkServices, kSCPropNetProxiesExceptionsList,
                kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSPort,
                kSCPropNetProxiesHTTPSProxy,
            },
        },
    };

    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum MacProxyValue {
        Absent,
        String(String),
        Integer(i64),
        Boolean(bool),
        StringArray(Vec<String>),
    }

    type ServiceProxies = (String, bool, Option<CFDictionary<CFString, CFType>>);

    pub(super) struct MacProxyState {
        service: String,
        service_id: String,
        proxies_present: bool,
        https_enable: MacProxyValue,
        https_host: MacProxyValue,
        https_port: MacProxyValue,
        https_authenticated: MacProxyValue,
        exceptions: MacProxyValue,
    }

    impl MacProxyState {
        pub(super) fn service(&self) -> &str {
            &self.service
        }

        fn same_proxy_state(&self, other: &Self) -> bool {
            self.proxies_present == other.proxies_present
                && self.https_enable == other.https_enable
                && self.https_host == other.https_host
                && self.https_port == other.https_port
                && self.https_authenticated == other.https_authenticated
                && self.exceptions == other.exceptions
        }
    }

    impl MacProxyValue {
        fn is_enabled(&self) -> bool {
            match self {
                Self::Integer(value) => *value != 0,
                Self::Boolean(value) => *value,
                _ => false,
            }
        }

        fn scutil_lines(&self, key: &str) -> Result<String, String> {
            let mut lines = String::new();
            match self {
                Self::Absent => {}
                Self::String(value) => {
                    lines.push_str(&format!("d.add {key} - {}\n", scutil_quote(value)?));
                }
                Self::Integer(value) => {
                    lines.push_str(&format!("d.add {key} # {value}\n"));
                }
                Self::Boolean(value) => {
                    lines.push_str(&format!("d.add {key} ? {value}\n"));
                }
                Self::StringArray(values) => {
                    lines.push_str(&format!("d.add {key} *"));
                    for value in values {
                        lines.push(' ');
                        lines.push_str(&scutil_quote(value)?);
                    }
                    lines.push('\n');
                }
            }
            Ok(lines)
        }
    }

    pub(super) fn snapshot() -> Result<MacProxyState, String> {
        let service = active_service()?;
        snapshot_service(&service)
    }

    fn snapshot_service(service: &str) -> Result<MacProxyState, String> {
        let (service_id, proxies_present, proxies) = read_service_proxies(service)?;
        if let Some(proxies) = &proxies {
            refuse_unsafe_auth(proxies)?;
        }
        let https_enable = read_value(proxies.as_ref(), unsafe { kSCPropNetProxiesHTTPSEnable })?;
        let https_host = read_value(proxies.as_ref(), unsafe { kSCPropNetProxiesHTTPSProxy })?;
        let https_port = read_value(proxies.as_ref(), unsafe { kSCPropNetProxiesHTTPSPort })?;
        let https_authenticated = read_named_value(proxies.as_ref(), "HTTPSProxyAuthenticated")?;
        let exceptions = read_value(proxies.as_ref(), unsafe { kSCPropNetProxiesExceptionsList })?;
        Ok(MacProxyState {
            service: service.to_owned(),
            service_id,
            proxies_present,
            https_enable,
            https_host,
            https_port,
            https_authenticated,
            exceptions,
        })
    }

    fn read_service_proxies(service: &str) -> Result<ServiceProxies, String> {
        let preferences = SCPreferences::default(&CFString::new("alloto-native-platform-test"));
        unsafe {
            SCPreferencesSynchronize(preferences.as_concrete_TypeRef());
        }
        let service_id = service_id_for_name(&preferences, service)?;
        let services_ref = unsafe {
            SCPreferencesGetValue(preferences.as_concrete_TypeRef(), kSCPrefNetworkServices)
        };
        if services_ref.is_null() {
            return Err("SystemConfiguration NetworkServices preferences are absent".to_owned());
        }
        let services = wrap_dictionary(services_ref as CFDictionaryRef)?;
        let service_key = CFString::new(&service_id);
        let Some(service_value) = services.find(service_key.as_concrete_TypeRef()) else {
            return Ok((service_id, false, None));
        };
        let service_dict = wrap_dictionary(service_value.as_CFTypeRef() as CFDictionaryRef)?;
        let Some(proxies_value) = service_dict.find(unsafe { kSCEntNetProxies }) else {
            return Ok((service_id, false, None));
        };
        let proxies = wrap_dictionary(proxies_value.as_CFTypeRef() as CFDictionaryRef)?;
        Ok((service_id, true, Some(proxies)))
    }

    fn service_id_for_name(preferences: &SCPreferences, wanted: &str) -> Result<String, String> {
        for service in SCNetworkService::get_services(preferences).iter() {
            let name_ref = unsafe { SCNetworkServiceGetName(service.as_concrete_TypeRef()) };
            if name_ref.is_null() {
                continue;
            }
            let name = unsafe { CFString::wrap_under_get_rule(name_ref) };
            if name == wanted {
                return service
                    .id()
                    .map(|id| id.to_string())
                    .ok_or_else(|| format!("network service {wanted} has no service ID"));
            }
        }
        Err(format!(
            "could not find network service {wanted} in SystemConfiguration"
        ))
    }

    fn wrap_dictionary(
        reference: CFDictionaryRef,
    ) -> Result<CFDictionary<CFString, CFType>, String> {
        if reference.is_null() {
            return Err("SystemConfiguration returned a null dictionary".to_owned());
        }
        let ty = unsafe { CFType::wrap_under_get_rule(reference as CFTypeRef) };
        if !ty.instance_of::<CFDictionary>() {
            return Err("SystemConfiguration value is not a dictionary".to_owned());
        }
        Ok(unsafe { CFDictionary::wrap_under_get_rule(reference) })
    }

    fn read_named_value(
        proxies: Option<&CFDictionary<CFString, CFType>>,
        key: &str,
    ) -> Result<MacProxyValue, String> {
        let key = CFString::new(key);
        read_value(proxies, key.as_concrete_TypeRef())
    }

    fn read_value(
        proxies: Option<&CFDictionary<CFString, CFType>>,
        key: CFStringRef,
    ) -> Result<MacProxyValue, String> {
        let Some(proxies) = proxies else {
            return Ok(MacProxyValue::Absent);
        };
        let Some(value) = proxies.find(key) else {
            return Ok(MacProxyValue::Absent);
        };
        if let Some(value) = value.downcast::<CFString>() {
            return Ok(MacProxyValue::String(value.to_string()));
        }
        if let Some(value) = value.downcast::<CFNumber>() {
            return value
                .to_i64()
                .map(MacProxyValue::Integer)
                .ok_or_else(|| "proxy preference number is not an integer".to_owned());
        }
        if let Some(value) = value.downcast::<CFBoolean>() {
            return Ok(MacProxyValue::Boolean(bool::from(value)));
        }
        if let Some(values) = value.downcast::<CFArray>() {
            let mut result = Vec::new();
            for value in values.iter() {
                let value = unsafe { CFType::wrap_under_get_rule(*value) };
                let Some(value) = value.downcast::<CFString>() else {
                    return Err("proxy exception list contains a non-string value".to_owned());
                };
                result.push(value.to_string());
            }
            return Ok(MacProxyValue::StringArray(result));
        }
        Err("proxy preference has an unsupported native type".to_owned())
    }

    fn refuse_unsafe_auth(proxies: &CFDictionary<CFString, CFType>) -> Result<(), String> {
        let (keys, _) = proxies.get_keys_and_values();
        for key in keys {
            let key = unsafe { CFType::wrap_under_get_rule(key) };
            let Some(key) = key.downcast::<CFString>() else {
                continue;
            };
            let key = key.to_string().to_ascii_lowercase();
            if ["password", "passwd", "username", "proxyuser", "proxypass"]
                .iter()
                .any(|needle| key.contains(needle))
            {
                return Err(format!(
                    "refusing to replace proxy settings containing credential key {key}"
                ));
            }
        }

        let authenticated = CFString::new("HTTPSProxyAuthenticated");
        if let Some(value) = proxies.find(authenticated.as_concrete_TypeRef()) {
            let enabled = if let Some(value) = value.downcast::<CFNumber>() {
                value.to_i64().unwrap_or(0) != 0
            } else if let Some(value) = value.downcast::<CFBoolean>() {
                bool::from(value)
            } else if let Some(value) = value.downcast::<CFString>() {
                matches!(
                    value.to_string().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            } else {
                true
            };
            if enabled {
                return Err(
                    "refusing to replace an authenticated HTTPS proxy that cannot be restored"
                        .to_owned(),
                );
            }
        }

        let host_key = unsafe { kSCPropNetProxiesHTTPSProxy };
        if let Some(value) = proxies.find(host_key)
            && let Some(host) = value.downcast::<CFString>()
            && host.to_string().contains('@')
        {
            return Err("refusing to replace a proxy URL that embeds credentials".to_owned());
        }
        Ok(())
    }

    fn active_service() -> Result<String, String> {
        let route = run_checked_stdout("route", &["-n", "get", "default"])?;
        let device = route
            .lines()
            .find_map(|line| line.trim().strip_prefix("interface:"))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "could not determine the default network interface".to_owned())?;

        let order = run_checked_stdout("networksetup", &["-listnetworkserviceorder"])?;
        let mut current: Option<String> = None;
        for line in order.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("An asterisk") {
                continue;
            }
            if let Some(rest) = line
                .strip_prefix('(')
                .and_then(|rest| rest.split_once(") "))
                .map(|(_, rest)| rest)
            {
                if !rest.starts_with('*') {
                    current = Some(rest.trim().to_owned());
                } else {
                    current = None;
                }
                continue;
            }
            if let (Some(service), Some(rest)) =
                (current.as_ref(), line.strip_prefix("(Hardware Port:"))
                && let Some((_, device_part)) = rest.rsplit_once("Device:")
                && device_part.trim().trim_end_matches(')') == device
            {
                return Ok(service.clone());
            }
        }
        Err(format!(
            "could not find an active network service for interface {device}"
        ))
    }

    pub(super) fn set(service: &str, port: u16, bypass: &[&str]) -> Result<(), String> {
        sudo_networksetup(&[
            "-setsecurewebproxy",
            service,
            "127.0.0.1",
            &port.to_string(),
        ])?;
        sudo_networksetup(&["-setsecurewebproxystate", service, "on"])?;
        set_bypass(service, bypass)?;
        let state = snapshot_service(service)?;
        if !state.https_enable.is_enabled()
            || state.https_host != MacProxyValue::String("127.0.0.1".to_owned())
            || state.https_port != MacProxyValue::Integer(i64::from(port))
            || state.exceptions
                != MacProxyValue::StringArray(
                    bypass.iter().map(|value| (*value).to_owned()).collect(),
                )
        {
            return Err("networksetup did not apply the loopback HTTPS proxy".to_owned());
        }
        Ok(())
    }

    fn set_bypass(service: &str, bypass: &[&str]) -> Result<(), String> {
        if bypass.is_empty() {
            sudo_networksetup(&["-setproxybypassdomains", service, "Empty"])
        } else {
            let mut args = vec!["-setproxybypassdomains", service];
            args.extend_from_slice(bypass);
            sudo_networksetup(&args)
        }
    }

    pub(super) fn restore(state: &MacProxyState) -> Result<(), String> {
        let current_present = read_service_proxies(&state.service)?.1;
        if state.proxies_present && !current_present {
            return Err(
                "the original SystemConfiguration Proxies dictionary disappeared before rollback"
                    .to_owned(),
            );
        }
        if state.proxies_present || current_present {
            let script = rollback_script(state)?;
            let output =
                run_checked_with_input("sudo", &["-n", "scutil", "--prefs"], script.as_bytes())?;
            let reported = String::from_utf8_lossy(&output.stdout);
            if !reported.trim().is_empty() {
                return Err(format!(
                    "scutil --prefs reported an error: {}",
                    reported.trim()
                ));
            }
        }
        let observed = snapshot_service(&state.service)?;
        if !observed.same_proxy_state(state) {
            return Err(format!(
                "could not restore the prior typed HTTPS proxy state on {}",
                state.service
            ));
        }
        Ok(())
    }

    fn rollback_script(state: &MacProxyState) -> Result<String, String> {
        if state.service_id.is_empty()
            || state
                .service_id
                .chars()
                .any(|c| !c.is_ascii_hexdigit() && c != '-')
        {
            return Err("refusing an unsafe SystemConfiguration service ID".to_owned());
        }
        let path = format!("/NetworkServices/{}/Proxies", state.service_id);
        let mut script = String::from("lock\n");
        if state.proxies_present {
            script.push_str(&format!("get {path}\n"));
            for (key, value) in [
                ("HTTPSEnable", &state.https_enable),
                ("HTTPSProxy", &state.https_host),
                ("HTTPSPort", &state.https_port),
                ("HTTPSProxyAuthenticated", &state.https_authenticated),
                ("ExceptionsList", &state.exceptions),
            ] {
                script.push_str(&format!("d.remove {key}\n"));
                script.push_str(&value.scutil_lines(key)?);
            }
            script.push_str(&format!("set {path}\n"));
        } else {
            script.push_str(&format!("remove {path}\n"));
        }
        script.push_str("commit\napply\nunlock\nquit\n");
        Ok(script)
    }

    fn scutil_quote(value: &str) -> Result<String, String> {
        if value
            .chars()
            .any(|c| c == '"' || c == '\\' || c.is_control())
        {
            return Err("refusing a proxy value that cannot round-trip through scutil".to_owned());
        }
        Ok(format!("\"{value}\""))
    }

    fn sudo_networksetup(args: &[&str]) -> Result<(), String> {
        let mut command = vec!["-n", "networksetup"];
        command.extend_from_slice(args);
        run_checked("sudo", &command).map(|_| ())
    }

    pub(super) struct MacTrustState {
        keychain: PathBuf,
        prior_search: Vec<String>,
        cert_file: PathBuf,
        installed: bool,
        keychain_created: bool,
        search_list_modified: bool,
        armed: bool,
        cleaned: bool,
    }

    impl Drop for MacTrustState {
        fn drop(&mut self) {
            if self.armed
                && !self.cleaned
                && let Err(error) = cleanup_installed_trust(self)
            {
                eprintln!("native trust cleanup failed during drop: {error}");
            }
        }
    }

    pub(super) fn install_trust(ca_der: &[u8], temp: &TempDir) -> Result<MacTrustState, String> {
        let keychain = temp.path().join("native-trust.keychain-db");
        let cert_file = temp.path().join("native-ca.der");
        fs::write(&cert_file, ca_der)
            .map_err(|error| format!("write {}: {error}", cert_file.display()))?;
        let prior_search = read_search_list()?;
        let keychain_password = format!(
            "alloto-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| format!("system clock: {error}"))?
                .as_nanos()
        );

        // Arm rollback before the first mutation. Each flag is set before its
        // command so a command that partially succeeds still gets cleaned up.
        let mut state = MacTrustState {
            keychain,
            prior_search,
            cert_file,
            installed: false,
            keychain_created: false,
            search_list_modified: false,
            armed: true,
            cleaned: false,
        };
        let keychain_path = state.keychain.to_string_lossy().into_owned();
        let cert_path = state.cert_file.to_string_lossy().into_owned();

        let result = (|| -> Result<(), String> {
            state.keychain_created = true;
            run_checked(
                "security",
                &["create-keychain", "-p", &keychain_password, &keychain_path],
            )?;
            run_checked(
                "security",
                &["set-keychain-settings", "-lut", "3600", &keychain_path],
            )?;
            run_checked(
                "security",
                &["unlock-keychain", "-p", &keychain_password, &keychain_path],
            )?;

            state.search_list_modified = true;
            set_search_list(&keychain_path, &state.prior_search)?;
            let current_search = read_search_list()?;
            if !current_search
                .iter()
                .any(|keychain| keychain == &keychain_path)
            {
                return Err("the temporary keychain is not in the user search list".to_owned());
            }

            state.installed = true;
            run_checked(
                "sudo",
                &[
                    "-n",
                    "security",
                    "add-trusted-cert",
                    "-d",
                    "-r",
                    "trustRoot",
                    "-k",
                    &keychain_path,
                    &cert_path,
                ],
            )?;
            if !keychain_contains_cert(&state)? {
                return Err("the temporary keychain did not contain the test CA".to_owned());
            }
            Ok(())
        })();

        match result {
            Ok(()) => Ok(state),
            Err(error) => Err(combine_rollback(
                format!("temporary admin-trust install failed: {error}"),
                cleanup_installed_trust(&mut state),
            )),
        }
    }

    pub(super) fn remove_trust(state: &mut MacTrustState) -> Result<(), String> {
        if !state.installed {
            return Ok(());
        }
        let cert_path = state.cert_file.to_string_lossy().into_owned();
        run_checked(
            "sudo",
            &["-n", "security", "remove-trusted-cert", "-d", &cert_path],
        )?;
        state.installed = false;
        Ok(())
    }

    pub(super) fn cleanup_installed_trust(state: &mut MacTrustState) -> Result<(), String> {
        let keychain_path = state.keychain.to_string_lossy().into_owned();
        let mut errors = Vec::new();

        if state.installed {
            match keychain_contains_cert(state) {
                Ok(true) => {
                    if let Err(error) = remove_trust(state) {
                        errors.push(error);
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    errors.push(format!("could not inspect the temporary keychain: {error}"));
                    if let Err(error) = remove_trust(state) {
                        errors.push(error);
                    }
                }
            }
        }

        if state.search_list_modified
            && let Err(error) = set_search_list_exact(&state.prior_search)
        {
            errors.push(error);
        }

        if state.keychain_created
            && state.keychain.exists()
            && let Err(error) = run_checked(
                "sudo",
                &["-n", "security", "delete-keychain", &keychain_path],
            )
        {
            errors.push(error);
        }

        state.cleaned = errors.is_empty();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn keychain_contains_cert(state: &MacTrustState) -> Result<bool, String> {
        if !state.keychain.exists() {
            return Ok(false);
        }
        let keychain_path = state.keychain.to_string_lossy().into_owned();
        let output = run_checked_stdout(
            "security",
            &["find-certificate", "-a", "-p", &keychain_path],
        )?;
        Ok(output.contains("BEGIN CERTIFICATE"))
    }

    fn combine_rollback(error: String, rollback: Result<(), String>) -> String {
        match rollback {
            Ok(()) => error,
            Err(rollback) => format!("{error}; rollback also failed: {rollback}"),
        }
    }

    fn read_search_list() -> Result<Vec<String>, String> {
        let output = run_checked_stdout("security", &["list-keychains", "-d", "user"])?;
        Ok(parse_search_list(&output))
    }

    fn search_list_args(prior: &[String]) -> Vec<String> {
        let mut args = vec![
            "list-keychains".to_owned(),
            "-d".to_owned(),
            "user".to_owned(),
            "-s".to_owned(),
        ];
        args.extend(prior.iter().cloned());
        args
    }

    fn set_search_list(keychain: &str, prior: &[String]) -> Result<(), String> {
        let mut values = Vec::with_capacity(prior.len() + 1);
        values.push(keychain.to_owned());
        values.extend(prior.iter().cloned());
        let args = search_list_args(&values);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_checked("security", &args).map(|_| ())
    }

    fn set_search_list_exact(prior: &[String]) -> Result<(), String> {
        let args = search_list_args(prior);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_checked("security", &args)?;
        let observed = read_search_list()?;
        if observed != prior {
            return Err("could not restore the prior keychain search list".to_owned());
        }
        Ok(())
    }

    pub(super) fn parse_search_list(output: &str) -> Vec<String> {
        output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_matches('"').to_owned())
            .collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn state() -> MacProxyState {
            MacProxyState {
                service: "Wi-Fi".to_owned(),
                service_id: "A1B2-C3D4".to_owned(),
                proxies_present: true,
                https_enable: MacProxyValue::Boolean(true),
                https_host: MacProxyValue::String("proxy.example".to_owned()),
                https_port: MacProxyValue::Integer(8080),
                https_authenticated: MacProxyValue::Boolean(false),
                exceptions: MacProxyValue::StringArray(Vec::new()),
            }
        }

        #[test]
        fn rollback_script_preserves_absent_and_typed_values() {
            let script = rollback_script(&state()).expect("rollback script");
            assert!(script.contains("d.add HTTPSEnable ? true\n"));
            assert!(script.contains("d.add HTTPSProxy - \"proxy.example\"\n"));
            assert!(script.contains("d.add HTTPSPort # 8080\n"));
            assert!(script.contains("d.add HTTPSProxyAuthenticated ? false\n"));
            assert!(script.contains("d.add ExceptionsList *\n"));
            assert!(script.contains("set /NetworkServices/A1B2-C3D4/Proxies\n"));
            assert!(script.contains("commit\napply\nunlock\nquit\n"));

            let mut absent = state();
            absent.https_host = MacProxyValue::Absent;
            let script = rollback_script(&absent).expect("rollback script");
            assert!(script.contains("d.remove HTTPSProxy\n"));
            assert!(!script.contains("d.add HTTPSProxy -"));
        }

        #[test]
        fn typed_values_and_unsafe_auth_are_detected_without_secrets() {
            let pairs = vec![
                (
                    CFString::new("HTTPSProxy"),
                    CFString::new("proxy.example").as_CFType(),
                ),
                (CFString::new("HTTPSPort"), CFNumber::from(8080).as_CFType()),
                (
                    CFString::new("HTTPSProxyAuthenticated"),
                    CFBoolean::false_value().as_CFType(),
                ),
                (
                    CFString::new("ExceptionsList"),
                    CFArray::from_CFTypes(&[CFString::new("dl.alloto.ai")]).as_CFType(),
                ),
            ];
            let proxies = CFDictionary::from_CFType_pairs(&pairs);
            assert!(refuse_unsafe_auth(&proxies).is_ok());
            assert_eq!(
                read_named_value(Some(&proxies), "HTTPSProxy").expect("proxy"),
                MacProxyValue::String("proxy.example".to_owned())
            );
            assert_eq!(
                read_named_value(Some(&proxies), "HTTPSPort").expect("port"),
                MacProxyValue::Integer(8080)
            );
            assert_eq!(
                read_named_value(Some(&proxies), "HTTPSProxyAuthenticated").expect("auth flag"),
                MacProxyValue::Boolean(false)
            );
            assert_eq!(
                read_named_value(Some(&proxies), "ExceptionsList").expect("exceptions"),
                MacProxyValue::StringArray(vec!["dl.alloto.ai".to_owned()])
            );

            let credential = CFDictionary::from_CFType_pairs(&[(
                CFString::new("ProxyUser"),
                CFString::new("user").as_CFType(),
            )]);
            assert!(refuse_unsafe_auth(&credential).is_err());

            let embedded = CFDictionary::from_CFType_pairs(&[(
                CFString::new("HTTPSProxy"),
                CFString::new("user:pass@proxy.example").as_CFType(),
            )]);
            assert!(refuse_unsafe_auth(&embedded).is_err());

            let authenticated = CFDictionary::from_CFType_pairs(&[(
                CFString::new("HTTPSProxyAuthenticated"),
                CFBoolean::true_value().as_CFType(),
            )]);
            assert!(refuse_unsafe_auth(&authenticated).is_err());
        }

        #[test]
        fn empty_prior_search_list_uses_a_bare_set_command() {
            assert_eq!(
                search_list_args(&[]),
                vec!["list-keychains", "-d", "user", "-s"]
            );
        }

        #[test]
        fn scutil_values_reject_unroundtrippable_input() {
            assert!(scutil_quote("proxy.example").is_ok());
            assert_eq!(scutil_quote("").expect("empty string"), "\"\"");
            assert!(scutil_quote("bad\"value").is_err());
            assert!(scutil_quote("bad\\value").is_err());
        }

        #[test]
        fn unsafe_service_id_is_rejected() {
            let mut state = state();
            state.service_id = "../../bad".to_owned();
            assert!(rollback_script(&state).is_err());
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;

    use std::collections::BTreeSet;

    use std::ffi::c_void;
    use windows_registry::{CURRENT_USER, Key, Value};

    use windows_sys::Win32::{
        Foundation::{CRYPT_E_NOT_FOUND, ERROR_NO_MORE_ITEMS},
        Security::Cryptography::{
            CERT_FIND_HASH, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER,
            CRYPT_INTEGER_BLOB, CertCloseStore, CertFindCertificateInStore,
            CertFreeCertificateContext, CertOpenStore, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
        },
        System::Registry::{RegEnumValueW, RegQueryInfoKeyW},
    };

    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    pub(super) struct WinProxyState {
        enable: Option<Value>,
        server: Option<Value>,
        override_list: Option<Value>,
    }

    pub(super) fn snapshot() -> Result<WinProxyState, String> {
        let key = open_key()?;
        snapshot_key(&key)
    }

    fn snapshot_key(key: &Key) -> Result<WinProxyState, String> {
        let names = registry_value_names(key)?;
        refuse_credential_names(&names)?;
        let names: BTreeSet<String> = names.into_iter().collect();
        let enable = snapshot_value(key, &names, "ProxyEnable")?;
        let server = snapshot_value(key, &names, "ProxyServer")?;
        if let Some(server) = &server {
            let text = String::try_from(server.clone())
                .map_err(|_| "ProxyServer has an unsupported native type".to_owned())?;
            if text.contains('@') {
                return Err("refusing to replace a proxy URL that embeds credentials".to_owned());
            }
        }
        let override_list = snapshot_value(key, &names, "ProxyOverride")?;
        Ok(WinProxyState {
            enable,
            server,
            override_list,
        })
    }

    fn snapshot_value(
        key: &Key,
        names: &BTreeSet<String>,
        name: &str,
    ) -> Result<Option<Value>, String> {
        let Some(actual) = names.iter().find(|value| value.eq_ignore_ascii_case(name)) else {
            return Ok(None);
        };
        key.get_value(actual).map(Some).map_err(|error| {
            format!(
                "could not read registry value {actual}: {}",
                error.message()
            )
        })
    }

    fn refuse_credential_names(names: &[String]) -> Result<(), String> {
        for name in names {
            let lower = name.to_ascii_lowercase();
            if lower.contains("user") || lower.contains("pass") || lower.contains("credential") {
                return Err(format!(
                    "refusing to replace authenticated proxy setting {name}"
                ));
            }
        }
        Ok(())
    }

    pub(super) fn set(port: u16, bypass: &[&str]) -> Result<(), String> {
        let key = open_key_for_write()?;
        key.set_u32("ProxyEnable", 1)
            .map_err(|error| format!("could not set ProxyEnable: {}", error.message()))?;
        let server = format!("127.0.0.1:{port}");
        key.set_string("ProxyServer", &server)
            .map_err(|error| format!("could not set ProxyServer: {}", error.message()))?;
        if bypass.is_empty() {
            remove_if_present(&key, "ProxyOverride")?;
        } else {
            key.set_string("ProxyOverride", bypass.join(";"))
                .map_err(|error| format!("could not set ProxyOverride: {}", error.message()))?;
        }
        verify_current(&key, port, bypass)
    }

    fn verify_current(key: &Key, port: u16, bypass: &[&str]) -> Result<(), String> {
        let enable = key
            .get_value("ProxyEnable")
            .map_err(|error| format!("ProxyEnable was not applied: {}", error.message()))?;
        if enable != Value::from(1u32) {
            return Err("ProxyEnable is not the loopback test value".to_owned());
        }
        let server = key
            .get_value("ProxyServer")
            .map_err(|error| format!("ProxyServer was not applied: {}", error.message()))?;
        let expected_server = format!("127.0.0.1:{port}");
        if server != Value::from(expected_server.as_str()) {
            return Err("ProxyServer is not the loopback test value".to_owned());
        }
        if bypass.is_empty() {
            if value_names_contains(key, "ProxyOverride")? {
                return Err("ProxyOverride was not removed".to_owned());
            }
        } else {
            let override_list = key
                .get_value("ProxyOverride")
                .map_err(|error| format!("ProxyOverride was not applied: {}", error.message()))?;
            let expected_override = bypass.join(";");
            if override_list != Value::from(expected_override.as_str()) {
                return Err("ProxyOverride is not the expected bypass list".to_owned());
            }
        }
        Ok(())
    }

    pub(super) fn restore(state: &WinProxyState) -> Result<(), String> {
        let key = open_key_for_write()?;
        let mut errors = Vec::new();
        for (name, value) in [
            ("ProxyEnable", &state.enable),
            ("ProxyServer", &state.server),
            ("ProxyOverride", &state.override_list),
        ] {
            let result = match value {
                Some(value) => key
                    .set_value(name, value)
                    .map_err(|error| format!("could not restore {name}: {}", error.message())),
                None => remove_if_present(&key, name),
            };
            if let Err(error) = result {
                errors.push(error);
            }
        }

        match snapshot_key(&key) {
            Ok(observed) if observed == *state => {}
            Ok(_) => {
                errors.push("could not restore the prior Internet Settings proxy values".to_owned())
            }
            Err(error) => errors.push(format!(
                "could not verify the restored proxy values: {error}"
            )),
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    impl PartialEq for WinProxyState {
        fn eq(&self, other: &Self) -> bool {
            self.enable == other.enable
                && self.server == other.server
                && self.override_list == other.override_list
        }
    }

    impl Eq for WinProxyState {}

    fn open_key() -> Result<Key, String> {
        CURRENT_USER
            .open(KEY)
            .map_err(|error| format!("could not open Internet Settings: {}", error.message()))
    }

    fn open_key_for_write() -> Result<Key, String> {
        CURRENT_USER.create(KEY).map_err(|error| {
            format!(
                "could not open Internet Settings for write: {}",
                error.message()
            )
        })
    }

    fn remove_if_present(key: &Key, name: &str) -> Result<(), String> {
        if value_names_contains(key, name)? {
            key.remove_value(name)
                .map_err(|error| format!("could not remove {name}: {}", error.message()))?;
        }
        Ok(())
    }

    fn value_names_contains(key: &Key, name: &str) -> Result<bool, String> {
        Ok(registry_value_names(key)?
            .iter()
            .any(|value| value.eq_ignore_ascii_case(name)))
    }

    fn registry_value_names(key: &Key) -> Result<Vec<String>, String> {
        let mut count = 0_u32;
        let mut max_name = 0_u32;
        let result = unsafe {
            RegQueryInfoKeyW(
                key.as_raw(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut count,
                &mut max_name,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if result != 0 {
            return Err(format!("RegQueryInfoKeyW failed with {result}"));
        }

        let mut names = Vec::with_capacity(count as usize);
        let mut buffer = vec![0_u16; max_name as usize + 1];
        for index in 0..count {
            let mut length = buffer.len() as u32;
            let result = unsafe {
                RegEnumValueW(
                    key.as_raw(),
                    index,
                    buffer.as_mut_ptr(),
                    &mut length,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if result == ERROR_NO_MORE_ITEMS {
                break;
            }
            if result != 0 {
                return Err(format!("RegEnumValueW failed with {result}"));
            }
            names.push(String::from_utf16_lossy(&buffer[..length as usize]));
        }
        Ok(names)
    }

    pub(super) struct WinTrustState {
        thumbprint: String,
        sha1: [u8; 20],
        installed: bool,
    }

    impl Drop for WinTrustState {
        fn drop(&mut self) {
            if self.installed
                && let Err(error) = remove_trust(self)
            {
                eprintln!("native Windows trust cleanup failed during drop: {error}");
            }
        }
    }

    pub(super) fn install_trust(ca_der: &[u8], temp: &TempDir) -> Result<WinTrustState, String> {
        use sha1::{Digest, Sha1};

        let digest = Sha1::digest(ca_der);
        let sha1: [u8; 20] = digest.into();
        let thumbprint = sha1
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        if certificate_present(&sha1)? {
            return Err(
                "refusing to install a test root whose thumbprint already exists".to_owned(),
            );
        }
        let ca_path = temp.path().join("native-ca.der");
        fs::write(&ca_path, ca_der)
            .map_err(|error| format!("write {}: {error}", ca_path.display()))?;
        let ca_path = ca_path.to_string_lossy().into_owned();

        // Arm cleanup before certutil can touch the store.
        let mut state = WinTrustState {
            thumbprint,
            sha1,
            installed: true,
        };
        if let Err(error) = run_checked("certutil", &["-user", "-addstore", "Root", &ca_path]) {
            return Err(combine_rollback(
                format!("certutil addstore failed: {error}"),
                remove_trust(&mut state),
            ));
        }
        match certificate_present(&state.sha1) {
            Ok(true) => Ok(state),
            Ok(false) => Err(combine_rollback(
                "certutil did not add the test root to CurrentUser Root".to_owned(),
                remove_trust(&mut state),
            )),
            Err(error) => Err(combine_rollback(
                format!("could not verify the test root in CurrentUser Root: {error}"),
                remove_trust(&mut state),
            )),
        }
    }

    pub(super) fn remove_trust(state: &mut WinTrustState) -> Result<(), String> {
        if !state.installed {
            return Ok(());
        }
        if certificate_present(&state.sha1)? {
            run_checked(
                "certutil",
                &["-user", "-delstore", "Root", state.thumbprint.as_str()],
            )?;
        }
        if certificate_present(&state.sha1)? {
            return Err("certutil did not remove the test root from CurrentUser Root".to_owned());
        }
        state.installed = false;
        Ok(())
    }

    fn combine_rollback(error: String, rollback: Result<(), String>) -> String {
        match rollback {
            Ok(()) => error,
            Err(rollback) => format!("{error}; rollback also failed: {rollback}"),
        }
    }

    fn certificate_present(sha1: &[u8; 20]) -> Result<bool, String> {
        let store_name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_CURRENT_USER,
                store_name.as_ptr() as *const c_void,
            )
        };
        if store.is_null() {
            return Err(format!(
                "CertOpenStore failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let blob = CRYPT_INTEGER_BLOB {
            cbData: sha1.len() as u32,
            pbData: sha1.as_ptr() as *mut u8,
        };
        let context = unsafe {
            CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_HASH,
                &blob as *const CRYPT_INTEGER_BLOB as *const c_void,
                std::ptr::null(),
            )
        };
        let find_error = std::io::Error::last_os_error();
        let found = !context.is_null();
        if found {
            unsafe {
                CertFreeCertificateContext(context);
            }
        }
        let closed = unsafe { CertCloseStore(store, 0) };
        if closed == 0 {
            return Err(format!(
                "CertCloseStore failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if found {
            return Ok(true);
        }
        if find_error.raw_os_error() == Some(CRYPT_E_NOT_FOUND) {
            Ok(false)
        } else {
            Err(format!("CertFindCertificateInStore failed: {find_error}"))
        }
    }
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    #[test]
    fn certificate_failure_detection_accepts_platform_messages() {
        assert!(is_certificate_verification_failure(
            "error sending request: invalid peer certificate: UnknownIssuer"
        ));
        assert!(is_certificate_verification_failure(
            "The certificate for this server is invalid."
        ));
        assert!(!is_certificate_verification_failure(
            "proxy configuration is invalid"
        ));
        assert!(!is_certificate_verification_failure("test DNS disabled"));
    }

    fn resolved_proxy(port: u16, bypass: &str) -> ResolvedProxy {
        ResolvedProxy {
            http: None,
            https: Some(ProxyEndpoint {
                url: format!("http://127.0.0.1:{port}"),
                username: None,
                password: None,
            }),
            no_proxy: Some(NoProxySource::Platform(bypass.to_owned())),
        }
    }

    #[test]
    fn sha1_digest_converts_to_fixed_array() {
        use sha1::{Digest, Sha1};

        let digest: [u8; 20] = Sha1::digest(b"alloto").into();
        assert_eq!(digest.len(), 20);
    }

    #[test]
    fn native_proxy_validation_accepts_only_the_fixture_endpoint() {
        for (phase, bypass) in [
            (Phase::Untrusted, "*"),
            (Phase::Proxied, NON_MATCHING_BYPASS),
            (Phase::Bypass, "dl.alloto.ai;<local>"),
            (Phase::HostnameMismatch, "*;<local>"),
            (Phase::PostDelete, "*"),
        ] {
            assert!(
                validate_native_proxy(&resolved_proxy(3128, bypass), phase, 3128).is_ok(),
                "phase {phase:?}"
            );
        }

        assert!(
            validate_native_proxy(&resolved_proxy(3128, "*;<local>"), Phase::Untrusted, 3128)
                .is_ok()
        );
        assert!(
            validate_native_proxy(
                &resolved_proxy(3128, "example.invalid;<local>"),
                Phase::Proxied,
                3128
            )
            .is_ok()
        );
        assert!(validate_native_proxy(&resolved_proxy(3129, "*"), Phase::Untrusted, 3128).is_err());
        assert!(
            validate_native_proxy(&resolved_proxy(3128, NATIVE_HOST), Phase::Proxied, 3128)
                .is_err()
        );
        assert!(
            validate_native_proxy(&resolved_proxy(3128, "other.example"), Phase::Bypass, 3128)
                .is_err()
        );

        let mut credentialed = resolved_proxy(3128, "*");
        credentialed.https.as_mut().expect("https proxy").username = Some("user".to_owned());
        assert!(validate_native_proxy(&credentialed, Phase::Untrusted, 3128).is_err());

        let mut credentialed = resolved_proxy(3128, "*");
        credentialed.https.as_mut().expect("https proxy").password = Some("secret".to_owned());
        assert!(validate_native_proxy(&credentialed, Phase::Untrusted, 3128).is_err());

        let mut credentialed = resolved_proxy(3128, "*");
        credentialed.http = Some(ProxyEndpoint {
            url: "http://127.0.0.1:3128".to_owned(),
            username: Some("user".to_owned()),
            password: None,
        });
        assert!(validate_native_proxy(&credentialed, Phase::Untrusted, 3128).is_err());

        let mut environment = resolved_proxy(3128, "*");
        environment.no_proxy = Some(NoProxySource::Environment("*".to_owned()));
        assert!(validate_native_proxy(&environment, Phase::Untrusted, 3128).is_err());

        let mut missing = resolved_proxy(3128, "*");
        missing.https = None;
        assert!(validate_native_proxy(&missing, Phase::Untrusted, 3128).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_search_list_parsing_strips_quotes() {
        assert_eq!(
            macos::parse_search_list("    \"/Users/runner/Library/Keychains/login.keychain-db\"\n"),
            vec!["/Users/runner/Library/Keychains/login.keychain-db"]
        );
    }
}
