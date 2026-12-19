//! Native macOS/Windows trust and proxy integration coverage.
//!
//! This module is intentionally inert unless the GitHub Actions workflow opts
//! in. It mutates only ephemeral, explicitly snapshotted host state:
//!
//! * the active service's HTTPS proxy and bypass list through `networksetup`
//!   (`sudo -n networksetup`) on macOS;
//! * `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
//!   `ProxyEnable`/`ProxyServer`/`ProxyOverride` on Windows;
//! * one temporary keychain and user trust entry on macOS (`security
//!   add-trusted-cert`), or the CurrentUser Root store on Windows (`certutil
//!   -user -addstore Root`).
//!
//! The TLS and CONNECT servers live on loopback only. The child process uses
//! the production platform verifier and the production platform proxy reader;
//! a test-only loopback DNS map lets the fixed catalog host reach the fixture.
//! No test root, proxy value, PAC/WPAD setting, or credential-store entry is
//! injected into the native path.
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
    HttpRequest, HttpTransport, ReqwestTransport, TransportConfig, proxy::PlatformProxySettings,
};

use super::{
    ARTIFACT, CertMaterial, INHERITED_ENV_KEYS, Scenario, World, check_fixture_update,
    spawn_and_wait,
};

const OPT_IN_ENV: &str = "ALLOTO_NATIVE_PLATFORM_TEST";
const CHILD_ENV: &str = "ALLOTO_NATIVE_PLATFORM_CHILD";
const PHASE_ENV: &str = "ALLOTO_NATIVE_PLATFORM_PHASE";
const DL_PORT_ENV: &str = "ALLOTO_NATIVE_PLATFORM_DL_PORT";
const CHILD_TEST_NAME: &str = "proxy_tests::native_platform_tests::native_child";
const SENTINEL: &str = "ALLOTO_NATIVE_PLATFORM_CHILD_OK";

const NATIVE_HOST: &str = "dl.alloto.ai";
const NATIVE_PROBE: &str = "https://dl.alloto.ai/probe";
const NON_MATCHING_BYPASS: &str = "example.invalid";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Untrusted,
    Proxied,
    Bypass,
    PostDelete,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Proxied => "proxied",
            Self::Bypass => "bypass",
            Self::PostDelete => "post-delete",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "untrusted" => Some(Self::Untrusted),
            "proxied" => Some(Self::Proxied),
            "bypass" => Some(Self::Bypass),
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
        run_child(Phase::Untrusted, world.dl_addr.port())?;

        let installed = TrustMutation::install(&material.ca_der, &temp)?;
        trust = Some(installed);
        settle();

        proxy.set(world.proxy_addr.port(), &[NON_MATCHING_BYPASS])?;
        settle();
        clear_records(&world);
        run_child(Phase::Proxied, world.dl_addr.port())?;
        assert_proxied(&world)?;

        proxy.set(world.proxy_addr.port(), &[NATIVE_HOST])?;
        settle();
        clear_records(&world);
        run_child(Phase::Bypass, world.dl_addr.port())?;
        assert_bypassed(&world)?;

        // Restore the wildcard bypass before removing trust so the final
        // check is direct and unrelated runner traffic stays off the loopback
        // proxy while cleanup completes.
        proxy.set(world.proxy_addr.port(), &["*"])?;
        settle();

        let trust = trust.as_mut().expect("trust installed");
        trust.remove()?;
        settle();

        // A fresh child process and client must reject the same fixture after
        // the only trust entry is gone.
        run_child(Phase::PostDelete, world.dl_addr.port())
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

fn run_child(phase: Phase, dl_port: u16) -> Result<(), String> {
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
        .env(DL_PORT_ENV, dl_port.to_string());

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
    let phase = env::var(PHASE_ENV)
        .ok()
        .and_then(|value| Phase::parse(&value))
        .ok_or_else(|| "missing native test phase".to_owned())?;
    let port: u16 = env::var(DL_PORT_ENV)
        .map_err(|_| "missing loopback origin port".to_owned())?
        .parse()
        .map_err(|_| "loopback origin port is not a number".to_owned())?;

    let config = TransportConfig {
        connect_timeout: Duration::from_secs(4),
        request_timeout: Duration::from_secs(10),
        user_agent: "alloto-updater-native-platform-test".to_owned(),
    };
    let mapping = Arc::new(LoopbackDns::new([(
        NATIVE_HOST,
        SocketAddr::from(([127, 0, 0, 1], port)),
    )]));
    let transport = ReqwestTransport::new_with_platform_and_loopback(&config, mapping)
        .map_err(|error| format!("transport: {error}"))?;

    match phase {
        Phase::Untrusted | Phase::PostDelete => {
            let request = HttpRequest {
                url: NATIVE_PROBE.to_owned(),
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
        macos::remove_trust(&self.state)?;
        self.removed = true;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<(), String> {
        if self.cleaned {
            return Ok(());
        }
        if self.removed {
            macos::cleanup_trust(&self.state)?;
        } else {
            macos::cleanup_installed_trust(&self.state)?;
        }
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
        windows::remove_trust(&self.state)?;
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
    use super::*;

    pub(super) struct MacProxyState {
        service: String,
        enabled: bool,
        server: String,
        port: u16,
        bypass: Vec<String>,
    }

    impl MacProxyState {
        pub(super) fn service(&self) -> &str {
            &self.service
        }
    }

    pub(super) fn snapshot() -> Result<MacProxyState, String> {
        let service = active_service()?;
        read_state(&service)
    }

    fn read_state(service: &str) -> Result<MacProxyState, String> {
        let proxy = run_checked_stdout("networksetup", &["-getsecurewebproxy", service])?;
        let mut enabled = false;
        let mut server = String::new();
        let mut port = 0_u16;
        let mut authenticated = false;
        for line in proxy.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "Enabled" => enabled = value.eq_ignore_ascii_case("yes"),
                "Server" => server = value.to_owned(),
                "Port" => {
                    port = value
                        .parse()
                        .map_err(|_| "networksetup returned a non-numeric proxy port".to_owned())?
                }
                "Authenticated Proxy Enabled" => {
                    authenticated = !value.is_empty() && value != "0";
                }
                _ => {}
            }
        }
        if authenticated {
            return Err(
                "refusing to replace an authenticated HTTPS proxy that cannot be restored"
                    .to_owned(),
            );
        }

        let bypass_output =
            run_checked_stdout("networksetup", &["-getproxybypassdomains", service])?;
        let bypass = bypass_output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .filter(|line| !line.starts_with("There aren't any bypass domains"))
            .map(str::to_owned)
            .collect();

        Ok(MacProxyState {
            service: service.to_owned(),
            enabled,
            server,
            port,
            bypass,
        })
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
        let state = read_state(service)?;
        if !state.enabled || state.server != "127.0.0.1" || state.port != port {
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
        if state.server.is_empty() {
            sudo_networksetup(&[
                "-setsecurewebproxy",
                &state.service,
                "",
                &state.port.to_string(),
            ])?;
        } else {
            sudo_networksetup(&[
                "-setsecurewebproxy",
                &state.service,
                &state.server,
                &state.port.to_string(),
            ])?;
        }
        sudo_networksetup(&[
            "-setsecurewebproxystate",
            &state.service,
            if state.enabled { "on" } else { "off" },
        ])?;
        let bypass: Vec<&str> = state.bypass.iter().map(String::as_str).collect();
        set_bypass(&state.service, &bypass)?;

        let observed = read_state(&state.service)?;
        if observed.enabled != state.enabled
            || observed.server != state.server
            || observed.port != state.port
            || observed.bypass != state.bypass
        {
            return Err(format!(
                "could not restore the prior HTTPS proxy state on {}",
                state.service
            ));
        }
        Ok(())
    }

    fn sudo_networksetup(args: &[&str]) -> Result<(), String> {
        let mut command = vec!["-n", "networksetup"];
        command.extend_from_slice(args);
        run_checked("sudo", &command).map(|_| ())
    }

    pub(super) struct MacTrustState {
        keychain: PathBuf,
        prior_search: Vec<String>,
        authdb: Vec<u8>,
        cert_file: PathBuf,
        installed: bool,
        keychain_created: bool,
    }

    pub(super) fn install_trust(ca_der: &[u8], temp: &TempDir) -> Result<MacTrustState, String> {
        let keychain = temp.path().join("native-trust.keychain-db");
        let cert_file = temp.path().join("native-ca.der");
        fs::write(&cert_file, ca_der)
            .map_err(|error| format!("write {}: {error}", cert_file.display()))?;

        let authdb = run_checked(
            "sudo",
            &[
                "-n",
                "security",
                "authorizationdb",
                "read",
                "com.apple.trust-settings.user",
            ],
        )?
        .stdout;
        let prior_search = read_search_list()?;

        let keychain_password = format!(
            "alloto-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| format!("system clock: {error}"))?
                .as_nanos()
        );
        let keychain_path = keychain.to_string_lossy().into_owned();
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
        set_search_list(&keychain_path, &prior_search)?;

        let mut state = MacTrustState {
            keychain,
            prior_search,
            authdb,
            cert_file,
            installed: false,
            keychain_created: true,
        };

        if let Err(error) = with_user_trust_editing_allowed(&state.authdb, || {
            run_checked(
                "security",
                &[
                    "add-trusted-cert",
                    "-r",
                    "trustRoot",
                    "-k",
                    &keychain_path,
                    &state.cert_file.to_string_lossy(),
                ],
            )
        }) {
            return Err(combine_rollback(
                format!("temporary user-trust install failed: {error}"),
                cleanup_trust(&state),
            ));
        }

        state.installed = true;
        let found = run_checked_stdout(
            "security",
            &["find-certificate", "-a", "-p", &keychain_path],
        );
        match found {
            Ok(output) if output.contains("BEGIN CERTIFICATE") => Ok(state),
            Ok(_) => Err(combine_rollback(
                "the temporary keychain did not contain the test CA".to_owned(),
                cleanup_installed_trust(&state),
            )),
            Err(error) => Err(combine_rollback(error, cleanup_installed_trust(&state))),
        }
    }

    pub(super) fn remove_trust(state: &MacTrustState) -> Result<(), String> {
        with_user_trust_editing_allowed(&state.authdb, || {
            run_checked(
                "security",
                &["remove-trusted-cert", &state.cert_file.to_string_lossy()],
            )
            .map(|_| ())
        })
    }

    pub(super) fn cleanup_trust(state: &MacTrustState) -> Result<(), String> {
        let keychain_path = state.keychain.to_string_lossy().into_owned();
        let mut errors = Vec::new();

        if let Err(error) = restore_authdb(&state.authdb) {
            errors.push(error);
        }
        if let Err(error) = set_search_list_exact(&state.prior_search) {
            errors.push(error);
        }
        if state.keychain_created
            && let Err(error) = run_checked("security", &["delete-keychain", &keychain_path])
        {
            errors.push(error);
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub(super) fn cleanup_installed_trust(state: &MacTrustState) -> Result<(), String> {
        let mut errors = Vec::new();
        if state.installed
            && let Err(error) = remove_trust(state)
        {
            errors.push(error);
        }
        if let Err(error) = cleanup_trust(state) {
            errors.push(error);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn combine_rollback(error: String, rollback: Result<(), String>) -> String {
        match rollback {
            Ok(()) => error,
            Err(rollback) => format!("{error}; rollback also failed: {rollback}"),
        }
    }

    fn restore_authdb(prior: &[u8]) -> Result<(), String> {
        run_checked_with_input(
            "sudo",
            &[
                "-n",
                "security",
                "authorizationdb",
                "write",
                "com.apple.trust-settings.user",
            ],
            prior,
        )
        .map(|_| ())
    }

    fn with_user_trust_editing_allowed<T>(
        prior: &[u8],
        action: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        run_checked(
            "sudo",
            &[
                "-n",
                "security",
                "authorizationdb",
                "write",
                "com.apple.trust-settings.user",
                "allow",
            ],
        )?;
        let result = action();
        let restore = restore_authdb(prior);
        match (result, restore) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), Ok(())) => Err(error),
            (Ok(_), Err(error)) => Err(format!(
                "could not restore the trust authorization rule: {error}"
            )),
            (Err(error), Err(restore)) => Err(format!(
                "{error}; could not restore the trust authorization rule: {restore}"
            )),
        }
    }

    fn read_search_list() -> Result<Vec<String>, String> {
        let output = run_checked_stdout("security", &["list-keychains", "-d", "user"])?;
        Ok(parse_search_list(&output))
    }

    fn set_search_list(keychain: &str, prior: &[String]) -> Result<(), String> {
        let mut args = vec!["list-keychains", "-d", "user", "-s", keychain];
        args.extend(prior.iter().map(String::as_str));
        run_checked("security", &args).map(|_| ())
    }

    fn set_search_list_exact(prior: &[String]) -> Result<(), String> {
        let mut args = vec!["list-keychains", "-d", "user", "-s"];
        args.extend(prior.iter().map(String::as_str));
        if prior.is_empty() {
            return Err("refusing to clear the entire keychain search list".to_owned());
        }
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
}

#[cfg(windows)]
mod windows {
    use super::*;

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RegValue {
        kind: String,
        data: String,
    }

    pub(super) struct WinProxyState {
        enable: Option<RegValue>,
        server: Option<RegValue>,
        override_list: Option<RegValue>,
    }

    pub(super) fn snapshot() -> Result<WinProxyState, String> {
        for name in ["ProxyUser", "ProxyPass"] {
            if query_value(name)?.is_some() {
                return Err(format!(
                    "refusing to replace authenticated proxy setting {name}"
                ));
            }
        }
        let enable = query_value("ProxyEnable")?;
        let server = query_value("ProxyServer")?;
        if let Some(server) = &server {
            if server.data.contains('@') {
                return Err("refusing to replace a proxy URL that embeds credentials".to_owned());
            }
        }
        let override_list = query_value("ProxyOverride")?;
        for value in [&enable, &server, &override_list].into_iter().flatten() {
            if !matches!(
                value.kind.as_str(),
                "REG_SZ" | "REG_EXPAND_SZ" | "REG_DWORD"
            ) {
                return Err(format!(
                    "refusing to replace registry value with unsupported type {}",
                    value.kind
                ));
            }
        }
        Ok(WinProxyState {
            enable,
            server,
            override_list,
        })
    }

    pub(super) fn set(port: u16, bypass: &[&str]) -> Result<(), String> {
        add_value("ProxyEnable", "REG_DWORD", "1")?;
        add_value("ProxyServer", "REG_SZ", &format!("127.0.0.1:{port}"))?;
        if bypass.is_empty() {
            delete_value("ProxyOverride")?;
        } else {
            add_value("ProxyOverride", "REG_SZ", &bypass.join(";"))?;
        }
        verify_current(port, bypass)
    }

    fn verify_current(port: u16, bypass: &[&str]) -> Result<(), String> {
        let enable =
            query_value("ProxyEnable")?.ok_or_else(|| "ProxyEnable was not applied".to_owned())?;
        if enable.kind != "REG_DWORD" || !matches!(enable.data.as_str(), "0x1" | "1") {
            return Err("ProxyEnable is not the loopback test value".to_owned());
        }
        let server =
            query_value("ProxyServer")?.ok_or_else(|| "ProxyServer was not applied".to_owned())?;
        if server.data != format!("127.0.0.1:{port}") {
            return Err("ProxyServer is not the loopback test value".to_owned());
        }
        let override_list = query_value("ProxyOverride")?;
        let expected = if bypass.is_empty() {
            None
        } else {
            Some(bypass.join(";"))
        };
        if override_list.map(|value| value.data) != expected {
            return Err("ProxyOverride is not the expected bypass list".to_owned());
        }
        Ok(())
    }

    pub(super) fn restore(state: &WinProxyState) -> Result<(), String> {
        restore_value("ProxyEnable", &state.enable)?;
        restore_value("ProxyServer", &state.server)?;
        restore_value("ProxyOverride", &state.override_list)?;

        if query_value("ProxyEnable")? != state.enable
            || query_value("ProxyServer")? != state.server
            || query_value("ProxyOverride")? != state.override_list
        {
            return Err("could not restore the prior Internet Settings proxy values".to_owned());
        }
        Ok(())
    }

    fn restore_value(name: &str, value: &Option<RegValue>) -> Result<(), String> {
        match value {
            Some(value) => add_value(name, &value.kind, &value.data),
            None => delete_value(name),
        }
    }

    fn add_value(name: &str, kind: &str, data: &str) -> Result<(), String> {
        if !matches!(kind, "REG_SZ" | "REG_EXPAND_SZ" | "REG_DWORD") {
            return Err(format!(
                "refusing unsupported registry type {kind} for {name}"
            ));
        }
        run_checked(
            "reg",
            &["add", KEY, "/v", name, "/t", kind, "/d", data, "/f"],
        )
        .map(|_| ())
    }

    fn delete_value(name: &str) -> Result<(), String> {
        let output = run_command("reg", &["delete", KEY, "/v", name, "/f"])?;
        if output.status.success() {
            return Ok(());
        }
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if text.to_ascii_lowercase().contains("unable to find") {
            Ok(())
        } else {
            Err(command_failure("reg delete", &output))
        }
    }

    fn query_value(name: &str) -> Result<Option<RegValue>, String> {
        let output = run_command("reg", &["query", KEY, "/v", name])?;
        if !output.status.success() {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if text.to_ascii_lowercase().contains("unable to find") {
                return Ok(None);
            }
            return Err(command_failure("reg query", &output));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|error| format!("reg query output is not UTF-8: {error}"))?;
        let line = stdout
            .lines()
            .map(str::trim)
            .find(|line| line.split_whitespace().next() == Some(name))
            .ok_or_else(|| format!("reg query did not return {name}"))?;
        let rest = line
            .strip_prefix(name)
            .expect("line starts with the value name")
            .trim();
        let mut parts = rest.splitn(2, char::is_whitespace);
        let kind = parts
            .next()
            .filter(|kind| !kind.is_empty())
            .ok_or_else(|| format!("registry value {name} has no type"))?
            .to_owned();
        let data = parts.next().unwrap_or_default().trim().to_owned();
        Ok(Some(RegValue { kind, data }))
    }

    pub(super) struct WinTrustState {
        thumbprint: String,
        installed: bool,
    }

    pub(super) fn install_trust(ca_der: &[u8], temp: &TempDir) -> Result<WinTrustState, String> {
        use sha1::{Digest, Sha1};

        let thumbprint = Sha1::digest(ca_der)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        if certificate_present(&thumbprint)? {
            return Err(
                "refusing to install a test root whose thumbprint already exists".to_owned(),
            );
        }
        let ca_path = temp.path().join("native-ca.der");
        fs::write(&ca_path, ca_der)
            .map_err(|error| format!("write {}: {error}", ca_path.display()))?;
        let ca_path = ca_path.to_string_lossy().into_owned();
        if let Err(error) = run_checked("certutil", &["-user", "-addstore", "Root", &ca_path]) {
            if certificate_present(&thumbprint).unwrap_or(false) {
                let _ = std::process::Command::new("certutil")
                    .args(["-user", "-delstore", "Root", thumbprint.as_str()])
                    .output();
            }
            return Err(error);
        }
        match certificate_present(&thumbprint) {
            Ok(true) => {}
            Ok(false) => {
                let _ = std::process::Command::new("certutil")
                    .args(["-user", "-delstore", "Root", thumbprint.as_str()])
                    .output();
                return Err("certutil did not add the test root to CurrentUser Root".to_owned());
            }
            Err(error) => {
                let _ = std::process::Command::new("certutil")
                    .args(["-user", "-delstore", "Root", thumbprint.as_str()])
                    .output();
                return Err(format!(
                    "could not verify the test root in CurrentUser Root: {error}"
                ));
            }
        }
        Ok(WinTrustState {
            thumbprint,
            installed: true,
        })
    }

    pub(super) fn remove_trust(state: &WinTrustState) -> Result<(), String> {
        if !state.installed {
            return Ok(());
        }
        if certificate_present(&state.thumbprint)? {
            run_checked(
                "certutil",
                &["-user", "-delstore", "Root", state.thumbprint.as_str()],
            )?;
        }
        if certificate_present(&state.thumbprint)? {
            return Err("certutil did not remove the test root from CurrentUser Root".to_owned());
        }
        Ok(())
    }

    fn certificate_present(thumbprint: &str) -> Result<bool, String> {
        let output = std::process::Command::new("certutil")
            .args(["-user", "-store", "Root", thumbprint])
            .output()
            .map_err(|error| format!("spawn certutil: {error}"))?;
        Ok(output.status.success())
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

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_search_list_parsing_strips_quotes() {
        assert_eq!(
            macos::parse_search_list("    \"/Users/runner/Library/Keychains/login.keychain-db\"\n"),
            vec!["/Users/runner/Library/Keychains/login.keychain-db"]
        );
    }
}
