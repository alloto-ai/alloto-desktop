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
//!   (`sudo -n security add-trusted-cert -d`), or the LocalMachine Root store
//!   on Windows (`certutil -f -addstore Root`, with exact presence checked
//!   through Crypt32; serial removal is gated by the same read-only
//!   `certutil -store Root <serial>` view requiring exactly one fixture match).
//!
//! The macOS proxy values are snapshotted as typed SystemConfiguration
//! preferences and rolled back through SCPreferences in a guarded `sudo -n`
//! child; `networksetup` is retained only for applying the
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
//! On macOS the harness also runs the real `security verify-cert` against the
//! exact fixture chain, and a direct production `/probe` immediately after the
//! temporary Admin trust entry is installed. That direct positive has no
//! `CONNECT` and no injected root, so it separates native trust visibility from
//! proxy routing. Trust removal is best-effort and bounded on the disposable
//! hosted VM: a timeout or a failed removal is reported as a warning, not as
//! the test's result. Proxy and keychain search-list restoration remain
//! independent, and `Drop` never repeats the long removal attempt.
//!
//! The opt-in is deliberately checked before any snapshot or command runs.
//! Normal local `cargo test` therefore only exercises the module's pure parser
//! helpers, a loopback routing check, and an untrusted-fixture rejection check;
//! it never snapshots or changes the developer's proxy, keychain,
//! certificate-store, authorization, or registry state.

#[cfg(target_os = "macos")]
use std::rc::Rc;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    env,
    error::Error as StdError,
    fs,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    HttpRequest, HttpResponse, HttpTransport, ReqwestTransport, TransportConfig, TransportFailure,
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
#[cfg(target_os = "macos")]
const MAC_PROXY_HELPER_ENV: &str = "ALLOTO_NATIVE_MAC_PROXY_HELPER";
#[cfg(target_os = "macos")]
const MAC_TRUST_HELPER_ENV: &str = "ALLOTO_NATIVE_MAC_TRUST_HELPER";
#[cfg(target_os = "macos")]
const MAC_TRUST_HELPER_PATH_ENV: &str = "ALLOTO_NATIVE_MAC_TRUST_PATH";
#[cfg(target_os = "macos")]
const MAC_TRUST_HELPER_TEST: &str =
    "proxy_tests::native_platform_tests::macos::trust_cleanup_child";
const NATIVE_HOST: &str = "dl.alloto.ai";
const NATIVE_PROBE: &str = "https://dl.alloto.ai/probe";
const FIXTURE_ARTIFACT_PATH: &str = "/desktop/v0.3.0/macos/aarch64/Alloto-macos-aarch64.dmg";
const FIXTURE_PRIMARY: &str =
    "https://dl.alloto.ai/desktop/v0.3.0/macos/aarch64/Alloto-macos-aarch64.dmg";
const FIXTURE_FALLBACK: &str = "https://github.com/alloto-labs/alloto-desktop/releases/download/v0.3.0/Alloto-macos-aarch64.dmg";
const FIXTURE_REDIRECT: &str = "https://objects.githubusercontent.com/alloto-test/artifact";
const HOP_EVIDENCE: &str = "native fixture hop";
const MISMATCH_HOST: &str = "wrong-host.invalid";
const MISMATCH_PROBE: &str = "https://wrong-host.invalid/probe";
const NON_MATCHING_BYPASS: &str = "example.invalid";
const FIXTURE_TEMP_PREFIX: &str = "alloto-native-platform-";
#[cfg(any(target_os = "macos", windows))]
const FIXTURE_CA_FILE: &str = "native-ca.der";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(target_os = "macos")]
const VERIFY_CERT_TIMEOUT: Duration = Duration::from_secs(30);
/// The disposable hosted VM only needs a bounded attempt. A stuck
/// `security remove-trusted-cert` must not consume the whole job or trigger a
/// second long retry from `Drop`.
#[cfg(target_os = "macos")]
const TRUST_REMOVE_TIMEOUT: Duration = Duration::from_secs(15);
/// Separately bound the caller's wait, including sudo and helper startup.
#[cfg(target_os = "macos")]
const TRUST_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Untrusted,
    DirectPositive,
    Proxied,
    Bypass,
    HostnameMismatch,
    PostDelete,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::DirectPositive => "direct-positive",
            Self::Proxied => "proxied",
            Self::Bypass => "bypass",
            Self::HostnameMismatch => "hostname-mismatch",
            Self::PostDelete => "post-delete",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "untrusted" => Some(Self::Untrusted),
            "direct-positive" => Some(Self::DirectPositive),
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

/// Windows Internet Settings can contain unrelated values such as `User Agent`
/// (the runner's Internet Explorer user-agent string). Only exact,
/// proxy-scoped credential names require a refusal; a substring of `user`,
/// `pass`, or `credential` is not enough. The value is never read.
#[cfg(any(windows, test))]
fn is_proxy_credential_value_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "proxyuser"
            | "proxypass"
            | "proxyusername"
            | "proxypassword"
            | "proxycredential"
            | "proxycredentials"
    )
}

#[cfg(any(windows, test))]
const WINDOWS_TRUST_STORE: &str = "Root";

/// The hosted Windows runner owns the machine Root store for this ephemeral
/// fixture. Both command builders intentionally omit `-user`.
#[cfg(any(windows, test))]
fn windows_addstore_args(ca_path: &str) -> [&str; 4] {
    ["-f", "-addstore", WINDOWS_TRUST_STORE, ca_path]
}

#[cfg(any(windows, test))]
fn windows_delstore_args(serial: &str) -> [&str; 3] {
    ["-delstore", WINDOWS_TRUST_STORE, serial]
}

/// Microsoft documents that `-store`/`-delstore` `CertId` matching spans every
/// listed identifier type and can produce multiple matches. This read-only
/// lookup uses the exact store and selector that deletion will use.
#[cfg(any(windows, test))]
fn windows_store_args(serial: &str) -> [&str; 3] {
    ["-store", WINDOWS_TRUST_STORE, serial]
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct CertutilStoreEntry {
    serial: String,
    thumbprint: String,
}

/// Allow only the English `certutil -store Root` response shapes we recognize.
/// This is human-readable output, not a stable API: reject other layouts,
/// including all CRL/CTL records, rather than risk treating them as no match.
#[cfg(any(windows, test))]
fn parse_certutil_store_output(
    stdout: &[u8],
    stderr: &[u8],
    incomplete: bool,
    exit_code: Option<i32>,
) -> Result<Vec<CertutilStoreEntry>, String> {
    if incomplete {
        return Err("certutil -store output was truncated or did not reach clean EOF".to_owned());
    }
    let stdout = certutil_store_lines(stdout)?;
    let stderr = certutil_store_lines(stderr)?;
    let Some((header, body)) = stdout.split_first() else {
        return Err("certutil -store did not report the Root store header".to_owned());
    };
    if !header.eq_ignore_ascii_case("Root \"Trusted Root Certification Authorities\"") {
        return Err("certutil -store did not report the Root store header".to_owned());
    }

    if exit_code != Some(0) {
        const NOT_FOUND: i32 = 0x80090011_u32 as i32; // NTE_NOT_FOUND
        const NO_MATCH: [&str; 2] = [
            "CertUtil: -store command FAILED: 0x80090011 (-2146893807 NTE_NOT_FOUND)",
            "CertUtil: Object was not found.",
        ];
        if exit_code == Some(NOT_FOUND)
            && ((body == NO_MATCH && stderr.is_empty()) || (body.is_empty() && stderr == NO_MATCH))
        {
            return Ok(Vec::new());
        }
        return Err(format!(
            "unrecognized certutil -store failure (exit code {exit_code:?})"
        ));
    }

    let Some((&"CertUtil: -store command completed successfully.", mut records)) =
        body.split_last()
    else {
        return Err("certutil -store did not report its success footer".to_owned());
    };
    if !stderr.is_empty() {
        return Err("certutil -store reported unexpected stderr".to_owned());
    }

    let mut entries = Vec::new();
    while !records.is_empty() {
        let [
            header,
            serial,
            issuer,
            not_before,
            not_after,
            subject,
            "Signature matches Public Key",
            "Root Certificate: Subject matches Issuer",
            thumbprint,
            rest @ ..,
        ] = records
        else {
            return Err("certutil -store returned an incomplete or unrecognized record".to_owned());
        };
        if !is_certutil_store_entry_start(header)
            || [
                (issuer, "Issuer:"),
                (not_before, "NotBefore:"),
                (not_after, "NotAfter:"),
                (subject, "Subject:"),
            ]
            .iter()
            .any(|(line, label)| output_value(line, label).is_none())
        {
            return Err("certutil -store returned an unrecognized certificate record".to_owned());
        }
        let (Some(serial), Some(thumbprint)) = (
            output_value(serial, "Serial Number:"),
            output_value(thumbprint, "Cert Hash(sha1):"),
        ) else {
            return Err("certutil -store record is missing its serial or SHA-1 hash".to_owned());
        };
        entries.push(CertutilStoreEntry {
            serial: normalize_store_hex(serial, None)?,
            thumbprint: normalize_store_hex(thumbprint, Some(40))?,
        });
        records = match rest {
            [
                "No key provider information",
                "Cannot find the certificate and private key for decryption.",
                rest @ ..,
            ]
            | ["No key provider information", rest @ ..] => rest,
            _ => rest,
        };
    }
    Ok(entries)
}

#[cfg(any(windows, test))]
fn certutil_store_lines(bytes: &[u8]) -> Result<Vec<&str>, String> {
    if (!bytes.is_empty() && !bytes.ends_with(b"\n"))
        || !bytes
            .iter()
            .all(|byte| matches!(byte, b' '..=b'~' | b'\t' | b'\r' | b'\n'))
    {
        return Err("certutil -store output is not a complete English text listing".to_owned());
    }
    let text = std::str::from_utf8(bytes).expect("checked ASCII");
    Ok(text
        .lines()
        .map(|line| line.trim_matches([' ', '\t']))
        .filter(|line| !line.is_empty())
        .collect())
}

#[cfg(any(windows, test))]
fn is_certutil_store_entry_start(line: &str) -> bool {
    line.strip_prefix("================ Certificate ")
        .and_then(|line| line.strip_suffix(" ================"))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(any(windows, test))]
fn output_value<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    let (head, rest) = line.split_at_checked(label.len())?;
    let value = rest.trim_matches([' ', '\t']);
    (head.eq_ignore_ascii_case(label) && !value.is_empty() && !value.contains('\r'))
        .then_some(value)
}

#[cfg(any(windows, test))]
fn normalize_store_hex(value: &str, expected_len: Option<usize>) -> Result<String, String> {
    let mut hex = String::new();
    for character in value.chars() {
        if character.is_ascii_hexdigit() {
            hex.push(character.to_ascii_lowercase());
        } else if !character.is_ascii_whitespace() {
            return Err("certutil -store field is not hexadecimal".to_owned());
        }
    }
    if hex.len() < 2 || !hex.len().is_multiple_of(2) {
        return Err("certutil -store field is not a complete hexadecimal value".to_owned());
    }
    if let Some(expected) = expected_len
        && hex.len() != expected
    {
        return Err("certutil -store SHA-1 value has an unexpected length".to_owned());
    }
    Ok(hex)
}

/// Deletion is allowed only when the same selector/store view contains exactly
/// one certificate and that certificate is the fixture.
#[cfg(any(windows, test))]
fn require_unique_fixture_match(
    entries: &[CertutilStoreEntry],
    fixture_serial: &str,
    fixture_thumbprint: &str,
) -> Result<(), String> {
    if entries.len() != 1 {
        return Err(format!(
            "certutil serial selector matched {} LocalMachine Root entries; refusing serial deletion",
            entries.len()
        ));
    }
    if entries[0].serial != fixture_serial
        || !entries[0]
            .thumbprint
            .eq_ignore_ascii_case(fixture_thumbprint)
    {
        return Err(
            "the sole certutil serial selector match is not the fixture; refusing serial deletion"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn require_empty_selector_match(entries: &[CertutilStoreEntry]) -> Result<(), String> {
    if entries.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "certutil serial selector already matches {} LocalMachine Root entries; refusing install",
            entries.len()
        ))
    }
}

/// Extract the certificate's actual serial number as certutil's contiguous
/// hexadecimal identifier (big-endian DER integer bytes, no separators). The
/// fixture serial is unique per generated CA key, so deletion names exactly one
/// certificate instead of removing anything by subject or store-wide pattern.
#[cfg(any(windows, test))]
fn certificate_serial_hex(cert_der: &[u8]) -> Result<String, String> {
    let (tag, certificate, _) = der_element(cert_der)?;
    if tag != 0x30 {
        return Err("certificate is not a DER sequence".to_owned());
    }
    let (tag, tbs, _) = der_element(certificate)?;
    if tag != 0x30 {
        return Err("certificate body is not a DER sequence".to_owned());
    }
    let (tag, value, after) = der_element(tbs)?;
    let (tag, serial) = if tag == 0xa0 {
        let (tag, value, _) = der_element(after)?;
        (tag, value)
    } else {
        (tag, value)
    };
    if tag != 0x02 || serial.is_empty() {
        return Err("certificate serial is not a DER integer".to_owned());
    }
    let serial = match serial {
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => serial,
    };
    Ok(serial.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Split one definite-length DER element. X.509 certificates are DER, so
/// indefinite lengths and multi-gigabyte length fields are rejected rather than
/// guessed at.
#[cfg(any(windows, test))]
fn der_element(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let Some((&tag, rest)) = input.split_first() else {
        return Err("truncated DER element".to_owned());
    };
    let Some((&first, rest)) = rest.split_first() else {
        return Err("truncated DER length".to_owned());
    };
    let (length, header) = if first < 0x80 {
        (first as usize, 0)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > std::mem::size_of::<usize>() {
            return Err("unsupported DER length".to_owned());
        }
        let Some(length_bytes) = rest.get(..count) else {
            return Err("truncated DER length".to_owned());
        };
        let mut length = 0usize;
        for byte in length_bytes {
            length = length
                .checked_mul(256)
                .and_then(|length| length.checked_add(*byte as usize))
                .ok_or_else(|| "DER length overflows".to_owned())?;
        }
        (length, count)
    };
    let content = rest
        .get(header..)
        .ok_or_else(|| "truncated DER length".to_owned())?;
    if content.len() < length {
        return Err("truncated DER content".to_owned());
    }
    Ok((tag, &content[..length], &content[length..]))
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
fn native_scope_denies_every_other_connect_target() {
    let material = CertMaterial::generate();
    let mut world =
        World::start_native(Scenario::ProxyUsed, &material).expect("start scoped loopback proxy");

    fn connect(proxy: SocketAddr, authority: &str) -> Vec<u8> {
        let mut client = std::net::TcpStream::connect(proxy).expect("connect loopback proxy");
        client
            .set_read_timeout(Some(Duration::from_secs(4)))
            .expect("set read timeout");
        write!(
            client,
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
        )
        .expect("write CONNECT");
        super::read_head(&mut client).expect("read proxy response")
    }

    let denied = connect(world.proxy_addr, "github.com:443");
    assert!(
        denied.starts_with(b"HTTP/1.1 502"),
        "{}",
        String::from_utf8_lossy(&denied)
    );
    let fixture = connect(world.proxy_addr, "dl.alloto.ai:443");
    assert!(
        fixture.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&fixture)
    );

    {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            {
                let records = world.records.lock().expect("records");
                if records.connects.len() == 2
                    && records.connects[0].response_status == Some(502)
                    && records.connects[1].response_status == Some(200)
                {
                    break;
                }
            }
            if Instant::now() >= deadline {
                let records = world.records.lock().expect("records");
                panic!(
                    "the proxy did not record the expected CONNECT statuses: {}",
                    describe_records(&records)
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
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
    let error = transport
        .get_with_error_chain(request)
        .expect_err("a certificate signed by a different CA was accepted");
    assert!(
        matches!(
            native_tls_error(&error),
            Some(rustls::Error::InvalidCertificate(_))
        ),
        "untrusted fixture did not fail certificate verification: {}",
        classify_native_transport_failure(&error)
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
    let mut world = World::start_native(Scenario::ProxyUsed, &material)
        .map_err(|error| format!("could not start loopback proxy/origin: {error}"))?;

    let temp = TempDir::new()?;
    #[cfg(target_os = "macos")]
    let temp = Rc::new(temp);
    let mut proxy = ProxyMutation::snapshot()?;
    let mut trust: Option<TrustMutation> = None;

    let result = (|| {
        // The first request is direct (all hosts bypass while untrusted) but
        // untrusted. It must fail in TLS verification, not DNS or proxy status.
        // A wildcard bypass also keeps unrelated runner traffic off the
        // loopback proxy during this short phase.
        proxy.set(world.proxy_addr.port(), &["*"])?;
        settle();
        run_child_with_evidence(
            &world,
            Phase::Untrusted,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )?;

        let installed = TrustMutation::install(&material.ca_der, &temp)?;
        trust = Some(installed);
        settle();

        // macOS: prove the installed Admin trust record is visible to the real
        // production verifier with a direct `/probe` and no CONNECT. This is
        // the same fixture, leaf, and hostname as every other phase. The child
        // uses no injected root and reads the actual native proxy settings.
        //
        // The separate `security verify-cert` run is diagnostic only: it uses
        // the same chain candidates as the wire and lets the OS choose which
        // anchors to trust. Its output is printed on success and on failure.
        #[cfg(target_os = "macos")]
        {
            clear_records(&world);
            let verify_report = verify_fixture_chain(&material, &temp, NATIVE_HOST);
            eprintln!("{verify_report}");
            match run_child_with_evidence(
                &world,
                Phase::DirectPositive,
                world.dl_addr.port(),
                world.proxy_addr.port(),
            ) {
                Ok(()) => {
                    if let Err(error) = assert_direct_positive(&world) {
                        return Err(format!("{error}\n{verify_report}"));
                    }
                }
                Err(error) => return Err(format!("{error}\n{verify_report}")),
            }
        }

        proxy.set(world.proxy_addr.port(), &[NON_MATCHING_BYPASS])?;
        settle();
        clear_records(&world);
        run_child_with_evidence(
            &world,
            Phase::Proxied,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )?;
        assert_proxied(&world)?;

        proxy.set(world.proxy_addr.port(), &[NATIVE_HOST])?;
        settle();
        clear_records(&world);
        run_child_with_evidence(
            &world,
            Phase::Bypass,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )?;
        assert_bypassed(&world)?;

        // Restore the wildcard bypass before the final check so unrelated
        // runner traffic stays off the loopback proxy while cleanup completes.
        proxy.set(world.proxy_addr.port(), &["*"])?;
        settle();

        // The same platform-trusted chain must still fail because the leaf is
        // for dl.alloto.ai while the requested name is different.
        run_child_with_evidence(
            &world,
            Phase::HostnameMismatch,
            world.dl_addr.port(),
            world.proxy_addr.port(),
        )?;

        // Windows keeps the strong post-removal negative: removal is verified
        // first, then a fresh process must reject the same fixture. macOS
        // cleanup intentionally remains best-effort on the disposable runner.
        #[cfg(windows)]
        {
            let trust = trust.as_mut().expect("trust installed");
            let removal = trust.remove();
            settle();
            // Run this phase even after a removal error or timeout. If the
            // fixture is still trusted, its fresh rejection fails honestly
            // instead of being masked by the cleanup outcome.
            let post_delete = run_child_with_evidence(
                &world,
                Phase::PostDelete,
                world.dl_addr.port(),
                world.proxy_addr.port(),
            );
            match (removal, post_delete) {
                (Ok(()), Ok(())) => {}
                (Ok(()), Err(error)) => return Err(error),
                (Err(error), Ok(())) => return Err(error),
                (Err(removal), Err(post_delete)) => {
                    return Err(format!("{removal}; {post_delete}"));
                }
            }
        }
        Ok(())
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
    world.records.lock().expect("records").clear();
}

/// Describe only the fixture-visible routing outcome. It never includes proxy
/// credentials, request headers, or the signed catalog body.
fn describe_observed(world: &World) -> String {
    let records = world.records.lock().expect("records");
    describe_records(&records)
}

#[cfg(target_os = "macos")]
fn assert_direct_positive(world: &World) -> Result<(), String> {
    let records = world.records.lock().expect("records");
    assert_direct_positive_records(&records)
}

/// The direct positive must reach the fixture origin without the proxy. Any
/// CONNECT to the fixture hostname is proxy use even when the loopback proxy
/// rejected it, and any established tunnel is proxy use. Rejected CONNECTs to
/// unrelated hostnames are ambient runner traffic sharing the native system
/// proxy and must not fail this phase.
fn assert_direct_positive_records(records: &super::Records) -> Result<(), String> {
    let authority = format!("{NATIVE_HOST}:443");
    if records.connects.iter().any(|connect| {
        connect.authority == authority || connect_established(connect.response_status)
    }) {
        return Err(format!(
            "the direct positive /probe still used the proxy: {}",
            describe_records(records)
        ));
    }
    require_origin(&records.origins, NATIVE_HOST, "/probe")
}

fn describe_records(records: &super::Records) -> String {
    let fixture_authority = format!("{NATIVE_HOST}:443");
    let connects = records
        .connects
        .iter()
        .map(|connect| {
            let label = if connect.authority == fixture_authority {
                "fixture-catalog-host"
            } else {
                "other"
            };
            let status = connect
                .response_status
                .map(|status| status.to_string())
                .unwrap_or_else(|| "no response".to_owned());
            format!("{label} -> {status}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    let origins = records
        .origins
        .iter()
        .map(|origin| {
            if origin.host != NATIVE_HOST {
                "other-origin"
            } else if origin.path == "/desktop/latest.json" {
                "fixture-catalog"
            } else if origin.path == FIXTURE_ARTIFACT_PATH {
                "fixture-artifact"
            } else if origin.path == "/probe" {
                "fixture-probe"
            } else {
                "other-origin"
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("CONNECTs [{connects}]; origins [{origins}]")
}

/// A CONNECT response counts as tunnel evidence only after the loopback proxy
/// wrote an established status. A 502 for an unrouted target, a 407/405
/// rejection, or a missing response is rejected ambient runner traffic that
/// shares the native system proxy; it must never be counted as a fixture
/// request. The proxy still tunnels only to loopback fixture origins.
fn connect_established(status: Option<u16>) -> bool {
    status.is_some_and(|status| (200..300).contains(&status))
}

const PROXIED_FIXTURE_TUNNELS: usize = 2;

fn assert_proxied(world: &World) -> Result<(), String> {
    let records = world.records.lock().expect("records");
    assert_proxied_records(&records)
}

fn assert_proxied_records(records: &super::Records) -> Result<(), String> {
    let authority = format!("{NATIVE_HOST}:443");
    if records.connects.iter().any(|connect| {
        connect.authority != authority && connect_established(connect.response_status)
    }) {
        return Err(format!(
            "an unrelated CONNECT was accepted by the fixture proxy; observed {}",
            describe_records(records)
        ));
    }
    let fixture_tunnels = records
        .connects
        .iter()
        .filter(|connect| {
            connect.authority == authority && connect_established(connect.response_status)
        })
        .count();
    if fixture_tunnels != PROXIED_FIXTURE_TUNNELS {
        return Err(format!(
            "expected exactly {PROXIED_FIXTURE_TUNNELS} established fixture CONNECTs; observed {}",
            describe_records(records)
        ));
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
    assert_bypassed_records(&records)
}

fn assert_bypassed_records(records: &super::Records) -> Result<(), String> {
    if records
        .connects
        .iter()
        .any(|connect| connect_established(connect.response_status))
    {
        return Err(format!(
            "the native exception still established a CONNECT tunnel; observed {}",
            describe_records(records)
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
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if line.starts_with(HOP_EVIDENCE) {
            eprintln!("{}: {line}", phase.as_str());
        }
    }
    Ok(())
}

fn run_child_with_evidence(
    world: &World,
    phase: Phase,
    dl_port: u16,
    proxy_port: u16,
) -> Result<(), String> {
    run_child(phase, dl_port, proxy_port)
        .map_err(|error| format!("{error}\nobserved {}", describe_observed(world)))
}

/// Feed the OS verifier the same leaf and issuer as the TLS peer. Repeated
/// `-c` supplies chain candidates, not anchors (`-r`); trust still has to come
/// from the runner's installed Admin trust record. Output is diagnostic only.
#[cfg(target_os = "macos")]
fn verify_fixture_chain(material: &CertMaterial, temp: &TempDir, host: &str) -> String {
    let Some(leaf) = material.leaf_der(host) else {
        return format!("security verify-cert {host}: skipped; fixture leaf is missing");
    };
    let path = temp.path().join("native-leaf.der");
    if let Err(error) = fs::write(&path, leaf.as_ref()) {
        return format!(
            "security verify-cert {host}: skipped; could not write the fixture leaf: {error}"
        );
    }
    let Some(path) = path.to_str() else {
        return format!("security verify-cert {host}: skipped; fixture leaf path is not UTF-8");
    };
    let ca_path = temp.path().join(FIXTURE_CA_FILE);
    let Some(ca_path) = ca_path.to_str() else {
        return format!("security verify-cert {host}: skipped; fixture CA path is not UTF-8");
    };
    match run_command_with_timeout(
        "security",
        &[
            "verify-cert",
            "-c",
            path,
            "-c",
            ca_path,
            "-p",
            "ssl",
            "-s",
            host,
        ],
        None,
        VERIFY_CERT_TIMEOUT,
    ) {
        Ok(output) => {
            let outcome = if output.status.success() {
                "success".to_owned()
            } else {
                format!("failed with {}", output.status)
            };
            format!(
                "security verify-cert {host}: {outcome}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        }
        Err(error) => format!(
            "security verify-cert {host}: could not run within {:?}: {error}",
            VERIFY_CERT_TIMEOUT
        ),
    }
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
        Phase::Untrusted | Phase::DirectPositive | Phase::Bypass | Phase::PostDelete => {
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
            let error = transport
                .get_with_error_chain(request)
                .err()
                .ok_or_else(|| {
                    format!(
                        "{} fixture was accepted without a native trust entry",
                        phase.as_str()
                    )
                })?;
            let reason = classify_native_transport_failure(&error);
            println!("{HOP_EVIDENCE} {}: {reason}", fixture_hop(url));
            if !matches!(
                native_tls_error(&error),
                Some(rustls::Error::InvalidCertificate(_))
            ) {
                return Err(format!(
                    "{} did not fail in certificate verification: {reason}",
                    phase.as_str()
                ));
            }
        }
        Phase::DirectPositive => {
            let request = HttpRequest {
                url: NATIVE_PROBE.to_owned(),
                headers: Vec::new(),
            };
            let mut response = transport.get_with_error_chain(request).map_err(|error| {
                format!(
                    "direct positive /probe failed: {}",
                    classify_native_transport_failure(&error)
                )
            })?;
            println!("{HOP_EVIDENCE} fixture-probe: HTTP {}", response.status);
            if response.status != 200 {
                return Err(format!(
                    "direct positive /probe returned HTTP {}",
                    response.status
                ));
            }
            let mut body = Vec::new();
            response.body.read_to_end(&mut body).map_err(|error| {
                format!(
                    "direct positive fixture-probe body: {}",
                    classify_native_transport_failure(&error)
                )
            })?;
            if body != ARTIFACT {
                return Err("direct positive /probe body differs from the fixture".to_owned());
            }
        }
        Phase::Proxied | Phase::Bypass => {
            let diagnostic = NativeDiagnosticTransport {
                inner: &transport,
                hops: RefCell::default(),
            };
            let result = check_fixture_update(&diagnostic, &config);
            for (index, (source, outcome)) in diagnostic.hops.into_inner().into_iter().enumerate() {
                println!("{HOP_EVIDENCE} {} {source}: {outcome}", index + 1);
            }
            result?;
        }
    }
    Ok(())
}

fn fixture_hop(url: &str) -> &'static str {
    match url {
        crate::CATALOG_URL => "fixture-catalog",
        FIXTURE_PRIMARY => "fixture-primary-artifact",
        FIXTURE_FALLBACK => "fixture-github-fallback",
        FIXTURE_REDIRECT => "fixture-github-redirect",
        NATIVE_PROBE => "fixture-probe",
        MISMATCH_PROBE => "fixture-mismatch-probe",
        _ => "other-request",
    }
}

/// Test-only adapter around the fixture client. It preserves the real
/// reqwest/rustls source-chain category before returning the redacted
/// production failure, and it never places the raw chain in the error.
struct NativeDiagnosticTransport<'a> {
    inner: &'a ReqwestTransport,
    hops: RefCell<Vec<(&'static str, String)>>,
}

impl HttpTransport for NativeDiagnosticTransport<'_> {
    fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure> {
        let source = fixture_hop(&request.url);
        let result = self.inner.get_with_error_chain(request);
        let outcome = match &result {
            Ok(response) => format!("HTTP {}", response.status),
            Err(error) => classify_native_transport_failure(error),
        };
        self.hops.borrow_mut().push((source, outcome));
        result.map_err(|_| TransportFailure::new("request failed"))
    }
}

fn error_chain<'a>(
    error: &'a (dyn StdError + 'static),
) -> impl Iterator<Item = &'a (dyn StdError + 'static)> {
    std::iter::successors(Some(error), |&error| {
        // io::Error::source() can skip the inner rustls error itself.
        error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|inner| inner as &(dyn StdError + 'static))
            .or_else(|| error.source())
    })
}

fn native_tls_error<'a>(error: &'a (dyn StdError + 'static)) -> Option<&'a rustls::Error> {
    error_chain(error).find_map(|source| source.downcast_ref::<rustls::Error>())
}

/// Never render a raw source, URL, peer name or other contextual field.
fn classify_native_transport_failure(error: &(dyn StdError + 'static)) -> String {
    if let Some(tls) = native_tls_error(error) {
        use rustls::Error::*;
        return match tls {
            InvalidCertificate(reason) => format!(
                "certificate verification failed: {}",
                certificate_reason(reason)
            ),
            AlertReceived(alert) => format!("TLS handshake failed: AlertReceived({alert:?})"),
            InvalidMessage(reason) => format!("TLS handshake failed: InvalidMessage({reason:?})"),
            PeerIncompatible(reason) => {
                format!("TLS handshake failed: PeerIncompatible({reason:?})")
            }
            NoCertificatesPresented => "TLS handshake failed: NoCertificatesPresented".to_owned(),
            NoApplicationProtocol => "TLS handshake failed: NoApplicationProtocol".to_owned(),
            _ => "TLS handshake failed (specific reason unavailable)".to_owned(),
        };
    }
    if error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(reqwest::Error::is_timeout)
    {
        return "request timed out".to_owned();
    }
    for source in error_chain(error) {
        match source.downcast_ref::<io::Error>().map(io::Error::kind) {
            Some(io::ErrorKind::ConnectionRefused) => return "connection refused".to_owned(),
            Some(io::ErrorKind::ConnectionReset) => return "connection reset".to_owned(),
            Some(io::ErrorKind::UnexpectedEof) => return "unexpected EOF".to_owned(),
            Some(io::ErrorKind::TimedOut) => return "request timed out".to_owned(),
            _ => {}
        }
        match source.to_string().as_str() {
            "dns error" | "test DNS disabled" | "native test DNS name is not allowlisted" => {
                return "DNS resolution failed".to_owned();
            }
            "tunnel error: proxy authorization required" => {
                return "CONNECT proxy authorization required (HTTP 407)".to_owned();
            }
            "tunnel error: unsuccessful" => {
                return "CONNECT rejected (status unavailable in client)".to_owned();
            }
            _ => {}
        }
    }
    "request failed (specific reason unavailable)".to_owned()
}

fn certificate_reason(reason: &rustls::CertificateError) -> &'static str {
    use rustls::CertificateError::*;
    #[allow(deprecated)]
    match reason {
        BadEncoding => "BadEncoding",
        Expired | ExpiredContext { .. } => "Expired",
        NotValidYet | NotValidYetContext { .. } => "NotValidYet",
        Revoked => "Revoked",
        UnhandledCriticalExtension => "UnhandledCriticalExtension",
        UnknownIssuer => "UnknownIssuer",
        UnknownRevocationStatus => "UnknownRevocationStatus",
        ExpiredRevocationList | ExpiredRevocationListContext { .. } => "ExpiredRevocationList",
        BadSignature => "BadSignature",
        UnsupportedSignatureAlgorithm | UnsupportedSignatureAlgorithmContext { .. } => {
            "UnsupportedSignatureAlgorithm"
        }
        UnsupportedSignatureAlgorithmForPublicKeyContext { .. } => {
            "UnsupportedSignatureAlgorithmForPublicKey"
        }
        NotValidForName | NotValidForNameContext { .. } => "NotValidForName",
        InvalidPurpose | InvalidPurposeContext { .. } => "InvalidPurpose",
        InvalidOcspResponse => "InvalidOcspResponse",
        ApplicationVerificationFailure => "ApplicationVerificationFailure",
        Other(error) => platform_certificate_reason(&error.0.to_string()),
        _ => "specific certificate reason unavailable",
    }
}

fn platform_certificate_reason(message: &str) -> &'static str {
    // The pinned verifier flattens unmapped CFError/HRESULT values into these
    // two display formats. Accept only known codes from the exact suffix.
    if let Some((_, status)) = message.rsplit_once(": ") {
        match status {
            "-67843" => return "errSecNotTrusted (OSStatus -67843)",
            "-67818" => return "errSecCertificateExpired (OSStatus -67818)",
            "-67819" => return "errSecCertificateNotValidYet (OSStatus -67819)",
            _ => {}
        }
    }
    match message
        .strip_suffix(')')
        .and_then(|message| message.rsplit_once(" (os error "))
    {
        Some((_, "-2146762486")) => "CERT_E_CHAINING (HRESULT 0x800B010A)",
        Some((_, "-2146762483")) => "CERT_E_UNTRUSTEDTESTROOT (HRESULT 0x800B010D)",
        _ if message == "certificate had invalid extensions" => {
            "InvalidPurpose (invalid extended key usage)"
        }
        _ => "platform certificate reason unavailable",
    }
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
        return Err("the native HTTPS proxy is not the fixture loopback endpoint".to_owned());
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
        Phase::Untrusted
            | Phase::DirectPositive
            | Phase::Bypass
            | Phase::HostnameMismatch
            | Phase::PostDelete
    );
    if crate::proxy::native_bypass_matches(value, NATIVE_HOST) != should_bypass {
        return Err(
            "the native proxy exception does not have the expected routing semantics".to_owned(),
        );
    }
    if phase == Phase::Bypass
        && !value
            .split([';', ','])
            .map(str::trim)
            .any(|entry| entry.eq_ignore_ascii_case(NATIVE_HOST))
    {
        return Err("the native proxy exception does not contain the fixture host".to_owned());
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
    dirty: bool,
}

#[cfg(target_os = "macos")]
impl ProxyMutation {
    fn snapshot() -> Result<Self, String> {
        Ok(Self {
            state: macos::snapshot()?,
            dirty: false,
        })
    }

    fn set(&mut self, port: u16, bypass: &[&str]) -> Result<(), String> {
        require_hosted_opt_in()?;
        self.state.check_service_identity()?;
        let first_change = !self.dirty;
        self.dirty = true; // networksetup may fail after a partial write.
        if first_change {
            macos::prepare_to_set(&self.state)?;
        }
        macos::set(&self.state, port, bypass)
    }

    fn restore(&mut self) -> Result<(), String> {
        if self.dirty {
            macos::restore(&self.state)?;
            self.dirty = false;
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Drop for ProxyMutation {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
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
type TrustMutation = macos::MacTrustState;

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
    #[cfg(target_os = "macos")]
    keep: std::cell::Cell<bool>,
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
            "{FIXTURE_TEMP_PREFIX}{}-{unique}",
            std::process::id()
        ));
        #[cfg(target_os = "macos")]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)
        };
        #[cfg(not(target_os = "macos"))]
        let created = fs::create_dir(&path);
        created.map_err(|error| format!("create {}: {error}", path.display()))?;
        Ok(Self {
            path,
            #[cfg(target_os = "macos")]
            keep: std::cell::Cell::new(false),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if self.keep.get() {
            return;
        }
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

#[cfg(target_os = "macos")]
fn run_checked_stdout(program: &str, args: &[&str]) -> Result<String, String> {
    let output = run_checked(program, args)?;
    String::from_utf8(output.stdout)
        .map_err(|error| format!("{program} output is not UTF-8: {error}"))
}

/// A bounded command that exceeded its own deadline. Only cleanup uses this to
/// downgrade a stalled `certutil -delstore` to a warning; the fresh post-delete
/// rejection still decides whether the fixture lost native trust.
#[cfg(any(windows, test))]
fn is_command_timeout(error: &str) -> bool {
    error.starts_with("certutil timed out after ")
}

fn command_failure(program: &str, output: &Output) -> String {
    if program == "certutil" {
        return format!(
            "{program} exited with {}; {}",
            output.status,
            certutil_diagnostic(&output.stdout, &output.stderr, false)
        );
    }
    format!(
        "{program} exited with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// `certutil` output can contain the fixture CA path or unrelated environment
/// text. Report only documented status classes and HRESULT-shaped tokens.
fn certutil_diagnostic(stdout: &[u8], stderr: &[u8], truncated: bool) -> String {
    const SUMMARY_LIMIT: usize = 512;

    let mut combined = String::from_utf8_lossy(stdout).into_owned();
    combined.push('\n');
    combined.push_str(&String::from_utf8_lossy(stderr));
    let lower = combined.to_ascii_lowercase();

    let mut observations: Vec<String> = Vec::new();

    if lower.contains("the operation completed successfully") {
        push_observation(&mut observations, "operation-completed");
    }
    if lower.contains("certutil: -addstore command failed") {
        push_observation(&mut observations, "addstore-command-failed");
    }
    if lower.contains("certutil: -delstore command failed") {
        push_observation(&mut observations, "delstore-command-failed");
    }
    if lower.contains("failed") {
        push_observation(&mut observations, "reported-failed");
    }
    if lower.contains("the certificate is already installed") {
        push_observation(&mut observations, "already-installed");
    }
    if lower.contains("access is denied") || lower.contains("access_denied") {
        push_observation(&mut observations, "access-denied");
    }
    if lower.contains("the system cannot find the file specified") {
        push_observation(&mut observations, "file-not-found");
    }
    if lower.contains("the system cannot find the path specified") {
        push_observation(&mut observations, "path-not-found");
    }
    if lower.contains("the specified file could not be found") {
        push_observation(&mut observations, "file-missing");
    }
    if lower.contains("the parameter is incorrect") {
        push_observation(&mut observations, "parameter-incorrect");
    }
    if lower.contains("a certificate chain could not be built") {
        push_observation(&mut observations, "chain-incomplete");
    }
    if lower.contains("the revocation function was unable to check revocation") {
        push_observation(&mut observations, "revocation-unavailable");
    }
    if lower.contains("cannot find the certificate") {
        push_observation(&mut observations, "certificate-missing");
    }
    if lower.contains("the trust relationship") {
        push_observation(&mut observations, "trust-failure");
    }
    if lower.contains("signature ok") {
        push_observation(&mut observations, "signature-ok");
    }
    if truncated {
        push_observation(&mut observations, "output-truncated");
    }
    for token in hresult_tokens(&combined).into_iter().take(6) {
        push_observation(&mut observations, &format!("hresult={token}"));
    }
    if !observations
        .iter()
        .any(|seen| seen.as_str() != "output-truncated")
    {
        push_observation(&mut observations, "no-recognized-status");
    }

    let mut summary = observations.join(",");
    if summary.len() > SUMMARY_LIMIT {
        summary.truncate(SUMMARY_LIMIT);
        summary.push_str("...");
    }
    format!("certutil status: {summary}")
}

fn push_observation(observations: &mut Vec<String>, observation: &str) {
    if !observations.iter().any(|seen| seen.as_str() == observation) {
        observations.push(observation.to_owned());
    }
}

/// Extract only `0x`-prefixed, 8-digit Windows status tokens. This deliberately
/// ignores arbitrary hex-like text so no path or URL fragment is echoed.
fn hresult_tokens(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index + 10 <= bytes.len() {
        let candidate = &bytes[index..index + 10];
        let looks_like_status = candidate[0] == b'0'
            && matches!(candidate[1], b'x' | b'X')
            && matches!(candidate[2], b'8' | b'0')
            && candidate[2..].iter().all(u8::is_ascii_hexdigit);
        if looks_like_status {
            let digits = String::from_utf8_lossy(&candidate[2..]).to_ascii_uppercase();
            let token = format!("0x{digits}");
            if !tokens.contains(&token) && tokens.len() < 6 {
                tokens.push(token);
            }
            index += 10;
        } else {
            index += 1;
        }
    }
    tokens
}

fn run_command_with_input(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
) -> Result<Output, String> {
    run_command_with_timeout(program, args, input, COMMAND_TIMEOUT)
}

/// Per-stream retention bound for external commands. Both pipes are drained
/// from the moment the child is spawned; bytes beyond this cap are read and
/// discarded so a verbose child can never block on a full pipe.
const COMMAND_CAPTURE_LIMIT: usize = 64 * 1024;
/// A normally exited child closes its pipes at once. Allow a short grace for
/// the reader threads to reach EOF before taking the retained snapshot.
const COMMAND_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// On the deadline, the child is killed first. Do not wait long for a
/// grandchild that may still hold the pipe: the readers are detached and keep
/// discarding later bytes.
const COMMAND_TIMEOUT_DRAIN_GRACE: Duration = Duration::from_millis(500);
/// Even reaping after `kill` stays bounded so the deadline cannot turn into an
/// unbounded wait of our own.
const COMMAND_REAP_TIMEOUT: Duration = Duration::from_secs(2);

struct BoundedCapture {
    bytes: Vec<u8>,
    truncated: bool,
}

impl BoundedCapture {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        let remaining = COMMAND_CAPTURE_LIMIT.saturating_sub(self.bytes.len());
        if chunk.len() <= remaining {
            self.bytes.extend_from_slice(chunk);
        } else {
            self.bytes.extend_from_slice(&chunk[..remaining]);
            self.truncated = true;
        }
    }
}

fn drain_pipe<R: Read>(mut pipe: R, capture: &Mutex<BoundedCapture>) -> bool {
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => return true,
            Ok(read) => capture
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

/// Join a reader only while it is already finished or until the deadline.
/// Dropping the handle otherwise detaches the thread; it keeps reading so the
/// child and any pipe holder are never blocked by an unread buffer.
fn stop_draining(handle: thread::JoinHandle<bool>, deadline: Instant) -> bool {
    while Instant::now() < deadline {
        if handle.is_finished() {
            return handle.join().unwrap_or(false);
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

fn captured_bytes(capture: &Mutex<BoundedCapture>) -> (Vec<u8>, bool) {
    let capture = capture
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    (capture.bytes.clone(), capture.truncated)
}

fn command_timeout_failure(
    program: &str,
    timeout: Duration,
    stdout: &[u8],
    stderr: &[u8],
    truncated: bool,
) -> String {
    if program == "certutil" {
        return format!(
            "{program} timed out after {timeout:?}; {}",
            certutil_diagnostic(stdout, stderr, truncated)
        );
    }
    format!("{program} timed out after {timeout:?}")
}

fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, String> {
    run_command_with_timeout_capture(program, args, input, timeout)
        .map(|(output, _incomplete)| output)
}

/// The second result is true if either pipe was truncated or failed to reach
/// clean EOF within the drain deadline. A retained prefix is not a full result.
fn run_command_with_timeout_capture(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<(Output, bool), String> {
    let selector_lookup = program == "certutil" && args.first() == Some(&"-store");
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

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("{program} stdout unavailable"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("{program} stderr unavailable"))?;
    let stdout_capture = Arc::new(Mutex::new(BoundedCapture::new()));
    let stderr_capture = Arc::new(Mutex::new(BoundedCapture::new()));
    let stdout_thread = {
        let capture = Arc::clone(&stdout_capture);
        thread::spawn(move || drain_pipe(stdout_pipe, &capture))
    };
    let stderr_thread = {
        let capture = Arc::clone(&stderr_capture);
        thread::spawn(move || drain_pipe(stderr_pipe, &capture))
    };

    let deadline = Instant::now() + timeout;
    let mut status = None;
    loop {
        match child.try_wait() {
            Ok(Some(exit)) => {
                if !selector_lookup || Instant::now() < deadline {
                    status = Some(exit);
                }
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let reap_deadline = Instant::now() + COMMAND_REAP_TIMEOUT;
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) | Err(_) => break,
                            Ok(None) => {
                                if Instant::now() >= reap_deadline {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(20));
                            }
                        }
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let drain_deadline = Instant::now() + COMMAND_TIMEOUT_DRAIN_GRACE;
                stop_draining(stdout_thread, drain_deadline);
                stop_draining(stderr_thread, drain_deadline);
                return Err(format!("wait {program}: {error}"));
            }
        }
    }

    let drain_deadline = if status.is_some() {
        Instant::now() + COMMAND_DRAIN_TIMEOUT
    } else {
        Instant::now() + COMMAND_TIMEOUT_DRAIN_GRACE
    };
    let stdout_eof = stop_draining(stdout_thread, drain_deadline);
    let stderr_eof = stop_draining(stderr_thread, drain_deadline);
    let (stdout, stdout_truncated) = captured_bytes(&stdout_capture);
    let (stderr, stderr_truncated) = captured_bytes(&stderr_capture);
    let truncated = stdout_truncated || stderr_truncated;

    match status {
        Some(status) => Ok((
            Output {
                status,
                stdout,
                stderr,
            },
            truncated || !stdout_eof || !stderr_eof,
        )),
        None if selector_lookup => Err(format!("{program} timed out after {timeout:?}")),
        None => Err(command_timeout_failure(
            program, timeout, &stdout, &stderr, truncated,
        )),
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use serde::{Deserialize, Serialize};
    use system_configuration::core_foundation::{
        array::{CFArray, CFArrayRef},
        base::{Boolean, CFAllocatorRef, CFType, CFTypeRef, TCFType},
        boolean::CFBoolean,
        data::{CFData, CFDataRef},
        dictionary::{
            CFDictionary, CFDictionaryCreateMutableCopy, CFDictionaryRef, CFMutableDictionary,
        },
        number::{CFNumber, CFNumberIsFloatType},
        string::{CFString, CFStringRef},
    };
    use system_configuration::{
        network_configuration::SCNetworkService,
        preferences::SCPreferences,
        sys::{
            network_configuration::SCNetworkServiceGetName,
            preferences::{
                SCPreferencesApplyChanges, SCPreferencesCommitChanges, SCPreferencesCreate,
                SCPreferencesGetValue, SCPreferencesLock, SCPreferencesRef, SCPreferencesUnlock,
            },
            schema_definitions::{
                kSCEntNetProxies, kSCPrefNetworkServices, kSCPropNetProxiesHTTPSProxy,
            },
        },
    };

    use super::*;

    use std::process::{Child, ExitStatus};

    // Public SDK functions not bound by system-configuration 0.7.
    unsafe extern "C" {
        fn SCPreferencesPathSetValue(
            prefs: SCPreferencesRef,
            path: CFStringRef,
            value: CFDictionaryRef,
        ) -> Boolean;
        fn SCPreferencesPathRemoveValue(prefs: SCPreferencesRef, path: CFStringRef) -> Boolean;
        fn SCError() -> i32;
    }

    #[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
    enum MacProxyValue {
        Absent,
        String(String),
        Integer(i64),
        Boolean(bool),
        StringArray(Vec<String>),
    }

    type ProxyDict = CFDictionary<CFString, CFType>;
    const PROXY_KEYS: [&str; 5] = [
        "HTTPSEnable",
        "HTTPSProxy",
        "HTTPSPort",
        "HTTPSProxyAuthenticated",
        "ExceptionsList",
    ];
    const MAX_PROXY_SNAPSHOT_BYTES: usize = 4096;

    #[derive(PartialEq, Eq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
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
        fn values(&self) -> [&MacProxyValue; 5] {
            [
                &self.https_enable,
                &self.https_host,
                &self.https_port,
                &self.https_authenticated,
                &self.exceptions,
            ]
        }

        pub(super) fn check_service_identity(&self) -> Result<(), String> {
            if service_id_for_name(&open_preferences()?, &self.service)? != self.service_id {
                return Err(
                    "the active service name no longer identifies the snapshotted service"
                        .to_owned(),
                );
            }
            Ok(())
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

        fn as_cf_value(&self) -> Option<CFType> {
            match self {
                Self::Absent => None,
                Self::String(value) => Some(CFString::new(value).as_CFType()),
                Self::Integer(value) => Some(CFNumber::from(*value).as_CFType()),
                Self::Boolean(value) => Some(CFBoolean::from(*value).as_CFType()),
                Self::StringArray(values) => Some(
                    CFArray::from_CFTypes(
                        &values
                            .iter()
                            .map(|value| CFString::new(value))
                            .collect::<Vec<_>>(),
                    )
                    .as_CFType(),
                ),
            }
        }
    }

    pub(super) fn snapshot() -> Result<MacProxyState, String> {
        require_hosted_opt_in()?;
        let service = active_service()?;
        let preferences = open_preferences()?;
        let service_id = service_id_for_name(&preferences, &service)?;
        let proxies = read_service_proxies(&preferences, &service_id)?;
        if let Some(proxies) = &proxies {
            refuse_unsafe_auth(proxies)?;
        }
        let state = snapshot_values(&service, &service_id, proxies.as_ref())?;
        run_proxy_helper(&state, "preflight")?;
        Ok(state)
    }

    fn snapshot_values(
        service: &str,
        service_id: &str,
        proxies: Option<&ProxyDict>,
    ) -> Result<MacProxyState, String> {
        let [enable, host, port, auth, exceptions] = PROXY_KEYS;
        Ok(MacProxyState {
            service: service.to_owned(),
            service_id: service_id.to_owned(),
            proxies_present: proxies.is_some(),
            https_enable: read_named_value(proxies, enable)?,
            https_host: read_named_value(proxies, host)?,
            https_port: read_named_value(proxies, port)?,
            https_authenticated: read_named_value(proxies, auth)?,
            exceptions: read_named_value(proxies, exceptions)?,
        })
    }

    fn open_preferences() -> Result<SCPreferences, String> {
        let name = CFString::new("alloto-native-platform-test");
        let raw = unsafe {
            SCPreferencesCreate(
                std::ptr::null(),
                name.as_concrete_TypeRef(),
                std::ptr::null(),
            )
        };
        if raw.is_null() {
            return Err(sc_error("open SCPreferences"));
        }
        Ok(unsafe { SCPreferences::wrap_under_create_rule(raw) })
    }

    fn read_service_proxies(
        preferences: &SCPreferences,
        service_id: &str,
    ) -> Result<Option<ProxyDict>, String> {
        let services_ref = unsafe {
            SCPreferencesGetValue(preferences.as_concrete_TypeRef(), kSCPrefNetworkServices)
        };
        if services_ref.is_null() {
            return Err("SystemConfiguration NetworkServices preferences are absent".to_owned());
        }
        let services = wrap_dictionary(services_ref as CFDictionaryRef)?;
        let service_key = CFString::new(service_id);
        let Some(service_value) = services.find(service_key.as_concrete_TypeRef()) else {
            return Err("the snapshotted network service is absent".to_owned());
        };
        let service_dict = wrap_dictionary(service_value.as_CFTypeRef() as CFDictionaryRef)?;
        let Some(proxies_value) = service_dict.find(unsafe { kSCEntNetProxies }) else {
            return Ok(None);
        };
        wrap_dictionary(proxies_value.as_CFTypeRef() as CFDictionaryRef).map(Some)
    }

    fn service_id_for_name(preferences: &SCPreferences, wanted: &str) -> Result<String, String> {
        let mut matches = None;
        for service in SCNetworkService::get_services(preferences).iter() {
            let name_ref = unsafe { SCNetworkServiceGetName(service.as_concrete_TypeRef()) };
            if name_ref.is_null() {
                continue;
            }
            let name = unsafe { CFString::wrap_under_get_rule(name_ref) };
            if name == wanted {
                if matches.is_some() {
                    return Err("the network service name is ambiguous".to_owned());
                }
                matches = Some(
                    service
                        .id()
                        .map(|id| id.to_string())
                        .ok_or_else(|| format!("network service {wanted} has no service ID"))?,
                );
            }
        }
        matches.ok_or_else(|| {
            format!("could not find network service {wanted} in SystemConfiguration")
        })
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
            return checked_cf_string(&value).map(MacProxyValue::String);
        }
        if let Some(value) = value.downcast::<CFNumber>() {
            if unsafe { CFNumberIsFloatType(value.as_concrete_TypeRef()) } != 0 {
                return Err("proxy preference number is not an integer".to_owned());
            }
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
                result.push(checked_cf_string(&value)?);
            }
            return Ok(MacProxyValue::StringArray(result));
        }
        Err("proxy preference has an unsupported native type".to_owned())
    }

    fn checked_cf_string(value: &CFString) -> Result<String, String> {
        let string = value.to_string();
        if CFString::new(&string) != *value {
            return Err("proxy preference string cannot round-trip as UTF-8".to_owned());
        }
        Ok(string)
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
                return Err(
                    "refusing to replace proxy settings containing a credential key".to_owned(),
                );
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

    pub(super) fn set(original: &MacProxyState, port: u16, bypass: &[&str]) -> Result<(), String> {
        let service = original.service.as_str();
        sudo_networksetup(&[
            "-setsecurewebproxy",
            service,
            "127.0.0.1",
            &port.to_string(),
        ])?;
        sudo_networksetup(&["-setsecurewebproxystate", service, "on"])?;
        set_bypass(service, bypass)?;
        let proxies = read_service_proxies(&open_preferences()?, &original.service_id)?;
        if let Some(proxies) = &proxies {
            refuse_unsafe_auth(proxies)?;
        }
        let state = snapshot_values(service, &original.service_id, proxies.as_ref())?;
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
        run_proxy_helper(state, "restore")
    }

    pub(super) fn prepare_to_set(state: &MacProxyState) -> Result<(), String> {
        // Proxies protocol creation can seed defaults such as FTPPassive. Start
        // with an empty entity when absent so networksetup only adds test keys.
        if state.proxies_present {
            Ok(())
        } else {
            run_proxy_helper(state, "prepare")
        }
    }

    fn proxy_path(id: &str) -> Result<CFString, String> {
        if id.is_empty() || !id.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
            return Err("refusing an unsafe SystemConfiguration service ID".to_owned());
        }
        Ok(CFString::new(&format!("/NetworkServices/{id}/Proxies")))
    }

    fn restored_proxies(
        state: &MacProxyState,
        current: Option<&ProxyDict>,
    ) -> Result<Option<ProxyDict>, String> {
        let mut patched = match current {
            Some(current) => {
                // Copy opaque unrelated values in place; do not decode or serialize them.
                let raw = unsafe {
                    CFDictionaryCreateMutableCopy(
                        std::ptr::null(),
                        0,
                        current.as_concrete_TypeRef(),
                    )
                };
                if raw.is_null() {
                    return Err("could not copy the Proxies dictionary".to_owned());
                }
                unsafe { CFMutableDictionary::wrap_under_create_rule(raw) }
            }
            None => CFMutableDictionary::new(),
        };
        for (key, value) in PROXY_KEYS.into_iter().zip(state.values()) {
            let key = CFString::new(key);
            match value.as_cf_value() {
                Some(value) => patched.set(key, value),
                None => patched.remove(key),
            }
        }
        // If unrelated keys have appeared since a missing Proxies snapshot, keep
        // them. The fresh exact-state check reports the conflict, not success.
        Ok((state.proxies_present || !patched.is_empty()).then(|| patched.to_immutable()))
    }

    const PROXY_HELPER_TEST: &str =
        "proxy_tests::native_platform_tests::macos::proxy_rollback_child";
    const PROXY_HELPER_OK: &str = "ALLOTO_NATIVE_MAC_PROXY_HELPER_OK";

    fn run_proxy_helper(state: &MacProxyState, mode: &str) -> Result<(), String> {
        require_hosted_opt_in()?;
        let input =
            serde_json::to_vec(state).map_err(|_| "could not encode proxy snapshot".to_owned())?;
        if input.len() > MAX_PROXY_SNAPSHOT_BYTES {
            return Err("proxy snapshot exceeds the in-memory helper limit".to_owned());
        }
        let executable = env::current_exe().map_err(|error| format!("current_exe: {error}"))?;
        let executable = executable
            .to_str()
            .ok_or("test executable path is not UTF-8")?;
        // Forward only the opt-in and helper mode across sudo's environment reset.
        let marker = format!("{MAC_PROXY_HELPER_ENV}={mode}");
        let output = run_command_with_input(
            "/usr/bin/sudo",
            &[
                "-n",
                "/usr/bin/env",
                "GITHUB_ACTIONS=true",
                "RUNNER_ENVIRONMENT=github-hosted",
                "ALLOTO_NATIVE_PLATFORM_TEST=1",
                &marker,
                executable,
                "--exact",
                PROXY_HELPER_TEST,
                "--nocapture",
                "--test-threads=1",
            ],
            Some(&input),
        )?;
        if !output.status.success()
            || !String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line.contains(PROXY_HELPER_OK))
        {
            return Err(command_failure("macOS proxy rollback helper", &output));
        }
        Ok(())
    }

    #[test]
    fn proxy_rollback_child() {
        let Some(mode) = env::var_os(MAC_PROXY_HELPER_ENV) else {
            return;
        };
        require_hosted_opt_in().unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "proxy rollback helper requires sudo"
        );
        let mode = mode.to_str().unwrap_or_default();
        assert!(
            matches!(mode, "preflight" | "prepare" | "restore"),
            "invalid proxy helper mode"
        );
        let mut input = Vec::new();
        io::stdin()
            .take((MAX_PROXY_SNAPSHOT_BYTES + 1) as u64)
            .read_to_end(&mut input)
            .expect("read proxy snapshot");
        assert!(
            input.len() <= MAX_PROXY_SNAPSHOT_BYTES,
            "oversized proxy snapshot"
        );
        let state: MacProxyState =
            serde_json::from_slice(&input).unwrap_or_else(|_| panic!("invalid proxy snapshot"));
        change_preferences(&state, mode).unwrap_or_else(|error| panic!("{error}"));
        println!("{PROXY_HELPER_OK}");
    }

    fn sc_error(operation: &str) -> String {
        format!("{operation} failed (SCError {})", unsafe { SCError() })
    }

    fn change_preferences(state: &MacProxyState, mode: &str) -> Result<(), String> {
        require_hosted_opt_in()?;
        let path = proxy_path(&state.service_id)?;
        let prefs = open_preferences()?;
        let raw = prefs.as_concrete_TypeRef();
        if unsafe { SCPreferencesLock(raw, 0) } == 0 {
            return Err(sc_error("lock SCPreferences"));
        }
        let operation = (|| {
            let current = read_service_proxies(&prefs, &state.service_id)?;
            let expected = if mode == "restore" {
                restored_proxies(state, current.as_ref())?
            } else {
                if let Some(current) = &current {
                    refuse_unsafe_auth(current)?;
                }
                let roundtrip = restored_proxies(state, current.as_ref())?;
                if snapshot_values(&state.service, &state.service_id, current.as_ref())? != *state
                    || snapshot_values(&state.service, &state.service_id, roundtrip.as_ref())?
                        != *state
                {
                    return Err(
                        "proxy settings changed or cannot round-trip before mutation".to_owned(),
                    );
                }
                if mode == "preflight" {
                    return Ok(());
                }
                if state.proxies_present {
                    return Err(
                        "refusing to prepare over an existing Proxies dictionary".to_owned()
                    );
                }
                Some(CFDictionary::from_CFType_pairs(&[]))
            };
            if current.is_some() || expected.is_some() {
                let changed = unsafe {
                    match &expected {
                        Some(dict) => SCPreferencesPathSetValue(
                            raw,
                            path.as_concrete_TypeRef(),
                            dict.as_concrete_TypeRef(),
                        ),
                        None => SCPreferencesPathRemoveValue(raw, path.as_concrete_TypeRef()),
                    }
                };
                if changed == 0 || unsafe { SCPreferencesCommitChanges(raw) } == 0 {
                    return Err(sc_error("commit single-service Proxies change"));
                }
            }
            // Even if a previous attempt committed, retry an apply that failed.
            if unsafe { SCPreferencesApplyChanges(raw) } == 0 {
                return Err(sc_error("apply single-service Proxies change"));
            }
            let observed = read_service_proxies(&open_preferences()?, &state.service_id)?;
            let verified = if mode == "prepare" {
                observed.as_ref().is_some_and(ProxyDict::is_empty)
            } else {
                snapshot_values(&state.service, &state.service_id, observed.as_ref())? == *state
            };
            if !verified {
                return Err(
                    "could not verify the exact SystemConfiguration Proxies state".to_owned(),
                );
            }
            Ok(())
        })();
        let unlock = if unsafe { SCPreferencesUnlock(raw) } == 0 {
            Err(sc_error("unlock SCPreferences"))
        } else {
            Ok(())
        };
        match (operation, unlock) {
            (Err(error), unlock) => Err(combine_rollback(error, unlock)),
            (Ok(()), unlock) => unlock,
        }
    }

    fn sudo_networksetup(args: &[&str]) -> Result<(), String> {
        require_hosted_opt_in()?;
        let mut command = vec!["-n", "networksetup"];
        command.extend_from_slice(args);
        run_checked("sudo", &command).map(|_| ())
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCertificateCreateWithData(allocator: CFAllocatorRef, data: CFDataRef) -> CFTypeRef;
        fn SecTrustSettingsCopyTrustSettings(
            cert: CFTypeRef,
            domain: u32,
            settings: *mut CFArrayRef,
        ) -> i32;
    }

    fn admin_trust_present(cert: &CFType) -> Result<bool, String> {
        const ADMIN_DOMAIN: u32 = 1; // kSecTrustSettingsDomainAdmin
        let mut settings = std::ptr::null();
        // The API keys the lookup by the supplied DER certificate, not by a
        // keychain search. Even an empty settings array is a present record.
        let status = unsafe {
            SecTrustSettingsCopyTrustSettings(cert.as_CFTypeRef(), ADMIN_DOMAIN, &mut settings)
        };
        let returned_settings = (!settings.is_null())
            .then(|| unsafe { CFArray::<CFType>::wrap_under_create_rule(settings) });
        admin_trust_lookup_status(status, returned_settings.is_some())
    }

    fn admin_trust_lookup_status(status: i32, has_settings: bool) -> Result<bool, String> {
        const ITEM_NOT_FOUND: i32 = -25300; // errSecItemNotFound (SecTrustSettings.h)
        match (status, has_settings) {
            (0, true) => Ok(true),
            (ITEM_NOT_FOUND, false) => Ok(false),
            _ => Err(format!(
                "could not look up the exact Admin trust setting (OSStatus {status})"
            )),
        }
    }

    pub(super) struct MacTrustState {
        temp: Rc<TempDir>,
        keychain: PathBuf,
        prior_search: Vec<String>,
        cert_file: PathBuf,
        cert: CFType,
        trust_may_exist: bool,
        keychain_created: bool,
        search_list_modified: bool,
        /// Once best-effort removal has been attempted and reported, `Drop`
        /// must not repeat the same long `security remove-trusted-cert` call.
        skip_drop_cleanup: bool,
    }

    impl Drop for MacTrustState {
        fn drop(&mut self) {
            if self.skip_drop_cleanup {
                if self.trust_may_exist {
                    eprintln!(
                        "native Admin trust cleanup was already attempted once; the fixture record may remain on this disposable runner"
                    );
                }
                return;
            }
            if let Err(error) = self.cleanup() {
                self.temp.keep.set(true);
                eprintln!(
                    "native trust cleanup failed during drop; retained {}: {error}",
                    self.temp.path().display()
                );
            }
        }
    }

    impl MacTrustState {
        pub(super) fn install(ca_der: &[u8], temp: &Rc<TempDir>) -> Result<Self, String> {
            require_hosted_opt_in()?;
            let cert = decode_cert(ca_der)?;
            if admin_trust_present(&cert)? {
                return Err(
                    "refusing to replace a preexisting Admin trust record for the fixture CA"
                        .to_owned(),
                );
            }
            let keychain = temp.path().join("native-trust.keychain-db");
            let cert_file = temp.path().join(FIXTURE_CA_FILE);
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
                temp: Rc::clone(temp),
                keychain,
                prior_search,
                cert_file,
                cert,
                trust_may_exist: false,
                keychain_created: false,
                search_list_modified: false,
                skip_drop_cleanup: false,
            };
            let keychain_path = state.keychain.to_string_lossy().into_owned();
            let cert_path = state.cert_file.to_string_lossy().into_owned();

            let result = (|| -> Result<(), String> {
                state.keychain_created = true;
                state.search_list_modified = true;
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

                set_search_list(&keychain_path, &state.prior_search)?;
                let current_search = read_search_list()?;
                if !current_search
                    .iter()
                    .any(|keychain| keychain == &keychain_path)
                {
                    return Err("the temporary keychain is not in the user search list".to_owned());
                }

                state.trust_may_exist = true;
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
                if !admin_trust_present(&state.cert)? {
                    return Err("the Admin trust domain did not contain the test CA".to_owned());
                }
                Ok(())
            })();

            match result {
                Ok(()) => Ok(state),
                Err(error) => Err(combine_rollback(
                    format!("temporary admin-trust install failed: {error}"),
                    state.cleanup(),
                )),
            }
        }

        /// Best-effort removal on the disposable hosted VM. No follow-up
        /// Security lookup is needed. Failure or timeout is never retried.
        fn remove_best_effort(&mut self) -> Option<String> {
            if !self.trust_may_exist {
                return None;
            }
            let result = run_bounded_fixture_cleanup(&self.cert_file);
            if result.is_ok() {
                self.trust_may_exist = false;
            }
            result.err()
        }

        pub(super) fn cleanup(&mut self) -> Result<(), String> {
            if self.skip_drop_cleanup {
                return Ok(());
            }
            if !self.trust_may_exist && !self.search_list_modified && !self.keychain_created {
                self.skip_drop_cleanup = true;
                return Ok(());
            }
            require_hosted_opt_in()?;
            self.skip_drop_cleanup = true;

            let mut errors = Vec::new();
            if let Some(warning) = self.remove_best_effort() {
                self.temp.keep.set(true);
                eprintln!(
                    "native Admin trust cleanup warning on this disposable runner: {warning}; retained {}",
                    self.temp.path().display()
                );
            }

            // Proxy and search-list restoration stay independent. The search
            // list is a user setting that still has an exact check.
            if self.search_list_modified {
                match set_search_list_exact(&self.prior_search) {
                    Ok(()) => self.search_list_modified = false,
                    Err(error) => errors.push(format!("keychain search list: {error}")),
                }
            }

            // The temporary keychain belongs to the trust setup, so deletion is
            // also best-effort after the search list no longer references it.
            if self.keychain_created {
                match self.delete_keychain() {
                    Ok(()) => self.keychain_created = false,
                    Err(error) => {
                        self.temp.keep.set(true);
                        eprintln!(
                            "native temporary keychain cleanup warning on this disposable runner: {error}; retained {}",
                            self.temp.path().display()
                        );
                    }
                }
            }

            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("; "))
            }
        }

        fn delete_keychain(&self) -> Result<(), String> {
            let exists = || {
                self.keychain
                    .try_exists()
                    .map_err(|error| format!("could not inspect temporary keychain path: {error}"))
            };
            if !exists()? {
                return Ok(());
            }
            run_bounded_fixture_cleanup(&self.keychain)?;
            if exists()? {
                return Err("the temporary keychain still exists after deletion".to_owned());
            }
            Ok(())
        }
    }

    // sudo returns the invoked helper's exit status. No pipes or status reads
    // can block after the launcher exits or outlive the caller's deadline.
    const CLEANUP_TIMEOUT: i32 = 124;
    const CLEANUP_STOP_FAILED: i32 = 125;

    fn run_bounded_fixture_cleanup(path: &Path) -> Result<(), String> {
        require_hosted_opt_in()?;
        let executable = env::current_exe().map_err(|error| format!("cleanup helper: {error}"))?;
        let path = path.to_str().ok_or("fixture cleanup path is not UTF-8")?;
        let mut command = Command::new("/usr/bin/sudo");
        command
            .args([
                "-n",
                "/usr/bin/env",
                "GITHUB_ACTIONS=true",
                "RUNNER_ENVIRONMENT=github-hosted",
                "ALLOTO_NATIVE_PLATFORM_TEST=1",
                &format!("{MAC_TRUST_HELPER_ENV}=1"),
                &format!("{MAC_TRUST_HELPER_PATH_ENV}={path}"),
            ])
            .arg(executable)
            .args(["--exact", MAC_TRUST_HELPER_TEST, "--test-threads=1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command
            .spawn()
            .map_err(|error| format!("start cleanup helper: {error}"))?;
        match wait_before(&mut child, TRUST_ATTEMPT_TIMEOUT) {
            Ok(Some(status)) if status.success() => Ok(()),
            Ok(Some(status)) if status.code() == Some(CLEANUP_TIMEOUT) => Err(format!(
                "fixture security command timed out after {TRUST_REMOVE_TIMEOUT:?}"
            )),
            Ok(Some(status)) if status.code() == Some(CLEANUP_STOP_FAILED) => {
                Err("fixture security command timed out and could not be stopped".to_owned())
            }
            Ok(Some(status)) => Err(format!("fixture cleanup helper failed ({status})")),
            Ok(None) => Err(format!(
                "fixture cleanup helper timed out after {TRUST_ATTEMPT_TIMEOUT:?}"
            )),
            Err(error) => Err(format!("wait for fixture cleanup helper: {error}")),
        }
    }

    fn wait_before(child: &mut Child, timeout: Duration) -> io::Result<Option<ExitStatus>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(Some(status));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    }

    fn decode_cert(ca_der: &[u8]) -> Result<CFType, String> {
        let der = CFData::from_buffer(ca_der);
        let cert =
            unsafe { SecCertificateCreateWithData(std::ptr::null(), der.as_concrete_TypeRef()) };
        if cert.is_null() {
            return Err("Security could not decode the fixture certificate".to_owned());
        }
        Ok(unsafe { CFType::wrap_under_create_rule(cert) })
    }

    // Called in the elevated helper, which can signal its own security child.
    // Even a failed kill only gets a short, nonblocking reap attempt.
    fn run_cleanup_command(command: &mut Command, timeout: Duration) -> i32 {
        let Ok(mut child) = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return 1;
        };
        match wait_before(&mut child, timeout) {
            Ok(Some(status)) => i32::from(!status.success()),
            result => {
                let stopped = child.kill().is_ok();
                let reaped = matches!(
                    wait_before(&mut child, Duration::from_millis(250)),
                    Ok(Some(_))
                );
                match result {
                    Ok(None) if stopped || reaped => CLEANUP_TIMEOUT,
                    Ok(None) => CLEANUP_STOP_FAILED,
                    _ => 1,
                }
            }
        }
    }

    #[test]
    fn trust_cleanup_child() {
        if env::var_os(MAC_TRUST_HELPER_ENV).is_none() {
            return;
        }
        require_hosted_opt_in().unwrap_or_else(|error| panic!("{error}"));
        let path = env::var_os(MAC_TRUST_HELPER_PATH_ENV)
            .map(PathBuf::from)
            .expect("missing fixture cleanup path");
        assert!(
            path.is_absolute()
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(FIXTURE_TEMP_PREFIX)),
            "not a fixture cleanup directory"
        );
        let mut command = Command::new("/usr/bin/security");
        match path.file_name().and_then(|name| name.to_str()) {
            Some(FIXTURE_CA_FILE) => command.args(["remove-trusted-cert", "-d"]),
            Some("native-trust.keychain-db") => command.arg("delete-keychain"),
            _ => panic!("not a fixture cleanup path"),
        };
        std::process::exit(run_cleanup_command(command.arg(path), TRUST_REMOVE_TIMEOUT));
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

        #[test]
        fn rollback_keeps_a_wildcard_as_an_array_element() {
            let mut original = state();
            original.https_host = MacProxyValue::Absent;
            original.exceptions = MacProxyValue::StringArray(vec!["*".to_owned()]);
            let current = CFDictionary::from_CFType_pairs(&[
                (
                    CFString::new("HTTPSProxy"),
                    CFString::new("127.0.0.1").as_CFType(),
                ),
                (
                    CFString::new("HTTPProxy"),
                    CFString::new("unrelated.example").as_CFType(),
                ),
            ]);
            let original: MacProxyState =
                serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
            let restored = restored_proxies(&original, Some(&current))
                .unwrap()
                .unwrap();
            let expected = CFDictionary::from_CFType_pairs(&[
                (
                    CFString::new("HTTPSEnable"),
                    CFBoolean::true_value().as_CFType(),
                ),
                (
                    CFString::new("HTTPProxy"),
                    CFString::new("unrelated.example").as_CFType(),
                ),
                (CFString::new("HTTPSPort"), CFNumber::from(8080).as_CFType()),
                (
                    CFString::new("HTTPSProxyAuthenticated"),
                    CFBoolean::false_value().as_CFType(),
                ),
                (
                    CFString::new("ExceptionsList"),
                    CFArray::from_CFTypes(&[CFString::new("*")]).as_CFType(),
                ),
            ]);
            assert_eq!(restored.as_CFType(), expected.as_CFType());
            assert_eq!(
                read_named_value(Some(&restored), "HTTPSEnable").unwrap(),
                MacProxyValue::Boolean(true)
            );
            assert_eq!(
                read_named_value(Some(&restored), "HTTPSProxy").unwrap(),
                MacProxyValue::Absent
            );
        }

        #[test]
        fn rollback_distinguishes_missing_proxies_from_an_empty_dictionary() {
            let current = CFDictionary::from_CFType_pairs(&[(
                CFString::new("ExceptionsList"),
                CFArray::from_CFTypes(&[CFString::new("*")]).as_CFType(),
            )]);
            let absent = snapshot_values("Wi-Fi", "A1B2-C3D4", None).unwrap();
            assert!(restored_proxies(&absent, Some(&current)).unwrap().is_none());
            let empty = CFDictionary::from_CFType_pairs(&[]);
            let original_empty = snapshot_values("Wi-Fi", "A1B2-C3D4", Some(&empty)).unwrap();
            assert!(
                restored_proxies(&original_empty, None)
                    .unwrap()
                    .unwrap()
                    .is_empty()
            );
            let unrelated = CFDictionary::from_CFType_pairs(&[(
                CFString::new("FTPPassive"),
                CFNumber::from(1).as_CFType(),
            )]);
            assert_eq!(
                restored_proxies(&absent, Some(&unrelated))
                    .unwrap()
                    .unwrap()
                    .as_CFType(),
                unrelated.as_CFType()
            );
        }

        #[test]
        fn fixture_cleanup_watchdog_stops_a_stalled_same_user_child() {
            let start = Instant::now();
            assert_eq!(
                run_cleanup_command(
                    Command::new("/bin/sleep").arg("5"),
                    Duration::from_millis(30)
                ),
                CLEANUP_TIMEOUT,
            );
            assert!(start.elapsed() < Duration::from_secs(4));
        }

        #[test]
        fn admin_trust_lookup_distinguishes_absence_and_failure() {
            assert_eq!(admin_trust_lookup_status(-25300, false), Ok(false));
            assert_eq!(admin_trust_lookup_status(0, true), Ok(true));
            assert!(admin_trust_lookup_status(0, false).is_err());
            assert!(admin_trust_lookup_status(-25291, false).is_err());
        }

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
        fn unsafe_service_id_is_rejected() {
            assert!(proxy_path("../../bad").is_err());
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
            CERT_FIND_HASH, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE,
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
            if is_proxy_credential_value_name(name) {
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
        serial: String,
        sha1: [u8; 20],
        installed: bool,
        removal_attempted: bool,
    }

    /// Read-only view of the exact selector/store deletion will use. Microsoft
    /// documents that a `CertId` can match multiple certificates and multiple
    /// identifier types, so the caller must gate mutation on every returned
    /// block, not on the first one.
    fn selector_store_matches(serial: &str) -> Result<Vec<CertutilStoreEntry>, String> {
        let (output, incomplete) = run_command_with_timeout_capture(
            "certutil",
            &windows_store_args(serial),
            None,
            COMMAND_TIMEOUT,
        )
        .map_err(|error| format!("certutil -store Root selector lookup failed: {error}"))?;
        parse_certutil_store_output(
            &output.stdout,
            &output.stderr,
            incomplete,
            output.status.code(),
        )
        .map_err(|error| format!("certutil -store Root selector lookup failed: {error}"))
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
        let serial = certificate_serial_hex(ca_der)?;
        if certificate_present(&sha1)? {
            return Err(
                "refusing to install a test root whose thumbprint already exists".to_owned(),
            );
        }
        // The serial/serial-selector is also used by `-delstore`. Refuse an
        // install if that read-only selector already matches anything, while
        // still allowing the ordinary no-match result on a clean runner.
        require_empty_selector_match(&selector_store_matches(&serial)?)?;
        let ca_path = temp.path().join(FIXTURE_CA_FILE);
        fs::write(&ca_path, ca_der)
            .map_err(|error| format!("write {}: {error}", ca_path.display()))?;
        let ca_path = ca_path.to_string_lossy().into_owned();

        // Arm cleanup before certutil can touch the store.
        let mut state = WinTrustState {
            thumbprint,
            serial,
            sha1,
            installed: true,
            removal_attempted: false,
        };
        // Microsoft documents -f for scripted Root imports. This is the
        // disposable GitHub-hosted VM's LocalMachine store; verify the exact
        // fixture thumbprint independently.
        eprintln!(
            "installing fixture CA {} via certutil -f -addstore Root",
            state.thumbprint
        );
        if let Err(error) = run_checked("certutil", &windows_addstore_args(&ca_path)) {
            // The command may have installed the root and then stalled, or the
            // deadline may have fired during an authorization prompt. Ask the
            // exact store before rolling anything back and report the answer
            // honestly; removal still runs either way.
            let observed = match certificate_present(&state.sha1) {
                Ok(true) => "present".to_owned(),
                Ok(false) => "absent".to_owned(),
                Err(query) => format!("query failed ({query})"),
            };
            eprintln!(
                "certutil import did not report success; fixture thumbprint in LocalMachine Root is {observed}"
            );
            return Err(combine_rollback(
                format!("certutil -f -addstore Root failed: {error}"),
                remove_trust(&mut state),
            ));
        }
        match certificate_present(&state.sha1) {
            Ok(true) => Ok(state),
            Ok(false) => Err(combine_rollback(
                "certutil did not add the test root to LocalMachine Root".to_owned(),
                remove_trust(&mut state),
            )),
            Err(error) => Err(combine_rollback(
                format!("could not verify the test root in LocalMachine Root: {error}"),
                remove_trust(&mut state),
            )),
        }
    }

    pub(super) fn remove_trust(state: &mut WinTrustState) -> Result<(), String> {
        if !state.installed || state.removal_attempted {
            return Ok(());
        }
        // One bounded attempt only: a timeout must not grow into an unbounded,
        // repeated cleanup at the end of the job.
        state.removal_attempted = true;
        if certificate_present(&state.sha1)? {
            // Gate the serial deletion on the same read-only selector/store
            // view. Exactly one match, and that match must be the fixture.
            require_unique_fixture_match(
                &selector_store_matches(&state.serial)?,
                &state.serial,
                &state.thumbprint,
            )?;
            if let Err(error) = run_checked("certutil", &windows_delstore_args(&state.serial)) {
                if is_command_timeout(&error) {
                    // The fresh post-delete rejection below is the real
                    // assertion. Report the stalled cleanup and let that phase
                    // decide whether the certificate is still trusted.
                    eprintln!(
                        "native Windows trust removal timed out; post-delete verification still runs: {error}"
                    );
                    return Ok(());
                }
                return Err(error);
            }
        }
        if certificate_present(&state.sha1)? {
            return Err("certutil did not remove the test root from LocalMachine Root".to_owned());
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
                CERT_SYSTEM_STORE_LOCAL_MACHINE,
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
    fn certificate_detection_uses_the_io_wrapped_rustls_type() {
        let error = io::Error::other(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        assert!(matches!(
            native_tls_error(&error),
            Some(rustls::Error::InvalidCertificate(_))
        ));
        assert!(
            native_tls_error(&io::Error::other("invalid peer certificate: UnknownIssuer"))
                .is_none()
        );
    }

    #[test]
    fn bounded_capture_keeps_a_prefix_and_marks_truncation() {
        let capture = Mutex::new(BoundedCapture::new());
        capture
            .lock()
            .expect("capture")
            .push(&vec![b'a'; COMMAND_CAPTURE_LIMIT + 32]);
        let (bytes, truncated) = captured_bytes(&capture);
        assert_eq!(bytes.len(), COMMAND_CAPTURE_LIMIT);
        assert!(truncated);
        assert!(bytes.iter().all(|byte| *byte == b'a'));
    }

    #[test]
    fn read_error_after_a_prefix_is_not_clean_eof() {
        struct FailedRead;
        impl Read for FailedRead {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("synthetic pipe failure"))
            }
        }
        let capture = Mutex::new(BoundedCapture::new());
        assert!(!drain_pipe(
            b"prefix".as_slice().chain(FailedRead),
            &capture
        ));
        assert_eq!(captured_bytes(&capture), (b"prefix".to_vec(), false));
        assert!(drain_pipe(io::empty(), &capture));
    }

    #[test]
    fn certutil_diagnostic_keeps_status_without_paths_or_targets() {
        let output = b"CertUtil: -addstore command FAILED: 0x80070005 (WIN32: 5 ACCESS_DENIED)\n\
                       C:\\runner\\work\\native-ca.der\n\
                       https://dl.alloto.ai/desktop/v0.3.0/macos/aarch64/fixture.dmg";
        let diagnostic = certutil_diagnostic(output, b"", false);
        assert!(
            diagnostic.contains("addstore-command-failed"),
            "{diagnostic}"
        );
        assert!(diagnostic.contains("access-denied"), "{diagnostic}");
        assert!(diagnostic.contains("hresult=0x80070005"), "{diagnostic}");
        assert!(!diagnostic.contains("native-ca.der"), "{diagnostic}");
        assert!(!diagnostic.contains("dl.alloto.ai"), "{diagnostic}");
        assert!(!diagnostic.contains('\\'), "{diagnostic}");
    }

    #[test]
    fn certutil_diagnostic_is_bounded_and_reports_no_status() {
        let diagnostic = certutil_diagnostic(&[b'z'; 4096], b"", true);
        assert!(diagnostic.len() < 1024, "{diagnostic}");
        assert!(diagnostic.contains("no-recognized-status"), "{diagnostic}");
        assert!(diagnostic.contains("output-truncated"), "{diagnostic}");
    }

    #[cfg(unix)]
    #[test]
    fn command_runner_drains_output_larger_than_a_pipe_buffer() {
        let (output, incomplete) = run_command_with_timeout_capture(
            "/bin/sh",
            &[
                "-c",
                "i=0; while [ \"$i\" -lt 8000 ]; do printf '0123456789abcdef'; i=$((i+1)); done",
            ],
            None,
            Duration::from_secs(30),
        )
        .expect("drain child output");
        assert!(output.status.success());
        assert!(incomplete);
        assert_eq!(output.stdout.len(), COMMAND_CAPTURE_LIMIT);
        assert!(output.stderr.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn command_timeout_does_not_wait_for_a_detached_pipe() {
        let started = Instant::now();
        let error = run_command_with_timeout(
            "/bin/sh",
            &["-c", "sleep 10 & wait"],
            None,
            Duration::from_millis(100),
        )
        .expect_err("sleep must time out");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "timeout waited for a pipe holder: {error}"
        );
        assert!(error.contains("timed out after"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn command_capture_marks_either_held_pipe_incomplete() {
        for redirect in ["2>/dev/null", ">/dev/null"] {
            let script = format!("sleep 7 {redirect} & printf complete-looking-prefix");
            let (output, incomplete) = run_command_with_timeout_capture(
                "/bin/sh",
                &["-c", &script],
                None,
                Duration::from_secs(2),
            )
            .expect("shell exits before the pipe holder");
            assert!(output.status.success());
            assert_eq!(output.stdout, b"complete-looking-prefix");
            assert!(incomplete, "pipe holder using {redirect} was ignored");
        }
    }

    #[test]
    fn timeout_classification_requires_the_bounded_command_marker() {
        assert!(is_command_timeout(
            "certutil timed out after 60s; certutil status: output-truncated"
        ));
        assert!(!is_command_timeout(
            "certutil exited with exit status: 1; certutil status: access-denied"
        ));
        assert!(!is_command_timeout(
            "certutil output mentions timed out after"
        ));
    }

    #[test]
    fn windows_trust_commands_target_local_machine_root_without_user_scope() {
        let add = windows_addstore_args(r"C:\fixture\native-ca.der");
        assert_eq!(
            add,
            ["-f", "-addstore", "Root", r"C:\fixture\native-ca.der"]
        );
        assert!(!add.contains(&"-user"));

        let serial = "0123abcd";
        let store = windows_store_args(serial);
        assert_eq!(store, ["-store", "Root", serial]);
        assert!(!store.contains(&"-user"));

        let remove = windows_delstore_args(serial);
        assert_eq!(remove, ["-delstore", "Root", serial]);
        assert!(!remove.contains(&"-user"));
    }

    const STORE_ROOT_HEADER: &str = "Root \"Trusted Root Certification Authorities\"\n";
    const STORE_SUCCESS: &str = "CertUtil: -store command completed successfully.\n";
    const STORE_NOT_FOUND: &[u8] =
        b"CertUtil: -store command FAILED: 0x80090011 (-2146893807 NTE_NOT_FOUND)\n\
        CertUtil: Object was not found.\n";

    fn synthetic_store_entry(number: usize, serial: &str, thumbprint: &str) -> String {
        format!(
            "================ Certificate {number} ================\n\
             Serial Number: {serial}\n\
             Issuer: CN=alloto loopback test CA\n\
             NotBefore: 1/1/2026 12:00 AM\n\
             NotAfter: 1/1/2027 12:00 AM\n\
             Subject: CN=alloto loopback test CA\n\
             Signature matches Public Key\n\
             Root Certificate: Subject matches Issuer\n\
             Cert Hash(sha1): {thumbprint}\n\
             No key provider information\n\
             Cannot find the certificate and private key for decryption.\n"
        )
    }

    #[test]
    fn certutil_store_parser_detects_every_match_not_only_the_first() {
        let fixture = "aa".repeat(20);
        let collision = "bb".repeat(20);
        let output = format!(
            "{STORE_ROOT_HEADER}{}{}{STORE_SUCCESS}",
            synthetic_store_entry(3, "0123", &fixture.to_ascii_uppercase()),
            synthetic_store_entry(6, "0123", &collision),
        )
        .replace('\n', "\r\n");
        let entries = parse_certutil_store_output(output.as_bytes(), b"", false, Some(0))
            .expect("parsed entries");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].serial, "0123");
        assert_eq!(entries[0].thumbprint, fixture);
        assert_eq!(entries[1].thumbprint, collision);
    }

    #[test]
    fn certutil_store_parser_rejects_crl_or_stray_records_with_or_without_a_match() {
        let fixture = synthetic_store_entry(0, "0123", &"aa".repeat(20));
        for stray in [
            "================ CRL 0 ================\nCRL Hash(sha1): 0123\n",
            "================ CTL 0 ================\n",
            "================ Certificate x ================\n",
            "unrecognized record\n",
            "Serial Number: 4567\n",
            "Cannot find the certificate or CRL matching the criteria\n",
        ] {
            for match_record in ["", fixture.as_str()] {
                let stdout = format!("{STORE_ROOT_HEADER}{match_record}{stray}{STORE_SUCCESS}");
                assert!(
                    parse_certutil_store_output(stdout.as_bytes(), b"", false, Some(0)).is_err(),
                    "accepted stray record: {stray}"
                );
            }
        }
    }

    #[test]
    fn certutil_store_parser_rejects_partial_or_contaminated_success() {
        let fixture = synthetic_store_entry(0, "0123", &"aa".repeat(20));
        for stdout in [
            String::new(),
            STORE_SUCCESS.to_owned(),
            format!("{STORE_ROOT_HEADER}{fixture}"),
            format!("{STORE_ROOT_HEADER}{fixture}{}", STORE_SUCCESS.trim_end()),
            format!("{STORE_ROOT_HEADER}{fixture}{STORE_SUCCESS}unrecognized trailing text\n"),
        ] {
            assert!(parse_certutil_store_output(stdout.as_bytes(), b"", false, Some(0)).is_err());
        }
        let valid = format!("{STORE_ROOT_HEADER}{fixture}{STORE_SUCCESS}");
        assert!(
            parse_certutil_store_output(valid.as_bytes(), b"unexpected stderr\n", false, Some(0))
                .is_err()
        );
    }

    #[test]
    fn certutil_store_parser_rejects_not_found_substrings_and_mixed_results() {
        let fixture = synthetic_store_entry(0, "0123", &"aa".repeat(20));
        for (stdout, stderr) in [
            (
                STORE_ROOT_HEADER.to_owned(),
                b"unexpected output mentioning 0x80090011 NTE_NOT_FOUND\n".as_slice(),
            ),
            (
                STORE_ROOT_HEADER.to_owned(),
                b"CertUtil: Object was not found.\n".as_slice(),
            ),
            (format!("{STORE_ROOT_HEADER}{fixture}"), STORE_NOT_FOUND),
            (
                format!("{STORE_ROOT_HEADER}{STORE_SUCCESS}"),
                STORE_NOT_FOUND,
            ),
        ] {
            assert!(
                parse_certutil_store_output(stdout.as_bytes(), stderr, false, Some(-2146893807))
                    .is_err()
            );
        }
    }

    #[test]
    fn certutil_store_gate_requires_exactly_one_fixture_thumbprint_match() {
        let fixture = "aa".repeat(20);
        let other = "bb".repeat(20);
        let exact = CertutilStoreEntry {
            serial: "0123".to_owned(),
            thumbprint: fixture.clone(),
        };
        let collision = CertutilStoreEntry {
            serial: "0123".to_owned(),
            thumbprint: other.clone(),
        };

        assert!(
            require_unique_fixture_match(std::slice::from_ref(&exact), "0123", &fixture).is_ok()
        );
        assert!(
            require_unique_fixture_match(std::slice::from_ref(&exact), "4567", &fixture).is_err()
        );
        assert!(require_unique_fixture_match(&[], "0123", &fixture).is_err());
        assert!(
            require_unique_fixture_match(std::slice::from_ref(&collision), "0123", &fixture)
                .is_err()
        );
        assert!(
            require_unique_fixture_match(&[exact.clone(), collision], "0123", &fixture).is_err()
        );
        assert!(require_unique_fixture_match(&[exact.clone(), exact], "0123", &fixture).is_err());
    }

    #[test]
    fn certutil_store_preflight_allows_only_an_empty_selector_match() {
        let fixture = "aa".repeat(20);
        let entry = CertutilStoreEntry {
            serial: "0123".to_owned(),
            thumbprint: fixture,
        };
        assert!(require_empty_selector_match(&[]).is_ok());
        assert!(require_empty_selector_match(&[entry]).is_err());
    }

    #[test]
    fn certutil_store_parser_fails_closed_on_truncation_unknown_or_incomplete_output() {
        let fixture = "aa".repeat(20);
        let record = synthetic_store_entry(0, "0123", &fixture);
        let valid = format!("{STORE_ROOT_HEADER}{record}{STORE_SUCCESS}");
        assert!(
            parse_certutil_store_output(valid.as_bytes(), b"", true, Some(0)).is_err(),
            "truncated output must be rejected"
        );
        assert!(
            parse_certutil_store_output(
                b"Certificate 0 looks sort of like a certificate",
                b"",
                false,
                Some(0),
            )
            .is_err(),
            "unrecognized output must be rejected"
        );

        let missing_hash = valid.replace(&format!("Cert Hash(sha1): {fixture}\n"), "");
        let error = parse_certutil_store_output(missing_hash.as_bytes(), b"", false, Some(0))
            .expect_err("an entry without a SHA-1 hash must be rejected");
        assert!(
            !error.contains("0123") && !error.contains(&fixture),
            "{error}"
        );

        let duplicate_hash = valid.replace(
            STORE_SUCCESS,
            &format!("Cert Hash(sha1): {}\n{STORE_SUCCESS}", "cc".repeat(20)),
        );
        assert!(
            parse_certutil_store_output(duplicate_hash.as_bytes(), b"", false, Some(0)).is_err(),
            "duplicate hash lines must be rejected"
        );

        let lower_label = valid.replace("Serial Number:", "Serial number:");
        let entries = parse_certutil_store_output(lower_label.as_bytes(), b"", false, Some(0))
            .expect("lowercase label");
        assert!(require_unique_fixture_match(&entries, "0123", &fixture).is_ok());
    }

    #[test]
    fn certutil_store_preflight_requires_complete_no_match_and_consistent_status() {
        let empty = format!("{STORE_ROOT_HEADER}{STORE_SUCCESS}");
        let not_found = [STORE_ROOT_HEADER.as_bytes(), STORE_NOT_FOUND].concat();
        for (stdout, stderr, code) in [
            (empty.as_bytes(), b"".as_slice(), 0),
            (not_found.as_slice(), b"".as_slice(), -2146893807),
            (STORE_ROOT_HEADER.as_bytes(), STORE_NOT_FOUND, -2146893807),
        ] {
            let entries = parse_certutil_store_output(stdout, stderr, false, Some(code)).unwrap();
            assert!(require_empty_selector_match(&entries).is_ok());
            assert!(parse_certutil_store_output(stdout, stderr, true, Some(code)).is_err());
        }
        for (stdout, stderr, code) in [
            (empty.as_bytes(), b"".as_slice(), -2146893807),
            (not_found.as_slice(), b"".as_slice(), 0),
            (not_found.as_slice(), b"".as_slice(), 1),
            (STORE_NOT_FOUND, b"".as_slice(), -2146893807),
            (
                STORE_ROOT_HEADER.as_bytes(),
                b"CertUtil: -store command FAILED: 0x80070005 (E_ACCESSDENIED)\n".as_slice(),
                -2147024891,
            ),
        ] {
            assert!(parse_certutil_store_output(stdout, stderr, false, Some(code)).is_err());
        }
    }

    #[test]
    fn certificate_serial_uses_the_der_integer_not_the_thumbprint() {
        // TBSCertificate(serial 0x0123) without an optional version field.
        let plain = [0x30, 0x06, 0x30, 0x04, 0x02, 0x02, 0x01, 0x23];
        assert_eq!(certificate_serial_hex(&plain).unwrap(), "0123");

        // Same serial after the explicit v3 version wrapper.
        let versioned = [
            0x30, 0x0b, 0x30, 0x09, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x01, 0x23,
        ];
        assert_eq!(certificate_serial_hex(&versioned).unwrap(), "0123");

        // DER's necessary positive-sign padding is not part of the number.
        let padded = [0x30, 0x07, 0x30, 0x05, 0x02, 0x03, 0x00, 0x80, 0x01];
        assert_eq!(certificate_serial_hex(&padded).unwrap(), "8001");
    }

    #[test]
    fn certificate_serial_rejects_malformed_or_truncated_input() {
        assert!(certificate_serial_hex(&[]).is_err());
        assert!(certificate_serial_hex(&[0x30, 0x01, 0x00]).is_err());
        assert!(certificate_serial_hex(&[0x30, 0x06, 0x30, 0x04, 0x04, 0x02, 0x01, 0x23]).is_err());
        assert!(certificate_serial_hex(&[0x30, 0x06, 0x30, 0x04, 0x02, 0x02, 0x00]).is_err());
    }

    #[test]
    fn generated_fixture_serial_is_nonempty_lowercase_hex() {
        let material = CertMaterial::generate();
        let serial = certificate_serial_hex(&material.ca_der).expect("fixture CA serial");
        assert!(!serial.is_empty());
        assert!(serial.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!serial.chars().any(|c| c.is_ascii_uppercase()));
    }

    #[test]
    fn windows_credential_names_are_proxy_scoped_only() {
        for name in [
            "ProxyUser",
            "proxyuser",
            "PROXYPASS",
            "ProxyUsername",
            "ProxyPassword",
            "ProxyCredential",
            "proxycredentials",
        ] {
            assert!(is_proxy_credential_value_name(name), "{name}");
        }
        for name in [
            "User Agent",
            "UserAgent",
            "ProxyUserAgent",
            "ProxyServer",
            "ProxyEnable",
            "ProxyOverride",
            "ProxyBypass",
            "ProxyExceptions",
        ] {
            assert!(!is_proxy_credential_value_name(name), "{name}");
        }
    }

    #[test]
    fn native_phases_round_trip_including_the_windows_post_delete() {
        for phase in [
            Phase::Untrusted,
            Phase::DirectPositive,
            Phase::Proxied,
            Phase::Bypass,
            Phase::HostnameMismatch,
            Phase::PostDelete,
        ] {
            assert_eq!(Phase::parse(phase.as_str()), Some(phase));
        }
    }

    #[test]
    fn connect_evidence_reports_the_actual_status_or_no_response() {
        let records = super::super::Records {
            connects: vec![
                super::super::ConnectRecord {
                    authority: format!("{NATIVE_HOST}:443"),
                    proxy_authorization: None,
                    response_status: Some(200),
                },
                super::super::ConnectRecord {
                    authority: format!("{NATIVE_HOST}:443"),
                    proxy_authorization: None,
                    response_status: None,
                },
            ],
            origins: vec![super::super::OriginRecord {
                host: NATIVE_HOST,
                path: "/probe".to_owned(),
                headers: Vec::new(),
            }],
            ..Default::default()
        };
        let message = describe_records(&records);
        assert!(message.contains("fixture-catalog-host -> 200"));
        assert!(message.contains("fixture-catalog-host -> no response"));
        assert!(message.contains("fixture-probe"));
        assert!(!message.contains("authorization"));
        assert!(!message.contains(NATIVE_HOST));
    }

    #[test]
    fn routing_evidence_redacts_unrelated_request_targets() {
        let records = super::super::Records {
            connects: vec![
                super::super::ConnectRecord {
                    authority:
                        "https://user:pass@other.example/path?token=loopback-test-credential"
                            .to_owned(),
                    proxy_authorization: None,
                    response_status: Some(407),
                },
                super::super::ConnectRecord {
                    authority: format!("{NATIVE_HOST}:443"),
                    proxy_authorization: None,
                    response_status: Some(200),
                },
            ],
            origins: vec![
                super::super::OriginRecord {
                    host: "other.example",
                    path: "/path?token=loopback-test-credential".to_owned(),
                    headers: vec![(
                        "authorization".to_owned(),
                        "Bearer loopback-test-credential".to_owned(),
                    )],
                },
                super::super::OriginRecord {
                    host: NATIVE_HOST,
                    path: "/desktop/latest.json".to_owned(),
                    headers: Vec::new(),
                },
            ],
            ..Default::default()
        };
        let message = describe_records(&records);
        for secret in [
            "user",
            "other.example",
            "path?",
            "token",
            "{{SECRET_",
            "Bearer",
        ] {
            assert!(!message.contains(secret), "{secret}: {message}");
        }
        assert!(message.contains("other -> 407"));
        assert!(message.contains("fixture-catalog-host -> 200"));
        assert!(message.contains("other-origin"));
        assert!(message.contains("fixture-catalog"));
    }

    const FIXTURE_AUTHORITY: &str = "dl.alloto.ai:443";

    fn synthetic_records(
        connects: &[(&str, Option<u16>)],
        origins: &[(&'static str, &str)],
    ) -> super::super::Records {
        super::super::Records {
            connects: connects
                .iter()
                .map(
                    |&(authority, response_status)| super::super::ConnectRecord {
                        authority: authority.to_owned(),
                        proxy_authorization: None,
                        response_status,
                    },
                )
                .collect(),
            origins: origins
                .iter()
                .map(|&(host, path)| super::super::OriginRecord {
                    host,
                    path: path.to_owned(),
                    headers: Vec::new(),
                })
                .collect(),
            ..Default::default()
        }
    }

    fn fixture_origins() -> [(&'static str, &'static str); 2] {
        [
            (NATIVE_HOST, "/desktop/latest.json"),
            (NATIVE_HOST, FIXTURE_ARTIFACT_PATH),
        ]
    }

    #[test]
    fn proxied_evidence_counts_only_established_fixture_tunnels() {
        let records = synthetic_records(
            &[
                (FIXTURE_AUTHORITY, Some(200)),
                ("ambient.invalid:443", Some(502)),
                (FIXTURE_AUTHORITY, Some(200)),
                ("ambient.invalid:443", None),
                ("ambient.invalid:443", Some(502)),
            ],
            &fixture_origins(),
        );
        assert_proxied_records(&records)
            .expect("rejected ambient CONNECTs are not fixture evidence");
        assert!(!describe_records(&records).contains("ambient.invalid"));
    }

    #[test]
    fn proxied_evidence_rejects_an_accepted_ambient_tunnel() {
        let records = synthetic_records(
            &[
                (FIXTURE_AUTHORITY, Some(200)),
                ("ambient.invalid:443", Some(200)),
                (FIXTURE_AUTHORITY, Some(200)),
            ],
            &fixture_origins(),
        );
        let error =
            assert_proxied_records(&records).expect_err("an accepted unrelated tunnel must fail");
        assert!(error.contains("unrelated CONNECT was accepted"), "{error}");
        assert!(!error.contains("ambient.invalid"), "{error}");
    }

    #[test]
    fn proxied_evidence_requires_the_exact_fixture_tunnel_count() {
        for connects in [
            vec![
                (FIXTURE_AUTHORITY, Some(200)),
                ("ambient.invalid:443", Some(502)),
            ],
            vec![
                (FIXTURE_AUTHORITY, Some(200)),
                (FIXTURE_AUTHORITY, Some(200)),
                (FIXTURE_AUTHORITY, Some(200)),
            ],
        ] {
            let records = synthetic_records(&connects, &fixture_origins());
            let error = assert_proxied_records(&records).expect_err("a count mismatch must fail");
            assert!(error.contains("established fixture CONNECTs"), "{error}");
        }
    }

    #[test]
    fn proxied_evidence_does_not_ignore_a_missing_fixture_request() {
        let connects = [
            (FIXTURE_AUTHORITY, Some(200)),
            (FIXTURE_AUTHORITY, Some(200)),
        ];
        let records = synthetic_records(&connects, &[(NATIVE_HOST, "/desktop/latest.json")]);
        let error =
            assert_proxied_records(&records).expect_err("a missing artifact request must fail");
        assert!(error.contains("signed artifact"), "{error}");
    }

    #[test]
    fn bypass_evidence_counts_only_established_tunnels() {
        let records = synthetic_records(
            &[
                ("ambient.invalid:443", Some(502)),
                ("ambient.invalid:443", None),
            ],
            &fixture_origins(),
        );
        assert_bypassed_records(&records).expect("rejected ambient CONNECTs are not tunnels");
    }

    #[test]
    fn bypass_evidence_rejects_every_established_tunnel() {
        for authority in [FIXTURE_AUTHORITY, "ambient.invalid:443"] {
            let records = synthetic_records(&[(authority, Some(200))], &fixture_origins());
            let error = assert_bypassed_records(&records)
                .expect_err("an established tunnel must fail the bypass phase");
            assert!(error.contains("established a CONNECT tunnel"), "{error}");
        }
    }

    #[test]
    fn direct_positive_evidence_ignores_rejected_unrelated_connects() {
        let records = synthetic_records(
            &[
                ("ambient.invalid:443", Some(502)),
                ("ambient.invalid:443", Some(407)),
                ("ambient.invalid:443", None),
            ],
            &[(NATIVE_HOST, "/probe")],
        );
        assert_direct_positive_records(&records)
            .expect("rejected ambient CONNECTs are not proxy use");
        assert!(!describe_records(&records).contains("ambient.invalid"));
    }

    #[test]
    fn direct_positive_evidence_rejects_any_fixture_hostname_attempt() {
        for status in [Some(502), Some(407), None, Some(200)] {
            let records = synthetic_records(
                &[
                    ("ambient.invalid:443", Some(502)),
                    (FIXTURE_AUTHORITY, status),
                ],
                &[(NATIVE_HOST, "/probe")],
            );
            let error = assert_direct_positive_records(&records)
                .expect_err("a fixture hostname CONNECT must fail the direct phase");
            assert!(error.contains("still used the proxy"), "{error}");
        }
    }

    #[test]
    fn direct_positive_evidence_rejects_every_established_tunnel() {
        for status in [Some(200), Some(204), Some(299)] {
            let records = synthetic_records(
                &[("ambient.invalid:443", status)],
                &[(NATIVE_HOST, "/probe")],
            );
            let error = assert_direct_positive_records(&records)
                .expect_err("an established tunnel must fail the direct phase");
            assert!(error.contains("still used the proxy"), "{error}");
        }
    }

    #[test]
    fn direct_positive_evidence_requires_the_exact_fixture_origin() {
        for origins in [
            vec![(NATIVE_HOST, "/desktop/latest.json")],
            vec![("ambient.invalid", "/probe")],
            vec![(NATIVE_HOST, "/probe?token=1")],
        ] {
            let records = synthetic_records(&[], &origins);
            let error = assert_direct_positive_records(&records)
                .expect_err("the exact fixture /probe origin is required");
            assert!(error.contains("missing direct origin request"), "{error}");
        }
    }

    #[test]
    fn native_transport_failure_reports_sanitized_typed_reasons() {
        use rustls::{CertificateError, Error, pki_types::ServerName};
        let mismatch = Error::InvalidCertificate(CertificateError::NotValidForNameContext {
            expected: ServerName::try_from("other.example").unwrap(),
            presented: vec!["https://user:pass@example.invalid/?token=fake".to_owned()],
        });
        assert_eq!(
            classify_native_transport_failure(&mismatch),
            "certificate verification failed: NotValidForName"
        );
        assert_eq!(
            classify_native_transport_failure(&io::Error::other(
                "tunnel error: proxy authorization required"
            )),
            "CONNECT proxy authorization required (HTTP 407)"
        );
    }

    #[test]
    fn native_certificate_reason_keeps_the_macos_untrusted_status() {
        for (detail, expected) in [
            (
                "certificate is not trusted: -67843",
                "certificate verification failed: errSecNotTrusted (OSStatus -67843)",
            ),
            (
                "could not build chain (os error -2146762486)",
                "certificate verification failed: CERT_E_CHAINING (HRESULT 0x800B010A)",
            ),
            (
                "https://user:pass@example.invalid/?token=fake (os error -1)",
                "certificate verification failed: platform certificate reason unavailable",
            ),
        ] {
            let detail =
                rustls::OtherError(Arc::from(Box::<dyn StdError + Send + Sync>::from(detail)));
            let error = rustls::Error::InvalidCertificate(rustls::CertificateError::Other(detail));
            assert_eq!(classify_native_transport_failure(&error), expected);
        }
    }

    #[test]
    fn native_hop_log_keeps_primary_and_fallback_without_request_targets() {
        // Explicitly no proxy discovery. DNS denial stops these fixed-host
        // requests before any socket, TLS check or platform trust lookup.
        let transport = ReqwestTransport::new_with_resolved_proxy_and_loopback(
            &TransportConfig::default(),
            ResolvedProxy::default(),
            Arc::new(LoopbackDns::deny_all()),
        )
        .expect("build DNS-denying fixture transport");
        let diagnostic = NativeDiagnosticTransport {
            inner: &transport,
            hops: RefCell::default(),
        };
        for url in [
            FIXTURE_PRIMARY,
            FIXTURE_FALLBACK,
            "https://user:pass@example.invalid/?token=fake",
        ] {
            assert!(
                diagnostic
                    .get(HttpRequest {
                        url: url.to_owned(),
                        headers: vec![]
                    })
                    .is_err()
            );
        }
        assert_eq!(
            diagnostic.hops.into_inner(),
            [
                (
                    "fixture-primary-artifact",
                    "DNS resolution failed".to_owned()
                ),
                (
                    "fixture-github-fallback",
                    "DNS resolution failed".to_owned()
                ),
                ("other-request", "DNS resolution failed".to_owned()),
            ]
        );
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
            (Phase::DirectPositive, "*"),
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

    #[test]
    fn rejected_malformed_native_endpoint_never_echoes_userinfo() {
        let mut resolved = resolved_proxy(3128, "*");
        resolved.https.as_mut().unwrap().url =
            "http://synthetic-user:synthetic-secret@[malformed".to_owned();
        let error = validate_native_proxy(&resolved, Phase::Untrusted, 3128).unwrap_err();
        assert!(!error.contains("synthetic-user") && !error.contains("synthetic-secret"));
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
