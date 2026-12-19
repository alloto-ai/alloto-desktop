//! Narrow proxy resolution: environment first, then platform settings.
//!
//! This is deliberately not a general proxy subsystem. It uses the usual
//! environment-first precedence (scheme-specific value, then `ALL_PROXY`, then
//! the platform setting for that scheme), keeps `NO_PROXY` always directing,
//! and uses the mature `system-configuration` (macOS) and `windows-registry`
//! backends for the OS read. Only a proxy URL/host, port, bypass list, and any
//! explicitly supplied userinfo are read; no keychain, credential store, PAC
//! script, or integrated-auth provider is consulted.
//!
//! The platform read is separated from the resolver so a test can feed the
//! same native-shaped values into the exact same resolver and reqwest client
//! construction that production uses.

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{NoProxy, Proxy, header::HeaderValue};

use crate::transport::TransportSetupError;

/// One selected proxy, with credentials kept out of the URL field.
///
/// `url` is a proxy URL, `host:port`, or a scheme-prefixed URL without
/// userinfo. `username`/`password` are an independently supplied pair for this
/// proxy only; they are never copied to another scheme and never become an
/// origin header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProxyEndpoint {
    pub url: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl ProxyEndpoint {
    fn from_env(value: String) -> Self {
        Self {
            url: value,
            username: None,
            password: None,
        }
    }

    /// Parse a platform value, moving any userinfo into the separate fields.
    fn from_native(value: String) -> Self {
        let value = value.trim();
        if value.is_empty() {
            return Self::default();
        }

        let candidate = if value.contains("://") {
            value.to_owned()
        } else {
            format!("http://{value}")
        };
        let Ok(url) = reqwest::Url::parse(&candidate) else {
            return Self {
                url: value.to_owned(),
                username: None,
                password: None,
            };
        };

        let username = (!url.username().is_empty()).then(|| decode(url.username()));
        let password = url.password().map(decode);
        let scheme = url.scheme();
        let host = url.host_str().unwrap_or_default();
        let host = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };

        Self {
            url: format!("{scheme}://{host}"),
            username,
            password,
        }
    }
}

fn decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

/// Native-shaped platform proxy values before environment precedence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PlatformProxySettings {
    pub http: Option<ProxyEndpoint>,
    pub https: Option<ProxyEndpoint>,
    pub no_proxy: Option<String>,
}

/// Which bypass list won precedence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NoProxySource {
    Environment(String),
    Platform(String),
}

/// Effective proxy values after environment precedence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedProxy {
    pub http: Option<ProxyEndpoint>,
    pub https: Option<ProxyEndpoint>,
    pub no_proxy: Option<NoProxySource>,
}

/// Read the current platform proxy configuration.
pub(crate) fn discover_platform_settings() -> PlatformProxySettings {
    #[cfg(target_os = "macos")]
    {
        macos::read()
    }
    #[cfg(windows)]
    {
        windows::read()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        PlatformProxySettings::default()
    }
}

/// Resolve environment values over platform values.
///
/// Precedence is environment-first: `HTTP_PROXY`/`HTTPS_PROXY`, then
/// `ALL_PROXY`, then the platform value for that scheme. `NO_PROXY` (either
/// case) wins over the platform bypass list. In a CGI-like process
/// (`REQUEST_METHOD` set), ignore `HTTP_PROXY` and its case aliases on Windows.
/// On case-sensitive platforms lowercase `http_proxy` still applies, and
/// `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, and native settings are unaffected.
pub(crate) fn resolve_proxy(platform: PlatformProxySettings) -> ResolvedProxy {
    let is_cgi = std::env::var_os("REQUEST_METHOD").is_some();
    let all = first_env(&["ALL_PROXY", "all_proxy"]);
    let http = if !is_cgi {
        first_env(&["HTTP_PROXY", "http_proxy"])
    } else if !cfg!(windows) {
        first_env(&["http_proxy"])
    } else {
        None
    }
    .or_else(|| all.clone());
    let https = first_env(&["HTTPS_PROXY", "https_proxy"]).or(all);
    let no_proxy = first_env(&["NO_PROXY", "no_proxy"]);

    ResolvedProxy {
        http: http.map(ProxyEndpoint::from_env).or(platform.http),
        https: https.map(ProxyEndpoint::from_env).or(platform.https),
        no_proxy: no_proxy
            .map(NoProxySource::Environment)
            .or_else(|| platform.no_proxy.map(NoProxySource::Platform)),
    }
}

fn first_env(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

/// Resolve only the supplied platform values, never the process environment.
///
/// Test-only: the loopback routing check must not let a developer's
/// `HTTPS_PROXY` turn an in-process fixture into real egress. Production always
/// uses [`resolve_proxy`], which keeps environment precedence.
/// Test-only semantic check for the native harness: does the discovered
/// platform exception match this host, including `<local>` and wildcard rules?
#[cfg(test)]
pub(crate) fn native_bypass_matches(value: &str, host: &str) -> bool {
    NativeBypass::parse(value).matches(host)
}

#[cfg(test)]
pub(crate) fn resolve_platform_only(platform: PlatformProxySettings) -> ResolvedProxy {
    ResolvedProxy {
        http: platform.http,
        https: platform.https,
        no_proxy: platform.no_proxy.map(NoProxySource::Platform),
    }
}

/// Add the resolved proxies to a client builder.
///
/// Callers must disable reqwest's own automatic system-proxy work first; this
/// resolver is then the single source of truth. Any selected proxy that cannot
/// be parsed is a terminal, redacted configuration error: the client is never
/// built with a silent direct fallback. URL userinfo and explicit credential
/// pairs become proxy `CONNECT` authentication, never origin `Authorization`.
pub(crate) fn apply_proxies(
    mut builder: reqwest::blocking::ClientBuilder,
    resolved: &ResolvedProxy,
) -> Result<reqwest::blocking::ClientBuilder, TransportSetupError> {
    let env_no_proxy = match &resolved.no_proxy {
        Some(NoProxySource::Environment(value)) => NoProxy::from_string(value),
        _ => None,
    };
    let native_bypass = match &resolved.no_proxy {
        Some(NoProxySource::Platform(value)) => Some(Arc::new(NativeBypass::parse(value))),
        _ => None,
    };

    if let Some(config) = &resolved.http {
        builder = builder.proxy(build_proxy("http", config, &env_no_proxy, &native_bypass)?);
    }

    if let Some(config) = &resolved.https {
        builder = builder.proxy(build_proxy("https", config, &env_no_proxy, &native_bypass)?);
    }

    Ok(builder)
}

fn build_proxy(
    scheme: &'static str,
    config: &ProxyEndpoint,
    env_no_proxy: &Option<NoProxy>,
    native_bypass: &Option<Arc<NativeBypass>>,
) -> Result<Proxy, TransportSetupError> {
    let url = parse_proxy_url(&config.url)?;

    let mut proxy = if let Some(bypass) = native_bypass {
        let bypass = Arc::clone(bypass);
        Proxy::custom(move |destination| {
            if destination.scheme() != scheme {
                return None;
            }
            let host = destination.host_str()?;
            if bypass.matches(host) {
                return None;
            }
            Some(url.clone())
        })
    } else if scheme == "http" {
        Proxy::http(url).map_err(|_| TransportSetupError::Proxy)?
    } else {
        Proxy::https(url).map_err(|_| TransportSetupError::Proxy)?
    };

    if let Some(no_proxy) = env_no_proxy {
        proxy = proxy.no_proxy(Some(no_proxy.clone()));
    }

    if let Some(username) = &config.username {
        // Plain reqwest rules round-trip basic_auth through URL userinfo, which
        // decodes literal percent escapes in explicitly supplied credentials.
        let password = config.password.as_deref().unwrap_or("");
        let encoded = STANDARD.encode(format!("{username}:{password}"));
        let mut auth = HeaderValue::from_str(&format!("Basic {encoded}"))
            .map_err(|_| TransportSetupError::Proxy)?;
        auth.set_sensitive(true);
        proxy = proxy.custom_http_auth(auth);
    }

    Ok(proxy)
}

fn parse_proxy_url(value: &str) -> Result<reqwest::Url, TransportSetupError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(TransportSetupError::Proxy);
    }
    let candidate = if value.contains("://") {
        value.to_owned()
    } else {
        format!("http://{value}")
    };
    let url = reqwest::Url::parse(&candidate).map_err(|_| TransportSetupError::Proxy)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(TransportSetupError::Proxy);
    }
    // Both reqwest rule types hand the serialized URL to hyper-util's URI
    // parser, which otherwise silently drops a rule it cannot parse.
    let uri: http::Uri = url
        .as_str()
        .parse()
        .map_err(|_| TransportSetupError::Proxy)?;
    if uri.host().is_none_or(str::is_empty) {
        return Err(TransportSetupError::Proxy);
    }
    Ok(url)
}

/// Native bypass-list rules with platform semantics, not reqwest's environment
/// suffix semantics.
///
/// * `*` bypasses everything.
/// * `*.example.com` matches subdomains of `example.com` but not the apex.
/// * `.example.com` is treated as the same subdomain-only rule.
/// * `example.com` matches exactly that host, not its subdomains.
/// * `<local>` matches simple hostnames without a dot.
/// * `192.168.*` and `192.168.1.*` match the corresponding IPv4 prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct NativeBypass {
    rules: Vec<BypassRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BypassRule {
    All,
    SimpleHostnames,
    Exact(String),
    Subdomains(String),
    Ipv4Prefix([u8; 4], u8),
}

impl NativeBypass {
    fn parse(value: &str) -> Self {
        let mut rules = Vec::new();
        for raw in value.split([';', ',']) {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                rules.push(BypassRule::All);
                continue;
            }
            if entry.eq_ignore_ascii_case("<local>") {
                rules.push(BypassRule::SimpleHostnames);
                continue;
            }
            if let Some(suffix) = entry.strip_prefix("*.") {
                if let Some(suffix) = normalize_domain(suffix) {
                    rules.push(BypassRule::Subdomains(suffix));
                }
                continue;
            }
            if let Some(suffix) = entry.strip_prefix('.') {
                if let Some(suffix) = normalize_domain(suffix) {
                    rules.push(BypassRule::Subdomains(suffix));
                }
                continue;
            }
            if let Some(rule) = parse_ipv4_wildcard(entry) {
                rules.push(rule);
                continue;
            }
            if let Some(name) = normalize_domain(entry) {
                rules.push(BypassRule::Exact(name));
            }
        }
        Self { rules }
    }

    fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules.iter().any(|rule| match rule {
            BypassRule::All => true,
            BypassRule::SimpleHostnames => !host.contains('.'),
            BypassRule::Exact(name) => host == *name,
            BypassRule::Subdomains(suffix) => {
                host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}"))
            }
            BypassRule::Ipv4Prefix(octets, bits) => {
                let Ok(address) = host.parse::<std::net::Ipv4Addr>() else {
                    return false;
                };
                let prefix = usize::from(*bits) / 8;
                address.octets()[..prefix] == octets[..prefix]
            }
        })
    }
}

fn normalize_domain(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() {
        None
    } else {
        Some(value.to_ascii_lowercase())
    }
}

fn parse_ipv4_wildcard(value: &str) -> Option<BypassRule> {
    let parts: Vec<&str> = value.split('.').collect();
    let wildcard = parts.iter().position(|part| *part == "*")?;

    if wildcard == 0 || wildcard > 3 || parts[wildcard..].iter().any(|part| *part != "*") {
        return None;
    }

    let mut octets = [0_u8; 4];
    for (index, part) in parts[..wildcard].iter().enumerate() {
        octets[index] = part.parse().ok()?;
    }

    Some(BypassRule::Ipv4Prefix(octets, (wildcard * 8) as u8))
}

/// Split a Windows `ProxyServer` value into HTTP and HTTPS proxies.
///
/// Windows accepts either one proxy for every scheme (`proxy:80`) or a
/// semicolon-delimited per-protocol list (`http=proxy:80;https=proxy:443`).
/// The per-protocol form is why this crate reads the value itself: the reader
/// in hyper-util 0.1.21 passes the whole value to both schemes, which does not
/// work for the common `http=...;https=...` form.
#[cfg(any(windows, test))]
fn split_windows_proxy_server(value: &str) -> (Option<String>, Option<String>) {
    let value = value.trim();
    if value.is_empty() {
        return (None, None);
    }

    if !looks_per_protocol(value) {
        return (Some(value.to_owned()), Some(value.to_owned()));
    }

    let mut http = None;
    let mut https = None;
    for entry in value.split(';') {
        let Some((scheme, target)) = entry.split_once('=') else {
            continue;
        };
        let target = target.trim();
        if target.is_empty() {
            continue;
        }
        match scheme.trim().to_ascii_lowercase().as_str() {
            "http" => http = Some(target.to_owned()),
            "https" => https = Some(target.to_owned()),
            _ => {}
        }
    }

    (http, https)
}

#[cfg(any(windows, test))]
fn looks_per_protocol(value: &str) -> bool {
    value.split(';').any(|entry| {
        entry.split_once('=').is_some_and(|(scheme, _)| {
            matches!(
                scheme.trim().to_ascii_lowercase().as_str(),
                "http" | "https" | "ftp" | "socks"
            )
        })
    })
}

#[cfg(target_os = "macos")]
mod macos {
    use system_configuration::{
        core_foundation::{
            array::CFArray,
            base::{CFType, TCFType},
            boolean::CFBoolean,
            dictionary::CFDictionary,
            number::CFNumber,
            string::{CFString, CFStringRef},
        },
        dynamic_store::SCDynamicStoreBuilder,
        sys::schema_definitions::{
            kSCPropNetProxiesExceptionsList, kSCPropNetProxiesExcludeSimpleHostnames,
            kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPPort, kSCPropNetProxiesHTTPProxy,
            kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSPort, kSCPropNetProxiesHTTPSProxy,
        },
    };

    use super::{PlatformProxySettings, ProxyEndpoint};

    pub(super) fn read() -> PlatformProxySettings {
        let Some(store) = SCDynamicStoreBuilder::new("alloto-updater").build() else {
            return PlatformProxySettings::default();
        };
        let Some(proxies_map) = store.get_proxies() else {
            return PlatformProxySettings::default();
        };

        PlatformProxySettings {
            http: read_proxy(
                &proxies_map,
                unsafe { kSCPropNetProxiesHTTPEnable },
                unsafe { kSCPropNetProxiesHTTPProxy },
                unsafe { kSCPropNetProxiesHTTPPort },
            )
            .map(ProxyEndpoint::from_native),
            https: read_proxy(
                &proxies_map,
                unsafe { kSCPropNetProxiesHTTPSEnable },
                unsafe { kSCPropNetProxiesHTTPSProxy },
                unsafe { kSCPropNetProxiesHTTPSPort },
            )
            .map(ProxyEndpoint::from_native),
            no_proxy: read_no_proxy(&proxies_map),
        }
    }

    fn read_proxy(
        proxies_map: &CFDictionary<CFString, CFType>,
        enabled_key: CFStringRef,
        host_key: CFStringRef,
        port_key: CFStringRef,
    ) -> Option<String> {
        let enabled = proxies_map
            .find(enabled_key)
            .and_then(|flag| flag.downcast::<CFNumber>())
            .and_then(|flag| flag.to_i32())
            .unwrap_or(0)
            == 1;

        if !enabled {
            return None;
        }

        let host = proxies_map
            .find(host_key)
            .and_then(|host| host.downcast::<CFString>())
            .map(|host| host.to_string())
            .map(|host| host.trim().to_owned())
            .filter(|host| !host.is_empty())?;

        let port = proxies_map
            .find(port_key)
            .and_then(|port| port.downcast::<CFNumber>())
            .and_then(|port| port.to_i32())
            .filter(|port| (1..=65535).contains(port));

        Some(match port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        })
    }

    fn read_no_proxy(proxies_map: &CFDictionary<CFString, CFType>) -> Option<String> {
        let mut entries = Vec::new();

        if let Some(array) = proxies_map
            .find(unsafe { kSCPropNetProxiesExceptionsList })
            .and_then(|value| value.downcast::<CFArray>())
        {
            for item in array.iter() {
                let item = unsafe { CFType::wrap_under_get_rule(*item) };
                if let Some(entry) = item.downcast::<CFString>() {
                    let entry = entry.to_string();
                    let entry = entry.trim();
                    if !entry.is_empty() {
                        entries.push(entry.to_owned());
                    }
                }
            }
        }

        let exclude_simple = proxies_map
            .find(unsafe { kSCPropNetProxiesExcludeSimpleHostnames })
            .and_then(|value| {
                if let Some(flag) = value.downcast::<CFBoolean>() {
                    Some(bool::from(flag))
                } else {
                    value
                        .downcast::<CFNumber>()
                        .and_then(|number| number.to_i32())
                        .map(|number| number != 0)
                }
            })
            .unwrap_or(false);

        if exclude_simple {
            entries.push("<local>".to_owned());
        }

        if entries.is_empty() {
            None
        } else {
            Some(entries.join(";"))
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::{PlatformProxySettings, ProxyEndpoint, split_windows_proxy_server};

    pub(super) fn read() -> PlatformProxySettings {
        let Ok(settings) = windows_registry::CURRENT_USER
            .open("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
        else {
            return PlatformProxySettings::default();
        };

        if settings.get_u32("ProxyEnable").unwrap_or(0) == 0 {
            return PlatformProxySettings::default();
        }

        let (http, https) = settings
            .get_string("ProxyServer")
            .ok()
            .as_deref()
            .map(split_windows_proxy_server)
            .unwrap_or_default();

        PlatformProxySettings {
            http: http.map(ProxyEndpoint::from_native),
            https: https.map(ProxyEndpoint::from_native),
            no_proxy: settings.get_string("ProxyOverride").ok(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_single_proxy_applies_to_both_schemes() {
        assert_eq!(
            split_windows_proxy_server("proxy.example:8080"),
            (
                Some("proxy.example:8080".to_owned()),
                Some("proxy.example:8080".to_owned())
            )
        );
    }

    #[test]
    fn windows_per_protocol_proxy_selects_https() {
        assert_eq!(
            split_windows_proxy_server("http=proxy.example:80;https=secure.example:443"),
            (
                Some("proxy.example:80".to_owned()),
                Some("secure.example:443".to_owned())
            )
        );
        assert_eq!(
            split_windows_proxy_server("HTTPS=secure.example:443;HTTP=proxy.example:80"),
            (
                Some("proxy.example:80".to_owned()),
                Some("secure.example:443".to_owned())
            )
        );
    }

    #[test]
    fn windows_per_protocol_without_https_does_not_invent_one() {
        assert_eq!(
            split_windows_proxy_server("http=proxy.example:80;socks=socks.example:1080"),
            (Some("proxy.example:80".to_owned()), None)
        );
    }

    #[test]
    fn native_endpoint_keeps_userinfo_out_of_the_url() {
        let endpoint = ProxyEndpoint::from_native("user:pass@proxy.example:8080".to_owned());
        assert_eq!(endpoint.url, "http://proxy.example:8080");
        assert_eq!(endpoint.username.as_deref(), Some("user"));
        assert_eq!(endpoint.password.as_deref(), Some("pass"));
    }

    #[test]
    fn native_bypass_wildcard_matches_subdomains_but_not_apex() {
        let bypass = NativeBypass::parse("*.github.com");
        assert!(bypass.matches("api.github.com"));
        assert!(bypass.matches("objects.github.com"));
        assert!(!bypass.matches("github.com"));
    }

    #[test]
    fn native_bypass_exact_host_does_not_match_subdomains() {
        let bypass = NativeBypass::parse("githubusercontent.com");
        assert!(bypass.matches("githubusercontent.com"));
        assert!(!bypass.matches("objects.githubusercontent.com"));
        assert!(!bypass.matches("release-assets.githubusercontent.com"));
    }

    #[test]
    fn native_bypass_supports_local_and_all() {
        assert!(NativeBypass::parse("<local>").matches("intranet"));
        assert!(!NativeBypass::parse("<local>").matches("intranet.example"));
        assert!(NativeBypass::parse("*").matches("anything.example"));
    }

    #[test]
    fn native_bypass_supports_ipv4_prefixes() {
        let bypass = NativeBypass::parse("192.168.*");
        assert!(bypass.matches("192.168.1.10"));
        assert!(!bypass.matches("192.169.1.10"));
    }

    #[test]
    fn invalid_selected_proxy_is_a_redacted_configuration_error() {
        let resolved = ResolvedProxy {
            https: Some(ProxyEndpoint {
                url: "http://[invalid".to_owned(),
                username: Some("user-name".to_owned()),
                password: Some("secret-pass".to_owned()),
            }),
            ..ResolvedProxy::default()
        };

        let error = apply_proxies(reqwest::blocking::Client::builder(), &resolved)
            .expect_err("an invalid selected proxy must fail");
        assert_eq!(error.to_string(), "proxy configuration is invalid");

        let debug = format!("{error:?}");
        assert!(!debug.contains("invalid"));
        assert!(!debug.contains("user-name"));
        assert!(!debug.contains("secret-pass"));
    }

    #[test]
    fn unsupported_selected_proxy_scheme_is_a_redacted_configuration_error() {
        let resolved = ResolvedProxy {
            https: Some(ProxyEndpoint {
                url: "socks5://127.0.0.1:1080".to_owned(),
                username: None,
                password: None,
            }),
            ..ResolvedProxy::default()
        };

        let error = apply_proxies(reqwest::blocking::Client::builder(), &resolved)
            .expect_err("an unsupported selected proxy must fail");
        assert_eq!(error.to_string(), "proxy configuration is invalid");
        assert!(!format!("{error:?}").contains("socks5"));
    }
}
