//! Narrow proxy resolution: environment first, then platform settings.
//!
//! This is deliberately not a general proxy subsystem. It uses the usual
//! environment-first precedence (scheme-specific value, then `ALL_PROXY`, then
//! the platform setting for that scheme), keeps `NO_PROXY` always directing,
//! and uses the mature `system-configuration` (macOS) and `windows-registry`
//! backends for the OS read. Only a proxy host, port, bypass list, and any
//! userinfo explicitly present in the value are read; no keychain, credential
//! store, PAC script, or integrated-auth provider is consulted.
//!
//! The platform read is separated from the resolver so a test can feed the
//! same native-shaped values into the exact same resolver and reqwest client
//! construction that production uses.

use reqwest::{NoProxy, Proxy};

/// Native-shaped platform proxy values before environment precedence.
///
/// `http`/`https` are the raw platform values: a host, `host:port`, a URL, or
/// a value with explicitly supplied userinfo. `no_proxy` is the raw native
/// bypass list (Windows `ProxyOverride`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PlatformProxySettings {
    pub http: Option<String>,
    pub https: Option<String>,
    pub no_proxy: Option<String>,
}

/// Effective proxy values after environment precedence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedProxy {
    pub http: Option<String>,
    pub https: Option<String>,
    pub no_proxy: Option<String>,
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
/// case) wins over the platform bypass list. `REQUEST_METHOD` keeps the
/// curl-compatible CGI behavior of ignoring every proxy.
pub(crate) fn resolve_proxy(platform: PlatformProxySettings) -> ResolvedProxy {
    if std::env::var_os("REQUEST_METHOD").is_some() {
        return ResolvedProxy::default();
    }

    let all = first_env(&["ALL_PROXY", "all_proxy"]);
    let http = first_env(&["HTTP_PROXY", "http_proxy"]).or_else(|| all.clone());
    let https = first_env(&["HTTPS_PROXY", "https_proxy"]).or(all);
    let no_proxy = first_env(&["NO_PROXY", "no_proxy"]);

    ResolvedProxy {
        http: http.or(platform.http),
        https: https.or(platform.https),
        no_proxy: no_proxy.or_else(|| platform.no_proxy.and_then(normalize_no_proxy)),
    }
}

fn first_env(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

/// Add the resolved proxies to a client builder.
///
/// Callers must disable reqwest's own automatic system-proxy work first; this
/// resolver is then the single source of truth. Proxy URLs use reqwest's own
/// parser, so userinfo becomes proxy `CONNECT` authentication and never an
/// origin `Authorization` header.
pub(crate) fn apply_proxies(
    mut builder: reqwest::blocking::ClientBuilder,
    resolved: &ResolvedProxy,
) -> reqwest::blocking::ClientBuilder {
    let no_proxy = resolved.no_proxy.as_deref().and_then(NoProxy::from_string);

    if let Some(value) = resolved.http.as_deref()
        && let Ok(proxy) = Proxy::http(value)
    {
        builder = builder.proxy(proxy.no_proxy(no_proxy.clone()));
    }

    if let Some(value) = resolved.https.as_deref()
        && let Ok(proxy) = Proxy::https(value)
    {
        builder = builder.proxy(proxy.no_proxy(no_proxy));
    }

    builder
}

/// Normalize a native bypass list to the comma-separated form reqwest reads.
///
/// Windows uses semicolons and IPv4 wildcards (`192.168.*`), and commonly
/// writes `*.example.com` for a domain suffix. `<local>` is preserved as a
/// literal entry, which reqwest does not expand; callers that need local
/// bypasses should set `NO_PROXY` explicitly.
fn normalize_no_proxy(value: String) -> Option<String> {
    let mut entries = Vec::new();
    for entry in value.split([';', ',']) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        entries.push(ipv4_wildcard_to_cidr(entry).unwrap_or_else(|| entry.to_owned()));
    }

    if entries.is_empty() {
        None
    } else {
        Some(entries.join(",").replace("*.", ""))
    }
}

fn ipv4_wildcard_to_cidr(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split('.').collect();
    let wildcard = parts.iter().position(|part| *part == "*")?;

    if wildcard == 0 || wildcard > 3 || parts[wildcard..].iter().any(|part| *part != "*") {
        return None;
    }

    let mut octets = [0_u8; 4];
    for (index, part) in parts[..wildcard].iter().enumerate() {
        octets[index] = part.parse().ok()?;
    }

    Some(format!(
        "{}.{}.{}.{}/{}",
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        wildcard * 8
    ))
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
            base::CFType, dictionary::CFDictionary, number::CFNumber, string::CFString,
            string::CFStringRef,
        },
        dynamic_store::SCDynamicStoreBuilder,
        sys::schema_definitions::{
            kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPPort, kSCPropNetProxiesHTTPProxy,
            kSCPropNetProxiesHTTPSEnable, kSCPropNetProxiesHTTPSPort, kSCPropNetProxiesHTTPSProxy,
        },
    };

    use super::PlatformProxySettings;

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
            ),
            https: read_proxy(
                &proxies_map,
                unsafe { kSCPropNetProxiesHTTPSEnable },
                unsafe { kSCPropNetProxiesHTTPSProxy },
                unsafe { kSCPropNetProxiesHTTPSPort },
            ),
            // The pinned library does not read the macOS exception list; an
            // explicit NO_PROXY environment variable still applies.
            no_proxy: None,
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

        Some(join_host_port(host, port))
    }

    fn join_host_port(host: String, port: Option<i32>) -> String {
        // Preserve an explicitly configured URL and its userinfo verbatim.
        if host.contains("://") {
            return host;
        }
        match port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::{PlatformProxySettings, split_windows_proxy_server};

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
            http,
            https,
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
    fn windows_userinfo_is_preserved() {
        assert_eq!(
            split_windows_proxy_server("http=user:pass@proxy.example:80"),
            (Some("user:pass@proxy.example:80".to_owned()), None)
        );
    }

    #[test]
    fn native_bypass_list_is_comma_normalized() {
        assert_eq!(
            normalize_no_proxy("127.0.0.1;*.example.com;192.168.*".to_owned()),
            Some("127.0.0.1,example.com,192.168.0.0/16".to_owned())
        );
        assert_eq!(normalize_no_proxy("  ;  ".to_owned()), None);
    }
}
