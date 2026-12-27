//! Antigravity: the Enterprise Gateway and model list in its shared config.
//!
//! Antigravity reads gateway settings from `~/.gemini/config/config.json` in
//! the desktop app from 2.30 on and in the `agy` CLI. Desktop apps 2.15
//! through 2.29 read only `~/.antigravity/settings.json`; each version reads
//! its own file alone, and an update moves nothing across. Alloto always
//! writes the new file, and writes the legacy one as well only when the
//! installed desktop app is positively identified as 2.15 through 2.29 (from
//! its version on disk), so neither an old desktop nor `agy` is left pointing
//! at nothing. A desktop older than 2.15 has no gateway at all: with no `agy`
//! beside it Alloto refuses instead of writing a file nothing reads.
//!
//! The settings in both files are strict JSON. The shared lossless editor is
//! used only after the whole document has passed a strict JSON parse, so a
//! comment, trailing comma or other non-JSON syntax is refused as a conflict
//! and no byte is changed. Unrelated members (`userSettings`, `plugins`,
//! `sidecars`, `caCertPath`, ...) stay as they were; the two members Alloto
//! owns are `gateway` and `models`. Each whole member is replaced as one unit,
//! so unknown fields of another gateway (such as its auth headers or key) are
//! never carried over to Alloto's origin; the original block is kept in the
//! baseline and comes back word for word on undo.
//!
//! Undo proves ownership from a full digest of each complete value Alloto
//! wrote, plus one-way digests binding the key to the configured origin.
//! Whitespace and key order do not matter, so a
//! file `agy` reserialized and reordered still matches. Any later change to
//! either member (a different model or default, or any gateway field even with
//! the same address) makes that member the user's; the pair stays as written,
//! so a user's model choice is never left without the gateway it belongs to
//! and a redirected gateway is never rewritten under its existing headers.
//! Undo refuses to leave Alloto's key at a different origin, instead of
//! removing it and potentially activating the client's auth fallback.
//!
//! `gateway.url` is the origin without `/v1`: Antigravity appends
//! `/v1/chat/completions` itself, and `wireProtocol` must be `openai` or it
//! sends Gemini-native requests instead. With a gateway enabled Antigravity
//! does not use Google sign-in, so the desktop app and `agy` both move to the
//! gateway together. No sign-in file, credential or keychain item is read or
//! written here.
//!
//! An administrator's `admin_settings.json` (macOS
//! `/Library/Application Support/Antigravity/admin_settings.json`, Linux
//! `/etc/antigravity/admin_settings.json`, Windows
//! `%ProgramData%\Antigravity\admin_settings.json`) outranks the user file
//! field by field, and `AGY_LLM_GATEWAY_*` variables outrank it too. Alloto
//! never changes an admin file or an environment variable: when an admin file
//! is present the plan is refused as a conflict. The final URL and key are
//! checked together before any write, including exact and unchanged restores.
//! A gateway recorded for desktop 2.29 or earlier is never
//! silently dropped when a newer desktop replaces the setup: the user is asked
//! to undo that setup first, so its proven baseline and key are restored
//! together.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::jsonc::{Doc, same_layout_ignoring_whitespace};
use super::super::paths::Platform;
use super::super::store::Record;
use super::super::types::IssueReason;
use super::{
    ErrorCode, Issue, ManagedField, ManagedFormat, Plan, ReadContext, Snapshot, TargetContext,
    Wire, decode_text, encode, managed, managed_value_hash,
};

const GATEWAY_FIELD: &str = "gateway";
const MODELS_FIELD: &str = "models";
const GATEWAY_KEY_FIELD: &str = "gateway.apiKey";
const GATEWAY_ORIGIN_FIELD: &str = "gateway.origin";
const GATEWAY_URL_ENV: &str = "AGY_LLM_GATEWAY_URL";
const GATEWAY_KEY_ENV: &str = "AGY_LLM_GATEWAY_API_KEY";
/// Prefix of the managed-field paths written for the legacy desktop file, so
/// undo knows which of the two files a record belongs to.
const LEGACY_PREFIX: &str = "legacy.";
/// Desktop releases before this one have no enterprise gateway.
const GATEWAY_SINCE: Version = Version(2, 15, 0);
/// Desktop releases from this one on read `~/.gemini/config/config.json`.
const CONFIG_JSON_SINCE: Version = Version(2, 30, 0);
/// Context window and reply limit written for every model; the catalog does
/// not send either, and Antigravity fails a request for an unknown model that
/// has no window.
const CONTEXT_WINDOW: u32 = 200_000;
const MAX_OUTPUT_TOKENS: u32 = 32_000;
const APP_BUNDLE_ID: &str = "com.google.antigravity";

/// The shared config directory (`~/.gemini/config`), where the new file lives.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.home.join(".gemini").join("config")
}

/// The file Alloto writes for current Antigravity: `~/.gemini/config/config.json`.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    folder(context).join("config.json")
}

/// The file desktop apps 2.15 through 2.29 read: `~/.antigravity/settings.json`.
fn legacy_path(context: &TargetContext) -> PathBuf {
    context.home.join(".antigravity").join("settings.json")
}

/// Both files Alloto may change or restore, new first.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 2] {
    [path(context), legacy_path(context)]
}

/// The gateway address currently enabled in either file, if any. A gateway
/// that is turned off does not count as configured.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    enabled_gateway_url(&path(context)).or_else(|| enabled_gateway_url(&legacy_path(context)))
}

fn enabled_gateway_url(path: &Path) -> Option<String> {
    let bytes = super::super::fsops::read_optional(path).ok()??;
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    let text = std::str::from_utf8(body).ok()?;
    let value: Value = serde_json::from_str(text).ok()?;
    if value.pointer("/gateway/enabled") != Some(&Value::Bool(true)) {
        return None;
    }
    value
        .pointer("/gateway/url")?
        .as_str()
        .filter(|url| !url.is_empty())
        .map(str::to_owned)
}

// ---------------------------------------------------------------------------
// Administrator settings
// ---------------------------------------------------------------------------

fn admin_settings_path(context: &TargetContext) -> PathBuf {
    let program_data = std::env::var_os("ProgramData").map(PathBuf::from);
    admin_settings_path_for(context.platform, program_data.as_deref())
}

fn admin_settings_path_for(platform: Platform, program_data: Option<&Path>) -> PathBuf {
    match platform {
        Platform::MacOs => {
            PathBuf::from("/Library/Application Support/Antigravity/admin_settings.json")
        }
        Platform::Linux => PathBuf::from("/etc/antigravity/admin_settings.json"),
        Platform::Windows => program_data
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("Antigravity")
            .join("admin_settings.json"),
    }
}

/// Refuse when an administrator's file is present. It wins over the user file
/// field by field, and Alloto neither reads nor changes it.
fn check_admin(context: &ReadContext<'_>, admin: &Path) -> Result<(), Issue> {
    match context.probe(admin)? {
        Some(_) => Err(Issue::new(
            ErrorCode::Conflict,
            "An administrator's Antigravity admin_settings.json is present, and Antigravity gives it priority over this file; nothing was changed.",
        )
        .with_reason(IssueReason::AntigravityAdminSettings)
        .at_path(admin.display().to_string())),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Environment gateway settings
// ---------------------------------------------------------------------------

/// The two environment overrides that can change which host receives which
/// key. Values are kept only in memory and never included in an Issue.
#[derive(Default)]
pub(in crate::setup) struct GatewayEnv {
    pub(in crate::setup) url: Option<String>,
    pub(in crate::setup) api_key: Option<String>,
}

impl GatewayEnv {
    pub(in crate::setup) fn from_process() -> Self {
        Self {
            url: read_override(GATEWAY_URL_ENV),
            api_key: read_override(GATEWAY_KEY_ENV),
        }
    }
}

fn read_override(name: &str) -> Option<String> {
    let raw = std::env::var_os(name)?;
    // Invalid Unicode is an unprovable override, not an absent one.
    (!raw.is_empty()).then(|| raw.into_string().unwrap_or_default())
}

/// The scheme, host and port of an absolute HTTP(S) URL, normalized for a
/// host comparison. Anything malformed or carrying user info is not Alloto's.
fn url_origin(raw: &str) -> Option<String> {
    let url = raw.trim();
    if url.contains('\\') || url.chars().any(char::is_control) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return None;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped.find(']')?;
        stripped[..close].parse::<std::net::Ipv6Addr>().ok()?;
        let host = &authority[..close + 2];
        let after = &stripped[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || port.is_empty() {
            return None;
        }
        (host, Some(port))
    } else {
        (authority, None)
    };
    if host.is_empty()
        || (!host.starts_with('[')
            && !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')))
    {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = match port {
        Some(port) => port.parse::<u16>().ok()?,
        None => default_port,
    };
    Some(format!("{}://{}:{port}", scheme, host.to_ascii_lowercase()))
}

fn origin_hash(raw: &str) -> Option<String> {
    url_origin(raw).map(|origin| managed_value_hash(&origin))
}

#[derive(Default)]
struct Route {
    origin: Option<String>,
    key: Option<String>,
    opaque: bool,
}

impl Route {
    fn from_gateway(gateway: Option<&Value>) -> Result<Self, Issue> {
        let Some(gateway) = gateway else {
            return Ok(Self::default());
        };
        Ok(Self {
            origin: gateway
                .pointer("/url")
                .and_then(Value::as_str)
                .and_then(origin_hash),
            key: gateway
                .pointer("/apiKey")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .map(key_value_hash)
                .transpose()?,
            // A key override does not prove that the client ignores any
            // other credential-bearing settings (for example auth headers).
            opaque: !gateway.as_object().is_some_and(|fields| {
                fields.keys().all(|field| {
                    matches!(
                        field.as_str(),
                        "enabled" | "url" | "apiKey" | "wireProtocol"
                    )
                }) && fields.get("apiKey").is_none_or(Value::is_string)
            }),
        })
    }
}

fn route_conflict(message: &'static str) -> Issue {
    Issue::new(ErrorCode::Conflict, message).with_reason(IssueReason::AntigravityGatewayCredentials)
}

/// Validate the *output*, not just the part being edited. Environment fields
/// win independently, so a single override must have matching file evidence.
fn check_route(
    output: &Route,
    previous: &Route,
    bindings: &[&[ManagedField]],
    env: &GatewayEnv,
) -> Result<(), Issue> {
    for fields in bindings {
        validate_fields(fields)?;
    }
    let bound_to = |key: &str, origin: Option<&str>| {
        bindings.iter().all(|fields| {
            fields[2].value_hash != key || origin == Some(fields[3].value_hash.as_str())
        })
    };
    let file_origin = output.origin.as_deref();
    if let Some(key) = &output.key
        && !bound_to(key, file_origin)
    {
        return Err(route_conflict(
            "Antigravity's settings still contain an Alloto key at a different gateway. Put back its previous gateway URL or supply that gateway's own key and retry; nothing was changed.",
        ));
    }
    let effective_override = env.url.as_deref().map(|url| {
        origin_hash(url).ok_or_else(|| route_conflict(
            "AGY_LLM_GATEWAY_URL is not a supported gateway URL. Unset it or fix it and retry; nothing was changed.",
        ))
    }).transpose()?;
    let effective = effective_override.as_deref().or(file_origin);
    let url_changed = env.url.is_some() && effective != file_origin;
    if let Some(key) = &env.api_key {
        if key.is_empty() || !key.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
            return Err(route_conflict(
                "AGY_LLM_GATEWAY_API_KEY cannot be verified. Unset it or provide a valid gateway URL and key override before retrying; nothing was changed.",
            ));
        }
        let hash = key_value_hash(key)?;
        if effective.is_none()
            || !bound_to(&hash, effective)
            || (env.url.is_none() && output.key.as_deref() != Some(hash.as_str()))
            || [output, previous].into_iter().any(|route| {
                route.key.as_deref() == Some(hash.as_str()) && route.origin.as_deref() != effective
            })
            || (url_changed && output.opaque)
        {
            return Err(route_conflict(
                "The AGY_LLM_GATEWAY_URL and AGY_LLM_GATEWAY_API_KEY overrides do not form a proven independent gateway and key pair with Antigravity's settings. Unset the overrides or supply a matching pair before retrying; nothing was changed.",
            ));
        }
    } else if url_changed {
        return Err(route_conflict(
            "AGY_LLM_GATEWAY_URL would send Antigravity to a different gateway with auth from outside that environment override. Unset the URL override or supply that gateway's own AGY_LLM_GATEWAY_API_KEY before retrying; nothing was changed.",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Desktop version detection
// ---------------------------------------------------------------------------

/// A released Antigravity version, compared by its numeric major.minor.patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u32, u32, u32);

impl Version {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return None;
        }
        let text = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed);
        let mut parts = text.split('.');
        let major = leading_number(parts.next()?)?;
        let minor = leading_number(parts.next()?)?;
        let patch = match parts.next() {
            Some(part) => leading_number(part)?,
            None => 0,
        };
        Some(Self(major, minor, patch))
    }

    fn text(self) -> String {
        format!("{}.{}.{}", self.0, self.1, self.2)
    }
}

fn leading_number(part: &str) -> Option<u32> {
    let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let rest = xml.split_once(&needle)?.1;
    let after_open = rest.split_once("<string>")?.1;
    let value = after_open.split_once("</string>")?.0.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// The desktop app's version from a macOS bundle's XML Info.plist. A bundle
/// with another identifier (the IDE) or a binary plist says nothing.
fn mac_desktop_version(bundle: &Path) -> Option<Version> {
    let xml = std::fs::read_to_string(bundle.join("Contents").join("Info.plist")).ok()?;
    if plist_string(&xml, "CFBundleIdentifier").is_some_and(|id| id != APP_BUNDLE_ID) {
        return None;
    }
    Version::parse(&plist_string(&xml, "CFBundleShortVersionString")?)
}

/// The version in an Electron `resources/app/package.json`.
fn package_version(package_json: &Path) -> Option<Version> {
    let text = std::fs::read_to_string(package_json).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    Version::parse(value.get("version")?.as_str()?)
}

fn windows_desktop_versions(context: &TargetContext) -> Vec<Version> {
    let programs = context.local_app_data().join("Programs");
    let mut versions = Vec::new();
    for folder in ["antigravity", "Antigravity"] {
        if let Some(version) = package_version(
            &programs
                .join(folder)
                .join("resources")
                .join("app")
                .join("package.json"),
        ) {
            versions.push(version);
        }
    }
    #[cfg(windows)]
    if let Some(version) = windows_registry_version() {
        versions.push(version);
    }
    versions
}

/// The version a per-user or all-users install registered under the app's
/// uninstall GUID (the UUID v5 of `com.google.antigravity`).
#[cfg(windows)]
fn windows_registry_version() -> Option<Version> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY,
        RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    };

    let subkey: Vec<u16> = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{121a0be4-63bd-531e-acf8-fc3924c7e984}"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let name: Vec<u16> = "DisplayVersion"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for view in [RRF_SUBKEY_WOW6464KEY, RRF_SUBKEY_WOW6432KEY] {
            let mut buffer = [0u16; 128];
            let mut bytes = std::mem::size_of_val(&buffer) as u32;
            let status = unsafe {
                RegGetValueW(
                    hive,
                    subkey.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ | view,
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            if status == ERROR_SUCCESS {
                let end = buffer
                    .iter()
                    .position(|&value| value == 0)
                    .unwrap_or(buffer.len());
                if let Some(version) = Version::parse(&String::from_utf16_lossy(&buffer[..end])) {
                    return Some(version);
                }
            }
        }
    }
    None
}

fn linux_desktop_versions(home: &Path) -> Vec<Version> {
    let candidates = [
        home.join(".local")
            .join("share")
            .join("antigravity")
            .join("antigravity"),
        home.join(".local").join("bin").join("antigravity"),
        PathBuf::from("/opt/Antigravity/antigravity"),
        PathBuf::from("/usr/bin/antigravity"),
        PathBuf::from("/usr/local/bin/antigravity"),
    ];
    let mut versions = Vec::new();
    for exe in candidates {
        let Ok(resolved) = std::fs::canonicalize(exe) else {
            continue;
        };
        let Some(dir) = resolved.parent() else {
            continue;
        };
        if let Some(version) =
            package_version(&dir.join("resources").join("app").join("package.json"))
        {
            versions.push(version);
        }
    }
    versions
}

/// The newest positively identified desktop app version on this machine.
fn newest_desktop_version(context: &TargetContext) -> Option<Version> {
    match context.platform {
        Platform::MacOs => [
            PathBuf::from("/Applications/Antigravity.app"),
            context.home.join("Applications").join("Antigravity.app"),
        ]
        .into_iter()
        .filter_map(|bundle| mac_desktop_version(&bundle))
        .max(),
        Platform::Windows => windows_desktop_versions(context).into_iter().max(),
        Platform::Linux => linux_desktop_versions(&context.home).into_iter().max(),
    }
}

/// Whether the `agy` CLI leaves its own folder or command in the home
/// directory. Its settings are never opened; this only tells the plan that a
/// reader of the new file exists beside an old desktop app.
fn agy_present(context: &TargetContext) -> bool {
    let cli = context.home.join(".gemini").join("antigravity-cli");
    std::fs::symlink_metadata(&cli).is_ok()
        || std::fs::symlink_metadata(context.home.join(".local").join("bin").join("agy")).is_ok()
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

fn gateway_value(wire: &Wire<'_>) -> Value {
    json!({
        "enabled": true,
        "url": wire.anthropic_base(),
        "apiKey": wire.key.expose(),
        "wireProtocol": "openai",
    })
}

fn models_value(wire: &Wire<'_>, primary: &str) -> Value {
    let list: Vec<Value> = wire
        .models
        .iter()
        .map(|model| {
            json!({
                "modelId": model.id,
                "displayName": model.name.as_deref().unwrap_or(&model.id),
                "maxTokens": CONTEXT_WINDOW,
                "maxOutputTokens": MAX_OUTPUT_TOKENS,
            })
        })
        .collect();
    json!({
        "defaultModelId": primary,
        "list": list,
    })
}

/// The canonical JSON text of a value. Whitespace and key order do not change
/// it, so ownership follows the complete value Alloto wrote rather than the
/// layout `agy` or the desktop app later gave it. Object keys are sorted
/// recursively (in both `serde_json` map modes; arrays keep their order), so
/// the digest is identical whether or not the `preserve_order` feature is
/// unified into the build.
fn canonical(value: &Value) -> Result<String, Issue> {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    serde_json::to_string(&sorted)
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))
}

/// The canonical JSON text of the API key value and its one-way digest, so
/// Undo can tell an explicit different key from the key Alloto wrote without
/// storing the key.
fn key_value_text(api_key: &str) -> Result<String, Issue> {
    canonical(&Value::String(api_key.to_owned()))
}

fn key_value_hash(api_key: &str) -> Result<String, Issue> {
    key_value_text(api_key).map(|text| managed_value_hash(&text))
}

/// One digest per managed member, over the whole value Alloto writes. The
/// digest is one-way and fixed length; no key or other written secret is
/// stored in the record.
fn managed_fields(
    legacy: bool,
    gateway: &Value,
    models: &Value,
    api_key: &str,
    origin: &str,
) -> Result<Vec<ManagedField>, Issue> {
    let prefix = if legacy { LEGACY_PREFIX } else { "" };
    let origin = url_origin(origin).ok_or_else(|| Issue::code(ErrorCode::InvalidConfig))?;
    Ok(vec![
        managed(&format!("{prefix}{GATEWAY_FIELD}"), &canonical(gateway)?),
        managed(&format!("{prefix}{MODELS_FIELD}"), &canonical(models)?),
        managed(
            &format!("{prefix}{GATEWAY_KEY_FIELD}"),
            &key_value_text(api_key)?,
        ),
        managed(&format!("{prefix}{GATEWAY_ORIGIN_FIELD}"), &origin),
    ])
}

#[derive(Clone, Copy)]
enum Stage {
    Plan,
    Undo,
    Baseline,
}

fn strict_conflict(label: &str, stage: Stage, line: Option<usize>, path: Option<&Path>) -> Issue {
    let message = match stage {
        Stage::Plan => {
            format!("Antigravity's {label} is not valid strict JSON; nothing was changed.")
        }
        Stage::Undo => {
            format!("Antigravity's {label} is no longer valid strict JSON; nothing was changed.")
        }
        Stage::Baseline => format!(
            "The recorded original Antigravity {label} is not valid strict JSON; nothing was changed."
        ),
    };
    let mut issue = Issue::new(ErrorCode::Conflict, message);
    if let Some(line) = line {
        issue = issue.at_line(line);
    }
    if let Some(path) = path {
        issue = issue.at_path(path.display().to_string());
    }
    issue
}

fn not_object_conflict(label: &str, stage: Stage, path: Option<&Path>) -> Issue {
    let message = match stage {
        Stage::Plan => format!("Antigravity's {label} is not a JSON object; nothing was changed."),
        Stage::Undo => {
            format!("Antigravity's {label} is no longer a JSON object; nothing was changed.")
        }
        Stage::Baseline => format!(
            "The recorded original Antigravity {label} is not a JSON object; nothing was changed."
        ),
    };
    let mut issue = Issue::new(ErrorCode::Conflict, message);
    if let Some(path) = path {
        issue = issue.at_path(path.display().to_string());
    }
    issue
}

/// Validate the body (without BOM) as strict JSON with an object at the top.
fn check_strict(body: &str, label: &str, stage: Stage, path: Option<&Path>) -> Result<(), Issue> {
    let value: Value = serde_json::from_str(body)
        .map_err(|error| strict_conflict(label, stage, Some(error.line()), path))?;
    if !value.is_object() {
        return Err(not_object_conflict(label, stage, path));
    }
    Ok(())
}

fn edit_conflict(label: &str, error: super::super::jsonc::ParseError) -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        format!(
            "Antigravity's {label} could not be edited safely ({}); nothing was changed.",
            error.message
        ),
    )
    .at_line(error.line)
}

/// Read one of the two files for planning. An absent or blank file is an
/// empty object; anything that is not strict JSON with an object at the top
/// is a conflict.
fn load_config(
    context: &ReadContext<'_>,
    path: &Path,
    label: &str,
) -> Result<(Snapshot, Doc), Issue> {
    let snapshot = context.snapshot(path, "{}\n")?;
    let blank = snapshot.text.trim().is_empty();
    let body = if blank { "{}" } else { snapshot.text.as_str() };
    check_strict(body, label, Stage::Plan, Some(path))?;
    let text = if blank {
        if snapshot.style.bom {
            "\u{feff}{}\n".to_owned()
        } else {
            "{}\n".to_owned()
        }
    } else if snapshot.style.bom {
        format!("\u{feff}{}", snapshot.text)
    } else {
        snapshot.text.clone()
    };
    let document = Doc::parse(&text).map_err(|error| {
        let mut issue = edit_conflict(label, error);
        issue.path = Some(path.display().to_string());
        issue
    })?;
    Ok((snapshot, document))
}

/// Replace both managed members as whole blocks. Everything inside another
/// gateway, including auth headers or a key, is dropped with its block rather
/// than merged into Alloto's gateway; the baseline keeps it for undo.
fn apply(
    document: &mut Doc,
    gateway: &Value,
    models: &Value,
    path: &Path,
    label: &str,
) -> Result<(), Issue> {
    document
        .set(&[GATEWAY_FIELD], gateway)
        .map_err(|error| with_path(edit_conflict(label, error), path))?;
    document
        .set(&[MODELS_FIELD], models)
        .map_err(|error| with_path(edit_conflict(label, error), path))?;
    Ok(())
}

fn with_path(mut issue: Issue, path: &Path) -> Issue {
    issue.path = Some(path.display().to_string());
    issue
}

/// Build the plan for Antigravity.
pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    plan_with_record(context, wire, None)
}

/// Build the plan with the saved record, so an older setup recorded for the
/// legacy desktop file is never silently dropped by a replacement.
pub(super) fn plan_with_record(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    if context.wsl() {
        // WSL runs the command-line `agy` shared config only: there is no
        // desktop version detection, no legacy desktop file and no native
        // install or bootstrap path. The administrator file and the two
        // gateway environment overrides are proven through the operation's
        // read view; any present or unprovable answer fails closed.
        return plan_wsl(context, wire, existing);
    }
    plan_core(
        context,
        wire,
        &admin_settings_path(context),
        newest_desktop_version(context),
        &GatewayEnv::from_process(),
        existing,
    )
}

/// Fixed Linux administrator settings path whose existence outranks the
/// shared `agy` config in a WSL distribution.
pub(in crate::setup) const WSL_ADMIN_SETTINGS_PATH: &str = "/etc/antigravity/admin_settings.json";

/// Refuse when an administrator's Antigravity settings file is present.
pub(in crate::setup) fn check_wsl_admin_present(present: bool) -> Result<(), Issue> {
    if present {
        Err(Issue::new(
            ErrorCode::Conflict,
            "An administrator's Antigravity admin_settings.json is present, and Antigravity gives it priority over this file; nothing was changed.",
        )
        .with_reason(IssueReason::AntigravityAdminSettings)
        .at_path(WSL_ADMIN_SETTINGS_PATH))
    } else {
        Ok(())
    }
}

/// Turn the distribution's proven nonsecret gateway environment presence into
/// the effective override set. Only both-absent is accepted; a present or
/// unprovable answer fails closed and values are never read.
pub(in crate::setup) fn wsl_gateway_env(
    presence: super::super::fsops::AntigravityGatewayEnvPresence,
) -> Result<GatewayEnv, Issue> {
    use super::super::fsops::AntigravityGatewayEnvPresence;
    match presence {
        AntigravityGatewayEnvPresence::Absent => Ok(GatewayEnv::default()),
        AntigravityGatewayEnvPresence::Present { .. } => Err(Issue::new(
            ErrorCode::Conflict,
            "An AGY_LLM_GATEWAY_* override is present in the WSL distribution's environment, and the override outranks this file; nothing was changed.",
        )),
        AntigravityGatewayEnvPresence::Unsupported => Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "Antigravity's WSL gateway environment could not be proven absent; nothing was changed.",
        )),
    }
}

fn plan_wsl(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    let admin = Path::new(WSL_ADMIN_SETTINGS_PATH);
    check_wsl_admin_present(context.antigravity_admin_settings_present(admin)?)?;
    let env = wsl_gateway_env(context.antigravity_gateway_env_presence()?)?;
    let targets = [(path(context), false, "config.json")];
    plan_targets(context, wire, existing, &targets, &env)
}

/// Read-only conflict preflight before any lock folder, state entry or
/// transaction exists.
pub(super) fn preflight(context: &TargetContext, wire: &Wire<'_>) -> Result<(), Issue> {
    plan(&ReadContext::native(context), wire).map(|_| ())
}

/// The plan with its machine facts supplied, so tests can name the admin file,
/// the environment overrides and the detected desktop version without
/// touching system folders or the process environment.
fn plan_core(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    admin_settings: &Path,
    newest_desktop: Option<Version>,
    env: &GatewayEnv,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    check_admin(context, admin_settings)?;

    // 2.15..2.29 desktop apps read only the legacy file. Desktop 2.30 and
    // newer and `agy` read only the new file. The new file is always written;
    // the legacy file is added only when the installed desktop app is
    // positively known to be an old release that can read it.
    let write_legacy = match newest_desktop {
        Some(version) if version < GATEWAY_SINCE => {
            if agy_present(context) {
                false
            } else {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    format!(
                        "The installed Antigravity desktop app {} is older than 2.15 and cannot use a gateway. Update Antigravity or the agy CLI; nothing was changed.",
                        version.text()
                    ),
                ));
            }
        }
        Some(version) if version < CONFIG_JSON_SINCE => true,
        _ => false,
    };

    let legacy = legacy_path(context);
    // A replacement whose saved record still owns the legacy desktop file
    // cannot carry that ownership into a one-file plan: the old record is
    // replaced as a whole, so its legacy baseline and key would be stranded.
    // Ask for an explicit Undo first unless the legacy file is still part of
    // this plan; a fresh install with no record never touches it.
    if !write_legacy
        && existing.is_some_and(|record| record.files.iter().any(|file| file.path() == legacy))
    {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "Antigravity's older desktop settings.json still carries the setup Alloto wrote for desktop 2.29 or earlier, and this version no longer reads that file. Undo the previous setup first, then set up Antigravity again; nothing was changed.",
        )
        .with_reason(IssueReason::AntigravityUndoLegacy)
        .at_path(legacy.display().to_string()));
    }

    let targets = [
        (path(context), false, "config.json"),
        (legacy, true, "settings.json"),
    ];
    let selected: Vec<_> = targets
        .into_iter()
        .filter(|(_, legacy, _)| !*legacy || write_legacy)
        .collect();
    plan_targets(context, wire, existing, &selected, env)
}

/// Write the selected Antigravity files (new shared config, and the legacy
/// desktop file only when a positively identified old desktop reads it).
fn plan_targets(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
    targets: &[(PathBuf, bool, &str)],
    env: &GatewayEnv,
) -> Result<Plan, Issue> {
    let primary = wire.primary_model()?;
    let gateway = gateway_value(wire);
    let output = Route::from_gateway(Some(&gateway))?;
    let defaults = models_value(wire, primary);
    let mut plan = Plan::default();
    for (file, legacy, label) in targets {
        let legacy = *legacy;
        let label = *label;
        let (snapshot, mut document) = load_config(context, file, label)?;
        let mut models = defaults.clone();
        if document.get_str(&[GATEWAY_FIELD, "url"]) == gateway["url"].as_str()
            && let Some(previous) = node_value(&document, &[MODELS_FIELD])
            && let Some(list) = previous["list"].as_array()
            && let Some(rows) = models["list"].as_array_mut()
        {
            let by_id: std::collections::HashMap<_, _> = list
                .iter()
                .filter_map(|m| Some((m["modelId"].as_str()?, m)))
                .collect();
            for row in rows {
                if let Some(old) = row["modelId"].as_str().and_then(|id| by_id.get(id)) {
                    super::model_settings::carry_limits(
                        old,
                        row,
                        &["maxTokens", "maxOutputTokens"],
                    );
                }
            }
        }
        let fields = managed_fields(
            legacy,
            &gateway,
            &models,
            wire.key.expose(),
            wire.anthropic_base(),
        )?;
        let mut bindings = vec![fields.as_slice()];
        if let Some(prior) = existing
            .and_then(|record| record.files.iter().find(|prior| prior.path() == *file))
            .filter(|prior| prior.managed_format == ManagedFormat::Antigravity)
        {
            bindings.push(&prior.managed);
        }
        let previous = Route::from_gateway(node_value(&document, &[GATEWAY_FIELD]).as_ref())?;
        check_route(&output, &previous, &bindings, env).map_err(|issue| with_path(issue, file))?;
        apply(&mut document, &gateway, &models, file, label)?;
        plan = plan.write_snapshot(
            file.clone(),
            encode(&document),
            true,
            &snapshot,
            ManagedFormat::Antigravity,
            fields,
        );
    }
    Ok(plan)
}

// ---------------------------------------------------------------------------
// Restoring
// ---------------------------------------------------------------------------

fn parse_current(bytes: &[u8], label: &str) -> Result<Doc, Issue> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| strict_conflict(label, Stage::Undo, None, None))?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    if body.trim().is_empty() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            format!("Antigravity's {label} is empty after Alloto wrote it; nothing was changed."),
        ));
    }
    check_strict(body, label, Stage::Undo, None)?;
    Doc::parse(text).map_err(|error| edit_conflict(label, error))
}

fn parse_baseline(baseline: Option<&[u8]>, label: &str) -> Result<Option<Doc>, Issue> {
    let Some(bytes) = baseline else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| strict_conflict(label, Stage::Baseline, None, None))?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if body.trim().is_empty() {
        return Ok(Some(
            Doc::parse("{}").map_err(|error| edit_conflict(label, error))?,
        ));
    }
    check_strict(body, label, Stage::Baseline, None)?;
    Doc::parse(&text)
        .map(Some)
        .map_err(|error| edit_conflict(label, error))
}

fn node_value(document: &Doc, path: &[&str]) -> Option<Value> {
    let node = document.get(path)?;
    let slice = document.source().get(node.start..node.end)?;
    serde_json::from_str(slice).ok()
}

/// Whether the value at `path` is still exactly what Alloto wrote: parsed as
/// strict JSON and compared by the full canonical digest, so whitespace, key
/// order and surrounding unmanaged members do not affect ownership.
fn node_is_written(document: &Doc, path: &[&str], field: &ManagedField) -> bool {
    node_value(document, path).is_some_and(|value| {
        canonical(&value).is_ok_and(|text| managed_value_hash(&text) == field.value_hash)
    })
}

/// Put one managed member that is still present back to its original value,
/// or remove it when the original had none.
fn put_back(
    document: &mut Doc,
    before: Option<&Doc>,
    path: &[&str],
    label: &str,
) -> Result<(), Issue> {
    document
        .put_back(path, before)
        .map_err(|error| edit_conflict(label, error))
}

fn finish(
    document: Doc,
    before: Option<&Doc>,
    baseline: Option<&[u8]>,
    label: &str,
) -> Result<Option<Vec<u8>>, Issue> {
    let empty = document
        .member_names()
        .is_some_and(|mut names| names.next().is_none());
    let restored = encode(&document);
    let Some(original) = baseline else {
        return if empty { Ok(None) } else { Ok(Some(restored)) };
    };
    let original_text =
        decode_text(original).map_err(|_| strict_conflict(label, Stage::Baseline, None, None))?;
    let original_blank = original_text
        .strip_prefix('\u{feff}')
        .unwrap_or(&original_text)
        .trim()
        .is_empty();
    if empty && original_blank {
        return Ok(Some(original.to_vec()));
    }
    // Removing a member can leave layout whitespace behind. When nothing but
    // layout differs from what the user had, give back the original bytes.
    // Whitespace inside a string or comment stays significant.
    if same_layout_ignoring_whitespace(&String::from_utf8_lossy(&restored), &original_text)
        || (empty
            && before.is_some_and(|before| {
                before
                    .member_names()
                    .is_some_and(|mut names| names.next().is_none())
            }))
    {
        return Ok(Some(original.to_vec()));
    }
    Ok(Some(restored))
}

/// Take Alloto's gateway and model list back out of one Antigravity file.
///
/// The managed fields say which file the record belongs to, and each records
/// a full digest of the complete value Alloto wrote. A member is Alloto's only
/// while it is present and still exactly that value; reserialization or a
/// reordered copy by `agy` still matches, but any later edit does not. `gateway`
/// and `models` are a pair:
///
/// * While both are present and still Alloto's, both go back to their baseline
///   values (or are removed when the original had none).
/// * A gateway that is present but changed in any way (another address, key,
///   protocol, or an added field such as headers) belongs to the user, and the
///   pair is left as written: the address is never rewritten under existing
///   headers or keys, and its model list stays with it. The final pair must
///   pass the routing check, even if nothing needed editing.
/// * A changed model list or default with Alloto's gateway still in place is
///   the user's choice and is kept with that gateway, so the pair stays
///   coherent instead of leaving their models behind without it.
/// * If the user removed the gateway but `models` is still exactly Alloto's,
///   that orphaned member alone goes back. A removed `models` is left removed.
///
/// `None` means a file Alloto created goes away because nothing else is left.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let output = merge_undo(current, baseline, managed)?;
    check_undo_output(
        Some(current),
        output.as_deref(),
        managed,
        &GatewayEnv::default(),
    )?;
    Ok(output)
}

fn validate_fields(managed: &[ManagedField]) -> Result<&'static str, Issue> {
    let [gateway, models, key, origin] = managed else {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    };
    let (prefix, label) = if gateway.path.starts_with(LEGACY_PREFIX) {
        (LEGACY_PREFIX, "settings.json")
    } else {
        ("", "config.json")
    };
    for (field, name) in [
        (gateway, GATEWAY_FIELD),
        (models, MODELS_FIELD),
        (key, GATEWAY_KEY_FIELD),
        (origin, GATEWAY_ORIGIN_FIELD),
    ] {
        if field.path.strip_prefix(prefix) != Some(name) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
    }
    Ok(label)
}

pub(in crate::setup) fn check_undo_admin(context: &TargetContext) -> Result<(), Issue> {
    check_admin(&ReadContext::native(context), &admin_settings_path(context))
}

/// The executor must also call this for exact restores and already-absent
/// files: they skip the field merge and may expose environment-only auth.
pub(in crate::setup) fn check_undo_output(
    current: Option<&[u8]>,
    output: Option<&[u8]>,
    managed: &[ManagedField],
    env: &GatewayEnv,
) -> Result<(), Issue> {
    let label = validate_fields(managed)?;
    let route = |bytes| {
        let document = parse_baseline(bytes, label)?;
        let gateway = document
            .as_ref()
            .and_then(|doc| node_value(doc, &[GATEWAY_FIELD]));
        Route::from_gateway(gateway.as_ref())
    };
    check_route(&route(output)?, &route(current)?, &[managed], env)
}

fn merge_undo(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let label = validate_fields(managed)?;
    let mut document = parse_current(current, label)?;
    let before = parse_baseline(baseline, label)?;

    let gateway_present = document.get(&[GATEWAY_FIELD]).is_some();
    let gateway_ours = gateway_present && node_is_written(&document, &[GATEWAY_FIELD], &managed[0]);
    let models_present = document.get(&[MODELS_FIELD]).is_some();
    let models_ours = models_present && node_is_written(&document, &[MODELS_FIELD], &managed[1]);

    if gateway_ours && (!models_present || models_ours) {
        put_back(&mut document, before.as_ref(), &[GATEWAY_FIELD], label)?;
        if models_present {
            put_back(&mut document, before.as_ref(), &[MODELS_FIELD], label)?;
        }
    } else if !gateway_present && models_ours {
        put_back(&mut document, before.as_ref(), &[MODELS_FIELD], label)?;
    } else {
        return Ok(Some(current.to_vec()));
    }
    finish(document, before.as_ref(), baseline, label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::store::FileRecord;
    use crate::setup::types::{ApiKey, Endpoint, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const NEW_FILE: &str = ".gemini/config/config.json";
    const LEGACY_FILE: &str = ".antigravity/settings.json";

    fn plist(version: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n<key>CFBundleIdentifier</key>\n<string>{APP_BUNDLE_ID}</string>\n<key>CFBundleShortVersionString</key>\n<string>{version}</string>\n</dict></plist>\n"
        )
    }

    fn home_slices(
        platform: Platform,
        files: &[(&str, &[u8])],
    ) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("antigravity", &home, &temp.path().join("state"), platform);
        for (relative, bytes) in files {
            let path = home.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        (temp, context)
    }

    fn home(platform: Platform, files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let bytes: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(path, text)| (*path, text.as_bytes()))
            .collect();
        home_slices(platform, &bytes)
    }

    fn sample_models() -> Vec<Model> {
        vec![
            Model {
                id: "deepseek-sample".to_owned(),
                name: Some("DeepSeek Sample".to_owned()),
            },
            Model {
                id: "claude-sample".to_owned(),
                name: Some("Claude Sample".to_owned()),
            },
            Model {
                id: "gpt-sample".to_owned(),
                name: None,
            },
        ]
    }

    fn missing_admin(context: &TargetContext) -> PathBuf {
        context
            .state_root
            .join("system-antigravity")
            .join("admin_settings.json")
    }

    fn plan_at_env(
        context: &TargetContext,
        key: &str,
        models: &[Model],
        admin: &Path,
        newest_desktop: Option<Version>,
        env: &GatewayEnv,
        existing: Option<&Record>,
    ) -> Result<Plan, Issue> {
        let key = ApiKey::parse(key).unwrap();
        let endpoint = Endpoint::production();
        plan_core(
            &ReadContext::native(context),
            &Wire {
                key: &key,
                endpoint: &endpoint,
                models,
                menu: None,
            },
            admin,
            newest_desktop,
            env,
            existing,
        )
    }

    fn plan_at(
        context: &TargetContext,
        key: &str,
        models: &[Model],
        admin: &Path,
        newest_desktop: Option<Version>,
    ) -> Result<Plan, Issue> {
        plan_at_env(
            context,
            key,
            models,
            admin,
            newest_desktop,
            &GatewayEnv::default(),
            None,
        )
    }

    fn plan_with(context: &TargetContext, key: &str, models: &[Model]) -> Result<Plan, Issue> {
        plan_at(context, key, models, &missing_admin(context), None)
    }

    fn plan_for(context: &TargetContext) -> Result<Plan, Issue> {
        plan_with(context, KEY, &sample_models())
    }

    fn plan_detected(context: &TargetContext) -> Result<Plan, Issue> {
        let newest = newest_desktop_version(context);
        plan_at(
            context,
            KEY,
            &sample_models(),
            &missing_admin(context),
            newest,
        )
    }

    fn write_of<'a>(plan: &'a Plan, suffix: &str) -> &'a super::super::PlannedWrite {
        plan.writes
            .iter()
            .find(|write| {
                write
                    .path
                    .to_string_lossy()
                    .replace('\\', "/")
                    .ends_with(suffix)
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing write {suffix}: {:?}",
                    plan.writes.iter().map(|w| &w.path).collect::<Vec<_>>()
                )
            })
    }

    fn text_of(plan: &Plan, suffix: &str) -> String {
        String::from_utf8(write_of(plan, suffix).bytes.clone()).unwrap()
    }

    fn managed_of(plan: &Plan, suffix: &str) -> Vec<ManagedField> {
        write_of(plan, suffix).managed.clone()
    }

    fn parse(text: &[u8]) -> Value {
        let text = std::str::from_utf8(text).unwrap();
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        serde_json::from_str(body).unwrap()
    }

    fn undone(
        current: &[u8],
        before: Option<&[u8]>,
        managed: &[ManagedField],
    ) -> Result<Option<Vec<u8>>, Issue> {
        restore(current, before, managed)
    }

    fn undone_with_env(
        current: &[u8],
        before: Option<&[u8]>,
        managed: &[ManagedField],
        env: &GatewayEnv,
    ) -> Result<Option<Vec<u8>>, Issue> {
        let output = merge_undo(current, before, managed)?;
        check_undo_output(Some(current), output.as_deref(), managed, env)?;
        Ok(output)
    }

    fn undone_text(
        current: &str,
        before: Option<&str>,
        managed: &[ManagedField],
    ) -> Option<String> {
        undone(current.as_bytes(), before.map(str::as_bytes), managed)
            .unwrap()
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    fn serialized(value: &Value) -> String {
        let mut text = serde_json::to_string_pretty(value).unwrap();
        text.push('\n');
        text
    }

    // -- planning ----------------------------------------------------------

    #[test]
    fn plan_writes_the_gateway_and_every_model_to_the_new_file() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        let write = &plan.writes[0];
        assert_eq!(write.path, context.home.join(NEW_FILE));
        assert_eq!(path(&context), context.home.join(NEW_FILE));
        assert_eq!(folder(&context), context.home.join(".gemini/config"));
        assert_eq!(
            paths(&context),
            [context.home.join(NEW_FILE), context.home.join(LEGACY_FILE)]
        );
        assert!(write.private, "the config holds the gateway key");
        assert_eq!(write.format, ManagedFormat::Antigravity);
        assert_eq!(
            write
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["gateway", "models", "gateway.apiKey", "gateway.origin"],
            "the whole gateway, models and the key/origin binding are managed"
        );

        let text = text_of(&plan, "config.json");
        let value = parse(text.as_bytes());
        assert_eq!(
            write.managed[2].value_hash,
            managed_value_hash(&canonical(&value["gateway"]["apiKey"]).unwrap()),
            "the third managed digest proves the key value without storing it"
        );
        let gateway = &value["gateway"];
        assert_eq!(gateway["enabled"], true);
        assert_eq!(gateway["url"], "https://api.alloto.ai");
        assert_eq!(gateway["apiKey"], KEY);
        assert_eq!(gateway["wireProtocol"], "openai");
        assert_eq!(gateway.as_object().unwrap().len(), 4);

        let models = &value["models"];
        assert_eq!(models["defaultModelId"], "deepseek-sample");
        let list = models["list"].as_array().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0]["modelId"], "deepseek-sample");
        assert_eq!(list[0]["displayName"], "DeepSeek Sample");
        assert_eq!(list[0]["maxTokens"], 200_000);
        assert_eq!(list[0]["maxOutputTokens"], 32_000);
        assert_eq!(list[1]["modelId"], "claude-sample");
        assert_eq!(list[2]["modelId"], "gpt-sample");
        assert_eq!(list[2]["displayName"], "gpt-sample");
        assert!(
            !text.contains(LEGACY_FILE),
            "no legacy file without an old desktop"
        );
    }

    #[test]
    fn plan_needs_at_least_one_model() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let error = plan_with(&context, KEY, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::NoModels);
        assert!(!context.home.join(NEW_FILE).exists());
    }

    #[test]
    fn unrelated_settings_keep_their_place_and_value() {
        let before = "{\n  \"userSettings\": {\n    \"remoteControlHostname\": \"synthetic-host\"\n  },\n  \"plugins\": {\n    \"example\": { \"enabled\": true }\n  },\n  \"sidecars\": []\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", before)]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        let text = text_of(&plan, "config.json");
        let value = parse(text.as_bytes());
        assert_eq!(
            value["userSettings"]["remoteControlHostname"],
            "synthetic-host"
        );
        assert_eq!(value["plugins"]["example"]["enabled"], true);
        assert_eq!(value["sidecars"], json!([]));
        assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
        let user = text.find("\"userSettings\"").unwrap();
        let plugins = text.find("\"plugins\"").unwrap();
        let sidecars = text.find("\"sidecars\"").unwrap();
        let gateway = text.find("\"gateway\"").unwrap();
        assert!(user < plugins && plugins < sidecars && sidecars < gateway);
    }

    #[test]
    fn strict_json_is_required_so_comments_and_json5_are_conflicts() {
        let cases = [
            "{\n  // a comment is not strict JSON\n  \"userSettings\": {}\n}\n",
            "{\n  /* block comment */\n  \"userSettings\": {}\n}\n",
            "{\n  \"userSettings\": {},\n}\n",
            "{\n  'userSettings': {}\n}\n",
            "{\n  userSettings: {}\n}\n",
            "{",
        ];
        for case in cases {
            let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", case)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{case}");
            assert!(error.message.contains("strict JSON"), "{case}");
            assert_eq!(
                error.path.as_deref(),
                Some(path(&context).display().to_string().as_str()),
                "{case}"
            );
            assert_eq!(
                std::fs::read_to_string(path(&context)).unwrap(),
                case,
                "nothing was changed"
            );
        }
    }

    #[test]
    fn non_object_and_invalid_documents_are_conflicts() {
        for case in ["[]\n", "\"text\"\n", "{\"a\": 1} trailing\n", "{\"a\": }"] {
            let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", case)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{case}");
            if case.starts_with('[') || case.starts_with('"') {
                assert!(error.message.contains("not a JSON object"), "{case}");
            } else {
                assert!(error.message.contains("strict JSON"), "{case}");
            }
        }
    }

    #[test]
    fn a_blank_file_is_planned_as_an_empty_object() {
        for blank in ["", "\n", "  \r\n"] {
            let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", blank)]);
            let plan = plan_for(&context).unwrap();
            let value = parse(text_of(&plan, "config.json").as_bytes());
            assert_eq!(value["gateway"]["enabled"], true);
            assert_eq!(value["models"]["list"].as_array().unwrap().len(), 3);
        }
    }

    #[test]
    fn an_existing_gateway_and_model_list_are_replaced_and_restored() {
        let before = "{\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://old.example\",\n    \"apiKey\": \"SYNTHETIC-OLD\",\n    \"wireProtocol\": \"genai\"\n  },\n  \"models\": {\n    \"defaultModelId\": \"old-model\",\n    \"list\": [\n      { \"modelId\": \"old-model\" }\n    ]\n  },\n  \"caCertPath\": \"/etc/synthetic-ca.pem\"\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", before)]);
        let plan = plan_for(&context).unwrap();
        let text = text_of(&plan, "config.json");
        let value = parse(text.as_bytes());
        assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
        assert_eq!(value["gateway"]["wireProtocol"], "openai");
        assert_eq!(value["models"]["defaultModelId"], "deepseek-sample");
        assert_eq!(value["caCertPath"], "/etc/synthetic-ca.pem");
        assert_eq!(
            undone_text(&text, Some(before), &managed_of(&plan, "config.json")).unwrap(),
            before
        );
    }

    #[test]
    fn bom_and_crlf_survive_a_write_and_an_exact_undo() {
        let before = "\u{feff}{\r\n  \"userSettings\": {\r\n    \"remoteControlHostname\": \"synthetic-host\"\r\n  }\r\n}\r\n";
        let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", before)]);
        let plan = plan_for(&context).unwrap();
        let text = text_of(&plan, "config.json");
        assert!(text.starts_with('\u{feff}'));
        assert!(
            !text.replace("\r\n", "").contains('\n'),
            "line ends stay CRLF"
        );
        let value = parse(text.as_bytes());
        assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
        assert_eq!(
            value["userSettings"]["remoteControlHostname"],
            "synthetic-host"
        );
        assert_eq!(
            undone_text(&text, Some(before), &managed_of(&plan, "config.json")).unwrap(),
            before
        );
    }

    #[test]
    fn an_empty_existing_file_keeps_its_exact_bytes_on_undo() {
        for before in ["", "{}", "{}\n", "\u{feff}{}\n"] {
            let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", before)]);
            let plan = plan_for(&context).unwrap();
            let text = text_of(&plan, "config.json");
            assert_eq!(
                undone_text(&text, Some(before), &managed_of(&plan, "config.json")).unwrap(),
                before
            );
        }
    }

    #[test]
    fn a_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        let text = text_of(&plan, "config.json");
        let managed = managed_of(&plan, "config.json");
        assert_eq!(undone_text(&text, None, &managed), None);

        let mut value = parse(text.as_bytes());
        value["userSettings"] = json!({ "remoteControlHostname": "synthetic-host" });
        let edited = serialized(&value);
        let left = undone_text(&edited, None, &managed).unwrap();
        let left_value = parse(left.as_bytes());
        assert_eq!(
            left_value["userSettings"]["remoteControlHostname"],
            "synthetic-host"
        );
        assert!(left_value.get("gateway").is_none());
        assert!(left_value.get("models").is_none());
    }

    // -- restoring later edits --------------------------------------------

    #[test]
    fn agy_reserialization_and_added_plugins_undo_only_known_unchanged_fields() {
        // agy rewrites the file with its own key order and spacing and adds a
        // plugin setting. Neither changes the values Alloto wrote, so both
        // managed members still go back and the plugin stays.
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");

        let reordered_gateway = format!(
            "{{ \"enabled\": true, \"url\": \"https://api.alloto.ai\", \"wireProtocol\": \"openai\", \"apiKey\": \"{KEY}\" }}"
        );
        let reordered_models = "{ \"list\": [ { \"maxOutputTokens\": 32000, \"modelId\": \"deepseek-sample\", \"maxTokens\": 200000, \"displayName\": \"DeepSeek Sample\" }, { \"maxOutputTokens\": 32000, \"modelId\": \"claude-sample\", \"maxTokens\": 200000, \"displayName\": \"Claude Sample\" }, { \"maxOutputTokens\": 32000, \"modelId\": \"gpt-sample\", \"maxTokens\": 200000, \"displayName\": \"gpt-sample\" } ], \"defaultModelId\": \"deepseek-sample\" }";
        let edited = format!(
            "{{\n  \"plugins\": {{\n    \"swarm\": {{ \"enabled\": true }}\n  }},\n  \"models\": {reordered_models},\n  \"gateway\": {reordered_gateway}\n}}\n"
        );
        let left = undone_text(&edited, None, &managed).unwrap();
        assert_eq!(
            parse(left.as_bytes()),
            json!({ "plugins": { "swarm": { "enabled": true } } }),
            "only the plugin agy added is left"
        );
        assert!(
            left.contains("\"plugins\": {\n    \"swarm\": { \"enabled\": true }\n  }"),
            "the plugin keeps agy's spelling: {left}"
        );

        // With an existing user file, agy's new plugin is kept while the
        // original gateway and models come back.
        let before = "{\n  \"userSettings\": {\"remoteControlHostname\": \"synthetic-host\"},\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://old.example\",\n    \"apiKey\": \"SYNTHETIC-OLD\",\n    \"wireProtocol\": \"genai\"\n  },\n  \"models\": {\n    \"defaultModelId\": \"old-model\",\n    \"list\": []\n  }\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let edited = format!(
            "{{\n    \"plugins\": {{\n        \"swarm\": {{ \"enabled\": true }},\n        \"example\": {{ \"enabled\": false }}\n    }},\n    \"models\": {reordered_models},\n    \"gateway\": {reordered_gateway},\n    \"userSettings\": {{ \"remoteControlHostname\": \"synthetic-host\" }}\n}}\n"
        );
        let left = undone_text(&edited, Some(before), &managed).unwrap();
        let left_value = parse(left.as_bytes());
        assert_eq!(left_value["plugins"]["swarm"]["enabled"], true);
        assert_eq!(left_value["plugins"]["example"]["enabled"], false);
        assert_eq!(
            left_value["userSettings"]["remoteControlHostname"],
            "synthetic-host"
        );
        assert_eq!(
            left_value["gateway"],
            parse(before.as_bytes())["gateway"],
            "the original gateway is back"
        );
        assert_eq!(
            left_value["models"],
            parse(before.as_bytes())["models"],
            "the original models are back"
        );
        assert!(
            left.starts_with("{\n    \"plugins\": {\n        \"swarm\": { \"enabled\": true },\n        \"example\": { \"enabled\": false }\n    },"),
            "agy's spelling and layout of what it wrote is kept: {left}"
        );
    }

    #[test]
    fn canonical_digest_ignores_object_key_order_but_not_array_order() {
        let left = json!({
            "gateway": {
                "enabled": true,
                "url": "https://api.alloto.ai",
                "apiKey": KEY,
                "wireProtocol": "openai"
            },
            "models": {
                "defaultModelId": "one",
                "list": [
                    { "modelId": "one", "displayName": "One" },
                    { "modelId": "two", "displayName": "Two" }
                ]
            }
        });
        let reordered: Value = serde_json::from_str(
            r#"{ "models": { "list": [ { "displayName": "One", "modelId": "one" }, { "displayName": "Two", "modelId": "two" } ], "defaultModelId": "one" }, "gateway": { "wireProtocol": "openai", "apiKey": "SYNTHETIC-NOT-A-KEY", "url": "https://api.alloto.ai", "enabled": true } }"#,
        )
        .unwrap();
        let expected = r#"{"gateway":{"apiKey":"SYNTHETIC-NOT-A-KEY","enabled":true,"url":"https://api.alloto.ai","wireProtocol":"openai"},"models":{"defaultModelId":"one","list":[{"displayName":"One","modelId":"one"},{"displayName":"Two","modelId":"two"}]}}"#;
        assert_eq!(
            canonical(&left).unwrap(),
            expected,
            "objects are sorted recursively and arrays keep their order"
        );
        assert_eq!(
            canonical(&reordered).unwrap(),
            expected,
            "the digest text does not depend on source key order or the map feature"
        );
        assert_eq!(
            managed_value_hash(&canonical(&left).unwrap()),
            managed_value_hash(&canonical(&reordered).unwrap())
        );

        let mut swapped = left.clone();
        swapped["models"]["list"].as_array_mut().unwrap().reverse();
        assert_ne!(
            canonical(&left).unwrap(),
            canonical(&swapped).unwrap(),
            "array order is part of the value"
        );
    }

    #[test]
    fn a_model_or_default_changed_later_is_kept_with_its_gateway() {
        let before = "{\n  \"models\": {\n    \"defaultModelId\": \"old-model\",\n    \"list\": []\n  }\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let text = text_of(&plan, "config.json");

        let mut value = parse(text.as_bytes());
        value["models"]["defaultModelId"] = json!("claude-sample");
        let edited = serialized(&value);
        assert_eq!(
            undone_text(&edited, Some(before), &managed).unwrap(),
            edited,
            "a later default pick is not overwritten"
        );

        let mut value = parse(text.as_bytes());
        value["models"]["list"][0]["displayName"] = json!("Their Name");
        value["models"]["list"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "modelId": "their-model" }));
        let edited = serialized(&value);
        assert_eq!(
            undone_text(&edited, Some(before), &managed).unwrap(),
            edited,
            "a later model edit is not overwritten"
        );

        // A created file keeps the pair too, so the changed model does not
        // stay behind without the gateway it was chosen on.
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value["models"]["defaultModelId"] = json!("claude-sample");
        let edited = serialized(&value);
        let left = undone_text(&edited, None, &managed).unwrap();
        assert_eq!(left, edited);
    }

    #[test]
    fn a_managed_gateway_field_changed_later_with_the_same_url_is_kept() {
        let before = "{\n  \"userSettings\": {}\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let written = parse(text_of(&plan, "config.json").as_bytes());

        let edits = [
            ("apiKey", json!("SYNTHETIC-USER-KEY")),
            ("wireProtocol", json!("genai")),
            ("enabled", json!(false)),
            (
                "headers",
                json!({ "Authorization": "Bearer SYNTHETIC-USER-HEADER" }),
            ),
        ];
        for (field, replacement) in edits {
            let mut value = written.clone();
            value["gateway"][field] = replacement;
            assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
            let edited = serialized(&value);
            assert_eq!(
                undone_text(&edited, Some(before), &managed).unwrap(),
                edited,
                "{field} with the same url is the user's"
            );
        }
    }

    #[test]
    fn another_gateways_auth_headers_and_key_are_not_carried_to_allotos_origin() {
        let before = "{\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://old.example\",\n    \"apiKey\": \"SYNTHETIC-OLD\",\n    \"wireProtocol\": \"genai\",\n    \"headers\": {\n      \"Authorization\": \"Bearer SYNTHETIC-OTHER\"\n    }\n  },\n  \"models\": {\n    \"defaultModelId\": \"old-model\",\n    \"list\": []\n  }\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let text = text_of(&plan, "config.json");
        let value = parse(text.as_bytes());

        let gateway = value["gateway"].as_object().unwrap();
        let mut keys = gateway.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["apiKey", "enabled", "url", "wireProtocol"],
            "only the four intended gateway fields are written"
        );
        assert_eq!(gateway["url"], "https://api.alloto.ai");
        assert_eq!(gateway["apiKey"], KEY);
        assert!(!text.contains("SYNTHETIC-OLD"));
        assert!(!text.contains("SYNTHETIC-OTHER"));
        assert!(!text.contains("headers"));

        assert_eq!(
            managed[0].value_hash,
            managed_value_hash(&canonical(&value["gateway"]).unwrap()),
            "the gateway digest covers the whole written value"
        );
        assert_ne!(
            managed[0].value_hash,
            managed_value_hash("https://api.alloto.ai"),
            "the gateway digest is not just the url"
        );
        for field in &managed {
            assert_eq!(field.value_hash.len(), 64);
            assert!(field.value_hash.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(!field.value_hash.contains(KEY));
            assert!(!field.value_hash.to_lowercase().contains("synthetic"));
        }

        assert_eq!(
            undone_text(&text, Some(before), &managed).unwrap(),
            before,
            "the other gateway, with its own headers and key, comes back word for word"
        );
    }

    #[test]
    fn a_gateway_pointing_at_another_origin_is_never_rewritten_under_its_headers() {
        let before = "{\n  \"userSettings\": {}\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value["gateway"]["url"] = json!("https://other.example");
        value["gateway"]["headers"] = json!({ "Authorization": "Bearer SYNTHETIC-OTHER" });
        value["plugins"] = json!({ "swarm": { "enabled": true } });
        value["userSettings"] = json!({ "theme": "light" });
        let edited = serialized(&value);
        let error = undone(edited.as_bytes(), Some(before.as_bytes()), &managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains(KEY));

        // Once the user supplies the other gateway's key, keep their
        // gateway, headers and unrelated edits exactly as written.
        value["gateway"]["apiKey"] = json!("SYNTHETIC-THEIRS");
        let edited = serialized(&value);
        assert_eq!(
            undone_text(&edited, Some(before), &managed).unwrap(),
            edited
        );
    }

    #[test]
    fn once_the_gateway_points_elsewhere_it_is_the_users() {
        let before = "{\n  \"userSettings\": {}\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value["gateway"]["url"] = json!("https://other.example");
        value["gateway"]["apiKey"] = json!("SYNTHETIC-THEIRS");
        value["models"]["defaultModelId"] = json!("their-model");
        let edited = serialized(&value);
        assert_eq!(
            undone_text(&edited, Some(before), &managed).unwrap(),
            edited,
            "a different gateway and what follows it stay as written"
        );
    }

    #[test]
    fn a_gateway_removed_by_the_user_leaves_only_models_to_take_out() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value.as_object_mut().unwrap().remove("gateway");
        let edited = serialized(&value);
        assert_eq!(undone_text(&edited, None, &managed), None);

        // If the user also changed the model list, it is theirs now.
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value.as_object_mut().unwrap().remove("gateway");
        value["models"]["defaultModelId"] = json!("their-model");
        let edited = serialized(&value);
        let left = undone_text(&edited, None, &managed).unwrap();
        let left_value = parse(left.as_bytes());
        assert_eq!(left_value["models"]["defaultModelId"], "their-model");
    }

    #[test]
    fn restoring_a_connected_file_puts_back_an_original_gateway_word_for_word() {
        let before = "\u{feff}{\r\n  \"gateway\": {\r\n    \"enabled\": true,\r\n    \"url\": \"https://old.example\",\r\n    \"apiKey\": \"SYNTHETIC-OLD\",\r\n    \"wireProtocol\": \"genai\"\r\n  },\r\n  \"userSettings\": {}\r\n}\r\n";
        let (_temp, context) = home(Platform::MacOs, &[(".gemini/config/config.json", before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        assert_eq!(
            undone_text(&text_of(&plan, "config.json"), Some(before), &managed).unwrap(),
            before
        );
    }

    // -- legacy desktop file ----------------------------------------------

    #[test]
    fn an_old_desktop_gets_the_new_file_and_the_legacy_file() {
        let old = plist("2.28.2");
        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                "Applications/Antigravity.app/Contents/Info.plist",
                old.as_str(),
            )],
        );
        assert_eq!(newest_desktop_version(&context), Some(Version(2, 28, 2)));
        let plan = plan_detected(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(plan.writes[0].path, path(&context));
        assert_eq!(plan.writes[1].path, legacy_path(&context));
        assert_eq!(plan.writes[0].managed[0].path, "gateway");
        assert_eq!(plan.writes[1].managed[0].path, "legacy.gateway");
        assert_eq!(plan.writes[1].managed[1].path, "legacy.models");
        assert!(plan.writes[0].private && plan.writes[1].private);
        assert_eq!(plan.writes[0].format, ManagedFormat::Antigravity);
        assert_eq!(plan.writes[1].format, ManagedFormat::Antigravity);

        let legacy = text_of(&plan, "settings.json");
        let value = parse(legacy.as_bytes());
        assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
        assert_eq!(value["gateway"]["wireProtocol"], "openai");
        assert_eq!(value["models"]["defaultModelId"], "deepseek-sample");
        assert_eq!(
            text_of(&plan, "config.json"),
            legacy,
            "both files carry the same block"
        );
        assert_eq!(
            undone_text(&legacy, None, &managed_of(&plan, "settings.json")),
            None
        );
        assert_eq!(
            undone_text(
                &text_of(&plan, "config.json"),
                None,
                &managed_of(&plan, "config.json")
            ),
            None
        );
    }

    #[test]
    fn the_old_desktop_boundary_is_2_15_to_2_29() {
        let cases = [
            ("2.15.0", true, None),
            ("2.29.1", true, None),
            ("2.29.99", true, None),
            ("2.30.0", false, None),
            ("2.43.1", false, None),
            ("2.14.0", false, Some(ErrorCode::Conflict)),
            ("1.11.3", false, Some(ErrorCode::Conflict)),
        ];
        for (version, legacy, expected_code) in cases {
            let (_temp, context) = home(Platform::MacOs, &[]);
            let admin = missing_admin(&context);
            let result = plan_at(
                &context,
                KEY,
                &sample_models(),
                &admin,
                Some(Version::parse(version).unwrap()),
            );
            match expected_code {
                Some(code) => {
                    let error = result.unwrap_err();
                    assert_eq!(error.code, code, "{version}");
                    assert!(error.message.contains(version), "{version}");
                }
                None => {
                    let plan = result.unwrap();
                    assert_eq!(plan.writes.len(), if legacy { 2 } else { 1 }, "{version}");
                    assert_eq!(
                        plan.writes.iter().any(|w| w.path == legacy_path(&context)),
                        legacy,
                        "{version}"
                    );
                    assert_eq!(plan.writes[0].path, path(&context), "{version}");
                }
            }
        }
    }

    #[test]
    fn an_unknown_desktop_writes_only_the_new_file() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, path(&context));
    }

    #[test]
    fn a_very_old_desktop_with_agy_present_gets_only_the_new_file() {
        let old = plist("2.14.0");
        let (_temp, context) = home(
            Platform::MacOs,
            &[
                (
                    "Applications/Antigravity.app/Contents/Info.plist",
                    old.as_str(),
                ),
                (".gemini/antigravity-cli/settings.json", "{}\n"),
            ],
        );
        let admin = missing_admin(&context);
        let plan = plan_at(
            &context,
            KEY,
            &sample_models(),
            &admin,
            newest_desktop_version(&context),
        )
        .unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, path(&context));
        assert_eq!(plan.writes[0].managed[0].path, "gateway");
        assert!(!context.home.join(LEGACY_FILE).exists());
    }

    #[test]
    fn a_legacy_file_keeps_its_other_members_and_undo_is_exact() {
        let old = plist("2.28.2");
        let before = "{\n  \"caCertPath\": \"/etc/synthetic-ca.pem\",\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://old.example\",\n    \"apiKey\": \"SYNTHETIC-OLD\",\n    \"wireProtocol\": \"genai\"\n  },\n  \"models\": {\n    \"defaultModelId\": \"old-model\"\n  }\n}\n";
        let (_temp, context) = home(
            Platform::MacOs,
            &[
                (
                    "Applications/Antigravity.app/Contents/Info.plist",
                    old.as_str(),
                ),
                (LEGACY_FILE, before),
            ],
        );
        let plan = plan_detected(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        let legacy = text_of(&plan, "settings.json");
        let value = parse(legacy.as_bytes());
        assert_eq!(value["caCertPath"], "/etc/synthetic-ca.pem");
        assert_eq!(value["gateway"]["url"], "https://api.alloto.ai");
        assert_eq!(value["models"]["defaultModelId"], "deepseek-sample");
        assert_eq!(
            undone_text(&legacy, Some(before), &managed_of(&plan, "settings.json")).unwrap(),
            before
        );
    }

    #[test]
    fn a_broken_legacy_file_stops_the_whole_plan() {
        let old = plist("2.28.2");
        let broken = "{\n  // strict JSON only\n}\n";
        let (_temp, context) = home(
            Platform::MacOs,
            &[
                (
                    "Applications/Antigravity.app/Contents/Info.plist",
                    old.as_str(),
                ),
                (LEGACY_FILE, broken),
            ],
        );
        let error = plan_detected(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("settings.json"));
        assert_eq!(
            error.path.as_deref(),
            Some(legacy_path(&context).display().to_string().as_str())
        );
    }

    #[test]
    fn legacy_restore_is_told_apart_from_the_new_file() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_at(
            &context,
            KEY,
            &sample_models(),
            &missing_admin(&context),
            Some(Version(2, 28, 2)),
        )
        .unwrap();
        let legacy = text_of(&plan, "settings.json");
        let managed = managed_of(&plan, "settings.json");
        let value = parse(legacy.as_bytes());
        let mut edited = value.clone();
        edited["gateway"]["url"] = json!("https://other.example");
        let edited_text = serialized(&edited);
        assert_eq!(
            undone(edited_text.as_bytes(), None, &managed)
                .unwrap_err()
                .code,
            ErrorCode::Conflict,
            "legacy records use the same ownership rule for a repointed URL"
        );
        assert_eq!(undone_text(&legacy, None, &managed), None);

        let mut explicit = value;
        explicit["gateway"]["url"] = json!("https://other.example");
        explicit["gateway"]["apiKey"] = json!("SYNTHETIC-THEIRS");
        let explicit_text = serialized(&explicit);
        assert_eq!(
            undone_text(&explicit_text, None, &managed).unwrap(),
            explicit_text,
            "an explicit different legacy key is the user's"
        );

        let mut mixed = managed.clone();
        mixed[1].path = "models".to_owned();
        assert_eq!(
            undone(legacy.as_bytes(), None, &mixed).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    // -- desktop detection ------------------------------------------------

    #[test]
    fn mac_detection_requires_the_app_identifier_and_a_version() {
        let good = plist("2.28.2");
        let wrong = good.replace(APP_BUNDLE_ID, "com.google.antigravity-ide");
        let no_version = good.replace("<key>CFBundleShortVersionString</key>", "<key>Other</key>");
        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                "Applications/Antigravity.app/Contents/Info.plist",
                wrong.as_str(),
            )],
        );
        assert_ne!(newest_desktop_version(&context), Some(Version(2, 28, 2)));

        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                "Applications/Antigravity.app/Contents/Info.plist",
                no_version.as_str(),
            )],
        );
        assert_ne!(newest_desktop_version(&context), Some(Version(2, 28, 2)));

        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                "Applications/Antigravity.app/Contents/Info.plist",
                "bplist00binary",
            )],
        );
        assert_ne!(newest_desktop_version(&context), Some(Version(2, 28, 2)));

        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                "Applications/Antigravity.app/Contents/Info.plist",
                good.as_str(),
            )],
        );
        assert!(
            newest_desktop_version(&context).is_some_and(|version| version >= Version(2, 28, 2))
        );
    }

    #[test]
    fn windows_and_linux_detection_read_the_install_package_version() {
        let package = "{\n  \"name\": \"antigravity\",\n  \"version\": \"2.28.1\"\n}\n";
        let (_temp, context) = home(
            Platform::Windows,
            &[(
                "AppData/Local/Programs/antigravity/resources/app/package.json",
                package,
            )],
        );
        assert!(
            newest_desktop_version(&context).is_some_and(|version| version >= Version(2, 28, 1)),
            "windows package version"
        );

        let (_temp, context) = home(
            Platform::Linux,
            &[
                (".local/share/antigravity/antigravity", "binary"),
                (
                    ".local/share/antigravity/resources/app/package.json",
                    package,
                ),
            ],
        );
        assert!(
            newest_desktop_version(&context).is_some_and(|version| version >= Version(2, 28, 1)),
            "linux package version"
        );
    }

    #[test]
    fn versions_parse_by_their_numeric_parts() {
        assert_eq!(Version::parse("2.43.1"), Some(Version(2, 43, 1)));
        assert_eq!(Version::parse("v2.30.0"), Some(Version(2, 30, 0)));
        assert_eq!(Version::parse("2.30.0-beta.1"), Some(Version(2, 30, 0)));
        assert_eq!(Version::parse("2.30"), Some(Version(2, 30, 0)));
        assert!(Version::parse("2.43.1") > Version::parse("2.30.0"));
        assert!(Version::parse("2.30.0") > Version::parse("2.29.9"));
        assert_eq!(Version::parse(""), None);
        assert_eq!(Version::parse("abc"), None);
        assert_eq!(Version::parse("2"), None);
        assert_eq!(Version::parse("2.x"), None);
    }

    // -- admin settings ---------------------------------------------------

    #[test]
    fn admin_settings_live_in_the_system_location_for_each_platform() {
        assert_eq!(
            admin_settings_path_for(Platform::MacOs, None),
            PathBuf::from("/Library/Application Support/Antigravity/admin_settings.json")
        );
        assert_eq!(
            admin_settings_path_for(Platform::Linux, None),
            PathBuf::from("/etc/antigravity/admin_settings.json")
        );
        let windows = admin_settings_path_for(
            Platform::Windows,
            Some(Path::new("/synthetic-program-data")),
        );
        assert_eq!(
            windows,
            Path::new("/synthetic-program-data")
                .join("Antigravity")
                .join("admin_settings.json")
        );
        let fallback = admin_settings_path_for(Platform::Windows, None);
        assert!(fallback.ends_with(Path::new("Antigravity").join("admin_settings.json")));
    }

    #[test]
    fn an_admin_settings_file_is_refused_without_being_read_or_changed() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let admin = context.state_root.join("Antigravity/admin_settings.json");
        std::fs::create_dir_all(admin.parent().unwrap()).unwrap();
        assert!(check_admin(&ReadContext::native(&context), &admin).is_ok());

        let content = "{\"gateway\":{\"enabled\":true,\"url\":\"https://admin.example\"}}\n";
        std::fs::write(&admin, content).unwrap();
        let error = plan_at(&context, KEY, &sample_models(), &admin, None).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("admin_settings.json"));
        assert_eq!(
            error.path.as_deref(),
            Some(admin.display().to_string().as_str())
        );
        assert_eq!(std::fs::read_to_string(&admin).unwrap(), content);
        assert!(!context.home.join(NEW_FILE).exists());

        // Even an admin file that does not enable a gateway is the admin's.
        std::fs::write(&admin, "{}\n").unwrap();
        assert_eq!(
            check_admin(&ReadContext::native(&context), &admin)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
    }

    #[test]
    fn an_existing_config_is_left_byte_for_byte_when_admin_settings_are_present() {
        let before = "{\n  \"userSettings\": {\"remoteControlHostname\": \"synthetic-host\"},\n  \"gateway\": {\n    \"enabled\": false,\n    \"url\": \"https://old.example\"\n  }\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let admin = context.state_root.join("Antigravity/admin_settings.json");
        std::fs::create_dir_all(admin.parent().unwrap()).unwrap();
        std::fs::write(&admin, "{\"gateway\":{\"enabled\":true}}\n").unwrap();
        let error = plan_at(&context, KEY, &sample_models(), &admin, None).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("admin_settings.json"));
        assert_eq!(
            std::fs::read_to_string(path(&context)).unwrap(),
            before,
            "the existing user config is not written"
        );
        assert_eq!(
            std::fs::read_to_string(&admin).unwrap(),
            "{\"gateway\":{\"enabled\":true}}\n"
        );
        assert!(!legacy_path(&context).exists());
    }

    // -- status address ---------------------------------------------------

    #[test]
    fn address_reads_an_enabled_gateway_from_either_file() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        assert_eq!(address(&context), None);

        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                NEW_FILE,
                "{\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://api.alloto.ai\"\n  }\n}\n",
            )],
        );
        assert_eq!(address(&context).as_deref(), Some("https://api.alloto.ai"));

        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                NEW_FILE,
                "{\n  \"gateway\": {\n    \"enabled\": false,\n    \"url\": \"https://api.alloto.ai\"\n  }\n}\n",
            )],
        );
        assert_eq!(address(&context), None);

        let (_temp, context) = home(
            Platform::MacOs,
            &[(
                LEGACY_FILE,
                "{\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://api.alloto.ai\"\n  }\n}\n",
            )],
        );
        assert_eq!(address(&context).as_deref(), Some("https://api.alloto.ai"));

        let (_temp, context) = home(
            Platform::MacOs,
            &[
                (
                    NEW_FILE,
                    "{\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://other.example\"\n  }\n}\n",
                ),
                (
                    LEGACY_FILE,
                    "{\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://api.alloto.ai\"\n  }\n}\n",
                ),
            ],
        );
        assert_eq!(address(&context).as_deref(), Some("https://other.example"));
    }

    // -- environment overrides and effective URL/key ----------------------

    #[test]
    fn replace_refuses_to_pair_an_unrelated_env_key_with_a_new_url() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let env = GatewayEnv {
            url: None,
            api_key: Some("SYNTHETIC-THEIR-KEY".to_owned()),
        };
        let error = plan_at_env(
            &context,
            KEY,
            &sample_models(),
            &missing_admin(&context),
            None,
            &env,
            None,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("AGY_LLM_GATEWAY_API_KEY"));
        assert!(!error.message.contains("SYNTHETIC-THEIR-KEY"));
        assert!(!context.home.join(NEW_FILE).exists());
    }

    #[test]
    fn rotating_the_key_does_not_treat_the_recorded_key_as_independent_environment_auth() {
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, "{}")]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let record = Record {
            files: vec![FileRecord {
                path: path(&context).display().to_string(),
                managed_format: ManagedFormat::Antigravity,
                managed,
                ..FileRecord::default()
            }],
            ..Record::default()
        };
        // The user removed the applied gateway; the receipt still proves
        // where that key belongs.
        let mut env = GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: Some(KEY.to_owned()),
        };
        let rerun = |env: &GatewayEnv| {
            plan_at_env(
                &context,
                "synthetic-new-key",
                &sample_models(),
                &missing_admin(&context),
                None,
                env,
                Some(&record),
            )
        };
        assert_eq!(rerun(&env).unwrap_err().code, ErrorCode::Conflict);
        env.api_key = Some("synthetic-independent-key".to_owned());
        assert!(rerun(&env).is_ok());
        assert_eq!(std::fs::read_to_string(path(&context)).unwrap(), "{}");
    }

    #[test]
    fn undo_validates_a_retained_gateway_when_only_the_models_changed() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value["models"]["defaultModelId"] = json!("their-model");
        let edited = serialized(&value);
        let mut env = GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: None,
        };
        let error = undone_with_env(edited.as_bytes(), None, &managed, &env).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("AGY_LLM_GATEWAY_URL"));
        assert!(!error.message.contains(KEY));

        env.url = Some("https://API.alloto.ai:443/".to_owned());
        assert_eq!(
            undone_with_env(edited.as_bytes(), None, &managed, &env).unwrap(),
            Some(edited.into_bytes())
        );
    }

    #[cfg(feature = "test-endpoint")]
    #[test]
    fn undo_keeps_a_protocol_edit_at_the_actual_loopback_endpoint() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let endpoint = Endpoint::test_loopback(47654).unwrap();
        let plan = plan_core(
            &ReadContext::native(&context),
            &Wire {
                key: &ApiKey::parse(KEY).unwrap(),
                endpoint: &endpoint,
                models: &sample_models(),
                menu: None,
            },
            &missing_admin(&context),
            None,
            &GatewayEnv::default(),
            None,
        )
        .unwrap();
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        assert_eq!(value["gateway"]["url"], "http://127.0.0.1:47654");
        value["gateway"]["wireProtocol"] = json!("genai");
        let edited = serialized(&value);
        let managed = managed_of(&plan, "config.json");
        assert_eq!(
            undone_with_env(edited.as_bytes(), None, &managed, &GatewayEnv::default()).unwrap(),
            Some(edited.as_bytes().to_vec())
        );
        value["gateway"]["url"] = json!("http://127.0.0.1:47655");
        assert_eq!(
            undone_with_env(
                serialized(&value).as_bytes(),
                None,
                &managed,
                &GatewayEnv::default()
            )
            .unwrap_err()
            .code,
            ErrorCode::Conflict,
            "another port is another origin"
        );
    }

    #[test]
    fn env_gateway_url_to_another_host_refuses_to_pair_it_with_allotos_key() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let admin = missing_admin(&context);
        let env = GatewayEnv {
            url: Some("https://third.example/v1beta".to_owned()),
            api_key: None,
        };
        let error =
            plan_at_env(&context, KEY, &sample_models(), &admin, None, &env, None).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        let message = error.message.to_lowercase();
        assert!(message.contains("agy_llm_gateway_url"));
        assert!(!error.message.contains("third.example"));
        assert!(!error.message.contains(KEY));
        assert!(!context.home.join(NEW_FILE).exists());
        assert!(!context.home.join(LEGACY_FILE).exists());
        for impersonator in [
            "https://api.alloto.ai.third.example",
            "https://api.alloto.ai@third.example",
            "http://api.alloto.ai",
        ] {
            let env = GatewayEnv {
                url: Some(impersonator.to_owned()),
                api_key: None,
            };
            let error =
                plan_at_env(&context, KEY, &sample_models(), &admin, None, &env, None).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{impersonator}");
            assert!(!error.message.contains(impersonator));
        }

        // The same key in the environment is still Alloto's key.
        let env = GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: Some(KEY.to_owned()),
        };
        assert_eq!(
            plan_at_env(&context, KEY, &sample_models(), &admin, None, &env, None)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );

        // The Alloto origin (even with a trailing slash) stays safe.
        let env = GatewayEnv {
            url: Some("https://api.alloto.ai/".to_owned()),
            api_key: None,
        };
        assert!(plan_at_env(&context, KEY, &sample_models(), &admin, None, &env, None).is_ok());

        // An explicit different key in the environment is the user's own
        // pairing, not Alloto's key sent to their host.
        let env = GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: Some("SYNTHETIC-THEIR-KEY".to_owned()),
        };
        let plan = plan_at_env(&context, KEY, &sample_models(), &admin, None, &env, None).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert!(!text_of(&plan, "config.json").contains("SYNTHETIC-THEIR-KEY"));
    }

    #[test]
    fn undo_refuses_unsafe_auth_fallback_and_accepts_an_independent_environment_pair() {
        let before = "{\n  \"userSettings\": {}\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value["gateway"]["wireProtocol"] = json!("genai");
        value["plugins"] = json!({ "swarm": { "enabled": true } });
        let edited = serialized(&value);
        assert_eq!(
            undone_text(&edited, Some(before), &managed).unwrap(),
            edited,
            "a changed protocol with Alloto's own url keeps the pair"
        );

        // Do not remove the proven key: the client could then fall back to
        // another credential while still targeting the same foreign origin.
        let env = GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: None,
        };
        assert_eq!(
            undone_with_env(edited.as_bytes(), Some(before.as_bytes()), &managed, &env)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );

        // With the environment's own different key, the file key is not sent
        // there, so the user's gateway stays byte for byte.
        let env = GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: Some("SYNTHETIC-THEIR-KEY".to_owned()),
        };
        assert_eq!(
            String::from_utf8(
                undone_with_env(edited.as_bytes(), Some(before.as_bytes()), &managed, &env)
                    .unwrap()
                    .unwrap()
            )
            .unwrap(),
            edited
        );
        value["gateway"]["headers"] = json!({ "Authorization": "Bearer SYNTHETIC-FILE-HEADER" });
        assert_eq!(
            undone_with_env(
                serialized(&value).as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &env
            )
            .unwrap_err()
            .code,
            ErrorCode::Conflict,
            "an explicit environment key does not prove opaque file auth will not cross origins"
        );

        // The environment itself carrying Alloto's key cannot be repaired by
        // a file edit, so Undo fails closed without touching the file.
        let env = GatewayEnv {
            url: Some("https://third.example".to_owned()),
            api_key: Some(KEY.to_owned()),
        };
        let error = undone_with_env(edited.as_bytes(), Some(before.as_bytes()), &managed, &env)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("third.example"));
        assert!(!error.message.contains(KEY));
    }

    #[test]
    fn an_unpublished_record_without_an_origin_binding_is_rejected() {
        let before = "{\n  \"userSettings\": {}\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let mut managed = managed_of(&plan, "config.json");
        let mut value = parse(text_of(&plan, "config.json").as_bytes());
        value["gateway"]["url"] = json!("https://third.example");
        let edited = serialized(&value);

        for len in [3, 2] {
            managed.truncate(len);
            let error = undone(edited.as_bytes(), Some(before.as_bytes()), &managed).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired);
            assert!(!error.message.contains("third.example"));
            assert!(!error.message.contains(KEY));
        }
    }

    #[test]
    fn whitespace_inside_a_string_change_is_not_treated_as_layout() {
        let before = "{\n  \"userSettings\": {\"remoteControlHostname\": \"synthetic host\"}\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(NEW_FILE, before)]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        let edited =
            text_of(&plan, "config.json").replace("\"synthetic host\"", "\"synthetic  host\"");
        let left = undone_text(&edited, Some(before), &managed).unwrap();
        assert!(
            left.contains("\"synthetic  host\""),
            "the user's string edit is kept, not folded to the old layout: {left}"
        );
        assert!(!left.contains("\"gateway\""));
    }

    // -- legacy desktop file ----------------------------------------------

    #[test]
    fn a_new_desktop_without_a_saved_record_leaves_the_legacy_file_alone() {
        let legacy_before = "{\n  \"gateway\": {\n    \"enabled\": true,\n    \"url\": \"https://old.example\",\n    \"apiKey\": \"SYNTHETIC-OLD\"\n  }\n}\n";
        let (_temp, context) = home(Platform::MacOs, &[(LEGACY_FILE, legacy_before)]);
        let plan = plan_at(
            &context,
            KEY,
            &sample_models(),
            &missing_admin(&context),
            Some(Version(2, 43, 1)),
        )
        .unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, path(&context));
        assert!(
            !plan
                .writes
                .iter()
                .any(|write| write.path == legacy_path(&context))
        );
        assert_eq!(
            std::fs::read_to_string(legacy_path(&context)).unwrap(),
            legacy_before,
            "a fresh setup on a new desktop never touches the legacy file"
        );
    }

    #[test]
    fn replacing_over_a_saved_legacy_record_refuses_until_undo_restores_it() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let existing = Record {
            files: vec![FileRecord {
                path: legacy_path(&context).display().to_string(),
                ..FileRecord::default()
            }],
            ..Record::default()
        };
        let admin = missing_admin(&context);
        let error = plan_at_env(
            &context,
            KEY,
            &sample_models(),
            &admin,
            Some(Version(2, 30, 0)),
            &GatewayEnv::default(),
            Some(&existing),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("Undo"));
        assert_eq!(
            error.path.as_deref(),
            Some(legacy_path(&context).display().to_string().as_str())
        );
        assert!(!context.home.join(NEW_FILE).exists());
        assert!(!context.home.join(LEGACY_FILE).exists());

        // An old desktop still reading both files can replace both, carrying
        // the legacy record forward.
        let old = plan_at_env(
            &context,
            KEY,
            &sample_models(),
            &admin,
            Some(Version(2, 29, 1)),
            &GatewayEnv::default(),
            Some(&existing),
        )
        .unwrap();
        assert_eq!(old.writes.len(), 2);

        // A saved record that owns only the new file is not blocked.
        let only_new = Record {
            files: vec![FileRecord {
                path: path(&context).display().to_string(),
                ..FileRecord::default()
            }],
            ..Record::default()
        };
        let plan = plan_at_env(
            &context,
            KEY,
            &sample_models(),
            &admin,
            Some(Version(2, 43, 1)),
            &GatewayEnv::default(),
            Some(&only_new),
        )
        .unwrap();
        assert_eq!(plan.writes.len(), 1);
    }

    // -- restore refusals -------------------------------------------------

    #[test]
    fn restore_refuses_a_file_that_is_no_longer_strict_json() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        let managed = managed_of(&plan, "config.json");
        for broken in ["{\n  // comment\n}\n", "{", "[]\n", "", "{\"gateway\": 1,}"] {
            let error = undone(broken.as_bytes(), None, &managed).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{broken:?}");
        }
    }

    #[test]
    fn restore_refuses_an_unreadable_baseline_or_unknown_fields() {
        let (_temp, context) = home(Platform::MacOs, &[]);
        let plan = plan_for(&context).unwrap();
        let text = text_of(&plan, "config.json");
        let managed = managed_of(&plan, "config.json");
        let error = undone(text.as_bytes(), Some(b"not json"), &managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let error = undone(text.as_bytes(), None, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);

        let mut wrong_first = managed.clone();
        wrong_first[0].path = "models".to_owned();
        assert_eq!(
            undone(text.as_bytes(), None, &wrong_first)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        let mut wrong_models = managed.clone();
        wrong_models[1].path = "gateway".to_owned();
        assert_eq!(
            undone(text.as_bytes(), None, &wrong_models)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        let mut wrong_key = managed.clone();
        wrong_key[2].path = "gateway.key".to_owned();
        assert_eq!(
            undone(text.as_bytes(), None, &wrong_key).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }
}
