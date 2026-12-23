//! Client adapters for the setup core.
//!
//! This batch enables Claude Code (JSONC settings) and Codex (TOML config plus
//! an opaque `auth.json`). Adapters only produce desired file contents plus the
//! managed-field record used by undo; the executor owns locking, baselines,
//! backups, atomic replacement and recovery.
//!
//! Nothing here reads official credentials. Codex's `auth.json` is only moved
//! and replaced by name; its bytes are never opened except when the file is
//! Alloto's own staged copy.

use std::path::{Path, PathBuf};

use serde_json::json;

use super::fsops::ContentHash;
use super::jsonc::Doc;
use super::paths::TargetContext;
use super::store::{ManagedField, ManagedFormat, managed_value_hash};
use super::text::TextStyle;
use super::types::{ApiKey, ClientId, Endpoint, ErrorCode, Issue, Model, NextAction, SetupMode};

/// Clients with an adapter in this batch.
pub const IMPLEMENTED: [&str; 2] = ["claude-code", "codex"];

pub struct Wire<'a> {
    pub key: &'a ApiKey,
    pub endpoint: &'a Endpoint,
    pub models: &'a [Model],
}

impl Wire<'_> {
    pub fn anthropic_base(&self) -> &str {
        self.endpoint.origin()
    }

    pub fn openai_base(&self) -> String {
        self.endpoint.v1()
    }

    pub fn primary_model(&self) -> Result<&str, Issue> {
        self.models
            .first()
            .map(|model| model.id.as_str())
            .ok_or_else(|| Issue::code(ErrorCode::NoModels))
    }
}

#[derive(Clone)]
pub struct Snapshot {
    pub raw: Option<Vec<u8>>,
    pub hash: Option<ContentHash>,
    /// Object identity of the exact inode whose bytes were read.
    pub identity: Option<super::fsops::ObjectIdentity>,
    /// The retained source descriptor used to verify the same object later.
    pub source: Option<std::sync::Arc<std::fs::File>>,
    pub style: TextStyle,
    pub text: String,
}

pub struct PlannedWrite {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub private: bool,
    /// Exact bytes the adapter parsed before planning. The executor commits
    /// only if the file still hashes to this value.
    pub expected: Option<ContentHash>,
    /// Object identity captured with those bytes; checked before and after a
    /// displacement.
    pub expected_identity: Option<super::fsops::ObjectIdentity>,
    /// Retained descriptor for the exact source object captured above.
    pub source: Option<std::sync::Arc<std::fs::File>>,
    pub input: Option<Vec<u8>>,
    /// Sensitive credential content (Codex's new `auth.json`). The executor
    /// stages it and records an inode identity instead of ever hashing the
    /// destination.
    pub opaque: bool,
    pub format: ManagedFormat,
    pub managed: Vec<ManagedField>,
}

#[derive(Default)]
pub struct Plan {
    pub writes: Vec<PlannedWrite>,
    /// Existing opaque credential files to move aside before writes.
    pub opaque_moves: Vec<PathBuf>,
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Plan")
            .field("writes", &self.writes.len())
            .field("opaque_moves", &self.opaque_moves.len())
            .finish_non_exhaustive()
    }
}

impl Plan {
    pub fn write_snapshot(
        mut self,
        path: PathBuf,
        bytes: Vec<u8>,
        private: bool,
        snapshot: &Snapshot,
        format: ManagedFormat,
        managed: Vec<ManagedField>,
    ) -> Self {
        self.writes.push(PlannedWrite {
            path,
            bytes,
            private,
            expected: snapshot.hash,
            expected_identity: snapshot.identity,
            source: snapshot.source.clone(),
            input: snapshot.raw.clone(),
            opaque: false,
            format,
            managed,
        });
        self
    }

    pub fn write_opaque(mut self, path: PathBuf, bytes: Vec<u8>, private: bool) -> Self {
        self.writes.push(PlannedWrite {
            path,
            bytes,
            private,
            expected: None,
            expected_identity: None,
            source: None,
            input: None,
            opaque: true,
            format: ManagedFormat::None,
            managed: Vec::new(),
        });
        self
    }

    pub fn opaque(mut self, path: PathBuf) -> Self {
        self.opaque_moves.push(path);
        self
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self.writes.iter().map(|write| write.path.clone()).collect();
        paths.extend(self.opaque_moves.iter().cloned());
        paths
    }
}

pub fn implemented(client: &ClientId) -> bool {
    IMPLEMENTED.contains(&client.as_str())
}

pub fn mode(client: &ClientId) -> SetupMode {
    match client.as_str() {
        "claude-code" | "codex" => SetupMode::Automatic,
        _ => SetupMode::ManualSteps,
    }
}

/// No client in this batch needs a restart or an in-client confirmation.
pub fn default_action(_client: &ClientId) -> Option<NextAction> {
    None
}

/// Read-only install evidence: the client's own directory, the default
/// directory when an override is in use, or its command on `PATH` or in one of
/// the usual install folders. No client is started and no file is opened.
pub fn installed(context: &TargetContext) -> bool {
    install_markers(context)
        .iter()
        .any(|path| std::fs::symlink_metadata(path).is_ok())
        || commands(context.client.as_str())
            .iter()
            .any(|command| command_found(context, command))
}

fn install_markers(context: &TargetContext) -> Vec<PathBuf> {
    match context.client.as_str() {
        "claude-code" => dedup(vec![claude_code_dir(context), context.home.join(".claude")]),
        "codex" => dedup(vec![codex_home(context), context.home.join(".codex")]),
        _ => Vec::new(),
    }
}

fn dedup(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

fn commands(client: &str) -> &'static [&'static str] {
    match client {
        "claude-code" => &["claude"],
        "codex" => &["codex"],
        _ => &[],
    }
}

fn command_found(context: &TargetContext, command: &str) -> bool {
    let path = std::env::var_os("PATH");
    #[cfg_attr(not(windows), allow(unused_mut, clippy::useless_vec))]
    let mut names = vec![command.to_owned()];
    #[cfg(windows)]
    {
        let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_owned());
        for extension in extensions.split(';').filter(|value| !value.is_empty()) {
            names.push(format!("{command}{extension}"));
        }
    }
    path.iter()
        .flat_map(std::env::split_paths)
        .chain(crate::install::usual_command_dirs(
            crate::install::Platform::current(),
            Some(&context.home),
        ))
        .any(|directory| names.iter().any(|name| directory.join(name).is_file()))
}

/// Build the plan for one client.
pub fn plan(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    validate_paths(context, &potential_paths(context))?;
    match context.client.as_str() {
        "claude-code" => claude_code(context, wire),
        "codex" => codex(context, wire),
        other => Err(Issue::new(
            ErrorCode::InvalidConfig,
            format!("No adapter is enabled for client {other}."),
        )),
    }
}

pub(crate) fn potential_paths(context: &TargetContext) -> Vec<PathBuf> {
    match context.client.as_str() {
        "claude-code" => vec![claude_code_path(context)],
        "codex" => vec![codex_config_path(context), codex_auth_path(context)],
        _ => Vec::new(),
    }
}

/// The opaque credential file for a client, if it has one.
pub(crate) fn credential_path(context: &TargetContext) -> Option<PathBuf> {
    match context.client.as_str() {
        "codex" => Some(codex_auth_path(context)),
        _ => None,
    }
}

fn validate_paths(context: &TargetContext, paths: &[PathBuf]) -> Result<(), Issue> {
    for path in paths {
        super::paths::ensure_safe_path(&context.allowed_roots(), path)?;
    }
    Ok(())
}

/// Whether a client's on-disk configuration already points at Alloto. This is
/// only a status fallback when no Alloto record exists. It reads the client's
/// ordinary configuration, never a credential file.
pub fn detect_configured(context: &TargetContext) -> bool {
    match context.client.as_str() {
        "claude-code" => read_jsonc(&claude_code_path(context))
            .ok()
            .and_then(|doc| {
                doc.get_str(&["env", "ANTHROPIC_BASE_URL"])
                    .map(str::to_owned)
            })
            .is_some_and(|url| url == Endpoint::PRODUCTION),
        "codex" => read_text(&codex_config_path(context))
            .ok()
            .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
            .is_some_and(|document| {
                document
                    .get("openai_base_url")
                    .and_then(|item| item.as_str())
                    == Some(&Endpoint::production().v1())
            }),
        _ => false,
    }
}

/// The file a write changes first, for display.
pub fn config_path(context: &TargetContext) -> Option<PathBuf> {
    match context.client.as_str() {
        "claude-code" => Some(claude_code_path(context)),
        "codex" => Some(codex_config_path(context)),
        _ => None,
    }
}

fn claude_code_dir(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".claude"))
}

fn claude_code_path(context: &TargetContext) -> PathBuf {
    claude_code_dir(context).join("settings.json")
}

fn claude_code(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let path = claude_code_path(context);
    let (snapshot, mut doc) = load_jsonc_snapshot(&path)?;
    ensure_object(&mut doc, &["env"])?;
    let base = wire.anthropic_base();
    let token = wire.key.expose();
    let marker = "1";
    for (key, value) in [
        ("ANTHROPIC_BASE_URL", base),
        ("ANTHROPIC_AUTH_TOKEN", token),
        ("ALLOTO_MANAGED", marker),
    ] {
        doc.set(&["env", key], &json!(value))
            .map_err(|error| json_error(&path, error))?;
    }
    let managed = vec![
        managed("env.ANTHROPIC_BASE_URL", base),
        managed("env.ANTHROPIC_AUTH_TOKEN", token),
        managed("env.ALLOTO_MANAGED", marker),
    ];
    Ok(Plan::default().write_snapshot(
        path,
        encode(&doc),
        true,
        &snapshot,
        ManagedFormat::Jsonc,
        managed,
    ))
}

fn codex_home(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".codex"))
}

fn codex_config_path(context: &TargetContext) -> PathBuf {
    codex_home(context).join("config.toml")
}

fn codex_auth_path(context: &TargetContext) -> PathBuf {
    codex_home(context).join("auth.json")
}

/// Resolve the provider Codex will actually use. Codex layers
/// `[profiles.<profile>]` over top-level keys, so a selected profile can
/// change both the provider and the model. Alloto only writes the built-in
/// `openai` provider's top-level `openai_base_url` and `model`; anything that
/// would make those ineffective or ambiguous is refused before a byte is
/// written.
fn check_codex_selection(document: &toml_edit::DocumentMut, path: &Path) -> Result<(), Issue> {
    let conflict = |message: &str| {
        Issue::new(ErrorCode::Conflict, message.to_owned()).at_path(path.display().to_string())
    };
    // A user-defined `[model_providers.openai]` can replace the built-in
    // provider's endpoint, so Alloto cannot prove which URL is effective.
    if document
        .get("model_providers")
        .and_then(|item| item.as_table())
        .is_some_and(|table| table.contains_key("openai"))
    {
        return Err(conflict(
            "Codex defines its own openai provider; Alloto cannot verify the effective endpoint. Nothing was changed.",
        ));
    }
    let top_level = match document.get("model_provider") {
        None => None,
        Some(item) => Some(item.as_str().ok_or_else(|| {
            conflict("Codex has an unsupported model provider setting; nothing was changed.")
        })?),
    };

    let mut profile_provider = None;
    if let Some(profile_item) = document.get("profile") {
        let name = profile_item.as_str().ok_or_else(|| {
            conflict("Codex has an unsupported profile setting; nothing was changed.")
        })?;
        let profile = document
            .get("profiles")
            .and_then(|item| item.as_table())
            .and_then(|table| table.get(name))
            .and_then(|item| item.as_table());
        let Some(profile) = profile else {
            return Err(conflict(
                "The selected Codex profile is missing or unsupported; nothing was changed.",
            ));
        };
        if let Some(item) = profile.get("model_provider") {
            let provider = item.as_str().ok_or_else(|| {
                conflict(
                    "The selected Codex profile has an unsupported model provider setting; nothing was changed.",
                )
            })?;
            profile_provider = Some(provider);
        }
        if profile.contains_key("model") {
            return Err(conflict(
                "The selected Codex profile sets its own model; Alloto cannot manage that profile yet.",
            ));
        }
    }

    // Codex precedence: the selected profile wins over the top-level default.
    let effective = profile_provider.or(top_level).unwrap_or("openai");
    if effective != "openai" {
        return Err(conflict(
            "The effective Codex model provider is not openai; Alloto did not change anything.",
        ));
    }
    // The top-level default is still part of the file Alloto manages: a
    // non-openai default would take over as soon as the profile is cleared.
    if top_level.is_some_and(|provider| provider != "openai") {
        return Err(conflict(
            "Codex's default model provider is not openai; Alloto did not change anything.",
        ));
    }
    Ok(())
}

fn codex(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let config_path = codex_config_path(context);
    let auth_path = codex_auth_path(context);
    let config_snapshot = load_snapshot(&config_path, "")?;
    let text = &config_snapshot.text;
    let mut document = if text.trim().is_empty() {
        toml_edit::DocumentMut::new()
    } else {
        text.parse::<toml_edit::DocumentMut>().map_err(|error| {
            // Never echo the file body: it may contain a credential. Only the
            // span-derived line number is exposed.
            Issue::new(
                ErrorCode::InvalidConfig,
                "The existing Codex config.toml is not valid TOML.",
            )
            .at_path(config_path.display().to_string())
            .at_line(line_from_span(text, error.span()))
        })?
    };
    check_codex_selection(&document, &config_path)?;
    // Only these two top-level keys. Existing [model_providers.*] tables and
    // every other key stay untouched.
    let base = wire.openai_base();
    let model = wire.primary_model()?;
    document["openai_base_url"] = toml_edit::value(base.clone());
    document["model"] = toml_edit::value(model);
    let config_bytes = config_snapshot.style.encode(&document.to_string());
    let managed = vec![managed("openai_base_url", &base), managed("model", model)];

    let auth = json!({ "OPENAI_API_KEY": wire.key.expose() });
    let mut auth_bytes = serde_json::to_vec_pretty(&auth)
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))?;
    auth_bytes.push(b'\n');

    let mut plan = Plan::default()
        .write_snapshot(
            config_path,
            config_bytes,
            true,
            &config_snapshot,
            ManagedFormat::Toml,
            managed,
        )
        .write_opaque(auth_path.clone(), auth_bytes, true);
    // Codex official auth is opaque: move it aside before writing the
    // endpoint. The executor never reads it.
    if auth_path.exists() {
        plan = plan.opaque(auth_path);
    }
    Ok(plan)
}

fn managed(path: &str, value: &str) -> ManagedField {
    ManagedField {
        path: path.to_owned(),
        value_hash: managed_value_hash(value),
    }
}

pub(crate) fn load_snapshot(path: &Path, default: &str) -> Result<Snapshot, Issue> {
    match super::fsops::read_optional_captured(path)? {
        Some(captured) => {
            let bytes = captured.bytes;
            let identity = captured.identity;
            let source = Some(captured.file);
            let (style, _) = TextStyle::detect(&bytes);
            // Reject invalid UTF-8 instead of silently replacing bytes.
            let text = String::from_utf8(bytes_without_bom(&bytes).to_vec()).map_err(|_| {
                Issue::new(
                    ErrorCode::InvalidConfig,
                    "The existing file is not valid UTF-8.",
                )
                .at_path(path.display().to_string())
            })?;
            Ok(Snapshot {
                hash: Some(super::fsops::hash_bytes(&bytes)),
                identity: Some(identity),
                source,
                raw: Some(bytes),
                style,
                text,
            })
        }
        None => Ok(Snapshot {
            raw: None,
            hash: None,
            identity: None,
            source: None,
            style: TextStyle {
                bom: false,
                newline: super::text::Newline::Lf,
            },
            text: default.to_owned(),
        }),
    }
}

fn bytes_without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes)
}

fn load_jsonc(path: &Path) -> Result<Doc, Issue> {
    Ok(load_jsonc_snapshot(path)?.1)
}

fn load_jsonc_snapshot(path: &Path) -> Result<(Snapshot, Doc), Issue> {
    let snapshot = load_snapshot(path, "{}\n")?;
    let text = if snapshot.text.trim().is_empty() {
        "{}\n".to_owned()
    } else {
        snapshot.text.clone()
    };
    let text = if snapshot.style.bom {
        format!("\u{feff}{text}")
    } else {
        text
    };
    let doc = Doc::parse(&text).map_err(|error| {
        Issue::new(ErrorCode::InvalidConfig, error.message)
            .at_path(path.display().to_string())
            .at_line(error.line)
    })?;
    Ok((snapshot, doc))
}

fn read_jsonc(path: &Path) -> Result<Doc, Issue> {
    load_jsonc(path)
}

fn read_text(path: &Path) -> Result<String, Issue> {
    Ok(
        String::from_utf8_lossy(&super::fsops::read_optional(path)?.unwrap_or_default())
            .into_owned(),
    )
}

fn ensure_object(doc: &mut Doc, path: &[&str]) -> Result<(), Issue> {
    if doc.get(path).is_some() {
        return Ok(());
    }
    if path.len() > 1 {
        ensure_object(doc, &path[..path.len() - 1])?;
    }
    doc.set(path, &json!({}))
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.message).at_line(error.line))
}

fn encode(doc: &Doc) -> Vec<u8> {
    let mut text = doc.source().to_owned();
    if !text.ends_with('\n') {
        text.push_str(doc.newline());
    }
    text.into_bytes()
}

fn json_error(path: &Path, error: super::jsonc::ParseError) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, error.message)
        .at_path(path.display().to_string())
        .at_line(error.line)
}

fn line_from_span(text: &str, span: Option<std::ops::Range<usize>>) -> usize {
    let offset = span.map(|span| span.start).unwrap_or(0).min(text.len());
    text[..offset].bytes().filter(|byte| *byte == b'\n').count() + 1
}

/// Take Alloto's settings back out of a file, keeping every later edit.
///
/// The first managed field is the address. While it still holds Alloto's value
/// the client is connected through Alloto, so every managed field goes back to
/// its original value, including one changed since: Codex saves the model
/// picked in its own menu, and that model only exists at Alloto. Once the
/// address was changed the connection belongs to whoever changed it, and only
/// values that are still exactly Alloto's are taken out.
///
/// The original value comes from the immutable baseline document: a field that
/// existed before gets its original value back and any other field is removed.
pub(crate) fn restore_managed(
    format: ManagedFormat,
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Vec<u8>, Issue> {
    if managed.is_empty() {
        return Err(whole_file_changed());
    }
    match format {
        ManagedFormat::Jsonc => restore_jsonc(current, baseline, managed),
        ManagedFormat::Toml => restore_toml(current, baseline, managed),
        ManagedFormat::None => Err(whole_file_changed()),
    }
}

fn whole_file_changed() -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        "The configuration changed after Alloto wrote it; nothing was changed.",
    )
}

/// The managed fields that go back to their original value; see
/// [`restore_managed`].
fn fields_to_restore(
    managed: &[ManagedField],
    holds: impl Fn(&ManagedField) -> bool,
) -> Vec<&ManagedField> {
    let connected = managed.first().is_some_and(&holds);
    managed
        .iter()
        .filter(|field| connected || holds(field))
        .collect()
}

fn restore_jsonc(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Vec<u8>, Issue> {
    let text = decode_text(current)?;
    let mut doc = Doc::parse(&text).map_err(jsonc_parse_issue)?;
    let original = match baseline {
        Some(bytes) => Some(Doc::parse(&decode_text(bytes)?).map_err(jsonc_parse_issue)?),
        None => None,
    };
    for field in managed {
        field_path(&field.path)?;
    }
    let fields = fields_to_restore(managed, |field| {
        field_path(&field.path)
            .ok()
            .and_then(|path| doc.get_str(&path).map(managed_value_hash))
            .is_some_and(|hash| hash == field.value_hash)
    });
    for field in fields {
        let path = field_path(&field.path)?;
        match original.as_ref().and_then(|doc| doc.get_str(&path)) {
            Some(value) => doc.set(&path, &json!(value)).map_err(jsonc_parse_issue)?,
            None => {
                doc.remove(&path).map_err(jsonc_parse_issue)?;
            }
        }
    }
    Ok(encode(&doc))
}

fn restore_toml(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Vec<u8>, Issue> {
    let (style, _) = TextStyle::detect(current);
    let body = decode_text_without_bom(current)?;
    let mut document = body
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| toml_issue(&body, error.span()))?;
    let original = match baseline {
        Some(bytes) => {
            let body = decode_text_without_bom(bytes)?;
            Some(
                body.parse::<toml_edit::DocumentMut>()
                    .map_err(|error| toml_issue(&body, error.span()))?,
            )
        }
        None => None,
    };
    for field in managed {
        field_key(&field.path)?;
    }
    let fields = fields_to_restore(managed, |field| {
        document
            .get(&field.path)
            .and_then(|item| item.as_str())
            .is_some_and(|value| managed_value_hash(value) == field.value_hash)
    });
    for field in fields {
        let key = field_key(&field.path)?;
        match original.as_ref().and_then(|document| document.get(key)) {
            Some(item) => {
                document[key] = item.clone();
            }
            None => {
                document.remove(key);
            }
        }
    }
    Ok(style.encode(&document.to_string()))
}

fn field_path(path: &str) -> Result<Vec<&str>, Issue> {
    let parts: Vec<&str> = path.split('.').collect();
    if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(parts)
}

fn field_key(path: &str) -> Result<&str, Issue> {
    if path.is_empty() || path.contains('.') {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(path)
}

fn decode_text(bytes: &[u8]) -> Result<String, Issue> {
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        Issue::new(
            ErrorCode::InvalidConfig,
            "The existing file is not valid UTF-8.",
        )
    })
}

fn decode_text_without_bom(bytes: &[u8]) -> Result<String, Issue> {
    String::from_utf8(bytes_without_bom(bytes).to_vec()).map_err(|_| {
        Issue::new(
            ErrorCode::InvalidConfig,
            "The existing file is not valid UTF-8.",
        )
    })
}

fn jsonc_parse_issue(error: super::jsonc::ParseError) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, error.message).at_line(error.line)
}

fn toml_issue(text: &str, span: Option<std::ops::Range<usize>>) -> Issue {
    Issue::new(
        ErrorCode::InvalidConfig,
        "The existing Codex config.toml is not valid TOML.",
    )
    .at_line(line_from_span(text, span))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;

    fn key() -> ApiKey {
        ApiKey::parse("sk-test-synthetic-0123456789").unwrap()
    }

    fn models() -> Vec<Model> {
        vec![
            Model {
                id: "alloto-model-a".to_owned(),
                name: Some("Model A".to_owned()),
            },
            Model {
                id: "alloto-model-b".to_owned(),
                name: None,
            },
        ]
    }

    fn plan_for(client: &str, home: &Path, state: &Path) -> Result<Plan, Issue> {
        let context = test_context(client, home, state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let wire = Wire {
            key: &key,
            endpoint: &endpoint,
            models: &models,
        };
        plan(&context, &wire)
    }

    fn write_fixture(home: &Path, relative: &str, fixture: &str) {
        let path = home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, fixture).unwrap();
    }

    fn plan_text(plan: &Plan, suffix: &str) -> String {
        let write = plan
            .writes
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
            });
        String::from_utf8(write.bytes.clone()).unwrap()
    }

    #[test]
    fn codex_config_and_auth_are_planned_owner_private() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let plan = plan_for("codex", &home, &state).unwrap();
        let config = plan
            .writes
            .iter()
            .find(|write| write.path.ends_with("config.toml"))
            .expect("config write");
        let auth = plan
            .writes
            .iter()
            .find(|write| write.path.ends_with("auth.json"))
            .expect("auth write");
        assert!(config.private);
        assert!(auth.private);
        assert!(auth.opaque);
    }

    #[test]
    fn claude_code_plan_keeps_comments_and_only_manages_env_values() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let fixture = include_str!("../../../tests/fixtures/claude-code-settings.json");
        write_fixture(&home, ".claude/settings.json", fixture);

        let plan = plan_for("claude-code", &home, &state).unwrap();
        let write = &plan.writes[0];
        let text = plan_text(&plan, ".claude/settings.json");
        assert!(text.contains("// Kept from the user's existing settings."));
        assert!(text.contains("\"KEEP_ME\": \"1\""));
        assert!(text.contains("\"ANTHROPIC_MODEL\": \"old-model\""));
        assert!(text.contains("\"ANTHROPIC_BASE_URL\": \"https://api.alloto.ai\""));
        assert!(text.contains("\"ANTHROPIC_AUTH_TOKEN\": \"sk-test-synthetic-0123456789\""));
        assert!(text.contains("\"ALLOTO_MANAGED\": \"1\""));
        assert_eq!(write.format, ManagedFormat::Jsonc);
        assert_eq!(
            write
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                "env.ANTHROPIC_BASE_URL",
                "env.ANTHROPIC_AUTH_TOKEN",
                "env.ALLOTO_MANAGED"
            ]
        );
        assert_eq!(
            std::fs::read_to_string(home.join(".claude/settings.json")).unwrap(),
            fixture,
            "planning must not write the target"
        );
    }

    #[test]
    fn claude_code_plan_creates_the_file_from_zero() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        std::fs::create_dir_all(&home).unwrap();
        let plan = plan_for("claude-code", &home, &state).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].input.is_none());
        let text = plan_text(&plan, ".claude/settings.json");
        assert!(text.contains("\"env\""));
        assert!(!home.join(".claude/settings.json").exists());
    }

    #[test]
    fn codex_plan_keeps_comments_and_unrelated_tables() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let fixture = include_str!("../../../tests/fixtures/codex-config.toml");
        write_fixture(&home, ".codex/config.toml", fixture);

        let plan = plan_for("codex", &home, &state).unwrap();
        let text = plan_text(&plan, ".codex/config.toml");
        assert!(text.contains("# user comment"));
        assert!(text.contains("[model_providers.keep]"));
        assert!(text.contains("approval_policy = \"on-request\""));
        assert!(text.contains("model = \"alloto-model-a\""));
        assert!(text.contains("openai_base_url = \"https://api.alloto.ai/v1\""));
        let config = &plan.writes[0];
        assert_eq!(config.format, ManagedFormat::Toml);
        assert!(config.managed.iter().any(|field| field.path == "model"));
        assert!(
            config
                .managed
                .iter()
                .any(|field| field.path == "openai_base_url")
        );
        let auth = &plan.writes[1];
        assert!(auth.opaque);
        assert!(
            String::from_utf8(auth.bytes.clone())
                .unwrap()
                .contains("sk-test-synthetic-0123456789")
        );
        assert!(
            plan.opaque_moves.is_empty(),
            "no official auth exists yet, so nothing is moved aside"
        );
        assert_eq!(
            std::fs::read_to_string(home.join(".codex/config.toml")).unwrap(),
            fixture,
            "planning must not write the target"
        );
    }

    #[test]
    fn codex_declares_existing_official_auth_as_an_opaque_move() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        write_fixture(&home, ".codex/auth.json", "{}");
        let plan = plan_for("codex", &home, &state).unwrap();
        assert_eq!(plan.opaque_moves, vec![home.join(".codex/auth.json")]);
    }

    #[test]
    fn codex_refuses_an_explicit_different_provider_before_mutation() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let fixture = "model_provider = \"azure\"\nmodel = \"gpt-5\"\n";
        write_fixture(&home, ".codex/config.toml", fixture);
        let error = plan_for("codex", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("azure"));
        assert_eq!(
            std::fs::read_to_string(home.join(".codex/config.toml")).unwrap(),
            fixture
        );
    }

    #[test]
    fn codex_keeps_an_explicit_openai_provider() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        write_fixture(
            &home,
            ".codex/config.toml",
            "model_provider = \"openai\"\nmodel = \"gpt-5\"\n",
        );
        let plan = plan_for("codex", &home, &state).unwrap();
        let text = plan_text(&plan, ".codex/config.toml");
        assert!(text.contains("model_provider = \"openai\""));
        assert!(text.contains("openai_base_url = \"https://api.alloto.ai/v1\""));
    }

    fn plan_with_codex_fixture(fixture: &str) -> (Result<Plan, Issue>, String) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        write_fixture(&home, ".codex/config.toml", fixture);
        let result = plan_for("codex", &home, &state);
        let on_disk = std::fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        (result, on_disk)
    }

    #[test]
    fn codex_refuses_a_selected_profile_with_another_provider() {
        for fixture in [
            "profile = \"work\"\n\n[profiles.work]\nmodel_provider = \"azure\"\n",
            "model_provider = \"openai\"\nprofile = \"work\"\n\n[profiles.work]\nmodel_provider = \"azure\"\n",
        ] {
            let (result, on_disk) = plan_with_codex_fixture(fixture);
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict);
            assert!(!error.message.contains("azure"));
            assert_eq!(on_disk, fixture, "nothing may be written");
        }
    }

    #[test]
    fn codex_refuses_a_missing_or_ambiguous_selected_profile() {
        for fixture in [
            // Profile selected but not defined.
            "profile = \"work\"\nmodel = \"gpt-5\"\n",
            // Profile key is not a string.
            "profile = 1\n",
            // Selected profile overrides the model Alloto would write.
            "profile = \"work\"\n\n[profiles.work]\nmodel = \"gpt-5-mini\"\n",
            // Top-level provider is not a string.
            "model_provider = 1\n",
            // The user redefines the built-in provider endpoint.
            "[model_providers.openai]\nbase_url = \"https://example.invalid/v1\"\n",
            // The profile is openai but the top-level default would take over
            // as soon as the profile is cleared.
            "model_provider = \"azure\"\nprofile = \"work\"\n\n[profiles.work]\nmodel_provider = \"openai\"\n",
        ] {
            let (result, on_disk) = plan_with_codex_fixture(fixture);
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{fixture}");
            assert_eq!(on_disk, fixture, "nothing may be written");
        }
    }

    #[test]
    fn codex_accepts_a_selected_openai_profile_and_keeps_it_untouched() {
        let fixture = "profile = \"work\"\nmodel = \"gpt-5\"\n\n[profiles.work]\nmodel_provider = \"openai\"\napproval_policy = \"never\"\n";
        let (result, on_disk) = plan_with_codex_fixture(fixture);
        let plan = result.unwrap();
        let text = plan_text(&plan, ".codex/config.toml");
        assert!(text.contains("profile = \"work\""));
        assert!(text.contains("[profiles.work]"));
        assert!(text.contains("approval_policy = \"never\""));
        assert!(text.contains("openai_base_url = \"https://api.alloto.ai/v1\""));
        assert_eq!(on_disk, fixture);
    }

    #[test]
    fn malformed_json_reports_the_file_and_line_without_changing_bytes() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let original = "{\n  \"env\": {\n    bad\n  }\n}\n";
        write_fixture(&home, ".claude/settings.json", original);
        let error = plan_for("claude-code", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert!(matches!(error.line, Some(3..=4)));
        assert!(error.path.unwrap().contains("settings.json"));
        assert_eq!(
            std::fs::read_to_string(home.join(".claude/settings.json")).unwrap(),
            original
        );
    }

    #[test]
    fn malformed_toml_error_is_sanitized_to_a_fixed_message() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        write_fixture(&home, ".codex/config.toml", "model = [\n");
        let error = plan_for("codex", &home, &state).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert_eq!(
            error.message,
            "The existing Codex config.toml is not valid TOML."
        );
        assert!(error.line.is_some());
        assert!(!error.message.contains("model ="));
    }

    #[test]
    fn claude_code_plan_preserves_bom_and_crlf() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let path = home.join(".claude/settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            b"\xef\xbb\xbf{\r\n  \"env\": {\r\n    \"KEEP\": \"1\"\r\n  }\r\n}\r\n",
        )
        .unwrap();
        let plan = plan_for("claude-code", &home, &state).unwrap();
        let bytes = &plan.writes[0].bytes;
        assert!(bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("\r\n"));
        assert!(!text.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn an_explicit_client_directory_override_replaces_the_default() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let override_dir = temp.path().join("elsewhere/claude");
        std::fs::create_dir_all(&home).unwrap();
        let mut context = test_context("claude-code", &home, &state, Platform::MacOs);
        context
            .dirs
            .insert("claude-code", override_dir.join("claude"));
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let wire = Wire {
            key: &key,
            endpoint: &endpoint,
            models: &models,
        };
        let plan = plan(&context, &wire).unwrap();
        assert_eq!(
            plan.writes[0].path,
            override_dir.join("claude").join("settings.json")
        );
    }
}

#[cfg(test)]
mod restore_tests {
    use super::*;

    fn field(path: &str, value: &str) -> ManagedField {
        ManagedField {
            path: path.to_owned(),
            value_hash: managed_value_hash(value),
        }
    }

    const JSON_BASELINE: &str = "{\n  // keep\n  \"env\": {\n    \"KEEP_ME\": \"1\",\n    \"ANTHROPIC_BASE_URL\": \"https://anthropic.example\"\n  }\n}\n";
    const JSON_APPLIED: &str = "{\n  // keep\n  \"env\": {\n    \"KEEP_ME\": \"1\",\n    \"ANTHROPIC_BASE_URL\": \"https://api.alloto.ai\",\n    \"ANTHROPIC_AUTH_TOKEN\": \"sk-test-synthetic-0123456789\",\n    \"ALLOTO_MANAGED\": \"1\"\n  }\n}\n";

    fn json_fields() -> Vec<ManagedField> {
        vec![
            field("env.ANTHROPIC_BASE_URL", "https://api.alloto.ai"),
            field("env.ANTHROPIC_AUTH_TOKEN", "sk-test-synthetic-0123456789"),
            field("env.ALLOTO_MANAGED", "1"),
        ]
    }

    #[test]
    fn jsonc_restores_managed_fields_and_keeps_later_edits() {
        let current = "{\n  // keep\n  \"editor\": { \"fontSize\": 14 },\n  \"env\": {\n    \"KEEP_ME\": \"1\",\n    \"ANTHROPIC_BASE_URL\": \"https://api.alloto.ai\",\n    \"ANTHROPIC_AUTH_TOKEN\": \"sk-test-synthetic-0123456789\",\n    \"ALLOTO_MANAGED\": \"1\"\n  }\n}\n";
        let restored = restore_managed(
            ManagedFormat::Jsonc,
            current.as_bytes(),
            Some(JSON_BASELINE.as_bytes()),
            &json_fields(),
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\"fontSize\": 14"), "{text}");
        assert!(text.contains("// keep"));
        assert!(text.contains("\"KEEP_ME\": \"1\""));
        assert!(text.contains("\"ANTHROPIC_BASE_URL\": \"https://anthropic.example\""));
        assert!(!text.contains("ANTHROPIC_AUTH_TOKEN"));
        assert!(!text.contains("ALLOTO_MANAGED"));
        assert!(!text.contains("sk-test-synthetic-0123456789"));
    }

    #[test]
    fn jsonc_removes_introduced_fields_when_there_was_no_baseline() {
        let restored = restore_managed(
            ManagedFormat::Jsonc,
            JSON_APPLIED.as_bytes(),
            None,
            &json_fields(),
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\"KEEP_ME\": \"1\""));
        assert!(!text.contains("ANTHROPIC_BASE_URL"));
        assert!(!text.contains("sk-test-synthetic-0123456789"));
        assert!(Doc::parse(&text).is_ok());
    }

    #[test]
    fn jsonc_keeps_another_address_and_still_takes_the_key_out() {
        let changed = JSON_APPLIED.replace("https://api.alloto.ai", "https://elsewhere.example");
        let text = String::from_utf8(
            restore_managed(
                ManagedFormat::Jsonc,
                changed.as_bytes(),
                Some(JSON_BASELINE.as_bytes()),
                &json_fields(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(text.contains("https://elsewhere.example"), "{text}");
        assert!(!text.contains("sk-test-synthetic-0123456789"), "{text}");
        assert!(!text.contains("ALLOTO_MANAGED"), "{text}");
    }

    #[test]
    fn jsonc_restores_the_rest_when_one_managed_field_was_removed() {
        let removed = JSON_APPLIED.replace("    \"ALLOTO_MANAGED\": \"1\"\n", "");
        assert_ne!(removed, JSON_APPLIED);
        let text = String::from_utf8(
            restore_managed(
                ManagedFormat::Jsonc,
                removed.as_bytes(),
                Some(JSON_BASELINE.as_bytes()),
                &json_fields(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(text.contains("https://anthropic.example"), "{text}");
        assert!(!text.contains("sk-test-synthetic-0123456789"), "{text}");
    }

    #[test]
    fn jsonc_requires_managed_metadata() {
        let error = restore_managed(
            ManagedFormat::None,
            JSON_APPLIED.as_bytes(),
            Some(JSON_BASELINE.as_bytes()),
            &json_fields(),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        let error = restore_managed(
            ManagedFormat::Jsonc,
            JSON_APPLIED.as_bytes(),
            Some(JSON_BASELINE.as_bytes()),
            &[],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
    }

    const TOML_BASELINE: &str =
        "# user comment\nmodel = \"gpt-5\"\napproval_policy = \"on-request\"\n";
    const TOML_APPLIED: &str = "# user comment\nmodel = \"alloto-model-a\"\nopenai_base_url = \"https://api.alloto.ai/v1\"\napproval_policy = \"on-request\"\n";

    fn toml_fields() -> Vec<ManagedField> {
        vec![
            field("openai_base_url", "https://api.alloto.ai/v1"),
            field("model", "alloto-model-a"),
        ]
    }

    #[test]
    fn toml_restores_managed_keys_and_keeps_later_edits() {
        let current = "# user comment\nmodel = \"alloto-model-a\"\nopenai_base_url = \"https://api.alloto.ai/v1\"\napproval_policy = \"on-request\"\n\n# later user table\n[tools]\nx = 1\n";
        let restored = restore_managed(
            ManagedFormat::Toml,
            current.as_bytes(),
            Some(TOML_BASELINE.as_bytes()),
            &toml_fields(),
        )
        .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("# user comment"));
        assert!(text.contains("model = \"gpt-5\""));
        assert!(!text.contains("openai_base_url"));
        assert!(text.contains("approval_policy = \"on-request\""));
        assert!(text.contains("[tools]"));
        assert!(text.contains("x = 1"));
        assert!(text.parse::<toml_edit::DocumentMut>().is_ok());
    }

    #[test]
    fn jsonc_restore_keeps_the_byte_order_mark() {
        let current = format!("\u{feff}{}", JSON_APPLIED.replace("\n", "\r\n"));
        let baseline = format!("\u{feff}{}", JSON_BASELINE.replace("\n", "\r\n"));
        let restored = restore_managed(
            ManagedFormat::Jsonc,
            current.as_bytes(),
            Some(baseline.as_bytes()),
            &json_fields(),
        )
        .unwrap();
        assert!(restored.starts_with(&[0xef, 0xbb, 0xbf]));
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\r\n"));
        assert!(!text.replace("\r\n", "").contains('\n'));
        assert!(text.contains("https://anthropic.example"));
    }

    #[test]
    fn toml_restore_keeps_bom_and_crlf() {
        let current = format!("\u{feff}{}", TOML_APPLIED.replace("\n", "\r\n"));
        let baseline = format!("\u{feff}{}", TOML_BASELINE.replace("\n", "\r\n"));
        let restored = restore_managed(
            ManagedFormat::Toml,
            current.as_bytes(),
            Some(baseline.as_bytes()),
            &toml_fields(),
        )
        .unwrap();
        assert!(restored.starts_with(&[0xef, 0xbb, 0xbf]));
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("\r\n"));
        assert!(text.contains("model = \"gpt-5\""));
    }

    #[test]
    fn toml_puts_the_original_model_back_after_another_was_picked() {
        let picked = TOML_APPLIED.replace("alloto-model-a", "alloto-model-b");
        assert_ne!(picked, TOML_APPLIED);
        let text = String::from_utf8(
            restore_managed(
                ManagedFormat::Toml,
                picked.as_bytes(),
                Some(TOML_BASELINE.as_bytes()),
                &toml_fields(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(text.contains("model = \"gpt-5\""), "{text}");
        assert!(!text.contains("openai_base_url"), "{text}");
    }

    #[test]
    fn toml_keeps_a_model_that_belongs_to_another_address() {
        let moved = TOML_APPLIED
            .replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1")
            .replace("alloto-model-a", "their-model");
        let restored = restore_managed(
            ManagedFormat::Toml,
            moved.as_bytes(),
            Some(TOML_BASELINE.as_bytes()),
            &toml_fields(),
        )
        .unwrap();
        assert_eq!(String::from_utf8(restored).unwrap(), moved);
    }
}
