//! GitHub Copilot CLI: bring-your-own-key providers and models in
//! `providers.json`, and the default model in `settings.json`.
//!
//! Copilot CLI reads the provider registry from `providers.json` in its
//! configuration directory (`~/.copilot`, or `COPILOT_HOME`), unless
//! `COPILOT_PROVIDERS_CONFIG` names one file. `settings.json` stays in the
//! configuration directory and may carry JSONC comments. `providers.json` is
//! strict JSON: one comment, trailing comma or other non-JSON token makes the
//! whole file invalid, so it is never parsed as JSONC.
//!
//! Alloto writes three provider entries, one for each protocol: `alloto`
//! (OpenAI Chat Completions at the `/v1` base), `alloto-gpt` (OpenAI
//! Responses at the same base) and `alloto-claude` (Anthropic Messages at the
//! origin, without `/v1`). Every model of the catalog gets one entry whose
//! `provider` names the right one, and `settings.json`'s `model` is
//! `<provider>/<primary-model>`. A protocol with no model in the snapshot
//! keeps its provider entry and has no model entries.
//!
//! Copilot CLI rejects the whole registry when provider names collide, a model
//! names a provider that does not exist, a token limit is not a whole number,
//! or a known field has the wrong type. The complete resulting document is
//! validated by those rules before any byte is written, and an existing file
//! that already breaks them is a conflict.
//!
//! Only the entries Alloto owns and the `model` setting are edited. Other
//! providers, models, settings, key order, comments, BOM and line endings are
//! preserved by splicing the original source. Ownership is proven by a
//! one-way digest of each complete applied provider entry and model group,
//! never by the address alone: later user changes to the key, headers or any
//! other field, even at the same address, make that provider the user's.
//! Undo puts a replaced entry back word for word and keeps later user edits
//! and a later default model chosen by the user.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::super::fsops;
use super::super::paths::COPILOT_PROVIDERS_CONFIG_KEY;
use super::super::store::managed_value_hash;
use super::super::text::TextStyle;
use super::super::types::{Endpoint, ErrorCode, Issue, Model};
use super::{
    Doc, ManagedField, ManagedFormat, Plan, ReadContext, Snapshot, TargetContext, Wire, encode,
    managed,
};

const PROVIDERS_FILE: &str = "providers.json";
const SETTINGS_FILE: &str = "settings.json";
const PROVIDER: &str = "alloto";
const PROVIDER_GPT: &str = "alloto-gpt";
const PROVIDER_CLAUDE: &str = "alloto-claude";
const PROVIDER_NAMES: [&str; 3] = [PROVIDER, PROVIDER_GPT, PROVIDER_CLAUDE];
const PROVIDERS_ARRAY: &str = "providers";
const MODELS_ARRAY: &str = "models";
const MODEL_SETTING: &str = "model";
const PROVIDERS_MARKER: &str = "providers";
const PROVIDER_FIELD_PREFIX: &str = "provider.";
const MODELS_FIELD_PREFIX: &str = "models.";
/// The context and reply limits OpenCode writes; the catalog does not send them.
const MAX_PROMPT_TOKENS: u32 = 200_000;
const MAX_OUTPUT_TOKENS: u32 = 32_000;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Completions,
    Responses,
    Anthropic,
}

impl Protocol {
    fn provider(self) -> &'static str {
        match self {
            Self::Completions => PROVIDER,
            Self::Responses => PROVIDER_GPT,
            Self::Anthropic => PROVIDER_CLAUDE,
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Completions | Self::Responses => "openai",
        }
    }

    fn wire_api(self) -> Option<&'static str> {
        match self {
            Self::Responses => Some("responses"),
            Self::Completions | Self::Anthropic => None,
        }
    }
}

const PROTOCOL_ORDER: [Protocol; 3] = [
    Protocol::Completions,
    Protocol::Responses,
    Protocol::Anthropic,
];

fn protocol_for(model_id: &str) -> Protocol {
    if model_id.starts_with("claude-") {
        Protocol::Anthropic
    } else if model_id.starts_with("gpt-") {
        Protocol::Responses
    } else {
        Protocol::Completions
    }
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// Copilot CLI's configuration directory, after `COPILOT_HOME`.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".copilot"))
}

/// The provider registry, after `COPILOT_PROVIDERS_CONFIG`.
pub(super) fn providers_path(context: &TargetContext) -> PathBuf {
    context
        .file_override(COPILOT_PROVIDERS_CONFIG_KEY)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| folder(context).join(PROVIDERS_FILE))
}

fn settings_path(context: &TargetContext) -> PathBuf {
    folder(context).join(SETTINGS_FILE)
}

/// Both files Alloto may change; the provider registry comes first.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 2] {
    [providers_path(context), settings_path(context)]
}

/// The file to show for this client.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    providers_path(context)
}

fn read_provider_value(context: &TargetContext) -> Option<Value> {
    let bytes = fsops::read_optional(&providers_path(context)).ok()??;
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    let text = std::str::from_utf8(body).ok()?;
    if text.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(text).ok()
}

/// Alloto's provider address in Copilot CLI's registry, if one of Alloto's
/// three provider names is there. The OpenAI entries carry `/v1`; the
/// Anthropic entry carries the origin.
#[allow(dead_code)] // Read-only helper kept beside the other adapters' address().
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let value = read_provider_value(context)?;
    let providers = value.get(PROVIDERS_ARRAY)?.as_array()?;
    PROVIDER_NAMES.iter().find_map(|wanted| {
        providers
            .iter()
            .find(|entry| entry.get("name").and_then(Value::as_str) == Some(*wanted))
            .and_then(|entry| entry.get("baseUrl"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    })
}

/// Read-only status fallback: does the registry already point one of Alloto's
/// providers at the Alloto endpoint with that protocol's address?
pub(super) fn detect_configured(context: &TargetContext) -> bool {
    let Some(value) = read_provider_value(context) else {
        return false;
    };
    let Some(providers) = value.get(PROVIDERS_ARRAY).and_then(Value::as_array) else {
        return false;
    };
    let endpoint = Endpoint::production();
    providers.iter().any(|entry| {
        let name = entry.get("name").and_then(Value::as_str);
        let base = entry.get("baseUrl").and_then(Value::as_str);
        match name {
            Some(PROVIDER) | Some(PROVIDER_GPT) => base == Some(endpoint.v1().as_str()),
            Some(PROVIDER_CLAUDE) => base == Some(endpoint.origin()),
            _ => false,
        }
    })
}

// ---------------------------------------------------------------------------
// Copilot CLI document validation
// ---------------------------------------------------------------------------

fn conflict(path: &Path, message: impl Into<String>) -> Issue {
    Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string())
}

fn providers_conflict(path: &Path, message: impl Into<String>) -> Issue {
    conflict(path, message)
}

fn json_line(error: &serde_json::Error) -> usize {
    error.line()
}

fn strict_json(path: &Path, text: &str, current: bool) -> Result<Value, Issue> {
    serde_json::from_str(text).map_err(|error| {
        let message = if current {
            "Copilot CLI providers.json is no longer valid strict JSON; nothing was changed."
        } else {
            "Copilot CLI providers.json is not valid strict JSON. Comments, trailing commas and other non-JSON syntax invalidate the whole file; nothing was changed."
        };
        conflict(path, message).at_line(json_line(&error))
    })
}

/// The whole registry as Copilot CLI validates it. `Err` carries a short
/// reason without any credential value.
fn validate_document(document: &Value) -> Result<(), String> {
    let object = document
        .as_object()
        .ok_or_else(|| "providers.json must be a JSON object".to_owned())?;
    let empty: Vec<Value> = Vec::new();
    let providers = array_field(object, PROVIDERS_ARRAY)?.unwrap_or(&empty);
    let models = array_field(object, MODELS_ARRAY)?.unwrap_or(&empty);

    let mut names: BTreeSet<&str> = BTreeSet::new();
    for (index, entry) in providers.iter().enumerate() {
        let where_ = format!("providers[{index}]");
        let provider = entry
            .as_object()
            .ok_or_else(|| format!("{where_} must be an object"))?;
        let name = provider
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| format!("{where_} is missing name"))?;
        if name.contains('/') {
            return Err(format!(
                "provider \"{name}\" must not contain / in its name"
            ));
        }
        if !names.insert(name) {
            return Err(format!("duplicate provider \"{name}\""));
        }
        check_enum(
            provider,
            name,
            "type",
            &["openai", "azure", "anthropic", "local_model"],
        )?;
        check_enum(provider, name, "wireApi", &["completions", "responses"])?;
        check_enum(provider, name, "transport", &["http", "websockets"])?;
        let kind = provider
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("openai");
        let wire_api = provider.get("wireApi").and_then(Value::as_str);
        if provider.get("transport").and_then(Value::as_str) == Some("websockets")
            && (kind != "openai" || wire_api != Some("responses"))
        {
            return Err(format!(
                "provider \"{name}\" uses websockets, which needs type openai and wireApi responses"
            ));
        }
        if provider
            .get("baseUrl")
            .and_then(Value::as_str)
            .is_none_or(|url| url.trim().is_empty())
        {
            return Err(format!("provider \"{name}\" is missing baseUrl"));
        }
        for key in ["apiKey", "apiKeyCommand", "bearerToken", "modelProvider"] {
            check_string(provider, name, key)?;
        }
        if provider
            .get("hasBearerTokenProvider")
            .is_some_and(|value| !value.is_boolean())
        {
            return Err(format!(
                "hasBearerTokenProvider of provider \"{name}\" must be a boolean"
            ));
        }
        for key in ["azure", "localModel"] {
            check_object(provider, name, key)?;
        }
        if provider.get("headers").is_some_and(|value| {
            value
                .as_object()
                .is_none_or(|headers| headers.values().any(|header| !header.is_string()))
        }) {
            return Err(format!(
                "headers of provider \"{name}\" must be an object of strings"
            ));
        }
    }

    let mut model_ids: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (index, entry) in models.iter().enumerate() {
        let where_ = format!("models[{index}]");
        let model = entry
            .as_object()
            .ok_or_else(|| format!("{where_} must be an object"))?;
        let id = model
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| format!("{where_} is missing id"))?;
        let provider = model
            .get("provider")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("model \"{id}\" is missing provider"))?;
        if !names.contains(provider) {
            return Err(format!(
                "model \"{id}\" refers to provider \"{provider}\", which does not exist"
            ));
        }
        if !model_ids.insert((provider, id)) {
            return Err(format!(
                "duplicate model \"{id}\" under provider \"{provider}\""
            ));
        }
        for key in ["wireModel", "modelId", "name"] {
            check_string(model, &format!("model \"{provider}/{id}\""), key)?;
        }
        for key in [
            "maxPromptTokens",
            "maxContextWindowTokens",
            "maxOutputTokens",
        ] {
            if model.get(key).is_some_and(|value| !is_token_limit(value)) {
                return Err(format!(
                    "{key} of model \"{provider}/{id}\" must be a whole number from 0 to {}",
                    u32::MAX
                ));
            }
        }
        for key in ["capabilities", "systemMessage", "metadata"] {
            check_object(model, &format!("model \"{provider}/{id}\""), key)?;
        }
    }
    Ok(())
}

fn array_field<'a>(
    object: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a Vec<Value>>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => Ok(Some(items)),
        Some(_) => Err(format!("{key} must be an array")),
    }
}

fn check_enum(
    entry: &Map<String, Value>,
    name: &str,
    key: &str,
    allowed: &[&str],
) -> Result<(), String> {
    match entry.get(key) {
        None => Ok(()),
        Some(value) if value.as_str().is_some_and(|text| allowed.contains(&text)) => Ok(()),
        Some(_) => Err(format!(
            "{key} of provider \"{name}\" must be one of {}",
            allowed.join(", ")
        )),
    }
}

fn check_string(entry: &Map<String, Value>, name: &str, key: &str) -> Result<(), String> {
    match entry.get(key) {
        None => Ok(()),
        Some(value) if value.is_string() => Ok(()),
        Some(_) => Err(format!("{key} of {name} must be a string")),
    }
}

fn check_object(entry: &Map<String, Value>, name: &str, key: &str) -> Result<(), String> {
    match entry.get(key) {
        None => Ok(()),
        Some(value) if value.is_object() => Ok(()),
        Some(_) => Err(format!("{key} of {name} must be an object")),
    }
}

/// Copilot CLI accepts whole numbers from 0 through `u32::MAX`; a fractional,
/// negative, non-finite or string value makes the whole file fail to load.
fn is_token_limit(value: &Value) -> bool {
    value.as_f64().is_some_and(|number| {
        number.is_finite() && number.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&number)
    })
}

// ---------------------------------------------------------------------------
// Building values
// ---------------------------------------------------------------------------

fn model_value(model: &Model, protocol: Protocol) -> Value {
    let mut entry = Map::new();
    entry.insert("id".to_owned(), json!(model.id));
    entry.insert("provider".to_owned(), json!(protocol.provider()));
    entry.insert(
        "name".to_owned(),
        json!(model.name.as_deref().unwrap_or(&model.id)),
    );
    entry.insert("maxPromptTokens".to_owned(), json!(MAX_PROMPT_TOKENS));
    entry.insert("maxOutputTokens".to_owned(), json!(MAX_OUTPUT_TOKENS));
    Value::Object(entry)
}

/// The exact provider entry Alloto writes, as a value for the ownership
/// digest. `provider_text` renders the same fields in the documented order.
fn provider_value(protocol: Protocol, wire: &Wire<'_>) -> Value {
    let base = match protocol {
        Protocol::Anthropic => wire.anthropic_base().to_owned(),
        Protocol::Completions | Protocol::Responses => wire.openai_base(),
    };
    let mut entry = Map::new();
    entry.insert("name".to_owned(), json!(protocol.provider()));
    entry.insert("type".to_owned(), json!(protocol.kind()));
    entry.insert("baseUrl".to_owned(), json!(base));
    entry.insert("apiKey".to_owned(), json!(wire.key.expose()));
    if let Some(api) = protocol.wire_api() {
        entry.insert("wireApi".to_owned(), json!(api));
    }
    Value::Object(entry)
}

/// Render one provider entry with the documented field order.
fn provider_text(protocol: Protocol, wire: &Wire<'_>, indent: &str) -> String {
    let base = match protocol {
        Protocol::Anthropic => wire.anthropic_base().to_owned(),
        Protocol::Completions | Protocol::Responses => wire.openai_base(),
    };
    let child = format!("{indent}  ");
    let mut out = format!(
        "{{\n{child}\"name\": {},\n{child}\"type\": {},\n{child}\"baseUrl\": {},\n{child}\"apiKey\": {}",
        json_string(protocol.provider()),
        json_string(protocol.kind()),
        json_string(&base),
        json_string(wire.key.expose()),
    );
    if let Some(api) = protocol.wire_api() {
        out.push_str(&format!(",\n{child}\"wireApi\": {}", json_string(api)));
    }
    out.push_str(&format!("\n{indent}}}"));
    out
}

/// Render one model entry with the documented field order.
fn model_text(model: &Value, indent: &str) -> String {
    let child = format!("{indent}  ");
    format!(
        "{{\n{child}\"id\": {},\n{child}\"provider\": {},\n{child}\"name\": {},\n{child}\"maxPromptTokens\": {},\n{child}\"maxOutputTokens\": {}\n{indent}}}",
        model["id"],
        model["provider"],
        model["name"],
        model["maxPromptTokens"],
        model["maxOutputTokens"]
    )
}

/// Serialize a value with sorted object keys so ownership checks do not
/// depend on JSON formatting or key order.
pub(super) fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).expect("string serializes"),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(object) => {
            let mut keys: Vec<&String> = object.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("string serializes"),
                        canonical_json(&object[key])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn models_for_provider(models: &[Value], provider: &str) -> Value {
    Value::Array(
        models
            .iter()
            .filter(|entry| entry.get("provider").and_then(Value::as_str) == Some(provider))
            .cloned()
            .collect(),
    )
}

fn ensure_trailing_newline(text: &str) -> String {
    if text.ends_with('\n') {
        text.to_owned()
    } else {
        let mut text = text.to_owned();
        text.push('\n');
        text
    }
}

// ---------------------------------------------------------------------------
// A strict-JSON source-span editor
// ---------------------------------------------------------------------------
//
// The shared JSONC editor accepts comments, trailing commas and single quotes.
// Copilot CLI's providers.json accepts none of those, so this adapter parses
// only strict JSON, after `serde_json` has already vouched for the whole
// document. Every node keeps its byte span; only the members and array items
// Alloto owns are spliced. Untouched entries keep their exact bytes.

#[derive(Debug, Clone)]
struct Node {
    start: usize,
    end: usize,
    kind: NodeKind,
}

#[derive(Debug, Clone)]
enum NodeKind {
    Object(Vec<Member>),
    Array(Vec<Node>),
    String(String),
    Other,
}

#[derive(Debug, Clone)]
struct Member {
    key: String,
    start: usize,
    end: usize,
    value: Node,
    comma: Option<usize>,
}

#[derive(Debug, Clone)]
struct JsonDoc {
    source: String,
    root: Node,
}

impl JsonDoc {
    fn parse(source: &str) -> Result<Self, ()> {
        let root = StrictParser::new(source).document()?;
        Ok(Self {
            source: source.to_owned(),
            root,
        })
    }

    fn reparse(&mut self) -> Result<(), ()> {
        self.root = StrictParser::new(&self.source).document()?;
        Ok(())
    }

    fn root_members(&self) -> Option<&[Member]> {
        match &self.root.kind {
            NodeKind::Object(members) => Some(members),
            _ => None,
        }
    }

    fn root_member(&self, key: &str) -> Option<&Member> {
        self.root_members()?.iter().find(|member| member.key == key)
    }

    fn top_array(&self, key: &str) -> Option<&Node> {
        let member = self.root_member(key)?;
        matches!(member.value.kind, NodeKind::Array(_)).then_some(&member.value)
    }

    fn array_items(&self, key: &str) -> Option<&[Node]> {
        match &self.top_array(key)?.kind {
            NodeKind::Array(items) => Some(items),
            _ => None,
        }
    }

    fn array_len(&self, key: &str) -> Option<usize> {
        self.array_items(key).map(<[Node]>::len)
    }

    fn replace_span(&mut self, start: usize, end: usize, text: &str) -> Result<(), ()> {
        self.source.replace_range(start..end, text);
        self.reparse()
    }

    /// Add a top-level array member when it is absent, and turn an explicit
    /// `null` (which Copilot CLI reads as an empty array) into `[]`.
    fn ensure_top_array(&mut self, key: &str) -> Result<(), ()> {
        let Some(member) = self.root_member(key) else {
            return self.append_root_member(key, &Value::Array(Vec::new()));
        };
        let node = member.value.clone();
        match &node.kind {
            NodeKind::Array(_) => Ok(()),
            NodeKind::Other if self.source[node.start..node.end].trim() == "null" => {
                self.replace_span(node.start, node.end, "[]")
            }
            _ => Err(()),
        }
    }

    fn append_root_member(&mut self, key: &str, value: &Value) -> Result<(), ()> {
        let root = self.root.clone();
        let NodeKind::Object(members) = &root.kind else {
            return Err(());
        };
        let close = root.end.checked_sub(1).ok_or(())?;
        let multiline = members
            .first()
            .is_some_and(|first| self.source[root.start + 1..first.start].contains('\n'));
        let child_indent = if multiline {
            leading_indent(
                &self.source,
                members.first().expect("multiline has a member").start,
            )
        } else {
            format!("{}  ", leading_indent(&self.source, root.start))
        };
        let close_indent = leading_indent(&self.source, close);
        let rendered = render_value_at(value, &child_indent);
        let member = format!("{}: {rendered}", json_string(key));
        if members.is_empty() {
            let interior = &self.source[root.start + 1..close];
            if interior.trim().is_empty() && !interior.contains('\n') {
                self.source
                    .insert_str(close, &format!("\n{child_indent}{member}\n{close_indent}"));
            } else {
                self.source.replace_range(
                    root.start + 1..close,
                    &format!("\n{child_indent}{member}\n{close_indent}"),
                );
            }
            return self.reparse();
        }
        let last = members.last().expect("checked non-empty");
        let line_start = self.source[..close].rfind('\n').map(|index| index + 1);
        let (position, text) = match line_start {
            Some(start) if self.source[start..close].trim().is_empty() => {
                (start, format!("{child_indent}{member}\n"))
            }
            _ => (close, format!("\n{child_indent}{member}\n{close_indent}")),
        };
        self.source.insert_str(position, &text);
        if last.comma.is_none() {
            self.source.insert(last.end, ',');
        }
        self.reparse()
    }

    fn item_indent(&self, key: &str, index: usize) -> Option<String> {
        let item = self.array_items(key)?.get(index)?;
        Some(leading_indent(&self.source, item.start))
    }

    fn insertion_indent(&self, key: &str) -> Result<String, ()> {
        let array = self.top_array(key).ok_or(())?;
        let NodeKind::Array(items) = &array.kind else {
            return Err(());
        };
        let multiline = items
            .first()
            .is_some_and(|first| self.source[array.start + 1..first.start].contains('\n'));
        let base_indent = leading_indent(&self.source, array.start);
        Ok(if multiline {
            leading_indent(
                &self.source,
                items.first().expect("multiline has an item").start,
            )
        } else {
            format!("{base_indent}  ")
        })
    }

    fn insert_item_raw(&mut self, key: &str, index: usize, raw: &str) -> Result<(), ()> {
        let array = self.top_array(key).cloned().ok_or(())?;
        let NodeKind::Array(items) = &array.kind else {
            return Err(());
        };
        let items = items.clone();
        let close = array.end.checked_sub(1).ok_or(())?;
        let multiline = items
            .first()
            .is_some_and(|first| self.source[array.start + 1..first.start].contains('\n'));
        let base_indent = leading_indent(&self.source, array.start);
        let indent = if multiline {
            leading_indent(
                &self.source,
                items.first().expect("multiline has an item").start,
            )
        } else {
            format!("{base_indent}  ")
        };
        if index >= items.len() {
            let close_indent = leading_indent(&self.source, close);
            if items.is_empty() {
                let interior = &self.source[array.start + 1..close];
                if interior.trim().is_empty() {
                    self.source.replace_range(
                        array.start + 1..close,
                        &format!("\n{indent}{raw}\n{close_indent}"),
                    );
                    return self.reparse();
                }
            }
            let line_start = self.source[..close].rfind('\n').map(|idx| idx + 1);
            let (position, text) = match line_start {
                Some(start) if !items.is_empty() && self.source[start..close].trim().is_empty() => {
                    (start, format!("{indent}{raw}\n"))
                }
                _ => (close, format!("\n{indent}{raw}\n{close_indent}")),
            };
            self.source.insert_str(position, &text);
            if let Some(last) = items.last() {
                self.source.insert(last.end, ',');
            }
            return self.reparse();
        }
        let item = &items[index];
        if multiline {
            let item_indent = leading_indent(&self.source, item.start);
            let line_start = self.source[..item.start].rfind('\n').map(|idx| idx + 1);
            if let Some(start) = line_start
                && self.source[start..item.start].trim().is_empty()
            {
                self.source
                    .insert_str(start, &format!("{item_indent}{raw},\n"));
                return self.reparse();
            }
        }
        self.source.insert_str(item.start, &format!("{raw}, "));
        self.reparse()
    }

    fn replace_item_raw(&mut self, key: &str, index: usize, raw: &str) -> Result<(), ()> {
        let items = self.array_items(key).ok_or(())?;
        let item = items.get(index).ok_or(())?.clone();
        self.replace_span(item.start, item.end, raw)
    }

    fn remove_item_at(&mut self, key: &str, index: usize) -> Result<(), ()> {
        let array = self.top_array(key).cloned().ok_or(())?;
        let NodeKind::Array(items) = &array.kind else {
            return Err(());
        };
        let Some(item) = items.get(index).cloned() else {
            return Ok(());
        };
        let comma = comma_after(&self.source, item.end).or_else(|| {
            index
                .checked_sub(1)
                .and_then(|previous| comma_after(&self.source, items[previous].end))
        });
        self.remove_span(item.start, item.end, comma)
    }

    fn remove_root_member(&mut self, key: &str) -> Result<(), ()> {
        let root = self.root.clone();
        let NodeKind::Object(members) = &root.kind else {
            return Err(());
        };
        let Some(index) = members.iter().position(|member| member.key == key) else {
            return Ok(());
        };
        let member = members[index].clone();
        let comma = member.comma.or_else(|| {
            index
                .checked_sub(1)
                .and_then(|previous| members[previous].comma)
        });
        self.remove_span(member.start, member.end, comma)
    }

    fn remove_span(&mut self, start: usize, end: usize, comma: Option<usize>) -> Result<(), ()> {
        if let Some(comma) = comma.filter(|&comma| comma >= end) {
            self.source.remove(comma);
        }
        self.source.replace_range(start..end, "");
        if let Some(comma) = comma.filter(|&comma| comma < start) {
            self.source.remove(comma);
        }
        // A whole line holding only the removed member is dropped entirely.
        let position = start.min(self.source.len());
        let line_start = self.source[..position]
            .rfind('\n')
            .map_or(0, |index| index + 1);
        let line_end = self.source[position..]
            .find('\n')
            .map_or(self.source.len(), |index| position + index);
        if self.source[line_start..line_end].trim().is_empty() {
            if line_end < self.source.len() {
                self.source.replace_range(line_start..line_end + 1, "");
            } else if line_start > 0 {
                self.source.replace_range(line_start - 1..line_end, "");
            }
        }
        self.reparse()
    }

    fn find_object_item(&self, key: &str, field: &str, wanted: &str) -> Option<usize> {
        self.array_items(key)?
            .iter()
            .position(|item| object_string(item, field) == Some(wanted))
    }

    fn remove_models_for(&mut self, provider: &str) -> Result<Option<usize>, ()> {
        let indices: Vec<usize> = {
            let Some(items) = self.array_items(MODELS_ARRAY) else {
                return Ok(None);
            };
            items
                .iter()
                .enumerate()
                .filter(|(_, item)| object_string(item, "provider") == Some(provider))
                .map(|(index, _)| index)
                .collect()
        };
        let first = indices.first().copied();
        for index in indices.into_iter().rev() {
            self.remove_item_at(MODELS_ARRAY, index)?;
        }
        Ok(first)
    }

    fn cleanup_empty_array(&mut self, key: &str, baseline: BaselineMember) -> Result<(), ()> {
        let Some(items) = self.array_items(key) else {
            return Ok(());
        };
        if !items.is_empty() {
            return Ok(());
        }
        match baseline {
            BaselineMember::Absent => self.remove_root_member(key),
            BaselineMember::Array => Ok(()),
            BaselineMember::Null => {
                let member = self.root_member(key).ok_or(())?;
                let node = member.value.clone();
                self.replace_span(node.start, node.end, "null")
            }
        }
    }

    /// Remove one top-level member and, when nothing but whitespace would
    /// remain inside the root object, report whether the object is empty.
    fn root_is_empty_object(&self) -> bool {
        self.root_members().is_some_and(<[Member]>::is_empty)
    }
}

fn leading_indent(source: &str, position: usize) -> String {
    let position = position.min(source.len());
    let line_start = source[..position].rfind('\n').map_or(0, |index| index + 1);
    source[line_start..]
        .chars()
        .take_while(|character| *character == ' ' || *character == '\t')
        .collect()
}

fn comma_after(source: &str, position: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut cursor = position;
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\r' | b'\n') {
        cursor += 1;
    }
    (bytes.get(cursor) == Some(&b',')).then_some(cursor)
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization cannot fail")
}

fn render_value_at(value: &Value, indent: &str) -> String {
    let pretty = serde_json::to_string_pretty(value).expect("value serialization cannot fail");
    let mut out = String::with_capacity(pretty.len());
    for (index, line) in pretty.lines().enumerate() {
        if index > 0 {
            out.push('\n');
            out.push_str(indent);
        }
        out.push_str(line);
    }
    out
}

fn object_string<'a>(node: &'a Node, field: &str) -> Option<&'a str> {
    let NodeKind::Object(members) = &node.kind else {
        return None;
    };
    let member = members.iter().find(|member| member.key == field)?;
    match &member.value.kind {
        NodeKind::String(value) => Some(value.as_str()),
        _ => None,
    }
}

struct StrictParser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictParser<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    fn document(mut self) -> Result<Node, ()> {
        self.skip_ws();
        let root = self.value()?;
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(root)
        } else {
            Err(())
        }
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self) -> Result<Node, ()> {
        self.skip_ws();
        let start = self.pos;
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => {
                let string = self.string()?;
                Ok(Node {
                    start,
                    end: self.pos,
                    kind: NodeKind::String(string),
                })
            }
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(()),
        }
    }

    fn literal(&mut self, text: &[u8]) -> Result<Node, ()> {
        let start = self.pos;
        if self.bytes.get(start..start + text.len()) != Some(text) {
            return Err(());
        }
        self.pos += text.len();
        Ok(Node {
            start,
            end: self.pos,
            kind: NodeKind::Other,
        })
    }

    fn number(&mut self) -> Result<Node, ()> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(());
        }
        Ok(Node {
            start,
            end: self.pos,
            kind: NodeKind::Other,
        })
    }

    fn string(&mut self) -> Result<String, ()> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'\\' => {
                    self.pos += 1;
                    if self.pos > self.bytes.len() {
                        return Err(());
                    }
                }
                b'"' => {
                    let raw = &self.source[start..self.pos];
                    return serde_json::from_str::<String>(raw).map_err(|_| ());
                }
                byte if byte < 0x20 => return Err(()),
                _ => {}
            }
        }
        Err(())
    }

    fn object(&mut self) -> Result<Node, ()> {
        let start = self.pos;
        self.pos += 1;
        let mut members = Vec::new();
        let mut keys: BTreeSet<String> = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Node {
                    start,
                    end: self.pos,
                    kind: NodeKind::Object(members),
                });
            }
            let member_start = self.pos;
            let key = self.string()?;
            if !keys.insert(key.clone()) {
                return Err(());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let value = self.value()?;
            let value_end = value.end;
            self.skip_ws();
            let comma = if self.peek() == Some(b',') {
                let comma = Some(self.pos);
                self.pos += 1;
                comma
            } else {
                None
            };
            members.push(Member {
                key,
                start: member_start,
                end: value_end,
                value,
                comma,
            });
            if comma.is_none() {
                self.skip_ws();
                if self.peek() != Some(b'}') {
                    return Err(());
                }
            }
        }
    }

    fn array(&mut self) -> Result<Node, ()> {
        let start = self.pos;
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(Node {
                    start,
                    end: self.pos,
                    kind: NodeKind::Array(items),
                });
            }
            let item = self.value()?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Node {
                        start,
                        end: self.pos,
                        kind: NodeKind::Array(items),
                    });
                }
                _ => return Err(()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

fn load_providers_snapshot(context: &ReadContext<'_>, path: &Path) -> Result<Snapshot, Issue> {
    context.snapshot(path, "").map_err(|issue| {
        if issue.code == ErrorCode::InvalidConfig {
            providers_conflict(
                path,
                "The existing Copilot CLI providers.json is not valid UTF-8; nothing was changed.",
            )
        } else {
            issue
        }
    })
}

fn load_settings(context: &ReadContext<'_>, path: &Path) -> Result<(Snapshot, Doc), Issue> {
    context.jsonc_snapshot(path).map_err(|issue| {
        if issue.code == ErrorCode::InvalidConfig {
            let mut mapped = conflict(
                path,
                "Copilot CLI settings.json is not valid JSON that Alloto can edit safely; nothing was changed.",
            );
            if issue.line.is_some() {
                mapped = mapped.at_line(issue.line.unwrap_or(1));
            }
            mapped
        } else {
            issue
        }
    })
}

fn provider_reason(reason: &str, current: bool) -> Issue {
    let message = if current {
        format!("Copilot CLI providers.json is no longer valid: {reason}; nothing was changed.")
    } else {
        format!("Copilot CLI providers.json is not valid ({reason}); nothing was changed.")
    };
    Issue::new(ErrorCode::Conflict, message)
}

fn invalid_provider_reason(path: &Path, reason: &str, current: bool) -> Issue {
    let mut issue = provider_reason(reason, current);
    issue.path = Some(path.display().to_string());
    issue
}

pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let primary = wire.primary_model()?;
    let providers_file = providers_path(context);
    let settings_file = settings_path(context);

    let providers_snapshot = load_providers_snapshot(context, &providers_file)?;
    let blank = providers_snapshot.text.trim().is_empty();
    let base_text = if blank {
        "{}"
    } else {
        providers_snapshot.text.as_str()
    };
    let baseline_value = if blank {
        json!({})
    } else {
        strict_json(&providers_file, base_text, false)?
    };
    validate_document(&baseline_value)
        .map_err(|reason| invalid_provider_reason(&providers_file, &reason, false))?;
    let mut document = JsonDoc::parse(base_text).map_err(|_| {
        providers_conflict(
            &providers_file,
            "Copilot CLI providers.json could not be read as strict JSON; nothing was changed.",
        )
    })?;

    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    for model in wire.models {
        if !seen_ids.insert(model.id.as_str()) {
            return Err(providers_conflict(
                &providers_file,
                "The model list has duplicate model IDs, which Copilot CLI would reject; nothing was changed.",
            ));
        }
        if model.id.chars().any(char::is_control)
            || model
                .name
                .as_deref()
                .is_some_and(|name| name.chars().any(char::is_control))
        {
            return Err(providers_conflict(
                &providers_file,
                "The model list contains control characters that Copilot CLI would reject; nothing was changed.",
            ));
        }
    }

    // Copilot CLI gets one provider per protocol, whatever the catalog mixes:
    // `alloto`, `alloto-gpt` and `alloto-claude`. A provider whose protocol
    // has no model in this snapshot simply has no model entries.
    let needed: Vec<Protocol> = PROTOCOL_ORDER.to_vec();
    // Match protocol, provider address and id before inheriting limits.
    let matching: std::collections::HashSet<_> = needed
        .iter()
        .copied()
        .filter(|&protocol| {
            let expected = provider_value(protocol, wire);
            baseline_value[PROVIDERS_ARRAY]
                .as_array()
                .is_some_and(|ps| {
                    ps.iter().any(|p| {
                        p["name"] == expected["name"]
                            && p["baseUrl"] == expected["baseUrl"]
                            && p["type"] == expected["type"]
                    })
                })
        })
        .map(Protocol::provider)
        .collect();
    let previous: std::collections::HashMap<_, _> = baseline_value[MODELS_ARRAY]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| Some(((m["provider"].as_str()?, m["id"].as_str()?), m)))
        .filter(|((provider, _), _)| matching.contains(provider))
        .collect();
    let model_values: Vec<Value> = wire
        .models
        .iter()
        .map(|model| {
            let protocol = protocol_for(&model.id);
            let mut row = model_value(model, protocol);
            if let Some(old) = previous.get(&(protocol.provider(), model.id.as_str())) {
                super::model_settings::carry_limits(
                    old,
                    &mut row,
                    &["maxPromptTokens", "maxOutputTokens"],
                );
            }
            row
        })
        .collect();

    document.ensure_top_array(PROVIDERS_ARRAY).map_err(|_| {
        providers_conflict(
            &providers_file,
            "Copilot CLI providers.json has an unexpected providers layout; nothing was changed.",
        )
    })?;
    document.ensure_top_array(MODELS_ARRAY).map_err(|_| {
        providers_conflict(
            &providers_file,
            "Copilot CLI providers.json has an unexpected models layout; nothing was changed.",
        )
    })?;

    // Replace a provider Alloto already owns by name in place, otherwise append.
    for protocol in &needed {
        let name = protocol.provider();
        if let Some(index) = document.find_object_item(PROVIDERS_ARRAY, "name", name) {
            let indent = document
                .item_indent(PROVIDERS_ARRAY, index)
                .unwrap_or_default();
            let rendered = provider_text(*protocol, wire, &indent);
            document
                .replace_item_raw(PROVIDERS_ARRAY, index, &rendered)
                .map_err(|_| recovery_metadata(&providers_file))?;
        } else {
            let indent = document
                .insertion_indent(PROVIDERS_ARRAY)
                .map_err(|_| recovery_metadata(&providers_file))?;
            let rendered = provider_text(*protocol, wire, &indent);
            let len = document.array_len(PROVIDERS_ARRAY).unwrap_or(0);
            document
                .insert_item_raw(PROVIDERS_ARRAY, len, &rendered)
                .map_err(|_| recovery_metadata(&providers_file))?;
        }
    }

    // Replace every existing model that refers to one of Alloto's providers,
    // keeping all other models in their original order and bytes.
    let names: BTreeSet<&str> = needed.iter().map(|protocol| protocol.provider()).collect();
    let mut indices: Vec<usize> = document
        .array_items(MODELS_ARRAY)
        .unwrap_or_default()
        .iter()
        .enumerate()
        .filter(|(_, item)| {
            object_string(item, "provider").is_some_and(|provider| names.contains(provider))
        })
        .map(|(index, _)| index)
        .collect();
    let first = indices.first().copied();
    indices.sort_unstable();
    for index in indices.into_iter().rev() {
        document
            .remove_item_at(MODELS_ARRAY, index)
            .map_err(|_| recovery_metadata(&providers_file))?;
    }
    let remaining = document.array_len(MODELS_ARRAY).unwrap_or(0);
    let insert_at = first.unwrap_or(remaining).min(remaining);
    let model_indent = document
        .insertion_indent(MODELS_ARRAY)
        .map_err(|_| recovery_metadata(&providers_file))?;
    for (offset, model) in model_values.iter().enumerate() {
        let rendered = model_text(model, &model_indent);
        document
            .insert_item_raw(MODELS_ARRAY, insert_at + offset, &rendered)
            .map_err(|_| recovery_metadata(&providers_file))?;
    }

    let resulting = strict_json(&providers_file, &document.source, false).map_err(|_| {
        providers_conflict(
            &providers_file,
            "Copilot CLI providers.json could not be updated safely; nothing was changed.",
        )
    })?;
    validate_document(&resulting).map_err(|reason| {
        providers_conflict(
            &providers_file,
            format!(
                "The updated Copilot CLI providers.json would be rejected ({reason}); nothing was changed."
            ),
        )
    })?;

    let providers_bytes = providers_snapshot
        .style
        .encode(&ensure_trailing_newline(&document.source));

    let (settings_snapshot, mut settings_document) = load_settings(context, &settings_file)?;
    if settings_document.member_names().is_none() {
        return Err(conflict(
            &settings_file,
            "Copilot CLI settings.json is not a JSON object; nothing was changed.",
        ));
    }
    let default_provider = protocol_for(primary).provider();
    let selection = format!("{default_provider}/{primary}");
    settings_document
        .set(&[MODEL_SETTING], &json!(selection))
        .map_err(|error| {
            conflict(
                &settings_file,
                "Copilot CLI settings.json could not be updated safely; nothing was changed.",
            )
            .at_line(error.line)
        })?;
    let settings_bytes = encode(&settings_document);

    let provider_names: Vec<&str> = needed.iter().map(|protocol| protocol.provider()).collect();
    let mut providers_managed = vec![managed(PROVIDERS_MARKER, &provider_names.join(","))];
    for protocol in &needed {
        let name = protocol.provider();
        // The provider belongs to Alloto only while the complete entry is
        // still exactly what Alloto wrote; a changed key, an added header or
        // any other edit, even at the same address, is the user's connection
        // now. The digest is one-way, so no key is stored in the record.
        let entry = provider_value(*protocol, wire);
        providers_managed.push(managed(
            &format!("{PROVIDER_FIELD_PREFIX}{name}"),
            &canonical_json(&entry),
        ));
        let group = models_for_provider(&model_values, name);
        providers_managed.push(managed(
            &format!("{MODELS_FIELD_PREFIX}{name}"),
            &canonical_json(&group),
        ));
    }
    let settings_managed = vec![managed(MODEL_SETTING, &selection)];

    Ok(Plan::default()
        .write_snapshot(
            providers_file,
            providers_bytes,
            true,
            &providers_snapshot,
            ManagedFormat::CopilotCli,
            providers_managed,
        )
        .write_snapshot(
            settings_file,
            settings_bytes,
            true,
            &settings_snapshot,
            ManagedFormat::CopilotCli,
            settings_managed,
        ))
}

fn recovery_metadata(path: &Path) -> Issue {
    providers_conflict(
        path,
        "Copilot CLI providers.json could not be updated safely; nothing was changed.",
    )
}

// ---------------------------------------------------------------------------
// Restoring
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaselineMember {
    Absent,
    Array,
    Null,
}

struct Ownership {
    order: Vec<String>,
    providers: BTreeMap<String, String>,
    models: BTreeMap<String, String>,
}

impl Ownership {
    fn parse(managed: &[ManagedField]) -> Result<Self, Issue> {
        let mut ownership = Self {
            order: Vec::new(),
            providers: BTreeMap::new(),
            models: BTreeMap::new(),
        };
        for field in managed {
            if field.path == PROVIDERS_MARKER {
                continue;
            }
            if let Some(name) = field.path.strip_prefix(PROVIDER_FIELD_PREFIX) {
                if !PROVIDER_NAMES.contains(&name)
                    || ownership
                        .providers
                        .insert(name.to_owned(), field.value_hash.clone())
                        .is_some()
                {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                }
                ownership.order.push(name.to_owned());
            } else if let Some(name) = field.path.strip_prefix(MODELS_FIELD_PREFIX) {
                if !PROVIDER_NAMES.contains(&name)
                    || ownership
                        .models
                        .insert(name.to_owned(), field.value_hash.clone())
                        .is_some()
                {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                }
            } else {
                return Err(Issue::code(ErrorCode::RecoveryRequired));
            }
        }
        if ownership.order.is_empty()
            || ownership
                .order
                .iter()
                .any(|name| !ownership.models.contains_key(name))
        {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        Ok(ownership)
    }
}

fn decode_providers_body(bytes: &[u8], message: &str) -> Result<(TextStyle, String), Issue> {
    let (style, _) = TextStyle::detect(bytes);
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = std::str::from_utf8(body).map_err(|_| Issue::new(ErrorCode::Conflict, message))?;
    Ok((style, text.to_owned()))
}

struct BaselineProviders {
    raw: Vec<u8>,
    text: String,
    doc: Option<JsonDoc>,
    value: Value,
    blank: bool,
}

fn parse_baseline_providers(baseline: Option<&[u8]>) -> Result<Option<BaselineProviders>, Issue> {
    let Some(raw) = baseline else {
        return Ok(None);
    };
    let body = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw);
    let text = std::str::from_utf8(body).map_err(|_| {
        Issue::new(
            ErrorCode::Conflict,
            "The recorded original Copilot CLI providers.json is not valid UTF-8; nothing was changed.",
        )
    })?;
    if text.trim().is_empty() {
        return Ok(Some(BaselineProviders {
            raw: raw.to_vec(),
            text: text.to_owned(),
            doc: None,
            value: json!({}),
            blank: true,
        }));
    }
    let value: Value = serde_json::from_str(text).map_err(|error| {
        Issue::new(
            ErrorCode::Conflict,
            "The recorded original Copilot CLI providers.json is not valid strict JSON; nothing was changed.",
        )
        .at_line(error.line())
    })?;
    validate_document(&value).map_err(|reason| {
        Issue::new(
            ErrorCode::Conflict,
            format!(
                "The recorded original Copilot CLI providers.json is not valid ({reason}); nothing was changed."
            ),
        )
    })?;
    let doc = JsonDoc::parse(text).map_err(|_| {
        Issue::new(
            ErrorCode::Conflict,
            "The recorded original Copilot CLI providers.json could not be read as strict JSON; nothing was changed.",
        )
    })?;
    Ok(Some(BaselineProviders {
        raw: raw.to_vec(),
        text: text.to_owned(),
        doc: Some(doc),
        value,
        blank: false,
    }))
}

impl BaselineProviders {
    fn member(&self, key: &str) -> BaselineMember {
        let Some(doc) = &self.doc else {
            return BaselineMember::Absent;
        };
        let Some(member) = doc.root_member(key) else {
            return BaselineMember::Absent;
        };
        match &member.value.kind {
            NodeKind::Array(_) => BaselineMember::Array,
            NodeKind::Other if self.text[member.value.start..member.value.end].trim() == "null" => {
                BaselineMember::Null
            }
            _ => BaselineMember::Absent,
        }
    }

    fn provider_raw(&self, name: &str) -> Option<&str> {
        let doc = self.doc.as_ref()?;
        let items = doc.array_items(PROVIDERS_ARRAY)?;
        let item = items
            .iter()
            .find(|item| object_string(item, "name") == Some(name))?;
        Some(&self.text[item.start..item.end])
    }

    fn model_raws(&self, name: &str) -> Vec<&str> {
        let Some(doc) = self.doc.as_ref() else {
            return Vec::new();
        };
        let Some(items) = doc.array_items(MODELS_ARRAY) else {
            return Vec::new();
        };
        items
            .iter()
            .filter(|item| object_string(item, "provider") == Some(name))
            .map(|item| &self.text[item.start..item.end])
            .collect()
    }
}

fn restore_providers(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let ownership = Ownership::parse(managed)?;
    let (style, text) = decode_providers_body(
        current,
        "Copilot CLI providers.json is no longer valid UTF-8; nothing was changed.",
    )?;
    if text.trim().is_empty() {
        // A file Alloto created that now holds nothing goes away entirely; a
        // pre-existing file the user emptied keeps the user's exact bytes.
        if baseline.is_none() {
            return Ok(None);
        }
        return Ok(Some(current.to_vec()));
    }
    let current_value: Value = serde_json::from_str(&text).map_err(|error| {
        Issue::new(
            ErrorCode::Conflict,
            "Copilot CLI providers.json is no longer valid strict JSON; nothing was changed.",
        )
        .at_line(error.line())
    })?;
    validate_document(&current_value).map_err(|reason| provider_reason(&reason, true))?;
    let mut document = JsonDoc::parse(&text).map_err(|_| {
        Issue::new(
            ErrorCode::Conflict,
            "Copilot CLI providers.json could not be read as strict JSON; nothing was changed.",
        )
    })?;
    let baseline = parse_baseline_providers(baseline)?;

    let current_providers = current_value
        .get(PROVIDERS_ARRAY)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let current_models = current_value
        .get(MODELS_ARRAY)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut actions: Vec<(String, bool, bool)> = Vec::new();
    for name in &ownership.order {
        let expected_base = ownership
            .providers
            .get(name)
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
        let expected_models = ownership
            .models
            .get(name)
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
        let provider = current_providers
            .iter()
            .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name.as_str()));
        let provider_ours = provider
            .is_some_and(|entry| &managed_value_hash(&canonical_json(entry)) == expected_base);
        let group = models_for_provider(current_models, name);
        let models_ours = &managed_value_hash(&canonical_json(&group)) == expected_models;
        // A provider is removed or restored only together with every model
        // Alloto wrote for it, and only while the complete entry still
        // matches what Alloto wrote. If the user edited the key, added
        // headers or changed any other field, the provider stays as theirs;
        // untouched Alloto models under it are still taken back out. If the
        // user edited or added a model under that provider, the provider
        // stays so that model keeps a valid owner. A provider the user
        // removed is left removed instead of restoring models without it.
        let restore_provider = provider_ours && models_ours;
        if provider.is_some() && models_ours {
            actions.push((name.clone(), restore_provider, true));
        }
    }

    for (name, restore_provider, restore_models) in actions {
        if restore_provider {
            let raw = baseline
                .as_ref()
                .and_then(|baseline| baseline.provider_raw(&name))
                .map(str::to_owned);
            match raw {
                Some(raw) => {
                    let index = document
                        .find_object_item(PROVIDERS_ARRAY, "name", &name)
                        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
                    document
                        .replace_item_raw(PROVIDERS_ARRAY, index, &raw)
                        .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
                }
                None => {
                    let Some(index) = document.find_object_item(PROVIDERS_ARRAY, "name", &name)
                    else {
                        continue;
                    };
                    document
                        .remove_item_at(PROVIDERS_ARRAY, index)
                        .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
                    let baseline_member = baseline
                        .as_ref()
                        .map_or(BaselineMember::Absent, |baseline| {
                            baseline.member(PROVIDERS_ARRAY)
                        });
                    document
                        .cleanup_empty_array(PROVIDERS_ARRAY, baseline_member)
                        .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
                }
            }
        }

        if restore_models {
            let raws: Vec<String> = baseline
                .as_ref()
                .map(|baseline| {
                    baseline
                        .model_raws(&name)
                        .into_iter()
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let first = document
                .remove_models_for(&name)
                .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
            if raws.is_empty() {
                let baseline_member = baseline
                    .as_ref()
                    .map_or(BaselineMember::Absent, |baseline| {
                        baseline.member(MODELS_ARRAY)
                    });
                document
                    .cleanup_empty_array(MODELS_ARRAY, baseline_member)
                    .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
            } else {
                if document.top_array(MODELS_ARRAY).is_none() {
                    document
                        .ensure_top_array(MODELS_ARRAY)
                        .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
                }
                let remaining = document
                    .array_len(MODELS_ARRAY)
                    .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
                let start = first.unwrap_or(remaining).min(remaining);
                for (offset, raw) in raws.iter().enumerate() {
                    document
                        .insert_item_raw(MODELS_ARRAY, start + offset, raw)
                        .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
                }
            }
        }
    }

    let result_value: Value = serde_json::from_str(&document.source)
        .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    validate_document(&result_value).map_err(|reason| provider_reason(&reason, true))?;

    match baseline {
        Some(baseline) => {
            if baseline.blank {
                if document.root_is_empty_object() {
                    return Ok(Some(baseline.raw));
                }
            } else if result_value == baseline.value {
                return Ok(Some(baseline.raw));
            }
            let body = ensure_trailing_newline(&document.source);
            Ok(Some(style.encode(&body)))
        }
        None => {
            if document.root_is_empty_object() || only_empty_model_arrays(&result_value) {
                return Ok(None);
            }
            let body = ensure_trailing_newline(&document.source);
            Ok(Some(style.encode(&body)))
        }
    }
}

struct BaselineSettings {
    raw: Vec<u8>,
    before: Option<Doc>,
    empty_object: bool,
}

fn parse_baseline_settings(baseline: Option<&[u8]>) -> Result<Option<BaselineSettings>, Issue> {
    let Some(raw) = baseline else {
        return Ok(None);
    };
    let text = std::str::from_utf8(raw).map_err(|_| {
        Issue::new(
            ErrorCode::Conflict,
            "The recorded original Copilot CLI settings.json is not valid UTF-8; nothing was changed.",
        )
    })?;
    let without_bom = text.strip_prefix('\u{feff}').unwrap_or(text);
    if without_bom.trim().is_empty() {
        return Ok(Some(BaselineSettings {
            raw: raw.to_vec(),
            before: None,
            empty_object: true,
        }));
    }
    let before = Doc::parse(text).map_err(|error| {
        Issue::new(
            ErrorCode::Conflict,
            "The recorded original Copilot CLI settings.json is not valid JSON; nothing was changed.",
        )
        .at_line(error.line)
    })?;
    if before.member_names().is_none() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "The recorded original Copilot CLI settings.json is not a JSON object; nothing was changed.",
        ));
    }
    let empty_object = before
        .member_names()
        .is_some_and(|mut names| names.next().is_none());
    Ok(Some(BaselineSettings {
        raw: raw.to_vec(),
        before: Some(before),
        empty_object,
    }))
}

/// A `model` value of the form `<provider>/<model>` points at Alloto when its
/// provider part is one of Alloto's provider names. Once it points elsewhere
/// it is the user's default and stays untouched.
/// True when a registry object contains nothing but absent or empty provider
/// and model arrays, so no user content remains in a file Alloto created.
fn only_empty_model_arrays(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.iter().all(|(key, entry)| {
        matches!(key.as_str(), PROVIDERS_ARRAY | MODELS_ARRAY)
            && match entry {
                Value::Null => true,
                Value::Array(items) => items.is_empty(),
                _ => false,
            }
    })
}

fn selection_is_alloto(selection: &str) -> bool {
    selection
        .split_once('/')
        .is_some_and(|(provider, _)| PROVIDER_NAMES.contains(&provider))
}

fn has_jsonc_comment(source: &str) -> bool {
    let mut characters = source.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some(character) = characters.next() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match character {
            '"' => in_string = true,
            '/' => {
                if matches!(characters.peek(), Some('/') | Some('*')) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn same_ignoring_trailing_newline(left: &str, right: &str) -> bool {
    fn strip(text: &str) -> &str {
        text.strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text)
    }
    left == right || strip(left) == strip(right)
}

fn restore_settings(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    if managed.iter().any(|field| field.path != MODEL_SETTING) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let text = std::str::from_utf8(current).map_err(|_| {
        Issue::new(
            ErrorCode::Conflict,
            "Copilot CLI settings.json is no longer valid UTF-8; nothing was changed.",
        )
    })?;
    let without_bom = text.strip_prefix('\u{feff}').unwrap_or(text);
    if without_bom.trim().is_empty() {
        if baseline.is_none() {
            return Ok(None);
        }
        return Ok(Some(current.to_vec()));
    }
    let mut document = Doc::parse(text).map_err(|error| {
        Issue::new(
            ErrorCode::Conflict,
            "Copilot CLI settings.json is no longer valid JSON; nothing was changed.",
        )
        .at_line(error.line)
    })?;
    if document.member_names().is_none() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "Copilot CLI settings.json is no longer a JSON object; nothing was changed.",
        ));
    }
    let baseline = parse_baseline_settings(baseline)?;
    let current_model = document.get_str(&[MODEL_SETTING]).map(str::to_owned);
    let on_alloto = current_model.as_deref().is_some_and(selection_is_alloto);

    let empty = document
        .member_names()
        .is_some_and(|mut names| names.next().is_none());
    let commented = has_jsonc_comment(document.source());
    if !on_alloto {
        // The user chose another default or removed the setting. Keep it.
        if baseline.is_none() && empty && !commented {
            return Ok(None);
        }
        return Ok(Some(current.to_vec()));
    }

    document
        .put_back(
            &[MODEL_SETTING],
            baseline.as_ref().and_then(|b| b.before.as_ref()),
        )
        .map_err(|error| {
            Issue::new(
                ErrorCode::Conflict,
                "Copilot CLI settings.json could not be restored safely; nothing was changed.",
            )
            .at_line(error.line)
        })?;
    let empty = document
        .member_names()
        .is_some_and(|mut names| names.next().is_none());

    match baseline {
        Some(baseline) => {
            if empty && baseline.empty_object && !has_jsonc_comment(document.source()) {
                return Ok(Some(baseline.raw));
            }
            let baseline_text = std::str::from_utf8(&baseline.raw).ok();
            if baseline_text
                .is_some_and(|text| same_ignoring_trailing_newline(document.source(), text))
            {
                return Ok(Some(baseline.raw));
            }
            Ok(Some(encode(&document)))
        }
        None => {
            if empty && !has_jsonc_comment(document.source()) {
                return Ok(None);
            }
            Ok(Some(encode(&document)))
        }
    }
}

/// Take Alloto's providers and models out of `providers.json` and the default
/// out of `settings.json`. Later user edits stay: a provider whose complete
/// entry the user changed in any way (including its key or headers at the
/// same address), a model or model list the user changed, or a default model
/// on another provider. `None` means the file goes away altogether.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let first = managed
        .first()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    if first.path == PROVIDERS_MARKER {
        restore_providers(current, baseline, managed)
    } else if first.path == MODEL_SETTING {
        restore_settings(current, baseline, managed)
    } else {
        Err(Issue::code(ErrorCode::RecoveryRequired))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const CLIENT: &str = "copilot-cli";

    fn home_bytes(files: &[(&str, Vec<u8>)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(CLIENT, &home, &temp.path().join("state"), Platform::MacOs);
        for (name, bytes) in files {
            let path = folder(&context).join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        (temp, context)
    }

    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let bytes: Vec<(&str, Vec<u8>)> = files
            .iter()
            .map(|(name, text)| (*name, text.as_bytes().to_vec()))
            .collect();
        home_bytes(&bytes)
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

    fn plan_with(context: &TargetContext, key: &str, models: &[Model]) -> Result<Plan, Issue> {
        let key = ApiKey::parse(key).unwrap();
        let endpoint = Endpoint::production();
        plan(
            &ReadContext::native(context),
            &Wire {
                key: &key,
                endpoint: &endpoint,
                models,
                menu: None,
            },
        )
    }

    fn plan_for(context: &TargetContext) -> Result<Plan, Issue> {
        plan_with(context, KEY, &sample_models())
    }

    fn text_of(plan: &Plan, index: usize) -> &str {
        std::str::from_utf8(&plan.writes[index].bytes).unwrap()
    }

    fn managed_of(plan: &Plan, index: usize) -> Vec<ManagedField> {
        plan.writes[index].managed.clone()
    }

    fn parse(text: &str) -> Value {
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        serde_json::from_str(body).unwrap()
    }

    fn undo(
        current: &[u8],
        baseline: Option<&[u8]>,
        managed: &[ManagedField],
    ) -> Result<Option<Vec<u8>>, Issue> {
        restore(current, baseline, managed)
    }

    fn undo_text(
        current: &str,
        baseline: Option<&str>,
        managed: &[ManagedField],
    ) -> Option<String> {
        undo(current.as_bytes(), baseline.map(str::as_bytes), managed)
            .unwrap()
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    fn undo_ok(current: &str, baseline: Option<&str>, managed: &[ManagedField]) -> Option<String> {
        undo_text(current, baseline, managed)
    }

    fn apply(plan: &Plan) {
        for write in &plan.writes {
            std::fs::create_dir_all(write.path.parent().unwrap()).unwrap();
            std::fs::write(&write.path, &write.bytes).unwrap();
        }
    }

    #[test]
    fn plan_writes_protocol_providers_models_and_default() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(plan.writes[0].path, folder(&context).join("providers.json"));
        assert_eq!(plan.writes[1].path, folder(&context).join("settings.json"));
        for write in &plan.writes {
            assert!(write.private, "credentials live in providers.json");
            assert_eq!(write.format, ManagedFormat::CopilotCli);
            assert_eq!(write.expected, None);
        }
        assert_eq!(
            plan.writes[0]
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                "providers",
                "provider.alloto",
                "models.alloto",
                "provider.alloto-gpt",
                "models.alloto-gpt",
                "provider.alloto-claude",
                "models.alloto-claude",
            ]
        );
        assert_eq!(
            plan.writes[1]
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["model"]
        );

        let providers = parse(text_of(&plan, 0));
        let entries = providers["providers"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].as_object().unwrap().len(), 4);
        assert_eq!(
            entries[0],
            json!({
                "name": "alloto",
                "type": "openai",
                "baseUrl": "https://api.alloto.ai/v1",
                "apiKey": KEY,
            })
        );
        assert_eq!(entries[1].as_object().unwrap().len(), 5);
        assert_eq!(
            entries[1],
            json!({
                "name": "alloto-gpt",
                "type": "openai",
                "baseUrl": "https://api.alloto.ai/v1",
                "apiKey": KEY,
                "wireApi": "responses",
            })
        );
        assert_eq!(entries[2].as_object().unwrap().len(), 4);
        assert_eq!(
            entries[2],
            json!({
                "name": "alloto-claude",
                "type": "anthropic",
                "baseUrl": "https://api.alloto.ai",
                "apiKey": KEY,
            })
        );

        let models = providers["models"].as_array().unwrap();
        assert_eq!(models.len(), 3);
        for entry in models {
            assert_eq!(entry.as_object().unwrap().len(), 5);
            assert_eq!(entry["maxPromptTokens"], 200_000);
            assert_eq!(entry["maxOutputTokens"], 32_000);
        }
        assert_eq!(models[0]["id"], "deepseek-sample");
        assert_eq!(models[0]["provider"], "alloto");
        assert_eq!(models[0]["name"], "DeepSeek Sample");
        assert_eq!(models[1]["id"], "claude-sample");
        assert_eq!(models[1]["provider"], "alloto-claude");
        assert_eq!(models[1]["name"], "Claude Sample");
        assert_eq!(models[2]["id"], "gpt-sample");
        assert_eq!(models[2]["provider"], "alloto-gpt");
        assert_eq!(models[2]["name"], "gpt-sample");

        let settings = text_of(&plan, 1);
        assert_eq!(
            parse(settings),
            json!({ "model": "alloto/deepseek-sample" })
        );
        assert!(!settings.contains(KEY));
        assert!(!folder(&context).join("providers.json").exists());
        assert!(!folder(&context).join("settings.json").exists());

        // Generated entries follow the documented field order.
        let providers = text_of(&plan, 0);
        let positions = [
            providers.find("\"name\": \"alloto\"").unwrap(),
            providers.find("\"type\": \"openai\"").unwrap(),
            providers
                .find("\"baseUrl\": \"https://api.alloto.ai/v1\"")
                .unwrap(),
            providers.find(&format!("\"apiKey\": \"{KEY}\"")).unwrap(),
            providers.find("\"wireApi\": \"responses\"").unwrap(),
        ];
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
        let model = &providers[providers.find("\"id\": \"deepseek-sample\"").unwrap()..];
        let model_field_positions = [
            model.find("\"id\"").unwrap(),
            model.find("\"provider\"").unwrap(),
            model.find("\"name\"").unwrap(),
            model.find("\"maxPromptTokens\"").unwrap(),
            model.find("\"maxOutputTokens\"").unwrap(),
        ];
        assert!(
            model_field_positions
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
    }

    #[test]
    fn all_three_protocol_providers_are_written_and_the_primary_picks_the_default() {
        let expected = [
            ("alloto", "openai", "https://api.alloto.ai/v1", None),
            (
                "alloto-gpt",
                "openai",
                "https://api.alloto.ai/v1",
                Some("responses"),
            ),
            ("alloto-claude", "anthropic", "https://api.alloto.ai", None),
        ];
        for (id, expected_provider, selection) in [
            ("claude-only", "alloto-claude", "alloto-claude/claude-only"),
            ("gpt-only", "alloto-gpt", "alloto-gpt/gpt-only"),
            ("other-only", "alloto", "alloto/other-only"),
        ] {
            let (_temp, context) = home(&[]);
            let models = [Model {
                id: id.to_owned(),
                name: None,
            }];
            let plan = plan_with(&context, KEY, &models).unwrap();
            let providers = parse(text_of(&plan, 0));
            let entries = providers["providers"].as_array().unwrap();
            assert_eq!(entries.len(), 3, "{id}");
            for (entry, (name, kind, base, wire_api)) in entries.iter().zip(expected) {
                assert_eq!(entry["name"], name);
                assert_eq!(entry["type"], kind);
                assert_eq!(entry["baseUrl"], base);
                assert_eq!(entry.get("wireApi").and_then(Value::as_str), wire_api);
            }
            let model_entries = providers["models"].as_array().unwrap();
            assert_eq!(model_entries.len(), 1);
            assert_eq!(model_entries[0]["provider"], expected_provider);
            assert_eq!(parse(text_of(&plan, 1))["model"], selection);
        }
    }

    #[test]
    fn the_plan_keeps_other_providers_models_and_settings_source() {
        let before_providers = "{\n    \"providers\": [\n        { \"name\": \"mine\",   \"type\": \"openai\", \"baseUrl\": \"https://mine.example.invalid/v1\", \"apiKey\": \"SYNTHETIC-NOT-A-KEY\" }\n    ],\n    \"models\": [\n        { \"id\": \"mine-model\", \"provider\": \"mine\", \"name\": \"Mine\" }\n    ]\n}\n";
        let before_settings = "{\n  // keep this comment\n  \"theme\": \"dark\",\n  \"model\": \"mine/mine-model\",\n  \"editor\": { \"tabSize\": 4 }\n}\n";
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let providers = text_of(&plan, 0);
        assert!(providers.contains(
            "{ \"name\": \"mine\",   \"type\": \"openai\", \"baseUrl\": \"https://mine.example.invalid/v1\", \"apiKey\": \"SYNTHETIC-NOT-A-KEY\" }"
        ));
        assert!(
            providers
                .contains("{ \"id\": \"mine-model\", \"provider\": \"mine\", \"name\": \"Mine\" }")
        );
        let value = parse(providers);
        assert_eq!(value["providers"].as_array().unwrap().len(), 4);
        assert_eq!(value["models"].as_array().unwrap().len(), 4);
        assert_eq!(value["providers"][0]["name"], "mine");
        assert_eq!(value["models"][0]["id"], "mine-model");
        assert_eq!(value["models"][1]["id"], "deepseek-sample");

        let settings = text_of(&plan, 1);
        assert!(settings.contains("// keep this comment"));
        assert!(settings.contains("\"theme\": \"dark\""));
        assert!(settings.contains("\"tabSize\": 4"));
        assert!(settings.contains("\"model\": \"alloto/deepseek-sample\""));

        assert_eq!(
            undo_ok(providers, Some(before_providers), &managed_of(&plan, 0)).unwrap(),
            before_providers
        );
        assert_eq!(
            undo_ok(settings, Some(before_settings), &managed_of(&plan, 1)).unwrap(),
            before_settings
        );
    }

    #[test]
    fn a_preexisting_alloto_entry_comes_back_word_for_word_with_bom_and_crlf() {
        let before_providers = "\u{feff}{\r\n  \"providers\": [\r\n    {\r\n      \"name\": \"alloto\",\r\n      \"type\": \"openai\",\r\n      \"baseUrl\": \"https://old.example.invalid/v1\",\r\n      \"apiKey\": \"SYNTHETIC-NOT-A-KEY\"\r\n    },\r\n    { \"name\": \"mine\", \"type\": \"openai\", \"baseUrl\": \"https://mine.example.invalid/v1\" }\r\n  ],\r\n  \"models\": [\r\n    { \"id\": \"old\", \"provider\": \"alloto\" },\r\n    { \"id\": \"mine-model\", \"provider\": \"mine\" }\r\n  ]\r\n}\r\n";
        let before_settings = "\u{feff}{\r\n  // keep me\r\n  \"theme\": \"dark\",\r\n  \"model\": \"alloto/old\"\r\n}\r\n";
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let providers = text_of(&plan, 0);
        assert!(providers.starts_with('\u{feff}'));
        assert!(!providers.replace("\r\n", "").contains('\n'));
        assert!(!providers.contains("https://old.example.invalid/v1"));
        let value = parse(providers);
        let alloto: Vec<&Value> = value["providers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["name"] == "alloto")
            .collect();
        assert_eq!(alloto.len(), 1, "replaced in place, not duplicated");
        assert_eq!(alloto[0]["baseUrl"], "https://api.alloto.ai/v1");
        assert_eq!(value["providers"][0]["name"], "alloto");
        assert_eq!(value["providers"][1]["name"], "mine");
        assert!(
            !value["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "old" && entry["provider"] == "alloto")
        );
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "mine-model")
        );

        let settings = text_of(&plan, 1);
        assert!(settings.starts_with('\u{feff}'));
        assert!(!settings.replace("\r\n", "").contains('\n'));
        assert!(settings.contains("// keep me"));
        assert!(settings.contains("\"model\": \"alloto/deepseek-sample\""));

        assert_eq!(
            undo_ok(providers, Some(before_providers), &managed_of(&plan, 0)).unwrap(),
            before_providers
        );
        assert_eq!(
            undo_ok(settings, Some(before_settings), &managed_of(&plan, 1)).unwrap(),
            before_settings
        );
    }

    #[test]
    fn missing_empty_whitespace_and_empty_object_baselines_round_trip() {
        // Missing files: Alloto creates them and undo deletes them.
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(
            undo_ok(text_of(&plan, 0), None, &managed_of(&plan, 0)),
            None
        );
        assert_eq!(
            undo_ok(text_of(&plan, 1), None, &managed_of(&plan, 1)),
            None
        );

        for baseline in ["", " \r\n", "{}", "{\n}\n", "\u{feff}{\r\n}\r\n"] {
            let (_temp, context) =
                home(&[("providers.json", baseline), ("settings.json", baseline)]);
            let plan = plan_for(&context).unwrap();
            for index in [0, 1] {
                let restored = undo(
                    &plan.writes[index].bytes,
                    Some(baseline.as_bytes()),
                    &plan.writes[index].managed,
                )
                .unwrap();
                assert_eq!(
                    restored.as_deref(),
                    Some(baseline.as_bytes()),
                    "baseline {baseline:?} file {index}"
                );
            }
        }
    }

    #[test]
    fn compact_single_line_files_stay_valid_and_round_trip() {
        let providers_before = "{\"providers\":[{\"name\":\"mine\",\"type\":\"openai\",\"baseUrl\":\"https://mine.example.invalid/v1\"}],\"models\":[{\"id\":\"m\",\"provider\":\"mine\"}]}";
        let settings_before = "{\"theme\":\"dark\",\"model\":\"mine/m\"}";
        let (_temp, context) = home(&[
            ("providers.json", providers_before),
            ("settings.json", settings_before),
        ]);
        let plan = plan_for(&context).unwrap();
        let providers = text_of(&plan, 0);
        let value = parse(providers);
        validate_document(&value).unwrap();
        assert_eq!(value["providers"].as_array().unwrap().len(), 4);
        assert_eq!(value["models"].as_array().unwrap().len(), 4);
        let settings = text_of(&plan, 1);
        assert_eq!(parse(settings)["theme"], "dark");
        assert_eq!(parse(settings)["model"], "alloto/deepseek-sample");
        assert_eq!(
            undo_ok(providers, Some(providers_before), &managed_of(&plan, 0)).unwrap(),
            providers_before
        );
        assert_eq!(
            undo_ok(settings, Some(settings_before), &managed_of(&plan, 1)).unwrap(),
            settings_before
        );
    }

    #[test]
    fn null_arrays_are_empty_and_restore_exactly() {
        let baseline = "{\n  \"providers\": null,\n  \"models\": null\n}\n";
        let (_temp, context) = home(&[("providers.json", baseline)]);
        let plan = plan_for(&context).unwrap();
        let providers = text_of(&plan, 0);
        let value = parse(providers);
        assert_eq!(value["providers"].as_array().unwrap().len(), 3);
        assert_eq!(value["models"].as_array().unwrap().len(), 3);
        assert_eq!(
            undo_ok(providers, Some(baseline), &managed_of(&plan, 0)).unwrap(),
            baseline
        );

        let empty_arrays = "{\n  \"providers\": [],\n  \"models\": []\n}\n";
        let (_temp, context) = home(&[("providers.json", empty_arrays)]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(
            undo_ok(text_of(&plan, 0), Some(empty_arrays), &managed_of(&plan, 0)).unwrap(),
            empty_arrays
        );
    }

    #[test]
    fn providers_reject_non_json_syntax_while_settings_accepts_jsonc_comments() {
        for bad in [
            "{\n  // a comment invalidates strict JSON\n  \"providers\": []\n}\n",
            "{\n  \"providers\": [],\n}\n",
            "{ 'providers': [] }\n",
            "{ providers: [] }\n",
            "{ broken\n",
        ] {
            let good_settings = "{\n  // comment in settings is fine\n  \"theme\": \"dark\"\n}\n";
            let (_temp, context) =
                home(&[("providers.json", bad), ("settings.json", good_settings)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{bad}");
            assert!(error.path.unwrap().ends_with("providers.json"), "{bad}");
            assert_eq!(
                std::fs::read_to_string(folder(&context).join("providers.json")).unwrap(),
                bad
            );
            assert_eq!(
                std::fs::read_to_string(folder(&context).join("settings.json")).unwrap(),
                good_settings
            );
        }

        let good_settings = "{\n  // comment in settings is fine\n  \"theme\": \"dark\",\n  \"model\": \"mine/old\"\n}\n";
        let (_temp, context) = home(&[("settings.json", good_settings)]);
        let plan = plan_for(&context).unwrap();
        let settings = text_of(&plan, 1);
        assert!(settings.contains("// comment in settings is fine"));
        assert!(settings.contains("\"theme\": \"dark\""));
        assert!(settings.contains("\"model\": \"alloto/deepseek-sample\""));
        assert_eq!(
            undo_ok(settings, Some(good_settings), &managed_of(&plan, 1)).unwrap(),
            good_settings
        );

        let (_temp, context) = home(&[("settings.json", "{ broken\n")]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.path.unwrap().ends_with("settings.json"));
        assert!(!folder(&context).join("providers.json").exists());
    }

    #[test]
    fn user_configurations_that_copilot_would_reject_are_conflicts_without_changes() {
        let bad_documents = [
            "[]\n",
            "{\n  \"providers\": {}\n}\n",
            "{\n  \"models\": \"x\"\n}\n",
            "{\n  \"providers\": [1]\n}\n",
            "{\n  \"providers\": [{ \"baseUrl\": \"https://x.example.invalid/v1\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"a/b\", \"baseUrl\": \"https://x.example.invalid/v1\" }]\n}\n",
            "{\n  \"providers\": [\n    { \"name\": \"same\", \"baseUrl\": \"https://a.example.invalid/v1\" },\n    { \"name\": \"same\", \"baseUrl\": \"https://b.example.invalid/v1\" }\n  ]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"  \" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\", \"type\": \"gemini\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\", \"wireApi\": \"chat\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\", \"transport\": \"websockets\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\", \"type\": \"anthropic\", \"wireApi\": \"responses\", \"transport\": \"websockets\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\", \"apiKey\": 1 }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\", \"headers\": { \"X\": 1 } }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [1]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"provider\": \"p\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"  \", \"provider\": \"p\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"missing\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"p\" }, { \"id\": \"m\", \"provider\": \"p\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"p\", \"maxPromptTokens\": 128000.5 }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"p\", \"maxPromptTokens\": -1 }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"p\", \"maxOutputTokens\": \"32000\" }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"p\", \"maxOutputTokens\": 4294967296 }]\n}\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"p\", \"capabilities\": [] }]\n}\n",
        ];
        for bad in bad_documents {
            let (_temp, context) = home(&[("providers.json", bad)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{bad}");
            assert!(
                error.path.unwrap_or_default().ends_with("providers.json"),
                "{bad}"
            );
            assert_eq!(
                std::fs::read_to_string(folder(&context).join("providers.json")).unwrap(),
                bad
            );
            assert!(!folder(&context).join("settings.json").exists(), "{bad}");
        }

        let (_temp, context) = home_bytes(&[("providers.json", vec![0xff, 0xfe])]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            std::fs::read(folder(&context).join("providers.json")).unwrap(),
            vec![0xff, 0xfe]
        );

        // Valid user provider fields Copilot accepts, including newer ones.
        let valid = "{\n  \"providers\": [\n    {\n      \"name\": \"local\",\n      \"type\": \"local_model\",\n      \"baseUrl\": \"/models/x.gguf\",\n      \"localModel\": { \"ctxSize\": 4096 }\n    },\n    {\n      \"name\": \"remote\",\n      \"type\": \"openai\",\n      \"baseUrl\": \"https://remote.example.invalid/v1\",\n      \"transport\": \"websockets\",\n      \"wireApi\": \"responses\",\n      \"apiKeyCommand\": \"printenv KEY\",\n      \"headers\": { \"X-Test\": \"yes\" }\n    }\n  ],\n  \"models\": [\n    { \"id\": \"local-model\", \"provider\": \"local\" },\n    { \"id\": \"remote-model\", \"provider\": \"remote\", \"maxPromptTokens\": 0, \"capabilities\": {} }\n  ]\n}\n";
        let (_temp, context) = home(&[("providers.json", valid)]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(
            undo_ok(text_of(&plan, 0), Some(valid), &managed_of(&plan, 0)).unwrap(),
            valid
        );
    }

    #[test]
    fn catalog_problems_are_conflicts_and_special_characters_stay_valid_json() {
        let (_temp, context) = home(&[]);
        let error = plan_with(&context, KEY, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::NoModels);

        let duplicate = [
            Model {
                id: "same".to_owned(),
                name: None,
            },
            Model {
                id: "same".to_owned(),
                name: None,
            },
        ];
        let error = plan_with(&context, KEY, &duplicate).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let key = "SYNTHETIC-NOT-A-KEY.with+symbols_123";
        let models = [
            Model {
                id: "model-\"quoted\"\\slash".to_owned(),
                name: Some("Name \"quoted\" \\ ü".to_owned()),
            },
            Model {
                id: "   ".to_owned(),
                name: None,
            },
        ];
        let error = plan_with(&context, key, &models).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let models = [Model {
            id: "model-\"quoted\"\\slash".to_owned(),
            name: Some("Name \"quoted\" \\ ü".to_owned()),
        }];
        let plan = plan_with(&context, key, &models).unwrap();
        let value = parse(text_of(&plan, 0));
        assert_eq!(value["providers"][0]["apiKey"], key);
        assert_eq!(value["models"][0]["id"], models[0].id);
        assert_eq!(
            value["models"][0]["name"],
            models[0].name.as_deref().unwrap()
        );
        assert!(!text_of(&plan, 1).contains(key));
    }

    #[test]
    fn undo_keeps_user_additions_and_edited_entries_while_staying_valid() {
        let before_providers = "{\n  \"providers\": [\n    { \"name\": \"mine\", \"type\": \"openai\", \"baseUrl\": \"https://mine.example.invalid/v1\" }\n  ],\n  \"models\": [\n    { \"id\": \"mine-model\", \"provider\": \"mine\" }\n  ]\n}\n";
        let before_settings = "{\n  \"theme\": \"dark\",\n  \"model\": \"mine/mine-model\"\n}\n";

        // The user adds a provider, its model and a setting after replacing.
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let providers = text_of(&plan, 0);
        let edited_providers = providers
            .replacen(
                "\"providers\": [",
                "\"providers\": [\n    { \"name\": \"later\", \"type\": \"openai\", \"baseUrl\": \"https://later.example.invalid/v1\" },",
                1,
            )
            .replacen(
                "\"models\": [",
                "\"models\": [\n    { \"id\": \"later-model\", \"provider\": \"later\" },",
                1,
            );
        let settings = text_of(&plan, 1);
        let edited_settings = settings.replacen(
            "\"theme\": \"dark\",",
            "\"theme\": \"dark\",\n  \"editor\": { \"tabSize\": 8 },",
            1,
        );
        let left_providers = undo_ok(
            &edited_providers,
            Some(before_providers),
            &managed_of(&plan, 0),
        )
        .unwrap();
        let value = parse(&left_providers);
        assert!(
            value["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == "later")
        );
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "later-model" && entry["provider"] == "later")
        );
        assert!(!value["providers"].as_array().unwrap().iter().any(|entry| {
            entry["name"]
                .as_str()
                .is_some_and(|name| name.starts_with("alloto"))
        }));
        assert!(value["models"].as_array().unwrap().iter().all(|entry| {
            !entry["provider"]
                .as_str()
                .is_some_and(|name| name.starts_with("alloto"))
        }));
        let left_settings = undo_ok(
            &edited_settings,
            Some(before_settings),
            &managed_of(&plan, 1),
        )
        .unwrap();
        assert!(left_settings.contains("\"tabSize\": 8"));
        assert!(left_settings.contains("\"model\": \"mine/mine-model\""));

        // The user points both OpenAI providers elsewhere. Those entries and
        // their models stay; Alloto's untouched Claude provider goes away.
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let edited = text_of(&plan, 0).replace(
            "https://api.alloto.ai/v1",
            "https://elsewhere.example.invalid/v1",
        );
        let left = undo_ok(&edited, Some(before_providers), &managed_of(&plan, 0)).unwrap();
        let value = parse(&left);
        let names: Vec<&str> = value["providers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["name"].as_str())
            .collect();
        assert!(names.contains(&"mine"));
        assert!(names.contains(&"alloto"));
        assert!(names.contains(&"alloto-gpt"));
        assert!(!names.contains(&"alloto-claude"));
        assert!(left.contains("https://elsewhere.example.invalid/v1"));
        assert!(left.contains("https://mine.example.invalid/v1"));
        validate_document(&value).unwrap();

        // The user edits one of Alloto's model entries. That provider and its
        // models stay so the edited entry never dangles.
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let edited = text_of(&plan, 0).replacen(
            "\"maxPromptTokens\": 200000",
            "\"maxPromptTokens\": 1000",
            1,
        );
        let left = undo_ok(&edited, Some(before_providers), &managed_of(&plan, 0)).unwrap();
        assert!(left.contains("\"maxPromptTokens\": 1000"));
        let value = parse(&left);
        assert!(
            value["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == "alloto")
        );
        assert!(
            !value["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == "alloto-gpt")
        );
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "deepseek-sample" && entry["provider"] == "alloto")
        );
        validate_document(&value).unwrap();
        let left_settings = undo_ok(
            text_of(&plan, 1),
            Some(before_settings),
            &managed_of(&plan, 1),
        )
        .unwrap();
        assert!(left_settings.contains("\"model\": \"mine/mine-model\""));

        // The user adds a model under Alloto's provider. The provider and all
        // its models stay valid; the other protocol groups still go away.
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let edited = text_of(&plan, 0).replacen(
            "\"models\": [",
            "\"models\": [\n    { \"id\": \"custom\", \"provider\": \"alloto\" },",
            1,
        );
        let left = undo_ok(&edited, Some(before_providers), &managed_of(&plan, 0)).unwrap();
        let value = parse(&left);
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "custom" && entry["provider"] == "alloto")
        );
        assert!(
            value["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == "alloto")
        );
        validate_document(&value).unwrap();

        // The user changes only Alloto's first provider address. The edited
        // provider stays; Alloto's models under it are restored away.
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let edited = text_of(&plan, 0).replacen(
            "https://api.alloto.ai/v1",
            "https://elsewhere.example.invalid/v1",
            1,
        );
        let left = undo_ok(&edited, Some(before_providers), &managed_of(&plan, 0)).unwrap();
        assert!(left.contains("https://elsewhere.example.invalid/v1"));
        let value = parse(&left);
        assert!(
            value["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == "alloto")
        );
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["provider"] != "alloto")
        );
        validate_document(&value).unwrap();

        // Editing only the wire protocol also makes that provider the user's;
        // Alloto's models under it are still taken back out.
        let (_temp, context) = home(&[
            ("providers.json", before_providers),
            ("settings.json", before_settings),
        ]);
        let plan = plan_for(&context).unwrap();
        let edited = text_of(&plan, 0).replacen(
            "\"wireApi\": \"responses\"",
            "\"wireApi\": \"completions\"",
            1,
        );
        let left = undo_ok(&edited, Some(before_providers), &managed_of(&plan, 0)).unwrap();
        assert!(left.contains("\"wireApi\": \"completions\""));
        let value = parse(&left);
        assert!(
            value["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == "alloto-gpt")
        );
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["provider"] != "alloto-gpt")
        );
        validate_document(&value).unwrap();
    }

    #[test]
    fn undo_keeps_a_later_default_and_never_leaves_an_alloto_reference() {
        // Alloto created settings. A default on another provider stays.
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let other = "{\n  \"model\": \"other/model\"\n}\n";
        assert_eq!(undo_ok(other, None, &managed_of(&plan, 1)).unwrap(), other);
        let official = "{\r\n  \"model\": \"claude-sonnet-4\"\r\n}\r\n";
        assert_eq!(
            undo_ok(official, None, &managed_of(&plan, 1)).unwrap(),
            official
        );

        // Alloto created settings. A default on another Alloto provider is
        // still part of the connection, so undo removes it with the providers.
        for another in [
            "{\n  \"model\": \"alloto-gpt/gpt-sample\"\n}\n",
            "{\n  \"model\": \"alloto-claude/claude-sample\"\n}\n",
            "{\n  \"model\": \"alloto/renamed-model\"\n}\n",
        ] {
            assert_eq!(
                undo_ok(another, None, &managed_of(&plan, 1)),
                None,
                "{another}"
            );
        }

        // A pre-existing default is put back when the current default still
        // selects an Alloto provider, including another Alloto model.
        let before_settings = "{\n  \"theme\": \"dark\",\n  \"model\": \"mine/mine-model\"\n}\n";
        let (_temp, context) = home(&[("settings.json", before_settings)]);
        let plan = plan_for(&context).unwrap();
        let settings = text_of(&plan, 1);
        for current in [
            settings.to_owned(),
            settings.replace("alloto/deepseek-sample", "alloto-gpt/gpt-sample"),
            settings.replace("alloto/deepseek-sample", "alloto-claude/claude-sample"),
        ] {
            assert_eq!(
                undo_ok(&current, Some(before_settings), &managed_of(&plan, 1)).unwrap(),
                before_settings
            );
        }

        // A pre-existing default on another provider is untouched.
        let switched = settings.replace("alloto/deepseek-sample", "other/model");
        assert_eq!(
            undo_ok(&switched, Some(before_settings), &managed_of(&plan, 1)).unwrap(),
            switched
        );

        // If the user deleted the setting after replacing, the deletion stays.
        let without_model = "{\n  \"theme\": \"dark\"\n}\n";
        assert_eq!(
            undo_ok(without_model, Some(before_settings), &managed_of(&plan, 1)).unwrap(),
            without_model
        );
    }

    #[test]
    fn user_edit_keeps_a_comment_in_created_settings_instead_of_deleting_it() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let commented = "{\n  // my note\n  \"model\": \"other/model\"\n}\n";
        assert_eq!(
            undo_ok(commented, None, &managed_of(&plan, 1)).unwrap(),
            commented
        );
        let commented_alloto = "{\n  // my note\n  \"model\": \"alloto/deepseek-sample\"\n}\n";
        let left = undo_ok(commented_alloto, None, &managed_of(&plan, 1)).unwrap();
        assert!(left.contains("// my note"));
        assert!(!left.contains("alloto"));
    }

    #[test]
    fn undo_refuses_current_files_that_are_unreadable_or_invalid() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let providers_managed = managed_of(&plan, 0);
        let settings_managed = managed_of(&plan, 1);
        for bad in [
            "{ broken",
            "{\n  // comment\n  \"providers\": []\n}\n",
            "{\n  \"providers\": [],\n}\n",
            "[]\n",
            "{\n  \"providers\": [{ \"name\": \"p\", \"baseUrl\": \"https://p.example.invalid/v1\" }],\n  \"models\": [{ \"id\": \"m\", \"provider\": \"missing\" }]\n}\n",
        ] {
            let error = undo(bad.as_bytes(), None, &providers_managed).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{bad}");
        }
        let error = undo(&[0xff, 0xfe], None, &providers_managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let error = undo(b"{ broken", None, &settings_managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        let error = undo(b"[]\n", None, &settings_managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let error = undo(b"{}", None, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        let bad_fields = [ManagedField {
            path: "provider.unknown".to_owned(),
            value_hash: "0".repeat(64),
        }];
        let error = undo(b"{}", None, &bad_fields).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
    }

    #[test]
    fn control_characters_in_catalog_names_and_emptied_created_files() {
        let (_temp, context) = home(&[]);
        for models in [
            [Model {
                id: "bad\r\nmodel".to_owned(),
                name: None,
            }],
            [Model {
                id: "good".to_owned(),
                name: Some("bad\nname".to_owned()),
            }],
        ] {
            let error = plan_with(&context, KEY, &models).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict);
            assert!(!folder(&context).join("providers.json").exists());
        }

        // A created file the user emptied or stripped down to empty arrays has
        // no user content left, so undo removes it.
        let plan = plan_for(&context).unwrap();
        let providers_managed = managed_of(&plan, 0);
        let settings_managed = managed_of(&plan, 1);
        assert_eq!(undo_ok("", None, &providers_managed), None);
        assert_eq!(undo_ok("  \n", None, &providers_managed), None);
        assert_eq!(
            undo_ok(
                "{\n  \"providers\": [],\n  \"models\": []\n}\n",
                None,
                &providers_managed
            ),
            None
        );
        let kept = "{\n  \"providers\": [],\n  \"models\": [],\n  \"note\": \"mine\"\n}\n";
        assert_eq!(undo_ok(kept, None, &providers_managed).unwrap(), kept);
        assert_eq!(undo_ok("", None, &settings_managed), None);
        assert_eq!(undo_ok("  \n", None, &settings_managed), None);
    }

    #[test]
    fn provider_ownership_hash_is_the_complete_applied_entry_without_storing_the_key() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let fields = managed_of(&plan, 0);
        assert!(crate::setup::store::managed_fields_valid(
            ManagedFormat::CopilotCli,
            &fields
        ));
        let written = parse(text_of(&plan, 0));
        for protocol_name in ["alloto", "alloto-gpt", "alloto-claude"] {
            let entry = written["providers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == protocol_name)
                .unwrap();
            let expected = managed_value_hash(&canonical_json(entry));
            let field = fields
                .iter()
                .find(|field| field.path == format!("provider.{protocol_name}"))
                .unwrap();
            assert_eq!(field.value_hash, expected, "{protocol_name}");
            assert_eq!(field.value_hash.len(), 64);
            assert!(
                field
                    .value_hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            );
            assert!(!field.value_hash.contains(KEY));
            assert!(!field.value_hash.to_lowercase().contains("synthetic"));
            let kind = entry["type"].as_str().unwrap();
            let base = entry["baseUrl"].as_str().unwrap();
            let wire = entry.get("wireApi").and_then(Value::as_str).unwrap_or("");
            assert_ne!(
                field.value_hash,
                managed_value_hash(&format!("{kind}|{base}|{wire}")),
                "{protocol_name} proves the whole entry, not just its address"
            );
        }

        // Any later difference, even with the same address and protocol,
        // changes the digest the entry proves.
        let original = managed_value_hash(&canonical_json(&written["providers"][0]));
        let mut key_changed = written.clone();
        key_changed["providers"][0]["apiKey"] = json!("SYNTHETIC-USER-KEY");
        assert_ne!(
            managed_value_hash(&canonical_json(&key_changed["providers"][0])),
            original
        );
        let mut header_added = written.clone();
        header_added["providers"][0]["headers"] =
            json!({ "Authorization": "Bearer SYNTHETIC-USER-HEADER" });
        assert_ne!(
            managed_value_hash(&canonical_json(&header_added["providers"][0])),
            original
        );
    }

    #[test]
    fn a_created_same_address_provider_edited_later_is_kept() {
        for edit in ["key", "header"] {
            let (_temp, context) = home(&[]);
            let plan = plan_for(&context).unwrap();
            let mut value = parse(text_of(&plan, 0));
            {
                let provider = value["providers"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|entry| entry["name"] == "alloto")
                    .unwrap();
                assert_eq!(provider["baseUrl"], "https://api.alloto.ai/v1");
                match edit {
                    "key" => provider["apiKey"] = json!("SYNTHETIC-USER-KEY"),
                    _ => {
                        provider["headers"] =
                            json!({ "Authorization": "Bearer SYNTHETIC-USER-HEADER" });
                    }
                }
            }
            let edited = serde_json::to_string_pretty(&value).unwrap() + "\n";
            let left = undo_ok(&edited, None, &managed_of(&plan, 0)).unwrap();
            let left_value = parse(&left);
            let providers = left_value["providers"].as_array().unwrap();
            assert_eq!(providers.len(), 1, "{edit}");
            assert_eq!(providers[0]["name"], "alloto", "{edit}");
            assert_eq!(providers[0]["type"], "openai", "{edit}");
            assert_eq!(
                providers[0]["baseUrl"], "https://api.alloto.ai/v1",
                "{edit}"
            );
            if edit == "key" {
                assert_eq!(providers[0]["apiKey"], "SYNTHETIC-USER-KEY", "{edit}");
                assert!(!left.contains(KEY), "{edit}");
            } else {
                assert_eq!(providers[0]["apiKey"], KEY, "{edit}");
                assert_eq!(
                    providers[0]["headers"]["Authorization"], "Bearer SYNTHETIC-USER-HEADER",
                    "{edit}"
                );
                assert!(!left.contains("SYNTHETIC-USER-KEY"), "{edit}");
            }
            // The untouched models Alloto wrote under that provider still go.
            assert!(
                left_value
                    .get("models")
                    .and_then(Value::as_array)
                    .is_none_or(|models| models.iter().all(|entry| entry["provider"] != "alloto")),
                "{edit}"
            );
            validate_document(&left_value).unwrap();
            assert_eq!(
                undo_ok(text_of(&plan, 1), None, &managed_of(&plan, 1)),
                None,
                "{edit}"
            );
        }
    }

    #[test]
    fn a_same_address_provider_edit_keeps_the_users_referred_model() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let mut value = parse(text_of(&plan, 0));
        {
            let provider = value["providers"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|entry| entry["name"] == "alloto")
                .unwrap();
            provider["apiKey"] = json!("SYNTHETIC-USER-KEY");
            provider["headers"] = json!({ "Authorization": "Bearer SYNTHETIC-USER-HEADER" });
        }
        value["models"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "id": "user-referred", "provider": "alloto" }));
        let edited = serde_json::to_string_pretty(&value).unwrap() + "\n";
        let left = undo_ok(&edited, None, &managed_of(&plan, 0)).unwrap();
        let left_value = parse(&left);
        let providers = left_value["providers"].as_array().unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0]["name"], "alloto");
        assert_eq!(providers[0]["apiKey"], "SYNTHETIC-USER-KEY");
        assert_eq!(
            providers[0]["headers"]["Authorization"],
            "Bearer SYNTHETIC-USER-HEADER"
        );
        let models = left_value["models"].as_array().unwrap();
        assert!(
            models
                .iter()
                .any(|entry| entry["id"] == "user-referred" && entry["provider"] == "alloto")
        );
        assert!(models.iter().all(|entry| entry["provider"] == "alloto"));
        validate_document(&left_value).unwrap();
        assert_eq!(
            undo_ok(text_of(&plan, 1), None, &managed_of(&plan, 1)),
            None
        );
    }

    #[test]
    fn a_preexisting_same_address_provider_edited_later_keeps_auth_and_restores_coherently() {
        let before_providers = "{\n  \"providers\": [\n    {\n      \"name\": \"alloto\",\n      \"type\": \"openai\",\n      \"baseUrl\": \"https://old.example.invalid/v1\",\n      \"apiKey\": \"SYNTHETIC-OLD-KEY\",\n      \"headers\": { \"Authorization\": \"Bearer SYNTHETIC-OLD-HEADER\" }\n    },\n    { \"name\": \"mine\", \"type\": \"openai\", \"baseUrl\": \"https://mine.example.invalid/v1\" }\n  ],\n  \"models\": [\n    { \"id\": \"old\", \"provider\": \"alloto\" },\n    { \"id\": \"mine-model\", \"provider\": \"mine\" }\n  ]\n}\n";
        let before_settings = "{\n  \"theme\": \"dark\",\n  \"model\": \"alloto/old\"\n}\n";
        for edit in ["key", "header"] {
            let (_temp, context) = home(&[
                ("providers.json", before_providers),
                ("settings.json", before_settings),
            ]);
            let plan = plan_for(&context).unwrap();
            let providers_text = text_of(&plan, 0).to_owned();
            let edited = match edit {
                "key" => providers_text.replacen(
                    &format!("\"apiKey\": \"{KEY}\""),
                    "\"apiKey\": \"SYNTHETIC-USER-KEY\"",
                    1,
                ),
                _ => providers_text.replacen(
                    &format!("\"apiKey\": \"{KEY}\""),
                    &format!(
                        "\"apiKey\": \"{KEY}\",\n      \"headers\": {{ \"Authorization\": \"Bearer SYNTHETIC-USER-HEADER\" }}"
                    ),
                    1,
                ),
            };
            assert_ne!(edited, providers_text, "{edit}");
            assert!(edited.contains("https://api.alloto.ai/v1"), "{edit}");
            let left = undo_ok(&edited, Some(before_providers), &managed_of(&plan, 0)).unwrap();
            let left_value = parse(&left);
            let names: Vec<&str> = left_value["providers"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|entry| entry["name"].as_str())
                .collect();
            assert_eq!(names, ["alloto", "mine"], "{edit}");
            assert_eq!(
                left_value["providers"][0]["baseUrl"], "https://api.alloto.ai/v1",
                "{edit}"
            );
            assert!(!left.contains("https://old.example.invalid/v1"), "{edit}");
            assert!(!left.contains("SYNTHETIC-OLD-KEY"), "{edit}");
            assert!(!left.contains("SYNTHETIC-OLD-HEADER"), "{edit}");
            if edit == "key" {
                assert_eq!(
                    left_value["providers"][0]["apiKey"], "SYNTHETIC-USER-KEY",
                    "{edit}"
                );
                assert!(!left.contains(KEY), "{edit}");
            } else {
                assert_eq!(left_value["providers"][0]["apiKey"], KEY, "{edit}");
                assert_eq!(
                    left_value["providers"][0]["headers"]["Authorization"],
                    "Bearer SYNTHETIC-USER-HEADER",
                    "{edit}"
                );
            }
            assert!(left.contains(
                "{ \"name\": \"mine\", \"type\": \"openai\", \"baseUrl\": \"https://mine.example.invalid/v1\" }"
            ));
            let alloto_models: Vec<&Value> = left_value["models"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["provider"] == "alloto")
                .collect();
            assert_eq!(alloto_models.len(), 1, "{edit}");
            assert_eq!(alloto_models[0]["id"], "old", "{edit}");
            assert!(
                left_value["models"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["id"] == "mine-model"),
                "{edit}"
            );
            validate_document(&left_value).unwrap();

            // The pre-existing default comes back only with the model it
            // names, never as a dangling selection.
            let left_settings = undo_ok(
                text_of(&plan, 1),
                Some(before_settings),
                &managed_of(&plan, 1),
            )
            .unwrap();
            assert_eq!(left_settings, before_settings, "{edit}");
            assert!(
                left_value["models"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["id"] == "old" && entry["provider"] == "alloto"),
                "{edit}"
            );
        }
    }

    #[test]
    fn plan_replaces_a_same_name_provider_without_carrying_old_auth_fields() {
        let before = "{\n  \"providers\": [\n    {\n      \"name\": \"alloto\",\n      \"type\": \"anthropic\",\n      \"baseUrl\": \"https://old.example.invalid/v1\",\n      \"apiKey\": \"SYNTHETIC-OLD-KEY\",\n      \"apiKeyCommand\": \"printenv OLD_KEY\",\n      \"headers\": { \"Authorization\": \"Bearer SYNTHETIC-OLD-HEADER\" },\n      \"transport\": \"http\"\n    }\n  ],\n  \"models\": [\n    { \"id\": \"old\", \"provider\": \"alloto\" }\n  ]\n}\n";
        let (_temp, context) = home(&[("providers.json", before)]);
        let plan = plan_for(&context).unwrap();
        let text = text_of(&plan, 0);
        for old in [
            "https://old.example.invalid/v1",
            "SYNTHETIC-OLD-KEY",
            "SYNTHETIC-OLD-HEADER",
            "printenv OLD_KEY",
            "apiKeyCommand",
            "\"headers\"",
        ] {
            assert!(!text.contains(old), "old field {old} was carried over");
        }
        let value = parse(text);
        let alloto: Vec<&Value> = value["providers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["name"] == "alloto")
            .collect();
        assert_eq!(alloto.len(), 1);
        assert_eq!(alloto[0]["baseUrl"], "https://api.alloto.ai/v1");
        assert_eq!(alloto[0]["apiKey"], KEY);
        assert_eq!(alloto[0]["type"], "openai");
        assert_eq!(alloto[0].as_object().unwrap().len(), 4);
        assert!(alloto[0].get("headers").is_none());
        validate_document(&value).unwrap();
    }

    #[test]
    fn paths_follow_both_overrides_and_windows_layout() {
        let temp = test_tempdir();
        let home_dir = temp.path().join("home");
        let mut context = test_context(
            CLIENT,
            &home_dir,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        assert_eq!(folder(&context), home_dir.join(".copilot"));
        assert_eq!(
            paths(&context),
            [
                home_dir.join(".copilot/providers.json"),
                home_dir.join(".copilot/settings.json"),
            ]
        );
        assert_eq!(path(&context), home_dir.join(".copilot/providers.json"));

        let custom_home = temp.path().join("custom-copilot");
        context.dirs.insert(CLIENT, custom_home.clone());
        assert_eq!(folder(&context), custom_home);
        assert_eq!(
            paths(&context),
            [
                custom_home.join("providers.json"),
                custom_home.join("settings.json"),
            ]
        );

        let alternate = temp.path().join("elsewhere").join("my-providers.json");
        context
            .dirs
            .insert(COPILOT_PROVIDERS_CONFIG_KEY, alternate.clone());
        assert_eq!(providers_path(&context), alternate);
        assert_eq!(settings_path(&context), custom_home.join("settings.json"));
        assert_eq!(
            paths(&context),
            [alternate.clone(), custom_home.join("settings.json"),]
        );
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, alternate);
        assert_eq!(plan.writes[1].path, custom_home.join("settings.json"));
        apply(&plan);
        assert!(!custom_home.join("providers.json").exists());
        assert!(alternate.exists());
        context.dirs.remove(COPILOT_PROVIDERS_CONFIG_KEY);
        assert_eq!(address(&context), None, "default file was not written");
        context
            .dirs
            .insert(COPILOT_PROVIDERS_CONFIG_KEY, alternate.clone());
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert!(detect_configured(&context));

        let windows_temp = test_tempdir();
        let windows_home = windows_temp.path().join("Users").join("someone");
        let windows = test_context(
            CLIENT,
            &windows_home,
            &windows_temp.path().join("state"),
            Platform::Windows,
        );
        assert_eq!(
            path(&windows),
            windows_home.join(".copilot").join("providers.json")
        );
        assert_eq!(
            paths(&windows),
            [
                windows_home.join(".copilot").join("providers.json"),
                windows_home.join(".copilot").join("settings.json"),
            ]
        );
        let plan = plan_for(&windows).unwrap();
        assert_eq!(plan.writes.len(), 2);
    }

    #[test]
    fn address_and_configured_detection_read_the_registry() {
        let (_temp, context) = home(&[]);
        assert_eq!(address(&context), None);
        assert!(!detect_configured(&context));

        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        apply(&plan);
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert!(detect_configured(&context));

        let (_temp, context) = home(&[]);
        let claude = [Model {
            id: "claude-only".to_owned(),
            name: None,
        }];
        let plan = plan_with(&context, KEY, &claude).unwrap();
        apply(&plan);
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert!(detect_configured(&context));

        let (_temp, context) = home(&[(
            "providers.json",
            "{\n  \"providers\": [{ \"name\": \"mine\", \"baseUrl\": \"https://mine.example.invalid/v1\" }]\n}\n",
        )]);
        assert_eq!(address(&context), None);
        assert!(!detect_configured(&context));

        let (_temp, context) = home(&[(
            "providers.json",
            "{\n  \"providers\": [{ \"name\": \"alloto\", \"baseUrl\": \"https://mine.example.invalid/v1\" }]\n}\n",
        )]);
        assert_eq!(
            address(&context).as_deref(),
            Some("https://mine.example.invalid/v1")
        );
        assert!(!detect_configured(&context));
    }
}
