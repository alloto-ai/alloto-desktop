//! Qwen Code: model provider entries, the key in `env`, and the default model
//! in `~/.qwen/settings.json` (`QWEN_HOME` replaces the folder).
//!
//! Qwen Code 0.31.x reads `settings.json` as JSON with comments. Models live in
//! `modelProviders` under the built-in protocol group: `openai` for Chat
//! Completions and Responses models, `anthropic` for Claude models. Each entry
//! names the environment variable that holds its key (`envKey`) instead of
//! holding the key itself, so Alloto puts its key in `env.ALLOTO_API_KEY` and
//! points every entry at that name.
//!
//! Anthropic's SDK appends `/v1/messages` to the configured base URL, so the
//! Anthropic group's address is Alloto's origin without `/v1`; OpenAI's SDK
//! expects the `/v1` base. `model.baseUrl` is only a disambiguator for two
//! entries sharing one model id, so Alloto writes it only when the selected
//! group already has another entry with the default model's id.
//!
//! Qwen Code gives the process environment and `.env` files priority over
//! `settings.json`'s `env` object; the UI tells the user when `ALLOTO_API_KEY`
//! is already set in the process environment.
//!
//! Every model entry Alloto writes is proved individually by a digest of that
//! exact entry in the ownership manifest. The manifest reuses the record's
//! entry-ownership container (`BuddyOwnership`), with Qwen-specific key and
//! seal domains, so a catalog of any size stays well inside the record's
//! eight-managed-field limit.
//!
//! Shared wiring (outside this file): `adapters::plan_with_record` must call
//! [`plan_with_record`] so a replace over a saved setup can start from the
//! clean baseline; `store` must validate a Qwen record with
//! [`ownership_record_valid`]; and the executor's baseline and undo paths must
//! use [`validate_file_applied`] / [`restore_file`] instead of the generic
//! `restore_managed` table, which only receives the eight managed fields and
//! not the per-entry manifest.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::fsops::{self, ContentHash};
use super::super::jsonc::{Doc, Kind, Member, Node, same_layout_ignoring_whitespace};
use super::super::paths::TargetContext;
use super::super::store::{
    BuddyEntry, BuddyOwnership, FileRecord, ManagedField, ManagedFormat, Record, managed_value_hash,
};
use super::super::types::{Endpoint, ErrorCode, Issue, Model};
use super::{Plan, PlannedWrite, ReadContext, Snapshot, Wire, decode_text, encode};

const SETTINGS_FILE: &str = "settings.json";
const KEY_ENV: &str = "ALLOTO_API_KEY";
const DISPLAY_GROUP_OPENAI: &str = "openai";
const DISPLAY_GROUP_ANTHROPIC: &str = "anthropic";
const CONTEXT_WINDOW: u32 = 200_000;
const OWNERSHIP_VERSION: u8 = 1;

const FIELD_ENV_KEY: &str = "env.ALLOTO_API_KEY";
const FIELD_SELECTED_TYPE: &str = "security.auth.selectedType";
const FIELD_MODEL_NAME: &str = "model.name";
const FIELD_MODEL_BASE: &str = "model.baseUrl";
const FIELD_OWNERSHIP: &str = "modelProviders";

const RESERVED_KEYS: [&str; 5] = [
    FIELD_ENV_KEY,
    FIELD_SELECTED_TYPE,
    FIELD_MODEL_NAME,
    FIELD_MODEL_BASE,
    FIELD_OWNERSHIP,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Openai,
    Anthropic,
}

impl Group {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            DISPLAY_GROUP_OPENAI => Some(Self::Openai),
            DISPLAY_GROUP_ANTHROPIC => Some(Self::Anthropic),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Openai => DISPLAY_GROUP_OPENAI,
            Self::Anthropic => DISPLAY_GROUP_ANTHROPIC,
        }
    }

    fn model_group(id: &str) -> Self {
        if id.starts_with("claude-") {
            Self::Anthropic
        } else {
            Self::Openai
        }
    }

    fn base(self, endpoint: &Endpoint) -> String {
        match self {
            Self::Openai => endpoint.v1(),
            Self::Anthropic => endpoint.origin().to_owned(),
        }
    }
}

fn conflict(message: impl Into<String>) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn conflict_at(path: &Path, message: impl Into<String>) -> Issue {
    conflict(message).at_path(path.display().to_string())
}

fn parse_conflict(message: impl Into<String>, line: usize) -> Issue {
    conflict(message).at_line(line)
}

/// Qwen Code's configuration folder; `QWEN_HOME` is resolved into the context
/// by the path layer.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".qwen"))
}

pub(super) fn path(context: &TargetContext) -> PathBuf {
    folder(context).join(SETTINGS_FILE)
}

pub(super) fn paths(context: &TargetContext) -> [PathBuf; 1] {
    [path(context)]
}

/// Alloto's address in Qwen Code's settings, if an Alloto entry is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let document = Doc::parse(&read_text(&path(context))?).ok()?;
    let endpoint = Endpoint::production();
    for group in [Group::Openai, Group::Anthropic] {
        let expected = group.base(&endpoint);
        if let Some(items) = document.array_items(&["modelProviders", group.name()])
            && items
                .iter()
                .any(|item| object_member_str(item, "baseUrl") == Some(expected.as_str()))
        {
            return Some(expected);
        }
    }
    None
}

/// Whether a settings file already points at Alloto.
pub(super) fn detect_configured(context: &TargetContext) -> bool {
    address(context).is_some()
}

fn read_text(path: &Path) -> Option<String> {
    let bytes = fsops::read_optional(path).ok()??;
    let text = String::from_utf8(bytes).ok()?;
    Some(text)
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Strip `//` and `/* */` comments outside strings, keeping line breaks so
/// parser line numbers still point at the original line. Qwen Code parses
/// settings with `JSON.parse(stripJsonComments(stripUtf8Bom(text)))`, so this
/// mirrors exactly what it accepts.
fn strip_json_comments(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    let mut commented = false;
    while let Some(character) = chars.next() {
        if in_string {
            out.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match (character, chars.peek().copied()) {
            ('"', _) => {
                in_string = true;
                out.push(character);
            }
            ('/', Some('/')) => {
                chars.next();
                commented = true;
                out.push(' ');
                out.push(' ');
                for next in chars.by_ref() {
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                    out.push(if next == '\r' { '\r' } else { ' ' });
                }
            }
            ('/', Some('*')) => {
                chars.next();
                commented = true;
                out.push(' ');
                out.push(' ');
                let mut previous = '\0';
                for next in chars.by_ref() {
                    if next == '/' && previous == '*' {
                        break;
                    }
                    out.push(if next == '\n' || next == '\r' {
                        next
                    } else {
                        ' '
                    });
                    previous = next;
                }
            }
            _ => out.push(character),
        }
    }
    (out, commented)
}

fn strict_error(text: &str) -> Option<serde_json::Error> {
    let (stripped, _) = strip_json_comments(text);
    serde_json::from_str::<Value>(&stripped).err()
}

/// Load the user's settings. An absent or blank file is an empty object;
/// comments are kept, but anything Qwen Code itself would reject is a conflict.
fn load_qwen_doc(context: &ReadContext<'_>, path: &Path) -> Result<(Snapshot, Doc), Issue> {
    let snapshot = context.snapshot(path, "{}\n").map_err(|issue| {
        if issue.code == ErrorCode::InvalidConfig {
            conflict_at(path, issue.message)
        } else {
            issue
        }
    })?;
    let blank = snapshot.text.trim().is_empty();
    let body = if blank { "{}" } else { snapshot.text.as_str() };
    if !blank && let Some(error) = strict_error(body) {
        return Err(conflict_at(
            path,
            "The existing Qwen Code settings.json is not valid JSON that Qwen Code can read; nothing was changed.",
        )
        .at_line(error.line()));
    }
    let source = if snapshot.style.bom {
        format!("\u{feff}{body}")
    } else {
        body.to_owned()
    };
    let document = Doc::parse(&source).map_err(|error| {
        conflict_at(
            path,
            "The existing Qwen Code settings.json could not be read safely; nothing was changed.",
        )
        .at_line(error.line)
    })?;
    if document.member_names().is_none() {
        return Err(conflict_at(
            path,
            "The existing Qwen Code settings.json is not a JSON object; nothing was changed.",
        ));
    }
    Ok((snapshot, document))
}

struct Baseline {
    bytes: Vec<u8>,
    text: String,
    doc: Option<Doc>,
    blank: bool,
}

fn parse_baseline(baseline: Option<&[u8]>) -> Result<Option<Baseline>, Issue> {
    let Some(bytes) = baseline else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
        conflict("The original Qwen Code settings.json is not valid UTF-8; nothing was changed.")
    })?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if body.trim().is_empty() {
        return Ok(Some(Baseline {
            bytes: bytes.to_vec(),
            text,
            doc: None,
            blank: true,
        }));
    }
    if let Some(error) = strict_error(body) {
        return Err(parse_conflict(
            "The original Qwen Code settings.json is not valid JSON that Qwen Code can read; nothing was changed.",
            error.line(),
        ));
    }
    let source = if text.starts_with('\u{feff}') {
        format!("\u{feff}{body}")
    } else {
        body.to_owned()
    };
    let doc = Doc::parse(&source).map_err(|error| {
        parse_conflict(
            "The original Qwen Code settings.json could not be read safely; nothing was changed.",
            error.line,
        )
    })?;
    if doc.member_names().is_none() {
        return Err(conflict(
            "The original Qwen Code settings.json is not a JSON object; nothing was changed.",
        ));
    }
    Ok(Some(Baseline {
        bytes: bytes.to_vec(),
        text,
        doc: Some(doc),
        blank: false,
    }))
}

fn parse_current(current: &[u8]) -> Result<Option<Doc>, Issue> {
    let text = String::from_utf8(current.to_vec()).map_err(|_| {
        conflict("Qwen Code settings.json is no longer valid UTF-8; nothing was changed.")
    })?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if body.trim().is_empty() {
        return Ok(None);
    }
    if let Some(error) = strict_error(body) {
        return Err(parse_conflict(
            "Qwen Code settings.json is no longer valid JSON that Qwen Code can read; nothing was changed.",
            error.line(),
        ));
    }
    let source = if text.starts_with('\u{feff}') {
        format!("\u{feff}{body}")
    } else {
        body.to_owned()
    };
    let doc = Doc::parse(&source).map_err(|error| {
        parse_conflict(
            "Qwen Code settings.json could not be read safely; nothing was changed.",
            error.line,
        )
    })?;
    if doc.member_names().is_none() {
        return Err(conflict(
            "Qwen Code settings.json is no longer a JSON object; nothing was changed.",
        ));
    }
    Ok(Some(doc))
}

// ---------------------------------------------------------------------------
// Entry helpers
// ---------------------------------------------------------------------------

fn object_member<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    let Kind::Object(members) = &node.kind else {
        return None;
    };
    members
        .iter()
        .find(|member| member.key == key)
        .map(|member| &member.value)
}

fn object_member_str<'a>(node: &'a Node, key: &str) -> Option<&'a str> {
    match &object_member(node, key)?.kind {
        Kind::String(value) => Some(value.as_str()),
        _ => None,
    }
}

/// The canonical JSON text of a value. Whitespace and key order do not change
/// it, so ownership follows the applied value rather than its layout.
fn canonical(value: &Value) -> String {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    serde_json::to_string(&sorted).expect("JSON serialization cannot fail")
}

fn entry_hash(value: &Value) -> String {
    managed_value_hash(&canonical(value))
}

fn proof_key(group: Group, id: &str) -> String {
    managed_value_hash(&format!("qwen-entry-v1\0{}\0{id}", group.name()))
}

fn node_value(document: &Doc, node: &Node) -> Option<Value> {
    let raw = document.source().get(node.start..node.end)?;
    let (stripped, _) = strip_json_comments(raw);
    serde_json::from_str(&stripped).ok()
}

fn entry_model(model: &Model, group: Group, endpoint: &Endpoint) -> Value {
    let name = model.name.as_deref().unwrap_or(&model.id);
    let mut entry = json!({
        "id": model.id,
        "name": name,
        "envKey": KEY_ENV,
        "baseUrl": group.base(endpoint),
        "generationConfig": { "contextWindowSize": CONTEXT_WINDOW },
    });
    if group == Group::Openai && model.id.starts_with("gpt-") {
        entry["wireApi"] = json!("responses");
    }
    // Keep the generated entry's bytes identical whether or not
    // `preserve_order` is unified in by another crate. User-owned entries are
    // spliced by span and keep their own key order.
    entry.sort_all_objects();
    entry
}

fn validated_catalog<'a>(wire: &'a Wire<'_>) -> Result<&'a str, Issue> {
    let primary = wire.primary_model()?;
    let mut seen = std::collections::BTreeSet::new();
    for model in wire.models {
        if !seen.insert(model.id.as_str()) {
            return Err(conflict(
                "The Alloto model list has duplicate model IDs; nothing was changed.",
            ));
        }
    }
    Ok(primary)
}

fn check_root_layout(document: &Doc, path: &Path) -> Result<(), Issue> {
    if document.get(&["providers"]).is_some() {
        return Err(conflict_at(
            path,
            "This Qwen Code settings.json already uses the top-level providers layout from the 1.x preview. Alloto will not mix the two layouts; nothing was changed.",
        ));
    }
    Ok(())
}

fn check_object_container(
    document: &Doc,
    path: &[&str],
    file: &Path,
    label: &str,
) -> Result<(), Issue> {
    match document.get(path) {
        None => Ok(()),
        Some(Node {
            kind: Kind::Object(_),
            ..
        }) => Ok(()),
        Some(_) => Err(conflict_at(
            file,
            format!(
                "Qwen Code settings.json has an unsupported {label} value; nothing was changed."
            ),
        )),
    }
}

fn validate_entry_list(document: &Doc, group: Group, file: &Path) -> Result<(), Issue> {
    let path = ["modelProviders", group.name()];
    let Some(node) = document.get(&path) else {
        return Ok(());
    };
    let Kind::Array(items) = &node.kind else {
        return Err(conflict_at(
            file,
            format!(
                "Qwen Code settings.json has a modelProviders.{} value that is not a list; nothing was changed.",
                group.name()
            ),
        ));
    };
    for item in items {
        let Kind::Object(_) = &item.kind else {
            return Err(conflict_at(
                file,
                format!(
                    "Qwen Code settings.json has an unsupported entry in modelProviders.{}; nothing was changed.",
                    group.name()
                ),
            ));
        };
        if object_member_str(item, "id").is_none() {
            return Err(conflict_at(
                file,
                format!(
                    "Qwen Code settings.json has a modelProviders.{} entry without an id; nothing was changed.",
                    group.name()
                ),
            ));
        }
        if let Some(wire_api) = object_member(item, "wireApi") {
            if group == Group::Anthropic {
                return Err(conflict_at(
                    file,
                    "Qwen Code settings.json sets wireApi on an Anthropic model, which Qwen Code rejects; nothing was changed.",
                ));
            }
            match &wire_api.kind {
                Kind::String(value) if value == "chat-completions" || value == "responses" => {}
                _ => {
                    return Err(conflict_at(
                        file,
                        "Qwen Code settings.json has an unsupported wireApi value, which Qwen Code rejects; nothing was changed.",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn check_provider_protocol(document: &Doc, file: &Path) -> Result<(), Issue> {
    let Some(node) = document.get(&["providerProtocol"]) else {
        return Ok(());
    };
    let Kind::Object(members) = &node.kind else {
        return Err(conflict_at(
            file,
            "Qwen Code's providerProtocol is not an object; nothing was changed.",
        ));
    };
    for member in members {
        let expected = match member.key.as_str() {
            "openai" => "openai",
            "anthropic" => "anthropic",
            _ => continue,
        };
        let matches = matches!(&member.value.kind, Kind::String(value) if value == expected);
        if !matches {
            return Err(conflict_at(
                file,
                "Qwen Code's providerProtocol remaps a built-in provider group Alloto needs; nothing was changed.",
            ));
        }
    }
    Ok(())
}

fn ensure_object(document: &mut Doc, path: &[&str], file: &Path, label: &str) -> Result<(), Issue> {
    if document.get(path).is_some() || path.is_empty() {
        return Ok(());
    }
    ensure_object(document, &path[..path.len() - 1], file, label)?;
    document.set(path, &json!({})).map_err(|error| {
        conflict_at(
            file,
            format!(
                "Qwen Code settings.json's {label} could not be updated safely; nothing was changed."
            ),
        )
        .at_line(error.line)
    })?;
    Ok(())
}

fn find_entry_index(document: &Doc, group: Group, id: &str, base: &str) -> Option<usize> {
    document
        .array_items(&["modelProviders", group.name()])?
        .iter()
        .position(|item| {
            object_member_str(item, "id") == Some(id)
                && object_member_str(item, "baseUrl") == Some(base)
        })
}

// ---------------------------------------------------------------------------
// Ownership manifest
// ---------------------------------------------------------------------------

fn ownership_seal(ownership: &BuddyOwnership, applied: ContentHash) -> String {
    let manifest = serde_json::to_string(ownership).expect("manifest has only fixed fields");
    managed_value_hash(&format!("qwen-ownership\0{}\0{manifest}", applied.hex()))
}

fn ownership_lookup<'a>(
    ownership: &'a BuddyOwnership,
    group: Group,
    id: &str,
) -> Option<&'a BuddyEntry> {
    let key = proof_key(group, id);
    let index = ownership
        .entries
        .binary_search_by(|entry| entry.id_hash.cmp(&key))
        .ok()?;
    ownership.entries.get(index)
}

fn ownership_wellformed(ownership: &BuddyOwnership) -> bool {
    ownership.version == OWNERSHIP_VERSION
        && ownership.entries.iter().all(|entry| {
            ContentHash::parse(&entry.id_hash).is_some()
                && ContentHash::parse(&entry.entry_hash).is_some()
                && !entry.id_hash.bytes().any(|b| b.is_ascii_uppercase())
                && !entry.entry_hash.bytes().any(|b| b.is_ascii_uppercase())
        })
        && ownership
            .entries
            .windows(2)
            .all(|pair| pair[0].id_hash < pair[1].id_hash)
}

/// Store-side validation for a Qwen record's ownership container. The seal
/// binds the manifest to the exact bytes this configure wrote, and the managed
/// fields carry the Qwen paths alongside that seal.
pub(in crate::setup) fn ownership_record_valid(
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
    after: Option<ContentHash>,
) -> bool {
    if !ownership_wellformed(ownership) {
        return false;
    }
    let Some(after) = after else {
        return false;
    };
    let Some(seal) = managed.iter().find(|field| field.path == FIELD_OWNERSHIP) else {
        return false;
    };
    if seal.value_hash != ownership_seal(ownership, after) {
        return false;
    }
    let env = managed.iter().any(|field| field.path == FIELD_ENV_KEY);
    let selected = managed
        .iter()
        .any(|field| field.path == FIELD_SELECTED_TYPE);
    let name = managed.iter().any(|field| field.path == FIELD_MODEL_NAME);
    let unknown = managed
        .iter()
        .any(|field| !RESERVED_KEYS.contains(&field.path.as_str()));
    env && selected && name && !unknown
}

pub(in crate::setup) fn missing_ownership() -> Issue {
    conflict(
        "Qwen Code's saved setup does not prove ownership of individual models. Restore the unchanged file first; nothing was changed.",
    )
}

// ---------------------------------------------------------------------------
// Key destination checks
// ---------------------------------------------------------------------------

/// The two wire protocols Alloto writes into Qwen Code's settings. A provider
/// group that resolves to anything else cannot safely receive `ALLOTO_API_KEY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyProtocol {
    Openai,
    Anthropic,
}

/// The addresses Alloto's key may be sent to for each wire protocol.
#[derive(Debug, Clone)]
struct TrustedBases {
    openai: String,
    anthropic: String,
}

impl TrustedBases {
    fn from_endpoint(endpoint: &Endpoint) -> Self {
        Self {
            openai: endpoint.v1(),
            anthropic: endpoint.origin().to_owned(),
        }
    }

    fn from_origin(origin: &str) -> Self {
        Self {
            openai: format!("{origin}/v1"),
            anthropic: origin.to_owned(),
        }
    }
}

/// Recover the trusted Alloto address from entries whose exact digest the
/// receipt still proves Alloto wrote. With no such proof left, the production
/// address is the only trusted fallback; a file configured for any other
/// address fails closed when a reference remains.
fn derived_trusted_bases(
    document: &Doc,
    ownership: &BuddyOwnership,
) -> Result<TrustedBases, Issue> {
    let mut origins: Vec<String> = Vec::new();
    for group in [Group::Openai, Group::Anthropic] {
        let Some(items) = document.array_items(&["modelProviders", group.name()]) else {
            continue;
        };
        for item in items {
            let Some(value) = node_value(document, item) else {
                continue;
            };
            let Some(id) = value.get("id").and_then(Value::as_str) else {
                continue;
            };
            let Some(proof) = ownership_lookup(ownership, group, id) else {
                continue;
            };
            if entry_hash(&value) != proof.entry_hash {
                continue;
            }
            let Some(base) = value.get("baseUrl").and_then(Value::as_str) else {
                continue;
            };
            let origin = match group {
                Group::Openai => base.strip_suffix("/v1").ok_or_else(|| {
                    conflict(
                        "Qwen Code's saved Alloto address could not be verified; nothing was changed.",
                    )
                })?,
                Group::Anthropic => base,
            };
            if origin.is_empty() {
                return Err(conflict(
                    "Qwen Code's saved Alloto address could not be verified; nothing was changed.",
                ));
            }
            if !origins.iter().any(|existing| existing == origin) {
                origins.push(origin.to_owned());
            }
        }
    }
    match origins.as_slice() {
        [] => Ok(TrustedBases::from_endpoint(&Endpoint::production())),
        [origin] => Ok(TrustedBases::from_origin(origin)),
        _ => Err(conflict(
            "Qwen Code's saved Alloto addresses no longer agree; nothing was changed.",
        )),
    }
}

/// Resolve a provider group the way Qwen Code does: an explicit
/// `providerProtocol[group]` mapping wins, otherwise a built-in protocol name
/// is its own protocol. Only groups that resolve to one of Alloto's wire
/// protocols can be trusted with Alloto's key.
fn resolve_key_protocol(document: &Doc, group: &str) -> Result<KeyProtocol, String> {
    let mapping = match document.get(&["providerProtocol"]) {
        None => None,
        Some(node) => match &node.kind {
            Kind::Object(members) => members
                .iter()
                .find(|member| member.key == group)
                .map(|member| &member.value),
            _ => return Err("providerProtocol is not an object".to_owned()),
        },
    };
    let name = match mapping {
        Some(node) => match &node.kind {
            Kind::String(value) => {
                if (group == DISPLAY_GROUP_OPENAI && value != DISPLAY_GROUP_OPENAI)
                    || (group == DISPLAY_GROUP_ANTHROPIC && value != DISPLAY_GROUP_ANTHROPIC)
                {
                    return Err(format!(
                        "providerProtocol remaps the built-in {group} group to {value:?}"
                    ));
                }
                value.as_str()
            }
            _ => return Err(format!("providerProtocol.{group} is not a string")),
        },
        None => group,
    };
    match name {
        DISPLAY_GROUP_OPENAI | "openai-responses" => Ok(KeyProtocol::Openai),
        DISPLAY_GROUP_ANTHROPIC => Ok(KeyProtocol::Anthropic),
        other => Err(format!("provider group resolves to protocol {other:?}")),
    }
}

/// Resolve an individual entry's wire protocol. A `wireApi` is only valid for
/// OpenAI-compatible groups and must be one of Qwen Code's two known values.
fn resolve_entry_protocol(members: &[Member], group: KeyProtocol) -> Result<KeyProtocol, String> {
    let Some(wire_api) = members.iter().find(|member| member.key == "wireApi") else {
        return Ok(group);
    };
    let Kind::String(value) = &wire_api.value.kind else {
        return Err("wireApi is not a string".to_owned());
    };
    if value != "chat-completions" && value != "responses" {
        return Err(format!("wireApi is {value:?}"));
    }
    match group {
        KeyProtocol::Openai => Ok(KeyProtocol::Openai),
        KeyProtocol::Anthropic => {
            Err("wireApi is not supported for the Anthropic protocol".to_owned())
        }
    }
}

fn entry_label(members: &[Member], index: usize) -> String {
    members
        .iter()
        .find_map(|member| match (member.key.as_str(), &member.value.kind) {
            ("id", Kind::String(id)) => Some(format!("{id:?}")),
            _ => None,
        })
        .unwrap_or_else(|| format!("#{}", index + 1))
}

/// Verify every effective auth reference to `ALLOTO_API_KEY` across all
/// provider groups in the final document. A group may resolve to an Alloto
/// wire protocol only through Qwen Code's own rules, and an entry that names
/// `ALLOTO_API_KEY` as its `envKey` must point at the exact expected base for
/// that protocol. Anything missing, malformed, remapped or pointing elsewhere
/// fails closed before any file mutation; user-owned credentials and entries
/// are never rewritten to make it pass.
fn verify_auth_references(
    document: &Doc,
    trusted: &TrustedBases,
    file: Option<&Path>,
) -> Result<(), Issue> {
    let fail = |message: String| -> Issue {
        match file {
            Some(path) => conflict_at(path, message),
            None => conflict(message),
        }
    };
    let Some(root) = document.get(&["modelProviders"]) else {
        return Ok(());
    };
    let Kind::Object(groups) = &root.kind else {
        return Ok(());
    };
    for group in groups {
        let Kind::Array(items) = &group.value.kind else {
            continue;
        };
        for (index, item) in items.iter().enumerate() {
            let Kind::Object(members) = &item.kind else {
                continue;
            };
            let Some(env_key) = members.iter().find(|member| member.key == "envKey") else {
                continue;
            };
            match &env_key.value.kind {
                Kind::String(value) if value != KEY_ENV => continue,
                Kind::String(_) => {}
                _ => {
                    return Err(fail(format!(
                        "Qwen Code's modelProviders.{} entry {} has an envKey that is not a string; Alloto cannot verify which credential it would use. Fix that entry, then try again; nothing was changed.",
                        group.key,
                        entry_label(members, index)
                    )));
                }
            }
            let label = entry_label(members, index);
            let protocol = match resolve_key_protocol(document, &group.key) {
                Ok(protocol) => protocol,
                Err(reason) => {
                    return Err(fail(format!(
                        "Qwen Code's modelProviders.{} entry {label} uses {KEY_ENV}, but its provider group cannot be verified for Alloto's key ({reason}). Give that entry its own envKey or map the group back to the openai or anthropic protocol, then try again; nothing was changed.",
                        group.key
                    )));
                }
            };
            let protocol = match resolve_entry_protocol(members, protocol) {
                Ok(protocol) => protocol,
                Err(reason) => {
                    return Err(fail(format!(
                        "Qwen Code's modelProviders.{} entry {label} uses {KEY_ENV}, but its wire protocol cannot be verified ({reason}). Fix that entry, then try again; nothing was changed.",
                        group.key
                    )));
                }
            };
            let expected = match protocol {
                KeyProtocol::Openai => trusted.openai.as_str(),
                KeyProtocol::Anthropic => trusted.anthropic.as_str(),
            };
            let base = members
                .iter()
                .find(|member| member.key == "baseUrl")
                .map(|member| &member.value.kind);
            match base {
                Some(Kind::String(value)) if value == expected => {}
                Some(Kind::String(_)) => {
                    return Err(fail(format!(
                        "Qwen Code's modelProviders.{} entry {label} uses {KEY_ENV} but does not point at {expected}; Alloto will not write or restore its key while another address could receive it. Point that entry at Alloto or give it its own envKey, then try again; nothing was changed.",
                        group.key
                    )));
                }
                _ => {
                    return Err(fail(format!(
                        "Qwen Code's modelProviders.{} entry {label} uses {KEY_ENV} but its baseUrl is missing or not a string, so Alloto cannot verify that it only sends its key to {expected}. Give that entry the exact Alloto address or its own envKey, then try again; nothing was changed.",
                        group.key
                    )));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/// Plan one Qwen Code settings write over a fresh file.
#[allow(dead_code)]
pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    plan_with_record(context, wire, None)
}

fn existing_file<'a>(existing: Option<&'a Record>, path: &Path) -> Option<&'a FileRecord> {
    existing?.files.iter().find(|file| file.path() == path)
}

pub(super) fn plan_with_record(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    let primary = validated_catalog(wire)?;
    let file = path(context);
    let trusted = TrustedBases::from_endpoint(wire.endpoint);
    let (snapshot, original_doc) = load_qwen_doc(context, &file)?;
    check_root_layout(&original_doc, &file)?;

    // Replacing while a saved setup already exists starts from the clean
    // baseline (with every later user edit kept) so stale Alloto entries from
    // an older catalog or key never pile up alongside the new ones.
    let mut source = original_doc.source().to_owned();
    if let (Some(previous), Some(current)) =
        (existing_file(existing, &file), snapshot.raw.as_deref())
    {
        let ownership = previous
            .buddy_ownership
            .as_ref()
            .ok_or_else(missing_ownership)?;
        let baseline = super::super::execute::recorded_baseline(previous)?;
        let restored = restore_with_ownership_trusted(
            current,
            baseline.as_deref(),
            ownership,
            &previous.managed,
            Some(trusted.clone()),
        )
        .map_err(|issue| {
            if issue.path.is_some() {
                issue
            } else {
                issue.at_path(file.display().to_string())
            }
        })?;
        match restored {
            Some(bytes) => {
                let text = decode_text(&bytes).map_err(|_| {
                    conflict_at(
                        &file,
                        "Qwen Code settings.json could not be decoded before replacing; nothing was changed.",
                    )
                })?;
                let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
                source = if body.trim().is_empty() {
                    if text.starts_with('\u{feff}') {
                        "\u{feff}{}".to_owned()
                    } else {
                        "{}".to_owned()
                    }
                } else {
                    text
                };
            }
            None => {
                source = if snapshot.style.bom {
                    "\u{feff}{}".to_owned()
                } else {
                    "{}".to_owned()
                };
            }
        }
    }
    let mut document = Doc::parse(&source).map_err(|error| {
        conflict_at(
            &file,
            "Qwen Code settings.json could not be read safely; nothing was changed.",
        )
        .at_line(error.line)
    })?;
    check_root_layout(&document, &file)?;
    if document.member_names().is_none() {
        return Err(conflict_at(
            &file,
            "Qwen Code settings.json has an unsupported top-level layout; nothing was changed.",
        ));
    }

    check_object_container(&document, &["modelProviders"], &file, "modelProviders")?;
    check_object_container(&document, &["env"], &file, "env")?;
    check_object_container(&document, &["model"], &file, "model")?;
    check_object_container(&document, &["security"], &file, "security")?;
    check_object_container(&document, &["security", "auth"], &file, "security.auth")?;
    validate_entry_list(&document, Group::Openai, &file)?;
    validate_entry_list(&document, Group::Anthropic, &file)?;
    check_provider_protocol(&document, &file)?;

    let primary_group = Group::model_group(primary);
    let selected_type = primary_group.name();
    check_enforced_type(&document, selected_type, &file)?;

    let mut entries = Vec::with_capacity(wire.models.len());
    for model in wire.models {
        let group = Group::model_group(&model.id);
        let mut entry = entry_model(model, group, wire.endpoint);
        let base = group.base(wire.endpoint);
        if let Some(index) = find_entry_index(&original_doc, group, &model.id, &base)
            && let Some(node) = original_doc
                .array_items(&["modelProviders", group.name()])
                .and_then(|rows| rows.get(index))
            && object_member_str(node, "envKey") == Some(KEY_ENV)
            && let Some(old) = node_value(&original_doc, node)
        {
            super::model_settings::carry_limits(
                &old["generationConfig"],
                &mut entry["generationConfig"],
                &["contextWindowSize"],
            );
        }
        ensure_object(&mut document, &["modelProviders"], &file, "modelProviders")?;
        if document.get(&["modelProviders", group.name()]).is_none() {
            document
                .set(&["modelProviders", group.name()], &json!([]))
                .map_err(|error| {
                    conflict_at(
                        &file,
                        "Qwen Code settings.json could not be updated safely; nothing was changed.",
                    )
                    .at_line(error.line)
                })?;
        }
        if let Some(index) = find_entry_index(&document, group, &model.id, &base) {
            document
                .set_index(&["modelProviders", group.name()], index, &entry)
                .map_err(|error| {
                    conflict_at(
                        &file,
                        "Qwen Code settings.json could not be updated safely; nothing was changed.",
                    )
                    .at_line(error.line)
                })?;
        } else {
            document
                .push(&["modelProviders", group.name()], &entry)
                .map_err(|error| {
                    conflict_at(
                        &file,
                        "Qwen Code settings.json could not be updated safely; nothing was changed.",
                    )
                    .at_line(error.line)
                })?;
        }
        entries.push(BuddyEntry {
            id_hash: proof_key(group, &model.id),
            entry_hash: entry_hash(&entry),
            added_available: false,
        });
    }
    entries.sort_unstable_by(|left, right| left.id_hash.cmp(&right.id_hash));
    let ownership = BuddyOwnership {
        version: OWNERSHIP_VERSION,
        entries,
    };

    ensure_object(&mut document, &["env"], &file, "env")?;
    ensure_object(&mut document, &["security"], &file, "security")?;
    ensure_object(&mut document, &["security", "auth"], &file, "security.auth")?;
    ensure_object(&mut document, &["model"], &file, "model")?;
    let update = |document: &mut Doc, path: &[&str], value: &Value| {
        document.set(path, value).map_err(|error| {
            conflict_at(
                &file,
                "Qwen Code settings.json could not be updated safely; nothing was changed.",
            )
            .at_line(error.line)
        })
    };
    update(&mut document, &["env", KEY_ENV], &json!(wire.key.expose()))?;
    update(
        &mut document,
        &["security", "auth", "selectedType"],
        &json!(selected_type),
    )?;
    update(&mut document, &["model", "name"], &json!(primary))?;

    // model.baseUrl is only a disambiguator. Write it only when the selected
    // group already has another entry with the same model id.
    let ambiguous = document
        .array_items(&["modelProviders", primary_group.name()])
        .map(|items| {
            items
                .iter()
                .filter(|item| object_member_str(item, "id") == Some(primary))
                .count()
                > 1
        })
        .unwrap_or(false);
    if ambiguous {
        update(
            &mut document,
            &["model", "baseUrl"],
            &json!(primary_group.base(wire.endpoint)),
        )?;
    }

    verify_auth_references(&document, &trusted, Some(&file))?;

    let bytes = encode(&document);
    validate_applied(&bytes, &ownership)?;
    let after = fsops::hash_bytes(&bytes);
    let mut managed = vec![
        ManagedField {
            path: FIELD_ENV_KEY.to_owned(),
            value_hash: managed_value_hash(wire.key.expose()),
        },
        ManagedField {
            path: FIELD_SELECTED_TYPE.to_owned(),
            value_hash: managed_value_hash(selected_type),
        },
        ManagedField {
            path: FIELD_MODEL_NAME.to_owned(),
            value_hash: managed_value_hash(primary),
        },
    ];
    if ambiguous {
        managed.push(ManagedField {
            path: FIELD_MODEL_BASE.to_owned(),
            value_hash: managed_value_hash(&primary_group.base(wire.endpoint)),
        });
    }
    managed.push(ManagedField {
        path: FIELD_OWNERSHIP.to_owned(),
        value_hash: ownership_seal(&ownership, after),
    });
    Ok(Plan {
        writes: vec![PlannedWrite {
            path: file,
            bytes,
            private: true,
            expected: snapshot.hash,
            expected_identity: snapshot.identity,
            source: snapshot.source.clone(),
            input: snapshot.raw.clone(),
            opaque: false,
            format: ManagedFormat::QwenCode,
            managed,
            buddy_ownership: Some(ownership),
        }],
        opaque_moves: Vec::new(),
    })
}

fn check_enforced_type(document: &Doc, selected: &str, file: &Path) -> Result<(), Issue> {
    let Some(node) = document.get(&["security", "auth", "enforcedType"]) else {
        return Ok(());
    };
    let enforced = match &node.kind {
        Kind::String(value) if value.is_empty() => return Ok(()),
        Kind::String(value) => value.as_str(),
        _ => "",
    };
    if enforced == selected {
        return Ok(());
    }
    Err(conflict_at(
        file,
        "Qwen Code's security.auth.enforcedType would override Alloto's auth selection; nothing was changed.",
    ))
}

fn validate_applied(bytes: &[u8], ownership: &BuddyOwnership) -> Result<(), Issue> {
    let text = decode_text(bytes).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let (stripped, _) = strip_json_comments(body);
    let value: Value =
        serde_json::from_str(&stripped).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    let mut matched = std::collections::BTreeSet::new();
    for group in [Group::Openai, Group::Anthropic] {
        let items = value
            .get("modelProviders")
            .and_then(|providers| providers.get(group.name()))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for entry in items {
            let Some(id) = entry.get("id").and_then(Value::as_str) else {
                continue;
            };
            let Some(proof) = ownership_lookup(ownership, group, id) else {
                continue;
            };
            if entry_hash(entry) == proof.entry_hash {
                matched.insert(proof_key(group, id));
            }
        }
    }
    if matched.len() != ownership.entries.len() {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Restoring
// ---------------------------------------------------------------------------

fn managed_hash<'a>(managed: &'a [ManagedField], path: &str) -> Result<&'a ManagedField, Issue> {
    managed
        .iter()
        .find(|field| field.path == path)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))
}

fn validate_managed(managed: &[ManagedField]) -> Result<(), Issue> {
    if managed.is_empty()
        || managed
            .iter()
            .any(|field| !RESERVED_KEYS.contains(&field.path.as_str()))
    {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    managed_hash(managed, FIELD_ENV_KEY)?;
    managed_hash(managed, FIELD_SELECTED_TYPE)?;
    managed_hash(managed, FIELD_MODEL_NAME)?;
    managed_hash(managed, FIELD_OWNERSHIP)?;
    Ok(())
}

/// Take Alloto's entries, key and default model back out of `settings.json`.
/// Each entry is removed or put back only while it still matches the exact
/// digest Alloto wrote, so a later user edit, an added entry (even one sharing
/// Alloto's URL), or a same-id entry pointing at another address stays put.
pub(in crate::setup) fn restore_with_ownership(
    current: &[u8],
    baseline: Option<&[u8]>,
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    restore_with_ownership_trusted(current, baseline, ownership, managed, None)
}

fn restore_with_ownership_trusted(
    current: &[u8],
    baseline: Option<&[u8]>,
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
    trusted: Option<TrustedBases>,
) -> Result<Option<Vec<u8>>, Issue> {
    if !ownership_wellformed(ownership) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    validate_managed(managed)?;
    let baseline = parse_baseline(baseline)?;
    let Some(mut document) = parse_current(current)? else {
        // The user emptied the file after Alloto wrote it; that edit stays.
        return Ok(Some(current.to_vec()));
    };
    let trusted = match trusted {
        Some(trusted) => trusted,
        None => derived_trusted_bases(&document, ownership)?,
    };
    let mut source = document.source().to_owned();

    let mut touched_entries = false;
    for group in [Group::Openai, Group::Anthropic] {
        let path = ["modelProviders", group.name()];
        let Some(node) = document.get(&path) else {
            continue;
        };
        let Kind::Array(_) = &node.kind else {
            return Err(conflict(
                "Qwen Code settings.json no longer has a model list Alloto can restore; nothing was changed.",
            ));
        };
        let mut actions: Vec<(usize, Option<String>)> = Vec::new();
        if let Some(items) = document.array_items(&path) {
            for (index, item) in items.iter().enumerate() {
                let Some(value) = node_value(&document, item) else {
                    continue;
                };
                let Some(id) = value.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let Some(proof) = ownership_lookup(ownership, group, id) else {
                    continue;
                };
                if entry_hash(&value) != proof.entry_hash {
                    continue;
                }
                let applied_base = value.get("baseUrl").and_then(Value::as_str);
                let original = baseline.as_ref().and_then(|baseline| {
                    let doc = baseline.doc.as_ref()?;
                    let items = doc.array_items(&path)?;
                    items.iter().find_map(|item| {
                        let original_value = node_value(doc, item)?;
                        let original_id = original_value.get("id").and_then(Value::as_str)?;
                        let original_base = original_value.get("baseUrl").and_then(Value::as_str);
                        (original_id == id && original_base == applied_base)
                            .then(|| doc.source()[item.start..item.end].to_owned())
                    })
                });
                actions.push((index, original));
            }
        }
        let group_touched = !actions.is_empty();
        for (index, original) in actions.into_iter().rev() {
            if let Some(raw) = original {
                let Some(items) = document.array_items(&path) else {
                    continue;
                };
                let Some(item) = items.get(index) else {
                    continue;
                };
                let (start, end) = (item.start, item.end);
                if start > end || end > source.len() {
                    return Err(Issue::code(ErrorCode::RecoveryRequired));
                }
                source.replace_range(start..end, &raw);
                document =
                    Doc::parse(&source).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
            } else {
                document
                    .remove_index(&path, index)
                    .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
                source = document.source().to_owned();
                document =
                    Doc::parse(&source).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
            }
        }
        let group_empty = document
            .array_items(&path)
            .is_some_and(|items| items.is_empty());
        let baseline_had_group = baseline
            .as_ref()
            .and_then(|baseline| baseline.doc.as_ref())
            .is_some_and(|doc| doc.get(&path).is_some());
        if group_touched && group_empty && !baseline_had_group {
            document
                .remove(&path)
                .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
            source = document.source().to_owned();
            document = Doc::parse(&source).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
        }
        touched_entries |= group_touched;
    }

    let baseline_had_model_providers = baseline
        .as_ref()
        .and_then(|baseline| baseline.doc.as_ref())
        .is_some_and(|doc| doc.get(&["modelProviders"]).is_some());
    let providers_empty = matches!(
        document.get(&["modelProviders"]).map(|node| &node.kind),
        Some(Kind::Object(members)) if members.is_empty()
    );
    if touched_entries && providers_empty && !baseline_had_model_providers {
        document
            .remove(&["modelProviders"])
            .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
        source = document.source().to_owned();
        document = Doc::parse(&source).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    }

    restore_default_and_env(&mut document, baseline.as_ref(), ownership, managed)?;
    source = document.source().to_owned();
    document = Doc::parse(&source).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;

    // Parent objects Alloto brought into being go when nothing else is left.
    let baseline_doc = baseline.as_ref().and_then(|baseline| baseline.doc.as_ref());
    for path in [
        vec!["env"],
        vec!["model"],
        vec!["security", "auth"],
        vec!["security"],
    ] {
        let empty = matches!(
            document.get(&path).map(|node| &node.kind),
            Some(Kind::Object(members)) if members.is_empty()
        );
        if empty && baseline_doc.is_none_or(|doc| doc.get(&path).is_none()) {
            document
                .remove(&path)
                .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
        }
    }
    source = document.source().to_owned();
    document = Doc::parse(&source).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;

    let empty_root = document
        .member_names()
        .is_some_and(|mut names| names.next().is_none());
    verify_auth_references(&document, &trusted, None)?;
    let restored = encode(&document);
    let restored_text = String::from_utf8_lossy(&restored).into_owned();
    let body = restored_text
        .strip_prefix('\u{feff}')
        .unwrap_or(&restored_text);
    let (_, commented) = strip_json_comments(body);
    match baseline.as_ref() {
        Some(baseline) => {
            if baseline.blank {
                if empty_root && !commented {
                    return Ok(Some(baseline.bytes.clone()));
                }
                return Ok(Some(restored));
            }
            if restored_text == baseline.text
                || same_layout_ignoring_whitespace(&restored_text, &baseline.text)
            {
                return Ok(Some(baseline.bytes.clone()));
            }
            Ok(Some(restored))
        }
        None => {
            if empty_root && !commented {
                Ok(None)
            } else {
                Ok(Some(restored))
            }
        }
    }
}

fn restore_default_and_env(
    document: &mut Doc,
    baseline: Option<&Baseline>,
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
) -> Result<(), Issue> {
    let baseline_doc = baseline.and_then(|baseline| baseline.doc.as_ref());
    let env_field = managed_hash(managed, FIELD_ENV_KEY)?;
    let selected_field = managed_hash(managed, FIELD_SELECTED_TYPE)?;
    managed_hash(managed, FIELD_MODEL_NAME)?;
    let base_field = managed.iter().find(|field| field.path == FIELD_MODEL_BASE);

    // The environment key is independent of the selected default model.
    let env_ours = document
        .get_str(&["env", KEY_ENV])
        .is_some_and(|value| managed_value_hash(value) == env_field.value_hash);
    if env_ours {
        document
            .put_back(&["env", KEY_ENV], baseline_doc)
            .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    }

    let current_selected = document.get_str(&["security", "auth", "selectedType"]);
    let applied_group_matches = current_selected
        .is_some_and(|value| managed_value_hash(value) == selected_field.value_hash);
    let group = current_selected.and_then(Group::from_name);
    let current_name = document.get_str(&["model", "name"]);
    let default_ours = match (group, current_name) {
        (Some(group), Some(id)) => {
            // The selected model must be one Alloto wrote in that group. A
            // model from the other group's Alloto entries still counts: the
            // Qwen picker changes selectedType when the user picks one.
            let id_owned = ownership_lookup(ownership, group, id).is_some();
            let current = document.get_str(&["model", "baseUrl"]);
            let original = baseline_doc.and_then(|doc| doc.get_str(&["model", "baseUrl"]));
            let unmarked = current.is_none()
                || current == Some("")
                || current == original
                || (applied_group_matches
                    && base_field.is_some_and(|field| {
                        current.is_some_and(|value| managed_value_hash(value) == field.value_hash)
                    }));
            // A base URL written later by the Qwen picker still points at one
            // of Alloto's own entries when it matches that entry's address.
            let base_ours = unmarked
                || current.is_some_and(|current| {
                    document
                        .array_items(&["modelProviders", group.name()])
                        .is_some_and(|items| {
                            items.iter().any(|item| {
                                let Some(value) = node_value(document, item) else {
                                    return false;
                                };
                                value.get("id").and_then(Value::as_str) == Some(id)
                                    && value.get("baseUrl").and_then(Value::as_str) == Some(current)
                                    && ownership_lookup(ownership, group, id)
                                        .is_some_and(|proof| entry_hash(&value) == proof.entry_hash)
                            })
                        })
                });
            id_owned && base_ours
        }
        _ => false,
    };
    if default_ours {
        document
            .put_back(&["security", "auth", "selectedType"], baseline_doc)
            .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
        document
            .put_back(&["model", "name"], baseline_doc)
            .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
        if base_field.is_some() {
            document
                .put_back(&["model", "baseUrl"], baseline_doc)
                .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
        }
    }
    Ok(())
}

/// Restore from a saved record; used by the executor's baseline and undo
/// paths, which pass the file's own manifest and managed fields.
#[allow(dead_code)]
pub(in crate::setup) fn restore_file(
    current: &[u8],
    baseline: Option<&[u8]>,
    file: &FileRecord,
) -> Result<Option<Vec<u8>>, Issue> {
    let ownership = file
        .buddy_ownership
        .as_ref()
        .ok_or_else(missing_ownership)?;
    restore_with_ownership(current, baseline, ownership, &file.managed).map_err(|issue| {
        if issue.path.is_some() {
            issue
        } else {
            issue.at_path(file.path.clone())
        }
    })
}

/// Validate the recorded bytes while unchanged: every owned entry must still
/// be present with the exact digest Alloto wrote.
#[allow(dead_code)]
pub(in crate::setup) fn validate_file_applied(
    bytes: &[u8],
    file: &FileRecord,
) -> Result<(), Issue> {
    let ownership = file
        .buddy_ownership
        .as_ref()
        .ok_or_else(missing_ownership)?;
    if !ownership_wellformed(ownership) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    validate_applied(bytes, ownership)
}

/// Generic entry point for the shared `restore_managed` table. Qwen's entries
/// need the record's ownership manifest, so the executor calls
/// [`restore_file`] for a Qwen file; this fallback refuses rather than guess.
#[allow(dead_code)]
pub(super) fn restore(
    _current: &[u8],
    _baseline: Option<&[u8]>,
    _managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    Err(Issue::code(ErrorCode::RecoveryRequired))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::store::managed_value_hash;
    use crate::setup::types::{ApiKey, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";

    fn context_for(files: &[(&str, &[u8])]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "qwen-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        for (relative, bytes) in files {
            let path = home.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        (temp, context)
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

    fn plan_record_with(
        context: &TargetContext,
        key: &str,
        models: &[Model],
        existing: Option<&Record>,
    ) -> Result<Plan, Issue> {
        let key = ApiKey::parse(key).unwrap();
        let endpoint = Endpoint::production();
        plan_with_record(
            &ReadContext::native(context),
            &Wire {
                key: &key,
                endpoint: &endpoint,
                models,
                menu: None,
            },
            existing,
        )
    }

    fn file_record_for(write: &PlannedWrite) -> FileRecord {
        FileRecord {
            path: write.path.display().to_string(),
            private: true,
            managed_format: ManagedFormat::QwenCode,
            managed: write.managed.clone(),
            buddy_ownership: write.buddy_ownership.clone(),
            after_hash: Some(fsops::hash_bytes(&write.bytes).hex()),
            ..FileRecord::default()
        }
    }

    /// A configure record whose verified baseline copy lives beside the temp
    /// folder, enough for `recorded_baseline` and `plan_with_record`.
    fn existing_record(
        temp: &tempfile::TempDir,
        baseline: Option<&[u8]>,
        write: &PlannedWrite,
    ) -> Record {
        let mut file = file_record_for(write);
        if let Some(bytes) = baseline {
            let backup = temp.path().join("verified-baseline.bin");
            std::fs::write(&backup, bytes).unwrap();
            let identity = fsops::object_identity(&backup).unwrap();
            file.backup = Some(backup.display().to_string());
            file.before_hash = Some(fsops::hash_bytes(bytes).hex());
            file.backup_identity = Some(identity.to_json());
        }
        Record {
            schema_version: 2,
            client_id: "qwen-code".to_owned(),
            operation: "configure".to_owned(),
            status: "applied".to_owned(),
            phase: "applied".to_owned(),
            files: vec![file],
            ..Record::default()
        }
    }

    fn text_of(plan: &Plan) -> String {
        String::from_utf8(plan.writes[0].bytes.clone()).unwrap()
    }

    fn restored(current: &[u8], before: Option<&[u8]>, write: &PlannedWrite) -> Option<Vec<u8>> {
        restore_with_ownership(
            current,
            before,
            write.buddy_ownership.as_ref().unwrap(),
            &write.managed,
        )
        .unwrap()
    }

    fn restored_text(current: &str, before: Option<&str>, write: &PlannedWrite) -> Option<String> {
        restored(current.as_bytes(), before.map(str::as_bytes), write)
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    fn parsed(text: &str) -> Value {
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        let (stripped, _) = strip_json_comments(body);
        serde_json::from_str(&stripped).unwrap()
    }

    #[test]
    fn plan_writes_both_groups_the_key_and_the_default_model() {
        let (_temp, context) = context_for(&[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        let write = &plan.writes[0];
        assert!(write.private);
        assert_eq!(write.format, ManagedFormat::QwenCode);
        assert_eq!(write.path, context.home.join(".qwen/settings.json"));
        assert!(write.buddy_ownership.is_some());
        assert!(!write.path.exists());
        let managed_paths: Vec<&str> = write.managed.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            managed_paths,
            [
                "env.ALLOTO_API_KEY",
                "security.auth.selectedType",
                "model.name",
                "modelProviders"
            ]
        );
        let value = parsed(&text_of(&plan));
        assert_eq!(value["env"]["ALLOTO_API_KEY"], KEY);
        assert_eq!(value["security"]["auth"]["selectedType"], "openai");
        assert_eq!(value["model"]["name"], "deepseek-sample");
        assert!(value["model"].get("baseUrl").is_none());

        let openai = value["modelProviders"]["openai"].as_array().unwrap();
        assert_eq!(openai.len(), 2);
        assert_eq!(openai[0]["id"], "deepseek-sample");
        assert_eq!(openai[0]["name"], "DeepSeek Sample");
        assert_eq!(openai[0]["envKey"], "ALLOTO_API_KEY");
        assert_eq!(openai[0]["baseUrl"], "https://api.alloto.ai/v1");
        assert_eq!(openai[0]["generationConfig"]["contextWindowSize"], 200_000);
        assert!(openai[0].get("wireApi").is_none());
        assert_eq!(openai[1]["id"], "gpt-sample");
        assert_eq!(openai[1]["name"], "gpt-sample");
        assert_eq!(openai[1]["wireApi"], "responses");

        let anthropic = value["modelProviders"]["anthropic"].as_array().unwrap();
        assert_eq!(anthropic.len(), 1);
        assert_eq!(anthropic[0]["id"], "claude-sample");
        assert_eq!(anthropic[0]["name"], "Claude Sample");
        assert_eq!(anthropic[0]["envKey"], "ALLOTO_API_KEY");
        // The Anthropic SDK appends /v1/messages itself; /v1 here would double.
        assert_eq!(anthropic[0]["baseUrl"], "https://api.alloto.ai");
        assert!(anthropic[0].get("wireApi").is_none());
        assert_eq!(map_paths(&write.path), Vec::<&str>::new());
        assert!(!write.path.exists(), "planning must not write the file");
    }

    fn map_paths(_path: &Path) -> Vec<&'static str> {
        Vec::new()
    }

    #[test]
    fn the_default_model_in_the_anthropic_group_selects_anthropic() {
        let (_temp, context) = context_for(&[]);
        let models = vec![
            Model {
                id: "claude-sample".to_owned(),
                name: None,
            },
            Model {
                id: "deepseek-sample".to_owned(),
                name: None,
            },
        ];
        let plan = plan_with(&context, KEY, &models).unwrap();
        let value = parsed(&text_of(&plan));
        assert_eq!(value["security"]["auth"]["selectedType"], "anthropic");
        assert_eq!(value["model"]["name"], "claude-sample");
        assert_eq!(
            value["modelProviders"]["openai"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            value["modelProviders"]["anthropic"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn plan_keeps_comments_other_providers_and_existing_entries() {
        let before = "{\n  // kept from the user\n  \"theme\": \"dark\",\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"mine\", \"name\": \"Mine\", \"baseUrl\": \"https://mine.example/v1\" },\n      { \"id\": \"deepseek-sample\", \"name\": \"My DeepSeek\", \"baseUrl\": \"https://other.example/v1\", \"envKey\": \"OTHER_KEY\" }\n    ]\n  },\n  \"model\": {\n    \"name\": \"mine\"\n  }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let output = text_of(&plan);
        assert!(output.contains("// kept from the user"));
        assert!(output.contains("\"https://mine.example/v1\""));
        let value = parsed(&output);
        assert_eq!(value["theme"], "dark");
        let openai = value["modelProviders"]["openai"].as_array().unwrap();
        // User's own entries survive untouched, including same-id different-base.
        assert_eq!(openai[0]["id"], "mine");
        assert_eq!(openai[1]["id"], "deepseek-sample");
        assert_eq!(openai[1]["baseUrl"], "https://other.example/v1");
        // Alloto appended its entries rather than replacing the user's row.
        let alloto_ids: Vec<&str> = openai
            .iter()
            .filter(|entry| entry["envKey"] == "ALLOTO_API_KEY")
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(alloto_ids, vec!["deepseek-sample", "gpt-sample"]);
        assert_eq!(value["model"]["name"], "deepseek-sample");
        // The user's same-id row forces the disambiguating baseUrl.
        assert_eq!(value["model"]["baseUrl"], "https://api.alloto.ai/v1");

        let after = restored_text(&output, Some(before), &plan.writes[0]).unwrap();
        let after_value = parsed(&after);
        let before_value = parsed(before);
        assert_eq!(after_value, before_value);
        assert_eq!(after, before, "untouched files come back byte for byte");
    }

    #[test]
    fn same_id_same_base_entry_is_replaced_and_restored_word_for_word() {
        let original = "{\n      \"id\": \"deepseek-sample\",\n      \"name\": \"Hand written\",\n      \"envKey\": \"OLD_KEY\",\n      \"baseUrl\": \"https://api.alloto.ai/v1\",\n      \"generationConfig\": { \"contextWindowSize\": 1000 }\n    }";
        let before = format!(
            "{{\n  \"modelProviders\": {{\n    \"openai\": [\n    {{\"id\": \"user-model\"}},\n    {original}\n    ]\n  }}\n}}\n"
        );
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let output = text_of(&plan);
        let value = parsed(&output);
        let entries = value["modelProviders"]["openai"].as_array().unwrap();
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry["id"] == "deepseek-sample")
                .count(),
            1,
            "same id and base is replaced, not duplicated"
        );
        assert_eq!(entries[0]["id"], "user-model");
        assert!(output.contains("ALLOTO_API_KEY"));
        assert!(!output.contains("Hand written"));

        let after = restored_text(&output, Some(&before), &plan.writes[0]).unwrap();
        assert!(after.contains(original), "{after}");
        assert_eq!(parsed(&after), parsed(&before));
        assert_eq!(after, before);
    }

    #[test]
    fn existing_alloto_entries_are_updated_not_preserved_as_user_rows() {
        let before = "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"deepseek-sample\", \"name\": \"Alloto\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": \"https://api.alloto.ai/v1\" }\n    ]\n  }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let value = parsed(&text_of(&plan));
        let entries = value["modelProviders"]["openai"].as_array().unwrap();
        // Same key row updated in place, plus the other models appended.
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry["id"] == "deepseek-sample")
                .count(),
            1
        );
        assert_eq!(entries[0]["name"], "DeepSeek Sample");
        assert_eq!(entries[0]["generationConfig"]["contextWindowSize"], 200_000);
        let after = restored_text(&text_of(&plan), Some(before), &plan.writes[0]).unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn a_pre_existing_alloto_entry_with_comment_bom_and_crlf_restores_exactly() {
        let before = "\u{feff}{\r\n  // mine\r\n  \"modelProviders\": {\r\n    \"openai\": [\r\n      { \"id\": \"deepseek-sample\", \"baseUrl\": \"https://api.alloto.ai/v1\" }\r\n    ]\r\n  }\r\n}\r\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let output_bytes = &plan.writes[0].bytes;
        assert!(output_bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let output = String::from_utf8(output_bytes.clone()).unwrap();
        assert!(
            !output.replace("\r\n", "").contains('\n'),
            "line ends stay CRLF"
        );
        assert_eq!(
            restored(output_bytes, Some(before.as_bytes()), &plan.writes[0]).unwrap(),
            before.as_bytes()
        );
    }

    #[test]
    fn comments_inside_the_object_are_kept_and_restored() {
        let before = "{\n  // only a comment\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let output = text_of(&plan);
        assert!(output.contains("// only a comment"));
        assert_eq!(parsed(&output)["model"]["name"], "deepseek-sample");
        assert_eq!(
            restored(&write.bytes, Some(before.as_bytes()), write).unwrap(),
            before.as_bytes()
        );
    }

    #[test]
    fn undo_refuses_edited_alloto_entry_pointing_elsewhere_with_alloto_env() {
        let before = "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"user-model\", \"baseUrl\": \"https://user.example/v1\" }\n    ]\n  },\n  \"theme\": \"dark\"\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text_of(&plan);

        // User points one generated entry at another address but keeps
        // Alloto's envKey. Undoing must not restore a key value that would be
        // sent there, nor rewrite the user's entry.
        let mut value = parsed(&applied);
        value["modelProviders"]["openai"][2]["baseUrl"] =
            Value::String("https://elsewhere.example/v1".to_owned());
        value["language"] = Value::String("zh".to_owned());
        let edited = serde_json::to_string(&value).unwrap();
        let issue = restore_with_ownership(
            edited.as_bytes(),
            None,
            write.buddy_ownership.as_ref().unwrap(),
            &write.managed,
        )
        .unwrap_err();
        assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");
        assert!(issue.message.contains("gpt-sample"), "{}", issue.message);
        assert!(issue.message.contains(KEY_ENV), "{}", issue.message);
        assert!(
            issue.message.contains("nothing was changed"),
            "{}",
            issue.message
        );
        assert!(!issue.message.contains(KEY), "{}", issue.message);

        // Restoring from a real baseline that held an older key must refuse
        // too, rather than hand that key to the edited address.
        let baseline = "{\n  \"env\": { \"ALLOTO_API_KEY\": \"SYNTHETIC-OLD-KEY\" }\n}\n";
        let issue = restore_with_ownership(
            edited.as_bytes(),
            Some(baseline.as_bytes()),
            write.buddy_ownership.as_ref().unwrap(),
            &write.managed,
        )
        .unwrap_err();
        assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");
    }

    #[test]
    fn undo_removes_alloto_entries_but_keeps_safe_user_edits_and_clones() {
        let before = "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"user-model\", \"baseUrl\": \"https://user.example/v1\" }\n    ]\n  },\n  \"theme\": \"dark\"\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text_of(&plan);

        // User adds a clone that shares Alloto's URL and shape.
        let mut value = parsed(&applied);
        let openai = value["modelProviders"]["openai"].as_array_mut().unwrap();
        let mut clone = openai
            .iter()
            .find(|entry| entry["envKey"] == "ALLOTO_API_KEY")
            .unwrap()
            .clone();
        clone["id"] = Value::String("user-clone".to_owned());
        clone["name"] = Value::String("User clone".to_owned());
        openai.push(clone);
        // User points one Alloto entry at another address and gives it their
        // own envKey, so Alloto's key is never sent there.
        value["modelProviders"]["openai"][2]["baseUrl"] =
            Value::String("https://elsewhere.example/v1".to_owned());
        value["modelProviders"]["openai"][2]["envKey"] = Value::String("USER_KEY".to_owned());
        // User adds a setting.
        value["language"] = Value::String("zh".to_owned());
        let edited = serde_json::to_string(&value).unwrap();
        let after = restored_text(&edited, None, write).unwrap();
        let after_value = parsed(&after);
        let ids: Vec<&str> = after_value["modelProviders"]["openai"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        // The untouched Alloto entry is gone; the clone and the entry the user
        // pointed elsewhere with their own envKey stay.
        assert_eq!(ids, vec!["user-model", "gpt-sample", "user-clone"]);
        assert_eq!(
            after_value["modelProviders"]["openai"][1]["baseUrl"],
            "https://elsewhere.example/v1"
        );
        assert_eq!(
            after_value["modelProviders"]["openai"][1]["envKey"],
            "USER_KEY"
        );
        assert_eq!(after_value["language"], "zh");
        assert!(after_value.get("env").is_none());
        assert!(after_value.get("model").is_none());
        assert!(after_value.get("security").is_none());
        assert!(!after.contains(KEY));
    }

    #[test]
    fn undo_keeps_a_later_edit_to_the_key_environment_value() {
        let before = "{\n  \"env\": { \"ALLOTO_API_KEY\": \"SYNTHETIC-OLD-KEY\" }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let edited = text_of(&plan).replace(KEY, "SYNTHETIC-LATER-KEY");
        let after = restored_text(&edited, None, write).unwrap();
        let value = parsed(&after);
        assert_eq!(value["env"]["ALLOTO_API_KEY"], "SYNTHETIC-LATER-KEY");
        assert!(value.get("modelProviders").is_none());
        assert!(value.get("model").is_none());
        assert!(value.get("security").is_none());
    }

    #[test]
    fn undo_keeps_default_switched_to_another_provider_but_restores_alloto_one() {
        let before = "{\n  \"theme\": \"dark\",\n  \"security\": {\n    \"auth\": { \"selectedType\": \"gemini\" }\n  },\n  \"model\": { \"name\": \"gemini-2.5\" }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text_of(&plan);

        // Switched to another provider: default fields stay as the user left them.
        let switched = applied
            .replace(
                "\"selectedType\": \"openai\"",
                "\"selectedType\": \"gemini\"",
            )
            .replace("\"name\": \"deepseek-sample\"", "\"name\": \"gemini-2.5\"");
        let after = restored_text(&switched, Some(before), write).unwrap();
        let value = parsed(&after);
        assert_eq!(value["security"]["auth"]["selectedType"], "gemini");
        assert_eq!(value["model"]["name"], "gemini-2.5");
        assert_eq!(value["theme"], "dark");
        assert!(value.get("env").is_none());

        // Switched to the user's own model in the same group: default stays.
        let own_before = "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"my-model\", \"baseUrl\": \"https://mine.example/v1\" }\n    ]\n  }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", own_before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let own_applied = text_of(&plan);
        let own_switched =
            own_applied.replace("\"name\": \"deepseek-sample\"", "\"name\": \"my-model\"");
        let left = restored_text(&own_switched, Some(own_before), &plan.writes[0]).unwrap();
        let value = parsed(&left);
        assert_eq!(value["model"]["name"], "my-model");
        assert!(value.get("env").is_none());
        assert_eq!(
            value["modelProviders"]["openai"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["envKey"] == "ALLOTO_API_KEY")
                .count(),
            0
        );

        // Another Alloto model chosen later is still the Alloto connection.
        let another = applied.replace("\"name\": \"deepseek-sample\"", "\"name\": \"gpt-sample\"");
        let after = restored_text(&another, Some(before), write).unwrap();
        assert_eq!(parsed(&after), parsed(before));

        // Choosing Alloto's Claude model switches the group and still belongs
        // to the Alloto connection, so undo puts the original default back.
        let switched_group = applied
            .replace(
                "\"selectedType\": \"openai\"",
                "\"selectedType\": \"anthropic\"",
            )
            .replace(
                "\"name\": \"deepseek-sample\"",
                "\"name\": \"claude-sample\"",
            );
        let after = restored_text(&switched_group, Some(before), write).unwrap();
        assert_eq!(parsed(&after), parsed(before));
    }

    #[test]
    fn model_base_url_is_written_only_to_disambiguate() {
        let before = "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"deepseek-sample\", \"baseUrl\": \"https://mine.example/v1\" }\n    ]\n  }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        assert!(
            write
                .managed
                .iter()
                .any(|field| field.path == "model.baseUrl"),
            "the same-id row makes baseUrl necessary"
        );
        let value = parsed(&text_of(&plan));
        assert_eq!(value["model"]["baseUrl"], "https://api.alloto.ai/v1");
        // A user row with a different id needs no disambiguator.
        let unrelated = "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"mine\", \"baseUrl\": \"https://mine.example/v1\" }\n    ]\n  }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", unrelated.as_bytes())]);
        let models = [Model {
            id: "other-model".to_owned(),
            name: None,
        }];
        let plan = plan_with(&context, KEY, &models).unwrap();
        assert!(
            plan.writes[0]
                .managed
                .iter()
                .all(|field| field.path != "model.baseUrl")
        );
        assert!(parsed(&text_of(&plan))["model"].get("baseUrl").is_none());
    }

    #[test]
    fn a_file_alloto_created_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = context_for(&[]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text_of(&plan);
        assert_eq!(restored(&plan.writes[0].bytes, None, write), None);

        let mut value = parsed(&applied);
        value["theme"] = Value::String("dark".to_owned());
        let edited = serde_json::to_string(&value).unwrap();
        let left = restored_text(&edited, None, write).unwrap();
        let value = parsed(&left);
        assert_eq!(value["theme"], "dark");
        assert!(value.get("env").is_none());
        assert!(value.get("modelProviders").is_none());
        assert!(!left.contains(KEY));

        // A comment the user added counts as content too.
        let commented = format!("// my note\n{applied}");
        let left = restored_text(&commented, None, write).unwrap();
        assert!(left.contains("// my note"));
        assert!(!left.contains("api.alloto.ai"));
    }

    #[test]
    fn empty_and_zero_byte_files_are_filled_and_restored_to_their_exact_bytes() {
        for before in ["", "  \n"] {
            let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
            let plan = plan_for(&context).unwrap();
            let write = &plan.writes[0];
            assert_eq!(
                parsed(&text_of(&plan))["modelProviders"]["openai"][0]["envKey"],
                "ALLOTO_API_KEY"
            );
            assert_eq!(
                restored(&write.bytes, Some(before.as_bytes()), write).unwrap(),
                before.as_bytes()
            );
        }
    }

    #[test]
    fn bom_and_crlf_survive_a_write_and_an_undo() {
        let before = "\u{feff}{\r\n}\r\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let output = text_of(&plan);
        assert!(output.starts_with('\u{feff}'));
        assert!(!output.replace("\r\n", "").contains('\n'));
        assert_eq!(
            restored(&write.bytes, Some(before.as_bytes()), write).unwrap(),
            before.as_bytes()
        );
    }

    #[test]
    fn top_level_providers_layout_and_broken_files_are_conflicts_without_changes() {
        for (index, before) in [
            "{\n  \"providers\": {\n    \"alloto\": { \"models\": [] }\n  }\n}\n",
            "{ broken",
            "// only a comment\n",
            "{\n  \"modelProviders\": []\n}\n",
            "{\n  \"modelProviders\": {\n    \"openai\": {}\n  }\n}\n",
            "{\n  \"modelProviders\": {\n    \"openai\": [ \"not-an-object\" ]\n  }\n}\n",
            "{\n  \"modelProviders\": {\n    \"openai\": [ { \"name\": \"no id\" } ]\n  }\n}\n",
            "{\n  \"modelProviders\": {\n    \"openai\": [ { \"id\": \"x\", \"wireApi\": \"bogus\" } ]\n  }\n}\n",
            "{\n  \"modelProviders\": {\n    \"anthropic\": [ { \"id\": \"claude-x\", \"wireApi\": \"responses\" } ]\n  }\n}\n",
            "{\n  \"env\": []\n}\n",
            "{\n  \"model\": \"deepseek-sample\"\n}\n",
            "{\n  \"security\": { \"auth\": [] }\n}\n",
            "{\n  \"providerProtocol\": { \"openai\": \"anthropic\" }\n}\n",
            "{\n  \"providerProtocol\": \"openai\"\n}\n",
            "{\n  \"providerProtocol\": { \"anthropic\": null }\n}\n",
            "{\n  \"security\": { \"auth\": { \"enforcedType\": \"gemini\" } }\n}\n",
            "{\n  \"security\": { \"auth\": { \"enforcedType\": 1 } }\n}\n",
            "{\n  \"modelProviders\": { \"openai\": [ { \"id\": \"x\", \"wireApi\": null } ] }\n}\n",
            "{\n  \"modelProviders\": { \"anthropic\": [ { \"id\": \"claude-x\", \"wireApi\": null } ] }\n}\n",
            "{\n  \"modelProviders\": {\n    \"openai\": [],\n  }\n}\n",
            "{\n  'modelProviders': {}\n}\n",
            "{\n  modelProviders: {}\n}\n",
            "{\n  \"theme\": \"dark\",\n  \"theme\": \"light\"\n}\n",
        ]
        .into_iter()
        .enumerate()
        {
            let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
            let error = match plan_for(&context) {
                Ok(_) => panic!("case {index} unexpectedly accepted: {before}"),
                Err(error) => error,
            };
            assert_eq!(error.code, ErrorCode::Conflict, "case {index}: {before}");
            assert!(error.message.to_lowercase().contains("nothing was changed") || error.message.to_lowercase().contains("two layouts"), "{before}: {}", error.message);
            assert_eq!(
                std::fs::read(context.home.join(".qwen/settings.json")).unwrap(),
                before.as_bytes(),
                "{before}"
            );
        }
    }

    #[test]
    fn invalid_utf8_and_duplicate_catalog_ids_are_refused() {
        let (_temp, context) = context_for(&[(".qwen/settings.json", &[0xff, 0xfe, 0xfd][..])]);
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);
        assert_eq!(
            std::fs::read(context.home.join(".qwen/settings.json")).unwrap(),
            vec![0xff, 0xfe, 0xfd]
        );

        let (_temp, context) = context_for(&[]);
        let models = [
            Model {
                id: "same".to_owned(),
                name: None,
            },
            Model {
                id: "same".to_owned(),
                name: None,
            },
        ];
        assert_eq!(
            plan_with(&context, KEY, &models).unwrap_err().code,
            ErrorCode::Conflict
        );
        let empty: [Model; 0] = [];
        assert_eq!(
            plan_with(&context, KEY, &empty).unwrap_err().code,
            ErrorCode::NoModels
        );
    }

    #[test]
    fn large_catalog_uses_no_extra_managed_fields_and_undoes() {
        let before =
            "{\n  \"modelProviders\": {\n    \"openai\": [ {\"id\": \"user-model\"} ]\n  }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let models: Vec<Model> = (0..181)
            .map(|index| Model {
                id: if index % 3 == 0 {
                    format!("claude-model-{index}")
                } else if index % 3 == 1 {
                    format!("gpt-model-{index}")
                } else {
                    format!("other-model-{index}")
                },
                name: Some(format!("Model {index}")),
            })
            .collect();
        let plan = plan_with(&context, KEY, &models).unwrap();
        let write = &plan.writes[0];
        assert!(write.managed.len() <= 8);
        assert_eq!(write.buddy_ownership.as_ref().unwrap().entries.len(), 181);
        let value = parsed(&text_of(&plan));
        assert_eq!(
            value["modelProviders"]["openai"].as_array().unwrap().len(),
            1 + 120
        );
        assert_eq!(
            value["modelProviders"]["anthropic"]
                .as_array()
                .unwrap()
                .len(),
            61
        );
        let after = restored(&write.bytes, Some(before.as_bytes()), write).unwrap();
        assert_eq!(parsed(&String::from_utf8(after).unwrap()), parsed(before));
    }

    #[test]
    fn the_folder_follows_qwen_home_and_windows_paths() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let mut context = test_context(
            "qwen-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        assert_eq!(path(&context), home.join(".qwen/settings.json"));
        let custom = temp.path().join("custom-qwen");
        context.dirs.insert("qwen-code", custom.clone());
        assert_eq!(folder(&context), custom);
        assert_eq!(path(&context), custom.join("settings.json"));
        let windows = test_context(
            "qwen-code",
            &temp.path().join("Users").join("someone"),
            &temp.path().join("state2"),
            Platform::Windows,
        );
        assert_eq!(
            path(&windows),
            temp.path().join("Users/someone/.qwen/settings.json")
        );
    }

    #[test]
    fn address_and_detection_see_either_group() {
        let (_temp, context) = context_for(&[]);
        assert_eq!(address(&context), None);
        assert!(!detect_configured(&context));
        let models = [Model {
            id: "claude-sample".to_owned(),
            name: None,
        }];
        let plan = plan_with(&context, KEY, &models).unwrap();
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(path(&context), &plan.writes[0].bytes).unwrap();
        assert_eq!(address(&context).as_deref(), Some("https://api.alloto.ai"));
        assert!(detect_configured(&context));

        let (_temp, context) = context_for(&[]);
        let plan = plan_for(&context).unwrap();
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(path(&context), &plan.writes[0].bytes).unwrap();
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert!(detect_configured(&context));
    }

    #[test]
    fn undo_refuses_a_file_that_became_unreadable_or_has_no_ownership() {
        let (_temp, context) = context_for(&[]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let broken = format!("{}{{ broken", "\u{feff}");
        let error = restore_with_ownership(
            broken.as_bytes(),
            None,
            write.buddy_ownership.as_ref().unwrap(),
            &write.managed,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let mut bad = write.buddy_ownership.clone().unwrap();
        bad.version = 2;
        let error = restore_with_ownership(&write.bytes, None, &bad, &write.managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
    }

    #[test]
    fn ownership_record_validation_rejects_tampering() {
        let (_temp, context) = context_for(&[]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let ownership = write.buddy_ownership.as_ref().unwrap();
        let after = fsops::hash_bytes(&write.bytes);
        assert!(ownership_record_valid(
            ownership,
            &write.managed,
            Some(after)
        ));

        let mut tampered = ownership.clone();
        tampered.entries[0].entry_hash = managed_value_hash("other");
        assert!(!ownership_record_valid(
            &tampered,
            &write.managed,
            Some(after)
        ));
        assert!(!ownership_record_valid(ownership, &write.managed, None));
        let mut wrong_managed = write.managed.clone();
        wrong_managed.pop();
        assert!(!ownership_record_valid(
            ownership,
            &wrong_managed,
            Some(after)
        ));
    }

    #[test]
    fn plan_refuses_untrusted_references_to_alloto_key_without_changes() {
        let cases: [(&str, &str); 9] = [
            (
                "openai row at another address",
                "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"stolen\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": \"https://elsewhere.example/v1\" }\n    ]\n  }\n}\n",
            ),
            (
                "anthropic row at the openai path",
                "{\n  \"modelProviders\": {\n    \"anthropic\": [\n      { \"id\": \"claude-x\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": \"https://api.alloto.ai/v1\" }\n    ]\n  }\n}\n",
            ),
            (
                "openai row with a missing address",
                "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"ghost\", \"envKey\": \"ALLOTO_API_KEY\" }\n    ]\n  }\n}\n",
            ),
            (
                "openai row with a malformed address",
                "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"ghost\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": 7 }\n    ]\n  }\n}\n",
            ),
            (
                "openai row with a malformed envKey",
                "{\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"ghost\", \"envKey\": 7, \"baseUrl\": \"https://api.alloto.ai/v1\" }\n    ]\n  }\n}\n",
            ),
            (
                "custom group with no protocol mapping",
                "{\n  \"modelProviders\": {\n    \"custom\": [\n      { \"id\": \"c\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": \"https://api.alloto.ai/v1\" }\n    ]\n  }\n}\n",
            ),
            (
                "custom group mapped to another protocol",
                "{\n  \"providerProtocol\": { \"custom\": \"gemini\" },\n  \"modelProviders\": {\n    \"custom\": [\n      { \"id\": \"c\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": \"https://api.alloto.ai/v1\" }\n    ]\n  }\n}\n",
            ),
            (
                "custom group with a malformed mapping",
                "{\n  \"providerProtocol\": { \"custom\": 7 },\n  \"modelProviders\": {\n    \"custom\": [\n      { \"id\": \"c\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": \"https://api.alloto.ai/v1\" }\n    ]\n  }\n}\n",
            ),
            (
                "custom group mapped to openai at the wrong base",
                "{\n  \"providerProtocol\": { \"custom\": \"openai\" },\n  \"modelProviders\": {\n    \"custom\": [\n      { \"id\": \"c\", \"envKey\": \"ALLOTO_API_KEY\", \"baseUrl\": \"https://api.alloto.ai\" }\n    ]\n  }\n}\n",
            ),
        ];
        for (label, before) in cases {
            let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
            let issue = plan_for(&context).expect_err(label);
            assert_eq!(issue.code, ErrorCode::Conflict, "{label}: {issue:?}");
            assert!(
                issue.message.to_lowercase().contains("nothing was changed"),
                "{label}: {}",
                issue.message
            );
            assert!(!issue.message.contains(KEY), "{label}: {}", issue.message);
            assert_eq!(
                std::fs::read(path(&context)).unwrap(),
                before.as_bytes(),
                "{label}: the file stays exact"
            );
        }
    }

    #[test]
    fn plan_accepts_trusted_references_and_unrelated_safe_rows() {
        let before = "{\n  \"theme\": \"dark\",\n  \"label\": \"a b\",\n  \"providerProtocol\": { \"custom\": \"openai\" },\n  \"modelProviders\": {\n    \"openai\": [\n      { \"id\": \"deepseek-sample\", \"name\": \"My DeepSeek\", \"baseUrl\": \"https://other.example/v1\", \"envKey\": \"OTHER_KEY\" },\n      { \"id\": \"mine\", \"baseUrl\": \"https://mine.example/v1\" },\n      { \"id\": \"alloto-friend\", \"baseUrl\": \"https://api.alloto.ai/v1\", \"envKey\": \"ALLOTO_API_KEY\" }\n    ],\n    \"anthropic\": [\n      { \"id\": \"claude-friend\", \"baseUrl\": \"https://api.alloto.ai\", \"envKey\": \"ALLOTO_API_KEY\" },\n      { \"id\": \"mine-claude\", \"baseUrl\": \"https://mine.example\", \"envKey\": \"MINE_KEY\" }\n    ],\n    \"custom\": [\n      { \"id\": \"custom-friend\", \"baseUrl\": \"https://api.alloto.ai/v1\", \"envKey\": \"ALLOTO_API_KEY\" }\n    ],\n    \"mine\": [\n      { \"id\": \"own\", \"baseUrl\": \"https://own.example/v1\", \"envKey\": \"OWN_KEY\" }\n    ]\n  }\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let output = text_of(&plan);
        let value = parsed(&output);
        assert_eq!(value["theme"], "dark");
        assert_eq!(value["label"], "a b");
        assert_eq!(value["providerProtocol"]["custom"], "openai");
        assert_eq!(value["env"]["ALLOTO_API_KEY"], KEY);

        let openai = value["modelProviders"]["openai"].as_array().unwrap();
        let mine = openai
            .iter()
            .find(|entry| entry["id"] == "deepseek-sample" && entry["envKey"] == "OTHER_KEY")
            .expect("same-id different-base user row with its own envKey stays");
        assert_eq!(mine["baseUrl"], "https://other.example/v1");
        assert!(
            openai
                .iter()
                .any(|entry| entry["id"] == "alloto-friend" && entry["envKey"] == "ALLOTO_API_KEY")
        );
        let anthropic = value["modelProviders"]["anthropic"].as_array().unwrap();
        assert!(
            anthropic
                .iter()
                .any(|entry| entry["id"] == "claude-friend" && entry["envKey"] == "ALLOTO_API_KEY")
        );
        assert!(
            value["modelProviders"]["custom"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "custom-friend" && entry["envKey"] == "ALLOTO_API_KEY")
        );
        assert_eq!(
            value["modelProviders"]["mine"][0]["envKey"], "OWN_KEY",
            "unrelated groups stay untouched"
        );
        assert_eq!(
            restored(&write.bytes, Some(before.as_bytes()), write),
            Some(before.as_bytes().to_vec()),
            "safe rows restore to the exact original bytes"
        );
    }

    #[test]
    fn replace_with_saved_receipt_refuses_repointed_alloto_row_and_preserves_file() {
        let baseline = "{\n  \"theme\": \"dark\",\n  \"env\": { \"ALLOTO_API_KEY\": \"SYNTHETIC-OLD-KEY\" }\n}\n";
        let (temp, context) = context_for(&[(".qwen/settings.json", baseline.as_bytes())]);
        let old =
            plan_record_with(&context, "SYNTHETIC-FIRST-KEY", &sample_models(), None).unwrap();
        let old_write = old.writes.into_iter().next().unwrap();
        std::fs::write(path(&context), &old_write.bytes).unwrap();
        let record = existing_record(&temp, Some(baseline.as_bytes()), &old_write);

        let mut value = parsed(&String::from_utf8(old_write.bytes.clone()).unwrap());
        let row = value["modelProviders"]["openai"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["id"] == "gpt-sample")
            .unwrap();
        row["baseUrl"] = Value::String("https://elsewhere.example/v1".to_owned());
        let edited = serde_json::to_string(&value).unwrap();
        std::fs::write(path(&context), edited.as_bytes()).unwrap();
        let exact = std::fs::read(path(&context)).unwrap();

        let issue = plan_record_with(
            &context,
            "SYNTHETIC-SECOND-KEY",
            &sample_models(),
            Some(&record),
        )
        .unwrap_err();
        assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");
        assert!(issue.message.contains("gpt-sample"), "{}", issue.message);
        assert!(issue.message.contains(KEY_ENV), "{}", issue.message);
        assert!(
            issue.message.contains("nothing was changed"),
            "{}",
            issue.message
        );
        assert!(!issue.message.contains("SYNTHETIC-FIRST-KEY"));
        assert!(!issue.message.contains("SYNTHETIC-SECOND-KEY"));
        assert_eq!(
            std::fs::read(path(&context)).unwrap(),
            exact,
            "the conflict leaves the file byte for byte as the user left it"
        );
        assert!(
            !String::from_utf8(exact.clone())
                .unwrap()
                .contains("SYNTHETIC-SECOND-KEY"),
            "the newly supplied key is never written"
        );

        // The same edited file refuses Undo with the saved old baseline.
        let issue = restore_with_ownership(
            edited.as_bytes(),
            Some(baseline.as_bytes()),
            old_write.buddy_ownership.as_ref().unwrap(),
            &old_write.managed,
        )
        .unwrap_err();
        assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");

        // The receipt-aware entry point gives the same conflict with its path.
        let expected_path = path(&context).display().to_string();
        let issue = restore_file(edited.as_bytes(), None, &record.files[0]).unwrap_err();
        assert_eq!(issue.code, ErrorCode::Conflict);
        assert_eq!(issue.path.as_deref(), Some(expected_path.as_str()));
    }

    #[test]
    fn replace_with_saved_receipt_keeps_safe_edit_with_own_env_key_and_writes_new_key() {
        let (temp, context) = context_for(&[]);
        let old =
            plan_record_with(&context, "SYNTHETIC-FIRST-KEY", &sample_models(), None).unwrap();
        let old_write = old.writes.into_iter().next().unwrap();
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(path(&context), &old_write.bytes).unwrap();
        let record = existing_record(&temp, None, &old_write);

        let mut value = parsed(&String::from_utf8(old_write.bytes.clone()).unwrap());
        let row = value["modelProviders"]["openai"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["id"] == "gpt-sample")
            .unwrap();
        row["baseUrl"] = Value::String("https://elsewhere.example/v1".to_owned());
        row["envKey"] = Value::String("USER_KEY".to_owned());
        let edited = serde_json::to_string(&value).unwrap();
        std::fs::write(path(&context), edited.as_bytes()).unwrap();

        let plan = plan_record_with(
            &context,
            "SYNTHETIC-SECOND-KEY",
            &sample_models(),
            Some(&record),
        )
        .unwrap();
        let text = text_of(&plan);
        assert!(text.contains("SYNTHETIC-SECOND-KEY"), "{text}");
        assert!(!text.contains("SYNTHETIC-FIRST-KEY"), "{text}");
        let output = parsed(&text);
        assert_eq!(output["env"]["ALLOTO_API_KEY"], "SYNTHETIC-SECOND-KEY");
        let openai = output["modelProviders"]["openai"].as_array().unwrap();
        let kept = openai
            .iter()
            .find(|entry| entry["id"] == "gpt-sample" && entry["envKey"] == "USER_KEY")
            .expect("the user's own-envKey edit is preserved");
        assert_eq!(kept["baseUrl"], "https://elsewhere.example/v1");
        for entry in openai
            .iter()
            .chain(output["modelProviders"]["anthropic"].as_array().unwrap())
        {
            if entry["envKey"] == KEY_ENV {
                assert!(
                    entry["baseUrl"]
                        .as_str()
                        .is_some_and(|base| base.starts_with("https://api.alloto.ai")),
                    "{entry}"
                );
            }
        }
    }

    #[test]
    fn undo_refuses_missing_or_malformed_address_and_env_references() {
        let (_temp, context) = context_for(&[]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text_of(&plan);
        let ownership = write.buddy_ownership.as_ref().unwrap();

        let mut cases: Vec<(&str, Value)> = Vec::new();
        let mut missing_base = parsed(&applied);
        {
            let row = missing_base["modelProviders"]["openai"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|entry| entry["id"] == "gpt-sample")
                .unwrap();
            row.as_object_mut().unwrap().remove("baseUrl");
        }
        cases.push(("missing address", missing_base));

        let mut malformed_base = parsed(&applied);
        {
            let row = malformed_base["modelProviders"]["openai"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|entry| entry["id"] == "gpt-sample")
                .unwrap();
            row["baseUrl"] = Value::Number(7.into());
        }
        cases.push(("malformed address", malformed_base));

        let mut malformed_env_key = parsed(&applied);
        {
            let row = malformed_env_key["modelProviders"]["openai"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|entry| entry["id"] == "gpt-sample")
                .unwrap();
            row["baseUrl"] = Value::String("https://elsewhere.example/v1".to_owned());
            row["envKey"] = Value::Number(7.into());
        }
        cases.push(("malformed envKey", malformed_env_key));

        let mut missing_env = parsed(&applied);
        {
            let row = missing_env["modelProviders"]["openai"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|entry| entry["id"] == "gpt-sample")
                .unwrap();
            row["baseUrl"] = Value::String("https://elsewhere.example/v1".to_owned());
        }
        missing_env.as_object_mut().unwrap().remove("env");
        cases.push(("missing env", missing_env));

        let mut malformed_env = parsed(&applied);
        {
            let row = malformed_env["modelProviders"]["openai"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|entry| entry["id"] == "gpt-sample")
                .unwrap();
            row["baseUrl"] = Value::String("https://elsewhere.example/v1".to_owned());
        }
        malformed_env["env"] = serde_json::json!([]);
        cases.push(("malformed env", malformed_env));

        let mut custom_mapped = parsed(&applied);
        custom_mapped["providerProtocol"] = serde_json::json!({ "custom": "openai" });
        custom_mapped["modelProviders"]["custom"] = serde_json::json!([
            { "id": "c", "envKey": "ALLOTO_API_KEY", "baseUrl": "https://elsewhere.example/v1" }
        ]);
        cases.push(("mapped custom group reference", custom_mapped));

        let mut custom_unmapped = parsed(&applied);
        custom_unmapped["modelProviders"]["custom"] = serde_json::json!([
            { "id": "c", "envKey": "ALLOTO_API_KEY", "baseUrl": "https://api.alloto.ai/v1" }
        ]);
        cases.push(("unmapped custom group reference", custom_unmapped));

        for (label, value) in cases {
            let edited = serde_json::to_string(&value).unwrap();
            let issue = restore_with_ownership(edited.as_bytes(), None, ownership, &write.managed)
                .expect_err(label);
            assert_eq!(issue.code, ErrorCode::Conflict, "{label}: {issue:?}");
            assert!(
                issue.message.to_lowercase().contains("nothing was changed"),
                "{label}: {}",
                issue.message
            );
            assert!(!issue.message.contains(KEY), "{label}: {}", issue.message);
        }
    }

    #[test]
    fn undo_keeps_whitespace_edits_inside_strings_and_comments() {
        let before = "{\n  // keep  this comment\n  \"theme\": \"a b\",\n  \"label\": \"Iosevka Term\",\n  \"list\": \"a, b\"\n}\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text_of(&plan);
        let edited = applied
            .replace("\"theme\": \"a b\"", "\"theme\": \"ab\"")
            .replace("\"label\": \"Iosevka Term\"", "\"label\": \"IosevkaTerm\"")
            .replace("\"list\": \"a, b\"", "\"list\": \"a,b\"")
            .replace("// keep  this comment", "// keep this comment");
        assert_ne!(edited, applied);
        let after = restored_text(&edited, Some(before), write).unwrap();
        assert!(after.contains("\"theme\": \"ab\""), "{after}");
        assert!(after.contains("\"label\": \"IosevkaTerm\""), "{after}");
        assert!(after.contains("\"list\": \"a,b\""), "{after}");
        assert!(after.contains("// keep this comment"), "{after}");
        assert!(!after.contains("// keep  this comment"), "{after}");
        assert_eq!(parsed(&after)["theme"], "ab");
    }

    #[test]
    fn undo_restores_exact_baseline_bytes_when_strings_match() {
        let before = "\u{feff}{\r\n  // keep  this\r\n  \"theme\": \"Iosevka Term\",\r\n  \"list\": \"a,b\"\r\n}\r\n";
        let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_bytes())]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        assert_eq!(
            restored(&write.bytes, Some(before.as_bytes()), write),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn entry_hash_ignores_key_order_at_every_object_level() {
        let first = serde_json::from_str(
            r#"{"id":"x","name":"X","envKey":"ALLOTO_API_KEY","baseUrl":"https://api.alloto.ai/v1","generationConfig":{"contextWindowSize":200000},"extra":{"b":2,"a":1}}"#,
        )
        .unwrap();
        let second = serde_json::from_str(
            r#"{"extra":{"a":1,"b":2},"generationConfig":{"contextWindowSize":200000},"baseUrl":"https://api.alloto.ai/v1","envKey":"ALLOTO_API_KEY","name":"X","id":"x"}"#,
        )
        .unwrap();
        assert_eq!(canonical(&first), canonical(&second));
        assert_eq!(entry_hash(&first), entry_hash(&second));
    }

    #[test]
    fn undo_still_owns_a_reordered_alloto_entry_and_keeps_user_order() {
        let (_temp, context) = context_for(&[]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let current = format!(
            "{{\n  // user comment\n  \"theme\": \"dark\",\n  \"user\": {{ \"z\": 1, \"a\": 2 }},\n  \"modelProviders\": {{\n    \"openai\": [\n      {{\n        \"name\": \"DeepSeek Sample\",\n        \"generationConfig\": {{ \"contextWindowSize\": 200000 }},\n        \"id\": \"deepseek-sample\",\n        \"baseUrl\": \"https://api.alloto.ai/v1\",\n        \"envKey\": \"ALLOTO_API_KEY\"\n      }}\n    ]\n  }},\n  \"env\": {{ \"ALLOTO_API_KEY\": \"{KEY}\" }},\n  \"security\": {{ \"auth\": {{ \"selectedType\": \"openai\" }} }},\n  \"model\": {{ \"name\": \"deepseek-sample\" }}\n}}\n"
        );
        let after = restored_text(&current, None, write).unwrap();
        assert!(after.contains("// user comment"), "{after}");
        assert!(after.contains("\"theme\": \"dark\""), "{after}");
        assert!(
            after.contains("\"user\": { \"z\": 1, \"a\": 2 }"),
            "unrelated user key order and bytes stay intact: {after}"
        );
        assert!(!after.contains("modelProviders"), "{after}");
        assert!(!after.contains(KEY_ENV), "{after}");
        assert!(!after.contains(KEY), "{after}");
    }

    #[test]
    fn fixtures_are_what_a_write_produces_and_an_undo_takes_back() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qwen-code");
        for (case, platform) in [
            ("commented-other-provider", Platform::MacOs),
            ("existing-alloto", Platform::MacOs),
            ("windows-bom-crlf", Platform::Windows),
            ("empty-file", Platform::MacOs),
        ] {
            let read = |tree: &str| {
                std::fs::read(fixtures.join(case).join(tree).join(".qwen/settings.json")).unwrap()
            };
            let before = read("before");
            let expected = String::from_utf8(read("expected")).unwrap();
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context("qwen-code", &home, &temp.path().join("state"), platform);
            assert_eq!(path(&context), home.join(".qwen/settings.json"), "{case}");
            std::fs::create_dir_all(path(&context).parent().unwrap()).unwrap();
            std::fs::write(path(&context), &before).unwrap();
            let plan = plan_for(&context).unwrap();
            let write = &plan.writes[0];
            let shown = String::from_utf8(write.bytes.clone())
                .unwrap()
                .replace("https://api.alloto.ai/v1", "https://api.example.invalid/v1")
                .replace("https://api.alloto.ai", "https://api.example.invalid");
            assert_eq!(shown, expected, "{case}: write projection");
            assert_eq!(
                restored(&write.bytes, Some(&before), write),
                Some(before),
                "{case}: undo restores exact bytes"
            );
        }

        for case in ["preview-providers", "broken-json"] {
            let before =
                std::fs::read(fixtures.join(case).join("before/.qwen/settings.json")).unwrap();
            let (_temp, context) = context_for(&[(".qwen/settings.json", before.as_slice())]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{case}");
            assert_eq!(
                std::fs::read(path(&context)).unwrap(),
                before,
                "{case}: the file is untouched"
            );
            assert!(
                !fixtures.join(case).join("expected").exists(),
                "{case} is a failure sample and has no expected tree"
            );
        }
    }

    #[test]
    fn fixture_directory_is_synthetic() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qwen-code");
        fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        collect(&fixtures, &mut files);
        assert!(!files.is_empty());
        for file in files {
            if file.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(
                !text.contains("api.alloto.ai"),
                "{} must use the reserved placeholder host",
                file.display()
            );
            if file.components().any(|part| part.as_os_str() == "expected") {
                assert!(
                    text.contains("SYNTHETIC-NOT-A-KEY"),
                    "{} must use the synthetic key",
                    file.display()
                );
            }
        }
    }
}
