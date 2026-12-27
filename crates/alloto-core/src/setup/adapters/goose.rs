//! The Goose adapter (official stable v1.64.0, `aaif-goose/goose`).
//!
//! Goose reads two files from its configuration folder (`~/.config/goose` on
//! macOS and Linux, `%APPDATA%\Block\goose\config` on Windows, or
//! `<GOOSE_PATH_ROOT>/config` when supplied; the path layer resolves that
//! override into `context.dirs["goose"]`):
//!
//! * `custom_providers/alloto.json` is a declarative provider file owned as a
//!   whole by Alloto. It names provider `alloto`, speaks OpenAI Chat
//!   Completions, lists every model from the catalog with a context limit, and
//!   carries the exact `Authorization: Bearer <key>` header. `requires_auth`
//!   is false and `api_key_env` is empty, so Goose never asks the keychain or
//!   runs an auth command; no header or credential from an older file is
//!   carried over. The file is owner-only (0600). Its record uses
//!   `ManagedFormat::None` with no managed fields: Undo restores the proven
//!   baseline or deletes the file only while it still matches the exact bytes
//!   Alloto applied. A later user edit is a conflict, never an `Own`
//!   deletion.
//! * `config.yaml` selects the provider and default model. All edits are
//!   source-span splices over the strict block-YAML subset in `setup/yaml.rs`,
//!   so comments, ordering and unrelated entries stay byte-for-byte. Anchors,
//!   aliases, tags, ambiguous flow edits, duplicate keys and parse failures are
//!   refused as conflicts before any byte changes.
//!
//! Goose's own stable layout is used as the selector: when `providers` or
//! `active_provider` already exists the new layout is written
//! (`active_provider: alloto` and `providers.alloto` with `enabled`, `model`
//! and `configured`); when neither exists the older `GOOSE_PROVIDER` and
//! `GOOSE_MODEL` keys are written. The two layouts are never mixed by Alloto.
//! The YAML record is `ManagedFormat::Goose`: `providers.alloto` is proved by
//! the canonical digest of the complete provider entry and `active_provider`
//! by its exact value (legacy keys likewise). Undo restores only fields whose
//! complete proof still holds, keeps later model/provider selections and all
//! other fields, and also recognises Goose's own legacy-to-new migration,
//! where the new Goose deletes the old flat keys. After that migration the
//! prior provider/model is restored in the surviving structured layout (as the
//! official migration would represent it) so later launches keep it effective;
//! when nothing structured remains it reverses to the baseline flat keys, and
//! when neither layout can safely express the baseline it returns Conflict.
//!
//! Shared wiring uses the same module entry points as the other batch 3
//! adapters: `adapters/mod.rs` routes `plan`, `preflight`, `paths`, `path`,
//! `address`/`detect_configured` and `restore`; `store.rs` and the executor's
//! pre-mutation guard call [`managed_proof_valid`] and
//! [`validate_file_applied`] to prove a Goose record and its applied bytes.
//! `config.yaml` uses `ManagedFormat::Goose` through the generic field-level
//! restore, and `alloto.json` uses `ManagedFormat::None` whole-file proofs, so
//! the executor needs no Goose-specific branch.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use super::super::fsops;
use super::super::paths::TargetContext;
use super::super::store::{FileRecord, ManagedField, ManagedFormat, managed_value_hash};
use super::super::text::{Newline, TextStyle};
use super::super::types::{Endpoint, ErrorCode, Issue};
use super::super::yaml::{self, Document, Edit, Entry, Mapping, Node, Scalar};
use super::{Plan, ProbeKind, ReadContext, Snapshot, Wire};

const CONFIG_FILE: &str = "config.yaml";
const CUSTOM_DIR: &str = "custom_providers";
const PROVIDER_FILE: &str = "alloto.json";
const PROVIDER_ID: &str = "alloto";
const DISPLAY_NAME: &str = "Alloto";
const ENGINE: &str = "openai";
const CONTEXT_LIMIT: usize = 200_000;
const AUTHORIZATION: &str = "Authorization";

const ACTIVE_PROVIDER_KEY: &str = "active_provider";
const PROVIDERS_KEY: &str = "providers";
const LEGACY_PROVIDER_KEY: &str = "GOOSE_PROVIDER";
const LEGACY_MODEL_KEY: &str = "GOOSE_MODEL";

/// Managed-field paths for the new layout and the legacy layout.
const FIELD_ACTIVE: &str = "active_provider";
const FIELD_PROVIDER: &str = "providers.alloto";
const FIELD_LEGACY_PROVIDER: &str = "GOOSE_PROVIDER";
const FIELD_LEGACY_MODEL: &str = "GOOSE_MODEL";

fn conflict(message: impl Into<String>) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn invalid(message: impl Into<String>) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, message)
}

fn recovery_required() -> Issue {
    Issue::code(ErrorCode::RecoveryRequired)
}

fn at_path(issue: Issue, path: &Path) -> Issue {
    if issue.path.is_some() {
        issue
    } else {
        issue.at_path(path.display().to_string())
    }
}

fn managed(path: &str, value: &str) -> ManagedField {
    ManagedField {
        path: path.to_owned(),
        value_hash: managed_value_hash(value),
    }
}

// ---------------------------------------------------------------------------
// Paths and detection
// ---------------------------------------------------------------------------

/// Goose's configuration folder. `GOOSE_PATH_ROOT` and `XDG_CONFIG_HOME`
/// overrides are resolved by the path layer into `context.dirs["goose"]`; the
/// adapter never reads the process environment itself.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.goose_config_dir()
}

pub(super) fn config_path(context: &TargetContext) -> PathBuf {
    folder(context).join(CONFIG_FILE)
}

pub(super) fn provider_path(context: &TargetContext) -> PathBuf {
    folder(context).join(CUSTOM_DIR).join(PROVIDER_FILE)
}

/// Both files Alloto may change; `config.yaml` comes first, matching the
/// configured row's display path.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 2] {
    [config_path(context), provider_path(context)]
}

/// The file shown for this client.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    config_path(context)
}

fn selected_provider_in(text: &str) -> Option<String> {
    if text.trim().is_empty() || comment_only(text) {
        return None;
    }
    let document = yaml::parse_client(text).ok()?;
    let root = document.root.as_mapping()?;
    let key = if root.get(PROVIDERS_KEY).is_some() || root.get(ACTIVE_PROVIDER_KEY).is_some() {
        ACTIVE_PROVIDER_KEY
    } else {
        LEGACY_PROVIDER_KEY
    };
    let scalar = root.get(key)?.value.as_scalar()?;
    (!scalar.is_null()).then(|| scalar.value.clone())
}

fn read_provider_value(bytes: &[u8]) -> Option<Value> {
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = std::str::from_utf8(body).ok()?;
    if text.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(text).ok()
}

/// The address Goose would use when its configuration selects the custom
/// provider `alloto`, if that provider file still points at Alloto.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let config = fsops::read_optional(&config_path(context)).ok()??;
    let body = config.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&config);
    let text = std::str::from_utf8(body).ok()?;
    if selected_provider_in(text).as_deref() != Some(PROVIDER_ID) {
        return None;
    }
    let provider = fsops::read_optional(&provider_path(context)).ok()??;
    let value = read_provider_value(&provider)?;
    let object = value.as_object()?;
    if object.get("name")?.as_str()? != PROVIDER_ID {
        return None;
    }
    object
        .get("base_url")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Whether Goose already points at Alloto's production endpoint.
pub(super) fn detect_configured(context: &TargetContext) -> bool {
    address(context).is_some_and(|url| url == Endpoint::production().v1())
}

// ---------------------------------------------------------------------------
// YAML helpers
// ---------------------------------------------------------------------------

fn decode_text(bytes: &[u8]) -> Result<(TextStyle, String), Issue> {
    let (style, _) = TextStyle::detect(bytes);
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = String::from_utf8(body.to_vec()).map_err(|_| {
        conflict("The existing Goose configuration is not valid UTF-8; nothing was changed.")
    })?;
    Ok((style, text))
}

fn encode_body(style: &TextStyle, body: &str) -> Vec<u8> {
    if style.bom {
        let mut bytes = Vec::with_capacity(body.len() + 3);
        bytes.extend_from_slice(&[0xef, 0xbb, 0xbf]);
        bytes.extend_from_slice(body.as_bytes());
        bytes
    } else {
        body.as_bytes().to_vec()
    }
}

fn newline_for(style: &TextStyle, text: &str) -> &'static str {
    if text.contains("\r\n") || style.newline == Newline::Crlf {
        "\r\n"
    } else {
        "\n"
    }
}

fn comment_only(text: &str) -> bool {
    text.lines()
        .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
}

/// Parse planning YAML, turning every parse or subset failure into a
/// conflict: an existing file Alloto cannot safely edit is left untouched.
fn parse_plan_yaml(text: &str, path: &Path) -> Result<Document, Issue> {
    yaml::parse_client(text).map_err(|issue| {
        let mut mapped = conflict(issue.message);
        if let Some(line) = issue.line {
            mapped = mapped.at_line(line);
        }
        at_path(mapped, path)
    })
}

fn parse_restore_yaml(text: &str) -> Result<Document, Issue> {
    yaml::parse_client(text).map_err(|issue| {
        let mut mapped = conflict(issue.message);
        if let Some(line) = issue.line {
            mapped = mapped.at_line(line);
        }
        mapped
    })
}

fn insert_at(text: &str, offset: usize, block: &str, newline: &str) -> Result<String, Issue> {
    let prefix = if offset == text.len() && !text.ends_with('\n') {
        newline
    } else {
        ""
    };
    yaml::splice(
        text,
        vec![Edit {
            start: offset,
            end: offset,
            text: format!("{prefix}{block}"),
        }],
    )
}

/// Turn a key whose value is YAML null into a block mapping with `block` as
/// its indented children, preserving an inline comment on the key line.
fn insert_null_mapping(
    text: &str,
    entry: &Entry,
    block: &str,
    newline: &str,
) -> Result<String, Issue> {
    let mut edits = Vec::new();
    if let Some(scalar) = entry.value.as_scalar()
        && scalar.is_null()
        && scalar.span.start < scalar.span.end
    {
        edits.push(Edit {
            start: scalar.span.start,
            end: scalar.span.end,
            text: String::new(),
        });
    }
    let offset = entry.line_end;
    let prefix = if offset == text.len() && !text.ends_with('\n') {
        newline
    } else {
        ""
    };
    edits.push(Edit {
        start: offset,
        end: offset,
        text: format!("{prefix}{block}"),
    });
    yaml::splice(text, edits)
}

fn colon_after_key(text: &str, entry: &Entry) -> Result<usize, Issue> {
    text.get(entry.key_span.end..entry.line_end)
        .and_then(|rest| rest.find(':'))
        .map(|index| entry.key_span.end + index + 1)
        .ok_or_else(|| invalid("The YAML scalar has no value separator."))
}

fn key_indent(text: &str, entry: &Entry) -> usize {
    entry.key_span.start - yaml::line_start(text, entry.key_span.start)
}

/// Render a planned scalar (always a string) into a YAML field.
fn set_mapping_scalar(
    text: &str,
    path: &Path,
    parent_path: &[&str],
    key: &str,
    rendered: &str,
) -> Result<String, Issue> {
    let document = parse_plan_yaml(text, path)?;
    let newline = document.newline;
    let mut parent = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml must be a YAML mapping; nothing was changed.")
            .at_path(path.display().to_string())
    })?;
    for part in parent_path {
        let Some(entry) = parent.get(part) else {
            return Err(conflict(
                "Goose's config.yaml has an unsupported layout Alloto cannot edit; nothing was changed.",
            )
            .at_path(path.display().to_string()));
        };
        parent = entry.value.as_mapping().ok_or_else(|| {
            conflict(
                "Goose's config.yaml has an unsupported layout Alloto cannot edit; nothing was changed.",
            )
            .at_path(path.display().to_string())
        })?;
    }
    if let Some(entry) = parent.get(key) {
        match &entry.value {
            Node::Scalar(scalar) if scalar.is_null() && scalar.span.start >= scalar.span.end => {
                let colon = colon_after_key(text, entry)?;
                yaml::splice(
                    text,
                    vec![Edit {
                        start: colon,
                        end: colon,
                        text: format!(" {rendered}"),
                    }],
                )
            }
            Node::Scalar(scalar) => yaml::splice(
                text,
                vec![Edit {
                    start: scalar.span.start,
                    end: scalar.span.end,
                    text: rendered.to_owned(),
                }],
            ),
            _ => Err(conflict(format!(
                "Goose's {key} setting has an unsupported layout Alloto cannot edit; nothing was changed."
            ))
            .at_path(path.display().to_string())),
        }
    } else {
        let offset = parent
            .entries
            .last()
            .ok_or_else(|| {
                invalid("The YAML mapping is empty.").at_path(path.display().to_string())
            })?
            .line_end;
        let line = format!(
            "{}{}: {}{}",
            yaml::spaces(parent.indent),
            key,
            rendered,
            newline
        );
        insert_at(text, offset, &line, newline)
    }
}

fn provider_fields_block(indent: usize, model: &str, newline: &str) -> String {
    format!(
        "{}enabled: true{newline}{}{}configured: true{newline}",
        yaml::spaces(indent),
        yaml::emit_scalar_entry(indent, "model", model, newline),
        yaml::spaces(indent),
    )
}

fn alloto_entry_block(indent: usize, model: &str, newline: &str) -> String {
    format!(
        "{}alloto:{newline}{}",
        yaml::spaces(indent),
        provider_fields_block(indent + 2, model, newline)
    )
}

fn providers_block(indent: usize, model: &str, newline: &str) -> String {
    format!(
        "{}providers:{newline}{}",
        yaml::spaces(indent),
        alloto_entry_block(indent + 2, model, newline)
    )
}

fn legacy_block(indent: usize, model: &str, newline: &str) -> String {
    format!(
        "{}{}",
        yaml::emit_scalar_entry(indent, LEGACY_PROVIDER_KEY, PROVIDER_ID, newline),
        yaml::emit_scalar_entry(indent, LEGACY_MODEL_KEY, model, newline)
    )
}

// ---------------------------------------------------------------------------
// Canonical ownership proof
// ---------------------------------------------------------------------------

fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

fn canonical_scalar(scalar: &Scalar) -> String {
    if scalar.is_null() {
        return "null".to_owned();
    }
    if scalar.plain && matches!(scalar.value.as_str(), "true" | "false") {
        return format!("bool:{}", scalar.value);
    }
    format!("str:{}", json_string(&scalar.value))
}

/// Canonical JSON for a parsed YAML node. Mapping columns are sorted so key
/// order, comments, quoting (except boolean typing) and layout never change a
/// proof. Booleans keep their type so a quoted `"true"` never proves a Goose
/// boolean setting.
fn canonical_node(node: &Node) -> String {
    match node {
        Node::Scalar(scalar) => canonical_scalar(scalar),
        Node::Mapping(mapping) => {
            let mut entries: Vec<&Entry> = mapping.entries.iter().collect();
            entries.sort_by(|left, right| left.key.cmp(&right.key));
            let mut out = String::from("{");
            for (index, entry) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(&entry.key));
                out.push(':');
                out.push_str(&canonical_node(&entry.value));
            }
            out.push('}');
            out
        }
        Node::Sequence(sequence) => {
            let mut out = String::from("[");
            for (index, item) in sequence.items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_node(&item.node));
            }
            out.push(']');
            out
        }
    }
}

fn canonical_provider_entry(model: &str) -> String {
    format!(
        "{{\"configured\":bool:true,\"enabled\":bool:true,\"model\":str:{}}}",
        json_string(model)
    )
}

// ---------------------------------------------------------------------------
// Provider JSON file
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct GooseModel<'a> {
    name: &'a str,
    context_limit: usize,
}

#[derive(Serialize)]
struct GooseHeaders {
    #[serde(rename = "Authorization")]
    authorization: String,
}

#[derive(Serialize)]
struct GooseProviderFile<'a> {
    name: &'a str,
    engine: &'a str,
    display_name: &'a str,
    base_url: &'a str,
    models: Vec<GooseModel<'a>>,
    supports_streaming: bool,
    dynamic_models: bool,
    skip_canonical_filtering: bool,
    requires_auth: bool,
    api_key_env: &'a str,
    headers: GooseHeaders,
}

fn provider_file_bytes(wire: &Wire<'_>, base: &str, previous: &Value) -> Result<Vec<u8>, Issue> {
    let key = wire.key.expose();
    if key.is_empty() || !key.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err(conflict(
            "Alloto's API key cannot be written into a Goose authorization header; nothing was changed.",
        ));
    }
    let header = format!("Bearer {key}");
    let limits: std::collections::HashMap<_, _> = previous
        .get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|_| previous["base_url"] == base)
        .filter_map(|m| {
            Some((
                m["name"].as_str()?,
                super::model_settings::limit(&m["context_limit"])? as usize,
            ))
        })
        .collect();
    let provider = GooseProviderFile {
        name: PROVIDER_ID,
        engine: ENGINE,
        display_name: DISPLAY_NAME,
        base_url: base,
        models: wire
            .models
            .iter()
            .map(|model| GooseModel {
                name: model.id.as_str(),
                context_limit: limits
                    .get(model.id.as_str())
                    .copied()
                    .unwrap_or(CONTEXT_LIMIT),
            })
            .collect(),
        supports_streaming: true,
        dynamic_models: false,
        skip_canonical_filtering: true,
        requires_auth: false,
        api_key_env: "",
        headers: GooseHeaders {
            authorization: header,
        },
    };
    let mut bytes = serde_json::to_vec_pretty(&provider).map_err(|_| {
        conflict("Goose's custom provider file could not be written; nothing was changed.")
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Re-open the exact bytes planned for `alloto.json` as strict JSON and prove
/// the authorization header, origin and credential path are exactly Alloto's.
fn validate_provider_bytes(bytes: &[u8], wire: &Wire<'_>, base: &str) -> Result<(), Issue> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| recovery_required())?;
    let object = value.as_object().ok_or_else(recovery_required)?;
    if object.get("name").and_then(Value::as_str) != Some(PROVIDER_ID)
        || object.get("engine").and_then(Value::as_str) != Some(ENGINE)
        || object.get("display_name").and_then(Value::as_str) != Some(DISPLAY_NAME)
        || object.get("base_url").and_then(Value::as_str) != Some(base)
        || object.get("supports_streaming").and_then(Value::as_bool) != Some(true)
        || object.get("dynamic_models").and_then(Value::as_bool) != Some(false)
        || object
            .get("skip_canonical_filtering")
            .and_then(Value::as_bool)
            != Some(true)
        || object.get("requires_auth").and_then(Value::as_bool) != Some(false)
        || object.get("api_key_env").and_then(Value::as_str) != Some("")
        || object.contains_key("auth")
    {
        return Err(recovery_required());
    }
    let expected = format!("Bearer {}", wire.key.expose());
    let headers = object
        .get("headers")
        .and_then(Value::as_object)
        .ok_or_else(recovery_required)?;
    if headers.len() != 1
        || headers.get(AUTHORIZATION).and_then(Value::as_str) != Some(expected.as_str())
    {
        return Err(recovery_required());
    }
    let Some(Value::String(header_value)) = headers.get(AUTHORIZATION) else {
        return Err(recovery_required());
    };
    if header_value.contains('\r') || header_value.contains('\n') || header_value != &expected {
        return Err(recovery_required());
    }
    let models = object
        .get("models")
        .and_then(Value::as_array)
        .ok_or_else(recovery_required)?;
    if models.len() != wire.models.len() {
        return Err(recovery_required());
    }
    for (entry, model) in models.iter().zip(wire.models.iter()) {
        if entry.get("name").and_then(Value::as_str) != Some(model.id.as_str())
            || super::model_settings::limit(&entry["context_limit"]).is_none()
        {
            return Err(recovery_required());
        }
    }
    Ok(())
}

fn validate_existing_provider_file(snapshot: &Snapshot, path: &Path) -> Result<Value, Issue> {
    if snapshot.raw.is_none() {
        return Ok(Value::Null);
    }
    let text = snapshot.text.as_str();
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    let value: Value = serde_json::from_str(text).map_err(|_| {
        conflict(
            "The existing Goose custom_providers/alloto.json is not valid JSON; nothing was changed.",
        )
        .at_path(path.display().to_string())
    })?;
    let object = value.as_object().ok_or_else(|| {
        conflict(
            "The existing Goose custom_providers/alloto.json is not a provider object; nothing was changed.",
        )
        .at_path(path.display().to_string())
    })?;
    match object.get("name").and_then(Value::as_str) {
        Some(PROVIDER_ID) => Ok(value),
        Some(_) => Err(conflict(
            "The existing Goose custom_providers/alloto.json belongs to a provider with another name; it was not overwritten.",
        )
        .at_path(path.display().to_string())),
        None => Err(conflict(
            "The existing Goose custom_providers/alloto.json does not name provider alloto; it was not overwritten.",
        )
        .at_path(path.display().to_string())),
    }
}

/// Another `custom_providers/*.json` file must neither claim Alloto's provider
/// id nor be unreadable, because Goose loads every JSON file in that folder
/// and any failure or shared name prevents the declarative providers from
/// loading. Other provider files are only read, never changed. The folder and
/// its files are read through the operation's read view; a view that cannot
/// attest the directory contents (the WSL world today) fails closed here.
fn validate_sibling_provider_file(path: &Path, bytes: Vec<u8>) -> Result<(), Issue> {
    let text = String::from_utf8(bytes).map_err(|_| {
        conflict(
            "Another file in Goose's custom_providers folder is not valid JSON; nothing was changed.",
        )
        .at_path(path.display().to_string())
    })?;
    let value: Value = serde_json::from_str(&text).map_err(|_| {
        conflict(
            "Another file in Goose's custom_providers folder is not valid JSON; nothing was changed.",
        )
        .at_path(path.display().to_string())
    })?;
    let object = value.as_object().ok_or_else(|| {
        conflict(
            "Another file in Goose's custom_providers folder is not a provider object; nothing was changed.",
        )
        .at_path(path.display().to_string())
    })?;
    match object.get("name").and_then(Value::as_str) {
        Some(PROVIDER_ID) => Err(conflict(
            "Another Goose custom provider file already uses the provider name alloto; nothing was changed.",
        )
        .at_path(path.display().to_string())),
        Some(_) => Ok(()),
        None => Err(conflict(
            "Another Goose custom provider file has no provider name; nothing was changed.",
        )
        .at_path(path.display().to_string())),
    }
}

/// Validate the proven WSL provider-folder listing: every regular `.json`
/// sibling other than Alloto's own file must be a readable provider object
/// with a provider name that is not Alloto's. Kinds other than regular files
/// are skipped exactly like the native rule. `None` is a proven absent folder.
pub(in crate::setup) fn validate_wsl_sibling_listing(
    listing: &Option<fsops::GooseProvidersListing>,
    directory: &Path,
) -> Result<(), Issue> {
    let Some(listing) = listing else {
        return Ok(());
    };
    let mut siblings: Vec<(String, Vec<u8>)> = Vec::new();
    for leaf in &listing.entries {
        if leaf.name == PROVIDER_FILE || leaf.kind != fsops::GooseProviderKind::File {
            continue;
        }
        let Some(bytes) = leaf.content.clone() else {
            return Err(conflict(
                "Another file in Goose's custom_providers folder could not be read; nothing was changed.",
            )
            .at_path(directory.join(&leaf.name).display().to_string()));
        };
        siblings.push((leaf.name.clone(), bytes));
    }
    siblings.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, bytes) in siblings {
        validate_sibling_provider_file(&directory.join(&name), bytes)?;
    }
    Ok(())
}

fn check_sibling_providers(context: &ReadContext<'_>, provider: &Path) -> Result<(), Issue> {
    let Some(directory) = provider.parent() else {
        return Ok(());
    };
    if context.wsl() {
        // WSL gets one bounded, operation-scoped proof of the fixed provider
        // folder: names, kinds, directory identity and the captured bytes of
        // every regular `.json` leaf are validated together by the world.
        let listing = context.goose_custom_providers(directory)?;
        return validate_wsl_sibling_listing(&listing, directory);
    }
    let Some(entries) = context.list_files(directory)? else {
        return Ok(());
    };
    let mut sibling_paths = Vec::new();
    for path in entries {
        if path.file_name().is_some_and(|name| name == PROVIDER_FILE) {
            continue;
        }
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        match context.probe(&path)? {
            Some(ProbeKind::File) => sibling_paths.push(path),
            // A link, folder or other object is skipped as before.
            Some(_) | None => continue,
        }
    }
    sibling_paths.sort();
    for path in sibling_paths {
        let Some(bytes) = context.read_optional(&path)? else {
            return Err(conflict(
                "Another file in Goose's custom_providers folder could not be read; nothing was changed.",
            )
            .at_path(path.display().to_string()));
        };
        validate_sibling_provider_file(&path, bytes)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Config planning
// ---------------------------------------------------------------------------

fn validate_new_layout(root: &Mapping, path: &Path) -> Result<(), Issue> {
    let fail = |message: &str| conflict(message).at_path(path.display().to_string());
    if let Some(entry) = root.get(ACTIVE_PROVIDER_KEY)
        && entry.value.as_scalar().is_none()
    {
        return Err(fail(
            "Goose's active_provider setting has an unsupported layout; nothing was changed.",
        ));
    }
    if let Some(providers_entry) = root.get(PROVIDERS_KEY) {
        match &providers_entry.value {
            Node::Mapping(providers) => {
                if let Some(alloto) = providers.get(PROVIDER_ID) {
                    match &alloto.value {
                        Node::Mapping(alloto) => {
                            for key in ["enabled", "model", "configured"] {
                                if let Some(field) = alloto.get(key)
                                    && field.value.as_scalar().is_none()
                                {
                                    return Err(fail(
                                        "Goose's providers.alloto entry has an unsupported layout; nothing was changed.",
                                    ));
                                }
                            }
                        }
                        Node::Scalar(scalar) if scalar.is_null() => {}
                        _ => {
                            return Err(fail(
                                "Goose's providers.alloto entry has an unsupported layout; nothing was changed.",
                            ));
                        }
                    }
                }
            }
            Node::Scalar(scalar) if scalar.is_null() => {}
            _ => {
                return Err(fail(
                    "Goose's providers section has an unsupported layout; nothing was changed.",
                ));
            }
        }
    }
    Ok(())
}

fn validate_legacy_layout(root: &Mapping, path: &Path) -> Result<(), Issue> {
    for key in [LEGACY_PROVIDER_KEY, LEGACY_MODEL_KEY] {
        if let Some(entry) = root.get(key)
            && entry.value.as_scalar().is_none()
        {
            return Err(conflict(format!(
                "Goose's {key} setting has an unsupported layout; nothing was changed."
            ))
            .at_path(path.display().to_string()));
        }
    }
    Ok(())
}

fn ensure_active_provider(text: &str, path: &Path, newline: &str) -> Result<String, Issue> {
    let document = parse_plan_yaml(text, path)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml must be a YAML mapping; nothing was changed.")
            .at_path(path.display().to_string())
    })?;
    match root.get(ACTIVE_PROVIDER_KEY) {
        Some(_) => set_mapping_scalar(
            text,
            path,
            &[],
            ACTIVE_PROVIDER_KEY,
            &yaml::scalar_text(PROVIDER_ID),
        ),
        None => {
            let offset = root
                .entries
                .last()
                .ok_or_else(|| {
                    invalid("The YAML mapping is empty.").at_path(path.display().to_string())
                })?
                .line_end;
            let line =
                yaml::emit_scalar_entry(root.indent, ACTIVE_PROVIDER_KEY, PROVIDER_ID, newline);
            insert_at(text, offset, &line, newline)
        }
    }
}

fn ensure_provider_entry(text: &str, path: &Path, model: &str) -> Result<String, Issue> {
    let document = parse_plan_yaml(text, path)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml must be a YAML mapping; nothing was changed.")
            .at_path(path.display().to_string())
    })?;
    let Some(providers_entry) = root.get(PROVIDERS_KEY) else {
        let offset = root
            .entries
            .last()
            .ok_or_else(|| {
                invalid("The YAML mapping is empty.").at_path(path.display().to_string())
            })?
            .line_end;
        let block = providers_block(root.indent, model, newline);
        return insert_at(text, offset, &block, newline);
    };
    match &providers_entry.value {
        Node::Mapping(providers) => match providers.get(PROVIDER_ID) {
            None => {
                let offset = providers
                    .entries
                    .last()
                    .ok_or_else(|| invalid("The providers mapping is empty."))?
                    .line_end;
                let block = alloto_entry_block(providers.indent, model, newline);
                insert_at(text, offset, &block, newline)
            }
            Some(alloto_entry) => match &alloto_entry.value {
                Node::Mapping(alloto) => {
                    let _ = alloto;
                    let mut body = text.to_owned();
                    body = set_mapping_scalar(
                        &body,
                        path,
                        &[PROVIDERS_KEY, PROVIDER_ID],
                        "enabled",
                        "true",
                    )?;
                    body = set_mapping_scalar(
                        &body,
                        path,
                        &[PROVIDERS_KEY, PROVIDER_ID],
                        "model",
                        &yaml::scalar_text(model),
                    )?;
                    body = set_mapping_scalar(
                        &body,
                        path,
                        &[PROVIDERS_KEY, PROVIDER_ID],
                        "configured",
                        "true",
                    )?;
                    Ok(body)
                }
                Node::Scalar(scalar) if scalar.is_null() => {
                    let indent = key_indent(text, alloto_entry);
                    let fields = provider_fields_block(indent + 2, model, newline);
                    insert_null_mapping(text, alloto_entry, &fields, newline)
                }
                _ => Err(conflict(
                    "Goose's providers.alloto entry has an unsupported layout; nothing was changed.",
                )
                .at_path(path.display().to_string())),
            },
        },
        Node::Scalar(scalar) if scalar.is_null() => {
            let indent = key_indent(text, providers_entry);
            let block = alloto_entry_block(indent + 2, model, newline);
            insert_null_mapping(text, providers_entry, &block, newline)
        }
        _ => Err(conflict(
            "Goose's providers section has an unsupported layout; nothing was changed.",
        )
        .at_path(path.display().to_string())),
    }
}

fn plan_config_text(
    path: &Path,
    snapshot: &Snapshot,
    selected: &str,
) -> Result<(String, Vec<ManagedField>), Issue> {
    let expanded = yaml::expand_sections(&snapshot.text, &[PROVIDERS_KEY])
        .map_err(|e| e.at_path(path.display().to_string()))?;
    let text = expanded.as_str();
    if text.trim().is_empty() || comment_only(text) {
        let newline = newline_for(&snapshot.style, text);
        let mut body = text.to_owned();
        if !body.is_empty() && !body.ends_with('\n') {
            body.push_str(newline);
        }
        body.push_str(&legacy_block(0, selected, newline));
        let management = vec![
            managed(FIELD_LEGACY_PROVIDER, PROVIDER_ID),
            managed(FIELD_LEGACY_MODEL, selected),
        ];
        return Ok((body, management));
    }

    let document = parse_plan_yaml(text, path)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml must be a YAML mapping; nothing was changed.")
            .at_path(path.display().to_string())
    })?;
    // Goose's own selector decides the layout: either structured key means
    // the new layout; neither means the legacy flat keys. Alloto never mixes
    // the two by writing keys of the other layout.
    let new_layout = root.get(PROVIDERS_KEY).is_some() || root.get(ACTIVE_PROVIDER_KEY).is_some();
    if new_layout {
        validate_new_layout(root, path)?;
        let mut body = ensure_active_provider(text, path, newline)?;
        body = ensure_provider_entry(&body, path, selected)?;
        let document = parse_plan_yaml(&body, path)?;
        let provider = document
            .root
            .lookup(&[PROVIDERS_KEY, PROVIDER_ID])
            .ok_or_else(|| {
                conflict(
                    "Goose's providers.alloto entry could not be written; nothing was changed.",
                )
                .at_path(path.display().to_string())
            })?;
        let canonical = canonical_node(provider);
        let management = vec![
            managed(FIELD_ACTIVE, PROVIDER_ID),
            managed(FIELD_PROVIDER, &canonical),
        ];
        Ok((body, management))
    } else {
        validate_legacy_layout(root, path)?;
        let mut body = set_mapping_scalar(
            text,
            path,
            &[],
            LEGACY_PROVIDER_KEY,
            &yaml::scalar_text(PROVIDER_ID),
        )?;
        body = set_mapping_scalar(
            &body,
            path,
            &[],
            LEGACY_MODEL_KEY,
            &yaml::scalar_text(selected),
        )?;
        let management = vec![
            managed(FIELD_LEGACY_PROVIDER, PROVIDER_ID),
            managed(FIELD_LEGACY_MODEL, selected),
        ];
        Ok((body, management))
    }
}

fn validated_catalog<'a>(wire: &'a Wire<'_>) -> Result<&'a str, Issue> {
    let primary = wire.primary_model()?;
    let mut seen = BTreeSet::new();
    for model in wire.models {
        if model.id.trim().is_empty() {
            return Err(conflict(
                "A model from Alloto has no id; nothing was changed.",
            ));
        }
        if !seen.insert(model.id.as_str()) {
            return Err(conflict(
                "The Alloto model list has duplicate model ids; nothing was changed.",
            ));
        }
    }
    Ok(primary)
}

fn load_config_snapshot(context: &ReadContext<'_>, path: &Path) -> Result<Snapshot, Issue> {
    context.snapshot(path, "").map_err(|issue| {
        let issue = if issue.code == ErrorCode::InvalidConfig {
            Issue::new(ErrorCode::Conflict, issue.message)
        } else {
            issue
        };
        at_path(issue, path)
    })
}

/// Plan one Goose setup: `config.yaml` with the full owned-field proof and
/// `custom_providers/alloto.json` as a whole-file write with no managed
/// fields (so an edited provider file conflicts instead of being deleted).
pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let selected = validated_catalog(wire)?;
    let base = wire.openai_base();
    let config = config_path(context);
    let provider = provider_path(context);

    let provider_snapshot = load_config_snapshot(context, &provider)?;
    let previous = validate_existing_provider_file(&provider_snapshot, &provider)?;
    check_sibling_providers(context, &provider)?;

    let config_snapshot = load_config_snapshot(context, &config)?;
    let (config_body, management) = plan_config_text(&config, &config_snapshot, selected)?;
    let config_bytes = encode_body(&config_snapshot.style, &config_body);
    validate_applied_managed(&config_bytes, &management).map_err(|_| {
        invalid("The planned Goose configuration could not be verified; nothing was changed.")
            .at_path(config.display().to_string())
    })?;

    let provider_bytes = provider_file_bytes(wire, &base, &previous)?;
    validate_provider_bytes(&provider_bytes, wire, &base)?;

    Ok(Plan::default()
        .write_snapshot(
            config,
            config_bytes,
            true,
            &config_snapshot,
            ManagedFormat::Goose,
            management,
        )
        .write_snapshot(
            provider,
            provider_bytes,
            true,
            &provider_snapshot,
            ManagedFormat::None,
            Vec::new(),
        ))
}

/// Read-only conflict preflight before any lock folder, state entry or
/// transaction exists.
pub(super) fn preflight(context: &TargetContext, wire: &Wire<'_>) -> Result<(), Issue> {
    plan(&ReadContext::native(context), wire).map(|_| ())
}

// ---------------------------------------------------------------------------
// Ownership proof record helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    Legacy,
    New,
}

fn hash_valid(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The exact managed-field shape for one Goose layout, including fixed
/// proofs for the provider name and booleans.
fn managed_layout(managed: &[ManagedField]) -> Result<Layout, Issue> {
    let provider_hash = managed_value_hash(PROVIDER_ID);
    let matches = |index: usize, path: &str, hash: Option<&str>| {
        managed.get(index).is_some_and(|field| {
            field.path == path && hash.is_none_or(|expected| field.value_hash == expected)
        })
    };
    if managed.len() == 2
        && matches(0, FIELD_LEGACY_PROVIDER, Some(&provider_hash))
        && matches(1, FIELD_LEGACY_MODEL, None)
        && hash_valid(&managed[1].value_hash)
    {
        return Ok(Layout::Legacy);
    }
    if managed.len() == 2
        && matches(0, FIELD_ACTIVE, Some(&provider_hash))
        && matches(1, FIELD_PROVIDER, None)
        && hash_valid(&managed[1].value_hash)
    {
        return Ok(Layout::New);
    }
    Err(recovery_required())
}

/// Whether a saved record carries exactly the fields one Goose layout writes.
/// Exposed for the store's record validation.
#[allow(dead_code)]
pub(in crate::setup) fn managed_proof_valid(managed: &[ManagedField]) -> bool {
    managed_layout(managed).is_ok()
}

fn mapping_lookup<'a>(mapping: &'a Mapping, path: &[&str]) -> Option<&'a Node> {
    let (first, rest) = path.split_first()?;
    let entry = mapping.get(first)?;
    if rest.is_empty() {
        Some(&entry.value)
    } else {
        entry.value.lookup(rest)
    }
}

fn scalar_holds(root: &Mapping, path: &[&str], field: &ManagedField) -> bool {
    let Some(node) = mapping_lookup(root, path) else {
        return false;
    };
    let Some(scalar) = node.as_scalar() else {
        return false;
    };
    !scalar.is_null() && managed_value_hash(&scalar.value) == field.value_hash
}

fn provider_entry_holds(root: &Mapping, field: &ManagedField) -> bool {
    let Some(entry) = root
        .get(PROVIDERS_KEY)
        .and_then(|entry| entry.value.as_mapping())
        .and_then(|providers| providers.get(PROVIDER_ID))
    else {
        return false;
    };
    if entry.value.as_mapping().is_none() {
        return false;
    }
    managed_value_hash(&canonical_node(&entry.value)) == field.value_hash
}

fn validate_applied_root(root: &Mapping, managed: &[ManagedField]) -> Result<(), Issue> {
    match managed_layout(managed)? {
        Layout::Legacy => {
            if scalar_holds(root, &[LEGACY_PROVIDER_KEY], &managed[0])
                && scalar_holds(root, &[LEGACY_MODEL_KEY], &managed[1])
            {
                Ok(())
            } else {
                Err(recovery_required())
            }
        }
        Layout::New => {
            if scalar_holds(root, &[ACTIVE_PROVIDER_KEY], &managed[0])
                && provider_entry_holds(root, &managed[1])
            {
                Ok(())
            } else {
                Err(recovery_required())
            }
        }
    }
}

fn validate_applied_bytes(bytes: &[u8], managed: &[ManagedField]) -> Result<(), Issue> {
    let (_, text) = decode_text(bytes).map_err(|_| recovery_required())?;
    if text.trim().is_empty() || comment_only(&text) {
        return Err(recovery_required());
    }
    let document = parse_restore_yaml(&text).map_err(|_| recovery_required())?;
    let root = document.root.as_mapping().ok_or_else(recovery_required)?;
    validate_applied_root(root, managed)
}

fn validate_applied_managed(bytes: &[u8], managed: &[ManagedField]) -> Result<(), Issue> {
    validate_applied_bytes(bytes, managed)
}

/// Re-prove the exact bytes Alloto applied for an unchanged record: every
/// managed field is present with its recorded digest and the complete
/// `providers.alloto` entry matches its canonical proof. Exposed for the
/// store's recovery path.
#[allow(dead_code)]
pub(in crate::setup) fn validate_file_applied(
    bytes: &[u8],
    file: &FileRecord,
) -> Result<(), Issue> {
    validate_applied_bytes(bytes, &file.managed)
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct BaselineDoc {
    text: String,
    document: Option<Document>,
}

impl BaselineDoc {
    fn empty() -> Self {
        Self {
            text: String::new(),
            document: None,
        }
    }

    fn root(&self) -> Option<&Mapping> {
        self.document
            .as_ref()
            .and_then(|document| document.root.as_mapping())
    }

    fn root_entry(&self, key: &str) -> Option<&Entry> {
        self.root()?.get(key)
    }

    fn provider_entry(&self) -> Option<&Entry> {
        self.root()?
            .get(PROVIDERS_KEY)?
            .value
            .as_mapping()?
            .get(PROVIDER_ID)
    }

    /// A legacy provider/model scalar as Goose v1.64 reads it (a non-null
    /// string; plain booleans are not strings).
    fn legacy_string(&self, key: &str) -> Option<String> {
        let scalar = self.root_entry(key)?.value.as_scalar()?;
        if scalar.is_null() || (scalar.plain && matches!(scalar.value.as_str(), "true" | "false")) {
            return None;
        }
        Some(scalar.value.clone())
    }

    /// Providers Goose v1.64's migration would discover from this legacy
    /// baseline: every `*_configured` marker plus the active provider. Returns
    /// the model its migration would assign, which is the baseline model only
    /// for the active provider.
    fn legacy_provider_model(&self, name: &str) -> Option<String> {
        let provider = self.legacy_string(LEGACY_PROVIDER_KEY);
        if provider.as_deref() == Some(name) {
            return Some(self.legacy_string(LEGACY_MODEL_KEY).unwrap_or_default());
        }
        self.legacy_has_marker(name).then(String::new)
    }

    fn legacy_has_marker(&self, name: &str) -> bool {
        self.root().is_some_and(|root| {
            root.entries.iter().any(|entry| {
                let trimmed = entry.key.trim_end_matches("_configured");
                trimmed.len() < entry.key.len() && trimmed == name
            })
        })
    }
}

fn parse_baseline(baseline: Option<&[u8]>) -> Result<Option<BaselineDoc>, Issue> {
    let Some(bytes) = baseline else {
        return Ok(None);
    };
    let (_, text) = decode_text(bytes)?;
    let text = yaml::expand_sections(&text, &[PROVIDERS_KEY])?;
    if text.trim().is_empty() || comment_only(&text) {
        return Ok(Some(BaselineDoc {
            text,
            document: None,
        }));
    }
    let document = yaml::parse_client(&text).map_err(|issue| {
        let mut mapped = conflict(
            "The saved Goose config.yaml baseline is not valid YAML; nothing was changed.",
        );
        if let Some(line) = issue.line {
            mapped = mapped.at_line(line);
        }
        mapped
    })?;
    if document.root.as_mapping().is_none() {
        return Err(conflict(
            "The saved Goose config.yaml baseline is not a YAML mapping; nothing was changed.",
        ));
    }
    Ok(Some(BaselineDoc {
        text,
        document: Some(document),
    }))
}

/// Re-indent a raw baseline snippet to `new_indent` and normalise its line
/// endings to `newline`, preserving comments, quoting and order.
fn reindent_snippet(
    baseline: &str,
    start: usize,
    end: usize,
    old_indent: usize,
    new_indent: usize,
    newline: &str,
) -> String {
    let raw = &baseline[start.min(baseline.len())..end.min(baseline.len())];
    let raw = raw.trim_end_matches('\n').trim_end_matches('\r');
    let mut out = String::new();
    for line in raw.split('\n') {
        let line = line.trim_end_matches('\r');
        let leading = line.len() - line.trim_start_matches(' ').len();
        let rest = &line[leading..];
        if rest.is_empty() {
            out.push_str(newline);
            continue;
        }
        let adjusted = if new_indent >= old_indent {
            leading + (new_indent - old_indent)
        } else {
            leading.saturating_sub(old_indent - new_indent)
        };
        out.push_str(&" ".repeat(adjusted));
        out.push_str(rest);
        out.push_str(newline);
    }
    out
}

fn baseline_indent(text: &str, entry: &Entry) -> usize {
    key_indent(text, entry)
}

/// Replace, remove or re-insert one top-level entry from the immutable
/// baseline. Used for `active_provider` and the legacy scalar keys.
fn restore_top_entry(
    text: &str,
    baseline: &BaselineDoc,
    key: &str,
    newline: &str,
) -> Result<(String, bool), Issue> {
    let document = parse_restore_yaml(text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let current_entry = root.get(key);
    let base_entry = baseline.root_entry(key);
    match (current_entry, base_entry) {
        (Some(current), Some(base)) => {
            let current_indent = baseline_indent(text, current);
            let base_indent = baseline_indent(&baseline.text, base);
            let snippet = reindent_snippet(
                &baseline.text,
                base.line_start,
                base.line_end,
                base_indent,
                current_indent,
                newline,
            );
            let body = yaml::splice(
                text,
                vec![Edit {
                    start: current.line_start,
                    end: current.line_end,
                    text: snippet.clone(),
                }],
            )?;
            Ok((body, snippet != text[current.line_start..current.line_end]))
        }
        (Some(current), None) => {
            let body = yaml::splice(
                text,
                vec![Edit {
                    start: current.line_start,
                    end: current.line_end,
                    text: String::new(),
                }],
            )?;
            Ok((body, true))
        }
        (None, Some(base)) => {
            let offset = root.entries.last().map(|entry| entry.line_end).unwrap_or(0);
            let base_indent = baseline_indent(&baseline.text, base);
            let snippet = reindent_snippet(
                &baseline.text,
                base.line_start,
                base.line_end,
                base_indent,
                root.indent,
                newline,
            );
            let body = insert_at(text, offset, &snippet, newline)?;
            Ok((body, true))
        }
        (None, None) => Ok((text.to_owned(), false)),
    }
}

/// Restore or remove `providers.alloto` after its complete proof matched.
fn restore_provider_entry(
    text: &str,
    baseline: &BaselineDoc,
    newline: &str,
) -> Result<(String, bool), Issue> {
    let document = parse_restore_yaml(text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let Some(providers_entry) = root.get(PROVIDERS_KEY) else {
        return Ok((text.to_owned(), false));
    };
    let Some(providers) = providers_entry.value.as_mapping() else {
        return Ok((text.to_owned(), false));
    };
    let Some(alloto_entry) = providers.get(PROVIDER_ID) else {
        return Ok((text.to_owned(), false));
    };
    let current_indent = baseline_indent(text, alloto_entry);

    if let Some(base_entry) = baseline.provider_entry() {
        let base_indent = baseline_indent(&baseline.text, base_entry);
        let snippet = reindent_snippet(
            &baseline.text,
            base_entry.line_start,
            base_entry.line_end,
            base_indent,
            current_indent,
            newline,
        );
        let body = yaml::splice(
            text,
            vec![Edit {
                start: alloto_entry.line_start,
                end: alloto_entry.line_end,
                text: snippet,
            }],
        )?;
        return Ok((body, true));
    }

    // No Alloto entry in the baseline: remove the one Alloto added, then
    // clean up the providers container only when it became empty.
    let mut body = yaml::splice(
        text,
        vec![Edit {
            start: alloto_entry.line_start,
            end: alloto_entry.line_end,
            text: String::new(),
        }],
    )?;
    let document = parse_restore_yaml(&body)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let Some(providers_entry) = root.get(PROVIDERS_KEY) else {
        return Ok((body, true));
    };
    let empty = match &providers_entry.value {
        Node::Mapping(providers) => providers.entries.is_empty(),
        Node::Scalar(scalar) => scalar.is_null(),
        Node::Sequence(_) => false,
    };
    if !empty {
        return Ok((body, true));
    }
    if let Some(base_providers) = baseline.root_entry(PROVIDERS_KEY) {
        let base_indent = baseline_indent(&baseline.text, base_providers);
        let current_indent = baseline_indent(&body, providers_entry);
        let snippet = reindent_snippet(
            &baseline.text,
            base_providers.line_start,
            base_providers.line_end,
            base_indent,
            current_indent,
            newline,
        );
        body = yaml::splice(
            &body,
            vec![Edit {
                start: providers_entry.line_start,
                end: providers_entry.line_end,
                text: snippet,
            }],
        )?;
    } else {
        body = yaml::splice(
            &body,
            vec![Edit {
                start: providers_entry.line_start,
                end: providers_entry.line_end,
                text: String::new(),
            }],
        )?;
    }
    Ok((body, true))
}

fn trim_trailing_newlines(text: &str) -> &str {
    text.trim_end_matches(['\r', '\n'])
}

/// Append a baseline top-level snippet to a file that may have become empty
/// or comment-only after Alloto's own keys were removed.
fn append_top_snippet(
    body: &str,
    base: &BaselineDoc,
    base_entry: &Entry,
    newline: &str,
) -> Result<String, Issue> {
    let base_indent = baseline_indent(&base.text, base_entry);
    if body.trim().is_empty() || comment_only(body) {
        let snippet = reindent_snippet(
            &base.text,
            base_entry.line_start,
            base_entry.line_end,
            base_indent,
            0,
            newline,
        );
        let mut out = body.to_owned();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(newline);
        }
        out.push_str(&snippet);
        return Ok(out);
    }
    let document = parse_restore_yaml(body)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let offset = root.entries.last().map(|entry| entry.line_end).unwrap_or(0);
    let snippet = reindent_snippet(
        &base.text,
        base_entry.line_start,
        base_entry.line_end,
        base_indent,
        root.indent,
        newline,
    );
    insert_at(body, offset, &snippet, newline)
}

fn finish_restore(
    style: &TextStyle,
    current: &[u8],
    baseline: Option<&[u8]>,
    baseline_doc: Option<&BaselineDoc>,
    body: String,
    changed: bool,
) -> Result<Option<Vec<u8>>, Issue> {
    if !changed {
        return Ok(Some(current.to_vec()));
    }
    if let (Some(bytes), Some(base)) = (baseline, baseline_doc)
        && (body == base.text
            || trim_trailing_newlines(&body) == trim_trailing_newlines(&base.text))
    {
        return Ok(Some(bytes.to_vec()));
    }
    if baseline.is_none() && body.trim().is_empty() {
        return Ok(None);
    }
    if let Some(bytes) = baseline
        && baseline_doc.is_some_and(|base| base.text.trim().is_empty())
        && body.trim().is_empty()
    {
        return Ok(Some(bytes.to_vec()));
    }
    if !body.trim().is_empty() && !comment_only(&body) {
        parse_restore_yaml(&body).map_err(|_| recovery_required())?;
    }
    Ok(Some(encode_body(style, &body)))
}

fn migrated_provider_owned(root: &Mapping, model_field: &ManagedField) -> bool {
    let Some(entry) = root
        .get(PROVIDERS_KEY)
        .and_then(|entry| entry.value.as_mapping())
        .and_then(|providers| providers.get(PROVIDER_ID))
    else {
        return false;
    };
    let Some(model) = entry
        .value
        .as_mapping()
        .and_then(|mapping| mapping.get("model"))
        .and_then(|field| field.value.as_scalar())
        .filter(|scalar| !scalar.is_null())
    else {
        return false;
    };
    managed_value_hash(&model.value) == model_field.value_hash
        && canonical_node(&entry.value) == canonical_provider_entry(&model.value)
}

fn set_top_scalar_value(text: &str, key: &str, value: &str) -> Result<(String, bool), Issue> {
    let document = parse_restore_yaml(text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    if let Some(entry) = root.get(key) {
        let scalar = entry
            .value
            .as_scalar()
            .filter(|scalar| !scalar.is_null())
            .ok_or_else(|| {
                conflict(format!(
                    "Goose's {key} setting has an unsupported layout; nothing was changed."
                ))
            })?;
        if scalar.value == value {
            return Ok((text.to_owned(), false));
        }
        let body = yaml::splice(
            text,
            vec![Edit {
                start: scalar.span.start,
                end: scalar.span.end,
                text: yaml::scalar_text(value),
            }],
        )?;
        return Ok((body, true));
    }
    let offset = root
        .entries
        .last()
        .map(|entry| entry.line_end)
        .ok_or_else(|| {
            conflict("Goose's config.yaml has no top-level settings; nothing was changed.")
        })?;
    let line = yaml::emit_scalar_entry(root.indent, key, value, document.newline);
    Ok((insert_at(text, offset, &line, document.newline)?, true))
}

fn set_nested_scalar_value(
    text: &str,
    parent_path: &[&str],
    key: &str,
    value: &str,
) -> Result<(String, bool), Issue> {
    let document = parse_restore_yaml(text)?;
    let mut mapping = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    for part in parent_path {
        let entry = mapping.get(part).ok_or_else(|| {
            conflict("Goose's config.yaml has an unsupported layout Alloto cannot edit; nothing was changed.")
        })?;
        mapping = entry.value.as_mapping().ok_or_else(|| {
            conflict("Goose's config.yaml has an unsupported layout Alloto cannot edit; nothing was changed.")
        })?;
    }
    let scalar = mapping
        .get(key)
        .and_then(|entry| entry.value.as_scalar())
        .filter(|scalar| !scalar.is_null())
        .ok_or_else(|| {
            conflict("Goose's config.yaml has an unsupported layout Alloto cannot edit; nothing was changed.")
        })?;
    if scalar.value == value {
        return Ok((text.to_owned(), false));
    }
    let body = yaml::splice(
        text,
        vec![Edit {
            start: scalar.span.start,
            end: scalar.span.end,
            text: yaml::scalar_text(value),
        }],
    )?;
    Ok((body, true))
}

fn named_provider_block(indent: usize, name: &str, model: &str, newline: &str) -> String {
    format!(
        "{}{}:{newline}{}",
        yaml::spaces(indent),
        yaml::scalar_text(name),
        provider_fields_block(indent + 2, model, newline)
    )
}

fn insert_provider_entry(
    text: &str,
    name: &str,
    model: &str,
    newline: &str,
) -> Result<String, Issue> {
    let document = parse_restore_yaml(text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let Some(providers_entry) = root.get(PROVIDERS_KEY) else {
        let offset = root
            .entries
            .last()
            .map(|entry| entry.line_end)
            .ok_or_else(|| {
                conflict("Goose's config.yaml has no top-level settings; nothing was changed.")
            })?;
        let block = format!(
            "{}providers:{newline}{}",
            yaml::spaces(root.indent),
            named_provider_block(root.indent + 2, name, model, newline)
        );
        return insert_at(text, offset, &block, newline);
    };
    match &providers_entry.value {
        Node::Mapping(providers) => {
            let last = providers.entries.last().ok_or_else(|| {
                conflict("Goose's providers section is empty; nothing was changed.")
            })?;
            let block = named_provider_block(providers.indent, name, model, newline);
            insert_at(text, last.line_end, &block, newline)
        }
        Node::Scalar(scalar) if scalar.is_null() => {
            let indent = key_indent(text, providers_entry);
            let block = named_provider_block(indent + 2, name, model, newline);
            insert_null_mapping(text, providers_entry, &block, newline)
        }
        _ => Err(conflict(
            "Goose's providers section has an unsupported layout; nothing was changed.",
        )),
    }
}

/// Restore one baseline provider entry in the structured layout. Entries in
/// the exact non-active shape Goose's migration writes from a bare
/// `*_configured` marker get the baseline active model; user-edited entries
/// are kept as they are.
fn restore_baseline_provider(text: &str, name: &str, model: &str) -> Result<(String, bool), Issue> {
    let document = parse_restore_yaml(text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let newline = document.newline;
    let existing = match root.get(PROVIDERS_KEY) {
        None => None,
        Some(providers_entry) => match &providers_entry.value {
            Node::Mapping(providers) => providers.get(name).map(|entry| &entry.value),
            Node::Scalar(scalar) if scalar.is_null() => None,
            _ => {
                return Err(conflict(
                    "Goose's providers section has an unsupported layout; nothing was changed.",
                ));
            }
        },
    };
    let Some(node) = existing else {
        let body = insert_provider_entry(text, name, model, newline)?;
        return Ok((body, true));
    };
    if node.as_mapping().is_none() {
        return Err(conflict(format!(
            "Goose's providers.{name} entry has an unsupported layout; nothing was changed."
        )));
    }
    let canonical = canonical_node(node);
    if canonical == canonical_provider_entry(model) {
        return Ok((text.to_owned(), false));
    }
    if canonical != canonical_provider_entry("") {
        return Ok((text.to_owned(), false));
    }
    set_nested_scalar_value(text, &[PROVIDERS_KEY, name], "model", model)
}

fn remove_empty_providers_container(
    text: &str,
    baseline: &BaselineDoc,
    newline: &str,
) -> Result<(String, bool), Issue> {
    let document = parse_restore_yaml(text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let Some(providers_entry) = root.get(PROVIDERS_KEY) else {
        return Ok((text.to_owned(), false));
    };
    let empty = match &providers_entry.value {
        Node::Mapping(providers) => providers.entries.is_empty(),
        Node::Scalar(scalar) => scalar.is_null(),
        Node::Sequence(_) => false,
    };
    if !empty {
        return Ok((text.to_owned(), false));
    }
    if let Some(base_providers) = baseline.root_entry(PROVIDERS_KEY) {
        let base_indent = baseline_indent(&baseline.text, base_providers);
        let current_indent = baseline_indent(text, providers_entry);
        let snippet = reindent_snippet(
            &baseline.text,
            base_providers.line_start,
            base_providers.line_end,
            base_indent,
            current_indent,
            newline,
        );
        let body = yaml::splice(
            text,
            vec![Edit {
                start: providers_entry.line_start,
                end: providers_entry.line_end,
                text: snippet,
            }],
        )?;
        return Ok((body, true));
    }
    let body = yaml::splice(
        text,
        vec![Edit {
            start: providers_entry.line_start,
            end: providers_entry.line_end,
            text: String::new(),
        }],
    )?;
    Ok((body, true))
}

fn restore_new_layout(
    current: &[u8],
    baseline: Option<&[u8]>,
    baseline_doc: Option<&BaselineDoc>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let (style, text) = decode_text(current)?;
    if text.trim().is_empty() || comment_only(&text) {
        return Ok(Some(current.to_vec()));
    }
    let document = parse_restore_yaml(&text)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let active_field = &managed[0];
    let provider_field = &managed[1];
    let active_holds = scalar_holds(root, &[ACTIVE_PROVIDER_KEY], active_field);
    let provider_holds = provider_entry_holds(root, provider_field);
    if !active_holds && !provider_holds {
        return Ok(Some(current.to_vec()));
    }
    let base = baseline_doc.cloned().unwrap_or_else(BaselineDoc::empty);
    let mut body = text.clone();
    let mut changed = false;
    if active_holds {
        let (next, did) = restore_top_entry(&body, &base, ACTIVE_PROVIDER_KEY, newline)?;
        body = next;
        changed |= did;
    }
    if provider_holds {
        let (next, did) = restore_provider_entry(&body, &base, newline)?;
        body = next;
        changed |= did;
    }
    finish_restore(&style, current, baseline, baseline_doc, body, changed)
}

fn restore_legacy_layout(
    current: &[u8],
    baseline: Option<&[u8]>,
    baseline_doc: Option<&BaselineDoc>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let (style, text) = decode_text(current)?;
    if text.trim().is_empty() || comment_only(&text) {
        return Ok(Some(current.to_vec()));
    }
    let document = parse_restore_yaml(&text)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let provider_holds = scalar_holds(root, &[LEGACY_PROVIDER_KEY], &managed[0]);
    let model_holds = scalar_holds(root, &[LEGACY_MODEL_KEY], &managed[1]);
    if !provider_holds && !model_holds {
        return Ok(Some(current.to_vec()));
    }
    let base = baseline_doc.cloned().unwrap_or_else(BaselineDoc::empty);
    let mut body = text.clone();
    let mut changed = false;
    if provider_holds {
        let (next, did) = restore_top_entry(&body, &base, LEGACY_PROVIDER_KEY, newline)?;
        body = next;
        changed |= did;
    }
    if model_holds {
        let (next, did) = restore_top_entry(&body, &base, LEGACY_MODEL_KEY, newline)?;
        body = next;
        changed |= did;
    }
    finish_restore(&style, current, baseline, baseline_doc, body, changed)
}

/// Legacy record, new current layout: Goose v1.64's
/// `migrate_provider_config` moved `GOOSE_PROVIDER`/`GOOSE_MODEL` into
/// `active_provider`/`providers`, deleted the flat keys and `*_configured`
/// markers, and created non-active provider entries with an empty model for
/// every marker. Undo leaves exactly one effective layout:
///
/// * If only Alloto's untouched entry is left, reverse the migration back to
///   the baseline flat keys. On the next Goose launch those flat keys are
///   migrated again into baseline's active provider and model, so the prior
///   selection stays valid. (While the applied bytes are unchanged the
///   executor returns the exact baseline bytes before this merge runs.)
/// * If structured entries remain (baseline markers, later providers or later
///   edits), restore the baseline selection in that structured layout exactly
///   as the migration would have represented the baseline: `active_provider`
///   is the baseline provider, its entry gets the baseline model, and Alloto's
///   entry is removed or returned to a baseline alloto marker. Later user
///   selections and edits stay untouched. Flat legacy keys are never added
///   beside structured keys; if no safe structured representation exists (for
///   example a baseline model without a provider), return Conflict before any
///   file is written.
fn restore_migrated_to_new(
    current: &[u8],
    baseline: Option<&[u8]>,
    baseline_doc: Option<&BaselineDoc>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let (style, text) = decode_text(current)?;
    if text.trim().is_empty() || comment_only(&text) {
        return Ok(Some(current.to_vec()));
    }
    let document = parse_restore_yaml(&text)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let active_holds = scalar_holds(root, &[ACTIVE_PROVIDER_KEY], &managed[0]);
    let entry_owned = migrated_provider_owned(root, &managed[1]);
    if !active_holds && !entry_owned {
        return Ok(Some(current.to_vec()));
    }
    let base = baseline_doc.cloned().unwrap_or_else(BaselineDoc::empty);
    let baseline_provider = base.legacy_string(LEGACY_PROVIDER_KEY);
    let baseline_model = base.legacy_string(LEGACY_MODEL_KEY);
    let alloto_baseline_model = base.legacy_provider_model(PROVIDER_ID);

    if !active_holds {
        // A later provider selection is the user's. Only Alloto's untouched
        // entry is restored to the baseline alloto marker or removed.
        let (body, changed) = if let Some(model) = alloto_baseline_model.as_deref() {
            set_nested_scalar_value(&text, &[PROVIDERS_KEY, PROVIDER_ID], "model", model)?
        } else {
            restore_provider_entry(&text, &base, newline)?
        };
        return finish_restore(&style, current, baseline, baseline_doc, body, changed);
    }

    let (other_entries, user_alloto) = match root.get(PROVIDERS_KEY) {
        None => (false, false),
        Some(entry) => match &entry.value {
            Node::Mapping(providers) => (
                providers
                    .entries
                    .iter()
                    .any(|entry| entry.key != PROVIDER_ID),
                providers.get(PROVIDER_ID).is_some() && !entry_owned,
            ),
            Node::Scalar(scalar) if scalar.is_null() => (false, false),
            _ => {
                return Err(conflict(
                    "Goose's providers section has an unsupported layout; nothing was changed.",
                ));
            }
        },
    };
    let keep_structured = other_entries || user_alloto || base.legacy_has_marker(PROVIDER_ID);

    if !keep_structured {
        let mut body = text.clone();
        let mut changed = false;
        let (next, did) = restore_provider_entry(&body, &base, newline)?;
        body = next;
        changed |= did;
        let (next, did) = remove_empty_providers_container(&body, &base, newline)?;
        body = next;
        changed |= did;
        let (next, did) = restore_top_entry(&body, &base, ACTIVE_PROVIDER_KEY, newline)?;
        body = next;
        changed |= did;
        // Restore the baseline's own legacy provider/model keys only where
        // the user has not already put them back (that edit stays).
        for key in [LEGACY_PROVIDER_KEY, LEGACY_MODEL_KEY] {
            let Some(base_entry) = base.root_entry(key) else {
                continue;
            };
            let present = if body.trim().is_empty() || comment_only(&body) {
                false
            } else {
                let current_doc = parse_restore_yaml(&body)?;
                current_doc
                    .root
                    .as_mapping()
                    .is_some_and(|root| root.get(key).is_some())
            };
            if present {
                continue;
            }
            body = append_top_snippet(&body, &base, base_entry, newline)?;
            changed = true;
        }
        return finish_restore(&style, current, baseline, baseline_doc, body, changed);
    }

    let mut body = text.clone();
    let mut changed = false;
    if entry_owned {
        if let Some(model) = alloto_baseline_model.as_deref() {
            let (next, did) =
                set_nested_scalar_value(&body, &[PROVIDERS_KEY, PROVIDER_ID], "model", model)?;
            body = next;
            changed |= did;
        } else {
            let (next, did) = restore_provider_entry(&body, &base, newline)?;
            body = next;
            changed |= did;
        }
    }
    if let Some(provider) = baseline_provider.as_deref() {
        let (next, did) = set_top_scalar_value(&body, ACTIVE_PROVIDER_KEY, provider)?;
        body = next;
        changed |= did;
        if provider != PROVIDER_ID {
            let model = baseline_model.as_deref().unwrap_or("");
            let (next, did) = restore_baseline_provider(&body, provider, model)?;
            body = next;
            changed |= did;
        }
    } else {
        if baseline_model.is_some() {
            return Err(conflict(
                "Goose's saved legacy configuration has a model without a provider; the migrated structured layout cannot restore it safely; nothing was changed.",
            ));
        }
        let (next, did) = restore_top_entry(&body, &base, ACTIVE_PROVIDER_KEY, newline)?;
        body = next;
        changed |= did;
    }
    finish_restore(&style, current, baseline, baseline_doc, body, changed)
}

/// New record, legacy current layout: a user moved the selection back to flat
/// keys. Only fields whose complete proof still holds are restored.
fn restore_migrated_to_legacy(
    current: &[u8],
    baseline: Option<&[u8]>,
    baseline_doc: Option<&BaselineDoc>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let (style, text) = decode_text(current)?;
    if text.trim().is_empty() || comment_only(&text) {
        return Ok(Some(current.to_vec()));
    }
    let document = parse_restore_yaml(&text)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
    })?;
    let provider_holds = scalar_holds(root, &[LEGACY_PROVIDER_KEY], &managed[0]);
    let model_holds = root
        .get(LEGACY_MODEL_KEY)
        .and_then(|entry| entry.value.as_scalar())
        .filter(|scalar| !scalar.is_null())
        .is_some_and(|scalar| {
            managed_value_hash(&canonical_provider_entry(&scalar.value)) == managed[1].value_hash
        });
    if !provider_holds && !model_holds {
        return Ok(Some(current.to_vec()));
    }
    let base = baseline_doc.cloned().unwrap_or_else(BaselineDoc::empty);
    let mut body = text.clone();
    let mut changed = false;
    if provider_holds {
        let (next, did) = restore_top_entry(&body, &base, LEGACY_PROVIDER_KEY, newline)?;
        body = next;
        changed |= did;
    }
    if model_holds {
        let (next, did) = restore_top_entry(&body, &base, LEGACY_MODEL_KEY, newline)?;
        body = next;
        changed |= did;
    }
    // Put back baseline structured keys only when Alloto's legacy provider
    // selection was still ours. When the user moved to another provider, the
    // legacy choice stays and adding baseline active_provider would override
    // it under Goose's precedence.
    if changed && provider_holds {
        for key in [ACTIVE_PROVIDER_KEY, PROVIDERS_KEY] {
            let Some(base_entry) = base.root_entry(key) else {
                continue;
            };
            let current_doc = if body.trim().is_empty() || comment_only(&body) {
                None
            } else {
                Some(parse_restore_yaml(&body)?)
            };
            let present = current_doc.as_ref().is_some_and(|document| {
                document
                    .root
                    .as_mapping()
                    .is_some_and(|root| root.get(key).is_some())
            });
            if present {
                continue;
            }
            body = append_top_snippet(&body, &base, base_entry, newline)?;
        }
    }
    finish_restore(&style, current, baseline, baseline_doc, body, changed)
}

/// Undo one Goose `config.yaml`. `None` means Alloto created the file and
/// nothing the user wrote remains, so the file goes away.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let layout = managed_layout(managed)?;
    let baseline_doc = parse_baseline(baseline)?;
    let baseline_ref = baseline_doc.as_ref();
    let (_, current_text) = decode_text(current)?;
    let current_new = if current_text.trim().is_empty() || comment_only(&current_text) {
        None
    } else {
        let document = parse_restore_yaml(&current_text)?;
        let root = document.root.as_mapping().ok_or_else(|| {
            conflict("Goose's config.yaml is no longer a YAML mapping; nothing was changed.")
        })?;
        Some(root.get(PROVIDERS_KEY).is_some() || root.get(ACTIVE_PROVIDER_KEY).is_some())
    };
    match (layout, current_new) {
        (Layout::New, Some(true)) | (Layout::New, None) => {
            restore_new_layout(current, baseline, baseline_ref, managed)
        }
        (Layout::Legacy, Some(false)) | (Layout::Legacy, None) => {
            restore_legacy_layout(current, baseline, baseline_ref, managed)
        }
        (Layout::Legacy, Some(true)) => {
            restore_migrated_to_new(current, baseline, baseline_ref, managed)
        }
        (Layout::New, Some(false)) => {
            restore_migrated_to_legacy(current, baseline, baseline_ref, managed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::adapters::{PlannedWrite, restore_managed};
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Model};
    use serde_json::json;

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";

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

    fn context_at(platform: Platform) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("goose", &home, &temp.path().join("state"), platform);
        (temp, context)
    }

    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("goose", &home, &temp.path().join("state"), Platform::MacOs);
        for (relative, text) in files {
            let path = context.home.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        (temp, context)
    }

    fn home_bytes(files: &[(&str, Vec<u8>)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("goose", &home, &temp.path().join("state"), Platform::MacOs);
        for (relative, bytes) in files {
            let path = context.home.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        (temp, context)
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

    struct Written {
        config: PlannedWrite,
        provider: PlannedWrite,
        text: String,
    }

    fn written_at(context: &TargetContext) -> Written {
        let plan = plan_for(context).unwrap();
        let mut config = None;
        let mut provider = None;
        for write in plan.writes {
            if write.path == config_path(context) {
                config = Some(write);
            } else if write.path == provider_path(context) {
                provider = Some(write);
            } else {
                panic!("unexpected write {}", write.path.display());
            }
        }
        let config = config.expect("config.yaml write");
        let provider = provider.expect("provider write");
        assert!(config.private && provider.private);
        assert_eq!(config.format, ManagedFormat::Goose);
        assert_eq!(provider.format, ManagedFormat::None);
        assert!(provider.managed.is_empty());
        assert!(provider.buddy_ownership.is_none());
        let text = String::from_utf8(config.bytes.clone()).unwrap();
        Written {
            config,
            provider,
            text,
        }
    }

    fn undo_config(current: &[u8], before: Option<&[u8]>, write: &PlannedWrite) -> Option<Vec<u8>> {
        restore(current, before, &write.managed).unwrap()
    }

    fn assert_conflict_untouched(context: &TargetContext) {
        let before_config = std::fs::read(config_path(context)).ok();
        let before_provider = std::fs::read(provider_path(context)).ok();
        let error = plan_for(context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict, "{error:?}");
        assert_eq!(std::fs::read(config_path(context)).ok(), before_config);
        assert_eq!(std::fs::read(provider_path(context)).ok(), before_provider);
    }

    #[test]
    fn new_layout_writes_the_provider_and_a_full_entry_proof() {
        let (_temp, context) = home(&[(
            ".config/goose/config.yaml",
            "# comment\nactive_provider: other\nproviders:\n  other:\n    enabled: true\n    model: m\n    configured: true\n",
        )]);
        let written = written_at(&context);
        assert_eq!(
            written.text,
            "# comment\nactive_provider: alloto\nproviders:\n  other:\n    enabled: true\n    model: m\n    configured: true\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n"
        );
        assert_eq!(
            written
                .config
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["active_provider", "providers.alloto"]
        );
        let document = parse_plan_yaml(&written.text, Path::new("config.yaml")).unwrap();
        let provider = document.root.lookup(&["providers", "alloto"]).unwrap();
        assert_eq!(
            written.config.managed[1].value_hash,
            managed_value_hash(&canonical_node(provider))
        );
        assert_eq!(
            written.config.managed[0].value_hash,
            managed_value_hash("alloto")
        );
        let value: Value = serde_json::from_slice(&written.provider.bytes).unwrap();
        assert_eq!(value["name"], "alloto");
        assert_eq!(value["engine"], "openai");
        assert_eq!(value["display_name"], "Alloto");
        assert_eq!(value["base_url"], "https://api.alloto.ai/v1");
        assert_eq!(value["models"].as_array().unwrap().len(), 3);
        assert_eq!(value["models"][0]["name"], "deepseek-sample");
        assert_eq!(value["models"][0]["context_limit"], 200_000);
        assert_eq!(value["supports_streaming"], true);
        assert_eq!(value["dynamic_models"], false);
        assert_eq!(value["skip_canonical_filtering"], true);
        assert_eq!(value["requires_auth"], false);
        assert_eq!(value["api_key_env"], "");
        assert_eq!(value["headers"]["Authorization"], format!("Bearer {KEY}"));
        assert_eq!(value["headers"].as_object().unwrap().len(), 1);
        assert!(value.get("auth").is_none());
        assert!(
            validate_provider_bytes(
                &written.provider.bytes,
                &Wire {
                    key: &ApiKey::parse(KEY).unwrap(),
                    endpoint: &Endpoint::production(),
                    models: &sample_models(),
                    menu: None,
                },
                "https://api.alloto.ai/v1"
            )
            .is_ok()
        );
    }

    #[test]
    fn legacy_layout_writes_only_the_old_keys() {
        let (_temp, context) = home(&[(
            ".config/goose/config.yaml",
            "# comment\ntheme: dark\nGOOSE_PROVIDER: other\nGOOSE_MODEL: other-model\n",
        )]);
        let written = written_at(&context);
        assert_eq!(
            written.text,
            "# comment\ntheme: dark\nGOOSE_PROVIDER: alloto\nGOOSE_MODEL: deepseek-sample\n"
        );
        assert!(!written.text.contains("providers:"));
        assert!(!written.text.contains("active_provider"));
        assert_eq!(
            written
                .config
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["GOOSE_PROVIDER", "GOOSE_MODEL"]
        );
        assert_eq!(
            written.config.managed[0].value_hash,
            managed_value_hash("alloto")
        );
        assert_eq!(
            written.config.managed[1].value_hash,
            managed_value_hash("deepseek-sample")
        );
    }

    #[test]
    fn blank_comment_only_and_missing_configs_become_legacy_files() {
        for (before, expected) in [
            (
                None,
                "GOOSE_PROVIDER: alloto\nGOOSE_MODEL: deepseek-sample\n",
            ),
            (
                Some(""),
                "GOOSE_PROVIDER: alloto\nGOOSE_MODEL: deepseek-sample\n",
            ),
            (
                Some("# my comment\n"),
                "# my comment\nGOOSE_PROVIDER: alloto\nGOOSE_MODEL: deepseek-sample\n",
            ),
            (
                Some("# my comment"),
                "# my comment\nGOOSE_PROVIDER: alloto\nGOOSE_MODEL: deepseek-sample\n",
            ),
        ] {
            let (temp, context) = context_at(Platform::MacOs);
            if let Some(before) = before {
                std::fs::create_dir_all(config_path(&context).parent().unwrap()).unwrap();
                std::fs::write(config_path(&context), before).unwrap();
            }
            let plan = plan_for(&context).unwrap();
            let config = plan
                .writes
                .iter()
                .find(|write| write.path == config_path(&context))
                .unwrap();
            assert_eq!(String::from_utf8(config.bytes.clone()).unwrap(), expected);
            drop(temp);
        }
    }

    #[test]
    fn existing_provider_headers_auth_and_command_are_never_carried_over() {
        let (_temp, context) = home_bytes(&[
            (
                ".config/goose/config.yaml",
                b"active_provider: other\nproviders:\n  other:\n    enabled: true\n".to_vec(),
            ),
            (
                ".config/goose/custom_providers/alloto.json",
                br#"{
                  "name": "alloto",
                  "engine": "openai",
                  "display_name": "Old Alloto",
                  "base_url": "https://old.example.invalid/v1",
                  "models": [{"name": "old-model", "context_limit": 4096}],
                  "requires_auth": true,
                  "api_key_env": "OLD_KEY",
                  "auth": {"command": "/usr/local/bin/fake-token", "args": []},
                  "headers": {
                    "Authorization": "Bearer OLD-SYNTHETIC-KEY",
                    "X-Tenant": "SYNTHETIC-TENANT"
                  }
                }
"#
                .to_vec(),
            ),
        ]);
        let written = written_at(&context);
        let text = String::from_utf8(written.provider.bytes.clone()).unwrap();
        for forbidden in [
            "OLD-SYNTHETIC-KEY",
            "X-Tenant",
            "SYNTHETIC-TENANT",
            "fake-token",
            "OLD_KEY",
            "\"auth\"",
            "old.example.invalid",
            "old-model",
        ] {
            assert!(!text.contains(forbidden), "carried over {forbidden:?}");
        }
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value["headers"],
            json!({"Authorization": format!("Bearer {KEY}")})
        );
        assert_eq!(value["requires_auth"], false);
        assert_eq!(value["api_key_env"], "");
        assert!(value.get("auth").is_none());
        // The original file is still untouched until the shared pipeline
        // commits, and its raw bytes remain the whole-file baseline.
        assert!(
            std::fs::read_to_string(provider_path(&context))
                .unwrap()
                .contains("OLD-SYNTHETIC-KEY")
        );
        assert_eq!(
            written.provider.input.as_deref(),
            Some(std::fs::read(provider_path(&context)).unwrap().as_slice())
        );
    }

    #[test]
    fn special_key_characters_stay_inside_one_json_authorization_header() {
        let (_temp, context) = context_at(Platform::MacOs);
        let key = "SYNTHETIC\"key\\value";
        let plan = plan_with(&context, key, &sample_models()).unwrap();
        let provider = plan
            .writes
            .iter()
            .find(|write| write.path == provider_path(&context))
            .unwrap();
        let value: Value = serde_json::from_slice(&provider.bytes).unwrap();
        assert_eq!(value["headers"]["Authorization"], format!("Bearer {key}"));
        assert_eq!(value["headers"].as_object().unwrap().len(), 1);
        let text = String::from_utf8(provider.bytes.clone()).unwrap();
        assert!(text.contains("\\\"key\\\\value"));
        let config = plan
            .writes
            .iter()
            .find(|write| write.path == config_path(&context))
            .unwrap();
        assert!(
            !String::from_utf8(config.bytes.clone())
                .unwrap()
                .contains(key)
        );
    }

    #[test]
    fn catalog_errors_and_provider_conflicts_leave_every_file_untouched() {
        let (_temp, context) = context_at(Platform::MacOs);
        let empty: [Model; 0] = [];
        assert_eq!(
            plan_with(&context, KEY, &empty).unwrap_err().code,
            ErrorCode::NoModels
        );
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
        assert_eq!(
            plan_with(&context, KEY, &duplicate).unwrap_err().code,
            ErrorCode::Conflict
        );
        let empty_id = [Model {
            id: "  ".to_owned(),
            name: None,
        }];
        assert_eq!(
            plan_with(&context, KEY, &empty_id).unwrap_err().code,
            ErrorCode::Conflict
        );
        assert!(!folder(&context).exists());

        let (_temp, context) = home(&[(
            ".config/goose/custom_providers/alloto.json",
            r#"{"name":"someone_else","engine":"openai"}"#,
        )]);
        assert_conflict_untouched(&context);

        let (_temp, context) = home(&[(
            ".config/goose/custom_providers/alloto.json",
            r#"{"engine":"openai"}"#,
        )]);
        assert_conflict_untouched(&context);

        let (_temp, context) = home(&[(".config/goose/custom_providers/alloto.json", "{broken")]);
        assert_conflict_untouched(&context);

        let (_temp, context) = home(&[(
            ".config/goose/custom_providers/other.json",
            r#"{"name":"alloto","engine":"openai"}"#,
        )]);
        assert_conflict_untouched(&context);

        let (_temp, context) = home(&[(
            ".config/goose/custom_providers/other.json",
            "{not valid json",
        )]);
        assert_conflict_untouched(&context);

        // A valid provider file with another name is read but never changed.
        let (_temp, context) = home(&[(
            ".config/goose/custom_providers/other.json",
            r#"{"name":"other","engine":"openai"}"#,
        )]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(
            std::fs::read_to_string(
                context
                    .home
                    .join(".config/goose/custom_providers/other.json")
            )
            .unwrap(),
            r#"{"name":"other","engine":"openai"}"#
        );
    }

    #[test]
    fn unsupported_yaml_and_layouts_are_refused_without_changes() {
        for before in [
            "providers: {other: {enabled: true, enabled: false}}\n",
            "active_provider: &a alloto\nproviders:\n  other: *a\n",
            "providers: !custom\n  alloto:\n    enabled: true\n",
            "providers:\n  - other\n",
            "providers:\n  alloto: not-a-mapping\n",
            "providers:\n  alloto:\n    enabled: [true]\n",
            "active_provider: [alloto]\n",
            "providers:\n  alloto:\n    enabled: true\nproviders:\n  other: {}\n",
            "providers:\n  alloto:\n    enabled: true\n    enabled: false\n",
            "providers:\n  alloto: [unclosed\n",
            "---\nproviders:\n  alloto:\n    enabled: true\n",
            "providers:\n  alloto:\n    enabled: true\n---\nother: 1\n",
            "- just\n- a list\n",
            "just a scalar\n",
            "GOOSE_PROVIDER:\n  nested: mapping\n",
        ] {
            let (_temp, context) = home(&[(".config/goose/config.yaml", before)]);
            assert_conflict_untouched(&context);
        }

        let (_temp, context) = home_bytes(&[(".config/goose/config.yaml", vec![0xff, 0xfe, 0xfd])]);
        assert_conflict_untouched(&context);
    }

    #[test]
    fn new_layout_later_model_and_provider_choices_are_preserved() {
        let before = "# synthetic\nactive_provider: other\nproviders:\n  other:\n    enabled: true\n    model: other-model\n    configured: true\n";
        let (_temp, context) = home(&[(".config/goose/config.yaml", before)]);
        let written = written_at(&context);

        // The user switched to another provider and added a setting. Alloto's
        // untouched alloto entry goes, while the new provider selection and
        // the user's field stay.
        let edited = written
            .text
            .replace("active_provider: alloto", "active_provider: third");
        let edited = edited.replace(
            "  other:\n",
            "  third:\n    enabled: true\n    model: third-model\n    configured: true\n  other:\n",
        );
        let restored = String::from_utf8(
            undo_config(edited.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: third"));
        assert!(
            restored.contains(
                "  third:\n    enabled: true\n    model: third-model\n    configured: true"
            )
        );
        assert!(
            restored.contains(
                "  other:\n    enabled: true\n    model: other-model\n    configured: true"
            )
        );
        assert!(!restored.contains("  alloto:"));

        // The user kept Alloto active but picked another model in it. That
        // edited provider entry is theirs now; the provider selection Alloto
        // wrote is still restored while the model choice stays.
        let edited = written
            .text
            .replace("model: deepseek-sample", "model: claude-sample");
        let restored = String::from_utf8(
            undo_config(edited.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: other"));
        assert!(
            restored.contains(
                "  other:\n    enabled: true\n    model: other-model\n    configured: true"
            )
        );
        assert!(restored.contains(
            "  alloto:\n    enabled: true\n    model: claude-sample\n    configured: true"
        ));

        // A user edit to an unrelated field keeps the restored baseline
        // provider while preserving the edit.
        let edited = written.text.replace(
            "active_provider: alloto",
            "mode: dark\nactive_provider: alloto",
        );
        let restored = String::from_utf8(
            undo_config(edited.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert_eq!(
            restored,
            "# synthetic\nmode: dark\nactive_provider: other\nproviders:\n  other:\n    enabled: true\n    model: other-model\n    configured: true\n"
        );
    }

    #[test]
    fn legacy_layout_later_edits_keep_other_and_changed_values() {
        let before = "# synthetic\nGOOSE_PROVIDER: other\nGOOSE_MODEL: other-model\ntheme: dark\n";
        let (_temp, context) = home(&[(".config/goose/config.yaml", before)]);
        let written = written_at(&context);

        // Provider switched to another provider: both fields are the user's.
        let edited = written
            .text
            .replace("GOOSE_PROVIDER: alloto", "GOOSE_PROVIDER: third")
            .replace("GOOSE_MODEL: deepseek-sample", "GOOSE_MODEL: third-model");
        let restored = undo_config(edited.as_bytes(), Some(before.as_bytes()), &written.config);
        assert_eq!(restored, Some(edited.clone().into_bytes()));

        // Provider switched but the model is still exactly Alloto's: put the
        // model back to its baseline value while keeping the user's provider.
        let edited = written
            .text
            .replace("GOOSE_PROVIDER: alloto", "GOOSE_PROVIDER: third");
        let restored = String::from_utf8(
            undo_config(edited.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert!(restored.contains("GOOSE_PROVIDER: third"));
        assert!(restored.contains("GOOSE_MODEL: other-model"));
        assert!(restored.contains("theme: dark"));

        // Provider still Alloto, model changed later: provider is restored
        // and the later model choice stays.
        let edited = written
            .text
            .replace("GOOSE_MODEL: deepseek-sample", "GOOSE_MODEL: claude-sample");
        let restored = String::from_utf8(
            undo_config(edited.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert!(restored.contains("GOOSE_PROVIDER: other"));
        assert!(restored.contains("GOOSE_MODEL: claude-sample"));

        // Unrelated edit only: exact baseline values come back.
        let edited = written.text.replace("theme: dark", "theme: light");
        let restored = String::from_utf8(
            undo_config(edited.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert!(restored.contains("GOOSE_PROVIDER: other"));
        assert!(restored.contains("GOOSE_MODEL: other-model"));
        assert!(restored.contains("theme: light"));
    }

    #[test]
    fn legacy_to_new_migration_is_recognised_and_later_choices_stay() {
        let before = "# synthetic\nGOOSE_PROVIDER: other\nGOOSE_MODEL: other-model\ntheme: dark\n";
        let (_temp, context) = home(&[(".config/goose/config.yaml", before)]);
        let written = written_at(&context);

        // Simulate Goose v1.64 migrating the flat keys to the new layout and
        // deleting them.
        let migrated = "theme: dark\nactive_provider: alloto\nproviders:\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n";
        let restored = String::from_utf8(
            undo_config(
                migrated.as_bytes(),
                Some(before.as_bytes()),
                &written.config,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(restored.contains("GOOSE_PROVIDER: other"));
        assert!(restored.contains("GOOSE_MODEL: other-model"));
        assert!(restored.contains("theme: dark"));
        assert!(!restored.contains("active_provider"));
        assert!(!restored.contains("providers"));

        // Migration plus a later switch to another provider and model.
        let switched = "theme: dark\nactive_provider: third\nproviders:\n  third:\n    enabled: true\n    model: third-model\n    configured: true\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n";
        let restored = String::from_utf8(
            undo_config(
                switched.as_bytes(),
                Some(before.as_bytes()),
                &written.config,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: third"));
        assert!(restored.contains("third:\n    enabled: true\n    model: third-model"));
        assert!(!restored.contains("  alloto:"));
        assert!(!restored.contains("GOOSE_PROVIDER"));
        assert!(!restored.contains("GOOSE_MODEL"));

        // Migration plus a later model choice inside Alloto's provider: the
        // edited alloto entry is the user's and stays, while the prior
        // provider and model come back in the same structured layout. Flat
        // legacy keys are never added beside a surviving providers block.
        let changed_model = "theme: dark\nactive_provider: alloto\nproviders:\n  alloto:\n    enabled: true\n    model: claude-sample\n    configured: true\n";
        let restored = String::from_utf8(
            undo_config(
                changed_model.as_bytes(),
                Some(before.as_bytes()),
                &written.config,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: other"));
        assert!(
            restored.contains(
                "  alloto:\n    enabled: true\n    model: claude-sample\n    configured: true"
            ),
            "{restored}"
        );
        assert!(
            restored.contains(
                "  other:\n    enabled: true\n    model: other-model\n    configured: true"
            ),
            "{restored}"
        );
        assert!(!restored.contains("GOOSE_PROVIDER"));
        assert!(!restored.contains("GOOSE_MODEL"));
    }

    #[test]
    fn migrated_markers_user_edits_and_unsafe_shapes_follow_goose_v1_64_semantics() {
        let managed = vec![
            managed(FIELD_LEGACY_PROVIDER, PROVIDER_ID),
            managed(FIELD_LEGACY_MODEL, "deepseek-sample"),
        ];

        // Reviewer case: Goose migrated the applied flat keys, leaving
        // providers.anthropic behind. Undo restores openai/old-model in the
        // same structured layout instead of adding ignored flat keys.
        let baseline =
            b"GOOSE_PROVIDER: openai\nGOOSE_MODEL: old-model\nanthropic_configured: true\n";
        let migrated = b"active_provider: alloto\nproviders:\n  anthropic:\n    enabled: true\n    model: ''\n    configured: true\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n";
        let restored = restore(migrated, Some(baseline.as_slice()), &managed)
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf8(restored).unwrap(),
            "active_provider: openai\nproviders:\n  anthropic:\n    enabled: true\n    model: ''\n    configured: true\n  openai:\n    enabled: true\n    model: old-model\n    configured: true\n"
        );

        // Baseline also marked openai as configured. Goose's migration made
        // providers.openai with an empty model; undo restores baseline's
        // active model there rather than leaving it empty.
        let baseline = b"GOOSE_PROVIDER: openai\nGOOSE_MODEL: old-model\nopenai_configured: true\nanthropic_configured: true\n";
        let migrated = b"active_provider: alloto\nproviders:\n  openai:\n    enabled: true\n    model: ''\n    configured: true\n  anthropic:\n    enabled: true\n    model: ''\n    configured: true\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n";
        let restored = String::from_utf8(
            restore(migrated, Some(baseline.as_slice()), &managed)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: openai"), "{restored}");
        assert!(
            restored.contains(
                "  openai:\n    enabled: true\n    model: old-model\n    configured: true"
            ),
            "{restored}"
        );
        assert!(
            restored
                .contains("  anthropic:\n    enabled: true\n    model: ''\n    configured: true"),
            "{restored}"
        );
        assert!(!restored.contains("alloto"), "{restored}");

        // A baseline alloto_configured marker survives as the structured
        // non-active alloto entry while baseline's active provider is restored.
        let baseline = b"GOOSE_PROVIDER: openai\nGOOSE_MODEL: old-model\nalloto_configured: true\nanthropic_configured: true\n";
        let migrated = b"active_provider: alloto\nproviders:\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n  anthropic:\n    enabled: true\n    model: ''\n    configured: true\n";
        let restored = String::from_utf8(
            restore(migrated, Some(baseline.as_slice()), &managed)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: openai"), "{restored}");
        assert!(
            restored
                .contains("  alloto:\n    enabled: true\n    model: \"\"\n    configured: true"),
            "{restored}"
        );
        assert!(
            restored.contains(
                "  openai:\n    enabled: true\n    model: old-model\n    configured: true"
            ),
            "{restored}"
        );

        // A later user edit to the baseline provider's structured entry stays.
        let baseline = b"GOOSE_PROVIDER: openai\nGOOSE_MODEL: old-model\nopenai_configured: true\nanthropic_configured: true\n";
        let migrated = b"active_provider: alloto\nproviders:\n  openai:\n    enabled: true\n    model: custom-model\n    configured: true\n  anthropic:\n    enabled: true\n    model: ''\n    configured: true\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n";
        let restored = String::from_utf8(
            restore(migrated, Some(baseline.as_slice()), &managed)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: openai"), "{restored}");
        assert!(restored.contains("model: custom-model"), "{restored}");
        assert!(!restored.contains("model: old-model"), "{restored}");

        // A baseline model without a provider cannot be placed into the
        // surviving structured layout: Conflict instead of mixed keys.
        let baseline = b"GOOSE_MODEL: old-model\nanthropic_configured: true\n";
        let migrated = b"active_provider: alloto\nproviders:\n  anthropic:\n    enabled: true\n    model: ''\n    configured: true\n  alloto:\n    enabled: true\n    model: deepseek-sample\n    configured: true\n";
        let error = restore(migrated, Some(baseline.as_slice()), &managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        // A providers shape undo cannot prove is also a Conflict.
        let baseline =
            b"GOOSE_PROVIDER: openai\nGOOSE_MODEL: old-model\nanthropic_configured: true\n";
        let migrated = b"active_provider: alloto\nproviders:\n  - alloto\n";
        let error = restore(migrated, Some(baseline.as_slice()), &managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
    }

    #[test]
    fn new_to_legacy_rewrite_restores_proven_fields_only() {
        let before = "active_provider: other\nproviders:\n  other:\n    enabled: true\n    model: other-model\n    configured: true\n";
        let (_temp, context) = home(&[(".config/goose/config.yaml", before)]);
        let written = written_at(&context);
        let legacy = "GOOSE_PROVIDER: alloto\nGOOSE_MODEL: deepseek-sample\n";
        let restored = String::from_utf8(
            undo_config(legacy.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider: other"));
        assert!(restored.contains("providers:"));
        assert!(restored.contains("  other:"));
        assert!(!restored.contains("GOOSE_PROVIDER"));
        assert!(!restored.contains("GOOSE_MODEL"));

        let changed = "GOOSE_PROVIDER: third\nGOOSE_MODEL: third-model\n";
        let restored = undo_config(changed.as_bytes(), Some(before.as_bytes()), &written.config);
        assert_eq!(restored, Some(changed.as_bytes().to_vec()));

        // A switched legacy provider keeps its choice while Alloto's model is
        // taken out; baseline active_provider keys are not re-added to override
        // that choice under Goose's precedence.
        let changed = "GOOSE_PROVIDER: third\nGOOSE_MODEL: deepseek-sample\n";
        let restored = String::from_utf8(
            undo_config(changed.as_bytes(), Some(before.as_bytes()), &written.config).unwrap(),
        )
        .unwrap();
        assert!(restored.contains("GOOSE_PROVIDER: third"));
        assert!(!restored.contains("GOOSE_MODEL"));
        assert!(!restored.contains("active_provider"));
    }

    #[test]
    fn undo_of_unchanged_apply_gives_back_exact_baseline_bytes() {
        let cases: [(&str, Option<&[u8]>); 6] = [
            ("new", Some(b"# keep\r\nactive_provider: other\r\nproviders:\r\n  other:\r\n    enabled: true\r\n")),
            ("legacy", Some(b"# keep\nGOOSE_PROVIDER: other\nGOOSE_MODEL: other-model")),
            ("legacy-no-newline", Some(b"theme: dark")),
            ("comment-only", Some(b"# only a comment\n")),
            ("empty-existing", Some(b"")),
            ("absent", None),
        ];
        for (name, before) in cases {
            let (temp, context) = context_at(Platform::MacOs);
            if let Some(bytes) = before {
                std::fs::create_dir_all(config_path(&context).parent().unwrap()).unwrap();
                std::fs::write(config_path(&context), bytes).unwrap();
            }
            let written = written_at(&context);
            assert_eq!(
                undo_config(&written.config.bytes, before, &written.config),
                before.map(<[u8]>::to_vec),
                "{name}"
            );
            drop(temp);
        }

        let (temp, context) = context_at(Platform::MacOs);
        let before = b"\xef\xbb\xbf# keep\r\nactive_provider: other\r\nproviders:\r\n  other:\r\n    enabled: true\r\n";
        std::fs::create_dir_all(config_path(&context).parent().unwrap()).unwrap();
        std::fs::write(config_path(&context), before).unwrap();
        let written = written_at(&context);
        assert!(written.config.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        assert!(written.text.lines().all(|line| !line.ends_with('\r')));
        assert!(
            String::from_utf8(written.config.bytes.clone())
                .unwrap()
                .contains("\r\n")
        );
        assert_eq!(
            undo_config(&written.config.bytes, Some(before), &written.config),
            Some(before.to_vec())
        );
        drop(temp);
    }

    #[test]
    fn a_file_alloto_created_is_deleted_only_when_nothing_user_written_remains() {
        let (_temp, context) = home(&[]);
        let written = written_at(&context);
        assert_eq!(
            undo_config(&written.config.bytes, None, &written.config),
            None
        );
        let mut commented = written.config.bytes.clone();
        commented.extend_from_slice(b"# the user's note\n");
        let restored = undo_config(&commented, None, &written.config);
        assert_eq!(restored, Some(b"# the user's note\n".to_vec()));
        let edited = written.text.replace(
            "GOOSE_PROVIDER: alloto",
            "GOOSE_PROVIDER: alloto\ntheme: dark",
        );
        let restored =
            String::from_utf8(undo_config(edited.as_bytes(), None, &written.config).unwrap())
                .unwrap();
        assert!(restored.contains("theme: dark"));
        assert!(!restored.contains("GOOSE_PROVIDER"));
    }

    #[test]
    fn folder_and_paths_follow_the_shared_directory_and_windows_default() {
        let temp = test_tempdir();
        let home_dir = temp.path().join("home");
        let mac = test_context(
            "goose",
            &home_dir,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        assert_eq!(
            paths(&mac),
            [
                home_dir.join(".config/goose/config.yaml"),
                home_dir.join(".config/goose/custom_providers/alloto.json")
            ]
        );
        assert_eq!(path(&mac), config_path(&mac));

        let linux = test_context(
            "goose",
            &home_dir,
            &temp.path().join("state"),
            Platform::Linux,
        );
        assert_eq!(folder(&linux), home_dir.join(".config/goose"));

        let windows = test_context(
            "goose",
            &home_dir,
            &temp.path().join("state"),
            Platform::Windows,
        );
        assert_eq!(
            folder(&windows),
            home_dir.join("AppData/Roaming/Block/goose/config")
        );
        assert_eq!(
            config_path(&windows),
            home_dir.join("AppData/Roaming/Block/goose/config/config.yaml")
        );
        assert_eq!(
            provider_path(&windows),
            home_dir.join("AppData/Roaming/Block/goose/config/custom_providers/alloto.json")
        );

        let custom = temp.path().join("custom-root").join("config");
        let mut overridden = mac.clone();
        overridden.dirs.insert("goose", custom.clone());
        assert_eq!(folder(&overridden), custom);
        assert_eq!(config_path(&overridden), custom.join("config.yaml"));
        assert_eq!(
            provider_path(&overridden),
            custom.join("custom_providers/alloto.json")
        );
        let plan = plan_for(&overridden).unwrap();
        assert_eq!(plan.writes[0].path, custom.join("config.yaml"));
        assert_eq!(
            plan.writes[1].path,
            custom.join("custom_providers/alloto.json")
        );
        assert!(!home_dir.join(".config/goose").exists());
    }

    #[test]
    fn detection_needs_both_the_alloto_selection_and_the_alloto_address() {
        for (before, legacy) in [
            ("", false),
            (
                "active_provider: other\nproviders:\n  other:\n    enabled: true\n",
                false,
            ),
            ("GOOSE_PROVIDER: other\n", true),
        ] {
            let (_temp, context) = home(&[(".config/goose/config.yaml", before)]);
            assert_eq!(address(&context), None);
            assert!(!detect_configured(&context));
            if legacy {
                let written = written_at(&context);
                std::fs::write(config_path(&context), &written.config.bytes).unwrap();
                std::fs::create_dir_all(provider_path(&context).parent().unwrap()).unwrap();
                std::fs::write(provider_path(&context), &written.provider.bytes).unwrap();
                assert_eq!(
                    address(&context).as_deref(),
                    Some("https://api.alloto.ai/v1")
                );
                assert!(detect_configured(&context));
                let provider = String::from_utf8(written.provider.bytes.clone())
                    .unwrap()
                    .replace(
                        "https://api.alloto.ai/v1",
                        "https://other.example.invalid/v1",
                    );
                std::fs::write(provider_path(&context), provider).unwrap();
                assert_eq!(
                    address(&context).as_deref(),
                    Some("https://other.example.invalid/v1")
                );
                assert!(!detect_configured(&context));
            }
        }
        let (_temp, context) = home(&[(".config/goose/config.yaml", "active_provider: alloto\n")]);
        assert_eq!(address(&context), None);
        assert!(!detect_configured(&context));
        let (_temp, context) = home(&[
            (".config/goose/config.yaml", "active_provider: alloto\n"),
            (
                ".config/goose/custom_providers/alloto.json",
                r#"{"name":"alloto","base_url":"https://api.alloto.ai/v1"}"#,
            ),
        ]);
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert!(detect_configured(&context));
    }

    #[test]
    fn managed_proof_and_applied_bytes_reject_tampering() {
        let (_temp, context) = home(&[(".config/goose/config.yaml", "active_provider: other\n")]);
        let written = written_at(&context);
        assert!(managed_proof_valid(&written.config.managed));
        let mut wrong_path = written.config.managed.clone();
        wrong_path[0].path = "elsewhere".to_owned();
        assert!(!managed_proof_valid(&wrong_path));
        let mut wrong_hash = written.config.managed.clone();
        wrong_hash[0].value_hash = managed_value_hash("other");
        assert!(!managed_proof_valid(&wrong_hash));
        let mut swapped = written.config.managed.clone();
        swapped.reverse();
        assert!(!managed_proof_valid(&swapped));
        let mut extra = written.config.managed.clone();
        extra.push(managed("extra", "x"));
        assert!(!managed_proof_valid(&extra));
        assert!(!managed_proof_valid(&[]));

        let file = FileRecord {
            path: config_path(&context).display().to_string(),
            managed_format: ManagedFormat::Goose,
            managed: written.config.managed.clone(),
            ..Default::default()
        };
        assert!(validate_file_applied(&written.config.bytes, &file).is_ok());
        let tampered = written
            .text
            .replace("active_provider: alloto", "active_provider: third");
        assert_eq!(
            validate_file_applied(tampered.as_bytes(), &file)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let tampered = written
            .text
            .replace("model: deepseek-sample", "model: claude-sample");
        assert_eq!(
            validate_file_applied(tampered.as_bytes(), &file)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn edited_provider_file_is_a_conflict_not_an_own_delete() {
        let (_temp, context) = home(&[(
            ".config/goose/custom_providers/alloto.json",
            r#"{"name":"alloto"}"#,
        )]);
        let written = written_at(&context);
        let before = std::fs::read(provider_path(&context)).unwrap();
        // Unchanged applied bytes restore the whole baseline.
        assert_eq!(written.provider.input.as_deref(), Some(before.as_slice()));
        // A user edit after the write is refused by the shared whole-file
        // restore path (ManagedFormat::None, no managed fields).
        let edited = [written.provider.bytes.as_slice(), b" "].concat();
        let error = restore_managed(ManagedFormat::None, &edited, Some(&before), &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(provider_path(&context)).unwrap(), before);
    }

    #[test]
    fn extra_fields_and_null_containers_are_handled_without_losing_user_data() {
        let (_temp, context) = home(&[(
            ".config/goose/config.yaml",
            "active_provider:\nproviders:\n  alloto:\n    api_version: keep-this\n    enabled: true\n",
        )]);
        let written = written_at(&context);
        assert!(written.text.contains("active_provider: alloto"));
        assert!(written.text.contains("    api_version: keep-this"));
        assert!(written.text.contains("    model: deepseek-sample"));
        assert!(written.text.contains("    configured: true"));
        let restored = String::from_utf8(
            undo_config(
                written.config.bytes.as_slice(),
                Some(b"active_provider:\nproviders:\n  alloto:\n    api_version: keep-this\n    enabled: true\n"),
                &written.config,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(restored.contains("active_provider:"));
        assert!(!restored.contains("active_provider: alloto"));
        assert!(restored.contains("  alloto:\n    api_version: keep-this\n    enabled: true"));

        // Null containers can be filled in place.
        let (_temp, context) = home(&[(".config/goose/config.yaml", "providers:\n")]);
        let written = written_at(&context);
        assert!(written.text.starts_with("providers:\n"));
        assert!(written.text.contains("active_provider: alloto"));
        assert!(written.text.contains("  alloto:\n    enabled: true"));
        let restored = String::from_utf8(
            undo_config(
                written.config.bytes.as_slice(),
                Some(b"providers:\n"),
                &written.config,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(restored, "providers:\n");
    }

    // -----------------------------------------------------------------------
    // Fixture cases
    // -----------------------------------------------------------------------

    fn fixture_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/goose")
    }

    fn collect_files(root: &Path) -> Vec<String> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
            if !dir.exists() {
                return;
            }
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else {
                    out.push(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.sort();
        out
    }

    fn install_tree(source: &Path, target: &Path) {
        for relative in collect_files(source) {
            let bytes = std::fs::read(source.join(&relative)).unwrap();
            let path = target.join(&relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
    }

    fn projected(bytes: &[u8]) -> Vec<u8> {
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        text.replace("https://api.alloto.ai/v1", "https://api.example.invalid/v1")
            .into_bytes()
    }

    #[test]
    fn model_ids_that_look_like_other_yaml_types_are_quoted_and_round_trip() {
        let models = vec![
            Model {
                id: "true".to_owned(),
                name: None,
            },
            Model {
                id: "a: b".to_owned(),
                name: None,
            },
            Model {
                id: "123".to_owned(),
                name: None,
            },
        ];
        let (_temp, context) = home(&[(".config/goose/config.yaml", "active_provider: other\n")]);
        let plan = plan_with(&context, KEY, &models).unwrap();
        let config = plan
            .writes
            .iter()
            .find(|write| write.path == config_path(&context))
            .unwrap();
        let text = String::from_utf8(config.bytes.clone()).unwrap();
        assert!(text.contains("model: \"true\""), "{text}");
        assert!(
            text.contains("providers:\n  alloto:\n    enabled: true\n    model: \"true\"\n    configured: true"),
            "{text}"
        );
        let file = FileRecord {
            path: config_path(&context).display().to_string(),
            managed_format: ManagedFormat::Goose,
            managed: config.managed.clone(),
            ..Default::default()
        };
        assert!(validate_file_applied(&config.bytes, &file).is_ok());
        assert_eq!(
            undo_config(&config.bytes, Some(b"active_provider: other\n"), config),
            Some(b"active_provider: other\n".to_vec())
        );
        let provider: Value = serde_json::from_slice(
            &plan
                .writes
                .iter()
                .find(|write| write.path == provider_path(&context))
                .unwrap()
                .bytes,
        )
        .unwrap();
        assert_eq!(provider["models"][0]["name"], "true");
        assert_eq!(provider["models"][1]["name"], "a: b");
        assert_eq!(provider["models"][2]["name"], "123");

        // Legacy layout quotes the same values as YAML strings.
        let (_temp, context) = home(&[]);
        let plan = plan_with(&context, KEY, &models).unwrap();
        let text = String::from_utf8(
            plan.writes
                .iter()
                .find(|write| write.path == config_path(&context))
                .unwrap()
                .bytes
                .clone(),
        )
        .unwrap();
        assert!(text.contains("GOOSE_MODEL: \"true\""), "{text}");
    }

    #[test]
    fn fixture_cases_are_what_plan_writes_and_undo_restores() {
        let fixtures = fixture_root();
        for (case, platform, prefix) in [
            ("commented-other-provider", Platform::MacOs, ".config/goose"),
            ("legacy-flat", Platform::MacOs, ".config/goose"),
            ("existing-alloto", Platform::MacOs, ".config/goose"),
            ("empty-file", Platform::MacOs, ".config/goose"),
            (
                "windows-bom-crlf",
                Platform::Windows,
                "AppData/Roaming/Block/goose/config",
            ),
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context("goose", &home, &temp.path().join("state"), platform);
            let before_root = fixtures.join(case).join("before");
            let expected_root = fixtures.join(case).join("expected");
            install_tree(&before_root, &home);
            let before_config = std::fs::read(config_path(&context)).ok();
            let before_provider = std::fs::read(provider_path(&context)).ok();

            let plan = plan_for(&context).unwrap();
            assert_eq!(plan.writes.len(), 2, "{case}");
            let mut writes = std::collections::BTreeMap::new();
            for write in &plan.writes {
                let relative = write
                    .path
                    .strip_prefix(&home)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                writes.insert(relative, write);
            }
            let expected_files = collect_files(&expected_root);
            assert_eq!(
                writes.keys().cloned().collect::<Vec<_>>(),
                expected_files,
                "{case}"
            );
            for (relative, write) in &writes {
                let expected = std::fs::read(expected_root.join(relative)).unwrap();
                let actual = if write.format == ManagedFormat::None {
                    projected(&write.bytes)
                } else {
                    write.bytes.clone()
                };
                assert_eq!(actual, expected, "{case}: {relative}");
                assert!(relative.starts_with(prefix), "{case}: {relative}");
            }

            let config_write = plan
                .writes
                .iter()
                .find(|write| write.path == config_path(&context))
                .unwrap();
            let provider_write = plan
                .writes
                .iter()
                .find(|write| write.path == provider_path(&context))
                .unwrap();
            assert_eq!(
                undo_config(&config_write.bytes, before_config.as_deref(), config_write),
                before_config,
                "{case}: undo config.yaml"
            );
            assert_eq!(
                provider_write.input.as_deref(),
                before_provider.as_deref(),
                "{case}: provider baseline input"
            );
            // No planning or undo helper wrote either target.
            assert_eq!(std::fs::read(config_path(&context)).ok(), before_config);
            assert_eq!(std::fs::read(provider_path(&context)).ok(), before_provider);
        }
    }

    #[test]
    fn migrated_fixtures_restore_prior_provider_without_mixed_layout() {
        let fixtures = fixture_root();
        let managed = vec![
            managed(FIELD_LEGACY_PROVIDER, PROVIDER_ID),
            managed(FIELD_LEGACY_MODEL, "deepseek-sample"),
        ];
        for case in [
            "migrated-structured",
            "migrated-user-changes",
            "migrated-reverse-flat",
        ] {
            let root = fixtures.join(case);
            let read = |kind: &str| {
                std::fs::read(root.join(kind).join(".config/goose/config.yaml")).unwrap()
            };
            let baseline = read("baseline");
            let migrated = read("migrated");
            let expected = read("expected");
            let restored = restore(&migrated, Some(&baseline), &managed)
                .unwrap()
                .unwrap();
            assert_eq!(restored, expected, "{case}");
            let text = String::from_utf8(restored).unwrap();
            let document = parse_restore_yaml(&text).unwrap();
            let root = document.root.as_mapping().unwrap();
            let structured =
                root.get(PROVIDERS_KEY).is_some() || root.get(ACTIVE_PROVIDER_KEY).is_some();
            let flat =
                root.get(LEGACY_PROVIDER_KEY).is_some() || root.get(LEGACY_MODEL_KEY).is_some();
            assert!(!(structured && flat), "{case}: mixed layout\n{text}");
            assert!(
                root.entries
                    .iter()
                    .all(|entry| !entry.key.ends_with("_configured")),
                "{case}: a migrated marker survived\n{text}"
            );
            if case == "migrated-reverse-flat" {
                // No structured keys remain, so Goose's next launch migrates
                // the flat baseline selection back to openai/old-model.
                assert!(!structured && flat, "{case}\n{text}");
            } else {
                // Already structured around the prior selection: Goose's next
                // launch only cleans flat keys (none exist) and keeps it.
                assert!(structured && !flat, "{case}\n{text}");
                assert!(text.contains("active_provider: openai"), "{case}\n{text}");
                assert!(
                    text.contains(
                        "  openai:\n    enabled: true\n    model: old-model\n    configured: true"
                    ),
                    "{case}\n{text}"
                );
            }
        }
    }

    #[test]
    fn inline_provider_fixture_is_editable_and_reversible() {
        let path = ".config/goose/config.yaml";
        let src =
            std::fs::read_to_string(fixture_root().join("yaml-flow/before").join(path)).unwrap();
        let (_temp, ctx) = home(&[(path, &src)]);
        let plan = plan_for(&ctx).unwrap();
        let config = plan
            .writes
            .iter()
            .find(|w| w.path.ends_with("config.yaml"))
            .unwrap();
        assert_eq!(
            undo_config(&config.bytes, Some(src.as_bytes()), config).unwrap(),
            src.as_bytes()
        );
    }

    #[test]
    fn failure_fixtures_conflict_and_leave_every_file_untouched() {
        let fixtures = fixture_root();
        for case in [
            "yaml-anchor",
            "yaml-tag",
            "providers-wrong-type",
            "provider-wrong-entry",
            "broken-yaml",
            "provider-user-name",
            "sibling-defines-alloto",
            "broken-json-provider",
        ] {
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context("goose", &home, &temp.path().join("state"), Platform::MacOs);
            let before_root = fixtures.join(case).join("before");
            install_tree(&before_root, &home);
            let before = collect_files(&before_root);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{case}: {error:?}");
            let after = collect_files(&home);
            assert_eq!(after, before, "{case}: no file created or removed");
            for relative in before {
                assert_eq!(
                    std::fs::read(before_root.join(&relative)).unwrap(),
                    std::fs::read(home.join(&relative)).unwrap(),
                    "{case}: {relative}"
                );
            }
            assert!(
                !fixtures.join(case).join("expected").exists(),
                "{case} is a failure case"
            );
        }
    }

    #[test]
    fn fixture_directory_is_synthetic_and_preserves_bytes() {
        let fixtures = fixture_root();
        let attributes = std::fs::read_to_string(fixtures.join(".gitattributes")).unwrap();
        assert!(attributes.lines().any(|line| line.trim() == "* -text"));
        let mut files = collect_files(&fixtures);
        assert!(!files.is_empty());
        files.retain(|relative| relative != ".gitattributes" && relative != "README.md");
        for relative in files {
            let path = fixtures.join(&relative);
            let bytes = std::fs::read(&path).unwrap();
            let text = String::from_utf8(bytes.clone()).unwrap();
            assert!(
                !text.contains("api.alloto.ai"),
                "{} must use the reserved placeholder host",
                path.display()
            );
            for line in text.lines() {
                assert!(
                    !line.contains("sk-"),
                    "{} has a non-synthetic key",
                    path.display()
                );
            }
            if relative.contains("windows-bom-crlf") && relative.ends_with("config.yaml") {
                assert!(bytes.starts_with(&[0xef, 0xbb, 0xbf]), "{}", path.display());
                assert!(bytes.windows(2).any(|pair| pair == b"\r\n"));
            }
            // An empty baseline has no room for a synthetic comment in its
            // generated expected file.
            if relative.starts_with("empty-file/") {
                continue;
            }
            if text.contains("SYNTHETIC") || text.contains("Synthetic") || bytes.is_empty() {
                continue;
            }
            panic!("{} must be labelled synthetic", path.display());
        }
    }
}
