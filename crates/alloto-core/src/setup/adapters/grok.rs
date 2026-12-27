//! Grok Build: a model table per Alloto model and the default model in
//! `config.toml`.
//!
//! The file is `~/.grok/config.toml`, or `$GROK_HOME/config.toml` when
//! `GROK_HOME` is set. Every Alloto model is its own `[model."alloto-<id>"]`
//! table carrying the model id sent on the wire, the picker name, Alloto's
//! `/v1` base URL, Alloto's own key, the protocol that model speaks
//! (`chat_completions`, `responses` or `messages`), the context window and the
//! completion limit. `[models] default` selects the first model from the
//! catalog.
//!
//! Grok Build resolves a model's credential in this order: the model's own
//! non-empty `api_key`, then the environment variables named by `env_key`,
//! then a named credential helper, then the signed-in session token (only for
//! first-party endpoints), then `XAI_API_KEY`. Every Alloto table therefore
//! always carries a non-empty `api_key`, and never `env_key` or
//! `auth_provider`: the signed-in session and the global `XAI_API_KEY` can
//! never be sent to Alloto in its place. No sign-in file or keychain entry is
//! read or written.
//!
//! Enterprise `requirements.toml` files can pin the selectable models
//! (`[models] allowed_models`, matched against the model id sent on the wire)
//! or the default model. A pin that leaves Alloto's default model out, or that
//! cannot be read, refuses the change before a byte is written. Remote
//! campaigns (`[features] campaigns`, on unless the user turns it off) can
//! still change the default model later; Alloto leaves that setting alone.

//! Every model table Alloto writes is proved individually by a digest of that
//! exact table in the ownership manifest. The manifest reuses the record's
//! entry-ownership container (`BuddyOwnership`), with Grok-specific key and
//! seal domains, so a catalog of any size stays well inside the record's
//! eight-managed-field limit. A table is Alloto's to remove or restore only
//! while it still matches the exact digest Alloto wrote; a pre-existing or
//! later user table is never touched merely because its name shares Alloto's
//! prefix or because it points at Alloto's address.

use std::path::{Path, PathBuf};

use super::super::fsops::{self, ContentHash};
use super::super::store::{
    BuddyEntry, BuddyOwnership, FileRecord, ManagedField, ManagedFormat, Record, managed_value_hash,
};
use super::super::text::TextStyle;
use super::super::types::{Model, Scope};
use super::{
    ErrorCode, Issue, Plan, PlannedWrite, ReadContext, TargetContext, Wire,
    decode_text_without_bom, line_from_span, managed,
};

/// The managed-field path that names the default model Alloto selected.
const DEFAULT_FIELD: &str = "models.default";
/// The managed-field path that identifies Alloto's address.
const ADDRESS_FIELD: &str = "model.base_url";
/// The managed-field path that identifies Alloto's own key.
const KEY_FIELD: &str = "model.api_key";
/// The managed-field path that hashes the exact bytes of the applied file, so
/// an untouched undo can hand back the original bytes without re-rendering.
const APPLIED_FIELD: &str = "model.applied";
/// The managed-field path that seals the per-table ownership manifest to the
/// exact bytes this configure wrote.
const OWNERSHIP_FIELD: &str = "model.ownership";
const OWNERSHIP_VERSION: u8 = 1;
const RESERVED_KEYS: [&str; 5] = [
    DEFAULT_FIELD,
    ADDRESS_FIELD,
    KEY_FIELD,
    APPLIED_FIELD,
    OWNERSHIP_FIELD,
];
/// Every Alloto model table is named with this prefix under `[model]`.
const MODEL_PREFIX: &str = "alloto-";
const CONTEXT_WINDOW: i64 = 200_000;
const MAX_COMPLETION_TOKENS: i64 = 32_000;

/// Grok Build's home directory, after `GROK_HOME`.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".grok"))
}

/// The configuration file Alloto edits.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    folder(context).join("config.toml")
}

pub(super) fn paths(context: &TargetContext) -> [PathBuf; 1] {
    [path(context)]
}

fn model_key(id: &str) -> String {
    format!("{MODEL_PREFIX}{id}")
}

fn api_backend(id: &str) -> &'static str {
    if id.starts_with("claude-") {
        "messages"
    } else if id.starts_with("gpt-") {
        "responses"
    } else {
        "chat_completions"
    }
}

fn conflict(path: &Path, message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string())
}

fn config_parse_issue(path: &Path, text: &str, error: &toml_edit::TomlError) -> Issue {
    Issue::new(
        ErrorCode::InvalidConfig,
        "The existing Grok Build config.toml is not valid TOML.",
    )
    .at_path(path.display().to_string())
    .at_line(line_from_span(text, error.span()))
}

fn undo_parse_issue(text: &str, error: &toml_edit::TomlError) -> Issue {
    Issue::new(
        ErrorCode::InvalidConfig,
        "The Grok Build config.toml is no longer valid TOML.",
    )
    .at_line(line_from_span(text, error.span()))
}

fn baseline_issue(text: &str, error: &toml_edit::TomlError) -> Issue {
    Issue::new(
        ErrorCode::RecoveryRequired,
        "The original Grok Build config.toml could not be read; nothing was changed.",
    )
    .at_line(line_from_span(text, error.span()))
}

/// Parse a configuration file body. An absent or blank file is an empty
/// document.
fn parse_config(text: &str) -> Result<toml_edit::DocumentMut, toml_edit::TomlError> {
    if text.trim().is_empty() {
        Ok(toml_edit::DocumentMut::new())
    } else {
        text.parse::<toml_edit::DocumentMut>()
    }
}

fn default_model(document: &toml_edit::DocumentMut) -> Option<&str> {
    document
        .get("models")?
        .as_table_like()?
        .get("default")?
        .as_str()
}

/// The address of the model currently selected as default, if it is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let bytes = std::fs::read(path(context)).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let document = parse_config(body).ok()?;
    let key = default_model(&document)?;
    document
        .get("model")?
        .as_table_like()?
        .get(key)?
        .as_table_like()?
        .get("base_url")?
        .as_str()
        .map(str::to_owned)
}

// ---------------------------------------------------------------------------
// Model allow and disable lists
// ---------------------------------------------------------------------------

fn string_list(item: &toml_edit::Item) -> Option<Vec<&str>> {
    let values = item.as_array()?;
    values.iter().map(toml_edit::Value::as_str).collect()
}

/// Match a glob pattern the way Grok Build's model lists do: `*`, `?` and
/// `[...]` classes, case-sensitive, with `*` matching any run of characters.
fn glob_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    glob_from(&pattern, 0, &text, 0)
}

fn glob_from(pattern: &[char], mut pi: usize, text: &[char], mut ti: usize) -> bool {
    while pi < pattern.len() {
        match pattern[pi] {
            '*' => {
                while pi < pattern.len() && pattern[pi] == '*' {
                    pi += 1;
                }
                if pi == pattern.len() {
                    return true;
                }
                return (ti..=text.len()).any(|skip| glob_from(pattern, pi, text, skip));
            }
            '?' => {
                if ti >= text.len() {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            '[' => {
                if ti >= text.len() {
                    return false;
                }
                let Some(offset) = pattern[pi + 1..].iter().position(|c| *c == ']') else {
                    if text[ti] != '[' {
                        return false;
                    }
                    pi += 1;
                    ti += 1;
                    continue;
                };
                let end = pi + 1 + offset;
                let class = &pattern[pi + 1..end];
                let (negated, class) = match class.first() {
                    Some('!') | Some('^') => (true, &class[1..]),
                    _ => (false, class),
                };
                let character = text[ti];
                let mut matched = false;
                let mut index = 0;
                while index < class.len() {
                    if index + 2 < class.len() && class[index + 1] == '-' {
                        if class[index] <= character && character <= class[index + 2] {
                            matched = true;
                        }
                        index += 3;
                    } else {
                        if class[index] == character {
                            matched = true;
                        }
                        index += 1;
                    }
                }
                if matched == negated {
                    return false;
                }
                pi = end + 1;
                ti += 1;
            }
            literal => {
                if ti >= text.len() || text[ti] != literal {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
        }
    }
    ti == text.len()
}

/// Refuse a user's own allow or disable list that would leave Alloto's default
/// model without effect. A malformed list is refused too: Alloto cannot tell
/// what Grok Build would do with it.
fn check_model_lists(
    document: &toml_edit::DocumentMut,
    path: &Path,
    wire: &Wire<'_>,
) -> Result<(), Issue> {
    let primary = wire.primary_model()?;
    let Some(models) = document.get("models") else {
        return Ok(());
    };
    let Some(models) = models.as_table_like() else {
        return Err(conflict(
            path,
            "Grok Build's [models] setting is not a table Alloto can edit; nothing was changed.",
        ));
    };
    let catalog_key = model_key(primary);
    if let Some(item) = models.get("allowed_models") {
        let patterns = string_list(item).ok_or_else(|| {
            conflict(
                path,
                "Grok Build's allowed_models setting is not a list of model patterns; nothing was changed.",
            )
        })?;
        if !patterns.is_empty() {
            // A user's own list matches either the catalog key or the model id.
            let allowed = patterns.iter().any(|pattern| {
                glob_matches(pattern, &catalog_key) || glob_matches(pattern, primary)
            });
            if !allowed {
                return Err(conflict(
                    path,
                    "Grok Build's allowed_models setting leaves Alloto's default model out, so it would not take effect; nothing was changed.",
                ));
            }
        }
    }
    if let Some(item) = models.get("disabled_models") {
        let disabled = string_list(item).ok_or_else(|| {
            conflict(
                path,
                "Grok Build's disabled_models setting is not a list of model ids; nothing was changed.",
            )
        })?;
        if disabled
            .iter()
            .any(|entry| *entry == catalog_key || *entry == primary)
        {
            return Err(conflict(
                path,
                "Grok Build's disabled_models setting disables Alloto's default model; nothing was changed.",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Enterprise requirements
// ---------------------------------------------------------------------------

/// Every requirements file Grok Build reads for this target: the one in its
/// home, then the system one on Unix. A WSL distribution is Linux even when
/// Alloto runs on Windows, so its official system location is included too.
/// macOS managed preferences have no file Alloto can inspect and are left to
/// the client.
fn requirements_paths(context: &TargetContext) -> Vec<PathBuf> {
    let mut paths = vec![folder(context).join("requirements.toml")];
    let unix_distro = cfg!(unix) || matches!(context.scope, Scope::Wsl { .. });
    if unix_distro {
        let system = PathBuf::from("/etc/grok/requirements.toml");
        if !paths.contains(&system) {
            paths.push(system);
        }
    }
    paths
}

fn unreadable_requirements(path: &Path) -> Issue {
    conflict(
        path,
        "Grok Build's requirements.toml could not be read, so Alloto cannot tell which models it allows; nothing was changed.",
    )
}

/// An enterprise `requirements.toml` pins the selectable models by the model id
/// sent on the wire, not by Alloto's catalog key. A pin that excludes the
/// default model, a different pinned default, or a pin that cannot be read
/// (Grok Build fails closed on one) refuses the change. The file is read
/// through the operation's read view: a path the view cannot prove (the
/// distribution's `/etc/grok/requirements.toml` today) refuses the change
/// instead of being treated as absent.
fn check_requirements_file(
    context: &ReadContext<'_>,
    path: &Path,
    primary: &str,
    default_key: &str,
) -> Result<(), Issue> {
    let bytes = if context.wsl() {
        if path == Path::new(super::super::fsops::GROK_SYSTEM_REQUIREMENTS_PATH) {
            // The one fixed system policy path is read through the dedicated
            // fixed-path proof, never through a home-scoped or generic read.
            match context.grok_system_requirements(path) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return Ok(()),
                Err(_) => return Err(unreadable_requirements(path)),
            }
        } else {
            match context.read_optional(path) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return Ok(()),
                Err(_) => return Err(unreadable_requirements(path)),
            }
        }
    } else {
        match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(unreadable_requirements(path)),
        }
    };
    let text = String::from_utf8(bytes).map_err(|_| unreadable_requirements(path))?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let document = body
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| unreadable_requirements(path))?;
    let Some(models) = document.get("models") else {
        return Ok(());
    };
    let Some(models) = models.as_table_like() else {
        return Err(unreadable_requirements(path));
    };
    if let Some(item) = models.get("allowed_models") {
        let patterns = string_list(item).ok_or_else(|| unreadable_requirements(path))?;
        if !patterns.is_empty()
            && !patterns
                .iter()
                .any(|pattern| glob_matches(pattern, primary))
        {
            return Err(conflict(
                path,
                "Grok Build's requirements.toml limits the selectable models and leaves Alloto's default model out; nothing was changed.",
            ));
        }
    }
    if let Some(item) = models.get("default") {
        let pinned = item.as_str().ok_or_else(|| unreadable_requirements(path))?;
        if pinned != default_key {
            return Err(conflict(
                path,
                "Grok Build's requirements.toml pins a different default model; nothing was changed.",
            ));
        }
    }
    Ok(())
}

fn check_requirements(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<(), Issue> {
    let primary = wire.primary_model()?;
    let default_key = model_key(primary);
    for path in requirements_paths(context) {
        check_requirements_file(context, &path, primary, &default_key)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/// Read-only conflict preflight before any lock folder, state entry or
/// transaction exists.
pub(super) fn preflight(context: &TargetContext, wire: &Wire<'_>) -> Result<(), Issue> {
    plan(&ReadContext::native(context), wire).map(|_| ())
}

fn quoted_key(name: &str, path: &Path) -> Result<toml_edit::Key, Issue> {
    let expression = toml_edit::Value::from(name).to_string();
    let mut keys = toml_edit::Key::parse(&expression).map_err(|_| {
        Issue::new(
            ErrorCode::InvalidConfig,
            "A model id cannot be written to Grok Build's config.toml; nothing was changed.",
        )
        .at_path(path.display().to_string())
    })?;
    if keys.len() != 1 {
        return Err(Issue::new(
            ErrorCode::InvalidConfig,
            "A model id cannot be written to Grok Build's config.toml; nothing was changed.",
        )
        .at_path(path.display().to_string()));
    }
    Ok(keys.remove(0))
}

/// One Alloto model table. Every table carries the Alloto key itself; without
/// it Grok Build could reach for the user's session or the global key instead.
fn model_table(model: &Model, wire: &Wire<'_>, path: &Path) -> Result<toml_edit::Table, Issue> {
    let token = wire.key.expose();
    if token.trim().is_empty() {
        return Err(conflict(
            path,
            "Alloto has no API key for its Grok Build models; nothing was changed.",
        ));
    }
    if model.id.trim().is_empty() {
        return Err(Issue::new(
            ErrorCode::InvalidConfig,
            "A model from Alloto has no id; nothing was changed.",
        )
        .at_path(path.display().to_string()));
    }
    let base = wire.openai_base();
    let name = model.name.as_deref().unwrap_or(model.id.as_str());
    let mut table = toml_edit::Table::new();
    table["model"] = toml_edit::value(model.id.as_str());
    table["name"] = toml_edit::value(name);
    table["base_url"] = toml_edit::value(base.as_str());
    table["api_key"] = toml_edit::value(token);
    table["api_backend"] = toml_edit::value(api_backend(&model.id));
    table["context_window"] = toml_edit::value(CONTEXT_WINDOW);
    table["max_completion_tokens"] = toml_edit::value(MAX_COMPLETION_TOKENS);
    Ok(table)
}

// ---------------------------------------------------------------------------
// Ownership manifest
// ---------------------------------------------------------------------------

fn escaped(text: &str) -> String {
    format!("{text:?}")
}

fn canonical_value(value: &toml_edit::Value) -> String {
    match value {
        toml_edit::Value::String(text) => format!("s:{}", escaped(text.value())),
        toml_edit::Value::Integer(number) => format!("i:{}", number.value()),
        toml_edit::Value::Float(number) => format!("f:{:016x}", number.value().to_bits()),
        toml_edit::Value::Boolean(flag) => format!("b:{}", flag.value()),
        toml_edit::Value::Datetime(value) => format!("d:{}", escaped(&value.value().to_string())),
        toml_edit::Value::Array(array) => {
            let parts: Vec<String> = array.iter().map(canonical_value).collect();
            format!("[{}]", parts.join(","))
        }
        toml_edit::Value::InlineTable(table) => {
            let mut parts: Vec<(String, String)> = table
                .iter()
                .map(|(key, value)| (escaped(key), canonical_value(value)))
                .collect();
            parts.sort_by(|left, right| left.0.cmp(&right.0));
            format!(
                "{{{}}}",
                parts
                    .into_iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

fn canonical_item(item: &toml_edit::Item) -> String {
    match item {
        toml_edit::Item::Value(value) => format!("v:{}", canonical_value(value)),
        toml_edit::Item::Table(table) => format!("t:{}", canonical_map(table.iter())),
        toml_edit::Item::ArrayOfTables(tables) => {
            let parts: Vec<String> = tables
                .iter()
                .map(|table| format!("t:{}", canonical_map(table.iter())))
                .collect();
            format!("aot:[{}]", parts.join(","))
        }
        toml_edit::Item::None => "none".to_owned(),
    }
}

/// Serialize a table's whole content with sorted keys, independent of its
/// comments, key order and whitespace, so ownership proves the exact values
/// Alloto wrote without depending on layout.
fn canonical_map<'a>(entries: impl Iterator<Item = (&'a str, &'a toml_edit::Item)>) -> String {
    let mut parts: Vec<(String, String)> = entries
        .map(|(key, item)| (escaped(key), canonical_item(item)))
        .collect();
    parts.sort_by(|left, right| left.0.cmp(&right.0));
    parts
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn canonical_table(key: &str, table: &dyn toml_edit::TableLike) -> String {
    format!("grok-table-v1\0{key}\0{}", canonical_map(table.iter()))
}

fn canonical_digest(key: &str, table: &dyn toml_edit::TableLike) -> String {
    managed_value_hash(&canonical_table(key, table))
}

fn proof_key(table_key: &str) -> String {
    managed_value_hash(&format!("grok-table-v1\0{table_key}"))
}

fn ownership_seal(ownership: &BuddyOwnership, applied: ContentHash) -> String {
    let manifest = serde_json::to_string(ownership).expect("manifest has only fixed fields");
    managed_value_hash(&format!("grok-ownership\0{}\0{manifest}", applied.hex()))
}

fn ownership_lookup<'a>(ownership: &'a BuddyOwnership, table_key: &str) -> Option<&'a BuddyEntry> {
    let key = proof_key(table_key);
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

/// Store-side validation for a Grok record's ownership container. The seal
/// binds the manifest to the exact bytes this configure wrote, and the managed
/// fields carry only Grok's reserved paths alongside that seal.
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
    let Some(seal) = managed.iter().find(|field| field.path == OWNERSHIP_FIELD) else {
        return false;
    };
    if seal.value_hash != ownership_seal(ownership, after) {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    managed.iter().all(|field| {
        RESERVED_KEYS.contains(&field.path.as_str()) && seen.insert(field.path.as_str())
    }) && RESERVED_KEYS.iter().all(|path| seen.contains(path))
}

pub(in crate::setup) fn missing_ownership() -> Issue {
    Issue::new(
        ErrorCode::Conflict,
        "Grok Build's saved setup does not prove ownership of individual model tables. Restore the unchanged file first; nothing was changed.",
    )
}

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
    for path in RESERVED_KEYS {
        managed_hash(managed, path)?;
    }
    let paths: std::collections::BTreeSet<&str> =
        managed.iter().map(|field| field.path.as_str()).collect();
    if paths.len() != managed.len() {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(())
}

/// Validate the exact applied bytes: every table Alloto's manifest claims must
/// still be present under its own key with the exact digest Alloto wrote.
fn validate_applied(bytes: &[u8], ownership: &BuddyOwnership) -> Result<(), Issue> {
    if !ownership_wellformed(ownership) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let text =
        decode_text_without_bom(bytes).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    let document = parse_config(&text).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    let Some(model_root) = document
        .get("model")
        .and_then(toml_edit::Item::as_table_like)
    else {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    };
    let mut matched = std::collections::BTreeSet::new();
    for (key, item) in model_root.iter() {
        let Some(proof) = ownership_lookup(ownership, key) else {
            continue;
        };
        let Some(table) = item.as_table_like() else {
            continue;
        };
        if canonical_digest(key, table) == proof.entry_hash {
            matched.insert(proof.id_hash.as_str());
        }
    }
    if matched.len() != ownership.entries.len() {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(())
}

/// Constructing a table is not proof enough. Check the whole planned document
/// before anything is returned: each catalog model has its own non-empty
/// Alloto key and address and no Alloto table names another credential source.
/// Other `alloto-*` tables may belong to the user and are left alone.
fn verify_planned(
    document: &toml_edit::DocumentMut,
    wire: &Wire<'_>,
    path: &Path,
) -> Result<(), Issue> {
    let token = wire.key.expose();
    if token.trim().is_empty() {
        return Err(conflict(
            path,
            "Alloto has no API key for its Grok Build models; nothing was changed.",
        ));
    }
    let base = wire.openai_base();
    let Some(model_root) = document
        .get("model")
        .and_then(toml_edit::Item::as_table_like)
    else {
        return Err(conflict(
            path,
            "Grok Build's model tables could not be written; nothing was changed.",
        ));
    };
    for model in wire.models {
        let key = model_key(&model.id);
        let Some(table) = model_root
            .get(&key)
            .and_then(toml_edit::Item::as_table_like)
        else {
            return Err(conflict(
                path,
                "Grok Build's model tables could not be written; nothing was changed.",
            ));
        };
        let api_key = table
            .get("api_key")
            .and_then(toml_edit::Item::as_str)
            .unwrap_or("");
        if api_key.trim().is_empty() {
            return Err(conflict(
                path,
                "Every Alloto model in Grok Build must carry its own non-empty API key; nothing was changed.",
            ));
        }
        if api_key != token {
            return Err(conflict(
                path,
                "An Alloto model in Grok Build would not carry Alloto's own API key; nothing was changed.",
            ));
        }
        if table.contains_key("env_key") || table.contains_key("auth_provider") {
            return Err(conflict(
                path,
                "An Alloto model in Grok Build could use another credential source; nothing was changed.",
            ));
        }
        if table.get("base_url").and_then(toml_edit::Item::as_str) != Some(base.as_str()) {
            return Err(conflict(
                path,
                "An Alloto model in Grok Build would not point at Alloto; nothing was changed.",
            ));
        }
        if table.get("model").and_then(toml_edit::Item::as_str) != Some(model.id.as_str()) {
            return Err(conflict(
                path,
                "An Alloto model in Grok Build would send the wrong model id; nothing was changed.",
            ));
        }
        if table.get("api_backend").and_then(toml_edit::Item::as_str)
            != Some(api_backend(&model.id))
        {
            return Err(conflict(
                path,
                "An Alloto model in Grok Build would use the wrong protocol; nothing was changed.",
            ));
        }
        if table
            .get("context_window")
            .and_then(toml_edit::Item::as_integer)
            .is_none_or(|v| !(1..=i64::from(u32::MAX)).contains(&v))
        {
            return Err(conflict(
                path,
                "An Alloto model in Grok Build would have the wrong context window; nothing was changed.",
            ));
        }
        if table
            .get("max_completion_tokens")
            .and_then(toml_edit::Item::as_integer)
            .is_none_or(|v| !(1..=i64::from(u32::MAX)).contains(&v))
        {
            return Err(conflict(
                path,
                "An Alloto model in Grok Build would have the wrong completion limit; nothing was changed.",
            ));
        }
    }
    Ok(())
}

/// Replace a string value in place, keeping the trailing comment and spacing
/// that belonged to the value before.
fn set_string_keeping_decor(table: &mut dyn toml_edit::TableLike, key: &str, value: &str) {
    if let Some(existing) = table.get_mut(key).and_then(toml_edit::Item::as_value_mut) {
        let decor = existing.decor().clone();
        let mut replacement = toml_edit::Value::from(value);
        *replacement.decor_mut() = decor;
        *existing = replacement;
        return;
    }
    table.insert(key, toml_edit::value(value));
}

/// Add Alloto's per-model tables and select the catalog's first model as the
/// default. The user's other tables, settings, comments and order stay as they
/// are.
#[allow(dead_code)]
pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    plan_with_record(context, wire, None)
}

fn existing_file<'a>(existing: Option<&'a Record>, path: &Path) -> Option<&'a FileRecord> {
    existing?.files.iter().find(|file| file.path() == path)
}

/// Plan one Grok Build write. When a saved setup already exists, first take
/// the previous Alloto tables, default and key back out with their exact
/// ownership proofs (keeping every later user edit and every user table) and
/// then plan the new catalog over that clean file. Stale Alloto tables whose
/// tables are no longer in the catalog leave only while they still match the
/// exact digest Alloto wrote; an unproven or edited table stays untouched.
pub(super) fn plan_with_record(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    let file = path(context);
    let snapshot = context.snapshot(&file, "")?;
    check_requirements(context, wire)?;
    let mut document = if let (Some(previous), Some(current)) =
        (existing_file(existing, &file), snapshot.raw.as_deref())
    {
        let ownership = previous
            .buddy_ownership
            .as_ref()
            .ok_or_else(missing_ownership)?;
        let baseline = super::super::execute::recorded_baseline(previous)?;
        let restored =
            restore_with_ownership(current, baseline.as_deref(), ownership, &previous.managed)
                .map_err(|issue| {
                    if issue.path.is_none() {
                        issue.at_path(file.display().to_string())
                    } else {
                        issue
                    }
                })?;
        let source = match restored {
            Some(bytes) => decode_text_without_bom(&bytes).map_err(|_| {
                conflict(
                    &file,
                    "Grok Build's config.toml could not be decoded before replacing; nothing was changed.",
                )
            })?,
            None => String::new(),
        };
        parse_config(&source).map_err(|error| config_parse_issue(&file, &source, &error))?
    } else {
        parse_config(&snapshot.text)
            .map_err(|error| config_parse_issue(&file, &snapshot.text, &error))?
    };
    check_model_lists(&document, &file, wire)?;

    let primary = wire.primary_model()?;
    let default_key = model_key(primary);
    let base = wire.openai_base();
    if wire.key.expose().trim().is_empty() {
        return Err(conflict(
            &file,
            "Alloto has no API key for its Grok Build models; nothing was changed.",
        ));
    }
    let mut catalog_keys = std::collections::BTreeSet::new();
    for model in wire.models {
        if !catalog_keys.insert(model_key(&model.id)) {
            return Err(conflict(
                &file,
                "Grok Build's model catalog has duplicate model ids; nothing was changed.",
            ));
        }
    }

    // [models] default = "<first catalog model's key>", keeping every other
    // key in [models] where it is.
    {
        let item = document
            .entry("models")
            .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
        let table = item.as_table_like_mut().ok_or_else(|| {
            conflict(
                &file,
                "Grok Build's [models] setting is not a table Alloto can edit; nothing was changed.",
            )
        })?;
        set_string_keeping_decor(table, "default", default_key.as_str());
    }

    // Write every catalog model's table, replacing a table under the same
    // name, and leave every other model table (including unowned or stale
    // `alloto-*` tables) exactly as it is.
    let mut entries = Vec::with_capacity(wire.models.len());
    {
        let item = document.entry("model").or_insert_with(|| {
            let mut table = toml_edit::Table::new();
            table.set_implicit(true);
            toml_edit::Item::Table(table)
        });
        if item.as_table_like().is_none() {
            return Err(conflict(
                &file,
                "Grok Build's [model] setting is not a table Alloto can edit; nothing was changed.",
            ));
        }
        for model in wire.models {
            let key = model_key(&model.id);
            let mut table = model_table(model, wire, &file)?;
            if let Some(old) = item.get(&key).and_then(toml_edit::Item::as_table_like)
                && old.get("model").and_then(toml_edit::Item::as_str) == Some(model.id.as_str())
                && old.get("base_url").and_then(toml_edit::Item::as_str) == Some(base.as_str())
            {
                super::model_settings::carry_toml_limits(
                    old,
                    &mut table,
                    &["context_window", "max_completion_tokens"],
                );
            }
            let entry_hash = canonical_digest(&key, &table);
            let formatted = quoted_key(&key, &file)?;
            match item {
                toml_edit::Item::Table(root) => {
                    root.insert_formatted(&formatted, toml_edit::Item::Table(table));
                }
                toml_edit::Item::Value(toml_edit::Value::InlineTable(root)) => {
                    root.insert_formatted(
                        &formatted,
                        toml_edit::Value::InlineTable(table.into_inline_table()),
                    );
                }
                _ => unreachable!("checked table-like model container"),
            }
            entries.push(BuddyEntry {
                id_hash: proof_key(&key),
                entry_hash,
                added_available: false,
            });
        }
    }
    entries.sort_unstable_by(|left, right| left.id_hash.cmp(&right.id_hash));
    let ownership = BuddyOwnership {
        version: OWNERSHIP_VERSION,
        entries,
    };
    if !ownership_wellformed(&ownership) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }

    verify_planned(&document, wire, &file)?;

    let body = document.to_string();
    let bytes = snapshot.style.encode(&body);
    validate_applied(&bytes, &ownership)?;
    let after = fsops::hash_bytes(&bytes);
    let applied = String::from_utf8_lossy(&bytes);
    let managed = vec![
        managed(DEFAULT_FIELD, &default_key),
        managed(ADDRESS_FIELD, &base),
        managed(KEY_FIELD, wire.key.expose()),
        managed(APPLIED_FIELD, &applied),
        ManagedField {
            path: OWNERSHIP_FIELD.to_owned(),
            value_hash: ownership_seal(&ownership, after),
        },
    ];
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
            format: ManagedFormat::GrokBuild,
            managed,
            buddy_ownership: Some(ownership),
        }],
        opaque_moves: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Undo
// ---------------------------------------------------------------------------

/// Restore the default model only when it is still Alloto's applied choice or
/// when it names an Alloto-owned table that is gone after this undo (the same
/// invalid-default rule Buddy uses). A later choice of another provider's
/// model or of the user's own `alloto-*` table stays.
fn restore_default(
    document: &mut toml_edit::DocumentMut,
    before: Option<&toml_edit::DocumentMut>,
    default_hash: &str,
    ownership: &BuddyOwnership,
    owned_remains: &std::collections::BTreeMap<String, bool>,
) {
    let current = document
        .get("models")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|models| models.get("default"))
        .and_then(toml_edit::Item::as_str)
        .map(str::to_owned);
    let Some(current) = current else {
        return;
    };
    let applied_default = managed_value_hash(&current) == default_hash;
    let owned_key = ownership_lookup(ownership, &current).is_some();
    let becomes_invalid = owned_key && !owned_remains.get(&current).copied().unwrap_or(false);
    if !applied_default && !becomes_invalid {
        return;
    }
    let original = before
        .and_then(|document| document.get("models"))
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|models| models.get("default"))
        .cloned();
    let Some(models) = document
        .get_mut("models")
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return;
    };
    match original {
        // Not `insert` on a fresh key: existing key formatting stays.
        Some(item) => {
            models.insert("default", item);
        }
        None => {
            models.remove("default");
        }
    }
}

/// Drop tables Alloto created once they hold nothing. A table the user already
/// had stays, even when empty.
fn cleanup_tables(document: &mut toml_edit::DocumentMut, before: Option<&toml_edit::DocumentMut>) {
    let had_models = before.is_some_and(|document| document.get("models").is_some());
    if !had_models
        && document
            .get("models")
            .and_then(toml_edit::Item::as_table_like)
            .is_some_and(toml_edit::TableLike::is_empty)
    {
        document.remove("models");
    }
    let had_model = before.is_some_and(|document| document.get("model").is_some());
    if !had_model
        && document
            .get("model")
            .and_then(toml_edit::Item::as_table_like)
            .is_some_and(toml_edit::TableLike::is_empty)
    {
        document.remove("model");
    }
}

/// Normalize a model's `base_url` for effective-authority comparison. Only
/// transformations that cannot change the endpoint are applied: surrounding
/// whitespace, ASCII case of the scheme and host, and trailing path slashes
/// before any query or fragment. `/v1` and `/v1/` are the same address.
fn normalized_endpoint(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if scheme.is_empty() || rest.is_empty() {
        return None;
    }
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.is_empty() {
        return None;
    }
    let (path, suffix) = match tail.find(['?', '#']) {
        Some(index) => (&tail[..index], &tail[index..]),
        None => (tail, ""),
    };
    let path = path.trim_end_matches('/');
    Some(format!(
        "{}://{}{}{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase(),
        path,
        suffix
    ))
}

/// Whether a table still points at the effective address Alloto wrote.
fn base_is_alloto(table: &dyn toml_edit::TableLike, address_hash: &str) -> bool {
    let Some(url) = table.get("base_url").and_then(toml_edit::Item::as_str) else {
        return false;
    };
    if managed_value_hash(url) == address_hash {
        return true;
    }
    normalized_endpoint(url)
        .is_some_and(|normalized| managed_value_hash(&normalized) == address_hash)
}

/// Prove a retained, user-edited Alloto table cannot leave Grok Build to fall
/// back to the user's signed-in or global xAI credential at another endpoint.
/// A genuinely separate, explicit API key belongs to the user and stays as it
/// is; Alloto's own key or a missing key at another endpoint refuses the whole
/// Undo/Replace transaction before any write. The message names only the model
/// table, never a key.
fn verify_retained_credential(
    table: &dyn toml_edit::TableLike,
    key: &str,
    address_hash: &str,
    key_hash: &str,
) -> Result<(), Issue> {
    if base_is_alloto(table, address_hash) {
        return Ok(());
    }
    let credential = table
        .get("api_key")
        .and_then(toml_edit::Item::as_str)
        .map(str::trim)
        .unwrap_or("");
    if credential.is_empty() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            format!(
                "Grok Build's model table {key:?} points at another endpoint and has no API key of its own, so Grok Build could fall back to your signed-in or global xAI credential there. Give that table its own API key or point it back at Alloto, then try again; nothing was changed."
            ),
        ));
    }
    if managed_value_hash(credential) == key_hash {
        return Err(Issue::new(
            ErrorCode::Conflict,
            format!(
                "Grok Build's model table {key:?} points at another endpoint while still carrying Alloto's API key, so Alloto will not remove it and leave Grok Build to fall back to your signed-in or global xAI credential there. Replace that key with the endpoint's own key or point the table back at Alloto, then try again; nothing was changed."
            ),
        ));
    }
    Ok(())
}

/// Take Alloto's model tables and default model back out of `config.toml`.
///
/// A table is Alloto's only while the record's manifest proves Alloto wrote
/// it and its current content still matches the exact digest Alloto wrote. A
/// pre-existing table, a later user table even under the same prefix or
/// address, and a user-edited Alloto table all stay. A user-edited table that
/// points at another effective endpoint must carry its own explicit API key;
/// one still carrying Alloto's proven key or no key refuses the transaction
/// before any write, because removing Alloto's key would leave Grok Build to
/// fall back to the user's signed-in or global xAI credential there. Every
/// later edit outside Alloto's tables and default is kept. `None` means a file
/// Alloto created has nothing else left in it.
pub(in crate::setup) fn restore_with_ownership(
    current: &[u8],
    baseline: Option<&[u8]>,
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    if !ownership_wellformed(ownership) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    validate_managed(managed)?;
    let default_field = managed_hash(managed, DEFAULT_FIELD)?;
    let address_field = managed_hash(managed, ADDRESS_FIELD)?;
    let key_field = managed_hash(managed, KEY_FIELD)?;
    let applied_field = managed_hash(managed, APPLIED_FIELD)?;

    // The recorded applied-file fingerprint returns the original bytes
    // unchanged when nothing was edited since the write.
    if managed_value_hash(&String::from_utf8_lossy(current)) == applied_field.value_hash {
        return Ok(baseline.map(<[u8]>::to_vec));
    }

    let (style, _) = TextStyle::detect(current);
    let body = decode_text_without_bom(current)?;
    if body.trim().is_empty() {
        return Ok(if baseline.is_none() {
            None
        } else {
            Some(current.to_vec())
        });
    }
    let mut document = body
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| undo_parse_issue(&body, &error))?;
    let before = match baseline {
        Some(bytes) => {
            let body = decode_text_without_bom(bytes)?;
            if body.trim().is_empty() {
                None
            } else {
                Some(
                    body.parse::<toml_edit::DocumentMut>()
                        .map_err(|error| baseline_issue(&body, &error))?,
                )
            }
        }
        None => None,
    };
    let baseline_was_blank = match baseline {
        Some(bytes) => decode_text_without_bom(bytes)
            .map(|text| text.trim().is_empty())
            .unwrap_or(false),
        None => false,
    };
    if document
        .get("model")
        .is_some_and(|item| item.as_table_like().is_none())
    {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "Grok Build's [model] setting is no longer a table Alloto can restore; nothing was changed.",
        ));
    }

    let before_model = before.as_ref().and_then(|document| document.get("model"));
    let address_hash = address_field.value_hash.as_str();
    let key_hash = key_field.value_hash.as_str();
    let mut owned_remains: std::collections::BTreeMap<String, bool> =
        std::collections::BTreeMap::new();
    if let Some(model_root) = document
        .get_mut("model")
        .and_then(toml_edit::Item::as_table_like_mut)
    {
        let current_keys: Vec<String> = model_root.iter().map(|(key, _)| key.to_owned()).collect();
        for key in current_keys {
            let Some(proof) = ownership_lookup(ownership, &key) else {
                // Not proved written by Alloto: a pre-existing table or a
                // later user table sharing the prefix. Never touch it.
                continue;
            };
            let unchanged = model_root
                .get(&key)
                .and_then(toml_edit::Item::as_table_like)
                .is_some_and(|table| canonical_digest(&key, table) == proof.entry_hash);
            if !unchanged {
                // Alloto wrote this table, but the user edited it later.
                // Keep the edit, but never leave a retained Grok model at
                // another endpoint keyless or holding Alloto's key: Grok Build
                // would fall back to the signed-in or global xAI credential.
                if let Some(table) = model_root
                    .get(&key)
                    .and_then(toml_edit::Item::as_table_like)
                {
                    verify_retained_credential(table, &key, address_hash, key_hash)?;
                }
                owned_remains.insert(key, true);
                continue;
            }
            // Exact proof: this table is still exactly what Alloto wrote.
            let original = before_model
                .and_then(toml_edit::Item::as_table_like)
                .and_then(|model| model.get(&key))
                .cloned();
            match original {
                Some(original) => {
                    model_root.insert(&key, original);
                    owned_remains.insert(key, true);
                }
                None => {
                    model_root.remove(&key);
                    owned_remains.insert(key, false);
                }
            }
        }
    }

    restore_default(
        &mut document,
        before.as_ref(),
        default_field.value_hash.as_str(),
        ownership,
        &owned_remains,
    );
    cleanup_tables(&mut document, before.as_ref());

    let rendered = document.to_string();
    if rendered.trim().is_empty() {
        return Ok(match baseline {
            None => None,
            Some(bytes) if baseline_was_blank => Some(bytes.to_vec()),
            Some(_) => Some(style.encode(&rendered)),
        });
    }
    Ok(Some(style.encode(&rendered)))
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
        if issue.path.is_none() {
            issue.at_path(file.path.clone())
        } else {
            issue
        }
    })
}

/// Validate the recorded bytes while unchanged: every owned table must still
/// be present under its own key with the exact digest Alloto wrote.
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

/// Generic entry point for the shared `restore_managed` table. Grok's tables
/// need the record's ownership manifest, so the executor calls
/// [`restore_file`] for a Grok file; this fallback refuses rather than guess.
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
    use crate::setup::types::{ApiKey, Endpoint, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";

    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let bytes: Vec<(&str, Vec<u8>)> = files
            .iter()
            .map(|(name, text)| (*name, text.as_bytes().to_vec()))
            .collect();
        home_bytes(&bytes)
    }

    fn home_bytes(files: &[(&str, Vec<u8>)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "grok-build",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        for (name, bytes) in files {
            let target = folder(&context).join(name);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(target, bytes).unwrap();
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

    fn written(context: &TargetContext) -> (String, Vec<u8>, Vec<ManagedField>, BuddyOwnership) {
        let plan = plan_for(context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(write.private, "Grok Build's config holds the key");
        assert_eq!(write.format, ManagedFormat::GrokBuild);
        assert_eq!(write.path, path(context));
        let ownership = write
            .buddy_ownership
            .clone()
            .expect("Grok Build's plan carries its ownership manifest");
        (
            String::from_utf8(write.bytes.clone()).unwrap(),
            write.bytes.clone(),
            write.managed.clone(),
            ownership,
        )
    }

    fn undone(
        current: &[u8],
        before: Option<&[u8]>,
        managed: &[ManagedField],
        ownership: &BuddyOwnership,
    ) -> Option<Vec<u8>> {
        restore_with_ownership(current, before, ownership, managed).unwrap()
    }

    fn undone_write(
        current: &[u8],
        before: Option<&[u8]>,
        write: &PlannedWrite,
    ) -> Option<Vec<u8>> {
        restore_with_ownership(
            current,
            before,
            write.buddy_ownership.as_ref().unwrap(),
            &write.managed,
        )
        .unwrap()
    }

    fn file_record(context: &TargetContext, write: &PlannedWrite) -> FileRecord {
        FileRecord {
            path: path(context).display().to_string(),
            private: true,
            after_hash: Some(fsops::hash_bytes(&write.bytes).hex()),
            managed_format: ManagedFormat::GrokBuild,
            managed: write.managed.clone(),
            buddy_ownership: write.buddy_ownership.clone(),
            ..FileRecord::default()
        }
    }

    fn parse(text: &str) -> toml_edit::DocumentMut {
        text.parse().unwrap()
    }

    fn table_of<'a>(
        document: &'a toml_edit::DocumentMut,
        key: &str,
    ) -> &'a dyn toml_edit::TableLike {
        document
            .get("model")
            .and_then(toml_edit::Item::as_table_like)
            .and_then(|model| model.get(key))
            .and_then(toml_edit::Item::as_table_like)
            .unwrap_or_else(|| panic!("missing model table {key} in {document}"))
    }

    #[test]
    fn plan_writes_one_table_per_model_with_the_protocol_and_fields_each_needs() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        let (text, bytes, managed, ownership) = written(&context);
        assert_eq!(bytes, text.as_bytes());
        assert_eq!(
            managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                DEFAULT_FIELD,
                ADDRESS_FIELD,
                KEY_FIELD,
                APPLIED_FIELD,
                OWNERSHIP_FIELD
            ]
        );
        assert_eq!(ownership.entries.len(), 3);
        assert_eq!(
            managed[4].value_hash,
            ownership_seal(&ownership, fsops::hash_bytes(&bytes)),
            "the ownership manifest is sealed to the exact bytes written"
        );

        let document = parse(&text);
        assert_eq!(default_model(&document), Some("alloto-deepseek-sample"));
        assert_eq!(
            managed[0].value_hash,
            managed_value_hash("alloto-deepseek-sample")
        );
        assert_eq!(
            managed[1].value_hash,
            managed_value_hash("https://api.alloto.ai/v1")
        );

        let deepseek = table_of(&document, "alloto-deepseek-sample");
        assert_eq!(
            deepseek.get("model").and_then(toml_edit::Item::as_str),
            Some("deepseek-sample")
        );
        assert_eq!(
            deepseek.get("name").and_then(toml_edit::Item::as_str),
            Some("DeepSeek Sample")
        );
        assert_eq!(
            deepseek.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            deepseek.get("api_key").and_then(toml_edit::Item::as_str),
            Some(KEY)
        );
        assert_eq!(
            deepseek
                .get("api_backend")
                .and_then(toml_edit::Item::as_str),
            Some("chat_completions")
        );
        assert_eq!(
            deepseek
                .get("context_window")
                .and_then(toml_edit::Item::as_integer),
            Some(200_000)
        );
        assert_eq!(
            deepseek
                .get("max_completion_tokens")
                .and_then(toml_edit::Item::as_integer),
            Some(32_000)
        );

        let claude = table_of(&document, "alloto-claude-sample");
        assert_eq!(
            claude.get("api_backend").and_then(toml_edit::Item::as_str),
            Some("messages")
        );
        assert_eq!(
            claude.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            claude.get("api_key").and_then(toml_edit::Item::as_str),
            Some(KEY)
        );

        let gpt = table_of(&document, "alloto-gpt-sample");
        assert_eq!(
            gpt.get("api_backend").and_then(toml_edit::Item::as_str),
            Some("responses")
        );
        assert_eq!(
            gpt.get("name").and_then(toml_edit::Item::as_str),
            Some("gpt-sample")
        );
        assert_eq!(
            gpt.get("api_key").and_then(toml_edit::Item::as_str),
            Some(KEY)
        );

        // The table headers are quoted as documented for ids that may contain
        // dots or other punctuation.
        assert!(
            text.contains("[model.\"alloto-deepseek-sample\"]"),
            "{text}"
        );
        assert!(text.contains("[model.\"alloto-claude-sample\"]"), "{text}");
        assert!(text.contains("[model.\"alloto-gpt-sample\"]"), "{text}");
        assert!(!path(&context).exists(), "planning does not write");
    }

    #[test]
    fn every_model_table_carries_a_nonempty_alloto_key_and_nothing_else() {
        let (_temp, context) = home(&[]);
        let (_, _, managed, ownership) = written(&context);
        let plan = plan_for(&context).unwrap();
        let bytes = &plan.writes[0].bytes;
        let document = parse(std::str::from_utf8(bytes).unwrap());
        let models = document
            .get("model")
            .and_then(toml_edit::Item::as_table_like)
            .unwrap();
        let mut count = 0;
        for key in models.iter().map(|(key, _)| key) {
            assert!(key.starts_with(MODEL_PREFIX));
            count += 1;
            let table = table_of(&document, key);
            let api_key = table
                .get("api_key")
                .and_then(toml_edit::Item::as_str)
                .unwrap_or("");
            assert!(!api_key.trim().is_empty(), "{key}");
            assert_eq!(api_key, KEY, "{key}");
            assert!(
                table.get("env_key").is_none(),
                "{key} must not name an env key"
            );
            assert!(
                table.get("auth_provider").is_none(),
                "{key} must not name a credential helper"
            );
            assert!(
                table.get("api_base_url").is_none(),
                "{key} must not name an alternate base"
            );
            assert_eq!(
                table.get("api_key").and_then(toml_edit::Item::as_str),
                Some(KEY)
            );
        }
        assert_eq!(count, 3);
        assert_eq!(managed.len(), 5);
        assert_eq!(
            managed[2].value_hash,
            managed_value_hash(KEY),
            "the record names Alloto's own key so a repurposed table can give it back"
        );
        assert_eq!(ownership.entries.len(), 3);
        let _ = ownership;

        // A model without its own key, or with only whitespace, is refused.
        for mutation in ["", "   "] {
            let mut tampered = document.clone();
            tampered["model"]["alloto-deepseek-sample"]["api_key"] = toml_edit::value(mutation);
            let issue = verify_planned(&tampered, &wire_for_test(), Path::new("config.toml"))
                .expect_err("missing per-model key must fail closed");
            assert_eq!(issue.code, ErrorCode::Conflict, "{mutation:?}");
            assert!(issue.message.contains("API key"), "{}", issue.message);
        }
        let mut tampered = document.clone();
        tampered["model"]["alloto-deepseek-sample"]
            .as_table_mut()
            .unwrap()
            .remove("api_key");
        let issue = verify_planned(&tampered, &wire_for_test(), Path::new("config.toml"))
            .expect_err("removed per-model key must fail closed");
        assert_eq!(issue.code, ErrorCode::Conflict);

        let mut tampered = document.clone();
        tampered["model"]["alloto-deepseek-sample"]["env_key"] = toml_edit::value("XAI_API_KEY");
        let issue = verify_planned(&tampered, &wire_for_test(), Path::new("config.toml"))
            .expect_err("a second credential source must fail closed");
        assert_eq!(issue.code, ErrorCode::Conflict);
    }

    fn wire_for_test() -> Wire<'static> {
        // Leaked once so the borrowed test wire lives for the test process.
        static KEY_VALUE: std::sync::OnceLock<ApiKey> = std::sync::OnceLock::new();
        static ENDPOINT: std::sync::OnceLock<Endpoint> = std::sync::OnceLock::new();
        static MODELS: std::sync::OnceLock<Vec<Model>> = std::sync::OnceLock::new();
        Wire {
            key: KEY_VALUE.get_or_init(|| ApiKey::parse(KEY).unwrap()),
            endpoint: ENDPOINT.get_or_init(Endpoint::production),
            models: MODELS.get_or_init(sample_models),
            menu: None,
        }
    }

    #[test]
    fn plan_reads_and_writes_only_config_and_leaves_login_files_alone() {
        let auth = "{\"token\":\"not-a-real-session\"}\n";
        let (_temp, context) = home(&[("auth.json", auth)]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, path(&context));
        assert_eq!(paths(&context), [path(&context)]);
        assert_eq!(
            std::fs::read_to_string(folder(&context).join("auth.json")).unwrap(),
            auth,
            "the sign-in file is never touched"
        );
        let text = String::from_utf8(plan.writes[0].bytes.clone()).unwrap();
        // The Alloto key is the only credential in the file.
        assert_eq!(text.matches(KEY).count(), 3, "{text}");
        assert!(!text.contains("not-a-real-session"));
        assert!(!plan.writes[0].path.to_string_lossy().contains("auth.json"));
    }

    #[test]
    fn existing_settings_comments_order_and_other_models_stay_as_they_were() {
        let before = concat!(
            "# my grok settings\n",
            "[models]\n",
            "default = \"grok\" # my default\n",
            "web_search = \"grok\"\n",
            "allowed_models = [\"alloto-*\", \"grok\"]\n",
            "\n",
            "[features]\n",
            "campaigns = false\n",
            "\n",
            "[[campaigns]]\n",
            "id = \"mine\"\n",
            "[campaigns.models]\n",
            "default = \"grok\"\n",
            "\n",
            "[model.mine]\n",
            "model = \"mine\"\n",
            "base_url = \"https://mine.example/v1\"\n",
            "api_key = \"sk-mine\"\n",
            "\n",
            "[ui]\n",
            "theme = \"dark\"\n",
        );
        let (_temp, context) = home(&[("config.toml", before)]);
        let (text, _, managed, ownership) = written(&context);
        let document = parse(&text);
        assert_eq!(default_model(&document), Some("alloto-deepseek-sample"));
        let models = document
            .get("models")
            .and_then(toml_edit::Item::as_table_like)
            .unwrap();
        assert_eq!(
            models.get("web_search").and_then(toml_edit::Item::as_str),
            Some("grok")
        );
        assert_eq!(
            models
                .get("allowed_models")
                .and_then(toml_edit::Item::as_array)
                .map(|a| a.len()),
            Some(2)
        );
        assert_eq!(
            document
                .get("features")
                .and_then(|f| f.get("campaigns"))
                .and_then(toml_edit::Item::as_bool),
            Some(false),
            "features.campaigns is the user's switch"
        );
        assert!(text.contains("[[campaigns]]"), "{text}");
        assert!(text.contains("[model.mine]"), "{text}");
        assert!(text.contains("https://mine.example/v1"), "{text}");
        assert!(text.contains("[ui]"), "{text}");
        assert!(text.contains("# my grok settings"), "{text}");
        assert!(
            text.contains("# my default"),
            "the comment on the default line stays"
        );
        assert!(
            text.find("[model.mine]").unwrap()
                < text.find("[model.\"alloto-deepseek-sample\"]").unwrap(),
            "Alloto's tables are added after the user's"
        );

        // Untouched undo is byte-for-byte the original.
        let restored = undone(
            text.as_bytes(),
            Some(before.as_bytes()),
            &managed,
            &ownership,
        )
        .unwrap();
        assert_eq!(restored, before.as_bytes());
    }

    #[test]
    fn bom_crlf_empty_and_missing_files_all_work_and_undo_is_exact() {
        let crlf_bom = "\u{feff}# mine\r\n[ui]\r\ncompact_mode = true\r\n\r\n[model.mine]\r\nmodel = \"mine\"\r\n";
        let cases: &[(&str, Option<&str>)] = &[
            ("config.toml", None),
            ("config.toml", Some("")),
            ("config.toml", Some("  \r\n")),
            ("config.toml", Some("\u{feff}")),
            ("config.toml", Some("[ui]\ntheme = \"dark\"\n")),
            ("config.toml", Some(crlf_bom)),
            (
                "config.toml",
                Some(
                    "[models]\ndefault = \"grok\"\n\n[model.grok-build]\nmodel = \"grok-4.7\"\nenv_key = \"XAI_API_KEY\"\napi_backend = \"responses\"\n",
                ),
            ),
            (
                "config.toml",
                Some(
                    "[model.\"alloto-deepseek-sample\"]\nmodel = \"deepseek-sample\"\nname = \"Mine\"\nbase_url = \"https://mine.example/v1\"\napi_key = \"sk-mine\"\n",
                ),
            ),
        ];
        for (name, before) in cases {
            let files: Vec<(&str, &str)> =
                before.map(|text| vec![(*name, text)]).unwrap_or_default();
            let (_temp, context) = home(&files);
            let (text, bytes, managed, ownership) = written(&context);
            let document = parse(text.strip_prefix('\u{feff}').unwrap_or(&text));
            assert_eq!(default_model(&document), Some("alloto-deepseek-sample"));
            if let Some(before) = before {
                if before.starts_with('\u{feff}') {
                    assert!(text.starts_with('\u{feff}'));
                }
                if before.contains("\r\n") && before.trim().len() > 2 {
                    assert!(text.contains("\r\n"), "{text:?}");
                    assert!(!text.replace("\r\n", "").contains('\n'), "line ends stay");
                }
                let restored =
                    undone(&bytes, Some(before.as_bytes()), &managed, &ownership).unwrap();
                assert_eq!(restored, before.as_bytes(), "{before:?}");
            } else {
                assert_eq!(undone(&bytes, None, &managed, &ownership), None);
            }
        }
    }

    #[test]
    fn undo_after_later_user_edits_keeps_them_and_takes_alloto_out() {
        let before = "[models]\ndefault = \"grok\"\n\n[model.mine]\nmodel = \"mine\"\nbase_url = \"https://mine.example/v1\"\n\n[features]\ncampaigns = false\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        let (text, _, managed, ownership) = written(&context);

        // User adds a setting, a comment, and another model after the write.
        let edited = text.replacen("[models]", "# added by me\n[models]", 1)
            + "\n[model.later]\nmodel = \"later\"\nbase_url = \"https://later.example/v1\"\n\n[ui]\ntheme = \"light\"\n";
        let left = String::from_utf8(
            undone(
                edited.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        let doc = parse(&left);
        assert_eq!(
            default_model(&doc),
            Some("grok"),
            "baseline default comes back"
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("mine")
                .is_some()
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("later")
                .is_some()
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-deepseek-sample")
                .is_none()
        );
        assert!(!left.contains(KEY), "{left}");
        assert!(!left.contains("alloto-"));
        assert!(left.contains("# added by me"));
        assert!(left.contains("theme = \"light\""));
        assert!(left.contains("campaigns = false"));

        // User switches the default to another provider's model: it stays.
        let switched = text.replacen(
            "default = \"alloto-deepseek-sample\"",
            "default = \"mine\"",
            1,
        );
        let left = String::from_utf8(
            undone(
                switched.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        let doc = parse(&left);
        assert_eq!(
            default_model(&doc),
            Some("mine"),
            "another provider's default stays"
        );
        assert!(!left.contains(KEY), "{left}");
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("mine")
                .is_some()
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-gpt-sample")
                .is_none()
        );

        // User switches among Alloto's own models: that is still Alloto's choice.
        let switched = text.replacen(
            "default = \"alloto-deepseek-sample\"",
            "default = \"alloto-gpt-sample\"",
            1,
        );
        let left = String::from_utf8(
            undone(
                switched.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(default_model(&parse(&left)), Some("grok"));
        assert!(!left.contains(KEY));

        // User points one Alloto table somewhere else with their own key:
        // that table and key are theirs now and stay untouched.
        let moved = text
            .replacen(
                "[model.\"alloto-claude-sample\"]\nmodel = \"claude-sample\"\nname = \"Claude Sample\"\nbase_url = \"https://api.alloto.ai/v1\"",
                "[model.\"alloto-claude-sample\"]\nmodel = \"claude-sample\"\nname = \"Claude Sample\"\nbase_url = \"https://elsewhere.example/v1\"",
                1,
            )
            .replacen(
                &format!("base_url = \"https://elsewhere.example/v1\"\napi_key = \"{KEY}\"\napi_backend = \"messages\""),
                "base_url = \"https://elsewhere.example/v1\"\napi_key = \"USER-OWN-KEY\"\napi_backend = \"messages\"",
                1,
            );
        assert_ne!(moved, text);
        let left = String::from_utf8(
            undone(
                moved.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        let doc = parse(&left);
        assert_eq!(default_model(&doc), Some("grok"));
        let table = table_of(&doc, "alloto-claude-sample");
        assert_eq!(
            table.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://elsewhere.example/v1")
        );
        assert_eq!(
            table.get("api_key").and_then(toml_edit::Item::as_str),
            Some("USER-OWN-KEY"),
            "the user's own key is preserved: {left}"
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-deepseek-sample")
                .is_none()
        );
        assert!(!left.contains(KEY), "{left}");
    }

    #[test]
    fn undo_of_a_file_alloto_created_deletes_it_unless_the_user_added_something() {
        let (_temp, context) = home(&[]);
        let (text, _, managed, ownership) = written(&context);
        assert_eq!(undone(text.as_bytes(), None, &managed, &ownership), None);

        // A setting the user added keeps the file.
        let added = format!("{text}\n[ui]\ntheme = \"dark\" # keep me\n");
        let left = String::from_utf8(undone(added.as_bytes(), None, &managed, &ownership).unwrap())
            .unwrap();
        assert!(!left.contains(KEY));
        assert!(left.contains("theme = \"dark\""));
        assert!(left.contains("# keep me"), "{left}");
        assert!(left.contains("[ui]"));
    }

    #[test]
    fn first_configure_keeps_unowned_same_prefix_tables_and_replaces_catalog_names() {
        let before = "[models]\ndefault = \"alloto-old\"\n\n[model.\"alloto-deepseek-sample\"]\n# user's own table\nmodel = \"deepseek-sample\"\nname = \"My DeepSeek\"\nbase_url = \"https://mine.example/v1\"\napi_key = \"sk-mine\"\n\n[model.\"alloto-old\"]\nmodel = \"old\"\nbase_url = \"https://old.example/v1\"\n\n[model.\"alloto-user\"]\nmodel = \"user\"\nbase_url = \"https://api.alloto.ai/v1\"\napi_key = \"sk-user\"\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        let (text, bytes, managed, ownership) = written(&context);
        let document = parse(&text);
        assert_eq!(default_model(&document), Some("alloto-deepseek-sample"));
        let replaced = table_of(&document, "alloto-deepseek-sample");
        assert_eq!(
            replaced.get("name").and_then(toml_edit::Item::as_str),
            Some("DeepSeek Sample")
        );
        assert_eq!(
            replaced.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            replaced.get("api_key").and_then(toml_edit::Item::as_str),
            Some(KEY)
        );
        // A pre-existing table that merely shares Alloto's prefix is the
        // user's table; first Configure does not delete it.
        let stale = table_of(&document, "alloto-old");
        assert_eq!(
            stale.get("model").and_then(toml_edit::Item::as_str),
            Some("old")
        );
        assert_eq!(
            stale.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://old.example/v1")
        );
        assert!(table_of(&document, "alloto-old").get("api_key").is_none());
        let other = table_of(&document, "alloto-user");
        assert_eq!(
            other.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://api.alloto.ai/v1"),
            "even Alloto's own endpoint does not let first Configure delete a user table"
        );
        assert_eq!(
            other.get("api_key").and_then(toml_edit::Item::as_str),
            Some("sk-user")
        );
        assert!(text.contains("old.example"), "{text}");
        // Only the catalog tables Alloto wrote are in its ownership manifest.
        assert_eq!(ownership.entries.len(), 3);
        assert!(ownership_wellformed(&ownership));
        assert!(ownership_lookup(&ownership, "alloto-old").is_none());

        // Untouched undo restores the original bytes, including the user's table.
        let restored = undone(&bytes, Some(before.as_bytes()), &managed, &ownership).unwrap();
        assert_eq!(restored, before.as_bytes());

        // After a later edit elsewhere, the same-prefix table still stays
        // untouched and only the tables Alloto wrote come back out.
        let edited = format!("{text}\n[ui]\ntheme = \"dark\"\n");
        let left = String::from_utf8(
            undone(
                edited.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        let doc = parse(&left);
        assert_eq!(
            table_of(&doc, "alloto-old")
                .get("base_url")
                .and_then(toml_edit::Item::as_str),
            Some("https://old.example/v1"),
            "an unowned same-prefix table is never deleted by undo"
        );
        assert_eq!(
            table_of(&doc, "alloto-user")
                .get("api_key")
                .and_then(toml_edit::Item::as_str),
            Some("sk-user")
        );
        assert_eq!(
            table_of(&doc, "alloto-deepseek-sample")
                .get("name")
                .and_then(toml_edit::Item::as_str),
            Some("My DeepSeek"),
            "the user's original catalog-named table comes back from the baseline"
        );
        assert!(!left.contains(KEY), "{left}");
        assert!(left.contains("theme = \"dark\""), "{left}");
    }

    #[test]
    fn user_lists_that_leave_alloto_out_are_conflicts_and_change_nothing() {
        let cases = [
            "[models]\nallowed_models = [\"grok-*\", \"claude-*\"]\n",
            "[models]\nallowed_models = [\"alloto-gpt-sample\"]\n",
            "[models]\nallowed_models = \"grok-*\"\n",
            "[models]\ndisabled_models = [\"alloto-deepseek-sample\"]\n",
            "[models]\ndisabled_models = [\"deepseek-sample\"]\n",
            "[models]\ndisabled_models = \"deepseek-sample\"\n",
        ];
        for before in cases {
            let (_temp, context) = home(&[("config.toml", before)]);
            let issue = plan_for(&context).expect_err(before);
            assert_eq!(issue.code, ErrorCode::Conflict, "{before}: {issue:?}");
            assert_eq!(std::fs::read_to_string(path(&context)).unwrap(), before);
            assert_eq!(
                preflight(&context, &wire_for_test()).unwrap_err().code,
                ErrorCode::Conflict
            );
        }

        // Lists that do include the default model do not block it.
        for before in [
            "[models]\nallowed_models = [\"grok-*\", \"alloto-deepseek-*\"]\n",
            "[models]\nallowed_models = [\"deepseek-*\"]\n",
            "[models]\nallowed_models = []\n",
            "[models]\ndisabled_models = [\"alloto-gpt-sample\"]\n",
        ] {
            let (_temp, context) = home(&[("config.toml", before)]);
            plan_for(&context).unwrap_or_else(|issue| panic!("{before}: {issue:?}"));
        }
    }

    #[test]
    fn requirements_that_exclude_alloto_fail_closed_before_any_write() {
        let restricting = "[models]\nallowed_models = [\"grok-*\", \"gpt-*\"]\n";
        let (_temp, context) = home(&[("requirements.toml", restricting)]);
        let before = std::fs::read(path(&context)).ok();
        assert_eq!(before, None);
        for result in [
            plan_for(&context).map(|_| ()),
            preflight(&context, &wire_for_test()),
        ] {
            let issue = result.expect_err("restricted model must conflict");
            assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");
            assert!(
                issue.message.contains("requirements.toml"),
                "{}",
                issue.message
            );
        }
        assert!(!path(&context).exists(), "no file is created on a conflict");

        // The pin matches the model id sent on the wire, not the catalog key.
        let (_temp, context) = home(&[(
            "requirements.toml",
            "[models]\nallowed_models = [\"alloto-*\"]\n",
        )]);
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);
        let (_temp, context) = home(&[(
            "requirements.toml",
            "[models]\nallowed_models = [\"deepseek-*\"]\n",
        )]);
        plan_for(&context).unwrap();
        let (_temp, context) = home(&[("requirements.toml", "[models]\nallowed_models = []\n")]);
        plan_for(&context).unwrap();

        // A different pinned default or an unreadable pin also fails closed.
        for text in [
            "[models]\ndefault = \"grok-4.7\"\n",
            "[models]\ndefault = 4\n",
            "[models]\nallowed_models = \"grok-*\"\n",
            "[models]\nallowed_models = [\"grok-*\", 4]\n",
            "[models\n",
            "[models]\nallowed_models = 7\n",
        ] {
            let (_temp, context) = home(&[("requirements.toml", text)]);
            let issue = plan_for(&context).expect_err(text);
            assert_eq!(issue.code, ErrorCode::Conflict, "{text}: {issue:?}");
        }
        let (_temp, context) = home(&[(
            "requirements.toml",
            "[models]\ndefault = \"alloto-deepseek-sample\"\n",
        )]);
        plan_for(&context).unwrap();

        // Existing user config stays exactly as it was after a conflict.
        let before = "[models]\nallowed_models = [\"grok-*\"]\n\n[ui]\ntheme = \"dark\"\n";
        let (_temp, context) = home(&[
            ("config.toml", "[models]\ndefault = \"grok\"\n"),
            ("requirements.toml", before),
        ]);
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);
        assert_eq!(
            std::fs::read_to_string(path(&context)).unwrap(),
            "[models]\ndefault = \"grok\"\n"
        );
    }

    #[test]
    fn invalid_toml_is_refused_and_nothing_is_written() {
        let before = "[models\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        let issue = plan_for(&context).expect_err("invalid TOML is refused");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.line, Some(1));
        assert_eq!(std::fs::read_to_string(path(&context)).unwrap(), before);

        let before = "model = \"not-a-table\"\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);

        let before = "models = \"not-a-table\"\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);
    }

    #[test]
    fn undo_refuses_later_invalid_toml_and_a_malformed_record() {
        let (_temp, context) = home(&[]);
        let (_, _, managed, ownership) = written(&context);
        let issue = restore_with_ownership(b"[models\n", None, &ownership, &managed)
            .expect_err("later invalid TOML");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.line, Some(1));
        let broken = vec![managed[0].clone()];
        assert_eq!(
            restore_with_ownership(b"", None, &ownership, &broken)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn custom_grok_home_and_windows_paths_are_followed() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let custom = temp.path().join("custom-grok-home");
        let mut context = test_context(
            "grok-build",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        context.dirs.insert("grok-build", custom.clone());
        assert_eq!(folder(&context), custom);
        assert_eq!(path(&context), custom.join("config.toml"));
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, custom.join("config.toml"));
        // requirements in the overridden home are the ones read.
        std::fs::create_dir_all(&custom).unwrap();
        std::fs::write(
            custom.join("requirements.toml"),
            "[models]\nallowed_models = [\"grok-*\"]\n",
        )
        .unwrap();
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);

        let windows_home = temp.path().join("Users").join("sample");
        let context = test_context(
            "grok-build",
            &windows_home,
            &temp.path().join("state"),
            Platform::Windows,
        );
        assert_eq!(folder(&context), windows_home.join(".grok"));
        assert_eq!(
            path(&context),
            windows_home.join(".grok").join("config.toml")
        );
        let plan = plan_for(&context).unwrap();
        assert_eq!(
            plan.writes[0].path,
            windows_home.join(".grok").join("config.toml")
        );
    }

    #[test]
    fn address_follows_the_default_model_and_ignores_a_switched_default() {
        let (_temp, context) = home(&[]);
        assert_eq!(address(&context), None);
        let (text, _, _, _) = written(&context);
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(path(&context), &text).unwrap();
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        let switched = text.replacen(
            "default = \"alloto-deepseek-sample\"",
            "default = \"mine\"",
            1,
        );
        std::fs::write(path(&context), switched).unwrap();
        assert_eq!(address(&context), None);
    }

    #[test]
    fn grok_fixtures_match_a_write_and_undo() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/grok-build");
        for (case, platform) in [
            ("commented-settings", Platform::MacOs),
            ("windows-crlf-bom", Platform::Windows),
            ("existing-alloto", Platform::MacOs),
        ] {
            let read = |tree: &str| {
                std::fs::read(fixtures.join(case).join(tree).join(".grok/config.toml")).unwrap()
            };
            let before_bytes = read("before");
            let expected_bytes = read("expected");
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context("grok-build", &home, &temp.path().join("state"), platform);
            let target = path(&context);
            assert_eq!(target, home.join(".grok/config.toml"), "{case}");
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, &before_bytes).unwrap();

            let (_, bytes, managed, ownership) = written(&context);
            let expected = String::from_utf8(expected_bytes.clone()).unwrap();
            let shown = String::from_utf8(bytes.clone())
                .unwrap()
                .replace("https://api.alloto.ai/v1", "https://api.example.invalid/v1");
            assert_eq!(shown, expected, "{case}");
            assert_eq!(
                shown.starts_with('\u{feff}'),
                expected.starts_with('\u{feff}'),
                "{case}: BOM stays as it was"
            );
            if before_bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
                assert!(bytes.starts_with(&[0xef, 0xbb, 0xbf]), "{case}");
            }
            if before_bytes.windows(2).any(|pair| pair == b"\r\n") {
                assert!(!bytes.windows(1).enumerate().any(
                    |(index, byte)| byte == b"\n" && (index == 0 || bytes[index - 1] != b'\r')
                ));
            }
            if before_bytes.is_empty() {
                assert_eq!(
                    undone(&bytes, Some(&before_bytes), &managed, &ownership),
                    Some(before_bytes.clone())
                );
            } else {
                let restored = undone(&bytes, Some(&before_bytes), &managed, &ownership).unwrap();
                assert_eq!(restored, before_bytes, "{case}: undo restores exact bytes");
            }
        }

        // A restricted model policy refuses the write and leaves every byte.
        let case = fixtures.join("requirements-restricted");
        let before_config = std::fs::read(case.join("before/.grok/config.toml")).unwrap();
        let before_policy = std::fs::read(case.join("before/.grok/requirements.toml")).unwrap();
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "grok-build",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let target = path(&context);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, &before_config).unwrap();
        std::fs::write(folder(&context).join("requirements.toml"), &before_policy).unwrap();
        let issue = plan_for(&context).expect_err("a restricted model policy must conflict");
        assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");
        assert_eq!(std::fs::read(&target).unwrap(), before_config);
        assert_eq!(
            std::fs::read(folder(&context).join("requirements.toml")).unwrap(),
            before_policy
        );
        assert!(!case.join("expected").exists());
    }

    #[test]
    fn model_ids_with_punctuation_get_valid_quoted_tables() {
        let models = vec![
            Model {
                id: "claude-3.7-sonnet".to_owned(),
                name: Some("Claude 3.7".to_owned()),
            },
            Model {
                id: "gpt-5.2".to_owned(),
                name: None,
            },
            Model {
                id: "vendor/model:v1".to_owned(),
                name: Some("Vendor".to_owned()),
            },
        ];
        let (_temp, context) = home(&[]);
        let plan = plan_with(&context, KEY, &models).unwrap();
        let text = String::from_utf8(plan.writes[0].bytes.clone()).unwrap();
        let document = parse(&text);
        assert_eq!(default_model(&document), Some("alloto-claude-3.7-sonnet"));
        assert_eq!(
            table_of(&document, "alloto-claude-3.7-sonnet")
                .get("api_backend")
                .and_then(toml_edit::Item::as_str),
            Some("messages")
        );
        assert_eq!(
            table_of(&document, "alloto-gpt-5.2")
                .get("api_backend")
                .and_then(toml_edit::Item::as_str),
            Some("responses")
        );
        assert_eq!(
            table_of(&document, "alloto-vendor/model:v1")
                .get("api_backend")
                .and_then(toml_edit::Item::as_str),
            Some("chat_completions")
        );
        assert!(
            text.contains("[model.\"alloto-claude-3.7-sonnet\"]"),
            "{text}"
        );
        assert!(
            text.contains("[model.\"alloto-vendor/model:v1\"]"),
            "{text}"
        );
        assert_eq!(
            undone_write(&plan.writes[0].bytes, None, &plan.writes[0]),
            None
        );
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

    #[test]
    fn later_same_prefix_table_is_kept_even_with_allotos_endpoint_and_key() {
        let before = "[models]\ndefault = \"grok\"\n\n[model.mine]\nmodel = \"mine\"\nbase_url = \"https://mine.example/v1\"\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        let (text, _, managed, ownership) = written(&context);
        // The user adds a table sharing Alloto's prefix, endpoint and key
        // value after Alloto wrote. It is still the user's table.
        let edited = format!(
            "{text}\n[model.\"alloto-user-later\"]\nmodel = \"user-later\"\nname = \"User Later\"\nbase_url = \"https://api.alloto.ai/v1\"\napi_key = \"{KEY}\"\n\n[ui]\ntheme = \"dark\"\n"
        );
        let left = String::from_utf8(
            undone(
                edited.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        let doc = parse(&left);
        let later = table_of(&doc, "alloto-user-later");
        assert_eq!(
            later.get("name").and_then(toml_edit::Item::as_str),
            Some("User Later")
        );
        assert_eq!(
            later.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://api.alloto.ai/v1"),
            "matching Alloto's endpoint does not make a user table Alloto's"
        );
        assert_eq!(
            later.get("api_key").and_then(toml_edit::Item::as_str),
            Some(KEY),
            "an unproven table is kept without mutation"
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-deepseek-sample")
                .is_none(),
            "the tables Alloto wrote are still removed"
        );
        assert_eq!(default_model(&doc), Some("grok"));
        assert!(left.contains("[ui]"));
        assert!(left.contains("theme = \"dark\""));
    }

    #[test]
    fn user_chosen_same_prefix_default_table_stays() {
        let before = "[models]\ndefault = \"grok\"\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        let (text, _, managed, ownership) = written(&context);
        let edited = text.replace(
            "default = \"alloto-deepseek-sample\"",
            "default = \"alloto-user\"",
        ) + "\n[model.\"alloto-user\"]\nmodel = \"user\"\nbase_url = \"https://mine.example/v1\"\napi_key = \"USER-OWN-KEY\"\n";
        let left = String::from_utf8(
            undone(
                edited.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        let doc = parse(&left);
        assert_eq!(
            default_model(&doc),
            Some("alloto-user"),
            "a default naming the user's own same-prefix table is not Alloto's"
        );
        assert_eq!(
            table_of(&doc, "alloto-user")
                .get("api_key")
                .and_then(toml_edit::Item::as_str),
            Some("USER-OWN-KEY")
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-gpt-sample")
                .is_none()
        );

        // A default that names one of Alloto's tables after the user deleted
        // that table is invalid once Alloto is gone, so the baseline default
        // comes back, the same invalid-default rule Buddy uses.
        let deleted = text
            .replace(
                "default = \"alloto-deepseek-sample\"",
                "default = \"alloto-gpt-sample\"",
            )
            .replace(
                "[model.\"alloto-gpt-sample\"]\nmodel = \"gpt-sample\"\nname = \"gpt-sample\"\nbase_url = \"https://api.alloto.ai/v1\"\napi_key = \"SYNTHETIC-NOT-A-KEY\"\napi_backend = \"responses\"\ncontext_window = 200000\nmax_completion_tokens = 32000\n",
                "",
            );
        assert!(
            !deleted.contains("[model.\"alloto-gpt-sample\"]"),
            "{deleted}"
        );
        let left = String::from_utf8(
            undone(
                deleted.as_bytes(),
                Some(before.as_bytes()),
                &managed,
                &ownership,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(default_model(&parse(&left)), Some("grok"));
    }

    fn repointed_claude(text: &str) -> String {
        let moved = text.replacen(
            "[model.\"alloto-claude-sample\"]\nmodel = \"claude-sample\"\nname = \"Claude Sample\"\nbase_url = \"https://api.alloto.ai/v1\"",
            "[model.\"alloto-claude-sample\"]\nmodel = \"claude-sample\"\nname = \"Claude Sample\"\nbase_url = \"https://elsewhere.example/v1\"",
            1,
        );
        assert_ne!(moved, text);
        moved
    }

    #[test]
    fn repointed_alloto_table_with_alloto_or_missing_key_is_a_conflict() {
        let (_temp, context) = home(&[]);
        let (text, _, managed, ownership) = written(&context);
        let moved = format!("{}\n[ui]\ntheme = \"dark\"\n", repointed_claude(&text));

        // Repointed to another endpoint while Alloto's exact key is still
        // there: refuse instead of stripping the key and leaving Grok Build
        // to fall back to the signed-in or global xAI credential.
        let issue = restore_with_ownership(moved.as_bytes(), None, &ownership, &managed)
            .expect_err("repointed table with Alloto's key must conflict");
        assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");
        assert!(
            issue.message.contains("alloto-claude-sample"),
            "{}",
            issue.message
        );
        assert!(issue.message.contains("API key"), "{}", issue.message);
        assert!(!issue.message.contains(KEY), "{}", issue.message);

        // Repointed with no api_key at all: keyless at another endpoint is
        // just as unsafe because Grok Build can fall back to the signed-in or
        // global xAI credential there.
        let keyless = moved.replacen(
            &format!("api_key = \"{KEY}\"\napi_backend = \"messages\""),
            "api_backend = \"messages\"",
            1,
        );
        assert_ne!(keyless, moved);
        let issue = restore_with_ownership(keyless.as_bytes(), None, &ownership, &managed)
            .expect_err("repointed keyless table must conflict");
        assert_eq!(issue.code, ErrorCode::Conflict, "{issue:?}");
        assert!(
            issue.message.contains("alloto-claude-sample"),
            "{}",
            issue.message
        );
        assert!(issue.message.contains("no API key"), "{}", issue.message);
        assert!(!issue.message.contains(KEY), "{}", issue.message);

        // A file record gets the same conflict with its path attached.
        let file = FileRecord {
            path: path(&context).display().to_string(),
            private: true,
            managed_format: ManagedFormat::GrokBuild,
            managed: managed.clone(),
            buddy_ownership: Some(ownership),
            ..FileRecord::default()
        };
        let issue = restore_file(moved.as_bytes(), None, &file)
            .expect_err("restore_file must surface the retained-credential conflict");
        assert_eq!(issue.code, ErrorCode::Conflict);
        assert_eq!(issue.path.as_deref(), Some(file.path.as_str()));
    }

    #[test]
    fn trailing_slash_same_authority_and_explicit_user_key_stay_safe() {
        let (_temp, context) = home(&[]);
        let (text, _, managed, ownership) = written(&context);

        // A trailing slash on Alloto's own address is still the same
        // effective authority: keep the user's edit and Alloto's key rather
        // than treating it as repointed or stripping the key.
        let trailing = text.replacen(
            "[model.\"alloto-claude-sample\"]\nmodel = \"claude-sample\"\nname = \"Claude Sample\"\nbase_url = \"https://api.alloto.ai/v1\"",
            "[model.\"alloto-claude-sample\"]\nmodel = \"claude-sample\"\nname = \"Claude Sample\"\nbase_url = \"https://api.alloto.ai/v1/\"",
            1,
        );
        assert_ne!(trailing, text);
        let trailing = format!("{trailing}\n[ui]\ntheme = \"dark\"\n");
        let left =
            String::from_utf8(undone(trailing.as_bytes(), None, &managed, &ownership).unwrap())
                .unwrap();
        let doc = parse(&left);
        let table = table_of(&doc, "alloto-claude-sample");
        assert_eq!(
            table.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://api.alloto.ai/v1/")
        );
        assert_eq!(
            table.get("api_key").and_then(toml_edit::Item::as_str),
            Some(KEY),
            "same-authority trailing slash keeps Alloto's key on the table: {left}"
        );
        assert_eq!(left.matches(KEY).count(), 1, "{left}");
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-deepseek-sample")
                .is_none()
        );

        // Repointed to another endpoint with the user's own separate key:
        // endpoint and key stay exactly as the user set them.
        let own_key = repointed_claude(&text).replacen(
            &format!("base_url = \"https://elsewhere.example/v1\"\napi_key = \"{KEY}\"\napi_backend = \"messages\""),
            "base_url = \"https://elsewhere.example/v1\"\napi_key = \"USER-OWN-KEY\"\napi_backend = \"messages\"",
            1,
        );
        assert_ne!(own_key, repointed_claude(&text));
        let own_key = format!("{own_key}\n[ui]\ntheme = \"dark\"\n");
        let left =
            String::from_utf8(undone(own_key.as_bytes(), None, &managed, &ownership).unwrap())
                .unwrap();
        let doc = parse(&left);
        let table = table_of(&doc, "alloto-claude-sample");
        assert_eq!(
            table.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://elsewhere.example/v1")
        );
        assert_eq!(
            table.get("api_key").and_then(toml_edit::Item::as_str),
            Some("USER-OWN-KEY"),
            "a separate explicit user key is preserved: {left}"
        );
        assert!(!left.contains(KEY), "{left}");

        // Edited but still pointing at Alloto: keep the user's edit and its
        // key, so Grok cannot fall back to a global key on Alloto's endpoint.
        let renamed = text.replacen("name = \"Claude Sample\"", "name = \"My Claude\"", 1)
            + "\n[ui]\ntheme = \"dark\"\n";
        let left =
            String::from_utf8(undone(renamed.as_bytes(), None, &managed, &ownership).unwrap())
                .unwrap();
        let doc = parse(&left);
        let table = table_of(&doc, "alloto-claude-sample");
        assert_eq!(
            table.get("name").and_then(toml_edit::Item::as_str),
            Some("My Claude")
        );
        assert_eq!(
            table.get("api_key").and_then(toml_edit::Item::as_str),
            Some(KEY),
            "the Alloto endpoint must not fall back to a global credential: {left}"
        );
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-deepseek-sample")
                .is_none()
        );
    }

    #[test]
    fn reconfigure_keeps_later_user_tables_and_prunes_only_proven_unchanged_tables() {
        let (_temp, context) = home(&[]);
        let first = plan_for(&context).unwrap();
        let first_write = first.writes.into_iter().next().unwrap();
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(path(&context), &first_write.bytes).unwrap();
        let record = Record {
            client_id: "grok-build".to_owned(),
            files: vec![file_record(&context, &first_write)],
            ..Record::default()
        };
        let first_text = String::from_utf8(first_write.bytes.clone()).unwrap();

        // User adds a later same-prefix table pointing at Alloto with their
        // own key, and repoints the gpt table elsewhere with their own key.
        let edited_gpt = first_text
            .replacen(
                "[model.\"alloto-gpt-sample\"]\nmodel = \"gpt-sample\"\nname = \"gpt-sample\"\nbase_url = \"https://api.alloto.ai/v1\"",
                "[model.\"alloto-gpt-sample\"]\nmodel = \"gpt-sample\"\nname = \"gpt-sample\"\nbase_url = \"https://elsewhere.example/v1\"",
                1,
            )
            .replacen(
                &format!("base_url = \"https://elsewhere.example/v1\"\napi_key = \"{KEY}\"\napi_backend = \"responses\""),
                "base_url = \"https://elsewhere.example/v1\"\napi_key = \"USER-OWN-KEY\"\napi_backend = \"responses\"",
                1,
            );
        assert_ne!(edited_gpt, first_text);
        let edited = format!(
            "{edited_gpt}\n[model.\"alloto-user-later\"]\nmodel = \"user-later\"\nbase_url = \"https://api.alloto.ai/v1\"\napi_key = \"USER-OWN-KEY\"\n"
        );
        std::fs::write(path(&context), &edited).unwrap();

        let next_models = vec![
            Model {
                id: "claude-sample".to_owned(),
                name: Some("Claude New".to_owned()),
            },
            Model {
                id: "new-model".to_owned(),
                name: None,
            },
        ];
        let next = plan_record_with(&context, KEY, &next_models, Some(&record)).unwrap();
        let write = &next.writes[0];
        let text = String::from_utf8(write.bytes.clone()).unwrap();
        let doc = parse(&text);
        assert_eq!(default_model(&doc), Some("alloto-claude-sample"));
        // deepseek left the catalog and was proven unchanged: it goes.
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-deepseek-sample")
                .is_none(),
            "{text}"
        );
        // claude is rewritten from the new catalog, and every planned table
        // carries the actual per-model Alloto key.
        assert_eq!(
            table_of(&doc, "alloto-claude-sample")
                .get("name")
                .and_then(toml_edit::Item::as_str),
            Some("Claude New")
        );
        for key in ["alloto-claude-sample", "alloto-new-model"] {
            assert_eq!(
                table_of(&doc, key)
                    .get("api_key")
                    .and_then(toml_edit::Item::as_str),
                Some(KEY),
                "{key}: {text}"
            );
        }
        // User's later same-prefix table survives untouched, endpoint and key.
        let later = table_of(&doc, "alloto-user-later");
        assert_eq!(
            later.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            later.get("api_key").and_then(toml_edit::Item::as_str),
            Some("USER-OWN-KEY")
        );
        // gpt left the catalog but the user repointed it with their own
        // separate key: the table, endpoint and key all stay untouched.
        let gpt = table_of(&doc, "alloto-gpt-sample");
        assert_eq!(
            gpt.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://elsewhere.example/v1")
        );
        assert_eq!(
            gpt.get("api_key").and_then(toml_edit::Item::as_str),
            Some("USER-OWN-KEY"),
            "{text}"
        );
        let ownership = write.buddy_ownership.as_ref().unwrap();
        assert_eq!(ownership.entries.len(), 2);
        assert!(ownership_lookup(ownership, "alloto-gpt-sample").is_none());
        assert!(ownership_lookup(ownership, "alloto-user-later").is_none());
        assert!(ownership_lookup(ownership, "alloto-claude-sample").is_some());
        assert!(ownership_lookup(ownership, "alloto-new-model").is_some());
    }

    #[test]
    fn catalog_shrink_conflicts_on_repointed_stale_table_with_alloto_or_missing_key() {
        let (_temp, context) = home(&[]);
        let first = plan_for(&context).unwrap();
        let first_write = first.writes.into_iter().next().unwrap();
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(path(&context), &first_write.bytes).unwrap();
        let record = Record {
            client_id: "grok-build".to_owned(),
            files: vec![file_record(&context, &first_write)],
            ..Record::default()
        };
        let first_text = String::from_utf8(first_write.bytes.clone()).unwrap();
        let repointed = first_text.replacen(
            "[model.\"alloto-gpt-sample\"]\nmodel = \"gpt-sample\"\nname = \"gpt-sample\"\nbase_url = \"https://api.alloto.ai/v1\"",
            "[model.\"alloto-gpt-sample\"]\nmodel = \"gpt-sample\"\nname = \"gpt-sample\"\nbase_url = \"https://elsewhere.example/v1\"",
            1,
        );
        assert_ne!(repointed, first_text);
        let keyless = repointed.replacen(
            &format!("api_key = \"{KEY}\"\napi_backend = \"responses\""),
            "api_backend = \"responses\"",
            1,
        );
        assert_ne!(keyless, repointed);
        let next_models = vec![Model {
            id: "claude-sample".to_owned(),
            name: Some("Claude New".to_owned()),
        }];

        for (case, edited) in [("alloto key", repointed), ("missing key", keyless)] {
            std::fs::write(path(&context), &edited).unwrap();
            let issue =
                plan_record_with(&context, KEY, &next_models, Some(&record)).expect_err(case);
            assert_eq!(issue.code, ErrorCode::Conflict, "{case}: {issue:?}");
            assert!(
                issue.message.contains("alloto-gpt-sample"),
                "{case}: {}",
                issue.message
            );
            assert!(!issue.message.contains(KEY), "{case}: {}", issue.message);
            assert_eq!(
                std::fs::read_to_string(path(&context)).unwrap(),
                edited,
                "{case}: conflict leaves the file untouched"
            );
            let file = &record.files[0];
            let issue = restore_file(edited.as_bytes(), None, file).expect_err(case);
            assert_eq!(issue.code, ErrorCode::Conflict, "{case}: {issue:?}");
            assert_eq!(issue.path.as_deref(), Some(file.path.as_str()));
        }
    }

    #[test]
    fn large_catalog_stays_within_managed_field_limit_and_undoes() {
        let before = "[models]\ndefault = \"grok\"\n\n[ui]\ntheme = \"dark\"\n";
        let (_temp, context) = home(&[("config.toml", before)]);
        let models: Vec<Model> = (0..25)
            .map(|index| Model {
                id: format!("sample-model-{index}"),
                name: Some(format!("Sample Model {index}")),
            })
            .collect();
        let plan = plan_record_with(&context, KEY, &models, None).unwrap();
        let write = &plan.writes[0];
        assert!(write.managed.len() <= 8, "{}", write.managed.len());
        assert_eq!(write.buddy_ownership.as_ref().unwrap().entries.len(), 25);
        let text = String::from_utf8(write.bytes.clone()).unwrap();
        let doc = parse(&text);
        assert_eq!(default_model(&doc), Some("alloto-sample-model-0"));
        assert_eq!(
            table_of(&doc, "alloto-sample-model-24")
                .get("api_key")
                .and_then(toml_edit::Item::as_str),
            Some(KEY)
        );
        // Untouched undo is byte-for-byte the original.
        assert_eq!(
            undone_write(&write.bytes, Some(before.as_bytes()), write).unwrap(),
            before.as_bytes()
        );
        // After a later edit, every proved table leaves and the edit stays.
        let edited = format!("{text}\n[features]\ncampaigns = false\n");
        let left = String::from_utf8(
            undone_write(edited.as_bytes(), Some(before.as_bytes()), write).unwrap(),
        )
        .unwrap();
        let doc = parse(&left);
        assert_eq!(default_model(&doc), Some("grok"));
        assert!(!left.contains(KEY), "{left}");
        assert!(left.contains("campaigns = false"));
        assert!(left.contains("theme = \"dark\""));
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .is_none_or(|models| models.iter().all(|(key, _)| !key.starts_with(MODEL_PREFIX))),
            "no Alloto table remains"
        );
    }

    #[test]
    fn missing_or_malformed_ownership_proof_fails_closed_on_changed_files() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let file = file_record(&context, write);
        let after = fsops::hash_bytes(&write.bytes);
        let ownership = write.buddy_ownership.as_ref().unwrap();

        // The store-side ownership validation accepts the real seal and
        // rejects tampering, a missing after hash and missing fields.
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
        let mut extra = write.managed.clone();
        extra.push(managed("unexpected", "value"));
        assert!(!ownership_record_valid(ownership, &extra, Some(after)));

        // validate_file_applied accepts unchanged bytes and refuses any change
        // to a proved table.
        validate_file_applied(&write.bytes, &file).unwrap();
        let text = String::from_utf8(write.bytes.clone()).unwrap();
        let modified = text
            .replacen("name = \"Claude Sample\"", "name = \"Mine\"", 1)
            .into_bytes();
        assert_eq!(
            validate_file_applied(&modified, &file).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );

        // restore_file uses the record's own manifest and restores an edited
        // file; a missing manifest fails closed even for restore/validate.
        let restored = restore_file(&modified, None, &file).unwrap().unwrap();
        let restored = String::from_utf8(restored).unwrap();
        assert!(restored.contains("name = \"Mine\""), "{restored}");
        assert!(
            restored.contains("[model.\"alloto-claude-sample\"]"),
            "{restored}"
        );
        assert!(!restored.contains("alloto-deepseek-sample"), "{restored}");
        assert!(!restored.contains("alloto-gpt-sample"), "{restored}");
        let mut no_proof = file.clone();
        no_proof.buddy_ownership = None;
        assert_eq!(
            restore_file(&modified, None, &no_proof).unwrap_err().code,
            ErrorCode::Conflict
        );
        assert_eq!(
            validate_file_applied(&write.bytes, &no_proof)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        let mut malformed = ownership.clone();
        malformed.version = 2;
        let mut malformed_file = file.clone();
        malformed_file.buddy_ownership = Some(malformed);
        assert_eq!(
            restore_file(&modified, None, &malformed_file)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(
            validate_file_applied(&write.bytes, &malformed_file)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        // Reconfigure on a saved record without ownership proof refuses
        // before planning, even when the config changed since the write.
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(path(&context), &modified).unwrap();
        let record = Record {
            client_id: "grok-build".to_owned(),
            files: vec![no_proof],
            ..Record::default()
        };
        assert_eq!(
            plan_record_with(&context, KEY, &sample_models(), Some(&record))
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        let record = Record {
            client_id: "grok-build".to_owned(),
            files: vec![malformed_file],
            ..Record::default()
        };
        assert_eq!(
            plan_record_with(&context, KEY, &sample_models(), Some(&record))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );

        // A table swapped onto another proof's key does not pass applied
        // validation either.
        let mut wrong = ownership.clone();
        wrong.entries[0].id_hash = proof_key("alloto-not-there");
        wrong
            .entries
            .sort_unstable_by(|left, right| left.id_hash.cmp(&right.id_hash));
        assert_eq!(
            validate_applied(&write.bytes, &wrong).unwrap_err().code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn reconfigure_with_a_baseline_restores_a_preexisting_catalog_named_table() {
        let before = "[models]\ndefault = \"grok\"\n\n[model.\"alloto-deepseek-sample\"]\n# user's own catalog-named table\nmodel = \"deepseek-sample\"\nname = \"My DeepSeek\"\nbase_url = \"https://mine.example/v1\"\napi_key = \"USER-OWN-KEY\"\n\n[model.\"alloto-user\"]\nmodel = \"user\"\nbase_url = \"https://api.alloto.ai/v1\"\napi_key = \"USER-TABLE-KEY\"\n\n[ui]\ntheme = \"dark\"\n";
        let (temp, context) = home(&[("config.toml", before)]);
        let first = plan_record_with(&context, KEY, &sample_models(), None).unwrap();
        let first_write = first.writes.into_iter().next().unwrap();
        let first_text = String::from_utf8(first_write.bytes.clone()).unwrap();
        std::fs::write(path(&context), &first_text).unwrap();
        let backup = temp.path().join("baseline");
        std::fs::write(&backup, before.as_bytes()).unwrap();
        let record = Record {
            client_id: "grok-build".to_owned(),
            files: vec![FileRecord {
                path: path(&context).display().to_string(),
                private: true,
                existed: true,
                backup: Some(backup.display().to_string()),
                before_hash: Some(fsops::hash_bytes(before.as_bytes()).hex()),
                backup_identity: Some(fsops::object_identity(&backup).unwrap().to_json()),
                after_hash: Some(fsops::hash_bytes(&first_write.bytes).hex()),
                managed_format: ManagedFormat::GrokBuild,
                managed: first_write.managed.clone(),
                buddy_ownership: first_write.buddy_ownership.clone(),
                ..FileRecord::default()
            }],
            ..Record::default()
        };

        let next_models = vec![Model {
            id: "gpt-sample".to_owned(),
            name: Some("GPT New".to_owned()),
        }];
        let next = plan_record_with(&context, KEY, &next_models, Some(&record)).unwrap();
        let next_write = &next.writes[0];
        let text = String::from_utf8(next_write.bytes.clone()).unwrap();
        let doc = parse(&text);
        assert_eq!(default_model(&doc), Some("alloto-gpt-sample"));
        // The catalog-named user table that Alloto replaced comes back from
        // the baseline when that model leaves the new catalog.
        let restored = table_of(&doc, "alloto-deepseek-sample");
        assert_eq!(
            restored.get("name").and_then(toml_edit::Item::as_str),
            Some("My DeepSeek")
        );
        assert_eq!(
            restored.get("base_url").and_then(toml_edit::Item::as_str),
            Some("https://mine.example/v1")
        );
        assert_eq!(
            restored.get("api_key").and_then(toml_edit::Item::as_str),
            Some("USER-OWN-KEY")
        );
        // The unowned same-prefix table stays untouched.
        let user = table_of(&doc, "alloto-user");
        assert_eq!(
            user.get("api_key").and_then(toml_edit::Item::as_str),
            Some("USER-TABLE-KEY")
        );
        // claude left the catalog and had no baseline table: it goes.
        assert!(
            doc.get("model")
                .and_then(toml_edit::Item::as_table_like)
                .unwrap()
                .get("alloto-claude-sample")
                .is_none()
        );
        assert_eq!(
            table_of(&doc, "alloto-gpt-sample")
                .get("name")
                .and_then(toml_edit::Item::as_str),
            Some("GPT New")
        );
        let ownership = next_write.buddy_ownership.as_ref().unwrap();
        assert_eq!(ownership.entries.len(), 1);
        assert!(ownership_lookup(ownership, "alloto-gpt-sample").is_some());

        // Untouched undo of the new write returns the clean baseline as it
        // would be computed from the user's current file.
        let clean = restore_file(
            first_text.as_bytes(),
            Some(before.as_bytes()),
            &record.files[0],
        )
        .unwrap()
        .unwrap();
        let new_file = file_record(&context, next_write);
        let undone_next = restore_file(&next_write.bytes, Some(&clean), &new_file)
            .unwrap()
            .unwrap();
        assert_eq!(undone_next, clean);
    }
}
