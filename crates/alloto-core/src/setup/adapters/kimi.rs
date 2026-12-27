//! Kimi Code: provider tables, model alias tables and the default model in
//! `config.toml`.
//!
//! Kimi Code CLI 2.11.0 keeps its runtime settings in `~/.kimi-code/config.toml`
//! (or `$KIMI_CODE_HOME/config.toml`). The file is TOML edited with `toml_edit`,
//! so comments, key order and line ends of everything Alloto does not manage
//! stay in place. The legacy Python `kimi-cli` used `~/.kimi` and is archived;
//! Alloto does not read or write it.
//!
//! Kimi Code has one provider per wire protocol: Chat Completions
//! (`type = "openai"`), Responses (`type = "openai_responses"`) and Anthropic
//! Messages (`type = "anthropic"`). Models are separate `[models."alloto/<id>"]`
//! alias tables that name their `provider`, wire `model`, required
//! `max_context_size` and `display_name`; Claude models also get
//! `max_output_size`, the only protocol Kimi Code reads it for. An alias table
//! is only written when a model needs its provider, and `default_model` names
//! the first model's alias.
//!
//! Kimi Code's Anthropic client is the Anthropic SDK. Its default base URL is
//! `https://api.anthropic.com` without `/v1` (the SDK adds `/v1/messages`), and
//! Kimi Code strips a trailing `/v1` from an Anthropic provider's `base_url`
//! before building the client. Alloto therefore writes the origin
//! `https://api.alloto.ai`, while the two OpenAI protocols keep
//! `https://api.alloto.ai/v1`.
//!
//! Kimi Code rejects a configuration whose `default_model` or model alias
//! references a model or provider that does not exist. Planning and undo both
//! check those references before returning bytes, so the single file changes
//! in one write or not at all.
//!
//! Ownership is proven by receipts, never by the `alloto/` name prefix or a
//! provider's URL. Every alias table Alloto writes has one entry in the
//! record's `BuddyOwnership` manifest: a full digest of the exact alias and a
//! full digest of the complete applied table fields. The table is removed or
//! put back only while both still match exactly, so a later user edit or an
//! added table under the same prefix stays. Each provider table and the
//! default model have independent full-field proofs in the managed fields; the
//! manifest is sealed to the applied file hash. Removing a provider table is
//! refused when a user-owned model alias or `secondary_model` entry still
//! refers to it, because undoing would leave a broken reference.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use toml_edit::{DocumentMut, Item, Table, TableLike, Value, value};

use super::super::fsops::{self, ContentHash};
use super::super::store::{
    BuddyEntry, BuddyOwnership, FileRecord, ManagedField, ManagedFormat, Record, managed_value_hash,
};
use super::super::text::TextStyle;
use super::super::types::Endpoint;
use super::{
    ErrorCode, Issue, Plan, PlannedWrite, ReadContext, TargetContext, Wire,
    decode_text_without_bom, line_from_span, read_text,
};

/// Alloto's provider for Chat Completions and every other model.
const OPENAI_PROVIDER: &str = "alloto";
/// Alloto's provider for GPT models, which use the Responses API.
const RESPONSES_PROVIDER: &str = "alloto-gpt";
/// Alloto's provider for Claude models, which use Anthropic Messages.
const ANTHROPIC_PROVIDER: &str = "alloto-claude";
/// Provider slots in the order their tables are written and listed.
const ALL_PROVIDERS: [&str; 3] = [OPENAI_PROVIDER, RESPONSES_PROVIDER, ANTHROPIC_PROVIDER];
/// Every model alias Alloto writes is in this namespace.
const MODEL_PREFIX: &str = "alloto/";
const CONTEXT_WINDOW: i64 = 200_000;
const MAX_OUTPUT_TOKENS: i64 = 32_000;

/// Version of the Kimi alias ownership manifest.
const OWNERSHIP_VERSION: u8 = 1;
/// Managed-field path holding the seal over the alias ownership manifest.
const FIELD_OWNERSHIP: &str = "models";
/// Managed-field path holding the proof of the applied default model.
const FIELD_DEFAULT: &str = "default_model";
/// Every managed-field path a Kimi Code record may carry.
const RESERVED_KEYS: [&str; 5] = [
    "providers.alloto",
    "providers.alloto-gpt",
    "providers.alloto-claude",
    "default_model",
    "models",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    OpenAi,
    OpenAiResponses,
    Anthropic,
}

impl Protocol {
    fn for_model(id: &str) -> Self {
        if id.starts_with("claude-") {
            Self::Anthropic
        } else if id.starts_with("gpt-") {
            Self::OpenAiResponses
        } else {
            Self::OpenAi
        }
    }

    fn slot(self) -> usize {
        match self {
            Self::OpenAi => 0,
            Self::OpenAiResponses => 1,
            Self::Anthropic => 2,
        }
    }

    fn provider_name(self) -> &'static str {
        ALL_PROVIDERS[self.slot()]
    }

    fn provider_type(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::OpenAiResponses => "openai_responses",
            Self::Anthropic => "anthropic",
        }
    }

    fn base_url(self, wire: &Wire<'_>) -> String {
        match self {
            Self::OpenAi | Self::OpenAiResponses => wire.openai_base(),
            // Anthropic's SDK default has no /v1; Kimi Code also strips it.
            Self::Anthropic => wire.anthropic_base().to_owned(),
        }
    }
}

fn model_alias(id: &str) -> String {
    format!("{MODEL_PREFIX}{id}")
}

fn conflict(path: Option<&Path>, message: impl Into<String>) -> Issue {
    let issue = Issue::new(ErrorCode::Conflict, message);
    match path {
        Some(path) => issue.at_path(path.display().to_string()),
        None => issue,
    }
}

fn recovery_required() -> Issue {
    Issue::code(ErrorCode::RecoveryRequired)
}

/// Kimi Code's data directory, after `KIMI_CODE_HOME` when the path layer has
/// resolved it.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".kimi-code"))
}

/// The one file Alloto changes.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    folder(context).join("config.toml")
}

/// Every file Alloto may change for Kimi Code.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 1] {
    [path(context)]
}

fn read_existing(context: &TargetContext) -> Option<DocumentMut> {
    let text = read_text(&path(context)).ok()?;
    if text.trim().is_empty() {
        return None;
    }
    text.parse::<DocumentMut>().ok()
}

/// The Alloto API base in Kimi Code's file, if an Alloto provider table is
/// there. The OpenAI and Responses providers store `.../v1`; the Anthropic
/// table stores the origin (no `/v1`), which the status check reports as the
/// same canonical `/v1` base. Another provider's address is returned as it is
/// and does not match Alloto's production base.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let document = read_existing(context)?;
    let providers = document.get("providers")?.as_table_like()?;
    let production = Endpoint::production();
    for (slot, name) in ALL_PROVIDERS.iter().enumerate() {
        let base = providers
            .get(name)
            .and_then(Item::as_table_like)
            .and_then(|table| table.get("base_url"))
            .and_then(Item::as_str);
        if let Some(base) = base {
            if slot == Protocol::Anthropic.slot() && base == production.origin() {
                return Some(production.v1());
            }
            return Some(base.to_owned());
        }
    }
    None
}

fn parse_plan_document(text: &str, path: &Path) -> Result<DocumentMut, Issue> {
    if text.trim().is_empty() {
        return Ok(DocumentMut::new());
    }
    text.parse::<DocumentMut>().map_err(|error| {
        conflict(
            Some(path),
            "The existing Kimi Code config.toml is not valid TOML; nothing was changed.",
        )
        .at_line(line_from_span(text, error.span()))
    })
}

fn parse_restore_document(text: &str) -> Result<DocumentMut, Issue> {
    if text.trim().is_empty() {
        return Ok(DocumentMut::new());
    }
    text.parse::<DocumentMut>().map_err(|error| {
        conflict(
            None,
            "The Kimi Code config.toml is no longer valid TOML; nothing was changed.",
        )
        .at_line(line_from_span(text, error.span()))
    })
}

/// Both block and inline TOML tables support entry-level edits.
fn check_layout(document: &DocumentMut, path: Option<&Path>) -> Result<(), Issue> {
    for key in ["providers", "models"] {
        if let Some(item) = document.get(key)
            && item.as_table_like().is_none()
        {
            return Err(conflict(
                path,
                format!(
                    "Kimi Code's {key} setting has an unsupported layout; nothing was changed."
                ),
            ));
        }
    }
    if let Some(item) = document.get("secondary_model")
        && item.as_table_like().is_none()
    {
        return Err(conflict(
            path,
            "Kimi Code's secondary_model setting has an unsupported layout; nothing was changed.",
        ));
    }
    Ok(())
}

/// Refuse a configuration Kimi Code would reject because a reference points
/// at a model or provider that is not there. `None` leaves the error without
/// a path, as undo's restore contract does.
fn check_references(document: &DocumentMut, path: Option<&Path>) -> Result<(), Issue> {
    let providers = document.get("providers").and_then(Item::as_table_like);
    let models = document.get("models").and_then(Item::as_table_like);
    let provider_exists = |name: &str| providers.is_some_and(|table| table.contains_key(name));
    let model_exists = |alias: &str| models.is_some_and(|table| table.contains_key(alias));
    let fail = |message: String| conflict(path, message);

    if let Some(providers) = providers {
        for (name, item) in providers.iter() {
            if item.as_table_like().is_none() {
                return Err(fail(format!(
                    "Kimi Code's provider {name} has an unsupported layout; nothing was changed."
                )));
            }
        }
    }
    if let Some(models) = models {
        for (alias, item) in models.iter() {
            let Some(entry) = item.as_table_like() else {
                return Err(fail(format!(
                    "Kimi Code's model {alias} has an unsupported layout; nothing was changed."
                )));
            };
            let Some(provider) = entry.get("provider").and_then(Item::as_str) else {
                return Err(fail(format!(
                    "Kimi Code's model {alias} does not name a provider; nothing was changed."
                )));
            };
            if !provider_exists(provider) {
                return Err(fail(format!(
                    "Kimi Code's model {alias} references a provider that does not exist; nothing was changed."
                )));
            }
        }
    }
    if let Some(item) = document.get("default_model") {
        let Some(alias) = item.as_str() else {
            return Err(fail(
                "Kimi Code's default_model is not a model alias; nothing was changed.".to_owned(),
            ));
        };
        if !model_exists(alias) {
            return Err(fail(
                "Kimi Code's default_model references a model that does not exist; nothing was changed."
                    .to_owned(),
            ));
        }
    }
    if let Some(item) = document.get("default_provider") {
        let Some(name) = item.as_str() else {
            return Err(fail(
                "Kimi Code's default_provider is not a provider name; nothing was changed."
                    .to_owned(),
            ));
        };
        if !provider_exists(name) {
            return Err(fail(
                "Kimi Code's default_provider references a provider that does not exist; nothing was changed."
                    .to_owned(),
            ));
        }
    }
    if let Some(section) = document.get("secondary_model") {
        let Some(section) = section.as_table_like() else {
            return Err(fail(
                "Kimi Code's secondary_model setting has an unsupported layout; nothing was changed."
                    .to_owned(),
            ));
        };
        if let Some(providers_value) = section.get("providers") {
            let Some(providers_list) = providers_value.as_array() else {
                return Err(fail(
                    "Kimi Code's secondary_model.providers is not a list of provider names; nothing was changed."
                        .to_owned(),
                ));
            };
            for value in providers_list.iter() {
                let Some(name) = value.as_str() else {
                    return Err(fail(
                        "Kimi Code's secondary_model.providers is not a list of provider names; nothing was changed."
                            .to_owned(),
                    ));
                };
                if !provider_exists(name) {
                    return Err(fail(
                        "Kimi Code's secondary_model references a provider that does not exist; nothing was changed."
                            .to_owned(),
                    ));
                }
            }
        }
        if let Some(models_value) = section.get("models") {
            let Some(models_table) = models_value.as_table_like() else {
                return Err(fail(
                    "Kimi Code's secondary_model.models is not a table of model aliases; nothing was changed."
                        .to_owned(),
                ));
            };
            for (alias, _) in models_table.iter() {
                if !model_exists(alias) {
                    return Err(fail(
                        "Kimi Code's secondary_model references a model that does not exist; nothing was changed."
                            .to_owned(),
                    ));
                }
            }
        }
        for key in ["default_model", "model"] {
            if let Some(alias) = section.get(key).and_then(Item::as_str)
                && !model_exists(alias)
            {
                return Err(fail(
                    "Kimi Code's secondary_model references a model that does not exist; nothing was changed."
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Put an entry in a table without losing the comments and layout around an
/// existing key. `Table::insert` formats a fresh key and drops that decor.
fn put_replacing(table: &mut dyn TableLike, key: &str, mut item: Item) {
    if let Some(current) = table.get_mut(key) {
        // An inline parent can contain only values, even when overwriting
        // one of its existing provider or model entries.
        if current.is_inline_table()
            && let Item::Table(table) = item
        {
            item = Item::Value(Value::InlineTable(table.into_inline_table()));
        }
        match (&mut item, &*current) {
            (Item::Value(new_value), Item::Value(old_value)) => {
                *new_value.decor_mut() = old_value.decor().clone();
            }
            (Item::Table(new_table), Item::Table(old_table)) => {
                *new_table.decor_mut() = old_table.decor().clone();
            }
            _ => {}
        }
        *current = item;
    } else {
        table.insert(key, item);
    }
}

fn ensure_container<'a>(
    document: &'a mut DocumentMut,
    key: &str,
    path: &Path,
) -> Result<&'a mut dyn TableLike, Issue> {
    document
        .entry(key)
        .or_insert_with(|| {
            let mut table = Table::new();
            table.set_implicit(true);
            Item::Table(table)
        })
        .as_table_like_mut()
        .ok_or_else(|| {
            conflict(
                Some(path),
                format!(
                    "Kimi Code's {key} setting has an unsupported layout; nothing was changed."
                ),
            )
        })
}

// ---------------------------------------------------------------------------
// Canonical field digests and ownership proofs
// ---------------------------------------------------------------------------

fn push_framed(out: &mut String, tag: &str, text: &str) {
    out.push_str(tag);
    out.push_str(&text.len().to_string());
    out.push(':');
    out.push_str(text);
}

fn canonical_value(out: &mut String, value: &Value) {
    match value {
        Value::String(text) => push_framed(out, "s", text.value()),
        Value::Integer(number) => {
            out.push_str("i:");
            out.push_str(&number.value().to_string());
            out.push(';');
        }
        Value::Float(number) => {
            out.push_str("f:");
            out.push_str(&format!("{:?}", number.value()));
            out.push(';');
        }
        Value::Boolean(flag) => out.push_str(if *flag.value() { "b:1;" } else { "b:0;" }),
        Value::Datetime(datetime) => {
            push_framed(out, "d", &datetime.value().to_string());
        }
        Value::Array(array) => {
            out.push_str("a[");
            for item in array.iter() {
                canonical_value(out, item);
            }
            out.push(']');
        }
        Value::InlineTable(table) => canonical_table(out, table),
    }
}

fn canonical_item(out: &mut String, item: &Item) {
    match item {
        Item::Value(value) => canonical_value(out, value),
        Item::Table(table) => canonical_table(out, table),
        Item::ArrayOfTables(array) => {
            out.push_str("A[");
            for table in array.iter() {
                canonical_table(out, table);
            }
            out.push(']');
        }
        Item::None => out.push_str("n;"),
    }
}

fn canonical_table(out: &mut String, table: &dyn TableLike) {
    let mut entries: Vec<(&str, &Item)> = table.iter().collect();
    entries.sort_by(|left, right| left.0.cmp(right.0));
    out.push_str("t{");
    for (key, item) in entries {
        push_framed(out, "k", key);
        out.push('=');
        canonical_item(out, item);
        out.push(';');
    }
    out.push('}');
}

/// Digest input for every field of one table, deterministic regardless of key
/// order, comments or layout, and complete: an extra or missing field changes
/// the input.
fn canonical_table_string(table: &dyn TableLike) -> String {
    let mut out = String::new();
    canonical_table(&mut out, table);
    out
}

/// The ownership-manifest key for one exact model alias.
fn alias_proof_key(alias: &str) -> String {
    managed_value_hash(&format!("kimi-alias-v1\0{alias}"))
}

/// The ownership-manifest proof of one exact alias table's applied fields.
fn alias_entry_hash(alias: &str, canonical: &str) -> String {
    managed_value_hash(&format!("kimi-model-entry-v1\0{alias}\0{canonical}"))
}

/// The independent managed-field proof of one complete provider table.
fn provider_field_hash(name: &str, canonical: &str) -> String {
    managed_value_hash(&format!("kimi-provider-table-v1\0{name}\0{canonical}"))
}

/// The independent managed-field proof of the applied default model alias.
fn default_field_hash(alias: &str) -> String {
    managed_value_hash(&format!("kimi-default-model-v1\0{alias}"))
}

/// The seal binding the alias manifest to the exact applied file bytes.
fn ownership_seal(ownership: &BuddyOwnership, applied: ContentHash) -> String {
    let manifest = serde_json::to_string(ownership).expect("manifest has only fixed fields");
    managed_value_hash(&format!("kimi-ownership\0{}\0{manifest}", applied.hex()))
}

fn ownership_lookup<'a>(ownership: &'a BuddyOwnership, key: &str) -> Option<&'a BuddyEntry> {
    let index = ownership
        .entries
        .binary_search_by(|entry| entry.id_hash.as_str().cmp(key))
        .ok()?;
    ownership.entries.get(index)
}

fn ownership_wellformed(ownership: &BuddyOwnership) -> bool {
    ownership.version == OWNERSHIP_VERSION
        && ownership.entries.iter().all(|entry| {
            !entry.added_available
                && ContentHash::parse(&entry.id_hash).is_some()
                && ContentHash::parse(&entry.entry_hash).is_some()
                && !entry.id_hash.bytes().any(|b| b.is_ascii_uppercase())
                && !entry.entry_hash.bytes().any(|b| b.is_ascii_uppercase())
        })
        && ownership
            .entries
            .windows(2)
            .all(|pair| pair[0].id_hash < pair[1].id_hash)
}

fn managed_field<'a>(managed: &'a [ManagedField], path: &str) -> Result<&'a ManagedField, Issue> {
    managed
        .iter()
        .find(|field| field.path == path)
        .ok_or_else(recovery_required)
}

fn validate_managed(managed: &[ManagedField]) -> Result<(), Issue> {
    if managed.is_empty() || managed.len() > RESERVED_KEYS.len() {
        return Err(recovery_required());
    }
    let mut seen = BTreeSet::new();
    for field in managed {
        if !RESERVED_KEYS.contains(&field.path.as_str())
            || !seen.insert(field.path.as_str())
            || ContentHash::parse(&field.value_hash).is_none()
        {
            return Err(recovery_required());
        }
    }
    managed_field(managed, FIELD_OWNERSHIP)?;
    managed_field(managed, FIELD_DEFAULT)?;
    if !managed.iter().any(|field| {
        matches!(
            field.path.as_str(),
            "providers.alloto" | "providers.alloto-gpt" | "providers.alloto-claude"
        )
    }) {
        return Err(recovery_required());
    }
    Ok(())
}

fn parse_provider_fields(managed: &[ManagedField]) -> Result<[Option<&ManagedField>; 3], Issue> {
    let mut providers: [Option<&ManagedField>; 3] = [None; 3];
    for field in managed {
        for (slot, name) in ALL_PROVIDERS.iter().enumerate() {
            if field.path == format!("providers.{name}") && providers[slot].replace(field).is_some()
            {
                return Err(recovery_required());
            }
        }
    }
    Ok(providers)
}

/// Store-side validation for a Kimi Code record's ownership container. The
/// seal binds the manifest to the exact bytes this configure wrote, and the
/// managed fields carry the independent provider and default proofs alongside
/// that seal.
pub(in crate::setup) fn ownership_record_valid(
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
    after: Option<ContentHash>,
) -> bool {
    if !ownership_wellformed(ownership) || validate_managed(managed).is_err() {
        return false;
    }
    let Some(after) = after else {
        return false;
    };
    let Ok(seal) = managed_field(managed, FIELD_OWNERSHIP) else {
        return false;
    };
    seal.value_hash == ownership_seal(ownership, after)
}

pub(in crate::setup) fn missing_ownership() -> Issue {
    conflict(
        None,
        "Kimi Code's saved setup does not prove ownership of individual model entries. Restore the unchanged file first; nothing was changed.",
    )
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

fn build_provider_table(protocol: Protocol, wire: &Wire<'_>) -> Table {
    let mut table = Table::new();
    table["type"] = value(protocol.provider_type());
    table["base_url"] = value(protocol.base_url(wire));
    table["api_key"] = value(wire.key.expose());
    table
}

fn build_model_table(model: &crate::setup::Model, protocol: Protocol) -> Table {
    let mut table = Table::new();
    table["provider"] = value(protocol.provider_name());
    table["model"] = value(model.id.as_str());
    table["max_context_size"] = value(CONTEXT_WINDOW);
    table["display_name"] = value(model.name.as_deref().unwrap_or(model.id.as_str()));
    if protocol == Protocol::Anthropic {
        table["max_output_size"] = value(MAX_OUTPUT_TOKENS);
    }
    table
}

fn validated_catalog<'a>(wire: &'a Wire<'_>) -> Result<&'a str, Issue> {
    let primary = wire.primary_model()?;
    let mut seen = BTreeSet::new();
    for model in wire.models {
        if !seen.insert(model.id.as_str()) {
            return Err(conflict(
                None,
                "The Alloto model list has duplicate model IDs; nothing was changed.",
            ));
        }
    }
    Ok(primary)
}

/// Plan one Kimi Code config write over a fresh file.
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
    let primary = validated_catalog(wire)?.to_owned();
    let file = path(context);
    let snapshot = context.snapshot(&file, "").map_err(|issue| {
        if issue.code == ErrorCode::InvalidConfig {
            conflict(
                Some(&file),
                "The existing Kimi Code config.toml is not valid UTF-8; nothing was changed.",
            )
        } else {
            issue
        }
    })?;
    let mut document = parse_plan_document(&snapshot.text, &file)?;
    check_layout(&document, Some(&file))?;

    if let (Some(previous), Some(current)) =
        (existing_file(existing, &file), snapshot.raw.as_deref())
    {
        let ownership = previous
            .buddy_ownership
            .as_ref()
            .ok_or_else(missing_ownership)?;
        if !ownership_record_valid(ownership, &previous.managed, previous.after()) {
            return Err(recovery_required());
        }
        let baseline = super::super::execute::recorded_baseline(previous)?;
        match restore_with_ownership(current, baseline.as_deref(), ownership, &previous.managed)? {
            Some(bytes) => {
                let text = decode_text_without_bom(&bytes).map_err(|_| {
                    conflict(
                        Some(&file),
                        "Kimi Code config.toml could not be decoded before replacing; nothing was changed.",
                    )
                })?;
                document = parse_plan_document(&text, &file)?;
            }
            None => document = DocumentMut::new(),
        }
        check_layout(&document, Some(&file))?;
        check_references(&document, Some(&file))?;
    } else {
        check_references(&document, Some(&file))?;
    }

    let mut used = [false; 3];
    for model in wire.models {
        used[Protocol::for_model(&model.id).slot()] = true;
    }

    let prior_providers = document.get("providers").cloned();
    let mut provider_hashes: [Option<String>; 3] = [None, None, None];
    if used.iter().any(|needed| *needed) {
        let providers = ensure_container(&mut document, "providers", &file)?;
        for protocol in [
            Protocol::OpenAi,
            Protocol::OpenAiResponses,
            Protocol::Anthropic,
        ] {
            if !used[protocol.slot()] {
                continue;
            }
            let table = build_provider_table(protocol, wire);
            let canonical = canonical_table_string(&table);
            provider_hashes[protocol.slot()] =
                Some(provider_field_hash(protocol.provider_name(), &canonical));
            put_replacing(providers, protocol.provider_name(), Item::Table(table));
        }
    }

    let models = ensure_container(&mut document, "models", &file)?;
    let mut entries = Vec::with_capacity(wire.models.len());
    for model in wire.models {
        let protocol = Protocol::for_model(&model.id);
        let alias = model_alias(&model.id);
        let mut table = build_model_table(model, protocol);
        if let Some(old) = models.get(&alias).and_then(Item::as_table_like)
            && old.get("model").and_then(Item::as_str) == Some(model.id.as_str())
            && old.get("provider").and_then(Item::as_str) == Some(protocol.provider_name())
            && prior_providers
                .as_ref()
                .and_then(|ps| ps.get(protocol.provider_name()))
                .and_then(|p| p.get("base_url"))
                .and_then(Item::as_str)
                == Some(protocol.base_url(wire).as_str())
        {
            super::model_settings::carry_toml_limits(
                old,
                &mut table,
                &["max_context_size", "max_output_size"],
            );
        }
        let canonical = canonical_table_string(&table);
        entries.push(BuddyEntry {
            id_hash: alias_proof_key(&alias),
            entry_hash: alias_entry_hash(&alias, &canonical),
            added_available: false,
        });
        put_replacing(models, &alias, Item::Table(table));
    }
    entries.sort_unstable_by(|left, right| left.id_hash.cmp(&right.id_hash));
    if entries
        .windows(2)
        .any(|pair| pair[0].id_hash >= pair[1].id_hash)
    {
        return Err(conflict(
            Some(&file),
            "The Alloto model list produces duplicate model aliases; nothing was changed.",
        ));
    }
    let ownership = BuddyOwnership {
        version: OWNERSHIP_VERSION,
        entries,
    };

    let default_alias = model_alias(&primary);
    put_replacing(
        document.as_table_mut(),
        "default_model",
        value(default_alias.as_str()),
    );

    check_references(&document, Some(&file))?;

    let bytes = snapshot.style.encode(&document.to_string());
    let after = fsops::hash_bytes(&bytes);
    let mut managed = Vec::new();
    for (slot, hash) in provider_hashes.iter().enumerate() {
        if let Some(hash) = hash {
            managed.push(ManagedField {
                path: format!("providers.{}", ALL_PROVIDERS[slot]),
                value_hash: hash.clone(),
            });
        }
    }
    managed.push(ManagedField {
        path: FIELD_DEFAULT.to_owned(),
        value_hash: default_field_hash(&default_alias),
    });
    managed.push(ManagedField {
        path: FIELD_OWNERSHIP.to_owned(),
        value_hash: ownership_seal(&ownership, after),
    });
    validate_applied(&bytes, &ownership, &managed)?;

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
            format: ManagedFormat::KimiCode,
            managed,
            buddy_ownership: Some(ownership),
        }],
        opaque_moves: Vec::new(),
    })
}

/// Parse the bytes Alloto is about to apply and verify every ownership receipt,
/// provider proof, default proof and the seal against them.
fn validate_applied(
    bytes: &[u8],
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
) -> Result<(), Issue> {
    let text = decode_text_without_bom(bytes).map_err(|_| recovery_required())?;
    if text.trim().is_empty() {
        return Err(recovery_required());
    }
    let document = text
        .parse::<DocumentMut>()
        .map_err(|_| recovery_required())?;
    let mut matched = BTreeSet::new();
    if let Some(models) = document.get("models").and_then(Item::as_table_like) {
        for (alias, item) in models.iter() {
            let Some(entry) = item.as_table_like() else {
                continue;
            };
            let key = alias_proof_key(alias);
            let Some(proof) = ownership_lookup(ownership, &key) else {
                continue;
            };
            if alias_entry_hash(alias, &canonical_table_string(entry)) == proof.entry_hash {
                matched.insert(key);
            }
        }
    }
    if matched.len() != ownership.entries.len() {
        return Err(recovery_required());
    }

    let providers = document.get("providers").and_then(Item::as_table_like);
    let mut seal = None;
    for field in managed {
        if field.path == FIELD_DEFAULT {
            let Some(current) = document.get("default_model").and_then(Item::as_str) else {
                return Err(recovery_required());
            };
            if default_field_hash(current) != field.value_hash {
                return Err(recovery_required());
            }
        } else if field.path == FIELD_OWNERSHIP {
            seal = Some(field);
        } else if let Some(name) = field.path.strip_prefix("providers.") {
            let Some(table) = providers
                .and_then(|table| table.get(name))
                .and_then(Item::as_table_like)
            else {
                return Err(recovery_required());
            };
            if provider_field_hash(name, &canonical_table_string(table)) != field.value_hash {
                return Err(recovery_required());
            }
        } else {
            return Err(recovery_required());
        }
    }
    let Some(seal) = seal else {
        return Err(recovery_required());
    };
    if seal.value_hash != ownership_seal(ownership, fsops::hash_bytes(bytes)) {
        return Err(recovery_required());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Restoring
// ---------------------------------------------------------------------------

struct Baseline {
    bytes: Vec<u8>,
    text: String,
    document: DocumentMut,
}

fn parse_baseline(baseline: Option<&[u8]>) -> Result<Option<Baseline>, Issue> {
    let Some(bytes) = baseline else {
        return Ok(None);
    };
    let text = decode_text_without_bom(bytes).map_err(|_| {
        conflict(
            None,
            "The original Kimi Code config.toml is not valid UTF-8; nothing was changed.",
        )
    })?;
    if text.trim().is_empty() {
        return Ok(Some(Baseline {
            bytes: bytes.to_vec(),
            text,
            document: DocumentMut::new(),
        }));
    }
    let document = text.parse::<DocumentMut>().map_err(|error| {
        conflict(
            None,
            "The original Kimi Code config.toml is not valid TOML; nothing was changed.",
        )
        .at_line(line_from_span(&text, error.span()))
    })?;
    Ok(Some(Baseline {
        bytes: bytes.to_vec(),
        text,
        document,
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryState {
    /// The table is still exactly the one Alloto wrote.
    Ours,
    /// The table exists but its complete fields differ (edited, redirected or
    /// replaced); it belongs to the user now.
    User,
    /// The user removed the table.
    Absent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AliasClass {
    /// The alias table exists and still matches its exact receipt.
    OwnedUnchanged,
    /// The alias table exists without a receipt, was edited since, or has an
    /// unsupported layout.
    UserOwned,
    /// No such alias table is in the current document.
    Absent,
}

fn provider_states(document: &DocumentMut, fields: &[Option<&ManagedField>; 3]) -> [EntryState; 3] {
    let providers = document.get("providers").and_then(Item::as_table_like);
    let mut states = [EntryState::Absent; 3];
    for (slot, field) in fields.iter().enumerate() {
        let Some(field) = field else {
            continue;
        };
        let Some(item) = providers.and_then(|table| table.get(ALL_PROVIDERS[slot])) else {
            states[slot] = EntryState::Absent;
            continue;
        };
        states[slot] = match item.as_table_like() {
            Some(table) => {
                if provider_field_hash(ALL_PROVIDERS[slot], &canonical_table_string(table))
                    == field.value_hash
                {
                    EntryState::Ours
                } else {
                    EntryState::User
                }
            }
            None => EntryState::User,
        };
    }
    states
}

fn alias_class(
    models: Option<&dyn TableLike>,
    ownership: &BuddyOwnership,
    alias: &str,
) -> AliasClass {
    let Some(models) = models else {
        return AliasClass::Absent;
    };
    let Some(item) = models.get(alias) else {
        return AliasClass::Absent;
    };
    let Some(proof) = ownership_lookup(ownership, &alias_proof_key(alias)) else {
        return AliasClass::UserOwned;
    };
    match item.as_table_like() {
        Some(entry)
            if alias_entry_hash(alias, &canonical_table_string(entry)) == proof.entry_hash =>
        {
            AliasClass::OwnedUnchanged
        }
        _ => AliasClass::UserOwned,
    }
}

fn put_back(table: &mut dyn TableLike, key: &str, original: Option<&Item>) {
    match original {
        Some(item) => {
            if let Some(current) = table.get_mut(key) {
                // Not remove + insert: that drops the comment above the key.
                *current = item.clone();
            } else {
                table.insert(key, item.clone());
            }
        }
        None => {
            table.remove(key);
        }
    }
}

/// All non-whitespace characters outside TOML strings, including comment
/// text. Two documents with the same skeleton differ at most in layout, so
/// restoring the original bytes changes nothing the user wrote. A comment the
/// user added after Alloto's write changes the skeleton.
fn skeleton(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for character in text.chars() {
        if let Some(delimiter) = quote {
            out.push(character);
            if delimiter == '"' && escaped {
                escaped = false;
            } else if delimiter == '"' && character == '\\' {
                escaped = true;
            } else if character == delimiter {
                quote = None;
            }
            continue;
        }
        match character {
            '"' | '\'' => {
                quote = Some(character);
                out.push(character);
            }
            character if character.is_whitespace() => {}
            character => out.push(character),
        }
    }
    out
}

fn contains_comment(text: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for character in text.chars() {
        if let Some(delimiter) = quote {
            if delimiter == '"' && escaped {
                escaped = false;
            } else if delimiter == '"' && character == '\\' {
                escaped = true;
            } else if character == delimiter {
                quote = None;
            }
            continue;
        }
        match character {
            '"' | '\'' => quote = Some(character),
            '#' => return true,
            _ => {}
        }
    }
    false
}

/// Comment lines from a file Alloto made, so a comment the user added is not
/// lost when toml_edit drops the decor of the last removed entry.
fn comment_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut comment_at = None;
        for (index, character) in line.char_indices() {
            if let Some(delimiter) = quote {
                if delimiter == '"' && escaped {
                    escaped = false;
                } else if delimiter == '"' && character == '\\' {
                    escaped = true;
                } else if character == delimiter {
                    quote = None;
                }
                continue;
            }
            match character {
                '"' | '\'' => quote = Some(character),
                '#' => {
                    comment_at = Some(index);
                    break;
                }
                _ => {}
            }
        }
        if let Some(index) = comment_at {
            lines.push(line[index..].trim_end().to_owned());
        }
    }
    lines
}

/// Take Alloto's providers, model aliases and default model back out of Kimi
/// Code's `config.toml`, keeping every later user edit.
///
/// Every entry is removed or put back only while it still matches the exact
/// receipt Alloto recorded: a provider table must match its independent
/// complete-table digest, an alias table must still match its manifest entry,
/// and the default model belongs to Alloto while it names an alias Alloto
/// still owns (or an unchanged Alloto default whose alias the user deleted).
/// Anything the user edited, replaced, or added — even under the `alloto/`
/// prefix or sharing Alloto's URL — stays untouched.
///
/// After the removals the full document must still have no broken model or
/// provider reference. In particular, a model alias or `secondary_model`
/// entry the user owns that still references one of Alloto's providers is a
/// conflict and returns no bytes. `None` means a file Alloto created has
/// nothing left in it.
pub(in crate::setup) fn restore_with_ownership(
    current: &[u8],
    baseline: Option<&[u8]>,
    ownership: &BuddyOwnership,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    if !ownership_wellformed(ownership) {
        return Err(recovery_required());
    }
    validate_managed(managed)?;
    let baseline = parse_baseline(baseline)?;
    let (style, _) = TextStyle::detect(current);
    let current_text = decode_text_without_bom(current).map_err(|_| {
        conflict(
            None,
            "Kimi Code config.toml is no longer valid UTF-8; nothing was changed.",
        )
    })?;
    if current_text.trim().is_empty() {
        // The user emptied the file after Alloto wrote it; that edit stays.
        return Ok(Some(current.to_vec()));
    }
    let mut document = parse_restore_document(&current_text)?;
    check_layout(&document, None)?;

    let provider_fields = parse_provider_fields(managed)?;
    let states = provider_states(&document, &provider_fields);

    let baseline_models = baseline
        .as_ref()
        .and_then(|baseline| baseline.document.get("models"))
        .and_then(Item::as_table_like);
    let current_models = document.get("models").and_then(Item::as_table_like);

    let mut alias_actions: Vec<(String, Option<Item>)> = Vec::new();
    if let Some(models) = current_models {
        for (alias, item) in models.iter() {
            let Some(proof) = ownership_lookup(ownership, &alias_proof_key(alias)) else {
                continue;
            };
            let Some(entry) = item.as_table_like() else {
                continue;
            };
            if alias_entry_hash(alias, &canonical_table_string(entry)) != proof.entry_hash {
                continue;
            }
            let original = baseline_models
                .and_then(|models| models.get(alias))
                .cloned();
            alias_actions.push((alias.to_owned(), original));
        }
    }

    let default_field = managed_field(managed, FIELD_DEFAULT)?;
    let current_default = document
        .get("default_model")
        .and_then(Item::as_str)
        .map(str::to_owned);
    let default_ours = match current_default.as_deref() {
        Some(alias) => match alias_class(current_models, ownership, alias) {
            AliasClass::OwnedUnchanged => true,
            AliasClass::Absent => default_field_hash(alias) == default_field.value_hash,
            AliasClass::UserOwned => false,
        },
        None => false,
    };

    if let Some(providers_table) = document
        .get_mut("providers")
        .and_then(Item::as_table_like_mut)
    {
        for (slot, state) in states.iter().enumerate() {
            if *state != EntryState::Ours {
                continue;
            }
            let name = ALL_PROVIDERS[slot];
            let original = baseline
                .as_ref()
                .and_then(|baseline| baseline.document.get("providers"))
                .and_then(Item::as_table_like)
                .and_then(|providers| providers.get(name));
            put_back(providers_table, name, original);
        }
    }
    let providers_empty = document
        .get("providers")
        .and_then(Item::as_table_like)
        .is_some_and(|table| table.iter().next().is_none());
    let baseline_had_providers = baseline
        .as_ref()
        .is_some_and(|baseline| baseline.document.get("providers").is_some());
    if providers_empty && !baseline_had_providers {
        document.as_table_mut().remove("providers");
    }

    if !alias_actions.is_empty()
        && let Some(models_table) = document.get_mut("models").and_then(Item::as_table_like_mut)
    {
        for (alias, original) in &alias_actions {
            put_back(models_table, alias, original.as_ref());
        }
    }
    let models_empty = document
        .get("models")
        .and_then(Item::as_table_like)
        .is_some_and(|table| table.iter().next().is_none());
    let baseline_had_models = baseline
        .as_ref()
        .is_some_and(|baseline| baseline.document.get("models").is_some());
    if models_empty && !baseline_had_models {
        document.as_table_mut().remove("models");
    }

    if default_ours {
        let original = baseline
            .as_ref()
            .and_then(|baseline| baseline.document.get("default_model"));
        put_back(document.as_table_mut(), "default_model", original);
    }

    check_references(&document, None)?;
    let mut restored_text = document.to_string();

    // A comment the user added after Alloto's write can be attached to an
    // entry Alloto removes with toml_edit dropping that decor. Keep those
    // comments at the top of the remaining file instead of losing them.
    let restored_comments = comment_lines(&restored_text);
    let baseline_comments = baseline
        .as_ref()
        .map(|baseline| comment_lines(&baseline.text))
        .unwrap_or_default();
    let missing_comments: Vec<String> = comment_lines(&current_text)
        .into_iter()
        .filter(|line| !baseline_comments.contains(line) && !restored_comments.contains(line))
        .collect();
    if !missing_comments.is_empty() {
        restored_text = format!("{}\n{restored_text}", missing_comments.join("\n"));
    }

    if let Some(baseline) = &baseline {
        if skeleton(&restored_text) == skeleton(&baseline.text) {
            return Ok(Some(baseline.bytes.clone()));
        }
        return Ok(Some(style.encode(&restored_text)));
    }

    let has_entries = document.as_table().iter().next().is_some();
    if has_entries || contains_comment(&restored_text) {
        return Ok(Some(style.encode(&restored_text)));
    }
    let comments = comment_lines(&current_text);
    if !comments.is_empty() {
        let body = format!("{}\n", comments.join("\n"));
        return Ok(Some(style.encode(&body)));
    }
    Ok(None)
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
    if !ownership_record_valid(ownership, &file.managed, file.after()) {
        return Err(recovery_required());
    }
    restore_with_ownership(current, baseline, ownership, &file.managed)
}

/// Validate the recorded bytes while unchanged: every owned alias, provider
/// table, default model and the seal must still match exactly.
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
        return Err(recovery_required());
    }
    validate_managed(&file.managed)?;
    validate_applied(bytes, ownership, &file.managed)
}

/// Generic entry point for the shared `restore_managed` table. Kimi Code's
/// entries need the record's ownership manifest, so the executor calls
/// [`restore_file`] for a Kimi Code file; this fallback refuses rather than
/// guess.
#[allow(dead_code)]
pub(super) fn restore(
    _current: &[u8],
    _baseline: Option<&[u8]>,
    _managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    Err(recovery_required())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const RELATIVE: &str = ".kimi-code/config.toml";

    fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
    }

    fn home_at(platform: Platform) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("kimi-code", &home, &temp.path().join("state"), platform);
        (temp, context)
    }

    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "kimi-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        for (relative, text) in files {
            write_file(&context.home.join(relative), text.as_bytes());
        }
        (temp, context)
    }

    fn home_bytes(files: &[(&str, Vec<u8>)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context(
            "kimi-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        for (relative, bytes) in files {
            write_file(&context.home.join(relative), bytes);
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
        plan_with_models_record(context, key, models, None)
    }

    fn plan_with_models_record(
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

    fn plan_for(context: &TargetContext) -> Result<Plan, Issue> {
        plan_with(context, KEY, &sample_models())
    }

    struct Written {
        text: String,
        write: PlannedWrite,
    }

    /// What a write leaves in its only file, with its managed fields and
    /// ownership manifest.
    fn written_at(context: &TargetContext) -> Written {
        let plan = plan_for(context).unwrap();
        let mut writes = plan.writes;
        assert_eq!(writes.len(), 1, "expected one write");
        let write = writes.pop().unwrap();
        assert!(write.private, "config.toml holds the API key");
        assert_eq!(write.format, ManagedFormat::KimiCode);
        assert_eq!(write.path, path(context));
        assert!(write.buddy_ownership.is_some());
        let text = String::from_utf8(write.bytes.clone()).unwrap();
        Written { text, write }
    }

    fn write_config(context: &TargetContext) -> Written {
        let result = written_at(context);
        assert_eq!(path(context), context.home.join(RELATIVE));
        result
    }

    fn undo_result(
        current: &[u8],
        before: Option<&[u8]>,
        write: &PlannedWrite,
    ) -> Result<Option<Vec<u8>>, Issue> {
        restore_with_ownership(
            current,
            before,
            write.buddy_ownership.as_ref().unwrap(),
            &write.managed,
        )
    }

    fn undone(current: &[u8], before: Option<&[u8]>, write: &PlannedWrite) -> Option<Vec<u8>> {
        undo_result(current, before, write).unwrap()
    }

    fn undone_text(current: &str, before: Option<&str>, write: &PlannedWrite) -> Option<String> {
        undone(current.as_bytes(), before.map(str::as_bytes), write)
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    fn parse(text: &str) -> DocumentMut {
        text.parse::<DocumentMut>().unwrap()
    }

    fn table<'a>(document: &'a DocumentMut, path: &[&str]) -> &'a dyn TableLike {
        let mut item: &Item = document.as_item();
        for key in path {
            item = item
                .as_table_like()
                .and_then(|table| table.get(key))
                .unwrap_or_else(|| panic!("missing {path:?}"));
        }
        item.as_table_like()
            .unwrap_or_else(|| panic!("not a table {path:?}"))
    }

    fn string_at<'a>(document: &'a DocumentMut, path: &[&str]) -> &'a str {
        let (last, parents) = path.split_last().unwrap();
        let mut item = document.as_item();
        for key in parents {
            item = item
                .as_table_like()
                .and_then(|table| table.get(key))
                .unwrap_or_else(|| panic!("missing {path:?}"));
        }
        item.as_table_like()
            .and_then(|table| table.get(last))
            .and_then(Item::as_str)
            .unwrap_or_else(|| panic!("missing string {path:?}"))
    }

    fn file_record_for(write: &PlannedWrite) -> FileRecord {
        FileRecord {
            path: write.path.display().to_string(),
            private: true,
            managed_format: ManagedFormat::KimiCode,
            managed: write.managed.clone(),
            buddy_ownership: write.buddy_ownership.clone(),
            after_hash: Some(fsops::hash_bytes(&write.bytes).hex()),
            ..Default::default()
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
            client_id: "kimi-code".to_owned(),
            operation: "configure".to_owned(),
            status: "applied".to_owned(),
            phase: "applied".to_owned(),
            files: vec![file],
            ..Default::default()
        }
    }

    #[test]
    fn a_new_file_gets_providers_models_and_the_default_model() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(write.private);
        assert_eq!(write.format, ManagedFormat::KimiCode);
        assert_eq!(write.path, context.home.join(RELATIVE));
        assert_eq!(
            write
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                "providers.alloto",
                "providers.alloto-gpt",
                "providers.alloto-claude",
                "default_model",
                "models"
            ]
        );
        assert!(!write.path.exists(), "planning does not write");
        let text = String::from_utf8(write.bytes.clone()).unwrap();
        let document = parse(&text);
        assert_eq!(
            string_at(&document, &["default_model"]),
            "alloto/deepseek-sample"
        );

        assert_eq!(
            string_at(&document, &["providers", "alloto", "type"]),
            "openai"
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto", "base_url"]),
            "https://api.alloto.ai/v1"
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto", "api_key"]),
            KEY
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto-gpt", "type"]),
            "openai_responses"
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto-gpt", "base_url"]),
            "https://api.alloto.ai/v1"
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto-gpt", "api_key"]),
            KEY
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto-claude", "type"]),
            "anthropic"
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto-claude", "base_url"]),
            "https://api.alloto.ai",
            "the Anthropic SDK base URL has no /v1; Kimi Code also strips it"
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto-claude", "api_key"]),
            KEY
        );

        let deepseek = table(&document, &["models", "alloto/deepseek-sample"]);
        assert_eq!(
            deepseek.get("provider").and_then(Item::as_str),
            Some("alloto")
        );
        assert_eq!(
            deepseek.get("model").and_then(Item::as_str),
            Some("deepseek-sample")
        );
        assert_eq!(
            deepseek.get("max_context_size").and_then(Item::as_integer),
            Some(200_000)
        );
        assert_eq!(
            deepseek.get("display_name").and_then(Item::as_str),
            Some("DeepSeek Sample")
        );
        assert!(deepseek.get("max_output_size").is_none());

        let claude = table(&document, &["models", "alloto/claude-sample"]);
        assert_eq!(
            claude.get("provider").and_then(Item::as_str),
            Some("alloto-claude")
        );
        assert_eq!(
            claude.get("model").and_then(Item::as_str),
            Some("claude-sample")
        );
        assert_eq!(
            claude.get("max_context_size").and_then(Item::as_integer),
            Some(200_000)
        );
        assert_eq!(
            claude.get("display_name").and_then(Item::as_str),
            Some("Claude Sample")
        );
        assert_eq!(
            claude.get("max_output_size").and_then(Item::as_integer),
            Some(32_000)
        );

        let gpt = table(&document, &["models", "alloto/gpt-sample"]);
        assert_eq!(
            gpt.get("provider").and_then(Item::as_str),
            Some("alloto-gpt")
        );
        assert_eq!(gpt.get("model").and_then(Item::as_str), Some("gpt-sample"));
        assert_eq!(
            gpt.get("max_context_size").and_then(Item::as_integer),
            Some(200_000)
        );
        assert_eq!(
            gpt.get("display_name").and_then(Item::as_str),
            Some("gpt-sample")
        );
        assert!(gpt.get("max_output_size").is_none());
        assert!(text.contains("[providers.alloto]"));
        assert!(text.contains("[providers.alloto-gpt]"));
        assert!(text.contains("[providers.alloto-claude]"));
        assert!(text.contains("[models.\"alloto/deepseek-sample\"]"));
        assert!(text.contains("[models.\"alloto/claude-sample\"]"));
        assert!(text.contains("[models.\"alloto/gpt-sample\"]"));
    }

    #[test]
    fn only_providers_with_models_are_written() {
        for (id, provider, provider_type, base_url) in [
            (
                "deepseek-sample",
                "alloto",
                "openai",
                "https://api.alloto.ai/v1",
            ),
            (
                "gpt-sample",
                "alloto-gpt",
                "openai_responses",
                "https://api.alloto.ai/v1",
            ),
            (
                "claude-sample",
                "alloto-claude",
                "anthropic",
                "https://api.alloto.ai",
            ),
        ] {
            let (_temp, context) = home(&[]);
            let models = [Model {
                id: id.to_owned(),
                name: None,
            }];
            let plan = plan_with(&context, KEY, &models).unwrap();
            let [write] = plan.writes.as_slice() else {
                panic!("{plan:?}");
            };
            assert_eq!(
                write
                    .managed
                    .iter()
                    .map(|field| field.path.as_str())
                    .collect::<Vec<_>>(),
                [
                    format!("providers.{provider}").as_str(),
                    "default_model",
                    "models"
                ],
                "{id}"
            );
            assert_eq!(
                write.buddy_ownership.as_ref().unwrap().entries.len(),
                1,
                "{id}"
            );
            let text = String::from_utf8(write.bytes.clone()).unwrap();
            let document = parse(&text);
            let providers = document.get("providers").unwrap().as_table_like().unwrap();
            let names: Vec<&str> = providers.iter().map(|(name, _)| name).collect();
            assert_eq!(names, [provider], "{id}");
            assert_eq!(
                string_at(&document, &["providers", provider, "type"]),
                provider_type
            );
            assert_eq!(
                string_at(&document, &["providers", provider, "base_url"]),
                base_url
            );
            assert_eq!(
                string_at(&document, &["default_model"]),
                format!("alloto/{id}")
            );
            let alias = format!("alloto/{id}");
            let model = table(&document, &["models", &alias]);
            assert_eq!(model.get("provider").and_then(Item::as_str), Some(provider));
            assert_eq!(model.get("model").and_then(Item::as_str), Some(id));
            assert_eq!(model.get("display_name").and_then(Item::as_str), Some(id));
        }
    }

    #[test]
    fn comments_other_providers_and_other_models_survive_an_exact_round_trip() {
        let before = "# Synthetic Kimi Code sample only.\n\
# Keep this comment and the other provider.\n\
default_model = \"other/one\"\n\
theme = \"dark\"\n\
\n\
[providers.other]\n\
type = \"openai\"\n\
base_url = \"https://other.example.invalid/v1\"\n\
api_key = \"SYNTHETIC-OTHER-KEY\"\n\
\n\
[models.\"other/one\"]\n\
provider = \"other\"\n\
model = \"one\"\n\
max_context_size = 64000\n\
display_name = \"Other One\"\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        let text = &written.text;
        assert!(text.starts_with("# Synthetic Kimi Code sample only.\n"));
        assert!(text.contains("# Keep this comment and the other provider."));
        assert!(text.contains("theme = \"dark\""));
        assert!(text.contains("[providers.other]"));
        assert!(text.contains("https://other.example.invalid/v1"));
        assert!(text.contains("[models.\"other/one\"]"));
        assert!(text.contains("display_name = \"Other One\""));
        let document = parse(text);
        assert_eq!(
            string_at(&document, &["default_model"]),
            "alloto/deepseek-sample"
        );
        assert_eq!(
            string_at(&document, &["providers", "other", "base_url"]),
            "https://other.example.invalid/v1"
        );
        assert_eq!(
            table(&document, &["models", "other/one"])
                .get("max_context_size")
                .and_then(Item::as_integer),
            Some(64_000)
        );
        assert_eq!(
            undone(
                &written.write.bytes,
                Some(before.as_bytes()),
                &written.write
            ),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn a_pre_existing_alloto_entry_comes_back_word_for_word() {
        let before = "\u{feff}# mine\r\ndefault_model = \"alloto/old\" # keep\r\n\r\n[providers.alloto]\r\ntype = \"openai\"\r\nbase_url = \"https://mine.example/v1\"\r\napi_key = \"SYNTHETIC-OLD\"\r\n\r\n[models.\"alloto/old\"]\r\nprovider = \"alloto\"\r\nmodel = \"old\"\r\nmax_context_size = 8000\r\ndisplay_name = \"Old\"\r\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        let text = &written.text;
        assert!(written.write.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        assert!(
            !text.replace("\r\n", "").contains('\n'),
            "line ends stay CRLF"
        );
        assert!(text.contains("https://api.alloto.ai/v1"));
        assert!(text.contains("https://api.alloto.ai\"\r\n"));
        assert!(text.contains(KEY));
        assert_eq!(
            string_at(&parse(text), &["default_model"]),
            "alloto/deepseek-sample"
        );
        assert_eq!(
            undone(
                &written.write.bytes,
                Some(before.as_bytes()),
                &written.write
            ),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn a_pre_existing_alias_with_the_same_name_comes_back_word_for_word() {
        let before = "# mine\ndefault_model = \"alloto/deepseek-sample\"\n\n[providers.mine]\ntype = \"openai\"\nbase_url = \"https://mine.example.invalid/v1\"\napi_key = \"SYNTHETIC-MINE\"\n\n[models.\"alloto/deepseek-sample\"]\n# user owned table\nprovider = \"mine\"\nmodel = \"mine\"\nmax_context_size = 1000\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        assert!(written.text.contains("model = \"deepseek-sample\""));
        let left = undone(
            &written.write.bytes,
            Some(before.as_bytes()),
            &written.write,
        );
        assert_eq!(left, Some(before.as_bytes().to_vec()));
    }

    #[test]
    fn an_empty_file_is_filled_and_restored_to_its_exact_bytes() {
        let (_temp, context) = home(&[(RELATIVE, "")]);
        let written = write_config(&context);
        assert!(written.text.contains("[providers.alloto]"));
        assert_eq!(
            undone(&written.write.bytes, Some(b""), &written.write),
            Some(Vec::new())
        );
    }

    #[test]
    fn bom_and_crlf_survive_a_write_and_an_undo() {
        let body = "default_model = \"other/one\"\r\n\r\n[providers.other]\r\ntype = \"openai\"\r\nbase_url = \"https://other.example.invalid/v1\"\r\napi_key = \"SYNTHETIC-OTHER-KEY\"\r\n\r\n[models.\"other/one\"]\r\nprovider = \"other\"\r\nmodel = \"one\"\r\nmax_context_size = 64000\r\n";
        let mut before = vec![0xef, 0xbb, 0xbf];
        before.extend_from_slice(body.as_bytes());
        let (_temp, context) = home_bytes(&[(RELATIVE, before.clone())]);
        let written = write_config(&context);
        assert!(written.write.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        assert!(
            !written.text.replace("\r\n", "").contains('\n'),
            "line ends stay CRLF"
        );
        assert_eq!(
            undone(&written.write.bytes, Some(&before), &written.write),
            Some(before)
        );
    }

    #[test]
    fn a_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        assert_eq!(undone(&written.write.bytes, None, &written.write), None);

        let with_setting = written.text.replacen(
            "\n\n[providers.alloto]",
            "\ntheme = \"dark\"\n\n[providers.alloto]",
            1,
        );
        let left = undone_text(&with_setting, None, &written.write).unwrap();
        let document = parse(&left);
        assert_eq!(string_at(&document, &["theme"]), "dark");
        assert!(document.get("providers").is_none());
        assert!(document.get("models").is_none());
        assert!(document.get("default_model").is_none());
        assert!(!left.contains(KEY));

        let with_comment = format!("# my note\n{}", written.text);
        let left = undone_text(&with_comment, None, &written.write).unwrap();
        assert!(left.contains("# my note"), "{left}");
        assert!(!left.contains(KEY));
    }

    #[test]
    fn undo_restores_the_original_default_and_keeps_a_later_choice() {
        let before = "default_model = \"other/one\"\n\n[providers.other]\ntype = \"openai\"\nbase_url = \"https://other.example.invalid/v1\"\napi_key = \"SYNTHETIC-OTHER-KEY\"\n\n[models.\"other/one\"]\nprovider = \"other\"\nmodel = \"one\"\nmax_context_size = 64000\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        let text = written.text.clone();

        // Another provider's default is the user's later choice; Alloto's
        // tables and aliases still go.
        let changed = text.replace(
            "default_model = \"alloto/deepseek-sample\"",
            "default_model = \"other/one\"",
        );
        let left = undone_text(&changed, Some(before), &written.write).unwrap();
        assert_eq!(left, before);

        // Another Alloto model is still part of Alloto's connection, so the
        // baseline default comes back.
        let another = text.replace(
            "default_model = \"alloto/deepseek-sample\"",
            "default_model = \"alloto/gpt-sample\"",
        );
        assert_eq!(
            undone_text(&another, Some(before), &written.write).unwrap(),
            before
        );

        // A changed provider table is the user's own now; it stays. The
        // untouched aliases and default Alloto wrote still go, including the
        // alias that used to point at that provider.
        let redirected = text.replace(
            "base_url = \"https://api.alloto.ai/v1\"\napi_key = \"SYNTHETIC-NOT-A-KEY\"\n\n[providers.alloto-gpt]",
            "base_url = \"https://elsewhere.example/v1\"\napi_key = \"SYNTHETIC-NOT-A-KEY\"\n\n[providers.alloto-gpt]",
        );
        assert!(redirected.contains("elsewhere.example"));
        let left = undone_text(&redirected, Some(before), &written.write).unwrap();
        let document = parse(&left);
        assert_eq!(
            string_at(&document, &["providers", "alloto", "base_url"]),
            "https://elsewhere.example/v1"
        );
        assert_eq!(string_at(&document, &["default_model"]), "other/one");
        assert!(
            document
                .get("providers")
                .unwrap()
                .get("alloto-gpt")
                .is_none()
        );
        assert!(
            document
                .get("providers")
                .unwrap()
                .get("alloto-claude")
                .is_none()
        );
        assert!(
            document
                .get("models")
                .and_then(Item::as_table_like)
                .and_then(|models| models.get("alloto/deepseek-sample"))
                .is_none(),
            "untouched Alloto alias is removed"
        );
        assert!(document.get("models").unwrap().get("other/one").is_some());
    }

    #[test]
    fn undo_refuses_when_a_user_entry_still_references_a_removed_provider() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let text = written.text.clone();

        for (label, addition) in [
            (
                "user model on alloto-gpt",
                "\n[models.\"later/two\"]\nprovider = \"alloto-gpt\"\nmodel = \"two\"\nmax_context_size = 64000\n",
            ),
            (
                "user model on alloto",
                "\n[models.\"later/two\"]\nprovider = \"alloto\"\nmodel = \"two\"\nmax_context_size = 64000\n",
            ),
            (
                "user same-prefix model on alloto",
                "\n[models.\"alloto/user-added\"]\nprovider = \"alloto\"\nmodel = \"two\"\nmax_context_size = 64000\n",
            ),
            (
                "user same-prefix model on alloto-gpt",
                "\n[models.\"alloto/user-added\"]\nprovider = \"alloto-gpt\"\nmodel = \"two\"\nmax_context_size = 64000\n",
            ),
            (
                "secondary providers",
                "\n[secondary_model]\nproviders = [\"alloto-claude\"]\n",
            ),
            (
                "secondary models",
                "\n[secondary_model.models]\n\"alloto/deepseek-sample\" = \"Fast\"\n",
            ),
        ] {
            let user_model = format!("{text}{addition}");
            let error = undo_result(user_model.as_bytes(), None, &written.write).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{label}");
        }

        // The unchanged file still undoes cleanly.
        assert_eq!(undone(&written.write.bytes, None, &written.write), None);
    }

    #[test]
    fn undo_keeps_a_user_model_under_the_alloto_prefix_for_another_provider() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let with_other = format!(
            "{}\n[providers.mine]\ntype = \"openai\"\nbase_url = \"https://mine.example/v1\"\napi_key = \"SYNTHETIC-MINE\"\n\n[models.\"alloto/mine\"]\nprovider = \"mine\"\nmodel = \"mine\"\nmax_context_size = 64000\n",
            written.text
        );
        let left = undone_text(&with_other, None, &written.write).unwrap();
        let document = parse(&left);
        assert!(
            table(&document, &["providers", "mine"])
                .get("base_url")
                .is_some()
        );
        assert_eq!(
            string_at(&document, &["models", "alloto/mine", "provider"]),
            "mine"
        );
        assert!(document.get("providers").unwrap().get("alloto").is_none());
    }

    #[test]
    fn undo_refuses_when_restoring_the_old_default_would_dangle() {
        let before = "default_model = \"other/one\"\n\n[providers.other]\ntype = \"openai\"\nbase_url = \"https://other.example.invalid/v1\"\napi_key = \"SYNTHETIC-OTHER-KEY\"\n\n[models.\"other/one\"]\nprovider = \"other\"\nmodel = \"one\"\nmax_context_size = 64000\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        let without_other_model = written
            .text
            .split("[models.\"other/one\"]")
            .next()
            .unwrap()
            .to_owned();
        let error = undo_result(
            without_other_model.as_bytes(),
            Some(before.as_bytes()),
            &written.write,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
    }

    #[test]
    fn plan_refuses_unreadable_broken_or_unexpected_configurations() {
        for (text, code) in [
            ("[providers.other\n", ErrorCode::Conflict),
            ("default_model = \"missing/model\"\n", ErrorCode::Conflict),
            (
                "[models.orphan]\nprovider = \"missing\"\nmodel = \"x\"\nmax_context_size = 1000\n",
                ErrorCode::Conflict,
            ),
            (
                "[models.orphan]\nmodel = \"x\"\nmax_context_size = 1000\n",
                ErrorCode::Conflict,
            ),
            ("providers = []\n", ErrorCode::Conflict),
            ("models = \"none\"\n", ErrorCode::Conflict),
            ("providers = { other = 1 }\n", ErrorCode::Conflict),
            (
                "[secondary_model]\nproviders = [\"missing\"]\n",
                ErrorCode::Conflict,
            ),
            (
                "[providers.other]\ntype = \"openai\"\nbase_url = \"https://other.example.invalid/v1\"\n\n[secondary_model]\nproviders = \"other\"\n",
                ErrorCode::Conflict,
            ),
        ] {
            let (_temp, context) = home(&[(RELATIVE, text)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, code, "{text}");
            assert!(
                error.message.to_lowercase().contains("nothing was changed"),
                "{text}: {}",
                error.message
            );
            assert_eq!(
                std::fs::read_to_string(context.home.join(RELATIVE)).unwrap(),
                text,
                "nothing was changed for {text}"
            );
        }
    }

    #[test]
    fn a_valid_secondary_model_entry_is_kept_and_does_not_block_setup() {
        let before = "[providers.other]\ntype = \"openai\"\nbase_url = \"https://other.example.invalid/v1\"\napi_key = \"SYNTHETIC-OTHER-KEY\"\n\n[models.\"other/one\"]\nprovider = \"other\"\nmodel = \"one\"\nmax_context_size = 64000\n\n[secondary_model]\nproviders = [\"other\"]\n\n[secondary_model.models]\n\"other/one\" = \"Fast\"\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        assert!(written.text.contains("[secondary_model]"));
        assert!(written.text.contains("providers = [\"other\"]"));
        assert_eq!(
            undone(
                &written.write.bytes,
                Some(before.as_bytes()),
                &written.write
            ),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn custom_directory_and_windows_paths_are_followed() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let mut context = test_context(
            "kimi-code",
            &home,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        assert_eq!(path(&context), home.join(RELATIVE));
        let custom = temp.path().join("custom-kimi-home");
        let key: &'static str = Box::leak("kimi-code".to_owned().into_boxed_str());
        context.dirs.insert(key, custom.clone());
        assert_eq!(folder(&context), custom);
        assert_eq!(path(&context), custom.join("config.toml"));
        assert_eq!(paths(&context), [custom.join("config.toml")]);
        let _ = written_at(&context);
        assert!(!home.join(RELATIVE).exists());

        let temp = test_tempdir();
        let home = temp.path().join("Users").join("someone");
        let context = test_context(
            "kimi-code",
            &home,
            &temp.path().join("state"),
            Platform::Windows,
        );
        assert_eq!(path(&context), home.join(".kimi-code").join("config.toml"));
        assert_eq!(
            paths(&context),
            [home.join(".kimi-code").join("config.toml")]
        );
    }

    #[test]
    fn address_reads_our_provider_tables_in_the_canonical_v1_form() {
        let production = Endpoint::production();
        let (_temp, context) = home(&[]);
        assert_eq!(address(&context), None);

        let written = write_config(&context);
        write_file(&path(&context), written.text.as_bytes());
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );

        // Claude-only setup stores the origin; the status check reports the
        // canonical /v1 base so a production-base comparison works.
        let (_temp, context) = home(&[]);
        let models = [Model {
            id: "claude-sample".to_owned(),
            name: None,
        }];
        let plan = plan_with(&context, KEY, &models).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(
            String::from_utf8(write.bytes.clone())
                .unwrap()
                .contains("base_url = \"https://api.alloto.ai\"")
        );
        write_file(&path(&context), &write.bytes);
        assert_eq!(address(&context).as_deref(), Some(production.v1().as_str()));

        // Another provider's address is not Alloto's.
        let other = written
            .text
            .replace("https://api.alloto.ai", "https://elsewhere.example");
        write_file(&path(&context), other.as_bytes());
        assert_ne!(address(&context).as_deref(), Some(production.v1().as_str()));
    }

    #[test]
    fn no_models_is_reported_without_writing() {
        let (_temp, context) = home(&[]);
        let error = plan_with(&context, KEY, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::NoModels);
        assert!(!path(&context).exists());
    }

    #[test]
    fn model_ids_with_dots_and_other_characters_are_quoted_as_table_keys() {
        let (_temp, context) = home(&[]);
        let models = [Model {
            id: "gpt-4.1".to_owned(),
            name: Some("GPT 4.1".to_owned()),
        }];
        let plan = plan_with(&context, KEY, &models).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        let text = String::from_utf8(write.bytes.clone()).unwrap();
        assert!(text.contains("[models.\"alloto/gpt-4.1\"]"), "{text}");
        let document = parse(&text);
        assert_eq!(string_at(&document, &["default_model"]), "alloto/gpt-4.1");
        assert_eq!(
            string_at(&document, &["models", "alloto/gpt-4.1", "display_name"]),
            "GPT 4.1"
        );
        assert_eq!(undone(&write.bytes, None, write), None);
    }

    #[test]
    fn undo_keeps_a_comment_added_after_the_write() {
        let before = "default_model = \"other/one\"\n\n[providers.other]\ntype = \"openai\"\nbase_url = \"https://other.example.invalid/v1\"\napi_key = \"SYNTHETIC-OTHER-KEY\"\n\n[models.\"other/one\"]\nprovider = \"other\"\nmodel = \"one\"\nmax_context_size = 64000\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        let with_comment = format!("# added later\n{}", written.text);
        let left = undone_text(&with_comment, Some(before), &written.write).unwrap();
        assert!(left.contains("# added later"), "{left}");
        assert!(left.contains("[providers.other]"));
        assert!(!left.contains("[providers.alloto]"));
        assert!(!left.contains(KEY));

        // A comment and a setting the user adds to a file Alloto made both
        // survive when Alloto's entries go.
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let edited = format!(
            "# my note\n{}",
            written.text.replacen(
                "\n\n[providers.alloto]",
                "\ntheme = \"dark\"\n\n[providers.alloto]",
                1,
            )
        );
        let left = undone_text(&edited, None, &written.write).unwrap();
        assert!(left.contains("# my note"), "{left}");
        assert!(left.contains("theme = \"dark\""), "{left}");
        assert!(!left.contains("alloto"), "{left}");
    }

    #[test]
    fn undo_leaves_a_default_switched_to_the_users_own_edited_model() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        // The user repoints our alias at their own provider and keeps it the
        // default; undo removes our providers and other aliases, not it.
        let edited = written
            .text
            .replacen(
                "[providers.alloto]",
                "[providers.mine]\ntype = \"openai\"\nbase_url = \"https://mine.example/v1\"\napi_key = \"SYNTHETIC-MINE\"\n\n[providers.alloto]",
                1,
            )
            .replacen(
                "provider = \"alloto\"\nmodel = \"deepseek-sample\"",
                "provider = \"mine\"\nmodel = \"deepseek-sample\"",
                1,
            );
        let left = undone_text(&edited, None, &written.write).unwrap();
        let document = parse(&left);
        assert_eq!(
            string_at(&document, &["default_model"]),
            "alloto/deepseek-sample"
        );
        assert_eq!(
            string_at(&document, &["models", "alloto/deepseek-sample", "provider"]),
            "mine"
        );
        assert!(document.get("providers").unwrap().get("alloto").is_none());
        assert!(
            document
                .get("providers")
                .unwrap()
                .get("alloto-gpt")
                .is_none()
        );
        assert!(
            document
                .get("providers")
                .unwrap()
                .get("alloto-claude")
                .is_none()
        );
    }

    #[test]
    fn later_edits_and_same_prefix_additions_are_never_removed() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let text = written.text.clone();

        // Editing any field of an owned alias (here just its display name)
        // makes it the user's table. Its provider Alloto still owns would be
        // removed, so undo refuses with zero writes instead of dangling.
        for (from, to) in [
            (
                "display_name = \"DeepSeek Sample\"",
                "display_name = \"Mine\"",
            ),
            ("max_context_size = 200000", "max_context_size = 100000"),
            (
                "display_name = \"DeepSeek Sample\"",
                "display_name = \"Mine\"\nextra = \"kept\"",
            ),
        ] {
            let edited = text.replacen(from, to, 1);
            let error = undo_result(edited.as_bytes(), None, &written.write).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{edited}");
        }

        // Adding a field to an owned alias while pointing it at the user's own
        // provider keeps it and the default that names it.
        let owned_provider_edited = text.replacen(
            "base_url = \"https://api.alloto.ai/v1\"",
            "base_url = \"https://mine.example/v1\"",
            1,
        );
        let left = undone_text(&owned_provider_edited, None, &written.write).unwrap();
        let document = parse(&left);
        assert_eq!(
            string_at(&document, &["providers", "alloto", "base_url"]),
            "https://mine.example/v1"
        );
        assert!(
            document
                .get("models")
                .and_then(Item::as_table_like)
                .and_then(|models| models.get("alloto/deepseek-sample"))
                .is_none()
        );
        assert!(
            document
                .get("providers")
                .unwrap()
                .get("alloto-gpt")
                .is_none()
        );
        assert!(
            document
                .get("providers")
                .unwrap()
                .get("alloto-claude")
                .is_none()
        );

        // A URL that still matches Alloto does not prove ownership: editing
        // the key, the type or adding a field to a provider table keeps that
        // table exactly as the user left it.
        let key_edited = text.replacen(KEY, "SYNTHETIC-OTHER-KEY", 1);
        // A user reference into that edited provider table stays too.
        let with_user_ref = format!(
            "{key_edited}\n[models.\"alloto/user-ref\"]\nprovider = \"alloto\"\nmodel = \"mine\"\nmax_context_size = 64000\n"
        );
        let left = undone_text(&with_user_ref, None, &written.write).unwrap();
        let document = parse(&left);
        assert_eq!(
            string_at(&document, &["providers", "alloto", "api_key"]),
            "SYNTHETIC-OTHER-KEY"
        );
        assert_eq!(
            string_at(&document, &["models", "alloto/user-ref", "provider"]),
            "alloto"
        );
        assert!(
            document
                .get("models")
                .unwrap()
                .get("alloto/deepseek-sample")
                .is_none()
        );
        assert!(document.get("default_model").is_none());
        for edited in [
            key_edited,
            text.replacen("type = \"openai\"", "type = \"anthropic\"", 1),
            text.replacen(
                "api_key = \"SYNTHETIC-NOT-A-KEY\"",
                "api_key = \"SYNTHETIC-NOT-A-KEY\"\ntimeout = 30",
                1,
            ),
        ] {
            let left = undone_text(&edited, None, &written.write).unwrap();
            let document = parse(&left);
            assert_eq!(
                string_at(&document, &["providers", "alloto", "base_url"]),
                "https://api.alloto.ai/v1"
            );
            assert!(document.get("models").is_none(), "{left}");
            assert!(document.get("default_model").is_none(), "{left}");
            assert!(
                document
                    .get("providers")
                    .unwrap()
                    .get("alloto-gpt")
                    .is_none()
            );
            assert!(
                document
                    .get("providers")
                    .unwrap()
                    .get("alloto-claude")
                    .is_none()
            );
        }

        // A user-owned table under the same prefix and another provider stays.
        let with_own = format!(
            "{text}\n[providers.mine]\ntype = \"openai\"\nbase_url = \"https://mine.example/v1\"\napi_key = \"SYNTHETIC-MINE\"\n\n[models.\"alloto/mine\"]\nprovider = \"mine\"\nmodel = \"mine\"\nmax_context_size = 64000\ndisplay_name = \"Mine\"\n"
        );
        let left = undone_text(&with_own, None, &written.write).unwrap();
        let document = parse(&left);
        assert_eq!(
            string_at(&document, &["models", "alloto/mine", "display_name"]),
            "Mine"
        );
        assert!(document.get("providers").unwrap().get("alloto").is_none());
        assert!(
            document
                .get("models")
                .unwrap()
                .get("alloto/deepseek-sample")
                .is_none()
        );
    }

    #[test]
    fn ownership_receipts_are_full_hashes_sorted_unique_and_carry_no_plaintext() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let write = &written.write;
        let ownership = write.buddy_ownership.as_ref().unwrap();
        assert_eq!(ownership.version, 1);
        assert_eq!(ownership.entries.len(), sample_models().len());
        for entry in &ownership.entries {
            assert!(!entry.added_available);
            assert_eq!(
                ContentHash::parse(&entry.id_hash).unwrap().hex(),
                entry.id_hash
            );
            assert_eq!(
                ContentHash::parse(&entry.entry_hash).unwrap().hex(),
                entry.entry_hash
            );
        }
        assert!(
            ownership
                .entries
                .windows(2)
                .all(|pair| pair[0].id_hash < pair[1].id_hash)
        );

        // No plaintext model ids or API keys anywhere in the receipt or the
        // managed fields.
        let manifest = serde_json::to_string(ownership).unwrap();
        assert!(!manifest.contains(KEY));
        for model in sample_models() {
            assert!(!manifest.contains(&model.id), "{manifest}");
            assert!(
                write
                    .managed
                    .iter()
                    .all(|field| !field.path.contains(&model.id)
                        && !field.value_hash.contains(&model.id))
            );
        }
        // Proofs are domain-separated full digests, not the bare URL or alias
        // digests the old URL-only ownership used.
        let provider_proof = write
            .managed
            .iter()
            .find(|field| field.path == "providers.alloto")
            .unwrap();
        assert_ne!(
            provider_proof.value_hash,
            managed_value_hash("https://api.alloto.ai/v1")
        );
        let default_proof = write
            .managed
            .iter()
            .find(|field| field.path == "default_model")
            .unwrap();
        assert_ne!(
            default_proof.value_hash,
            managed_value_hash("alloto/deepseek-sample")
        );
        assert_eq!(
            default_proof.value_hash,
            default_field_hash("alloto/deepseek-sample")
        );
    }

    #[test]
    fn ownership_record_validation_rejects_tampering() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let write = &written.write;
        let ownership = write.buddy_ownership.as_ref().unwrap();
        let after = fsops::hash_bytes(&write.bytes);
        assert!(ownership_record_valid(
            ownership,
            &write.managed,
            Some(after)
        ));
        assert!(!ownership_record_valid(ownership, &write.managed, None));
        assert!(!ownership_record_valid(
            ownership,
            &write.managed,
            Some(fsops::hash_bytes(b"other bytes"))
        ));

        let mut tampered = ownership.clone();
        tampered.entries[0].entry_hash = managed_value_hash("other");
        assert!(!ownership_record_valid(
            &tampered,
            &write.managed,
            Some(after)
        ));

        let mut tampered = ownership.clone();
        tampered.entries[0].id_hash = tampered.entries[0].id_hash.to_uppercase();
        assert!(!ownership_record_valid(
            &tampered,
            &write.managed,
            Some(after)
        ));

        let mut tampered = ownership.clone();
        tampered.entries.reverse();
        assert!(!ownership_record_valid(
            &tampered,
            &write.managed,
            Some(after)
        ));

        let mut tampered = ownership.clone();
        tampered.entries[0].added_available = true;
        assert!(!ownership_record_valid(
            &tampered,
            &write.managed,
            Some(after)
        ));

        let mut tampered = ownership.clone();
        tampered.version = 2;
        assert!(!ownership_record_valid(
            &tampered,
            &write.managed,
            Some(after)
        ));

        let mut wrong = write.managed.clone();
        wrong.retain(|field| field.path != FIELD_DEFAULT);
        assert!(!ownership_record_valid(ownership, &wrong, Some(after)));

        let mut wrong = write.managed.clone();
        wrong.retain(|field| field.path != FIELD_OWNERSHIP);
        assert!(!ownership_record_valid(ownership, &wrong, Some(after)));

        let mut wrong = write.managed.clone();
        for field in &mut wrong {
            if field.path == FIELD_OWNERSHIP {
                field.value_hash = managed_value_hash("tampered");
            }
        }
        assert!(!ownership_record_valid(ownership, &wrong, Some(after)));

        let mut wrong = write.managed.clone();
        wrong.push(ManagedField {
            path: "providers.elsewhere".to_owned(),
            value_hash: managed_value_hash("x"),
        });
        assert!(!ownership_record_valid(ownership, &wrong, Some(after)));

        let mut wrong = write.managed.clone();
        wrong.push(wrong[0].clone());
        assert!(!ownership_record_valid(ownership, &wrong, Some(after)));

        // Every provider proof must be present at least one, and only the
        // reserved paths may appear.
        let mut wrong = write.managed.clone();
        wrong.retain(|field| !field.path.starts_with("providers."));
        assert!(!ownership_record_valid(ownership, &wrong, Some(after)));
    }

    #[test]
    fn validate_file_applied_and_restore_file_use_the_record_receipts() {
        let before = "# Synthetic sample only.\n[providers.other]\ntype = \"openai\"\nbase_url = \"https://other.example.invalid/v1\"\napi_key = \"SYNTHETIC-OTHER-KEY\"\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
        let written = write_config(&context);
        let write = &written.write;
        let file = file_record_for(write);
        assert!(validate_file_applied(&write.bytes, &file).is_ok());
        assert_eq!(
            restore_file(&write.bytes, Some(before.as_bytes()), &file).unwrap(),
            Some(before.as_bytes().to_vec())
        );

        // A later edit to an alias, a provider key or the default is caught.
        for edited in [
            written.text.replacen("DeepSeek Sample", "Edited", 1),
            written.text.replacen(KEY, "SYNTHETIC-OTHER-KEY", 1),
            written.text.replacen(
                "default_model = \"alloto/deepseek-sample\"",
                "default_model = \"alloto/gpt-sample\"",
                1,
            ),
        ] {
            let error = validate_file_applied(edited.as_bytes(), &file).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired);
        }

        // A record with no manifest or malformed managed data is refused.
        let mut no_ownership = file.clone();
        no_ownership.buddy_ownership = None;
        let error = restore_file(&write.bytes, None, &no_ownership).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        let error = validate_file_applied(&write.bytes, &no_ownership).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let mut bad_managed = file.clone();
        bad_managed
            .managed
            .retain(|field| field.path != FIELD_OWNERSHIP);
        assert_eq!(
            validate_file_applied(&write.bytes, &bad_managed)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        assert_eq!(
            restore_file(&write.bytes, None, &bad_managed)
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    #[test]
    fn reconfigure_shrinks_stale_entries_without_readopting_user_tables() {
        let before = "# user comment\n[providers.mine]\ntype = \"openai\"\nbase_url = \"https://mine.example.invalid/v1\"\napi_key = \"SYNTHETIC-MINE\"\n\n[models.\"alloto/mine\"]\nprovider = \"mine\"\nmodel = \"mine\"\nmax_context_size = 64000\ndisplay_name = \"Mine\"\n";
        let (temp, context) = home(&[(RELATIVE, before)]);
        let mut old_models = sample_models();
        old_models.push(Model {
            id: "extra-sample".to_owned(),
            name: Some("Extra Sample".to_owned()),
        });
        let old_plan = plan_with(&context, KEY, &old_models).unwrap();
        let old_write = old_plan.writes.into_iter().next().unwrap();
        write_file(&path(&context), &old_write.bytes);
        let record = existing_record(&temp, Some(before.as_bytes()), &old_write);
        assert_eq!(
            record.files[0].after(),
            Some(fsops::hash_bytes(&old_write.bytes))
        );

        let new_models = [Model {
            id: "deepseek-sample".to_owned(),
            name: Some("DeepSeek Sample".to_owned()),
        }];
        let new_plan = plan_with_models_record(&context, KEY, &new_models, Some(&record)).unwrap();
        let new_write = new_plan.writes.into_iter().next().unwrap();
        let new_text = String::from_utf8(new_write.bytes.clone()).unwrap();

        // Stale models and providers from the larger old catalog are gone.
        assert!(!new_text.contains("claude-sample"), "{new_text}");
        assert!(!new_text.contains("gpt-sample"), "{new_text}");
        assert!(!new_text.contains("extra-sample"), "{new_text}");
        assert!(!new_text.contains("[providers.alloto-gpt]"), "{new_text}");
        assert!(
            !new_text.contains("[providers.alloto-claude]"),
            "{new_text}"
        );
        // The user table under Alloto's prefix and its provider stay and are
        // not re-adopted into the new receipt.
        assert!(new_text.contains("# user comment"), "{new_text}");
        assert!(new_text.contains("[providers.mine]"), "{new_text}");
        assert!(new_text.contains("[models.\"alloto/mine\"]"), "{new_text}");
        assert_eq!(
            new_write
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["providers.alloto", "default_model", "models"]
        );
        let new_ownership = new_write.buddy_ownership.as_ref().unwrap();
        assert_eq!(new_ownership.entries.len(), 1);
        assert!(ownership_lookup(new_ownership, &alias_proof_key("alloto/mine")).is_none());
        assert!(
            ownership_lookup(new_ownership, &alias_proof_key("alloto/deepseek-sample")).is_some()
        );
        assert!(validate_file_applied(&new_write.bytes, &file_record_for(&new_write)).is_ok());

        // Undo of the reconfigure goes back to the original baseline with the
        // user's own tables untouched.
        assert_eq!(
            undone(&new_write.bytes, Some(before.as_bytes()), &new_write),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn reconfigure_keeps_later_user_edits_and_undo_restores_them() {
        let before = "# Synthetic sample only.\ntheme = \"dark\"\n";
        let (temp, context) = home(&[(RELATIVE, before)]);
        let old_models = sample_models();
        let old_plan = plan_with(&context, KEY, &old_models).unwrap();
        let old_write = old_plan.writes.into_iter().next().unwrap();
        write_file(&path(&context), &old_write.bytes);
        let record = existing_record(&temp, Some(before.as_bytes()), &old_write);

        // The user edits the file after Alloto's first write.
        let old_text = String::from_utf8(old_write.bytes.clone()).unwrap();
        let edited = old_text.replacen(
            "theme = \"dark\"\n",
            "theme = \"dark\"\nlanguage = \"zh\"\n",
            1,
        );
        write_file(&path(&context), edited.as_bytes());
        let new_models = [Model {
            id: "deepseek-sample".to_owned(),
            name: Some("DeepSeek Sample".to_owned()),
        }];
        let new_plan = plan_with_models_record(&context, KEY, &new_models, Some(&record)).unwrap();
        let new_write = new_plan.writes.into_iter().next().unwrap();
        let new_text = String::from_utf8(new_write.bytes.clone()).unwrap();
        assert!(new_text.contains("language = \"zh\""), "{new_text}");
        assert!(new_text.contains("theme = \"dark\""), "{new_text}");
        assert!(!new_text.contains("claude-sample"), "{new_text}");

        // The baseline the executor would record is the edited file without
        // Alloto's old settings; undo restores that, keeping the later edit.
        let baseline = restore_with_ownership(
            edited.as_bytes(),
            Some(before.as_bytes()),
            old_write.buddy_ownership.as_ref().unwrap(),
            &old_write.managed,
        )
        .unwrap()
        .unwrap();
        let restored = undone(&new_write.bytes, Some(&baseline), &new_write).unwrap();
        let restored_text = String::from_utf8(restored).unwrap();
        assert!(
            restored_text.contains("language = \"zh\""),
            "{restored_text}"
        );
        assert!(
            restored_text.contains("theme = \"dark\""),
            "{restored_text}"
        );
        assert!(
            !restored_text.contains("deepseek-sample"),
            "{restored_text}"
        );
    }

    #[test]
    fn reconfigure_without_proof_or_with_malformed_receipt_is_refused() {
        let (temp, context) = home(&[]);
        let old_models = sample_models();
        let old_plan = plan_with(&context, KEY, &old_models).unwrap();
        let old_write = old_plan.writes.into_iter().next().unwrap();
        write_file(&path(&context), &old_write.bytes);
        let record = existing_record(&temp, None, &old_write);
        let before = std::fs::read(path(&context)).unwrap();

        let mut no_ownership = record.clone();
        no_ownership.files[0].buddy_ownership = None;
        let error =
            plan_with_models_record(&context, KEY, &old_models, Some(&no_ownership)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(path(&context)).unwrap(), before);

        let mut bad = record.clone();
        bad.files[0].buddy_ownership.as_mut().unwrap().version = 2;
        let error = plan_with_models_record(&context, KEY, &old_models, Some(&bad)).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(path(&context)).unwrap(), before);

        let mut bad = record.clone();
        bad.files[0].buddy_ownership.as_mut().unwrap().entries[0].entry_hash =
            managed_value_hash("tampered");
        let error = plan_with_models_record(&context, KEY, &old_models, Some(&bad)).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        assert_eq!(std::fs::read(path(&context)).unwrap(), before);
    }

    #[test]
    fn untouched_exact_baseline_and_empty_edits_are_preserved() {
        for before in [
            "",
            "  \n",
            "# just a comment\n",
            "default_model = \"other/one\"\r\n\r\n[providers.other]\r\ntype = \"openai\"\r\nbase_url = \"https://other.example.invalid/v1\"\r\napi_key = \"SYNTHETIC-OTHER-KEY\"\r\n\r\n[models.\"other/one\"]\r\nprovider = \"other\"\r\nmodel = \"one\"\r\nmax_context_size = 64000\r\n",
        ] {
            let (_temp, context) = home(&[(RELATIVE, before)]);
            let written = write_config(&context);
            // Plan never writes the file.
            assert_eq!(std::fs::read_to_string(path(&context)).unwrap(), before);
            // Untouched applied bytes come back as the exact baseline.
            assert_eq!(
                undone(
                    &written.write.bytes,
                    Some(before.as_bytes()),
                    &written.write
                ),
                Some(before.as_bytes().to_vec()),
                "{before:?}"
            );
            // A file already at its baseline stays byte for byte.
            assert_eq!(
                undone(before.as_bytes(), Some(before.as_bytes()), &written.write),
                Some(before.as_bytes().to_vec()),
                "{before:?}"
            );
        }

        // A file Alloto made that the user empties stays empty.
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        assert_eq!(undone(b"", None, &written.write), Some(Vec::new()));
        assert_eq!(
            undone(b"  \n", None, &written.write),
            Some(b"  \n".to_vec())
        );
    }

    #[test]
    fn invalid_utf8_and_duplicate_catalog_ids_are_refused() {
        let (_temp, context) = home_bytes(&[(RELATIVE, vec![0xff, 0xfe, 0xfd])]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            std::fs::read(context.home.join(RELATIVE)).unwrap(),
            vec![0xff, 0xfe, 0xfd]
        );

        let (_temp, context) = home(&[]);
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
        let error = plan_with(&context, KEY, &models).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!path(&context).exists());
        let empty: [Model; 0] = [];
        assert_eq!(
            plan_with(&context, KEY, &empty).unwrap_err().code,
            ErrorCode::NoModels
        );
    }

    #[test]
    fn large_catalog_uses_no_extra_managed_fields_and_undoes() {
        let before = "# Synthetic sample only.\n[providers.mine]\ntype = \"openai\"\nbase_url = \"https://mine.example.invalid/v1\"\napi_key = \"SYNTHETIC-MINE\"\n";
        let (_temp, context) = home(&[(RELATIVE, before)]);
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
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert_eq!(write.managed.len(), 5);
        assert!(write.managed.len() <= 8);
        let ownership = write.buddy_ownership.as_ref().unwrap();
        assert_eq!(ownership.entries.len(), 181);
        assert!(
            ownership
                .entries
                .windows(2)
                .all(|pair| pair[0].id_hash < pair[1].id_hash)
        );
        let document = parse(&String::from_utf8(write.bytes.clone()).unwrap());
        let model_table = document.get("models").unwrap().as_table_like().unwrap();
        assert_eq!(model_table.len(), 181);
        assert!(
            document
                .get("providers")
                .unwrap()
                .as_table_like()
                .unwrap()
                .get("alloto-gpt")
                .is_some()
        );
        assert!(
            document
                .get("providers")
                .unwrap()
                .as_table_like()
                .unwrap()
                .get("alloto-claude")
                .is_some()
        );
        assert_eq!(
            undone(&write.bytes, Some(before.as_bytes()), write),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn the_fixtures_are_what_a_write_produces_and_an_undo_takes_back() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kimi-code");
        for (case, platform, relative) in [
            ("commented-other-provider", Platform::MacOs, RELATIVE),
            ("existing-alloto", Platform::MacOs, RELATIVE),
            ("empty-file", Platform::MacOs, RELATIVE),
            ("windows-bom-crlf", Platform::Windows, RELATIVE),
        ] {
            let read =
                |tree: &str| std::fs::read(fixtures.join(case).join(tree).join(relative)).unwrap();
            let before = read("before");
            let expected = read("expected");
            let (_temp, context) = home_at(platform);
            assert_eq!(path(&context), context.home.join(relative), "{case}");
            write_file(&path(&context), &before);
            let written = written_at(&context);
            let shown = written
                .text
                .replace("https://api.alloto.ai/v1", "https://api.example.invalid/v1")
                .replace("https://api.alloto.ai", "https://api.example.invalid");
            assert_eq!(
                shown.as_bytes(),
                expected.as_slice(),
                "{case}: write projection"
            );
            assert_eq!(
                undone(&written.write.bytes, Some(&before), &written.write),
                Some(before),
                "{case}: undo restores exact bytes"
            );
        }

        for (case, expected_code) in [
            ("broken-reference", ErrorCode::Conflict),
            ("invalid-toml", ErrorCode::Conflict),
        ] {
            let before = std::fs::read(fixtures.join(case).join("before").join(RELATIVE))
                .unwrap_or_else(|_| panic!("missing before for {case}"));
            let (_temp, context) = home_at(Platform::MacOs);
            assert_eq!(path(&context), context.home.join(RELATIVE), "{case}");
            write_file(&path(&context), &before);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, expected_code, "{case}");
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
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kimi-code");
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
            if file.extension().and_then(|value| value.to_str()) != Some("toml") {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(
                !text.contains("api.alloto.ai"),
                "{} must use the reserved placeholder host",
                file.display()
            );
            for line in text.lines() {
                if line.trim_start().starts_with("api_key =") {
                    assert!(
                        line.contains("SYNTHETIC"),
                        "{} must contain only synthetic keys",
                        file.display()
                    );
                }
            }
            if text.contains("Synthetic") || text.contains("SYNTHETIC") {
                continue;
            }
            if file.to_string_lossy().contains("empty-file") && text.is_empty() {
                continue;
            }
            panic!("{} must be labelled synthetic", file.display());
        }
    }

    #[test]
    fn managed_fields_must_be_the_shape_plan_writes() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let write = &written.write;
        let mut wrong = write.managed.clone();
        wrong[0].path = "providers.elsewhere".to_owned();
        assert_eq!(
            undo_result(&write.bytes, None, &write_with_managed(write, wrong))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let wrong = Vec::new();
        assert_eq!(
            undo_result(&write.bytes, None, &write_with_managed(write, wrong))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let mut no_default = write.managed.clone();
        no_default.retain(|field| field.path != FIELD_DEFAULT);
        assert_eq!(
            undo_result(&write.bytes, None, &write_with_managed(write, no_default))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let mut no_seal = write.managed.clone();
        no_seal.retain(|field| field.path != FIELD_OWNERSHIP);
        assert_eq!(
            undo_result(&write.bytes, None, &write_with_managed(write, no_seal))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
        let mut no_provider = write.managed.clone();
        no_provider.retain(|field| !field.path.starts_with("providers."));
        assert_eq!(
            undo_result(&write.bytes, None, &write_with_managed(write, no_provider))
                .unwrap_err()
                .code,
            ErrorCode::RecoveryRequired
        );
    }

    fn write_with_managed(write: &PlannedWrite, managed: Vec<ManagedField>) -> PlannedWrite {
        PlannedWrite {
            path: write.path.clone(),
            bytes: write.bytes.clone(),
            private: write.private,
            expected: write.expected,
            expected_identity: write.expected_identity,
            source: write.source.clone(),
            input: write.input.clone(),
            opaque: false,
            format: write.format,
            managed,
            buddy_ownership: write.buddy_ownership.clone(),
        }
    }

    #[test]
    fn restore_refuses_bytes_that_are_not_toml_or_have_a_bad_layout() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let write = &written.write;
        let error = undo_result(b"[providers.alloto", None, write).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.line.is_some());
        let error = undo_result(b"providers = []\n", None, write).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        let error = undo_result(&[0xff, 0xfe], None, write).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        // A malformed baseline is refused without guessing.
        let error = undo_result(&write.bytes, Some(b"[providers.alloto"), write).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.line.is_some());
        let error = undo_result(&write.bytes, Some(&[0xff, 0xfe]), write).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
    }

    #[test]
    fn restore_with_provider_gone_by_hand_removes_our_aliases_without_error() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        // Keep only the models/default part, with all providers removed.
        let mut document = parse(&written.text);
        document.as_table_mut().remove("providers");
        let current = document.to_string();
        // Removing the providers makes our aliases point at deleted providers;
        // undo removes those aliases and the default model.
        let left = undone_text(&current, None, &written.write);
        assert!(left.is_none());
    }

    #[test]
    fn restore_with_ownership_rejects_malformed_manifest() {
        let (_temp, context) = home(&[]);
        let written = write_config(&context);
        let write = &written.write;
        let mut bad = write.buddy_ownership.clone().unwrap();
        bad.version = 2;
        let error = restore_with_ownership(&write.bytes, None, &bad, &write.managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
        let mut bad = write.buddy_ownership.clone().unwrap();
        bad.entries.reverse();
        let error = restore_with_ownership(&write.bytes, None, &bad, &write.managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired);
    }
}
