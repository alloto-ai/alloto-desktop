//! The Hermes Agent adapter (official stable v1.1.1).
//!
//! Two files carry one connection under Hermes' home folder (`~/.hermes`, or
//! `%LOCALAPPDATA%\hermes` on Windows; the path layer resolves `HERMES_HOME`):
//!
//! * `.env` holds `ALLOTO_API_KEY=<key>`. Only that assignment is touched,
//!   with python-dotenv-safe quoting; every other line stays as it was.
//! * `config.yaml` gets a block-style `providers.alloto` entry and the
//!   `model.provider` / `model.default` selection. Every edit is a source-span
//!   splice over the strict block-YAML subset in `setup/yaml.rs`, so comments,
//!   unrelated providers, `custom_providers`, and key order survive. The old
//!   provider's `model.base_url`, `model.api_key` and `model.context_length`
//!   are recorded in the immutable baseline and removed; undo puts them back.
//!   An older `model: <string>` section is restored as a scalar.
//!
//! Writing `ALLOTO_API_KEY` into `.env` while another effective config block
//! reads that variable for a different endpoint would send Alloto's key to
//! that endpoint. Both planning and undo refuse such a shared variable before
//! changing a byte, with a message naming the block to fix.

use std::path::{Path, PathBuf};

use super::super::fsops;
use super::super::paths::TargetContext;
use super::super::store::{ManagedField, ManagedFormat, managed_value_hash};
use super::super::text::{Newline, TextStyle};
use super::super::types::{Endpoint, ErrorCode, Issue, Model};
use super::super::yaml::{self, Document, Edit, Entry, Mapping, Node, Scalar};
use super::{Plan, ReadContext, Snapshot, Wire};

const PROVIDER_KEY: &str = "alloto";
const PROVIDER_ROUTE: &str = "custom:alloto";
const DISPLAY_NAME: &str = "Alloto";
const KEY_ENV: &str = "ALLOTO_API_KEY";
const TRANSPORT: &str = "chat_completions";
const ENV_FILE: &str = ".env";
const CONFIG_FILE: &str = "config.yaml";
const ENV_MANAGED_PATH: &str = "env.ALLOTO_API_KEY";
const PROVIDER_MANAGED_PATH: &str = "providers.alloto";
const MODEL_PROVIDER_PATH: &str = "model.provider";
const MODEL_DEFAULT_PATH: &str = "model.default";
/// Fields the previous provider wrote under `model:`. They are removed while
/// Alloto is connected and restored verbatim by undo.
const OLD_MODEL_FIELDS: [&str; 3] = ["base_url", "api_key", "context_length"];

fn invalid(message: &str) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, message)
}

fn conflict(message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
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

/// Hermes Agent's home folder. `HERMES_HOME` is resolved by the path layer
/// into `context.dirs`; the adapter never reads the environment itself.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.hermes_home()
}

pub(super) fn config_path(context: &TargetContext) -> PathBuf {
    folder(context).join(CONFIG_FILE)
}

pub(super) fn env_path(context: &TargetContext) -> PathBuf {
    folder(context).join(ENV_FILE)
}

/// Both files Alloto may change; `config.yaml` comes first.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 2] {
    [config_path(context), env_path(context)]
}

/// The file to show for this client.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    config_path(context)
}

/// Alloto's provider address in Hermes' configuration, if it is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let bytes = fsops::read_optional(&config_path(context)).ok()??;
    let (_, text) = decode_text(&bytes).ok()?;
    if text.trim().is_empty() || comment_only(&text) {
        return None;
    }
    let document = yaml::parse_client(&text).ok()?;
    let scalar = document
        .root
        .lookup(&["providers", PROVIDER_KEY, "api"])?
        .as_scalar()?;
    (!scalar.is_null()).then(|| scalar.value.clone())
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let selected = wire.primary_model()?;
    let base = wire.openai_base();
    let config = config_path(context);
    let env = env_path(context);

    let config_snapshot = context.snapshot(&config, "")?;
    let env_snapshot = context.snapshot(&env, "")?;
    let env_entries =
        parse_env_entries(&env_snapshot.text).map_err(|issue| at_path(issue, &env))?;
    let (config_body, config_managed) =
        plan_config_text(&config, &config_snapshot, &base, wire.models, selected)?;
    let config_bytes = encode_body(&config_snapshot.style, &config_body);

    let (env_body, env_managed) =
        plan_env_text(&env, &env_snapshot, &env_entries, wire.key.expose())?;
    let env_bytes = encode_body(&env_snapshot.style, &env_body);
    validate_final_files(
        [&config, &env],
        [Some(&config_bytes), Some(&env_bytes)],
        &base,
    )?;

    Ok(Plan::default()
        .write_snapshot(
            config,
            config_bytes,
            true,
            &config_snapshot,
            ManagedFormat::HermesAgent,
            config_managed,
        )
        .write_snapshot(
            env,
            env_bytes,
            true,
            &env_snapshot,
            ManagedFormat::HermesAgent,
            env_managed,
        ))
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

fn parse_for_edit(text: &str, path: &Path) -> Result<Document, Issue> {
    yaml::parse_client(text).map_err(|issue| at_path(issue, path))
}

fn plan_config_text(
    path: &Path,
    snapshot: &Snapshot,
    base: &str,
    models: &[Model],
    selected: &str,
) -> Result<(String, Vec<ManagedField>), Issue> {
    let expanded = yaml::expand_sections(&snapshot.text, &["providers", "model"])
        .map_err(|e| at_path(e, path))?;
    let text = expanded.as_str();
    if text.trim().is_empty() || comment_only(text) {
        let newline = newline_for(&snapshot.style, text);
        let mut body = text.to_owned();
        if !body.is_empty() && !body.ends_with('\n') {
            body.push_str(newline);
        }
        body.push_str(&providers_block(0, base, models, newline));
        body.push_str(&model_block(0, selected, newline));
        let document = parse_for_edit(&body, path)?;
        let managed = config_managed_fields(&document, selected)?;
        return Ok((body, managed));
    }

    let document = parse_for_edit(text, path)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Hermes Agent's config.yaml must be a YAML mapping; nothing was changed.")
            .at_path(path.display().to_string())
    })?;
    validate_layout(root, path)?;

    let mut body = text.to_owned();
    body = ensure_provider(&body, path, base, models)?;
    body = ensure_model(&body, path, selected)?;
    let document = parse_for_edit(&body, path)?;
    validate_layout(
        document.root.as_mapping().ok_or_else(|| {
            conflict("Hermes Agent's config.yaml has an unsupported layout; nothing was changed.")
                .at_path(path.display().to_string())
        })?,
        path,
    )?;
    let managed = config_managed_fields(&document, selected)?;
    Ok((body, managed))
}

fn config_managed_fields(document: &Document, selected: &str) -> Result<Vec<ManagedField>, Issue> {
    let provider = document
        .root
        .lookup(&["providers", PROVIDER_KEY])
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    // The proof covers the whole provider entry (name, api, key_env, transport
    // and the complete model snapshot), not just its URL.
    let canonical = super::dsh::canonical_node_json(provider);
    Ok(vec![
        managed(PROVIDER_MANAGED_PATH, &canonical),
        managed(MODEL_PROVIDER_PATH, PROVIDER_ROUTE),
        managed(MODEL_DEFAULT_PATH, selected),
    ])
}

fn validate_layout(root: &Mapping, path: &Path) -> Result<(), Issue> {
    let fail = |message: &str| conflict(message).at_path(path.display().to_string());
    if let Some(entry) = root.get("providers") {
        match &entry.value {
            Node::Mapping(providers) => {
                if let Some(alloto) = providers.get(PROVIDER_KEY) {
                    match &alloto.value {
                        Node::Mapping(_) => {}
                        Node::Scalar(scalar) if scalar.is_null() => {}
                        _ => {
                            return Err(fail(
                                "Hermes Agent's providers.alloto entry has an unsupported layout; nothing was changed.",
                            ));
                        }
                    }
                }
            }
            Node::Scalar(scalar) if scalar.is_null() => {}
            _ => {
                return Err(fail(
                    "Hermes Agent's providers section has an unsupported layout; nothing was changed.",
                ));
            }
        }
    }
    if let Some(entry) = root.get("model") {
        match &entry.value {
            Node::Mapping(model) => {
                for key in ["provider", "default"] {
                    if let Some(field) = model.get(key) {
                        match &field.value {
                            Node::Scalar(_) => {}
                            _ => {
                                return Err(fail(
                                    "Hermes Agent's model section has an unsupported layout; nothing was changed.",
                                ));
                            }
                        }
                    }
                }
            }
            Node::Scalar(_) => {}
            _ => {
                return Err(fail(
                    "Hermes Agent's model section has an unsupported layout; nothing was changed.",
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared ALLOTO_API_KEY references
// ---------------------------------------------------------------------------

fn scalar_text_of(node: &Node) -> Option<&str> {
    let scalar = node.as_scalar()?;
    (!scalar.is_null()).then_some(scalar.value.as_str())
}

fn scalar_reads_key(value: &str, dotenv: &DotenvEnv) -> bool {
    dotenv.expand_config(value).reads_key
}

/// Whether a `key_env` / `api_key_env` value names `ALLOTO_API_KEY` or a
/// `.env` variable whose resolved value is derived from it (transitively).
fn key_env_points_at_key(value: &str, dotenv: &DotenvEnv) -> bool {
    let expanded = dotenv.expand_config(value.trim());
    if expanded.reads_key || expanded.unresolved {
        // An unresolved pointer could name ALLOTO_API_KEY in the process
        // environment at runtime; refuse rather than assume it does not.
        return true;
    }
    let name = expanded.text.trim();
    name == KEY_ENV || matches!(dotenv.lookup(name), Some(EnvValue::Tainted))
}

fn entry_reads_key(entry: &Entry, dotenv: &DotenvEnv) -> bool {
    let pointer = matches!(
        entry.key.as_str(),
        "key_env" | "api_key_env" | "keyEnv" | "apiKeyEnv"
    ) && scalar_text_of(&entry.value)
        .is_some_and(|value| key_env_points_at_key(value, dotenv));
    pointer || node_reads_key(&entry.value, dotenv)
}

fn node_reads_key(node: &Node, dotenv: &DotenvEnv) -> bool {
    match node {
        Node::Scalar(scalar) if !scalar.is_null() => scalar_reads_key(&scalar.value, dotenv),
        Node::Scalar(_) => false,
        Node::Mapping(mapping) => mapping
            .entries
            .iter()
            .any(|entry| entry_reads_key(entry, dotenv)),
        Node::Sequence(sequence) => sequence
            .items
            .iter()
            .any(|item| node_reads_key(&item.node, dotenv)),
    }
}

fn normalize_endpoint(value: &str) -> &str {
    value.trim().trim_end_matches('/')
}

/// Endpoint field precedence Hermes Agent v1.1.1 uses for each section.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EndpointFields {
    /// `providers.<name>`: `_entry_url` reads api > url > base_url.
    NewProvider,
    /// Legacy `custom_providers`: normalization picks base_url > url > api.
    LegacyCustom,
    /// auxiliary, fallback, model-alias and delegation entries read base_url only.
    BaseUrlOnly,
}

impl EndpointFields {
    fn keys(self) -> &'static [&'static str] {
        match self {
            Self::NewProvider => &["api", "url", "base_url"],
            Self::LegacyCustom => &["base_url", "url", "api"],
            Self::BaseUrlOnly => &["base_url"],
        }
    }
}

/// The endpoint the block actually uses after config `${VAR}` expansion.
fn effective_block_url(
    block: &Mapping,
    fields: EndpointFields,
    dotenv: &DotenvEnv,
) -> Option<String> {
    for key in fields.keys() {
        let Some(entry) = block.get(key) else {
            continue;
        };
        let Some(text) = scalar_text_of(&entry.value) else {
            continue;
        };
        let expanded = dotenv.expand_config(text);
        if !expanded.text.is_empty() {
            return Some(expanded.text);
        }
    }
    None
}

fn block_points_at_alloto(
    root: &Mapping,
    block: &Mapping,
    base: &str,
    fields: EndpointFields,
    dotenv: &DotenvEnv,
) -> bool {
    if let Some(url) = effective_block_url(block, fields, dotenv) {
        return normalize_endpoint(&url) == normalize_endpoint(base);
    }
    block
        .get("provider")
        .and_then(|entry| scalar_text_of(&entry.value))
        .is_some_and(|provider| {
            let expanded = dotenv.expand_config(provider.trim()).text;
            let provider = expanded.trim();
            if !provider.eq_ignore_ascii_case(PROVIDER_ROUTE)
                && !provider.eq_ignore_ascii_case(PROVIDER_KEY)
            {
                return false;
            }
            root.get("providers")
                .and_then(|entry| entry.value.as_mapping())
                .and_then(|providers| providers.get(PROVIDER_KEY))
                .and_then(|entry| entry.value.as_mapping())
                .and_then(|alloto| effective_block_url(alloto, EndpointFields::NewProvider, dotenv))
                .is_some_and(|url| normalize_endpoint(&url) == normalize_endpoint(base))
        })
}

fn credential_blocks<'a>(root: &'a Mapping) -> Vec<(String, &'a Mapping, EndpointFields)> {
    let mut blocks: Vec<(String, &'a Mapping, EndpointFields)> = Vec::new();
    if let Some(providers) = root
        .get("providers")
        .and_then(|entry| entry.value.as_mapping())
    {
        for entry in &providers.entries {
            if let Some(block) = entry.value.as_mapping() {
                blocks.push((
                    format!("providers.{}", entry.key),
                    block,
                    EndpointFields::NewProvider,
                ));
            }
        }
    }
    let list_blocks =
        |root: &'a Mapping,
         name: &str,
         fields: EndpointFields,
         blocks: &mut Vec<(String, &'a Mapping, EndpointFields)>| {
            let Some(entry) = root.get(name) else {
                return;
            };
            match &entry.value {
                Node::Sequence(sequence) => {
                    for (index, item) in sequence.items.iter().enumerate() {
                        if let Some(block) = item.node.as_mapping() {
                            blocks.push((format!("{name}[{index}]"), block, fields));
                        }
                    }
                }
                Node::Mapping(mapping) => {
                    // A mapping-shaped legacy section: treat each row as a block,
                    // or the section itself when it carries credential fields.
                    let has_credentials = mapping.entries.iter().any(|entry| {
                        matches!(
                            entry.key.as_str(),
                            "key_env" | "api_key_env" | "keyEnv" | "apiKeyEnv" | "api_key"
                        )
                    });
                    if has_credentials {
                        blocks.push((name.to_owned(), mapping, fields));
                    } else {
                        for entry in &mapping.entries {
                            if let Some(block) = entry.value.as_mapping() {
                                blocks.push((format!("{name}.{}", entry.key), block, fields));
                            }
                        }
                    }
                }
                _ => {}
            }
        };
    list_blocks(
        root,
        "custom_providers",
        EndpointFields::LegacyCustom,
        &mut blocks,
    );
    list_blocks(
        root,
        "fallback_providers",
        EndpointFields::BaseUrlOnly,
        &mut blocks,
    );
    list_blocks(
        root,
        "fallback_model",
        EndpointFields::BaseUrlOnly,
        &mut blocks,
    );

    if let Some(delegation) = root
        .get("delegation")
        .and_then(|entry| entry.value.as_mapping())
    {
        blocks.push((
            "delegation".to_owned(),
            delegation,
            EndpointFields::BaseUrlOnly,
        ));
        if let Some(fallbacks) = delegation.get("fallback_providers") {
            match &fallbacks.value {
                Node::Sequence(sequence) => {
                    for (index, item) in sequence.items.iter().enumerate() {
                        if let Some(block) = item.node.as_mapping() {
                            blocks.push((
                                format!("delegation.fallback_providers[{index}]"),
                                block,
                                EndpointFields::BaseUrlOnly,
                            ));
                        }
                    }
                }
                Node::Mapping(mapping) => {
                    for entry in &mapping.entries {
                        if let Some(block) = entry.value.as_mapping() {
                            blocks.push((
                                format!("delegation.fallback_providers.{}", entry.key),
                                block,
                                EndpointFields::BaseUrlOnly,
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(auxiliary) = root
        .get("auxiliary")
        .and_then(|entry| entry.value.as_mapping())
    {
        for entry in &auxiliary.entries {
            let Some(task) = entry.value.as_mapping() else {
                continue;
            };
            blocks.push((
                format!("auxiliary.{}", entry.key),
                task,
                EndpointFields::BaseUrlOnly,
            ));
            if let Some(chain) = task
                .get("fallback_chain")
                .and_then(|entry| entry.value.as_sequence())
            {
                for (index, item) in chain.items.iter().enumerate() {
                    if let Some(block) = item.node.as_mapping() {
                        blocks.push((
                            format!("auxiliary.{}.fallback_chain[{index}]", entry.key),
                            block,
                            EndpointFields::BaseUrlOnly,
                        ));
                    }
                }
            }
        }
    }
    if let Some(aliases) = root
        .get("model_aliases")
        .and_then(|entry| entry.value.as_mapping())
    {
        for entry in &aliases.entries {
            if let Some(block) = entry.value.as_mapping() {
                blocks.push((
                    format!("model_aliases.{}", entry.key),
                    block,
                    EndpointFields::BaseUrlOnly,
                ));
            }
        }
    }
    if let Some(model) = root.get("model").and_then(|entry| entry.value.as_mapping()) {
        blocks.push(("model".to_owned(), model, EndpointFields::BaseUrlOnly));
        if let Some(aliases) = model
            .get("aliases")
            .and_then(|entry| entry.value.as_mapping())
        {
            for entry in &aliases.entries {
                if let Some(block) = entry.value.as_mapping() {
                    blocks.push((
                        format!("model.aliases.{}", entry.key),
                        block,
                        EndpointFields::BaseUrlOnly,
                    ));
                }
            }
        }
    }
    blocks
}

fn check_shared_references(
    root: &Mapping,
    base: &str,
    path: &Path,
    dotenv: &DotenvEnv,
) -> Result<(), Issue> {
    for (label, block, fields) in credential_blocks(root) {
        let reads_key = block.entries.iter().any(|entry| {
            // Aliases have their own endpoint and are checked separately.
            !(label == "model" && entry.key == "aliases") && entry_reads_key(entry, dotenv)
        });
        if !reads_key || block_points_at_alloto(root, block, base, fields, dotenv) {
            continue;
        }
        return Err(conflict(&format!(
            "The {label} entry in Hermes Agent's config.yaml reads {KEY_ENV} for a different endpoint; writing Alloto's key could send it there. Change that entry to use its own key_env or remove it first; nothing was changed."
        )).at_path(path.display().to_string()));
    }
    Ok(())
}

/// Check the bytes that will actually coexist, including exact/absent Undo outputs.
pub(crate) fn validate_final_files(
    [config_path, env_path]: [&Path; 2],
    [config, env]: [Option<&[u8]>; 2],
    base: &str,
) -> Result<(), Issue> {
    let entries = if let Some(bytes) = env {
        let (_, text) = decode_text(bytes).map_err(|issue| at_path(issue, env_path))?;
        parse_env_entries(&text).map_err(|issue| at_path(issue, env_path))?
    } else {
        Vec::new()
    };
    let Some(bytes) = config else {
        return Ok(());
    };
    let (_, text) = decode_text(bytes).map_err(|issue| at_path(issue, config_path))?;
    let text = yaml::expand_sections(&text, &["providers", "model"])
        .map_err(|e| at_path(e, config_path))?;
    let Some(document) = parse_optional_yaml(&text).map_err(|issue| at_path(issue, config_path))?
    else {
        return Ok(());
    };
    let root = document.root.as_mapping().ok_or_else(|| {
        at_path(
            conflict("Hermes Agent's config.yaml must be a mapping; nothing was changed."),
            config_path,
        )
    })?;
    validate_layout(root, config_path)?;
    if entries.iter().any(|entry| entry.name == KEY_ENV) {
        check_shared_references(root, base, config_path, &DotenvEnv::from_entries(&entries))?;
    }
    Ok(())
}

pub(crate) fn validate_undo_pair(
    paths: [&Path; 2],
    bytes: [Option<&[u8]>; 2],
) -> Result<(), Issue> {
    validate_final_files(paths, bytes, &Endpoint::production().v1())
}

pub(crate) fn configure_fields_match(path: &Path, fields: &[ManagedField]) -> bool {
    let expected: &[&str] = match path.file_name().and_then(|name| name.to_str()) {
        Some(CONFIG_FILE) => &[
            PROVIDER_MANAGED_PATH,
            MODEL_PROVIDER_PATH,
            MODEL_DEFAULT_PATH,
        ],
        Some(ENV_FILE) => &[ENV_MANAGED_PATH],
        _ => return false,
    };
    fields
        .iter()
        .map(|field| field.path.as_str())
        .eq(expected.iter().copied())
}

/// Re-prove the two managed receipts against the bytes they describe, then
/// check the pair's routing without trusting a user-edited provider as Alloto.
pub(crate) fn validate_applied_pair(
    paths: [&Path; 2],
    [config, env]: [&[u8]; 2],
    [config_fields, env_fields]: [&[ManagedField]; 2],
) -> Result<(), Issue> {
    let recovery = || Issue::code(ErrorCode::RecoveryRequired);
    let (_, text) = decode_text(config).map_err(|_| recovery())?;
    let document = parse_optional_yaml(&text)
        .map_err(|_| recovery())?
        .ok_or_else(recovery)?;
    let selected = document
        .root
        .lookup(&["model", "default"])
        .and_then(scalar_text_of)
        .ok_or_else(recovery)?;
    let base = document
        .root
        .lookup(&["providers", PROVIDER_KEY, "api"])
        .and_then(scalar_text_of)
        .ok_or_else(recovery)?;
    let approved_base = base == Endpoint::production().v1();
    #[cfg(any(test, feature = "test-endpoint"))]
    let approved_base = approved_base
        || base
            .strip_prefix("http://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix("/v1"))
            .and_then(|port| port.parse::<u16>().ok())
            .and_then(|port| Endpoint::test_loopback(port).ok())
            .is_some_and(|endpoint| endpoint.v1() == base);
    if !approved_base
        || document
            .root
            .lookup(&["model", "provider"])
            .and_then(scalar_text_of)
            != Some(PROVIDER_ROUTE)
        || document
            .root
            .lookup(&["providers", PROVIDER_KEY, "key_env"])
            .and_then(scalar_text_of)
            != Some(KEY_ENV)
        || config_managed_fields(&document, selected)? != config_fields
    {
        return Err(recovery());
    }
    let (_, text) = decode_text(env).map_err(|_| recovery())?;
    let entries = parse_env_entries(&text).map_err(|_| recovery())?;
    let mut keys = entries.iter().filter(|entry| entry.name == KEY_ENV);
    let key = keys.next().ok_or_else(recovery)?;
    if keys.next().is_some()
        || key.multiline
        || key.value.contains("${")
        || env_fields != [managed(ENV_MANAGED_PATH, &key.value)]
    {
        return Err(recovery());
    }
    validate_final_files(paths, [Some(config), Some(env)], base)
}

// ---------------------------------------------------------------------------
// YAML emission and edits
// ---------------------------------------------------------------------------

fn provider_fields_block(indent: usize, base: &str, models: &[Model], newline: &str) -> String {
    let mut out = String::new();
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "name",
        DISPLAY_NAME,
        newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(indent, "api", base, newline));
    out.push_str(&yaml::emit_scalar_entry(
        indent, "key_env", KEY_ENV, newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "transport",
        TRANSPORT,
        newline,
    ));
    out.push_str(&format!("{}models:{newline}", yaml::spaces(indent)));
    for model in models {
        out.push_str(&format!(
            "{}- {}{newline}",
            yaml::spaces(indent + 2),
            yaml::scalar_text(&model.id)
        ));
    }
    out
}

fn alloto_block(indent: usize, base: &str, models: &[Model], newline: &str) -> String {
    format!(
        "{}{PROVIDER_KEY}:{newline}{}",
        yaml::spaces(indent),
        provider_fields_block(indent + 2, base, models, newline)
    )
}

fn providers_block(indent: usize, base: &str, models: &[Model], newline: &str) -> String {
    format!(
        "{}providers:{newline}{}",
        yaml::spaces(indent),
        alloto_block(indent + 2, base, models, newline)
    )
}

fn model_fields_block(indent: usize, selected: &str, newline: &str) -> String {
    let mut out = String::new();
    out.push_str(&yaml::emit_scalar_entry(
        indent, "default", selected, newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "provider",
        PROVIDER_ROUTE,
        newline,
    ));
    out
}

fn model_block(indent: usize, selected: &str, newline: &str) -> String {
    format!(
        "{}model:{newline}{}",
        yaml::spaces(indent),
        model_fields_block(indent + 2, selected, newline)
    )
}

fn insert_at(text: &str, offset: usize, block: &str, newline: &str) -> Result<String, Issue> {
    let prefix = if offset == text.len() && !text.ends_with('\n') {
        newline
    } else {
        ""
    };
    let suffix = if offset < text.len() && !block.ends_with('\n') {
        newline
    } else {
        ""
    };
    yaml::splice(
        text,
        vec![Edit {
            start: offset,
            end: offset,
            text: format!("{prefix}{block}{suffix}"),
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

fn ensure_provider(text: &str, path: &Path, base: &str, models: &[Model]) -> Result<String, Issue> {
    let document = parse_for_edit(text, path)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("The config must be a mapping.").at_path(path.display().to_string())
    })?;
    let Some(providers_entry) = root.get("providers") else {
        let offset = root
            .entries
            .last()
            .ok_or_else(|| {
                invalid("The YAML mapping is empty.").at_path(path.display().to_string())
            })?
            .line_end;
        let block = providers_block(root.indent, base, models, newline);
        return insert_at(text, offset, &block, newline);
    };
    match &providers_entry.value {
        Node::Mapping(providers) => match providers.get(PROVIDER_KEY) {
            None => {
                let offset = providers
                    .entries
                    .last()
                    .ok_or_else(|| invalid("The providers mapping is empty."))?
                    .line_end;
                let block = alloto_block(providers.indent, base, models, newline);
                insert_at(text, offset, &block, newline)
            }
            Some(alloto_entry) => match &alloto_entry.value {
                Node::Mapping(alloto) => {
                    let start = alloto.entries.first().map(|entry| entry.line_start).ok_or_else(
                        || {
                            conflict(
                                "Hermes Agent's providers.alloto entry has an unsupported layout; nothing was changed.",
                            )
                            .at_path(path.display().to_string())
                        },
                    )?;
                    let end = alloto
                        .entries
                        .last()
                        .map(|entry| entry.line_end)
                        .unwrap_or(start);
                    let fields = provider_fields_block(alloto.indent, base, models, newline);
                    yaml::splice(
                        text,
                        vec![Edit {
                            start,
                            end,
                            text: fields,
                        }],
                    )
                }
                Node::Scalar(scalar) if scalar.is_null() => {
                    let key_indent = alloto_entry.key_span.start
                        - yaml::line_start(text, alloto_entry.key_span.start);
                    let fields = provider_fields_block(key_indent + 2, base, models, newline);
                    insert_null_mapping(text, alloto_entry, &fields, newline)
                }
                _ => Err(conflict(
                    "Hermes Agent's providers.alloto entry has an unsupported layout; nothing was changed.",
                )
                .at_path(path.display().to_string())),
            },
        },
        Node::Scalar(scalar) if scalar.is_null() => {
            let key_indent =
                providers_entry.key_span.start - yaml::line_start(text, providers_entry.key_span.start);
            let block = alloto_block(key_indent + 2, base, models, newline);
            insert_null_mapping(text, providers_entry, &block, newline)
        }
        _ => Err(conflict(
            "Hermes Agent's providers section has an unsupported layout; nothing was changed.",
        )
        .at_path(path.display().to_string())),
    }
}

fn ensure_model(text: &str, path: &Path, selected: &str) -> Result<String, Issue> {
    let document = parse_for_edit(text, path)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("The config must be a mapping.").at_path(path.display().to_string())
    })?;
    let Some(model_entry) = root.get("model") else {
        let offset = root
            .entries
            .last()
            .ok_or_else(|| {
                invalid("The YAML mapping is empty.").at_path(path.display().to_string())
            })?
            .line_end;
        let block = model_block(root.indent, selected, newline);
        return insert_at(text, offset, &block, newline);
    };
    match &model_entry.value {
        Node::Mapping(_) => {
            let mut body = set_model_scalar(text, path, "default", selected)?;
            body = set_model_scalar(&body, path, "provider", PROVIDER_ROUTE)?;
            for field in OLD_MODEL_FIELDS {
                body = remove_model_field(&body, path, field)?;
            }
            Ok(body)
        }
        Node::Scalar(scalar) if scalar.is_null() => {
            let key_indent =
                model_entry.key_span.start - yaml::line_start(text, model_entry.key_span.start);
            let fields = model_fields_block(key_indent + 2, selected, newline);
            insert_null_mapping(text, model_entry, &fields, newline)
        }
        Node::Scalar(scalar) => {
            // The older `model: <provider>/<model>` shorthand. Replace the
            // scalar with a mapping, keeping any comment on the `model:` line.
            let key_indent =
                model_entry.key_span.start - yaml::line_start(text, model_entry.key_span.start);
            let line_start = model_entry.line_start;
            let line_end = model_entry.line_end;
            let content = text[line_start..line_end]
                .trim_end_matches('\n')
                .trim_end_matches('\r');
            let (_, scalar_end) = effective_scalar_span(text, scalar);
            let comment = {
                let after =
                    &text[scalar_end.min(line_start + content.len())..line_start + content.len()];
                after
                    .find('#')
                    .map(|index| after[index..].trim_end().to_owned())
            };
            let key_text = text[model_entry.key_span.start..model_entry.key_span.end].to_owned();
            let mut replacement = format!("{}{}:", yaml::spaces(key_indent), key_text);
            if let Some(comment) = comment {
                replacement.push(' ');
                replacement.push_str(&comment);
            }
            replacement.push_str(newline);
            replacement.push_str(&model_fields_block(key_indent + 2, selected, newline));
            yaml::splice(
                text,
                vec![Edit {
                    start: line_start,
                    end: line_end,
                    text: replacement,
                }],
            )
        }
        _ => Err(conflict(
            "Hermes Agent's model section has an unsupported layout; nothing was changed.",
        )
        .at_path(path.display().to_string())),
    }
}

/// saphyr includes trailing whitespace and a line comment in some scalar
/// event spans. Trim back to the actual scalar token so replacing it keeps
/// the user's inline comment.
fn effective_scalar_span(text: &str, scalar: &Scalar) -> (usize, usize) {
    let start = scalar.span.start.min(text.len());
    let end = scalar.span.end.min(text.len());
    if start >= end {
        return (start, end);
    }
    let raw = &text[start..end];
    if !scalar.plain {
        match raw.as_bytes().first() {
            Some(b'"') => {
                if let Some(close) = closing_double_quote(raw, 1) {
                    return (start, start + close + 1);
                }
            }
            Some(b'\'') => {
                if let Some(close) = closing_single_quote(raw, 1) {
                    return (start, start + close + 1);
                }
            }
            _ => {}
        }
        return (start, end);
    }
    if scalar.is_null() {
        let trimmed = raw.trim_start();
        let lead = raw.len() - trimmed.len();
        if trimmed.starts_with("null") {
            return (start + lead, start + lead + 4);
        }
        if trimmed.starts_with('~') {
            return (start + lead, start + lead + 1);
        }
        return (start, end);
    }
    if raw.starts_with(scalar.value.as_str()) {
        return (start, start + scalar.value.len());
    }
    (start, end)
}

fn colon_after_key(text: &str, entry: &Entry) -> Result<usize, Issue> {
    text.get(entry.key_span.end..entry.line_end)
        .and_then(|rest| rest.find(':'))
        .map(|index| entry.key_span.end + index + 1)
        .ok_or_else(|| invalid("The YAML scalar has no value separator."))
}

fn set_model_scalar(text: &str, path: &Path, key: &str, value: &str) -> Result<String, Issue> {
    let document = parse_for_edit(text, path)?;
    let newline = document.newline;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("The config must be a mapping.").at_path(path.display().to_string())
    })?;
    let model = root
        .get("model")
        .and_then(|entry| entry.value.as_mapping())
        .ok_or_else(|| {
            conflict("Hermes Agent's model section has an unsupported layout; nothing was changed.")
                .at_path(path.display().to_string())
        })?;
    if let Some(entry) = model.get(key) {
        match &entry.value {
            Node::Scalar(scalar) if scalar.is_null() && scalar.span.start >= scalar.span.end => {
                let colon = colon_after_key(text, entry)?;
                yaml::splice(
                    text,
                    vec![Edit {
                        start: colon,
                        end: colon,
                        text: format!(" {}", yaml::scalar_text(value)),
                    }],
                )
            }
            Node::Scalar(scalar) => {
                let (start, end) = effective_scalar_span(text, scalar);
                yaml::splice(
                    text,
                    vec![Edit {
                        start,
                        end,
                        text: yaml::scalar_text(value),
                    }],
                )
            }
            _ => Err(conflict(
                "Hermes Agent's model section has an unsupported layout; nothing was changed.",
            )
            .at_path(path.display().to_string())),
        }
    } else {
        let offset = model
            .entries
            .last()
            .ok_or_else(|| invalid("The model mapping is empty."))?
            .line_end;
        let line = yaml::emit_scalar_entry(model.indent, key, value, newline);
        insert_at(text, offset, &line, newline)
    }
}

fn remove_model_field(text: &str, path: &Path, key: &str) -> Result<String, Issue> {
    let document = parse_for_edit(text, path)?;
    let Some(model) = document
        .root
        .as_mapping()
        .and_then(|root| root.get("model"))
        .and_then(|entry| entry.value.as_mapping())
    else {
        return Ok(text.to_owned());
    };
    let Some(entry) = model.get(key) else {
        return Ok(text.to_owned());
    };
    yaml::splice(
        text,
        vec![Edit {
            start: entry.line_start,
            end: entry.line_end,
            text: String::new(),
        }],
    )
}

// ---------------------------------------------------------------------------
// .env planning
// ---------------------------------------------------------------------------

#[cfg(test)]
#[derive(Clone)]
struct EnvAssignment {
    content_end: usize,
    value_start: usize,
}

/// One dotenv assignment parsed the way Hermes v1.1.1's python-dotenv 1.2.4
/// tokenizer reads it, with exact byte spans into the decoded file text.
#[derive(Clone)]
struct EnvEntry {
    name: String,
    /// Raw value after python-dotenv unquoting/unescaping, before `${...}`.
    value: String,
    value_start: usize,
    value_end: usize,
    line_start: usize,
    line_end: usize,
    line_content_end: usize,
    multiline: bool,
}

struct EnvReader<'a> {
    text: &'a str,
    pos: usize,
}

fn next_char(text: &str, pos: usize) -> Option<(char, usize)> {
    text.get(pos..)?
        .chars()
        .next()
        .map(|ch| (ch, ch.len_utf8()))
}

fn is_horizontal_space(ch: char) -> bool {
    ch.is_whitespace() && ch != '\r' && ch != '\n'
}

fn line_start_of(text: &str, offset: usize) -> usize {
    let head = &text[..offset.min(text.len())];
    match head.rfind(['\n', '\r']) {
        Some(index) => index + 1,
        None => 0,
    }
}

fn malformed_env() -> Issue {
    conflict(".env has a line Hermes Agent cannot parse reliably; nothing was changed.")
}

impl<'a> EnvReader<'a> {
    fn peek(&self) -> Option<char> {
        self.text.get(self.pos..)?.chars().next()
    }

    fn advance(&mut self) {
        if let Some((_, len)) = next_char(self.text, self.pos) {
            self.pos += len;
        }
    }

    fn skip_horizontal(&mut self) {
        while let Some((ch, len)) = next_char(self.text, self.pos) {
            if is_horizontal_space(ch) {
                self.pos += len;
            } else {
                break;
            }
        }
    }

    fn skip_whitespace(&mut self) {
        while let Some((ch, len)) = next_char(self.text, self.pos) {
            if ch.is_whitespace() {
                self.pos += len;
            } else {
                break;
            }
        }
    }

    fn consume_to_line_end(&mut self) {
        while let Some(ch) = self.peek() {
            if ch == '\r' || ch == '\n' {
                break;
            }
            self.advance();
        }
    }

    /// Consume one `\r\n`, `\n` or `\r` line ending at the cursor, if present.
    fn consume_eol(&mut self) -> bool {
        if self.text[self.pos..].starts_with("\r\n") {
            self.pos += 2;
            true
        } else if let Some(ch) = self.peek() {
            if ch == '\n' || ch == '\r' {
                self.pos += 1;
                true
            } else {
                false
            }
        } else {
            false
        }
    }

    /// Consume optional whitespace/comment then the line ending; anything else
    /// is malformed for python-dotenv's `_comment` + `_end_of_line` tail.
    fn consume_tail(&mut self) -> Result<(), Issue> {
        self.skip_horizontal();
        match self.peek() {
            Some('#') => {
                self.consume_to_line_end();
                self.consume_eol();
                Ok(())
            }
            Some('\r') | Some('\n') => {
                self.consume_eol();
                Ok(())
            }
            None => Ok(()),
            Some(_) => Err(malformed_env()),
        }
    }
}

/// Python-dotenv's unquoted value: strip `\s+#...` then trailing whitespace.
fn strip_unquoted_comment(part: &str) -> &str {
    let mut hash = None;
    for (index, ch) in part.char_indices() {
        if ch == '#'
            && index > 0
            && part[..index]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace)
        {
            hash = Some(index);
            break;
        }
    }
    let Some(hash) = hash else {
        return part.trim_end();
    };
    let mut cut = hash;
    while cut > 0 {
        let Some(prev) = part[..cut].chars().next_back() else {
            break;
        };
        if prev.is_whitespace() {
            cut -= prev.len_utf8();
        } else {
            break;
        }
    }
    part[..cut].trim_end()
}

/// Parse every assignment in `.env` with python-dotenv 1.2.4 token semantics
/// (quoted values may span lines; `export`, quoted keys, inline comments).
/// Any line python-dotenv could not parse makes the whole file ambiguous; we
/// fail closed rather than guess which line is a real assignment.
fn parse_env_entries(text: &str) -> Result<Vec<EnvEntry>, Issue> {
    // Hermes strips NULs before tokenizing, including inside variable names.
    if text.contains('\0') {
        return Err(malformed_env());
    }
    let mut entries = Vec::new();
    let mut reader = EnvReader { text, pos: 0 };
    while reader.pos < text.len() {
        reader.skip_whitespace();
        if reader.pos >= text.len() {
            break;
        }
        if text[reader.pos..].starts_with("export") {
            let after = reader.pos + "export".len();
            if let Some((ch, _)) = next_char(text, after)
                && is_horizontal_space(ch)
            {
                reader.pos = after;
                reader.skip_horizontal();
            }
        }
        let key_start = reader.pos;
        let key = match reader.peek() {
            Some('#') => {
                reader.consume_to_line_end();
                reader.consume_eol();
                continue;
            }
            Some('\'') => {
                let mut scan = reader.pos + 1;
                let mut close = None;
                while scan < text.len() {
                    let ch = text[scan..].chars().next().expect("scan is in bounds");
                    if ch == '\'' {
                        close = Some(scan);
                        break;
                    }
                    scan += ch.len_utf8();
                }
                let Some(close) = close else {
                    return Err(malformed_env());
                };
                if close == key_start + 1 {
                    return Err(malformed_env());
                }
                let name = text[key_start + 1..close].to_owned();
                reader.pos = close + 1;
                name
            }
            Some(ch) if !ch.is_whitespace() && ch != '=' && ch != '#' => {
                let mut scan = reader.pos;
                while scan < text.len() {
                    let ch = text[scan..].chars().next().expect("scan is in bounds");
                    if ch.is_whitespace() || ch == '=' || ch == '#' {
                        break;
                    }
                    scan += ch.len_utf8();
                }
                let name = text[reader.pos..scan].to_owned();
                reader.pos = scan;
                name
            }
            _ => {
                return Err(malformed_env());
            }
        };
        reader.skip_horizontal();
        if reader.peek() != Some('=') {
            // Bare key without `=`: python-dotenv records value None; Hermes
            // never uses it as an assignment. Still validate the line tail.
            reader.consume_tail()?;
            continue;
        }
        let equal_start = reader.pos;
        reader.pos += 1;
        let spaces_start = reader.pos;
        reader.skip_horizontal();
        let had_space_after_equal = reader.pos > spaces_start;

        let value: String;
        let value_start: usize;
        let value_end: usize;
        if had_space_after_equal && reader.peek() == Some('#') {
            // `KEY= # comment`: empty value, comment preserved after insertion.
            value = String::new();
            value_start = equal_start + 1;
            value_end = equal_start + 1;
        } else {
            match reader.peek() {
                Some('"') | Some('\'') => {
                    let quote = reader.peek().expect("matched a quote");
                    let start = reader.pos;
                    let mut scan = start + 1;
                    let mut close = None;
                    while scan < text.len() {
                        let ch = text[scan..].chars().next().expect("scan is in bounds");
                        if ch == '\\' {
                            let after = scan + 1;
                            let Some((next, len)) = next_char(text, after) else {
                                break;
                            };
                            let _ = next;
                            scan = after + len;
                            continue;
                        }
                        if ch == quote {
                            close = Some(scan);
                            break;
                        }
                        scan += ch.len_utf8();
                    }
                    let Some(close) = close else {
                        return Err(malformed_env());
                    };
                    let inner = &text[start + 1..close];
                    value = if quote == '"' {
                        decode_double_escapes(inner)
                    } else {
                        decode_single_escapes(inner)
                    };
                    value_start = start;
                    value_end = close + 1;
                    reader.pos = close + 1;
                }
                Some('\r') | Some('\n') | None => {
                    value = String::new();
                    value_start = reader.pos;
                    value_end = reader.pos;
                }
                Some(_) => {
                    let start = reader.pos;
                    let mut scan = start;
                    while scan < text.len() {
                        let ch = text[scan..].chars().next().expect("scan is in bounds");
                        if ch == '\r' || ch == '\n' {
                            break;
                        }
                        scan += ch.len_utf8();
                    }
                    let part = &text[start..scan];
                    let trimmed = strip_unquoted_comment(part);
                    value = trimmed.to_owned();
                    value_start = start;
                    value_end = start + trimmed.len();
                    reader.pos = scan;
                }
            }
        }
        reader.consume_tail()?;
        let line_end = reader.pos;
        let line_content_end = if text[..line_end].ends_with("\r\n") {
            line_end - 2
        } else if text[..line_end].ends_with('\n') || text[..line_end].ends_with('\r') {
            line_end - 1
        } else {
            line_end
        };
        let multiline = text[value_start..value_end]
            .chars()
            .any(|ch| ch == '\n' || ch == '\r');
        entries.push(EnvEntry {
            name: key,
            value,
            value_start,
            value_end,
            line_start: line_start_of(text, key_start),
            line_end,
            line_content_end,
            multiline,
        });
    }
    Ok(entries)
}

#[cfg(test)]
fn parse_env_assignments(text: &str, name: &str) -> Result<Vec<EnvAssignment>, Issue> {
    Ok(parse_env_entries(text)?
        .into_iter()
        .filter(|entry| entry.name == name)
        .map(|entry| EnvAssignment {
            content_end: entry.line_content_end,
            value_start: entry.value_start,
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EnvValue {
    /// Expands to a concrete string using only this file's assignments.
    Known(String),
    /// The expanded value contains `ALLOTO_API_KEY` (directly or transitively).
    Tainted,
    /// Depends on a variable outside the file; the exact value is unknown.
    Unknown,
}

/// The resolved `.env` view Hermes builds for `${VAR}` expansion: later
/// assignments overwrite earlier ones, and each value expands against earlier
/// lines in the file before the surrounding process environment.
#[derive(Clone, Default)]
struct DotenvEnv {
    values: std::collections::HashMap<String, EnvValue>,
}

fn concat_env_values(left: EnvValue, right: EnvValue) -> EnvValue {
    match (left, right) {
        (EnvValue::Tainted, _) | (_, EnvValue::Tainted) => EnvValue::Tainted,
        (EnvValue::Known(mut a), EnvValue::Known(b)) => {
            a.push_str(&b);
            EnvValue::Known(a)
        }
        _ => EnvValue::Unknown,
    }
}

fn append_env_literal(state: EnvValue, text: &str) -> EnvValue {
    if text.is_empty() {
        return state;
    }
    match state {
        EnvValue::Known(mut value) => {
            value.push_str(text);
            EnvValue::Known(value)
        }
        other => other,
    }
}

fn parse_dotenv_variable(inner: &str) -> Option<(&str, Option<&str>)> {
    // python-dotenv: \$\{(?P<name>[^\}:]*)(?::-(?P<default>[^\}]*))?\}
    match inner.find(':') {
        Some(colon) => inner[colon..]
            .starts_with(":-")
            .then_some((&inner[..colon], Some(&inner[colon + 2..]))),
        None => Some((inner, None)),
    }
}

fn resolve_dotenv_variable(
    name: &str,
    default: Option<&str>,
    values: &std::collections::HashMap<String, EnvValue>,
) -> EnvValue {
    let base = if name == KEY_ENV {
        EnvValue::Tainted
    } else {
        values.get(name).cloned().unwrap_or(EnvValue::Unknown)
    };
    match base {
        EnvValue::Known(_) | EnvValue::Tainted => base,
        EnvValue::Unknown => match default {
            Some(default) => match evaluate_dotenv_value(default, values) {
                EnvValue::Tainted => EnvValue::Tainted,
                _ => EnvValue::Unknown,
            },
            None => EnvValue::Unknown,
        },
    }
}

fn evaluate_dotenv_value(
    template: &str,
    values: &std::collections::HashMap<String, EnvValue>,
) -> EnvValue {
    let mut output = EnvValue::Known(String::new());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while let Some(relative) = template[search..].find("${") {
        let start = search + relative;
        let Some(close_relative) = template[start + 2..].find('}') else {
            break;
        };
        let end = start + 2 + close_relative;
        let inner = &template[start + 2..end];
        match parse_dotenv_variable(inner) {
            Some((name, default)) => {
                output = append_env_literal(output, &template[cursor..start]);
                let piece = resolve_dotenv_variable(name, default, values);
                output = concat_env_values(output, piece);
                cursor = end + 1;
                search = end + 1;
            }
            None => {
                search = start + 2;
            }
        }
    }
    append_env_literal(output, &template[cursor..])
}

impl DotenvEnv {
    fn empty() -> Self {
        Self::default()
    }

    fn from_entries(entries: &[EnvEntry]) -> Self {
        let mut env = Self::empty();
        for entry in entries {
            let state = if entry.name == KEY_ENV {
                EnvValue::Tainted
            } else {
                evaluate_dotenv_value(&entry.value, &env.values)
            };
            env.values.insert(entry.name.clone(), state);
        }
        env
    }

    fn lookup(&self, name: &str) -> Option<&EnvValue> {
        self.values.get(name)
    }

    /// Expand a config.yaml scalar's `${VAR}` / `${env:VAR}` references through
    /// the resolved `.env` view. `reads_key` means the result carries the
    /// shared Alloto key value; `unresolved` means the exact string is unknown.
    fn expand_config(&self, value: &str) -> ConfigExpansion {
        let mut text = String::new();
        let mut reads_key = false;
        let mut unresolved = false;
        let mut cursor = 0usize;
        let mut search = 0usize;
        while let Some(relative) = value[search..].find("${") {
            let start = search + relative;
            let Some(close_relative) = value[start + 2..].find('}') else {
                break;
            };
            let end = start + 2 + close_relative;
            let inner = value[start + 2..end].trim();
            let var = if let Some(rest) = inner.strip_prefix("env:") {
                let name = rest.trim();
                (!name.is_empty()).then_some(name)
            } else if inner.is_empty() || is_non_env_secret_ref(inner) {
                None
            } else {
                Some(inner)
            };
            if let Some(name) = var {
                text.push_str(&value[cursor..start]);
                if name == KEY_ENV {
                    reads_key = true;
                    unresolved = true;
                    text.push_str(&value[start..=end]);
                } else {
                    match self.lookup(name) {
                        Some(EnvValue::Known(resolved)) => text.push_str(resolved),
                        Some(EnvValue::Tainted) => {
                            reads_key = true;
                            unresolved = true;
                            text.push_str(&value[start..=end]);
                        }
                        Some(EnvValue::Unknown) | None => {
                            unresolved = true;
                            text.push_str(&value[start..=end]);
                        }
                    }
                }
                cursor = end + 1;
                search = end + 1;
            } else {
                search = end + 1;
            }
        }
        text.push_str(&value[cursor..]);
        ConfigExpansion {
            text,
            reads_key,
            unresolved,
        }
    }
}

struct ConfigExpansion {
    text: String,
    reads_key: bool,
    unresolved: bool,
}

fn is_non_env_secret_ref(inner: &str) -> bool {
    let Some(colon) = inner.find(':') else {
        return false;
    };
    let prefix = &inner[..colon];
    !prefix.is_empty()
        && prefix
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_lowercase())
        && prefix
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-')
}

fn closing_double_quote(raw: &str, from: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut index = from;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return Some(index),
            _ => index += 1,
        }
    }
    None
}

fn closing_single_quote(raw: &str, from: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut index = from;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'\'' => return Some(index),
            _ => index += 1,
        }
    }
    None
}

fn decode_double_escapes(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('a') => out.push('\u{7}'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('v') => out.push('\u{b}'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn decode_single_escapes(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// The value python-dotenv reads for one assignment line, before `${...}`
/// interpolation.
#[cfg(test)]
fn parse_env_value(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix('"') {
        if let Some(end) = closing_double_quote(raw, 1) {
            let inner = &rest[..end - 1];
            return decode_double_escapes(inner);
        }
        return raw.to_owned();
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        if let Some(end) = closing_single_quote(raw, 1) {
            let inner = &rest[..end - 1];
            return decode_single_escapes(inner);
        }
        return raw.to_owned();
    }
    raw.to_owned()
}

fn quote_env_value(value: &str) -> Result<String, Issue> {
    // python-dotenv expands `${...}` even inside quotes and has no escape for
    // it; refusing is safer than writing a value Hermes would misread.
    if value.contains("${") {
        return Err(conflict(
            "The API key contains a sequence Hermes Agent would expand in .env; nothing was changed.",
        ));
    }
    if value.is_empty()
        || value.contains('#')
        || value.contains('"')
        || value.contains('\'')
        || value.chars().any(char::is_whitespace)
    {
        let mut escaped = String::with_capacity(value.len() + 2);
        escaped.push('"');
        for ch in value.chars() {
            match ch {
                '\\' => escaped.push_str("\\\\"),
                '"' => escaped.push_str("\\\""),
                '\n' => escaped.push_str("\\n"),
                '\r' => escaped.push_str("\\r"),
                '\t' => escaped.push_str("\\t"),
                ch => escaped.push(ch),
            }
        }
        escaped.push('"');
        Ok(escaped)
    } else {
        Ok(value.to_owned())
    }
}

fn plan_env_text(
    path: &Path,
    snapshot: &Snapshot,
    entries: &[EnvEntry],
    key: &str,
) -> Result<(String, Vec<ManagedField>), Issue> {
    let text = snapshot.text.as_str();
    let assignments: Vec<&EnvEntry> = entries
        .iter()
        .filter(|entry| entry.name == KEY_ENV)
        .collect();
    if assignments.iter().any(|assignment| assignment.multiline) {
        return Err(conflict(
            ".env assigns ALLOTO_API_KEY over multiple lines; nothing was changed.",
        )
        .at_path(path.display().to_string()));
    }
    if assignments.len() > 1 {
        return Err(
            conflict(".env sets ALLOTO_API_KEY more than once; nothing was changed.")
                .at_path(path.display().to_string()),
        );
    }
    let quoted = quote_env_value(key)?;
    let newline = if text.contains("\r\n") || snapshot.style.newline == Newline::Crlf {
        "\r\n"
    } else {
        "\n"
    };
    let mut body = text.to_owned();
    if let Some(assignment) = assignments.first() {
        body.replace_range(assignment.value_start..assignment.value_end, &quoted);
    } else {
        if !body.is_empty() && !body.ends_with('\n') {
            body.push_str(newline);
        }
        body.push_str(&format!("{KEY_ENV}={quoted}{newline}"));
    }
    Ok((body, vec![managed(ENV_MANAGED_PATH, key)]))
}

// ---------------------------------------------------------------------------
// Undo
// ---------------------------------------------------------------------------

fn decode_text(bytes: &[u8]) -> Result<(TextStyle, String), Issue> {
    let (style, _) = TextStyle::detect(bytes);
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| invalid("The existing file is not valid UTF-8."))?;
    Ok((style, text))
}

fn parse_optional_yaml(text: &str) -> Result<Option<Document>, Issue> {
    if text.trim().is_empty() || comment_only(text) {
        return Ok(None);
    }
    yaml::parse_client(text).map(Some)
}

fn find_managed<'a>(managed: &'a [ManagedField], path: &str) -> Result<&'a ManagedField, Issue> {
    managed
        .iter()
        .find(|field| field.path == path)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))
}

/// Undo one Hermes file: `config.yaml` or `.env`, told apart by the managed
/// path prefix. Returns `None` only when Alloto created the file and nothing
/// the user wrote is left.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let first = managed
        .first()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    if first.path == ENV_MANAGED_PATH {
        restore_env(current, baseline, managed)
    } else if first.path == PROVIDER_MANAGED_PATH {
        restore_config(current, baseline, managed)
    } else {
        Err(Issue::code(ErrorCode::RecoveryRequired))
    }
}

fn restore_env(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let field = find_managed(managed, ENV_MANAGED_PATH)?;
    let (style, text) = decode_text(current)?;
    let entries = parse_env_entries(&text)?;
    let assignments: Vec<&EnvEntry> = entries
        .iter()
        .filter(|entry| entry.name == KEY_ENV)
        .collect();
    // A removed or re-written variable is the user's later edit.
    if assignments.len() != 1 {
        return Ok(Some(current.to_vec()));
    }
    let assignment = assignments[0];
    if assignment.multiline {
        return Ok(Some(current.to_vec()));
    }
    if managed_value_hash(&assignment.value) != field.value_hash {
        return Ok(Some(current.to_vec()));
    }

    let (baseline_text, baseline_entries) = match baseline {
        Some(bytes) => {
            let (_, base_text) = decode_text(bytes)?;
            let entries = parse_env_entries(&base_text)?;
            (Some(base_text), entries)
        }
        None => (None, Vec::new()),
    };
    let mut body = text.clone();
    let baseline_assignments: Vec<&EnvEntry> = baseline_entries
        .iter()
        .filter(|entry| entry.name == KEY_ENV)
        .collect();
    if baseline_assignments.len() > 1 {
        return Err(conflict(
            ".env sets ALLOTO_API_KEY more than once in the saved baseline; nothing was changed.",
        ));
    }
    if let Some(base_assignment) = baseline_assignments.first() {
        if base_assignment.multiline {
            return Err(conflict(
                ".env assigned ALLOTO_API_KEY over multiple lines before Alloto; nothing was changed.",
            ));
        }
        let base_text = baseline_text.as_deref().unwrap_or("");
        let raw = &base_text[base_assignment.value_start..base_assignment.value_end];
        let value = if raw.starts_with('#')
            && text[..assignment.value_start].ends_with(is_horizontal_space)
        {
            format!("'{}'", raw.replace('\\', "\\\\").replace('\'', "\\'")).into()
        } else {
            std::borrow::Cow::Borrowed(raw)
        };
        let suffix = &text[assignment.value_end..assignment.line_content_end];
        // A comment can touch a quoted value, but not an unquoted one.
        let separator = if !value.starts_with(['\'', '"']) && suffix.starts_with('#') {
            " "
        } else {
            ""
        };
        body.replace_range(
            assignment.value_start..assignment.value_end,
            &format!("{value}{separator}"),
        );
    } else {
        let tail = &text[assignment.value_end..assignment.line_end];
        let suffix = tail.trim_start_matches(is_horizontal_space);
        let replacement = if suffix.starts_with('#') {
            let indent = &text[assignment.line_start..assignment.value_start];
            let indent =
                &indent[..indent.len() - indent.trim_start_matches(is_horizontal_space).len()];
            format!("{indent}{suffix}")
        } else {
            String::new()
        };
        body.replace_range(assignment.line_start..assignment.line_end, &replacement);
    }

    if baseline.is_none() && body.is_empty() && !style.bom {
        return Ok(None);
    }
    if let (Some(bytes), Some(base_text)) = (baseline, baseline_text.as_deref())
        && style.bom == bytes.starts_with(&[0xef, 0xbb, 0xbf])
        && (body == base_text
            || (baseline_assignments.is_empty()
                && matches_baseline_modulo_added_newline(&body, base_text)))
    {
        return Ok(Some(bytes.to_vec()));
    }
    Ok(Some(encode_body(&style, &body)))
}

fn matches_baseline_modulo_added_newline(body: &str, baseline: &str) -> bool {
    if body == baseline {
        return true;
    }
    if baseline.ends_with('\n') {
        return false;
    }
    body.strip_suffix("\r\n")
        .or_else(|| body.strip_suffix('\n'))
        == Some(baseline)
}

fn restore_config(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let provider_field = find_managed(managed, PROVIDER_MANAGED_PATH)?;
    let route_field = find_managed(managed, MODEL_PROVIDER_PATH)?;
    let _default_field = find_managed(managed, MODEL_DEFAULT_PATH)?;
    let (style, text) = decode_text(current)?;
    if text.trim().is_empty() || comment_only(&text) {
        // The user replaced the file with comments only; that is their edit.
        return Ok(Some(current.to_vec()));
    }
    let text = yaml::expand_sections(&text, &["providers", "model"])?;
    let document = yaml::parse_client(&text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("Hermes Agent's config.yaml is no longer a mapping; nothing was changed.")
    })?;

    let baseline_parsed = match baseline {
        Some(bytes) => {
            let (_, base_text) = decode_text(bytes)?;
            let base_text = yaml::expand_sections(&base_text, &["providers", "model"])?;
            Some((base_text.clone(), parse_optional_yaml(&base_text)?))
        }
        None => None,
    };
    let baseline_doc = baseline_parsed.as_ref().and_then(|(_, doc)| doc.as_ref());
    let baseline_text = baseline_parsed.as_ref().map(|(text, _)| text.as_str());

    let current_alloto = root
        .get("providers")
        .and_then(|entry| entry.value.as_mapping())
        .and_then(|providers| providers.get(PROVIDER_KEY))
        .and_then(|entry| entry.value.as_mapping());
    let provider_holds = current_alloto.is_some_and(|alloto| {
        let canonical = super::dsh::canonical_node_json(&Node::Mapping(alloto.clone()));
        managed_value_hash(&canonical) == provider_field.value_hash
    });
    let mut body = text.clone();
    let mut changed = false;

    // Provider entry: restore only while the whole entry still proves it is
    // exactly what Alloto wrote.
    if provider_holds {
        body = restore_provider_entry(&body, baseline_doc, baseline_text)?;
        changed = true;
    }

    // Model selection: restore only while `model.provider` still proves the
    // route belongs to Alloto.
    let route_holds = {
        let document = parse_optional_yaml(&body)?;
        let value = document
            .as_ref()
            .and_then(|document| document.root.lookup(&["model", "provider"]))
            .and_then(scalar_text_of)
            .map(managed_value_hash);
        value.as_deref() == Some(route_field.value_hash.as_str())
    };
    if route_holds {
        body = restore_model_entry(&body, baseline_doc, baseline_text)?;
        changed = true;
    }

    if !changed {
        return Ok(Some(current.to_vec()));
    }
    if baseline.is_none() && body.trim().is_empty() {
        return Ok(None);
    }
    if let (Some(bytes), Some(base_text)) = (baseline, baseline_text)
        && matches_baseline_modulo_added_newline(&body, base_text)
    {
        return Ok(Some(bytes.to_vec()));
    }
    // The result must still be the YAML subset Hermes' next edit can parse.
    if !body.trim().is_empty() && !comment_only(&body) {
        yaml::parse_client(&body).map_err(|_| {
            Issue::code(ErrorCode::RecoveryRequired).at_path("Hermes Agent's config.yaml")
        })?;
    }
    Ok(Some(encode_body(&style, &body)))
}

fn baseline_provider_alloto(baseline: Option<&Document>) -> Option<&Entry> {
    baseline?
        .root
        .as_mapping()?
        .get("providers")?
        .value
        .as_mapping()?
        .get(PROVIDER_KEY)
}

fn baseline_root_entry<'a>(baseline: Option<&'a Document>, key: &str) -> Option<&'a Entry> {
    baseline?.root.as_mapping()?.get(key)
}

/// Re-indent a raw baseline snippet to `new_indent` and normalise its line
/// endings to `newline`. Preserves comments, quoting and order.
fn reindent_snippet(
    baseline: &str,
    start: usize,
    end: usize,
    old_indent: usize,
    new_indent: usize,
    newline: &str,
) -> String {
    let raw = &baseline[start.min(baseline.len())..end.min(baseline.len())];
    let trimmed = raw.trim_end_matches('\n').trim_end_matches('\r');
    let had_newline = trimmed.len() != raw.len();
    let lines: Vec<&str> = trimmed.split('\n').collect();
    let mut out = String::new();
    for (index, line) in lines.iter().enumerate() {
        let line = line.trim_end_matches('\r');
        let leading = line.len() - line.trim_start_matches(' ').len();
        let rest = &line[leading..];
        if !rest.is_empty() {
            let adjusted = if new_indent >= old_indent {
                leading + (new_indent - old_indent)
            } else {
                leading.saturating_sub(old_indent - new_indent)
            };
            out.push_str(&" ".repeat(adjusted));
            out.push_str(rest);
        }
        if index + 1 < lines.len() || had_newline {
            out.push_str(newline);
        }
    }
    out
}

fn fit_replacement(mut snippet: String, replaces_to_eof: bool, newline: &str) -> String {
    if !replaces_to_eof && !snippet.ends_with('\n') {
        snippet.push_str(newline);
    }
    snippet
}

fn restore_provider_entry(
    text: &str,
    baseline: Option<&Document>,
    baseline_text: Option<&str>,
) -> Result<String, Issue> {
    let document = yaml::parse_client(text)?;
    let newline = document.newline;
    let root = document
        .root
        .as_mapping()
        .ok_or_else(|| conflict("The config must be a mapping."))?;
    let Some(providers_entry) = root.get("providers") else {
        return Ok(text.to_owned());
    };
    let Some(providers) = providers_entry.value.as_mapping() else {
        return Ok(text.to_owned());
    };
    let Some(alloto_entry) = providers.get(PROVIDER_KEY) else {
        return Ok(text.to_owned());
    };
    let current_indent =
        alloto_entry.key_span.start - yaml::line_start(text, alloto_entry.key_span.start);

    if let (Some(base_text), Some(base_alloto)) =
        (baseline_text, baseline_provider_alloto(baseline))
    {
        let base_indent =
            base_alloto.key_span.start - yaml::line_start(base_text, base_alloto.key_span.start);
        let snippet = fit_replacement(
            reindent_snippet(
                base_text,
                base_alloto.line_start,
                base_alloto.line_end,
                base_indent,
                current_indent,
                newline,
            ),
            alloto_entry.line_end >= text.len(),
            newline,
        );
        return yaml::splice(
            text,
            vec![Edit {
                start: alloto_entry.line_start,
                end: alloto_entry.line_end,
                text: snippet,
            }],
        );
    }

    // No Alloto entry in the baseline: remove the one Alloto added.
    let mut body = yaml::splice(
        text,
        vec![Edit {
            start: alloto_entry.line_start,
            end: alloto_entry.line_end,
            text: String::new(),
        }],
    )?;
    let document = yaml::parse_client(&body)?;
    let root = document
        .root
        .as_mapping()
        .ok_or_else(|| conflict("The config must be a mapping."))?;
    let Some(providers_entry) = root.get("providers") else {
        return Ok(body);
    };
    let empty = match &providers_entry.value {
        Node::Mapping(providers) => providers.entries.is_empty(),
        Node::Scalar(scalar) => scalar.is_null(),
        Node::Sequence(_) => false,
    };
    if !empty {
        return Ok(body);
    }
    // Restore the baseline's `providers` section (for example `providers:
    // null`) or drop the section Alloto created.
    if let (Some(base_text), Some(base_providers)) =
        (baseline_text, baseline_root_entry(baseline, "providers"))
    {
        let base_indent = base_providers.key_span.start
            - yaml::line_start(base_text, base_providers.key_span.start);
        let current_indent = providers_entry.key_span.start
            - yaml::line_start(&body, providers_entry.key_span.start);
        let snippet = fit_replacement(
            reindent_snippet(
                base_text,
                base_providers.line_start,
                base_providers.line_end,
                base_indent,
                current_indent,
                newline,
            ),
            providers_entry.line_end >= body.len(),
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
    Ok(body)
}

fn model_mapping(document: &Document) -> Option<&Mapping> {
    document.root.as_mapping()?.get("model")?.value.as_mapping()
}

/// Replace, insert or remove one `model` field using the baseline's exact
/// source text (comments, quoting and indentation included).
fn apply_model_field(
    body: &str,
    baseline: Option<&Document>,
    baseline_text: Option<&str>,
    key: &str,
) -> Result<String, Issue> {
    let document = yaml::parse_client(body)?;
    let newline = document.newline;
    let root = document
        .root
        .as_mapping()
        .ok_or_else(|| conflict("The config must be a mapping."))?;
    let current_model = root.get("model").and_then(|entry| entry.value.as_mapping());
    let current_entry = current_model.and_then(|model| model.get(key));
    let base_model = baseline.and_then(model_mapping);
    let base_entry = base_model.and_then(|model| model.get(key));

    let base_text = baseline_text;
    match (base_entry, base_text, current_entry, current_model) {
        (Some(base_entry), Some(base_text), Some(current_entry), _) => {
            let base_indent =
                base_entry.key_span.start - yaml::line_start(base_text, base_entry.key_span.start);
            let current_indent =
                current_entry.key_span.start - yaml::line_start(body, current_entry.key_span.start);
            let snippet = fit_replacement(
                reindent_snippet(
                    base_text,
                    base_entry.line_start,
                    base_entry.line_end,
                    base_indent,
                    current_indent,
                    newline,
                ),
                current_entry.line_end >= body.len(),
                newline,
            );
            yaml::splice(
                body,
                vec![Edit {
                    start: current_entry.line_start,
                    end: current_entry.line_end,
                    text: snippet,
                }],
            )
        }
        (Some(base_entry), Some(base_text), None, Some(current_model)) => {
            // Re-introduce a baseline field Alloto removed, at the position
            // matching the baseline's order among current keys.
            let base_entries = &base_model.expect("entry came from mapping").entries;
            let target_position = base_entries
                .iter()
                .position(|entry| entry.key == key)
                .expect("baseline entry exists");
            let base_indent =
                base_entry.key_span.start - yaml::line_start(base_text, base_entry.key_span.start);
            let snippet = reindent_snippet(
                base_text,
                base_entry.line_start,
                base_entry.line_end,
                base_indent,
                current_model.indent,
                newline,
            );
            let mut offset = current_model
                .entries
                .last()
                .map(|entry| entry.line_end)
                .ok_or_else(|| invalid("The model mapping is empty."))?;
            let mut insert_before = None;
            for entry in &current_model.entries {
                let Some(position) = base_entries.iter().position(|base| base.key == entry.key)
                else {
                    continue;
                };
                if position > target_position {
                    insert_before = Some(entry.line_start);
                    break;
                }
                if position < target_position {
                    offset = entry.line_end;
                }
            }
            if let Some(before) = insert_before {
                offset = before;
            }
            insert_at(body, offset, &snippet, newline)
        }
        (None, _, Some(current_entry), _) => yaml::splice(
            body,
            vec![Edit {
                start: current_entry.line_start,
                end: current_entry.line_end,
                text: String::new(),
            }],
        ),
        _ => Ok(body.to_owned()),
    }
}

fn restore_model_entry(
    text: &str,
    baseline: Option<&Document>,
    baseline_text: Option<&str>,
) -> Result<String, Issue> {
    let document = yaml::parse_client(text)?;
    let newline = document.newline;
    let root = document
        .root
        .as_mapping()
        .ok_or_else(|| conflict("The config must be a mapping."))?;
    let Some(model_entry) = root.get("model") else {
        return Ok(text.to_owned());
    };
    let Some(current_model) = model_entry.value.as_mapping() else {
        return Ok(text.to_owned());
    };

    let base_entry = baseline_root_entry(baseline, "model");
    match base_entry.map(|entry| &entry.value) {
        None => {
            // Alloto introduced `model` (and its default/provider fields).
            let mut body = text.to_owned();
            for key in ["provider", "default"] {
                body = remove_model_field_from_body(&body, key)?;
            }
            // If nothing but later user keys remain, keep the mapping; if the
            // mapping itself is empty, remove the `model` key Alloto created.
            let document = yaml::parse_client(&body)?;
            let root = document
                .root
                .as_mapping()
                .ok_or_else(|| conflict("The config must be a mapping."))?;
            let model_empty = root.get("model").is_some_and(|entry| match &entry.value {
                Node::Mapping(model) => model.entries.is_empty(),
                Node::Scalar(scalar) => scalar.is_null(),
                Node::Sequence(_) => false,
            });
            if model_empty {
                let entry = root.get("model").expect("checked above");
                body = yaml::splice(
                    &body,
                    vec![Edit {
                        start: entry.line_start,
                        end: entry.line_end,
                        text: String::new(),
                    }],
                )?;
            }
            Ok(body)
        }
        Some(Node::Scalar(_)) => {
            // The old string form (`model: "provider/model"`). Restoring it is
            // only lossless when no later user settings live in the mapping.
            let extra: Vec<&str> = current_model
                .entries
                .iter()
                .map(|entry| entry.key.as_str())
                .filter(|key| !matches!(*key, "provider" | "default"))
                .collect();
            if !extra.is_empty() {
                return Err(conflict(
                    "Hermes Agent's model section has settings added after Alloto changed it; nothing was changed.",
                ));
            }
            let base_text =
                baseline_text.ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
            let base_entry = base_entry.expect("scalar baseline exists");
            let base_indent =
                base_entry.key_span.start - yaml::line_start(base_text, base_entry.key_span.start);
            let current_indent =
                model_entry.key_span.start - yaml::line_start(text, model_entry.key_span.start);
            let snippet = fit_replacement(
                reindent_snippet(
                    base_text,
                    base_entry.line_start,
                    base_entry.line_end,
                    base_indent,
                    current_indent,
                    newline,
                ),
                model_entry.line_end >= text.len(),
                newline,
            );
            yaml::splice(
                text,
                vec![Edit {
                    start: model_entry.line_start,
                    end: model_entry.line_end,
                    text: snippet,
                }],
            )
        }
        Some(Node::Mapping(_)) => {
            let mut body = text.to_owned();
            // Old provider fields Alloto removed come back only when they are
            // still absent; a value the user re-added later stays. Restore
            // them before removing our default/provider fields so a baseline
            // holding only old fields never passes through an empty mapping.
            for key in OLD_MODEL_FIELDS {
                body = restore_old_model_field(&body, baseline, baseline_text, key)?;
            }
            // Then restore the selection fields from the baseline.
            for key in ["provider", "default"] {
                body = apply_model_field(&body, baseline, baseline_text, key)?;
            }
            Ok(body)
        }
        Some(Node::Sequence(_)) => Ok(text.to_owned()),
    }
}

fn restore_old_model_field(
    body: &str,
    baseline: Option<&Document>,
    baseline_text: Option<&str>,
    key: &str,
) -> Result<String, Issue> {
    let base_entry = baseline
        .and_then(model_mapping)
        .and_then(|model| model.get(key));
    let Some(base_entry) = base_entry else {
        // Alloto never removed a field the baseline did not have.
        return Ok(body.to_owned());
    };
    let base_text = match baseline_text {
        Some(text) => text,
        None => return Ok(body.to_owned()),
    };
    let document = yaml::parse_client(body)?;
    let current_model = model_mapping(&document)
        .ok_or_else(|| conflict("Hermes Agent's model section has an unsupported layout."))?;
    if current_model.get(key).is_some() {
        // The user re-added this field after Alloto replaced the settings.
        return Ok(body.to_owned());
    }
    let newline = document.newline;
    let base_entries = baseline
        .and_then(model_mapping)
        .map(|model| &model.entries)
        .expect("baseline model exists");
    let target_position = base_entries
        .iter()
        .position(|entry| entry.key == key)
        .expect("baseline field exists");
    let base_indent =
        base_entry.key_span.start - yaml::line_start(base_text, base_entry.key_span.start);
    let snippet = reindent_snippet(
        base_text,
        base_entry.line_start,
        base_entry.line_end,
        base_indent,
        current_model.indent,
        newline,
    );
    let mut offset = current_model
        .entries
        .last()
        .map(|entry| entry.line_end)
        .ok_or_else(|| invalid("The model mapping is empty."))?;
    let mut insert_before = None;
    for entry in &current_model.entries {
        let Some(position) = base_entries.iter().position(|base| base.key == entry.key) else {
            continue;
        };
        if position > target_position {
            insert_before = Some(entry.line_start);
            break;
        }
        if position < target_position {
            offset = entry.line_end;
        }
    }
    if let Some(before) = insert_before {
        offset = before;
    }
    insert_at(body, offset, &snippet, newline)
}

fn remove_model_field_from_body(body: &str, key: &str) -> Result<String, Issue> {
    let document = yaml::parse_client(body)?;
    let Some(entry) = model_mapping(&document).and_then(|model| model.get(key)) else {
        return Ok(body.to_owned());
    };
    yaml::splice(
        body,
        vec![Edit {
            start: entry.line_start,
            end: entry.line_end,
            text: String::new(),
        }],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";

    fn client_id() -> &'static str {
        crate::CLIENTS
            .iter()
            .find(|client| client.display_name == "Hermes Agent")
            .expect("Hermes Agent is registered")
            .id
    }

    fn key() -> ApiKey {
        ApiKey::parse(KEY).unwrap()
    }

    fn models() -> Vec<Model> {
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

    fn wire<'a>(key: &'a ApiKey, endpoint: &'a Endpoint, models: &'a [Model]) -> Wire<'a> {
        Wire {
            key,
            endpoint,
            models,
            menu: None,
        }
    }

    fn context(temp: &tempfile::TempDir, platform: Platform) -> TargetContext {
        test_context(
            client_id(),
            &temp.path().join("home"),
            &temp.path().join("state"),
            platform,
        )
    }

    fn plan_for(context: &TargetContext) -> Result<Plan, Issue> {
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        plan(
            &ReadContext::native(context),
            &wire(&key, &endpoint, &models),
        )
    }

    fn write_file(context: &TargetContext, name: &str, bytes: &[u8]) {
        let path = folder(context).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn plan_text(plan: &Plan, name: &str) -> String {
        let write = plan
            .writes
            .iter()
            .find(|write| write.path.file_name().and_then(|n| n.to_str()) == Some(name))
            .unwrap();
        String::from_utf8(write.bytes.clone()).unwrap()
    }

    fn apply_and_undo(context: &TargetContext) -> (String, String, Vec<u8>, Vec<u8>) {
        let config = config_path(context);
        let env = env_path(context);
        let before_config = std::fs::read(&config).ok();
        let before_env = std::fs::read(&env).ok();
        let plan = plan_for(context).unwrap();
        let config_write = plan.writes.iter().find(|w| w.path == config).unwrap();
        let env_write = plan.writes.iter().find(|w| w.path == env).unwrap();
        let applied_config = config_write.bytes.clone();
        let applied_env = env_write.bytes.clone();
        assert!(config_write.private && env_write.private);
        assert_eq!(config_write.format, ManagedFormat::HermesAgent);
        assert_eq!(env_write.format, ManagedFormat::HermesAgent);
        let restored_config = restore(
            &applied_config,
            before_config.as_deref(),
            &config_write.managed,
        )
        .unwrap();
        let restored_env =
            restore(&applied_env, before_env.as_deref(), &env_write.managed).unwrap();
        if let Some(bytes) = &before_config {
            assert_eq!(restored_config.as_ref(), Some(bytes), "config exact undo");
        } else {
            assert_eq!(restored_config, None, "created config removed");
        }
        if let Some(bytes) = &before_env {
            assert_eq!(restored_env.as_ref(), Some(bytes), "env exact undo");
        } else {
            assert_eq!(restored_env, None, "created env removed");
        }
        (
            String::from_utf8(applied_config).unwrap(),
            String::from_utf8(applied_env).unwrap(),
            before_config.unwrap_or_default(),
            before_env.unwrap_or_default(),
        )
    }

    #[test]
    fn creates_both_private_files_with_block_yaml_and_dotenv() {
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        assert!(plan.writes.iter().all(|write| write.private));
        assert!(plan.writes.iter().all(|write| !write.path.exists()));
        assert_eq!(
            config_path(&context),
            context.home.join(".hermes/config.yaml")
        );
        assert_eq!(env_path(&context), context.home.join(".hermes/.env"));

        let config = plan_text(&plan, "config.yaml");
        assert_eq!(
            config,
            "providers:\n  alloto:\n    name: Alloto\n    api: https://api.alloto.ai/v1\n    key_env: ALLOTO_API_KEY\n    transport: chat_completions\n    models:\n      - deepseek-sample\n      - claude-sample\n      - gpt-sample\nmodel:\n  default: deepseek-sample\n  provider: custom:alloto\n"
        );
        assert!(
            !config.contains("{") && !config.contains("["),
            "block style only"
        );
        assert_eq!(plan_text(&plan, ".env"), format!("ALLOTO_API_KEY={KEY}\n"));
        assert!(
            plan.writes[0]
                .managed
                .iter()
                .any(|field| field.path == PROVIDER_MANAGED_PATH)
        );
        assert!(
            plan.writes[0]
                .managed
                .iter()
                .any(|field| field.path == MODEL_PROVIDER_PATH)
        );
        assert!(
            plan.writes[0]
                .managed
                .iter()
                .any(|field| field.path == MODEL_DEFAULT_PATH)
        );
        assert_eq!(
            plan.writes[1]
                .managed
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            [ENV_MANAGED_PATH]
        );
        // Full entry proof, not a URL-only marker.
        let provider_field = plan.writes[0]
            .managed
            .iter()
            .find(|field| field.path == PROVIDER_MANAGED_PATH)
            .unwrap();
        assert_ne!(
            provider_field.value_hash,
            managed_value_hash("https://api.alloto.ai/v1")
        );
        // Planning creates nothing.
        assert!(!folder(&context).exists());
    }

    #[test]
    fn empty_and_comment_only_files_are_extended_and_created_files_disappear() {
        for (config, env) in [
            ("", ""),
            ("# keep me\n# second\n", "# env comment\n# another\n"),
            ("\n", ""),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", config.as_bytes());
            write_file(&context, ".env", env.as_bytes());
            let (after_config, after_env, _, _) = apply_and_undo(&context);
            assert!(after_config.starts_with(config), "{after_config:?}");
            assert!(
                after_config.contains("providers:\n  alloto:\n"),
                "{after_config}"
            );
            assert!(
                after_config
                    .contains("model:\n  default: deepseek-sample\n  provider: custom:alloto\n"),
                "{after_config}"
            );
            assert!(after_env.starts_with(env), "{after_env:?}");
            assert!(
                after_env.contains(&format!("ALLOTO_API_KEY={KEY}\n")),
                "{after_env}"
            );
        }
    }

    #[test]
    fn existing_comments_other_providers_custom_providers_and_order_survive() {
        let before = "# user header\nmodel:\n  provider: other\n  default: other-model\n  base_url: https://other.example.invalid/v1\n  api_key: ${OTHER_KEY} # old key\n  context_length: 128000\n  reasoning_effort: high\n# keep this comment\nproviders:\n  other:\n    name: Other\n    api: https://other.example.invalid/v1\n    key_env: OTHER_KEY\n    transport: chat_completions\n    models:\n      - other-model\ncustom_providers:\n  - name: Legacy\n    base_url: https://legacy.example.invalid/v1\n    key_env: LEGACY_KEY\ntheme: dark\n";
        let env_before =
            "# my env\nexport OTHER_KEY=keep-me\nALLOTO_API_KEY=old-value\nQUOTED=\"a # b\"\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        write_file(&context, ".env", env_before.as_bytes());
        let (after_config, after_env, _, _) = apply_and_undo(&context);
        assert!(
            after_config.starts_with("# user header\n"),
            "{after_config}"
        );
        assert!(
            after_config.contains("  provider: custom:alloto\n"),
            "{after_config}"
        );
        assert!(
            after_config.contains("  default: deepseek-sample\n"),
            "{after_config}"
        );
        assert!(
            after_config.contains("  reasoning_effort: high\n"),
            "{after_config}"
        );
        assert!(
            !after_config.contains("base_url: https://other.example.invalid/v1"),
            "{after_config}"
        );
        assert!(
            !after_config.contains("api_key: ${OTHER_KEY}"),
            "{after_config}"
        );
        assert!(!after_config.contains("context_length"), "{after_config}");
        assert!(
            after_config.contains("# keep this comment\n"),
            "{after_config}"
        );
        assert!(
            after_config.contains("  other:\n    name: Other\n"),
            "{after_config}"
        );
        assert!(after_config.contains("custom_providers:\n  - name: Legacy\n    base_url: https://legacy.example.invalid/v1\n"), "{after_config}");
        assert!(after_config.contains("theme: dark\n"), "{after_config}");
        assert!(after_config.contains("  alloto:\n    name: Alloto\n    api: https://api.alloto.ai/v1\n    key_env: ALLOTO_API_KEY\n    transport: chat_completions\n    models:\n      - deepseek-sample\n      - claude-sample\n      - gpt-sample\n"), "{after_config}");
        assert_eq!(
            after_env,
            format!("# my env\nexport OTHER_KEY=keep-me\nALLOTO_API_KEY={KEY}\nQUOTED=\"a # b\"\n")
        );
    }

    #[test]
    fn existing_alloto_and_model_string_form_round_trip() {
        let before = "model: \"other/old-model\" # old string form\nproviders:\n  alloto:\n    name: Mine\n    api: https://old.example.invalid/v1\n    key_env: OLD_KEY\n    models:\n      - old-model\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let (after_config, _, _, _) = apply_and_undo(&context);
        assert!(
            after_config.contains(
                "model: # old string form\n  default: deepseek-sample\n  provider: custom:alloto\n"
            ),
            "{after_config}"
        );
        assert!(
            after_config.contains("providers:\n  alloto:\n    name: Alloto\n"),
            "{after_config}"
        );
        assert!(!after_config.contains("OLD_KEY"), "{after_config}");
    }

    #[test]
    fn model_string_form_restores_after_later_unrelated_edit() {
        let before = "model: \"other/old-model\"\nproviders:\n  alloto:\n    name: Mine\n    api: https://old.example.invalid/v1\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        let edited = format!("{applied}# later edit\ntheme: dark\n");
        let restored = restore(edited.as_bytes(), Some(before.as_bytes()), &write.managed)
            .unwrap()
            .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("model: \"other/old-model\"\n"), "{text}");
        assert!(
            text.contains("providers:\n  alloto:\n    name: Mine\n"),
            "{text}"
        );
        assert!(text.contains("# later edit\ntheme: dark\n"), "{text}");
    }

    #[test]
    fn old_model_fields_return_at_their_baseline_position_when_user_edited_elsewhere() {
        let before = "model:\n  base_url: https://other.example.invalid/v1\n  provider: other\n  default: other-model\n  api_key: old-key # old\n  context_length: 128000\ntheme: dark\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        let edited = format!("{applied}later: yes\n");
        let restored = restore(edited.as_bytes(), Some(before.as_bytes()), &write.managed)
            .unwrap()
            .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.starts_with("model:\n  base_url: https://other.example.invalid/v1\n  provider: other\n  default: other-model\n  api_key: old-key # old\n  context_length: 128000\ntheme: dark\n"), "{text}");
        assert!(text.ends_with("later: yes\n"), "{text}");
        assert!(!text.contains("alloto"), "{text}");
    }

    #[test]
    fn bom_and_crlf_are_preserved_in_both_files() {
        let config_before = b"\xef\xbb\xbf# keep\r\nproviders:\r\n  other:\r\n    api: https://other.example.invalid/v1\r\n";
        let env_before = b"\xef\xbb\xbfOTHER_KEY=keep\r\nALLOTO_API_KEY=old\r\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", config_before);
        write_file(&context, ".env", env_before);
        let plan = plan_for(&context).unwrap();
        let config_write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        assert!(config_write.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let config_text = String::from_utf8(config_write.bytes.clone()).unwrap();
        assert!(config_text.contains("\r\n"));
        assert!(!config_text.replace("\r\n", "").contains('\n'));
        assert!(config_text.contains("  alloto:\r\n"), "{config_text:?}");
        let env_write = plan
            .writes
            .iter()
            .find(|w| w.path == env_path(&context))
            .unwrap();
        assert!(env_write.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let env_text = String::from_utf8(env_write.bytes.clone()).unwrap();
        assert!(env_text.contains(&format!("ALLOTO_API_KEY={KEY}\r\n")));
        assert!(!env_text.replace("\r\n", "").contains('\n'));
        let undo_env = restore(&env_write.bytes, Some(env_before), &env_write.managed)
            .unwrap()
            .unwrap();
        assert_eq!(undo_env, env_before);
    }

    #[test]
    fn windows_default_and_hermes_home_override_paths() {
        let temp = test_tempdir();
        let windows = context(&temp, Platform::Windows);
        assert_eq!(
            config_path(&windows),
            windows.home.join("AppData/Local/hermes/config.yaml")
        );
        let custom = temp.path().join("custom-hermes");
        let mut overridden = context(&temp, Platform::MacOs);
        overridden.dirs.insert(client_id(), custom.clone());
        assert_eq!(config_path(&overridden), custom.join("config.yaml"));
        assert_eq!(env_path(&overridden), custom.join(".env"));
        assert_eq!(
            paths(&overridden),
            [custom.join("config.yaml"), custom.join(".env")]
        );
    }

    #[test]
    fn env_quotes_special_values_and_preserves_other_lines() {
        for special in [
            "sk-a#b",
            "sk-a\"b",
            "sk-a'b",
            "sk-a\\b",
            "sk-a$b",
            "sk-a#b\"c'd\\e$f",
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, ".env", b"# keep\nOTHER=1\n");
            let key = ApiKey::parse(special).unwrap();
            let endpoint = Endpoint::production();
            let models = models();
            let plan = plan(
                &ReadContext::native(&context),
                &wire(&key, &endpoint, &models),
            )
            .unwrap();
            let env_text = plan_text(&plan, ".env");
            assert!(env_text.starts_with("# keep\nOTHER=1\n"), "{env_text:?}");
            let assignment = parse_env_assignments(&env_text, KEY_ENV).unwrap();
            assert_eq!(assignment.len(), 1);
            let raw = &env_text[assignment[0].value_start..assignment[0].content_end];
            assert_eq!(parse_env_value(raw), special, "{raw:?}");
            if special.contains('#') || special.contains('"') || special.contains('\'') {
                assert!(raw.starts_with('"') && raw.ends_with('"'), "{raw:?}");
            }
        }
    }

    #[test]
    fn env_dollar_brace_interpolation_is_refused_without_writes() {
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, ".env", b"OTHER=1\n");
        let key = ApiKey::parse("sk-${HOME}").unwrap();
        let endpoint = Endpoint::production();
        let models = models();
        let error = plan(
            &ReadContext::native(&context),
            &wire(&key, &endpoint, &models),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(env_path(&context)).unwrap(), b"OTHER=1\n");
        assert!(!config_path(&context).exists());
    }

    #[test]
    fn env_user_edits_after_replace_are_preserved() {
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, ".env", b"OTHER=1\nALLOTO_API_KEY=old\n");
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == env_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        // Later edit to another line only: old ALLOTO_API_KEY value comes back.
        let edited = format!("{}NEW_VAR=keep\n", applied.replace("OTHER=1", "OTHER=2"));
        let restored = restore(
            edited.as_bytes(),
            Some(b"OTHER=1\nALLOTO_API_KEY=old\n"),
            &write.managed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            String::from_utf8(restored).unwrap(),
            "OTHER=2\nALLOTO_API_KEY=old\nNEW_VAR=keep\n"
        );
        // Later edit to the managed key itself: leave it untouched.
        let edited = applied.replace(KEY, "user-rotated-key");
        let restored = restore(
            edited.as_bytes(),
            Some(b"OTHER=1\nALLOTO_API_KEY=old\n"),
            &write.managed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(String::from_utf8(restored).unwrap(), edited);
    }

    #[test]
    fn undo_preserves_edited_dotenv_comment_and_layout() {
        let baseline = "\u{feff}OTHER=\"first\r\nclosing\" # raw\r\nexport 'ALLOTO_API_KEY' = 'old token' # original";
        for (baseline, edited, expected) in [
            (
                Some(baseline),
                "\u{feff}OTHER=\"first\r\nclosing\" # raw\r\n\tALLOTO_API_KEY = {key}\t # keep",
                "\u{feff}OTHER=\"first\r\nclosing\" # raw\r\n\tALLOTO_API_KEY = 'old token'\t # keep",
            ),
            (
                None,
                "  export ALLOTO_API_KEY={key}  # keep\r\n",
                "  # keep\r\n",
            ),
            (
                Some("\u{feff}OTHER=\"a\r\nb\""),
                "\u{feff}OTHER=\"a\r\nb\"\r\nALLOTO_API_KEY={key} # keep",
                "\u{feff}OTHER=\"a\r\nb\"\r\n# keep",
            ),
            (
                Some("ALLOTO_API_KEY=#old"),
                "ALLOTO_API_KEY = \"{key}\"# keep\n",
                "ALLOTO_API_KEY = '#old'# keep\n",
            ),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            if let Some(baseline) = baseline {
                write_file(&context, ".env", baseline.as_bytes());
            }
            let plan = plan_for(&context).unwrap();
            let write = plan
                .writes
                .iter()
                .find(|w| w.path == env_path(&context))
                .unwrap();
            let restored = restore(
                edited.replace("{key}", KEY).as_bytes(),
                baseline.map(str::as_bytes),
                &write.managed,
            )
            .unwrap()
            .unwrap();
            assert_eq!(String::from_utf8(restored).unwrap(), expected);
        }
    }

    #[test]
    fn dotenv_nul_is_not_accepted_as_an_independent_alias() {
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        let config = b"providers:\n  relay:\n    api: https://foreign.example.invalid/v1\n    key_env: RELAY_KEY\n";
        let env = b"ALLOTO_API_KEY=synthetic-old\nREL\0AY_KEY=${ALLOTO_API_KEY}\n";
        write_file(&context, "config.yaml", config);
        write_file(&context, ".env", env);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(config_path(&context)).unwrap(), config);
        assert_eq!(std::fs::read(env_path(&context)).unwrap(), env);
    }

    #[test]
    fn env_duplicate_or_multiline_assignments_conflict() {
        for text in [
            "ALLOTO_API_KEY=one\nALLOTO_API_KEY=two\n",
            "ALLOTO_API_KEY=\"line one\nline two\"\n",
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, ".env", text.as_bytes());
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{text:?}");
            assert_eq!(std::fs::read_to_string(env_path(&context)).unwrap(), text);
            assert!(!config_path(&context).exists());
        }
    }

    #[test]
    fn unsupported_yaml_anchors_flow_and_malformed_are_zero_write() {
        for (fixture, code) in [
            (
                "providers: &a\n  other:\n    api: https://other.example.invalid/v1\n",
                ErrorCode::Conflict,
            ),
            (
                "providers: { alloto: { name: Alloto } }\n",
                ErrorCode::Conflict,
            ),
            ("model: [a, b]\n", ErrorCode::Conflict),
            ("providers: !tag\n  other: 1\n", ErrorCode::Conflict),
            ("providers:\n  bad: [\n", ErrorCode::InvalidConfig),
            ("- a\n- b\n", ErrorCode::Conflict),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", fixture.as_bytes());
            write_file(&context, ".env", b"OTHER=1\n");
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, code, "{fixture:?}: {error:?}");
            assert_eq!(
                std::fs::read(config_path(&context)).unwrap(),
                fixture.as_bytes()
            );
            assert_eq!(std::fs::read(env_path(&context)).unwrap(), b"OTHER=1\n");
        }
    }

    #[test]
    fn shared_alloto_api_key_references_conflict_with_actionable_path() {
        for (label, fixture) in [
            (
                "providers.other",
                "providers:\n  other:\n    name: Other\n    api: https://other.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
            (
                "custom_providers[0]",
                "custom_providers:\n  - name: Old\n    base_url: https://old.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
            (
                "auxiliary.vision",
                "auxiliary:\n  vision:\n    provider: custom\n    model: vision-model\n    base_url: https://vision.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
            (
                "model_aliases.fast",
                "model_aliases:\n  fast:\n    model: fast-model\n    provider: custom\n    base_url: https://fast.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
            (
                "delegation",
                "delegation:\n  provider: custom\n  model: sub-model\n  base_url: https://sub.example.invalid/v1\n  api_key: ${ALLOTO_API_KEY}\n",
            ),
            (
                "fallback_model[0]",
                "fallback_model:\n  - provider: custom\n    model: backup\n    base_url: https://backup.example.invalid/v1\n    api_key_env: ALLOTO_API_KEY\n",
            ),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", fixture.as_bytes());
            write_file(&context, ".env", b"OTHER=1\n");
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{fixture}");
            assert!(error.message.contains(label), "{}", error.message);
            assert!(
                error.message.contains("ALLOTO_API_KEY"),
                "{}",
                error.message
            );
            assert!(
                error.message.to_lowercase().contains("nothing was changed"),
                "{}",
                error.message
            );
            assert_eq!(
                std::fs::read(config_path(&context)).unwrap(),
                fixture.as_bytes()
            );
            assert_eq!(std::fs::read(env_path(&context)).unwrap(), b"OTHER=1\n");
        }
    }

    #[test]
    fn same_endpoint_reference_and_owned_model_old_reference_are_allowed() {
        let fixture = "providers:\n  relay:\n    api: https://api.alloto.ai/v1\n    key_env: ALLOTO_API_KEY\nauxiliary:\n  vision:\n    provider: custom:alloto\n    model: vision-model\nmodel:\n  provider: custom\n  default: old\n  base_url: https://old.example.invalid/v1\n  api_key: ${ALLOTO_API_KEY}\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", fixture.as_bytes());
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        let after = plan_text(&plan, "config.yaml");
        assert!(after.contains("providers:\n  relay:\n    api: https://api.alloto.ai/v1\n    key_env: ALLOTO_API_KEY\n  alloto:\n"), "{after}");
        assert!(!after.contains("old.example.invalid"), "{after}");
    }

    #[test]
    fn provider_endpoint_precedence_matches_official_sections() {
        // Hermes v1.1.1 `providers.<name>` resolves api > url > base_url, while
        // legacy `custom_providers` normalises base_url > url > api. Auxiliary,
        // fallback, model-alias and delegation blocks read base_url only.
        for (label, fixture) in [
            (
                "providers.relay",
                "providers:\n  relay:\n    name: Relay\n    base_url: https://api.alloto.ai/v1\n    api: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
            (
                "providers.relay",
                "providers:\n  relay:\n    name: Relay\n    base_url: https://api.alloto.ai/v1\n    url: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
            (
                "custom_providers[0]",
                "custom_providers:\n  - name: Legacy\n    base_url: https://foreign.example.invalid/v1\n    api: https://api.alloto.ai/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
            (
                "auxiliary.vision",
                "auxiliary:\n  vision:\n    provider: custom\n    model: vision\n    api: https://api.alloto.ai/v1\n    key_env: ALLOTO_API_KEY\n",
            ),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", fixture.as_bytes());
            write_file(&context, ".env", b"OTHER=1\n");
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{fixture}");
            assert!(error.message.contains(label), "{}", error.message);
            assert!(
                error.message.contains("ALLOTO_API_KEY"),
                "{}",
                error.message
            );
            assert_eq!(
                std::fs::read(config_path(&context)).unwrap(),
                fixture.as_bytes()
            );
            assert_eq!(std::fs::read(env_path(&context)).unwrap(), b"OTHER=1\n");
        }

        for fixture in [
            // providers.<name>: api wins and points at Alloto; foreign base_url is unused.
            "providers:\n  relay:\n    api: https://api.alloto.ai/v1\n    base_url: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            // providers.<name>: an empty api falls through to base_url.
            "providers:\n  relay:\n    api: \"\"\n    base_url: https://api.alloto.ai/v1\n    key_env: ALLOTO_API_KEY\n",
            // custom_providers: base_url wins and points at Alloto; foreign api is unused.
            "custom_providers:\n  - name: Legacy\n    base_url: https://api.alloto.ai/v1\n    api: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
            // auxiliary: base_url wins; api is not an auxiliary route field.
            "auxiliary:\n  vision:\n    provider: custom\n    model: vision\n    base_url: https://api.alloto.ai/v1\n    api: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n",
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", fixture.as_bytes());
            write_file(&context, ".env", b"OTHER=1\n");
            let plan = plan_for(&context).unwrap_or_else(|error| panic!("{fixture}: {error:?}"));
            assert_eq!(plan.writes.len(), 2, "{fixture}");
        }

        // Undo uses the same per-section precedence preflight.
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, ".env", b"OTHER=1\n");
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        let edited = applied.replace(
            "providers:\n  alloto:\n",
            "providers:\n  relay:\n    name: Relay\n    base_url: https://api.alloto.ai/v1\n    api: https://foreign.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n  alloto:\n",
        );
        let restored = restore(edited.as_bytes(), None, &write.managed).unwrap();
        let error = validate_undo_pair(
            [&config_path(&context), &env_path(&context)],
            [
                restored.as_deref(),
                Some(b"ALLOTO_API_KEY=synthetic-saved\n"),
            ],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(
            error.message.contains("providers.relay"),
            "{}",
            error.message
        );
    }

    #[test]
    fn dotenv_alias_dependencies_are_checked_for_foreign_credentials() {
        for (label, fixture, env_text) in [
            // key_env names a derived .env alias of ALLOTO_API_KEY.
            (
                "providers.relay",
                "providers:\n  relay:\n    api: https://foreign.example.invalid/v1\n    key_env: RELAY_KEY\n",
                "RELAY_KEY=${ALLOTO_API_KEY}\n",
            ),
            // Transitive .env alias.
            (
                "providers.relay",
                "providers:\n  relay:\n    api: https://foreign.example.invalid/v1\n    key_env: RELAY_KEY\n",
                "MID=${ALLOTO_API_KEY}\nRELAY_KEY=${MID}\n",
            ),
            // Default-form alias still depends on ALLOTO_API_KEY.
            (
                "providers.relay",
                "providers:\n  relay:\n    api: https://foreign.example.invalid/v1\n    key_env: RELAY_KEY\n",
                "RELAY_KEY=${ALLOTO_API_KEY:-fallback}\n",
            ),
            // Indirect config expansion through ${env:...}.
            (
                "providers.relay",
                "providers:\n  relay:\n    api: https://foreign.example.invalid/v1\n    api_key: ${env:RELAY_KEY}\n",
                "MID=${ALLOTO_API_KEY}\nRELAY_KEY=${MID}\n",
            ),
            // key_env itself is resolved through a .env alias to the variable name.
            (
                "providers.relay",
                "providers:\n  relay:\n    api: https://foreign.example.invalid/v1\n    key_env: ${RELAY_ALIAS}\n",
                "RELAY_ALIAS=${KEY_NAME}\nKEY_NAME=ALLOTO_API_KEY\n",
            ),
            // Endpoint alias chain to an external origin, with new-style api precedence.
            (
                "providers.relay",
                "providers:\n  relay:\n    base_url: https://api.alloto.ai/v1\n    api: ${RELAY_URL}\n    key_env: ALLOTO_API_KEY\n",
                "ORIGIN=https://foreign.example.invalid/v1\nRELAY_URL=${ORIGIN}\n",
            ),
            // Unresolvable endpoint reference is not proof of the Alloto endpoint.
            (
                "providers.relay",
                "providers:\n  relay:\n    api: ${UNKNOWN_ORIGIN}\n    key_env: ALLOTO_API_KEY\n",
                "OTHER=1\n",
            ),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", fixture.as_bytes());
            write_file(&context, ".env", env_text.as_bytes());
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{fixture}\n{env_text}");
            assert!(error.message.contains(label), "{}", error.message);
            assert!(
                error.message.contains("ALLOTO_API_KEY"),
                "{}",
                error.message
            );
            assert_eq!(
                std::fs::read(config_path(&context)).unwrap(),
                fixture.as_bytes()
            );
            assert_eq!(
                std::fs::read(env_path(&context)).unwrap(),
                env_text.as_bytes()
            );
        }

        for (fixture, env_text) in [
            // Endpoint alias resolves to the Alloto endpoint.
            (
                "providers:\n  relay:\n    api: ${RELAY_URL}\n    key_env: ALLOTO_API_KEY\n",
                "RELAY_URL=https://api.alloto.ai/v1\n",
            ),
            // A foreign relay with its own aliased key is untouched.
            (
                "providers:\n  relay:\n    api: https://foreign.example.invalid/v1\n    key_env: RELAY_KEY\n",
                "RELAY_KEY=foreign-own-key\n",
            ),
            // A derived alias is allowed when it points at the Alloto endpoint.
            (
                "providers:\n  relay:\n    api: https://api.alloto.ai/v1\n    key_env: RELAY_KEY\n",
                "MID=${ALLOTO_API_KEY}\nRELAY_KEY=${MID}\n",
            ),
            // key_env via an alias that expands to the variable name, on Alloto.
            (
                "providers:\n  relay:\n    api: https://api.alloto.ai/v1\n    key_env: ${RELAY_ALIAS}\n",
                "RELAY_ALIAS=${KEY_NAME}\nKEY_NAME=ALLOTO_API_KEY\n",
            ),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", fixture.as_bytes());
            write_file(&context, ".env", env_text.as_bytes());
            let plan = plan_for(&context)
                .unwrap_or_else(|error| panic!("{fixture}\n{env_text}: {error:?}"));
            assert_eq!(plan.writes.len(), 2, "{fixture}\n{env_text}");
        }
    }

    #[test]
    fn env_fake_assignment_inside_multiline_value_is_not_the_target() {
        let before =
            "# keep\nOTHER=\"first line\nALLOTO_API_KEY=inside-the-quoted-value\nlast line\"\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, ".env", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let after = plan_text(&plan, ".env");
        assert_eq!(after, format!("{before}ALLOTO_API_KEY={KEY}\n"));
        assert_eq!(
            std::fs::read(env_path(&context)).unwrap(),
            before.as_bytes()
        );
        let (_, applied, _, _) = apply_and_undo(&context);
        assert_eq!(applied, format!("{before}ALLOTO_API_KEY={KEY}\n"));
    }

    #[test]
    fn env_fake_assignment_with_real_target_replaces_only_the_real_line() {
        let before = "OTHER=\"first line\nALLOTO_API_KEY=inside-the-quoted-value\nlast line\"\nALLOTO_API_KEY=old # keep comment\n";
        let expected = "OTHER=\"first line\nALLOTO_API_KEY=inside-the-quoted-value\nlast line\"\nALLOTO_API_KEY=SYNTHETIC-NOT-A-KEY # keep comment\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, ".env", before.as_bytes());
        let (_, applied, _, before_after) = apply_and_undo(&context);
        assert_eq!(applied, expected);
        assert_eq!(before_after, before.as_bytes());
    }

    #[test]
    fn undo_ignores_fake_assignment_inside_multiline_value() {
        let field = vec![managed(ENV_MANAGED_PATH, KEY)];
        let fake_only = format!("OTHER=\"line\nALLOTO_API_KEY={KEY}\nline\"\n");
        let restored = restore(fake_only.as_bytes(), None, &field).unwrap();
        assert_eq!(
            restored,
            Some(fake_only.clone().into_bytes()),
            "a fake line inside a quoted value must not be treated as the target"
        );
        let with_real =
            format!("OTHER=\"line\nALLOTO_API_KEY={KEY}\nline\"\nALLOTO_API_KEY={KEY}\n");
        let restored = restore(with_real.as_bytes(), None, &field).unwrap();
        assert_eq!(
            restored.map(|bytes| String::from_utf8(bytes).unwrap()),
            Some(format!("OTHER=\"line\nALLOTO_API_KEY={KEY}\nline\"\n")),
            "only the real assignment is removed"
        );
    }

    #[test]
    fn env_ambiguous_multiline_syntax_conflicts_on_plan_and_undo() {
        for text in [
            "OTHER=\"unterminated\nALLOTO_API_KEY=old\n",
            "OTHER=\"ok\" trailing\nALLOTO_API_KEY=old\n",
            "OTHER='unterminated\nALLOTO_API_KEY=old\n",
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, ".env", text.as_bytes());
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{text:?}: {error:?}");
            assert_eq!(std::fs::read(env_path(&context)).unwrap(), text.as_bytes());
            assert!(!config_path(&context).exists());
            let field = vec![managed(ENV_MANAGED_PATH, KEY)];
            let error = restore(text.as_bytes(), None, &field).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{text:?}: {error:?}");
        }
    }

    #[test]
    fn undo_after_user_changed_route_keeps_their_model_but_removes_our_provider() {
        let before = "model:\n  provider: other\n  default: other-model\n  base_url: https://other.example.invalid/v1\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        let edited = applied.replace("provider: custom:alloto", "provider: anthropic");
        let restored = restore(edited.as_bytes(), Some(before.as_bytes()), &write.managed)
            .unwrap()
            .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("provider: anthropic\n"), "{text}");
        assert!(text.contains("default: deepseek-sample\n"), "{text}");
        assert!(!text.contains("providers:"), "{text}");
        assert!(!text.contains("alloto"), "{text}");
    }

    #[test]
    fn undo_after_user_rewrote_provider_leaves_their_entry_and_restores_model() {
        let before = "model:\n  provider: other\n  default: other-model\n  brand_new: keep\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        let edited = applied.replace(
            "https://api.alloto.ai/v1",
            "https://mine.example.invalid/v1",
        );
        let restored = restore(edited.as_bytes(), Some(before.as_bytes()), &write.managed)
            .unwrap()
            .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(
            text.contains("api: https://mine.example.invalid/v1\n"),
            "{text}"
        );
        assert!(
            text.contains("provider: other\n  default: other-model\n  brand_new: keep\n"),
            "{text}"
        );
    }

    #[test]
    fn undo_refuses_when_another_block_now_shares_alloto_api_key() {
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, ".env", b"OTHER=1\n");
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        let edited = format!(
            "{applied}auxiliary:\n  vision:\n    provider: custom\n    model: vision\n    base_url: https://vision.example.invalid/v1\n    key_env: ALLOTO_API_KEY\n"
        );
        let restored = restore(edited.as_bytes(), None, &write.managed).unwrap();
        let error = validate_undo_pair(
            [&config_path(&context), &env_path(&context)],
            [
                restored.as_deref(),
                Some(b"ALLOTO_API_KEY=synthetic-saved\n"),
            ],
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(
            error.message.contains("auxiliary.vision"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("ALLOTO_API_KEY"),
            "{}",
            error.message
        );
    }

    #[test]
    fn address_reads_provider_api_and_detection_paths() {
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        assert_eq!(address(&context), None);
        write_file(
            &context,
            "config.yaml",
            b"providers:\n  alloto:\n    api: https://api.alloto.ai/v1\n",
        );
        assert_eq!(
            address(&context),
            Some("https://api.alloto.ai/v1".to_owned())
        );
    }

    #[test]
    fn replace_then_undo_and_later_user_edit_round_trip() {
        let before_config =
            "# mine\nproviders:\n  other:\n    api: https://other.example.invalid/v1\n";
        let before_env = "# env\nOTHER=1\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before_config.as_bytes());
        write_file(&context, ".env", before_env.as_bytes());
        let plan = plan_for(&context).unwrap();
        let cw = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let ew = plan
            .writes
            .iter()
            .find(|w| w.path == env_path(&context))
            .unwrap();
        let applied_config = String::from_utf8(cw.bytes.clone()).unwrap();
        let applied_env = String::from_utf8(ew.bytes.clone()).unwrap();
        // Later user edit: a new top-level setting and a new env line.
        let edited_config = format!("{applied_config}theme: dark\n");
        let edited_env = format!("{applied_env}NEW_VAR=keep\n");
        let restored_config = restore(
            edited_config.as_bytes(),
            Some(before_config.as_bytes()),
            &cw.managed,
        )
        .unwrap()
        .unwrap();
        let restored_env = restore(
            edited_env.as_bytes(),
            Some(before_env.as_bytes()),
            &ew.managed,
        )
        .unwrap()
        .unwrap();
        let config_text = String::from_utf8(restored_config).unwrap();
        assert!(
            config_text.contains("  other:\n    api: https://other.example.invalid/v1\n"),
            "{config_text}"
        );
        assert!(!config_text.contains("alloto"), "{config_text}");
        assert!(config_text.ends_with("theme: dark\n"), "{config_text}");
        assert_eq!(
            String::from_utf8(restored_env).unwrap(),
            "# env\nOTHER=1\nNEW_VAR=keep\n"
        );
    }

    #[test]
    fn fixtures_are_what_a_write_produces_and_an_undo_takes_back() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hermes");
        for (case, platform) in [
            ("commented-other-provider", Platform::MacOs),
            ("existing-alloto", Platform::MacOs),
            ("model-string", Platform::MacOs),
            ("empty-files", Platform::MacOs),
            ("windows-bom-crlf", Platform::Windows),
            ("multiline-other-value", Platform::MacOs),
            ("multiline-fake-only", Platform::MacOs),
        ] {
            let rel = if platform == Platform::Windows {
                "AppData/Local/hermes"
            } else {
                ".hermes"
            };
            let read = |tree: &str, name: &str| {
                std::fs::read(fixtures.join(case).join(tree).join(rel).join(name)).unwrap()
            };
            let temp = test_tempdir();
            let context = context(&temp, platform);
            let target_config = config_path(&context);
            let target_env = env_path(&context);
            assert!(
                target_config.ends_with(format!("{rel}/config.yaml")),
                "{case}: {target_config:?}"
            );
            let before_config = read("before", "config.yaml");
            let before_env = read("before", ".env");
            std::fs::create_dir_all(target_config.parent().unwrap()).unwrap();
            std::fs::write(&target_config, &before_config).unwrap();
            std::fs::write(&target_env, &before_env).unwrap();

            let plan = plan_for(&context).unwrap();
            let config_write = plan
                .writes
                .iter()
                .find(|w| w.path == target_config)
                .unwrap();
            let env_write = plan.writes.iter().find(|w| w.path == target_env).unwrap();
            let shown_config = String::from_utf8(config_write.bytes.clone())
                .unwrap()
                .replace("https://api.alloto.ai/v1", "https://api.example.invalid/v1");
            assert_eq!(
                shown_config.as_bytes(),
                read("expected", "config.yaml").as_slice(),
                "{case}: config projection"
            );
            assert_eq!(
                env_write.bytes,
                read("expected", ".env"),
                "{case}: env projection"
            );
            // Planning never wrote the target files.
            assert_eq!(std::fs::read(&target_config).unwrap(), before_config);
            assert_eq!(std::fs::read(&target_env).unwrap(), before_env);
            // Undo returns the exact baseline bytes for both files.
            assert_eq!(
                restore(
                    &config_write.bytes,
                    Some(&before_config),
                    &config_write.managed
                )
                .unwrap(),
                Some(before_config),
                "{case}: config undo"
            );
            assert_eq!(
                restore(&env_write.bytes, Some(&before_env), &env_write.managed).unwrap(),
                Some(before_env),
                "{case}: env undo"
            );
        }

        for case in [
            "shared-variable-conflict",
            "anchors-conflict",
            "flow-conflict",
            "alias-key-conflict",
            "multiline-ambiguous-conflict",
        ] {
            let before_config =
                std::fs::read(fixtures.join(case).join("before/.hermes/config.yaml")).unwrap();
            let before_env =
                std::fs::read(fixtures.join(case).join("before/.hermes/.env")).unwrap();
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", &before_config);
            write_file(&context, ".env", &before_env);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{case}: {error:?}");
            assert_eq!(
                std::fs::read(config_path(&context)).unwrap(),
                before_config,
                "{case}: untouched config"
            );
            assert_eq!(
                std::fs::read(env_path(&context)).unwrap(),
                before_env,
                "{case}: untouched env"
            );
            assert!(
                !fixtures.join(case).join("expected").exists(),
                "{case} is a failure sample and has no expected tree"
            );
        }
    }

    #[test]
    fn fixture_directory_is_synthetic() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hermes");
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
            let name = file
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("");
            if matches!(name, "README.md" | ".gitattributes") {
                continue;
            }
            let bytes = std::fs::read(&file).unwrap();
            let text =
                String::from_utf8_lossy(bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes));
            assert!(
                !text.contains("api.alloto.ai"),
                "{} must use the reserved placeholder host",
                file.display()
            );
            if name == ".env" && file.components().any(|part| part.as_os_str() == "expected") {
                assert!(
                    text.contains(KEY),
                    "{} must use the synthetic key",
                    file.display()
                );
            }
        }
    }

    #[test]
    fn null_sections_empty_string_model_and_comments_round_trip() {
        for before in [
            "model: \"\"\nproviders:\n  other:\n    api: https://other.example.invalid/v1\n",
            "providers: null # provider list\nmodel: # model section\n  provider: other\n  default: old # keep default\n",
            "providers: # provider list\nmodel:\n  provider: other\n  default: old\n",
            "theme: dark\nproviders:\n  alloto: # old alloto\n",
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", before.as_bytes());
            let plan = plan_for(&context).unwrap();
            let write = plan
                .writes
                .iter()
                .find(|w| w.path == config_path(&context))
                .unwrap();
            let after = String::from_utf8(write.bytes.clone()).unwrap();
            assert!(after.contains("  alloto:"), "{before:?} -> {after}");
            assert!(
                after.contains("    name: Alloto\n"),
                "{before:?} -> {after}"
            );
            assert!(
                after.contains("  default: deepseek-sample"),
                "{before:?} -> {after}"
            );
            assert!(
                after.contains("  provider: custom:alloto"),
                "{before:?} -> {after}"
            );
            assert_eq!(
                restore(&write.bytes, Some(before.as_bytes()), &write.managed).unwrap(),
                Some(before.as_bytes().to_vec()),
                "{before:?}: exact undo"
            );
        }
    }

    #[test]
    fn quoted_managed_scalars_keep_their_inline_comments() {
        let before =
            "model:\n  provider: \"other\" # keep provider\n  default: 'old-model' # keep model\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let after = String::from_utf8(write.bytes.clone()).unwrap();
        assert!(
            after.contains("  provider: custom:alloto # keep provider\n"),
            "{after}"
        );
        assert!(
            after.contains("  default: deepseek-sample # keep model\n"),
            "{after}"
        );
        assert_eq!(
            restore(&write.bytes, Some(before.as_bytes()), &write.managed).unwrap(),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn baseline_providers_null_returns_and_created_model_is_removed() {
        let before = "theme: dark\nproviders: null # keep\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let after = String::from_utf8(write.bytes.clone()).unwrap();
        assert!(
            after.contains("providers:  # keep\n  alloto:\n"),
            "{after:?}"
        );
        assert_eq!(
            restore(&write.bytes, Some(before.as_bytes()), &write.managed).unwrap(),
            Some(before.as_bytes().to_vec())
        );
    }

    #[test]
    fn user_readded_old_field_and_changed_default_while_connected() {
        let before = "model:\n  provider: other\n  default: old-model\n  base_url: https://other.example.invalid/v1\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let applied = String::from_utf8(write.bytes.clone()).unwrap();
        let edited = applied
            .replace("default: deepseek-sample", "default: claude-sample")
            .replace(
                "  provider: custom:alloto\n",
                "  provider: custom:alloto\n  base_url: https://mine.example.invalid/v1\n",
            );
        let restored = restore(edited.as_bytes(), Some(before.as_bytes()), &write.managed)
            .unwrap()
            .unwrap();
        let text = String::from_utf8(restored).unwrap();
        assert!(text.contains("provider: other\n"), "{text}");
        assert!(text.contains("default: old-model\n"), "{text}");
        assert!(
            text.contains("base_url: https://mine.example.invalid/v1\n"),
            "user re-added field stays: {text}"
        );
    }

    #[test]
    fn nested_fallback_chain_and_extra_headers_shared_key_conflict() {
        for (label, fixture) in [
            (
                "auxiliary.vision",
                "auxiliary:\n  vision:\n    provider: custom\n    model: vision\n    base_url: https://vision.example.invalid/v1\n    fallback_chain:\n      - provider: custom\n        model: backup\n        base_url: https://backup.example.invalid/v1\n        key_env: ALLOTO_API_KEY\n",
            ),
            (
                "providers.other",
                "providers:\n  other:\n    api: https://other.example.invalid/v1\n    extra_headers:\n      Authorization: \"Bearer ${ALLOTO_API_KEY}\"\n",
            ),
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", fixture.as_bytes());
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{fixture}");
            assert!(error.message.contains(label), "{}", error.message);
            assert_eq!(
                std::fs::read(config_path(&context)).unwrap(),
                fixture.as_bytes()
            );
            assert!(!env_path(&context).exists());
        }
    }

    #[test]
    fn baseline_without_trailing_newline_restores_exact_bytes() {
        for before in [
            "model:\n  provider: other\n  default: old\n  base_url: https://other.example.invalid/v1",
            "model: other/old-model",
            "providers:\n  other:\n    api: https://other.example.invalid/v1",
            "theme: dark",
        ] {
            let temp = test_tempdir();
            let context = context(&temp, Platform::MacOs);
            write_file(&context, "config.yaml", before.as_bytes());
            let plan = plan_for(&context).unwrap();
            let write = plan
                .writes
                .iter()
                .find(|w| w.path == config_path(&context))
                .unwrap();
            let after = String::from_utf8(write.bytes.clone()).unwrap();
            assert!(after.ends_with('\n'), "{after:?}");
            assert_eq!(
                restore(&write.bytes, Some(before.as_bytes()), &write.managed).unwrap(),
                Some(before.as_bytes().to_vec()),
                "{before:?}"
            );
        }
    }

    #[test]
    fn baseline_model_with_only_old_fields_round_trips() {
        let before = "model:\n  base_url: https://other.example.invalid/v1\n  api_key: old-key\n  context_length: 128000\n";
        let temp = test_tempdir();
        let context = context(&temp, Platform::MacOs);
        write_file(&context, "config.yaml", before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = plan
            .writes
            .iter()
            .find(|w| w.path == config_path(&context))
            .unwrap();
        let after = String::from_utf8(write.bytes.clone()).unwrap();
        assert!(!after.contains("base_url"), "{after}");
        assert!(after.contains("default: deepseek-sample"), "{after}");
        assert!(after.contains("provider: custom:alloto"), "{after}");
        assert_eq!(
            restore(&write.bytes, Some(before.as_bytes()), &write.managed).unwrap(),
            Some(before.as_bytes().to_vec())
        );
    }
}
