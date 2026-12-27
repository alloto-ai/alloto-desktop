//! omp: Alloto's provider in `models.yml` (or an existing `models.yaml`) and
//! the default model role in `config.yml` (or an existing `config.yaml`).
//!
//! Both files live in omp's active agent directory: normally `~/.omp/agent`,
//! changed by `PI_CONFIG_DIR` (joined under home the way omp's Node runtime
//! does), `PI_CODING_AGENT_DIR`, or a named profile (`OMP_PROFILE` /
//! `PI_PROFILE`). The shared path resolver hands the adapter that exact
//! directory; this module never reads an environment variable.
//!
//! `models.yml` is edited in place as block YAML by source span. Comments,
//! unrelated providers, ordering and line endings stay as they were. Alloto
//! writes one `providers.alloto` entry with pi's provider/model field names:
//! `name`, `baseUrl`, `api`, `apiKey`, and model entries with `id`, `name`,
//! `contextWindow` and `maxTokens`. A model may override `api` and `baseUrl`:
//! Claude models speak `anthropic-messages` against the origin (omp strips a
//! trailing `/v1` and adds `/v1/messages`), GPT models speak
//! `openai-responses` against the provider's `/v1` base, and every other model
//! inherits `openai-completions` against `/v1`.
//!
//! Unlike pi, omp's `apiKey` is not a `$NAME` template: it is treated as an
//! exact environment-variable name when such a variable is set and non-empty,
//! otherwise as a literal, and a leading `!` runs the rest as a shell command.
//! There is no escape syntax, so Alloto writes the key literally and refuses
//! a key beginning with `!` before any byte changes.
//!
//! `config.yml` only gets `modelRoles.default = alloto/<id>`. Other roles,
//! presets, profile contents and credentials are never read for writing or
//! changed. Allow/disable lists that exclude Alloto, an active preset that
//! overrides the default role, unsupported YAML (anchors, aliases, tags, ambiguous flow
//! collections, duplicate keys, non-mapping layouts), or legacy JSON files omp
//! would otherwise migrate all refuse the whole change with zero writes.
//!
//! The managed field for the models file hashes the complete provider value
//! (and separately the address and key), so undo only takes back the exact
//! entry Alloto wrote. If a later edit moved Alloto's key to another host, or
//! left the key while pointing a model at another host, undo refuses rather
//! than silently keeping a misrouted credential.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::super::text::Newline;
use super::super::types::Model;
use super::super::yaml::{self, Edit, Entry, Mapping, Node, Scalar};
use super::{
    ErrorCode, Issue, ManagedField, ManagedFormat, Plan, ReadContext, Snapshot, TargetContext,
    Wire, managed, managed_value_hash,
};

const PROVIDER: &str = "alloto";
const DISPLAY_NAME: &str = "Alloto";
const OPENAI_COMPLETIONS: &str = "openai-completions";
const OPENAI_RESPONSES: &str = "openai-responses";
const ANTHROPIC_MESSAGES: &str = "anthropic-messages";
const CONTEXT_WINDOW: u32 = 200_000;
const MAX_TOKENS: u32 = 32_000;

const MODELS_FIELD: &str = "providers.alloto";
const BASE_FIELD: &str = "providers.alloto.baseUrl";
const KEY_FIELD: &str = "providers.alloto.apiKey";
const DEFAULT_FIELD: &str = "modelRoles.default";

const UNSUPPORTED_LAYOUT: &str =
    "omp's YAML configuration has a layout Alloto cannot edit safely; nothing was changed.";
const STRANDED_ROLE: &str = "omp's config keeps a model role or preset role that points at an Alloto model its models file no longer provides; nothing was changed.";

/// omp's active agent directory, already resolved by the shared path layer.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".omp").join("agent"))
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `models.yml` wins when present; otherwise an existing `models.yaml` is
/// edited in place, matching omp's documented filename precedence.
fn models_path(context: &TargetContext) -> PathBuf {
    let dir = folder(context);
    let yml = dir.join("models.yml");
    if exists(&yml) {
        return yml;
    }
    let yaml = dir.join("models.yaml");
    if exists(&yaml) {
        return yaml;
    }
    yml
}

/// `config.yml` wins when present; otherwise an existing `config.yaml` is
/// edited in place.
fn config_path(context: &TargetContext) -> PathBuf {
    let dir = folder(context);
    let yml = dir.join("config.yml");
    if exists(&yml) {
        return yml;
    }
    let yaml = dir.join("config.yaml");
    if exists(&yaml) {
        return yaml;
    }
    yml
}

/// Both files Alloto may change; the provider file comes first.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 2] {
    [models_path(context), config_path(context)]
}

/// Every spelling Alloto may change, with no filesystem probe: both models
/// files and both roles/config files. A WSL target lists all four as its
/// potential paths; the actual pair is chosen later through the operation's
/// read view, and the chosen spellings keep their provenance in the record.
pub(super) fn candidate_paths(context: &TargetContext) -> [PathBuf; 4] {
    let dir = folder(context);
    [
        dir.join("models.yml"),
        dir.join("models.yaml"),
        dir.join("config.yml"),
        dir.join("config.yaml"),
    ]
}

/// The exact basenames a WSL omp record may name for the models and roles
/// halves of the projected pair.
const WSL_MODELS_BASENAMES: [&str; 2] = ["models.yml", "models.yaml"];
const WSL_CONFIG_BASENAMES: [&str; 2] = ["config.yml", "config.yaml"];

/// Pick omp's projected `[models, roles]` pair from the path spellings a WSL
/// record names, keyed by the exact allowlisted basenames (never a broad
/// `models.*`/`config.*` prefix). Returns `None` unless the record names
/// exactly one models file and one roles file. Used by the transaction owner
/// to bind recovery/undo validation to the two files the plan actually wrote.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn projected_pair_from_wsl_record<'a, I>(logical: I) -> Option<[&'a str; 2]>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut models = None;
    let mut roles = None;
    for entry in logical {
        let Some(name) = Path::new(entry).file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if WSL_MODELS_BASENAMES.contains(&name) {
            if models.replace(entry).is_some() {
                return None;
            }
        } else if WSL_CONFIG_BASENAMES.contains(&name) && roles.replace(entry).is_some() {
            return None;
        }
    }
    Some([models?, roles?])
}

/// The file to show for this client.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    models_path(context)
}

/// Whether something exists at `path` through the operation's read view. An
/// unprovable probe is an error, never an absent file.
fn exists_in(context: &ReadContext<'_>, path: &Path) -> Result<bool, Issue> {
    Ok(context.probe(path)?.is_some())
}

/// `models.yml` wins when present; otherwise an existing `models.yaml` is
/// edited in place, chosen through the read view.
fn models_path_in(context: &ReadContext<'_>) -> Result<PathBuf, Issue> {
    let dir = folder(context);
    let yml = dir.join("models.yml");
    if exists_in(context, &yml)? {
        return Ok(yml);
    }
    let yaml = dir.join("models.yaml");
    if exists_in(context, &yaml)? {
        return Ok(yaml);
    }
    Ok(yml)
}

/// `config.yml` wins when present; otherwise an existing `config.yaml` is
/// edited in place, chosen through the read view.
fn config_path_in(context: &ReadContext<'_>) -> Result<PathBuf, Issue> {
    let dir = folder(context);
    let yml = dir.join("config.yml");
    if exists_in(context, &yml)? {
        return Ok(yml);
    }
    let yaml = dir.join("config.yaml");
    if exists_in(context, &yaml)? {
        return Ok(yaml);
    }
    Ok(yml)
}

/// Both files an omp plan may change, chosen through the read view; the
/// provider file comes first.
pub(super) fn plan_paths(context: &ReadContext<'_>) -> Result<[PathBuf; 2], Issue> {
    Ok([models_path_in(context)?, config_path_in(context)?])
}

/// The provider's address in omp's models file, if it is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let bytes = std::fs::read(models_path(context)).ok()?;
    let (_, text) = decode_yaml(&bytes).ok()?;
    let document = parse_mapping_document(None, &text).ok()??;
    let node = lookup(&document, &["providers", PROVIDER, "baseUrl"])?;
    let scalar = node.as_scalar()?;
    (!scalar.is_null()).then(|| scalar.value.clone())
}

// ---------------------------------------------------------------------------
// Primitive helpers
// ---------------------------------------------------------------------------

fn conflict(message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn conflict_at(path: &Path, message: &str) -> Issue {
    conflict(message).at_path(path.display().to_string())
}

fn invalid_at(path: &Path, message: &str) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, message).at_path(path.display().to_string())
}

fn attach_path(issue: Issue, path: &Path) -> Issue {
    if issue.path.is_some() {
        issue
    } else {
        issue.at_path(path.display().to_string())
    }
}

fn is_blank_yaml(text: &str) -> bool {
    text.lines()
        .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
}

fn decode_yaml(bytes: &[u8]) -> Result<(bool, String), Issue> {
    let bom = bytes.starts_with(&[0xef, 0xbb, 0xbf]);
    let body = if bom { &bytes[3..] } else { bytes };
    let text = String::from_utf8(body.to_vec()).map_err(|_| {
        Issue::new(
            ErrorCode::InvalidConfig,
            "The existing file is not valid UTF-8.",
        )
    })?;
    Ok((bom, text))
}

fn encode_yaml(bom: bool, body: &str) -> Vec<u8> {
    if bom {
        let mut bytes = Vec::with_capacity(body.len() + 3);
        bytes.extend_from_slice(&[0xef, 0xbb, 0xbf]);
        bytes.extend_from_slice(body.as_bytes());
        bytes
    } else {
        body.as_bytes().to_vec()
    }
}

/// Parse a file body that must be a mapping, an empty file, or a YAML null
/// document. Comments-only and blank bodies are `None`; a null scalar root is
/// kept as an empty document. Root sequences, ambiguous flow edits, anchors, aliases,
/// tags and non-mapping scalars are refused with zero writes.
fn parse_mapping_document(
    path: Option<&Path>,
    text: &str,
) -> Result<Option<yaml::Document>, Issue> {
    if is_blank_yaml(text) {
        return Ok(None);
    }
    let document = yaml::parse_client(text).map_err(|issue| match path {
        Some(path) => attach_path(issue, path),
        None => issue,
    })?;
    match &document.root {
        Node::Mapping(_) => Ok(Some(document)),
        Node::Scalar(scalar) if scalar.is_null() => Ok(Some(document)),
        _ => Err(match path {
            Some(path) => conflict_at(path, UNSUPPORTED_LAYOUT),
            None => conflict(UNSUPPORTED_LAYOUT),
        }),
    }
}

fn root_mapping(document: &yaml::Document) -> Option<&Mapping> {
    document.root.as_mapping()
}

fn lookup<'a>(document: &'a yaml::Document, path: &[&str]) -> Option<&'a Node> {
    let mut mapping = root_mapping(document)?;
    let (last, parents) = path.split_last()?;
    for key in parents {
        mapping = mapping.get(key)?.value.as_mapping()?;
    }
    mapping.get(last).map(|entry| &entry.value)
}

fn lookup_entry<'a>(document: &'a yaml::Document, path: &[&str]) -> Option<&'a Entry> {
    let mut mapping = root_mapping(document)?;
    let (last, parents) = path.split_last()?;
    for key in parents {
        mapping = mapping.get(key)?.value.as_mapping()?;
    }
    mapping.get(last)
}

fn newline_for(snapshot: &Snapshot, document: Option<&yaml::Document>) -> &'static str {
    match document {
        Some(document) => document.newline,
        None => match snapshot.style.newline {
            Newline::Crlf => "\r\n",
            Newline::Lf => "\n",
        },
    }
}

fn entry_indent(text: &str, entry: &Entry) -> usize {
    entry
        .key_span
        .start
        .saturating_sub(yaml::line_start(text, entry.key_span.start))
}

fn entry_is_empty_mapping_or_null(value: &Node) -> bool {
    match value {
        Node::Scalar(scalar) => scalar.is_null(),
        Node::Mapping(mapping) => mapping.entries.is_empty(),
        Node::Sequence(sequence) => sequence.flow_empty.is_some(),
    }
}

fn insert_at_end(text: &str, offset: usize, block: &str, newline: &str) -> Result<String, Issue> {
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

/// Insert a root-level block into a file whose root is empty, comments-only,
/// a YAML null scalar, or a mapping without modifying any existing bytes.
fn append_root_block(
    text: &str,
    document: Option<&yaml::Document>,
    block: &str,
    newline: &str,
) -> Result<String, Issue> {
    let Some(document) = document else {
        let mut out = text.to_owned();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(newline);
        }
        out.push_str(block);
        return Ok(out);
    };
    match &document.root {
        Node::Mapping(root) => {
            let offset = root
                .entries
                .last()
                .ok_or_else(|| conflict(UNSUPPORTED_LAYOUT))?
                .line_end;
            insert_at_end(text, offset, block, newline)
        }
        Node::Scalar(scalar) if scalar.is_null() => {
            let after = &text[scalar.span.end.min(text.len())..];
            let followed_by_newline =
                after.starts_with("\r\n") || after.starts_with('\n') || after.starts_with('\r');
            let replacement = if followed_by_newline {
                block.strip_suffix(newline).unwrap_or(block)
            } else {
                block
            };
            yaml::splice(
                text,
                vec![Edit {
                    start: scalar.span.start,
                    end: scalar.span.end,
                    text: replacement.to_owned(),
                }],
            )
        }
        _ => Err(conflict(UNSUPPORTED_LAYOUT)),
    }
}

/// Turn a null-valued key into a block mapping with the given indented
/// children. An explicit `null`/`~` token is removed; an omitted value already
/// has no token to remove.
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

fn set_scalar_value(
    text: &str,
    entry: &Entry,
    scalar: &Scalar,
    value: &str,
) -> Result<String, Issue> {
    let rendered = yaml::scalar_text(value);
    if scalar.is_null() && scalar.span.start >= scalar.span.end {
        let colon = text
            .get(entry.key_span.end..entry.line_end)
            .and_then(|rest| rest.find(':'))
            .map(|index| entry.key_span.end + index + 1)
            .ok_or_else(|| conflict(UNSUPPORTED_LAYOUT))?;
        return yaml::splice(
            text,
            vec![Edit {
                start: colon,
                end: colon,
                text: format!(" {rendered}"),
            }],
        );
    }
    yaml::splice(
        text,
        vec![Edit {
            start: scalar.span.start,
            end: scalar.span.end,
            text: rendered,
        }],
    )
}

/// Reindent a raw source slice from a baseline file by a column delta. Blank
/// lines stay untouched; line endings are preserved.
fn reindent(raw: &str, from: usize, to: usize) -> String {
    if from == to {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + 16);
    for line in raw.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        if content.trim().is_empty() {
            out.push_str(line);
            continue;
        }
        if to > from {
            out.push_str(&yaml::spaces(to - from));
            out.push_str(line);
        } else {
            let remove = (from - to).min(line.bytes().take_while(|byte| *byte == b' ').count());
            out.push_str(&line[remove..]);
        }
    }
    out
}

fn replace_entry_with_baseline(
    text: &str,
    entry: &Entry,
    baseline_text: &str,
    baseline_entry: &Entry,
    newline: &str,
) -> Result<String, Issue> {
    let raw = baseline_text
        .get(baseline_entry.line_start..baseline_entry.line_end)
        .ok_or_else(|| conflict(UNSUPPORTED_LAYOUT))?;
    let from = entry_indent(baseline_text, baseline_entry);
    let to = entry_indent(text, entry);
    let mut replacement = reindent(raw, from, to);
    let current_had_newline = text.as_bytes().get(entry.line_end.saturating_sub(1)) == Some(&b'\n');
    if current_had_newline && !replacement.ends_with('\n') {
        replacement.push_str(newline);
    }
    if !current_had_newline {
        if replacement.ends_with("\r\n") {
            replacement.truncate(replacement.len() - 2);
        } else if replacement.ends_with('\n') {
            replacement.truncate(replacement.len() - 1);
        }
    }
    yaml::splice(
        text,
        vec![Edit {
            start: entry.line_start,
            end: entry.line_end,
            text: replacement,
        }],
    )
}

fn remove_entry(text: &str, entry: &Entry) -> Result<String, Issue> {
    yaml::splice(
        text,
        vec![Edit {
            start: entry.line_start,
            end: entry.line_end,
            text: String::new(),
        }],
    )
}

fn root_entry<'a>(document: &'a yaml::Document, key: &str) -> Option<&'a Entry> {
    root_mapping(document)?.get(key)
}

/// Remove a top-level container that Alloto's edit left empty, unless the
/// baseline already had that key (in which case the baseline raw line is put
/// back when it was a null container, or the line is kept).
fn cleanup_root_container(
    text: &str,
    key: &str,
    baseline: Option<&(String, yaml::Document)>,
    newline: &str,
) -> Result<String, Issue> {
    let Some(document) = parse_mapping_document(None, text)? else {
        return Ok(text.to_owned());
    };
    if root_mapping(&document).is_none() {
        return Ok(text.to_owned());
    }
    let Some(entry) = root_entry(&document, key) else {
        return Ok(text.to_owned());
    };
    if !entry_is_empty_mapping_or_null(&entry.value) {
        return Ok(text.to_owned());
    }
    match baseline.and_then(|(_, doc)| root_entry(doc, key)) {
        None => remove_entry(text, entry),
        Some(baseline_entry) => {
            if baseline_entry_is_null_container(baseline_entry) {
                let (baseline_text, _) = baseline.expect("entry implies baseline");
                replace_entry_with_baseline(text, entry, baseline_text, baseline_entry, newline)
            } else {
                Ok(text.to_owned())
            }
        }
    }
}

fn baseline_entry_is_null_container(entry: &Entry) -> bool {
    entry
        .value
        .as_scalar()
        .is_some_and(|scalar| scalar.is_null())
}

// ---------------------------------------------------------------------------
// Canonical value hashing and routing checks
// ---------------------------------------------------------------------------

fn scalar_kind(scalar: &Scalar) -> String {
    if scalar.is_null() {
        return "null".to_owned();
    }
    if scalar.plain {
        let lower = scalar.value.to_ascii_lowercase();
        if matches!(lower.as_str(), "true" | "false") {
            return format!("bool:{lower}");
        }
        let numeric = {
            let raw = scalar
                .value
                .strip_prefix(['+', '-'])
                .unwrap_or(&scalar.value);
            !raw.is_empty() && (raw.parse::<i64>().is_ok() || raw.parse::<f64>().is_ok())
        };
        if numeric {
            return format!("num:{}", scalar.value);
        }
    }
    format!("str:{}", scalar.value)
}

/// Canonical full-value encoding used for managed-field hashing. Quoting style
/// of strings is ignored, while scalar kinds (string, number, boolean, null),
/// mapping order/keys and every sequence item are all covered.
pub(super) fn canonical_node(node: &Node) -> String {
    match node {
        Node::Scalar(scalar) => {
            let kind = scalar_kind(scalar);
            format!("s{}:{kind}", kind.len())
        }
        Node::Mapping(mapping) => {
            let mut out = format!("m{}:{{", mapping.entries.len());
            for entry in &mapping.entries {
                out.push_str(&format!("k{}:{}=", entry.key.len(), entry.key));
                out.push_str(&canonical_node(&entry.value));
                out.push(';');
            }
            out.push('}');
            out
        }
        Node::Sequence(sequence) => {
            let mut out = format!("q{}:[", sequence.items.len());
            for item in &sequence.items {
                out.push_str(&canonical_node(&item.node));
                out.push(';');
            }
            out.push(']');
            out
        }
    }
}

fn origin_of(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if scheme.is_empty() || rest.is_empty() {
        return None;
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .filter(|authority| !authority.is_empty())?;
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

/// Refuse to undo when Alloto's key is still in a provider entry that was
/// later changed to point somewhere else (at provider or model level). Any
/// other user edit is preserved by leaving the provider alone.
fn misrouting_issue(node: &Node, managed: &[ManagedField]) -> Option<Issue> {
    let mapping = node.as_mapping()?;
    let key_field = managed.iter().find(|field| field.path == KEY_FIELD)?;
    let base_field = managed.iter().find(|field| field.path == BASE_FIELD)?;
    let current_key = mapping
        .get("apiKey")?
        .value
        .as_scalar()
        .filter(|scalar| !scalar.is_null())?;
    if managed_value_hash(&current_key.value) != key_field.value_hash {
        return None;
    }
    let base = mapping
        .get("baseUrl")
        .and_then(|entry| entry.value.as_scalar())
        .filter(|scalar| !scalar.is_null());
    let Some(base) = base else {
        return Some(conflict(
            "omp's Alloto provider lost its address while keeping Alloto's key; nothing was changed.",
        ));
    };
    if managed_value_hash(&base.value) != base_field.value_hash {
        return Some(conflict(
            "omp's Alloto provider was pointed at another address while keeping Alloto's key; nothing was changed.",
        ));
    }
    let Some(expected_origin) = origin_of(&base.value) else {
        return Some(conflict(
            "omp's Alloto provider address cannot be verified; nothing was changed.",
        ));
    };
    let models = mapping.get("models")?;
    match &models.value {
        Node::Sequence(sequence) => {
            for item in &sequence.items {
                let model = match &item.node {
                    Node::Mapping(model) => model,
                    _ => {
                        return Some(conflict(
                            "omp's Alloto provider has an unsupported model entry; nothing was changed.",
                        ));
                    }
                };
                let Some(base_entry) = model.get("baseUrl") else {
                    continue;
                };
                let Some(scalar) = base_entry.value.as_scalar() else {
                    return Some(conflict(
                        "omp's Alloto provider has a model address Alloto cannot verify; nothing was changed.",
                    ));
                };
                if scalar.is_null() || scalar.value.trim().is_empty() {
                    continue;
                }
                if origin_of(&scalar.value).as_deref() != Some(expected_origin.as_str()) {
                    return Some(conflict(
                        "An omp model using Alloto's key points at another host; nothing was changed.",
                    ));
                }
            }
        }
        Node::Scalar(scalar) if scalar.is_null() => {}
        _ => {
            return Some(conflict(
                "omp's Alloto provider has an unsupported model list; nothing was changed.",
            ));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Conflict detection for allow/disable lists and the active preset
// ---------------------------------------------------------------------------

fn strip_thinking_suffix(pattern: &str) -> &str {
    for level in [
        "off",
        "minimal",
        "low",
        "medium",
        "high",
        "xhigh",
        "max",
        "persistent",
        "auto",
        "inherit",
    ] {
        if let Some(base) = pattern.strip_suffix(&format!(":{level}")) {
            return base;
        }
    }
    pattern
}

fn has_glob(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    glob_from(&pattern, 0, &text, 0)
}

fn glob_from(
    pattern: &[char],
    mut pattern_index: usize,
    text: &[char],
    mut text_index: usize,
) -> bool {
    while pattern_index < pattern.len() {
        match pattern[pattern_index] {
            '*' => {
                while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
                    pattern_index += 1;
                }
                if pattern_index == pattern.len() {
                    return true;
                }
                return (text_index..=text.len())
                    .any(|skip| glob_from(pattern, pattern_index, text, skip));
            }
            '?' => {
                if text_index >= text.len() {
                    return false;
                }
                pattern_index += 1;
                text_index += 1;
            }
            '[' => {
                if text_index >= text.len() {
                    return false;
                }
                let Some(offset) = pattern[pattern_index + 1..]
                    .iter()
                    .position(|character| *character == ']')
                else {
                    if text[text_index] != '[' {
                        return false;
                    }
                    pattern_index += 1;
                    text_index += 1;
                    continue;
                };
                let end = pattern_index + 1 + offset;
                let class = &pattern[pattern_index + 1..end];
                let (negated, class) = match class.first() {
                    Some('!') | Some('^') => (true, &class[1..]),
                    _ => (false, class),
                };
                let character = text[text_index];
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
                pattern_index = end + 1;
                text_index += 1;
            }
            literal => {
                if text_index >= text.len() || text[text_index] != literal {
                    return false;
                }
                pattern_index += 1;
                text_index += 1;
            }
        }
    }
    text_index == text.len()
}

fn pattern_selects_alloto(pattern: &str, models: &[Model], selector: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    let pattern = strip_thinking_suffix(trimmed);
    if matches!(pattern, "*" | "@default" | "alloto") {
        return true;
    }
    if pattern.eq_ignore_ascii_case(selector) {
        return true;
    }
    let glob = has_glob(pattern);
    let lower = pattern.to_lowercase();
    for model in models {
        let id = model.id.to_lowercase();
        let name = model.name.as_deref().unwrap_or(&model.id).to_lowercase();
        let full = format!("{PROVIDER}/{id}");
        if glob {
            if glob_matches(&lower, &full) || glob_matches(&lower, &id) {
                return true;
            }
        } else if lower == id
            || lower == full
            || lower == name
            || id.contains(&lower)
            || full.contains(&lower)
            || name.contains(&lower)
        {
            return true;
        } else if let Some(rest) = lower.strip_prefix(&format!("{PROVIDER}/"))
            && !rest.is_empty()
            && (id.contains(rest) || name.contains(rest))
        {
            return true;
        }
    }
    false
}

fn scalar_list(node: &Node) -> Option<Vec<&str>> {
    let sequence = node.as_sequence()?;
    let mut values = Vec::new();
    for item in &sequence.items {
        let scalar = item.node.as_scalar()?;
        if scalar.is_null() || scalar.value.trim().is_empty() {
            return None;
        }
        values.push(scalar.value.as_str());
    }
    Some(values)
}

fn scoped_value_list<'a>(mapping: &'a Mapping, keys: &[&str]) -> Option<Vec<&'a str>> {
    for key in keys {
        if let Some(entry) = mapping.get(key) {
            return scalar_list(&entry.value);
        }
    }
    None
}

fn check_enabled_models(
    root: &Mapping,
    path: &Path,
    models: &[Model],
    selector: &str,
) -> Result<(), Issue> {
    let Some(entry) = root.get("enabledModels") else {
        return Ok(());
    };
    let sequence = match &entry.value {
        Node::Sequence(sequence) => sequence,
        Node::Scalar(scalar) if scalar.is_null() => return Ok(()),
        _ => {
            return Err(conflict_at(
                path,
                "omp's enabledModels setting is not a list of model patterns; nothing was changed.",
            ));
        }
    };
    let mut unscoped = Vec::new();
    let mut scoped: Vec<Vec<&str>> = Vec::new();
    for item in &sequence.items {
        match &item.node {
            Node::Scalar(scalar) if !scalar.is_null() => {
                let pattern = scalar.value.trim();
                if !pattern.is_empty() {
                    unscoped.push(pattern);
                }
            }
            Node::Mapping(mapping) => {
                let values = scoped_value_list(mapping, &["models", "values", "items"]).ok_or_else(
                    || {
                        conflict_at(
                            path,
                            "omp's enabledModels setting has an unsupported path-scoped entry; nothing was changed.",
                        )
                    },
                )?;
                scoped.push(values);
            }
            _ => {
                return Err(conflict_at(
                    path,
                    "omp's enabledModels setting is not a list of model patterns; nothing was changed.",
                ));
            }
        }
    }
    let list_covers_alloto = |patterns: &[&str]| {
        patterns
            .iter()
            .any(|pattern| pattern_selects_alloto(pattern, models, selector))
    };
    if !unscoped.is_empty() && !list_covers_alloto(&unscoped) {
        return Err(conflict_at(
            path,
            "omp's enabledModels setting leaves Alloto's models out, so the default model would not take effect; nothing was changed.",
        ));
    }
    for patterns in scoped {
        if !patterns.is_empty() && !list_covers_alloto(&patterns) {
            return Err(conflict_at(
                path,
                "omp's enabledModels setting leaves Alloto's models out in one of its scopes, so the default model would not take effect there; nothing was changed.",
            ));
        }
    }
    Ok(())
}

fn disables_alloto(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case(PROVIDER)
}

fn check_disabled_providers(root: &Mapping, path: &Path) -> Result<(), Issue> {
    let Some(entry) = root.get("disabledProviders") else {
        return Ok(());
    };
    let sequence = match &entry.value {
        Node::Sequence(sequence) => sequence,
        Node::Scalar(scalar) if scalar.is_null() => return Ok(()),
        _ => {
            return Err(conflict_at(
                path,
                "omp's disabledProviders setting is not a list of provider ids; nothing was changed.",
            ));
        }
    };
    for item in &sequence.items {
        match &item.node {
            Node::Scalar(scalar) if !scalar.is_null() => {
                if disables_alloto(&scalar.value) {
                    return Err(conflict_at(
                        path,
                        "omp's disabledProviders setting disables Alloto; nothing was changed.",
                    ));
                }
            }
            Node::Mapping(mapping) => {
                let values = scoped_value_list(mapping, &["providers", "values", "items"])
                    .ok_or_else(|| {
                        conflict_at(
                            path,
                            "omp's disabledProviders setting has an unsupported path-scoped entry; nothing was changed.",
                        )
                    })?;
                if values.iter().any(|value| disables_alloto(value)) {
                    return Err(conflict_at(
                        path,
                        "omp's disabledProviders setting disables Alloto in one of its scopes; nothing was changed.",
                    ));
                }
            }
            _ => {
                return Err(conflict_at(
                    path,
                    "omp's disabledProviders setting is not a list of provider ids; nothing was changed.",
                ));
            }
        }
    }
    Ok(())
}

fn check_model_preset(
    root: &Mapping,
    path: &Path,
    selected: &str,
    models: &[Model],
) -> Result<(), Issue> {
    let Some(entry) = root.get("modelPreset") else {
        return Ok(());
    };
    let name = match &entry.value {
        Node::Scalar(scalar) if scalar.is_null() => return Ok(()),
        Node::Scalar(scalar) => scalar.value.trim(),
        _ => {
            return Err(conflict_at(
                path,
                "omp's modelPreset setting is not a preset name; nothing was changed.",
            ));
        }
    };
    if name.is_empty() {
        return Ok(());
    }
    let Some(presets_entry) = root.get("modelPresets") else {
        return Ok(());
    };
    let presets = match &presets_entry.value {
        Node::Mapping(presets) => presets,
        Node::Scalar(scalar) if scalar.is_null() => return Ok(()),
        _ => {
            return Err(conflict_at(
                path,
                "omp's modelPresets setting has an unsupported layout; nothing was changed.",
            ));
        }
    };
    let Some(preset_entry) = presets.get(name) else {
        return Ok(());
    };
    let preset = match &preset_entry.value {
        Node::Mapping(preset) => preset,
        Node::Scalar(scalar) if scalar.is_null() => return Ok(()),
        _ => {
            return Err(conflict_at(
                path,
                "omp's active model preset has an unsupported layout; nothing was changed.",
            ));
        }
    };
    let Some(roles_entry) = preset.get("modelRoles") else {
        return Err(conflict_at(
            path,
            "omp's active model preset has an unsupported layout; nothing was changed.",
        ));
    };
    let roles = match &roles_entry.value {
        Node::Mapping(roles) => roles,
        _ => {
            return Err(conflict_at(
                path,
                "omp's active model preset has an unsupported layout; nothing was changed.",
            ));
        }
    };
    let Some(default_entry) = roles.get("default") else {
        return Ok(());
    };
    match &default_entry.value {
        Node::Scalar(scalar) if scalar.is_null() => Err(conflict_at(
            path,
            "omp's active model preset unsets the default model, so Alloto's default would not take effect; nothing was changed.",
        )),
        Node::Scalar(scalar) => {
            let ids = models.iter().map(|model| model.id.clone()).collect();
            let first = scalar
                .value
                .split(',')
                .map(str::trim)
                .find(|item| !item.is_empty());
            if first
                .and_then(alloto_role_model)
                .and_then(|model| resolve_role_model(&ids, model))
                == Some(selected)
            {
                Ok(())
            } else {
                Err(conflict_at(
                    path,
                    "omp's active model preset overrides the default model, so Alloto's default would not take effect; nothing was changed.",
                ))
            }
        }
        _ => Err(conflict_at(
            path,
            "omp's active model preset has an unsupported default role; nothing was changed.",
        )),
    }
}

fn check_legacy_migration(context: &ReadContext<'_>) -> Result<(), Issue> {
    let dir = folder(context);
    let models_yml = dir.join("models.yml");
    let models_yaml = dir.join("models.yaml");
    if !exists_in(context, &models_yml)? && !exists_in(context, &models_yaml)? {
        let legacy = dir.join("models.json");
        if exists_in(context, &legacy)? {
            return Err(conflict_at(
                &legacy,
                "omp has a legacy models.json that omp would migrate to models.yml; run omp once before setting up Alloto, or move the file aside; nothing was changed.",
            ));
        }
    }
    let config_yml = dir.join("config.yml");
    let config_yaml = dir.join("config.yaml");
    if !exists_in(context, &config_yml)? && !exists_in(context, &config_yaml)? {
        let legacy = dir.join("settings.json");
        // The legacy file only blocks migration when it is a non-empty file;
        // read it through the same view so an unproven read fails closed.
        let non_empty = context
            .read_optional(&legacy)?
            .is_some_and(|bytes| !bytes.is_empty());
        if non_empty {
            return Err(conflict_at(
                &legacy,
                "omp has a legacy settings.json that omp would migrate to config.yml; run omp once before setting up Alloto, or move the file aside; nothing was changed.",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rendering and planning
// ---------------------------------------------------------------------------

fn model_api(id: &str) -> Option<&'static str> {
    if id.starts_with("claude-") {
        Some(ANTHROPIC_MESSAGES)
    } else if id.starts_with("gpt-") {
        Some(OPENAI_RESPONSES)
    } else {
        None
    }
}

fn model_name(model: &Model) -> &str {
    model
        .name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&model.id)
}

fn models_block(
    indent: usize,
    wire: &Wire<'_>,
    newline: &str,
    rows: &yaml::ModelRows<'_>,
) -> String {
    let mut out = format!("{}models:{newline}", yaml::spaces(indent));
    for model in wire.models {
        out.push_str(&format!(
            "{}- id: {}{newline}",
            yaml::spaces(indent + 2),
            yaml::scalar_text(&model.id)
        ));
        out.push_str(&format!(
            "{}name: {}{newline}",
            yaml::spaces(indent + 4),
            yaml::scalar_text(model_name(model))
        ));
        let prior = rows.get(model.id.as_str());
        for (name, default) in [("contextWindow", CONTEXT_WINDOW), ("maxTokens", MAX_TOKENS)] {
            let value = prior
                .and_then(|row| row.get(name))
                .and_then(|v| v.value.as_scalar())
                .and_then(|v| v.value.parse::<u32>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(default);
            out.push_str(&format!(
                "{}{name}: {value}{newline}",
                yaml::spaces(indent + 4)
            ));
        }
        if let Some(input) = prior.and_then(|row| row.get("input")) {
            out.push_str(&yaml::emit_entry(
                indent + 4,
                "input",
                &input.value,
                newline,
            ));
        }
        match model_api(&model.id) {
            Some(ANTHROPIC_MESSAGES) => {
                out.push_str(&format!(
                    "{}api: {ANTHROPIC_MESSAGES}{newline}",
                    yaml::spaces(indent + 4)
                ));
                out.push_str(&format!(
                    "{}baseUrl: {}{newline}",
                    yaml::spaces(indent + 4),
                    yaml::scalar_text(wire.anthropic_base())
                ));
            }
            Some(OPENAI_RESPONSES) => {
                out.push_str(&format!(
                    "{}api: {OPENAI_RESPONSES}{newline}",
                    yaml::spaces(indent + 4)
                ));
            }
            _ => {}
        }
    }
    out
}

fn provider_fields_block(
    indent: usize,
    wire: &Wire<'_>,
    base: &str,
    newline: &str,
    rows: &yaml::ModelRows<'_>,
) -> String {
    let mut out = String::new();
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "name",
        DISPLAY_NAME,
        newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(indent, "baseUrl", base, newline));
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "api",
        OPENAI_COMPLETIONS,
        newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "apiKey",
        wire.key.expose(),
        newline,
    ));
    out.push_str(&models_block(indent, wire, newline, rows));
    out
}

fn alloto_block(
    indent: usize,
    wire: &Wire<'_>,
    base: &str,
    newline: &str,
    rows: &yaml::ModelRows<'_>,
) -> String {
    format!(
        "{}{PROVIDER}:{newline}{}",
        yaml::spaces(indent),
        provider_fields_block(indent + 2, wire, base, newline, rows)
    )
}

fn providers_block(indent: usize, wire: &Wire<'_>, base: &str, newline: &str) -> String {
    format!(
        "{}providers:{newline}{}",
        yaml::spaces(indent),
        alloto_block(indent + 2, wire, base, newline, &yaml::ModelRows::new())
    )
}

fn verify_planned(path: &Path, body: &str) -> Result<(), Issue> {
    let document = parse_mapping_document(Some(path), body)?;
    match document {
        Some(document) if root_mapping(&document).is_some() => Ok(()),
        _ => Err(invalid_at(
            path,
            "The planned omp YAML configuration is not a mapping; nothing was changed.",
        )),
    }
}

fn edit_models(
    snapshot: &Snapshot,
    path: &Path,
    wire: &Wire<'_>,
    base: &str,
) -> Result<String, Issue> {
    let text = &snapshot.text;
    let document = parse_mapping_document(Some(path), text)?;
    let newline = newline_for(snapshot, document.as_ref());
    let body = match &document {
        None => {
            let block = providers_block(0, wire, base, newline);
            append_root_block(text, None, &block, newline)?
        }
        Some(document) => match &document.root {
            Node::Mapping(root) => match root.get("providers") {
                None => {
                    let block = providers_block(root.indent, wire, base, newline);
                    append_root_block(text, Some(document), &block, newline)?
                }
                Some(providers_entry) => match &providers_entry.value {
                    Node::Mapping(providers) => {
                        if let Some(alloto) = providers.get(PROVIDER) {
                            let indent = entry_indent(text, alloto);
                            let rows = alloto
                                .value
                                .lookup(&["models"])
                                .filter(|_| {
                                    alloto
                                        .value
                                        .lookup(&["baseUrl"])
                                        .and_then(Node::as_scalar)
                                        .is_none_or(|url| url.value == base)
                                })
                                .map(yaml::model_rows)
                                .transpose()?
                                .unwrap_or_default();
                            let block = alloto_block(indent, wire, base, newline, &rows);
                            let had_newline =
                                text.as_bytes().get(alloto.line_end.saturating_sub(1))
                                    == Some(&b'\n');
                            let replacement = if had_newline {
                                block
                            } else {
                                block
                                    .strip_suffix("\r\n")
                                    .or_else(|| block.strip_suffix('\n'))
                                    .unwrap_or(&block)
                                    .to_owned()
                            };
                            yaml::splice(
                                text,
                                vec![Edit {
                                    start: alloto.line_start,
                                    end: alloto.line_end,
                                    text: replacement,
                                }],
                            )?
                        } else {
                            let indent = providers.indent;
                            let block =
                                alloto_block(indent, wire, base, newline, &yaml::ModelRows::new());
                            let offset = providers
                                .entries
                                .last()
                                .ok_or_else(|| conflict_at(path, UNSUPPORTED_LAYOUT))?
                                .line_end;
                            insert_at_end(text, offset, &block, newline)?
                        }
                    }
                    Node::Scalar(scalar) if scalar.is_null() => {
                        let key_indent = entry_indent(text, providers_entry);
                        let block = alloto_block(
                            key_indent + 2,
                            wire,
                            base,
                            newline,
                            &yaml::ModelRows::new(),
                        );
                        insert_null_mapping(text, providers_entry, &block, newline)?
                    }
                    _ => return Err(conflict_at(path, UNSUPPORTED_LAYOUT)),
                },
            },
            Node::Scalar(scalar) if scalar.is_null() => {
                let block = providers_block(0, wire, base, newline);
                append_root_block(text, Some(document), &block, newline)?
            }
            _ => return Err(conflict_at(path, UNSUPPORTED_LAYOUT)),
        },
    };
    verify_planned(path, &body)?;
    Ok(body)
}

fn edit_config(snapshot: &Snapshot, path: &Path, selector: &str) -> Result<String, Issue> {
    let text = &snapshot.text;
    let document = parse_mapping_document(Some(path), text)?;
    let newline = newline_for(snapshot, document.as_ref());
    let body = match &document {
        None => {
            let block = format!(
                "modelRoles:{newline}{}default: {}{newline}",
                yaml::spaces(2),
                yaml::scalar_text(selector)
            );
            append_root_block(text, None, &block, newline)?
        }
        Some(document) => match &document.root {
            Node::Mapping(root) => match root.get("modelRoles") {
                None => {
                    let indent = root.indent;
                    let block = format!(
                        "{}modelRoles:{newline}{}default: {}{newline}",
                        yaml::spaces(indent),
                        yaml::spaces(indent + 2),
                        yaml::scalar_text(selector)
                    );
                    append_root_block(text, Some(document), &block, newline)?
                }
                Some(roles_entry) => match &roles_entry.value {
                    Node::Mapping(roles) => match roles.get("default") {
                        Some(default_entry) => match &default_entry.value {
                            Node::Scalar(scalar) => {
                                set_scalar_value(text, default_entry, scalar, selector)?
                            }
                            _ => return Err(conflict_at(path, UNSUPPORTED_LAYOUT)),
                        },
                        None => {
                            let line =
                                yaml::emit_scalar_entry(roles.indent, "default", selector, newline);
                            let offset = roles
                                .entries
                                .last()
                                .ok_or_else(|| conflict_at(path, UNSUPPORTED_LAYOUT))?
                                .line_end;
                            insert_at_end(text, offset, &line, newline)?
                        }
                    },
                    Node::Scalar(scalar) if scalar.is_null() => {
                        let key_indent = entry_indent(text, roles_entry);
                        let line =
                            yaml::emit_scalar_entry(key_indent + 2, "default", selector, newline);
                        insert_null_mapping(text, roles_entry, &line, newline)?
                    }
                    _ => return Err(conflict_at(path, UNSUPPORTED_LAYOUT)),
                },
            },
            Node::Scalar(scalar) if scalar.is_null() => {
                let block = format!(
                    "modelRoles:{newline}{}default: {}{newline}",
                    yaml::spaces(2),
                    yaml::scalar_text(selector)
                );
                append_root_block(text, Some(document), &block, newline)?
            }
            _ => return Err(conflict_at(path, UNSUPPORTED_LAYOUT)),
        },
    };
    verify_planned(path, &body)?;
    Ok(body)
}

fn provider_canonical(body: &str, path: &Path) -> Result<String, Issue> {
    let document = parse_mapping_document(Some(path), body)?
        .ok_or_else(|| invalid_at(path, UNSUPPORTED_LAYOUT))?;
    let node = lookup(&document, &["providers", PROVIDER])
        .ok_or_else(|| invalid_at(path, UNSUPPORTED_LAYOUT))?;
    Ok(canonical_node(node))
}

fn validate_wire(wire: &Wire<'_>, models_path: &Path) -> Result<String, Issue> {
    let primary = wire.primary_model()?;
    for model in wire.models {
        if model.id.is_empty() {
            return Err(invalid_at(
                models_path,
                "A model from Alloto has no id; nothing was changed.",
            ));
        }
    }
    if wire.key.expose().starts_with('!') {
        return Err(conflict_at(
            models_path,
            "omp runs an apiKey starting with ! as a shell command and has no escape for it; nothing was changed.",
        ));
    }
    Ok(primary.to_owned())
}

/// Model ids in the final `providers.alloto.models` list, or `None` when the
/// list cannot be read as a supported mapping/sequence. No item is ever
/// included in an error or log.
fn alloto_model_ids(models: &[u8]) -> Option<BTreeSet<String>> {
    let (_, text) = decode_yaml(models).ok()?;
    let text = yaml::expand_sections(&text, &["providers"]).ok()?;
    let document = parse_mapping_document(None, &text).ok()?;
    let Some(document) = document else {
        return Some(BTreeSet::new());
    };
    let Some(root) = root_mapping(&document) else {
        return Some(BTreeSet::new());
    };
    let Some(providers) = root
        .get("providers")
        .and_then(|entry| entry.value.as_mapping())
    else {
        return Some(BTreeSet::new());
    };
    let Some(provider) = providers
        .get(PROVIDER)
        .and_then(|entry| entry.value.as_mapping())
    else {
        return Some(BTreeSet::new());
    };
    let Some(models_entry) = provider.get("models") else {
        return Some(BTreeSet::new());
    };
    let mut ids = BTreeSet::new();
    match &models_entry.value {
        Node::Scalar(scalar) if scalar.is_null() => {}
        Node::Sequence(sequence) => {
            for item in &sequence.items {
                let Node::Mapping(model) = &item.node else {
                    continue;
                };
                if let Some(scalar) = model.get("id").and_then(|entry| entry.value.as_scalar())
                    && !scalar.is_null()
                    && !scalar.value.trim().is_empty()
                {
                    ids.insert(scalar.value.clone());
                }
            }
        }
        _ => return None,
    }
    Some(ids)
}

/// Explicit Alloto candidates in direct roles and named presets, including dormant ones.
fn alloto_role_refs(config: &[u8]) -> Result<Vec<String>, Issue> {
    let (_, text) = decode_yaml(config).map_err(|_| conflict(STRANDED_ROLE))?;
    let text = yaml::expand_sections(&text, &["modelRoles"])?;
    let document = parse_mapping_document(None, &text).map_err(|_| conflict(STRANDED_ROLE))?;
    let Some(document) = document else {
        return Ok(Vec::new());
    };
    let Some(root) = root_mapping(&document) else {
        return Ok(Vec::new());
    };
    let presets = root
        .get("modelPresets")
        .and_then(|entry| entry.value.as_mapping());
    let scopes = std::iter::once(root).chain(
        presets
            .into_iter()
            .flat_map(|mapping| &mapping.entries)
            .filter_map(|entry| entry.value.as_mapping()),
    );
    Ok(scopes
        .filter_map(|scope| scope.get("modelRoles")?.value.as_mapping())
        .flat_map(|roles| &roles.entries)
        .flat_map(|entry| {
            if let Some(scalar) = role_string(&entry.value) {
                return vec![scalar];
            }
            entry
                .value
                .as_sequence()
                .and_then(|seq| {
                    seq.items
                        .iter()
                        .map(|item| role_string(&item.node))
                        .collect()
                })
                .unwrap_or_default()
        })
        .flat_map(|value| value.split(',').map(str::trim))
        .filter_map(alloto_role_model)
        .filter(|model| !has_glob(model))
        .map(str::to_owned)
        .collect())
}

fn alloto_role_model(selector: &str) -> Option<&str> {
    let (provider, model) = selector.split_once('/')?;
    let model = model.trim();
    (provider.trim().eq_ignore_ascii_case(PROVIDER) && !model.is_empty()).then_some(model)
}

fn role_string(node: &Node) -> Option<&str> {
    let scalar = node.as_scalar()?;
    scalar_kind(scalar)
        .starts_with("str:")
        .then_some(scalar.value.as_str())
}

fn resolve_role_model<'a>(ids: &'a BTreeSet<String>, mut model: &str) -> Option<&'a str> {
    loop {
        let candidate = model.trim();
        if let Some(id) = ids.get(candidate) {
            return Some(id);
        }
        let folded = candidate.to_lowercase();
        let mut case_matches = ids.iter().filter(|id| id.to_lowercase() == folded);
        if let Some(id) = case_matches.next() {
            if case_matches.next().is_none() {
                return Some(id);
            }
        } else {
            let spelled = revision_spelling(candidate);
            let mut spelling_matches = ids.iter().filter(|id| revision_spelling(id) == spelled);
            if let Some(id) = spelling_matches.next()
                && spelling_matches.next().is_none()
            {
                return Some(id);
            }
        }
        // v19.8.14 tries a literal ID first, then recursively removes colon
        // suffixes (thinking/speed, or an unknown effort with a warning).
        let (base, _) = model.rsplit_once(':')?;
        model = base;
    }
}

fn revision_spelling(id: &str) -> String {
    let bytes = id.as_bytes();
    id.char_indices()
        .map(|(i, ch)| {
            if ch == '.'
                && i > 0
                && bytes[i - 1].is_ascii_digit()
                && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
            {
                '-'
            } else {
                ch
            }
        })
        .collect::<String>()
        .to_lowercase()
}

/// Refuse a final pair where a role would point at an Alloto model that the
/// final provider no longer offers. Both the models and config files must be
/// supplied as they will be after the mutation; no values are echoed.
pub(crate) fn validate_final_files(
    models: Option<&[u8]>,
    config: Option<&[u8]>,
) -> Result<(), Issue> {
    let Some(config) = config else {
        return Ok(());
    };
    let refs = alloto_role_refs(config)?;
    if refs.is_empty() {
        return Ok(());
    }
    let ids = models.and_then(alloto_model_ids).unwrap_or_default();
    if refs
        .iter()
        .any(|model| resolve_role_model(&ids, model).is_none())
    {
        return Err(conflict(STRANDED_ROLE));
    }
    Ok(())
}

/// Build the plan for omp. Both files are parsed and all conflicts are checked
/// before a single write is returned.
pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let [models_file, config_file] = plan_paths(context)?;
    let primary = validate_wire(wire, &models_file)?;
    check_legacy_migration(context)?;

    let mut models_snapshot = context.snapshot(&models_file, "")?;
    let mut config_snapshot = context.snapshot(&config_file, "")?;
    models_snapshot.text = yaml::expand_sections(&models_snapshot.text, &["providers"])
        .map_err(|e| attach_path(e, &models_file))?;
    config_snapshot.text = yaml::expand_sections(&config_snapshot.text, &["modelRoles"])
        .map_err(|e| attach_path(e, &config_file))?;
    // Validate both layouts and all config-level refusals before producing any
    // bytes, so a failure in either file leaves both untouched.
    let models_document = parse_mapping_document(Some(&models_file), &models_snapshot.text)?;
    let config_document = parse_mapping_document(Some(&config_file), &config_snapshot.text)?;
    if let Some(document) = &models_document
        && let Some(root) = root_mapping(document)
        && let Some(providers) = root.get("providers")
        && !matches!(
            &providers.value,
            Node::Mapping(_) | Node::Scalar(Scalar { .. })
        )
    {
        return Err(conflict_at(&models_file, UNSUPPORTED_LAYOUT));
    }
    if let Some(document) = &models_document
        && let Some(root) = root_mapping(document)
        && let Some(providers) = root.get("providers")
        && let Node::Scalar(scalar) = &providers.value
        && !scalar.is_null()
    {
        return Err(conflict_at(&models_file, UNSUPPORTED_LAYOUT));
    }
    if let Some(document) = &config_document
        && let Some(root) = root_mapping(document)
    {
        let selector = format!("{PROVIDER}/{primary}");
        check_enabled_models(root, &config_file, wire.models, &selector)?;
        check_disabled_providers(root, &config_file)?;
        check_model_preset(root, &config_file, &primary, wire.models)?;
    }

    let base = wire.openai_base();
    let selector = format!("{PROVIDER}/{primary}");
    let models_body = edit_models(&models_snapshot, &models_file, wire, &base)?;
    let config_body = edit_config(&config_snapshot, &config_file, &selector)?;
    validate_final_files(Some(models_body.as_bytes()), Some(config_body.as_bytes()))
        .map_err(|issue| attach_path(issue, &config_file))?;
    let provider_value = provider_canonical(&models_body, &models_file)?;

    let models_managed = vec![
        managed(MODELS_FIELD, &provider_value),
        managed(BASE_FIELD, &base),
        managed(KEY_FIELD, wire.key.expose()),
    ];
    let config_managed = vec![managed(DEFAULT_FIELD, &selector)];

    Ok(Plan::default()
        .write_snapshot(
            models_file,
            encode_yaml(models_snapshot.style.bom, &models_body),
            true,
            &models_snapshot,
            ManagedFormat::Omp,
            models_managed,
        )
        .write_snapshot(
            config_file,
            encode_yaml(config_snapshot.style.bom, &config_body),
            true,
            &config_snapshot,
            ManagedFormat::Omp,
            config_managed,
        ))
}

// ---------------------------------------------------------------------------
// Undo
// ---------------------------------------------------------------------------

struct BaselineText {
    document: Option<yaml::Document>,
    body: String,
}

fn parse_baseline(baseline: Option<&[u8]>) -> Result<Option<BaselineText>, Issue> {
    let Some(bytes) = baseline else {
        return Ok(None);
    };
    let (_, body) = decode_yaml(bytes)?;
    let body = yaml::expand_sections(&body, &["providers", "modelRoles"])?;
    let document = parse_mapping_document(None, &body)?;
    Ok(Some(BaselineText { document, body }))
}

fn baseline_plain_empty(body: &str) -> bool {
    if is_blank_yaml(body) {
        return body.trim().is_empty();
    }
    match yaml::parse_client(body) {
        Ok(document) => {
            matches!(
                &document.root,
                Node::Scalar(scalar) if scalar.is_null()
            ) && !body.lines().any(|line| line.trim_start().starts_with('#'))
        }
        Err(_) => false,
    }
}

fn finish_yaml(
    text: String,
    bom: bool,
    baseline: Option<&[u8]>,
    baseline_text: Option<&BaselineText>,
    newline: &str,
) -> Result<Option<Vec<u8>>, Issue> {
    let blank = is_blank_yaml(&text);
    let commented = text.lines().any(|line| line.trim_start().starts_with('#'));
    let Some(baseline_bytes) = baseline else {
        if blank && !commented {
            return Ok(None);
        }
        return Ok(Some(encode_yaml(bom, &text)));
    };
    if let Some(baseline) = baseline_text {
        if blank && !commented && baseline_plain_empty(&baseline.body) {
            return Ok(Some(baseline_bytes.to_vec()));
        }
        if text == baseline.body {
            return Ok(Some(baseline_bytes.to_vec()));
        }
        if !baseline.body.is_empty() && !baseline.body.ends_with('\n') {
            for suffix in [newline, "\n", "\r\n"] {
                if text == format!("{}{suffix}", baseline.body) {
                    return Ok(Some(baseline_bytes.to_vec()));
                }
            }
        }
    }
    Ok(Some(encode_yaml(bom, &text)))
}

fn restore_models(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
    identity: &ManagedField,
) -> Result<Option<Vec<u8>>, Issue> {
    let (bom, text) = decode_yaml(current)?;
    let text = yaml::expand_sections(&text, &["providers", "modelRoles"])?;
    let baseline_text = parse_baseline(baseline)?;
    let baseline_pair = baseline_text.as_ref().and_then(|baseline| {
        baseline
            .document
            .as_ref()
            .map(|document| (baseline.body.clone(), document.clone()))
    });
    let document = parse_mapping_document(None, &text)?;
    let newline = document
        .as_ref()
        .map(|document| document.newline)
        .unwrap_or_else(|| if text.contains("\r\n") { "\r\n" } else { "\n" });
    let Some(document) = document else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Some(root) = root_mapping(&document) else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Some(providers_entry) = root.get("providers") else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Node::Mapping(providers) = &providers_entry.value else {
        if let Node::Scalar(scalar) = &providers_entry.value
            && scalar.is_null()
        {
            return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
        }
        return Err(conflict(UNSUPPORTED_LAYOUT));
    };
    let Some(entry) = providers.get(PROVIDER) else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    if managed_value_hash(&canonical_node(&entry.value)) != identity.value_hash {
        if let Some(issue) = misrouting_issue(&entry.value, managed) {
            return Err(issue);
        }
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    }
    let baseline_entry = baseline_text
        .as_ref()
        .and_then(|baseline| baseline.document.as_ref())
        .and_then(|document| lookup_entry(document, &["providers", PROVIDER]));
    let mut text = match (baseline_entry, baseline_text.as_ref()) {
        (Some(baseline_entry), Some(baseline)) => {
            replace_entry_with_baseline(&text, entry, &baseline.body, baseline_entry, newline)?
        }
        _ => remove_entry(&text, entry)?,
    };
    text = cleanup_root_container(&text, "providers", baseline_pair.as_ref(), newline)?;
    finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline)
}

fn restore_config(
    current: &[u8],
    baseline: Option<&[u8]>,
    identity: &ManagedField,
) -> Result<Option<Vec<u8>>, Issue> {
    let (bom, text) = decode_yaml(current)?;
    let text = yaml::expand_sections(&text, &["providers", "modelRoles"])?;
    let baseline_text = parse_baseline(baseline)?;
    let baseline_pair = baseline_text.as_ref().and_then(|baseline| {
        baseline
            .document
            .as_ref()
            .map(|document| (baseline.body.clone(), document.clone()))
    });
    let document = parse_mapping_document(None, &text)?;
    let newline = document
        .as_ref()
        .map(|document| document.newline)
        .unwrap_or_else(|| if text.contains("\r\n") { "\r\n" } else { "\n" });
    let Some(document) = document else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Some(root) = root_mapping(&document) else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Some(roles_entry) = root.get("modelRoles") else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Node::Mapping(roles) = &roles_entry.value else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Some(default_entry) = roles.get("default") else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    let Node::Scalar(default_scalar) = &default_entry.value else {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    };
    if default_scalar.is_null() || managed_value_hash(&default_scalar.value) != identity.value_hash
    {
        return finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline);
    }
    let baseline_default = baseline_text
        .as_ref()
        .and_then(|baseline| baseline.document.as_ref())
        .and_then(|document| lookup_entry(document, &["modelRoles", "default"]));
    let mut text = match (baseline_default, baseline_text.as_ref()) {
        (Some(baseline_entry), Some(baseline)) => replace_entry_with_baseline(
            &text,
            default_entry,
            &baseline.body,
            baseline_entry,
            newline,
        )?,
        _ => remove_entry(&text, default_entry)?,
    };
    text = cleanup_root_container(&text, "modelRoles", baseline_pair.as_ref(), newline)?;
    finish_yaml(text, bom, baseline, baseline_text.as_ref(), newline)
}

/// Take Alloto's provider out of the models file and its default role out of
/// the config file. Later edits stay; an entry that still carries Alloto's key
/// but routes it to another host is refused. `None` means the file goes away.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let identity = managed
        .first()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    match identity.path.as_str() {
        MODELS_FIELD => restore_models(current, baseline, managed, identity),
        DEFAULT_FIELD => restore_config(current, baseline, identity),
        _ => Err(Issue::code(ErrorCode::RecoveryRequired)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const MODELS: &str = "models.yml";
    const CONFIG: &str = "config.yml";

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

    fn home_bytes(files: &[(&str, Vec<u8>)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("omp", &home, &temp.path().join("state"), Platform::MacOs);
        for (name, bytes) in files {
            let path = folder(&context).join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        (temp, context)
    }

    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let owned: Vec<(&str, Vec<u8>)> = files
            .iter()
            .map(|(name, text)| (*name, text.as_bytes().to_vec()))
            .collect();
        home_bytes(&owned)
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

    fn bytes_of<'a>(plan: &'a Plan, suffix: &str) -> &'a [u8] {
        &plan
            .writes
            .iter()
            .find(|write| write.path.to_string_lossy().ends_with(suffix))
            .unwrap_or_else(|| {
                panic!(
                    "missing write {suffix}: {:?}",
                    plan.writes
                        .iter()
                        .map(|write| &write.path)
                        .collect::<Vec<_>>()
                )
            })
            .bytes
    }

    fn text_of(plan: &Plan, suffix: &str) -> String {
        String::from_utf8(bytes_of(plan, suffix).to_vec()).unwrap()
    }

    fn managed_of(plan: &Plan, suffix: &str) -> Vec<ManagedField> {
        plan.writes
            .iter()
            .find(|write| write.path.to_string_lossy().ends_with(suffix))
            .unwrap()
            .managed
            .clone()
    }

    fn parse_body(bytes: &[u8]) -> yaml::Document {
        let (_, text) = decode_yaml(bytes).unwrap();
        parse_mapping_document(None, &text).unwrap().unwrap()
    }

    fn string_at(document: &yaml::Document, path: &[&str]) -> Option<String> {
        let node = lookup(document, path)?;
        let scalar = node.as_scalar()?;
        (!scalar.is_null()).then(|| scalar.value.clone())
    }

    fn mappings_at<'a>(document: &'a yaml::Document, path: &[&str]) -> Vec<&'a Mapping> {
        let Some(node) = lookup(document, path) else {
            return Vec::new();
        };
        let Some(sequence) = node.as_sequence() else {
            return Vec::new();
        };
        sequence
            .items
            .iter()
            .filter_map(|item| item.node.as_mapping())
            .collect()
    }

    fn undone(current: &[u8], before: Option<&[u8]>, managed: &[ManagedField]) -> Option<Vec<u8>> {
        restore(current, before, managed).unwrap()
    }

    fn undone_text(
        current: &str,
        before: Option<&str>,
        managed: &[ManagedField],
    ) -> Option<String> {
        undone(current.as_bytes(), before.map(str::as_bytes), managed)
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn plan_writes_models_and_config_with_the_protocol_each_model_needs() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        for write in &plan.writes {
            assert!(write.private, "omp's files hold or accompany the key");
            assert_eq!(write.format, ManagedFormat::Omp);
        }
        let models_file = folder(&context).join(MODELS);
        let config_file = folder(&context).join(CONFIG);
        assert_eq!(folder(&context), context.home.join(".omp").join("agent"));
        assert_eq!(plan.writes[0].path, models_file);
        assert_eq!(plan.writes[1].path, config_file);
        assert_eq!(
            plan.writes[0]
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                "providers.alloto",
                "providers.alloto.baseUrl",
                "providers.alloto.apiKey"
            ]
        );
        assert_eq!(
            plan.writes[1]
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["modelRoles.default"]
        );

        let models = text_of(&plan, MODELS);
        let document = parse_body(models.as_bytes());
        assert_eq!(
            string_at(&document, &["providers", "alloto", "name"]).as_deref(),
            Some("Alloto")
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto", "baseUrl"]).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto", "api"]).as_deref(),
            Some("openai-completions")
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto", "apiKey"]).as_deref(),
            Some(KEY)
        );
        let entries = mappings_at(&document, &["providers", "alloto", "models"]);
        assert_eq!(entries.len(), 3);
        let field = |mapping: &Mapping, key: &str| {
            mapping
                .get(key)
                .and_then(|entry| entry.value.as_scalar())
                .map(|scalar| scalar.value.clone())
        };
        assert_eq!(field(entries[0], "id").as_deref(), Some("deepseek-sample"));
        assert_eq!(
            field(entries[0], "name").as_deref(),
            Some("DeepSeek Sample")
        );
        assert_eq!(
            field(entries[0], "contextWindow").as_deref(),
            Some("200000")
        );
        assert_eq!(field(entries[0], "maxTokens").as_deref(), Some("32000"));
        assert!(entries[0].get("api").is_none());
        assert!(entries[0].get("baseUrl").is_none());
        assert_eq!(field(entries[1], "id").as_deref(), Some("claude-sample"));
        assert_eq!(
            field(entries[1], "api").as_deref(),
            Some("anthropic-messages")
        );
        assert_eq!(
            field(entries[1], "baseUrl").as_deref(),
            Some("https://api.alloto.ai")
        );
        assert_eq!(field(entries[2], "id").as_deref(), Some("gpt-sample"));
        assert_eq!(field(entries[2], "name").as_deref(), Some("gpt-sample"));
        assert_eq!(
            field(entries[2], "api").as_deref(),
            Some("openai-responses")
        );
        assert!(entries[2].get("baseUrl").is_none());

        let config = text_of(&plan, CONFIG);
        let config_doc = parse_body(config.as_bytes());
        assert_eq!(
            string_at(&config_doc, &["modelRoles", "default"]).as_deref(),
            Some("alloto/deepseek-sample")
        );
        assert_eq!(config.matches("default").count(), 1);
        assert!(!config.contains(KEY));
        assert!(!models_file.exists() && !config_file.exists());
        assert!(!folder(&context).join("auth.json").exists());
    }

    #[test]
    fn the_key_is_written_literally_without_pi_style_escapes() {
        for key in ["plain-key", "sk-$-literal", "$HOME", "a!b", "sk-$!-tail"] {
            let (_temp, context) = home(&[]);
            let plan = plan_with(&context, key, &sample_models()).unwrap();
            let document = parse_body(bytes_of(&plan, MODELS));
            assert_eq!(
                string_at(&document, &["providers", "alloto", "apiKey"]).as_deref(),
                Some(key),
                "omp does not use pi's $$ / $! template escapes"
            );
        }
    }

    #[test]
    fn a_key_beginning_with_the_command_prefix_is_refused_before_any_write() {
        let (_temp, context) = home(&[]);
        let error = plan_with(&context, "!touch-command", &sample_models()).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("touch-command"));
        assert!(!folder(&context).exists());
    }

    #[test]
    fn a_test_endpoint_keeps_every_protocol_on_the_same_alloto_origin() {
        let (_temp, context) = home(&[]);
        let key = ApiKey::parse(KEY).unwrap();
        let endpoint = Endpoint::test_loopback(43871).unwrap();
        let models = sample_models();
        let plan = plan(
            &ReadContext::native(&context),
            &Wire {
                key: &key,
                endpoint: &endpoint,
                models: &models,
                menu: None,
            },
        )
        .unwrap();
        let document = parse_body(bytes_of(&plan, MODELS));
        assert_eq!(
            string_at(&document, &["providers", "alloto", "baseUrl"]).as_deref(),
            Some("http://127.0.0.1:43871/v1")
        );
        let entries = mappings_at(&document, &["providers", "alloto", "models"]);
        let field = |mapping: &Mapping, key: &str| {
            mapping
                .get(key)
                .and_then(|entry| entry.value.as_scalar())
                .map(|scalar| scalar.value.clone())
        };
        assert_eq!(
            field(entries[1], "baseUrl").as_deref(),
            Some("http://127.0.0.1:43871")
        );
        assert!(entries[2].get("baseUrl").is_none());
        for entry in &entries {
            let base =
                field(entry, "baseUrl").unwrap_or_else(|| "http://127.0.0.1:43871/v1".to_owned());
            assert_eq!(origin_of(&base).as_deref(), Some("http://127.0.0.1:43871"));
        }
        assert_eq!(
            text_of(&plan, MODELS).matches(KEY).count(),
            1,
            "the key is written once, in Alloto's provider entry"
        );
        assert!(!text_of(&plan, CONFIG).contains(KEY));
    }

    #[test]
    fn the_plan_keeps_comments_other_providers_and_other_settings() {
        let before_models = "# omp models\nproviders:\n  # keep this provider\n  other:\n    baseUrl: https://other.example.invalid/v1\n    api: openai-completions\n    apiKey: OTHER-SYNTHETIC-KEY\n    models:\n      - id: qwen-sample\n        name: Qwen Sample\n# tail\n";
        let before_config = "# config comment\ntheme:\n  dark: titanium\nmodelRoles:\n  smol: other/small\n  slow: other/slow\ntools:\n  approvalMode: write\n";
        let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, before_config)]);
        let plan = plan_for(&context).unwrap();

        let models = text_of(&plan, MODELS);
        assert!(models.contains("# omp models\n"));
        assert!(models.contains("  # keep this provider\n"));
        assert!(models.contains("https://other.example.invalid/v1"));
        assert!(models.contains("OTHER-SYNTHETIC-KEY"));
        assert!(models.contains("      - id: qwen-sample\n        name: Qwen Sample\n"));
        assert!(models.ends_with("# tail\n"));
        let document = parse_body(models.as_bytes());
        assert_eq!(
            string_at(&document, &["providers", "other", "baseUrl"]).as_deref(),
            Some("https://other.example.invalid/v1")
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto", "baseUrl"]).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            mappings_at(&document, &["providers", "alloto", "models"]).len(),
            3
        );

        let config = text_of(&plan, CONFIG);
        assert!(config.contains("# config comment\n"));
        assert!(config.contains("  smol: other/small\n  slow: other/slow\n"));
        assert!(config.contains("theme:\n  dark: titanium\n"));
        assert!(config.contains("tools:\n  approvalMode: write\n"));
        let config_doc = parse_body(config.as_bytes());
        assert_eq!(
            string_at(&config_doc, &["modelRoles", "smol"]).as_deref(),
            Some("other/small")
        );
        assert_eq!(
            string_at(&config_doc, &["modelRoles", "default"]).as_deref(),
            Some("alloto/deepseek-sample")
        );

        assert_eq!(
            undone_text(&models, Some(before_models), &managed_of(&plan, MODELS)).as_deref(),
            Some(before_models),
            "undo restores the exact models baseline"
        );
        assert_eq!(
            undone_text(&config, Some(before_config), &managed_of(&plan, CONFIG)).as_deref(),
            Some(before_config),
            "undo restores the exact config baseline"
        );
    }

    #[test]
    fn a_pre_existing_alloto_provider_and_default_come_back_byte_for_byte() {
        let before_models = "# keep\nproviders:\n  other:\n    baseUrl: https://other.example.invalid/v1\n  alloto:\n    # old provider\n    name: Old\n    baseUrl: https://old.example.invalid/v1\n    api: openai-completions\n    apiKey: OLD-SYNTHETIC-KEY\n    models:\n      - id: old-model\n        name: Old Model\n      - id: claude-old\n        api: anthropic-messages\n        baseUrl: https://old.example.invalid\n# after\n";
        let before_config = "modelRoles:\n  default: old/old-model\n  smol: old/small\n";
        let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, before_config)]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let document = parse_body(models.as_bytes());
        assert_eq!(
            string_at(&document, &["providers", "alloto", "baseUrl"]).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            string_at(&document, &["providers", "alloto", "apiKey"]).as_deref(),
            Some(KEY)
        );
        assert!(models.contains("# keep\n"));
        assert!(models.contains("# after\n"));
        assert!(models.contains("https://other.example.invalid/v1"));
        assert!(!models.contains("old.example.invalid"));
        let config = text_of(&plan, CONFIG);
        assert_eq!(
            string_at(&parse_body(config.as_bytes()), &["modelRoles", "default"]).as_deref(),
            Some("alloto/deepseek-sample")
        );
        assert!(config.contains("  smol: old/small\n"));

        assert_eq!(
            undone_text(&models, Some(before_models), &managed_of(&plan, MODELS)).as_deref(),
            Some(before_models)
        );
        assert_eq!(
            undone_text(&config, Some(before_config), &managed_of(&plan, CONFIG)).as_deref(),
            Some(before_config)
        );
    }

    #[test]
    fn a_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let config = text_of(&plan, CONFIG);
        assert_eq!(undone_text(&models, None, &managed_of(&plan, MODELS)), None);
        assert_eq!(undone_text(&config, None, &managed_of(&plan, CONFIG)), None);

        // A provider and a role the user added after replacing keep the files.
        let more_models = models.replacen(
            "providers:\n",
            "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n",
            1,
        );
        let left = undone_text(&more_models, None, &managed_of(&plan, MODELS)).unwrap();
        let value = parse_body(left.as_bytes());
        assert!(string_at(&value, &["providers", "alloto", "baseUrl"]).is_none());
        assert_eq!(
            string_at(&value, &["providers", "mine", "baseUrl"]).as_deref(),
            Some("https://mine.example.invalid/v1")
        );
        let more_config = config.replacen(
            "modelRoles:\n",
            "theme: dark\nmodelRoles:\n  smol: mine/model\n",
            1,
        );
        let left = undone_text(&more_config, None, &managed_of(&plan, CONFIG)).unwrap();
        let value = parse_body(left.as_bytes());
        assert_eq!(string_at(&value, &["theme"]).as_deref(), Some("dark"));
        assert_eq!(
            string_at(&value, &["modelRoles", "smol"]).as_deref(),
            Some("mine/model")
        );
        assert!(string_at(&value, &["modelRoles", "default"]).is_none());

        // A comment the user added to a file Alloto made is kept too.
        let commented = format!("# my note\n{models}");
        let left = undone_text(&commented, None, &managed_of(&plan, MODELS)).unwrap();
        assert_eq!(left, "# my note\n");
        let commented = format!("# my note\n{config}");
        let left = undone_text(&commented, None, &managed_of(&plan, CONFIG)).unwrap();
        assert_eq!(left, "# my note\n");
    }

    #[test]
    fn an_empty_file_is_filled_and_restored_to_its_exact_bytes() {
        let (_temp, context) = home(&[(MODELS, ""), (CONFIG, "")]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let config = text_of(&plan, CONFIG);
        assert_eq!(
            string_at(
                &parse_body(models.as_bytes()),
                &["providers", "alloto", "baseUrl"]
            )
            .as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            string_at(&parse_body(config.as_bytes()), &["modelRoles", "default"]).as_deref(),
            Some("alloto/deepseek-sample")
        );
        assert_eq!(
            undone_text(&models, Some(""), &managed_of(&plan, MODELS)).as_deref(),
            Some("")
        );
        assert_eq!(
            undone_text(&config, Some(""), &managed_of(&plan, CONFIG)).as_deref(),
            Some("")
        );
    }

    #[test]
    fn a_yaml_null_root_is_treated_as_an_empty_mapping() {
        let (_temp, context) = home(&[(MODELS, "null\n"), (CONFIG, "# keep\nnull\n")]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        assert_eq!(
            string_at(
                &parse_body(models.as_bytes()),
                &["providers", "alloto", "baseUrl"]
            )
            .as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        let config = text_of(&plan, CONFIG);
        assert!(config.starts_with("# keep\n"));
        assert_eq!(
            string_at(&parse_body(config.as_bytes()), &["modelRoles", "default"]).as_deref(),
            Some("alloto/deepseek-sample")
        );
        assert_eq!(
            undone_text(&models, Some("null\n"), &managed_of(&plan, MODELS)).as_deref(),
            Some("null\n")
        );
    }

    #[test]
    fn bom_crlf_and_no_trailing_newline_survive_a_write_and_an_undo() {
        let before_models = b"\xef\xbb\xbf# c\r\nproviders:\r\n  other:\r\n    baseUrl: https://other.example.invalid/v1\r\n";
        let before_config = b"\xef\xbb\xbf# c\r\nmodelRoles:\r\n  smol: other/small\r\n";
        let (_temp, context) = home_bytes(&[
            (MODELS, before_models.to_vec()),
            (CONFIG, before_config.to_vec()),
        ]);
        let plan = plan_for(&context).unwrap();
        for suffix in [MODELS, CONFIG] {
            let bytes = bytes_of(&plan, suffix);
            assert!(bytes.starts_with(&[0xef, 0xbb, 0xbf]), "{suffix}");
            let text = String::from_utf8(bytes[3..].to_vec()).unwrap();
            assert!(
                !text.replace("\r\n", "").contains('\n'),
                "{suffix}: line ends stay"
            );
        }
        assert_eq!(
            undone(
                bytes_of(&plan, MODELS),
                Some(before_models),
                &managed_of(&plan, MODELS)
            )
            .as_deref(),
            Some(before_models.as_slice())
        );
        assert_eq!(
            undone(
                bytes_of(&plan, CONFIG),
                Some(before_config),
                &managed_of(&plan, CONFIG)
            )
            .as_deref(),
            Some(before_config.as_slice())
        );

        let before_models = b"providers:\n  other:\n    baseUrl: https://other.example.invalid/v1";
        let before_config = b"theme: dark";
        let (_temp, context) = home_bytes(&[
            (MODELS, before_models.to_vec()),
            (CONFIG, before_config.to_vec()),
        ]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(
            undone(
                bytes_of(&plan, MODELS),
                Some(before_models),
                &managed_of(&plan, MODELS)
            )
            .as_deref(),
            Some(before_models.as_slice())
        );
        assert_eq!(
            undone(
                bytes_of(&plan, CONFIG),
                Some(before_config),
                &managed_of(&plan, CONFIG)
            )
            .as_deref(),
            Some(before_config.as_slice())
        );
    }

    #[test]
    fn undo_keeps_a_later_default_the_user_chose() {
        let before_models = "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n";
        let before_config = "theme: dark\nmodelRoles:\n  default: old/model\n  smol: old/small\n";
        let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, before_config)]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let config = text_of(&plan, CONFIG);
        let managed = managed_of(&plan, CONFIG);

        // Another default provider/model: the config stays byte for byte and
        // the final pair has no Alloto role to strand.
        let other = config.replace("alloto/deepseek-sample", "openai/gpt-other");
        assert_eq!(
            undone_text(&other, Some(before_config), &managed).as_deref(),
            Some(other.as_str())
        );
        let models_left = undone_text(&models, Some(before_models), &managed_of(&plan, MODELS))
            .expect("models restored");
        validate_final_files(Some(models_left.as_bytes()), Some(other.as_bytes())).unwrap();

        // Another Alloto model is a later user choice and the per-file merge
        // keeps it, but the final pair is refused because undo would remove
        // the Alloto provider that still owns this role.
        let another = config.replace("alloto/deepseek-sample", "alloto/gpt-sample");
        assert_eq!(
            undone_text(&another, Some(before_config), &managed).as_deref(),
            Some(another.as_str())
        );
        let error = validate_final_files(Some(models_left.as_bytes()), Some(another.as_bytes()))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("gpt-sample"));

        // A reference the user later added in another role stays while the
        // default is restored from the baseline, but the same final pair
        // check refuses it when the restored models file lacks the model.
        let referenced = config.replace("smol: old/small", "smol: alloto/gpt-sample");
        let left = undone_text(&referenced, Some(before_config), &managed).unwrap();
        assert!(left.contains("  smol: alloto/gpt-sample\n"), "{left}");
        assert!(left.contains("  default: old/model\n"), "{left}");
        let error =
            validate_final_files(Some(models_left.as_bytes()), Some(left.as_bytes())).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        // The models provider still matches what Alloto wrote: undo takes it
        // out and leaves the user's own provider untouched.
        let left = undone_text(&models, Some(before_models), &managed_of(&plan, MODELS)).unwrap();
        assert_eq!(left, before_models);
    }

    #[test]
    fn final_role_refs_must_match_the_final_alloto_models() {
        let models = b"providers:\n  alloto:\n    name: Alloto\n    models:\n      - id: gpt-sample\n      - id: model:one\n";
        let config = b"modelRoles:\n  default: alloto/gpt-sample\n  smol: alloto/gpt-sample:high\n  slow: other/slow\n";
        validate_final_files(Some(models), Some(config)).unwrap();
        // A model id containing a colon is not mistaken for a thinking suffix.
        validate_final_files(
            Some(models),
            Some(b"modelRoles:\n  smol: alloto/model:one\n  fast: alloto/model:one:low\n"),
        )
        .unwrap();
        // Roles are checked case-insensitively for the provider prefix.
        validate_final_files(
            Some(models),
            Some(b"modelRoles:\n  smol: Alloto/gpt-sample\n"),
        )
        .unwrap();

        let missing = b"modelRoles:\n  smol: alloto/removed-sample\n";
        let error = validate_final_files(Some(models), Some(missing)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("removed-sample"));
        assert!(!error.message.contains("gpt-sample"));

        // Absent/empty models leave an Alloto role stranded; unrelated roles,
        // null roles and configs without roles are always fine.
        validate_final_files(None, Some(b"theme: dark\n")).unwrap();
        validate_final_files(None, Some(b"modelRoles:\n  smol: other/small\n")).unwrap();
        validate_final_files(None, None).unwrap();
        for absent in [
            None,
            Some(
                b"providers:\n  other:\n    baseUrl: https://other.example.invalid/v1\n".as_slice(),
            ),
            Some(b"providers:\n  alloto:\n    models: []\n".as_slice()),
            Some(b"providers:\n  alloto:\n    models: not-a-list\n".as_slice()),
        ] {
            let error =
                validate_final_files(absent, Some(b"modelRoles:\n  default: alloto/gpt-sample\n"))
                    .unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict);
        }
    }

    #[test]
    fn final_roles_accept_ordered_selectors_and_literal_ids_before_suffixes() {
        let models = b"providers:\n  alloto:\n    models:\n      - id: gpt-sample\n      - id: claude-sample\n      - id: literal:max\n      - id: claude-5-1\n";
        let config = b"modelRoles:\n  default: alloto/gpt-sample, alloto/claude-sample\n  smol:\n    - alloto/literal:max\n    - 'other/slow, alloto/CLAUDE-SAMPLE:xhi'\nmodelPresets:\n  dormant:\n    modelRoles:\n      title: 'alloto/claude-sample:high, other/slow'\n      slow: 'Alloto / claude-5.1:high:fast'\n      advisor: null\n";
        validate_final_files(Some(models), Some(config)).unwrap();
        let stranded = b"modelRoles:\n  smol:\n    - other/small\n    - alloto/removed:high\n";
        assert_eq!(
            validate_final_files(Some(models), Some(stranded))
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
    }

    #[test]
    fn plan_refuses_a_retained_role_the_final_catalog_would_strand() {
        let before_models = "providers:\n  other:\n    baseUrl: https://other.example.invalid/v1\n";
        let before_config =
            "theme: dark\nmodelRoles:\n  smol: alloto/gpt-sample:high\n  slow: other/slow\n";
        let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, before_config)]);
        // The full catalog still offers gpt-sample: the alias and unrelated
        // role are preserved and the plan succeeds.
        let plan = plan_for(&context).unwrap();
        let config = text_of(&plan, CONFIG);
        assert!(
            config.contains("  smol: alloto/gpt-sample:high\n"),
            "{config}"
        );
        assert!(config.contains("  slow: other/slow\n"), "{config}");
        validate_final_files(Some(bytes_of(&plan, MODELS)), Some(config.as_bytes())).unwrap();

        // Replacing with a smaller catalog that lacks gpt-sample would strand
        // the retained role: refuse with zero writes and no model list echo.
        let shrunk = vec![Model {
            id: "deepseek-sample".to_owned(),
            name: Some("DeepSeek Sample".to_owned()),
        }];
        let error = plan_with(&context, KEY, &shrunk).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("gpt-sample"));
        assert!(!error.message.contains("deepseek-sample"));
        assert!(!error.message.contains(KEY));
        assert_eq!(
            std::fs::read_to_string(folder(&context).join(MODELS)).unwrap(),
            before_models
        );
        assert_eq!(
            std::fs::read_to_string(folder(&context).join(CONFIG)).unwrap(),
            before_config
        );

        // A pre-existing alias to a model that was never in the final catalog
        // is refused even on the first setup.
        let (_temp, context) = home(&[(
            CONFIG,
            "modelRoles:\n  smol: alloto/never-offered\n  slow: other/slow\n",
        )]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!error.message.contains("never-offered"));
        assert!(!folder(&context).join(MODELS).exists());
    }

    #[test]
    fn undo_preserves_later_provider_edits_and_refuses_misrouted_keys() {
        let before_models = "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n";
        let before_config = "modelRoles:\n  default: old/model\n";
        let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, before_config)]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let managed = managed_of(&plan, MODELS);

        // Editing a non-routing field (the display name) keeps the provider.
        let renamed = models.replace("name: Alloto", "name: My Alloto");
        assert_eq!(
            undone_text(&renamed, Some(before_models), &managed).as_deref(),
            Some(renamed.as_str())
        );

        // Adding another model without a baseUrl keeps the provider.
        let extended = models.replacen(
            "models:\n",
            "models:\n      - id: added-model\n        name: Added\n        contextWindow: 1000\n        maxTokens: 1000\n",
            1,
        );
        assert_eq!(
            undone_text(&extended, Some(before_models), &managed).as_deref(),
            Some(extended.as_str())
        );

        // Moving the provider's address to another host while keeping
        // Alloto's key is refused rather than silently kept misrouted.
        let moved = models.replace(
            "baseUrl: https://api.alloto.ai/v1",
            "baseUrl: https://elsewhere.example.invalid/v1",
        );
        let error =
            restore(moved.as_bytes(), Some(before_models.as_bytes()), &managed).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        // Moving only a model's address to another host is refused too.
        let moved_model = models.replace(
            "baseUrl: https://api.alloto.ai\n",
            "baseUrl: https://elsewhere.example.invalid\n",
        );
        let error = restore(
            moved_model.as_bytes(),
            Some(before_models.as_bytes()),
            &managed,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        // If the user also changed/removed the key, the edit is simply theirs.
        let adopted = moved.replace(KEY, "USER-OWN-KEY");
        assert_eq!(
            undone_text(&adopted, Some(before_models), &managed).as_deref(),
            Some(adopted.as_str())
        );
        let keyless = moved.replace(&format!("    apiKey: {KEY}\n"), "");
        assert_eq!(
            undone_text(&keyless, Some(before_models), &managed).as_deref(),
            Some(keyless.as_str())
        );

        // Deleting the provider by hand leaves the deletion alone.
        let deleted = "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n";
        assert_eq!(
            undone_text(deleted, Some(before_models), &managed).as_deref(),
            Some(deleted)
        );
    }

    #[test]
    fn unsupported_yaml_and_bad_layouts_are_refused_with_zero_writes() {
        let cases: Vec<(&str, &str, ErrorCode)> = vec![
            (
                MODELS,
                "providers:\n  alloto:\n    apiKey: &k SYNTHETIC-NOT-A-KEY\n",
                ErrorCode::Conflict,
            ),
            (MODELS, "providers:\n  alloto: *k\n", ErrorCode::Conflict),
            (
                MODELS,
                "providers:\n  alloto:\n    baseUrl: !!str https://x.example.invalid\n",
                ErrorCode::Conflict,
            ),
            (
                MODELS,
                "providers:\n  alloto:\n    models: []\n",
                ErrorCode::Conflict,
            ),
            (MODELS, "providers: {alloto: {}}\n", ErrorCode::Conflict),
            (MODELS, "- one\n- two\n", ErrorCode::Conflict),
            (
                MODELS,
                "providers:\n  alloto:\n    baseUrl: https://x.example.invalid\n    baseUrl: https://y.example.invalid\n",
                ErrorCode::Conflict,
            ),
            (
                CONFIG,
                "modelRoles: {default: old/model, default: other/model}\n",
                ErrorCode::Conflict,
            ),
            (CONFIG, "modelRoles:\n  - old/model\n", ErrorCode::Conflict),
            (
                CONFIG,
                "modelRoles:\n  default:\n    - old/model\n",
                ErrorCode::Conflict,
            ),
            (
                CONFIG,
                "modelRoles:\n  default: a\n  default: b\n",
                ErrorCode::Conflict,
            ),
            (CONFIG, "- not\n- a\n- mapping\n", ErrorCode::Conflict),
        ];
        for (name, text, expected) in cases {
            let (_temp, context) = home(&[(name, text)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, expected, "{name}: {text:?}");
            assert_eq!(
                std::fs::read_to_string(folder(&context).join(name)).unwrap(),
                text,
                "existing bytes stay"
            );
            let other = if name == MODELS { CONFIG } else { MODELS };
            assert!(
                !folder(&context).join(other).exists(),
                "{name}: no other file is created"
            );
        }

        let (_temp, context) = home_bytes(&[(MODELS, vec![0xff, 0xfe])]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert_eq!(
            std::fs::read(folder(&context).join(MODELS)).unwrap(),
            vec![0xff, 0xfe]
        );
        assert!(!folder(&context).join(CONFIG).exists());
    }

    #[test]
    fn allow_and_disable_lists_that_exclude_alloto_are_conflicts() {
        let before_models = "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n";
        let before = |config: &str| format!("# keep\nmodelRoles:\n  smol: old/small\n{config}");
        for (fragment, expected) in [
            ("enabledModels:\n  - other/*\n", Some(ErrorCode::Conflict)),
            ("enabledModels:\n  - alloto/*\n", None),
            ("enabledModels:\n  - claude-sample\n", None),
            ("enabledModels:\n  - other/*\n  - gpt-*\n", None),
            ("enabledModels: other\n", Some(ErrorCode::Conflict)),
            (
                "enabledModels:\n  - path: /tmp/project\n    models:\n      - other/*\n",
                Some(ErrorCode::Conflict),
            ),
            (
                "enabledModels:\n  - path: /tmp/project\n    models:\n      - alloto/*\n",
                None,
            ),
            (
                "disabledProviders:\n  - alloto\n",
                Some(ErrorCode::Conflict),
            ),
            ("disabledProviders:\n  - ollama\n", None),
            (
                "disabledProviders:\n  - path: /tmp/work\n    providers:\n      - alloto\n",
                Some(ErrorCode::Conflict),
            ),
            (
                "disabledProviders:\n  - path: /tmp/work\n    providers:\n      - ollama\n",
                None,
            ),
            ("disabledProviders: alloto\n", Some(ErrorCode::Conflict)),
        ] {
            let config = before(fragment);
            let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, config.as_str())]);
            let result = plan_for(&context);
            assert_eq!(result.is_ok(), expected.is_none(), "{fragment}");
            if let (Err(error), Some(expected)) = (result, expected) {
                assert_eq!(error.code, expected, "{fragment}");
                assert_eq!(
                    std::fs::read_to_string(folder(&context).join(CONFIG)).unwrap(),
                    config
                );
            }
        }
    }

    #[test]
    fn an_active_model_preset_that_overrides_the_default_is_a_conflict() {
        let before_models = "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n";
        for (fragment, ok) in [
            (
                "modelPreset: work\nmodelPresets:\n  work:\n    modelRoles:\n      default: other/model\n",
                false,
            ),
            (
                "modelPreset: work\nmodelPresets:\n  work:\n    modelRoles:\n      default: null\n",
                false,
            ),
            (
                "modelPreset: work\nmodelPresets:\n  work:\n    modelRoles:\n      default: alloto/deepseek-sample\n",
                true,
            ),
            (
                "modelPreset: work\nmodelPresets:\n  work:\n    modelRoles:\n      default: alloto/deepseek-sample:high, other/small\n",
                true,
            ),
            (
                "modelPreset: work\nmodelPresets:\n  work:\n    modelRoles:\n      smol: other/small\n",
                true,
            ),
            ("modelPreset: missing\n", true),
            ("modelPreset: null\n", true),
        ] {
            let config = format!("{fragment}theme: dark\n");
            let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, config.as_str())]);
            let result = plan_for(&context);
            assert_eq!(result.is_ok(), ok, "{fragment}");
            if !ok {
                assert_eq!(result.unwrap_err().code, ErrorCode::Conflict, "{fragment}");
                assert_eq!(
                    std::fs::read_to_string(folder(&context).join(CONFIG)).unwrap(),
                    config
                );
            }
        }
    }

    #[test]
    fn legacy_json_files_that_omp_would_migrate_refuse_the_change() {
        let (_temp, context) = home(&[("models.json", "{\"providers\":{}}")]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!folder(&context).join(MODELS).exists());
        assert!(!folder(&context).join(CONFIG).exists());

        let (_temp, context) = home(&[("settings.json", "{\"theme\":\"dark\"}")]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(!folder(&context).join(MODELS).exists());
        assert!(!folder(&context).join(CONFIG).exists());

        // Once the YAML file exists omp ignores the legacy JSON source, so
        // the edit is safe and targets the YAML file.
        let before = "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n";
        let (_temp, context) = home(&[
            ("models.yaml", before),
            ("models.json", "{\"providers\":{}}"),
            ("config.yaml", "modelRoles:\n  smol: old/small\n"),
            ("settings.json", "{\"theme\":\"dark\"}"),
        ]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, folder(&context).join("models.yaml"));
        assert_eq!(plan.writes[1].path, folder(&context).join("config.yaml"));
        assert!(!folder(&context).join("models.yml").exists());
        assert!(!folder(&context).join("config.yml").exists());
    }

    #[test]
    fn existing_yaml_names_are_edited_in_place_and_yml_wins_when_both_exist() {
        let before = "providers:\n  mine:\n    baseUrl: https://mine.example.invalid/v1\n";
        let (_temp, context) = home(&[("models.yaml", before), ("config.yaml", "theme: dark\n")]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, folder(&context).join("models.yaml"));
        assert_eq!(plan.writes[1].path, folder(&context).join("config.yaml"));

        let before_yml = "theme: dark\n";
        let (_temp, context) = home(&[
            (MODELS, before),
            ("models.yaml", before),
            (CONFIG, before_yml),
            ("config.yaml", "theme: light\n"),
        ]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, folder(&context).join(MODELS));
        assert_eq!(plan.writes[1].path, folder(&context).join(CONFIG));
        assert_eq!(
            std::fs::read_to_string(folder(&context).join("models.yaml")).unwrap(),
            before,
            "the lower-precedence file is not touched"
        );
        assert_eq!(
            std::fs::read_to_string(folder(&context).join("config.yaml")).unwrap(),
            "theme: light\n"
        );
    }

    #[test]
    fn the_folder_follows_the_resolved_client_directory_override() {
        let temp = test_tempdir();
        let home_dir = temp.path().join("home");
        let mut context = test_context(
            "omp",
            &home_dir,
            &temp.path().join("state"),
            Platform::MacOs,
        );
        assert_eq!(folder(&context), home_dir.join(".omp").join("agent"));
        assert_eq!(
            paths(&context),
            [
                home_dir.join(".omp").join("agent").join(MODELS),
                home_dir.join(".omp").join("agent").join(CONFIG),
            ]
        );
        let custom = temp.path().join("profiles").join("work").join("agent");
        context.dirs.insert("omp", custom.clone());
        assert_eq!(folder(&context), custom);
        assert_eq!(path(&context), custom.join(MODELS));
        assert_eq!(paths(&context), [custom.join(MODELS), custom.join(CONFIG)]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, custom.join(MODELS));
        assert_eq!(plan.writes[1].path, custom.join(CONFIG));
        assert!(!home_dir.join(".omp").exists());
    }

    #[test]
    fn windows_platform_keeps_the_omp_agent_folder_under_the_home() {
        let temp = test_tempdir();
        let home_dir = temp.path().join("Users").join("someone");
        let context = test_context(
            "omp",
            &home_dir,
            &temp.path().join("state"),
            Platform::Windows,
        );
        assert_eq!(folder(&context), home_dir.join(".omp").join("agent"));
        assert_eq!(
            path(&context),
            home_dir.join(".omp").join("agent").join(MODELS)
        );
        assert_eq!(
            paths(&context),
            [
                home_dir.join(".omp").join("agent").join(MODELS),
                home_dir.join(".omp").join("agent").join(CONFIG),
            ]
        );
    }

    #[test]
    fn address_reads_the_provider_base_and_no_models_errors() {
        let (_temp, context) = home(&[]);
        assert_eq!(address(&context), None);
        let plan = plan_for(&context).unwrap();
        std::fs::create_dir_all(folder(&context)).unwrap();
        std::fs::write(folder(&context).join(MODELS), bytes_of(&plan, MODELS)).unwrap();
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        let error = plan_with(&context, KEY, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::NoModels);
    }

    #[test]
    fn null_containers_are_filled_and_restored_to_their_exact_bytes() {
        let before_models = "# top\nproviders: null\n";
        let before_config = "# top\nmodelRoles:\n";
        let (_temp, context) = home(&[(MODELS, before_models), (CONFIG, before_config)]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        assert_eq!(
            string_at(
                &parse_body(models.as_bytes()),
                &["providers", "alloto", "baseUrl"]
            )
            .as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert!(models.starts_with("# top\n"));
        let config = text_of(&plan, CONFIG);
        assert!(config.starts_with("# top\n"));
        assert_eq!(
            string_at(&parse_body(config.as_bytes()), &["modelRoles", "default"]).as_deref(),
            Some("alloto/deepseek-sample")
        );
        assert_eq!(
            undone_text(&models, Some(before_models), &managed_of(&plan, MODELS)).as_deref(),
            Some(before_models)
        );
        assert_eq!(
            undone_text(&config, Some(before_config), &managed_of(&plan, CONFIG)).as_deref(),
            Some(before_config)
        );
    }

    #[test]
    fn model_names_with_yaml_special_characters_stay_strings_and_parse_back() {
        let models = vec![
            Model {
                id: "model:one".to_owned(),
                name: Some("Model: One # not a comment".to_owned()),
            },
            Model {
                id: "true".to_owned(),
                name: Some("123".to_owned()),
            },
        ];
        let (_temp, context) = home(&[]);
        let plan = plan_with(&context, KEY, &models).unwrap();
        let document = parse_body(bytes_of(&plan, MODELS));
        let entries = mappings_at(&document, &["providers", "alloto", "models"]);
        let field = |mapping: &Mapping, key: &str| {
            mapping
                .get(key)
                .and_then(|entry| entry.value.as_scalar())
                .map(|scalar| scalar.value.clone())
        };
        assert_eq!(field(entries[0], "id").as_deref(), Some("model:one"));
        assert_eq!(
            field(entries[0], "name").as_deref(),
            Some("Model: One # not a comment")
        );
        assert_eq!(field(entries[1], "id").as_deref(), Some("true"));
        assert_eq!(field(entries[1], "name").as_deref(), Some("123"));
        let config = text_of(&plan, CONFIG);
        assert_eq!(
            string_at(&parse_body(config.as_bytes()), &["modelRoles", "default"]).as_deref(),
            Some("alloto/model:one")
        );
    }

    #[test]
    fn fixture_cases_are_synthetic_and_round_trip() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/omp");
        let read = |case: &str, tree: &str, name: &str| {
            std::fs::read(fixtures.join(case).join(tree).join(".omp/agent").join(name)).unwrap()
        };
        for (case, platform) in [
            ("commented-other-provider", Platform::MacOs),
            ("existing-alloto", Platform::MacOs),
            ("windows-bom-crlf", Platform::Windows),
            ("empty-file", Platform::MacOs),
        ] {
            let before_models = read(case, "before", MODELS);
            let before_config = read(case, "before", CONFIG);
            // empty-file's checked-in files are empty; git keeps them as files.
            let temp = test_tempdir();
            let home_dir = temp.path().join("home");
            let context = test_context("omp", &home_dir, &temp.path().join("state"), platform);
            std::fs::create_dir_all(folder(&context)).unwrap();
            std::fs::write(folder(&context).join(MODELS), &before_models).unwrap();
            std::fs::write(folder(&context).join(CONFIG), &before_config).unwrap();
            let plan = plan_for(&context).unwrap();
            for (name, write, expected_tree) in [
                (MODELS, &plan.writes[0], "expected"),
                (CONFIG, &plan.writes[1], "expected"),
            ] {
                let expected = String::from_utf8(read(case, expected_tree, name)).unwrap();
                let shown = String::from_utf8(write.bytes.clone())
                    .unwrap()
                    .replace("https://api.alloto.ai/v1", "https://api.example.invalid/v1")
                    .replace("https://api.alloto.ai", "https://api.example.invalid");
                assert_eq!(shown, expected, "{case}: {name}");
                let restored = restore(
                    &write.bytes,
                    Some(if name == MODELS {
                        before_models.as_slice()
                    } else {
                        before_config.as_slice()
                    }),
                    &write.managed,
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    restored,
                    if name == MODELS {
                        before_models.clone()
                    } else {
                        before_config.clone()
                    },
                    "{case}: {name} exact undo"
                );
            }
        }
        for (case, name) in [
            ("anchors", MODELS),
            ("flow", MODELS),
            ("disabled-provider", CONFIG),
        ] {
            let before = read(case, "before", name);
            let before_other = read(case, "before", if name == MODELS { CONFIG } else { MODELS });
            let temp = test_tempdir();
            let home_dir = temp.path().join("home");
            let context = test_context(
                "omp",
                &home_dir,
                &temp.path().join("state"),
                Platform::MacOs,
            );
            std::fs::create_dir_all(folder(&context)).unwrap();
            std::fs::write(folder(&context).join(name), &before).unwrap();
            std::fs::write(
                folder(&context).join(if name == MODELS { CONFIG } else { MODELS }),
                &before_other,
            )
            .unwrap();
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{case}");
            assert_eq!(std::fs::read(folder(&context).join(name)).unwrap(), before);
            assert!(!fixtures.join(case).join("expected").exists());
        }
        assert!(fixtures.join("README.md").is_file());
        let mut checked = 0;
        fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, files);
                } else {
                    files.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(&fixtures, &mut files);
        for file in files {
            if matches!(
                file.file_name().and_then(|name| name.to_str()),
                Some("README.md" | ".gitattributes")
            ) {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            for forbidden in ["https://api.alloto.ai", "sk-", "BEGIN PRIVATE KEY"] {
                assert!(
                    !text.contains(forbidden),
                    "{} contains forbidden text {forbidden:?}",
                    file.display()
                );
            }
            checked += 1;
        }
        assert!(checked >= 10, "fixture files were not found");
    }
}
