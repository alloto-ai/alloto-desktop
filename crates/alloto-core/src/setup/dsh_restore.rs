//! Field-level undo for the DeepSeek Harness YAML files.
//!
//! Undo restores each managed field to the value it had in the immutable
//! baseline (or removes a field Alloto introduced). Every step is a small
//! source splice followed by a fresh parse, so later edits to unrelated lines
//! survive, and a container Alloto created disappears only when it is empty
//! again. The endpoint and the credential are coupled: when a profile's
//! `baseURL` no longer points where Alloto put it, restoring an earlier
//! `ALLOTO_API_KEY` value could hand a previous key to a different endpoint,
//! so that credential value is left as it stands.

use super::adapters::dsh;
use super::adapters::dsh_ids::{
    API_KEY_REF, DEFAULT_MODEL_ENTRY_ID, PROFILE_NAMES, PROVIDER_ENTRY_ID, PROVIDER_ROUTE,
};
use super::paths::TargetContext;
use super::store::{ManagedField, managed_value_hash};
use super::types::{ErrorCode, Issue};
use super::yaml::{self, Document, Edit, Mapping, Node, Scalar};

const NO_MANAGED_OK: &str =
    "A changed YAML file cannot be undone without its managed-field record; nothing was changed.";

fn conflict(message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn invalid(message: &str) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, message)
}

fn parse_path(path: &str) -> Result<Vec<&str>, Issue> {
    let parts: Vec<&str> = path.split('.').collect();
    if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(parts)
}

fn decode(bytes: &[u8]) -> Result<(bool, String), Issue> {
    let bom = bytes.starts_with(&[0xef, 0xbb, 0xbf]);
    let body = if bom { &bytes[3..] } else { bytes };
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| invalid("The existing file is not valid UTF-8."))?;
    Ok((bom, text))
}

fn comment_only(text: &str) -> bool {
    text.lines()
        .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
}

fn is_models_path(path: &str) -> bool {
    path.ends_with(".models")
}

/// Validate the one target row for `id` in a profile patch and return it.
fn row_mapping<'a>(root: &'a Node, id: &str) -> Result<Option<&'a Mapping>, Issue> {
    let Some(sequence) = root.as_sequence() else {
        return Err(invalid(
            "The profile patch must be a YAML sequence; nothing was changed.",
        ));
    };
    let mut found = None;
    for item in &sequence.items {
        let mapping = item.node.as_mapping().ok_or_else(|| {
            invalid("Every profile patch entry must be a mapping; nothing was changed.")
        })?;
        let Some(id_scalar) = mapping.get("id").and_then(|entry| entry.value.as_scalar()) else {
            continue;
        };
        if id_scalar.is_null() || id_scalar.value != id {
            continue;
        }
        if mapping.get("insert").is_some() {
            return Err(conflict(
                "A profile patch entry with this id is ambiguous; nothing was changed.",
            ));
        }
        if found.is_some() {
            return Err(conflict(
                "The profile patch names the same entry more than once; nothing was changed.",
            ));
        }
        found = Some(mapping);
    }
    Ok(found)
}

fn traverse_mapping<'a>(mapping: &'a Mapping, path: &[&str]) -> Option<&'a Node> {
    let (first, rest) = path.split_first()?;
    let mut current = &mapping.get(first)?.value;
    for key in rest {
        let map = current.as_mapping()?;
        current = &map.get(key)?.value;
    }
    Some(current)
}

fn lookup_patch<'a>(document: &'a Document, path: &[&str]) -> Result<Option<&'a Node>, Issue> {
    let (id, rest) = path
        .split_first()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    if rest.is_empty() {
        return Ok(None);
    }
    let Some(row) = row_mapping(&document.root, id)? else {
        return Ok(None);
    };
    Ok(traverse_mapping(row, rest))
}

fn lookup<'a>(
    document: &'a Document,
    path: &[&str],
    credentials: bool,
) -> Result<Option<&'a Node>, Issue> {
    if credentials {
        Ok(document.root.lookup(path))
    } else {
        lookup_patch(document, path)
    }
}

fn field_holds(
    document: &Document,
    field: &ManagedField,
    credentials: bool,
) -> Result<bool, Issue> {
    let path = parse_path(&field.path)?;
    let Some(node) = lookup(document, &path, credentials)? else {
        return Ok(false);
    };
    let hash = if is_models_path(&field.path) {
        managed_value_hash(&dsh::canonical_node_json(node))
    } else {
        let Some(scalar) = node.as_scalar() else {
            return Ok(false);
        };
        if scalar.is_null() {
            return Ok(false);
        }
        managed_value_hash(&scalar.value)
    };
    Ok(hash == field.value_hash)
}

fn baseline_lookup<'a>(
    baseline: Option<&'a Document>,
    path: &[&str],
    credentials: bool,
    flat: bool,
) -> Result<Option<&'a yaml::Entry>, Issue> {
    let Some(document) = baseline else {
        return Ok(None);
    };
    if credentials && flat {
        // A pre-release flat document nests every top-level name under `refs:`
        // after migration; its original names are the same references.
        let Some(root) = document.root.as_mapping() else {
            return Ok(None);
        };
        let (first, rest) = path
            .split_first()
            .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
        if *first != "refs" || rest.len() != 1 {
            return Ok(None);
        }
        return Ok(root.get(rest[0]));
    }
    let (key, parent) = path
        .split_last()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    Ok(parent_mapping(document, parent, credentials)?.and_then(|mapping| mapping.get(key)))
}

/// The current mapping at a managed-field parent path, when it exists.
fn parent_mapping<'a>(
    document: &'a Document,
    parent: &[&str],
    credentials: bool,
) -> Result<Option<&'a Mapping>, Issue> {
    if credentials {
        if parent.is_empty() {
            return Ok(document.root.as_mapping());
        }
        return Ok(traverse_mapping_parent(&document.root, parent));
    }
    let Some((id, rest)) = parent.split_first() else {
        return Ok(None);
    };
    let Some(row) = row_mapping(&document.root, id)? else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Ok(Some(row));
    }
    Ok(traverse_mapping_parent_from(row, rest))
}

fn traverse_mapping_parent<'a>(root: &'a Node, path: &[&str]) -> Option<&'a Mapping> {
    let mapping = root.as_mapping()?;
    traverse_mapping_parent_from(mapping, path)
}

fn traverse_mapping_parent_from<'a>(mapping: &'a Mapping, path: &[&str]) -> Option<&'a Mapping> {
    let (last, parents) = path.split_last()?;
    let mut current = mapping;
    for key in parents {
        current = current.get(key)?.value.as_mapping()?;
    }
    current.get(last)?.value.as_mapping()
}

fn scalar_raw(scalar: &Scalar) -> String {
    if scalar.is_null() {
        "null".to_owned()
    } else {
        yaml::scalar_text(&scalar.value)
    }
}

/// Insert ` value` after the colon of a `key:` line whose value was null.
fn insert_after_colon(text: &str, entry: &yaml::Entry, value: &str) -> Result<Edit, Issue> {
    let colon = text
        .get(entry.key_span.end..entry.line_end)
        .and_then(|rest| rest.find(':'))
        .map(|index| entry.key_span.end + index + 1)
        .ok_or_else(|| invalid("The YAML scalar has no value separator."))?;
    Ok(Edit {
        start: colon,
        end: colon,
        text: format!(" {value}"),
    })
}

fn parse_file(text: &str, credentials: bool) -> Result<Document, Issue> {
    if credentials {
        yaml::parse(text)
    } else {
        yaml::parse_dsh_profile(text)
    }
}

fn restore_value(
    text: &str,
    path: &[&str],
    original: &yaml::Entry,
    source: &str,
    credentials: bool,
) -> Result<String, Issue> {
    let document = parse_file(text, credentials)?;
    let (key, parent_path) = path
        .split_last()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    let Some(parent) = parent_mapping(&document, parent_path, credentials)? else {
        return Ok(text.to_owned());
    };
    let baseline = &original.value;
    let render = |indent| {
        // Preserve inline model syntax, comments and scalar types even when
        // an edit elsewhere in the file requires a field-level undo.
        if !credentials
            && *key == "models"
            && indent == original.key_span.start - original.line_start
        {
            let mut raw = source[original.line_start..original.line_end].to_owned();
            if !raw.ends_with('\n') {
                raw.push_str(document.newline);
            }
            raw
        } else {
            yaml::emit_entry(indent, key, baseline, document.newline)
        }
    };
    let Some(entry) = parent.get(key) else {
        // Re-introduce a managed field Alloto wrote before and the person
        // removed later, inside a container that still exists.
        let offset = parent
            .entries
            .last()
            .ok_or_else(|| invalid("The parent YAML mapping is empty."))?
            .line_end;
        let prefix = if offset == text.len() && !text.ends_with('\n') {
            document.newline
        } else {
            ""
        };
        let rendered = render(parent.indent);
        return yaml::splice(
            text,
            vec![Edit {
                start: offset,
                end: offset,
                text: format!("{prefix}{rendered}"),
            }],
        );
    };
    match (&entry.value, baseline) {
        (Node::Scalar(current), Node::Scalar(wanted)) => {
            if current.is_null() && wanted.is_null() {
                return Ok(text.to_owned());
            }
            if current.is_null() && current.span.start >= current.span.end {
                let edit = insert_after_colon(text, entry, &scalar_raw(wanted))?;
                return yaml::splice(text, vec![edit]);
            }
            yaml::splice(
                text,
                vec![Edit {
                    start: current.span.start,
                    end: current.span.end,
                    text: scalar_raw(wanted),
                }],
            )
        }
        _ => {
            let line_start = yaml::line_start(text, entry.key_span.start);
            let indent = entry.key_span.start - line_start;
            let rendered = render(indent);
            yaml::splice(
                text,
                vec![Edit {
                    start: entry.line_start,
                    end: entry.line_end,
                    text: rendered,
                }],
            )
        }
    }
}

fn remove_value(text: &str, path: &[&str], credentials: bool) -> Result<String, Issue> {
    let document = parse_file(text, credentials)?;
    let (key, parent_path) = path
        .split_last()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    let Some(parent) = parent_mapping(&document, parent_path, credentials)? else {
        return Ok(text.to_owned());
    };
    let Some(entry) = parent.get(key) else {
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

fn is_empty_container(node: &Node) -> bool {
    match node {
        Node::Scalar(scalar) => scalar.is_null(),
        Node::Mapping(mapping) => mapping.entries.is_empty(),
        Node::Sequence(_) => false,
    }
}

/// Remove an adapter-created container when nothing is left inside it.
fn cleanup_container(text: &str, path: &[&str], credentials: bool) -> Result<String, Issue> {
    let document = parse_file(text, credentials)?;
    let (key, parent_path) = path
        .split_last()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    let Some(parent) = parent_mapping(&document, parent_path, credentials)? else {
        return Ok(text.to_owned());
    };
    let Some(entry) = parent.get(key) else {
        return Ok(text.to_owned());
    };
    if !is_empty_container(&entry.value) {
        return Ok(text.to_owned());
    }
    yaml::splice(
        text,
        vec![Edit {
            start: entry.line_start,
            end: entry.line_end,
            text: String::new(),
        }],
    )
}

/// Remove a top-level row Alloto added when only its `id` remains. If it was
/// the last row, the file goes back to the empty `[]` template in place.
fn cleanup_row(text: &str, id: &str) -> Result<String, Issue> {
    let document = yaml::parse_dsh_profile(text)?;
    let Some(sequence) = document.root.as_sequence() else {
        return Ok(text.to_owned());
    };
    if sequence.flow_empty.is_some() {
        return Ok(text.to_owned());
    }
    let Some(index) = sequence.items.iter().position(|item| {
        item.node
            .as_mapping()
            .and_then(|mapping| mapping.get("id"))
            .and_then(|entry| entry.value.as_scalar())
            .is_some_and(|id_scalar| !id_scalar.is_null() && id_scalar.value == id)
    }) else {
        return Ok(text.to_owned());
    };
    let Some(mapping) = sequence.items[index].node.as_mapping() else {
        return Ok(text.to_owned());
    };
    if mapping.entries.len() != 1 || mapping.entries[0].key != "id" {
        return Ok(text.to_owned());
    }
    let item = &sequence.items[index];
    let replacement = if sequence.items.len() == 1 {
        let ends_newline = text.as_bytes().get(item.line_end.saturating_sub(1)) == Some(&b'\n');
        if ends_newline {
            format!("[]{newline}", newline = document.newline)
        } else {
            "[]".to_owned()
        }
    } else {
        String::new()
    };
    yaml::splice(
        text,
        vec![Edit {
            start: item.line_start,
            end: item.line_end,
            text: replacement,
        }],
    )
}

fn baseline_has_patch_container(baseline: Option<&Document>, path: &[&str]) -> Result<bool, Issue> {
    let Some(document) = baseline else {
        return Ok(false);
    };
    let Some((id, rest)) = path.split_first() else {
        return Ok(false);
    };
    let Some(row) = row_mapping(&document.root, id)? else {
        return Ok(false);
    };
    if rest.is_empty() {
        return Ok(true);
    }
    Ok(traverse_mapping(row, rest).is_some_and(|node| node.as_mapping().is_some()))
}

fn baseline_has_refs(baseline: Option<&Document>, flat: bool) -> bool {
    if flat {
        return true;
    }
    let Some(root) = baseline.and_then(|document| document.root.as_mapping()) else {
        return false;
    };
    if root.get("version").is_none() {
        // An empty/comment-only baseline has no mapping at all; a non-empty
        // versionless document is the flat layout.
        return !root.entries.is_empty();
    }
    root.get("refs").is_some()
}

/// Parse and restore one YAML file. Returns the new bytes, always present for
/// this format (`ManagedFormat::Yaml`).
pub(crate) fn restore_managed(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    if managed.is_empty() {
        return Err(conflict(NO_MANAGED_OK));
    }
    let credentials = managed[0].path.starts_with("refs.");
    for field in managed {
        parse_path(&field.path)?;
    }
    let (bom, mut text) = decode(current)?;
    let document = parse_file(&text, credentials)?;
    if credentials {
        if document.root.as_mapping().is_none() {
            return Err(invalid(
                "The existing credentials file must be a mapping; nothing was changed.",
            ));
        }
    } else {
        let sequence = document.root.as_sequence().ok_or_else(|| {
            invalid("The profile patch must be a YAML sequence; nothing was changed.")
        })?;
        for item in &sequence.items {
            if item.node.as_mapping().is_none() {
                return Err(invalid(
                    "Every profile patch entry must be a mapping; nothing was changed.",
                ));
            }
        }
        // Ambiguity is checked before any mutation.
        row_mapping(&document.root, PROVIDER_ENTRY_ID)?;
        row_mapping(&document.root, DEFAULT_MODEL_ENTRY_ID)?;
    }

    let baseline_text = baseline.map(decode).transpose()?.map(|(_, body)| body);
    let baseline_document = baseline_text
        .as_deref()
        .filter(|body| !credentials || !(body.trim().is_empty() || comment_only(body)))
        .map(|body| parse_file(body, credentials))
        .transpose()?;
    let flat = credentials
        && baseline_document.as_ref().is_some_and(|document| {
            document
                .root
                .as_mapping()
                .is_some_and(|mapping| mapping.get("version").is_none())
        });

    // Decide which fields go back before writing anything.
    let first_holds = field_holds(&document, &managed[0], credentials)?;
    let mut selected = Vec::new();
    for field in managed {
        if first_holds || field_holds(&document, field, credentials)? {
            selected.push(field);
        }
    }

    for field in selected {
        let path = parse_path(&field.path)?;
        let baseline_value = baseline_lookup(baseline_document.as_ref(), &path, credentials, flat)?;
        text = match baseline_value.zip(baseline_text.as_deref()) {
            Some((entry, source)) => restore_value(&text, &path, entry, source, credentials)?,
            None => remove_value(&text, &path, credentials)?,
        };
    }
    if credentials {
        if !baseline_has_refs(baseline_document.as_ref(), flat) {
            text = cleanup_container(&text, &["refs"], true)?;
        }
    } else {
        let provider_containers: Vec<Vec<&str>> = vec![
            vec![PROVIDER_ENTRY_ID, "config", "providers", PROVIDER_ROUTE],
            vec![PROVIDER_ENTRY_ID, "config", "providers"],
            vec![PROVIDER_ENTRY_ID, "config"],
        ];
        for path in &provider_containers {
            if !baseline_has_patch_container(baseline_document.as_ref(), path)? {
                text = cleanup_container(&text, path, false)?;
            }
        }
        if !baseline_has_patch_container(baseline_document.as_ref(), &[PROVIDER_ENTRY_ID])? {
            text = cleanup_row(&text, PROVIDER_ENTRY_ID)?;
        }
        let default_path = [DEFAULT_MODEL_ENTRY_ID, "config"];
        if !baseline_has_patch_container(baseline_document.as_ref(), &default_path)? {
            text = cleanup_container(&text, &default_path, false)?;
        }
        if !baseline_has_patch_container(baseline_document.as_ref(), &[DEFAULT_MODEL_ENTRY_ID])? {
            text = cleanup_row(&text, DEFAULT_MODEL_ENTRY_ID)?;
        }
    }

    let bytes = if bom {
        let mut out = Vec::with_capacity(text.len() + 3);
        out.extend_from_slice(&[0xef, 0xbb, 0xbf]);
        out.extend_from_slice(text.as_bytes());
        out
    } else {
        text.into_bytes()
    };
    Ok(Some(bytes))
}

pub(crate) fn credential_ref(bytes: Option<&[u8]>) -> Result<Option<String>, Issue> {
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let (_, text) = decode(bytes)?;
    if text.trim().is_empty() || comment_only(&text) {
        return Ok(None);
    }
    let document = yaml::parse(&text)?;
    let root = document.root.as_mapping().ok_or_else(|| {
        conflict("The saved credential layout cannot be verified; nothing was changed.")
    })?;
    let value = if root.get("version").is_some() {
        root.get("refs")
            .and_then(|entry| entry.value.as_mapping())
            .and_then(|refs| refs.get(API_KEY_REF))
            .map(|entry| &entry.value)
    } else {
        root.get(API_KEY_REF).map(|entry| &entry.value)
    };
    match value {
        None => Ok(None),
        Some(Node::Scalar(scalar)) if scalar.is_null() || scalar.value.is_empty() => Ok(None),
        Some(Node::Scalar(scalar)) => Ok(Some(scalar.value.clone())),
        Some(_) => Err(conflict(
            "The saved credential value cannot be verified; nothing was changed.",
        )),
    }
}

fn dsh_base_path() -> String {
    format!("{PROVIDER_ENTRY_ID}.config.providers.{PROVIDER_ROUTE}.baseURL")
}

/// The endpoint a profile patch assigns to Alloto's provider route, or `None`
/// when the route has no URL. Unreadable or unsupported YAML is reported so
/// callers can fail closed instead of guessing.
pub(crate) fn profile_endpoint(bytes: Option<&[u8]>) -> Result<Option<String>, Issue> {
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let (_, body) = decode(bytes)?;
    if body.trim().is_empty() || comment_only(&body) {
        return Ok(None);
    }
    let document = yaml::parse_dsh_profile(&body)?;
    let base_path = dsh_base_path();
    let field_path = parse_path(&base_path)?;
    match lookup_patch(&document, &field_path)? {
        None => Ok(None),
        Some(node) => match node.as_scalar() {
            Some(scalar) if scalar.is_null() => Ok(None),
            Some(scalar) => Ok(Some(scalar.value.clone())),
            None => Err(conflict(
                "The profile endpoint is not a string; it cannot be verified.",
            )),
        },
    }
}

/// What undo will leave in one profile patch and what its immutable baseline
/// held, as endpoints. Errors mark the association unprovable and fail closed.
pub(crate) struct ProfileEndpoint {
    pub profile: &'static str,
    pub planned: Result<Option<String>, Issue>,
    pub baseline: Result<Option<String>, Issue>,
}

/// Whether undo must leave the credentials file untouched because restoring
/// its earlier `ALLOTO_API_KEY` would expose that earlier key to an endpoint
/// the person changed since Alloto wrote the connection.
///
/// Both profiles are checked against the endpoint the plan will actually
/// leave. Any divergence or unprovable profile keeps the current credential.
pub(crate) fn skip_credential_restore(
    context: &TargetContext,
    baseline: Option<&[u8]>,
    profiles: &[ProfileEndpoint],
) -> Result<bool, Issue> {
    if credential_ref(baseline)?.is_none() {
        return Ok(false);
    }
    // Configure only saved this key with a non-shadowing root patch. It is
    // not managed by Undo, so its current contents must still prove that.
    if dsh::check_home_patch(context).is_err() {
        return Ok(true);
    }
    for profile in PROFILE_NAMES {
        let Some(entry) = profiles.iter().find(|entry| entry.profile == profile) else {
            return Ok(true);
        };
        let (Ok(planned), Ok(original)) = (&entry.planned, &entry.baseline) else {
            return Ok(true);
        };
        if planned != original {
            return Ok(true);
        }
    }
    Ok(false)
}
