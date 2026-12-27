//! The DeepSeek Harness adapter.
//!
//! Two files carry one connection: `$DSH_HOME/.credentials.yaml` holds the
//! key, and both the web and desktop profiles hold a `cordis.patch.yml` whose
//! top-level sequence merges Alloto's provider route and default model into
//! whatever the person already wrote. Every edit is a source-span splice, so
//! comments, unrelated providers, other entries and unknown sibling fields
//! stay byte-for-byte as they were. One plan writes all three files, and one
//! journaled transaction commits or rolls them back together.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::super::fsops;
use super::super::paths::TargetContext;
use super::super::store::{ManagedField, ManagedFormat, managed_value_hash};
use super::super::text::TextStyle;
use super::super::types::{ApiKey, Endpoint, ErrorCode, Issue, Model};
use super::super::yaml::{self, Edit, Mapping, Node, Sequence};
use super::{Plan, Snapshot, Wire};
use crate::setup::adapters::dsh_ids::{
    API_KEY_REF, DEFAULT_MODEL_ENTRY_ID, PREFERRED_MODEL_ID, PROFILE_NAMES, PROVIDER_ENTRY_ID,
    PROVIDER_ROUTE,
};

/// The OpenAI Chat Completions protocol the route speaks.
pub(crate) const API_PROTOCOL: &str = "openai-completions";

/// The display name shown in the model picker.
pub(crate) const DISPLAY_NAME: &str = "Alloto";

/// The home directory holding profiles, credentials and the global patch.
pub(crate) fn dsh_home(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".dsh"))
}

pub(crate) fn credentials_path(context: &TargetContext) -> PathBuf {
    dsh_home(context).join(".credentials.yaml")
}

pub(crate) fn profile_dir(context: &TargetContext, profile: &str) -> PathBuf {
    dsh_home(context).join("profiles").join(profile)
}

pub(crate) fn patch_path(context: &TargetContext, profile: &str) -> PathBuf {
    profile_dir(context, profile).join("cordis.patch.yml")
}

pub(crate) fn home_patch_path(context: &TargetContext) -> PathBuf {
    dsh_home(context).join("cordis.patch.yml")
}

/// Every file a DeepSeek Harness record can name.
pub(super) fn potential_paths(context: &TargetContext) -> Vec<PathBuf> {
    let mut paths = vec![credentials_path(context)];
    for profile in PROFILE_NAMES {
        paths.push(patch_path(context, profile));
    }
    paths
}

/// The model new DeepSeek Harness sessions use: Alloto's preferred model when the
/// key has it, otherwise the first model in the catalog.
pub fn default_model(models: &[Model]) -> Option<&Model> {
    models
        .iter()
        .find(|model| model.id == PREFERRED_MODEL_ID)
        .or_else(|| models.first())
}

fn wire_default_model<'a>(wire: &'a Wire<'_>) -> Result<&'a Model, Issue> {
    default_model(wire.models).ok_or_else(|| Issue::code(ErrorCode::NoModels))
}

fn invalid(message: &str) -> Issue {
    Issue::new(ErrorCode::InvalidConfig, message)
}

fn conflict(message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn managed(path: &str, value: &str) -> ManagedField {
    ManagedField {
        path: path.to_owned(),
        value_hash: managed_value_hash(value),
    }
}

/// Canonical JSON for a parsed node, used to compare a whole `models` value
/// without depending on quoting or key order.
pub(crate) fn canonical_node_json(node: &Node) -> String {
    match node {
        Node::Scalar(scalar) => {
            if scalar.is_null() {
                "null".to_owned()
            } else {
                json_string(&scalar.value)
            }
        }
        Node::Mapping(mapping) => {
            let mut entries: Vec<&yaml::Entry> = mapping.entries.iter().collect();
            entries.sort_by(|left, right| left.key.cmp(&right.key));
            let mut out = String::from("{");
            for (index, entry) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(&entry.key));
                out.push(':');
                out.push_str(&canonical_node_json(&entry.value));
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
                out.push_str(&canonical_node_json(&item.node));
            }
            out.push(']');
            out
        }
    }
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

fn managed_fields(base: &str, models: &Node, selected: &Model) -> Vec<ManagedField> {
    let prefix = format!("{PROVIDER_ENTRY_ID}.config.providers.{PROVIDER_ROUTE}");
    vec![
        managed(&format!("{prefix}.baseURL"), base),
        managed(&format!("{prefix}.displayName"), DISPLAY_NAME),
        managed(&format!("{prefix}.apiKeyEnv"), API_KEY_REF),
        managed(&format!("{prefix}.api"), API_PROTOCOL),
        managed(&format!("{prefix}.models"), &canonical_node_json(models)),
        managed(
            &format!("{DEFAULT_MODEL_ENTRY_ID}.config.provider"),
            PROVIDER_ROUTE,
        ),
        managed(
            &format!("{DEFAULT_MODEL_ENTRY_ID}.config.model"),
            &selected.id,
        ),
    ]
}

fn credential_managed_fields(key: &ApiKey) -> Vec<ManagedField> {
    vec![managed(&format!("refs.{API_KEY_REF}"), key.expose())]
}

// ---------------------------------------------------------------------------
// Writer locks owned by the harness
// ---------------------------------------------------------------------------

/// One `<file>.lock` this transaction created exclusively. It is removed on
/// drop only when the path still names the exact object we created; an
/// existing or replaced lock is never unlinked.
struct OwnedLock {
    path: PathBuf,
    identity: fsops::ObjectIdentity,
}

impl Drop for OwnedLock {
    fn drop(&mut self) {
        let _ = fsops::remove_object_if_matches(&self.path, self.identity);
    }
}

/// Held harness writer locks. Empty for every other client.
#[derive(Default)]
pub(crate) struct ClientLocks {
    _locks: Vec<OwnedLock>,
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn lock_busy(path: &Path) -> Issue {
    Issue::new(
        ErrorCode::FileBusy,
        "A DeepSeek Harness writer lock is present. Close DeepSeek Harness and retry once its lock is cleared; Alloto won't remove an existing lock.",
    )
    .at_path(path.display().to_string())
}

/// Acquire the lock files the harness writers take, in one fixed order:
/// credentials first, then each profile's `package.json.lock` (the lock the
/// config editor holds while editing that profile's patch), then the home
/// `cordis.patch.yml.lock` every profile shares. `create_parents` is only for
/// a configure transaction that is about to create those folders; recovery
/// and undo never create a folder just to place a lock.
pub(super) fn lock(context: &TargetContext, create_parents: bool) -> Result<ClientLocks, Issue> {
    let mut paths = vec![lock_path(&credentials_path(context))];
    for profile in ["web", "desktop"] {
        paths.push(lock_path(
            &profile_dir(context, profile).join("package.json"),
        ));
    }
    paths.push(lock_path(&home_patch_path(context)));
    let roots = context.allowed_roots();
    let mut active = Vec::new();
    for path in paths {
        super::super::paths::ensure_safe_path(&roots, &path)?;
        let Some(parent) = path.parent() else {
            return Err(Issue::code(ErrorCode::UnsafePath));
        };
        if !parent.exists() {
            if !create_parents {
                continue;
            }
            fsops::ensure_private_dirs(parent)?;
        }
        active.push(path);
    }
    // Only exclusive creation grants ownership. Checking a prior lock's
    // identity and then unlinking it can race the native writer's cleanup
    // and remove its replacement lock instead.
    let mut locks = Vec::new();
    for path in active {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(lock_busy(&path));
            }
            Err(error) => return Err(Issue::io(&path, &error)),
        };
        let identity = match fsops::descriptor_identity(&file, &path) {
            Ok(identity) => identity,
            Err(issue) => {
                drop(file);
                return Err(issue);
            }
        };
        let record = format!("{}\n", std::process::id());
        if let Err(error) = file
            .write_all(record.as_bytes())
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = fsops::remove_object_if_matches(&path, identity);
            return Err(Issue::io(&path, &error));
        }
        drop(file);
        locks.push(OwnedLock { path, identity });
    }
    Ok(ClientLocks { _locks: locks })
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// Whether either profile patch already points its `alloto` route at Alloto.
pub(super) fn detect_configured(context: &TargetContext) -> bool {
    let expected = Endpoint::production().v1();
    for profile in PROFILE_NAMES {
        let path = patch_path(context, profile);
        let Ok(Some(bytes)) = fsops::read_optional(&path) else {
            continue;
        };
        let Some(text) = String::from_utf8(bytes_without_bom(&bytes).to_vec()).ok() else {
            continue;
        };
        let Ok(document) = yaml::parse_dsh_profile(&text) else {
            continue;
        };
        let base = row_value(
            &document.root,
            PROVIDER_ENTRY_ID,
            &["config", "providers", PROVIDER_ROUTE, "baseURL"],
        )
        .and_then(|node| node.as_scalar());
        if base.is_some_and(|value| !value.is_null() && value.value == expected) {
            return true;
        }
    }
    false
}

fn row_value<'a>(root: &'a Node, id: &str, path: &[&str]) -> Option<&'a Node> {
    let sequence = root.as_sequence()?;
    for item in &sequence.items {
        let Some(mapping) = item.node.as_mapping() else {
            continue;
        };
        let Some(row_id) = mapping.get("id").and_then(|entry| entry.value.as_scalar()) else {
            continue;
        };
        if row_id.is_null() || row_id.value != id {
            continue;
        }
        let (first, rest) = path.split_first()?;
        let mut current = &mapping.get(first)?.value;
        for key in rest {
            let map = current.as_mapping()?;
            current = &map.get(key)?.value;
        }
        return Some(current);
    }
    None
}

fn bytes_without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes)
}

/// One read-only conflict check the executor can run before it creates any
/// state, lock folder or transaction. A target with an unfinished journal is
/// left to recovery first: the pending transaction may hold transient bytes
/// and is the thing that must run next, not a fresh parse of them.
pub(super) fn preflight(context: &TargetContext, wire: &Wire<'_>) -> Result<(), Issue> {
    check_home_patch(context)?;
    let pending = super::super::store::Store::new(&context.state_root).pending_target_keys();
    match pending {
        Ok(keys) if !keys.contains(&context.key()) => plan(context, wire).map(|_| ()),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

pub(super) fn plan(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    check_home_patch(context)?;
    let base = wire.openai_base();
    let selected = wire_default_model(wire)?;
    let newline = "\n";

    let credentials = credentials_path(context);
    let credentials_snapshot = super::load_snapshot(&credentials, "")?;
    let credentials_body = credentials_body(&credentials_snapshot, wire.key.expose())?;
    let credentials_bytes = encode_body(&credentials_snapshot.style, &credentials_body);
    verify_planned_yaml(&credentials, &credentials_bytes, yaml::parse)?;

    let mut plan = Plan::default().write_snapshot(
        credentials,
        credentials_bytes,
        true,
        &credentials_snapshot,
        ManagedFormat::Yaml,
        credential_managed_fields(wire.key),
    );

    for profile in PROFILE_NAMES {
        let path = patch_path(context, profile);
        let snapshot = super::load_snapshot(&path, "")?;
        let body = patch_body(&snapshot, wire, &base, selected, newline)?;
        let bytes = encode_body(&snapshot.style, &body);
        // The bytes are spliced by source span, so prove the result is still
        // a document the adapter can parse before scheduling any write.
        let planned = verify_planned_yaml(&path, &bytes, yaml::parse_dsh_profile)?;
        // The two profiles can declare different input types for the same id.
        // Bind undo to what was written, including the retained declarations.
        let models = row_value(
            &planned.root,
            PROVIDER_ENTRY_ID,
            &["config", "providers", PROVIDER_ROUTE, "models"],
        )
        .ok_or_else(|| invalid("The planned model list is missing."))?;
        plan = plan.write_snapshot(
            path,
            bytes,
            true,
            &snapshot,
            ManagedFormat::Yaml,
            managed_fields(&base, models, selected),
        );
    }
    Ok(plan)
}

fn verify_planned_yaml(
    path: &Path,
    bytes: &[u8],
    parse: fn(&str) -> Result<yaml::Document, Issue>,
) -> Result<yaml::Document, Issue> {
    let body = bytes_without_bom(bytes);
    let text = std::str::from_utf8(body).map_err(|_| {
        invalid("The planned YAML output is not valid UTF-8.").at_path(path.display().to_string())
    })?;
    parse(text).map_err(|issue| {
        if issue.path.is_some() {
            issue
        } else {
            issue.at_path(path.display().to_string())
        }
    })
}

/// Re-add the BOM the snapshot had, without re-encoding any untouched body
/// bytes. Inserted lines already use the file's newline style.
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

/// The home patch is applied after every profile patch, so an entry there that
/// overrides either id would shadow what Alloto writes. Refuse before any
/// durable change.
pub(crate) fn check_home_patch(context: &TargetContext) -> Result<(), Issue> {
    let path = home_patch_path(context);
    super::super::paths::ensure_safe_path(&context.allowed_roots(), &path)?;
    let Some(bytes) = fsops::read_optional(&path)? else {
        return Ok(());
    };
    let text = String::from_utf8(bytes_without_bom(&bytes).to_vec()).map_err(|_| {
        conflict("The global cordis.patch.yml is not valid UTF-8; nothing was changed.")
            .at_path(path.display().to_string())
    })?;
    if text.trim().is_empty() || comment_only(&text) {
        return Ok(());
    }
    let document = yaml::parse(&text).map_err(|_| {
        conflict(
            "The global cordis.patch.yml cannot be checked safely for overrides; nothing was changed.",
        )
        .at_path(path.display().to_string())
    })?;
    if shadows_managed_entry(&document.root) {
        return Err(conflict(
            "The global cordis.patch.yml already configures this provider or the default model; nothing was changed.",
        )
        .at_path(path.display().to_string()));
    }
    Ok(())
}

fn shadows_managed_entry(node: &Node) -> bool {
    match node {
        Node::Scalar(_) => false,
        Node::Sequence(sequence) => sequence
            .items
            .iter()
            .any(|item| shadows_managed_entry(&item.node)),
        Node::Mapping(mapping) => {
            let id = mapping
                .get("id")
                .and_then(|entry| entry.value.as_scalar())
                .filter(|scalar| !scalar.is_null())
                .map(|scalar| scalar.value.as_str());
            if id.is_some_and(|id| id == PROVIDER_ENTRY_ID || id == DEFAULT_MODEL_ENTRY_ID) {
                return true;
            }
            mapping
                .entries
                .iter()
                .any(|entry| shadows_managed_entry(&entry.value))
        }
    }
}

fn comment_only(text: &str) -> bool {
    text.lines()
        .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
}

// ---------------------------------------------------------------------------
// Credentials document
// ---------------------------------------------------------------------------

fn credentials_body(snapshot: &Snapshot, key: &str) -> Result<String, Issue> {
    let text = &snapshot.text;
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    if text.trim().is_empty() || comment_only(text) {
        let mut out = text.clone();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(if newline == "\r\n" { "\r\n" } else { "\n" });
        }
        out.push_str(&format!(
            "version: 1{newline}refs:{newline}{}{}",
            yaml::spaces(2),
            yaml::emit_scalar_entry(0, API_KEY_REF, key, newline).trim_start()
        ));
        if !out.ends_with('\n') {
            out.push_str(newline);
        }
        return Ok(out);
    }
    let document = yaml::parse(text)?;
    let root = document
        .root
        .as_mapping()
        .ok_or_else(|| invalid("The existing credentials file must be a mapping."))?;
    if let Some(version) = root.get("version") {
        let scalar = version
            .value
            .as_scalar()
            .ok_or_else(|| invalid("The credentials file version is not supported."))?;
        if !scalar.plain || scalar.value != "1" {
            return Err(invalid(
                "The credentials file version is not supported; nothing was changed.",
            ));
        }
        validate_credentials_sections(root)?;
        set_ref(text, key, document.newline)
    } else {
        if !is_flat_credentials(root) {
            return Err(invalid(
                "The existing credentials file has an unsupported layout; nothing was changed.",
            ));
        }
        let migrated = migrate_flat_credentials(text, newline);
        set_ref(&migrated, key, newline)
    }
}

fn validate_credentials_sections(root: &Mapping) -> Result<(), Issue> {
    for name in ["refs", "records"] {
        let Some(entry) = root.get(name) else {
            continue;
        };
        match &entry.value {
            Node::Mapping(_) => {}
            Node::Scalar(scalar) if scalar.is_null() => {}
            _ => {
                return Err(invalid(
                    "The credentials file has an unsupported refs or records section.",
                ));
            }
        }
    }
    Ok(())
}

fn valid_ref_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_flat_credentials(root: &Mapping) -> bool {
    !root.entries.is_empty()
        && root.get("version").is_none()
        && root.entries.iter().all(|entry| {
            valid_ref_name(&entry.key)
                && entry
                    .value
                    .as_scalar()
                    .is_some_and(|scalar| !scalar.is_null() && !scalar.value.is_empty())
        })
}

/// The same rewrite the harness performs for its pre-release flat layout:
/// nest every original line under `refs:` at two spaces, keeping comments,
/// blank lines and value spelling verbatim.
fn migrate_flat_credentials(text: &str, newline: &str) -> String {
    let mut body = String::new();
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            body.push('\n');
        }
        if !line.is_empty() {
            body.push_str("  ");
            body.push_str(line);
        }
    }
    if !body.ends_with('\n') {
        body.push('\n');
    }
    format!("version: 1{newline}refs:{newline}{body}")
}

/// Set `refs.ALLOTO_API_KEY`, keeping every other line in place.
fn set_ref(text: &str, key: &str, newline: &str) -> Result<String, Issue> {
    let document = yaml::parse(text)?;
    let root = document
        .root
        .as_mapping()
        .ok_or_else(|| invalid("The existing credentials file must be a mapping."))?;
    let Some(refs_entry) = root.get("refs") else {
        let last = root
            .entries
            .last()
            .ok_or_else(|| invalid("The existing credentials file is empty."))?;
        let offset = last.line_end;
        let prefix = if offset == text.len() && !text.ends_with('\n') {
            newline
        } else {
            ""
        };
        let block = format!(
            "{}refs:{newline}{}",
            yaml::spaces(root.indent),
            yaml::emit_scalar_entry(root.indent + 2, API_KEY_REF, key, newline)
        );
        return yaml::splice(
            text,
            vec![Edit {
                start: offset,
                end: offset,
                text: format!("{prefix}{block}"),
            }],
        );
    };
    match &refs_entry.value {
        Node::Mapping(refs) => {
            if let Some(existing) = refs.get(API_KEY_REF) {
                let scalar = existing.value.as_scalar().ok_or_else(|| {
                    invalid("The existing credential entry is not a string; nothing was changed.")
                })?;
                if scalar.is_null() {
                    return Err(invalid(
                        "The existing credential entry is empty; nothing was changed.",
                    ));
                }
                return yaml::splice(
                    text,
                    vec![Edit {
                        start: scalar.span.start,
                        end: scalar.span.end,
                        text: yaml::scalar_text(key),
                    }],
                );
            }
            let offset = refs
                .entries
                .last()
                .ok_or_else(|| invalid("The credentials refs section is empty."))?
                .line_end;
            let prefix = if offset == text.len() && !text.ends_with('\n') {
                newline
            } else {
                ""
            };
            let line = yaml::emit_scalar_entry(refs.indent, API_KEY_REF, key, newline);
            yaml::splice(
                text,
                vec![Edit {
                    start: offset,
                    end: offset,
                    text: format!("{prefix}{line}"),
                }],
            )
        }
        Node::Scalar(scalar) if scalar.is_null() => {
            let key_indent = refs_entry.key_span.start - refs_entry.line_start;
            let line = yaml::emit_scalar_entry(key_indent + 2, API_KEY_REF, key, newline);
            insert_null_mapping(text, refs_entry, &line, newline)
        }
        _ => Err(invalid(
            "The credentials refs section has an unsupported layout; nothing was changed.",
        )),
    }
}

// ---------------------------------------------------------------------------
// Profile patch documents
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Child<'a> {
    Missing,
    Null(&'a yaml::Entry),
    Map(&'a Mapping),
}

fn child_map<'a>(mapping: &'a Mapping, key: &str) -> Result<Child<'a>, Issue> {
    match mapping.get(key) {
        None => Ok(Child::Missing),
        Some(entry) => match &entry.value {
            Node::Mapping(child) => Ok(Child::Map(child)),
            Node::Scalar(scalar) if scalar.is_null() => Ok(Child::Null(entry)),
            _ => Err(conflict(
                "An existing profile patch entry has an unsupported layout; nothing was changed.",
            )),
        },
    }
}

fn find_row_mapping<'a>(
    document: &'a yaml::Document,
    id: &str,
) -> Result<Option<&'a Mapping>, Issue> {
    let sequence = document
        .root
        .as_sequence()
        .ok_or_else(|| invalid("The profile patch must be a YAML sequence."))?;
    let mut found: Option<&'a Mapping> = None;
    for item in &sequence.items {
        let mapping = item.node.as_mapping().ok_or_else(|| {
            invalid("Every profile patch entry must be a mapping; nothing was changed.")
        })?;
        let Some(id_entry) = mapping.get("id") else {
            continue;
        };
        let scalar = id_entry.value.as_scalar().ok_or_else(|| {
            invalid("A profile patch entry id is not a string; nothing was changed.")
        })?;
        if scalar.is_null() || scalar.value != id {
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

fn validate_patch_items(document: &yaml::Document) -> Result<&Sequence, Issue> {
    let sequence = document
        .root
        .as_sequence()
        .ok_or_else(|| invalid("The profile patch must be a YAML sequence."))?;
    for item in &sequence.items {
        if item.node.as_mapping().is_none() {
            return Err(invalid(
                "Every profile patch entry must be a mapping; nothing was changed.",
            ));
        }
    }
    Ok(sequence)
}

fn patch_body(
    snapshot: &Snapshot,
    wire: &Wire<'_>,
    base: &str,
    selected: &Model,
    newline: &str,
) -> Result<String, Issue> {
    if snapshot.raw.is_none() {
        let mut out = provider_row_block(base, wire.models, newline);
        out.push_str(&default_row_block(&selected.id, newline));
        return Ok(out);
    }
    let text = &snapshot.text;
    let document = yaml::parse_dsh_profile(text)?;
    validate_patch_items(&document)?;
    let mut body = text.clone();
    body = merge_provider_row(&body, base, wire.models)?;
    body = merge_default_row(&body, &selected.id)?;
    Ok(body)
}

fn append_block(text: &str, block: &str) -> Result<String, Issue> {
    let document = yaml::parse_dsh_profile(text)?;
    let sequence = document
        .root
        .as_sequence()
        .ok_or_else(|| invalid("The profile patch must be a YAML sequence."))?;
    if let Some(span) = sequence.flow_empty {
        let bytes = text.as_bytes();
        let mut end = span.end;
        if bytes
            .get(end..)
            .is_some_and(|rest| rest.starts_with(b"\r\n"))
        {
            end += 2;
        } else if bytes.get(end) == Some(&b'\n') {
            end += 1;
        }
        return yaml::splice(
            text,
            vec![Edit {
                start: span.start,
                end,
                text: block.to_owned(),
            }],
        );
    }
    let offset = sequence
        .items
        .last()
        .ok_or_else(|| invalid("The profile patch sequence is empty."))?
        .line_end;
    let prefix = if offset == text.len() && !text.ends_with('\n') {
        document.newline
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

fn insert_block(text: &str, offset: usize, block: &str, newline: &str) -> Result<String, Issue> {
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
/// its indented children. An explicit `null`/`~` token is removed so the line
/// becomes an empty mapping key; an omitted value is already empty.
fn insert_null_mapping(
    text: &str,
    entry: &yaml::Entry,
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

/// A catalog supplies ids and names, but not the Harness input types. Only
/// copy that field from the same provider, profile and exact model id.
fn model_inputs(previous: &Node) -> Result<HashMap<&str, Option<&Node>>, Issue> {
    let mut inputs = HashMap::new();
    let Some(list) = previous.as_sequence() else {
        return Ok(inputs);
    };
    for item in &list.items {
        let Some(model) = item.node.as_mapping() else {
            continue;
        };
        let Some(id) = model
            .get("id")
            .and_then(|e| e.value.as_scalar())
            .filter(|s| !s.is_null())
        else {
            continue;
        };
        let input = model.get("input").map(|entry| &entry.value);
        if inputs.insert(id.value.as_str(), input).is_some() {
            return Err(conflict(
                "The profile contains duplicate model ids; nothing was changed.",
            ));
        }
        if let Some(input) = input
            && !input.as_sequence().is_some_and(|seq| {
                seq.items
                    .iter()
                    .all(|item| item.node.as_scalar().is_some_and(|s| !s.is_null()))
            })
        {
            return Err(conflict(
                "A model input list cannot be preserved safely; nothing was changed.",
            ));
        }
    }
    Ok(inputs)
}

fn models_block(
    indent: usize,
    models: &[Model],
    newline: &str,
    inputs: &HashMap<&str, Option<&Node>>,
) -> String {
    let mut out = format!("{}models:{newline}", yaml::spaces(indent));
    for model in models {
        out.push_str(&format!(
            "{}- id: {}{newline}",
            yaml::spaces(indent + 2),
            yaml::scalar_text(&model.id)
        ));
        if let Some(name) = &model.name {
            out.push_str(&format!(
                "{}name: {}{newline}",
                yaml::spaces(indent + 4),
                yaml::scalar_text(name)
            ));
        }
        if let Some(Some(input)) = inputs.get(model.id.as_str()) {
            out.push_str(&yaml::emit_entry(indent + 4, "input", input, newline));
        }
    }
    out
}

fn provider_fields_block(indent: usize, base: &str, models: &[Model], newline: &str) -> String {
    let mut out = String::new();
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "displayName",
        DISPLAY_NAME,
        newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "apiKeyEnv",
        API_KEY_REF,
        newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(
        indent,
        "api",
        API_PROTOCOL,
        newline,
    ));
    out.push_str(&yaml::emit_scalar_entry(indent, "baseURL", base, newline));
    out.push_str(&models_block(indent, models, newline, &HashMap::new()));
    out
}

fn alloto_block(indent: usize, base: &str, models: &[Model], newline: &str) -> String {
    format!(
        "{}{}:{newline}{}",
        yaml::spaces(indent),
        PROVIDER_ROUTE,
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

fn config_block(indent: usize, base: &str, models: &[Model], newline: &str) -> String {
    format!(
        "{}config:{newline}{}",
        yaml::spaces(indent),
        providers_block(indent + 2, base, models, newline)
    )
}

fn provider_row_block(base: &str, models: &[Model], newline: &str) -> String {
    format!(
        "- id: {}{newline}{}",
        yaml::scalar_text(PROVIDER_ENTRY_ID),
        config_block(2, base, models, newline)
    )
}

fn default_row_block(selected: &str, newline: &str) -> String {
    format!(
        "- id: {DEFAULT_MODEL_ENTRY_ID}{newline}  config:{newline}    provider: {PROVIDER_ROUTE}{newline}    model: {}{newline}",
        yaml::scalar_text(selected)
    )
}

fn default_fields_block(indent: usize, selected: &str, newline: &str) -> String {
    let mut out = yaml::emit_scalar_entry(indent, "provider", PROVIDER_ROUTE, newline);
    out.push_str(&yaml::emit_scalar_entry(indent, "model", selected, newline));
    out
}

fn merge_provider_row(text: &str, base: &str, models: &[Model]) -> Result<String, Issue> {
    let document = yaml::parse_dsh_profile(text)?;
    let newline = document.newline;
    let Some(row) = find_row_mapping(&document, PROVIDER_ENTRY_ID)? else {
        return append_block(text, &provider_row_block(base, models, newline));
    };
    match child_map(row, "config")? {
        Child::Map(config) => match child_map(config, "providers")? {
            Child::Map(providers) => match child_map(providers, PROVIDER_ROUTE)? {
                Child::Map(_) => update_alloto_fields(text, base, models),
                Child::Null(entry) => {
                    let key_indent = entry.key_span.start - entry.line_start;
                    let fields = provider_fields_block(key_indent + 2, base, models, newline);
                    insert_null_mapping(text, entry, &fields, newline)
                }
                Child::Missing => {
                    let offset = providers
                        .entries
                        .last()
                        .ok_or_else(|| invalid("The providers mapping is empty."))?
                        .line_end;
                    let block = alloto_block(providers.indent, base, models, newline);
                    insert_block(text, offset, &block, newline)
                }
            },
            Child::Null(entry) => {
                let key_indent = entry.key_span.start - entry.line_start;
                let block = alloto_block(key_indent + 2, base, models, newline);
                insert_null_mapping(text, entry, &block, newline)
            }
            Child::Missing => {
                let offset = config
                    .entries
                    .last()
                    .ok_or_else(|| invalid("The config mapping is empty."))?
                    .line_end;
                let block = providers_block(config.indent, base, models, newline);
                insert_block(text, offset, &block, newline)
            }
        },
        Child::Null(entry) => {
            let key_indent = entry.key_span.start - entry.line_start;
            let block = providers_block(key_indent + 2, base, models, newline);
            insert_null_mapping(text, entry, &block, newline)
        }
        Child::Missing => {
            let offset = row
                .entries
                .last()
                .ok_or_else(|| invalid("The provider patch row is empty."))?
                .line_end;
            let block = config_block(row.indent, base, models, newline);
            insert_block(text, offset, &block, newline)
        }
    }
}

fn update_alloto_fields(text: &str, base: &str, models: &[Model]) -> Result<String, Issue> {
    let document = yaml::parse_dsh_profile(text)?;
    let newline = document.newline;
    let sequence = validate_patch_items(&document)?;
    let row = sequence
        .items
        .iter()
        .filter_map(|item| item.node.as_mapping())
        .find(|mapping| {
            mapping
                .get("id")
                .and_then(|entry| entry.value.as_scalar())
                .is_some_and(|scalar| !scalar.is_null() && scalar.value == PROVIDER_ENTRY_ID)
        })
        .ok_or_else(|| invalid("The provider patch row is missing."))?;
    let config = row
        .get("config")
        .and_then(|entry| entry.value.as_mapping())
        .ok_or_else(|| invalid("The provider patch row has no config mapping."))?;
    let providers = config
        .get("providers")
        .and_then(|entry| entry.value.as_mapping())
        .ok_or_else(|| invalid("The provider patch row has no providers mapping."))?;
    let alloto = providers
        .get(PROVIDER_ROUTE)
        .and_then(|entry| entry.value.as_mapping())
        .ok_or_else(|| invalid("The provider patch row has no alloto mapping."))?;

    let fields = [
        ("displayName", DISPLAY_NAME),
        ("apiKeyEnv", API_KEY_REF),
        ("api", API_PROTOCOL),
        ("baseURL", base),
    ];
    let mut edits = Vec::new();
    let insertion = alloto
        .entries
        .last()
        .ok_or_else(|| invalid("The alloto mapping is empty."))?
        .line_end;
    let mut insertions = String::new();
    for (key, value) in fields {
        let Some(entry) = alloto.get(key) else {
            insertions.push_str(&yaml::emit_scalar_entry(alloto.indent, key, value, newline));
            continue;
        };
        match &entry.value {
            Node::Scalar(scalar) if scalar.is_null() && scalar.span.start >= scalar.span.end => {
                let colon = text
                    .get(entry.key_span.end..entry.line_end)
                    .and_then(|rest| rest.find(':'))
                    .map(|index| entry.key_span.end + index + 1)
                    .ok_or_else(|| invalid("The profile patch scalar has no value separator."))?;
                edits.push(Edit {
                    start: colon,
                    end: colon,
                    text: format!(" {}", yaml::scalar_text(value)),
                });
            }
            Node::Scalar(scalar) => edits.push(Edit {
                start: scalar.span.start,
                end: scalar.span.end,
                text: yaml::scalar_text(value),
            }),
            _ => {
                let indent = entry.key_span.start - entry.line_start;
                edits.push(Edit {
                    start: entry.line_start,
                    end: entry.line_end,
                    text: yaml::emit_scalar_entry(indent, key, value, newline),
                });
            }
        }
    }
    match alloto.get("models") {
        Some(entry) => {
            let indent = entry.key_span.start - entry.line_start;
            edits.push(Edit {
                start: entry.line_start,
                end: entry.line_end,
                text: models_block(indent, models, newline, &model_inputs(&entry.value)?),
            });
        }
        None => insertions.push_str(&models_block(
            alloto.indent,
            models,
            newline,
            &HashMap::new(),
        )),
    }
    if !insertions.is_empty() {
        let prefix = if insertion == text.len() && !text.ends_with('\n') {
            newline
        } else {
            ""
        };
        edits.push(Edit {
            start: insertion,
            end: insertion,
            text: format!("{prefix}{insertions}"),
        });
    }
    yaml::splice(text, edits)
}

fn merge_default_row(text: &str, selected: &str) -> Result<String, Issue> {
    let document = yaml::parse_dsh_profile(text)?;
    let newline = document.newline;
    let Some(row) = find_row_mapping(&document, DEFAULT_MODEL_ENTRY_ID)? else {
        return append_block(text, &default_row_block(selected, newline));
    };
    match child_map(row, "config")? {
        Child::Map(config) => {
            let insertion = config
                .entries
                .last()
                .ok_or_else(|| invalid("The default model config mapping is empty."))?
                .line_end;
            let mut edits = Vec::new();
            let mut insertions = String::new();
            for (key, value) in [("provider", PROVIDER_ROUTE), ("model", selected)] {
                let Some(entry) = config.get(key) else {
                    insertions.push_str(&yaml::emit_scalar_entry(
                        config.indent,
                        key,
                        value,
                        newline,
                    ));
                    continue;
                };
                match &entry.value {
                    Node::Scalar(scalar)
                        if scalar.is_null() && scalar.span.start >= scalar.span.end =>
                    {
                        let colon = text
                            .get(entry.key_span.end..entry.line_end)
                            .and_then(|rest| rest.find(':'))
                            .map(|index| entry.key_span.end + index + 1)
                            .ok_or_else(|| {
                                invalid("The profile patch scalar has no value separator.")
                            })?;
                        edits.push(Edit {
                            start: colon,
                            end: colon,
                            text: format!(" {}", yaml::scalar_text(value)),
                        });
                    }
                    Node::Scalar(scalar) => edits.push(Edit {
                        start: scalar.span.start,
                        end: scalar.span.end,
                        text: yaml::scalar_text(value),
                    }),
                    _ => {
                        let indent = entry.key_span.start - entry.line_start;
                        edits.push(Edit {
                            start: entry.line_start,
                            end: entry.line_end,
                            text: yaml::emit_scalar_entry(indent, key, value, newline),
                        });
                    }
                }
            }
            if !insertions.is_empty() {
                let prefix = if insertion == text.len() && !text.ends_with('\n') {
                    newline
                } else {
                    ""
                };
                edits.push(Edit {
                    start: insertion,
                    end: insertion,
                    text: format!("{prefix}{insertions}"),
                });
            }
            yaml::splice(text, edits)
        }
        Child::Null(entry) => {
            let key_indent = entry.key_span.start - entry.line_start;
            let block = default_fields_block(key_indent + 2, selected, newline);
            insert_null_mapping(text, entry, &block, newline)
        }
        Child::Missing => {
            let offset = row
                .entries
                .last()
                .ok_or_else(|| invalid("The default model patch row is empty."))?
                .line_end;
            let mut block = format!("{}config:{newline}", yaml::spaces(row.indent));
            block.push_str(&default_fields_block(row.indent + 2, selected, newline));
            insert_block(text, offset, &block, newline)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::adapters::dsh_ids::CLIENT_ID;
    use crate::setup::paths::Platform;

    fn key() -> ApiKey {
        ApiKey::parse("sk-test-dsh").unwrap()
    }

    fn models() -> Vec<Model> {
        vec![
            Model {
                id: "vendor-model-one".to_owned(),
                name: Some("Vendor Model One".to_owned()),
            },
            Model {
                id: PREFERRED_MODEL_ID.to_owned(),
                name: Some("DeepSeek V4.1 Flash".to_owned()),
            },
            Model {
                id: "vendor-model-three".to_owned(),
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

    fn home_and_state(temp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        (temp.path().join("home"), temp.path().join("state"))
    }

    #[test]
    fn default_model_prefers_the_supported_model_then_falls_back_to_the_first() {
        let list = models();
        assert_eq!(default_model(&list).unwrap().id, PREFERRED_MODEL_ID);
        let fallback = vec![
            Model {
                id: "first-model".to_owned(),
                name: None,
            },
            Model {
                id: "second-model".to_owned(),
                name: None,
            },
        ];
        assert_eq!(default_model(&fallback).unwrap().id, "first-model");
        assert_eq!(default_model(&[]), None);
    }

    #[test]
    fn plan_creates_three_private_files_and_merges_both_entries() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        std::fs::create_dir_all(&home).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
        assert_eq!(plan.writes.len(), 3);
        assert!(plan.writes.iter().all(|write| write.private));
        assert!(
            plan.writes
                .iter()
                .all(|write| write.format == ManagedFormat::Yaml)
        );
        let names: Vec<_> = plan
            .writes
            .iter()
            .map(|write| {
                write
                    .path
                    .strip_prefix(&home)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(
            names,
            [
                ".dsh/.credentials.yaml",
                ".dsh/profiles/web/cordis.patch.yml",
                ".dsh/profiles/desktop/cordis.patch.yml"
            ]
        );
        let credentials = String::from_utf8(plan.writes[0].bytes.clone()).unwrap();
        assert!(credentials.contains("version: 1"));
        assert!(credentials.contains(&format!("refs:\n  {API_KEY_REF}: sk-test-dsh")));
        for write in &plan.writes[1..] {
            let text = String::from_utf8(write.bytes.clone()).unwrap();
            assert!(text.contains(&format!("- id: {PROVIDER_ENTRY_ID}")));
            assert!(text.contains("      alloto:\n"));
            assert!(text.contains("        displayName: Alloto\n"));
            assert!(text.contains(&format!("        apiKeyEnv: {API_KEY_REF}\n")));
            assert!(text.contains(&format!("        api: {API_PROTOCOL}\n")));
            assert!(text.contains("        baseURL: https://api.alloto.ai/v1\n"));
            assert!(text.contains("        models:\n"));
            assert!(text.contains(
                "          - id: vendor-model-one\n            name: Vendor Model One\n"
            ));
            assert!(text.contains(&format!("          - id: {PREFERRED_MODEL_ID}\n")));
            assert!(text.contains("          - id: vendor-model-three\n"));
            assert!(!text.contains("vendor-model-three\n            name:"));
            assert!(text.contains(&format!(
                "- id: agent-default-model\n  config:\n    provider: alloto\n    model: {PREFERRED_MODEL_ID}\n"
            )));
        }
        assert!(
            !home.join(".dsh").exists(),
            "planning must not write the target"
        );
    }

    #[test]
    fn a_test_endpoint_is_written_into_the_provider_route() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::test_loopback(43123).unwrap();
        let models = models();
        let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
        let text = String::from_utf8(plan.writes[1].bytes.clone()).unwrap();
        assert!(text.contains("        baseURL: http://127.0.0.1:43123/v1\n"));
    }

    #[test]
    fn an_existing_patch_keeps_comments_other_providers_and_unknown_fields() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let path = home.join(".dsh/profiles/web/cordis.patch.yml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let before = format!(
            "# my patch\n- id: other\n  config:\n    keep: true\n- id: {PROVIDER_ENTRY_ID}\n  # config comment\n  config:\n    otherField: kept\n    providers:\n      other:\n        apiKeyEnv: OTHER\n      {PROVIDER_ROUTE}:\n        displayName: Old\n        apiKeyEnv: OLD_REF\n        api: old-proto\n        baseURL: https://old.example/v1\n        models:\n          - id: old\n        keepMe: also\n    sibling: 1\n- id: agent-default-model\n  config:\n    provider: previous\n    model: old-model\n    reasoningEffort: high\n# tail\n"
        );
        std::fs::write(&path, &before).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
        let write = plan.writes.iter().find(|write| write.path == path).unwrap();
        let after = String::from_utf8(write.bytes.clone()).unwrap();
        assert!(
            after.starts_with("# my patch\n- id: other\n  config:\n    keep: true\n"),
            "{after}"
        );
        assert!(after.contains("  # config comment\n"), "{after}");
        assert!(after.contains("    otherField: kept\n"), "{after}");
        assert!(
            after.contains("      other:\n        apiKeyEnv: OTHER\n"),
            "{after}"
        );
        assert!(after.contains("        keepMe: also\n"), "{after}");
        assert!(after.contains("    sibling: 1\n"), "{after}");
        assert!(after.contains("    reasoningEffort: high\n"), "{after}");
        assert!(after.ends_with("# tail\n"), "{after}");
        assert!(after.contains("        displayName: Alloto\n"), "{after}");
        assert!(!after.contains("OLD_REF"), "{after}");
        assert!(!after.contains("https://old.example/v1"), "{after}");
        assert!(!after.contains("          - id: old\n"), "{after}");
        assert!(
            after.contains(&format!(
                "    provider: alloto\n    model: {PREFERRED_MODEL_ID}\n"
            )),
            "{after}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn a_comment_only_template_gains_entries_after_its_comments() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let path = home.join(".dsh/profiles/web/cordis.patch.yml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let template = "# comment line\n# second\n[]\n";
        std::fs::write(&path, template).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
        let write = plan.writes.iter().find(|write| write.path == path).unwrap();
        let after = String::from_utf8(write.bytes.clone()).unwrap();
        assert!(
            after.starts_with("# comment line\n# second\n- id: "),
            "{after}"
        );
        assert!(!after.contains("\n[]"), "{after}");
    }

    #[test]
    fn legacy_flat_credentials_are_migrated_and_keep_other_refs() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let path = home.join(".dsh/.credentials.yaml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let flat = "# my credentials\nOTHER_API_KEY: other-secret\n# keep\n";
        std::fs::write(&path, flat).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
        let write = plan.writes.iter().find(|write| write.path == path).unwrap();
        let after = String::from_utf8(write.bytes.clone()).unwrap();
        assert_eq!(
            after,
            "version: 1\nrefs:\n  # my credentials\n  OTHER_API_KEY: other-secret\n  ALLOTO_API_KEY: sk-test-dsh\n  # keep\n"
        );
    }

    #[test]
    fn records_only_credentials_gain_a_refs_section() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let path = home.join(".dsh/.credentials.yaml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let before = "version: 1\nrecords:\n  openai/codex:\n    kind: api-key\n    key: stored\n";
        std::fs::write(&path, before).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
        let write = plan.writes.iter().find(|write| write.path == path).unwrap();
        let after = String::from_utf8(write.bytes.clone()).unwrap();
        assert!(after.starts_with(before), "{after}");
        assert!(
            after.ends_with("refs:\n  ALLOTO_API_KEY: sk-test-dsh\n"),
            "{after}"
        );
    }

    #[test]
    fn bom_and_crlf_are_preserved_in_both_formats() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let credentials = home.join(".dsh/.credentials.yaml");
        let patch = home.join(".dsh/profiles/web/cordis.patch.yml");
        std::fs::create_dir_all(credentials.parent().unwrap()).unwrap();
        std::fs::create_dir_all(patch.parent().unwrap()).unwrap();
        let cred_before = b"\xef\xbb\xbfversion: 1\r\nrefs:\r\n  OTHER: keep\r\n";
        let patch_before = b"\xef\xbb\xbf# comment\r\n[]\r\n";
        std::fs::write(&credentials, cred_before).unwrap();
        std::fs::write(&patch, patch_before).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
        let cred_write = plan
            .writes
            .iter()
            .find(|write| write.path == credentials)
            .unwrap();
        assert!(cred_write.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let cred_text = String::from_utf8(cred_write.bytes.clone()).unwrap();
        assert!(cred_text.contains("  OTHER: keep\r\n"));
        assert!(cred_text.contains(&format!("  {API_KEY_REF}: sk-test-dsh\r\n")));
        assert!(!cred_text.replace("\r\n", "").contains('\n'));
        let patch_write = plan
            .writes
            .iter()
            .find(|write| write.path == patch)
            .unwrap();
        let patch_text = String::from_utf8(patch_write.bytes.clone()).unwrap();
        assert!(patch_write.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        assert!(patch_text.contains("# comment\r\n- id: "));
        assert!(!patch_text.replace("\r\n", "").contains('\n'));
        assert!(patch_text.contains("        baseURL: https://api.alloto.ai/v1\r\n"));
    }

    #[test]
    fn home_patch_overrides_block_before_any_change() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let home_patch = home.join(".dsh/cordis.patch.yml");
        std::fs::create_dir_all(home_patch.parent().unwrap()).unwrap();
        let before = format!(
            "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      alloto:\n        baseURL: https://somewhere.example/v1\n"
        );
        std::fs::write(&home_patch, &before).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let error = plan(&context, &wire(&key, &endpoint, &models)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read_to_string(&home_patch).unwrap(), before);
        assert!(!home.join(".dsh/.credentials.yaml").exists());
        assert!(!home.join(".dsh/profiles").exists());
    }

    #[test]
    fn unsupported_yaml_structures_conflict_without_writing() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let patch = home.join(".dsh/profiles/web/cordis.patch.yml");
        std::fs::create_dir_all(patch.parent().unwrap()).unwrap();
        for fixture in [
            format!("- id: {PROVIDER_ENTRY_ID}\n  config: &a\n    providers: {{}}\n"),
            format!("- id: {PROVIDER_ENTRY_ID}\n  config: {{}}\n"),
            format!(
                "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      alloto:\n        models: []\n"
            ),
        ] {
            std::fs::write(&patch, &fixture).unwrap();
            let context =
                crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
            let key = key();
            let endpoint = Endpoint::production();
            let models = models();
            let error = plan(&context, &wire(&key, &endpoint, &models)).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{fixture}");
            assert_eq!(std::fs::read_to_string(&patch).unwrap(), fixture);
        }
    }

    #[test]
    fn dsh_home_env_tilde_and_relative_rules_are_pinned_by_paths() {
        // Exercised through the context construction in `paths.rs`; this test
        // guards the advertised default home and the allowed-root extension.
        let temp = crate::setup::execute::test_tempdir();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        assert_eq!(dsh_home(&context), home.join(".dsh"));
        let mut overridden = context.clone();
        overridden
            .dirs
            .insert(CLIENT_ID, temp.path().join("custom-dsh"));
        assert_eq!(
            credentials_path(&overridden),
            temp.path().join("custom-dsh/.credentials.yaml")
        );
        assert!(
            overridden
                .allowed_roots()
                .contains(&temp.path().join("custom-dsh"))
        );
    }

    #[test]
    fn client_locks_refuse_existing_locks_and_remove_only_their_own() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        std::fs::create_dir_all(home.join(".dsh/profiles/web")).unwrap();
        std::fs::create_dir_all(home.join(".dsh/profiles/desktop")).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let existing = credentials_path(&context).with_file_name(".credentials.yaml.lock");
        let content = format!("{}\n", std::process::id());
        std::fs::write(&existing, &content).unwrap();
        let error = match lock(&context, false) {
            Ok(_) => panic!("an existing lock must not be taken over"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::FileBusy);
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), content);
        std::fs::remove_file(&existing).unwrap();

        let held = lock(&context, false).unwrap();
        for relative in [
            ".dsh/.credentials.yaml.lock",
            ".dsh/profiles/web/package.json.lock",
            ".dsh/profiles/desktop/package.json.lock",
            ".dsh/cordis.patch.yml.lock",
        ] {
            assert!(home.join(relative).is_file(), "{relative}");
        }
        assert_eq!(
            std::fs::read_to_string(home.join(".dsh/.credentials.yaml.lock")).unwrap(),
            format!("{}\n", std::process::id())
        );
        // If someone replaces our lock path, the old guard must not unlink the
        // replacement it no longer owns.
        let credentials_lock = home.join(".dsh/.credentials.yaml.lock");
        std::fs::remove_file(&credentials_lock).unwrap();
        std::fs::write(&credentials_lock, b"someone-else\n").unwrap();
        drop(held);
        assert_eq!(
            std::fs::read_to_string(&credentials_lock).unwrap(),
            "someone-else\n"
        );
        std::fs::remove_file(&credentials_lock).unwrap();
        for relative in [
            ".dsh/profiles/web/package.json.lock",
            ".dsh/profiles/desktop/package.json.lock",
            ".dsh/cordis.patch.yml.lock",
        ] {
            assert!(!home.join(relative).exists(), "{relative}");
        }
    }

    #[test]
    fn client_locks_are_removed_on_drop() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        std::fs::create_dir_all(home.join(".dsh/profiles/web")).unwrap();
        std::fs::create_dir_all(home.join(".dsh/profiles/desktop")).unwrap();
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let held = lock(&context, false).unwrap();
        drop(held);
        for relative in [
            ".dsh/.credentials.yaml.lock",
            ".dsh/profiles/web/package.json.lock",
            ".dsh/profiles/desktop/package.json.lock",
            ".dsh/cordis.patch.yml.lock",
        ] {
            assert!(!home.join(relative).exists(), "{relative}");
        }
    }

    #[test]
    fn explicit_null_refs_is_converted_to_a_block_mapping() {
        for null in ["null", "~", "Null", "NULL"] {
            for newline in ["\n", "\r\n"] {
                let temp = crate::setup::execute::test_tempdir();
                let (home, state) = home_and_state(&temp);
                let credentials_path = home.join(".dsh/.credentials.yaml");
                std::fs::create_dir_all(credentials_path.parent().unwrap()).unwrap();
                let before = format!(
                    "version: 1{newline}records:{newline}  keep: true{newline}refs: {null}{newline}"
                );
                std::fs::write(&credentials_path, before.as_bytes()).unwrap();
                let context =
                    crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
                let key = key();
                let endpoint = Endpoint::production();
                let models = models();
                let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
                let write = plan
                    .writes
                    .iter()
                    .find(|write| write.path == credentials_path)
                    .unwrap();
                assert!(
                    !write.bytes.windows(4).any(|window| window == b"null"),
                    "{}: {}",
                    null,
                    String::from_utf8_lossy(&write.bytes)
                );
                let text = String::from_utf8(write.bytes.clone()).unwrap();
                let document = yaml::parse(&text).unwrap();
                let root = document.root.as_mapping().unwrap();
                let refs = root.get("refs").unwrap().value.as_mapping().unwrap();
                assert_eq!(
                    refs.get(API_KEY_REF)
                        .unwrap()
                        .value
                        .as_scalar()
                        .unwrap()
                        .value,
                    key.expose(),
                    "{null}"
                );
                assert!(root.get("records").is_some(), "{null}: {text}");
                assert!(text.contains("records:"), "{text}");
                if newline == "\r\n" {
                    assert!(!text.replace("\r\n", "").contains('\n'), "{text}");
                }
            }
        }
    }

    #[test]
    fn explicit_null_config_containers_are_converted_to_block_mappings() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let context =
            crate::setup::execute::test_context(CLIENT_ID, &home, &state, Platform::MacOs);
        let key = key();
        let endpoint = Endpoint::production();
        let models = models();
        let fixtures = [
            (
                "default config null",
                format!("- id: {DEFAULT_MODEL_ENTRY_ID}\n  config: null\n"),
            ),
            (
                "default config tilde",
                format!("- id: {DEFAULT_MODEL_ENTRY_ID}\n  config: ~\n"),
            ),
            (
                "default config implicit empty",
                format!("- id: {DEFAULT_MODEL_ENTRY_ID}\n  config:\n"),
            ),
            (
                "provider config null",
                format!("- id: {PROVIDER_ENTRY_ID}\n  config: null\n"),
            ),
            (
                "provider providers tilde",
                format!("- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers: ~\n"),
            ),
            (
                "provider alloto null",
                format!(
                    "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      {PROVIDER_ROUTE}: null\n"
                ),
            ),
            (
                "provider config implicit empty",
                format!("- id: {PROVIDER_ENTRY_ID}\n  config:\n"),
            ),
            (
                "provider providers implicit empty",
                format!("- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n"),
            ),
            (
                "provider alloto implicit empty",
                format!(
                    "- id: {PROVIDER_ENTRY_ID}\n  config:\n    providers:\n      {PROVIDER_ROUTE}:\n"
                ),
            ),
        ];
        for (name, fixture) in fixtures {
            for profile in ["web", "desktop"] {
                let path = patch_path(&context, profile);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, fixture.as_bytes()).unwrap();
            }
            let plan = plan(&context, &wire(&key, &endpoint, &models)).unwrap();
            for profile in ["web", "desktop"] {
                let path = patch_path(&context, profile);
                let write = plan.writes.iter().find(|write| write.path == path).unwrap();
                let text = String::from_utf8(write.bytes.clone()).unwrap();
                let document = yaml::parse(&text).unwrap_or_else(|error| {
                    panic!("{name} {profile} produced invalid YAML {error:?}: {text}")
                });
                let sequence = document.root.as_sequence().unwrap();
                assert_eq!(sequence.items.len(), 2, "{name} {profile}: {text}");
                let default =
                    row_value(&document.root, DEFAULT_MODEL_ENTRY_ID, &["config", "model"])
                        .and_then(|node| node.as_scalar())
                        .map(|scalar| scalar.value.as_str());
                assert_eq!(
                    default,
                    Some(PREFERRED_MODEL_ID),
                    "{name} {profile}: {text}"
                );
                let base = row_value(
                    &document.root,
                    PROVIDER_ENTRY_ID,
                    &["config", "providers", PROVIDER_ROUTE, "baseURL"],
                )
                .and_then(|node| node.as_scalar())
                .map(|scalar| scalar.value.as_str());
                assert_eq!(
                    base,
                    Some("https://api.alloto.ai/v1"),
                    "{name} {profile}: {text}"
                );
            }
        }
    }

    #[test]
    fn planned_yaml_is_reparsed_before_it_can_be_scheduled() {
        let temp = crate::setup::execute::test_tempdir();
        let (home, state) = home_and_state(&temp);
        let credentials = credentials_path(&crate::setup::execute::test_context(
            CLIENT_ID,
            &home,
            &state,
            Platform::MacOs,
        ));
        let invalid = b"version: 1\nrefs: null\n  ALLOTO_API_KEY: key\n";
        let error = verify_planned_yaml(&credentials, invalid, yaml::parse).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        verify_planned_yaml(
            &credentials,
            b"version: 1\nrefs:\n  ALLOTO_API_KEY: key\n",
            yaml::parse,
        )
        .unwrap();
        // A duplicated mapping key is refused too, so an invalid serialized
        // mapping cannot be scheduled even if it looks like YAML.
        let duplicate = b"- id: agent-default-model\n  config:\n    provider: alloto\n  config:\n    model: m\n";
        assert!(verify_planned_yaml(&credentials, duplicate, yaml::parse).is_err());
    }
}
