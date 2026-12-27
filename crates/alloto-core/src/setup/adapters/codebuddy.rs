//! CodeBuddy and WorkBuddy: custom model entries in `models.json`, and for
//! CodeBuddy the command-line default model in `settings.json`.
//!
//! Both clients read `models.json` as strict JSON: a single comment or trailing
//! comma invalidates the whole file, so it is never parsed as JSONC. Both also
//! hot-reload the file. WorkBuddy's CN edition keeps it under `~/.workbuddy`
//! and its global edition under `~/.workbuddy-ai`; an older WorkBuddy file can
//! be a top-level array of models, and that shape is kept.
//!
//! Only the entries for Alloto's models, the ids appended to a non-empty
//! `availableModels`, and CodeBuddy's `model` setting are edited. Every other
//! byte, including formatting, BOM and line ends, is left as it was.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::super::fsops;
use super::super::paths::TargetContext;
use super::super::store::{
    BuddyEntry, BuddyOwnership, ManagedField, ManagedFormat, Record, managed_value_hash,
};
use super::super::text::{Newline, TextStyle};
use super::super::types::{Endpoint, ErrorCode, Issue};
use super::{Plan, ReadContext, Snapshot, Wire};

const CLIENT_CODEBUDDY: &str = "codebuddy";
const CLIENT_WORKBUDDY: &str = "workbuddy";
/// The vendor name written into every entry Alloto adds.
pub(super) const VENDOR: &str = "Alloto";
/// The model context and reply limits OpenCode uses; the catalog does not send them.
const MAX_INPUT_TOKENS: u32 = 200_000;
const MAX_OUTPUT_TOKENS: u32 = 32_000;
const MODELS_FILE: &str = "models.json";
const SETTINGS_FILE: &str = "settings.json";

fn conflict(message: impl Into<String>) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn managed(path: &str, value: &str) -> ManagedField {
    ManagedField {
        path: path.to_owned(),
        value_hash: managed_value_hash(value),
    }
}

fn label(workbuddy: bool) -> &'static str {
    if workbuddy { "WorkBuddy" } else { "CodeBuddy" }
}

pub(in crate::setup) fn missing_ownership() -> Issue {
    conflict(
        "Buddy's saved setup does not prove ownership of individual models. Restore the unchanged files first; nothing was changed.",
    )
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// CodeBuddy's user-level folder; `CODEBUDDY_CONFIG_DIR` replaces it when set.
pub(super) fn codebuddy_dir(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".codebuddy"))
}

/// CodeBuddy's two files, in the order Alloto plans them: models first.
pub(super) fn codebuddy_paths(context: &TargetContext) -> [PathBuf; 2] {
    let folder = codebuddy_dir(context);
    [folder.join(MODELS_FILE), folder.join(SETTINGS_FILE)]
}

fn workbuddy_cn_dir(context: &TargetContext) -> PathBuf {
    context.home.join(".workbuddy")
}

fn workbuddy_global_dir(context: &TargetContext) -> PathBuf {
    context.home.join(".workbuddy-ai")
}

/// `WORKBUDDY_CONFIG_DIR` is recorded by target resolution under the client id.
fn workbuddy_override(context: &TargetContext) -> Option<PathBuf> {
    context.dirs.get(CLIENT_WORKBUDDY).cloned()
}

/// Every file a WorkBuddy record can name. A record made without an override
/// may hold either edition, so both default paths stay allowed even if a folder
/// later disappears; an override names one folder only.
pub(super) fn workbuddy_potential_paths(context: &TargetContext) -> Vec<PathBuf> {
    if let Some(dir) = workbuddy_override(context) {
        return vec![dir.join(MODELS_FILE)];
    }
    vec![
        workbuddy_cn_dir(context).join(MODELS_FILE),
        workbuddy_global_dir(context).join(MODELS_FILE),
    ]
}

/// The edition folders Alloto may write for this target.
///
/// An explicit `WORKBUDDY_CONFIG_DIR` is honoured exactly, even before its
/// folder exists. Without it only an edition whose own folder (or `models.json`)
/// is present counts as confirmed. Generic application detection is not an
/// edition signal, and no confirmed edition is a no-write error instead of
/// guessing where a credential should go.
pub(super) fn workbuddy_write_dirs(context: &TargetContext) -> Result<Vec<PathBuf>, Issue> {
    if let Some(dir) = workbuddy_override(context) {
        return Ok(vec![dir]);
    }
    let mut dirs = Vec::new();
    for dir in [workbuddy_cn_dir(context), workbuddy_global_dir(context)] {
        let present = std::fs::symlink_metadata(&dir).is_ok()
            || std::fs::symlink_metadata(dir.join(MODELS_FILE)).is_ok();
        if present {
            dirs.push(dir);
        }
    }
    if dirs.is_empty() {
        return Err(conflict(
            "No WorkBuddy edition folder was found. Open the installed WorkBuddy edition once, or set WORKBUDDY_CONFIG_DIR to its configuration folder, then try again. Nothing was changed.",
        ));
    }
    Ok(dirs)
}

/// The files an adapter in this module can write for the given client.
pub(super) fn potential_paths(context: &TargetContext) -> Vec<PathBuf> {
    match context.client.as_str() {
        CLIENT_CODEBUDDY => codebuddy_paths(context).to_vec(),
        CLIENT_WORKBUDDY => workbuddy_potential_paths(context),
        _ => Vec::new(),
    }
}

/// The first file a write changes, for display.
pub(super) fn config_path(context: &TargetContext) -> Option<PathBuf> {
    match context.client.as_str() {
        CLIENT_CODEBUDDY => Some(codebuddy_dir(context).join(MODELS_FILE)),
        CLIENT_WORKBUDDY => workbuddy_write_dirs(context)
            .ok()
            .and_then(|dirs| dirs.into_iter().next())
            .map(|dir| dir.join(MODELS_FILE))
            .or_else(|| workbuddy_potential_paths(context).into_iter().next()),
        _ => None,
    }
}

/// Read-only status fallback: does any models file already name Alloto?
pub(super) fn detect_configured(context: &TargetContext) -> bool {
    let expected = chat_url(&Endpoint::production().v1());
    potential_paths(context)
        .iter()
        .any(|path| file_points_to(path, &expected))
}

fn file_points_to(path: &Path, expected: &str) -> bool {
    let Ok(Some(bytes)) = fsops::read_optional(path) else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    let text: &str = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    let entries = match &value {
        Value::Array(items) => Some(items.as_slice()),
        Value::Object(object) => object
            .get("models")
            .and_then(Value::as_array)
            .map(Vec::as_slice),
        _ => None,
    };
    entries.is_some_and(|items| {
        items.iter().any(|entry| {
            entry.get("url").and_then(Value::as_str) == Some(expected)
                && entry.get("vendor").and_then(Value::as_str) == Some(VENDOR)
        })
    })
}

fn chat_url(base: &str) -> String {
    format!("{base}/chat/completions")
}

// ---------------------------------------------------------------------------
// A strict-JSON source-span editor
// ---------------------------------------------------------------------------
//
// The shared JSONC editor accepts comments, trailing commas and single quotes.
// CodeBuddy and WorkBuddy reject all of those, so this adapter parses only
// strict JSON, after serde_json has already vouched for the whole document. It
// keeps byte spans and splices the original source, never re-serializing an
// untouched entry.

#[derive(Debug, Clone)]
struct Node {
    start: usize,
    end: usize,
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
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
    newline: Newline,
}

impl JsonDoc {
    fn parse(source: &str) -> Result<Self, ()> {
        let root = Parser::new(source).document()?;
        Ok(Self {
            source: source.to_owned(),
            root,
            newline: Newline::Lf,
        })
    }

    fn format_insert(&self, rendered: String) -> String {
        match self.newline {
            Newline::Lf => rendered,
            Newline::Crlf => rendered.replace('\n', "\r\n"),
        }
    }

    fn reparse(&mut self) -> Result<(), ()> {
        self.root = Parser::new(&self.source).document()?;
        Ok(())
    }

    fn replace_span(&mut self, start: usize, end: usize, text: &str) -> Result<(), ()> {
        self.source.replace_range(start..end, text);
        self.reparse()
    }

    fn line_indent(&self, position: usize) -> String {
        leading_indent(&self.source, position)
    }

    /// Append `"key": <value>` to an object. `render` receives the indentation
    /// of the new member and returns the value text, whose continuation lines
    /// are indented by the same amount.
    fn append_member(
        &mut self,
        object: &Node,
        key: &str,
        render: impl FnOnce(&str) -> String,
    ) -> Result<(), ()> {
        let Kind::Object(members) = &object.kind else {
            return Err(());
        };
        let close = object.end.checked_sub(1).ok_or(())?;
        let first = members.first();
        let multiline =
            first.is_some_and(|member| self.source[object.start + 1..member.start].contains('\n'));
        let child_indent = if multiline {
            self.line_indent(first.expect("multiline has a first member").start)
        } else {
            format!("{}  ", self.line_indent(object.start))
        };
        let close_indent = self.line_indent(close);
        let rendered = render(&child_indent);
        let member = format!("{}: {rendered}", json_string(key));
        let (position, text) = if !members.is_empty() {
            let line_start = self.source[..close].rfind('\n').map(|index| index + 1);
            match line_start {
                Some(start) if self.source[start..close].trim().is_empty() => {
                    (start, format!("{child_indent}{member}\n"))
                }
                _ => (close, format!("\n{child_indent}{member}\n{close_indent}")),
            }
        } else {
            (close, format!("\n{child_indent}{member}\n{close_indent}"))
        };
        self.source.insert_str(position, &self.format_insert(text));
        if let Some(last) = members.last()
            && last.comma.is_none()
        {
            self.source.insert(last.end, ',');
        }
        self.reparse()
    }

    /// Append one item to an array. `render` receives the item indentation and
    /// returns the item text.
    fn append_item(&mut self, array: &Node, render: impl FnOnce(&str) -> String) -> Result<(), ()> {
        let Kind::Array(items) = &array.kind else {
            return Err(());
        };
        let close = array.end.checked_sub(1).ok_or(())?;
        let multiline = items
            .first()
            .is_some_and(|first| self.source[array.start + 1..first.start].contains('\n'));
        let base_indent = self.line_indent(array.start);
        let indent = if multiline {
            self.line_indent(items.first().expect("multiline has a first item").start)
        } else {
            format!("{base_indent}  ")
        };
        let close_indent = self.line_indent(close);
        let rendered = render(&indent);
        let last = items.last();
        let line_start = self.source[..close].rfind('\n').map(|index| index + 1);
        let (position, text) = match line_start {
            Some(start) if !items.is_empty() && self.source[start..close].trim().is_empty() => {
                (start, format!("{indent}{rendered}\n"))
            }
            _ => (close, format!("\n{indent}{rendered}\n{close_indent}")),
        };
        self.source.insert_str(position, &self.format_insert(text));
        if let Some(last) = last {
            self.source.insert(last.end, ',');
        }
        self.reparse()
    }

    fn remove_member(&mut self, object: &Node, key: &str) -> Result<bool, ()> {
        let Kind::Object(members) = &object.kind else {
            return Err(());
        };
        let Some(index) = members.iter().position(|member| member.key == key) else {
            return Ok(false);
        };
        let member = members[index].clone();
        let comma = member.comma.or_else(|| {
            index
                .checked_sub(1)
                .and_then(|previous| members[previous].comma)
        });
        self.remove_span(member.start, member.end, comma)?;
        Ok(true)
    }

    fn remove_item(&mut self, array: &Node, index: usize) -> Result<(), ()> {
        let Kind::Array(items) = &array.kind else {
            return Err(());
        };
        let Some(item) = items.get(index) else {
            return Ok(());
        };
        let comma = comma_after(&self.source, item.end).or_else(|| {
            index
                .checked_sub(1)
                .and_then(|previous| comma_after(&self.source, items[previous].end))
        });
        self.remove_span(item.start, item.end, comma)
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
        let p = start.min(self.source.len());
        let line_start = self.source[..p].rfind('\n').map_or(0, |index| index + 1);
        let line_end = self.source[p..]
            .find('\n')
            .map_or(self.source.len(), |index| p + index);
        if self.source[line_start..line_end].trim().is_empty() {
            if line_end < self.source.len() {
                self.source.replace_range(line_start..line_end + 1, "");
            } else if line_start > 0 {
                self.source.replace_range(line_start - 1..line_end, "");
            }
        }
        self.reparse()
    }
}

fn leading_indent(source: &str, position: usize) -> String {
    let position = position.min(source.len());
    let line_start = source[..position].rfind('\n').map_or(0, |index| index + 1);
    source[line_start..]
        .chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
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

struct Parser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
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
                let value = self.string()?;
                Ok(Node {
                    start,
                    end: self.pos,
                    kind: Kind::String(value),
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
            kind: Kind::Other,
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
            kind: Kind::Other,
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
        let mut keys = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Node {
                    start,
                    end: self.pos,
                    kind: Kind::Object(members),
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
                    kind: Kind::Array(items),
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
                        kind: Kind::Array(items),
                    });
                }
                _ => return Err(()),
            }
        }
    }
}

fn member<'a>(node: &'a Node, key: &str) -> Option<&'a Member> {
    match &node.kind {
        Kind::Object(members) => members.iter().find(|member| member.key == key),
        _ => None,
    }
}

fn member_string<'a>(node: &'a Node, key: &str) -> Option<&'a str> {
    match &member(node, key)?.value.kind {
        Kind::String(value) => Some(value.as_str()),
        _ => None,
    }
}

fn entry_string<'a>(node: &'a Node, key: &str) -> Option<&'a str> {
    member_string(node, key)
}

fn object_entries(node: &Node) -> Option<&[Node]> {
    match &node.kind {
        Kind::Array(items) => Some(items.as_slice()),
        _ => None,
    }
}

/// The model entries inside a document: the root array of a legacy WorkBuddy
/// file, or `models` in an object file.
fn models_items(root: &Node, workbuddy: bool) -> Option<&[Node]> {
    match &root.kind {
        Kind::Array(items) if workbuddy => Some(items.as_slice()),
        Kind::Object(_) => member(root, "models").and_then(|member| object_entries(&member.value)),
        _ => None,
    }
}

fn models_array_node(root: &Node, workbuddy: bool) -> Option<Node> {
    match &root.kind {
        Kind::Array(_) if workbuddy => Some(root.clone()),
        Kind::Object(_) => member(root, "models")
            .filter(|member| matches!(&member.value.kind, Kind::Array(_)))
            .map(|member| member.value.clone()),
        _ => None,
    }
}

fn find_entry<'a>(items: &'a [Node], id: &str) -> Option<&'a Node> {
    items
        .iter()
        .find(|node| entry_string(node, "id") == Some(id))
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

fn strict_json_issue(path: &Path, which: bool, error: &serde_json::Error) -> Issue {
    conflict(format!(
        "{} reads {} as strict JSON, so comments and other non-JSON syntax invalidate the whole file. Nothing was changed.",
        label(which),
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("this file")
    ))
    .at_path(path.display().to_string())
    .at_line(error.line())
}

fn parse_strict(text: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str::<Value>(text)
}

/// The ordered fields of one model entry as Alloto writes it.
fn model_entry(
    model: &crate::setup::Model,
    url: &str,
    key: &str,
    indent: &str,
    prior: Option<&Value>,
) -> String {
    let prior = prior.filter(|row| row["vendor"] == VENDOR && row["url"] == url);
    let limit = |name: &str, default: u32| {
        prior
            .and_then(|row| super::model_settings::limit(&row[name]))
            .unwrap_or(default.into())
    };
    let input = limit("maxInputTokens", MAX_INPUT_TOKENS);
    let output = limit("maxOutputTokens", MAX_OUTPUT_TOKENS);
    let name = model.name.as_deref().unwrap_or(&model.id);
    let child = format!("{indent}  ");
    format!(
        "{{\n{child}\"id\": {},\n{child}\"name\": {},\n{child}\"vendor\": {},\n{child}\"url\": {},\n{child}\"apiKey\": {},\n{child}\"maxInputTokens\": {input},\n{child}\"maxOutputTokens\": {output},\n{child}\"supportsToolCall\": true\n{indent}}}",
        json_string(&model.id),
        json_string(name),
        json_string(VENDOR),
        json_string(url),
        json_string(key),
    )
}

fn validate_models_layout(path: &Path, doc: &JsonDoc, workbuddy: bool) -> Result<(), Issue> {
    match &doc.root.kind {
        Kind::Object(_) => {}
        Kind::Array(_) if workbuddy => {}
        _ => {
            return Err(conflict(format!(
                "{} models.json has an unsupported top-level layout; nothing was changed.",
                label(workbuddy)
            ))
            .at_path(path.display().to_string()));
        }
    }
    let mut ids = BTreeSet::new();
    if models_items(&doc.root, workbuddy)
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| entry_string(entry, "id"))
        .any(|id| !ids.insert(id))
    {
        return Err(
            conflict("Buddy's models.json has duplicate model IDs; nothing was changed.")
                .at_path(path.display().to_string()),
        );
    }
    if let Some(models) = member(&doc.root, "models")
        && !matches!(&models.value.kind, Kind::Array(_))
    {
        return Err(conflict(format!(
            "{} models.json has a models value that is not a list; nothing was changed.",
            label(workbuddy)
        ))
        .at_path(path.display().to_string()));
    }
    if let Some(available) = member(&doc.root, "availableModels") {
        let Kind::Array(items) = &available.value.kind else {
            return Err(conflict(format!(
                "{} models.json has an availableModels value that is not a list; nothing was changed.",
                label(workbuddy)
            ))
            .at_path(path.display().to_string()));
        };
        if !items
            .iter()
            .all(|item| matches!(&item.kind, Kind::String(_)))
        {
            return Err(conflict(format!(
                "{} models.json has a non-text entry in availableModels; nothing was changed.",
                label(workbuddy)
            ))
            .at_path(path.display().to_string()));
        }
    }
    Ok(())
}

fn entry_hash(raw: &str) -> String {
    // The document parser rejects duplicate keys before we canonicalize.
    let mut value: Value = serde_json::from_str(raw).expect("validated strict JSON");
    value.sort_all_objects();
    managed_value_hash(&value.to_string())
}

fn proven_entry<'a>(
    ownership: &'a BuddyOwnership,
    doc: &JsonDoc,
    entry: &Node,
) -> Option<&'a BuddyEntry> {
    let proof = ownership.get(entry_string(entry, "id")?)?;
    (proof.entry_hash == entry_hash(&doc.source[entry.start..entry.end])).then_some(proof)
}

fn available_count(doc: &JsonDoc, id: &str) -> usize {
    member(&doc.root, "availableModels")
        .and_then(|member| object_entries(&member.value))
        .unwrap_or_default()
        .iter()
        .filter(|item| matches!(&item.kind, Kind::String(value) if value == id))
        .count()
}

fn render_models_array(
    models: &[crate::setup::Model],
    url: &str,
    key: &str,
    indent: &str,
) -> String {
    if models.is_empty() {
        return "[]".to_owned();
    }
    let child = format!("{indent}  ");
    let mut out = String::from("[");
    for (index, model) in models.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str(&child);
        out.push_str(&model_entry(model, url, key, &child, None));
    }
    out.push('\n');
    out.push_str(indent);
    out.push(']');
    out
}

/// Build the write for one `models.json`.
fn plan_models(
    path: &Path,
    snapshot: &Snapshot,
    wire: &Wire<'_>,
    workbuddy: bool,
    format: ManagedFormat,
    previous: Option<&super::super::store::FileRecord>,
) -> Result<super::PlannedWrite, Issue> {
    let url = chat_url(&wire.openai_base());
    let key = wire.key.expose();
    let blank = snapshot.text.trim().is_empty();
    let base = if blank { "{}" } else { snapshot.text.as_str() };
    if !blank {
        parse_strict(base).map_err(|error| strict_json_issue(path, workbuddy, &error))?;
    }
    let mut doc = JsonDoc::parse(base).map_err(|_| {
        conflict(format!(
            "{} models.json could not be read as strict JSON; nothing was changed.",
            label(workbuddy)
        ))
        .at_path(path.display().to_string())
    })?;
    validate_models_layout(path, &doc, workbuddy)?;

    let wanted: BTreeSet<&str> = wire.models.iter().map(|model| model.id.as_str()).collect();
    if wanted.len() != wire.models.len() || wanted.is_empty() {
        return Err(conflict(
            "The Buddy catalog has missing or duplicate model IDs; nothing was changed.",
        ));
    }
    let prior = if let Some(previous) = previous {
        Some(
            previous
                .buddy_ownership
                .as_ref()
                .ok_or_else(missing_ownership)?,
        )
    } else {
        None
    };
    let mut owned_available = BTreeSet::new();
    if let (Some(previous), Some(prior), Some(raw)) = (previous, prior, snapshot.raw.as_deref()) {
        let baseline = super::super::execute::recorded_baseline(previous)?;
        let baseline_ids = parse_baseline(baseline.as_deref())?
            .as_ref()
            .and_then(baseline_available)
            .unwrap_or_default();
        for entry in models_items(&doc.root, workbuddy).unwrap_or_default() {
            if let Some(id) = entry_string(entry, "id")
                && prior.get(id).is_some_and(|proof| proof.added_available)
                && available_count(&doc, id) == 1
                && !baseline_ids.iter().any(|original| original == id)
            {
                owned_available.insert(id.to_owned());
            }
        }
        let stale_restored = restore_models(raw, baseline.as_deref(), prior, workbuddy, |id| {
            !wanted.contains(id)
        })?;
        let clean = stale_restored.as_deref().map(decode_body).transpose()?;
        let source = clean.as_ref().map(|(_, text)| text.as_str()).unwrap_or("");
        doc = JsonDoc::parse(if source.trim().is_empty() {
            "{}"
        } else {
            source
        })
        .map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    }
    doc.newline = snapshot.style.newline;

    let mut written = BTreeSet::new();
    for model in wire.models {
        match models_array_node(&doc.root, workbuddy) {
            None => {
                let root = doc.root.clone();
                doc.append_member(&root, "models", |indent| {
                    render_models_array(wire.models, &url, key, indent)
                })
                .map_err(|_| {
                    conflict(format!(
                        "{} models.json could not be edited safely; nothing was changed.",
                        label(workbuddy)
                    ))
                    .at_path(path.display().to_string())
                })?;
                written.extend(wanted.iter().copied());
                break;
            }
            Some(array) => {
                let items = object_entries(&array).unwrap_or_default();
                if let Some(index) = items
                    .iter()
                    .position(|entry| entry_string(entry, "id") == Some(model.id.as_str()))
                {
                    let item = &items[index];
                    if prior.is_some_and(|prior| proven_entry(prior, &doc, item).is_none()) {
                        // A user's edited or added entry is not ours to replace.
                        continue;
                    }
                    let indent = doc.line_indent(item.start);
                    let prior = parse_strict(&doc.source[item.start..item.end])
                        .map_err(|e| strict_json_issue(path, workbuddy, &e))?;
                    let rendered =
                        doc.format_insert(model_entry(model, &url, key, &indent, Some(&prior)));
                    let (start, end) = (item.start, item.end);
                    doc.replace_span(start, end, &rendered).map_err(|_| {
                        conflict(format!(
                            "{} models.json could not be edited safely; nothing was changed.",
                            label(workbuddy)
                        ))
                        .at_path(path.display().to_string())
                    })?;
                } else {
                    doc.append_item(&array, |indent| model_entry(model, &url, key, indent, None))
                        .map_err(|_| {
                            conflict(format!(
                                "{} models.json could not be edited safely; nothing was changed.",
                                label(workbuddy)
                            ))
                            .at_path(path.display().to_string())
                        })?;
                }
                written.insert(model.id.as_str());
            }
        }
    }

    // availableModels is only extended when the user already has a non-empty
    // list; absent or empty means "show every model" and is left alone.
    if matches!(&doc.root.kind, Kind::Object(_))
        && let Some(available) = member(&doc.root, "availableModels").cloned()
        && let Kind::Array(existing) = &available.value.kind
        && !existing.is_empty()
    {
        for model in wire
            .models
            .iter()
            .filter(|model| written.contains(model.id.as_str()))
        {
            if available_count(&doc, &model.id) > 0 {
                continue;
            }
            let Some(array) = member(&doc.root, "availableModels")
                .filter(|member| matches!(&member.value.kind, Kind::Array(_)))
                .map(|member| member.value.clone())
            else {
                break;
            };
            doc.append_item(&array, |_| json_string(&model.id))
                .map_err(|_| {
                    conflict(format!(
                        "{} models.json could not be edited safely; nothing was changed.",
                        label(workbuddy)
                    ))
                    .at_path(path.display().to_string())
                })?;
            owned_available.insert(model.id.clone());
        }
    }

    // Prove the spliced output is still strict JSON and still holds every
    // Alloto model before the executor sees it.
    let checked =
        parse_strict(&doc.source).map_err(|error| strict_json_issue(path, workbuddy, &error))?;
    let items = models_items_from_value(&checked, workbuddy);
    let complete = wire
        .models
        .iter()
        .all(|model| items.iter().any(|entry| entry["id"] == model.id.as_str()));
    if !complete {
        return Err(conflict(format!(
            "{} models.json could not be updated with every Alloto model; nothing was changed.",
            label(workbuddy)
        ))
        .at_path(path.display().to_string()));
    }

    let mut entries = Vec::with_capacity(written.len());
    for model in wire
        .models
        .iter()
        .filter(|model| written.contains(model.id.as_str()))
    {
        entries.push(BuddyEntry {
            id_hash: managed_value_hash(&model.id),
            entry_hash: {
                let entry = find_entry(
                    models_items(&doc.root, workbuddy).unwrap_or_default(),
                    &model.id,
                )
                .ok_or_else(missing_ownership)?;
                entry_hash(&doc.source[entry.start..entry.end])
            },
            added_available: owned_available.contains(&model.id),
        });
    }
    entries.sort_unstable_by(|a, b| a.id_hash.cmp(&b.id_hash));
    let ownership = BuddyOwnership {
        version: 1,
        entries,
    };
    let bytes = encode_spliced(snapshot.style, &doc.source);
    validate_applied_models(&bytes, &ownership, workbuddy)?;
    let managed = vec![ManagedField {
        path: "models".to_owned(),
        value_hash: ownership.seal(fsops::hash_bytes(&bytes)),
    }];
    Ok(super::PlannedWrite {
        path: path.to_path_buf(),
        bytes,
        private: true,
        expected: snapshot.hash,
        expected_identity: snapshot.identity,
        source: snapshot.source.clone(),
        input: snapshot.raw.clone(),
        opaque: false,
        format,
        managed,
        buddy_ownership: Some(ownership),
    })
}

fn models_items_from_value(value: &Value, workbuddy: bool) -> &[Value] {
    match value {
        Value::Array(items) if workbuddy => items.as_slice(),
        Value::Object(object) => object
            .get("models")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        _ => &[],
    }
}

pub(in crate::setup) fn validate_applied_models(
    bytes: &[u8],
    ownership: &BuddyOwnership,
    workbuddy: bool,
) -> Result<(), Issue> {
    let (_, text) = decode_body(bytes)?;
    parse_strict(&text).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    let doc = JsonDoc::parse(&text).map_err(|_| Issue::code(ErrorCode::RecoveryRequired))?;
    validate_models_layout(Path::new(MODELS_FILE), &doc, workbuddy)?;
    let matched = models_items(&doc.root, workbuddy)
        .unwrap_or_default()
        .iter()
        .filter(|entry| {
            proven_entry(ownership, &doc, entry).is_some_and(|proof| {
                !proof.added_available
                    || entry_string(entry, "id").is_some_and(|id| available_count(&doc, id) == 1)
            })
        })
        .count();
    if matched != ownership.entries.len() {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    Ok(())
}

/// CodeBuddy's command-line default model lives in `settings.json`.
fn plan_settings(
    path: &Path,
    snapshot: &Snapshot,
    wire: &Wire<'_>,
) -> Result<super::PlannedWrite, Issue> {
    let primary = wire.primary_model()?;
    let model = format!("custom-local:{primary}");
    let blank = snapshot.text.trim().is_empty();
    let base = if blank { "{}" } else { snapshot.text.as_str() };
    if !blank {
        parse_strict(base).map_err(|error| strict_json_issue(path, false, &error))?;
    }
    let mut doc = JsonDoc::parse(base).map_err(|_| {
        conflict("CodeBuddy settings.json could not be read as strict JSON; nothing was changed.")
            .at_path(path.display().to_string())
    })?;
    doc.newline = snapshot.style.newline;
    if !matches!(&doc.root.kind, Kind::Object(_)) {
        return Err(conflict(
            "CodeBuddy settings.json has an unsupported top-level layout; nothing was changed.",
        )
        .at_path(path.display().to_string()));
    }
    match member(&doc.root, "model").map(|member| member.value.clone()) {
        Some(value) => {
            let rendered = json_string(&model);
            doc.replace_span(value.start, value.end, &rendered)
                .map_err(|_| {
                    conflict(
                        "CodeBuddy settings.json could not be edited safely; nothing was changed.",
                    )
                    .at_path(path.display().to_string())
                })?;
        }
        None => {
            let root = doc.root.clone();
            doc.append_member(&root, "model", |_| json_string(&model))
                .map_err(|_| {
                    conflict(
                        "CodeBuddy settings.json could not be edited safely; nothing was changed.",
                    )
                    .at_path(path.display().to_string())
                })?;
        }
    }
    parse_strict(&doc.source).map_err(|error| strict_json_issue(path, false, &error))?;
    let bytes = encode_spliced(snapshot.style, &doc.source);
    Ok(super::PlannedWrite {
        path: path.to_path_buf(),
        bytes,
        private: true,
        expected: snapshot.hash,
        expected_identity: snapshot.identity,
        source: snapshot.source.clone(),
        input: snapshot.raw.clone(),
        opaque: false,
        format: ManagedFormat::CodeBuddy,
        managed: vec![managed("model", &model)],
        buddy_ownership: None,
    })
}

fn recorded_file<'a>(
    existing: Option<&'a Record>,
    path: &Path,
) -> Option<&'a super::super::store::FileRecord> {
    existing?.files.iter().find(|file| file.path() == path)
}

fn plan_codebuddy(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    let [models_path, settings_path] = codebuddy_paths(context);
    let models_snapshot = context.snapshot(&models_path, "")?;
    let models = plan_models(
        &models_path,
        &models_snapshot,
        wire,
        false,
        ManagedFormat::CodeBuddy,
        recorded_file(existing, &models_path),
    )?;
    let settings_snapshot = context.snapshot(&settings_path, "")?;
    let settings = plan_settings(&settings_path, &settings_snapshot, wire)?;
    let mut plan = Plan::default();
    plan.writes.push(models);
    plan.writes.push(settings);
    Ok(plan)
}

fn plan_workbuddy(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    let dirs = workbuddy_write_dirs(context)?;
    let mut plan = Plan::default();
    for dir in dirs {
        let path = dir.join(MODELS_FILE);
        let snapshot = context.snapshot(&path, "")?;
        let write = plan_models(
            &path,
            &snapshot,
            wire,
            true,
            ManagedFormat::WorkBuddy,
            recorded_file(existing, &path),
        )?;
        plan.writes.push(write);
    }
    Ok(plan)
}

pub(super) fn plan_with_record(
    context: &ReadContext<'_>,
    wire: &Wire<'_>,
    existing: Option<&Record>,
) -> Result<Plan, Issue> {
    match context.client.as_str() {
        CLIENT_CODEBUDDY => plan_codebuddy(context, wire, existing),
        CLIENT_WORKBUDDY => plan_workbuddy(context, wire, existing),
        other => Err(Issue::new(
            ErrorCode::InvalidConfig,
            format!("No adapter is enabled for client {other}."),
        )),
    }
}

/// Refuse a layout conflict before any lock folder, state entry or transaction
/// exists, matching the executor's pending-journal rule.
pub(super) fn preflight(context: &TargetContext, wire: &Wire<'_>) -> Result<(), Issue> {
    let pending = super::super::store::Store::new(&context.state_root).pending_target_keys();
    match pending {
        Ok(keys) if !keys.contains(&context.key()) => {
            let reads = ReadContext::native(context);
            plan_with_record(&reads, wire, None).map(|_| ())
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Restoring
// ---------------------------------------------------------------------------

fn decode_body(bytes: &[u8]) -> Result<(TextStyle, String), Issue> {
    let (style, _) = TextStyle::detect(bytes);
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = std::str::from_utf8(body).map_err(|_| {
        conflict("The existing configuration file is not valid UTF-8; nothing was changed.")
    })?;
    Ok((style, text.to_owned()))
}

fn encode_spliced(style: TextStyle, body: &str) -> Vec<u8> {
    // Only generated inserts are formatted. A baseline slice or unrelated
    // existing text may intentionally have different line endings.
    TextStyle {
        newline: Newline::Lf,
        ..style
    }
    .encode(body)
}

struct BaselineDoc {
    text: String,
    raw: Vec<u8>,
    root: Node,
    blank: bool,
}

fn parse_baseline(baseline: Option<&[u8]>) -> Result<Option<BaselineDoc>, Issue> {
    let Some(bytes) = baseline else {
        return Ok(None);
    };
    let (_, text) = decode_body(bytes)?;
    if text.trim().is_empty() {
        return Ok(Some(BaselineDoc {
            text,
            raw: bytes.to_vec(),
            root: Node {
                start: 0,
                end: 0,
                kind: Kind::Other,
            },
            blank: true,
        }));
    }
    parse_strict(&text).map_err(|error| {
        conflict(
            "The recorded original configuration is not valid strict JSON; nothing was changed.",
        )
        .at_line(error.line())
    })?;
    let root = JsonDoc::parse(&text).map_err(|_| {
        conflict(
            "The recorded original configuration is not valid strict JSON; nothing was changed.",
        )
    })?;
    Ok(Some(BaselineDoc {
        text,
        raw: bytes.to_vec(),
        root: root.root,
        blank: false,
    }))
}

fn baseline_models(baseline: &BaselineDoc, workbuddy: bool) -> Option<&[Node]> {
    if baseline.blank {
        return None;
    }
    models_items(&baseline.root, workbuddy)
}

fn baseline_has_models_key(baseline: &BaselineDoc) -> bool {
    !baseline.blank
        && matches!(&baseline.root.kind, Kind::Object(_))
        && member(&baseline.root, "models").is_some()
}

fn baseline_available(baseline: &BaselineDoc) -> Option<Vec<String>> {
    if baseline.blank {
        return None;
    }
    let member = member(&baseline.root, "availableModels")?;
    let Kind::Array(items) = &member.value.kind else {
        return None;
    };
    Some(
        items
            .iter()
            .filter_map(|item| match &item.kind {
                Kind::String(value) => Some(value.clone()),
                _ => None,
            })
            .collect(),
    )
}

fn root_is_semantically_empty(doc: &JsonDoc, workbuddy: bool) -> bool {
    match &doc.root.kind {
        Kind::Object(members) => members.is_empty(),
        Kind::Array(items) if workbuddy => items.is_empty(),
        _ => false,
    }
}

/// Take Alloto's model entries (and appended `availableModels` ids) back out of
/// one `models.json`, restoring a replaced same-id entry word for word from the
/// baseline and keeping every later user edit.
pub(in crate::setup) fn restore_models(
    current: &[u8],
    baseline: Option<&[u8]>,
    ownership: &BuddyOwnership,
    workbuddy: bool,
    remove: impl Fn(&str) -> bool,
) -> Result<Option<Vec<u8>>, Issue> {
    let (style, text) = decode_body(current)?;
    if text.trim().is_empty() {
        return Ok(Some(current.to_vec()));
    }
    parse_strict(&text).map_err(|error| {
        conflict(format!(
            "{} models.json is no longer valid strict JSON; nothing was changed.",
            label(workbuddy)
        ))
        .at_line(error.line())
    })?;
    let mut doc = JsonDoc::parse(&text).map_err(|_| {
        conflict(format!(
            "{} models.json could not be read as strict JSON; nothing was changed.",
            label(workbuddy)
        ))
    })?;
    let baseline_doc = parse_baseline(baseline)?;

    validate_models_layout(Path::new(MODELS_FILE), &doc, workbuddy)?;

    let mut changed = false;
    let original_available = baseline_doc
        .as_ref()
        .and_then(baseline_available)
        .unwrap_or_default();
    let mut remove_available = BTreeSet::new();

    // Decide ownership before editing; apply in reverse to keep indices stable.
    let mut actions: Vec<(usize, Option<String>)> = Vec::new();
    for (index, entry) in models_items(&doc.root, workbuddy)
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let Some(id) = entry_string(entry, "id") else {
            continue;
        };
        if !remove(id) {
            continue;
        }
        let Some(proof) = proven_entry(ownership, &doc, entry) else {
            continue;
        };
        if proof.added_available
            && available_count(&doc, id) == 1
            && !original_available.iter().any(|original| original == id)
        {
            remove_available.insert(id.to_owned());
        }
        let original = baseline_doc
            .as_ref()
            .and_then(|baseline| baseline_models(baseline, workbuddy))
            .and_then(|items| find_entry(items, id))
            .map(|node| {
                baseline_doc.as_ref().expect("baseline exists").text[node.start..node.end]
                    .to_owned()
            });
        actions.push((index, original));
    }
    for (index, original) in actions.into_iter().rev() {
        let array = models_array_node(&doc.root, workbuddy).ok_or_else(|| {
            conflict(format!(
                "{} models.json has an unsupported models layout; nothing was changed.",
                label(workbuddy)
            ))
        })?;
        match original {
            Some(raw) => {
                let items = object_entries(&array).unwrap_or_default();
                let Some(item) = items.get(index) else {
                    continue;
                };
                let (start, end) = (item.start, item.end);
                doc.replace_span(start, end, &raw).map_err(|_| {
                    conflict(format!(
                        "{} models.json could not be restored safely; nothing was changed.",
                        label(workbuddy)
                    ))
                })?;
                changed = true;
            }
            None => {
                doc.remove_item(&array, index).map_err(|_| {
                    conflict(format!(
                        "{} models.json could not be restored safely; nothing was changed.",
                        label(workbuddy)
                    ))
                })?;
                changed = true;
            }
        }
    }

    if !remove_available.is_empty() {
        loop {
            let array = member(&doc.root, "availableModels")
                .filter(|member| matches!(&member.value.kind, Kind::Array(_)))
                .map(|member| member.value.clone());
            let Some(array) = array else {
                break;
            };
            let items = object_entries(&array).unwrap_or_default();
            let removable = items
                .iter()
                .enumerate()
                .find_map(|(index, item)| match &item.kind {
                    Kind::String(value) if remove_available.contains(value) => Some(index),
                    _ => None,
                });
            let Some(index) = removable else {
                break;
            };
            doc.remove_item(&array, index).map_err(|_| {
                conflict(format!(
                    "{} models.json could not be restored safely; nothing was changed.",
                    label(workbuddy)
                ))
            })?;
            changed = true;
        }
    }

    // A `models` member Alloto created with the file goes when it is empty.
    if changed
        && matches!(&doc.root.kind, Kind::Object(_))
        && !baseline_doc.as_ref().is_some_and(baseline_has_models_key)
    {
        let empty = member(&doc.root, "models").is_some_and(
            |member| matches!(&member.value.kind, Kind::Array(items) if items.is_empty()),
        );
        if empty {
            let root = doc.root.clone();
            doc.remove_member(&root, "models").map_err(|_| {
                conflict(format!(
                    "{} models.json could not be restored safely; nothing was changed.",
                    label(workbuddy)
                ))
            })?;
            changed = true;
        }
    }

    if !changed {
        return Ok(Some(current.to_vec()));
    }

    // Nothing left of a file Alloto created, or of a file that was empty.
    if root_is_semantically_empty(&doc, workbuddy) {
        return match baseline_doc.as_ref() {
            None => Ok(None),
            Some(baseline) if baseline.blank => Ok(Some(baseline.raw.clone())),
            Some(_) => Ok(Some(encode_spliced(style, &doc.source))),
        };
    }
    parse_strict(&doc.source).map_err(|_| {
        conflict(format!(
            "{} models.json could not be restored safely; nothing was changed.",
            label(workbuddy)
        ))
    })?;
    Ok(Some(encode_spliced(style, &doc.source)))
}

#[derive(Default)]
pub(in crate::setup) struct ModelUndo {
    undone: BTreeSet<String>,
    removed: BTreeSet<String>,
}

impl ModelUndo {
    pub(in crate::setup) fn between(
        current: &[u8],
        restored: Option<&[u8]>,
    ) -> Result<Self, Issue> {
        fn models(bytes: &[u8]) -> Result<Value, Issue> {
            let (_, text) = decode_body(bytes)?;
            if text.trim().is_empty() {
                return Ok(Value::Null);
            }
            parse_strict(&text).map_err(|_| missing_ownership())
        }
        let current = models(current)?;
        let restored = restored.map(models).transpose()?.unwrap_or(Value::Null);
        let mut changes = Self::default();
        let available = |document: &Value, id: &str| {
            document["availableModels"]
                .as_array()
                .is_none_or(|list| list.is_empty() || list.iter().any(|item| item == id))
        };
        for entry in models_items_from_value(&current, false) {
            let Some(id) = entry.get("id").and_then(Value::as_str) else {
                continue;
            };
            match models_items_from_value(&restored, false)
                .iter()
                .find(|item| item["id"] == id)
            {
                original
                    if original.is_none()
                        || (available(&current, id) && !available(&restored, id)) =>
                {
                    changes.removed.insert(id.to_owned());
                    changes.undone.insert(id.to_owned());
                }
                Some(original) if original != entry => {
                    changes.undone.insert(id.to_owned());
                }
                _ => {}
            }
        }
        Ok(changes)
    }

    pub(in crate::setup) fn affects(&self, selection: &str, was_applied: bool) -> bool {
        selection.strip_prefix("custom-local:").is_some_and(|id| {
            self.removed.contains(id) || (was_applied && self.undone.contains(id))
        })
    }
}

/// Undo the default only when the corresponding model is actually being undone.
pub(in crate::setup) fn restore_settings(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
    unchanged: bool,
    affected: impl Fn(&str, bool) -> bool,
) -> Result<Option<Vec<u8>>, Issue> {
    let hashes: BTreeSet<&str> = managed
        .iter()
        .filter(|field| field.path == "model" || field.path.starts_with("model."))
        .map(|field| field.value_hash.as_str())
        .collect();
    if hashes.is_empty() {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let (style, text) = decode_body(current)?;
    if text.trim().is_empty() {
        return Ok(Some(current.to_vec()));
    }
    parse_strict(&text).map_err(|error| {
        conflict("CodeBuddy settings.json is no longer valid strict JSON; nothing was changed.")
            .at_line(error.line())
    })?;
    let mut doc = JsonDoc::parse(&text).map_err(|_| {
        conflict("CodeBuddy settings.json could not be read as strict JSON; nothing was changed.")
    })?;
    if !matches!(&doc.root.kind, Kind::Object(_)) {
        return Err(conflict(
            "CodeBuddy settings.json has an unsupported top-level layout; nothing was changed.",
        ));
    }
    let Some(current_model) = member_string(&doc.root, "model").map(str::to_owned) else {
        return Ok(Some(current.to_vec()));
    };
    let was_applied = hashes.contains(managed_value_hash(&current_model).as_str());
    if !affected(&current_model, was_applied) {
        return Ok(Some(current.to_vec()));
    }
    if unchanged {
        return Ok(baseline.map(<[u8]>::to_vec));
    }
    let baseline_doc = parse_baseline(baseline)?;
    let original_value = baseline_doc.as_ref().and_then(|baseline| {
        if baseline.blank {
            return None;
        }
        member(&baseline.root, "model")
            .map(|member| baseline.text[member.value.start..member.value.end].to_owned())
    });
    match original_value {
        Some(raw) => {
            let value = member(&doc.root, "model")
                .map(|member| member.value.clone())
                .ok_or_else(|| {
                    conflict("CodeBuddy settings.json changed while it was being restored; nothing was changed.")
                })?;
            doc.replace_span(value.start, value.end, &raw).map_err(|_| {
                conflict("CodeBuddy settings.json could not be restored safely; nothing was changed.")
            })?;
        }
        None => {
            let root = doc.root.clone();
            doc.remove_member(&root, "model").map_err(|_| {
                conflict(
                    "CodeBuddy settings.json could not be restored safely; nothing was changed.",
                )
            })?;
        }
    }
    if root_is_semantically_empty(&doc, false) {
        return match baseline_doc.as_ref() {
            None => Ok(None),
            Some(baseline) if baseline.blank => Ok(Some(baseline.raw.clone())),
            Some(_) => Ok(Some(encode_spliced(style, &doc.source))),
        };
    }
    parse_strict(&doc.source).map_err(|_| {
        conflict("CodeBuddy settings.json could not be restored safely; nothing was changed.")
    })?;
    Ok(Some(encode_spliced(style, &doc.source)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";

    fn restore_codebuddy(
        current: &[u8],
        baseline: Option<&[u8]>,
        managed: &[ManagedField],
    ) -> Result<Option<Vec<u8>>, Issue> {
        restore_settings(current, baseline, managed, false, |_, was_applied| {
            was_applied
        })
    }

    fn models() -> Vec<Model> {
        vec![
            Model {
                id: "alloto-sample-model".to_owned(),
                name: Some("Alloto sample model".to_owned()),
            },
            Model {
                id: "alloto-sample-model-2".to_owned(),
                name: None,
            },
        ]
    }

    fn context_for(client: &str) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let context = test_context(
            client,
            &temp.path().join("home"),
            &temp.path().join("state"),
            Platform::MacOs,
        );
        (temp, context)
    }

    fn plan_for(context: &TargetContext) -> Result<Plan, Issue> {
        plan_for_models(context, &models())
    }

    fn plan_for_models(context: &TargetContext, models: &[Model]) -> Result<Plan, Issue> {
        let key = ApiKey::parse(KEY).unwrap();
        plan_with_record(
            &ReadContext::native(context),
            &Wire {
                key: &key,
                endpoint: &Endpoint::production(),
                models,
                menu: None,
            },
            None,
        )
    }

    fn assert_store_managed(fields: &[ManagedField]) {
        assert!(!fields.is_empty());
        assert!(fields.len() <= 8, "{} managed fields", fields.len());
        let mut paths = BTreeSet::new();
        for field in fields {
            assert!(
                paths.insert(field.path.as_str()),
                "duplicate path {}",
                field.path
            );
            assert!(
                field.path.len() <= 128,
                "path too long: {}",
                field.path.len()
            );
            assert!(!field.path.is_empty());
            assert!(!field.path.starts_with('.') && !field.path.ends_with('.'));
            assert!(!field.path.contains(".."));
            assert!(
                field
                    .path
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')),
                "invalid path {}",
                field.path
            );
            assert!(crate::setup::fsops::ContentHash::parse(&field.value_hash).is_some());
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn restored(
        current: &[u8],
        before: Option<&[u8]>,
        write: &super::super::PlannedWrite,
    ) -> Option<String> {
        restore_models(
            current,
            before,
            write.buddy_ownership.as_ref().unwrap(),
            false,
            |_| true,
        )
        .unwrap()
        .map(|bytes| text(&bytes))
    }

    fn restored_wb(
        current: &[u8],
        before: Option<&[u8]>,
        write: &super::super::PlannedWrite,
    ) -> Option<String> {
        restore_models(
            current,
            before,
            write.buddy_ownership.as_ref().unwrap(),
            true,
            |_| true,
        )
        .unwrap()
        .map(|bytes| text(&bytes))
    }

    #[test]
    fn codebuddy_new_install_writes_both_files_and_undo_removes_both() {
        let (_temp, context) = context_for("codebuddy");
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        let models = &plan.writes[0];
        let settings = &plan.writes[1];
        assert!(models.path.ends_with(".codebuddy/models.json"));
        assert!(settings.path.ends_with(".codebuddy/settings.json"));
        assert!(models.private && settings.private);
        assert_eq!(models.format, ManagedFormat::CodeBuddy);
        assert_eq!(settings.format, ManagedFormat::CodeBuddy);

        let value: Value = serde_json::from_str(&text(&models.bytes)).unwrap();
        let entries = value["models"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["id"], "alloto-sample-model");
        assert_eq!(entries[0]["name"], "Alloto sample model");
        assert_eq!(entries[0]["vendor"], "Alloto");
        assert_eq!(
            entries[0]["url"],
            "https://api.alloto.ai/v1/chat/completions"
        );
        assert_eq!(entries[0]["apiKey"], KEY);
        assert_eq!(entries[0]["maxInputTokens"], 200_000);
        assert_eq!(entries[0]["maxOutputTokens"], 32_000);
        assert_eq!(entries[0]["supportsToolCall"], true);
        assert_eq!(entries[1]["name"], "alloto-sample-model-2");
        assert!(value.get("availableModels").is_none());

        let settings_value: Value = serde_json::from_str(&text(&settings.bytes)).unwrap();
        assert_eq!(settings_value["model"], "custom-local:alloto-sample-model");

        assert_eq!(restored(&models.bytes, None, models), None);
        assert_eq!(
            restore_codebuddy(&settings.bytes, None, &settings.managed).unwrap(),
            None
        );
    }

    #[test]
    fn codebuddy_extends_only_a_nonempty_available_models_and_keeps_user_entries() {
        let (temp, context) = context_for("codebuddy");
        let dir = temp.path().join("home/.codebuddy");
        let before = "{\n  \"models\": [\n    {\n      \"id\": \"user-model\",\n      \"name\": \"User Model\",\n      \"vendor\": \"User\",\n      \"url\": \"https://user.example.invalid/v1/chat/completions\",\n      \"apiKey\": \"SYNTHETIC-NOT-A-KEY\"\n    }\n  ],\n  \"availableModels\": [\"user-model\"]\n}\n";
        write_file(&dir.join("models.json"), before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let models = &plan.writes[0];
        let output = text(&models.bytes);
        assert!(output.contains("\"id\": \"user-model\""));
        assert!(output.contains("\"https://user.example.invalid/v1/chat/completions\""));
        let value: Value = serde_json::from_str(&output).unwrap();
        let available: Vec<&str> = value["availableModels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(
            available,
            vec!["user-model", "alloto-sample-model", "alloto-sample-model-2"]
        );
        let after = restored(&models.bytes, Some(before.as_bytes()), models).unwrap();
        let after_value: Value = serde_json::from_str(&after).unwrap();
        let before_value: Value = serde_json::from_str(before).unwrap();
        assert_eq!(after_value, before_value);
        assert!(!after.contains("alloto-sample-model"));

        for before in [
            "{\"models\": []}\n",
            "{\"models\": [], \"availableModels\": []}\n",
        ] {
            std::fs::write(dir.join("models.json"), before).unwrap();
            let plan = plan_for(&context).unwrap();
            let value: Value = serde_json::from_str(&text(&plan.writes[0].bytes)).unwrap();
            assert!(
                value.get("availableModels").is_none()
                    || value["availableModels"].as_array().unwrap().is_empty()
            );
        }
    }

    #[test]
    fn codebuddy_rejects_comments_before_planning_any_write() {
        let (_temp, context) = context_for("codebuddy");
        let dir = context.home.join(".codebuddy");
        let before = "{\n  // a comment invalidates strict JSON\n  \"models\": []\n}\n";
        write_file(&dir.join("models.json"), before.as_bytes());
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(error.line, Some(2));
        assert!(error.path.unwrap().ends_with("models.json"));
        assert!(error.message.contains("strict JSON"));
        assert_eq!(
            std::fs::read(dir.join("models.json")).unwrap(),
            before.as_bytes()
        );
        assert!(!dir.join("settings.json").exists());
    }

    #[test]
    fn codebuddy_replaces_a_user_entry_with_the_same_id_and_undo_puts_it_back_word_for_word() {
        let (_temp, context) = context_for("codebuddy");
        let dir = context.home.join(".codebuddy");
        let original_entry = "{\n        \"id\": \"alloto-sample-model\",\n        \"name\": \"Mine\",\n        \"vendor\": \"Custom\",\n        \"url\": \"https://mine.example/v1/chat/completions\",\n        \"apiKey\": \"SYNTHETIC-OTHER-NOT-A-KEY\"\n      }";
        let before = format!(
            "{{\n  \"models\": [\n    {{\"id\": \"user-model\"}},\n    {original_entry}\n  ]\n}}\n"
        );
        let before_settings = "{\n  \"model\": \"gpt-5\",\n  \"language\": \"zh\"\n}\n";
        write_file(&dir.join("models.json"), before.as_bytes());
        write_file(&dir.join("settings.json"), before_settings.as_bytes());
        let plan = plan_for(&context).unwrap();
        let models = &plan.writes[0];
        let settings = &plan.writes[1];
        let output = text(&models.bytes);
        let output_value: Value = serde_json::from_str(&output).unwrap();
        let entries = output_value["models"].as_array().unwrap();
        assert_eq!(entries.len(), 3, "same id is replaced, not duplicated");
        assert_eq!(entries[1]["id"], "alloto-sample-model");
        assert_eq!(entries[1]["vendor"], "Alloto");
        assert_eq!(entries[2]["id"], "alloto-sample-model-2");
        assert!(!output.contains("https://mine.example"));
        assert!(output.contains("{\"id\": \"user-model\"}"));

        let after = restored(&models.bytes, Some(before.as_bytes()), models).unwrap();
        assert!(after.contains(original_entry), "{after}");
        assert!(after.contains("{\"id\": \"user-model\"}"));
        assert!(!after.contains(KEY));
        let after_value: Value = serde_json::from_str(&after).unwrap();
        let before_value: Value = serde_json::from_str(&before).unwrap();
        assert_eq!(after_value, before_value);

        let settings_after = restore_codebuddy(
            &settings.bytes,
            Some(before_settings.as_bytes()),
            &settings.managed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(text(&settings_after), before_settings);
    }

    #[test]
    fn undo_keeps_later_user_edits_and_a_default_model_switched_elsewhere() {
        let (_temp, context) = context_for("codebuddy");
        let dir = context.home.join(".codebuddy");
        let before_settings = "{\n  \"model\": \"gpt-5\",\n  \"language\": \"zh\"\n}\n";
        write_file(&dir.join("settings.json"), before_settings.as_bytes());
        let plan = plan_for(&context).unwrap();
        let models = &plan.writes[0];
        let settings = &plan.writes[1];
        let applied = text(&models.bytes);

        // User adds their own model and points one Alloto entry elsewhere.
        let edited = applied.replacen(
            "\"models\": [",
            "\"models\": [\n    {\"id\": \"mine\", \"url\": \"https://mine.example/v1\"},",
            1,
        );
        let edited = edited.replacen(
            "https://api.alloto.ai/v1/chat/completions",
            "https://elsewhere.example/v1/chat/completions",
            1,
        );
        let edited = edited.replacen('{', "{\n  \"theme\": \"dark\",", 1);
        let after = restored(edited.as_bytes(), None, models).unwrap();
        let value: Value = serde_json::from_str(&after).unwrap();
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == "mine")
        );
        assert!(
            value["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["url"] == "https://elsewhere.example/v1/chat/completions")
        );
        assert_eq!(value["theme"], "dark");

        // Default model switched to another provider stays; user's language stays.
        let settings_applied = text(&settings.bytes);
        let switched = settings_applied.replace("custom-local:alloto-sample-model", "gpt-5");
        let settings_after = restore_codebuddy(
            switched.as_bytes(),
            Some(before_settings.as_bytes()),
            &settings.managed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(text(&settings_after), switched);
        // Another Alloto model chosen later is the user's default now, so it
        // stays even though it names one of Alloto's entries.
        let other = settings_applied.replace(
            "custom-local:alloto-sample-model",
            "custom-local:alloto-sample-model-2",
        );
        let settings_after = restore_codebuddy(
            other.as_bytes(),
            Some(before_settings.as_bytes()),
            &settings.managed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(text(&settings_after), other);
    }

    #[test]
    fn settings_created_by_alloto_go_when_empty_but_stay_when_the_user_adds_settings() {
        let (_temp, context) = context_for("codebuddy");
        let plan = plan_for(&context).unwrap();
        let settings = &plan.writes[1];
        let applied = text(&settings.bytes);
        let more = applied.replacen('{', "{\n  \"language\": \"zh\",", 1);
        let after = restore_codebuddy(more.as_bytes(), None, &settings.managed)
            .unwrap()
            .unwrap();
        assert!(text(&after).contains("language"));
        assert!(!text(&after).contains("custom-local:"));
        assert_eq!(
            restore_codebuddy(&settings.bytes, None, &settings.managed).unwrap(),
            None
        );
    }

    #[test]
    fn bom_crlf_and_unrelated_formatting_survive_replace_and_undo() {
        let (_temp, context) = context_for("codebuddy");
        let dir = context.home.join(".codebuddy");
        let before = "\u{feff}{\r\n  \"models\": [],\r\n  \"theme\":  \"dark\"\r\n}\r\n";
        write_file(&dir.join("models.json"), before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let models = &plan.writes[0];
        assert!(models.bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let output = text(&models.bytes);
        assert!(
            !output.replace("\r\n", "").contains('\n'),
            "line ends stay CRLF"
        );
        assert!(output.contains("\"theme\":  \"dark\""));

        let after = restored(&models.bytes, Some(before.as_bytes()), models).unwrap();
        assert!(after.starts_with('\u{feff}'));
        assert!(!after.replace("\r\n", "").contains('\n'));
        let after_value: Value =
            serde_json::from_str(after.trim_start_matches('\u{feff}')).unwrap();
        let before_value: Value =
            serde_json::from_str(before.trim_start_matches('\u{feff}')).unwrap();
        assert_eq!(after_value, before_value);
    }

    #[test]
    fn workbuddy_writes_only_the_confirmed_edition_or_both() {
        // CN only.
        let (_temp, context) = context_for("workbuddy");
        write_file(&context.home.join(".workbuddy/models.json"), b"{}\n");
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].path.ends_with(".workbuddy/models.json"));
        assert!(!context.home.join(".workbuddy-ai").exists());

        // Global only.
        let (_temp, context) = context_for("workbuddy");
        write_file(&context.home.join(".workbuddy-ai/models.json"), b"{}\n");
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].path.ends_with(".workbuddy-ai/models.json"));
        assert!(!context.home.join(".workbuddy").exists());

        // Both confirmed: both written, each from its own bytes.
        let (_temp, context) = context_for("workbuddy");
        write_file(
            &context.home.join(".workbuddy/models.json"),
            b"{\"models\":[{\"id\":\"cn-user\"}]}\n",
        );
        write_file(
            &context.home.join(".workbuddy-ai/models.json"),
            b"{\"models\":[{\"id\":\"global-user\"}]}\n",
        );
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(plan.writes[0].format, ManagedFormat::WorkBuddy);
        let cn = text(&plan.writes[0].bytes);
        let global = text(&plan.writes[1].bytes);
        assert!(cn.contains("cn-user") && !cn.contains("global-user"));
        assert!(global.contains("global-user") && !global.contains("cn-user"));
    }

    #[test]
    fn workbuddy_without_a_confirmed_edition_fails_closed_with_no_writes() {
        let (_temp, context) = context_for("workbuddy");
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.message.contains("WORKBUDDY_CONFIG_DIR"));
        assert!(error.message.contains("Nothing was changed"));
        assert!(!context.home.exists());
    }

    #[test]
    fn workbuddy_explicit_config_dir_is_honoured_even_with_both_defaults_present() {
        let temp = test_tempdir();
        let mut context = test_context(
            "workbuddy",
            &temp.path().join("home"),
            &temp.path().join("state"),
            Platform::MacOs,
        );
        let explicit = temp.path().join("outside-home/workbuddy-config");
        write_file(&context.home.join(".workbuddy/models.json"), b"{}\n");
        write_file(&context.home.join(".workbuddy-ai/models.json"), b"{}\n");
        context.dirs.insert("workbuddy", explicit.clone());
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].path, explicit.join("models.json"));
        assert!(workbuddy_potential_paths(&context) == vec![explicit.join("models.json")]);
    }

    #[test]
    fn workbuddy_legacy_top_level_array_keeps_its_shape_and_restores_the_replaced_entry() {
        let (_temp, context) = context_for("workbuddy");
        let path = context.home.join(".workbuddy/models.json");
        let original_same_id = "  {\n    \"id\": \"alloto-sample-model\",\n    \"name\": \"Mine\",\n    \"vendor\": \"Custom\",\n    \"url\": \"https://mine.example/v1/chat/completions\"\n  }";
        let before = format!("[\n  {{\"id\": \"user-model\"}},\n{original_same_id}\n]\n");
        write_file(&path, before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let output = text(&write.bytes);
        let value: Value = serde_json::from_str(&output).unwrap();
        let entries = value.as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["id"], "user-model");
        assert_eq!(entries[1]["vendor"], "Alloto");
        assert_eq!(entries[2]["id"], "alloto-sample-model-2");

        // User adds one more entry after the write; undo keeps it and puts the
        // original same-id entry back word for word.
        let edited = output.replacen("[", "[\n  {\"id\": \"later-user\"},", 1);
        let after_text = restored_wb(edited.as_bytes(), Some(before.as_bytes()), write).unwrap();
        assert!(after_text.contains("later-user"));
        assert!(after_text.contains(original_same_id), "{after_text}");
        assert!(!after_text.contains(KEY));
        let after_value: Value = serde_json::from_str(&after_text).unwrap();
        let ids: Vec<&str> = after_value
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["later-user", "user-model", "alloto-sample-model"]);
    }

    #[test]
    fn workbuddy_zero_byte_file_is_filled_and_restored_to_zero_bytes() {
        let (_temp, context) = context_for("workbuddy");
        let path = context.home.join(".workbuddy/models.json");
        write_file(&path, b"");
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let value: Value = serde_json::from_str(&text(&write.bytes)).unwrap();
        assert_eq!(value["models"].as_array().unwrap().len(), 2);
        assert_eq!(
            restored_wb(&write.bytes, Some(b""), write),
            Some(String::new())
        );
        // Edited after the write: keep the edit, restore an empty file.
        let edited = text(&write.bytes).replacen('{', "{\n  \"theme\": \"dark\",", 1);
        let after = restored_wb(edited.as_bytes(), Some(b""), write).unwrap();
        assert!(after.contains("dark"));
        assert!(!after.contains(KEY));
    }

    #[test]
    fn workbuddy_strict_json_comment_conflict_and_second_edition_failure_write_nothing() {
        let (_temp, context) = context_for("workbuddy");
        write_file(
            &context.home.join(".workbuddy/models.json"),
            b"{\"models\": []}\n",
        );
        let bad = "{\n  // Synthetic invalid strict-JSON sample only.\n  \"models\": []\n}\n";
        write_file(
            &context.home.join(".workbuddy-ai/models.json"),
            bad.as_bytes(),
        );
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(error.line, Some(2));
        assert_eq!(
            std::fs::read(context.home.join(".workbuddy-ai/models.json")).unwrap(),
            bad.as_bytes()
        );
    }

    #[test]
    fn workbuddy_available_models_undo_removes_only_appended_alloto_ids() {
        let (_temp, context) = context_for("workbuddy");
        let path = context.home.join(".workbuddy/models.json");
        let before = "{\n  \"models\": [\n    {\"id\": \"user-model\", \"url\": \"https://user.example.invalid/v1/chat/completions\"}\n  ],\n  \"availableModels\": [\"user-model\"]\n}\n";
        write_file(&path, before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let edited = text(&write.bytes).replacen(
            "\"availableModels\": [",
            "\"availableModels\": [\n    \"user-added\",",
            1,
        );
        let after = restored_wb(edited.as_bytes(), Some(before.as_bytes()), write).unwrap();
        let value: Value = serde_json::from_str(&after).unwrap();
        let available: Vec<&str> = value["availableModels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(available, vec!["user-added", "user-model"]);
    }

    #[test]
    fn existing_synthetic_fixtures_are_handled_as_strict_json() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/setup-adapters");
        let read = |case: &str, relative: &str| {
            std::fs::read_to_string(fixtures.join(case).join(relative))
                .unwrap()
                .replace("\r\n", "\n")
        };
        // CodeBuddy: availableModels receives the ids; the absent case stays absent.
        for (case, expect_available) in [
            ("codebuddy-available-models", true),
            ("codebuddy-no-available-models", false),
        ] {
            let (_temp, context) = context_for("codebuddy");
            let before = read(case, "before/.codebuddy/models.json");
            let path = context.home.join(".codebuddy/models.json");
            write_file(&path, before.as_bytes());
            let plan = plan_for(&context).unwrap();
            let output = text(&plan.writes[0].bytes);
            let value: Value = serde_json::from_str(&output).unwrap();
            assert_eq!(
                value["availableModels"].as_array().is_some(),
                expect_available,
                "{case}"
            );
            let ids: Vec<&str> = value["models"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["id"].as_str().unwrap())
                .collect();
            assert_eq!(ids[0], "user-model", "{case}");
            assert_eq!(ids[1], "alloto-sample-model", "{case}");
            assert_eq!(ids[2], "alloto-sample-model-2", "{case}");
        }
        // WorkBuddy: single-edition fixtures write only their own edition.
        for case in ["workbuddy-cn-only", "workbuddy-global-only"] {
            let (_temp, context) = context_for("workbuddy");
            let edition = if case.contains("cn") {
                ".workbuddy"
            } else {
                ".workbuddy-ai"
            };
            let before = read(case, &format!("before/{edition}/models.json"));
            write_file(
                &context.home.join(edition).join("models.json"),
                before.as_bytes(),
            );
            let plan = plan_for(&context).unwrap();
            assert_eq!(plan.writes.len(), 1, "{case}");
            assert!(
                plan.writes[0]
                    .path
                    .ends_with(format!("{edition}/models.json"))
            );
        }
        // Both edition trees from the old ambiguity sample are now both confirmed.
        let (_temp, context) = context_for("workbuddy");
        for edition in [".workbuddy", ".workbuddy-ai"] {
            let before = read(
                "workbuddy-edition-ambiguous",
                &format!("before/{edition}/models.json"),
            );
            write_file(
                &context.home.join(edition).join("models.json"),
                before.as_bytes(),
            );
        }
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        for (index, edition) in [".workbuddy", ".workbuddy-ai"].into_iter().enumerate() {
            let expected = read(
                "workbuddy-both-editions",
                &format!("expected/{edition}/models.json"),
            )
            .replace("api.example.invalid", "api.alloto.ai");
            let expected: Value = serde_json::from_str(&expected).unwrap();
            let actual: Value = serde_json::from_str(&text(&plan.writes[index].bytes)).unwrap();
            assert_eq!(actual, expected, "{edition}");
        }
    }

    #[test]
    fn detection_reads_only_models_and_windows_platform_uses_the_same_layout() {
        let temp = test_tempdir();
        let context = test_context(
            "codebuddy",
            &temp.path().join("home"),
            &temp.path().join("state"),
            Platform::Windows,
        );
        assert!(!detect_configured(&context));
        let plan = plan_for(&context).unwrap();
        for write in &plan.writes {
            write_file(&write.path, &write.bytes);
        }
        assert!(detect_configured(&context));
        assert_eq!(
            potential_paths(&context),
            vec![
                context.home.join(".codebuddy").join("models.json"),
                context.home.join(".codebuddy").join("settings.json"),
            ]
        );
        let wb = test_context(
            "workbuddy",
            &temp.path().join("home"),
            &temp.path().join("state"),
            Platform::Windows,
        );
        assert_eq!(
            potential_paths(&wb),
            vec![
                wb.home.join(".workbuddy").join("models.json"),
                wb.home.join(".workbuddy-ai").join("models.json"),
            ]
        );
    }

    fn large_models(count: usize) -> Vec<Model> {
        (0..count)
            .map(|index| Model {
                id: format!("alloto-model-{index:03}"),
                name: Some(format!("Model {index}")),
            })
            .collect()
    }

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn add_user_clone(applied: &str, id: &str) -> String {
        let mut value = parsed(applied);
        let models = value["models"].as_array_mut().unwrap();
        let mut clone = models
            .iter()
            .find(|entry| entry["vendor"].as_str() == Some(VENDOR))
            .unwrap()
            .clone();
        clone["id"] = Value::String(id.to_owned());
        clone["name"] = Value::String("User clone".to_owned());
        clone["apiKey"] = Value::String("SYNTHETIC-OTHER-NOT-A-KEY".to_owned());
        models.push(clone);
        if let Some(Value::Array(items)) = value.get_mut("availableModels") {
            items.push(Value::String(id.to_owned()));
        }
        serde_json::to_string(&value).unwrap()
    }

    #[test]
    fn codebuddy_large_catalog_stays_within_store_limits_and_undoes() {
        let (_temp, context) = context_for("codebuddy");
        let dir = context.home.join(".codebuddy");
        let before = "{\n  \"models\": [{\"id\": \"user-model\"}],\n  \"availableModels\": [\"user-model\"]\n}\n";
        write_file(&dir.join("models.json"), before.as_bytes());
        let catalog = large_models(181);
        let plan = plan_for_models(&context, &catalog).unwrap();
        assert_eq!(plan.writes.len(), 2);
        let models = &plan.writes[0];
        let settings = &plan.writes[1];
        assert_store_managed(&models.managed);
        assert_store_managed(&settings.managed);
        assert_eq!(settings.managed.len(), 1);
        assert_eq!(settings.managed[0].path, "model");
        assert_eq!(
            settings.managed[0].value_hash,
            managed_value_hash("custom-local:alloto-model-000")
        );

        let output = parsed(&text(&models.bytes));
        assert_eq!(output["models"].as_array().unwrap().len(), 182);
        assert_eq!(output["availableModels"].as_array().unwrap().len(), 182);
        assert_eq!(output["models"][181]["id"], "alloto-model-180");
        let after = restored(&models.bytes, Some(before.as_bytes()), models).unwrap();
        assert_eq!(parsed(&after), parsed(before));
        assert_eq!(
            restore_codebuddy(&settings.bytes, None, &settings.managed).unwrap(),
            None
        );
    }

    #[test]
    fn workbuddy_large_catalog_stays_within_store_limits_and_undoes() {
        let (_temp, context) = context_for("workbuddy");
        let path = context.home.join(".workbuddy/models.json");
        let before = "{\n  \"models\": [{\"id\": \"user-model\"}],\n  \"availableModels\": [\"user-model\"]\n}\n";
        write_file(&path, before.as_bytes());
        let catalog = large_models(130);
        let plan = plan_for_models(&context, &catalog).unwrap();
        assert_eq!(plan.writes.len(), 1);
        let write = &plan.writes[0];
        assert_store_managed(&write.managed);
        let output = parsed(&text(&write.bytes));
        assert_eq!(output["models"].as_array().unwrap().len(), 131);
        assert_eq!(output["availableModels"].as_array().unwrap().len(), 131);
        let after = restored_wb(&write.bytes, Some(before.as_bytes()), write).unwrap();
        assert_eq!(parsed(&after), parsed(before));
    }

    #[test]
    fn codebuddy_undo_keeps_a_later_user_model_sharing_the_alloto_url() {
        let (_temp, context) = context_for("codebuddy");
        let dir = context.home.join(".codebuddy");
        let before = "{\n  \"models\": [{\"id\": \"user-model\"}],\n  \"availableModels\": [\"user-model\"]\n}\n";
        write_file(&dir.join("models.json"), before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text(&write.bytes);
        let edited = add_user_clone(&applied, "user-clone");
        let after = restored(edited.as_bytes(), Some(before.as_bytes()), write).unwrap();
        let value = parsed(&after);
        let ids: Vec<&str> = value["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["user-model", "user-clone"]);
        let available: Vec<&str> = value["availableModels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(available, vec!["user-model", "user-clone"]);
        assert!(value["models"][1]["url"] == Value::String(chat_url(&Endpoint::production().v1())));
        assert!(!after.contains(KEY));
    }

    #[test]
    fn workbuddy_undo_keeps_a_later_user_model_sharing_the_alloto_url() {
        let (_temp, context) = context_for("workbuddy");
        let path = context.home.join(".workbuddy/models.json");
        let before = "{\n  \"models\": [{\"id\": \"user-model\"}],\n  \"availableModels\": [\"user-model\"]\n}\n";
        write_file(&path, before.as_bytes());
        let plan = plan_for(&context).unwrap();
        let write = &plan.writes[0];
        let applied = text(&write.bytes);
        let edited = add_user_clone(&applied, "user-clone");
        let after = restored_wb(edited.as_bytes(), Some(before.as_bytes()), write).unwrap();
        let value = parsed(&after);
        let ids: Vec<&str> = value["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["user-model", "user-clone"]);
        let available: Vec<&str> = value["availableModels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(available, vec!["user-model", "user-clone"]);
        assert!(!after.contains(KEY));

        assert!(!after.contains(KEY));
    }
}
