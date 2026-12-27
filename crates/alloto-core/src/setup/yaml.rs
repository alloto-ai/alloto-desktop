//! Strict, source-span YAML for client configuration.
//!
//! Alloto edits a few fields of files people also maintain by hand. The
//! adapter therefore never serializes a parsed document back: it parses with a
//! span-carrying YAML parser, checks that the document stays inside a small
//! block-style subset, and splices only the bytes of the fields it owns.
//! Comments, blank lines, quoting and every unrelated entry stay byte-for-byte
//! as they were.
//!
//! The subset is deliberate: a single implicit document, block mappings and
//! sequences, and plain, quoted or block scalars. Anchors, aliases, tags,
//! explicit keys and duplicate mapping keys are refused with a conflict.
//! Only the empty top-level `[]` template admits flow syntax by default.
//! Profiles allow inline model rows and input lists. Other adapters can
//! also read flow values when they do not edit their children by line.

use std::collections::{HashMap, HashSet};

use saphyr_parser::{Event, Parser, ScalarStyle};

use super::types::{ErrorCode, Issue};

/// A half-open byte range in the BOM-free document body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub start: usize,
    pub end: usize,
}

/// A parsed scalar, with its decoded value and exact source token span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scalar {
    pub value: String,
    /// True for a plain (unquoted) scalar. `plain` plus an empty value is the
    /// YAML null an omitted mapping value parses to.
    pub plain: bool,
    pub span: Span,
}

impl Scalar {
    /// Whether this scalar is an omitted/`null` value rather than a string.
    pub fn is_null(&self) -> bool {
        self.plain
            && (self.value.is_empty()
                || self.value == "~"
                || self.value.eq_ignore_ascii_case("null"))
    }
}

/// One mapping entry. `line_start..line_end` is the full line range the entry
/// occupies, including every line of a block value and the trailing newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub key: String,
    pub key_span: Span,
    pub value: Node,
    pub line_start: usize,
    pub line_end: usize,
}

/// One mapping in source order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mapping {
    pub entries: Vec<Entry>,
    /// Source offset of the first key or opening brace.
    pub start: usize,
    end: usize,
    /// Byte column of the first key from its line start.
    pub indent: usize,
}

impl Mapping {
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.key == key)
    }
}

/// One sequence item and its source lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    pub node: Node,
    pub line_start: usize,
    pub line_end: usize,
}

/// One sequence, including the closing bracket for flow lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sequence {
    pub items: Vec<Item>,
    pub start: usize,
    end: usize,
    /// Exact `[`..`]` span when the whole document is the empty flow template.
    pub flow_empty: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Scalar(Scalar),
    Mapping(Mapping),
    Sequence(Sequence),
}

impl Node {
    pub fn as_scalar(&self) -> Option<&Scalar> {
        match self {
            Self::Scalar(scalar) => Some(scalar),
            _ => None,
        }
    }

    pub fn as_mapping(&self) -> Option<&Mapping> {
        match self {
            Self::Mapping(mapping) => Some(mapping),
            _ => None,
        }
    }

    pub fn as_sequence(&self) -> Option<&Sequence> {
        match self {
            Self::Sequence(sequence) => Some(sequence),
            _ => None,
        }
    }

    pub fn start(&self) -> usize {
        match self {
            Self::Scalar(scalar) => scalar.span.start,
            Self::Mapping(mapping) => mapping.start,
            Self::Sequence(sequence) => sequence.start,
        }
    }

    pub fn end(&self) -> usize {
        match self {
            Self::Scalar(scalar) => scalar.span.end,
            Self::Mapping(mapping) => mapping.end,
            Self::Sequence(sequence) => sequence.end,
        }
    }

    /// Resolve a path of mapping keys.
    pub fn lookup(&self, path: &[&str]) -> Option<&Node> {
        let (first, rest) = path.split_first()?;
        let mapping = self.as_mapping()?;
        let entry = mapping.get(first)?;
        if rest.is_empty() {
            Some(&entry.value)
        } else {
            entry.value.lookup(rest)
        }
    }
}

/// A parsed single-document YAML body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Document {
    pub root: Node,
    pub newline: &'static str,
}

fn invalid(message: &str, line: Option<usize>) -> Issue {
    let mut issue = Issue::new(ErrorCode::InvalidConfig, message);
    if let Some(line) = line {
        issue = issue.at_line(line);
    }
    issue
}

fn unsupported(message: &str, line: Option<usize>) -> Issue {
    let mut issue = Issue::new(ErrorCode::Conflict, message);
    if let Some(line) = line {
        issue = issue.at_line(line);
    }
    issue
}

const INVALID_YAML: &str = "The existing YAML file is not valid YAML.";

#[derive(Debug, Clone)]
enum OwnedEvent {
    StreamStart,
    StreamEnd,
    DocumentStart(bool),
    DocumentEnd,
    Scalar { value: String, plain: bool },
    SequenceStart,
    SequenceEnd,
    MappingStart,
    MappingEnd,
}

#[derive(Debug, Clone)]
struct Token {
    event: OwnedEvent,
    start: usize,
    end: usize,
    line: usize,
}

fn char_to_byte(text: &str) -> Vec<usize> {
    let mut map: Vec<usize> = text.char_indices().map(|(index, _)| index).collect();
    map.push(text.len());
    map
}

fn collect_tokens(text: &str) -> Result<Vec<Token>, Issue> {
    let to_byte = char_to_byte(text);
    let mut tokens = Vec::new();
    for item in Parser::new_from_str(text) {
        let (event, span) = item.map_err(|error| {
            let info = error.info().to_ascii_lowercase();
            let message = if info.contains("alias") || info.contains("anchor") {
                "YAML anchors and aliases are not supported; nothing was changed."
            } else {
                INVALID_YAML
            };
            let code = if info.contains("alias") || info.contains("anchor") {
                ErrorCode::Conflict
            } else {
                ErrorCode::InvalidConfig
            };
            Issue::new(code, message).at_line(error.marker().line())
        })?;
        let start = to_byte
            .get(span.start.index())
            .copied()
            .ok_or_else(|| invalid(INVALID_YAML, Some(span.start.line())))?;
        let end = to_byte
            .get(span.end.index())
            .copied()
            .ok_or_else(|| invalid(INVALID_YAML, Some(span.end.line())))?;
        let line = span.start.line();
        let owned = match event {
            Event::StreamStart => OwnedEvent::StreamStart,
            Event::StreamEnd => OwnedEvent::StreamEnd,
            Event::DocumentStart(explicit) => OwnedEvent::DocumentStart(explicit),
            Event::DocumentEnd => OwnedEvent::DocumentEnd,
            Event::Alias(_) => {
                return Err(unsupported(
                    "YAML anchors and aliases are not supported; nothing was changed.",
                    Some(line),
                ));
            }
            Event::Scalar(value, style, anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(unsupported(
                        "YAML anchors, aliases and tags are not supported; nothing was changed.",
                        Some(line),
                    ));
                }
                OwnedEvent::Scalar {
                    value: value.into_owned(),
                    plain: style == ScalarStyle::Plain,
                }
            }
            Event::SequenceStart(anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(unsupported(
                        "YAML anchors, aliases and tags are not supported; nothing was changed.",
                        Some(line),
                    ));
                }
                OwnedEvent::SequenceStart
            }
            Event::SequenceEnd => OwnedEvent::SequenceEnd,
            Event::MappingStart(anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(unsupported(
                        "YAML anchors, aliases and tags are not supported; nothing was changed.",
                        Some(line),
                    ));
                }
                OwnedEvent::MappingStart
            }
            Event::MappingEnd => OwnedEvent::MappingEnd,
            Event::Nothing => continue,
        };
        tokens.push(Token {
            event: owned,
            start,
            end,
            line,
        });
    }
    Ok(tokens)
}

/// Parse a single implicit YAML document inside the supported block subset.
pub(crate) fn parse(text: &str) -> Result<Document, Issue> {
    parse_with_layout(text, Layout::Root)
}

/// Only the model list is replaced as a unit. Never expose inline containers
/// to code which splices individual entries by their physical line boundaries.
pub(crate) fn parse_dsh_profile(text: &str) -> Result<Document, Issue> {
    parse_with_layout(text, Layout::Profile)
}

/// The client adapters replace provider rows as a unit. Values outside
/// their editable containers may use flow syntax without moving any bytes.
pub(crate) fn parse_client(text: &str) -> Result<Document, Issue> {
    parse_with_layout(text, Layout::Client)
}

/// Expand only a single-line container that the caller needs to edit by
/// line. Keep the source spelling of each child, including scalar types.
/// Use the same view of the baseline for undo, retaining the original bytes.
pub(crate) fn expand_sections(text: &str, keys: &[&str]) -> Result<String, Issue> {
    if !text.contains('{') {
        return Ok(text.to_owned());
    }
    let doc = parse_with_layout(text, Layout::ReadOnly)?;
    let Some(root) = doc.root.as_mapping() else {
        return Ok(text.to_owned());
    };
    if text.as_bytes().get(root.start) == Some(&b'{') {
        return Err(unsupported("Expected a block YAML document.", None));
    }
    let mut edits = Vec::new();
    for entry in &root.entries {
        if !keys.contains(&entry.key.as_str()) {
            continue;
        }
        let Some(section) = entry.value.as_mapping() else {
            continue;
        };
        if text.as_bytes().get(section.start) != Some(&b'{') {
            continue;
        }
        let ambiguous = || unsupported("Cannot safely edit this inline YAML section.", None);
        let header = text
            .get(entry.key_span.end..section.start)
            .ok_or_else(ambiguous)?;
        let tail = text
            .get(section.end..entry.line_end)
            .ok_or_else(ambiguous)?
            .trim_end_matches(['\r', '\n']);
        if header.trim() != ":"
            || text[entry.line_start..section.end].contains(['\r', '\n'])
            || (!tail.trim().is_empty() && !tail.trim_start().starts_with('#'))
        {
            return Err(ambiguous());
        }
        let mut replacement = format!(":{tail}");
        for child in &section.entries {
            let raw = text
                .get(child.key_span.start..child.value.end())
                .ok_or_else(ambiguous)?;
            let colon = text
                .get(child.key_span.end..child.value.start())
                .ok_or_else(ambiguous)?;
            if colon.trim() != ":" || child.key == "<<" {
                return Err(ambiguous());
            }
            replacement.push_str(doc.newline);
            replacement.push_str(&spaces(root.indent + 2));
            replacement.push_str(raw);
        }
        edits.push(Edit {
            start: entry.key_span.end,
            end: section.end + tail.len(),
            text: replacement,
        });
    }
    splice(text, edits)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Client,
    ClientProviders,
    ClientProvider,
    ReadOnly,
    Root,
    Block,
    Profile,
    Row,
    Config,
    Providers,
    Provider,
    Models,
    Model,
    Input,
}

impl Layout {
    fn item(self) -> Self {
        match self {
            Self::ReadOnly => Self::ReadOnly,
            Self::Profile => Self::Row,
            Self::Models => Self::Model,
            _ => Self::Block,
        }
    }

    fn value(self, key: &str) -> Self {
        match (self, key) {
            (Self::Client, "providers") => Self::ClientProviders,
            (Self::Client, "modelRoles" | "model") => Self::Block,
            (Self::ClientProviders, "alloto") => Self::ClientProvider,
            (Self::ClientProvider, "models") => Self::Models,
            (Self::ReadOnly | Self::Client | Self::ClientProviders, _) => Self::ReadOnly,
            (Self::Row, "config") => Self::Config,
            (Self::Config, "providers") => Self::Providers,
            (Self::Providers, _) => Self::Provider,
            (Self::Provider, "models") => Self::Models,
            (Self::Model, "input") => Self::Input,
            _ => Self::Block,
        }
    }
}

fn parse_with_layout(text: &str, layout: Layout) -> Result<Document, Issue> {
    let tokens = collect_tokens(text)?;
    let mut index = 0usize;
    let Some(first) = tokens.get(index) else {
        return Err(invalid(INVALID_YAML, None));
    };
    if !matches!(first.event, OwnedEvent::StreamStart) {
        return Err(invalid(INVALID_YAML, Some(first.line)));
    }
    index += 1;
    let Some(document) = tokens.get(index) else {
        return Err(invalid(INVALID_YAML, None));
    };
    match document.event {
        OwnedEvent::DocumentStart(false) => {}
        OwnedEvent::DocumentStart(true) => {
            return Err(unsupported(
                "Explicit YAML document markers are not supported; nothing was changed.",
                Some(document.line),
            ));
        }
        _ => return Err(invalid(INVALID_YAML, Some(document.line))),
    }
    index += 1;
    let body_start = index;
    // Find the document end. A second document start is a multi-document
    // stream, which Alloto never edits.
    let mut body_end = None;
    let mut cursor = body_start;
    while cursor < tokens.len() {
        match tokens[cursor].event {
            OwnedEvent::DocumentEnd => {
                body_end = Some(cursor);
                break;
            }
            OwnedEvent::DocumentStart(_) => {
                return Err(invalid(
                    "The YAML file contains more than one document.",
                    Some(tokens[cursor].line),
                ));
            }
            _ => cursor += 1,
        }
    }
    let Some(body_end) = body_end else {
        return Err(invalid(INVALID_YAML, None));
    };
    if body_end == body_start {
        return Err(invalid(
            "The existing YAML file is empty and not a configuration document.",
            None,
        ));
    }
    let end_token = &tokens[body_end];
    if end_token.start != end_token.end
        && text
            .get(end_token.start..end_token.end)
            .is_some_and(|raw| raw.trim() == "...")
    {
        return Err(unsupported(
            "Explicit YAML document markers are not supported; nothing was changed.",
            Some(end_token.line),
        ));
    }
    // Anything after the first document's end marker other than the stream end
    // (for example another document) is refused.
    for token in &tokens[body_end + 1..] {
        match token.event {
            OwnedEvent::StreamEnd => {}
            OwnedEvent::DocumentStart(_) => {
                return Err(invalid(
                    "The YAML file contains more than one document.",
                    Some(token.line),
                ));
            }
            _ => {}
        }
    }
    let mut builder = Builder {
        text,
        tokens: &tokens[body_start..body_end],
        position: 0,
    };
    let root = builder.build_node(layout)?;
    if builder.position != builder.tokens.len() {
        return Err(invalid(
            "The YAML file contains more than one top-level value.",
            Some(builder.tokens[builder.position].line),
        ));
    }
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    Ok(Document { root, newline })
}

struct Builder<'a> {
    text: &'a str,
    tokens: &'a [Token],
    position: usize,
}

impl Builder<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }

    // Saphyr's closing token can include whitespace and a trailing comment.
    // For a mapping with a trailing comma it can point at the comma instead.
    // Only accept a source range we can prove ends at the closing delimiter.
    fn flow_end(&self, token: &Token, delimiter: char) -> Result<usize, Issue> {
        let mut tail = &self.text[token.start..];
        if tail.starts_with(',') {
            tail = self.text[token.end..].trim_start();
        }
        if !tail.starts_with(delimiter) {
            return Err(unsupported(
                "Ambiguous YAML flow collection.",
                Some(token.line),
            ));
        }
        Ok(self.text.len() - tail.len() + 1)
    }

    fn build_node(&mut self, layout: Layout) -> Result<Node, Issue> {
        let Some(token) = self.peek().cloned() else {
            return Err(invalid(INVALID_YAML, None));
        };
        match token.event {
            OwnedEvent::Scalar { value, plain } => {
                self.position += 1;
                Ok(Node::Scalar(Scalar {
                    value,
                    plain,
                    span: Span {
                        start: token.start,
                        end: token.end,
                    },
                }))
            }
            OwnedEvent::SequenceStart => self.build_sequence(layout, token),
            OwnedEvent::MappingStart => self.build_mapping(layout, token),
            _ => Err(invalid(INVALID_YAML, Some(token.line))),
        }
    }

    fn build_sequence(&mut self, layout: Layout, start: Token) -> Result<Node, Issue> {
        let flow = self.text.as_bytes().get(start.start) == Some(&b'[');
        self.position += 1;
        if flow && !matches!(layout, Layout::Input | Layout::ReadOnly) {
            let Some(next) = self.peek().cloned() else {
                return Err(invalid(INVALID_YAML, Some(start.line)));
            };
            if !matches!(next.event, OwnedEvent::SequenceEnd)
                || !matches!(layout, Layout::Root | Layout::Profile)
            {
                return Err(unsupported(
                    "YAML flow collections are not supported; nothing was changed.",
                    Some(start.line),
                ));
            }
            self.position += 1;
            return Ok(Node::Sequence(Sequence {
                items: Vec::new(),
                start: start.start,
                end: next.end,
                flow_empty: Some(Span {
                    start: start.start,
                    end: next.end,
                }),
            }));
        }
        let mut nodes = Vec::new();
        let close = loop {
            let Some(next) = self.peek() else {
                return Err(invalid(INVALID_YAML, Some(start.line)));
            };
            if matches!(next.event, OwnedEvent::SequenceEnd) {
                let end = if flow {
                    self.flow_end(next, ']')?
                } else {
                    next.end
                };
                self.position += 1;
                break end;
            }
            if flow && layout == Layout::Input && !matches!(next.event, OwnedEvent::Scalar { .. }) {
                return Err(unsupported(
                    "Expected a list of model input types.",
                    Some(next.line),
                ));
            }
            nodes.push(self.build_node(layout.item())?);
        };
        let end = if flow {
            close
        } else {
            nodes
                .last()
                .ok_or_else(|| invalid(INVALID_YAML, Some(start.line)))?
                .end()
        };
        let mut items = Vec::with_capacity(nodes.len());
        let mut floor = line_start(self.text, start.start);
        let mut sequence_start = flow.then_some(start.start);
        for node in nodes {
            let offset = if flow {
                node.start()
            } else {
                find_dash(self.text, node.start(), floor).ok_or_else(|| {
                    invalid(
                        "The YAML sequence layout is ambiguous; nothing was changed.",
                        None,
                    )
                })?
            };
            sequence_start.get_or_insert(offset);
            let content_end = node.end();
            let line_end = content_line_end(self.text, content_end);
            items.push(Item {
                node,
                line_start: line_start(self.text, offset),
                line_end,
            });
            floor = line_end;
        }
        Ok(Node::Sequence(Sequence {
            end,
            items,
            start: sequence_start.unwrap_or(start.start),
            flow_empty: None,
        }))
    }

    fn build_mapping(&mut self, layout: Layout, start: Token) -> Result<Node, Issue> {
        let flow = self.text.as_bytes().get(start.start) == Some(&b'{');
        if flow && !matches!(layout, Layout::Model | Layout::ReadOnly) {
            return Err(unsupported(
                "YAML flow collections are not supported; nothing was changed.",
                Some(start.line),
            ));
        }
        self.position += 1;
        let mut entries = Vec::new();
        let mut keys = HashSet::new();
        let mut indent = None;
        let close = loop {
            let Some(next) = self.peek() else {
                return Err(invalid(INVALID_YAML, Some(start.line)));
            };
            if matches!(next.event, OwnedEvent::MappingEnd) {
                let end = if flow {
                    self.flow_end(next, '}')?
                } else {
                    next.end
                };
                self.position += 1;
                break end;
            }
            let key_token = next.clone();
            let OwnedEvent::Scalar { value: key, plain } = key_token.event else {
                return Err(unsupported(
                    "Complex YAML mapping keys are not supported; nothing was changed.",
                    Some(key_token.line),
                ));
            };
            if !plain && key.is_empty() {
                // A quoted empty key is still representable, but never one we
                // manage; keep it as an ordinary key below.
            }
            let key_span = Span {
                start: key_token.start,
                end: key_token.end,
            };
            let key_line_start = line_start(self.text, key_span.start);
            let prefix = self
                .text
                .get(key_line_start..key_span.start)
                .unwrap_or_default();
            if (flow && prefix.trim_end().ends_with('?'))
                || prefix
                    .trim_start()
                    .trim_start_matches('-')
                    .trim_start()
                    .starts_with('?')
            {
                return Err(unsupported(
                    "Explicit YAML mapping keys are not supported; nothing was changed.",
                    Some(key_token.line),
                ));
            }
            self.position += 1;
            if !keys.insert(key.clone()) {
                return Err(unsupported(
                    "The YAML mapping has a duplicate key; nothing was changed.",
                    Some(key_token.line),
                ));
            }
            let value = self.build_node(layout.value(&key))?;
            let content_end = value.end();
            entries.push(Entry {
                key,
                key_span,
                value,
                line_start: key_line_start,
                line_end: content_line_end(self.text, content_end),
            });
            if indent.is_none() {
                indent = Some(key_span.start - key_line_start);
            }
        };
        if flow
            && layout == Layout::Model
            && !entries.iter().any(|e| {
                e.key == "id"
                    && e.value
                        .as_scalar()
                        .is_some_and(|id| !id.is_null() && !id.value.is_empty())
            })
        {
            return Err(unsupported(
                "An inline model needs an unambiguous id.",
                Some(start.line),
            ));
        }
        Ok(Node::Mapping(Mapping {
            start: if flow {
                start.start
            } else {
                entries
                    .first()
                    .ok_or_else(|| invalid(INVALID_YAML, Some(start.line)))?
                    .key_span
                    .start
            },
            end: if flow {
                close
            } else {
                entries
                    .last()
                    .ok_or_else(|| invalid(INVALID_YAML, Some(start.line)))?
                    .value
                    .end()
            },
            indent: indent.unwrap_or(0),
            entries,
        }))
    }
}

pub(crate) type ModelRows<'a> = HashMap<&'a str, &'a Mapping>;

/// Index one provider's models by exact id. Validate input types before
/// using them in generated rows. No credential or routing fields are copied.
pub(crate) fn model_rows(previous: &Node) -> Result<ModelRows<'_>, Issue> {
    let mut rows = HashMap::new();
    let Some(list) = previous.as_sequence() else {
        return Ok(rows);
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
        if rows.insert(id.value.as_str(), model).is_some() {
            return Err(unsupported(
                "The profile contains duplicate model ids; nothing was changed.",
                None,
            ));
        }
        if let Some(input) = input
            && !input.as_sequence().is_some_and(|seq| {
                seq.items
                    .iter()
                    .all(|item| item.node.as_scalar().is_some_and(|s| !s.is_null()))
            })
        {
            return Err(unsupported(
                "A model input list cannot be preserved safely; nothing was changed.",
                None,
            ));
        }
    }
    Ok(rows)
}

/// Byte offset of the start of the line containing `offset`.
pub(crate) fn line_start(text: &str, offset: usize) -> usize {
    text.as_bytes()[..offset.min(text.len())]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |newline| newline + 1)
}

/// End of the line containing the last byte of a node or entry. A range that
/// already ends just after a newline (a block scalar) stays where it is.
pub(crate) fn content_line_end(text: &str, offset: usize) -> usize {
    let offset = offset.min(text.len());
    if offset == 0 {
        return 0;
    }
    if text.as_bytes().get(offset - 1) == Some(&b'\n') {
        return offset;
    }
    match text.as_bytes()[offset..]
        .iter()
        .position(|byte| *byte == b'\n')
    {
        Some(index) => offset + index + 1,
        None => text.len(),
    }
}

/// Find the block `-` that introduces an item whose first content byte is
/// `content_start`, looking no earlier than `floor`.
fn find_dash(text: &str, content_start: usize, floor: usize) -> Option<usize> {
    let line = line_start(text, content_start);
    let prefix = text.get(line..content_start)?;
    if let Some(dash) = dash_offset(prefix) {
        let dash = line + dash;
        if dash >= floor {
            return Some(dash);
        }
    }
    // The indicator can sit alone (or with a comment) on an earlier line.
    let mut cursor = line;
    while cursor > floor {
        if cursor == 0 {
            break;
        }
        let previous_line_end = cursor - 1; // points at '\n'
        let previous_end = if previous_line_end > 0
            && text.as_bytes().get(previous_line_end - 1) == Some(&b'\r')
        {
            previous_line_end - 1
        } else {
            previous_line_end
        };
        let previous_start = line_start(text, previous_end);
        if previous_start < floor {
            break;
        }
        let previous = text.get(previous_start..previous_end)?;
        let trimmed = previous.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(offset) = dash_offset(previous) {
                // A line carrying only `-` (optionally with a comment) can
                // introduce this item. Content on the same line as the dash
                // belongs to that line's own item, not the one below it.
                let after = previous[offset + 1..].trim();
                if after.is_empty() || after.starts_with('#') {
                    return Some(previous_start + offset);
                }
                return None;
            }
            return None;
        }
        cursor = previous_start;
    }
    None
}

fn dash_offset(line_prefix: &str) -> Option<usize> {
    let leading = line_prefix.len() - line_prefix.trim_start_matches(' ').len();
    let rest = &line_prefix[leading..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first != '-' {
        return None;
    }
    match chars.next() {
        None => Some(leading),
        // The `-` indicator needs blank space before the item's first token.
        Some((_, ch)) if ch == ' ' || ch == '\t' => Some(leading),
        Some(_) => None,
    }
}

/// Format a string as a YAML scalar, quoting unless it is provably a plain
/// string under the YAML 1.2 core schema.
pub(crate) fn scalar_text(value: &str) -> String {
    if plain_safe(value) {
        value.to_owned()
    } else {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                ch if (ch as u32) < 0x20 || ch == '\u{7f}' => {
                    use std::fmt::Write;
                    let _ = write!(out, "\\u{:04x}", ch as u32);
                }
                ch => out.push(ch),
            }
        }
        out.push('"');
        out
    }
}

fn plain_safe(value: &str) -> bool {
    if value.is_empty() || value.trim() != value {
        return false;
    }
    if value
        .chars()
        .any(|ch| !(ch == ' ' || ('!'..='~').contains(&ch)))
    {
        return false;
    }
    let first = value.chars().next().unwrap_or(' ');
    if matches!(
        first,
        '-' | '?'
            | ':'
            | ','
            | '['
            | ']'
            | '{'
            | '}'
            | '#'
            | '&'
            | '*'
            | '!'
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
            | '@'
            | '`'
    ) {
        return false;
    }
    if value.contains(": ") || value.contains(" #") || value.ends_with(':') {
        return false;
    }
    if value.chars().any(|ch| {
        matches!(
            ch,
            '[' | ']'
                | '{'
                | '}'
                | ','
                | '#'
                | '&'
                | '*'
                | '!'
                | '|'
                | '>'
                | '\''
                | '"'
                | '%'
                | '@'
                | '`'
        )
    }) {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "null"
            | "~"
            | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | ".inf"
            | "-.inf"
            | "+.inf"
            | ".nan"
    ) {
        return false;
    }
    if numeric_like(value) {
        return false;
    }
    true
}

fn numeric_like(value: &str) -> bool {
    let raw = value.strip_prefix(['-', '+']).unwrap_or(value);
    if raw.is_empty() {
        return false;
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return !hex.is_empty() && hex.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '_');
    }
    if let Some(oct) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
        return !oct.is_empty() && oct.chars().all(|ch| matches!(ch, '0'..='7' | '_'));
    }
    // Dates and times are strings in YAML 1.2's core schema, but quoting them
    // keeps the file readable by every YAML version a client may bundle.
    if raw
        .chars()
        .all(|ch| ch.is_ascii_digit() || matches!(ch, '-' | ':' | '.' | '+'))
    {
        return true;
    }
    let mut digits = false;
    let mut dots = 0usize;
    let mut exponent = false;
    for (index, ch) in raw.chars().enumerate() {
        match ch {
            '0'..='9' => digits = true,
            '_' => {}
            '.' if !exponent && dots == 0 => dots += 1,
            'e' | 'E' if digits && !exponent => {
                exponent = true;
                let rest = &raw[index + 1..];
                if rest.is_empty() {
                    return false;
                }
            }
            '+' | '-'
                if exponent && index > 0 && matches!(raw.as_bytes()[index - 1], b'e' | b'E') => {}
            _ => return false,
        }
    }
    digits
}

/// Render a scalar entry line (`key: value` plus newline).
pub(crate) fn emit_scalar_entry(indent: usize, key: &str, value: &str, newline: &str) -> String {
    format!(
        "{}{}: {}{}",
        spaces(indent),
        key,
        scalar_text(value),
        newline
    )
}

/// Render a mapping entry whose value is an already-parsed node, in block
/// style. Used when a later field-level undo restores a value that existed
/// before Alloto.
pub(crate) fn emit_entry(indent: usize, key: &str, node: &Node, newline: &str) -> String {
    match node {
        Node::Scalar(scalar) => {
            if scalar.is_null() {
                format!("{}{}: null{}", spaces(indent), key, newline)
            } else {
                emit_scalar_entry(indent, key, &scalar.value, newline)
            }
        }
        Node::Mapping(mapping) => {
            let mut out = format!("{}{}:{}", spaces(indent), key, newline);
            for entry in &mapping.entries {
                out.push_str(&emit_entry(indent + 2, &entry.key, &entry.value, newline));
            }
            out
        }
        Node::Sequence(sequence) => {
            let mut out = format!("{}{}:{}", spaces(indent), key, newline);
            if sequence.flow_empty.is_some() || sequence.items.is_empty() {
                // An empty baseline list is written in the block form Alloto
                // can keep editing.
                out = format!("{}{}: []{}", spaces(indent), key, newline);
                return out;
            }
            for item in &sequence.items {
                out.push_str(&emit_item(indent + 2, &item.node, newline));
            }
            out
        }
    }
}

fn emit_item(indent: usize, node: &Node, newline: &str) -> String {
    match node {
        Node::Scalar(scalar) => {
            if scalar.is_null() {
                format!("{}- null{}", spaces(indent), newline)
            } else {
                format!(
                    "{}- {}{}",
                    spaces(indent),
                    scalar_text(&scalar.value),
                    newline
                )
            }
        }
        Node::Mapping(mapping) => {
            let mut out = String::new();
            for (index, entry) in mapping.entries.iter().enumerate() {
                if index == 0 {
                    let rendered = emit_entry(indent + 2, &entry.key, &entry.value, newline);
                    let skip = spaces(indent + 2).len();
                    out.push_str(&spaces(indent));
                    out.push_str("- ");
                    out.push_str(&rendered[skip..]);
                } else {
                    out.push_str(&emit_entry(indent + 2, &entry.key, &entry.value, newline));
                }
            }
            out
        }
        Node::Sequence(sequence) => {
            let mut out = format!("{}-{}", spaces(indent), newline);
            for item in &sequence.items {
                out.push_str(&emit_item(indent + 2, &item.node, newline));
            }
            out
        }
    }
}

pub(crate) fn spaces(count: usize) -> String {
    " ".repeat(count)
}

/// A single text replacement. Ranges are byte offsets into the original text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Edit {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

/// Apply non-overlapping edits to the original text.
pub(crate) fn splice(text: &str, mut edits: Vec<Edit>) -> Result<String, Issue> {
    edits.sort_by_key(|edit| (edit.start, edit.end));
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for edit in edits {
        if edit.start < cursor || edit.start > edit.end || edit.end > text.len() {
            return Err(Issue::new(
                ErrorCode::InvalidConfig,
                "The YAML edit ranges overlap.",
            ));
        }
        out.push_str(&text[cursor..edit.start]);
        out.push_str(&edit.text);
        cursor = edit.end;
    }
    out.push_str(&text[cursor..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: &str = "dsh-adapter";

    fn sample() -> String {
        format!(
            "# header\n- id: {ENTRY}\n  config:\n    providers:\n      other:\n        baseURL: https://other.example/v1 # keep\n      alloto:\n        displayName: Old\n        models:\n          - id: m1\n            name: M1\n# between\n- id: agent-default-model\n  config:\n    provider: other\n    model: other-model\n"
        )
    }

    #[test]
    fn parses_block_mappings_and_sequences_with_exact_scalar_spans() {
        let text = sample();
        let document = parse(&text).unwrap();
        let sequence = document.root.as_sequence().unwrap();
        assert_eq!(sequence.items.len(), 2);
        let first = sequence.items[0].node.as_mapping().unwrap();
        assert_eq!(
            first.get("id").unwrap().value.as_scalar().unwrap().value,
            ENTRY
        );
        let config = first.get("config").unwrap().value.as_mapping().unwrap();
        let providers = config.get("providers").unwrap().value.as_mapping().unwrap();
        assert_eq!(providers.entries.len(), 2);
        let alloto = providers.get("alloto").unwrap().value.as_mapping().unwrap();
        let display = alloto.get("displayName").unwrap();
        assert_eq!(
            &text[display.value.as_scalar().unwrap().span.start
                ..display.value.as_scalar().unwrap().span.end],
            "Old"
        );
        let models = alloto.get("models").unwrap().value.as_sequence().unwrap();
        assert_eq!(models.items.len(), 1);
        let second = sequence.items[1].node.as_mapping().unwrap();
        assert_eq!(
            second.start,
            text.find("- id: agent-default-model").unwrap() + 2
        );
        assert_eq!(sequence.items[0].line_start, text.find("- id:").unwrap());
    }

    #[test]
    fn accepts_the_top_level_empty_template_and_preserves_comments_as_text() {
        let text = "# comments only\n[]\n";
        let document = parse(text).unwrap();
        let sequence = document.root.as_sequence().unwrap();
        assert!(sequence.items.is_empty());
        let span = sequence.flow_empty.unwrap();
        assert_eq!(&text[span.start..span.end], "[]");
    }

    #[test]
    fn only_harness_model_items_and_inputs_admit_inline_collections() {
        let profile = "# 中文\n- id: llm-pi-ai\n  config:\n    providers:\n      custom:\n        models:\n          - { id: '模型',\n              input: [ text,\n                image ]\n            } # keep\n        sibling: unchanged\n";
        assert_eq!(parse(profile).unwrap_err().code, ErrorCode::Conflict);
        let document = parse_dsh_profile(profile).unwrap();
        let row = &document.root.as_sequence().unwrap().items[0].node;
        let models = row
            .lookup(&["config", "providers", "custom", "models"])
            .unwrap();
        let model = &models.as_sequence().unwrap().items[0].node;
        let input = model.lookup(&["input"]).unwrap();
        assert_eq!(
            &profile[input.start()..input.end()],
            "[ text,\n                image ]"
        );
        assert!(profile[model.start()..model.end()].ends_with("\n            }"));
        let provider = row.lookup(&["config", "providers", "custom"]).unwrap();
        let entry = provider.as_mapping().unwrap().get("models").unwrap();
        assert!(profile[entry.line_end..].starts_with("        sibling: unchanged"));
        let trailing = profile.replace("image ]", "image, ],");
        parse_dsh_profile(&trailing).unwrap();
        for unsupported in [
            profile.replace("models:", "options:"),
            profile.replace("providers:", "settings:"),
            profile.replace("input:", "headers:"),
            profile.replace("{ id:", "{ ? id :"),
            "- id: llm-pi-ai\n  config: { providers: {} }\n".to_owned(),
        ] {
            assert_eq!(
                parse_dsh_profile(&unsupported).unwrap_err().code,
                ErrorCode::Conflict,
                "{unsupported}"
            );
        }
    }

    #[test]
    fn refuses_flow_anchors_aliases_tags_multi_document_and_duplicates() {
        for (text, expected) in [
            ("- id: x\n  config: {}\n", ErrorCode::Conflict),
            ("- id: x\n  models: []\n", ErrorCode::Conflict),
            (
                "- id: x\n  config: &a\n    providers: 1\n",
                ErrorCode::Conflict,
            ),
            ("- id: x\n  config: *a\n", ErrorCode::Conflict),
            ("- !!js id: x\n", ErrorCode::Conflict),
            ("- id: x\n---\n- id: y\n", ErrorCode::InvalidConfig),
            ("- id: x\n  id: y\n", ErrorCode::Conflict),
            ("{\"a\": 1}\n", ErrorCode::Conflict),
            ("# only comments\n", ErrorCode::InvalidConfig),
            ("", ErrorCode::InvalidConfig),
            ("---\n- id: x\n", ErrorCode::Conflict),
            ("- id: x\n...\n", ErrorCode::Conflict),
            ("key: [1, 2]\n", ErrorCode::Conflict),
        ] {
            let error = parse(text).unwrap_err();
            assert_eq!(error.code, expected, "{text:?}: {error:?}");
            assert!(!error.message.contains("id: x"), "echoed the body");
        }
    }

    #[test]
    fn scalar_formatting_quotes_values_that_would_change_meaning() {
        assert_eq!(scalar_text("alloto"), "alloto");
        assert_eq!(
            scalar_text("https://api.alloto.ai/v1"),
            "https://api.alloto.ai/v1"
        );
        assert_eq!(scalar_text("deepseek-v4.1-flash"), "deepseek-v4.1-flash");
        for value in [
            "",
            " lead",
            "trail ",
            "true",
            "null",
            "123",
            "1.5",
            "2026-12-25",
            "a: b",
            "a #b",
            "line\nbreak",
            "quote\"here",
            "-dash",
            "yes",
            "0x10",
            "m1:",
        ] {
            let rendered = scalar_text(value);
            assert!(rendered.starts_with('"'), "{value:?} -> {rendered}");
            let wrapped = format!("v: {rendered}\n");
            let parsed = parse(&wrapped).unwrap();
            assert_eq!(
                parsed
                    .root
                    .as_mapping()
                    .unwrap()
                    .get("v")
                    .unwrap()
                    .value
                    .as_scalar()
                    .unwrap()
                    .value,
                value
            );
        }
        for value in [
            "alloto",
            "https://api.alloto.ai/v1",
            "m1",
            "DeepSeek V4.1 Flash",
        ] {
            let parsed = parse(&format!("v: {}\n", scalar_text(value))).unwrap();
            assert_eq!(
                parsed
                    .root
                    .as_mapping()
                    .unwrap()
                    .get("v")
                    .unwrap()
                    .value
                    .as_scalar()
                    .unwrap()
                    .value,
                value
            );
        }
    }

    #[test]
    fn emitted_entries_parse_back_to_the_same_values() {
        let node = Node::Mapping(Mapping {
            start: 0,
            end: 0,
            indent: 0,
            entries: vec![
                Entry {
                    key: "displayName".to_owned(),
                    key_span: Span { start: 0, end: 0 },
                    value: Node::Scalar(Scalar {
                        value: "DeepSeek V4.1 Flash".to_owned(),
                        plain: true,
                        span: Span { start: 0, end: 0 },
                    }),
                    line_start: 0,
                    line_end: 0,
                },
                Entry {
                    key: "models".to_owned(),
                    key_span: Span { start: 0, end: 0 },
                    value: Node::Sequence(Sequence {
                        items: vec![Item {
                            node: Node::Mapping(Mapping {
                                start: 0,
                                end: 0,
                                indent: 0,
                                entries: vec![
                                    Entry {
                                        key: "id".to_owned(),
                                        key_span: Span { start: 0, end: 0 },
                                        value: Node::Scalar(Scalar {
                                            value: "m1".to_owned(),
                                            plain: true,
                                            span: Span { start: 0, end: 0 },
                                        }),
                                        line_start: 0,
                                        line_end: 0,
                                    },
                                    Entry {
                                        key: "name".to_owned(),
                                        key_span: Span { start: 0, end: 0 },
                                        value: Node::Scalar(Scalar {
                                            value: "Model One".to_owned(),
                                            plain: true,
                                            span: Span { start: 0, end: 0 },
                                        }),
                                        line_start: 0,
                                        line_end: 0,
                                    },
                                ],
                            }),
                            line_start: 0,
                            line_end: 0,
                        }],
                        start: 0,
                        end: 0,
                        flow_empty: None,
                    }),
                    line_start: 0,
                    line_end: 0,
                },
            ],
        });
        let rendered = emit_entry(0, "alloto", &node, "\n");
        assert_eq!(
            rendered,
            "alloto:\n  displayName: DeepSeek V4.1 Flash\n  models:\n    - id: m1\n      name: Model One\n"
        );
        let parsed = parse(&rendered).unwrap();
        let mapping = parsed.root.as_mapping().unwrap();
        let alloto = mapping.get("alloto").unwrap().value.as_mapping().unwrap();
        assert_eq!(alloto.entries.len(), 2);
    }
}
