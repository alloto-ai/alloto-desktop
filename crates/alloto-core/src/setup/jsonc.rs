//! A small lossless JSONC/JSON5-subset editor.
//!
//! Alloto only needs to change a handful of members while leaving everything
//! else — comments, key order, indentation, BOM and CRLF — intact. This parser
//! therefore keeps byte spans for every value and object member, and edits the
//! original source instead of re-serializing the whole document.
//!
//! Supported syntax: objects, arrays, strings (single or double quoted),
//! numbers, `true`/`false`/`null`, `//` and `/* */` comments, trailing commas,
//! and unquoted JSON5-style identifier keys. That is enough for OpenCode,
//! Kilo, OpenClaw, Claude Code, Claude Desktop and Zed settings. JSON files
//! are a strict subset.

use serde_json::Value;

#[derive(Debug, Clone)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub enum Kind {
    Null,
    #[allow(dead_code)]
    Bool(bool),
    Number,
    String(String),
    Array(Vec<Node>),
    Object(Vec<Member>),
}

#[derive(Debug, Clone)]
pub struct Member {
    pub key: String,
    pub start: usize,
    pub end: usize,
    pub value: Node,
    /// Position of the comma that follows this member, if one exists.
    pub comma: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct Doc {
    source: String,
    root: Node,
    newline: &'static str,
}

impl Doc {
    pub fn parse(source: &str) -> Result<Self, ParseError> {
        let mut parser = Parser::new(source);
        if source.starts_with('\u{feff}') {
            parser.pos = 3;
        }
        parser.skip_trivia()?;
        let root = parser.value()?;
        parser.skip_trivia()?;
        if parser.pos != source.len() {
            return Err(parser.error("unexpected trailing characters"));
        }
        let newline = if source.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        Ok(Self {
            source: source.to_owned(),
            root,
            newline,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn newline(&self) -> &'static str {
        self.newline
    }

    fn with_newline(&self, text: String) -> String {
        if self.newline == "\n" {
            text
        } else {
            text.replace('\n', self.newline)
        }
    }

    pub fn get(&self, path: &[&str]) -> Option<&Node> {
        let mut node = &self.root;
        for key in path {
            let Kind::Object(members) = &node.kind else {
                return None;
            };
            node = &members.iter().find(|member| member.key == *key)?.value;
        }
        Some(node)
    }

    #[allow(dead_code)] // Used by adapters added in later batches.
    pub fn array_items(&self, path: &[&str]) -> Option<&[Node]> {
        match &self.get(path)?.kind {
            Kind::Array(items) => Some(items),
            _ => None,
        }
    }

    #[allow(dead_code)] // Used by adapters added in later batches.
    pub fn push(&mut self, path: &[&str], value: &Value) -> Result<(), ParseError> {
        self.push_rendered(path, |indent| render_value(value, indent, true))
    }

    /// Append an array item rendered by the caller.
    ///
    /// A client with its own encoder key order cannot use [`Self::push`]:
    /// `serde_json::Map` is a `BTreeMap` in some builds and an insertion-ordered
    /// `IndexMap` in others, while the official encoder has one fixed order.
    /// The caller receives the item indentation to render against.
    pub fn push_rendered(
        &mut self,
        path: &[&str],
        render: impl FnOnce(String) -> String,
    ) -> Result<(), ParseError> {
        let node = self.get(path).ok_or_else(|| ParseError {
            line: 1,
            message: "array is missing".to_owned(),
        })?;
        let Kind::Array(items) = &node.kind else {
            return Err(ParseError {
                line: 1,
                message: "path is not an array".to_owned(),
            });
        };
        let array_start = node.start;
        let array_end = node.end;
        let multiline = items
            .first()
            .is_some_and(|first| self.source[array_start + 1..first.start].contains('\n'));
        let base_indent = self.line_indent(array_start);
        let indent = if multiline {
            self.line_indent(items.first().expect("non-empty").start)
        } else {
            format!("{base_indent}  ")
        };
        let rendered = render(indent.clone());
        let close_indent = self.line_indent(array_end.saturating_sub(1));
        let last = items
            .last()
            .map(|item| (item.end, self.array_comma_after(item)));
        self.append_entry(array_end - 1, last, &indent, &close_indent, &rendered)
    }

    #[allow(dead_code)] // Used by adapters added in later batches.
    pub fn set_index(
        &mut self,
        path: &[&str],
        index: usize,
        value: &Value,
    ) -> Result<(), ParseError> {
        self.set_index_rendered(path, index, |indent| render_value(value, indent, true))
    }

    /// Replace an array item rendered by the caller, for the same reason as
    /// [`Self::push_rendered`].
    pub fn set_index_rendered(
        &mut self,
        path: &[&str],
        index: usize,
        render: impl FnOnce(String) -> String,
    ) -> Result<(), ParseError> {
        let node = self.get(path).ok_or_else(|| ParseError {
            line: 1,
            message: "array is missing".to_owned(),
        })?;
        let Kind::Array(items) = &node.kind else {
            return Err(ParseError {
                line: 1,
                message: "path is not an array".to_owned(),
            });
        };
        let item = items.get(index).ok_or_else(|| ParseError {
            line: 1,
            message: "array index is missing".to_owned(),
        })?;
        let indent = self.line_indent(item.start);
        let rendered = self.with_newline(render(indent));
        self.source.replace_range(item.start..item.end, &rendered);
        self.reparse()
    }

    #[allow(dead_code)] // Used by adapters added in later batches.
    pub fn remove_index(&mut self, path: &[&str], index: usize) -> Result<bool, ParseError> {
        let node = self.get(path).ok_or_else(|| ParseError {
            line: 1,
            message: "array is missing".to_owned(),
        })?;
        let Kind::Array(items) = &node.kind else {
            return Err(ParseError {
                line: 1,
                message: "path is not an array".to_owned(),
            });
        };
        let Some(item) = items.get(index) else {
            return Ok(false);
        };
        let comma = self.array_comma_after(item).or_else(|| {
            index
                .checked_sub(1)
                .and_then(|previous| self.array_comma_after(&items[previous]))
        });
        self.remove_entry(item.start, item.end, comma);
        self.reparse()?;
        Ok(true)
    }

    #[allow(dead_code)] // Used by adapters added in later batches.
    fn array_comma_after(&self, item: &Node) -> Option<usize> {
        let mut parser = Parser::new(&self.source);
        parser.pos = item.end;
        parser.skip_trivia().expect("already parsed trivia");
        (parser.peek() == Some(b',')).then_some(parser.pos)
    }

    fn append_entry(
        &mut self,
        close: usize,
        last: Option<(usize, Option<usize>)>,
        indent: &str,
        close_indent: &str,
        entry: &str,
    ) -> Result<(), ParseError> {
        let line_start = self.source[..close].rfind('\n').map(|i| i + 1);
        let suffix = if last.is_some_and(|(_, comma)| comma.is_some()) {
            ","
        } else {
            ""
        };
        let (position, text) = match line_start {
            Some(start) if self.source[start..close].trim().is_empty() => {
                (start, format!("{indent}{entry}{suffix}\n"))
            }
            _ => (close, format!("\n{indent}{entry}{suffix}\n{close_indent}")),
        };
        self.source.insert_str(position, &self.with_newline(text));
        if let Some((end, None)) = last {
            self.source.insert(end, ',');
        }
        self.reparse()
    }

    fn remove_entry(&mut self, start: usize, end: usize, comma: Option<usize>) {
        if let Some(comma) = comma.filter(|&comma| comma >= end) {
            self.source.remove(comma);
        }
        // Lines that held nothing else go with it instead of staying empty.
        let line = self.source[..start].rfind('\n').map_or(0, |at| at + 1);
        let next = self.source[end..].find('\n').map(|at| end + at + 1);
        let cut = match next {
            Some(next)
                if self.source[line..start].trim().is_empty()
                    && self.source[end..next].trim().is_empty() =>
            {
                line..next
            }
            _ => start..end,
        };
        self.source.replace_range(cut, "");
        if let Some(comma) = comma.filter(|&comma| comma < start) {
            self.source.remove(comma);
        }
    }

    /// Read one subtree using the same parser that validated the file.
    /// In particular, a comment or trailing comma must not hide model settings.
    pub(crate) fn value_at(&self, path: &[&str]) -> Option<Value> {
        fn read(source: &str, node: &Node) -> Option<Value> {
            Some(match &node.kind {
                Kind::Null => Value::Null,
                Kind::Bool(value) => Value::Bool(*value),
                Kind::Number => serde_json::from_str(&source[node.start..node.end]).ok()?,
                Kind::String(value) => Value::String(value.clone()),
                Kind::Array(items) => Value::Array(
                    items
                        .iter()
                        .map(|v| read(source, v))
                        .collect::<Option<_>>()?,
                ),
                Kind::Object(members) => Value::Object(
                    members
                        .iter()
                        .map(|m| Some((m.key.clone(), read(source, &m.value)?)))
                        .collect::<Option<_>>()?,
                ),
            })
        }
        read(self.source(), self.get(path)?)
    }

    pub fn get_str(&self, path: &[&str]) -> Option<&str> {
        match &self.get(path)?.kind {
            Kind::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn set(&mut self, path: &[&str], value: &Value) -> Result<(), ParseError> {
        if path.is_empty() {
            let rendered = self.with_newline(render_value(value, self.indent_at(0), true));
            self.source
                .replace_range(self.root.start..self.root.end, &rendered);
            return self.reparse();
        }

        let (object_start, object_end, member_index) = self.locate_object(path)?;
        let object = self.object_at(object_start, object_end)?;

        if let Some(index) = member_index {
            let member = &object[index];
            let indent = self.member_indent(member.start);
            let rendered = self.with_newline(render_value(value, indent, false));
            self.source
                .replace_range(member.value.start..member.value.end, &rendered);
            return self.reparse();
        }

        let multiline = object
            .first()
            .is_some_and(|first| self.source[object_start + 1..first.start].contains('\n'));
        let base_indent = self.line_indent(object_start);
        let indent = if multiline {
            self.member_indent(object.first().expect("non-empty object").start)
        } else {
            format!("{base_indent}  ")
        };
        let key = path
            .last()
            .copied()
            .expect("non-empty path has a last component");
        let rendered = render_value(value, indent.clone(), true);
        let close_indent = self.line_indent(object_end.saturating_sub(1));

        self.append_entry(
            object_end - 1,
            object.last().map(|last| (last.end, last.comma)),
            &indent,
            &close_indent,
            &format!("{}: {rendered}", key_json(key)),
        )
    }

    /// Remove an object member. Returns `true` when something was removed.
    pub fn remove(&mut self, path: &[&str]) -> Result<bool, ParseError> {
        if path.is_empty() {
            return Ok(false);
        }
        let (object_start, object_end, member_index) = self.locate_object(path)?;
        let Some(index) = member_index else {
            return Ok(false);
        };
        let object = self.object_at(object_start, object_end)?;
        let member = &object[index];
        let comma = member
            .comma
            .or_else(|| index.checked_sub(1).and_then(|i| object[i].comma));
        self.remove_entry(member.start, member.end, comma);
        self.reparse()?;
        Ok(true)
    }

    /// Replace a member with what another document has there, word for word, or
    /// remove it when that document has none.
    pub fn put_back(&mut self, path: &[&str], from: Option<&Self>) -> Result<(), ParseError> {
        let original = from.and_then(|from| Some((from, from.get(path)?)));
        match (original, self.get(path)) {
            (Some((from, original)), Some(current)) => {
                let (start, end) = (current.start, current.end);
                self.source
                    .replace_range(start..end, &from.source[original.start..original.end]);
                self.reparse()
            }
            _ => self.remove(path).map(|_| ()),
        }
    }

    /// The names in the outermost object.
    pub fn member_names(&self) -> Option<impl Iterator<Item = &str>> {
        match &self.root.kind {
            Kind::Object(members) => Some(members.iter().map(|member| member.key.as_str())),
            _ => None,
        }
    }

    fn reparse(&mut self) -> Result<(), ParseError> {
        *self = Self::parse(&self.source)?;
        Ok(())
    }

    fn locate_object(&self, path: &[&str]) -> Result<(usize, usize, Option<usize>), ParseError> {
        let parent_path = &path[..path.len() - 1];
        let key = path[path.len() - 1];
        let parent = self.get(parent_path).ok_or_else(|| ParseError {
            line: 1,
            message: "parent object is missing".to_owned(),
        })?;
        let Kind::Object(object) = &parent.kind else {
            return Err(ParseError {
                line: 1,
                message: "parent path is not an object".to_owned(),
            });
        };
        let index = object.iter().position(|member| member.key == key);
        Ok((parent.start, parent.end, index))
    }

    fn object_at(&self, start: usize, end: usize) -> Result<Vec<Member>, ParseError> {
        // The root node's member list is available directly; nested objects
        // are located by their exact span.
        match &self.root.kind {
            Kind::Object(members) if self.root.start == start && self.root.end == end => {
                Ok(members.clone())
            }
            _ => {
                // Nested object: search the tree for the exact span.
                find_object(&self.root, start, end).ok_or_else(|| ParseError {
                    line: 1,
                    message: "object not found".to_owned(),
                })
            }
        }
    }

    fn member_indent(&self, position: usize) -> String {
        self.line_indent(position)
    }

    fn line_indent(&self, position: usize) -> String {
        let line_start = self.source[..position.min(self.source.len())]
            .rfind('\n')
            .map(|pos| pos + 1)
            .unwrap_or(0);
        self.source[line_start..]
            .chars()
            .take_while(|ch| *ch == ' ' || *ch == '\t')
            .collect()
    }

    fn indent_at(&self, _position: usize) -> String {
        String::new()
    }
}

/// Whether two JSONC texts differ only in formatting whitespace outside
/// strings and comments.
///
/// Whitespace between tokens is ignored, and the file-level conventions this
/// module preserves (a leading BOM, CRLF line ends) match their plain forms.
/// Everything inside a string or a comment is significant: changing
/// `"Iosevka Term"` to `"IosevkaTerm"`, a comma inside a string, or the text of
/// a comment makes the texts differ, as does a comma between tokens. Single-
/// and double-quoted strings are followed with backslash escapes.
pub(crate) fn same_layout_ignoring_whitespace(a: &str, b: &str) -> bool {
    let a = normalize_layout(a);
    let b = normalize_layout(b);
    lexical_tokens(&a) == lexical_tokens(&b)
}

fn normalize_layout(text: &str) -> String {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.replace("\r\n", "\n")
}

/// Split JSONC source into the pieces that carry meaning for layout
/// comparison: strings and comments stay whole, whitespace between tokens is
/// dropped, and every other character is its own token.
fn lexical_tokens(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b' ' | b'\t' | b'\n' | b'\r' => index += 1,
            b'/' if matches!(bytes.get(index + 1), Some(b'/' | b'*')) => {
                let start = index;
                if bytes[index + 1] == b'/' {
                    index += 2;
                    while index < bytes.len() && bytes[index] != b'\n' {
                        index += 1;
                    }
                } else {
                    index += 2;
                    while index < bytes.len() {
                        if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                            index += 2;
                            break;
                        }
                        index += 1;
                    }
                }
                tokens.push(&text[start..index]);
            }
            quote @ (b'"' | b'\'') => {
                let start = index;
                index += 1;
                while index < bytes.len() {
                    match bytes[index] {
                        b'\\' => {
                            index += 1;
                            if index < bytes.len() {
                                let ch = text[index..].chars().next().expect("valid UTF-8");
                                index += ch.len_utf8();
                            }
                        }
                        byte => {
                            index += 1;
                            if byte == quote {
                                break;
                            }
                        }
                    }
                }
                tokens.push(&text[start..index]);
            }
            _ => {
                let ch = text[index..].chars().next().expect("valid UTF-8");
                let end = index + ch.len_utf8();
                tokens.push(&text[index..end]);
                index = end;
            }
        }
    }
    tokens
}

fn find_object(node: &Node, start: usize, end: usize) -> Option<Vec<Member>> {
    match &node.kind {
        Kind::Object(members) => {
            if node.start == start && node.end == end {
                return Some(members.clone());
            }
            for member in members {
                if let Some(found) = find_object(&member.value, start, end) {
                    return Some(found);
                }
            }
            None
        }
        Kind::Array(items) => items.iter().find_map(|item| find_object(item, start, end)),
        _ => None,
    }
}

fn key_json(key: &str) -> String {
    serde_json::to_string(key).expect("string serialization cannot fail")
}

/// Render a value with the indentation of the member that will hold it.
fn render_value(value: &Value, indent: String, insert_newline: bool) -> String {
    match value {
        Value::Object(object) => {
            if object.is_empty() {
                return "{}".to_owned();
            }
            let child_indent = format!("{indent}  ");
            let mut out = String::from("{");
            let mut first = true;
            for (key, value) in object {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push('\n');
                out.push_str(&child_indent);
                out.push_str(&key_json(key));
                out.push_str(": ");
                out.push_str(&render_value(value, child_indent.clone(), true));
            }
            out.push('\n');
            out.push_str(&indent);
            out.push('}');
            out
        }
        Value::Array(items) => {
            if items.is_empty() {
                return "[]".to_owned();
            }
            let child_indent = format!("{indent}  ");
            let mut out = String::from("[");
            for (index, value) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&child_indent);
                out.push_str(&render_value(value, child_indent.clone(), true));
            }
            out.push('\n');
            out.push_str(&indent);
            out.push(']');
            out
        }
        _ => {
            let _ = insert_newline;
            serde_json::to_string(value).expect("JSON value serialization cannot fail")
        }
    }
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

    fn error(&self, message: impl Into<String>) -> ParseError {
        let line = self.source[..self.pos.min(self.source.len())]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
            + 1;
        ParseError {
            line,
            message: message.into(),
        }
    }

    fn skip_trivia(&mut self) -> Result<(), ParseError> {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.pos += 1;
            }
            match (self.peek(), self.peek_at(1)) {
                (Some(b'/'), Some(b'/')) => {
                    self.pos += 2;
                    while let Some(byte) = self.peek() {
                        self.pos += 1;
                        if byte == b'\n' {
                            break;
                        }
                    }
                }
                (Some(b'/'), Some(b'*')) => {
                    self.pos += 2;
                    let mut closed = false;
                    while self.pos + 1 < self.bytes.len() {
                        if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        return Err(self.error("unterminated block comment"));
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn value(&mut self) -> Result<Node, ParseError> {
        self.skip_trivia()?;
        let start = self.pos;
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"' | b'\'') => {
                let value = self.string()?;
                Ok(Node {
                    kind: Kind::String(value),
                    start,
                    end: self.pos,
                })
            }
            Some(b't') => {
                self.literal("true")?;
                Ok(Node {
                    kind: Kind::Bool(true),
                    start,
                    end: self.pos,
                })
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Node {
                    kind: Kind::Bool(false),
                    start,
                    end: self.pos,
                })
            }
            Some(b'n') => {
                self.literal("null")?;
                Ok(Node {
                    kind: Kind::Null,
                    start,
                    end: self.pos,
                })
            }
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                Ok(Node {
                    kind: Kind::Number,
                    start,
                    end: self.pos,
                })
            }
            _ => Err(self.error("expected a JSON value")),
        }
    }

    fn object(&mut self) -> Result<Node, ParseError> {
        let start = self.pos;
        self.pos += 1;
        let mut members = Vec::new();
        loop {
            self.skip_trivia()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Node {
                    kind: Kind::Object(members),
                    start,
                    end: self.pos,
                });
            }
            let member_start = self.pos;
            let key = match self.peek() {
                Some(b'"' | b'\'') => self.string()?,
                Some(byte) if is_ident_start(byte) => self.ident(),
                _ => return Err(self.error("expected an object key")),
            };
            if members.iter().any(|member: &Member| member.key == key) {
                return Err(self.error("duplicate object key"));
            }
            self.skip_trivia()?;
            if self.peek() != Some(b':') {
                return Err(self.error("expected ':' after object key"));
            }
            self.pos += 1;
            let value = self.value()?;
            let value_end = value.end;
            self.skip_trivia()?;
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
            self.skip_trivia()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Node {
                    kind: Kind::Object(members),
                    start,
                    end: self.pos,
                });
            }
            if comma.is_none() {
                return Err(self.error("expected ',' or '}'"));
            }
        }
    }

    fn array(&mut self) -> Result<Node, ParseError> {
        let start = self.pos;
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_trivia()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(Node {
                    kind: Kind::Array(items),
                    start,
                    end: self.pos,
                });
            }
            items.push(self.value()?);
            self.skip_trivia()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Node {
                        kind: Kind::Array(items),
                        start,
                        end: self.pos,
                    });
                }
                _ => return Err(self.error("expected ',' or ']'")),
            }
        }
    }

    fn unicode_unit(&mut self) -> Result<u32, ParseError> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = self
                .peek()
                .and_then(|byte| (byte as char).to_digit(16))
                .ok_or_else(|| self.error("invalid unicode escape"))?;
            self.pos += 1;
            code = code * 16 + digit;
        }
        Ok(code)
    }

    fn string(&mut self) -> Result<String, ParseError> {
        let quote = self.peek().expect("string starts with a quote");
        self.pos += 1;
        let mut out = String::new();
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'\\' => {
                    let Some(escaped) = self.peek() else {
                        return Err(self.error("unterminated string escape"));
                    };
                    self.pos += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\'' => out.push('\''),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.unicode_unit()?;
                            let code = if (0xd800..=0xdbff).contains(&first) {
                                self.literal("\\u")?;
                                let second = self.unicode_unit()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err(self.error("invalid unicode surrogate pair"));
                                }
                                0x10000 + ((first - 0xd800) << 10) + second - 0xdc00
                            } else {
                                first
                            };
                            out.push(
                                char::from_u32(code)
                                    .ok_or_else(|| self.error("invalid unicode scalar"))?,
                            );
                        }
                        _ => return Err(self.error("invalid string escape")),
                    }
                }
                byte if byte == quote => return Ok(out),
                b'\n' | b'\r' => return Err(self.error("newline inside a string")),
                0..=0x1f => return Err(self.error("unescaped control character")),
                _byte => {
                    // The source is valid UTF-8; push the full character.
                    let ch = self.source[self.pos - 1..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.error("invalid UTF-8"))?;
                    if ch.len_utf8() > 1 {
                        self.pos += ch.len_utf8() - 1;
                    }
                    out.push(ch);
                }
            }
        }
        Err(self.error("unterminated string"))
    }

    fn literal(&mut self, expected: &str) -> Result<(), ParseError> {
        if self.source[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.error(format!("expected '{expected}'")))
        }
    }

    fn number(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if serde_json::from_str::<serde_json::Number>(&self.source[start..self.pos]).is_err() {
            return Err(self.error("invalid number"));
        }
        Ok(())
    }

    fn ident(&mut self) -> String {
        let start = self.pos;
        while matches!(self.peek(), Some(byte) if is_ident_continue(byte)) {
            self.pos += 1;
        }
        self.source[start..self.pos].to_owned()
    }
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$'
}

fn is_ident_continue(byte: u8) -> bool {
    is_ident_start(byte) || byte.is_ascii_digit() || byte == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn supplementary_escapes_decode_once_and_duplicate_keys_still_fail() {
        let doc = Doc::parse(r#"{"\ud83d\ude80":"\uD800\uDC00\udbff\udfff"}"#).unwrap();
        assert_eq!(doc.get_str(&["🚀"]), Some("\u{10000}\u{10ffff}"));
        for invalid in [
            r#"{"🚀":1,"\ud83d\ude80":2}"#,
            r#""\ud800""#,
            r#""\udc00""#,
            r#""\ud800\u0061""#,
            r#""\ud800\ud800""#,
            r#""\ud800\udc0""#,
        ] {
            assert!(Doc::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn edits_members_and_preserves_comments_and_key_order() {
        let source = "{\n  // keep me\n  \"a\": 1,\n  \"b\": { \"c\": 2 },\n}\n";
        let mut doc = Doc::parse(source).expect("parse");
        doc.set(&["b", "c"], &json!(3)).unwrap();
        doc.set(&["d"], &json!("new")).unwrap();
        let output = doc.source();
        assert!(output.contains("// keep me"));
        assert!(output.contains("\"a\": 1"));
        assert!(output.contains("\"c\": 3"));
        assert!(output.contains("\"d\": \"new\""));
        assert!(output.starts_with('{'));
    }

    #[test]
    fn a_removed_member_takes_its_own_lines_and_nothing_else() {
        for (source, expected) in [
            // First, middle and last, with either line ending.
            ("{\n  \"x\": 1,\n  \"a\": 2\n}\n", "{\n  \"a\": 2\n}\n"),
            (
                "{\r\n  \"a\": 1,\r\n  \"x\": {\r\n    \"y\": 1\r\n  },\r\n  \"b\": 2\r\n}\r\n",
                "{\r\n  \"a\": 1,\r\n  \"b\": 2\r\n}\r\n",
            ),
            ("{\n  \"a\": 1,\n  \"x\": 2\n}", "{\n  \"a\": 1\n}"),
            // A comment or another member on the line stays where it is.
            (
                "{\n  \"x\": 1, // why\n  \"a\": 2\n}\n",
                "{\n   // why\n  \"a\": 2\n}\n",
            ),
            ("{\"a\": 1, \"x\": 2, \"b\": 3}", "{\"a\": 1,  \"b\": 3}"),
        ] {
            let mut doc = Doc::parse(source).expect("parse");
            assert!(doc.remove(&["x"]).unwrap());
            assert_eq!(doc.source(), expected);
        }
    }

    #[test]
    fn removes_a_member_and_its_separator() {
        let source = "{\n  \"keep\": true,\n  \"alloto\": { \"x\": 1 }\n}\n";
        let mut doc = Doc::parse(source).expect("parse");
        assert!(doc.remove(&["alloto"]).unwrap());
        let output = doc.source();
        assert!(!output.contains("alloto"));
        assert!(output.contains("\"keep\": true"));
        assert!(
            Doc::parse(output)
                .expect("still valid")
                .get(&["keep"])
                .is_some()
        );
    }

    #[test]
    fn parses_json5_keys_and_trailing_commas() {
        let source = "{ models: { mode: 'merge', providers: {}, }, }";
        let doc = Doc::parse(source).expect("parse");
        assert!(doc.get(&["models", "providers"]).is_some());
    }

    #[test]
    fn edits_array_entries_without_losing_comments() {
        let mut doc = Doc::parse(
            "{\n  \"entries\": [\n    { \"id\": \"a\" }, // keep\n  ],\n  \"x\": 1\n}\n",
        )
        .expect("parse");
        doc.push(&["entries"], &serde_json::json!({ "id": "b" }))
            .unwrap();
        doc.set_index(&["entries"], 0, &serde_json::json!({ "id": "a2" }))
            .unwrap();
        let output = doc.source();
        assert!(output.contains("// keep"));
        assert!(output.contains("\"a2\""));
        assert!(output.contains("\"b\""));
        assert!(output.contains("\"x\": 1"));
        assert!(doc.remove_index(&["entries"], 1).unwrap());
    }

    #[test]
    fn reports_a_line_for_bad_json() {
        let error = Doc::parse("{\n  \"a\": 1,\n  \"b\" 2\n}").unwrap_err();
        assert_eq!(error.line, 3);
    }

    #[test]
    fn separates_array_items_without_editing_comment_commas() {
        let mut doc =
            Doc::parse("[\r\n    1 /* keep, intact */,\r\n    2 // keep tail\r\n]\r\n").unwrap();
        doc.remove_index(&[], 0).unwrap();
        doc.push(&[], &json!(3)).unwrap();
        assert!(doc.source().contains("/* keep, intact */"));
        assert!(doc.source().contains("2, // keep tail\r\n"));
        assert_eq!(doc.array_items(&[]).unwrap().len(), 2);
    }

    #[test]
    fn layout_comparison_ignores_only_whitespace_between_tokens() {
        assert!(same_layout_ignoring_whitespace(
            "{ \"a\": 1, \"b\": [2, 3] }",
            "{\n  \"a\":1,\r\n  \"b\": [\r\n 2, 3 ]\n}",
        ));
        assert!(same_layout_ignoring_whitespace(
            "\u{feff}{\r\n  // keep  me\r\n}\r\n",
            "{ // keep  me\n}",
        ));
        assert!(same_layout_ignoring_whitespace("{}", " \r\n{ }\n"));
        assert!(!same_layout_ignoring_whitespace("{}", "[]"));
    }

    #[test]
    fn layout_comparison_keeps_strings_whole() {
        assert!(same_layout_ignoring_whitespace(
            "{\"font\": \"Iosevka Term\"}",
            "{\"font\":\"Iosevka Term\"}",
        ));
        assert!(!same_layout_ignoring_whitespace(
            "{\"font\": \"Iosevka Term\"}",
            "{\"font\": \"IosevkaTerm\"}",
        ));
        assert!(!same_layout_ignoring_whitespace(
            "{'font': 'Iosevka Term'}",
            "{'font': 'IosevkaTerm'}",
        ));
        assert!(!same_layout_ignoring_whitespace(
            "{\"list\": \"a,b\"}",
            "{\"list\": \"ab\"}",
        ));
        assert!(same_layout_ignoring_whitespace(
            "{'list': 'a,b'}",
            "{'list': 'a,b'}",
        ));
        // Escaped quotes do not end a string early.
        assert!(!same_layout_ignoring_whitespace(
            "{\"text\": \"a\\\" b\"}",
            "{\"text\": \"a\\\"b\"}",
        ));
        assert!(same_layout_ignoring_whitespace(
            "{\"text\": \"a\\\" b\"}",
            "{ \"text\" : \"a\\\" b\" }",
        ));
        assert!(same_layout_ignoring_whitespace(
            "{\"text\": \"a\\\\\", \"x\": 1}",
            "{\"text\":\"a\\\\\",\"x\":1}",
        ));
        // Comment markers inside strings are string content.
        assert!(!same_layout_ignoring_whitespace(
            "{\"url\": \"https://a b\"}",
            "{\"url\": \"https://ab\"}",
        ));
        assert!(!same_layout_ignoring_whitespace(
            "{\"note\": \"/* x */ y\"}",
            "{\"note\": \"/* x */y\"}",
        ));
    }

    #[test]
    fn layout_comparison_keeps_comment_content_significant() {
        assert!(!same_layout_ignoring_whitespace("// a b\n{}", "// ab\n{}"));
        assert!(!same_layout_ignoring_whitespace("// one\n{}", "// two\n{}"));
        assert!(!same_layout_ignoring_whitespace(
            "/* a b */{}",
            "/* ab */{}"
        ));
        assert!(!same_layout_ignoring_whitespace(
            "/* one */{}",
            "/* two */{}"
        ));
        assert!(same_layout_ignoring_whitespace(
            "{\r\n  // same note\r\n  \"a\": 1\r\n}\r\n",
            "{\n  // same note\n  \"a\": 1\n}\n",
        ));
        // Quote characters inside comments do not open strings.
        assert!(same_layout_ignoring_whitespace(
            "{ /* \" */ \"a\": 1 }",
            "{\n  /* \" */\n  \"a\": 1\n}",
        ));
        assert!(!same_layout_ignoring_whitespace(
            "{ // \"x\n  \"a\": 1 }",
            "{ // \"y\n  \"a\": 1 }",
        ));
    }

    #[test]
    fn layout_comparison_keeps_commas_and_other_tokens_significant() {
        assert!(!same_layout_ignoring_whitespace(
            "{\"a\": 1}",
            "{\"a\": 1,}",
        ));
        assert!(!same_layout_ignoring_whitespace(
            "{\"a\": [1, 2]}",
            "{\"a\": [1 2]}",
        ));
        assert!(!same_layout_ignoring_whitespace("{\"a\": 1}", "{\"a\": 2}",));
        assert!(!same_layout_ignoring_whitespace("{a: 1}", "{a: 1, b: 2}",));
    }
}
