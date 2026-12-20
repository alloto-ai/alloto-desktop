//! Byte-preserving edits of the single `inferenceModels` member.
//!
//! The editor never rebuilds the profile document. It locates the member's raw
//! value span and replaces only those bytes, or inserts a new member after the
//! last existing member. Every other byte - key order, whitespace, escapes, and
//! opaque wrapped credential strings - is copied through unchanged.
//!
//! Values other than top-level object keys and the field being edited are
//! validated structurally but never decoded. In particular, the wrapped
//! `inferenceGatewayApiKey` value is skipped as opaque bytes.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;

use super::{Error, ErrorCode, ModelRow};

/// The only profile member this module owns.
pub const INFERENCE_MODELS: &str = "inferenceModels";

/// Deep enough for any real Claude profile, shallow enough to fail closed on a
/// hostile document instead of exhausting the stack.
const MAX_DEPTH: usize = 128;

/// The previous bytes of the owned member, or proof that it was absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSnapshot {
    /// Whether the member existed before the change.
    pub present: bool,
    /// The member's raw JSON value bytes when `present`; empty otherwise.
    pub bytes: Vec<u8>,
}

impl FieldSnapshot {
    /// The member was absent.
    pub fn absent() -> Self {
        Self {
            present: false,
            bytes: Vec::new(),
        }
    }

    /// The member existed with these exact raw value bytes.
    ///
    /// `bytes` must be one complete JSON value. Restore validates it before
    /// putting it back, so a forged empty snapshot cannot corrupt the profile.
    pub fn present(bytes: Vec<u8>) -> Self {
        Self {
            present: true,
            bytes,
        }
    }
}

/// The result of a byte-preserving edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditedConfig {
    /// The complete profile bytes after the edit.
    pub bytes: Vec<u8>,
    /// What restore must put back.
    pub previous: FieldSnapshot,
    /// The exact member value bytes that were written.
    pub new_value: Vec<u8>,
}

/// Whether restore changed the document, kept a later edit, or found nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The previous bytes (or absence) were put back.
    Restored,
    /// The member differs from what this writer wrote, so a later edit was kept.
    Retained,
    /// The member was already absent and had been absent before the write.
    AlreadyAbsent,
}

/// The result of a restore attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredConfig {
    pub outcome: RestoreOutcome,
    /// The complete profile bytes after restore; unchanged unless `Restored`.
    pub bytes: Vec<u8>,
}

pub(crate) struct Member {
    pub(crate) key: String,
    pub(crate) key_start: usize,
    pub(crate) value_start: usize,
    pub(crate) value_end: usize,
    pub(crate) is_array: bool,
}

pub(crate) struct ParsedObject {
    pub(crate) members: Vec<Member>,
    /// Byte offset of the root object's closing brace.
    pub(crate) close: usize,
}

/// Replace or insert only the `inferenceModels` member.
///
/// `rows` must already be normalized and filtered by the caller. This function
/// still refuses an empty list, more than 200 rows, duplicate names, and empty
/// row fields. It never adds `supports1m` or any other member.
pub fn replace_inference_models(config: &[u8], rows: &[ModelRow]) -> Result<EditedConfig, Error> {
    validate_rows(rows)?;
    let value = serialize_rows(rows);
    let parsed = parse_object(config)?;
    match parsed
        .members
        .iter()
        .find(|member| member.key == INFERENCE_MODELS)
    {
        Some(member) => {
            if !member.is_array {
                return Err(Error::new(ErrorCode::InferenceModelsNotArray));
            }
            let previous =
                FieldSnapshot::present(config[member.value_start..member.value_end].to_vec());
            let bytes = replace_span(config, member.value_start, member.value_end, &value);
            Ok(EditedConfig {
                bytes,
                previous,
                new_value: value,
            })
        }
        None => {
            let bytes = insert_member(config, &parsed, INFERENCE_MODELS, &value);
            Ok(EditedConfig {
                bytes,
                previous: FieldSnapshot::absent(),
                new_value: value,
            })
        }
    }
}

/// Restore the previous member state without touching unrelated bytes.
///
/// The current member must still equal `written`, the exact value bytes this
/// writer produced. If it differs, the later edit is retained and the document
/// is returned unchanged. Unrelated members may change freely.
pub fn restore_inference_models(
    config: &[u8],
    previous: &FieldSnapshot,
    written: &[u8],
) -> Result<RestoredConfig, Error> {
    if previous.present {
        validate_value(&previous.bytes)?;
    }
    let parsed = parse_object(config)?;
    let current = parsed
        .members
        .iter()
        .find(|member| member.key == INFERENCE_MODELS);
    match (previous.present, current) {
        (true, Some(member)) => {
            if &config[member.value_start..member.value_end] != written {
                return Ok(retained(config));
            }
            let bytes = replace_span(
                config,
                member.value_start,
                member.value_end,
                &previous.bytes,
            );
            Ok(RestoredConfig {
                outcome: RestoreOutcome::Restored,
                bytes,
            })
        }
        // The member was removed after the write; keep that later edit.
        (true, None) => Ok(retained(config)),
        (false, None) => Ok(RestoredConfig {
            outcome: RestoreOutcome::AlreadyAbsent,
            bytes: config.to_vec(),
        }),
        (false, Some(member)) => {
            if &config[member.value_start..member.value_end] != written {
                return Ok(retained(config));
            }
            Ok(RestoredConfig {
                outcome: RestoreOutcome::Restored,
                bytes: remove_member(config, member),
            })
        }
    }
}

fn retained(config: &[u8]) -> RestoredConfig {
    RestoredConfig {
        outcome: RestoreOutcome::Retained,
        bytes: config.to_vec(),
    }
}

fn validate_rows(rows: &[ModelRow]) -> Result<(), Error> {
    if rows.is_empty() {
        return Err(Error::new(ErrorCode::NoModels));
    }
    if rows.len() > super::MAX_INFERENCE_MODELS {
        return Err(Error::new(ErrorCode::TooManyModels));
    }
    let mut names = BTreeSet::new();
    for row in rows {
        if row.name.is_empty()
            || row.behaves_as.as_deref() == Some("")
            || row.label_override.as_deref() == Some("")
        {
            return Err(Error::new(ErrorCode::EmptyModelField));
        }
        if !names.insert(row.name.as_str()) {
            return Err(Error::new(ErrorCode::DuplicateModel));
        }
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(untagged)]
enum RowValue<'a> {
    Plain(&'a str),
    Object(RowObject<'a>),
}

#[derive(Serialize)]
struct RowObject<'a> {
    name: &'a str,
    #[serde(rename = "behavesAs", skip_serializing_if = "Option::is_none")]
    behaves_as: Option<&'a str>,
    #[serde(rename = "labelOverride", skip_serializing_if = "Option::is_none")]
    label_override: Option<&'a str>,
}

fn serialize_rows(rows: &[ModelRow]) -> Vec<u8> {
    let values: Vec<RowValue<'_>> = rows
        .iter()
        .map(|row| {
            if row.behaves_as.is_none() && row.label_override.is_none() {
                RowValue::Plain(&row.name)
            } else {
                RowValue::Object(RowObject {
                    name: &row.name,
                    behaves_as: row.behaves_as.as_deref(),
                    label_override: row.label_override.as_deref(),
                })
            }
        })
        .collect();
    serde_json::to_vec(&values).expect("serializing a list of strings cannot fail")
}

fn replace_span(config: &[u8], start: usize, end: usize, value: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(config.len() - (end - start) + value.len());
    output.extend_from_slice(&config[..start]);
    output.extend_from_slice(value);
    output.extend_from_slice(&config[end..]);
    output
}

fn insert_member(config: &[u8], parsed: &ParsedObject, key: &str, value: &[u8]) -> Vec<u8> {
    let close = parsed.close;
    let mut last = close;
    while last > 0 && is_space(config[last - 1]) {
        last -= 1;
    }
    let empty = last > 0 && config[last - 1] == b'{';
    let inserted = value.len() + key.len() + 3 + usize::from(!empty);
    let mut output = Vec::with_capacity(config.len() + inserted);
    output.extend_from_slice(&config[..last]);
    if !empty {
        output.push(b',');
    }
    output.push(b'"');
    output.extend_from_slice(key.as_bytes());
    output.extend_from_slice(b"\":");
    output.extend_from_slice(value);
    output.extend_from_slice(&config[last..]);
    output
}

fn remove_member(config: &[u8], member: &Member) -> Vec<u8> {
    let mut start = member.key_start;
    let mut before = start;
    while before > 0 && is_space(config[before - 1]) {
        before -= 1;
    }
    let preceded = before > 0 && config[before - 1] == b',';
    if preceded {
        start = before - 1;
    }
    let mut end = member.value_end;
    if !preceded {
        // The member is first (or the only one). Drop its following comma too,
        // so a later reordering still restores to valid JSON.
        let mut after = end;
        while after < config.len() && is_space(config[after]) {
            after += 1;
        }
        if config.get(after) == Some(&b',') {
            end = after + 1;
        }
    }
    let mut output = Vec::with_capacity(config.len() - (end - start));
    output.extend_from_slice(&config[..start]);
    output.extend_from_slice(&config[end..]);
    output
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Parse a strict JSON object and record every top-level member span.
pub(crate) fn parse_object(bytes: &[u8]) -> Result<ParsedObject, Error> {
    let mut parser = Parser::new(bytes)?;
    parser.skip_space();
    match parser.peek() {
        Some(b'{') => parser.advance(),
        None => return Err(Error::new(ErrorCode::InvalidJson)),
        Some(_) => return Err(Error::new(ErrorCode::RootNotObject)),
    }
    let mut members = Vec::new();
    let mut keys = BTreeSet::new();
    parser.skip_space();
    let close = if parser.peek() == Some(b'}') {
        let close = parser.position();
        parser.advance();
        close
    } else {
        loop {
            parser.skip_space();
            let key_start = parser.position();
            parser.scan_string()?;
            let key_end = parser.position();
            let key: String = serde_json::from_slice(&bytes[key_start..key_end])
                .map_err(|_| Error::new(ErrorCode::InvalidJson))?;
            if !keys.insert(key.clone()) {
                return Err(Error::new(ErrorCode::DuplicateKey));
            }
            parser.skip_space();
            parser.expect(b':')?;
            parser.skip_space();
            let value_start = parser.position();
            let is_array = parser.peek() == Some(b'[');
            parser.scan_value(1)?;
            let value_end = parser.position();
            members.push(Member {
                key,
                key_start,
                value_start,
                value_end,
                is_array,
            });
            parser.skip_space();
            match parser.peek() {
                Some(b',') => parser.advance(),
                Some(b'}') => {
                    let close = parser.position();
                    parser.advance();
                    break close;
                }
                _ => return Err(Error::new(ErrorCode::InvalidJson)),
            }
        }
    };
    parser.skip_space();
    if parser.position() != bytes.len() {
        return Err(Error::new(ErrorCode::InvalidJson));
    }
    Ok(ParsedObject { members, close })
}

/// Parse any strict JSON value, rejecting duplicate keys at every depth.
///
/// Used for `_meta.json`, which contains no credential material.
pub(crate) fn parse_strict_value(bytes: &[u8]) -> Result<Value, Error> {
    let mut parser = Parser::new(bytes)?;
    parser.skip_space();
    let value = parser.parse_value(1)?;
    parser.skip_space();
    if parser.position() != bytes.len() {
        return Err(Error::new(ErrorCode::InvalidJson));
    }
    Ok(value)
}

/// Validate exactly one JSON value without decoding its strings.
pub(crate) fn validate_value(bytes: &[u8]) -> Result<(), Error> {
    let mut parser = Parser::new(bytes)?;
    parser.skip_space();
    parser.scan_value(1)?;
    parser.skip_space();
    if parser.position() != bytes.len() {
        return Err(Error::new(ErrorCode::InvalidJson));
    }
    Ok(())
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        std::str::from_utf8(bytes).map_err(|_| Error::new(ErrorCode::InvalidJson))?;
        Ok(Self { bytes, position: 0 })
    }

    fn position(&self) -> usize {
        self.position
    }

    fn advance(&mut self) {
        self.position += 1;
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn expect(&mut self, expected: u8) -> Result<(), Error> {
        if self.peek() == Some(expected) {
            self.advance();
            Ok(())
        } else {
            Err(Error::new(ErrorCode::InvalidJson))
        }
    }

    fn skip_space(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.advance();
        }
    }

    fn scan_string(&mut self) -> Result<(), Error> {
        self.expect(b'"')?;
        loop {
            match self.peek() {
                None => return Err(Error::new(ErrorCode::InvalidJson)),
                Some(b'"') => {
                    self.advance();
                    return Ok(());
                }
                Some(b'\\') => {
                    self.advance();
                    match self.peek() {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                            self.advance();
                        }
                        Some(b'u') => {
                            self.advance();
                            for _ in 0..4 {
                                if !self.peek().is_some_and(|byte| byte.is_ascii_hexdigit()) {
                                    return Err(Error::new(ErrorCode::InvalidJson));
                                }
                                self.advance();
                            }
                        }
                        _ => return Err(Error::new(ErrorCode::InvalidJson)),
                    }
                }
                Some(byte) if byte < 0x20 => {
                    return Err(Error::new(ErrorCode::InvalidJson));
                }
                Some(_) => self.advance(),
            }
        }
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::new(ErrorCode::InvalidJson));
        }
        match self.peek() {
            Some(b'"') => {
                self.scan_string()?;
                Ok(())
            }
            Some(b'{') => self.scan_object(depth),
            Some(b'[') => self.scan_array(depth),
            Some(b't') => self.scan_literal(b"true"),
            Some(b'f') => self.scan_literal(b"false"),
            Some(b'n') => self.scan_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            _ => Err(Error::new(ErrorCode::InvalidJson)),
        }
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), Error> {
        self.expect(b'{')?;
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.advance();
            return Ok(());
        }
        loop {
            self.skip_space();
            self.scan_string()?;
            self.skip_space();
            self.expect(b':')?;
            self.skip_space();
            self.scan_value(depth + 1)?;
            self.skip_space();
            match self.peek() {
                Some(b',') => self.advance(),
                Some(b'}') => {
                    self.advance();
                    return Ok(());
                }
                _ => return Err(Error::new(ErrorCode::InvalidJson)),
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), Error> {
        self.expect(b'[')?;
        self.skip_space();
        if self.peek() == Some(b']') {
            self.advance();
            return Ok(());
        }
        loop {
            self.skip_space();
            self.scan_value(depth + 1)?;
            self.skip_space();
            match self.peek() {
                Some(b',') => self.advance(),
                Some(b']') => {
                    self.advance();
                    return Ok(());
                }
                _ => return Err(Error::new(ErrorCode::InvalidJson)),
            }
        }
    }

    fn scan_literal(&mut self, literal: &[u8]) -> Result<(), Error> {
        let end = self.position + literal.len();
        if self.bytes.get(self.position..end) == Some(literal) {
            self.position = end;
            Ok(())
        } else {
            Err(Error::new(ErrorCode::InvalidJson))
        }
    }

    fn scan_number(&mut self) -> Result<(), Error> {
        if self.peek() == Some(b'-') {
            self.advance();
        }
        match self.peek() {
            Some(b'0') => {
                self.advance();
                if self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                    return Err(Error::new(ErrorCode::InvalidJson));
                }
            }
            Some(b'1'..=b'9') => {
                self.advance();
                while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                    self.advance();
                }
            }
            _ => return Err(Error::new(ErrorCode::InvalidJson)),
        }
        if self.peek() == Some(b'.') {
            self.advance();
            if !self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(Error::new(ErrorCode::InvalidJson));
            }
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.advance();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.advance();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.advance();
            }
            if !self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(Error::new(ErrorCode::InvalidJson));
            }
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.advance();
            }
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::new(ErrorCode::InvalidJson));
        }
        match self.peek() {
            Some(b'"') => {
                let start = self.position;
                self.scan_string()?;
                serde_json::from_slice(&self.bytes[start..self.position])
                    .map_err(|_| Error::new(ErrorCode::InvalidJson))
            }
            Some(b'{') => {
                self.advance();
                let mut object = serde_json::Map::new();
                self.skip_space();
                if self.peek() == Some(b'}') {
                    self.advance();
                    return Ok(Value::Object(object));
                }
                loop {
                    self.skip_space();
                    let start = self.position;
                    self.scan_string()?;
                    let key: String = serde_json::from_slice(&self.bytes[start..self.position])
                        .map_err(|_| Error::new(ErrorCode::InvalidJson))?;
                    self.skip_space();
                    self.expect(b':')?;
                    self.skip_space();
                    let value = self.parse_value(depth + 1)?;
                    if object.insert(key, value).is_some() {
                        return Err(Error::new(ErrorCode::DuplicateKey));
                    }
                    self.skip_space();
                    match self.peek() {
                        Some(b',') => self.advance(),
                        Some(b'}') => {
                            self.advance();
                            return Ok(Value::Object(object));
                        }
                        _ => return Err(Error::new(ErrorCode::InvalidJson)),
                    }
                }
            }
            Some(b'[') => {
                self.advance();
                let mut array = Vec::new();
                self.skip_space();
                if self.peek() == Some(b']') {
                    self.advance();
                    return Ok(Value::Array(array));
                }
                loop {
                    self.skip_space();
                    array.push(self.parse_value(depth + 1)?);
                    self.skip_space();
                    match self.peek() {
                        Some(b',') => self.advance(),
                        Some(b']') => {
                            self.advance();
                            return Ok(Value::Array(array));
                        }
                        _ => return Err(Error::new(ErrorCode::InvalidJson)),
                    }
                }
            }
            Some(b't') => {
                self.scan_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.scan_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'n') => {
                self.scan_literal(b"null")?;
                Ok(Value::Null)
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.position;
                self.scan_number()?;
                serde_json::from_slice(&self.bytes[start..self.position])
                    .map_err(|_| Error::new(ErrorCode::InvalidJson))
            }
            _ => Err(Error::new(ErrorCode::InvalidJson)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str) -> ModelRow {
        ModelRow {
            name: name.to_owned(),
            behaves_as: None,
            label_override: None,
        }
    }

    fn equivalence(name: &str, behaves_as: &str, label: &str) -> ModelRow {
        ModelRow {
            name: name.to_owned(),
            behaves_as: Some(behaves_as.to_owned()),
            label_override: Some(label.to_owned()),
        }
    }

    #[test]
    fn inserts_into_an_empty_object_without_touching_braces() {
        let edited = replace_inference_models(b"{   }", &[row("claude-opus-5-5")]).unwrap();
        assert_eq!(
            edited.bytes,
            br#"{"inferenceModels":["claude-opus-5-5"]   }"#
        );
        assert_eq!(edited.previous, FieldSnapshot::absent());
        assert_eq!(edited.new_value, br#"["claude-opus-5-5"]"#);
    }

    #[test]
    fn inserts_after_the_last_member_and_keeps_all_unrelated_bytes() {
        let original = b"{\n  \"alpha\" : 1,\n  \"note\":\"keep me\"\n}";
        let edited = replace_inference_models(
            original,
            &[row("claude-opus-5-5"), row("claude-sonnet-5-5")],
        )
        .unwrap();
        assert_eq!(
            edited.bytes,
            b"{\n  \"alpha\" : 1,\n  \"note\":\"keep me\",\"inferenceModels\":[\"claude-opus-5-5\",\"claude-sonnet-5-5\"]\n}"
        );
        assert!(
            edited
                .bytes
                .starts_with(b"{\n  \"alpha\" : 1,\n  \"note\":\"keep me\",")
        );
        assert!(edited.bytes.ends_with(b"\n}"));
    }

    #[test]
    fn replaces_only_the_field_value_and_preserves_opaque_credentials() {
        let original = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped-value-not-decoded",
  "inferenceProvider": "gateway",
  "inferenceModels" : [ "old", {"name":"old2","behavesAs":"x"} ] ,
  "tail": true
}"#;
        let edited = replace_inference_models(
            original,
            &[equivalence(
                "claude-opus-5-5-eco",
                "claude-opus-5-5",
                "Opus 5.5 Eco",
            )],
        )
        .unwrap();
        assert_eq!(
            edited.bytes,
            br#"{
  "inferenceGatewayApiKey": "opaque-wrapped-value-not-decoded",
  "inferenceProvider": "gateway",
  "inferenceModels" : [{"name":"claude-opus-5-5-eco","behavesAs":"claude-opus-5-5","labelOverride":"Opus 5.5 Eco"}] ,
  "tail": true
}"#
        );
        assert_eq!(
            edited.previous,
            FieldSnapshot::present(br#"[ "old", {"name":"old2","behavesAs":"x"} ]"#.to_vec())
        );
    }

    #[test]
    fn serializes_plain_rows_as_strings_and_never_adds_supports1m() {
        let edited = replace_inference_models(
            b"{}",
            &[
                row("claude-opus-5-5"),
                equivalence("claude-opus-5-5-eco", "claude-opus-5-5", "Opus 5.5 Eco"),
            ],
        )
        .unwrap();
        assert_eq!(
            edited.new_value,
            br#"["claude-opus-5-5",{"name":"claude-opus-5-5-eco","behavesAs":"claude-opus-5-5","labelOverride":"Opus 5.5 Eco"}]"#
        );
        assert!(
            !edited
                .bytes
                .windows(10)
                .any(|window| window == b"supports1m")
        );
    }

    #[test]
    fn restore_puts_back_the_exact_old_value_bytes() {
        let original = b"{\n \"keep\": 1,\n \"inferenceModels\": [ \"a\" ]\n}";
        let written = br#"["a","b"]"#;
        let edited = replace_inference_models(original, &[row("a"), row("b")]).unwrap();
        assert_eq!(edited.new_value, written);
        let restored = restore_inference_models(&edited.bytes, &edited.previous, written).unwrap();
        assert_eq!(restored.outcome, RestoreOutcome::Restored);
        assert_eq!(restored.bytes, original);
    }

    #[test]
    fn restore_retains_a_later_edit_to_the_owned_field() {
        let original = b"{\"inferenceModels\":[\"a\"]}";
        let written = br#"["a","b"]"#;
        let edited = replace_inference_models(original, &[row("a"), row("b")]).unwrap();
        let later = replace_inference_models(&edited.bytes, &[row("a"), row("c")]).unwrap();
        let restored = restore_inference_models(&later.bytes, &edited.previous, written).unwrap();
        assert_eq!(restored.outcome, RestoreOutcome::Retained);
        assert_eq!(restored.bytes, later.bytes);
    }

    #[test]
    fn restore_keeps_unrelated_later_edits_but_still_restores_the_field() {
        let original = b"{\n  \"keep\": 1,\n  \"inferenceModels\": [\"a\"]\n}";
        let edited = replace_inference_models(original, &[row("a"), row("b")]).unwrap();
        let later = {
            let mut bytes = edited.bytes.clone();
            let needle = b"\"keep\": 1";
            let replacement = b"\"keep\": 2";
            let index = bytes
                .windows(needle.len())
                .position(|window| window == needle)
                .expect("fixture contains the unrelated member");
            bytes.splice(index..index + needle.len(), replacement.iter().copied());
            bytes
        };
        let restored =
            restore_inference_models(&later, &edited.previous, &edited.new_value).unwrap();
        assert_eq!(restored.outcome, RestoreOutcome::Restored);
        assert!(
            restored
                .bytes
                .windows(9)
                .any(|window| window == b"\"keep\": 2")
        );
        assert!(
            restored
                .bytes
                .windows(17)
                .any(|window| window == b"\"inferenceModels\"")
        );
        assert!(restored.bytes.windows(4).any(|window| window == b"[\"a\""));
    }

    #[test]
    fn restore_absence_removes_only_the_inserted_member() {
        let original = b"{\n  \"keep\": 1\n}";
        let edited = replace_inference_models(original, &[row("a")]).unwrap();
        let restored =
            restore_inference_models(&edited.bytes, &edited.previous, &edited.new_value).unwrap();
        assert_eq!(restored.outcome, RestoreOutcome::Restored);
        assert_eq!(restored.bytes, original);
    }

    #[test]
    fn restore_absence_stays_valid_if_a_later_edit_moved_the_member() {
        let written = br#"["a"]"#;
        for (moved, expected) in [
            (
                br#"{"inferenceModels":["a"],"keep":1}"#.as_slice(),
                br#"{"keep":1}"#.as_slice(),
            ),
            (
                br#"{"a":1,"inferenceModels":["a"],"b":2}"#.as_slice(),
                br#"{"a":1,"b":2}"#.as_slice(),
            ),
        ] {
            let restored =
                restore_inference_models(moved, &FieldSnapshot::absent(), written).unwrap();
            assert_eq!(restored.outcome, RestoreOutcome::Restored);
            assert_eq!(restored.bytes, expected);
        }
    }

    #[test]
    fn restore_refuses_a_forged_previous_snapshot() {
        let config = br#"{"inferenceModels":["a"]}"#;
        let forged = FieldSnapshot::present(Vec::new());
        assert_eq!(
            restore_inference_models(config, &forged, br#"["a"]"#)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidJson
        );
    }

    #[test]
    fn restore_absence_keeps_a_later_edit_to_the_owned_field() {
        let original = b"{\"keep\":1}";
        let edited = replace_inference_models(original, &[row("a")]).unwrap();
        let later = replace_inference_models(&edited.bytes, &[row("a"), row("b")]).unwrap();
        let restored =
            restore_inference_models(&later.bytes, &edited.previous, &edited.new_value).unwrap();
        assert_eq!(restored.outcome, RestoreOutcome::Retained);
        assert_eq!(restored.bytes, later.bytes);
    }

    #[test]
    fn refuses_malformed_or_duplicate_documents() {
        assert_eq!(
            replace_inference_models(b"[]", &[row("a")])
                .unwrap_err()
                .code(),
            ErrorCode::RootNotObject
        );
        assert_eq!(
            replace_inference_models(b"{\"a\":1,}", &[row("a")])
                .unwrap_err()
                .code(),
            ErrorCode::InvalidJson
        );
        assert_eq!(
            replace_inference_models(b"{\"a\":1,\"a\":2}", &[row("a")])
                .unwrap_err()
                .code(),
            ErrorCode::DuplicateKey
        );
        assert_eq!(
            replace_inference_models(b"{\"inferenceModels\":\"nope\"}", &[row("a")])
                .unwrap_err()
                .code(),
            ErrorCode::InferenceModelsNotArray
        );
    }

    #[test]
    fn refuses_zero_duplicate_or_too_many_rows() {
        assert_eq!(
            replace_inference_models(b"{}", &[]).unwrap_err().code(),
            ErrorCode::NoModels
        );
        assert_eq!(
            replace_inference_models(b"{}", &[row("a"), row("a")])
                .unwrap_err()
                .code(),
            ErrorCode::DuplicateModel
        );
        let many: Vec<ModelRow> = (0..=super::super::MAX_INFERENCE_MODELS)
            .map(|index| row(&format!("claude-model-{index}")))
            .collect();
        assert_eq!(
            replace_inference_models(b"{}", &many).unwrap_err().code(),
            ErrorCode::TooManyModels
        );
        let empty = ModelRow {
            name: String::new(),
            behaves_as: None,
            label_override: None,
        };
        assert_eq!(
            replace_inference_models(b"{}", &[empty])
                .unwrap_err()
                .code(),
            ErrorCode::EmptyModelField
        );
    }

    #[test]
    fn parses_strict_meta_values_with_duplicate_detection() {
        let value = parse_strict_value(br#"{"a":[1,true,null,{"b":"c"}]}"#).unwrap();
        assert_eq!(value["a"][3]["b"], serde_json::json!("c"));
        assert_eq!(
            parse_strict_value(br#"{"a":1,"a":2}"#).unwrap_err().code(),
            ErrorCode::DuplicateKey
        );
        assert_eq!(
            parse_strict_value(br#"{"a":1} trailing"#)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidJson
        );
    }
}
