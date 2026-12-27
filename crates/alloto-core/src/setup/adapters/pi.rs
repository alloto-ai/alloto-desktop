//! pi: a provider in `models.json` and the default model in `settings.json`.
//!
//! Both files live in pi's agent directory (`~/.pi/agent`, or the folder named
//! by `PI_CODING_AGENT_DIR`). `models.json` may carry comments; pi strips them
//! before parsing strict JSON. `settings.json` is strict JSON with no comments.
//! `auth.json` belongs to pi and is never read or written.
//!
//! In `models.json`, a provider selects one protocol for all of its models
//! (`openai-completions` here). A model may override `api` and `baseUrl`:
//! Claude models speak `anthropic-messages` against the origin without `/v1`,
//! and GPT models speak `openai-responses` against the `/v1` base.
//!
//! pi treats an `apiKey` as a template: `$NAME` and `${NAME}` read the
//! environment, a leading `!` runs a command, and `$$` / `$!` are literal `$`
//! and `!`. Alloto escapes its key so pi reads it back unchanged.

use super::model_settings::Format::Pi as ModelSettings;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::jsonc::Kind;
use super::super::types::Model;
use super::{
    Doc, ErrorCode, Issue, ManagedField, ManagedFormat, Plan, ReadContext, Snapshot, TargetContext,
    Wire, decode_text, encode, ensure_object, json_error, jsonc_parse_issue, managed,
    managed_value_hash, read_jsonc,
};

const PROVIDER: &str = "alloto";
const DISPLAY_NAME: &str = "Alloto";
const OPENAI_COMPLETIONS: &str = "openai-completions";
const OPENAI_RESPONSES: &str = "openai-responses";
const ANTHROPIC_MESSAGES: &str = "anthropic-messages";
const CONTEXT_WINDOW: u32 = 200_000;
const MAX_TOKENS: u32 = 32_000;

/// pi's agent directory.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".pi/agent"))
}

fn models_path(context: &TargetContext) -> PathBuf {
    folder(context).join("models.json")
}

fn settings_path(context: &TargetContext) -> PathBuf {
    folder(context).join("settings.json")
}

/// Both files Alloto may change; the provider file comes first.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 2] {
    [models_path(context), settings_path(context)]
}

/// The file to show for this client.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    models_path(context)
}

/// The provider's address in pi's configuration, if it is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let document = read_jsonc(&models_path(context)).ok()?;
    let base = document.get_str(&["providers", PROVIDER, "baseUrl"])?;
    // Undo may retain edited model declarations without the setup key.
    if document.get(&["providers", PROVIDER, "apiKey"]).is_none()
        && !read_jsonc(&settings_path(context))
            .is_ok_and(|settings| settings.get_str(&["defaultProvider"]) == Some(PROVIDER))
    {
        return None;
    }
    Some(base.to_owned())
}

/// pi resolves `apiKey` as a template. Escape a literal so pi returns it as-is:
/// `$` becomes `$$`, and a leading `!` (which would run a command) becomes `$!`.
fn escape_api_key(key: &str) -> String {
    let mut escaped = String::with_capacity(key.len() + 2);
    for (index, character) in key.chars().enumerate() {
        match character {
            '$' => escaped.push_str("$$"),
            '!' if index == 0 => escaped.push_str("$!"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn model_api(id: &str) -> Option<&'static str> {
    if id.starts_with("claude-") {
        Some(ANTHROPIC_MESSAGES)
    } else if id.starts_with("gpt-") {
        Some(OPENAI_RESPONSES)
    } else {
        None
    }
}

fn provider(wire: &Wire<'_>, base: &str, anthropic_base: &str) -> Value {
    let models: Vec<Value> = wire
        .models
        .iter()
        .map(|model| {
            let mut entry = json!({
                "id": model.id,
                "name": model.name.as_deref().unwrap_or(&model.id),
                // What pi assumes when a model entry leaves them out.
                "contextWindow": CONTEXT_WINDOW,
                "maxTokens": MAX_TOKENS,
            });
            match model_api(&model.id) {
                // Messages are served at the origin; pi's Anthropic client adds /v1/messages.
                Some(ANTHROPIC_MESSAGES) => {
                    entry["api"] = json!(ANTHROPIC_MESSAGES);
                    entry["baseUrl"] = json!(anthropic_base);
                }
                // Responses share the provider's /v1 base.
                Some(OPENAI_RESPONSES) => entry["api"] = json!(OPENAI_RESPONSES),
                _ => {}
            }
            entry
        })
        .collect();
    json!({
        "name": DISPLAY_NAME,
        "baseUrl": base,
        "api": OPENAI_COMPLETIONS,
        "apiKey": escape_api_key(wire.key.expose()),
        "models": models,
    })
}

/// Read a pi file and refuse a layout pi itself could not parse. `models.json`
/// tolerates comments (pi strips them); `settings.json` must be strict JSON.
fn load_pi_jsonc(
    context: &ReadContext<'_>,
    path: &Path,
    allow_comments: bool,
) -> Result<(Snapshot, Doc), Issue> {
    let (snapshot, document) = context.jsonc_snapshot(path)?;
    if snapshot.raw.is_some()
        && !snapshot.text.trim().is_empty()
        && let Some(error) = strict_json_error(&snapshot.text, allow_comments)
    {
        return Err(strict_issue(allow_comments, false)
            .at_path(path.display().to_string())
            .at_line(error.line()));
    }
    Ok((snapshot, document))
}

/// Strip `//` and `/* */` comments outside strings, keeping newlines so parser
/// line numbers still point at the original line. The flag says whether a
/// comment was seen.
fn strip_json_comments(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    let mut commented = false;
    while let Some(character) = chars.next() {
        if in_string {
            out.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match (character, chars.peek().copied()) {
            ('"', _) => {
                in_string = true;
                out.push(character);
            }
            ('/', Some('/')) => {
                chars.next();
                commented = true;
                out.push(' ');
                out.push(' ');
                for next in chars.by_ref() {
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                    out.push(if next == '\r' { '\r' } else { ' ' });
                }
            }
            ('/', Some('*')) => {
                chars.next();
                commented = true;
                out.push(' ');
                out.push(' ');
                let mut previous = '\0';
                for next in chars.by_ref() {
                    if next == '/' && previous == '*' {
                        break;
                    }
                    out.push(if next == '\n' || next == '\r' {
                        next
                    } else {
                        ' '
                    });
                    previous = next;
                }
            }
            _ => out.push(character),
        }
    }
    (out, commented)
}

fn strict_json_error(text: &str, allow_comments: bool) -> Option<serde_json::Error> {
    let body = if allow_comments {
        strip_json_comments(text).0
    } else {
        text.to_owned()
    };
    serde_json::from_str::<Value>(&body).err()
}

fn strict_issue(allow_comments: bool, during_undo: bool) -> Issue {
    let message = match (allow_comments, during_undo) {
        (true, false) => "The existing pi models.json is not valid JSON that pi can read.",
        (true, true) => "The pi models.json is no longer valid JSON that pi can read.",
        (false, false) => "The existing pi settings.json is not valid JSON.",
        (false, true) => "The pi settings.json is no longer valid JSON.",
    };
    Issue::new(ErrorCode::InvalidConfig, message)
}

/// pi's `enabledModels` is a scope list, like `--models`: when it is non-empty
/// it picks the startup model from the models it matches instead of using
/// `defaultProvider`/`defaultModel`. A list that matches none of Alloto's
/// models would leave Alloto's default model without effect.
fn check_enabled_models(document: &Doc, path: &Path, wire: &Wire<'_>) -> Result<(), Issue> {
    let Some(node) = document.get(&["enabledModels"]) else {
        return Ok(());
    };
    let Kind::Array(items) = &node.kind else {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "pi's enabledModels setting is not a list of model patterns; nothing was changed.",
        )
        .at_path(path.display().to_string()));
    };
    if items.is_empty() {
        return Ok(());
    }
    let mut patterns = Vec::with_capacity(items.len());
    for item in items {
        let Kind::String(pattern) = &item.kind else {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "pi's enabledModels setting is not a list of model patterns; nothing was changed.",
            )
            .at_path(path.display().to_string()));
        };
        patterns.push(pattern.as_str());
    }
    let covered = wire.models.iter().any(|model| {
        let name = model.name.as_deref().unwrap_or(&model.id);
        patterns
            .iter()
            .any(|pattern| pattern_selects(model, name, pattern))
    });
    if covered {
        Ok(())
    } else {
        Err(Issue::new(
            ErrorCode::Conflict,
            "pi's enabledModels setting leaves Alloto's models out, so the default model would not take effect; nothing was changed.",
        )
        .at_path(path.display().to_string()))
    }
}

fn pattern_selects(model: &Model, name: &str, pattern: &str) -> bool {
    let pattern = strip_thinking_level(pattern.trim());
    if pattern.is_empty() {
        return false;
    }
    let id = model.id.to_lowercase();
    let name = name.to_lowercase();
    let full = format!("{PROVIDER}/{id}");
    if has_glob(pattern) {
        let glob = pattern.to_lowercase();
        return glob_match(&glob, &full) || glob_match(&glob, &id);
    }
    let lower = pattern.to_lowercase();
    if id == lower || full == lower || id.contains(&lower) || name.contains(&lower) {
        return true;
    }
    if let Some(rest) = lower.strip_prefix(&format!("{PROVIDER}/")) {
        return !rest.is_empty() && (id.contains(rest) || name.contains(rest));
    }
    false
}

fn strip_thinking_level(pattern: &str) -> &str {
    for level in ["off", "minimal", "low", "medium", "high", "xhigh", "max"] {
        if let Some(base) = pattern.strip_suffix(&format!(":{level}")) {
            return base;
        }
    }
    pattern
}

fn has_glob(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

/// pi matches glob patterns against `provider/id` and against the bare id,
/// ignoring case.
fn glob_match(pattern: &str, text: &str) -> bool {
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
                for skip in ti..=text.len() {
                    if glob_from(pattern, pi, text, skip) {
                        return true;
                    }
                }
                return false;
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

pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let model = wire.primary_model()?;
    let base = wire.openai_base();
    let anthropic_base = wire.anthropic_base();
    let models_file = models_path(context);
    let settings_file = settings_path(context);

    let (models_snapshot, mut models_document) = load_pi_jsonc(context, &models_file, true)?;
    let (settings_snapshot, mut settings_document) = load_pi_jsonc(context, &settings_file, false)?;
    check_enabled_models(&settings_document, &settings_file, wire)?;

    let mut pi_provider = provider(wire, &base, anthropic_base);
    ModelSettings.carry(&models_document, &["providers", PROVIDER], &mut pi_provider)?;
    let models_json = serde_json::to_string(&pi_provider["models"]).map_err(|error| {
        Issue::new(ErrorCode::InvalidConfig, error.to_string())
            .at_path(models_file.display().to_string())
    })?;

    ensure_object(&mut models_document, &["providers"])?;
    models_document
        .set(&["providers", PROVIDER], &pi_provider)
        .map_err(|error| json_error(&models_file, error))?;
    settings_document
        .set(&["defaultProvider"], &json!(PROVIDER))
        .and_then(|()| settings_document.set(&["defaultModel"], &json!(model)))
        .map_err(|error| json_error(&settings_file, error))?;

    let mut models_managed = vec![
        managed("providers.alloto", &base),
        managed("providers.alloto.models", &models_json),
    ];
    models_managed.extend(ModelSettings.receipt(&pi_provider)?);
    let settings_managed = vec![
        managed("defaultProvider", PROVIDER),
        managed("defaultModel", model),
    ];
    Ok(Plan::default()
        .write_snapshot(
            models_file,
            encode(&models_document),
            true,
            &models_snapshot,
            ManagedFormat::Pi,
            models_managed,
        )
        .write_snapshot(
            settings_file,
            encode(&settings_document),
            true,
            &settings_snapshot,
            ManagedFormat::Pi,
            settings_managed,
        ))
}

fn parse_document(bytes: &[u8]) -> Result<Doc, Issue> {
    let text = decode_text(bytes)?;
    let has_bom = text.starts_with('\u{feff}');
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if body.trim().is_empty() {
        let source = if has_bom { "\u{feff}{}\n" } else { "{}\n" };
        return Doc::parse(source).map_err(jsonc_parse_issue);
    }
    Doc::parse(&text).map_err(jsonc_parse_issue)
}

/// Parse a file the user edited after Alloto wrote it, refusing bytes pi
/// itself would no longer read.
fn parse_current(bytes: &[u8], allow_comments: bool) -> Result<Doc, Issue> {
    let document = parse_document(bytes)?;
    let text = decode_text(bytes)?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if !body.trim().is_empty()
        && let Some(error) = strict_json_error(body, allow_comments)
    {
        return Err(strict_issue(allow_comments, true).at_line(error.line()));
    }
    Ok(document)
}

fn is_empty_object(document: &Doc) -> bool {
    document
        .member_names()
        .is_some_and(|mut names| names.next().is_none())
}

/// Finish a restore. A file Alloto created goes away when nothing else is left
/// in it (a comment still counts as something the user wrote). A file that
/// existed before keeps existing: when it was empty and stays empty, its exact
/// original bytes come back.
fn finish(
    document: Doc,
    before: Option<&Doc>,
    baseline: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, Issue> {
    let empty = is_empty_object(&document);
    let (_, commented) = strip_json_comments(document.source());
    if let Some(bytes) = baseline {
        let baseline_empty = before.is_some_and(is_empty_object);
        if empty && baseline_empty && !commented {
            return Ok(Some(bytes.to_vec()));
        }
        return Ok(Some(encode(&document)));
    }
    if empty && !commented {
        return Ok(None);
    }
    Ok(Some(encode(&document)))
}

fn restore_models(
    current: &[u8],
    baseline: Option<&[u8]>,
    identity: &ManagedField,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let mut document = parse_current(current, true)?;
    let before = baseline.map(parse_document).transpose()?;
    if document.get(&["providers", PROVIDER]).is_some() {
        let ours = document
            .get_str(&["providers", PROVIDER, "baseUrl"])
            .is_some_and(|base| managed_value_hash(base) == identity.value_hash);
        if !ours {
            // The provider was pointed somewhere else, so it belongs to the user now.
            return Ok(Some(current.to_vec()));
        }
        ModelSettings.restore(
            &mut document,
            &["providers", PROVIDER],
            before.as_ref(),
            managed,
        )?;
    }
    let providers_empty = matches!(
        document.get(&["providers"]).map(|node| &node.kind),
        Some(Kind::Object(members)) if members.is_empty()
    );
    let had_providers = before
        .as_ref()
        .is_some_and(|before| before.get(&["providers"]).is_some());
    if providers_empty && !had_providers {
        document.remove(&["providers"]).map_err(jsonc_parse_issue)?;
    }
    finish(document, before.as_ref(), baseline)
}

fn restore_settings(
    current: &[u8],
    baseline: Option<&[u8]>,
    identity: &ManagedField,
) -> Result<Option<Vec<u8>>, Issue> {
    let mut document = parse_current(current, false)?;
    let before = baseline.map(parse_document).transpose()?;
    let provider_ours = document
        .get_str(&["defaultProvider"])
        .is_some_and(|provider| managed_value_hash(provider) == identity.value_hash);
    // defaultProvider and defaultModel are one selection. While it still points
    // at Alloto, both fields go back together. Once the provider is the user's
    // own, both stay as written, even when the model ID matches Alloto's.
    if provider_ours {
        document
            .put_back(&["defaultProvider"], before.as_ref())
            .map_err(jsonc_parse_issue)?;
        document
            .put_back(&["defaultModel"], before.as_ref())
            .map_err(jsonc_parse_issue)?;
        return finish(document, before.as_ref(), baseline);
    }
    // Another provider is the default and its model is the user's too.
    if baseline.is_none() && is_empty_object(&document) {
        return Ok(None);
    }
    Ok(Some(current.to_vec()))
}

/// Take Alloto's provider out of `models.json` and the default out of
/// `settings.json`. What the user changed later stays: a provider pointed at
/// another address, or a default provider other than Alloto. `None` means the
/// file goes away altogether.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let identity = managed
        .first()
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    match identity.path.as_str() {
        "providers.alloto" => restore_models(current, baseline, identity, managed),
        "defaultProvider" => restore_settings(current, baseline, identity),
        _ => Err(Issue::code(ErrorCode::RecoveryRequired)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const MODELS: &str = "models.json";
    const SETTINGS: &str = "settings.json";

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
        let context = test_context("pi", &home, &temp.path().join("state"), Platform::MacOs);
        for (name, bytes) in files {
            let path = folder(&context).join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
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

    fn bytes_of<'a>(plan: &'a Plan, suffix: &str) -> &'a [u8] {
        let write = plan
            .writes
            .iter()
            .find(|write| {
                write
                    .path
                    .to_string_lossy()
                    .replace('\\', "/")
                    .ends_with(suffix)
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing write {suffix}: {:?}",
                    plan.writes.iter().map(|w| &w.path).collect::<Vec<_>>()
                )
            });
        &write.bytes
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

    fn parse_models(text: &str) -> Value {
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        let (stripped, _) = strip_json_comments(body);
        serde_json::from_str(&stripped).unwrap()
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

    /// What pi's own `resolveConfigValue` does with the escaped literal.
    fn pi_resolved(value: &str) -> String {
        let chars: Vec<char> = value.chars().collect();
        let mut out = String::new();
        let mut index = 0;
        while index < chars.len() {
            if chars[index] == '$'
                && index + 1 < chars.len()
                && matches!(chars[index + 1], '$' | '!')
            {
                out.push(chars[index + 1]);
                index += 2;
            } else {
                out.push(chars[index]);
                index += 1;
            }
        }
        out
    }

    #[test]
    fn plan_writes_models_and_settings_with_the_protocol_each_model_needs() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes.len(), 2);
        for write in &plan.writes {
            assert!(write.private, "pi's agent files hold the key");
            assert_eq!(write.format, ManagedFormat::Pi);
        }
        let models_file = folder(&context).join(MODELS);
        let settings_file = folder(&context).join(SETTINGS);
        assert_eq!(plan.writes[0].path, models_file);
        assert_eq!(plan.writes[1].path, settings_file);
        assert_eq!(
            plan.writes[0]
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                "providers.alloto",
                "providers.alloto.models",
                "alloto.modelSettings",
                "alloto.apiKey"
            ]
        );
        assert_eq!(
            plan.writes[1]
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            ["defaultProvider", "defaultModel"]
        );

        let models = text_of(&plan, MODELS);
        let value: Value = serde_json::from_str(&models).unwrap();
        let provider = &value["providers"]["alloto"];
        assert_eq!(provider["name"], "Alloto");
        assert_eq!(provider["baseUrl"], "https://api.alloto.ai/v1");
        assert_eq!(provider["api"], "openai-completions");
        assert_eq!(provider["apiKey"], KEY);
        let entries = provider["models"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["id"], "deepseek-sample");
        assert_eq!(entries[0]["name"], "DeepSeek Sample");
        assert_eq!(entries[0]["contextWindow"], 200_000);
        assert_eq!(entries[0]["maxTokens"], 32_000);
        assert!(entries[0].get("api").is_none());
        assert!(entries[0].get("baseUrl").is_none());
        assert_eq!(entries[1]["id"], "claude-sample");
        assert_eq!(entries[1]["name"], "Claude Sample");
        assert_eq!(entries[1]["api"], "anthropic-messages");
        assert_eq!(entries[1]["baseUrl"], "https://api.alloto.ai");
        assert_eq!(entries[1]["contextWindow"], 200_000);
        assert_eq!(entries[1]["maxTokens"], 32_000);
        assert_eq!(entries[2]["id"], "gpt-sample");
        assert_eq!(entries[2]["name"], "gpt-sample");
        assert_eq!(entries[2]["api"], "openai-responses");
        assert!(entries[2].get("baseUrl").is_none());

        let settings: Value = serde_json::from_str(&text_of(&plan, SETTINGS)).unwrap();
        assert_eq!(
            settings,
            json!({ "defaultProvider": "alloto", "defaultModel": "deepseek-sample" })
        );
        assert!(!text_of(&plan, SETTINGS).contains(KEY));
        assert!(!folder(&context).join("auth.json").exists());
        assert!(!models_file.exists() && !settings_file.exists());
    }

    #[test]
    fn the_key_is_escaped_so_pi_reads_it_back_unchanged() {
        let models = [Model {
            id: "plain-model".to_owned(),
            name: None,
        }];
        for (key, escaped) in [
            ("plain-key", "plain-key"),
            ("sk-$-key", "sk-$$-key"),
            ("$HOME", "$$HOME"),
            ("!run-command", "$!run-command"),
            ("!a$b!c$$", "$!a$$b!c$$$$"),
            ("a!b", "a!b"),
            ("a$!b", "a$$!b"),
        ] {
            let (_temp, context) = home(&[]);
            let plan = plan_with(&context, key, &models).unwrap();
            let value: Value = serde_json::from_str(&text_of(&plan, MODELS)).unwrap();
            let written = value["providers"]["alloto"]["apiKey"].as_str().unwrap();
            assert_eq!(written, escaped, "{key}");
            assert!(!written.starts_with('!'), "{key}");
            assert_eq!(pi_resolved(written), key, "{key}");
        }
    }

    #[test]
    fn the_plan_keeps_comments_other_providers_and_other_settings() {
        let before_models = "{\n  // kept from the user\n  \"$schema\": \"https://pi.dev/schemas/models.schema.json\",\n  \"providers\": {\n    \"ollama\": {\n      \"baseUrl\": \"http://localhost:11434/v1\",\n      \"api\": \"openai-completions\",\n      \"apiKey\": \"ollama\",\n      \"models\": [{ \"id\": \"qwen-sample\" }]\n    }\n  }\n}\n";
        let before_settings = "{\n  \"theme\": \"dark\",\n  \"defaultProvider\": \"ollama\",\n  \"defaultModel\": \"qwen-sample\",\n  \"defaultThinkingLevel\": \"high\"\n}\n";
        let (_temp, context) = home(&[(MODELS, before_models), (SETTINGS, before_settings)]);
        let plan = plan_for(&context).unwrap();

        let models = text_of(&plan, MODELS);
        assert!(models.contains("// kept from the user"));
        assert!(models.contains("\"$schema\""));
        let value = parse_models(&models);
        assert_eq!(
            value["providers"]["ollama"]["models"][0]["id"],
            "qwen-sample"
        );
        assert_eq!(
            value["providers"]["alloto"]["baseUrl"],
            "https://api.alloto.ai/v1"
        );
        assert_eq!(
            value["providers"]["alloto"]["models"]
                .as_array()
                .unwrap()
                .len(),
            3
        );

        let settings: Value = serde_json::from_str(&text_of(&plan, SETTINGS)).unwrap();
        assert_eq!(settings["theme"], "dark");
        assert_eq!(settings["defaultThinkingLevel"], "high");
        assert_eq!(settings["defaultProvider"], "alloto");
        assert_eq!(settings["defaultModel"], "deepseek-sample");
    }

    #[test]
    fn undo_restores_the_original_entries_and_keeps_later_edits() {
        let before_models = "{\n  // kept from the user\n  \"providers\": {\n    \"ollama\": { \"baseUrl\": \"http://localhost:11434/v1\" }\n  }\n}\n";
        let before_settings = "{\n  \"theme\": \"dark\",\n  \"defaultProvider\": \"ollama\",\n  \"defaultModel\": \"qwen-sample\"\n}\n";
        let (_temp, context) = home(&[(MODELS, before_models), (SETTINGS, before_settings)]);
        let plan = plan_for(&context).unwrap();

        let restored_models = undone_text(
            &text_of(&plan, MODELS),
            Some(before_models),
            &managed_of(&plan, MODELS),
        )
        .unwrap();
        assert!(restored_models.contains("// kept from the user"));
        let value = parse_models(&restored_models);
        assert_eq!(
            value["providers"]["ollama"]["baseUrl"],
            "http://localhost:11434/v1"
        );
        assert!(value["providers"].get("alloto").is_none());
        assert_eq!(parse_models(&restored_models), parse_models(before_models));

        let restored_settings = undone_text(
            &text_of(&plan, SETTINGS),
            Some(before_settings),
            &managed_of(&plan, SETTINGS),
        )
        .unwrap();
        let settings: Value = serde_json::from_str(&restored_settings).unwrap();
        assert_eq!(settings["theme"], "dark");
        assert_eq!(settings["defaultProvider"], "ollama");
        assert_eq!(settings["defaultModel"], "qwen-sample");
        assert_eq!(
            settings,
            serde_json::from_str::<Value>(before_settings).unwrap()
        );
    }

    #[test]
    fn a_pre_existing_alloto_entry_comes_back_word_for_word() {
        let before_models = "\u{feff}{\r\n  // mine\r\n  \"providers\": {\r\n    \"alloto\": {\r\n      // by hand\r\n      \"baseUrl\": \"https://mine.example/v1\",\r\n      \"models\": []\r\n    }\r\n  }\r\n}\r\n";
        let before_settings = "\u{feff}{\r\n  \"theme\": \"dark\",\r\n  \"defaultProvider\": \"alloto\",\r\n  \"defaultModel\": \"mine-model\"\r\n}\r\n";
        let (_temp, context) = home(&[(MODELS, before_models), (SETTINGS, before_settings)]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        assert!(models.starts_with('\u{feff}'));
        assert!(!models.replace("\r\n", "").contains('\n'), "line ends stay");
        assert!(!models.contains("by hand"));
        let settings = text_of(&plan, SETTINGS);
        assert!(settings.starts_with('\u{feff}'));
        assert!(!settings.replace("\r\n", "").contains('\n'));

        assert_eq!(
            undone_text(&models, Some(before_models), &managed_of(&plan, MODELS)).unwrap(),
            before_models
        );
        assert_eq!(
            undone_text(
                &settings,
                Some(before_settings),
                &managed_of(&plan, SETTINGS)
            )
            .unwrap(),
            before_settings
        );
    }

    #[test]
    fn a_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let settings = text_of(&plan, SETTINGS);
        assert_eq!(undone_text(&models, None, &managed_of(&plan, MODELS)), None);
        assert_eq!(
            undone_text(&settings, None, &managed_of(&plan, SETTINGS)),
            None
        );

        // A setting and a provider the user added after replacing keep the file.
        let more_models = models.replacen(
            "\"providers\": {",
            "\"providers\": {\n    \"mine\": { \"baseUrl\": \"https://mine.example/v1\" },",
            1,
        );
        let left = undone_text(&more_models, None, &managed_of(&plan, MODELS)).unwrap();
        let value = parse_models(&left);
        assert!(value["providers"].get("alloto").is_none());
        assert!(value["providers"].get("mine").is_some());
        let more_settings = settings.replacen('{', "{\n  \"theme\": \"dark\",", 1);
        let left = undone_text(&more_settings, None, &managed_of(&plan, SETTINGS)).unwrap();
        let value: Value = serde_json::from_str(&left).unwrap();
        assert_eq!(value["theme"], "dark");
        assert!(value.get("defaultProvider").is_none());
        assert!(value.get("defaultModel").is_none());

        // A comment the user added to a models.json Alloto made is kept too.
        let commented = format!("// my note\n{models}");
        let left = undone_text(&commented, None, &managed_of(&plan, MODELS)).unwrap();
        assert!(left.contains("// my note"));
        assert!(!left.contains("api.alloto.ai"));
    }

    #[test]
    fn an_empty_file_is_filled_and_restored_to_its_exact_bytes() {
        let (_temp, context) = home(&[(MODELS, ""), (SETTINGS, "")]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let settings = text_of(&plan, SETTINGS);
        assert_eq!(
            parse_models(&models)["providers"]["alloto"]["baseUrl"],
            "https://api.alloto.ai/v1"
        );
        let value: Value = serde_json::from_str(&settings).unwrap();
        assert_eq!(value["defaultProvider"], "alloto");
        assert_eq!(
            undone_text(&models, Some(""), &managed_of(&plan, MODELS)).unwrap(),
            ""
        );
        assert_eq!(
            undone_text(&settings, Some(""), &managed_of(&plan, SETTINGS)).unwrap(),
            ""
        );
    }

    #[test]
    fn bom_and_crlf_survive_a_write_and_an_undo() {
        let empty_object = "\u{feff}{\r\n}\r\n";
        let (_temp, context) = home(&[(MODELS, empty_object), (SETTINGS, empty_object)]);
        let plan = plan_for(&context).unwrap();
        for suffix in [MODELS, SETTINGS] {
            let text = text_of(&plan, suffix);
            assert!(text.starts_with('\u{feff}'), "{suffix}");
            assert!(!text.replace("\r\n", "").contains('\n'), "{suffix}");
        }
        let models = text_of(&plan, MODELS);
        assert_eq!(
            parse_models(&models)["providers"]["alloto"]["baseUrl"],
            "https://api.alloto.ai/v1"
        );
        assert_eq!(
            undone_text(&models, Some(empty_object), &managed_of(&plan, MODELS)).unwrap(),
            empty_object
        );
        let settings = text_of(&plan, SETTINGS);
        assert_eq!(
            undone_text(&settings, Some(empty_object), &managed_of(&plan, SETTINGS)).unwrap(),
            empty_object
        );
    }

    #[test]
    fn undo_keeps_a_later_provider_or_default_the_user_chose() {
        let before_models =
            "{\n  \"providers\": { \"mine\": { \"baseUrl\": \"https://mine.example/v1\" } }\n}\n";
        let before_settings = "{\n  \"theme\": \"dark\",\n  \"defaultProvider\": \"ollama\",\n  \"defaultModel\": \"qwen-sample\"\n}\n";
        let (_temp, context) = home(&[(MODELS, before_models), (SETTINGS, before_settings)]);
        let plan = plan_for(&context).unwrap();
        let models = text_of(&plan, MODELS);
        let settings = text_of(&plan, SETTINGS);
        let parse_settings = |text: &str| -> Value { serde_json::from_str(text).unwrap() };

        // The provider now points elsewhere: it and the model list are theirs.
        let theirs = models.replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1");
        assert_eq!(
            undone_text(&theirs, Some(before_models), &managed_of(&plan, MODELS)).unwrap(),
            theirs
        );

        // Another default provider and another model: neither is touched.
        let other = settings
            .replace("\"alloto\"", "\"openai\"")
            .replace("\"deepseek-sample\"", "\"gpt-other\"");
        assert_eq!(
            undone_text(&other, Some(before_settings), &managed_of(&plan, SETTINGS)).unwrap(),
            other
        );

        // Another default provider keeps its model, even when the model ID is
        // still Alloto's: the pair is one selection and stays byte for byte.
        let switched = settings.replace("\"alloto\"", "\"openai\"");
        assert_eq!(
            undone_text(
                &switched,
                Some(before_settings),
                &managed_of(&plan, SETTINGS)
            )
            .unwrap(),
            switched
        );

        // Still Alloto but another Alloto model: it is part of the connection.
        let another = settings.replace("deepseek-sample", "gpt-sample");
        let left = undone_text(
            &another,
            Some(before_settings),
            &managed_of(&plan, SETTINGS),
        )
        .unwrap();
        assert_eq!(parse_settings(&left), parse_settings(before_settings));

        // The provider was deleted by hand while another stayed.
        let gone =
            "{\n  \"providers\": { \"mine\": { \"baseUrl\": \"https://mine.example/v1\" } }\n}\n";
        let left = undone_text(gone, Some(before_models), &managed_of(&plan, MODELS)).unwrap();
        assert!(left.contains("mine.example"));
        assert!(!left.contains("alloto"));
    }

    #[test]
    fn undo_keeps_both_defaults_when_another_provider_uses_the_same_model_id() {
        let before_settings = "{\n  \"theme\": \"dark\",\n  \"defaultProvider\": \"ollama\",\n  \"defaultModel\": \"qwen-sample\"\n}\n";
        let (_temp, context) = home(&[(SETTINGS, before_settings)]);
        let plan = plan_for(&context).unwrap();

        // The user chose another provider whose model has Alloto's default
        // model ID. The provider and model are one selection, so both stay as
        // the user wrote them, byte for byte.
        let switched = "{\r\n  \"theme\": \"dark\",\r\n  \"defaultProvider\": \"openai\",\r\n  \"defaultModel\": \"deepseek-sample\"\r\n}\r\n";
        assert_eq!(
            undone(
                switched.as_bytes(),
                Some(before_settings.as_bytes()),
                &managed_of(&plan, SETTINGS)
            )
            .unwrap(),
            switched.as_bytes()
        );

        // The same selection in settings Alloto created is not half-removed.
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let switched = text_of(&plan, SETTINGS).replace("\"alloto\"", "\"openai\"");
        assert_eq!(
            undone_text(&switched, None, &managed_of(&plan, SETTINGS)).unwrap(),
            switched
        );
    }

    #[test]
    fn bytes_pi_could_not_read_are_refused_and_left_untouched() {
        for (name, text, allow_comments) in [
            (MODELS, "{ broken", true),
            (
                MODELS,
                "{\n  \"providers\": {\n    \"x\": {}, // trailing comma\n  },\n}\n",
                true,
            ),
            (MODELS, "{ \"providers\": { 'x': {} } }", true),
            (MODELS, "{ 'providers': {} }", true),
            (
                SETTINGS,
                "{\n  // comments are not JSON\n  \"theme\": \"dark\"\n}\n",
                false,
            ),
            (SETTINGS, "{ broken", false),
        ] {
            let (_temp, context) = home(&[(MODELS, "{}"), (SETTINGS, "{}")]);
            let path = folder(&context).join(name);
            std::fs::write(&path, text).unwrap();
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidConfig, "{name}: {text}");
            assert!(error.path.unwrap_or_default().ends_with(name));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
            let other = if name == MODELS { SETTINGS } else { MODELS };
            assert_eq!(
                std::fs::read_to_string(folder(&context).join(other)).unwrap(),
                "{}",
                "the other file is left alone too"
            );
            let _ = allow_comments;
        }

        // A file pi cannot read as UTF-8 is refused before any change.
        let (_temp, context) = home_bytes(&[(MODELS, vec![0xff, 0xfe])]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert_eq!(
            std::fs::read(folder(&context).join(MODELS)).unwrap(),
            vec![0xff, 0xfe]
        );
    }

    #[test]
    fn an_enabled_models_list_that_leaves_alloto_out_is_a_conflict() {
        let excluded = "{\n  \"enabledModels\": [\"ollama/*\"]\n}\n";
        let (_temp, context) = home(&[(SETTINGS, excluded)]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.path.unwrap().ends_with(SETTINGS));
        assert_eq!(
            std::fs::read_to_string(folder(&context).join(SETTINGS)).unwrap(),
            excluded
        );
        assert!(!folder(&context).join(MODELS).exists());

        for covered in [
            "{\n  \"enabledModels\": [\"alloto/*\"]\n}\n",
            "{\n  \"enabledModels\": [\"*sample*\"]\n}\n",
            "{\n  \"enabledModels\": [\"claude-sample\", \"deepseek-sample:high\"]\n}\n",
            "{\n  \"enabledModels\": []\n}\n",
            "{\n  \"theme\": \"dark\"\n}\n",
        ] {
            let (_temp, context) = home(&[(SETTINGS, covered)]);
            assert!(plan_for(&context).is_ok(), "{covered}");
        }

        let malformed = "{\n  \"enabledModels\": \"alloto/*\"\n}\n";
        let (_temp, context) = home(&[(SETTINGS, malformed)]);
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);
    }

    #[test]
    fn undo_refuses_a_file_that_became_unreadable_for_pi() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let settings = text_of(&plan, SETTINGS);
        let broken = format!("// note\n{settings}");
        let error = restore(broken.as_bytes(), None, &managed_of(&plan, SETTINGS)).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        let models = text_of(&plan, MODELS);
        let broken = models.replacen(
            "\"providers\": {",
            "\"providers\": {\n    // x\n    \"x\": {}, ,",
            1,
        );
        // Doc itself cannot read that either.
        let error = restore(broken.as_bytes(), None, &managed_of(&plan, MODELS)).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
    }

    #[test]
    fn the_folder_follows_the_client_directory_override() {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let mut context = test_context("pi", &home, &temp.path().join("state"), Platform::MacOs);
        assert_eq!(folder(&context), home.join(".pi/agent"));
        let custom = temp.path().join("custom-pi-agent");
        let key: &'static str = Box::leak(context.client.as_str().to_owned().into_boxed_str());
        context.dirs.insert(key, custom.clone());
        assert_eq!(folder(&context), custom);
        assert_eq!(
            paths(&context),
            [custom.join(MODELS), custom.join(SETTINGS)]
        );
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, custom.join(MODELS));
        assert_eq!(plan.writes[1].path, custom.join(SETTINGS));
        assert!(!home.join(".pi/agent/models.json").exists());
    }

    #[test]
    fn windows_platform_keeps_the_pi_agent_folder_under_the_home() {
        let temp = test_tempdir();
        let home = temp.path().join("Users").join("someone");
        let context = test_context("pi", &home, &temp.path().join("state"), Platform::Windows);
        assert_eq!(path(&context), home.join(".pi/agent/models.json"));
        assert_eq!(
            paths(&context),
            [
                home.join(".pi/agent/models.json"),
                home.join(".pi/agent/settings.json")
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
}
