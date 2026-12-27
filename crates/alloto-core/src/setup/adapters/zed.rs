//! Zed: an OpenAI-compatible provider in `settings.json` and the default model.
//!
//! Zed's settings file is JSON with comments. Alloto writes only
//! `language_models.openai_compatible.Alloto` and `agent.default_model`;
//! comments, key order, other settings and line ends stay as they were.
//!
//! Zed keeps the API key in the system keychain, never in this file. Alloto
//! writes no credential here and never reads or changes the keychain or any
//! other sign-in state; the user pastes the key into Zed's own provider page.
//!
//! GPT models need the Responses API, which Zed selects when a model's
//! `capabilities.chat_completions` is false. The remaining capability fields are
//! written at Zed's defaults; every other model keeps Zed's default chat
//! completions behaviour. The provider key is `Alloto`, with Zed's capital A.

use super::model_settings::Format::Zed as ModelSettings;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::jsonc::{Kind, same_layout_ignoring_whitespace};
use super::super::types::Model;
use super::{
    Doc, ErrorCode, Issue, ManagedField, ManagedFormat, Plan, TargetContext, Wire, decode_text,
    encode, ensure_object, json_error, jsonc_parse_issue, load_jsonc_snapshot, managed,
    managed_value_hash, read_jsonc,
};

const PROVIDER: &str = "Alloto";
const PROVIDER_PATH: [&str; 3] = ["language_models", "openai_compatible", PROVIDER];
const PROVIDER_ADDRESS_PATH: [&str; 4] =
    ["language_models", "openai_compatible", PROVIDER, "api_url"];
const PROVIDER_FIELD: &str = "language_models.openai_compatible.Alloto";
const DEFAULT_MODEL_PATH: [&str; 2] = ["agent", "default_model"];
const DEFAULT_MODEL_FIELD: &str = "agent.default_model";
const CONTEXT_WINDOW: u32 = 200_000;
const MAX_OUTPUT_TOKENS: u32 = 32_000;

/// Zed's configuration folder. The path layer resolves the platform rules:
/// `~/.config/zed` on macOS, `%APPDATA%\Zed` on Windows, and
/// `XDG_CONFIG_HOME/zed` on Linux when that variable is absolute.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.zed_config_dir()
}

/// The file Alloto changes.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    context.zed_settings_path()
}

/// Every file Alloto may change for Zed.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 1] {
    [path(context)]
}

/// Alloto's address in Zed's settings, if it is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let document = read_jsonc(&path(context)).ok()?;
    document.get_str(&PROVIDER_ADDRESS_PATH).map(str::to_owned)
}

fn conflict(path: &Path, message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string())
}

/// Refuse settings Alloto cannot edit without losing another shape. Nothing has
/// been written when this runs.
fn validate_shape(document: &Doc, path: &Path) -> Result<(), Issue> {
    if document.member_names().is_none() {
        return Err(conflict(
            path,
            "Zed's settings file is not a JSON object; nothing was changed.",
        ));
    }
    let is_object = |path: &[&str]| {
        document
            .get(path)
            .is_none_or(|node| matches!(node.kind, Kind::Object(_)))
    };
    if !is_object(&["language_models"]) {
        return Err(conflict(
            path,
            "Zed's language_models setting has an unexpected layout; nothing was changed.",
        ));
    }
    if !is_object(&["language_models", "openai_compatible"]) {
        return Err(conflict(
            path,
            "Zed's list of OpenAI-compatible providers has an unexpected layout; nothing was changed.",
        ));
    }
    if !is_object(&["agent"]) {
        return Err(conflict(
            path,
            "Zed's agent settings have an unexpected layout; nothing was changed.",
        ));
    }
    Ok(())
}

/// Zed's defaults for an OpenAI-compatible model. Only GPT models override
/// `chat_completions` to route them through the Responses API; the whole map is
/// written there so the choice does not depend on defaults changing later.
fn capabilities(chat_completions: bool) -> Value {
    json!({
        "tools": true,
        "images": false,
        "parallel_tool_calls": false,
        "prompt_cache_key": false,
        "chat_completions": chat_completions,
        "interleaved_reasoning": false,
        "max_tokens_parameter": false,
    })
}

fn available_model(model: &Model) -> Value {
    let mut entry = json!({
        "name": model.id.as_str(),
        "display_name": model.name.as_deref().unwrap_or(model.id.as_str()),
        "max_tokens": CONTEXT_WINDOW,
        "max_output_tokens": MAX_OUTPUT_TOKENS,
    });
    if model.id.starts_with("gpt-") {
        entry["capabilities"] = capabilities(false);
    }
    entry
}

/// Alloto's provider block. The key is deliberately absent: Zed keeps it in the
/// system keychain.
fn provider(wire: &Wire<'_>, base: &str) -> Value {
    let models: Vec<Value> = wire.models.iter().map(available_model).collect();
    json!({
        "api_url": base,
        "available_models": models,
    })
}

/// The canonical JSON text of a value. Whitespace and object key order do not
/// change it: a clone is sorted recursively by key, so ownership follows the
/// applied value however an app orders its objects. Arrays keep their order,
/// and the document the user has on disk is never rewritten to hash it.
fn canonical(value: &Value) -> String {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    serde_json::to_string(&sorted).expect("a JSON value always serializes")
}

/// The value at `path` as strict JSON. JSON5-only edits inside it (comments,
/// single quotes, trailing commas) do not parse here and count as the user's
/// change, so undo keeps them instead of rewriting the block.
fn node_value(document: &Doc, path: &[&str]) -> Option<Value> {
    let node = document.get(path)?;
    let text = document.source().get(node.start..node.end)?;
    serde_json::from_str(text).ok()
}

/// Whether the value at `path` is still exactly what Alloto wrote.
fn node_is_written(document: &Doc, path: &[&str], field: &ManagedField) -> bool {
    node_value(document, path)
        .is_some_and(|value| managed_value_hash(&canonical(&value)) == field.value_hash)
}

const PLAN_INVALID: &str =
    "Zed's settings file is not valid JSON that Alloto can edit safely; nothing was changed.";
const UNDO_INVALID: &str =
    "Zed's settings file is no longer valid JSON that Alloto can edit safely; nothing was changed.";
const BASELINE_INVALID: &str = "The recorded original Zed settings file is not valid JSON that Alloto can edit safely; nothing was changed.";
const EDIT_FAILED: &str = "Zed's settings file could not be edited safely; nothing was changed.";

/// An invalid file is a Conflict, never an InvalidConfig: the user's file is
/// left byte-for-byte as it was.
fn file_issue(mut issue: Issue, path: Option<&Path>, message: &str) -> Issue {
    if issue.code == ErrorCode::InvalidConfig {
        issue.code = ErrorCode::Conflict;
        issue.message = message.to_owned();
    }
    if issue.path.is_none()
        && let Some(path) = path
    {
        issue.path = Some(path.display().to_string());
    }
    issue
}

fn plan_invalid(path: &Path, issue: Issue) -> Issue {
    file_issue(issue, Some(path), PLAN_INVALID)
}

fn plan_edit(path: &Path, issue: Issue) -> Issue {
    file_issue(issue, Some(path), EDIT_FAILED)
}

fn undo_edit(issue: Issue) -> Issue {
    file_issue(issue, None, EDIT_FAILED)
}

pub(super) fn plan(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let path = path(context);
    let base = wire.openai_base();
    let model = wire.primary_model()?.to_owned();
    let (snapshot, mut document) =
        load_jsonc_snapshot(&path).map_err(|issue| plan_invalid(&path, issue))?;
    validate_shape(&document, &path)?;

    let mut provider_value = provider(wire, &base);
    ModelSettings.carry(&document, &PROVIDER_PATH, &mut provider_value)?;
    let default_value = json!({ "provider": PROVIDER, "model": model.as_str() });
    ensure_object(&mut document, &["language_models", "openai_compatible"])
        .map_err(|issue| plan_edit(&path, at_path(path.as_path(), issue)))?;
    document
        .set(&PROVIDER_PATH, &provider_value)
        .map_err(|error| plan_edit(&path, json_error(&path, error)))?;
    ensure_object(&mut document, &["agent"])
        .map_err(|issue| plan_edit(&path, at_path(path.as_path(), issue)))?;
    document
        .set(&DEFAULT_MODEL_PATH, &default_value)
        .map_err(|error| plan_edit(&path, json_error(&path, error)))?;

    let managed = vec![
        managed(PROVIDER_FIELD, &canonical(&provider_value)),
        managed(DEFAULT_MODEL_FIELD, &canonical(&default_value)),
    ];
    Ok(Plan::default().write_snapshot(
        path,
        encode(&document),
        // No credential is written. Zed reads the key from the OS keychain.
        false,
        &snapshot,
        ManagedFormat::Zed,
        managed,
    ))
}

fn at_path(path: &Path, mut issue: Issue) -> Issue {
    if issue.path.is_none() {
        issue.path = Some(path.display().to_string());
    }
    issue
}

fn is_blank_json(text: &str) -> bool {
    text.strip_prefix('\u{feff}')
        .unwrap_or(text)
        .trim()
        .is_empty()
}

/// A blank baseline has no JSON document to put values back from.
fn parse_baseline(bytes: &[u8]) -> Result<Option<Doc>, Issue> {
    let text = decode_text(bytes).map_err(|issue| file_issue(issue, None, BASELINE_INVALID))?;
    if is_blank_json(&text) {
        return Ok(None);
    }
    Doc::parse(&text)
        .map(Some)
        .map_err(jsonc_parse_issue)
        .map_err(|issue| file_issue(issue, None, BASELINE_INVALID))
}

fn parse_current(bytes: &[u8]) -> Result<Doc, Issue> {
    let text = decode_text(bytes).map_err(|issue| file_issue(issue, None, UNDO_INVALID))?;
    Doc::parse(&text)
        .map_err(jsonc_parse_issue)
        .map_err(|issue| file_issue(issue, None, UNDO_INVALID))
}

/// The two fields a Zed record owns. The module is new, so there is no older
/// record shape to keep; anything else is refused safely without writing.
fn ownership(managed: &[ManagedField]) -> Result<(&ManagedField, &ManagedField), Issue> {
    if managed.len() != 2 {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let provider = managed
        .iter()
        .find(|field| field.path == PROVIDER_FIELD)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    let default = managed
        .iter()
        .find(|field| field.path == DEFAULT_MODEL_FIELD)
        .ok_or_else(|| Issue::code(ErrorCode::RecoveryRequired))?;
    Ok((provider, default))
}

/// Whether any comment remains in JSONC source. Strings are skipped so a URL
/// like `https://` is not mistaken for one.
fn has_comments(source: &str) -> bool {
    let bytes = source.as_bytes();
    let mut index = 0;
    let mut quote = 0u8;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote != 0 {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == quote {
                quote = 0;
            }
        } else {
            match byte {
                b'"' | b'\'' => quote = byte,
                b'/' if matches!(bytes.get(index + 1), Some(b'/' | b'*')) => return true,
                _ => {}
            }
        }
        index += 1;
    }
    false
}

/// An object Alloto created that is now empty and holds no comment of the
/// user's. Only such containers are tidied away on undo.
fn removable_empty_object(document: &Doc, path: &[&str]) -> bool {
    let Some(node) = document.get(path) else {
        return false;
    };
    let Kind::Object(members) = &node.kind else {
        return false;
    };
    members.is_empty()
        && document.source()[node.start + 1..node.end - 1]
            .trim()
            .is_empty()
}

/// Take Alloto's provider and default model back out of `settings.json`.
///
/// A field is Alloto's only while its whole value still equals the value
/// recorded at plan time: the complete provider block (address and model list)
/// and the complete default selection. A user's later edit to either is kept,
/// including a model appended to the provider, adjusted model metadata, or a
/// different default model inside Alloto. A retained Alloto default keeps its
/// provider block: only an older provider block from the baseline may come
/// back in its place, so the default is never orphaned. Original values come
/// back word for word from the baseline; unchanged fields give back the
/// baseline exactly. `None` means the file goes away altogether.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let (provider_field, default_field) = ownership(managed)?;
    let mut document = parse_current(current)?;
    let before = baseline.map(parse_baseline).transpose()?.flatten();
    if document.member_names().is_none() {
        return Err(Issue::new(
            ErrorCode::Conflict,
            "Zed's settings file is no longer a JSON object; nothing was changed.",
        ));
    }

    let provider_ours = document.get(&PROVIDER_PATH).is_some()
        && node_is_written(&document, &PROVIDER_PATH, provider_field);
    let default_ours = document.get(&DEFAULT_MODEL_PATH).is_some()
        && node_is_written(&document, &DEFAULT_MODEL_PATH, default_field);
    // A default the user changed but that still names Alloto needs its
    // provider block retained, or the pair would point at nothing.
    let retained_alloto_default = !default_ours
        && document.get_str(&["agent", "default_model", "provider"]) == Some(PROVIDER);

    let mut changed = false;
    if retained_alloto_default {
        // Only an older provider from the baseline can replace Alloto's block;
        // removing it would orphan the retained default.
        if provider_ours
            && before
                .as_ref()
                .is_some_and(|before| before.get(&PROVIDER_PATH).is_some())
        {
            document
                .put_back(&PROVIDER_PATH, before.as_ref())
                .map_err(|error| undo_edit(jsonc_parse_issue(error)))?;
            changed = true;
        }
    } else {
        if provider_ours {
            document
                .put_back(&PROVIDER_PATH, before.as_ref())
                .map_err(|error| undo_edit(jsonc_parse_issue(error)))?;
            changed = true;
        }
        if default_ours {
            document
                .put_back(&DEFAULT_MODEL_PATH, before.as_ref())
                .map_err(|error| undo_edit(jsonc_parse_issue(error)))?;
            changed = true;
        }
    }

    if !changed {
        // Every Alloto field and every later user edit stays exactly as it is.
        return Ok(Some(current.to_vec()));
    }

    // Remove the empty maps Alloto added, deepest first. A map that existed in
    // the baseline stays, and so does one holding a comment the user wrote.
    for container in [
        &["language_models", "openai_compatible"][..],
        &["language_models"][..],
        &["agent"][..],
    ] {
        if removable_empty_object(&document, container)
            && before
                .as_ref()
                .is_none_or(|before| before.get(container).is_none())
        {
            document
                .remove(container)
                .map_err(|error| undo_edit(jsonc_parse_issue(error)))?;
        }
    }

    let restored = encode(&document);
    let empty_root = document
        .member_names()
        .is_some_and(|mut names| names.next().is_none());
    if let Some(original_bytes) = baseline {
        let original_text = decode_text(original_bytes)
            .map_err(|issue| file_issue(issue, None, BASELINE_INVALID))?;
        if is_blank_json(&original_text) {
            return Ok(Some(if empty_root && !has_comments(document.source()) {
                original_bytes.to_vec()
            } else {
                restored
            }));
        }
        // Taking our entries out can leave layout whitespace behind. When
        // nothing outside strings and comments differs except layout
        // whitespace from what the user had, give back the original bytes
        // exactly.
        if same_layout_ignoring_whitespace(&String::from_utf8_lossy(&restored), &original_text) {
            return Ok(Some(original_bytes.to_vec()));
        }
        return Ok(Some(restored));
    }
    Ok(if empty_root && !has_comments(document.source()) {
        None
    } else {
        Some(restored)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const MAC: &str = ".config/zed/settings.json";

    fn home_at(platform: Platform) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("zed", &home, &temp.path().join("state"), platform);
        (temp, context)
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let (temp, context) = home_at(Platform::MacOs);
        for (relative, text) in files {
            write_file(&context.home.join(relative), text.as_bytes());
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
            context,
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

    /// What a write leaves in its only file, with its managed fields.
    fn written(context: &TargetContext) -> (String, Vec<u8>, Vec<ManagedField>) {
        let plan = plan_for(context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(
            !write.private,
            "Zed settings holds no key; the key lives in the keychain"
        );
        assert_eq!(write.format, ManagedFormat::Zed);
        assert_eq!(write.path, path(context));
        let text = String::from_utf8(write.bytes.clone()).unwrap();
        (text, write.bytes.clone(), write.managed.clone())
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

    fn assert_no_key_material(bytes: &[u8], key: &str) {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(key), "the key must never be written");
        for forbidden in ["api_key", "apiKey", "Authorization", "Bearer"] {
            assert!(
                !text.contains(forbidden),
                "unexpected credential field {forbidden}: {text}"
            );
        }
    }

    fn line_bag(text: &str) -> Vec<String> {
        let mut lines: Vec<String> = text
            .lines()
            .map(|line| line.trim().trim_end_matches(',').trim_end().to_owned())
            .filter(|line| !line.is_empty())
            .collect();
        lines.sort();
        lines
    }

    /// Serialize a value with every object's keys reversed, recursively.
    /// Arrays keep their order.
    fn reversed_json(value: &Value) -> String {
        match value {
            Value::Object(map) => {
                let members: Vec<String> = map
                    .iter()
                    .rev()
                    .map(|(key, value)| {
                        format!(
                            "{}: {}",
                            serde_json::to_string(key).unwrap(),
                            reversed_json(value)
                        )
                    })
                    .collect();
                format!("{{ {} }}", members.join(", "))
            }
            Value::Array(items) => {
                let items: Vec<String> = items.iter().map(reversed_json).collect();
                format!("[{}]", items.join(", "))
            }
            other => serde_json::to_string(other).unwrap(),
        }
    }

    fn node_json(document: &Doc, path: &[&str]) -> Value {
        let node = document.get(path).unwrap();
        serde_json::from_str(&document.source()[node.start..node.end]).unwrap()
    }

    /// Replace the value at `path` with the same value whose object keys are
    /// in reverse order at every depth, as an app rewriting an unchanged
    /// block would. Everything outside the block stays byte-for-byte.
    fn reorder_block(text: &str, path: &[&str]) -> String {
        let document = Doc::parse(text).unwrap();
        let node = document.get(path).unwrap();
        let value = node_json(&document, path);
        format!(
            "{}{}{}",
            &document.source()[..node.start],
            reversed_json(&value),
            &document.source()[node.end..]
        )
    }

    #[test]
    fn a_new_file_gets_the_provider_and_default_model_without_the_key() {
        let (_temp, context) = home(&[]);
        let plan = plan_for(&context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert_eq!(write.path, context.home.join(MAC));
        assert!(!write.private);
        assert_eq!(write.format, ManagedFormat::Zed);
        assert_eq!(
            write
                .managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [PROVIDER_FIELD, DEFAULT_MODEL_FIELD]
        );
        assert!(!write.path.exists(), "planning does not write");
        assert_no_key_material(&write.bytes, KEY);

        let value: Value = serde_json::from_slice(&write.bytes).unwrap();
        assert_eq!(
            value["language_models"]["openai_compatible"]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["Alloto"],
            "the provider key keeps Zed's capital A"
        );
        let provider = &value["language_models"]["openai_compatible"]["Alloto"];
        assert_eq!(
            provider
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["api_url", "available_models"]
        );
        assert_eq!(provider["api_url"], "https://api.alloto.ai/v1");
        assert!(provider.get("api_key").is_none() && provider.get("apiKey").is_none());

        let models = provider["available_models"].as_array().unwrap();
        assert_eq!(models.len(), 3);
        assert_eq!(
            models[0],
            json!({
                "name": "deepseek-sample",
                "display_name": "DeepSeek Sample",
                "max_tokens": 200_000,
                "max_output_tokens": 32_000,
            })
        );
        assert_eq!(
            models[1],
            json!({
                "name": "claude-sample",
                "display_name": "Claude Sample",
                "max_tokens": 200_000,
                "max_output_tokens": 32_000,
            })
        );
        assert!(
            models[0].get("capabilities").is_none() && models[1].get("capabilities").is_none(),
            "non-GPT models keep Zed's default chat completions"
        );
        assert_eq!(
            models[2],
            json!({
                "name": "gpt-sample",
                "display_name": "gpt-sample",
                "max_tokens": 200_000,
                "max_output_tokens": 32_000,
                "capabilities": {
                    "tools": true,
                    "images": false,
                    "parallel_tool_calls": false,
                    "prompt_cache_key": false,
                    "chat_completions": false,
                    "interleaved_reasoning": false,
                    "max_tokens_parameter": false,
                },
            })
        );
        assert_eq!(
            value["agent"]["default_model"],
            json!({ "provider": "Alloto", "model": "deepseek-sample" })
        );
        let provider_text = canonical(&value["language_models"]["openai_compatible"]["Alloto"]);
        assert_eq!(
            write.managed[0].value_hash,
            managed_value_hash(&provider_text),
            "the provider hash proves the whole written block"
        );
        assert_ne!(
            write.managed[0].value_hash,
            managed_value_hash("https://api.alloto.ai/v1"),
            "the provider hash is not just the api_url"
        );
        let default_text = canonical(&value["agent"]["default_model"]);
        assert_eq!(
            write.managed[1].value_hash,
            managed_value_hash(&default_text),
            "the default hash proves the whole written selection"
        );
    }

    #[test]
    fn the_primary_model_becomes_the_default_and_other_keys_never_appear() {
        let models = [
            Model {
                id: "gpt-sample".to_owned(),
                name: Some("GPT Sample".to_owned()),
            },
            Model {
                id: "other-sample".to_owned(),
                name: None,
            },
        ];
        for key in [KEY, "another-synthetic-wire-key"] {
            let (_temp, context) = home(&[]);
            let plan = plan_with(&context, key, &models).unwrap();
            let [write] = plan.writes.as_slice() else {
                panic!("{plan:?}");
            };
            assert_no_key_material(&write.bytes, key);
            let value: Value = serde_json::from_slice(&write.bytes).unwrap();
            assert_eq!(
                value["agent"]["default_model"],
                json!({ "provider": "Alloto", "model": "gpt-sample" })
            );
            let available =
                &value["language_models"]["openai_compatible"]["Alloto"]["available_models"];
            assert_eq!(available[0]["display_name"], "GPT Sample");
            assert_eq!(available[0]["capabilities"]["chat_completions"], false);
            assert_eq!(available[1]["display_name"], "other-sample");
            assert!(available[1].get("capabilities").is_none());
        }
    }

    #[test]
    fn the_fixtures_are_what_a_write_produces_and_an_undo_takes_back() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zed");
        for (case, platform, relative) in [
            ("commented-settings", Platform::MacOs, MAC),
            (
                "windows-crlf-bom",
                Platform::Windows,
                "AppData/Roaming/Zed/settings.json",
            ),
        ] {
            let read =
                |tree: &str| std::fs::read(fixtures.join(case).join(tree).join(relative)).unwrap();
            let before_bytes = read("before");
            let expected_bytes = read("expected");
            let before = String::from_utf8(before_bytes.clone()).unwrap();
            let expected = String::from_utf8(expected_bytes.clone()).unwrap();
            let temp = test_tempdir();
            let home = temp.path().join("home");
            let context = test_context("zed", &home, &temp.path().join("state"), platform);
            let target = path(&context);
            assert_eq!(target, home.join(relative), "{case}");
            write_file(&target, &before_bytes);

            let (text, bytes, managed) = written(&context);
            assert_no_key_material(&bytes, KEY);
            let shown = text.replace("https://api.alloto.ai/v1", "https://api.example.invalid/v1");
            assert_eq!(line_bag(&shown), line_bag(&expected), "{case}");
            assert_eq!(
                shown.starts_with('\u{feff}'),
                expected.starts_with('\u{feff}'),
                "{case}: BOM stays as it was"
            );
            if before.contains("\r\n") {
                assert!(
                    !shown.replace("\r\n", "").contains('\n'),
                    "{case}: line ends stay CRLF"
                );
            }

            let restored = undone(&bytes, Some(&before_bytes), &managed).unwrap();
            assert_eq!(restored, before_bytes, "{case}: undo restores exact bytes");
        }
    }

    #[test]
    fn plan_keeps_comments_other_providers_and_other_settings() {
        let before = "{\n  // Synthetic comment to keep.\n  \"theme\": \"One Dark\",\n  \"language_models\": {\n    \"openai_compatible\": {\n      \"Keep\": {\n        \"api_url\": \"https://keep.example.invalid/v1\",\n        \"available_models\": [],\n      },\n    },\n  },\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\n    \"inline_assistant_model\": { \"provider\": \"Keep\", \"model\": \"keep-inline\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        assert!(text.contains("// Synthetic comment to keep."));
        assert!(text.contains("\"theme\": \"One Dark\""));
        assert!(text.contains("\"Keep\": {"));
        assert!(text.contains("\"keep-inline\""));
        let document = Doc::parse(&text).unwrap();
        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));
        assert_eq!(
            document.get_str(&["language_models", "openai_compatible", "Keep", "api_url"]),
            Some("https://keep.example.invalid/v1")
        );
        assert_eq!(
            document.get_str(&["language_models", "openai_compatible", "Alloto", "api_url"]),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Alloto")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("deepseek-sample")
        );
        assert_eq!(
            document.get_str(&["agent", "inline_assistant_model", "model"]),
            Some("keep-inline")
        );
        assert_eq!(
            undone_text(&text, Some(before), &managed).as_deref(),
            Some(before)
        );
    }

    #[test]
    fn a_pre_existing_alloto_entry_comes_back_word_for_word() {
        let before = "\u{feff}{\r\n  // mine\r\n  \"language_models\": {\r\n    \"openai_compatible\": {\r\n      \"Alloto\": {\r\n        // by hand\r\n        \"api_url\": \"https://mine.example/v1\",\r\n        \"available_models\": [],\r\n      },\r\n    },\r\n  },\r\n  \"agent\": {\r\n    \"default_model\": { \"provider\": \"Alloto\", \"model\": \"mine-model\" },\r\n  },\r\n}\r\n";
        let (_temp, context) = home(&[(MAC, before)]);
        assert_eq!(
            address(&context).as_deref(),
            Some("https://mine.example/v1")
        );
        let (text, bytes, managed) = written(&context);
        assert!(!text.contains("by hand"));
        assert!(text.starts_with('\u{feff}'));
        assert!(!text.replace("\r\n", "").contains('\n'), "line ends stay");
        let document = Doc::parse(&text).unwrap();
        assert_eq!(
            document.get_str(&["language_models", "openai_compatible", "Alloto", "api_url"]),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            address(&context).as_deref(),
            Some("https://mine.example/v1"),
            "planning does not change what is read"
        );
        write_file(&path(&context), &bytes);
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        let restored = undone(&bytes, Some(before.as_bytes()), &managed).unwrap();
        assert_eq!(restored, before.as_bytes());
    }

    #[test]
    fn an_existing_string_default_model_is_replaced_and_put_back() {
        let before =
            "{\n  // keep\n  \"agent\": {\n    \"default_model\": \"legacy-shape\",\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        let document = Doc::parse(&text).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Alloto")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("deepseek-sample")
        );
        assert_eq!(
            undone_text(&text, Some(before), &managed).as_deref(),
            Some(before)
        );
    }

    #[test]
    fn empty_blank_and_comment_free_files_restore_exact_bytes() {
        let cases: &[&str] = &[
            "",
            " \r\n",
            "\u{feff}",
            "{}",
            "{}\n",
            "\u{feff}{\r\n}\r\n",
            "{\n  // keep\n}\n",
            "{\n  \"theme\": \"One Dark\",\n}\n",
        ];
        for before in cases {
            let (_temp, context) = home(&[(MAC, before)]);
            let (text, bytes, managed) = written(&context);
            let restored = undone(&bytes, Some(before.as_bytes()), &managed).unwrap();
            assert_eq!(restored, before.as_bytes(), "{before:?}");
            if before.starts_with('\u{feff}') {
                assert!(text.starts_with('\u{feff}'), "{before:?}");
            }
            if before.contains("\r\n") && !before.trim().is_empty() {
                assert!(!text.replace("\r\n", "").contains('\n'), "{before:?}");
            }
        }
    }

    #[test]
    fn undo_keeps_what_the_user_chose_later() {
        let before = "{\n  \"theme\": \"One Dark\",\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);

        // Another provider is the user's choice; Alloto's provider still goes.
        let other = text.replace("\"provider\": \"Alloto\"", "\"provider\": \"Keep\"");
        let left = undone_text(&other, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert!(
            document
                .get(&["language_models", "openai_compatible", "Alloto"])
                .is_none(),
            "{left}"
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("deepseek-sample")
        );
        assert!(left.contains("\"theme\": \"One Dark\""));

        // Another Alloto model is the user's later choice: it stays, and the
        // provider block it names stays with it so the pair stays coherent.
        let another = text.replace(
            "\"model\": \"deepseek-sample\"",
            "\"model\": \"gpt-sample\"",
        );
        let left = undone_text(&another, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Alloto")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("gpt-sample")
        );
        assert!(
            document
                .get(&["language_models", "openai_compatible", "Alloto"])
                .is_some(),
            "the retained default needs its provider: {left}"
        );
        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));

        // A provider pointed elsewhere is the user's and stays; the default
        // is still exactly what Alloto wrote, so the original comes back.
        let theirs = text.replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1");
        let left = undone_text(&theirs, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["language_models", "openai_compatible", "Alloto", "api_url"]),
            Some("https://elsewhere.example/v1")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("keep-model")
        );
        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));

        // Something the user added after the write stays.
        let added = text.replacen('{', "{\n  \"vim_mode\": true,", 1);
        let left = undone_text(&added, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert!(matches!(
            document.get(&["vim_mode"]).map(|node| &node.kind),
            Some(Kind::Bool(true))
        ));
        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep")
        );
        assert!(
            document
                .get(&["language_models", "openai_compatible", "Alloto"])
                .is_none()
        );
        assert!(!left.contains("api.alloto.ai"));

        // Gone by hand, with the default model left behind.
        let gone = "{\n  \"agent\": { \"default_model\": { \"provider\": \"Alloto\", \"model\": \"deepseek-sample\" } }\n}\n";
        let left = undone_text(gone, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("keep-model")
        );
    }

    #[test]
    fn a_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = home(&[]);
        let (text, _, managed) = written(&context);
        assert_eq!(undone_text(&text, None, &managed), None);

        // A setting the user added keeps the file without Alloto's entries.
        let more = text.replacen('{', "{\n  \"theme\": \"One Dark\",", 1);
        let left = undone_text(&more, None, &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));
        assert!(document.get(&["language_models"]).is_none());
        assert!(document.get(&["agent"]).is_none());
        assert!(!left.contains("api.alloto.ai"));
        assert!(!left.contains(KEY));

        // A comment the user added keeps the file too.
        let commented = format!("// my note\n{text}");
        let left = undone_text(&commented, None, &managed).unwrap();
        assert!(left.contains("// my note"));
        assert!(!left.contains("api.alloto.ai"));
        assert!(!left.contains("\"agent\""));
        assert!(!left.contains("\"language_models\""));

        // A default model switched to another provider stays for that model.
        let switched = text.replace("\"provider\": \"Alloto\"", "\"provider\": \"Keep\"");
        let left = undone_text(&switched, None, &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep")
        );
        assert!(document.get(&["language_models"]).is_none());
        assert!(!left.contains("api.alloto.ai"));
    }

    #[test]
    fn a_comment_inside_an_alloto_made_container_survives_undo() {
        let (_temp, context) = home(&[]);
        let (text, _, managed) = written(&context);
        let kept = text.replacen(
            "\"language_models\": {",
            "\"language_models\": {\n    // my note",
            1,
        );
        let left = undone_text(&kept, None, &managed).unwrap();
        assert!(left.contains("// my note"), "{left}");
        assert!(!left.contains("api.alloto.ai"), "{left}");
        assert!(!left.contains("\"Alloto\""), "{left}");
    }

    #[test]
    fn undo_preserves_a_modified_provider_block() {
        let before = "{\n  \"theme\": \"One Dark\",\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        let appended = text.replacen(
            "\"available_models\": [",
            "\"available_models\": [\n          { \"name\": \"user-added\", \"display_name\": \"User Added\", \"max_tokens\": 1000, \"max_output_tokens\": 1000 },",
            1,
        );
        let adjusted = text.replacen("\"max_tokens\": 200000", "\"max_tokens\": 123456", 1);
        let commented = text.replacen(
            "\"api_url\": \"https://api.alloto.ai/v1\",",
            "\"api_url\": \"https://api.alloto.ai/v1\", // my provider note",
            1,
        );
        for edited in [&appended, &adjusted, &commented] {
            let left = undone_text(edited, Some(before), &managed).unwrap();
            let document = Doc::parse(&left).unwrap();
            assert_eq!(
                document.get_str(&["language_models", "openai_compatible", "Alloto", "api_url"]),
                Some("https://api.alloto.ai/v1")
            );
            assert_eq!(
                document.get_str(&["agent", "default_model", "provider"]),
                Some("Keep"),
                "the unchanged default goes back"
            );
            assert_eq!(
                document.get_str(&["agent", "default_model", "model"]),
                Some("keep-model")
            );
            assert_eq!(document.get_str(&["theme"]), Some("One Dark"));
        }
        let appended_left = undone_text(&appended, Some(before), &managed).unwrap();
        assert!(appended_left.contains("\"user-added\""), "{appended_left}");
        let adjusted_left = undone_text(&adjusted, Some(before), &managed).unwrap();
        assert!(
            adjusted_left.contains("\"max_tokens\": 123456"),
            "{adjusted_left}"
        );
        let commented_left = undone_text(&commented, Some(before), &managed).unwrap();
        assert!(
            commented_left.contains("// my provider note"),
            "{commented_left}"
        );

        // A file Alloto made stays while a changed provider block is in it.
        let (_temp, context) = home(&[]);
        let (text, _, managed) = written(&context);
        let appended = text.replacen(
            "\"available_models\": [",
            "\"available_models\": [\n          { \"name\": \"user-added\", \"display_name\": \"User Added\", \"max_tokens\": 1000, \"max_output_tokens\": 1000 },",
            1,
        );
        let left = undone_text(&appended, None, &managed).expect("the file stays");
        assert!(left.contains("\"user-added\""), "{left}");
        assert!(left.contains("\"Alloto\""), "{left}");
        assert!(!left.contains("\"default_model\""), "{left}");
    }

    #[test]
    fn undo_treats_reordered_provider_and_default_objects_as_unchanged() {
        let before = "{\n  // mine\n  \"theme\": \"One Dark\",\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        // An app rewrites the two Alloto blocks with object keys in reverse
        // order at every depth: the provider's nested capability and model
        // objects and the default model. The values, strings and array order
        // are unchanged.
        let reordered = reorder_block(&reorder_block(&text, &PROVIDER_PATH), &DEFAULT_MODEL_PATH);
        assert_ne!(reordered, text);
        let original = Doc::parse(&text).unwrap();
        let changed = Doc::parse(&reordered).unwrap();
        let original_provider = node_json(&original, &PROVIDER_PATH);
        let changed_provider = node_json(&changed, &PROVIDER_PATH);
        assert_eq!(original_provider, changed_provider);
        let model_names = |value: &Value| -> Vec<String> {
            value["available_models"]
                .as_array()
                .unwrap()
                .iter()
                .map(|model| model["name"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            model_names(&changed_provider),
            ["deepseek-sample", "claude-sample", "gpt-sample"],
            "arrays keep their order"
        );
        assert_eq!(
            changed.get_str(&["agent", "default_model", "provider"]),
            Some("Alloto")
        );
        assert_eq!(
            changed.get_str(&["agent", "default_model", "model"]),
            Some("deepseek-sample")
        );

        // The reordered blocks are still Alloto's, so undo removes them and
        // gives back the original bytes.
        let left = undone_text(&reordered, Some(before), &managed).unwrap();
        assert!(!left.contains("\"Alloto\""), "{left}");
        assert_eq!(left, before);

        // A file Alloto made disappears when its reordered blocks are unchanged.
        let (_temp, context) = home(&[]);
        let (text, _, managed) = written(&context);
        let reordered = reorder_block(&reorder_block(&text, &PROVIDER_PATH), &DEFAULT_MODEL_PATH);
        assert_ne!(reordered, text);
        assert_eq!(undone_text(&reordered, None, &managed), None);

        // A real value edit inside a reordered block is still the user's and
        // stays; the untouched default still goes back.
        let before = "{\n  \"theme\": \"One Dark\",\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        let reordered = reorder_block(&reorder_block(&text, &PROVIDER_PATH), &DEFAULT_MODEL_PATH);
        let edited = reordered.replace("\"max_tokens\": 200000", "\"max_tokens\": 123456");
        assert_ne!(edited, reordered);
        let left = undone_text(&edited, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["language_models", "openai_compatible", "Alloto", "api_url"]),
            Some("https://api.alloto.ai/v1"),
            "a semantically edited provider block stays"
        );
        assert!(left.contains("\"max_tokens\": 123456"), "{left}");
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep"),
            "the unchanged default goes back"
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("keep-model")
        );
        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));
    }

    #[test]
    fn undo_preserves_a_modified_default_and_keeps_its_provider() {
        // Without a baseline, both the changed default and the provider it
        // still names stay, so the file does not disappear.
        let (_temp, context) = home(&[]);
        let (text, _, managed) = written(&context);
        let changed = text.replace(
            "\"model\": \"deepseek-sample\"",
            "\"model\": \"gpt-sample\"",
        );
        assert_ne!(changed, text);
        let left = undone_text(&changed, None, &managed).expect("the file stays");
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Alloto")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("gpt-sample")
        );
        assert_eq!(
            document.get_str(&["language_models", "openai_compatible", "Alloto", "api_url"]),
            Some("https://api.alloto.ai/v1"),
            "the retained default must not be orphaned"
        );

        // With an older non-Alloto default, the user's new default stays and
        // the provider stays because the default still names it.
        let before = "{\n  \"theme\": \"One Dark\",\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        let changed = text.replace(
            "\"model\": \"deepseek-sample\"",
            "\"model\": \"gpt-sample\"",
        );
        let left = undone_text(&changed, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Alloto")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("gpt-sample")
        );
        assert!(
            document
                .get(&["language_models", "openai_compatible", "Alloto"])
                .is_some()
        );
        assert_eq!(document.get_str(&["theme"]), Some("One Dark"));

        // An older Alloto provider comes back in place of the block Alloto
        // wrote; the user's changed default still names Alloto.
        let before = "{\n  \"language_models\": {\n    \"openai_compatible\": {\n      \"Alloto\": { \"api_url\": \"https://mine.example/v1\", \"available_models\": [] },\n    },\n  },\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Alloto\", \"model\": \"mine-model\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        let changed = text.replace(
            "\"model\": \"deepseek-sample\"",
            "\"model\": \"gpt-sample\"",
        );
        let left = undone_text(&changed, Some(before), &managed).unwrap();
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["language_models", "openai_compatible", "Alloto", "api_url"]),
            Some("https://mine.example/v1")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Alloto")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("gpt-sample")
        );
    }

    #[test]
    fn bytes_that_cannot_be_read_or_laid_out_safely_are_refused_untouched() {
        let broken = "{\n  // Synthetic broken sample.\n  \"theme\": \"One Dark\",\n";
        for text in [
            broken,
            "[]\n",
            "{\n  \"language_models\": [],\n}\n",
            "{\n  \"language_models\": { \"openai_compatible\": [] },\n}\n",
            "{\n  \"agent\": \"not-an-object\",\n}\n",
            "\"just-a-string\"\n",
        ] {
            let (_temp, context) = home(&[(MAC, text)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{text}");
            assert!(
                error
                    .path
                    .as_deref()
                    .is_some_and(|path| path.ends_with("settings.json")),
                "{text}: {:?}",
                error.path
            );
            assert_eq!(
                std::fs::read_to_string(context.home.join(MAC)).unwrap(),
                text,
                "nothing was changed"
            );
            assert!(!folder(&context).join("keymap.json").exists());
        }

        // Invalid UTF-8 is refused before any change.
        let (_temp, context) = home(&[]);
        let target = path(&context);
        write_file(&target, &[0xff, 0xfe]);
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(&target).unwrap(), [0xff, 0xfe]);

        // No models means no file is planned.
        let error = plan_with(&context, KEY, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::NoModels);
    }

    #[test]
    fn undo_refuses_unreadable_settings_baselines_and_malformed_records() {
        let (_temp, context) = home(&[]);
        let (_, bytes, managed) = written(&context);
        for broken in [
            b"{ broken".as_slice(),
            b"".as_slice(),
            b"[]".as_slice(),
            &[0xff, 0xfe][..],
        ] {
            let error = restore(broken, None, &managed).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{broken:?}");
        }
        for broken in [b"{ broken".as_slice(), &[0xff, 0xfe][..]] {
            let error = restore(&bytes, Some(broken), &managed).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{broken:?}");
        }
        for bad in [
            Vec::new(),
            vec![managed[0].clone()],
            vec![managed[1].clone()],
            vec![ManagedField {
                path: "wrong".to_owned(),
                value_hash: managed[0].value_hash.clone(),
            }],
        ] {
            let error = restore(&bytes, None, &bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::RecoveryRequired);
        }
        // A record with malformed hashes proves no ownership, so the file is
        // kept exactly as it is.
        let mut malformed_hashes = managed.clone();
        malformed_hashes[0].value_hash = "not-a-sha256".to_owned();
        malformed_hashes[1].value_hash = String::new();
        assert_eq!(
            restore(&bytes, None, &malformed_hashes).unwrap().as_deref(),
            Some(bytes.as_slice()),
            "an unreadable record leaves the file untouched"
        );
        // The untouched written file still undoes cleanly.
        assert_eq!(undone(&bytes, None, &managed), None);
    }

    #[test]
    fn settings_follow_the_platform_and_linux_xdg_rules() {
        let (temp, mac) = home_at(Platform::MacOs);
        assert_eq!(folder(&mac), mac.home.join(".config").join("zed"));
        assert_eq!(
            path(&mac),
            mac.home.join(".config").join("zed").join("settings.json")
        );
        assert_eq!(paths(&mac), [path(&mac)]);

        let (_temp, windows) = home_at(Platform::Windows);
        assert_eq!(
            path(&windows),
            windows
                .home
                .join("AppData")
                .join("Roaming")
                .join("Zed")
                .join("settings.json")
        );

        let (_temp, plain_linux) = home_at(Platform::Linux);
        assert_eq!(
            path(&plain_linux),
            plain_linux
                .home
                .join(".config")
                .join("zed")
                .join("settings.json")
        );

        // The path layer stores an absolute XDG_CONFIG_HOME under "zed" on Linux.
        let (_temp, mut linux) = home_at(Platform::Linux);
        let custom = temp.path().join("custom-config").join("zed");
        linux.dirs.insert("zed", custom.clone());
        assert_eq!(folder(&linux), custom);
        assert_eq!(path(&linux), custom.join("settings.json"));
        let plan = plan_for(&linux).unwrap();
        assert_eq!(plan.writes[0].path, custom.join("settings.json"));
        assert!(!folder(&linux).join("settings.json").exists());
        assert!(!linux.home.join(".config/zed").exists());
    }

    #[test]
    fn address_reads_only_allotos_provider_url() {
        let (_temp, context) = home(&[]);
        assert_eq!(address(&context), None);
        let (_, bytes, _) = written(&context);
        write_file(&path(&context), &bytes);
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        write_file(
            &path(&context),
            br#"{"language_models":{"openai_compatible":{"Alloto":{"api_url":"https://mine.example/v1"}}}}"#,
        );
        assert_eq!(
            address(&context).as_deref(),
            Some("https://mine.example/v1")
        );
        write_file(&path(&context), b"{ broken");
        assert_eq!(address(&context), None);
    }

    #[test]
    fn writing_twice_keeps_one_alloto_entry_and_undo_returns_to_the_original() {
        let before = "\u{feff}{\r\n  // mine\r\n  \"theme\": \"One Dark\",\r\n  \"language_models\": {\r\n    \"openai_compatible\": {\r\n      \"Keep\": { \"api_url\": \"https://keep.example.invalid/v1\" },\r\n    },\r\n  },\r\n}\r\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (_, first, _) = written(&context);
        write_file(&path(&context), &first);
        let (second, _, managed) = written(&context);
        assert!(second.starts_with('\u{feff}'));
        assert!(!second.replace("\r\n", "").contains('\n'));
        assert!(second.contains("// mine"));
        assert!(second.contains("\"Keep\""));
        assert_eq!(
            second.matches("\"Alloto\"").count(),
            2,
            "provider and default model: {second}"
        );
        let left = undone_text(&second, Some(before), &managed).unwrap();
        assert_eq!(left, before);
    }

    #[test]
    fn undo_keeps_user_edits_to_strings_and_comments() {
        let before = "\u{feff}{\r\n  // keep this note\r\n  \"terminal\": {\r\n    \"font_family\": \"Iosevka Term\",\r\n    \"font_features\": \"ss01, ss02\"\r\n  },\r\n  \"agent\": {\r\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\r\n  },\r\n}\r\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        assert!(text.contains("// keep this note"));
        let edited = text
            .replace("\"Iosevka Term\"", "\"IosevkaTerm\"")
            .replace("\"ss01, ss02\"", "\"ss01,ss02\"")
            .replace("// keep this note", "// keepthisnote");
        assert_ne!(edited, text);
        let left = undone_text(&edited, Some(before), &managed).unwrap();
        assert!(left.contains("\"IosevkaTerm\""), "{left}");
        assert!(!left.contains("\"Iosevka Term\""), "{left}");
        assert!(left.contains("\"ss01,ss02\""), "{left}");
        assert!(!left.contains("\"ss01, ss02\""), "{left}");
        assert!(left.contains("// keepthisnote"), "{left}");
        assert!(!left.contains("// keep this note"), "{left}");
        assert!(!left.contains("\"Alloto\""), "{left}");
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep")
        );
        assert_eq!(
            document.get_str(&["agent", "default_model", "model"]),
            Some("keep-model")
        );
        assert_eq!(
            document.get_str(&["terminal", "font_family"]),
            Some("IosevkaTerm")
        );
        assert_eq!(
            document.get_str(&["terminal", "font_features"]),
            Some("ss01,ss02")
        );
        assert!(left.starts_with('\u{feff}'));
        assert!(!left.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn undo_keeps_a_comma_removed_inside_a_string_and_an_added_comma_outside() {
        let before = "{\n  // note one\n  \"theme\": \"One Dark\",\n  \"terminal\": {\n    \"font_features\": \"ss01, ss02\",\n    \"font_size\": 13\n  },\n  \"agent\": {\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\n  },\n}\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, _, managed) = written(&context);
        let comma_in_string = text.replace("\"ss01, ss02\"", "\"ss01ss02\"");
        assert_ne!(comma_in_string, text);
        let left = undone_text(&comma_in_string, Some(before), &managed).unwrap();
        assert!(left.contains("\"ss01ss02\""), "{left}");
        assert!(!left.contains("\"ss01, ss02\""), "{left}");

        let comma_outside = text.replace("\"font_size\": 13\n", "\"font_size\": 13,\n");
        assert_ne!(comma_outside, text);
        let left = undone_text(&comma_outside, Some(before), &managed).unwrap();
        assert!(left.contains("\"font_size\": 13,"), "{left}");
        assert!(!left.contains("\"Alloto\""), "{left}");
        let document = Doc::parse(&left).unwrap();
        assert_eq!(
            document.get_str(&["agent", "default_model", "provider"]),
            Some("Keep")
        );

        let changed_comment = text.replace("// note one", "// note two");
        let left = undone_text(&changed_comment, Some(before), &managed).unwrap();
        assert!(left.contains("// note two"), "{left}");
        assert!(!left.contains("// note one"), "{left}");
    }

    #[test]
    fn undo_roundtrips_exact_bytes_with_bom_crlf_comments_and_string_contents() {
        let before = "\u{feff}{\r\n  // keep \"quoted\" note, with comma\r\n  \"terminal\": {\r\n    'font_family': 'Iosevka Term',\r\n    \"font_features\": \"ss01, ss02\",\r\n    \"font_fallbacks\": [\"a,b\", \"c d\"],\r\n  },\r\n  \"agent\": {\r\n    \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" },\r\n  },\r\n}\r\n";
        let (_temp, context) = home(&[(MAC, before)]);
        let (text, bytes, managed) = written(&context);
        assert!(text.contains("// keep \"quoted\" note, with comma"));
        assert!(text.contains("'Iosevka Term'"));
        assert!(text.contains("\"ss01, ss02\""));
        assert!(text.starts_with('\u{feff}'));
        assert!(!text.replace("\r\n", "").contains('\n'));
        let restored = undone(&bytes, Some(before.as_bytes()), &managed).unwrap();
        assert_eq!(restored, before.as_bytes());
    }

    #[test]
    fn undo_roundtrips_exact_bytes_when_containers_are_added_and_removed() {
        for before in [
            "\u{feff}{\r\n  // only a comment and a setting\r\n  \"theme\": \"One Dark\",\r\n}\r\n",
            "{\n  \"theme\": \"One Dark\"\n}\n",
            "{\n  \"language_models\": { \"openai_compatible\": {} },\n  \"agent\": {},\n}\n",
            "\r\n{\r\n  \"language_models\": {\r\n    \"openai_compatible\": {\r\n      \"Keep\": {\r\n        \"api_url\": \"https://keep.example.invalid/v1\",\r\n        \"available_models\": [],\r\n      }\r\n    }\r\n  },\r\n  \"agent\": {}\r\n}\r\n",
            "{\n  \"language_models\": {\n    \"openai_compatible\": {\n      \"Keep\": { \"api_url\": \"https://keep.example.invalid/v1\" }\n    }\n  },\n  \"agent\": { \"default_model\": { \"provider\": \"Keep\", \"model\": \"keep-model\" } }\n}\n",
        ] {
            let (_temp, context) = home(&[(MAC, before)]);
            let (_, bytes, managed) = written(&context);
            let restored = undone(&bytes, Some(before.as_bytes()), &managed).unwrap();
            assert_eq!(restored, before.as_bytes(), "{before:?}");
        }
    }
}
