//! OpenClaw: a provider in its JSON5 configuration, the default model and the
//! model allow list.
//!
//! OpenClaw keeps its config in `~/.openclaw/openclaw.json`, or wherever
//! `OPENCLAW_STATE_DIR` or `OPENCLAW_CONFIG_PATH` point. The file is JSON5;
//! the shared JSONC editor handles comments, trailing commas, single quotes
//! and unquoted keys. Anything it cannot safely edit is refused as a conflict.
//! The running Gateway watches the file and applies a valid change itself.

use super::model_settings::Format::Pi as ModelSettings;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::jsonc::{Doc, Kind, ParseError};
use super::{
    ErrorCode, Issue, ManagedField, ManagedFormat, Plan, ProbeKind, ReadContext, TargetContext,
    Wire, decode_text, encode, load_snapshot, managed, managed_value_hash,
};

const PROVIDER: &str = "alloto";
const PROVIDER_PATH: [&str; 3] = ["models", "providers", PROVIDER];
const PROVIDER_ADDRESS_PATH: &str = "models.providers.alloto.baseUrl";
const MODEL_PATH: [&str; 3] = ["agents", "defaults", "model"];
const MODEL_PRIMARY_PATH: [&str; 4] = ["agents", "defaults", "model", "primary"];
const MODEL_FIELD: &str = "agents.defaults.model";
const MODEL_PRIMARY_FIELD: &str = "agents.defaults.model.primary";
const ALLOW_PATH: [&str; 4] = ["agents", "defaults", "modelPolicy", "allow"];
const ALLOW_FIELD: &str = "agents.defaults.modelPolicy.allow";
const ALLOW_ENTRY: &str = "alloto/*";
const CONTEXT_WINDOW: u32 = 200_000;
const MAX_TOKENS: u32 = 32_000;

/// The state directory key in [`TargetContext::dirs`]. The path layer stores
/// `OPENCLAW_STATE_DIR` under `"openclaw"` through [`TargetContext::client_dir`].
/// `OPENCLAW_CONFIG_PATH` is a file, so the path layer stores it under this key
/// and adds it to the allowed roots as well.
pub(crate) const CONFIG_PATH_KEY: &str = "openclaw-config";

/// OpenClaw's state directory, after `OPENCLAW_STATE_DIR`.
pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".openclaw"))
}

/// The config file, after `OPENCLAW_CONFIG_PATH` and then
/// `OPENCLAW_STATE_DIR`.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    if let Some(config) = context.dirs.get(CONFIG_PATH_KEY) {
        return config.clone();
    }
    folder(context).join("openclaw.json")
}

pub(super) fn paths(context: &TargetContext) -> [PathBuf; 1] {
    [path(context)]
}

/// Alloto's address in OpenClaw's configuration, if it is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let path = path(context);
    check_not_symlink(&ReadContext::native(context), &path).ok()?;
    let snapshot = load_snapshot(&path, "").ok()?;
    if snapshot.text.trim().is_empty() {
        return None;
    }
    let document = Doc::parse(&snapshot.text).ok()?;
    let base = document.get_str(&["models", "providers", PROVIDER, "baseUrl"])?;
    // A retained model list without a credential or selection is inactive.
    let selected = document
        .get_str(&MODEL_PATH)
        .or_else(|| document.get_str(&MODEL_PRIMARY_PATH))
        .is_some_and(|m| m.starts_with("alloto/"));
    if !selected
        && document
            .get(&["models", "providers", PROVIDER, "apiKey"])
            .is_none()
    {
        return None;
    }
    Some(base.to_owned())
}

fn conflict(path: &Path, message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string())
}

fn conflict_without_path(message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn line_conflict(path: Option<&Path>, error: ParseError, message: &str) -> Issue {
    let issue = Issue::new(
        ErrorCode::Conflict,
        format!("{message} ({})", error.message),
    )
    .at_line(error.line);
    match path {
        Some(path) => issue.at_path(path.display().to_string()),
        None => issue,
    }
}

fn check_not_symlink(context: &ReadContext<'_>, path: &Path) -> Result<(), Issue> {
    match context.probe(path)? {
        Some(ProbeKind::Symlink) => Err(conflict(
            path,
            "OpenClaw's config file is a symbolic link, which OpenClaw does not write through; nothing was changed.",
        )),
        _ => Ok(()),
    }
}

/// Read and parse the config as JSON5. An absent or blank file is an empty
/// object. Any syntax the lossless editor cannot handle is a conflict, not a
/// partial rewrite.
fn load_json5(context: &ReadContext<'_>, path: &Path) -> Result<(super::Snapshot, Doc), Issue> {
    check_not_symlink(context, path)?;
    let snapshot = context.snapshot(path, "{}").map_err(|issue| {
        if issue.code == ErrorCode::InvalidConfig {
            Issue::new(ErrorCode::Conflict, issue.message).at_path(path.display().to_string())
        } else {
            issue
        }
    })?;
    let body = if snapshot.text.trim().is_empty() {
        "{}"
    } else {
        snapshot.text.as_str()
    };
    let text = if snapshot.style.bom {
        format!("\u{feff}{body}")
    } else {
        body.to_owned()
    };
    let document = Doc::parse(&text).map_err(|error| {
        line_conflict(
            Some(path),
            error,
            "OpenClaw's config is not valid JSON5 that Alloto can edit safely; nothing was changed.",
        )
    })?;
    if document.member_names().is_none() {
        return Err(conflict(
            path,
            "OpenClaw's config is not a JSON object; nothing was changed.",
        ));
    }
    Ok((snapshot, document))
}

/// Refuse layouts Alloto would otherwise overwrite or fail midway through.
fn validate_shape(document: &Doc, path: &Path) -> Result<(), Issue> {
    let unexpected = |message: &str| conflict(path, message);
    let is_object = |path: &[&str]| {
        document
            .get(path)
            .is_none_or(|node| matches!(node.kind, Kind::Object(_)))
    };
    if !is_object(&["models"]) {
        return Err(unexpected(
            "OpenClaw's models setting has an unexpected layout; nothing was changed.",
        ));
    }
    if !is_object(&["models", "providers"]) {
        return Err(unexpected(
            "OpenClaw's model provider list has an unexpected layout; nothing was changed.",
        ));
    }
    if !is_object(&["agents"]) || !is_object(&["agents", "defaults"]) {
        return Err(unexpected(
            "OpenClaw's agent defaults have an unexpected layout; nothing was changed.",
        ));
    }
    if let Some(model) = document.get(&MODEL_PATH) {
        match &model.kind {
            Kind::String(_) => {}
            Kind::Object(_) => {
                if document
                    .get(&MODEL_PRIMARY_PATH)
                    .is_some_and(|primary| !matches!(primary.kind, Kind::String(_)))
                {
                    return Err(unexpected(
                        "OpenClaw's default model primary is not a model name; nothing was changed.",
                    ));
                }
            }
            _ => {
                return Err(unexpected(
                    "OpenClaw's default model has an unexpected layout; nothing was changed.",
                ));
            }
        }
    }
    if let Some(policy) = document.get(&["agents", "defaults", "modelPolicy"]) {
        if !matches!(policy.kind, Kind::Object(_)) {
            return Err(unexpected(
                "OpenClaw's model policy has an unexpected layout; nothing was changed.",
            ));
        }
        if let Some(allow) = document.get(&ALLOW_PATH) {
            let Kind::Array(items) = &allow.kind else {
                return Err(unexpected(
                    "OpenClaw's allowed model list is not a list; nothing was changed.",
                ));
            };
            if !items
                .iter()
                .all(|item| matches!(item.kind, Kind::String(_)))
            {
                return Err(unexpected(
                    "OpenClaw's allowed model list has an entry Alloto cannot read; nothing was changed.",
                ));
            }
        }
    }
    Ok(())
}

fn operation_conflict(path: &Path, error: ParseError) -> Issue {
    line_conflict(
        Some(path),
        error,
        "OpenClaw's config could not be changed safely; nothing was changed.",
    )
}

/// Create an object at `path` when it is absent, refusing any other shape.
fn ensure_object_at(document: &mut Doc, path: &[&str], file: &Path) -> Result<(), Issue> {
    for end in 1..=path.len() {
        let current = &path[..end];
        match document.get(current) {
            Some(node) if matches!(node.kind, Kind::Object(_)) => {}
            Some(_) => {
                return Err(conflict(
                    file,
                    "OpenClaw's config has an unexpected layout; nothing was changed.",
                ));
            }
            None => document
                .set(current, &json!({}))
                .map_err(|error| operation_conflict(file, error))?,
        }
    }
    Ok(())
}

/// Whether an entry in `modelPolicy.allow` already lets Alloto's models in.
fn allows_alloto(entry: &str) -> bool {
    entry == PROVIDER || entry.starts_with("alloto/")
}

fn provider(wire: &Wire<'_>, base: &str) -> Value {
    let models: Vec<Value> = wire
        .models
        .iter()
        .map(|model| {
            json!({
                "id": model.id.as_str(),
                "name": model.name.as_deref().unwrap_or(&model.id),
                "contextWindow": CONTEXT_WINDOW,
                "maxTokens": MAX_TOKENS,
            })
        })
        .collect();
    json!({
        "baseUrl": base,
        "apiKey": wire.key.expose(),
        "api": "openai-completions",
        "models": models,
    })
}

pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    // The config leaf's own link status comes from the operation's read view:
    // a native probe reads the leaf's own metadata and a WSL probe uses the
    // world's verified logical leaf evidence. A view that cannot prove the leaf
    // (including a world without the wired leaf probe) fails closed in probe()
    // before any snapshot or write, so a linked config is never written
    // through while an ordinary file behind an approved linked directory is
    // still allowed, exactly as on the native target.
    let path = path(context);
    check_not_symlink(context, &path)?;
    let (snapshot, mut document) = load_json5(context, &path)?;
    validate_shape(&document, &path)?;

    let base = wire.openai_base();
    let model = format!("{PROVIDER}/{}", wire.primary_model()?);

    ensure_object_at(&mut document, &["models", "providers"], &path)?;
    let mut value = provider(wire, &base);
    ModelSettings.carry(&document, &PROVIDER_PATH, &mut value)?;
    document
        .set(&PROVIDER_PATH, &value)
        .map_err(|error| operation_conflict(&path, error))?;

    let model_field = match document.get(&MODEL_PATH).map(|node| &node.kind) {
        Some(Kind::Object(_)) => {
            document
                .set(&MODEL_PRIMARY_PATH, &json!(model))
                .map_err(|error| operation_conflict(&path, error))?;
            managed(MODEL_PRIMARY_FIELD, &model)
        }
        Some(Kind::String(_)) => {
            document
                .set(&MODEL_PATH, &json!(model))
                .map_err(|error| operation_conflict(&path, error))?;
            managed(MODEL_FIELD, &model)
        }
        None => {
            ensure_object_at(&mut document, &["agents", "defaults"], &path)?;
            document
                .set(&MODEL_PATH, &json!(model))
                .map_err(|error| operation_conflict(&path, error))?;
            managed(MODEL_FIELD, &model)
        }
        Some(_) => unreachable!("shape was checked above"),
    };

    let mut allow_added = false;
    if let Some(items) = document.array_items(&ALLOW_PATH)
        && !items.is_empty()
        && !items
            .iter()
            .any(|item| matches!(&item.kind, Kind::String(entry) if allows_alloto(entry)))
    {
        document
            .push(&ALLOW_PATH, &json!(ALLOW_ENTRY))
            .map_err(|error| operation_conflict(&path, error))?;
        allow_added = true;
    }

    let mut fields = vec![managed(PROVIDER_ADDRESS_PATH, &base), model_field];
    fields.extend(ModelSettings.receipt(&value)?);
    if allow_added {
        fields.push(managed(ALLOW_FIELD, ALLOW_ENTRY));
    }
    Ok(Plan::default().write_snapshot(
        path,
        encode(&document),
        true,
        &snapshot,
        ManagedFormat::OpenClaw,
        fields,
    ))
}

fn parse_current(bytes: &[u8]) -> Result<Doc, Issue> {
    let text = decode_text(bytes).map_err(|_| {
        conflict_without_path("OpenClaw's config is not valid UTF-8; nothing was changed.")
    })?;
    if text.trim().is_empty() {
        return Err(conflict_without_path(
            "OpenClaw's config is empty after Alloto wrote it; nothing was changed.",
        ));
    }
    let document = Doc::parse(&text).map_err(|error| {
        line_conflict(
            None,
            error,
            "OpenClaw's config is not valid JSON5 that Alloto can edit safely; nothing was changed.",
        )
    })?;
    if document.member_names().is_none() {
        return Err(conflict_without_path(
            "OpenClaw's config is no longer a JSON object; nothing was changed.",
        ));
    }
    Ok(document)
}

fn parse_baseline(bytes: Option<&[u8]>) -> Result<Option<Doc>, Issue> {
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let text = decode_text(bytes).map_err(|_| {
        conflict_without_path(
            "The original OpenClaw config is not valid UTF-8; nothing was changed.",
        )
    })?;
    let text = if text.trim().is_empty() {
        "{}".to_owned()
    } else {
        text
    };
    let document = Doc::parse(&text).map_err(|error| {
        line_conflict(
            None,
            error,
            "The original OpenClaw config could not be read; nothing was changed.",
        )
    })?;
    if document.member_names().is_none() {
        return Err(conflict_without_path(
            "The original OpenClaw config is no longer a JSON object; nothing was changed.",
        ));
    }
    Ok(Some(document))
}

fn is_empty_object(document: &Doc, path: &[&str]) -> bool {
    matches!(
        document.get(path).map(|node| &node.kind),
        Some(Kind::Object(members)) if members.is_empty()
    )
}

/// Take Alloto's provider, default model and added allow entry back out.
///
/// The provider is Alloto's while its address is the one recorded. Default
/// model edits are Alloto's while they still name an `alloto/` model; a later
/// choice of another provider stays. When the default model is an object, only
/// its `primary` belongs to Alloto and the user's `fallbacks` and other fields
/// survive. `None` when that leaves nothing of a file Alloto created.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    if managed.is_empty() {
        return Err(conflict_without_path(
            "The configuration changed after Alloto wrote it; nothing was changed.",
        ));
    }
    let mut document = parse_current(current)?;
    let before = parse_baseline(baseline)?;

    if document.get(&PROVIDER_PATH).is_some() {
        let address_is_ours = document
            .get_str(&["models", "providers", PROVIDER, "baseUrl"])
            .is_some_and(|address| {
                managed.first().is_some_and(|field| {
                    field.path == PROVIDER_ADDRESS_PATH
                        && field.value_hash == managed_value_hash(address)
                })
            });
        if !address_is_ours {
            // Someone pointed the provider elsewhere, so it is theirs now.
            return Ok(Some(current.to_vec()));
        }
        ModelSettings.restore(&mut document, &PROVIDER_PATH, before.as_ref(), managed)?;
    }

    let model_is_managed = managed
        .iter()
        .any(|field| field.path == MODEL_FIELD || field.path == MODEL_PRIMARY_FIELD);
    if model_is_managed {
        restore_default_model(&mut document, before.as_ref())?;
    }

    let allow_was_added = managed.iter().any(|field| {
        field.path == ALLOW_FIELD && field.value_hash == managed_value_hash(ALLOW_ENTRY)
    });
    if allow_was_added
        && let Some(items) = document.array_items(&ALLOW_PATH)
        && let Some(index) = items
            .iter()
            .position(|item| matches!(&item.kind, Kind::String(entry) if entry == ALLOW_ENTRY))
    {
        document.remove_index(&ALLOW_PATH, index).map_err(|error| {
            line_conflict(
                None,
                error,
                "OpenClaw's allowed model list could not be put back; nothing was changed.",
            )
        })?;
    }

    for path in [
        &["agents", "defaults"][..],
        &["agents"][..],
        &["models", "providers"][..],
        &["models"][..],
    ] {
        if is_empty_object(&document, path)
            && before.as_ref().and_then(|doc| doc.get(path)).is_none()
        {
            document.remove(path).map_err(|error| {
                line_conflict(
                    None,
                    error,
                    "OpenClaw's config could not be tidied after undo; nothing was changed.",
                )
            })?;
        }
    }

    // OpenClaw may add `$schema` to a file without it.
    let nothing_left = document
        .member_names()
        .is_some_and(|mut names| names.all(|name| name == "$schema"));
    if nothing_left {
        if baseline.is_none() {
            return Ok(None);
        }
        if baseline.is_some_and(|bytes| decode_text(bytes).is_ok_and(|text| text.trim().is_empty()))
        {
            return Ok(Some(baseline.expect("checked above").to_vec()));
        }
    }
    Ok(Some(encode(&document)))
}

fn restore_default_model(document: &mut Doc, before: Option<&Doc>) -> Result<(), Issue> {
    let Some(node) = document.get(&MODEL_PATH) else {
        return Ok(());
    };
    match &node.kind {
        Kind::String(value) => {
            if value.split('/').next() != Some(PROVIDER) {
                return Ok(());
            }
            document.put_back(&MODEL_PATH, before).map_err(|error| {
                line_conflict(
                    None,
                    error,
                    "OpenClaw's default model could not be put back; nothing was changed.",
                )
            })
        }
        Kind::Object(_) => {
            let primary_is_ours = document
                .get_str(&MODEL_PRIMARY_PATH)
                .is_some_and(|value| value.split('/').next() == Some(PROVIDER));
            if !primary_is_ours {
                return Ok(());
            }
            let original_model = before.and_then(|doc| doc.get(&MODEL_PATH));
            match original_model.map(|model| &model.kind) {
                Some(Kind::String(original)) => document
                    .set(&MODEL_PRIMARY_PATH, &json!(original))
                    .map_err(|error| {
                        line_conflict(
                            None,
                            error,
                            "OpenClaw's default model could not be put back; nothing was changed.",
                        )
                    }),
                Some(Kind::Object(_)) => {
                    let had_primary = before
                        .and_then(|doc| doc.get(&MODEL_PRIMARY_PATH))
                        .is_some();
                    if had_primary {
                        document.put_back(&MODEL_PRIMARY_PATH, before).map_err(|error| {
                            line_conflict(None, error, "OpenClaw's default model could not be put back; nothing was changed.")
                        })
                    } else {
                        document.remove(&MODEL_PRIMARY_PATH).map(|_| ()).map_err(|error| {
                            line_conflict(None, error, "OpenClaw's default model could not be put back; nothing was changed.")
                        })
                    }
                }
                _ => document
                    .remove(&MODEL_PRIMARY_PATH)
                    .map(|_| ())
                    .map_err(|error| {
                        line_conflict(
                            None,
                            error,
                            "OpenClaw's default model could not be put back; nothing was changed.",
                        )
                    }),
            }?;
            if is_empty_object(document, &MODEL_PATH) {
                document.put_back(&MODEL_PATH, before).map_err(|error| {
                    line_conflict(
                        None,
                        error,
                        "OpenClaw's default model could not be put back; nothing was changed.",
                    )
                })?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const NAME: &str = "openclaw.json";

    /// A home with the given files in OpenClaw's folder.
    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let context = test_context(
            "openclaw",
            &temp.path().join("home"),
            &temp.path().join("state"),
            Platform::MacOs,
        );
        std::fs::create_dir_all(folder(&context)).unwrap();
        for (name, text) in files {
            std::fs::write(folder(&context).join(name), text).unwrap();
        }
        (temp, context)
    }

    fn plan_for(context: &TargetContext) -> Result<Plan, Issue> {
        let model = |id: &str, name: Option<&str>| Model {
            id: id.to_owned(),
            name: name.map(str::to_owned),
        };
        plan(
            &ReadContext::native(context),
            &Wire {
                key: &ApiKey::parse(KEY).unwrap(),
                endpoint: &Endpoint::production(),
                models: &[
                    model("deepseek-sample", Some("DeepSeek Sample")),
                    model("claude-sample", Some("Claude Sample")),
                    model("gpt-sample", None),
                ],
                menu: None,
            },
        )
    }

    /// What a write leaves in the only file it changes, and its managed fields.
    fn written(context: &TargetContext) -> (String, Vec<ManagedField>) {
        let plan = plan_for(context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(write.private, "the key is in it");
        assert_eq!(write.format, ManagedFormat::OpenClaw);
        assert_eq!(write.path.file_name().unwrap().to_str().unwrap(), NAME);
        (
            String::from_utf8(write.bytes.clone()).unwrap(),
            write.managed.clone(),
        )
    }

    fn undone(current: &str, before: Option<&str>, managed: &[ManagedField]) -> Option<String> {
        restore(current.as_bytes(), before.map(str::as_bytes), managed)
            .unwrap()
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    fn parsed(text: &str) -> Doc {
        Doc::parse(text).unwrap()
    }

    fn content(text: &str) -> String {
        text.replace(|c: char| c.is_whitespace() || c == ',', "")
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

    /// The fixture trees hold what a user has and what a write makes of it.
    #[test]
    fn the_fixtures_are_what_a_write_produces_and_an_undo_takes_back() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/setup-adapters");
        for case in ["openclaw-json5-merge", "openclaw-plain-json"] {
            let read = |tree: &str| {
                let path = fixtures.join(case).join(tree).join(".openclaw").join(NAME);
                std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
            };
            let before = read("before");
            let (_temp, context) = home(&[(NAME, &before)]);
            let (text, managed) = written(&context);
            let shown = text.replace("api.alloto.ai", "api.example.invalid");
            assert_eq!(line_bag(&shown), line_bag(&read("expected")), "{case}");
            let restored = undone(&text, Some(&before), &managed).unwrap();
            assert_eq!(content(&restored), content(&before), "{case}");
        }
    }

    #[test]
    fn a_new_file_has_the_provider_default_model_and_env_layout() {
        let (_temp, context) = home(&[]);
        let (text, managed) = written(&context);
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value["agents"]["defaults"]["model"],
            "alloto/deepseek-sample"
        );
        let provider = &value["models"]["providers"]["alloto"];
        assert_eq!(provider["baseUrl"], "https://api.alloto.ai/v1");
        assert_eq!(provider["apiKey"], KEY);
        assert_eq!(provider["api"], "openai-completions");
        let models = provider["models"].as_array().unwrap();
        assert_eq!(models.len(), 3);
        assert_eq!(models[0]["id"], "deepseek-sample");
        assert_eq!(models[0]["name"], "DeepSeek Sample");
        assert_eq!(models[0]["contextWindow"], 200_000);
        assert_eq!(models[0]["maxTokens"], 32_000);
        assert_eq!(models[2]["name"], "gpt-sample");
        assert_eq!(
            managed
                .iter()
                .map(|field| field.path.as_str())
                .collect::<Vec<_>>(),
            [
                PROVIDER_ADDRESS_PATH,
                MODEL_FIELD,
                "alloto.modelSettings",
                "alloto.apiKey"
            ]
        );
        assert!(address(&context).is_none(), "planning must not write");
    }

    #[test]
    fn an_empty_file_is_filled_and_restored_to_empty() {
        let (_temp, context) = home(&[(NAME, "")]);
        let (text, managed) = written(&context);
        assert!(text.contains("\"alloto\""));
        assert_eq!(undone(&text, Some(""), &managed).as_deref(), Some(""));
        assert_eq!(undone(&text, None, &managed), None);
    }

    #[test]
    fn json5_comments_single_quotes_trailing_commas_and_unquoted_keys_survive() {
        let before = "{\n  // Synthetic OpenClaw comment to keep.\n  models: {\n    mode: 'merge',\n    providers: {\n      keep: { baseUrl: 'https://keep.example.invalid/v1', },\n    },\n  },\n  agents: { defaults: { model: 'keep/keep-model', }, },\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        assert!(text.contains("// Synthetic OpenClaw comment to keep."));
        assert!(text.contains("mode: 'merge'"));
        assert!(text.contains("keep: { baseUrl: 'https://keep.example.invalid/v1', }"));
        let document = parsed(&text);
        assert_eq!(
            document.get_str(&["agents", "defaults", "model"]),
            Some("alloto/deepseek-sample")
        );
        let left = undone(&text, Some(before), &managed).unwrap();
        assert_eq!(content(&left), content(before));
    }

    #[test]
    fn bom_and_crlf_are_kept() {
        let before = "\u{feff}{\r\n  // Synthetic CRLF sample.\r\n  models: {\r\n    mode: 'merge',\r\n  },\r\n}\r\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        assert!(text.starts_with('\u{feff}'));
        assert!(!text.replace("\r\n", "").contains('\n'), "line ends stay");
        assert!(text.contains("// Synthetic CRLF sample."));
        let left = undone(&text, Some(before), &managed).unwrap();
        assert!(left.starts_with('\u{feff}'));
        assert!(!left.replace("\r\n", "").contains('\n'), "line ends stay");
        assert_eq!(content(&left), content(before));
        assert!(!left.contains(KEY) && !left.contains("alloto"));
    }

    #[test]
    fn an_object_default_model_only_changes_primary_and_keeps_fallbacks() {
        let before = "{\n  // keep\n  agents: {\n    defaults: {\n      model: {\n        primary: 'keep/old',\n        fallbacks: ['keep/fallback'],\n      },\n      modelPolicy: {\n        allow: [\n          'keep/*',\n        ],\n      },\n    },\n    entries: { worker: { model: 'keep/worker' } },\n  },\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        let document = parsed(&text);
        assert_eq!(
            document.get_str(&["agents", "defaults", "model", "primary"]),
            Some("alloto/deepseek-sample")
        );
        assert_eq!(
            document
                .array_items(&["agents", "defaults", "model", "fallbacks"])
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            document.get_str(&["agents", "entries", "worker", "model"]),
            Some("keep/worker")
        );
        let allow = document.array_items(&ALLOW_PATH).unwrap();
        assert_eq!(allow.len(), 2);

        // The user later edits fallbacks and adds another allowed provider.
        let edited = text
            .replace(
                "fallbacks: ['keep/fallback']",
                "fallbacks: ['keep/fallback', 'other/new']",
            )
            .replace(
                "\"alloto/*\",\n        ]",
                "\"alloto/*\",\n          'other/*',\n        ]",
            );
        let left = undone(&edited, Some(before), &managed).unwrap();
        let left_doc = parsed(&left);
        assert_eq!(
            left_doc.get_str(&["agents", "defaults", "model", "primary"]),
            Some("keep/old")
        );
        let fallbacks = left_doc
            .array_items(&["agents", "defaults", "model", "fallbacks"])
            .unwrap();
        assert_eq!(fallbacks.len(), 2);
        assert!(left.contains("other/new"), "{left}");
        assert!(left.contains("keep/old"), "{left}");
        assert!(!left.contains("alloto") && !left.contains(KEY), "{left}");
        let allow = left_doc.array_items(&ALLOW_PATH).unwrap();
        assert_eq!(allow.len(), 2, "keep/* and other/* stay");
        assert!(!left.contains("alloto/*"));
    }

    #[test]
    fn a_string_default_model_goes_back_unless_the_user_chose_another_provider() {
        let before = "{\n  \"agents\": { \"defaults\": { \"model\": \"keep/old\" } }\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);

        // Another of Alloto's models goes with Alloto.
        let other_alloto = text.replace("alloto/deepseek-sample", "alloto/claude-sample");
        let left = undone(&other_alloto, Some(before), &managed).unwrap();
        assert!(
            left.contains("keep/old") && !left.contains("alloto"),
            "{left}"
        );

        // Another provider's model is the user's later choice.
        let other = text.replace("alloto/deepseek-sample", "later/two");
        let left = undone(&other, Some(before), &managed).unwrap();
        assert!(
            left.contains("later/two") && !left.contains("alloto"),
            "{left}"
        );
    }

    #[test]
    fn a_provider_pointed_elsewhere_is_left_alone() {
        let before = "{\n  \"agents\": { \"defaults\": { \"model\": \"keep/old\" } }\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        let theirs = text.replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1");
        assert_eq!(undone(&theirs, Some(before), &managed).unwrap(), theirs);
    }

    #[test]
    fn undo_puts_back_the_users_own_alloto_entry_word_for_word() {
        let before = "\u{feff}{\r\n  // Synthetic existing alloto sample.\r\n  \"models\": {\r\n    \"providers\": {\r\n      \"alloto\": {\r\n        // mine\r\n        \"baseUrl\": \"https://mine.example/v1\",\r\n        \"apiKey\": \"SYNTHETIC-NOT-A-KEY\",\r\n      },\r\n    },\r\n  },\r\n  \"agents\": {\r\n    \"defaults\": {\r\n      \"model\": {\r\n        \"primary\": \"keep/old\",\r\n        \"fallbacks\": [\"mine/one\"],\r\n      },\r\n    },\r\n  },\r\n}\r\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        assert!(!text.contains("// mine"));
        let left = undone(&text, Some(before), &managed).unwrap();
        assert!(left.starts_with('\u{feff}'), "{left}");
        assert!(left.contains("// mine"), "{left}");
        assert!(left.contains("https://mine.example/v1"), "{left}");
        assert!(left.contains("keep/old"), "{left}");
        assert!(left.contains("mine/one"), "{left}");
        assert!(!left.contains("deepseek-sample"), "{left}");
    }

    #[test]
    fn undo_removes_only_the_primary_alloto_added_to_an_object() {
        let before = "{\n  \"agents\": { \"defaults\": { \"model\": { \"fallbacks\": [\"keep/one\"] } } }\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        let document = parsed(&text);
        assert_eq!(
            document.get_str(&["agents", "defaults", "model", "primary"]),
            Some("alloto/deepseek-sample")
        );
        let left = undone(&text, Some(before), &managed).unwrap();
        let left_doc = parsed(&left);
        assert!(left_doc.get(&MODEL_PRIMARY_PATH).is_none());
        assert_eq!(
            left_doc
                .array_items(&["agents", "defaults", "model", "fallbacks"])
                .unwrap()
                .len(),
            1
        );
        assert!(!left.contains("alloto"));
    }

    #[test]
    fn another_providers_primary_stays_in_an_object() {
        let before = "{\n  \"agents\": { \"defaults\": { \"model\": { \"primary\": \"keep/old\", \"fallbacks\": [\"keep/one\"] } } }\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        let edited = text.replace("alloto/deepseek-sample", "google/new");
        let left = undone(&edited, Some(before), &managed).unwrap();
        assert!(left.contains("google/new"), "{left}");
        assert!(!left.contains("alloto") && !left.contains(KEY), "{left}");
    }

    #[test]
    fn allow_list_is_only_touched_when_it_would_hide_alloto() {
        for (before, added, expected_allow) in [
            (
                "{ \"agents\": { \"defaults\": { \"modelPolicy\": { \"allow\": [\"keep/*\"] } } } }\n",
                true,
                2,
            ),
            (
                "{ \"agents\": { \"defaults\": { \"modelPolicy\": { \"allow\": [] } } } }\n",
                false,
                0,
            ),
            (
                "{ \"agents\": { \"defaults\": { \"modelPolicy\": { \"allow\": [\"alloto/claude-sample\"] } } } }\n",
                false,
                1,
            ),
            (
                "{ \"agents\": { \"defaults\": { \"modelPolicy\": { \"allow\": [\"alloto/*\"] } } } }\n",
                false,
                1,
            ),
            ("{ \"agents\": { \"defaults\": {} } }\n", false, 0),
        ] {
            let (_temp, context) = home(&[(NAME, before)]);
            let (text, managed) = written(&context);
            let document = parsed(&text);
            let allow = document
                .array_items(&ALLOW_PATH)
                .map_or(0, |items| items.len());
            assert_eq!(allow, expected_allow, "{before}");
            if added {
                assert!(managed.iter().any(|field| field.path == ALLOW_FIELD));
                let left = undone(&text, Some(before), &managed).unwrap();
                assert_eq!(content(&left), content(before));
            } else {
                assert!(!managed.iter().any(|field| field.path == ALLOW_FIELD));
            }
        }
    }

    #[test]
    fn allow_undo_keeps_later_user_entries_and_tolerates_a_removed_ours() {
        let before =
            "{ \"agents\": { \"defaults\": { \"modelPolicy\": { \"allow\": [\"keep/*\"] } } } }\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        let edited = text.replace("\"alloto/*\"", "\"alloto/*\", \"openai/*\"");
        let left = undone(&edited, Some(before), &managed).unwrap();
        let left_doc = parsed(&left);
        let allow = left_doc.array_items(&ALLOW_PATH).unwrap();
        assert_eq!(allow.len(), 2);
        assert!(left.contains("keep/*") && left.contains("openai/*") && !left.contains("alloto/*"));

        let removed = text
            .replace("\"alloto/*\",", "")
            .replace(",\n          \"alloto/*\"", "");
        let left = undone(&removed, Some(before), &managed).unwrap();
        assert!(
            left.contains("keep/*") && !left.contains("alloto"),
            "{left}"
        );
    }

    #[test]
    fn a_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = home(&[]);
        let (text, managed) = written(&context);
        assert_eq!(undone(&text, None, &managed), None);
        let schema = text.replacen(
            '{',
            "{\n  \"$schema\": \"https://openclaw.example.invalid/schema.json\",",
            1,
        );
        assert_eq!(undone(&schema, None, &managed), None);
        let more = text.replacen('{', "{\n  \"theme\": \"dark\",", 1);
        let left = undone(&more, None, &managed).unwrap();
        assert!(left.contains("dark") && !left.contains("alloto"), "{left}");
    }

    #[test]
    fn user_edits_to_other_settings_survive_undo() {
        let before = "{\n  \"gateway\": { \"mode\": \"local\" }\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (text, managed) = written(&context);
        let edited = text.replacen('{', "{\n  \"theme\": \"dark\",", 1);
        let left = undone(&edited, Some(before), &managed).unwrap();
        assert!(left.contains("dark"), "{left}");
        assert!(
            left.contains("\"gateway\"") && left.contains("local"),
            "{left}"
        );
        assert!(!left.contains("alloto") && !left.contains(KEY), "{left}");
    }

    #[test]
    fn unsupported_shapes_and_bad_json5_are_conflicts() {
        let invalid = [
            "{ broken",
            "{ hex: 0x10 }",
            "{ \"a\": +1 }",
            "{ models: { providers: {} }, models: {} }",
            "[]",
            "{\"models\": []}",
            "{\"models\": {\"providers\": []}}",
            "{\"agents\": []}",
            "{\"agents\": {\"defaults\": []}}",
            "{\"agents\": {\"defaults\": {\"model\": 42}}}",
            "{\"agents\": {\"defaults\": {\"model\": {\"primary\": 1}}}}",
            "{\"agents\": {\"defaults\": {\"modelPolicy\": []}}}",
            "{\"agents\": {\"defaults\": {\"modelPolicy\": {\"allow\": \"alloto/*\"}}}}",
            "{\"agents\": {\"defaults\": {\"modelPolicy\": {\"allow\": [1]}}}}",
        ];
        for before in invalid {
            let (_temp, context) = home(&[(NAME, before)]);
            let error = plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{before}");
            assert_eq!(
                std::fs::read_to_string(folder(&context).join(NAME)).unwrap(),
                before,
                "nothing may be written on conflict: {before}"
            );
        }
    }

    #[test]
    fn invalid_utf8_is_a_conflict() {
        let (_temp, context) = home(&[]);
        std::fs::write(folder(&context).join(NAME), [0xff, 0xfe, 0xfd]).unwrap();
        assert_eq!(plan_for(&context).unwrap_err().code, ErrorCode::Conflict);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_config_is_a_conflict_and_its_target_is_untouched() {
        let (temp, context) = home(&[]);
        let target = temp.path().join("real-config.json");
        std::fs::write(&target, "{ \"gateway\": { \"mode\": \"local\" } }\n").unwrap();
        std::os::unix::fs::symlink(&target, folder(&context).join(NAME)).unwrap();
        let error = plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "{ \"gateway\": { \"mode\": \"local\" } }\n"
        );
    }

    #[test]
    fn state_dir_and_config_path_overrides_choose_the_file() {
        let temp = test_tempdir();
        let mut context = test_context(
            "openclaw",
            &temp.path().join("home"),
            &temp.path().join("state"),
            Platform::MacOs,
        );
        assert_eq!(path(&context), context.home.join(".openclaw").join(NAME));

        let state = temp.path().join("custom-state");
        context.dirs.insert("openclaw", state.clone());
        assert_eq!(path(&context), state.join(NAME));
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, state.join(NAME));

        let config = temp.path().join("elsewhere").join("custom-openclaw.json");
        context.dirs.insert(CONFIG_PATH_KEY, config.clone());
        assert_eq!(path(&context), config);
        let plan = plan_for(&context).unwrap();
        assert_eq!(plan.writes[0].path, config);
        assert!(!context.home.join(".openclaw").join(NAME).exists());
    }

    #[test]
    fn windows_paths_resolve_under_the_state_directory() {
        let temp = test_tempdir();
        let home = temp.path().join("Users").join("someone");
        let context = test_context(
            "openclaw",
            &home,
            &temp.path().join("state"),
            Platform::Windows,
        );
        assert_eq!(path(&context), home.join(".openclaw").join(NAME));
    }

    #[test]
    fn no_models_is_reported_as_no_models() {
        let (_temp, context) = home(&[]);
        let key = ApiKey::parse(KEY).unwrap();
        let endpoint = Endpoint::production();
        let error = plan(
            &ReadContext::native(&context),
            &Wire {
                key: &key,
                endpoint: &endpoint,
                models: &[],
                menu: None,
            },
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::NoModels);
    }

    #[test]
    fn address_reads_the_provider_base_url() {
        let (_temp, context) = home(&[]);
        assert!(address(&context).is_none());
        let (text, _) = written(&context);
        std::fs::write(folder(&context).join(NAME), text).unwrap();
        assert_eq!(
            address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
    }
}
