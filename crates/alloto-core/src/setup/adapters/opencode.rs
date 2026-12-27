//! OpenCode and Kilo Code: a provider in their global configuration and the
//! default model. Kilo Code is a fork of OpenCode and reads the same shape.
//!
//! OpenCode 1.x knows the `provider` map only. 2.x has a new `providers` map and
//! keeps reading the old one, so the old one works whatever version is there.
//! 2.x also picks up a change while it runs. Kilo Code reads `kilo.jsonc`, or
//! `kilo.json` when that is the file the user has, and merges higher-priority
//! configurations over it.

use super::model_settings::Format::OpenCode as ModelSettings;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::super::jsonc::Kind;
use super::{
    Doc, ErrorCode, Issue, ManagedField, ManagedFormat, Plan, ReadContext, TargetContext, Wire,
    decode_text, encode, ensure_object, json_error, jsonc_parse_issue, managed, managed_value_hash,
    read_jsonc,
};

const PROVIDER: &str = "alloto";
const ENTRY: [&str; 2] = ["provider", PROVIDER];
const ADDRESS: [&str; 4] = ["provider", PROVIDER, "options", "baseURL"];
const KILO_FILES: [&str; 2] = ["kilo.jsonc", "kilo.json"];
/// Project-level folders under the home directory take precedence over the
/// global configuration when Kilo runs from home.
const KILO_HIGHER_DIRS: [&str; 2] = [".kilo", ".kilocode"];
/// Configuration names Kilo reads from a project folder.
const KILO_HIGHER_FILES: [&str; 5] = [
    "kilo.jsonc",
    "kilo.json",
    "opencode.jsonc",
    "opencode.json",
    "config.json",
];

pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".config/opencode"))
}

/// OpenCode reads both files, and what the first one says wins.
pub(super) fn paths(context: &TargetContext) -> [PathBuf; 2] {
    ["opencode.jsonc", "opencode.json"].map(|name| folder(context).join(name))
}

/// The file to write: the one that has Alloto already, or else the one the user
/// has.
pub(super) fn path(context: &TargetContext) -> PathBuf {
    let [first, second] = paths(context);
    let has_alloto =
        |path: &Path| read_jsonc(path).is_ok_and(|document| document.get(&ENTRY).is_some());
    let only_second = !first.exists() && second.exists();
    if !has_alloto(&first) && (has_alloto(&second) || only_second) {
        second
    } else {
        first
    }
}

/// Undo can retain user-edited model definitions. Their URL alone does
/// not mean that a key is installed or that the provider is selected.
fn configured_address(document: &Doc) -> Option<String> {
    let base = document.get_str(&ADDRESS)?;
    let selected = document
        .get_str(&["model"])
        .is_some_and(|m| m.starts_with("alloto/"));
    if !selected
        && document
            .get(&["provider", PROVIDER, "options", "apiKey"])
            .is_none()
    {
        return None;
    }
    Some(base.to_owned())
}

pub(super) fn address(context: &TargetContext) -> Option<String> {
    configured_address(&read_jsonc(&path(context)).ok()?)
}

fn check(context: &ReadContext<'_>, path: &Path) -> Result<(), Issue> {
    check_named(context, path, "OpenCode")
}

/// Refuse a configuration in which Alloto's provider would have no effect.
fn check_named(context: &ReadContext<'_>, path: &Path, product: &str) -> Result<(), Issue> {
    let (_, document) = context.jsonc_snapshot(path)?;
    let names_alloto = |list: &str| {
        document.array_items(&[list]).map(|items| {
            items
                .iter()
                .any(|item| matches!(&item.kind, Kind::String(id) if id == PROVIDER))
        })
    };
    let message = if document.get(&["providers", PROVIDER]).is_some() {
        format!(
            "{product} has its own provider called alloto, which would win over this one; nothing was changed."
        )
    } else if names_alloto("enabled_providers") == Some(false)
        || names_alloto("disabled_providers") == Some(true)
    {
        format!(
            "{product} is limited to certain providers and Alloto is not one of them; nothing was changed."
        )
    } else {
        return Ok(());
    };
    Err(Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string()))
}

/// A provider list in Kilo's configuration: `enabled_providers` limits Alloto
/// to a list that must name it, and `disabled_providers` hides it when it is
/// named. `Err(())` when the field is there but not a list of provider names.
fn provider_list_hides_alloto(document: &Doc, field: &str) -> Result<bool, ()> {
    let Some(node) = document.get(&[field]) else {
        return Ok(false);
    };
    let Kind::Array(items) = &node.kind else {
        return Err(());
    };
    let mut names_alloto = false;
    for item in items {
        let Kind::String(id) = &item.kind else {
            return Err(());
        };
        names_alloto |= id == PROVIDER;
    }
    Ok(if field == "enabled_providers" {
        !names_alloto
    } else {
        names_alloto
    })
}

const PROVIDER_LISTS: [&str; 2] = ["enabled_providers", "disabled_providers"];

/// Kilo Code's configuration in the file Alloto writes. A list it cannot read
/// could hide Alloto, so it is refused like one that does.
fn check_kilo(context: &ReadContext<'_>, path: &Path) -> Result<(), Issue> {
    let (_, document) = context.jsonc_snapshot(path)?;
    let conflict = |message: String| {
        Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string())
    };
    if document.get(&["providers", PROVIDER]).is_some() {
        return Err(conflict(
            "Kilo Code has its own provider called alloto, which would win over this one; nothing was changed."
                .to_owned(),
        ));
    }
    for field in PROVIDER_LISTS {
        match provider_list_hides_alloto(&document, field) {
            Ok(false) => {}
            Ok(true) => {
                return Err(conflict(
                    "Kilo Code is limited to certain providers and Alloto is not one of them; nothing was changed."
                        .to_owned(),
                ));
            }
            Err(()) => {
                return Err(conflict(format!(
                    "Kilo Code's {field} setting is not a list of provider names; nothing was changed."
                )));
            }
        }
    }
    Ok(())
}

/// Kilo Code's global configuration folder. Its command line and editors share
/// this folder; a directory from `KILO_CONFIG_DIR` or `XDG_CONFIG_HOME` is
/// resolved into the context by the path layer.
pub(super) fn kilo_folder(context: &TargetContext) -> PathBuf {
    context.client_dir(|| context.home.join(".config/kilo"))
}

/// Kilo reads the first file it finds, and a plain `kilo.json` is used when it
/// is the one the user has.
pub(super) fn kilo_paths(context: &TargetContext) -> [PathBuf; 2] {
    let folder = kilo_folder(context);
    KILO_FILES.map(|name| folder.join(name))
}

/// The file to write: the one that is there, `kilo.jsonc` first.
pub(super) fn kilo_path(context: &TargetContext) -> PathBuf {
    let [jsonc, json] = kilo_paths(context);
    if !jsonc.exists() && json.exists() {
        json
    } else {
        jsonc
    }
}

/// Alloto's address in Kilo Code's configuration, if it is there.
pub(super) fn kilo_address(context: &TargetContext) -> Option<String> {
    let [jsonc, json] = kilo_paths(context);
    let chosen = kilo_path(context);
    [chosen, jsonc, json]
        .into_iter()
        .find_map(|path| configured_address(&read_jsonc(&path).ok()?))
}

/// The file an OpenCode plan writes, chosen through the operation's read view:
/// the one that has Alloto already, or else the one the user has. It matches
/// [`path`] for a native target, but a read that cannot be proven is an error
/// and never treated as an absent file.
fn plan_path(context: &ReadContext<'_>) -> Result<PathBuf, Issue> {
    let [first, second] = paths(context);
    let has_alloto = |path: &Path| -> Result<bool, Issue> {
        let Some(bytes) = context.read_optional(path)? else {
            return Ok(false);
        };
        let bom = bytes.starts_with(&[0xef, 0xbb, 0xbf]);
        let body = if bom { &bytes[3..] } else { &bytes[..] };
        let Ok(text) = String::from_utf8(body.to_vec()) else {
            return Ok(false);
        };
        if text.trim().is_empty() {
            return Ok(false);
        }
        let text = if bom { format!("\u{feff}{text}") } else { text };
        let Ok(document) = Doc::parse(&text) else {
            return Ok(false);
        };
        Ok(document.get(&ENTRY).is_some())
    };
    let only_second = !context.exists(&first)? && context.exists(&second)?;
    if !has_alloto(&first)? && (has_alloto(&second)? || only_second) {
        Ok(second)
    } else {
        Ok(first)
    }
}

/// The file a Kilo Code plan writes, chosen through the read view: the one the
/// user has, `kilo.jsonc` first. It matches [`kilo_path`] for a native target.
fn plan_kilo_path(context: &ReadContext<'_>) -> Result<PathBuf, Issue> {
    let [jsonc, json] = kilo_paths(context);
    if !context.exists(&jsonc)? && context.exists(&json)? {
        Ok(json)
    } else {
        Ok(jsonc)
    }
}

/// A configuration in the home folder's project-level locations is merged over
/// the global one. If it picks a model, defines Alloto's provider, or limits
/// providers so Alloto is left out, Alloto's settings would have no effect
/// there.
fn kilo_check_higher_priority(context: &ReadContext<'_>) -> Result<(), Issue> {
    let targets = kilo_paths(context);
    for folder in KILO_HIGHER_DIRS {
        for name in KILO_HIGHER_FILES {
            let path = context.home.join(folder).join(name);
            if targets.contains(&path) || !context.exists(&path)? {
                continue;
            }
            let conflict = |message: &str| {
                Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string())
            };
            let Ok((_, document)) = context.jsonc_snapshot(&path) else {
                return Err(conflict(
                    "A higher-priority Kilo Code configuration could not be read, so Alloto cannot tell whether it overrides this one; nothing was changed.",
                ));
            };
            let root_is_object = document
                .get(&[])
                .is_some_and(|node| matches!(node.kind, Kind::Object(_)));
            let provider_maps_are_objects = ["provider", "providers"].into_iter().all(|field| {
                document
                    .get(&[field])
                    .is_none_or(|node| matches!(node.kind, Kind::Object(_)))
            });
            if !root_is_object || !provider_maps_are_objects {
                return Err(conflict(
                    "A higher-priority Kilo Code configuration has an unexpected layout, so Alloto cannot tell whether it overrides this one; nothing was changed.",
                ));
            }
            if document.get(&["model"]).is_some()
                || document.get(&["provider", PROVIDER]).is_some()
                || document.get(&["providers", PROVIDER]).is_some()
            {
                return Err(conflict(
                    "A higher-priority Kilo Code configuration in the home folder sets its own model or Alloto provider, which would override this one; nothing was changed.",
                ));
            }
            for field in PROVIDER_LISTS {
                match provider_list_hides_alloto(&document, field) {
                    Ok(false) => {}
                    Ok(true) => {
                        return Err(conflict(
                            "A higher-priority Kilo Code configuration in the home folder limits providers and leaves Alloto out or disables it; nothing was changed.",
                        ));
                    }
                    Err(()) => {
                        return Err(conflict(
                            "A higher-priority Kilo Code configuration in the home folder has a provider list Alloto cannot read, so Alloto cannot tell whether it is allowed; nothing was changed.",
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    for path in paths(context) {
        check(context, &path)?;
    }
    let target = plan_path(context)?;
    provider_plan(context, target, wire)
}

pub(super) fn kilo_plan(context: &ReadContext<'_>, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let targets = kilo_paths(context);
    let global = context
        .dirs
        .get(super::super::paths::KILO_XDG)
        .cloned()
        .unwrap_or_else(|| context.home.join(".config/kilo"));
    // The override adds a layer, not a replacement for the XDG directory.
    // Don't assume a higher list resets a lower restriction.
    for name in KILO_FILES {
        let path = global.join(name);
        if !targets.contains(&path) {
            if context.wsl() {
                // A WSL plan path is checked structurally only; the verified
                // proof owns the real filesystem checks. The XDG override is
                // not an allowed WSL root, so an unexpected layer fails closed.
                super::super::paths::read_view::check_plan_path(&context.allowed_roots(), &path)?;
            } else {
                super::super::paths::ensure_safe_path(std::slice::from_ref(&global), &path)?;
            }
            check_kilo(context, &path)?;
        }
    }
    for path in targets {
        check_kilo(context, &path)?;
    }
    kilo_check_higher_priority(context)?;
    let target = plan_kilo_path(context)?;
    provider_plan(context, target, wire)
}

fn provider_plan(context: &ReadContext<'_>, path: PathBuf, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let (snapshot, mut document) = context.jsonc_snapshot(&path)?;
    let base = wire.openai_base();
    let model = format!("{PROVIDER}/{}", wire.primary_model()?);
    ensure_object(&mut document, &ENTRY[..1])?;
    let mut value = provider(wire, &base);
    ModelSettings.carry(&document, &ENTRY, &mut value)?;
    let mut fields = vec![managed("provider.alloto", &base), managed("model", &model)];
    fields.extend(ModelSettings.receipt(&value)?);
    document
        .set(&ENTRY, &value)
        .and_then(|()| document.set(&["model"], &json!(model)))
        .map_err(|error| json_error(&path, error))?;
    Ok(Plan::default().write_snapshot(
        path,
        encode(&document),
        true,
        &snapshot,
        ManagedFormat::OpenCode,
        fields,
    ))
}

fn provider(wire: &Wire<'_>, base: &str) -> Value {
    let models: Map<String, Value> = wire
        .models
        .iter()
        .map(|model| {
            let mut entry = json!({
                "name": model.name.as_deref().unwrap_or(&model.id),
                // What 2.x assumes for a model it does not know. Without it 1.x
                // never shortens a long session, which then fails.
                "limit": { "context": 200_000, "output": 32_000 },
            });
            // These lose their earlier reasoning in any protocol but their own.
            let package = if model.id.starts_with("claude-") {
                Some("@ai-sdk/anthropic")
            } else if model.id.starts_with("gpt-") {
                Some("@ai-sdk/openai")
            } else {
                None
            };
            if let Some(package) = package {
                entry["provider"] = json!({ "npm": package });
                entry["reasoning"] = json!(true);
                entry["attachment"] = json!(true);
                entry["modalities"] = json!({ "input": ["text", "image"], "output": ["text"] });
            }
            (model.id.clone(), entry)
        })
        .collect();
    json!({
        "name": "Alloto",
        "npm": "@ai-sdk/openai-compatible",
        "options": { "baseURL": base, "apiKey": wire.key.expose() },
        "models": models,
    })
}

/// Take Alloto's provider back out. The default model goes back too, but only
/// while it is one of Alloto's: another one is the user's later choice. `None`
/// when that leaves nothing of a file that did not exist before Alloto. A
/// file that existed keeps its original bytes, even a blank one, once nothing
/// the user changed remains.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let parse = |bytes: &[u8]| Doc::parse(&decode_text(bytes)?).map_err(jsonc_parse_issue);
    let mut document = parse(current)?;
    let before = baseline.map(parse_baseline).transpose()?.flatten();
    let had_entry = document.get(&ENTRY).is_some();
    if had_entry {
        let ours = document.get_str(&ADDRESS).is_some_and(|address| {
            managed
                .first()
                .is_some_and(|field| field.value_hash == managed_value_hash(address))
        });
        if !ours {
            // Someone pointed the provider elsewhere, so it is theirs now.
            return Ok(Some(current.to_vec()));
        }
        ModelSettings.restore(&mut document, &ENTRY, before.as_ref(), managed)?;
    }
    if document
        .get_str(&["model"])
        .is_some_and(|model| model.split('/').next() == Some(PROVIDER))
    {
        document
            .put_back(&["model"], before.as_ref())
            .map_err(jsonc_parse_issue)?;
    }
    let had = |name| {
        before
            .as_ref()
            .is_some_and(|before| before.get(&[name]).is_some())
    };
    let is_empty = |document: &Doc, name| matches!(document.get(&[name]).map(|node| &node.kind), Some(Kind::Object(members)) if members.is_empty());
    if is_empty(&document, "provider") && !had("provider") {
        document.remove(&["provider"]).map_err(jsonc_parse_issue)?;
    }
    // OpenCode adds `$schema` to a file without it; Kilo Code writes one too.
    let nothing_left = document
        .member_names()
        .is_some_and(|mut names| names.all(|name| name == "$schema"));
    if baseline.is_none() {
        return if nothing_left {
            Ok(None)
        } else {
            Ok(Some(encode(&document)))
        };
    }
    let restored = encode(&document);
    let original = baseline.expect("handled above");
    let original_text = decode_text(original)?;
    // Removing a member can leave layout whitespace behind. When Alloto's
    // entry was taken back out and nothing but layout differs from what the
    // user had, give back the original bytes. A file that existed blank gets
    // its own bytes back once Alloto is gone.
    let layout_restored =
        without_layout(&String::from_utf8_lossy(&restored)) == without_layout(&original_text);
    if (had_entry && layout_restored) || (nothing_left && is_blank_json(&original_text)) {
        return Ok(Some(original.to_vec()));
    }
    Ok(Some(restored))
}

fn is_blank_json(text: &str) -> bool {
    text.strip_prefix('\u{feff}')
        .unwrap_or(text)
        .trim()
        .is_empty()
}

/// A blank file has no JSON document to put values back from.
fn parse_baseline(bytes: &[u8]) -> Result<Option<Doc>, Issue> {
    let text = decode_text(bytes)?;
    if is_blank_json(&text) {
        return Ok(None);
    }
    Doc::parse(&text).map(Some).map_err(jsonc_parse_issue)
}

fn without_layout(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_whitespace() && *character != ',')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint, Model};

    const KEY: &str = "SYNTHETIC-NOT-A-KEY";
    const NAME: &str = "opencode.jsonc";

    /// A home with the given files in OpenCode's folder.
    fn home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let context = test_context(
            "opencode",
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
    fn written(context: &TargetContext) -> (String, String, Vec<ManagedField>) {
        let plan = plan_for(context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(write.private, "the key is in it");
        assert_eq!(write.format, ManagedFormat::OpenCode);
        (
            write.path.file_name().unwrap().to_str().unwrap().to_owned(),
            String::from_utf8(write.bytes.clone()).unwrap(),
            write.managed.clone(),
        )
    }

    fn undone(current: &str, before: Option<&str>, managed: &[ManagedField]) -> Option<String> {
        restore(current.as_bytes(), before.map(str::as_bytes), managed)
            .unwrap()
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    /// The fixture trees hold what a user has and what a write makes of it.
    #[test]
    fn the_fixtures_are_what_a_write_produces_and_an_undo_takes_back() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/setup-adapters");
        for (case, name) in [
            ("opencode-v2-native", "opencode.jsonc"),
            ("opencode-json-filename", "opencode.json"),
        ] {
            let read = |tree: &str| {
                let path = fixtures.join(case).join(tree).join(".config/opencode");
                // Git may check the fixtures out with Windows line ends.
                std::fs::read_to_string(path.join(name))
                    .unwrap()
                    .replace("\r\n", "\n")
            };
            let before = read("before");
            let (_temp, context) = home(&[(name, &before)]);
            let (file, text, managed) = written(&context);
            assert_eq!(file, name);
            // The order of the keys depends on what else is in the build.
            let lines = |text: &str| {
                let mut lines: Vec<_> = text
                    .lines()
                    .map(|line| line.trim_end_matches(',').to_owned())
                    .collect();
                lines.sort();
                lines
            };
            let shown = text.replace("api.alloto.ai", "api.example.invalid");
            assert_eq!(lines(&shown), lines(&read("expected")), "{case}");
            let restored = undone(&text, Some(&before), &managed).unwrap();
            // Taking an entry out may leave an empty line or a comma.
            let content = |text: &str| text.replace(|c: char| c.is_whitespace() || c == ',', "");
            assert_eq!(content(&restored), content(&before), "{case}");
        }
    }

    #[test]
    fn every_model_uses_the_protocol_it_keeps_its_reasoning_in() {
        let (_temp, context) = home(&[]);
        let (file, text, _) = written(&context);
        assert_eq!(file, NAME);
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["model"], "alloto/deepseek-sample");
        let provider = &value["provider"]["alloto"];
        assert_eq!(provider["options"]["baseURL"], "https://api.alloto.ai/v1");
        assert_eq!(provider["options"]["apiKey"], KEY);
        assert_eq!(provider["npm"], "@ai-sdk/openai-compatible");
        let models = &provider["models"];
        assert_eq!(
            models["claude-sample"]["provider"]["npm"],
            "@ai-sdk/anthropic"
        );
        assert_eq!(models["gpt-sample"]["provider"]["npm"], "@ai-sdk/openai");
        assert_eq!(models["gpt-sample"]["name"], "gpt-sample");
        assert!(models["deepseek-sample"].get("provider").is_none());
    }

    #[test]
    fn the_file_that_counts_is_written() {
        let theirs = r#"{"model":"other/one"}"#;
        let ours = r#"{"provider":{"alloto":{}}}"#;
        for (files, expected) in [
            (vec![], "opencode.jsonc"),
            (vec![("opencode.json", theirs)], "opencode.json"),
            (
                vec![("opencode.json", theirs), ("opencode.jsonc", theirs)],
                "opencode.jsonc",
            ),
            // Written there before the user made the other file.
            (
                vec![("opencode.json", ours), ("opencode.jsonc", theirs)],
                "opencode.json",
            ),
        ] {
            let (_temp, context) = home(&files);
            assert_eq!(written(&context).0, expected, "{files:?}");
        }
    }

    #[test]
    fn a_configuration_that_would_hide_alloto_is_left_alone() {
        for text in [
            r#"{"providers":{"alloto":{"name":"Mine"}}}"#,
            r#"{"enabled_providers":["anthropic"]}"#,
            r#"{"disabled_providers":["alloto"]}"#,
        ] {
            for name in ["opencode.json", "opencode.jsonc"] {
                let (_temp, context) = home(&[(name, text)]);
                let error = plan_for(&context).unwrap_err();
                assert_eq!(error.code, ErrorCode::Conflict, "{text}");
                assert!(error.path.unwrap().ends_with(name));
            }
        }
        for text in [
            r#"{"enabled_providers":["anthropic","alloto"]}"#,
            r#"{"disabled_providers":["anthropic"]}"#,
        ] {
            let (_temp, context) = home(&[(NAME, text)]);
            assert!(plan_for(&context).is_ok(), "{text}");
        }
        let (_temp, context) = home(&[(NAME, "{ broken")]);
        assert_eq!(
            plan_for(&context).unwrap_err().code,
            ErrorCode::InvalidConfig
        );
    }

    #[test]
    fn undo_keeps_what_the_user_chose_later() {
        let before = "{\n  \"model\": \"other/one\"\n}\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (_, text, managed) = written(&context);
        let with_model = |model: &str| text.replace("alloto/deepseek-sample", model);

        // Another of Alloto's models goes with Alloto.
        let left = undone(&with_model("alloto/gpt-sample"), Some(before), &managed).unwrap();
        assert!(
            left.contains("other/one") && !left.contains("alloto"),
            "{left}"
        );
        // Another provider's model is the user's own choice.
        let left = undone(&with_model("later/two"), Some(before), &managed).unwrap();
        assert!(
            left.contains("later/two") && !left.contains("alloto"),
            "{left}"
        );
        // A provider pointed elsewhere is no longer Alloto's.
        let theirs = text.replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1");
        assert_eq!(undone(&theirs, Some(before), &managed).unwrap(), theirs);
        // Gone by hand, with the default model left behind.
        let left = undone(
            "{ \"model\": \"alloto/gpt-sample\" }\n",
            Some(before),
            &managed,
        )
        .unwrap();
        assert_eq!(left, "{ \"model\": \"other/one\" }\n");
    }

    #[test]
    fn undo_puts_back_an_entry_the_user_had_word_for_word() {
        let before = "\u{feff}{\r\n  \"provider\": {\r\n    \"alloto\": {\r\n      // by hand\r\n      \"options\": { \"baseURL\": \"https://mine.example/v1\", },\r\n    },\r\n  },\r\n}\r\n";
        let (_temp, context) = home(&[(NAME, before)]);
        let (_, text, managed) = written(&context);
        assert!(!text.contains("by hand"));
        assert!(text.starts_with('\u{feff}'));
        assert!(!text.replace("\r\n", "").contains('\n'), "line ends stay");
        let left = undone(&text, Some(before), &managed).unwrap();
        assert!(left.starts_with('\u{feff}'), "{left}");
        assert!(left.contains("// by hand"), "{left}");
        assert!(left.contains("https://mine.example/v1"), "{left}");
        assert!(!left.contains(KEY) && !left.contains("\"model\""), "{left}");
    }

    #[test]
    fn a_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = home(&[]);
        let (_, text, managed) = written(&context);
        assert_eq!(undone(&text, None, &managed), None);
        let schema = text.replacen(
            '{',
            "{\n  \"$schema\": \"https://opencode.ai/config.json\",",
            1,
        );
        assert_eq!(undone(&schema, None, &managed), None);
        let more = text.replacen('{', "{\n  \"theme\": \"dark\",", 1);
        let left = undone(&more, None, &managed).unwrap();
        assert!(left.contains("dark") && !left.contains("alloto"), "{left}");
    }

    const KILO_DEFAULT: &str = ".config/kilo/kilo.jsonc";

    fn write_text(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn kilo_context_at(platform: Platform) -> (tempfile::TempDir, TargetContext) {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let context = test_context("kilo-code", &home, &temp.path().join("state"), platform);
        (temp, context)
    }

    /// A home with the given files under it and Kilo's default folder present.
    fn kilo_home_at(
        platform: Platform,
        files: &[(&str, &str)],
    ) -> (tempfile::TempDir, TargetContext) {
        let (temp, context) = kilo_context_at(platform);
        std::fs::create_dir_all(kilo_folder(&context)).unwrap();
        for (relative, text) in files {
            write_text(&context.home.join(relative), text);
        }
        (temp, context)
    }

    fn kilo_home(files: &[(&str, &str)]) -> (tempfile::TempDir, TargetContext) {
        kilo_home_at(Platform::MacOs, files)
    }

    fn kilo_plan_for(context: &TargetContext) -> Result<Plan, Issue> {
        let model = |id: &str, name: Option<&str>| Model {
            id: id.to_owned(),
            name: name.map(str::to_owned),
        };
        kilo_plan(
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

    /// What a Kilo write leaves in its only file, with its managed fields.
    fn kilo_written(context: &TargetContext) -> (PathBuf, String, Vec<ManagedField>) {
        let plan = kilo_plan_for(context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert!(write.private, "the key is in it");
        assert_eq!(write.format, ManagedFormat::OpenCode);
        (
            write.path.clone(),
            String::from_utf8(write.bytes.clone()).unwrap(),
            write.managed.clone(),
        )
    }

    #[test]
    fn kilo_writes_the_same_provider_shape_as_opencode() {
        let (_temp, context) = kilo_home(&[]);
        let plan = kilo_plan_for(&context).unwrap();
        let [write] = plan.writes.as_slice() else {
            panic!("{plan:?}");
        };
        assert_eq!(write.path, context.home.join(KILO_DEFAULT));
        assert!(write.private);
        assert_eq!(write.format, ManagedFormat::OpenCode);
        let value: Value = serde_json::from_slice(&write.bytes).unwrap();
        assert_eq!(value["model"], "alloto/deepseek-sample");
        let provider = &value["provider"]["alloto"];
        assert_eq!(provider["name"], "Alloto");
        assert_eq!(provider["npm"], "@ai-sdk/openai-compatible");
        assert_eq!(provider["options"]["baseURL"], "https://api.alloto.ai/v1");
        assert_eq!(provider["options"]["apiKey"], KEY);
        let models = provider["models"].as_object().unwrap();
        assert_eq!(models.len(), 3);
        assert_eq!(
            models["claude-sample"]["provider"]["npm"],
            "@ai-sdk/anthropic"
        );
        assert_eq!(models["gpt-sample"]["provider"]["npm"], "@ai-sdk/openai");
        assert_eq!(models["gpt-sample"]["name"], "gpt-sample");
        assert_eq!(models["claude-sample"]["name"], "Claude Sample");
        assert!(models["deepseek-sample"].get("provider").is_none());
        for model in models.values() {
            assert_eq!(
                model["limit"],
                json!({ "context": 200_000, "output": 32_000 })
            );
        }
        let opencode = test_context(
            "opencode",
            &context.home,
            &context.state_root,
            Platform::MacOs,
        );
        assert_eq!(
            write.managed,
            plan_for(&opencode).unwrap().writes[0].managed
        );
    }

    #[test]
    fn kilo_writes_the_file_it_reads() {
        let body = "{\n  // mine\n  \"model\": \"other/one\",\n}\n";
        let (_temp, context) = kilo_home(&[]);
        let (path, _, _) = kilo_written(&context);
        assert_eq!(path, context.home.join(KILO_DEFAULT));
        assert!(!path.exists(), "planning does not write the file");

        let (_temp, context) = kilo_home(&[(".config/kilo/kilo.json", body)]);
        let (path, text, _) = kilo_written(&context);
        assert_eq!(path, context.home.join(".config/kilo/kilo.json"));
        assert!(text.contains("// mine"));
        assert!(!context.home.join(".config/kilo/kilo.jsonc").exists());

        let (_temp, context) = kilo_home(&[
            (".config/kilo/kilo.json", body),
            (".config/kilo/kilo.jsonc", "{\n  // main\n}\n"),
        ]);
        let (path, text, _) = kilo_written(&context);
        assert_eq!(path, context.home.join(KILO_DEFAULT));
        assert!(text.contains("// main"));
        assert!(!text.contains("other/one"));
    }

    #[test]
    fn kilo_keeps_comments_layout_and_other_settings_and_undo_is_exact() {
        let crlf_bom = "\u{feff}{\r\n  // mine\r\n  \"$schema\": \"https://app.kilo.ai/config.json\",\r\n  \"model\": \"other/one\",\r\n  \"provider\": {\r\n    \"keep\": { \"name\": \"Keep\", },\r\n  },\r\n}\r\n";
        let cases: &[(&str, Option<&str>)] = &[
            (KILO_DEFAULT, None),
            (KILO_DEFAULT, Some("")),
            (KILO_DEFAULT, Some(" \r\n")),
            (KILO_DEFAULT, Some("\u{feff}")),
            (KILO_DEFAULT, Some("{\n  \"theme\": \"dark\"\n}\n")),
            (KILO_DEFAULT, Some("{\"model\":\"other/one\"}")),
            (
                KILO_DEFAULT,
                Some(
                    "{\n  \"provider\": {\n    \"alloto\": { \"options\": { \"baseURL\": \"https://mine.example/v1\" } }\n  }\n}\n",
                ),
            ),
            (
                ".config/kilo/kilo.json",
                Some(
                    "{\n  // mine\n  \"model\": \"other/one\",\n  \"provider\": {\n    \"keep\": { \"name\": \"Keep\" },\n  },\n}\n",
                ),
            ),
            (KILO_DEFAULT, Some(crlf_bom)),
        ];
        for (relative, before) in cases {
            let files: Vec<(&str, &str)> = before
                .map(|text| vec![(*relative, text)])
                .unwrap_or_default();
            let (_temp, context) = kilo_home(&files);
            let (path, text, managed) = kilo_written(&context);
            assert_eq!(path, context.home.join(relative));
            let written = Doc::parse(&text).unwrap();
            assert_eq!(written.get_str(&["model"]), Some("alloto/deepseek-sample"));
            assert_eq!(
                written.get_str(&["provider", "alloto", "name"]),
                Some("Alloto")
            );
            assert_eq!(
                written.get_str(&["provider", "alloto", "options", "baseURL"]),
                Some("https://api.alloto.ai/v1")
            );
            assert_eq!(
                written.get_str(&["provider", "alloto", "options", "apiKey"]),
                Some(KEY)
            );
            let Some(before) = before else {
                assert_eq!(undone(&text, None, &managed), None);
                continue;
            };
            assert_eq!(
                undone(&text, Some(before), &managed).as_deref(),
                Some(*before),
                "{relative}"
            );
            // What the user had stays where it was.
            for kept in ["// mine", "\"keep\"", "$schema"] {
                if before.contains(kept) {
                    assert!(text.contains(kept), "{kept} in {text}");
                }
            }
            if before.starts_with('\u{feff}') {
                assert!(text.starts_with('\u{feff}'), "{text}");
            }
            if before.contains("\r\n") && !before.starts_with(" \r\n") {
                assert!(!text.replace("\r\n", "").contains('\n'), "line ends stay");
            }
            if before.contains("\"theme\"") {
                assert!(text.contains("\"theme\": \"dark\""), "{text}");
            }
        }
    }

    #[test]
    fn kilo_puts_back_an_existing_alloto_entry_and_address_detects_it() {
        let before = "\u{feff}{\r\n  \"model\": \"alloto/old-model\",\r\n  \"provider\": {\r\n    \"alloto\": {\r\n      // by hand\r\n      \"options\": { \"baseURL\": \"https://mine.example/v1\", },\r\n    },\r\n  },\r\n}\r\n";
        let (_temp, context) = kilo_home(&[(KILO_DEFAULT, before)]);
        assert_eq!(
            kilo_address(&context).as_deref(),
            Some("https://mine.example/v1")
        );
        let (path, text, managed) = kilo_written(&context);
        assert!(!text.contains("by hand"));
        assert!(text.starts_with('\u{feff}'));
        assert!(!text.replace("\r\n", "").contains('\n'), "line ends stay");
        assert_eq!(
            kilo_address(&context).as_deref(),
            Some("https://mine.example/v1"),
            "planning does not change what is read"
        );
        write_text(&path, &text);
        assert_eq!(
            kilo_address(&context).as_deref(),
            Some("https://api.alloto.ai/v1")
        );
        assert_eq!(
            undone(&text, Some(before), &managed).as_deref(),
            Some(before)
        );
    }

    #[test]
    fn kilo_undo_keeps_what_the_user_chose_later() {
        let before = "{\n  \"model\": \"other/one\",\n  \"theme\": \"dark\",\n}\n";
        let (_temp, context) = kilo_home(&[(KILO_DEFAULT, before)]);
        let (_, text, managed) = kilo_written(&context);
        let with_model = |model: &str| text.replace("alloto/deepseek-sample", model);

        // Another of Alloto's models goes with Alloto.
        let left = undone(&with_model("alloto/gpt-sample"), Some(before), &managed).unwrap();
        assert_eq!(left, before);
        // Another provider's model is the user's own choice.
        let left = undone(&with_model("later/two"), Some(before), &managed).unwrap();
        let doc = Doc::parse(&left).unwrap();
        assert!(doc.get(&["provider", "alloto"]).is_none(), "{left}");
        assert_eq!(doc.get_str(&["model"]), Some("later/two"));
        assert_eq!(doc.get_str(&["theme"]), Some("dark"));
        assert!(!left.contains(KEY));
        // A provider pointed elsewhere is no longer Alloto's.
        let theirs = text.replace("https://api.alloto.ai/v1", "https://elsewhere.example/v1");
        assert_eq!(
            undone(&theirs, Some(before), &managed).as_deref(),
            Some(theirs.as_str())
        );
        // Gone by hand, with the default model left behind.
        let left = undone(
            "{ \"model\": \"alloto/gpt-sample\" }\n",
            Some(before),
            &managed,
        )
        .unwrap();
        assert_eq!(left, "{ \"model\": \"other/one\" }\n");
        // Something the user added after the write stays, and the key goes.
        let added = text.replacen('{', "{\n  \"share\": \"disabled\",", 1);
        let left = undone(&added, Some(before), &managed).unwrap();
        let doc = Doc::parse(&left).unwrap();
        assert_eq!(doc.get_str(&["share"]), Some("disabled"));
        assert_eq!(doc.get_str(&["model"]), Some("other/one"));
        assert_eq!(doc.get_str(&["theme"]), Some("dark"));
        assert!(doc.get(&["provider", "alloto"]).is_none());
        assert!(!left.contains(KEY), "{left}");

        // A new file the user gave another default model stays for that model.
        let (_temp, context) = kilo_home(&[]);
        let (_, text, managed) = kilo_written(&context);
        let changed = text.replace("alloto/deepseek-sample", "later/two");
        let left = undone(&changed, None, &managed).unwrap();
        let doc = Doc::parse(&left).unwrap();
        assert_eq!(doc.get_str(&["model"]), Some("later/two"));
        assert!(doc.get(&["provider", "alloto"]).is_none());
        assert!(!left.contains(KEY), "{left}");
    }

    #[test]
    fn kilo_file_alloto_made_goes_away_unless_the_user_added_to_it() {
        let (_temp, context) = kilo_home(&[]);
        let (_, text, managed) = kilo_written(&context);
        assert_eq!(undone(&text, None, &managed), None);
        let schema = text.replacen(
            '{',
            "{\n  \"$schema\": \"https://app.kilo.ai/config.json\",",
            1,
        );
        assert_eq!(undone(&schema, None, &managed), None);
        let more = text.replacen('{', "{\n  \"theme\": \"dark\",", 1);
        let left = undone(&more, None, &managed).unwrap();
        let doc = Doc::parse(&left).unwrap();
        assert_eq!(doc.get_str(&["theme"]), Some("dark"));
        assert!(doc.get(&["provider", "alloto"]).is_none());
        assert!(doc.get(&["model"]).is_none());
        assert!(!left.contains(KEY), "{left}");
    }

    #[test]
    fn kilo_refuses_configurations_where_alloto_would_not_take_effect() {
        for text in [
            r#"{"providers":{"alloto":{"name":"Mine"}}}"#,
            r#"{"enabled_providers":["anthropic"]}"#,
            r#"{"enabled_providers":[]}"#,
            r#"{"disabled_providers":["alloto"]}"#,
        ] {
            for name in ["kilo.json", "kilo.jsonc"] {
                let relative = format!(".config/kilo/{name}");
                let (_temp, context) = kilo_home(&[(relative.as_str(), text)]);
                let error = kilo_plan_for(&context).unwrap_err();
                assert_eq!(error.code, ErrorCode::Conflict, "{name} {text}");
                assert!(error.path.unwrap().ends_with(name));
                assert_eq!(
                    std::fs::read_to_string(context.home.join(&relative)).unwrap(),
                    text,
                    "nothing was changed"
                );
            }
        }
        // The other file Kilo reads is checked too.
        let (_temp, context) = kilo_home(&[
            (KILO_DEFAULT, "{}\n"),
            (".config/kilo/kilo.json", r#"{"providers":{"alloto":{}}}"#),
        ]);
        let error = kilo_plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(error.path.unwrap().ends_with("kilo.json"));

        for text in [
            r#"{"enabled_providers":["anthropic","alloto"]}"#,
            r#"{"disabled_providers":["anthropic"]}"#,
        ] {
            let (_temp, context) = kilo_home(&[(KILO_DEFAULT, text)]);
            assert!(kilo_plan_for(&context).is_ok(), "{text}");
        }
        let (_temp, context) = kilo_home(&[(KILO_DEFAULT, "{ broken")]);
        let error = kilo_plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert!(error.line.is_some());
        assert_eq!(
            std::fs::read_to_string(context.home.join(KILO_DEFAULT)).unwrap(),
            "{ broken"
        );
    }

    #[test]
    fn kilo_refuses_a_higher_priority_home_configuration_that_overrides_alloto() {
        for (relative, text) in [
            (".kilo/kilo.jsonc", r#"{"model":"other/one"}"#),
            (
                ".kilo/kilo.json",
                r#"{"provider":{"alloto":{"options":{"baseURL":"https://mine.example/v1"}}}}"#,
            ),
            (".kilo/opencode.json", r#"{"provider":{"alloto":{}}}"#),
            (".kilo/config.json", r#"{"model":"other/one"}"#),
            (".kilocode/kilo.jsonc", r#"{"model":"other/one"}"#),
            (".kilocode/opencode.jsonc", r#"{"provider":{"alloto":{}}}"#),
        ] {
            let (_temp, context) = kilo_home(&[(relative, text)]);
            let error = kilo_plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{relative}");
            let path = error.path.unwrap();
            assert_eq!(Path::new(&path), context.home.join(relative), "{relative}");
            assert!(!context.home.join(KILO_DEFAULT).exists());
        }
        // A custom configuration directory does not bypass the home folder.
        let (temp, mut context) = kilo_context_at(Platform::MacOs);
        let custom = temp.path().join("kilo-config");
        context.dirs.insert("kilo-code", custom.clone());
        write_text(&custom.join("kilo.jsonc"), "{\"theme\":\"dark\"}");
        write_text(
            &context.home.join(".kilo/kilo.jsonc"),
            r#"{"model":"other/one"}"#,
        );
        let error = kilo_plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);

        // Unreadable higher-priority configuration cannot be proven harmless.
        let (_temp, context) = kilo_home(&[(".kilo/kilo.jsonc", "{ broken")]);
        let error = kilo_plan_for(&context).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        let path = error.path.unwrap();
        assert_eq!(
            Path::new(&path),
            context.home.join(".kilo/kilo.jsonc"),
            "{path}"
        );

        // Settings that do not pick a model or Alloto's provider are fine.
        let (_temp, context) = kilo_home(&[
            (".kilo/kilo.jsonc", r#"{"theme":"dark"}"#),
            (
                ".kilo/opencode.json",
                r#"{"provider":{"keep":{"name":"Keep"}}}"#,
            ),
        ]);
        let (path, text, _) = kilo_written(&context);
        assert_eq!(path, context.home.join(KILO_DEFAULT));
        assert!(!text.contains("Keep"));

        // A configuration directory that is itself the home folder's .kilo.
        let (temp, mut context) = kilo_context_at(Platform::MacOs);
        let dot_kilo = context.home.join(".kilo");
        context.dirs.insert("kilo-code", dot_kilo.clone());
        std::fs::create_dir_all(&dot_kilo).unwrap();
        let (path, _, _) = kilo_written(&context);
        assert_eq!(path, dot_kilo.join("kilo.jsonc"));
        let _ = temp;
    }

    #[test]
    fn kilo_refuses_higher_priority_provider_restrictions_that_would_hide_alloto() {
        for (relative, text) in [
            (".kilo/kilo.jsonc", r#"{"disabled_providers":["alloto"]}"#),
            (
                ".kilo/kilo.json",
                r#"{"disabled_providers":["anthropic","alloto"]}"#,
            ),
            (
                ".kilo/opencode.jsonc",
                r#"{"enabled_providers":["anthropic"]}"#,
            ),
            (".kilo/opencode.json", r#"{"enabled_providers":[]}"#),
            (
                ".kilo/config.json",
                r#"{"providers":{"alloto":{"name":"Mine"}}}"#,
            ),
            (
                ".kilocode/kilo.jsonc",
                r#"{"enabled_providers":["other","anthropic"]}"#,
            ),
            (
                ".kilocode/opencode.json",
                r#"{"disabled_providers":["alloto"]}"#,
            ),
            // A field Alloto cannot read cannot be proven to allow Alloto.
            (".kilo/kilo.jsonc", r#"{"disabled_providers":"alloto"}"#),
            (".kilo/opencode.json", r#"{"enabled_providers":[42]}"#),
            (".kilocode/kilo.jsonc", "[]"),
        ] {
            let (_temp, context) = kilo_home(&[(relative, text)]);
            let error = kilo_plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{relative} {text}");
            let path = error.path.unwrap();
            assert_eq!(
                Path::new(&path),
                context.home.join(relative),
                "{relative} {text}"
            );
            assert!(
                !context.home.join(KILO_DEFAULT).exists(),
                "{relative} {text}"
            );
        }

        for (relative, text) in [
            (
                ".kilo/kilo.jsonc",
                r#"{"enabled_providers":["anthropic","alloto"]}"#,
            ),
            (
                ".kilo/opencode.json",
                r#"{"disabled_providers":["anthropic"]}"#,
            ),
            (".kilocode/kilo.jsonc", r#"{"disabled_providers":[]}"#),
        ] {
            let (_temp, context) = kilo_home(&[(relative, text)]);
            let (path, _, _) = kilo_written(&context);
            assert_eq!(path, context.home.join(KILO_DEFAULT), "{relative} {text}");
        }
    }

    #[test]
    fn kilo_refuses_provider_lists_it_cannot_read() {
        for text in [
            r#"{"disabled_providers":"alloto"}"#,
            r#"{"enabled_providers":{"alloto":true}}"#,
            r#"{"enabled_providers":[42]}"#,
            r#"{"disabled_providers":["anthropic",null]}"#,
        ] {
            let (_temp, context) = kilo_home(&[(KILO_DEFAULT, text)]);
            let error = kilo_plan_for(&context).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict, "{text}");
            assert!(error.path.unwrap().ends_with("kilo.jsonc"), "{text}");
            assert_eq!(
                std::fs::read_to_string(context.home.join(KILO_DEFAULT)).unwrap(),
                text,
                "nothing was changed"
            );
        }
    }

    #[test]
    fn kilo_writes_to_its_configured_directory_on_every_platform() {
        // Kilo keeps its global configuration under .config on Windows too.
        let before = "{\r\n  \"theme\": \"dark\"\r\n}\r\n";
        let (_temp, context) = kilo_home_at(Platform::Windows, &[(KILO_DEFAULT, before)]);
        let (path, text, managed) = kilo_written(&context);
        assert_eq!(path, context.home.join(KILO_DEFAULT));
        assert!(!text.replace("\r\n", "").contains('\n'), "line ends stay");
        assert_eq!(
            undone(&text, Some(before), &managed).as_deref(),
            Some(before)
        );
        assert_eq!(
            kilo_paths(&context),
            [
                context.home.join(KILO_DEFAULT),
                context.home.join(".config/kilo/kilo.json")
            ]
        );

        // A directory from KILO_CONFIG_DIR, resolved by the path layer, wins.
        for platform in [Platform::MacOs, Platform::Windows] {
            let (temp, mut context) = kilo_context_at(platform);
            let custom = temp.path().join("elsewhere").join("kilo");
            context.dirs.insert("kilo-code", custom.clone());
            std::fs::create_dir_all(&custom).unwrap();
            assert_eq!(kilo_folder(&context), custom);
            assert_eq!(
                kilo_paths(&context),
                [custom.join("kilo.jsonc"), custom.join("kilo.json")]
            );
            let before = "{\n  // custom\n  \"theme\": \"dark\"\n}\n";
            write_text(&custom.join("kilo.json"), before);
            let (path, text, managed) = kilo_written(&context);
            assert_eq!(path, custom.join("kilo.json"));
            assert!(text.contains("// custom"));
            assert!(!context.home.join(".config/kilo").exists());
            assert_eq!(
                undone(&text, Some(before), &managed).as_deref(),
                Some(before)
            );
            write_text(&custom.join("kilo.json"), &text);
            assert_eq!(
                kilo_address(&context).as_deref(),
                Some("https://api.alloto.ai/v1")
            );
        }
    }

    #[test]
    fn kilo_can_be_written_twice_and_undo_goes_back_to_the_original() {
        let before = "\u{feff}{\r\n  // mine\r\n  \"model\": \"other/one\",\r\n  \"provider\": {\r\n    \"keep\": { \"name\": \"Keep\" }\r\n  }\r\n}\r\n";
        let (_temp, context) = kilo_home(&[(KILO_DEFAULT, before)]);
        let (path, first, _) = kilo_written(&context);
        write_text(&path, &first);
        let (_, second, managed) = kilo_written(&context);
        assert!(second.contains(KEY));
        assert_eq!(second.matches("\"alloto\"").count(), 1);
        assert!(second.contains("// mine") && second.contains("\"keep\""));
        let written = Doc::parse(&second).unwrap();
        assert_eq!(written.get_str(&["model"]), Some("alloto/deepseek-sample"));
        assert_eq!(
            undone(&second, Some(before), &managed).as_deref(),
            Some(before)
        );
    }
}
