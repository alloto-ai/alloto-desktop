//! OpenCode: a provider in its global configuration and the default model.
//!
//! OpenCode 1.x knows the `provider` map only. 2.x has a new `providers` map and
//! keeps reading the old one, so the old one works whatever version is there.
//! 2.x also picks up a change while it runs.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::super::jsonc::Kind;
use super::{
    Doc, ErrorCode, Issue, ManagedField, ManagedFormat, Plan, TargetContext, Wire, decode_text,
    encode, ensure_object, json_error, jsonc_parse_issue, load_jsonc, load_jsonc_snapshot, managed,
    managed_value_hash, read_jsonc,
};

const PROVIDER: &str = "alloto";
const ENTRY: [&str; 2] = ["provider", PROVIDER];
const ADDRESS: [&str; 4] = ["provider", PROVIDER, "options", "baseURL"];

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

/// Alloto's address in OpenCode's configuration, if it is there.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let document = read_jsonc(&path(context)).ok()?;
    document.get_str(&ADDRESS).map(str::to_owned)
}

/// Refuse a configuration in which Alloto's provider would have no effect.
fn check(path: &Path) -> Result<(), Issue> {
    let document = load_jsonc(path)?;
    let names_alloto = |list: &str| {
        document.array_items(&[list]).map(|items| {
            items
                .iter()
                .any(|item| matches!(&item.kind, Kind::String(id) if id == PROVIDER))
        })
    };
    let message = if document.get(&["providers", PROVIDER]).is_some() {
        "OpenCode has its own provider called alloto, which would win over this one; nothing was changed."
    } else if names_alloto("enabled_providers") == Some(false)
        || names_alloto("disabled_providers") == Some(true)
    {
        "OpenCode is limited to certain providers and Alloto is not one of them; nothing was changed."
    } else {
        return Ok(());
    };
    Err(Issue::new(ErrorCode::Conflict, message).at_path(path.display().to_string()))
}

pub(super) fn plan(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    for path in paths(context) {
        check(&path)?;
    }
    let path = path(context);
    let (snapshot, mut document) = load_jsonc_snapshot(&path)?;
    let base = wire.openai_base();
    let model = format!("{PROVIDER}/{}", wire.primary_model()?);
    ensure_object(&mut document, &ENTRY[..1])?;
    document
        .set(&ENTRY, &provider(wire, &base))
        .and_then(|()| document.set(&["model"], &json!(model)))
        .map_err(|error| json_error(&path, error))?;
    Ok(Plan::default().write_snapshot(
        path,
        encode(&document),
        true,
        &snapshot,
        ManagedFormat::OpenCode,
        vec![managed("provider.alloto", &base), managed("model", &model)],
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
/// when that leaves nothing of a file that did not exist before Alloto.
pub(super) fn restore(
    current: &[u8],
    baseline: Option<&[u8]>,
    managed: &[ManagedField],
) -> Result<Option<Vec<u8>>, Issue> {
    let parse = |bytes: &[u8]| Doc::parse(&decode_text(bytes)?).map_err(jsonc_parse_issue);
    let mut document = parse(current)?;
    let before = baseline.map(parse).transpose()?;
    if document.get(&ENTRY).is_some() {
        let ours = document.get_str(&ADDRESS).is_some_and(|address| {
            managed
                .first()
                .is_some_and(|field| field.value_hash == managed_value_hash(address))
        });
        if !ours {
            // Someone pointed the provider elsewhere, so it is theirs now.
            return Ok(Some(current.to_vec()));
        }
        document
            .put_back(&ENTRY, before.as_ref())
            .map_err(jsonc_parse_issue)?;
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
    // OpenCode adds `$schema` to a file without it.
    let nothing_left = document
        .member_names()
        .is_some_and(|mut names| names.all(|name| name == "$schema"));
    if before.is_none() && nothing_left {
        return Ok(None);
    }
    Ok(Some(encode(&document)))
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
            context,
            &Wire {
                key: &ApiKey::parse(KEY).unwrap(),
                endpoint: &Endpoint::production(),
                models: &[
                    model("deepseek-sample", Some("DeepSeek Sample")),
                    model("claude-sample", Some("Claude Sample")),
                    model("gpt-sample", None),
                ],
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
}
