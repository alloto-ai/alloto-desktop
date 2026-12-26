//! The Strix adapter (official v1.8.1, `usestrix/strix`).
//!
//! Strix keeps what would otherwise be environment variables in the `env`
//! object of `~/.strix/cli-config.json`. No variable moves that file; only the
//! `--config` option names another one for a single run.
//!
//! Strix reads the file as strict JSON without a byte order mark and silently
//! ignores one it cannot read, so such a file is refused here instead of being
//! written to no effect.
//!
//! Every run saves the file again as `{"env": …}` with two-space indentation
//! and no final newline, and saves the key and the address under the names
//! OpenAI's own client uses, whatever they were called before. Alloto writes
//! those names, in that order and layout, so the save changes nothing and Undo
//! still finds its own values.
//!
//! The shell wins over the file, and one connection variable set there makes
//! Strix drop the saved address, key and model together.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::jsonc::{Doc, Kind};
use super::super::paths::TargetContext;
use super::super::store::ManagedFormat;
use super::super::types::{ErrorCode, Issue};
use super::{Plan, Wire, ensure_object, json_error, load_jsonc_snapshot, managed, read_jsonc};

const MODEL: &str = "STRIX_LLM";
const KEY: &str = "OPENAI_API_KEY";
const BASE: &str = "OPENAI_BASE_URL";

/// Every name Strix takes the address from; the first one present wins.
const BASE_NAMES: [&str; 5] = [
    "LLM_API_BASE",
    "OPENAI_API_BASE",
    BASE,
    "LITELLM_BASE_URL",
    "OLLAMA_API_BASE",
];

/// The rest of the connection being replaced: the key's other name, the
/// sub-agent models (Strix drops them too when the connection changes), and the
/// headers and body fields, which would otherwise go to Alloto.
const OLD_CONNECTION: [&str; 4] = [
    "LLM_API_KEY",
    "STRIX_EFFORT_LLMS",
    "LLM_EXTRA_HEADERS",
    "LLM_EXTRA_BODY",
];

/// The model, key and address of Strix's two side models. Without an address of
/// its own, a side model is asked for at the main one, where neither its name
/// nor its key is known, and Strix refuses to start. Without a side model Strix
/// uses the main one for that work.
const SIDE_MODELS: [[&str; 3]; 2] = [
    [
        "STRIX_DEDUPE_MODEL",
        "DEDUPE_LLM_API_KEY",
        "DEDUPE_LLM_API_BASE",
    ],
    [
        "STRIX_ACTION_APPROVAL_MODEL",
        "ACTION_APPROVAL_API_KEY",
        "ACTION_APPROVAL_API_BASE",
    ],
];

pub(super) fn folder(context: &TargetContext) -> PathBuf {
    context.home.join(".strix")
}

pub(super) fn path(context: &TargetContext) -> PathBuf {
    folder(context).join("cli-config.json")
}

/// The address Strix takes from the file, whoever wrote it.
pub(super) fn address(context: &TargetContext) -> Option<String> {
    let doc = read_jsonc(&path(context)).ok()?;
    BASE_NAMES
        .iter()
        .find_map(|name| doc.get_str(&["env", name]))
        .map(str::to_owned)
}

pub(super) fn plan(context: &TargetContext, wire: &Wire<'_>) -> Result<Plan, Issue> {
    let path = path(context);
    let (snapshot, mut doc) = load_jsonc_snapshot(&path)?;
    let blank = snapshot.raw.is_none() || snapshot.text.trim().is_empty();
    if !blank {
        check_readable(&path, &snapshot.text, snapshot.style.bom)?;
    }
    ensure_object(&mut doc, &["env"])?;
    check_names(&path, &doc)?;

    // `openai/` picks the OpenAI-compatible client; the rest is sent as is.
    let model = format!("openai/{}", wire.primary_model()?);
    let base = wire.openai_base();
    let key = wire.key.expose();
    let mut fields = Vec::new();
    for name in replaced(&doc) {
        doc.remove(&["env", name])
            .map_err(|error| json_error(&path, error))?;
        // Nothing is left there, so there is no value to recognize.
        fields.push(managed(&format!("env.{name}"), ""));
    }
    for (name, value) in [(MODEL, model.as_str()), (KEY, key), (BASE, base.as_str())] {
        doc.set(&["env", name], &json!(value))
            .map_err(|error| json_error(&path, error))?;
        // The address ends up first: Undo takes it as the sign that Strix still
        // uses Alloto.
        fields.insert(0, managed(&format!("env.{name}"), value));
    }

    let text = doc.source();
    let text = if blank { text.trim_end() } else { text };
    let bytes = text.as_bytes().to_vec();
    Ok(Plan::default().write_snapshot(path, bytes, true, &snapshot, ManagedFormat::Jsonc, fields))
}

fn check_readable(path: &Path, text: &str, bom: bool) -> Result<(), Issue> {
    let invalid = |message: &str| {
        Issue::new(ErrorCode::InvalidConfig, message).at_path(path.display().to_string())
    };
    if bom {
        return Err(invalid(
            "Strix cannot read a file that starts with a byte order mark; nothing was changed.",
        )
        .at_line(1));
    }
    match serde_json::from_str::<Value>(text) {
        Ok(_) => Ok(()),
        Err(error) => Err(invalid(
            "Strix reads strict JSON only, without comments or trailing commas; nothing was changed.",
        )
        .at_line(error.line())),
    }
}

/// Strix upper-cases every name, so another spelling of a name used here would
/// compete with it.
fn check_names(path: &Path, doc: &Doc) -> Result<(), Issue> {
    let Some(Kind::Object(members)) = doc.get(&["env"]).map(|node| &node.kind) else {
        return Err(
            Issue::new(ErrorCode::InvalidConfig, "`env` is not an object.")
                .at_path(path.display().to_string()),
        );
    };
    let used = [MODEL, KEY]
        .into_iter()
        .chain(BASE_NAMES)
        .chain(OLD_CONNECTION)
        .chain(SIDE_MODELS.into_iter().flatten());
    for name in used {
        if members
            .iter()
            .any(|member| member.key != name && member.key.eq_ignore_ascii_case(name))
        {
            return Err(Issue::new(
                ErrorCode::Conflict,
                format!("`env` spells {name} in another case; nothing was changed."),
            )
            .at_path(path.display().to_string()));
        }
    }
    Ok(())
}

/// The names in the file that belong to the connection being replaced.
fn replaced(doc: &Doc) -> Vec<&'static str> {
    let mut names: Vec<_> = BASE_NAMES
        .into_iter()
        .filter(|name| *name != BASE)
        .chain(OLD_CONNECTION)
        .collect();
    for [model, key, base] in SIDE_MODELS {
        let own_address = doc
            .get_str(&["env", base])
            .is_some_and(|url| !url.trim().is_empty());
        if !own_address {
            names.extend([model, key]);
        }
    }
    names.retain(|name| doc.get(&["env", name]).is_some());
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Endpoint, Model};

    const FIRST_SETUP: &str = r#"{
  "env": {
    "STRIX_LLM": "openai/deepseek-sample",
    "OPENAI_API_KEY": "SYNTHETIC-NOT-A-KEY",
    "OPENAI_BASE_URL": "https://api.alloto.ai/v1"
  }
}"#;

    fn plan_on(before: Option<&[u8]>) -> Result<Plan, Issue> {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        let context = test_context("strix", &home, &temp.path().join("state"), Platform::MacOs);
        if let Some(bytes) = before {
            std::fs::create_dir_all(folder(&context)).unwrap();
            std::fs::write(path(&context), bytes).unwrap();
        }
        let key = ApiKey::parse("SYNTHETIC-NOT-A-KEY").unwrap();
        let models = ["deepseek-sample", "gpt-sample"].map(|id| Model {
            id: id.to_owned(),
            name: None,
        });
        let plan = plan(
            &context,
            &Wire {
                key: &key,
                endpoint: &Endpoint::production(),
                models: &models,
                menu: None,
            },
        );
        assert_eq!(
            std::fs::read(path(&context)).ok().as_deref(),
            before,
            "planning changes nothing"
        );
        plan
    }

    fn written(before: Option<&str>) -> String {
        let plan = plan_on(before.map(str::as_bytes)).unwrap();
        assert_eq!(plan.writes.len(), 1);
        assert!(plan.writes[0].private, "the file holds a key");
        String::from_utf8(plan.writes[0].bytes.clone()).unwrap()
    }

    #[test]
    fn a_new_or_empty_file_is_written_the_way_strix_saves_it() {
        // Python's json.dumps(…, indent=2), so Strix's own save changes nothing.
        for before in [None, Some(""), Some(" \n")] {
            assert_eq!(written(before), FIRST_SETUP, "{before:?}");
        }
        assert_eq!(written(Some(FIRST_SETUP)), FIRST_SETUP);
    }

    #[test]
    fn other_settings_keep_their_place_and_line_endings() {
        let before = "{\r\n  \"note\": \"C:\\\\tools\\\\strix\",\r\n  \"env\": {\r\n    \"STRIX_LLM\": \"openrouter/other\",\r\n    \"EXA_API_KEY\": \"mine\"\r\n  }\r\n}\r\n";
        let after = "{\r\n  \"note\": \"C:\\\\tools\\\\strix\",\r\n  \"env\": {\r\n    \"STRIX_LLM\": \"openai/deepseek-sample\",\r\n    \"EXA_API_KEY\": \"mine\",\r\n    \"OPENAI_API_KEY\": \"SYNTHETIC-NOT-A-KEY\",\r\n    \"OPENAI_BASE_URL\": \"https://api.alloto.ai/v1\"\r\n  }\r\n}\r\n";
        assert_eq!(written(Some(before)), after);
    }

    #[test]
    fn what_belongs_to_the_old_connection_goes() {
        let env = |text: &str| serde_json::from_str::<Value>(text).unwrap()["env"].clone();
        let shared = env(&written(Some(
            r#"{"env": {
                "LLM_API_KEY": "old-key",
                "LLM_API_BASE": "https://old.example.invalid/v1",
                "OLLAMA_API_BASE": "http://localhost:11434",
                "STRIX_EFFORT_LLMS": "openrouter/small,openrouter/large",
                "LLM_EXTRA_HEADERS": {"X-Tenant": "old"},
                "STRIX_DEDUPE_MODEL": "openrouter/small",
                "DEDUPE_LLM_API_KEY": "old-key",
                "ACTION_APPROVAL_API_KEY": "old-key",
                "STRIX_REASONING_EFFORT": "low"
            }}"#,
        )));
        assert_eq!(
            shared,
            json!({
                "STRIX_REASONING_EFFORT": "low",
                "STRIX_LLM": "openai/deepseek-sample",
                "OPENAI_API_KEY": "SYNTHETIC-NOT-A-KEY",
                "OPENAI_BASE_URL": "https://api.alloto.ai/v1"
            })
        );

        // A side model with an address of its own does not touch the main one.
        let own = r#"{"env": {"STRIX_DEDUPE_MODEL": "openai/small", "DEDUPE_LLM_API_KEY": "own", "DEDUPE_LLM_API_BASE": "https://own.example.invalid/v1"}}"#;
        let kept = env(&written(Some(own)));
        assert_eq!(kept["STRIX_DEDUPE_MODEL"], "openai/small");
        assert_eq!(kept["DEDUPE_LLM_API_KEY"], "own");
    }

    #[test]
    fn a_file_strix_would_not_read_is_refused_with_its_line() {
        for (before, line) in [
            (&b"{\n  // mine\n  \"env\": {}\n}"[..], Some(2)),
            (b"{\n  \"env\": {},\n}", Some(3)),
            (b"\xef\xbb\xbf{\"env\": {}}", Some(1)),
            (b"{\"env\": ", None),
            (b"{\"env\": []}", None),
            (b"[]", None),
        ] {
            let issue = plan_on(Some(before)).unwrap_err();
            let shown = String::from_utf8_lossy(before);
            assert_eq!(issue.code, ErrorCode::InvalidConfig, "{shown}");
            if line.is_some() {
                assert_eq!(issue.line, line, "{shown}");
            }
        }
        let issue = plan_on(Some(br#"{"env": {"strix_llm": "openrouter/other"}}"#)).unwrap_err();
        assert_eq!(issue.code, ErrorCode::Conflict);
    }
}
