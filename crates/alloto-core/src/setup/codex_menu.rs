//! The model list Codex reads instead of its built-in one.
//!
//! Codex takes the file that `model_catalog_json` names as its whole list. It
//! refuses to start when that file is missing, is not valid JSON, is empty, or
//! when one entry lacks a required field, so nothing is written that has not
//! passed [`valid`].
//!
//! GPT entries are the service's own, word for word: they carry the
//! instructions and limits Codex expects of its models. Every other model gets
//! a plain entry with the required fields only. Copying a GPT entry would bring
//! along its description, its suggested replacement and its faster tiers.

use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use super::types::Model;

/// The file in Codex's own folder, so that Codex keeps working after Alloto and
/// its data are removed.
pub(super) const FILE: &str = "alloto-models.json";

/// Codex drops the whole list when an entry lacks one of these.
const REQUIRED: [&str; 11] = [
    "slug",
    "display_name",
    "visibility",
    "priority",
    "supported_in_api",
    "shell_type",
    "truncation_policy",
    "supported_reasoning_levels",
    "support_verbosity",
    "model_messages",
    "experimental_supported_tools",
];

/// The same size every other client is given.
const CONTEXT_WINDOW: u32 = 200_000;

const INSTRUCTIONS: &str = "\
You are a coding agent running in Codex. You and the user share one workspace, and you work with them until the task is done.

# Working

- Read the relevant files before you change them. Search with `rg` and `rg --files`.
- Keep going until the request is fully handled: make the change, then check it by running the relevant tests or commands.
- Keep changes small and in the style of the code around them. Do not add features, files or comments nobody asked for.
- Follow the AGENTS.md files that cover the files you work on.
- The workspace may hold changes you did not make. Leave them alone. Never run commands that throw work away, such as `git reset --hard` or `git checkout --`, unless the user clearly asked for that.
- When a command needs approval or the sandbox blocks it, say why you need it instead of working around the block.

# Answering

- Before your first tool call, say in one sentence what you are about to do. Send a short update when you learn something that matters or change direction.
- Finish with what you changed, how you checked it, and anything still open. Be brief. Name files with their path and line, such as `src/app.rs:42`.
- If a test fails or you did not check something, say so.
- When asked for a review, list the problems first, the most serious one on top, each with its file and line.
";

/// The reasoning levels a model other than GPT really tells apart, and the one
/// it starts with. A level the service does not know for a model is ignored,
/// which looks like a choice that does nothing, so unknown models get none.
fn levels(id: &str) -> (&'static [&'static str], Option<&'static str>) {
    const CLAUDE: &[&str] = &["low", "medium", "high", "xhigh"];
    match id.strip_suffix("-eco").unwrap_or(id) {
        "claude-opus-5-5" | "claude-opus-5-6" | "claude-sonnet-5-6" | "claude-haiku-5-5" => {
            (CLAUDE, Some("medium"))
        }
        "claude-sonnet-5-5" => (CLAUDE, Some("high")),
        "deepseek-v4.1-flash" => (&["low", "high"], Some("high")),
        id if id.starts_with("gemini-4-") => (&["low", "medium", "high"], Some("high")),
        _ => (&[], None),
    }
}

fn describe(level: &str) -> &'static str {
    match level {
        "low" => "Fast responses with lighter reasoning",
        "medium" => "Balances speed and reasoning depth for everyday tasks",
        "high" => "Greater reasoning depth for complex problems",
        _ => "Extra high reasoning depth for complex problems",
    }
}

fn plain_entry(model: &Model, priority: i64) -> Value {
    let (levels, default) = levels(&model.id);
    let levels: Vec<Value> = levels
        .iter()
        .map(|level| json!({ "effort": level, "description": describe(level) }))
        .collect();
    let mut entry = json!({
        "slug": model.id,
        "display_name": model.name.as_deref().unwrap_or(&model.id),
        "visibility": "list",
        "priority": priority,
        "supported_in_api": true,
        "shell_type": "unified_exec",
        "truncation_policy": { "mode": "tokens", "limit": 10_000 },
        "supported_reasoning_levels": levels,
        "support_verbosity": false,
        "model_messages": {
            "instructions_template": INSTRUCTIONS,
            "approvals": null,
            "collaboration_modes": null,
            "auto_review": null,
            "permissions": null,
            "multi_agent": null,
        },
        "experimental_supported_tools": [],
        "context_window": CONTEXT_WINDOW,
    });
    if let Some(default) = default {
        entry["default_reasoning_level"] = json!(default);
    }
    entry
}

pub(super) fn slug(entry: &Value) -> &str {
    entry
        .get("slug")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Codex uses such a model on its own and leaves it out of the menu.
pub(super) fn hidden(entry: &Value) -> bool {
    entry.get("visibility").and_then(Value::as_str) == Some("hide")
}

/// The file that lists exactly `models`, or `None` when it would not be one
/// Codex accepts. `gpt` is what the service sent for this key.
pub(super) fn render(gpt: &[Value], models: &[Model]) -> Option<Vec<u8>> {
    let wanted: HashSet<&str> = models.iter().map(|model| model.id.as_str()).collect();
    let mut entries: Vec<Value> = gpt
        .iter()
        .filter(|entry| hidden(entry) || wanted.contains(slug(entry)))
        .cloned()
        .collect();
    let last = entries
        .iter()
        .filter_map(|entry| entry.get("priority")?.as_i64())
        .max()
        .unwrap_or(0);
    let own: HashMap<&str, &Value> = gpt.iter().map(|entry| (slug(entry), entry)).collect();
    entries.extend(
        models
            .iter()
            .filter(|model| !own.contains_key(model.id.as_str()))
            .zip(last + 1..)
            .map(|(model, priority)| plain_entry(model, priority)),
    );
    let mut bytes = serde_json::to_vec(&json!({ "models": entries })).ok()?;
    bytes.push(b'\n');
    valid(&bytes).then_some(bytes)
}

/// Whether Codex starts with this file.
pub(super) fn valid(bytes: &[u8]) -> bool {
    let Ok(file) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let Some(entries) = file.get("models").and_then(Value::as_array) else {
        return false;
    };
    let mut seen = HashSet::new();
    entries.iter().any(|entry| !hidden(entry))
        && entries.iter().all(|entry| {
            REQUIRED.iter().all(|name| entry.get(*name).is_some())
                && !slug(entry).is_empty()
                && seen.insert(slug(entry))
        })
}

/// What a list Codex accepts tells Codex about its models: the model ids it
/// names and the reasoning levels every entry in it offers.
pub(super) struct MenuModels {
    pub(super) ids: HashSet<String>,
    pub(super) common_levels: HashSet<String>,
}

/// Read a list Codex accepts. `None` when the bytes are not one.
pub(super) fn menu_models(bytes: &[u8]) -> Option<MenuModels> {
    if !valid(bytes) {
        return None;
    }
    let file = serde_json::from_slice::<Value>(bytes).ok()?;
    let entries = file.get("models")?.as_array()?;
    let ids = entries.iter().map(|entry| slug(entry).to_owned()).collect();
    let mut common_levels: Option<HashSet<String>> = None;
    for entry in entries {
        let levels: HashSet<String> = entry
            .get("supported_reasoning_levels")
            .and_then(Value::as_array)
            .map(|levels| {
                levels
                    .iter()
                    .filter_map(|level| level.get("effort")?.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        common_levels = Some(match common_levels {
            Some(common) => common.intersection(&levels).cloned().collect(),
            None => levels,
        });
    }
    Some(MenuModels {
        ids,
        common_levels: common_levels.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(id: &str) -> Model {
        Model {
            id: id.to_owned(),
            name: None,
        }
    }

    fn gpt(id: &str, visibility: &str) -> Value {
        let mut entry = plain_entry(&model(id), 7);
        entry["visibility"] = json!(visibility);
        entry["upgrade"] = json!({ "model": "gpt-next" });
        entry["supported_reasoning_levels"] = json!([{ "effort": "ultra", "description": "x" }]);
        entry
    }

    fn entries(bytes: &[u8]) -> Vec<Value> {
        serde_json::from_slice::<Value>(bytes).unwrap()["models"]
            .as_array()
            .unwrap()
            .clone()
    }

    #[test]
    fn gpt_models_keep_the_service_entry_and_others_get_a_plain_one() {
        let service = [
            gpt("gpt-6", "list"),
            gpt("gpt-left-out", "list"),
            gpt("codex-auto-review", "hide"),
        ];
        let bytes = render(&service, &[model("claude-opus-5-5"), model("gpt-6")]).unwrap();
        let entries = entries(&bytes);
        assert_eq!(
            entries.iter().map(slug).collect::<Vec<_>>(),
            // A model Codex uses on its own stays, whatever the choice.
            ["gpt-6", "codex-auto-review", "claude-opus-5-5"]
        );
        assert_eq!(entries[0], service[0]);
        assert_eq!(entries[2]["priority"], json!(8));
        assert_eq!(entries[2]["context_window"], json!(200_000));
        for field in ["upgrade", "service_tiers", "apply_patch_tool_type"] {
            assert!(entries[2].get(field).is_none(), "{field}");
        }
        let words = entries[2]["model_messages"].to_string();
        assert!(!words.contains("GPT") && !words.contains("OpenAI"));
    }

    #[test]
    fn other_models_offer_only_levels_the_service_tells_apart() {
        let offered = |id: &str| {
            let entry = plain_entry(&model(id), 1);
            let levels: Vec<String> = entry["supported_reasoning_levels"]
                .as_array()
                .unwrap()
                .iter()
                .map(|level| level["effort"].as_str().unwrap().to_owned())
                .collect();
            let default = entry
                .get("default_reasoning_level")
                .map(|level| level.as_str().unwrap().to_owned());
            (levels, default)
        };
        let all = ["low", "medium", "high", "xhigh"]
            .map(str::to_owned)
            .to_vec();
        for id in [
            "claude-opus-5-5",
            "claude-opus-5-6-eco",
            "claude-sonnet-5-6",
            "claude-haiku-5-5",
        ] {
            assert_eq!(
                offered(id),
                (all.clone(), Some("medium".to_owned())),
                "{id}"
            );
        }
        assert_eq!(offered("claude-sonnet-5-5"), (all, Some("high".to_owned())));
        assert_eq!(offered("deepseek-v4.1-flash-eco").0, ["low", "high"]);
        assert_eq!(offered("gemini-4-pro").0, ["low", "medium", "high"]);
        for id in [
            "kimi-k3",
            "glm-5",
            "claude-future-9",
            "gemini-3-pro",
            "gpt-6-eco",
        ] {
            assert_eq!(offered(id), (Vec::new(), None), "{id}");
        }
        // Every default is one of the offered levels, and none is a level that
        // only GPT models know.
        for id in [
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "deepseek-v4.1-flash",
            "gemini-4-x",
        ] {
            let (levels, default) = offered(id);
            assert!(levels.contains(&default.unwrap()), "{id}");
            assert!(
                !levels
                    .iter()
                    .any(|level| level == "max" || level == "ultra")
            );
        }
    }

    #[test]
    fn a_file_codex_would_refuse_is_never_rendered() {
        assert_eq!(render(&[], &[]), None);
        // Only a model Codex hides: the menu would be empty.
        assert_eq!(render(&[gpt("codex-auto-review", "hide")], &[]), None);
        let mut broken = gpt("gpt-6", "list");
        broken.as_object_mut().unwrap().remove("shell_type");
        assert_eq!(render(&[broken], &[model("gpt-6"), model("glm-5")]), None);
        let twice = gpt("gpt-6", "list");
        assert_eq!(render(&[twice.clone(), twice], &[model("gpt-6")]), None);

        let good = render(&[], &[model("glm-5")]).unwrap();
        assert!(valid(&good));
        assert!(!valid(&good[..good.len() / 2]));
        assert!(!valid(b"") && !valid(b"{}") && !valid(br#"{"models":[]}"#));
        for field in REQUIRED {
            let mut file: Value = serde_json::from_slice(&good).unwrap();
            file["models"][0].as_object_mut().unwrap().remove(field);
            assert!(!valid(file.to_string().as_bytes()), "{field}");
        }
    }

    #[test]
    fn menu_models_reports_the_levels_every_entry_offers() {
        let mut first = gpt("fable-alpha", "list");
        first["supported_reasoning_levels"] = json!([
            { "effort": "low", "description": "x" },
            { "effort": "high", "description": "x" },
        ]);
        let mut hidden = gpt("fable-hidden", "hide");
        hidden["supported_reasoning_levels"] = json!([
            { "effort": "high", "description": "x" },
            { "effort": "max", "description": "x" },
        ]);
        let bytes = render(&[first, hidden], &[model("fable-alpha")]).unwrap();
        let models = menu_models(&bytes).unwrap();
        assert_eq!(
            models.ids,
            HashSet::from(["fable-alpha".to_owned(), "fable-hidden".to_owned()])
        );
        assert_eq!(models.common_levels, HashSet::from(["high".to_owned()]));

        let mut none = gpt("fable-c", "list");
        none["supported_reasoning_levels"] = json!([]);
        let bytes = render(&[none], &[model("fable-c")]).unwrap();
        assert!(menu_models(&bytes).unwrap().common_levels.is_empty());
        assert!(menu_models(b"").is_none());
    }
}
