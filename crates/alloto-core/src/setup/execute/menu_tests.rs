//! What each client's files hold after the user chose which models to show,
//! and that their own menu comes back. Temporary folders and a synthetic key
//! only.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::*;
use crate::models::ClaudeModel;
use crate::setup::types::{Endpoint, Model};
use crate::setup::{ModelChoice, codex_menu, menu};

struct Fixture {
    _temp: tempfile::TempDir,
    context: TargetContext,
}

impl Fixture {
    fn new(client: &str) -> Self {
        let temp = test_tempdir();
        let home = temp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let context = test_context(client, &home, &temp.path().join("state"), Platform::MacOs);
        Self {
            _temp: temp,
            context,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.context.home.join(name)
    }

    fn put(&self, name: &str, text: &str) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn text(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_str(&self.text(name)).unwrap()
    }

    fn choose(&self, picked: &[&str]) {
        let picked: Vec<String> = picked.iter().map(|id| (*id).to_owned()).collect();
        let choice = if picked.is_empty() {
            ModelChoice::All
        } else {
            ModelChoice::Only {
                known: picked.clone(),
                picked,
            }
        };
        menu::save(&self.context.state_root, &choice).unwrap();
    }

    fn write(&self, catalog: &Catalog) -> Row {
        configure_one_at(&key(), catalog, &self.context)
    }

    fn write_ok(&self, catalog: &Catalog) {
        let row = self.write(catalog);
        assert!(matches!(row.state, RowState::Configured), "{row:?}");
    }

    fn undo(&self) {
        let target = Target::new(self.context.client.clone(), self.context.scope.clone());
        let report = undo_internal_at(
            Selection::Targets(vec![target]),
            self.context.state_root.clone(),
            &|_| Ok(self.context.clone()),
        );
        assert!(report.results[0].error.is_none(), "{report:?}");
    }

    fn status(&self) -> Row {
        status_row(&self.context, &Store::for_context(&self.context))
    }

    fn codex_slugs(&self) -> Vec<String> {
        self.json(LIST)["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| codex_menu::slug(entry).to_owned())
            .collect()
    }
}

const CLAUDE: &str = ".claude/settings.json";
const CONFIG: &str = ".codex/config.toml";
const LIST: &str = ".codex/alloto-models.json";

fn key() -> ApiKey {
    ApiKey::parse("sk-alloto-synthetic-key").unwrap()
}

fn plain_catalog() -> Catalog {
    let models = [
        "claude-opus-5-5",
        "claude-opus-5-6-eco",
        "deepseek-v4.1-flash",
        "gpt-6-sol",
    ]
    .map(|id| Model {
        id: id.to_owned(),
        name: None,
    })
    .to_vec();
    Catalog::new(models, Endpoint::production(), &key())
}

fn catalog() -> Catalog {
    let claude = [
        ("claude-opus-5-5", "Claude Opus 5.5", None),
        ("claude-opus-5-6", "Claude Opus 5.6", None),
        (
            "claude-opus-5-6[Eco]",
            "Claude Opus 5.6 [Eco]",
            Some("Opus 5.6 Eco"),
        ),
    ]
    .map(|(id, name, description)| ClaudeModel {
        id: id.to_owned(),
        display_name: Some(name.to_owned()),
        description: description.map(str::to_owned),
        family: Some("opus".to_owned()),
    });
    let gpt = json!({
        "slug": "gpt-6-sol", "display_name": "GPT-6 Sol", "visibility": "list",
        "priority": 1, "supported_in_api": true, "shell_type": "unified_exec",
        "truncation_policy": { "mode": "tokens", "limit": 10_000 },
        "supported_reasoning_levels": [], "support_verbosity": true,
        "model_messages": {}, "experimental_supported_tools": [],
    });
    plain_catalog().with_client_lists(Some(claude.to_vec()), Some(vec![gpt]))
}

#[test]
fn claude_code_lists_only_the_chosen_models_and_its_own_menu_comes_back() {
    let own = "{\n  // mine\n  \"modelPicker\": { \"options\": [ { \"model\": \"opus\" } ] },\n  \"theme\": \"dark\"\n}\n";
    let fixture = Fixture::new("claude-code");
    fixture.put(CLAUDE, own);
    fixture.choose(&["claude-opus-5-6-eco", "claude-opus-5-6", "gpt-6-sol"]);
    fixture.write_ok(&catalog());
    let written = crate::setup::jsonc::Doc::parse(&fixture.text(CLAUDE)).unwrap();
    let node = written.get(&["modelPicker"]).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&written.source()[node.start..node.end]).unwrap(),
        json!({
            "options": [
                { "model": "claude-opus-5-6", "label": "Claude Opus 5.6" },
                {
                    "model": "claude-opus-5-6[Eco]",
                    "label": "Claude Opus 5.6 [Eco]",
                    "description": "Opus 5.6 Eco",
                },
            ],
            "replaceBuiltInOptions": true,
        })
    );

    // Every model again: the menu from before Alloto is back, word for word.
    fixture.choose(&[]);
    fixture.write_ok(&catalog());
    let text = fixture.text(CLAUDE);
    assert!(
        text.contains(r#"{ "options": [ { "model": "opus" } ] }"#),
        "{text}"
    );
    assert!(text.contains("ANTHROPIC_BASE_URL"));

    fixture.choose(&["claude-opus-5-5"]);
    fixture.write_ok(&catalog());
    fixture.undo();
    assert_eq!(fixture.text(CLAUDE), own);
}

#[test]
fn a_claude_code_menu_changed_by_the_user_is_never_overwritten() {
    let fixture = Fixture::new("claude-code");
    fixture.choose(&["claude-opus-5-5"]);
    fixture.write_ok(&catalog());
    let mut settings = fixture.json(CLAUDE);
    let theirs = json!({ "options": [{ "model": "haiku" }] });
    settings["modelPicker"] = theirs.clone();
    fixture.put(CLAUDE, &settings.to_string());

    fixture.choose(&[]);
    fixture.write_ok(&catalog());
    assert_eq!(fixture.json(CLAUDE)["modelPicker"], theirs);
    fixture.undo();
    let left = fixture.json(CLAUDE);
    assert_eq!(left["modelPicker"], theirs);
    assert!(
        left.get("env")
            .is_none_or(|env| env.get("ANTHROPIC_BASE_URL").is_none())
    );
}

#[test]
fn a_reformatted_claude_code_menu_is_still_ours() {
    let fixture = Fixture::new("claude-code");
    fixture.choose(&["claude-opus-5-5"]);
    fixture.write_ok(&catalog());
    // Claude Code rewrites the file in its own layout when a setting changes.
    let mut settings = fixture.json(CLAUDE);
    settings["theme"] = json!("dark");
    fixture.put(CLAUDE, &serde_json::to_string_pretty(&settings).unwrap());
    fixture.undo();
    assert_eq!(fixture.json(CLAUDE)["theme"], json!("dark"));
    assert!(fixture.json(CLAUDE).get("modelPicker").is_none());
}

#[test]
fn claude_desktop_lists_only_the_chosen_models() {
    let fixture = Fixture::new("claude-desktop");
    let profile = "Library/Application Support/Claude-3p/configLibrary/616c6c6f-746f-4000-8000-6465736b746f.json";
    fixture.choose(&["claude-opus-5-6-eco", "claude-opus-5-5"]);
    fixture.write_ok(&catalog());
    assert_eq!(
        fixture.json(profile)["inferenceModels"],
        json!([
            {
                "name": "claude-opus-5-5",
                "labelOverride": "Claude Opus 5.5",
                "anthropicFamilyTier": "opus",
                "isFamilyDefault": true,
            },
            {
                "name": "claude-opus-5-6[Eco]",
                "labelOverride": "Claude Opus 5.6 [Eco]",
                "anthropicFamilyTier": "opus",
            },
        ])
    );
    fixture.choose(&["gpt-6-sol"]);
    fixture.write_ok(&catalog());
    assert!(fixture.json(profile).get("inferenceModels").is_none());
}

#[test]
fn codex_reads_the_chosen_list_and_its_own_settings_come_back() {
    let own = "# mine\nmodel = \"gpt-5\"\nmodel_catalog_json = \"/mine.json\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.choose(&["deepseek-v4.1-flash", "gpt-6-sol"]);
    fixture.write_ok(&catalog());
    assert_eq!(fixture.codex_slugs(), ["gpt-6-sol", "deepseek-v4.1-flash"]);
    let config: toml_edit::DocumentMut = fixture.text(CONFIG).parse().unwrap();
    assert_eq!(config["model"].as_str(), Some("gpt-6-sol"));
    assert_eq!(
        config["model_catalog_json"].as_str(),
        fixture.path(LIST).to_str()
    );

    // Every model: still a list of ours, now a complete one.
    fixture.choose(&[]);
    fixture.write_ok(&catalog());
    assert_eq!(fixture.codex_slugs().len(), 4);

    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);
    assert!(!fixture.path(LIST).exists());
}

#[test]
fn a_codex_list_chosen_by_the_user_stays() {
    let fixture = Fixture::new("codex");
    fixture.write_ok(&catalog());
    let ours = fixture.path(LIST).display().to_string();
    let changed = fixture.text(CONFIG).replace(&ours, "/theirs.json");
    fixture.put(CONFIG, &changed);
    fixture.write_ok(&catalog());
    assert!(fixture.text(CONFIG).contains("\"/theirs.json\""));
    assert!(!refresh_codex_menu_at(&fixture.context, &catalog()).unwrap());
    fixture.undo();
    assert_eq!(
        fixture.text(CONFIG).trim(),
        "model_catalog_json = \"/theirs.json\""
    );
    assert!(!fixture.path(LIST).exists());
}

#[test]
fn a_missing_or_damaged_codex_list_asks_for_repair_and_is_repaired() {
    type Damage = fn(&Path);
    let damages: [(&str, Damage); 5] = [
        ("missing", |path| std::fs::remove_file(path).unwrap()),
        ("no entries", |path| {
            std::fs::write(path, br#"{"models":[]}"#).unwrap()
        }),
        ("cut off", |path| {
            let bytes = std::fs::read(path).unwrap();
            std::fs::write(path, &bytes[..bytes.len() / 2]).unwrap();
        }),
        ("field gone", |path| {
            let text = std::fs::read_to_string(path).unwrap();
            std::fs::write(path, text.replace("shell_type", "shell")).unwrap();
        }),
        ("not text", |path| {
            std::fs::write(path, [0xff, 0x00, 0xfe]).unwrap()
        }),
    ];
    for (name, damage) in damages {
        for by_refresh in [false, true] {
            let fixture = Fixture::new("codex");
            fixture.write_ok(&catalog());
            let good = std::fs::read(fixture.path(LIST)).unwrap();
            assert!(matches!(fixture.status().state, RowState::Configured));
            damage(&fixture.path(LIST));
            assert!(
                !matches!(fixture.status().state, RowState::Configured),
                "{name}"
            );
            let lost = |fixture: &Fixture| client_file_in(&fixture.context).unwrap().menu_broken;
            assert!(lost(&fixture), "{name}");
            if by_refresh {
                assert!(refresh_codex_menu_at(&fixture.context, &catalog()).unwrap());
            } else {
                fixture.write_ok(&catalog());
            }
            assert_eq!(std::fs::read(fixture.path(LIST)).unwrap(), good, "{name}");
            assert!(matches!(fixture.status().state, RowState::Configured));
            assert!(!lost(&fixture), "{name}");
            fixture.undo();
            assert!(!lost(&fixture), "{name}");
            assert!(!fixture.path(LIST).exists(), "{name}");
            assert!(!fixture.path(CONFIG).exists() || fixture.text(CONFIG).trim().is_empty());
        }
    }
}

#[test]
fn undo_works_while_the_codex_list_is_missing() {
    let own = "model = \"gpt-5\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&catalog());
    std::fs::remove_file(fixture.path(LIST)).unwrap();
    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);
}

#[test]
fn an_unreadable_service_list_keeps_the_last_codex_list() {
    // Never read before: Codex is connected as it was without this feature.
    let fixture = Fixture::new("codex");
    fixture.write_ok(&plain_catalog());
    assert!(!fixture.path(LIST).exists());
    assert!(!fixture.text(CONFIG).contains("model_catalog_json"));

    fixture.write_ok(&catalog());
    let good = fixture.text(LIST);
    fixture.write_ok(&plain_catalog());
    assert_eq!(fixture.text(LIST), good);
    assert!(fixture.text(CONFIG).contains("model_catalog_json"));

    // Nothing to keep, or a choice that needs the list: refused, not guessed.
    let config = fixture.text(CONFIG);
    std::fs::write(fixture.path(LIST), "{").unwrap();
    let refused = |fixture: &Fixture| {
        let row = fixture.write(&plain_catalog());
        assert_eq!(row.error.unwrap().code, ErrorCode::Network);
        assert_eq!(fixture.text(CONFIG), config);
        assert_eq!(fixture.text(LIST), "{");
    };
    refused(&fixture);
    fixture.choose(&["gpt-6-sol"]);
    refused(&fixture);
}

#[test]
fn a_refresh_only_touches_the_codex_list() {
    let fixture = Fixture::new("codex");
    assert!(!refresh_codex_menu_at(&fixture.context, &catalog()).unwrap());
    assert!(!fixture.path(LIST).exists());

    fixture.choose(&["gpt-6-sol", "deepseek-v4.1-flash"]);
    fixture.write_ok(&catalog());
    // Codex saves the model picked in its own menu.
    let config = fixture
        .text(CONFIG)
        .replace("\"gpt-6-sol\"", "\"deepseek-v4.1-flash\"");
    fixture.put(CONFIG, &config);
    assert!(!refresh_codex_menu_at(&fixture.context, &catalog()).unwrap());

    let fewer = Catalog::new(
        vec![Model {
            id: "deepseek-v4.1-flash".to_owned(),
            name: None,
        }],
        Endpoint::production(),
        &key(),
    )
    .with_client_lists(Some(Vec::new()), Some(Vec::new()));
    assert!(refresh_codex_menu_at(&fixture.context, &fewer).unwrap());
    assert_eq!(fixture.codex_slugs(), ["deepseek-v4.1-flash"]);
    assert_eq!(fixture.text(CONFIG), config);
    assert!(matches!(fixture.status().state, RowState::Configured));
}

#[test]
fn a_list_left_by_an_interrupted_write_is_replaced_and_later_removed() {
    // The list is written first. When Alloto stops right there, Codex's
    // settings do not name it yet and Codex is untouched.
    let fixture = Fixture::new("codex");
    fixture.put(LIST, "{\"models\":[");
    assert!(!matches!(fixture.status().state, RowState::Configured));
    fixture.write_ok(&catalog());
    assert_eq!(fixture.codex_slugs().len(), 4);
    fixture.undo();
    assert!(!fixture.path(LIST).exists());
}

#[test]
fn a_model_the_service_withdrew_is_left_out_without_an_empty_menu() {
    let fixture = Fixture::new("codex");
    fixture.choose(&["retired-model", "gpt-6-sol"]);
    fixture.write_ok(&catalog());
    assert_eq!(fixture.codex_slugs(), ["gpt-6-sol"]);
    fixture.choose(&["retired-model"]);
    fixture.write_ok(&catalog());
    assert_eq!(fixture.codex_slugs().len(), 4);
}

#[test]
fn the_codex_list_is_written_first_and_removed_last() {
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, "model = \"gpt-5\"\n");
    fixture.write_ok(&catalog());
    let store = Store::for_context(&fixture.context);
    let record = store.load_record(&fixture.context.key()).unwrap().unwrap();
    let name = |file: &FileRecord| file.path().file_name().unwrap().to_owned();
    let written: Vec<_> = record.files.iter().map(name).collect();
    assert_eq!(written, ["alloto-models.json", "config.toml"]);
    let restores = vec![Restore::Absent, Restore::Exact(Vec::new())];
    let undone: Vec<_> = undo_steps(&record.files, restores)
        .into_iter()
        .map(|(index, file, _)| (index, name(file)))
        .collect();
    assert_eq!(
        undone,
        [(1, "config.toml".into()), (0, "alloto-models.json".into())]
    );
}

fn codex_value(fixture: &Fixture, path: &str) -> Option<String> {
    let document: toml_edit::DocumentMut = fixture.text(CONFIG).parse().unwrap();
    path.split('.')
        .try_fold(document.as_item(), |item, key| item.get(key))
        .and_then(|item| item.as_str())
        .map(str::to_owned)
}

// Invented models for the Codex cleanup tests below.
fn codex_fixture_catalog() -> Catalog {
    codex_levels_catalog(&[
        ("fable-chat", &["low", "medium"]),
        ("fable-reasoner", &["low", "medium", "high"]),
        ("fable-coder", &["low", "high"]),
    ])
}

fn codex_fixture_plain_catalog() -> Catalog {
    Catalog::new(
        vec![
            Model {
                id: "fable-reasoner".to_owned(),
                name: None,
            },
            Model {
                id: "fable-coder".to_owned(),
                name: None,
            },
            Model {
                id: "fable-chat".to_owned(),
                name: None,
            },
        ],
        Endpoint::production(),
        &key(),
    )
}

#[test]
fn codex_leaves_missing_or_listed_model_choices_alone() {
    // Every setting missing: nothing is created.
    let fixture = Fixture::new("codex");
    fixture.write_ok(&codex_fixture_catalog());
    let document: toml_edit::DocumentMut = fixture.text(CONFIG).parse().unwrap();
    for path in [
        "agents.default_subagent_model",
        "agents.default_subagent_reasoning_effort",
        "review_model",
        "memories.extract_model",
        "memories.consolidation_model",
    ] {
        let item = path
            .split('.')
            .try_fold(document.as_item(), |item, key| item.get(key));
        assert!(item.is_none(), "{path}");
    }
    fixture.undo();

    // Values in the list Codex reads, comments, other agent settings and
    // values that are not model names stay as they are.
    let own = "# my codex settings\nmodel = \"fable-base\"\nmodel_reasoning_effort = \"high\"\nreview_model = \"fable-chat\"\n\n[agents]\n# keep this note\ndefault_subagent_model = \"fable-coder\"\ndefault_subagent_reasoning_effort = \"\"\nmax_threads = 4 # keep this agent setting\nnon_string = 12\n\n[memories]\nextract_model = \"fable-reasoner\"\nconsolidation_model = \"\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let text = fixture.text(CONFIG);
    assert!(text.contains("# my codex settings"), "{text}");
    assert!(text.contains("# keep this note"), "{text}");
    assert!(
        text.contains("max_threads = 4 # keep this agent setting"),
        "{text}"
    );
    assert!(text.contains("non_string = 12"), "{text}");
    assert_eq!(
        codex_value(&fixture, "review_model").as_deref(),
        Some("fable-chat")
    );
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("fable-coder")
    );
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_reasoning_effort").as_deref(),
        Some("")
    );
    assert_eq!(
        codex_value(&fixture, "model_reasoning_effort").as_deref(),
        Some("high")
    );
    assert_eq!(
        codex_value(&fixture, "memories.extract_model").as_deref(),
        Some("fable-reasoner")
    );
    assert_eq!(
        codex_value(&fixture, "memories.consolidation_model").as_deref(),
        Some("")
    );
    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);
}

#[test]
fn codex_removes_model_choices_outside_its_menu_and_undo_puts_them_back() {
    let own = "# my codex settings\nmodel = \"fable-base\"\napproval_policy = \"on-request\"\n# review note\nreview_model = \"retired-review-model\"\n\n[agents]\n# independent agents note\ndefault_subagent_model = \"retired-subagent-model\"\nmax_threads = 4 # keep agents setting\n\n[memories]\n# independent memories note\nextract_model = \"retired-extract-model\"\nconsolidation_model = \"retired-consolidation-model\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let text = fixture.text(CONFIG);
    for gone in [
        "retired-review-model",
        "retired-subagent-model",
        "retired-extract-model",
        "retired-consolidation-model",
    ] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
    assert!(text.contains("approval_policy = \"on-request\""), "{text}");
    assert!(
        text.contains("max_threads = 4 # keep agents setting"),
        "{text}"
    );
    assert!(text.contains("# my codex settings"), "{text}");
    assert!(text.contains("# review note"), "{text}");
    assert!(text.contains("# independent agents note"), "{text}");
    assert!(text.contains("# independent memories note"), "{text}");

    // A later edit elsewhere makes undo merge the baseline field by field.
    fixture.put(CONFIG, &format!("{text}\n[tools]\nx = 1\n"));
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, "review_model").as_deref(),
        Some("retired-review-model"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("retired-subagent-model"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "memories.extract_model").as_deref(),
        Some("retired-extract-model"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "memories.consolidation_model").as_deref(),
        Some("retired-consolidation-model"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
    assert!(
        left.contains("max_threads = 4 # keep agents setting"),
        "{left}"
    );
    for note in [
        "# my codex settings",
        "# review note",
        "# independent agents note",
        "# independent memories note",
    ] {
        assert!(left.contains(note), "{note}: {left}");
    }
}

#[test]
fn codex_undo_keeps_a_model_choice_the_user_changed_after_the_write() {
    let own = "[agents]\ndefault_subagent_model = \"retired-subagent-model\"\nmax_threads = 2\nreview_model = \"retired-review-model\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let changed = fixture
        .text(CONFIG)
        .replace(
            "model_provider = \"alloto\"",
            "model_provider = \"alloto\"\nreview_model = \"user-review-model\"",
        )
        .replace(
            "[agents]\nmax_threads = 2",
            "[agents]\ndefault_subagent_model = \"user-subagent-model\"\nmax_threads = 2",
        );
    assert!(changed.contains("user-subagent-model"), "{changed}");
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, "review_model").as_deref(),
        Some("user-review-model"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("user-subagent-model"),
        "{left}"
    );
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_cleans_outside_choices_in_dotted_and_inline_toml_and_undo_puts_them_back() {
    for own in [
        "agents.default_subagent_model = \"retired-subagent-model\"\nagents.max_threads = 4\nmemories.extract_model = \"retired-extract-model\"\nmemories.consolidation_model = \"fable-chat\"\n",
        "agents = { default_subagent_model = \"retired-subagent-model\", max_threads = 4 }\nmemories = { extract_model = \"retired-extract-model\", consolidation_model = \"fable-chat\" }\n",
    ] {
        let fixture = Fixture::new("codex");
        fixture.put(CONFIG, own);
        fixture.write_ok(&codex_fixture_catalog());
        assert_eq!(
            codex_value(&fixture, "agents.default_subagent_model"),
            None,
            "{own}"
        );
        assert_eq!(
            codex_value(&fixture, "memories.extract_model"),
            None,
            "{own}"
        );
        let text = fixture.text(CONFIG);
        assert!(text.contains("max_threads"), "{own}: {text}");
        assert_eq!(
            codex_value(&fixture, "memories.consolidation_model").as_deref(),
            Some("fable-chat"),
            "{own}"
        );
        fixture.put(
            CONFIG,
            &format!("{text}\n[tools]\napproval_policy = \"never\"\n"),
        );
        fixture.undo();
        let left = fixture.text(CONFIG);
        assert_eq!(
            codex_value(&fixture, "agents.default_subagent_model").as_deref(),
            Some("retired-subagent-model"),
            "{own}: {left}"
        );
        assert_eq!(
            codex_value(&fixture, "memories.extract_model").as_deref(),
            Some("retired-extract-model"),
            "{own}: {left}"
        );
        assert!(
            left.contains("approval_policy = \"never\""),
            "{own}: {left}"
        );
    }
}

#[test]
fn codex_reapplying_keeps_the_first_original_model_choice_for_undo() {
    let own = "model = \"fable-base\"\napproval_policy = \"on-request\"\n[agents]\ndefault_subagent_model = \"retired-subagent-model\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    // A user edit between writes makes the second write's baseline fresh.
    fixture.put(
        CONFIG,
        &format!("{}# mine\n[tools]\nx = 1\n", fixture.text(CONFIG)),
    );
    fixture.write_ok(&codex_fixture_catalog());
    assert_eq!(codex_value(&fixture, "agents.default_subagent_model"), None);
    // Another edit after the second write forces field-by-field undo with the
    // managed fields the second write recorded.
    fixture.put(
        CONFIG,
        &format!("{}# later\n[other]\ny = 2\n", fixture.text(CONFIG)),
    );
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("retired-subagent-model"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
    assert!(left.contains("[other]\ny = 2"), "{left}");
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_refresh_cleans_a_previously_listed_model_that_left_the_new_menu() {
    let own = "model = \"fable-base\"\n[agents]\n# keep me\ndefault_subagent_model = \"fable-coder\"\nmax_threads = 2\n[memories]\nextract_model = \"fable-reasoner\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("fable-coder")
    );
    assert_eq!(
        codex_value(&fixture, "memories.extract_model").as_deref(),
        Some("fable-reasoner")
    );

    let fewer = Catalog::new(
        vec![
            Model {
                id: "fable-chat".to_owned(),
                name: None,
            },
            Model {
                id: "fable-reasoner".to_owned(),
                name: None,
            },
        ],
        Endpoint::production(),
        &key(),
    )
    .with_client_lists(Some(Vec::new()), Some(Vec::new()));
    assert!(refresh_codex_menu_at(&fixture.context, &fewer).unwrap());
    assert_eq!(codex_value(&fixture, "agents.default_subagent_model"), None);
    assert_eq!(
        codex_value(&fixture, "memories.extract_model").as_deref(),
        Some("fable-reasoner")
    );
    let refreshed = fixture.text(CONFIG);
    assert!(refreshed.contains("max_threads = 2"), "{refreshed}");
    assert!(refreshed.contains("# keep me"), "{refreshed}");
    // The same refresh again changes nothing.
    assert!(!refresh_codex_menu_at(&fixture.context, &fewer).unwrap());
    // A later edit elsewhere makes undo merge the refreshed record's fields.
    fixture.put(CONFIG, &format!("{refreshed}\n[tools]\nx = 1\n"));
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("fable-coder"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "memories.extract_model").as_deref(),
        Some("fable-reasoner"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_refresh_undo_keeps_a_model_choice_the_user_changed_later() {
    let own = "[agents]\ndefault_subagent_model = \"fable-coder\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let fewer = Catalog::new(
        vec![Model {
            id: "fable-chat".to_owned(),
            name: None,
        }],
        Endpoint::production(),
        &key(),
    )
    .with_client_lists(Some(Vec::new()), Some(Vec::new()));
    assert!(refresh_codex_menu_at(&fixture.context, &fewer).unwrap());
    let changed = fixture.text(CONFIG).replace(
        "[agents]\nmax_threads = 2",
        "[agents]\ndefault_subagent_model = \"user-model-later\"\nmax_threads = 2",
    );
    assert!(changed.contains("user-model-later"), "{changed}");
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("user-model-later"),
        "{left}"
    );
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_without_a_menu_never_removes_model_choices() {
    // A first write with no service list.
    let own = "review_model = \"retired-review-model\"\n[agents]\ndefault_subagent_model = \"retired-subagent-model\"\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_plain_catalog());
    let text = fixture.text(CONFIG);
    assert!(text.contains("retired-review-model"), "{text}");
    assert!(text.contains("retired-subagent-model"), "{text}");
    assert!(
        text.contains("default_subagent_reasoning_effort = \"high\""),
        "{text}"
    );
    assert!(!text.contains("model_catalog_json"), "{text}");
    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);

    // A refresh whose service has no list at all keeps the settings too.
    let fixture = Fixture::new("codex");
    fixture.write_ok(&codex_fixture_catalog());
    let stale = format!(
        "{}\nreview_model = \"retired-review-model\"\nagents.default_subagent_reasoning_effort = \"high\"\n",
        fixture.text(CONFIG)
    );
    fixture.put(CONFIG, &stale);
    assert!(!refresh_codex_menu_at(&fixture.context, &codex_fixture_plain_catalog()).unwrap());
    assert_eq!(fixture.text(CONFIG), stale);
}

fn codex_levels_catalog(models: &[(&str, &[&str])]) -> Catalog {
    let entries: Vec<Value> = models
        .iter()
        .enumerate()
        .map(|(priority, (id, levels))| {
            json!({
                "slug": id,
                "display_name": id,
                "visibility": "list",
                "priority": priority,
                "supported_in_api": true,
                "shell_type": "unified_exec",
                "truncation_policy": { "mode": "tokens", "limit": 10_000 },
                "supported_reasoning_levels": levels
                    .iter()
                    .map(|effort| json!({ "effort": effort, "description": "x" }))
                    .collect::<Vec<_>>(),
                "support_verbosity": true,
                "model_messages": {},
                "experimental_supported_tools": [],
            })
        })
        .collect();
    let chosen = models
        .iter()
        .map(|(id, _)| Model {
            id: (*id).to_owned(),
            name: None,
        })
        .collect();
    Catalog::new(chosen, Endpoint::production(), &key())
        .with_client_lists(Some(Vec::new()), Some(entries))
}

// One model offers "high", the other does not.
fn mixed_levels_catalog() -> Catalog {
    codex_levels_catalog(&[
        ("fable-alpha", &["low", "high"]),
        ("fable-beta", &["low", "medium"]),
    ])
}

// Every model offers "high".
fn all_support_levels_catalog() -> Catalog {
    codex_levels_catalog(&[
        ("fable-alpha", &["low", "high"]),
        ("fable-beta", &["high", "max"]),
    ])
}

const EFFORT: &str = "agents.default_subagent_reasoning_effort";

#[test]
fn codex_removes_subagent_reasoning_effort_not_every_model_offers_and_undo_puts_it_back() {
    let own = "model_reasoning_effort = \"max\"\n[agents]\n# effort note\ndefault_subagent_reasoning_effort = \"high\" # trailing note\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&mixed_levels_catalog());
    let text = fixture.text(CONFIG);
    assert_eq!(codex_value(&fixture, EFFORT), None, "{text}");
    assert_eq!(
        codex_value(&fixture, "model_reasoning_effort").as_deref(),
        Some("max"),
        "{text}"
    );
    assert!(text.contains("# effort note"), "{text}");
    assert!(text.contains("# trailing note"), "{text}");
    assert!(text.contains("max_threads = 2"), "{text}");
    assert!(text.parse::<toml_edit::DocumentMut>().is_ok(), "{text}");
    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);
}

#[test]
fn codex_keeps_a_subagent_reasoning_effort_every_model_offers() {
    let own = "model_reasoning_effort = \"low\"\n[agents]\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&all_support_levels_catalog());
    assert_eq!(codex_value(&fixture, EFFORT).as_deref(), Some("high"));
    fixture.write_ok(&all_support_levels_catalog());
    assert_eq!(codex_value(&fixture, EFFORT).as_deref(), Some("high"));
    assert_eq!(
        codex_value(&fixture, "model_reasoning_effort").as_deref(),
        Some("low")
    );
    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);
}

#[test]
fn codex_reapplying_keeps_the_first_reasoning_effort_for_undo() {
    let own = "model_reasoning_effort = \"max\"\napproval_policy = \"on-request\"\n[agents]\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&mixed_levels_catalog());
    assert_eq!(codex_value(&fixture, EFFORT), None);
    fixture.put(
        CONFIG,
        &format!("{}# mine\n[tools]\nx = 1\n", fixture.text(CONFIG)),
    );
    fixture.write_ok(&mixed_levels_catalog());
    assert_eq!(codex_value(&fixture, EFFORT), None);
    fixture.put(
        CONFIG,
        &format!("{}# later\n[other]\ny = 2\n", fixture.text(CONFIG)),
    );
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, EFFORT).as_deref(),
        Some("high"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "model_reasoning_effort").as_deref(),
        Some("max"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
    assert!(left.contains("[other]\ny = 2"), "{left}");
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_undo_keeps_a_reasoning_effort_the_user_changed_after_the_write() {
    let own = "[agents]\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&mixed_levels_catalog());
    assert_eq!(codex_value(&fixture, EFFORT), None);
    let changed = fixture.text(CONFIG).replace(
        "[agents]\nmax_threads = 2",
        "[agents]\ndefault_subagent_reasoning_effort = \"low\"\nmax_threads = 2",
    );
    assert!(changed.contains("\"low\""), "{changed}");
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, EFFORT).as_deref(),
        Some("low"),
        "{left}"
    );
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_manages_the_reasoning_effort_independently_of_model_choices() {
    let own = "[agents]\n# model note\ndefault_subagent_model = \"retired-subagent-model\"\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&mixed_levels_catalog());
    assert_eq!(codex_value(&fixture, "agents.default_subagent_model"), None);
    assert_eq!(codex_value(&fixture, EFFORT), None);
    // The user puts back only the effort: undo restores the model choice and
    // keeps the value they put back.
    let changed = fixture.text(CONFIG).replace(
        "max_threads = 2",
        "default_subagent_reasoning_effort = \"medium\"\nmax_threads = 2",
    );
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("retired-subagent-model"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, EFFORT).as_deref(),
        Some("medium"),
        "{left}"
    );
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");

    // And the other way: the user puts back only the model choice.
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&mixed_levels_catalog());
    let changed = fixture.text(CONFIG).replace(
        "max_threads = 2",
        "default_subagent_model = \"their-model\"\nmax_threads = 2",
    );
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("their-model"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, EFFORT).as_deref(),
        Some("high"),
        "{left}"
    );
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_refresh_removes_a_subagent_reasoning_effort_the_new_menu_does_not_all_support() {
    let own =
        "[agents]\n# effort note\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&all_support_levels_catalog());
    assert_eq!(codex_value(&fixture, EFFORT).as_deref(), Some("high"));
    // A new list where one model no longer offers the level.
    assert!(refresh_codex_menu_at(&fixture.context, &mixed_levels_catalog()).unwrap());
    assert_eq!(codex_value(&fixture, EFFORT), None);
    assert_eq!(fixture.codex_slugs(), ["fable-alpha", "fable-beta"]);
    let refreshed = fixture.text(CONFIG);
    assert!(refreshed.contains("# effort note"), "{refreshed}");
    assert!(refreshed.contains("max_threads = 2"), "{refreshed}");
    // The same refresh again changes nothing.
    assert!(!refresh_codex_menu_at(&fixture.context, &mixed_levels_catalog()).unwrap());
    // A later edit elsewhere makes undo merge the refreshed record's fields.
    fixture.put(CONFIG, &format!("{refreshed}\n[tools]\nx = 1\n"));
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, EFFORT).as_deref(),
        Some("high"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_refresh_keeps_a_subagent_reasoning_effort_the_new_menu_all_supports() {
    let own = "[agents]\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&all_support_levels_catalog());
    let next =
        codex_levels_catalog(&[("fable-alpha", &["high"]), ("fable-beta", &["high", "max"])]);
    assert!(refresh_codex_menu_at(&fixture.context, &next).unwrap());
    assert_eq!(codex_value(&fixture, EFFORT).as_deref(), Some("high"));
    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);
}

#[test]
fn codex_refresh_undo_keeps_a_reasoning_effort_the_user_changed_later() {
    let own = "[agents]\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&all_support_levels_catalog());
    assert!(refresh_codex_menu_at(&fixture.context, &mixed_levels_catalog()).unwrap());
    let changed = fixture.text(CONFIG).replace(
        "[agents]\nmax_threads = 2",
        "[agents]\ndefault_subagent_reasoning_effort = \"low\"\nmax_threads = 2",
    );
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, EFFORT).as_deref(),
        Some("low"),
        "{left}"
    );
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_refresh_removes_an_effort_added_after_enable_and_undo_puts_it_back() {
    let own = "[agents]\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&mixed_levels_catalog());
    let added = fixture.text(CONFIG).replace(
        "max_threads = 2",
        "default_subagent_reasoning_effort = \"high\"\nmax_threads = 2",
    );
    fixture.put(CONFIG, &added);
    assert!(refresh_codex_menu_at(&fixture.context, &mixed_levels_catalog()).unwrap());
    assert_eq!(codex_value(&fixture, EFFORT), None);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(
        codex_value(&fixture, EFFORT).as_deref(),
        Some("high"),
        "{left}"
    );
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_refresh_refuses_a_cleanup_whose_backup_is_gone_or_damaged() {
    type Damage = fn(&Path);
    let damages: [(&str, Damage); 2] = [
        ("missing", |path| std::fs::remove_file(path).unwrap()),
        ("damaged", |path| {
            let aside = path.with_extension("aside");
            std::fs::rename(path, &aside).unwrap();
            std::fs::write(path, b"not the original").unwrap();
        }),
    ];
    for (name, damage) in damages {
        let own = "[agents]\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
        let fixture = Fixture::new("codex");
        fixture.put(CONFIG, own);
        fixture.write_ok(&all_support_levels_catalog());
        let before_config = fixture.text(CONFIG);
        let before_menu = std::fs::read(fixture.path(LIST)).unwrap();
        let store = Store::for_context(&fixture.context);
        let before_record = store.load_record(&fixture.context.key()).unwrap().unwrap();
        let config_file = before_record
            .files
            .iter()
            .find(|file| file.path() == fixture.path(CONFIG))
            .unwrap();
        let backup = config_file.backup_path().unwrap();
        damage(&backup);
        let error = refresh_codex_menu_at(&fixture.context, &mixed_levels_catalog()).unwrap_err();
        assert_eq!(error.code, ErrorCode::RecoveryRequired, "{name}");
        assert_eq!(fixture.text(CONFIG), before_config, "{name}");
        assert_eq!(
            std::fs::read(fixture.path(LIST)).unwrap(),
            before_menu,
            "{name}"
        );
        let after_record = Store::for_context(&fixture.context)
            .load_record(&fixture.context.key())
            .unwrap()
            .unwrap();
        let after_file = after_record
            .files
            .iter()
            .find(|file| file.path() == fixture.path(CONFIG))
            .unwrap();
        assert_eq!(
            after_record.mutation_id, before_record.mutation_id,
            "{name}"
        );
        assert_eq!(after_file.backup, config_file.backup, "{name}");
        assert_eq!(after_file.before_hash, config_file.before_hash, "{name}");
        assert_eq!(after_file.after_hash, config_file.after_hash, "{name}");
    }
}

#[test]
fn codex_refresh_keeps_a_menu_change_made_after_the_config_was_read() {
    let own =
        "[agents]\n# effort note\ndefault_subagent_reasoning_effort = \"high\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&all_support_levels_catalog());
    let before_menu = fixture.text(LIST);
    let config_path = fixture.path(CONFIG);
    let identity = fsops::object_identity(&config_path).unwrap();
    let ours = fixture.path(LIST).display().to_string();
    let theirs = fixture
        .text(CONFIG)
        .replace(&ours, "/their-menu.json")
        .replace("# effort note\n", "# theirs\n")
        .replace(
            "default_subagent_reasoning_effort = \"high\"",
            "default_subagent_reasoning_effort = \"low\"",
        );
    let issue = refresh_codex_menu_at_between(&fixture.context, &mixed_levels_catalog(), || {
        fixture.put(CONFIG, &theirs);
        assert_eq!(fsops::object_identity(&config_path).unwrap(), identity);
    })
    .unwrap_err();
    assert_eq!(fixture.text(CONFIG), theirs);
    let store = Store::for_context(&fixture.context);
    let pending = store.pending_target_keys().unwrap();
    assert!(!pending.contains(&fixture.context.key()), "{issue:?}");
    assert_eq!(issue.code, ErrorCode::Conflict);
    assert_eq!(fixture.text(LIST), before_menu);

    assert!(!refresh_codex_menu_at(&fixture.context, &mixed_levels_catalog()).unwrap());
    fixture.undo();
    assert!(!fixture.path(LIST).exists());
    assert_eq!(
        codex_value(&fixture, "model_catalog_json").as_deref(),
        Some("/their-menu.json")
    );
    assert_eq!(codex_value(&fixture, EFFORT).as_deref(), Some("low"));
    let left = fixture.text(CONFIG);
    assert!(left.lines().any(|line| line == "# theirs"), "{left}");
    assert!(left.contains("max_threads = 2"), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

fn smaller_catalog() -> Catalog {
    Catalog::new(
        vec![Model {
            id: "fable-chat".to_owned(),
            name: None,
        }],
        Endpoint::production(),
        &key(),
    )
    .with_client_lists(Some(Vec::new()), Some(Vec::new()))
}

#[test]
fn codex_restores_a_removed_dotted_setting_after_its_parent_disappears() {
    let own = "approval_policy = \"on-request\"\n# subagent note\nagents.default_subagent_model = \"retired-subagent-model\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let written = fixture.text(CONFIG);
    assert!(!written.contains("retired-subagent-model"), "{written}");
    assert!(written.contains("# subagent note"), "{written}");
    assert!(
        written.parse::<toml_edit::DocumentMut>().is_ok(),
        "{written}"
    );

    let changed = written.replace(
        "approval_policy = \"on-request\"",
        "approval_policy = \"never\"",
    ) + "\n[tools]\nx = 1\n";
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert!(
        left.parse::<toml_edit::DocumentMut>().is_ok(),
        "restored dotted setting must be valid TOML: {left}"
    );
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("retired-subagent-model"),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "approval_policy").as_deref(),
        Some("never"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
    assert_eq!(left.matches("# subagent note").count(), 1, "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_restores_a_removed_setting_into_an_inline_table_without_commenting_the_brace() {
    let own = "[agents]\n# agents note\ndefault_subagent_model = \"retired-subagent-model\" # trailing note\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let written = fixture.text(CONFIG);
    assert!(written.contains("# agents note"), "{written}");
    assert!(written.contains("# trailing note"), "{written}");
    let section = written
        .find("[agents]")
        .expect("agents table in written config");
    let end = written[section..]
        .find("\n\n")
        .map(|offset| section + offset)
        .unwrap_or(written.len());
    // The user keeps their comments when changing the table to inline.
    let current = format!(
        "{}# agents note\n# trailing note\nagents = {{ max_threads = 2 }}{}",
        &written[..section],
        &written[end..]
    );
    assert!(
        current.contains("agents = { max_threads = 2 }"),
        "{current}"
    );
    fixture.put(CONFIG, &current);
    fixture.undo();
    let left = fixture.text(CONFIG);
    let parsed: toml_edit::DocumentMut = left
        .parse()
        .unwrap_or_else(|_| panic!("restored inline table must stay valid TOML: {left}"));
    assert_eq!(
        parsed["agents"]["default_subagent_model"].as_str(),
        Some("retired-subagent-model"),
        "{left}"
    );
    assert_eq!(
        parsed["agents"]["max_threads"].as_integer(),
        Some(2),
        "{left}"
    );
    assert!(
        !left.contains("retired-subagent-model # trailing note}"),
        "{left}"
    );
    assert!(!left.contains("model_provider"), "{left}");
    assert_eq!(left.matches("# agents note").count(), 1, "{left}");
    assert_eq!(left.matches("# trailing note").count(), 1, "{left}");
}

#[test]
fn codex_undo_keeps_a_user_edited_moved_comment_and_the_next_setting() {
    let own =
        "[agents]\n# note\ndefault_subagent_model = \"retired-subagent-model\"\nmax_threads = 4\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let written = fixture.text(CONFIG);
    assert!(written.contains("# note\nmax_threads = 4"), "{written}");
    let changed = written.replace("# note\n", "## note\n") + "\n[tools]\nx = 1\n";
    fixture.put(CONFIG, &changed);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert!(
        left.parse::<toml_edit::DocumentMut>().is_ok(),
        "undo must leave valid TOML: {left}"
    );
    assert!(left.lines().any(|line| line == "## note"), "{left}");
    assert!(left.lines().any(|line| line == "max_threads = 4"), "{left}");
    assert!(!left.contains("#max_threads"), "{left}");
    let parsed: toml_edit::DocumentMut = left.parse().unwrap();
    assert_eq!(
        parsed["agents"]["max_threads"].as_integer(),
        Some(4),
        "{left}"
    );
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("retired-subagent-model"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
}

#[test]
fn codex_undo_keeps_a_new_same_text_comment_in_its_original_place() {
    let own =
        "[agents]\n# note\ndefault_subagent_model = \"retired-subagent-model\"\nmax_threads = 4\n";
    let added = "# note\napproval_policy  =  'never' # added after enable\n";
    for (at_anchor, remaining_at_anchor) in [
        ("# note\n", ""),
        ("# note\n# note\n", "# note\n# note\n"),
        ("## note\n", "## note\n"),
        ("", ""),
    ] {
        let fixture = Fixture::new("codex");
        fixture.put(CONFIG, own);
        fixture.write_ok(&codex_fixture_catalog());
        let written = fixture.text(CONFIG);
        assert!(written.contains("# note\nmax_threads = 4"), "{written}");
        let edited = format!("{added}{}", written.replace("# note\n", at_anchor));
        fixture.put(CONFIG, &edited);

        fixture.undo();
        let left = fixture.text(CONFIG);
        assert!(left.starts_with(added), "{at_anchor:?}: {left}");
        assert!(
            left.contains(&format!("[agents]\n{remaining_at_anchor}max_threads = 4")),
            "{at_anchor:?}: {left}"
        );
        let restored_prefix = if at_anchor == "# note\n" {
            "# note\n"
        } else {
            ""
        };
        assert!(
            left.contains(&format!(
                "max_threads = 4\n{restored_prefix}default_subagent_model = \"retired-subagent-model\""
            )),
            "{at_anchor:?}: {left}"
        );
        let parsed: toml_edit::DocumentMut = left.parse().unwrap();
        assert_eq!(parsed["agents"]["max_threads"].as_integer(), Some(4));
        assert_eq!(
            parsed["agents"]["default_subagent_model"].as_str(),
            Some("retired-subagent-model")
        );
        assert!(parsed.get("model_provider").is_none());
    }
}

#[test]
fn codex_keeps_last_and_dotted_comments_after_removal_and_undo() {
    // A comment above the last key of a table belongs at the end of the table,
    // not on the table header or lost when the table disappears.
    let own = "[agents]\nmax_threads = 4\n# last key note\ndefault_subagent_model = \"retired-subagent-model\"\n\n[tools]\nx = 1\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let written = fixture.text(CONFIG);
    let max = written.find("max_threads = 4").unwrap();
    let note = written.find("# last key note").unwrap();
    let tools = written.find("[tools]").unwrap();
    assert!(max < note && note < tools, "{written}");
    assert!(
        written.parse::<toml_edit::DocumentMut>().is_ok(),
        "{written}"
    );
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(left, own);

    // With no following table the comment is still at the table tail, before
    // Alloto's provider table, and undo restores the original order.
    let own = "[agents]\nmax_threads = 4\n# last key note\ndefault_subagent_model = \"retired-subagent-model\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let written = fixture.text(CONFIG);
    let max = written.find("max_threads = 4").unwrap();
    let note = written.find("# last key note").unwrap();
    let provider = written.find("[model_providers.alloto]").unwrap();
    assert!(max < note && note < provider, "{written}");
    fixture.undo();
    assert_eq!(fixture.text(CONFIG), own);

    // A dotted table's only key carries its comment when the implicit parent
    // disappears, and undo restores it.
    let own = "# dotted note\nagents.default_subagent_model = \"retired-subagent-model\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let written = fixture.text(CONFIG);
    assert!(written.contains("# dotted note"), "{written}");
    assert!(!written.contains("retired-subagent-model"), "{written}");
    assert!(
        written.parse::<toml_edit::DocumentMut>().is_ok(),
        "{written}"
    );
}

#[test]
fn codex_comments_next_to_managed_keys_survive_reapply_and_undo() {
    let own = "approval_policy = \"on-request\"\n# review note\nreview_model = \"retired-review-model\"\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    assert!(
        fixture.text(CONFIG).contains("# review note"),
        "{}",
        fixture.text(CONFIG)
    );
    fixture.write_ok(&codex_fixture_catalog());
    let rewritten = fixture.text(CONFIG);
    assert!(rewritten.contains("# review note"), "{rewritten}");
    assert!(
        rewritten.parse::<toml_edit::DocumentMut>().is_ok(),
        "{rewritten}"
    );
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert_eq!(left, own);

    // If the user edits a moved comment that ended up above one of Alloto's
    // own keys, undo leaves that edit on the page instead of deleting the key
    // and the comment with it.
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let edited = fixture
        .text(CONFIG)
        .replace("# review note", "## review note")
        + "\n[tools]\nx = 1\n";
    fixture.put(CONFIG, &edited);
    fixture.undo();
    let left = fixture.text(CONFIG);
    assert!(left.lines().any(|line| line == "## review note"), "{left}");
    assert_eq!(
        codex_value(&fixture, "review_model").as_deref(),
        Some("retired-review-model"),
        "{left}"
    );
    assert!(left.contains("[tools]\nx = 1"), "{left}");
    assert!(left.parse::<toml_edit::DocumentMut>().is_ok(), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn codex_keeps_a_removed_line_trailing_comment_without_commenting_the_next_setting() {
    let own = "[agents]\ndefault_subagent_model = \"retired-subagent-model\" # trailing note\nmax_threads = 4\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let written = fixture.text(CONFIG);
    assert!(
        written.parse::<toml_edit::DocumentMut>().is_ok(),
        "trailing comment must stay a whole comment line: {written}"
    );
    assert!(
        written.lines().any(|line| line == "# trailing note"),
        "{written}"
    );
    let parsed: toml_edit::DocumentMut = written.parse().unwrap();
    assert_eq!(
        parsed["agents"]["max_threads"].as_integer(),
        Some(4),
        "{written}"
    );
    fixture.undo();
    let left = fixture.text(CONFIG);
    let parsed: toml_edit::DocumentMut = left
        .parse()
        .unwrap_or_else(|_| panic!("restored trailing comment must be valid TOML: {left}"));
    assert_eq!(
        parsed["agents"]["default_subagent_model"].as_str(),
        Some("retired-subagent-model"),
        "{left}"
    );
    assert!(
        left.lines().any(|line| line
            .starts_with("default_subagent_model = \"retired-subagent-model\" # trailing note")),
        "{left}"
    );
    assert_eq!(
        parsed["agents"]["max_threads"].as_integer(),
        Some(4),
        "{left}"
    );
}

#[test]
fn a_codex_list_chosen_by_the_user_stays_across_reapplies_and_refreshes() {
    let fixture = Fixture::new("codex");
    fixture.write_ok(&codex_fixture_catalog());
    let ours = fixture.path(LIST).display().to_string();
    let changed = fixture
        .text(CONFIG)
        .replace(&ours, "/their-menu.json")
        .replace(
            "model = \"fable-chat\"",
            "review_model = \"their-menu-model\"\nmodel = \"fable-chat\"",
        );
    fixture.put(CONFIG, &changed);
    fixture.write_ok(&codex_fixture_catalog());
    assert!(fixture.text(CONFIG).contains("\"/their-menu.json\""));
    assert!(fixture.text(CONFIG).contains("\"their-menu-model\""));

    fixture.write_ok(&codex_fixture_catalog());
    let config = fixture.text(CONFIG);
    assert!(config.contains("\"/their-menu.json\""), "{config}");
    assert!(config.contains("\"their-menu-model\""), "{config}");
    assert!(!refresh_codex_menu_at(&fixture.context, &codex_fixture_catalog()).unwrap());
    assert_eq!(fixture.text(CONFIG), config);

    fixture.undo();
    let left = fixture.text(CONFIG);
    assert!(left.contains("\"/their-menu.json\""), "{left}");
    assert!(left.contains("\"their-menu-model\""), "{left}");
    assert!(!left.contains("model_provider"), "{left}");
}

#[test]
fn a_codex_list_chosen_by_the_user_stays_after_service_list_recovers() {
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, "review_model = 'prior-review-model'\n");
    fixture.write_ok(&codex_fixture_catalog());
    assert_eq!(codex_value(&fixture, "review_model"), None);

    let custom_file = ".codex/my-models.json";
    let custom_path = fixture.path(custom_file);
    let custom_models = ["my-custom-reviewer", "my-custom-worker"].map(|id| Model {
        id: id.to_owned(),
        name: None,
    });
    let custom_menu = String::from_utf8(codex_menu::render(&[], &custom_models).unwrap()).unwrap();
    fixture.put(custom_file, &custom_menu);
    let mut edited: toml_edit::DocumentMut = fixture.text(CONFIG).parse().unwrap();
    edited["model_catalog_json"] = toml_edit::value(custom_path.to_str().unwrap());
    edited["review_model"] = toml_edit::value("my-custom-reviewer");
    fixture.put(
        CONFIG,
        &format!("{edited}\n[agents]\ndefault_subagent_model = 'my-custom-worker' # mine\n"),
    );

    let assert_user_settings = || {
        assert_eq!(
            codex_value(&fixture, "model_catalog_json").as_deref(),
            custom_path.to_str()
        );
        assert_eq!(
            codex_value(&fixture, "review_model").as_deref(),
            Some("my-custom-reviewer")
        );
        assert!(fixture.text(CONFIG).contains("'my-custom-worker' # mine"));
        assert_eq!(fixture.text(custom_file), custom_menu);
    };
    fixture.write_ok(&codex_fixture_plain_catalog());
    assert_user_settings();
    fixture.write_ok(&codex_fixture_catalog());
    assert_user_settings();
    let added = "# my approval policy\napproval_policy = 'never'\n";
    fixture.put(CONFIG, &format!("{added}{}", fixture.text(CONFIG)));
    fixture.undo();
    assert_user_settings();
    assert!(fixture.text(CONFIG).starts_with(added));
    assert_eq!(codex_value(&fixture, "model_provider"), None);
}

#[test]
fn a_damaged_non_utf8_codex_list_refreshes_while_withdrawing_a_reference() {
    let own = "[agents]\n# keep me\ndefault_subagent_model = \"fable-coder\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("fable-coder")
    );
    std::fs::write(fixture.path(LIST), [0xff, 0x00, 0xfe]).unwrap();
    assert!(refresh_codex_menu_at(&fixture.context, &smaller_catalog()).unwrap());
    assert_eq!(fixture.codex_slugs(), ["fable-chat"]);
    assert_eq!(codex_value(&fixture, "agents.default_subagent_model"), None);
    let refreshed = fixture.text(CONFIG);
    assert!(refreshed.contains("# keep me"), "{refreshed}");
    assert!(refreshed.contains("max_threads = 2"), "{refreshed}");
    assert!(
        refreshed.parse::<toml_edit::DocumentMut>().is_ok(),
        "{refreshed}"
    );
    assert!(matches!(fixture.status().state, RowState::Configured));
    fixture.undo();
    assert_eq!(
        codex_value(&fixture, "agents.default_subagent_model").as_deref(),
        Some("fable-coder")
    );
    assert!(!fixture.path(LIST).exists());
}

#[test]
fn a_refresh_repairs_an_interrupted_journal_tail_before_writing() {
    let own = "[agents]\ndefault_subagent_model = \"fable-coder\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let journal = Store::for_context(&fixture.context).journal_path();
    let mut bytes = std::fs::read(&journal).unwrap();
    bytes.extend_from_slice(b"{\"mutation_id\":\"interrupted");
    std::fs::write(&journal, &bytes).unwrap();
    assert!(refresh_codex_menu_at(&fixture.context, &smaller_catalog()).unwrap());
    let repaired = std::fs::read(&journal).unwrap();
    assert!(
        !repaired.windows(11).any(|w| w == b"interrupted"),
        "{repaired:?}"
    );
    assert_eq!(fixture.codex_slugs(), ["fable-chat"]);
    assert_eq!(codex_value(&fixture, "agents.default_subagent_model"), None);
    assert!(matches!(fixture.status().state, RowState::Configured));
}

#[test]
fn a_refresh_does_not_write_when_journal_recovery_fails() {
    let own = "[agents]\ndefault_subagent_model = \"fable-coder\"\nmax_threads = 2\n";
    let fixture = Fixture::new("codex");
    fixture.put(CONFIG, own);
    fixture.write_ok(&codex_fixture_catalog());
    let before_config = fixture.text(CONFIG);
    let before_menu = std::fs::read(fixture.path(LIST)).unwrap();
    let journal = Store::for_context(&fixture.context).journal_path();
    let mut bytes = std::fs::read(&journal).unwrap();
    bytes.extend_from_slice(b"{not a journal line}\n");
    std::fs::write(&journal, &bytes).unwrap();
    let error = refresh_codex_menu_at(&fixture.context, &smaller_catalog()).unwrap_err();
    assert_eq!(error.code, ErrorCode::RecoveryRequired);
    assert_eq!(fixture.text(CONFIG), before_config);
    assert_eq!(std::fs::read(fixture.path(LIST)).unwrap(), before_menu);
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);
}

mod compatibility;

mod inspections;
