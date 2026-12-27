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

mod compatibility;
