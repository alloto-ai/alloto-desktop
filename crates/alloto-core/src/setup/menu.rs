//! Which models each client lists in its own menu.
//!
//! One choice for every client. It changes menus only: a model left out still
//! answers when its name is typed. The choice is a file of its own beside the
//! setup state, because older versions refuse a preferences file with a field
//! they do not know.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::types::{Catalog, ErrorCode, Issue, Model};
use super::{codex_menu, fsops, lock};
use crate::models::ClaudeModel;

const FILE: &str = "models.json";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ModelChoice {
    /// Every model, including the ones added later.
    #[default]
    All,
    Only {
        /// Model ids as [`listed_models`] spells them.
        picked: Vec<String>,
        /// Everything on the list when this was saved. Anything else is new.
        known: Vec<String>,
    },
}

impl ModelChoice {
    fn has(&self, id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only { picked, .. } => picked.iter().any(|picked| picked == id),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    picked: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    known: Vec<String>,
}

/// The saved choice. A missing or unreadable file means every model: menus then
/// show too much, never nothing.
pub(super) fn load(state_root: &Path) -> ModelChoice {
    let stored = fsops::read_optional(&state_root.join(FILE))
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<Stored>(&bytes).ok())
        .filter(|stored| stored.version == 1);
    match stored {
        Some(Stored {
            picked: Some(picked),
            known,
            ..
        }) if !picked.is_empty() => ModelChoice::Only { picked, known },
        _ => ModelChoice::All,
    }
}

pub(super) fn save(state_root: &Path, choice: &ModelChoice) -> Result<(), Issue> {
    let (picked, known) = match choice {
        ModelChoice::All => (None, Vec::new()),
        ModelChoice::Only { picked, known } => (Some(picked.clone()), known.clone()),
    };
    let stored = Stored {
        version: 1,
        picked,
        known,
    };
    let mut bytes = serde_json::to_vec_pretty(&stored)
        .map_err(|error| Issue::new(ErrorCode::InvalidConfig, error.to_string()))?;
    bytes.push(b'\n');
    let path = state_root.join(FILE);
    let _lock = lock::SetupLock::acquire(state_root, [path.clone()])?;
    super::store::Store::new(state_root).ensure_dirs()?;
    fsops::replace_locked_state(&path, &bytes, fsops::file_hash(&path)?)
}

/// Every model the user can choose from, each once. Claude's own clients can
/// have names that no other client gets; those come first.
pub fn listed_models(catalog: &Catalog) -> Vec<Model> {
    let mut seen = HashSet::new();
    let claude = catalog
        .claude_models()
        .unwrap_or_default()
        .iter()
        .map(|row| Model {
            id: row.plain_id(),
            name: row.display_name.clone(),
        });
    claude
        .chain(catalog.models().iter().cloned())
        .filter(|model| seen.insert(model.id.clone()))
        .collect()
}

/// What one client lists once it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMenu {
    /// How many models its menu shows.
    pub count: usize,
    /// The model it starts with. `None`: the client decides, as Claude's do.
    pub default: Option<String>,
    /// The choice has nothing this client can use, so it lists every model.
    pub everything_instead: bool,
}

fn reads_claude_list(client: &str) -> bool {
    matches!(client, "claude-code" | "claude-desktop")
}

/// The chosen ones, or all of them when none was chosen.
fn chosen<T: Clone>(all: &[T], has: impl Fn(&T) -> bool) -> (Vec<T>, bool) {
    let some: Vec<T> = all.iter().filter(|item| has(item)).cloned().collect();
    if some.is_empty() {
        (all.to_vec(), true)
    } else {
        (some, false)
    }
}

pub fn client_menu(client: &str, catalog: &Catalog, choice: &ModelChoice) -> ClientMenu {
    if reads_claude_list(client) {
        let fallback;
        let rows = match catalog.claude_models() {
            Some(rows) => rows,
            None => {
                fallback = plain_claude_rows(catalog);
                &fallback
            }
        };
        let (rows, everything_instead) = chosen(rows, |row| choice.has(&row.plain_id()));
        return ClientMenu {
            count: rows.len(),
            default: None,
            everything_instead,
        };
    }
    let (models, everything_instead) = chosen(catalog.models(), |model| choice.has(&model.id));
    if client == "codex" {
        let gpt = catalog.codex_entries().unwrap_or_default();
        let hidden = |id: &str| {
            gpt.iter()
                .any(|entry| codex_menu::slug(entry) == id && codex_menu::hidden(entry))
        };
        return ClientMenu {
            count: models.iter().filter(|model| !hidden(&model.id)).count(),
            default: codex_default(gpt, &models).map(|model| model.id.clone()),
            everything_instead,
        };
    }
    let default = if client == super::DSH_CLIENT_ID {
        super::dsh_default_model(&models)
    } else {
        models.first()
    };
    ClientMenu {
        count: if ONE_MODEL.contains(&client) {
            1
        } else {
            models.len()
        },
        default: default.map(|model| model.id.clone()),
        everything_instead,
    }
}

/// Clients whose settings name one model and no list.
const ONE_MODEL: [&str; 1] = ["strix"];

fn plain_claude_rows(catalog: &Catalog) -> Vec<ClaudeModel> {
    catalog
        .models()
        .iter()
        .filter(|model| model.id.starts_with("claude-"))
        .map(|model| ClaudeModel {
            id: model.id.clone(),
            display_name: model.name.clone(),
            description: None,
            family: None,
        })
        .collect()
}

/// Codex starts with its own kind of model when there is one: the service's
/// order first, then any other GPT name, then simply the first model.
fn codex_default<'a>(gpt: &[serde_json::Value], models: &'a [Model]) -> Option<&'a Model> {
    gpt.iter()
        .filter(|entry| !codex_menu::hidden(entry))
        .find_map(|entry| {
            models
                .iter()
                .find(|model| model.id == codex_menu::slug(entry))
        })
        .or_else(|| models.iter().find(|model| model.id.starts_with("gpt-")))
        .or_else(|| models.first())
}

/// What an adapter writes for one client.
pub(crate) struct Menu {
    /// The models the client gets, the one it starts with first.
    pub models: Vec<Model>,
    /// Exactly these rows, for Claude's own clients. `None`: they ask the
    /// service themselves and list everything, including later models.
    pub claude: Option<Vec<ClaudeModel>>,
    /// Codex's model list file. `None`: the service's list could not be read,
    /// and Codex keeps the list it has.
    pub codex: Option<Vec<u8>>,
    /// The user chose which models to show.
    pub only: bool,
}

pub(crate) fn menu_for(
    client: &str,
    catalog: &Catalog,
    choice: &ModelChoice,
) -> Result<Menu, Issue> {
    let only = matches!(choice, ModelChoice::Only { .. });
    let unread = || {
        Issue::new(
            ErrorCode::Network,
            "The model list for this client could not be read; nothing was changed.",
        )
    };
    if reads_claude_list(client) {
        let mut claude = None;
        if only {
            let rows = catalog.claude_models().ok_or_else(unread)?;
            let (rows, everything) = chosen(rows, |row| choice.has(&row.plain_id()));
            claude = (!everything).then_some(rows);
        }
        return Ok(Menu {
            models: catalog.models().to_vec(),
            claude,
            codex: None,
            only,
        });
    }
    let (mut models, _) = chosen(catalog.models(), |model| choice.has(&model.id));
    let mut codex = None;
    if client == "codex" {
        match catalog.codex_entries() {
            Some(gpt) => codex = codex_menu::render(gpt, &models),
            None if only => return Err(unread()),
            None => {}
        }
        let first = codex_default(catalog.codex_entries().unwrap_or_default(), &models)
            .and_then(|first| models.iter().position(|model| model.id == first.id));
        if let Some(first) = first {
            models[..=first].rotate_right(1);
        }
    }
    Ok(Menu {
        models,
        claude: None,
        codex,
        only,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::models::{ApiKey, Endpoint};

    fn only(picked: &[&str]) -> ModelChoice {
        ModelChoice::Only {
            picked: picked.iter().map(|id| (*id).to_owned()).collect(),
            known: Vec::new(),
        }
    }

    fn claude(id: &str) -> ClaudeModel {
        ClaudeModel {
            id: id.to_owned(),
            display_name: Some(format!("Name of {id}")),
            description: None,
            family: None,
        }
    }

    fn gpt(id: &str, visibility: &str) -> serde_json::Value {
        json!({
            "slug": id, "display_name": id, "visibility": visibility, "priority": 1,
            "supported_in_api": true, "shell_type": "unified_exec",
            "truncation_policy": {}, "supported_reasoning_levels": [],
            "support_verbosity": true, "model_messages": {},
            "experimental_supported_tools": [],
        })
    }

    /// The shape of the real service: `claude-opus-5-6` exists only for
    /// Claude's own clients.
    fn catalog(lists: bool) -> Catalog {
        let key = ApiKey::parse("sk-test").unwrap();
        let models = [
            "claude-opus-5-5",
            "claude-opus-5-6-eco",
            "deepseek-v4.1-flash",
            "gpt-6-sol",
            "gpt-6-astra",
            "codex-auto-review",
        ]
        .map(|id| Model {
            id: id.to_owned(),
            name: None,
        })
        .to_vec();
        let catalog = Catalog::new(models, Endpoint::production(), &key);
        if !lists {
            return catalog;
        }
        catalog.with_client_lists(
            Some(vec![
                claude("claude-opus-5-5"),
                claude("claude-opus-5-6"),
                claude("claude-opus-5-6[Eco]"),
            ]),
            Some(vec![
                gpt("codex-auto-review", "hide"),
                gpt("gpt-6-astra", "list"),
                gpt("gpt-6-sol", "list"),
            ]),
        )
    }

    fn ids(models: &[Model]) -> Vec<&str> {
        models.iter().map(|model| model.id.as_str()).collect()
    }

    fn slugs(menu: &Menu) -> Vec<String> {
        let file: serde_json::Value =
            serde_json::from_slice(menu.codex.as_deref().unwrap()).unwrap();
        file["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| codex_menu::slug(entry).to_owned())
            .collect()
    }

    #[test]
    fn the_list_joins_claude_only_names_with_the_shared_ones() {
        assert_eq!(
            ids(&listed_models(&catalog(true))),
            [
                "claude-opus-5-5",
                "claude-opus-5-6",
                "claude-opus-5-6-eco",
                "deepseek-v4.1-flash",
                "gpt-6-sol",
                "gpt-6-astra",
                "codex-auto-review",
            ]
        );
    }

    #[test]
    fn claude_clients_get_exactly_the_chosen_claude_rows_in_their_own_spelling() {
        let catalog = catalog(true);
        let choice = only(&["claude-opus-5-6", "claude-opus-5-6-eco", "gpt-6-sol"]);
        for client in ["claude-code", "claude-desktop"] {
            let rows = menu_for(client, &catalog, &choice).unwrap().claude.unwrap();
            assert_eq!(
                rows.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
                ["claude-opus-5-6", "claude-opus-5-6[Eco]"]
            );
            assert_eq!(client_menu(client, &catalog, &choice).count, 2);
        }
        // Every model, or no Claude model chosen: they keep asking the service.
        for choice in [ModelChoice::All, only(&["gpt-6-sol"])] {
            assert!(
                menu_for("claude-code", &catalog, &choice)
                    .unwrap()
                    .claude
                    .is_none()
            );
        }
        let menu = client_menu("claude-code", &catalog, &only(&["gpt-6-sol"]));
        assert_eq!((menu.count, menu.everything_instead), (3, true));
    }

    #[test]
    fn codex_lists_every_kind_and_starts_with_gpt() {
        let catalog = catalog(true);
        let menu = menu_for("codex", &catalog, &ModelChoice::All).unwrap();
        assert_eq!(menu.models[0].id, "gpt-6-astra");
        assert_eq!(slugs(&menu).len(), 6);
        let shown = client_menu("codex", &catalog, &ModelChoice::All);
        assert_eq!(
            (shown.count, shown.default.as_deref()),
            (5, Some("gpt-6-astra"))
        );

        let choice = only(&["deepseek-v4.1-flash", "gpt-6-sol"]);
        let menu = menu_for("codex", &catalog, &choice).unwrap();
        assert_eq!(ids(&menu.models), ["gpt-6-sol", "deepseek-v4.1-flash"]);
        assert_eq!(
            slugs(&menu),
            ["codex-auto-review", "gpt-6-sol", "deepseek-v4.1-flash"]
        );

        let choice = only(&["deepseek-v4.1-flash", "claude-opus-5-5"]);
        assert_eq!(
            client_menu("codex", &catalog, &choice).default.as_deref(),
            Some("claude-opus-5-5")
        );
    }

    #[test]
    fn other_clients_get_the_chosen_models_they_can_call() {
        let catalog = catalog(true);
        let choice = only(&["claude-opus-5-6", "gpt-6-sol", "deepseek-v4.1-flash"]);
        let menu = menu_for("opencode", &catalog, &choice).unwrap();
        // `claude-opus-5-6` is a name only Claude's own clients can use.
        assert_eq!(ids(&menu.models), ["deepseek-v4.1-flash", "gpt-6-sol"]);
        assert!(menu.claude.is_none() && menu.codex.is_none());
        let shown = client_menu("strix", &catalog, &choice);
        assert_eq!(
            (shown.count, shown.default.as_deref()),
            (1, Some("deepseek-v4.1-flash"))
        );

        // Nothing it can use, or only models that are gone: never an empty menu.
        for choice in [only(&["claude-opus-5-6"]), only(&["retired-model"])] {
            assert_eq!(
                menu_for("opencode", &catalog, &choice)
                    .unwrap()
                    .models
                    .len(),
                6
            );
            assert!(client_menu("opencode", &catalog, &choice).everything_instead);
        }
    }

    #[test]
    fn without_a_clients_own_list_a_choice_is_refused_and_everything_still_works() {
        let catalog = catalog(false);
        let choice = only(&["claude-opus-5-5", "gpt-6-sol"]);
        for client in ["claude-code", "claude-desktop", "codex"] {
            let error = menu_for(client, &catalog, &choice).err().unwrap();
            assert_eq!(error.code, ErrorCode::Network, "{client}");
            let menu = menu_for(client, &catalog, &ModelChoice::All).unwrap();
            assert!(menu.claude.is_none() && menu.codex.is_none(), "{client}");
        }
        assert_eq!(
            ids(&menu_for("pi", &catalog, &choice).unwrap().models).len(),
            2
        );
    }

    #[test]
    fn the_choice_survives_a_restart_and_a_damaged_file_means_every_model() {
        let temp = super::super::execute::test_tempdir();
        let root = temp.path().join("state");
        assert_eq!(load(&root), ModelChoice::All);
        let choice = ModelChoice::Only {
            picked: vec!["a".to_owned()],
            known: vec!["a".to_owned(), "b".to_owned()],
        };
        save(&root, &choice).unwrap();
        assert_eq!(load(&root), choice);
        for damaged in [
            "",
            "{",
            "[]",
            r#"{"version":2,"picked":["a"]}"#,
            r#"{"version":1,"picked":[]}"#,
        ] {
            std::fs::write(root.join(FILE), damaged).unwrap();
            assert_eq!(load(&root), ModelChoice::All, "{damaged}");
        }
        save(&root, &choice).unwrap();
        save(&root, &ModelChoice::All).unwrap();
        assert_eq!(load(&root), ModelChoice::All);
    }
}
