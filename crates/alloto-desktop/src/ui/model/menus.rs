//! The Models page: which models the clients list in their menus.
//!
//! What is ticked stays a draft, also while other pages are open, until Save
//! stores it and writes every client that uses Alloto.

use std::collections::{BTreeMap, BTreeSet};

use alloto_core::models as model_api;
use alloto_core::setup::{ModelChoice, client_menu, listed_models};

use super::super::contract::{ErrorCode, Issue, OutcomeStatus, Target};
use super::super::copy::Copy;
use super::{DSH_CLIENT_ID, RowState, Screen, Tone, UiSession};

/// The headings on the page, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelKind {
    Claude,
    Gpt,
    DeepSeek,
    Other,
}

impl ModelKind {
    pub const ALL: [Self; 4] = [Self::Claude, Self::Gpt, Self::DeepSeek, Self::Other];

    fn of(id: &str) -> Self {
        if id.starts_with("claude-") {
            Self::Claude
        } else if id.starts_with("gpt-") {
            Self::Gpt
        } else if id.starts_with("deepseek-") {
            Self::DeepSeek
        } else {
            Self::Other
        }
    }

    /// The part of element ids that names this heading.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Gpt => "gpt",
            Self::DeepSeek => "deepseek",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelRow {
    pub id: String,
    pub picked: bool,
    /// Added to the list after the choice was saved.
    pub new: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelGroup {
    pub kind: ModelKind,
    pub rows: Vec<ModelRow>,
}

impl ModelGroup {
    pub fn picked(&self) -> usize {
        self.rows.iter().filter(|row| row.picked).count()
    }

    pub fn all_picked(&self) -> bool {
        self.rows.iter().all(|row| row.picked)
    }
}

/// One client that uses Alloto, and what its menu shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuRow {
    pub target: Target,
    pub tone: Tone,
    pub text: String,
    /// The last save did not reach it.
    pub retry: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Written {
    Waiting,
    Done(OutcomeStatus),
    Failed(Option<Issue>),
    /// Writing could start a WSL distribution, which takes a click of its own.
    Asleep,
}

#[derive(Debug, Default)]
pub(super) struct Menus {
    saved: ModelChoice,
    /// "Only selected" is chosen on the page.
    only: bool,
    /// What is ticked. Kept while "All models" is chosen.
    ticked: BTreeSet<String>,
    find: String,
    /// The clients of the last save.
    written: BTreeMap<Target, Written>,
    /// The last save had no client to write.
    stored: bool,
}

impl Menus {
    pub(super) fn new(saved: ModelChoice) -> Self {
        let mut menus = Self {
            saved,
            ..Self::default()
        };
        menus.revert();
        menus
    }

    /// Show what is saved. The ticks outlive "All models", so going back to a
    /// selection does not start over.
    fn revert(&mut self) {
        self.only = false;
        if let ModelChoice::Only { picked, .. } = &self.saved {
            self.only = true;
            self.ticked = picked.iter().cloned().collect();
        }
    }

    fn changed(&self) -> bool {
        match &self.saved {
            ModelChoice::All => self.only,
            ModelChoice::Only { picked, .. } => {
                !self.only
                    || picked.len() != self.ticked.len()
                    || !picked.iter().all(|id| self.ticked.contains(id))
            }
        }
    }

    /// The rows go back to saying what the menus will show.
    fn forget_save(&mut self) {
        self.written.clear();
        self.stored = false;
    }

    fn failed(&self) -> usize {
        self.written
            .values()
            .filter(|written| matches!(written, Written::Failed(_) | Written::Asleep))
            .count()
    }

    pub(super) fn waiting(&self) -> bool {
        self.written
            .values()
            .any(|written| *written == Written::Waiting)
    }
}

/// Claude's own clients offer Claude models only.
fn claude_only(target: &Target) -> bool {
    matches!(target.client.as_str(), "claude-code" | "claude-desktop")
}

impl UiSession {
    /// The list the page is about. There is none before a key was checked.
    pub(super) fn menu_catalog(&self) -> Option<&model_api::Catalog> {
        self.manual.as_ref()?.shared_catalog.as_ref()
    }

    fn listed_ids(&self) -> Vec<String> {
        self.menu_catalog().map_or_else(Vec::new, |catalog| {
            listed_models(catalog)
                .into_iter()
                .map(|model| model.id)
                .collect()
        })
    }

    pub fn models_available(&self) -> bool {
        self.connected() && self.menu_catalog().is_some()
    }

    /// Whether only the ticked models are shown.
    pub fn models_only(&self) -> bool {
        self.menus.only
    }

    pub fn set_models_only(&mut self, only: bool) {
        if self.menus.only == only {
            return;
        }
        self.menus.only = only;
        if only && self.menus.ticked.is_empty() {
            // Start from the menus as they are and take models away.
            self.menus.ticked = self.listed_ids().into_iter().collect();
        }
        self.menus.forget_save();
    }

    pub fn models_find(&self) -> &str {
        &self.menus.find
    }

    pub fn set_models_find(&mut self, text: String) {
        self.menus.find = text;
    }

    /// The list under its headings, without the rows the search leaves out.
    pub fn model_groups(&self) -> Vec<ModelGroup> {
        let find = self.menus.find.trim().to_lowercase();
        let known = match &self.menus.saved {
            ModelChoice::Only { known, .. } if self.menus.only => Some(known),
            _ => None,
        };
        let mut groups = ModelKind::ALL.map(|kind| ModelGroup {
            kind,
            rows: Vec::new(),
        });
        for id in self.listed_ids() {
            if !id.to_lowercase().contains(&find) {
                continue;
            }
            groups[ModelKind::of(&id) as usize].rows.push(ModelRow {
                picked: self.menus.ticked.contains(&id),
                new: known.is_some_and(|known| !known.contains(&id)),
                id,
            });
        }
        groups
            .into_iter()
            .filter(|group| !group.rows.is_empty())
            .collect()
    }

    pub fn picked_count(&self) -> usize {
        self.listed_ids()
            .iter()
            .filter(|id| self.menus.ticked.contains(*id))
            .count()
    }

    /// Tick these models, or take their ticks away.
    pub fn pick_models(&mut self, ids: impl IntoIterator<Item = String>, on: bool) {
        for id in ids {
            if on {
                self.menus.ticked.insert(id);
            } else {
                self.menus.ticked.remove(&id);
            }
        }
        self.menus.forget_save();
    }

    /// Models that are new since the choice was saved and not ticked.
    pub fn new_models(&self) -> Vec<String> {
        let ModelChoice::Only { known, .. } = &self.menus.saved else {
            return Vec::new();
        };
        if !self.menus.only {
            return Vec::new();
        }
        self.listed_ids()
            .into_iter()
            .filter(|id| !known.contains(id) && !self.menus.ticked.contains(id))
            .collect()
    }

    /// Stop pointing out the new models. No menu changes.
    pub fn ignore_new_models(&mut self) {
        let ModelChoice::Only { picked, .. } = &self.menus.saved else {
            return;
        };
        let choice = ModelChoice::Only {
            picked: picked.clone(),
            known: self.listed_ids(),
        };
        self.store_choice(choice);
    }

    /// Saved models the service no longer has.
    pub fn gone_models(&self) -> usize {
        let ModelChoice::Only { picked, .. } = &self.menus.saved else {
            return 0;
        };
        if !self.menus.only || !self.models_available() {
            return 0;
        }
        let listed = self.listed_ids();
        picked.iter().filter(|id| !listed.contains(id)).count()
    }

    /// Whether the page differs from what is saved.
    pub fn models_changed(&self) -> bool {
        self.models_available() && self.menus.changed()
    }

    pub fn can_save_models(&self) -> bool {
        self.models_available() && (!self.menus.only || self.picked_count() > 0)
    }

    pub fn discard_models(&mut self) {
        self.menus.revert();
        self.menus.forget_save();
    }

    /// The choice as the page shows it.
    fn drafted_choice(&self) -> ModelChoice {
        if !self.menus.only {
            return ModelChoice::All;
        }
        let known = self.listed_ids();
        ModelChoice::Only {
            picked: known
                .iter()
                .filter(|id| self.menus.ticked.contains(*id))
                .cloned()
                .collect(),
            known,
        }
    }

    fn store_choice(&mut self, choice: ModelChoice) -> bool {
        if self.core.save_model_choice(&choice).is_err() {
            self.state.notice = Some(self.copy().models_not_saved().to_owned());
            return false;
        }
        self.menus.saved = choice;
        self.state.notice = None;
        true
    }

    /// Save the page. The clients in the answer still have to be written, one
    /// after another, with [`UiSession::write_target`].
    #[must_use]
    pub fn save_models(&mut self) -> Vec<Target> {
        if !self.can_save_models() {
            return Vec::new();
        }
        if self.update_gate().is_some() {
            self.state.notice = Some(self.copy().wait_for_pending_request().to_owned());
            return Vec::new();
        }
        if !self.store_choice(self.drafted_choice()) {
            return Vec::new();
        }
        self.menus.revert();
        self.menus.written = self
            .clients_on_alloto()
            .into_iter()
            .map(|target| {
                let written = if self.is_wsl_not_running_scope(&target)
                    || self.is_last_known_scope(&target)
                {
                    Written::Asleep
                } else {
                    Written::Waiting
                };
                (target, written)
            })
            .collect();
        self.menus.stored = self.menus.written.is_empty();
        // In the order the page lists them.
        self.clients_on_alloto()
            .into_iter()
            .filter(|target| self.menus.written.get(target) == Some(&Written::Waiting))
            .collect()
    }

    /// Clients that use Alloto now, whatever the last write to them said.
    fn clients_on_alloto(&self) -> Vec<Target> {
        self.writable_clients()
            .into_iter()
            .flat_map(|status| {
                status.scopes.iter().map(|scope| Target {
                    client: status.client,
                    scope: scope.clone(),
                })
            })
            .filter(|target| {
                self.is_setup_supported(target)
                    && (self.set_up_on_disk(target)
                        || !matches!(
                            self.row_state(target),
                            RowState::NotWritten | RowState::Failed
                        ))
            })
            .collect()
    }

    /// Note how a write to a client of the last save went. `routed`: it got as
    /// far as the core.
    pub(super) fn note_menu_write(&mut self, target: &Target, routed: bool) {
        if !self.menus.written.contains_key(target) {
            return;
        }
        let results = self.state.results.as_ref().filter(|_| routed);
        let written = match results.map(|results| (&results.issue, results.outcome_for(target))) {
            Some((None, Some(outcome))) if outcome.status != OutcomeStatus::Failed => {
                Written::Done(outcome.status)
            }
            Some((issue, outcome)) => Written::Failed(
                issue
                    .clone()
                    .or_else(|| outcome.and_then(|outcome| outcome.issue.clone())),
            ),
            None => Written::Failed(None),
        };
        self.menus.written.insert(target.clone(), written);
    }

    /// This client no longer uses Alloto.
    pub(super) fn forget_menu_write(&mut self, target: &Target) {
        self.menus.written.remove(target);
    }

    /// Whether a retry has to read the model list first.
    pub fn menu_needs_list(&self, target: &Target) -> bool {
        matches!(
            self.menus.written.get(target),
            Some(Written::Failed(Some(issue))) if issue.code == ErrorCode::Network
        )
    }

    /// Leaving the page keeps what is ticked and what failed; opening it shows
    /// a choice that was saved elsewhere, unless this one is half made.
    pub(super) fn menus_follow_screen(&mut self, screen: Screen) {
        if screen == Screen::Models {
            if !self.menus.changed() && !self.menus.waiting() {
                let saved = self.core.model_choice();
                if saved != self.menus.saved {
                    self.menus.saved = saved;
                    self.menus.revert();
                }
            }
        } else if self.state.screen == Screen::Models {
            self.menus.find.clear();
            if self.menus.failed() == 0 && !self.menus.waiting() {
                self.menus.forget_save();
            }
        }
    }

    /// How the last save went, once it is over.
    pub fn menus_result(&self) -> Option<(Tone, String)> {
        let copy = self.copy();
        if self.menus.stored {
            return Some((Tone::Good, copy.models_saved().to_owned()));
        }
        if self.menus.written.is_empty() || self.menus.waiting() {
            return None;
        }
        let failed = self.menus.failed();
        let tone = if failed == 0 { Tone::Good } else { Tone::Warn };
        let mut text = copy.menus_updated(self.menus.written.len() - failed, failed);
        if self.claude_desktop_lost_models() {
            text = copy.with_earlier_sessions(&text);
        }
        Some((tone, text))
    }

    /// Whether the last save left Claude Desktop with fewer models than there
    /// are.
    fn claude_desktop_lost_models(&self) -> bool {
        let client = "claude-desktop";
        let written = self.menus.written.iter().any(|(target, written)| {
            target.client.as_str() == client && matches!(written, Written::Done(_))
        });
        written
            && self.menu_catalog().is_some_and(|catalog| {
                client_menu(client, catalog, &self.drafted_choice()).count
                    < client_menu(client, catalog, &ModelChoice::All).count
            })
    }

    pub fn menu_rows(&self) -> Vec<MenuRow> {
        let Some(catalog) = self.menu_catalog() else {
            return Vec::new();
        };
        let choice = self.drafted_choice();
        self.clients_on_alloto()
            .into_iter()
            .map(|target| self.menu_row(target, catalog, &choice))
            .collect()
    }

    fn menu_row(
        &self,
        target: Target,
        catalog: &model_api::Catalog,
        choice: &ModelChoice,
    ) -> MenuRow {
        let copy = self.copy();
        let claude = claude_only(&target);
        let menu = client_menu(target.client.as_str(), catalog, choice);
        let count = copy.menu_count(menu.count, claude);
        let written = self.menus.written.get(&target);
        let (tone, text) = match written {
            Some(Written::Failed(issue)) => (Tone::Bad, copy.menu_not_updated(issue.as_ref())),
            Some(Written::Asleep) => (Tone::Bad, copy.menu_asleep().to_owned()),
            _ if claude && menu.count == 0 => (Tone::Warn, copy.menu_no_claude().to_owned()),
            _ if menu.everything_instead => (Tone::Warn, copy.menu_everything(claude).to_owned()),
            Some(Written::Done(OutcomeStatus::AwaitingConfirmation)) => {
                (Tone::Warn, format!("{count} · {}", copy.menu_waits()))
            }
            Some(Written::Done(_)) if reads_menu_again(&target) => {
                (Tone::Good, format!("{count} · {}", copy.menu_in_effect()))
            }
            Some(Written::Done(_)) => (
                Tone::Quiet,
                format!("{count} · {}", copy.menu_after_restart()),
            ),
            Some(Written::Waiting) | None => (
                Tone::Quiet,
                match menu.default {
                    Some(model) => format!("{count} · {}", copy.menu_default(&model)),
                    None => count,
                },
            ),
        };
        MenuRow {
            retry: matches!(written, Some(Written::Failed(_) | Written::Asleep)),
            target,
            tone,
            text,
        }
    }

    pub(super) fn menu_lines(&self, copy: Copy, lines: &mut Vec<String>) {
        if !self.models_available() {
            lines.push(copy.models_need_key().to_owned());
            return;
        }
        lines.extend(self.menus_result().map(|(_, text)| text));
        lines.extend(self.settings_notice().map(str::to_owned));
        match self.gone_models() {
            0 => {}
            gone => lines.push(copy.models_gone(gone, self.picked_count())),
        }
        match self.new_models().len() {
            0 => {}
            new => lines.push(copy.models_new(new)),
        }
        lines.push(copy.menu_mode_heading().to_owned());
        lines.push(copy.menu_mode_note(self.models_only()).to_owned());
        for group in self.model_groups() {
            lines.push(copy.model_kind(group.kind).to_owned());
            lines.extend(group.rows.into_iter().map(|row| row.id));
        }
        lines.push(copy.menus_heading().to_owned());
        for row in self.menu_rows() {
            lines.push(format!("{} — {}", self.target_label(&row.target), row.text));
        }
        lines.extend(copy.models_notes().map(str::to_owned));
    }
}

/// Clients that look at their settings again while they run.
fn reads_menu_again(target: &Target) -> bool {
    matches!(
        target.client.as_str(),
        "claude-code" | "openclaw" | "codebuddy" | "workbuddy" | "zcode" | DSH_CLIENT_ID
    )
}
