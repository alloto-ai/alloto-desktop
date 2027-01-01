//! The programs a person chooses from, and starting the ones again that read
//! their settings only while they start.

use std::sync::Arc;

use super::super::apps;
use super::super::contract::{AppControl, ConnectionCheck, DesktopApp, ErrorCode, RestorePreview};
use super::*;

/// A change that a program may only see once it has started again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Enable(Target),
    Inspect(Target),
    Restore(Target),
    RestoreBackup(Backup),
    /// Nothing but the start is left to do.
    Reopen(Target),
    RestoreAll,
    SignOut,
}

impl Change {
    pub fn restores_native_codex(&self) -> bool {
        match self {
            Self::Restore(target) => *target == UiSession::codex(),
            Self::RestoreBackup(backup) => backup.reference.target == UiSession::codex(),
            Self::RestoreAll => true,
            _ => false,
        }
    }
}

/// A local check cannot authorize a write. An unprovable backup cannot
/// silently fall back to an ordinary undo.
#[derive(Debug, PartialEq, Eq)]
pub enum Review {
    None,
    Connection(Result<ConnectionCheck, ErrorCode>),
    Preview(Box<RestorePreview>),
    Unavailable,
    Manual(ErrorCode),
}

impl Review {
    pub fn can_confirm(&self) -> bool {
        !matches!(self, Self::Connection(_) | Self::Manual(_))
    }
}

/// One place a client is installed in.
pub type AppRow = (ClientStatus, Target);

#[derive(Default)]
pub(super) struct Apps {
    control: Option<Arc<dyn AppControl>>,
    /// Targets whose program has not been open since their last change.
    settled: std::collections::BTreeSet<Target>,
    /// What was turned on last, until something else is done.
    done: Option<Target>,
    tools_open: Option<bool>,
}

impl UiSession {
    /// Let the app close and open the programs that need it.
    pub fn with_apps(mut self, control: Option<Arc<dyn AppControl>>) -> Self {
        self.apps.control = control;
        self
    }

    pub fn app_control(&self) -> Option<Arc<dyn AppControl>> {
        self.apps.control.clone()
    }

    /// The program behind `target`, where this app can start it again.
    pub fn app_of(&self, target: &Target) -> Option<DesktopApp> {
        self.apps.control.as_ref()?;
        apps::app_of(target, self.is_codex_alone(target))
    }

    fn is_running(&self, app: DesktopApp) -> bool {
        self.apps
            .control
            .as_ref()
            .is_some_and(|control| control.is_running(app))
    }

    /// Everything that is set up now, in the order of the list.
    pub fn targets_set_up(&self) -> Vec<Target> {
        self.state
            .status
            .clients
            .iter()
            .flat_map(|status| {
                status.scopes.iter().map(|scope| Target {
                    client: status.client,
                    scope: scope.clone(),
                })
            })
            .filter(|target| {
                // A failed undo replaces the row outcome. Keep the affected
                // program in subsequent restore/quit attempts.
                self.can_undo(target)
                    || (self.set_up_on_disk(target) && self.row_state(target) == RowState::Failed)
            })
            .collect()
    }

    /// The open programs that have to close for `change`.
    pub fn apps_to_close(&self, change: &Change) -> Vec<DesktopApp> {
        let mut apps: Vec<DesktopApp> = match change {
            Change::Enable(target) | Change::Restore(target) | Change::Reopen(target) => {
                self.app_of(target).into_iter().collect()
            }
            Change::Inspect(_) => Vec::new(),
            Change::RestoreBackup(backup) => {
                self.app_of(&backup.reference.target).into_iter().collect()
            }
            Change::RestoreAll | Change::SignOut => self
                .targets_set_up()
                .iter()
                .filter_map(|target| self.app_of(target))
                .collect(),
        };
        apps.dedup();
        apps.retain(|app| self.is_running(*app));
        apps
    }

    /// Whether the person is asked before `change`.
    pub fn asks_before(&self, change: &Change) -> bool {
        matches!(
            change,
            Change::SignOut
                | Change::Inspect(_)
                | Change::Restore(_)
                | Change::RestoreBackup(_)
                | Change::RestoreAll
        ) || !self.apps_to_close(change).is_empty()
    }

    pub fn review(&self, change: &Change) -> Review {
        let preview = match change {
            Change::Inspect(target) => {
                return Review::Connection(self.core.inspect_connection(target));
            }
            Change::Restore(target) => self.core.preview_restore(target, None),
            Change::RestoreBackup(backup) => self.core.preview_restore(
                &backup.reference.target,
                Some(&backup.reference.mutation_id),
            ),
            Change::RestoreAll => return Review::Unavailable,
            _ => return Review::None,
        };
        match preview {
            Ok(Some(preview)) => Review::Preview(Box::new(preview)),
            Ok(None) => Review::Unavailable,
            Err(code) => Review::Manual(code),
        }
    }

    /// Only a current successful model-list validation is historical
    /// connection evidence. Even that says nothing about the client's traffic.
    pub fn last_model_check(&self) -> (NetworkState, bool) {
        if self.state.status.network == NetworkState::Offline
            || matches!(&self.state.key_state, KeyState::Invalid(issue) if issue.code == ErrorCode::Network)
        {
            return (NetworkState::Offline, false);
        }
        if self.state.simulated || !self.connected() {
            return (NetworkState::Unknown, false);
        }
        let network = self
            .manual
            .as_ref()
            .filter(|e| {
                e.request != 0
                    && e.request == self.evidence_request
                    && self
                        .key_entry
                        .as_ref()
                        .is_none_or(|key| key.revision() == e.revision)
            })
            .and_then(|e| e.endpoint.as_ref())
            .map_or(NetworkState::Unknown, |endpoint| endpoint.network);
        (
            network,
            network == NetworkState::Online && self.model_count() > 0,
        )
    }

    pub fn confirm_preview(
        &mut self,
        change: &Change,
        preview: &RestorePreview,
    ) -> Result<bool, ErrorCode> {
        let (target, exact) = match change {
            Change::Restore(target) => (target, None),
            Change::RestoreBackup(backup) => (
                &backup.reference.target,
                Some(backup.reference.mutation_id.as_str()),
            ),
            _ => return Err(ErrorCode::UnsupportedReplace),
        };
        if !self.capabilities().undo || !target.scope.is_native() {
            return Err(ErrorCode::UnsupportedReplace);
        }
        let selected = alloto_core::setup::Target::native(target.client.as_str())
            .map_err(|_| ErrorCode::InvalidConfig)?;
        if !preview.matches(&selected, exact) {
            return Err(ErrorCode::Conflict);
        }
        if !self.begin_setup_request() {
            return Err(ErrorCode::FileBusy);
        }
        let result = self.core.confirm_restore(preview).map(|report| {
            if let Change::RestoreBackup(backup) = change {
                self.apply_backup_restore(backup.clone(), report)
            } else {
                self.apply_undo(target.clone(), report)
            }
        });
        self.finish_setup_request();
        result
    }

    /// Forget what was known about `target` before the change it just had.
    pub(super) fn note_change(&mut self, target: &Target) {
        self.apps.settled.remove(target);
        self.apps.done = None;
    }

    /// A program that is not open reads the last change when it starts.
    pub fn settle_apps(&mut self) {
        if self.apps.control.is_none() {
            return;
        }
        let changed: Vec<Target> = self
            .state
            .results
            .iter()
            .flat_map(|report| &report.outcomes)
            .map(|outcome| outcome.target.clone())
            .collect();
        for target in changed {
            if self
                .app_of(&target)
                .is_some_and(|app| !self.is_running(app))
            {
                self.apps.settled.insert(target);
            }
        }
    }

    pub(super) fn is_settled(&self, target: &Target) -> bool {
        self.apps.settled.contains(target)
    }

    /// Whether the open program still works with the settings before the last
    /// change.
    pub fn can_reopen(&self, target: &Target) -> bool {
        if self.awaiting_restart(target) {
            return true;
        }
        self.app_of(target).is_some()
            && !self.is_settled(target)
            && match self.outcome(target).map(|outcome| outcome.status) {
                Some(OutcomeStatus::NeedsRestart | OutcomeStatus::Configured) => true,
                Some(OutcomeStatus::Undone) => !self.set_up_on_disk(target),
                _ => false,
            }
    }

    /// Point out what was turned on, where the person has to go there next.
    pub fn note_done(&mut self, target: &Target) {
        self.apps.done = (self.app_of(target).is_some()
            && self.row_state(target) == RowState::Written)
            .then(|| target.clone());
    }

    pub fn done(&self) -> Option<&Target> {
        self.apps.done.as_ref()
    }

    pub(super) fn forget_done(&mut self) {
        self.apps.done = None;
    }

    /// The rows for everyone, then the ones for people who write code.
    pub fn app_rows(&self) -> (Vec<AppRow>, Vec<AppRow>) {
        self.writable_clients()
            .into_iter()
            .flat_map(|status| {
                status.scopes.iter().map(|scope| {
                    let target = Target {
                        client: status.client,
                        scope: scope.clone(),
                    };
                    (status.clone(), target)
                })
            })
            .partition(|(_, target)| self.is_everyday(target))
    }

    fn is_everyday(&self, target: &Target) -> bool {
        target.scope.is_native()
            && match target.client.as_str() {
                "claude-desktop" | "cherry-studio" => true,
                "codex" => !self.is_codex_alone(target),
                _ => false,
            }
    }

    /// Whether to point a new person to this row.
    pub fn is_recommended(&self, target: &Target) -> bool {
        target.client.as_str() == "claude-desktop"
            && target.scope.is_native()
            && self.targets_set_up().is_empty()
    }

    /// No program here can use Alloto yet.
    pub fn no_apps(&self) -> bool {
        self.state.status.install_detection != super::super::contract::InstallDetection::Unsupported
            && self.writable_clients().is_empty()
            && self.manual_clients().is_empty()
    }

    /// Whether the rows for people who write code are shown: from the start
    /// where there is nothing else, or where one of them is in use.
    pub fn tools_open(&self) -> bool {
        self.apps.tools_open.unwrap_or_else(|| {
            let (everyday, tools) = self.app_rows();
            everyday.is_empty()
                || tools
                    .iter()
                    .any(|(_, target)| self.row_state(target) != RowState::NotWritten)
        })
    }

    pub fn toggle_tools(&mut self) {
        self.apps.tools_open = Some(!self.tools_open());
    }

    pub fn tools_count(&self) -> usize {
        self.app_rows().1.len() + self.manual_clients().len()
    }

    /// Where the settings of the installed programs are.
    pub fn config_files(&self) -> Vec<(String, String)> {
        self.installed_clients()
            .into_iter()
            .filter_map(|status| {
                let target = Target::native(status.client);
                let path = status.config_path.as_deref();
                let path = if status.client.as_str() == DSH_CLIENT_ID {
                    self.copy().dsh_profiles_display(path)
                } else {
                    path?.to_owned()
                };
                Some((self.target_label(&target), path))
            })
            .collect()
    }
}
