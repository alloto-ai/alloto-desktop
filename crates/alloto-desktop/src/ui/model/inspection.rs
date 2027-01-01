//! The text used by the connection and restore dialogs. Only the setup core's
//! typed evidence is displayed. No paths, original errors or config values.

use super::super::contract::{ConnectionCheck, ErrorCode, RestorePreview};
use super::*;
use alloto_core::setup::{ConfigStatus, LoginStatus, OverrideSource, RestoreAction, RestoreItem};

impl UiSession {
    pub fn review_lines(
        &self,
        change: &Change,
        review: &Review,
        refreshed: bool,
    ) -> Vec<(Tone, String)> {
        let copy = self.copy();
        let mut lines = Vec::new();
        let target = match change {
            Change::Inspect(target) | Change::Restore(target) => Some(target),
            Change::RestoreBackup(backup) => Some(&backup.reference.target),
            _ => None,
        };
        if let Some(target) = target {
            lines.push((Tone::Quiet, self.target_label(target)));
        }
        if refreshed {
            lines.push((Tone::Warn, copy.label("desktop-preview-stale").to_owned()));
        }
        if matches!(review, Review::Preview(_) | Review::Unavailable)
            && change.restores_native_codex()
        {
            // A survey counts only visible chats and can be unavailable. A
            // zero count does not prove the sync ledger is empty.
            lines.push((
                Tone::Warn,
                copy.label("desktop-preview-codex-chats").to_owned(),
            ));
        }
        match review {
            Review::None => {}
            Review::Connection(result) => {
                match (target, result) {
                    (Some(target), Ok(check)) => self.connection_details(target, check, &mut lines),
                    (Some(target), _) if !target.scope.is_native() => {
                        lines.push((Tone::Warn, copy.label("desktop-inspect-wsl").to_owned()))
                    }
                    _ => lines.push((
                        Tone::Warn,
                        copy.label("desktop-inspect-unreadable").to_owned(),
                    )),
                }
                let (network, readable) = self.last_model_check();
                lines.push(match network {
                    NetworkState::Online => {
                        (Tone::Good, copy.label("desktop-inspect-network").to_owned())
                    }
                    NetworkState::Offline => (
                        Tone::Warn,
                        copy.label("desktop-key-problem-offline").to_owned(),
                    ),
                    NetworkState::Unknown => (
                        Tone::Quiet,
                        copy.label("desktop-inspect-network-unknown").to_owned(),
                    ),
                });
                lines.push(if readable {
                    (Tone::Good, copy.label("desktop-inspect-models").to_owned())
                } else if let KeyState::Invalid(issue) = &self.state.key_state
                    && matches!(
                        issue.code,
                        ErrorCode::InvalidKey | ErrorCode::NoPlan | ErrorCode::NoModels
                    )
                {
                    (Tone::Warn, copy.error(&Issue::new(issue.code)).combined())
                } else {
                    (
                        Tone::Quiet,
                        copy.label("desktop-inspect-models-unknown").to_owned(),
                    )
                });
                lines.push((
                    Tone::Quiet,
                    copy.label("desktop-inspect-request").to_owned(),
                ));
            }
            Review::Preview(preview) => lines.extend(preview_lines(copy, preview)),
            Review::Unavailable => lines.push((
                Tone::Warn,
                copy.label("desktop-preview-unavailable").to_owned(),
            )),
            Review::Manual(code) => {
                lines.push((Tone::Warn, copy.label("desktop-preview-manual").to_owned()));
                lines.push((Tone::Warn, copy.error(&Issue::new(*code)).combined()));
            }
        }
        lines
    }

    fn connection_details(
        &self,
        target: &Target,
        check: &ConnectionCheck,
        lines: &mut Vec<(Tone, String)>,
    ) {
        let copy = self.copy();
        let (tone, address) = match check.config {
            ConfigStatus::Alloto => (Tone::Good, "desktop-inspect-address"),
            ConfigStatus::Other => (Tone::Warn, "desktop-inspect-other"),
            ConfigStatus::Missing => (Tone::Quiet, "desktop-inspect-missing"),
            ConfigStatus::Invalid => (Tone::Warn, "desktop-error-invalid-config-title"),
            ConfigStatus::Unreadable => (Tone::Warn, "desktop-inspect-unreadable"),
        };
        lines.push((tone, copy.label(address).to_owned()));
        if check.config_changed {
            lines.push((Tone::Warn, copy.label("desktop-inspect-edited").to_owned()));
        }
        match check.login {
            LoginStatus::Changed => {
                lines.push((Tone::Warn, copy.label("desktop-inspect-login").to_owned()))
            }
            LoginStatus::FileMissing => lines.push((
                Tone::Warn,
                copy.label("desktop-inspect-login-missing").to_owned(),
            )),
            LoginStatus::Unverified => lines.push((
                Tone::Quiet,
                copy.label("desktop-inspect-login-unverified").to_owned(),
            )),
            LoginStatus::NotChecked => {}
        }
        if check.menu_broken {
            lines.push((
                Tone::Warn,
                copy.label("desktop-inspect-menu-broken").to_owned(),
            ));
        }
        if !check.overrides.is_empty() {
            lines.push((
                Tone::Warn,
                copy.label("desktop-inspect-override").to_owned(),
            ));
            for setting in &check.overrides {
                let source = copy.label(match setting.source {
                    OverrideSource::Shell => "desktop-inspect-shell",
                    OverrideSource::Client => "desktop-inspect-client",
                    OverrideSource::UserEnvironment => "desktop-inspect-user",
                    OverrideSource::SystemEnvironment => "desktop-inspect-system",
                });
                lines.push((Tone::Quiet, format!("{source} · {}", setting.name)));
            }
        } else if !check.incomplete {
            lines.push((Tone::Quiet, copy.label("desktop-inspect-none").to_owned()));
        }
        if check.incomplete {
            lines.push((
                Tone::Warn,
                copy.label("desktop-inspect-incomplete").to_owned(),
            ));
        }
        if check.config == ConfigStatus::Alloto {
            let restart =
                self.row_state(target) == RowState::NeedsRestart || self.can_reopen(target);
            lines.push(if restart {
                (
                    Tone::Warn,
                    copy.label("desktop-restart-client-other").to_owned(),
                )
            } else {
                (
                    Tone::Quiet,
                    copy.label("desktop-inspect-restart").to_owned(),
                )
            });
        }
    }
}

fn preview_lines(copy: Copy, preview: &RestorePreview) -> Vec<(Tone, String)> {
    let mut lines = Vec::new();
    for (action, heading, tone) in [
        (
            RestoreAction::Restore,
            "desktop-preview-restore",
            Tone::Good,
        ),
        (RestoreAction::Remove, "desktop-preview-remove", Tone::Warn),
        (RestoreAction::Keep, "desktop-preview-keep", Tone::Quiet),
    ] {
        let names: Vec<_> = preview
            .changes()
            .iter()
            .filter(|change| change.action == action)
            .map(|change| match change.item {
                RestoreItem::Field(name) => name,
                RestoreItem::Config => copy.label("desktop-preview-config"),
                RestoreItem::ModelList => copy.label("desktop-preview-models"),
                RestoreItem::Login => copy.label("desktop-preview-login"),
                RestoreItem::OtherSettings => copy.label("desktop-preview-other"),
            })
            .collect();
        if !names.is_empty() {
            lines.push((
                tone,
                format!("{} · {}", copy.label(heading), names.join(", ")),
            ));
        }
    }
    lines
}
