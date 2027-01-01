//! The question before a program closes, and what happens after the answer.

use super::super::contract::{DesktopApp, ErrorCode};
use super::super::model::{Change, Review};
use super::widgets::*;
use super::*;

/// How often to look whether the person has quit a program.
const QUIT_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Asking,
    /// The programs were asked to quit.
    Closing,
    /// This one stayed; the person has to quit it.
    Waiting(DesktopApp),
    /// A separate decision, never reached by repeating the original confirm.
    RestoreFailed,
}

pub(super) struct Dialog {
    round: usize,
    change: Change,
    /// The programs that were open when the question came up.
    apps: Vec<DesktopApp>,
    stage: Stage,
    review: Review,
    refreshed: bool,
}

impl AllotoApp {
    /// Make a change, after asking where a program has to close for it.
    pub(super) fn request(&mut self, change: Change, window: &mut Window, cx: &mut Context<Self>) {
        if self.dialog.is_some() || self.writing.is_some() {
            return;
        }
        if !self.session.asks_before(&change) {
            match change {
                Change::Enable(target) => self.start_write(target, window, cx),
                change => self.make_change(&change, cx),
            }
            return;
        }
        self.dialogs += 1;
        let review = self.session.review(&change);
        let focus = if review.can_confirm() {
            "dialog-confirm"
        } else {
            "dialog-cancel"
        };
        self.dialog = Some(Dialog {
            round: self.dialogs,
            apps: self.session.apps_to_close(&change),
            change,
            stage: Stage::Asking,
            review,
            refreshed: false,
        });
        // The answer is one Return away, and Escape takes it back.
        self.focus_for(focus, cx).focus(window, cx);
        cx.notify();
    }

    fn make_change(&mut self, change: &Change, cx: &mut Context<Self>) {
        let completed = match change {
            Change::Enable(target) => self.session.write_target(target).is_some(),
            Change::Inspect(_) => return,
            Change::Restore(target) => self.session.undo_target(target.clone()),
            Change::RestoreBackup(backup) => self.session.restore_backup(backup.clone()),
            Change::Reopen(_) | Change::SignOut => true,
            Change::RestoreAll => self.session.undo_all().restored_codex,
        };
        self.after_change(change, completed, cx);
    }

    fn after_change(&mut self, change: &Change, completed: bool, cx: &mut Context<Self>) {
        self.session.settle_apps();
        match change {
            Change::Enable(target) => self.session.note_done(target),
            Change::SignOut => self.sign_out(true, cx),
            _ => {}
        }
        self.retire_previous_logins(cx);
        if completed && (change.restores_native_codex() || matches!(change, Change::Enable(_))) {
            self.follow_earlier_chats(cx);
        }
        cx.notify();
    }

    pub(super) fn cancel_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.dialog.take_if(|dialog| dialog.stage != Stage::Closing) else {
            return;
        };
        if dialog.stage != Stage::Asking {
            // Some may have quit before the one that stayed.
            self.open_apps(dialog.apps, cx);
        }
        cx.notify();
    }

    fn open_apps(&self, apps: Vec<DesktopApp>, cx: &mut Context<Self>) {
        let Some(control) = self.session.app_control() else {
            return;
        };
        cx.background_spawn(async move {
            for app in apps {
                if !control.is_running(app) {
                    control.open(app);
                }
            }
        })
        .detach();
    }

    pub(super) fn open_app(&self, app: DesktopApp, cx: &mut Context<Self>) {
        let Some(control) = self.session.app_control() else {
            return;
        };
        cx.background_spawn(async move { control.open(app) })
            .detach();
    }

    fn confirm_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(dialog) = self
            .dialog
            .as_mut()
            .filter(|dialog| dialog.stage == Stage::Asking)
        else {
            return;
        };
        if !dialog.review.can_confirm() {
            return;
        }
        // Check before asking even one app to quit. A new generation or a
        // content-only change still needs new consent, even when its list of
        // field names is identical to the previous list.
        // Also recheck open apps for restores without a detailed preview.
        // An app opened or closed since the question needs fresh consent.
        if matches!(dialog.review, Review::Preview(_) | Review::Unavailable) {
            let review = self.session.review(&dialog.change);
            let apps = self.session.apps_to_close(&dialog.change);
            if review != dialog.review || apps != dialog.apps {
                dialog.review = review;
                dialog.apps = apps;
                dialog.refreshed = true;
                self.focus_for("dialog-cancel", cx).focus(window, cx);
                cx.notify();
                return;
            }
        }
        dialog.stage = Stage::Closing;
        let (round, apps) = (dialog.round, dialog.apps.clone());
        cx.notify();
        let Some(control) = self.session.app_control().filter(|_| !apps.is_empty()) else {
            self.finish_dialog(round, cx);
            return;
        };
        let (closing, asked) = (control.clone(), apps.clone());
        let task = cx.background_spawn(async move {
            asked
                .into_iter()
                .filter(|app| !closing.quit(*app))
                .collect::<Vec<_>>()
        });
        cx.spawn_in(window, async move |this, cx| {
            for app in task.await {
                // Asked once; from here on the person does it.
                loop {
                    let Ok(true) = this.update(cx, |this, cx| {
                        let Some(dialog) = this.dialog.as_mut().filter(|d| d.round == round) else {
                            return false;
                        };
                        dialog.stage = Stage::Waiting(app);
                        cx.notify();
                        true
                    }) else {
                        return;
                    };
                    if !control.is_running(app) {
                        break;
                    }
                    cx.background_executor().timer(QUIT_INTERVAL).await;
                }
            }
            let _ = this.update(cx, |this, cx| this.finish_dialog(round, cx));
        })
        .detach();
    }

    /// Every program is closed: change its settings and open it again.
    fn finish_dialog(&mut self, round: usize, cx: &mut Context<Self>) {
        let Some(mut dialog) = self.dialog.take_if(|dialog| dialog.round == round) else {
            return;
        };
        if dialog.change == Change::SignOut {
            let restore = self.session.restore_before_sign_out();
            // The CLI may still have a chat open after the desktop app quits.
            // Schedule a retry before sign-out clears the session results.
            if restore.restored_codex {
                self.follow_earlier_chats(cx);
            }
            if !restore.complete {
                self.session.settle_apps();
                dialog.stage = Stage::RestoreFailed;
                self.dialog = Some(dialog);
                cx.notify();
                return;
            }
        }
        if let Review::Preview(preview) = &dialog.review {
            // Quitting a client can itself change its files. Commit only
            // through the locked, capture-bound route. Never retry as undo.
            match self.session.confirm_preview(&dialog.change, preview) {
                Ok(restored) => self.after_change(&dialog.change, restored, cx),
                Err(code) => {
                    dialog.review = if code == ErrorCode::Conflict {
                        self.session.review(&dialog.change)
                    } else {
                        Review::Manual(code)
                    };
                    dialog.stage = Stage::Asking;
                    dialog.refreshed = true;
                    self.open_apps(dialog.apps.clone(), cx);
                    self.dialog = Some(dialog);
                    cx.notify();
                    return;
                }
            }
        } else if dialog.review.can_confirm() {
            self.make_change(&dialog.change, cx);
        }
        self.open_apps(dialog.apps, cx);
        cx.notify();
    }

    pub(super) fn dialog(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Look { copy, theme } = look;
        let dialog = self.dialog.as_ref()?;
        let waiting = match dialog.stage {
            Stage::Waiting(app) => Some(app),
            _ => None,
        };
        let closing = dialog.stage == Stage::Closing;
        let failed = dialog.stage == Stage::RestoreFailed;
        let title = match waiting {
            Some(app) => copy.wait_title(app),
            None if failed => copy.restore_incomplete().to_owned(),
            None => copy.ask_title(&dialog.change, dialog.apps.first().copied()),
        };
        let lines = match waiting {
            Some(_) => vec![copy.wait_text()],
            None if failed => vec![
                copy.restore_before_logout(),
                copy.ask_sign_out_key(self.session.signed_in()),
            ],
            None => self.dialog_lines(dialog, copy),
        };
        let confirm = match &dialog.change {
            Change::Enable(_) => ButtonLabel::EnableAndReopen,
            Change::Inspect(_) => ButtonLabel::Inspect,
            Change::Restore(_) if dialog.apps.is_empty() => ButtonLabel::Undo,
            Change::RestoreBackup(_) if dialog.apps.is_empty() => ButtonLabel::Restore,
            Change::Restore(_) | Change::RestoreBackup(_) => ButtonLabel::RestoreAndReopen,
            Change::Reopen(_) => ButtonLabel::Reopen,
            Change::RestoreAll => ButtonLabel::UndoAll,
            Change::SignOut => ButtonLabel::SignOut,
        };
        let chats = (waiting.is_none()
            && matches!(&dialog.change, Change::Enable(target) if target.client.as_str() == "codex"))
        .then(|| self.session.earlier_chats_option())
        .flatten()
        .map(|_| self.dialog_chats(look, cx));
        let actions = div()
            .flex()
            .justify_end()
            .items_center()
            .gap(px(10.))
            .child(
                self.button(
                    Button::outline(
                        "dialog-cancel",
                        if dialog.review.can_confirm() {
                            look.label(ButtonLabel::Cancel)
                        } else {
                            copy.label("desktop-button-close")
                        },
                    )
                    .large()
                    .enabled(!closing),
                    look,
                    cx,
                    |this, _, cx| this.cancel_dialog(cx),
                ),
            )
            .children(failed.then(|| {
                self.button(
                    Button::outline(
                        "dialog-sign-out-anyway",
                        look.label(ButtonLabel::SignOutAnyway),
                    )
                    .large(),
                    look,
                    cx,
                    |this, _, cx| {
                        if let Some(dialog) =
                            this.dialog.take_if(|d| d.stage == Stage::RestoreFailed)
                        {
                            this.sign_out(false, cx);
                            this.open_apps(dialog.apps, cx);
                        }
                    },
                )
            }))
            .children(
                (waiting.is_none() && !failed && dialog.review.can_confirm()).then(|| {
                    self.button(
                        Button::primary("dialog-confirm", look.label(confirm)).busy(closing),
                        look,
                        cx,
                        |this, window, cx| this.confirm_dialog(window, cx),
                    )
                }),
            )
            .children(waiting.map(|_| spinner(18., color(theme.muted))));
        let review = (dialog.stage == Stage::Asking && dialog.review != Review::None).then(|| {
            let lines = self
                .session
                .review_lines(&dialog.change, &dialog.review, dialog.refreshed);
            div()
                .id(("dialog-review", dialog.round))
                .debug_selector(|| "dialog-review".to_owned())
                .max_h(px(190.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(6.))
                .children(lines.into_iter().map(|(tone, text)| {
                    div()
                        .flex_none()
                        .text_size(px(13.))
                        .line_height(px(19.))
                        .text_color(color(look.tone(tone)))
                        .child(text)
                }))
        });
        let panel = card(theme)
            .debug_selector(|| "dialog".to_owned())
            .w(px(440.))
            .max_w_full()
            .p(px(24.))
            .gap(px(12.))
            .shadow_lg()
            .child(
                div()
                    .text_size(px(17.))
                    .line_height(px(25.))
                    .font_weight(WEIGHT_SEMIBOLD)
                    .child(title.clone()),
            )
            .children(
                self.session
                    .state
                    .notice
                    .as_ref()
                    .filter(|_| failed)
                    .map(|detail| {
                        div()
                            .id("dialog-restore-detail")
                            .max_h(px(64.))
                            .overflow_y_scroll()
                            .text_size(px(13.))
                            .line_height(px(21.))
                            .child(detail.clone())
                    }),
            )
            .children(lines.into_iter().map(|line| {
                div()
                    .text_size(px(13.))
                    .line_height(px(21.))
                    .text_color(color(theme.soft))
                    .child(line)
            }))
            .children(review)
            .children(chats)
            .child(actions.pt(px(8.)));
        Some(
            div()
                .id("dialog-scrim")
                .absolute()
                .inset_0()
                .occlude()
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .bg(gpui::black().opacity(0.5))
                .child(enter(panel, title, motion::PAGE_MS, motion::PAGE_RISE))
                .into_any_element(),
        )
    }

    fn dialog_lines(&self, dialog: &Dialog, copy: Copy) -> Vec<&'static str> {
        let mut lines = Vec::new();
        if dialog.change == Change::SignOut && !self.session.targets_set_up().is_empty()
            || dialog.change == Change::RestoreAll
        {
            lines.push(copy.ask_reopens());
        }
        if dialog.change == Change::SignOut {
            lines.push(copy.ask_sign_out_key(self.session.signed_in()));
        }
        if !dialog.apps.is_empty() && dialog.review.can_confirm() {
            lines.push(copy.ask_unsent());
        }
        if matches!(dialog.change, Change::Enable(_)) && dialog.apps == [DesktopApp::Claude] {
            lines.push(copy.ask_claude_chats());
        }
        lines
    }

    fn dialog_chats(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let theme = look.theme;
        self.tap("dialog-earlier-chats", cx)
            .surface(
                theme,
                6.,
                None,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.session.toggle_earlier_chats();
                    cx.notify();
                }),
            )
            .flex()
            .items_center()
            .gap(px(10.))
            .text_size(px(13.))
            .line_height(px(20.))
            .child(checkbox(
                self.session.earlier_chats_on(),
                "dialog-earlier-chats-check",
                theme,
            ))
            .child(look.copy.earlier_chats())
            .into_any_element()
    }

    pub(super) fn dialog_key(
        &mut self,
        event: &KeyDownEvent,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if event.keystroke.key == "escape" && self.dialog.is_some() {
            self.cancel_dialog(cx);
            cx.stop_propagation();
        }
    }
}
