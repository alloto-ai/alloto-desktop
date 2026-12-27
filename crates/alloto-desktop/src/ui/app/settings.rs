//! The account, language, updates, and what someone who looks after files needs.

use super::super::model::Change;
use super::widgets::*;
use super::*;

impl AllotoApp {
    pub(super) fn settings_page(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let copy = look.copy;
        let session = &self.session;
        page_column()
            .child(page_header(copy.screen_title(Screen::Settings)))
            .children(
                session
                    .settings_preferences_warning()
                    .map(|text| notice_bar(Tone::Warn, text, "settings-preferences-warning", look)),
            )
            .children(
                session
                    .settings_notice()
                    .map(|text| notice_bar(Tone::Warn, text.to_owned(), "settings-notice", look)),
            )
            .children(session.settings_restore().map(|feedback| {
                let tone = if feedback.restored {
                    Tone::Good
                } else {
                    Tone::Warn
                };
                notice_bar(tone, feedback.message.clone(), "settings-restore", look)
            }))
            .children(session.state.status.issue.as_ref().map(|issue| {
                notice_bar(
                    Tone::Warn,
                    copy.error(issue).combined(),
                    "settings-backup-issue",
                    look,
                )
            }))
            .child(self.account_card(look, cx))
            .child(self.general_card(look, cx))
            .child(self.help_card(look, cx))
            .child(self.more_card(look, cx))
            .when(self.more_settings, |this| {
                this.children(self.files_card(look))
                    .child(self.backups_card(look, cx))
            })
            .into_any_element()
    }

    fn account_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let session = &self.session;
        let leaves = session.connected() || session.key_entry_has_active();
        let button = if leaves {
            self.button(
                Button::outline("btn-sign-out", look.label(ButtonLabel::SignOut))
                    .enabled(!session.key_entry_is_pending() && self.writing.is_none()),
                look,
                cx,
                |this, window, cx| this.request(Change::SignOut, window, cx),
            )
        } else {
            self.button(
                Button::outline("btn-go-sign-in", look.label(ButtonLabel::SignIn)),
                look,
                cx,
                |this, _, cx| this.open_screen(Screen::Key, cx),
            )
        };
        card(theme)
            .rounded(px(10.))
            .child(
                row(theme, true, 60.)
                    .debug_selector(|| "settings-account-row".to_owned())
                    .child(row_text(
                        copy.settings_account(),
                        Some(session.account_line()),
                        theme,
                    ))
                    .when(
                        session.signed_in() && session.account_email().is_some(),
                        |this| {
                            this.child(chip(
                                copy.settings_signed_in(),
                                Some(Tone::Good),
                                "settings-signed-in",
                                None,
                                0,
                                look,
                            ))
                        },
                    )
                    .child(button),
            )
            .into_any_element()
    }

    fn help_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        card(theme)
            .rounded(px(10.))
            .child(
                row(theme, true, 60.)
                    .child(row_text(
                        look.label(ButtonLabel::Contact),
                        Some(copy.settings_contact_note()),
                        theme,
                    ))
                    .child(
                        self.button(
                            Button::outline("btn-contact", look.label(ButtonLabel::CreateKey))
                                .icon_after(assets::ICON_EXTERNAL),
                            look,
                            cx,
                            |this, _, cx| this.open_support(None, cx),
                        ),
                    ),
            )
            .when(!self.session.targets_set_up().is_empty(), |this| {
                this.child(
                    row(theme, false, 60.)
                        .child(row_text(
                            copy.settings_restore_all(),
                            Some(copy.settings_restore_all_note()),
                            theme,
                        ))
                        .child(
                            self.button(
                                Button::outline("btn-undo-all", look.label(ButtonLabel::UndoAll))
                                    .enabled(self.writing.is_none()),
                                look,
                                cx,
                                |this, window, cx| this.request(Change::RestoreAll, window, cx),
                            ),
                        ),
                )
            })
            .children(self.session.state.notice.clone().map(|text| {
                hint(text, theme)
                    .debug_selector(|| "settings-restore-all-notice".to_owned())
                    .px(px(18.))
                    .pb(px(12.))
            }))
            .into_any_element()
    }

    /// The key, the models it reaches, backups and files, folded away.
    fn more_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let open = self.more_settings;
        card(theme)
            .rounded(px(10.))
            .child(self.disclosure(
                "btn-more-settings",
                copy.settings_more(),
                open,
                look,
                cx,
                |this| this.more_settings = !this.more_settings,
            ))
            .when(open && self.session.connected(), |this| {
                this.child(
                    row(theme, false, 60.)
                        .child(row_text(copy.settings_key_and_models(), None, theme))
                        .child(self.button(
                            Button::outline("btn-open-key", look.label(ButtonLabel::View)),
                            look,
                            cx,
                            |this, _, cx| this.open_screen(Screen::Key, cx),
                        )),
                )
            })
            .into_any_element()
    }

    /// Which file holds the settings of each program.
    fn files_card(&self, look: Look) -> Option<AnyElement> {
        let Look { copy, theme } = look;
        let files = self.session.config_files();
        (!files.is_empty()).then(|| {
            card(theme)
                .rounded(px(10.))
                .debug_selector(|| "settings-files".to_owned())
                .child(card_header(copy.settings_files(), files.len(), look))
                .children(files.into_iter().enumerate().map(|(index, (name, path))| {
                    row(theme, index == 0, 52.)
                        .child(div().flex_1().min_w(px(0.)).truncate().child(name))
                        .child(hint(path, theme).font(mono()).min_w(px(0.)).truncate())
                }))
                .into_any_element()
        })
    }

    fn general_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let language = self.language_picker(look, false, cx);
        let updates = self.session.update_supported() || self.session.update_restart_requested();
        card(theme)
            .rounded(px(10.))
            .child(
                row(theme, true, 60.)
                    .child(row_text(copy.settings_language_heading(), None, theme))
                    .child(language),
            )
            .child(
                row(theme, false, 60.)
                    .debug_selector(|| "settings-about-row".to_owned())
                    .child(row_text(copy.settings_version_heading(), None, theme))
                    .child(
                        div()
                            .font(mono())
                            .text_size(px(13.))
                            .text_color(color(theme.muted))
                            .child(copy.about_version()),
                    )
                    .child(
                        self.button(
                            Button::outline("btn-downloads", look.label(ButtonLabel::Downloads))
                                .icon_after(assets::ICON_EXTERNAL),
                            look,
                            cx,
                            |this, _, cx| {
                                cx.open_url(&website_page(this.session.copy().language, "desktop"));
                            },
                        ),
                    ),
            )
            .when(updates, |this| this.child(self.update_row(look, cx)))
            .when(self.session.auto_update_toggle_available(), |this| {
                this.child(
                    row(theme, false, 60.)
                        .child(row_text(
                            copy.settings_auto_update(),
                            Some(copy.settings_auto_update_note()),
                            theme,
                        ))
                        .child(switch_face(
                            self.tap("toggle-auto-update", cx).surface(
                                theme,
                                10.,
                                None,
                                cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.session.toggle_auto_update();
                                    this.update_automatically(cx);
                                    cx.notify();
                                }),
                            ),
                            "toggle-auto-update",
                            self.session.auto_update_on(),
                            theme,
                        )),
                )
            })
            .into_any_element()
    }

    /// Only a build with an update backend has this row.
    fn update_row(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let theme = look.theme;
        let session = &self.session;
        let state = &session.state.settings.update;
        let busy = session.update_pending() || *state == UpdateState::Restarting;
        // After an accepted restart nothing else may start in this run.
        let locked = busy || session.update_restart_requested();
        let mut actions = Vec::new();
        match state {
            UpdateState::Available(_) if !locked => {
                actions.push(self.button(
                    Button::outline(
                        "btn-download-update-later",
                        look.label(ButtonLabel::UpdateLater),
                    ),
                    look,
                    cx,
                    |this, _, cx| {
                        this.session.leave_update_for_later();
                        cx.notify();
                    },
                ));
                actions.push(self.button(
                    Button::outline(
                        "btn-download-update",
                        look.label(ButtonLabel::DownloadUpdate),
                    ),
                    look,
                    cx,
                    |this, _, cx| this.start_update_download(cx),
                ));
            }
            UpdateState::Staged(_) if !locked => {
                actions.push(self.button(
                    Button::outline(
                        "btn-restart-update",
                        look.label(ButtonLabel::RestartToUpdate),
                    ),
                    look,
                    cx,
                    |this, _, cx| this.start_update_restart(cx),
                ));
            }
            UpdateState::Failed(_) if !locked => {
                actions.push(self.button(
                    Button::outline("btn-retry-update", look.label(ButtonLabel::Retry)),
                    look,
                    cx,
                    |this, _, cx| this.start_update_retry(cx),
                ));
            }
            _ => {}
        }
        if busy {
            actions.push(spinner(16., color(theme.muted)));
        } else if !locked && !matches!(state, UpdateState::Staged(_)) {
            actions.push(self.button(
                Button::outline(
                    "btn-check-updates",
                    look.label(ButtonLabel::CheckForUpdates),
                ),
                look,
                cx,
                |this, _, cx| this.start_update_check(cx),
            ));
        }
        row(theme, false, 60.)
            .debug_selector(|| "settings-update-row".to_owned())
            .gap(px(8.))
            .child(row_text(
                look.copy.settings_update_heading(),
                Some(&session.update_text()),
                theme,
            ))
            .children(actions)
            .into_any_element()
    }

    fn backups_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let backups = &self.session.state.status.backups;
        let mut list = card(theme).rounded(px(10.)).child(card_header(
            copy.backups_heading(),
            backups.len(),
            look,
        ));
        if backups.is_empty() {
            return list
                .child(hint(copy.backup_empty(), theme).px(px(18.)).py(px(16.)))
                .into_any_element();
        }
        for (index, backup) in backups.iter().enumerate() {
            let id = format!("btn-restore-{}", sanitize(&backup.reference.mutation_id));
            let backup = backup.clone();
            list = list.child(
                row(theme, index == 0, 60.)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .truncate()
                                    .font_weight(WEIGHT_MEDIUM)
                                    .child(self.session.target_label(&backup.reference.target)),
                            )
                            .child(hint(backup.path.clone(), theme).font(mono()).truncate()),
                    )
                    .child(
                        hint(copy.backup_date(&backup.created_at), theme)
                            .font(mono())
                            .flex_none(),
                    )
                    .child(self.button(
                        Button::outline(id, look.label(ButtonLabel::Restore)),
                        look,
                        cx,
                        move |this, _, cx| {
                            this.session.restore_backup(backup.clone());
                            this.follow_earlier_chats(cx);
                            cx.notify();
                        },
                    )),
            );
        }
        list.into_any_element()
    }
}
