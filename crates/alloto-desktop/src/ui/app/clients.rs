//! The client list. A write reports its result in the same rows.

use super::super::contract::{DesktopApp, ErrorCode};
use super::super::model::{AppRow, Change};
use super::widgets::*;
use super::*;

impl AllotoApp {
    pub(super) fn clients_page(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let session = &self.session;
        let mut page = page_column().child(self.clients_header(look, cx));

        if let Some((tone, text)) = session.clients_guidance() {
            let actions = self.guidance_actions(look, cx);
            page = page.child(notice_with(tone, text, "clients-guidance", look, actions));
        }
        if let Some(text) = session.key_continue_unsaved_notice() {
            page = page.child(notice_bar(
                Tone::Warn,
                text,
                "key-continue-unsaved-warning",
                look,
            ));
        }
        let request_issue = session
            .state
            .results
            .as_ref()
            .and_then(|r| r.issue.as_ref());
        if let Some(issue) = request_issue {
            let text = session.error_text(issue).combined();
            let actions = vec![self.contact_button("btn-contact-write", None, look, cx)];
            page = page.child(notice_with(Tone::Bad, text, "write-issue", look, actions));
        }
        if let Some(text) = &session.state.notice {
            page = page.child(notice_bar(Tone::Warn, text.clone(), "clients-notice", look));
        }
        if session.previous_login_active() && self.to_write.is_empty() && self.writing.is_none() {
            let review = self.button(
                Button::outline("btn-review-keys", look.label(ButtonLabel::View))
                    .icon_after(assets::ICON_EXTERNAL),
                look,
                cx,
                |this, _, cx| {
                    cx.open_url(&website_page(this.session.copy().language, "console/keys"));
                },
            );
            page = page.child(notice_with(
                Tone::Warn,
                look.copy.previous_login().to_owned(),
                "previous-login",
                look,
                vec![review],
            ));
        }
        if session.no_apps() {
            return page
                .child(self.downloads_card(look, cx))
                .children(self.other_clients_card(look, cx))
                .into_any_element();
        }

        let (everyday, tools) = session.app_rows();
        let manual = session.manual_clients();
        page.children(self.done_card(look, cx))
            .children(self.rows_card(everyday, look, cx))
            .children(
                (!tools.is_empty() || !manual.is_empty()).then(|| self.tools_card(tools, look, cx)),
            )
            .children(self.other_clients_card(look, cx))
            .children(
                session
                    .clients_notes()
                    .into_iter()
                    .enumerate()
                    .map(|(index, note)| {
                        div()
                            .debug_selector(move || format!("clients-note-{index}"))
                            .child(hint(note, look.theme))
                    }),
            )
            .into_any_element()
    }

    fn clients_header(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let copy = look.copy;
        let (title, text) = if self.session.no_apps() {
            (copy.empty_title(), copy.empty_text())
        } else {
            (copy.apps_title(), copy.apps_text())
        };
        div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(page_header(title).child(self.icon_button(
                "btn-refresh-clients",
                ButtonLabel::Rescan,
                self.turning_refresh_icon(look),
                look,
                cx,
                |this, _, cx| {
                    this.session.rescan();
                    this.follow_earlier_chats(cx);
                    this.refreshes += 1;
                    cx.notify();
                },
            )))
            .child(div().text_color(color(look.theme.muted)).child(text))
            .into_any_element()
    }

    /// What to do about the problem named above the list.
    fn guidance_actions(&self, look: Look, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let session = &self.session;
        if session.key_entry_is_validating() || session.connected() {
            return Vec::new();
        }
        if session.can_retry_connection() {
            let mut actions = vec![self.button(
                Button::outline("btn-retry-connection", look.label(ButtonLabel::Retry)),
                look,
                cx,
                |this, _, cx| this.retry_connection(cx),
            )];
            if matches!(&session.state.key_state, KeyState::Invalid(issue) if issue.code == ErrorCode::NoPlan)
            {
                actions.push(
                    self.button(
                        Button::outline("btn-choose-plan", look.label(ButtonLabel::ChoosePlan))
                            .icon_after(assets::ICON_EXTERNAL),
                        look,
                        cx,
                        |this, _, cx| this.open_plans(cx),
                    ),
                );
            }
            return actions;
        }
        if session.capabilities().configure {
            vec![self.button(
                Button::outline("btn-go-sign-in", look.label(ButtonLabel::SignIn)),
                look,
                cx,
                |this, _, cx| this.open_screen(Screen::Key, cx),
            )]
        } else {
            Vec::new()
        }
    }

    pub(super) fn contact_button(
        &self,
        id: impl Into<SharedString>,
        about: Option<String>,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.button(
            Button::quiet(id, look.label(ButtonLabel::Contact)),
            look,
            cx,
            move |this, _, cx| this.open_support(about.as_deref(), cx),
        )
    }

    /// The one that was turned on last, and how to see that it works.
    fn done_card(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Look { copy, theme } = look;
        let target = self.session.done()?.clone();
        let app = self.session.app_of(&target)?;
        let title = copy.done_title(app);
        let about = format!("no-reply: {}", target.client);
        let body = div()
            .flex_1()
            .min_w(px(0.))
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(div().font_weight(WEIGHT_SEMIBOLD).child(title.clone()))
            .child(
                div()
                    .text_size(px(13.))
                    .line_height(px(20.))
                    .text_color(color(theme.soft))
                    .child(copy.done_text(app)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .pt(px(8.))
                    .child(self.button(
                        Button::primary("btn-open-app", copy.open_app(app)),
                        look,
                        cx,
                        move |this, _, cx| this.open_app(app, cx),
                    ))
                    .child(self.button(
                        Button::quiet("btn-no-reply", look.label(ButtonLabel::NoReply)),
                        look,
                        cx,
                        move |this, _, cx| this.open_support(Some(&about), cx),
                    )),
            );
        Some(enter(
            card(theme)
                .debug_selector(|| "done-card".to_owned())
                .rounded(px(10.))
                .border_color(color(theme.success).opacity(0.4))
                .bg(color(theme.success_bg))
                .p(px(16.))
                .flex_row()
                .gap(px(12.))
                .child(icon(assets::ICON_CHECK_CIRCLE, 20., color(theme.success)))
                .child(body),
            title,
            motion::PAGE_MS,
            motion::PAGE_RISE,
        ))
    }

    /// Where to get a program first.
    fn downloads_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let places = [
            (
                DesktopApp::Claude,
                "claude-desktop",
                "https://claude.ai/download",
            ),
            (DesktopApp::ChatGpt, "codex", "https://chatgpt.com/download"),
        ];
        let mut list = card(theme)
            .rounded(px(10.))
            .debug_selector(|| "downloads-card".to_owned());
        for (index, (app, client, address)) in places.into_iter().enumerate() {
            list = list.child(
                row(theme, index == 0, 68.)
                    .child(logo(ClientId::from_static(client), false, theme))
                    .child(row_text(app.name(), Some(copy.empty_app(app)), theme))
                    .child(
                        self.button(
                            Button::outline(
                                format!("btn-get-{client}"),
                                look.label(ButtonLabel::GetApp),
                            )
                            .icon_after(assets::ICON_EXTERNAL),
                            look,
                            cx,
                            move |_, _, cx| cx.open_url(address),
                        ),
                    ),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(list)
            .child(hint(copy.empty_note(), theme))
            .into_any_element()
    }

    /// The refresh arrow turns once for every scan, which is the only sign of
    /// one that finds nothing new.
    fn turning_refresh_icon(&self, look: Look) -> AnyElement {
        let arrow = icon(assets::ICON_REFRESH, 16., color(look.theme.muted));
        if self.refreshes == 0 {
            return arrow.into_any_element();
        }
        arrow
            .with_animation(
                ElementId::Name(format!("refresh-{}", self.refreshes).into()),
                Animation::new(Duration::from_millis(motion::TURN_MS))
                    .with_easing(motion::ease_out),
                |arrow, delta| {
                    arrow.with_transformation(Transformation::rotate(gpui::percentage(
                        delta.min(1.0),
                    )))
                },
            )
            .into_any_element()
    }

    /// Clients this build writes, one row for each place they are installed.
    fn rows_card(
        &self,
        rows: Vec<AppRow>,
        look: Look,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        (!rows.is_empty()).then(|| {
            card(look.theme)
                .rounded(px(10.))
                .children(self.writable_rows(rows, true, look, cx))
                .into_any_element()
        })
    }

    fn writable_rows(
        &self,
        rows: Vec<AppRow>,
        first: bool,
        look: Look,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        rows.into_iter()
            .enumerate()
            .flat_map(|(index, (status, target))| {
                let codex = target.client.as_str() == "codex" && target.scope.is_native();
                let index = index + usize::from(!first);
                let row = self.writable_row(index, &status, target, look, cx);
                let option = codex.then(|| self.earlier_chats_option(look, cx)).flatten();
                [Some(row), option].into_iter().flatten()
            })
            .collect()
    }

    /// What people who write code use, folded away until they want it.
    fn tools_card(&self, rows: Vec<AppRow>, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let open = self.session.tools_open();
        let content = open.then(|| {
            div()
                .flex()
                .flex_col()
                .children(self.writable_rows(rows, false, look, cx))
                .children(self.manual_rows(look, cx))
                .into_any_element()
        });
        card(look.theme)
            .rounded(px(10.))
            .debug_selector(|| "tools-card".to_owned())
            .child(self.disclosure(
                "btn-tools",
                look.copy.tools_summary(self.session.tools_count()),
                open,
                look,
                cx,
                |this| this.session.toggle_tools(),
            ))
            .children(content)
            .into_any_element()
    }

    /// The line that shows and hides the rest of a card.
    pub(super) fn disclosure(
        &self,
        id: &'static str,
        summary: impl Into<SharedString>,
        open: bool,
        look: Look,
        cx: &mut Context<Self>,
        toggle: impl Fn(&mut Self) + 'static,
    ) -> AnyElement {
        let theme = look.theme;
        // The card does not cut what is inside to its round corners, so the
        // fill under the pointer stays clear of them.
        div()
            .p(px(4.))
            .child(
                self.tap(id, cx)
                    .surface(
                        theme,
                        6.,
                        Some(theme.active_bg),
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            toggle(this);
                            cx.notify();
                        }),
                    )
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .w_full()
                    .h(px(36.))
                    .px(px(14.))
                    .text_size(px(13.))
                    .text_color(color(theme.muted))
                    .child(
                        icon(assets::ICON_CHEVRON_DOWN, 14., color(theme.muted)).with_spring(
                            SharedString::from(format!("{id}-chevron")),
                            spring(open),
                            |chevron, on| {
                                // The icon points down; closed, it points right.
                                chevron.with_transformation(Transformation::rotate(gpui::radians(
                                    (on.0 - 1.0) * std::f32::consts::FRAC_PI_2,
                                )))
                            },
                        ),
                    )
                    .child(div().relative().child(summary.into())),
            )
            .into_any_element()
    }

    fn writable_row(
        &self,
        index: usize,
        status: &ClientStatus,
        target: Target,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let session = &self.session;
        let key = target_key(&target);
        let row_id = format!("client-row-{key}");
        let supported = session.is_offered(&target);
        let detail = session
            .row_detail(status, &target)
            .or_else(|| (!supported).then(|| (Tone::Quiet, copy.unsupported_heading().to_owned())));

        // Controls that leave no room for the text move to their own line.
        let text_id = format!("client-text-{key}");

        row(theme, index == 0, 68.)
            .flex_wrap()
            .debug_selector(move || row_id)
            .child(logo(target.client, session.is_codex_alone(&target), theme))
            .child(
                div()
                    .debug_selector(move || text_id)
                    .flex_1()
                    .min_w(px(240.))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .min_w(px(0.))
                            .child(
                                div()
                                    .truncate()
                                    .font_weight(WEIGHT_MEDIUM)
                                    .child(session.target_label(&target)),
                            )
                            .when(session.is_recommended(&target), |this| {
                                this.child(chip(
                                    copy.recommended(),
                                    Some(Tone::Warn),
                                    format!("{key}-recommended"),
                                    None,
                                    0,
                                    look,
                                ))
                            }),
                    )
                    .children(detail.map(|(tone, text)| {
                        enter(
                            div()
                                .text_size(px(12.))
                                .line_height(px(18.))
                                .text_color(color(look.tone(tone)))
                                .child(text.clone()),
                            text,
                            motion::SWAP_MS,
                            0.,
                        )
                    })),
            )
            .when(supported, |this| {
                let chip = self.row_state_chip(index, &target, &key, look);
                let actions = self.row_actions(&target, &key, look, cx);
                this.child(
                    div()
                        .ml_auto()
                        .max_w_full()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_end()
                        .gap(px(12.))
                        .children(chip)
                        .children(actions),
                )
            })
            .into_any_element()
    }

    /// The choice to take earlier Codex chats along, under the name it is about.
    fn earlier_chats_option(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Look { copy, theme } = look;
        let (count, tone, text) = self.session.earlier_chats_option()?;
        let label = div()
            .flex()
            .flex_wrap()
            .gap_x(px(5.))
            .text_size(px(13.))
            .line_height(px(18.))
            .text_color(color(theme.soft))
            .child(copy.earlier_chats())
            .child(
                div()
                    .text_color(color(theme.muted))
                    .child(format!("· {}", copy.earlier_chats_count(count))),
            );
        let words = div()
            .flex_1()
            .min_w(px(0.))
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(label)
            .child(enter(
                div()
                    .text_size(px(12.))
                    .line_height(px(18.))
                    .text_color(color(look.tone(tone)))
                    .child(text.clone()),
                text,
                motion::SWAP_MS,
                0.,
            ));
        let option = self
            .tap("earlier-chats", cx)
            .surface(
                theme,
                6.,
                None,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    if this.writing.is_none() {
                        this.session.toggle_earlier_chats();
                        this.follow_earlier_chats(cx);
                        cx.notify();
                    }
                }),
            )
            .flex()
            .gap(px(10.))
            .child(checkbox(
                self.session.earlier_chats_on(),
                "earlier-chats-check",
                theme,
            ))
            .child(words);
        // The box starts where the client's name does.
        Some(
            div()
                .pl(px(64.))
                .pr(px(18.))
                .pb(px(16.))
                .child(option)
                .into_any_element(),
        )
    }

    /// Chats that Codex has open change once it closes them. Look every few
    /// seconds while there are any.
    pub(super) fn follow_earlier_chats(&mut self, cx: &mut Context<Self>) {
        if self.following_chats || !self.session.earlier_chats_waiting() {
            return;
        }
        self.following_chats = true;
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(CHATS_INTERVAL).await;
                let more = this.update(cx, |this, cx| {
                    if this.writing.is_none() && this.session.sync_earlier_chats() {
                        cx.notify();
                    }
                    this.following_chats = this.session.earlier_chats_waiting();
                    this.following_chats
                });
                if !more.unwrap_or(false) {
                    return;
                }
            }
        })
        .detach();
    }

    fn row_state_chip(
        &self,
        index: usize,
        target: &Target,
        key: &str,
        look: Look,
    ) -> Option<AnyElement> {
        let copy = look.copy;
        let wait = (index as u64).min(6) * motion::ROW_STAGGER_MS;
        if self.writing.as_ref() == Some(target) {
            return Some(chip(
                copy.writing(),
                None,
                format!("{key}-writing"),
                Some(spinner(14., color(look.theme.muted))),
                0,
                look,
            ));
        }
        let state = self.session.row_state(target);
        let tone = match state {
            RowState::NotWritten => Tone::Quiet,
            RowState::Written | RowState::NeedsRestart => Tone::Good,
            RowState::NeedsConfirmation => Tone::Warn,
            RowState::Failed => Tone::Bad,
        };
        self.session.row_state_label(target).map(|label| {
            chip(
                label,
                Some(tone),
                format!("{key}-{state:?}"),
                None,
                wait,
                look,
            )
        })
    }

    /// Write this client, take the write back, or both.
    fn row_actions(
        &self,
        target: &Target,
        key: &str,
        look: Look,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        if self.writing.as_ref() == Some(target) {
            return Vec::new();
        }
        let idle = self.writing.is_none();
        let write = self.session.write_label(target).map(|label| {
            let id = format!("btn-write-{key}");
            let button = if label == ButtonLabel::Replace {
                Button::primary(id, look.label(label))
            } else {
                Button::outline(id, look.label(label))
            };
            let target = target.clone();
            self.button(
                button.enabled(idle && self.session.can_write(&target)),
                look,
                cx,
                move |this, window, cx| this.request(Change::Enable(target.clone()), window, cx),
            )
        });
        let copy_key = self.session.can_copy_key(target).then(|| {
            let id = format!("btn-copy-key-{key}");
            let copied = self.copied_key.as_ref() == Some(target);
            let (label, mark) = if copied {
                (ButtonLabel::Copied, assets::ICON_CHECK)
            } else {
                (ButtonLabel::CopyKey, assets::ICON_COPY)
            };
            let target = target.clone();
            self.button(
                Button::outline(id, look.label(label))
                    .icon(mark)
                    .enabled(idle),
                look,
                cx,
                move |this, _, cx| this.copy_key(target.clone(), cx),
            )
        });
        let inspect = matches!(target.client.as_str(), "claude-code" | "codex").then(|| {
            let target = target.clone();
            self.button(
                Button::quiet(
                    format!("btn-inspect-{key}"),
                    look.label(ButtonLabel::Inspect),
                )
                .enabled(idle),
                look,
                cx,
                move |this, window, cx| this.request(Change::Inspect(target.clone()), window, cx),
            )
        });
        let undo = self.session.can_review_restore(target).then(|| {
            let target = target.clone();
            self.button(
                Button::quiet(format!("btn-undo-{key}"), look.label(ButtonLabel::Undo))
                    .enabled(idle),
                look,
                cx,
                move |this, window, cx| this.request(Change::Restore(target.clone()), window, cx),
            )
        });
        let reopen = self.session.can_reopen(target).then(|| {
            let target = target.clone();
            self.button(
                Button::outline(format!("btn-reopen-{key}"), look.label(ButtonLabel::Reopen))
                    .enabled(idle),
                look,
                cx,
                move |this, window, cx| this.request(Change::Reopen(target.clone()), window, cx),
            )
        });
        let contact = (self.session.row_state(target) == RowState::Failed)
            .then(|| self.contact_button(format!("btn-contact-{key}"), None, look, cx));
        write
            .into_iter()
            .chain(copy_key)
            .chain(reopen)
            .chain(inspect)
            .chain(undo)
            .chain(contact)
            .collect()
    }

    /// Copy the verified key for a row that waits for it in another app. Only
    /// this explicit click writes the clipboard; the row stays waiting
    /// afterwards.
    fn copy_key(&mut self, target: Target, cx: &mut Context<Self>) {
        let copied = self.session.copy_key(&target, |value| {
            cx.write_to_clipboard(ClipboardItem::new_string(value.to_owned()));
        });
        if !copied {
            cx.notify();
            return;
        }
        self.copied_key = Some(target);
        self.key_copies += 1;
        let copy = self.key_copies;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(motion::COPIED_MS))
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.key_copies == copy {
                    this.copied_key = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Clients the user fills in by hand.
    fn manual_rows(&self, look: Look, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let Look { copy, theme } = look;
        let clients: Vec<ClientId> = self
            .session
            .manual_clients()
            .into_iter()
            .map(|status| status.client)
            .collect();
        clients
            .into_iter()
            .map(|client| {
                let name = client.as_str();
                row(theme, false, 60.)
                    .debug_selector(move || format!("client-row-{name}"))
                    .child(logo(client, false, theme))
                    .child(row_text(
                        copy.client_name(client),
                        Some(copy.by_hand()),
                        theme,
                    ))
                    .child(self.button(
                        Button::outline(
                            format!("btn-view-steps-{name}"),
                            look.label(ButtonLabel::ShowSteps),
                        ),
                        look,
                        cx,
                        move |this, _, cx| {
                            this.session.open_steps(client);
                            cx.notify();
                        },
                    ))
                    .into_any_element()
            })
            .collect()
    }

    /// The clients that are not offered here.
    fn other_clients_card(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        (self.session.others_count() > 0).then(|| {
            card(look.theme)
                .rounded(px(10.))
                .debug_selector(|| "other-clients-card".to_owned())
                .child(self.other_clients(look, cx))
                .into_any_element()
        })
    }

    fn other_clients(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let session = &self.session;
        let open = session.state.show_others;
        let summary = copy.others_summary(
            session.unsupported_clients().len(),
            session.uninstalled_count(),
        );
        let names = session
            .unsupported_clients()
            .into_iter()
            .chain(session.uninstalled_clients())
            .map(|status| {
                let id = status.client.as_str();
                div()
                    .debug_selector(move || format!("other-client-{id}"))
                    .child(chip(
                        copy.client_name(status.client),
                        Some(Tone::Quiet),
                        format!("other-{id}"),
                        client_mark(status.client, 13., theme).map(|mark| mark.into_any_element()),
                        0,
                        look,
                    ))
            });
        let content = div()
            .debug_selector(|| "other-clients-names".to_owned())
            .flex_none()
            .w_full()
            .flex()
            .flex_wrap()
            .gap(px(8.))
            .pl(px(40.))
            .pr(px(18.))
            .pt(px(8.))
            .pb(px(16.))
            .children(names)
            .child(measure(self.others_height.clone()));
        let natural = self.others_height.clone();

        div()
            .child(
                self.disclosure("btn-other-clients", summary, open, look, cx, |this| {
                    this.session.toggle_others();
                }),
            )
            .child(div().flex().flex_col().overflow_hidden().with_spring(
                "others-list",
                spring(open),
                move |list, on| {
                    let on = on.0.clamp(0.0, 1.0);
                    if on <= 0.0 {
                        return list;
                    }
                    // At rest the list takes its own height, so a wider
                    // window can still rewrap it.
                    list.when(on < 1.0, |list| list.h(natural.get() * on))
                        .opacity(on)
                        .child(content)
                },
            ))
            .into_any_element()
    }

    /// Show the row as being written, let that frame reach the screen, and then
    /// run the synchronous write.
    pub(super) fn start_write(
        &mut self,
        target: Target,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.writing.is_some() {
            return;
        }
        self.writing = Some(target);
        cx.notify();
        cx.on_next_frame(window, |_, window, cx| {
            cx.on_next_frame(window, |this, window, cx| {
                if let Some(target) = this.writing.take() {
                    let _ = this.session.write_target(&target);
                    this.session.settle_apps();
                    this.session.note_done(&target);
                    this.retire_previous_logins(cx);
                }
                this.write_next_menu(window, cx);
                this.follow_earlier_chats(cx);
                cx.notify();
            });
            cx.notify();
        });
    }
}

/// The name of a target inside element ids.
pub(super) fn target_key(target: &Target) -> String {
    match &target.scope {
        Scope::Native => target.client.as_str().to_owned(),
        Scope::Wsl { distro } => format!("{}-{}", target.client.as_str(), sanitize(distro)),
    }
}

/// An invisible child that records how tall its parent is.
fn measure(height: Rc<Cell<Pixels>>) -> AnyElement {
    canvas(
        move |bounds, _, _| height.set(bounds.size.height),
        |_, _, _, _| {},
    )
    .absolute()
    .size_full()
    .into_any_element()
}
