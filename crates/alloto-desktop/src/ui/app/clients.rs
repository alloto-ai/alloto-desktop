//! The client list. A write reports its result in the same rows.

use super::widgets::*;
use super::*;

impl AllotoApp {
    pub(super) fn clients_page(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let session = &self.session;
        let mut page = page_column().child(self.clients_header(look, cx));

        if let Some((tone, text)) = session.clients_guidance() {
            page = page.child(notice_bar(tone, text, "clients-guidance", look));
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
            page = page.child(notice_bar(Tone::Bad, text, "write-issue", look));
        }
        if let Some(text) = &session.state.notice {
            page = page.child(notice_bar(Tone::Warn, text.clone(), "clients-notice", look));
        }

        page.children(self.writable_card(look, cx))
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
        let session = &self.session;
        let undo_all = session.can_undo_all().then(|| {
            self.button(
                Button::outline("btn-undo-all", look.label(ButtonLabel::UndoAll))
                    .icon(assets::ICON_UNDO)
                    .large()
                    .enabled(self.writing.is_none()),
                look,
                cx,
                |this, _, cx| {
                    this.session.undo_all();
                    this.follow_earlier_chats(cx);
                    cx.notify();
                },
            )
        });
        page_header(look.copy.screen_title(Screen::Clients))
            .child(self.icon_button(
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
            ))
            .child(div().flex_1())
            .children(undo_all)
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
    fn writable_card(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        let rows: Vec<(ClientStatus, Target)> = self
            .session
            .writable_clients()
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
            .collect();
        if rows.is_empty() {
            return None;
        }
        Some(
            card(look.theme)
                .rounded(px(10.))
                .children(
                    rows.into_iter()
                        .enumerate()
                        .flat_map(|(index, (status, target))| {
                            let codex =
                                target.client.as_str() == "codex" && target.scope.is_native();
                            let row = self.writable_row(index, &status, target, look, cx);
                            let option = codex.then(|| self.earlier_chats_option(look, cx));
                            [Some(row), option.flatten()].into_iter().flatten()
                        }),
                )
                .into_any_element(),
        )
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

        // A row that waits for a key has the most to say and the most buttons.
        // The buttons take a line of their own when both do not fit.
        let waiting = session.key_pending(&target);
        let text_id = format!("client-text-{key}");

        row(theme, index == 0, 68.)
            .when(waiting, |this| this.flex_wrap())
            .debug_selector(move || row_id)
            .child(logo(target.client, session.is_codex_alone(&target), theme))
            .child(
                div()
                    .debug_selector(move || text_id)
                    .flex_1()
                    .min_w(px(if waiting { 280. } else { 0. }))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .child(
                        div()
                            .truncate()
                            .font_weight(WEIGHT_MEDIUM)
                            .child(session.target_label(&target)),
                    )
                    .children(detail.map(|(tone, text)| {
                        let quiet = tone == Tone::Quiet;
                        enter(
                            div()
                                .text_size(px(12.))
                                .line_height(px(18.))
                                .text_color(color(look.tone(tone)))
                                .when(quiet && target.scope.is_native(), |this| {
                                    this.font(mono()).truncate()
                                })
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
                if waiting {
                    this.child(
                        div()
                            .ml_auto()
                            .flex()
                            .items_center()
                            .gap(px(14.))
                            .children(chip)
                            .children(actions),
                    )
                } else {
                    this.children(chip).children(actions)
                }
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
        copy.row_state_for(target.client, state).map(|label| {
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
            let button = if matches!(label, ButtonLabel::Replace | ButtonLabel::Add) {
                Button::primary(id, look.label(label))
            } else {
                Button::outline(id, look.label(label))
            };
            let target = target.clone();
            self.button(
                button.enabled(idle && self.session.can_write(&target)),
                look,
                cx,
                move |this, window, cx| this.start_write(target.clone(), window, cx),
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
        let undo = self.session.can_undo(target).then(|| {
            let target = target.clone();
            self.button(
                Button::outline(format!("btn-undo-{key}"), look.label(ButtonLabel::Undo))
                    .enabled(idle),
                look,
                cx,
                move |this, _, cx| {
                    this.session.undo_target(target.clone());
                    this.follow_earlier_chats(cx);
                    cx.notify();
                },
            )
        });
        write.into_iter().chain(copy_key).chain(undo).collect()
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

    /// Clients the user fills in by hand, then the ones that are not offered.
    fn other_clients_card(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Look { copy, theme } = look;
        let manual: Vec<ClientId> = self
            .session
            .manual_clients()
            .into_iter()
            .map(|status| status.client)
            .collect();
        let others = self.session.others_count();
        if manual.is_empty() && others == 0 {
            return None;
        }
        let mut list = card(theme)
            .rounded(px(10.))
            .debug_selector(|| "other-clients-card".to_owned());
        for (index, client) in manual.iter().copied().enumerate() {
            let name = client.as_str();
            list = list.child(
                row(theme, index == 0, 60.)
                    .debug_selector(move || format!("client-row-{name}"))
                    .child(logo(client, false, theme))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .font_weight(WEIGHT_MEDIUM)
                            .child(copy.client_name(client)),
                    )
                    .child(hint(copy.by_hand(), theme).flex_none())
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
                    )),
            );
        }
        if others > 0 {
            list = list.child(self.other_clients(manual.is_empty(), look, cx));
        }
        Some(list.into_any_element())
    }

    fn other_clients(&self, first: bool, look: Look, cx: &mut Context<Self>) -> AnyElement {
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
            .when(!first, |this| {
                this.border_t_1().border_color(color(theme.line))
            })
            // The card does not cut what is inside to its round corners, so
            // the fill under the pointer stays clear of them.
            .child(
                div().p(px(4.)).child(
                    self.tap("btn-other-clients", cx)
                        .surface(
                            theme,
                            6.,
                            Some(theme.active_bg),
                            cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.session.toggle_others();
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
                                "others-chevron",
                                spring(open),
                                |chevron, on| {
                                    // The icon points down; closed, it points right.
                                    chevron.with_transformation(Transformation::rotate(
                                        gpui::radians((on.0 - 1.0) * std::f32::consts::FRAC_PI_2),
                                    ))
                                },
                            ),
                        )
                        .child(div().relative().child(summary)),
                ),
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
        if self.session.opens_link(&target) {
            if let Some(link) = self.session.open_import(&target) {
                cx.open_url(link);
            }
            cx.notify();
            return;
        }
        self.writing = Some(target);
        cx.notify();
        cx.on_next_frame(window, |_, window, cx| {
            cx.on_next_frame(window, |this, window, cx| {
                if let Some(target) = this.writing.take() {
                    let _ = this.session.write_target(&target);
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
