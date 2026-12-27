//! Which models the clients list in their menus.

use super::clients::target_key;
use super::widgets::*;
use super::*;
use crate::ui::model::{MenuRow, ModelGroup, ModelRow};

/// Below this the client menus stand under the list instead of beside it, which
/// leaves room for two columns of long model names.
const TWO_COLUMNS: f32 = 1040.0;
const MENUS_WIDTH: f32 = 284.0;
const FIND: &str = "models-find";
/// More than any model name has.
const FIND_MAX: usize = 64;

impl AllotoApp {
    pub(super) fn models_page(
        &self,
        look: Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let session = &self.session;
        if !session.models_available() {
            return page_column()
                .child(page_header(copy.screen_title(Screen::Models)))
                .child(notice_bar(
                    Tone::Warn,
                    copy.models_need_key(),
                    "models-guidance",
                    look,
                ))
                .into_any_element();
        }
        let wide = window.viewport_size().width >= px(TWO_COLUMNS);
        page_column()
            .child(self.models_header(look, cx))
            .children(self.model_notices(look, cx))
            .child(self.menu_mode(look, window, cx))
            .child(
                div()
                    .flex()
                    .gap(px(18.))
                    .map(|this| {
                        if wide {
                            this.items_start()
                        } else {
                            this.flex_col()
                        }
                    })
                    .child(
                        self.model_list(look, window, cx)
                            .when(wide, |this| this.flex_1().min_w(px(0.))),
                    )
                    .child(
                        self.menu_list(look, cx)
                            .when(wide, |this| this.flex_none().w(px(MENUS_WIDTH))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .children(copy.models_notes().map(|note| hint(note, theme))),
            )
            .into_any_element()
    }

    fn models_header(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let session = &self.session;
        let refresh = session
            .capabilities()
            .sync_models
            .then(|| self.models_refresh("btn-refresh-models", look, cx));
        let idle = self.writing.is_none();
        let changed = session.models_changed().then(|| {
            [
                self.button(
                    Button::outline("btn-discard-models", look.label(ButtonLabel::Discard)).large(),
                    look,
                    cx,
                    |this, _, cx| {
                        this.session.discard_models();
                        cx.notify();
                    },
                ),
                self.button(
                    Button::primary("btn-save-models", look.label(ButtonLabel::Save))
                        .enabled(idle && session.can_save_models()),
                    look,
                    cx,
                    Self::save_models,
                ),
            ]
        });
        page_header(look.copy.screen_title(Screen::Models))
            .children(refresh)
            .child(div().flex_1())
            .children(changed.into_iter().flatten())
            .into_any_element()
    }

    /// Reads the model list again; it turns for as long as that takes.
    pub(super) fn models_refresh(
        &self,
        id: &'static str,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ink = color(look.theme.muted);
        let mark = if self.session.key_entry_is_syncing() {
            spinner(16., ink)
        } else {
            icon(assets::ICON_REFRESH, 16., ink).into_any_element()
        };
        self.icon_button(
            id,
            ButtonLabel::RefreshModels,
            mark,
            look,
            cx,
            |this, _, cx| {
                this.start_sync(cx);
                cx.notify();
            },
        )
    }

    fn model_notices(&self, look: Look, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let copy = look.copy;
        let session = &self.session;
        let idle = self.writing.is_none();
        let mut notices = Vec::new();
        if let Some(text) = &session.state.notice {
            notices.push(notice_bar(Tone::Bad, text.clone(), "models-notice", look));
        }
        if !session.key_entry_is_syncing()
            && let Some(text) = session.settings_notice()
        {
            notices.push(notice_bar(
                Tone::Warn,
                text.to_owned(),
                "models-sync-notice",
                look,
            ));
        }
        if let Some((tone, text)) = session.menus_result() {
            notices.push(notice_bar(tone, text, "models-result", look));
        }
        let (gone, left) = (session.gone_models(), session.picked_count());
        if gone > 0 {
            // With none left there is nothing to save: the way on is to pick
            // again, or to show all models.
            let update = (left > 0).then(|| {
                self.button(
                    Button::outline("btn-update-menus", look.label(ButtonLabel::UpdateMenus))
                        .enabled(idle),
                    look,
                    cx,
                    Self::save_models,
                )
            });
            notices.push(notice_with(
                Tone::Warn,
                copy.models_gone(gone, left),
                "models-gone",
                look,
                update.into_iter().collect(),
            ));
        }
        let new = session.new_models();
        if !new.is_empty() {
            let text = copy.models_new(new.len());
            let actions = vec![
                self.button(
                    Button::outline("btn-ignore-new", look.label(ButtonLabel::IgnoreNew)),
                    look,
                    cx,
                    |this, _, cx| {
                        this.session.ignore_new_models();
                        cx.notify();
                    },
                ),
                self.button(
                    Button::outline("btn-select-new", look.label(ButtonLabel::SelectNew)),
                    look,
                    cx,
                    |this, _, cx| {
                        let new = this.session.new_models();
                        this.session.pick_models(new, true);
                        cx.notify();
                    },
                ),
            ];
            notices.push(notice_with(Tone::Quiet, text, "models-new", look, actions));
        }
        notices
    }

    fn menu_mode(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let only = self.session.models_only();
        let items = [
            ("all", copy.menu_mode_all(), false),
            ("only", copy.menu_mode_only(), true),
        ];
        let widths = items.map(|(_, label, _)| {
            (text_width(window, copy.language, label, 12., WEIGHT_REGULAR) + 24.).ceil()
        });
        let note = copy.menu_mode_note(only);
        card(theme)
            .rounded(px(10.))
            .child(
                row(theme, true, 60.)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .font_weight(WEIGHT_MEDIUM)
                                    .child(copy.menu_mode_heading()),
                            )
                            .child(enter(hint(note, theme), note, motion::SWAP_MS, 0.)),
                    )
                    .child(self.segments_sized(
                        "models-mode",
                        &items,
                        &widths,
                        Some(only),
                        look,
                        cx,
                        |this, only, _| this.session.set_models_only(only),
                    )),
            )
            .into_any_element()
    }

    fn model_list(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> Div {
        let Look { copy, theme } = look;
        let session = &self.session;
        let only = session.models_only();
        let picked = only.then(|| {
            let count = session.picked_count();
            let tone = if count == 0 { Tone::Warn } else { Tone::Quiet };
            div()
                .debug_selector(|| "models-picked".to_owned())
                .child(chip(
                    copy.models_picked(count),
                    Some(tone),
                    format!("models-picked-{count}"),
                    None,
                    0,
                    look,
                ))
        });
        let groups: Vec<AnyElement> = session
            .model_groups()
            .into_iter()
            .map(|group| self.model_group(group, only, look, cx))
            .collect();
        let empty = groups.is_empty().then(|| {
            div()
                .debug_selector(|| "models-not-found".to_owned())
                .px(px(8.))
                .py(px(18.))
                .text_size(px(13.))
                .text_color(color(theme.muted))
                .child(copy.models_not_found())
        });
        card(theme)
            .debug_selector(|| "models-card".to_owned())
            .rounded(px(10.))
            .child(
                card_header(copy.models_heading(), session.model_count(), look)
                    .pr(px(12.))
                    .children(picked)
                    .child(div().flex_1())
                    .child(self.model_find(look, window, cx)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .px(px(10.))
                    .pt(px(6.))
                    .pb(px(10.))
                    .children(groups)
                    .children(empty),
            )
    }

    fn model_group(
        &self,
        group: ModelGroup,
        only: bool,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let key = group.kind.key();
        let count = if only {
            format!("{} / {}", group.picked(), group.rows.len())
        } else {
            group.rows.len().to_string()
        };
        let every = only.then(|| {
            let on = !group.all_picked();
            let label = if on {
                ButtonLabel::SelectAll
            } else {
                ButtonLabel::SelectNone
            };
            let ids: Vec<String> = group.rows.iter().map(|row| row.id.clone()).collect();
            let id: SharedString = format!("models-every-{key}").into();
            let ink = if self.hovered.borrow().contains(&id) {
                theme.text
            } else {
                theme.muted
            };
            self.tap(id, cx)
                .surface(
                    theme,
                    4.,
                    None,
                    cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.session.pick_models(ids.clone(), on);
                        cx.notify();
                    }),
                )
                .text_color(color(ink))
                .child(look.label(label))
        });
        div()
            .debug_selector(move || format!("models-group-{key}"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .px(px(8.))
                    .pt(px(8.))
                    .pb(px(2.))
                    .text_size(px(12.))
                    .line_height(px(18.))
                    .text_color(color(theme.muted))
                    .child(
                        div()
                            .font_weight(WEIGHT_MEDIUM)
                            .text_color(color(theme.text))
                            .child(copy.model_kind(group.kind)),
                    )
                    .child(count)
                    .child(div().flex_1())
                    .children(every),
            )
            .child(
                div().grid().grid_cols(2).gap_x(px(6.)).children(
                    group
                        .rows
                        .into_iter()
                        .map(|row| self.model_row(row, only, look, cx)),
                ),
            )
            .into_any_element()
    }

    fn model_row(
        &self,
        row: ModelRow,
        only: bool,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let ModelRow { id, picked, new } = row;
        let name = div()
            .relative()
            .min_w(px(0.))
            .truncate()
            .font(mono())
            .text_size(px(13.))
            .text_color(color(if only && !picked {
                theme.muted
            } else {
                theme.soft
            }))
            .child(id.clone());
        let line = |line: Stateful<Div>| {
            line.flex()
                .items_center()
                .gap(px(10.))
                .min_w(px(0.))
                .h(px(34.))
                .px(px(8.))
        };
        let key = format!("model-{}", sanitize(&id));
        if !only {
            return line(div().id(SharedString::from(key.clone())))
                .debug_selector(move || key.clone())
                .child(name)
                .into_any_element();
        }
        let check = format!("{key}-check");
        line(self.tap(key.clone(), cx).surface(
            theme,
            6.,
            Some(theme.active_bg),
            cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.session.pick_models([id.clone()], !picked);
                cx.notify();
            }),
        ))
        .child(checkbox(picked, &check, theme))
        .child(name)
        .children(new.then(|| {
            chip(
                copy.model_new(),
                Some(Tone::Warn),
                format!("{key}-new"),
                None,
                0,
                look,
            )
        }))
        .into_any_element()
    }

    fn menu_list(&self, look: Look, cx: &mut Context<Self>) -> Div {
        let Look { copy, theme } = look;
        let rows = self.session.menu_rows();
        let empty = rows.is_empty().then(|| {
            div()
                .border_t_1()
                .border_color(color(theme.line))
                .px(px(16.))
                .py(px(18.))
                .text_size(px(13.))
                .text_color(color(theme.muted))
                .child(copy.menus_empty())
        });
        card(theme)
            .debug_selector(|| "menus-card".to_owned())
            .rounded(px(10.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .min_h(px(48.))
                    .px(px(16.))
                    .font_weight(WEIGHT_SEMIBOLD)
                    .child(copy.menus_heading()),
            )
            .children(rows.into_iter().map(|row| self.menu_row(row, look, cx)))
            .children(empty)
    }

    fn menu_row(&self, row: MenuRow, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let MenuRow {
            target,
            tone,
            text,
            retry,
        } = row;
        let key = target_key(&target);
        let writing = self.writing.as_ref() == Some(&target);
        let note = if writing {
            div()
                .flex()
                .items_center()
                .gap(px(6.))
                .child(spinner(12., color(theme.muted)))
                .child(copy.writing())
        } else {
            div().child(text.clone())
        };
        let state = if writing { "writing" } else { text.as_str() };
        let note = enter(
            note.text_size(px(12.))
                .line_height(px(18.))
                .text_color(color(if writing {
                    theme.muted
                } else {
                    look.tone(tone)
                })),
            format!("menu-{key}: {state}"),
            motion::SWAP_MS,
            0.,
        );
        let again = (retry && !writing).then(|| {
            let target = target.clone();
            self.button(
                Button::outline(
                    format!("btn-retry-menu-{key}"),
                    look.label(ButtonLabel::Retry),
                )
                .enabled(self.writing.is_none() && !self.session.key_entry_is_syncing()),
                look,
                cx,
                move |this, window, cx| this.retry_menu(target.clone(), window, cx),
            )
        });
        div()
            .debug_selector(move || format!("menu-row-{key}"))
            .flex()
            .items_center()
            .gap(px(10.))
            .min_h(px(60.))
            .border_t_1()
            .border_color(color(theme.line))
            .pl(px(16.))
            .pr(px(12.))
            .py(px(8.))
            .child(small_logo(
                target.client,
                self.session.is_codex_alone(&target),
                theme,
            ))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .child(
                        div()
                            .truncate()
                            .font_weight(WEIGHT_MEDIUM)
                            .child(self.session.target_label(&target)),
                    )
                    .child(note),
            )
            .children(again)
            .into_any_element()
    }

    /// Save what the page shows and write the clients one after another.
    fn save_models(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.writing.is_none() {
            self.to_write = self.session.save_models().into();
            self.write_next_menu(window, cx);
        }
        cx.notify();
    }

    pub(super) fn write_next_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.writing.is_none()
            && let Some(target) = self.to_write.pop_front()
        {
            self.start_write(target, window, cx);
        }
    }

    fn retry_menu(&mut self, target: Target, window: &mut Window, cx: &mut Context<Self>) {
        let job = self
            .session
            .menu_needs_list(&target)
            .then(|| self.session.sync_models_now())
            .flatten();
        let Some(job) = job else {
            self.start_write(target, window, cx);
            return;
        };
        let task = cx.background_spawn(async move { job.execute() });
        cx.spawn_in(window, async move |this, cx| {
            let outcome = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.session.apply_sync_outcome(outcome);
                this.start_write(target, window, cx);
            });
        })
        .detach();
        cx.notify();
    }

    /// The search field. Like the key field it is drawn by hand: GPUI has no
    /// text input.
    fn model_find(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let focus = self.focus_for(FIND, cx);
        let focused = focus.is_focused(window);
        let text = self.session.models_find().to_owned();
        let empty = text.is_empty();
        let caret = div()
            .debug_selector(|| "models-find-caret".to_owned())
            .flex_none()
            .w(px(1.5))
            .h(px(14.))
            .bg(color(theme.accent));
        div()
            .id(FIND)
            .debug_selector(|| FIND.to_owned())
            .flex()
            .flex_none()
            .items_center()
            .gap(px(6.))
            .w(px(132.))
            .h(px(30.))
            .px(px(10.))
            .rounded(px(8.))
            .border_1()
            .border_color(color(if focused {
                theme.accent
            } else {
                theme.input_line
            }))
            .cursor_text()
            .track_focus(&focus)
            .tab_stop(true)
            .on_click({
                let focus = focus.clone();
                move |_: &ClickEvent, window, cx| focus.focus(window, cx)
            })
            .on_key_down(cx.listener(Self::on_find_key_down))
            .child(self.focus_probe(FIND))
            .child(icon(assets::ICON_FIND, 14., color(theme.muted)))
            .child(
                // Text that does not fit keeps its end and the caret in view.
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .flex()
                    .justify_end()
                    .text_size(px(12.))
                    .line_height(px(18.))
                    .whitespace_nowrap()
                    .child(
                        div()
                            .flex_none()
                            .min_w_full()
                            .flex()
                            .items_center()
                            .gap(px(1.))
                            .when(!empty, |this| {
                                this.child(
                                    div()
                                        .debug_selector(|| "models-find-text".to_owned())
                                        .child(text),
                                )
                            })
                            .when(focused, |this| this.child(caret))
                            .when(empty, |this| {
                                this.child(
                                    div()
                                        .text_color(color(theme.muted))
                                        .child(copy.models_find()),
                                )
                            }),
                    ),
            )
            .with_spring("models-find-halo", spring(focused), move |this, on| {
                this.shadow(field_halo(theme, on.0.clamp(0.0, 1.0)))
            })
            .into_any_element()
    }

    fn on_find_key_down(&mut self, event: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let modifiers = event.keystroke.modifiers;
        if modifiers.control || modifiers.alt || modifiers.platform || modifiers.function {
            return;
        }
        let mut text = self.session.models_find().to_owned();
        match event.keystroke.key.as_str() {
            "backspace" => {
                text.pop();
            }
            "escape" => text.clear(),
            _ => match event.keystroke.key_char.as_deref() {
                Some(typed) if !typed.chars().any(char::is_control) => text.push_str(typed),
                _ => return,
            },
        }
        self.find_models(&text, cx);
        // As in the key field, the system input method must not see the key.
        cx.stop_propagation();
    }

    /// Paste into the search field when it has the keyboard.
    pub(super) fn paste_into_model_find(&mut self, window: &Window, cx: &mut Context<Self>) {
        let focused = self
            .focus_handles
            .borrow()
            .get(FIND)
            .is_some_and(|field| field.is_focused(window));
        if self.session.state.screen != Screen::Models || !focused {
            return;
        }
        if let Some(pasted) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let text = format!("{}{}", self.session.models_find(), pasted.trim());
            self.find_models(&text, cx);
        }
    }

    fn find_models(&mut self, text: &str, cx: &mut Context<Self>) {
        let text = text
            .chars()
            .filter(|character| !character.is_control())
            .take(FIND_MAX)
            .collect();
        self.session.set_models_find(text);
        cx.notify();
    }
}
