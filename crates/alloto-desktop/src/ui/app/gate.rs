//! The window before there is a verified key: one card that asks for it.

use super::widgets::*;
use super::*;

impl AllotoApp {
    pub(super) fn gate(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = look.theme;
        div()
            .id("gate")
            .size_full()
            .child(window_drag_strip(38.))
            .child(
                div()
                    .id("content-scroll")
                    .size_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.content_scroll)
                    .child(
                        div()
                            .w_full()
                            .min_h_full()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap(px(22.))
                            .px(px(24.))
                            // Keeps the card below the controls in the corner.
                            .py(px(56.))
                            .child(brand_mark(60., theme))
                            .child(self.gate_card(look, window, cx))
                            .child(self.key_storage_hint(look)),
                    ),
            )
            .child(
                div()
                    .absolute()
                    .top(px(12.))
                    .right(px(18.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .children(self.update_button(look, cx))
                    .child(
                        self.button(
                            Button::quiet("nav-settings", look.copy.screen_title(Screen::Settings))
                                .icon(assets::ICON_SETTINGS),
                            look,
                            cx,
                            |this, _, cx| this.open_screen(Screen::Settings, cx),
                        ),
                    )
                    .child(self.segments(
                        "language",
                        &[
                            ("chinese", "中文", Language::Chinese),
                            ("english", "EN", Language::English),
                        ],
                        Some(look.copy.language),
                        48.,
                        look,
                        cx,
                        |this, language, _| {
                            this.session.set_language_setting(match language {
                                Language::Chinese => LanguageSetting::Chinese,
                                Language::English => LanguageSetting::English,
                            });
                        },
                    )),
            )
            .when(self.demo_badge, |this| {
                this.child(
                    div()
                        .absolute()
                        .bottom(px(14.))
                        .left(px(18.))
                        .child(hint(look.copy.demo_data_badge(), theme)),
                )
            })
            .into_any_element()
    }

    fn gate_card(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let busy = self.connecting();
        let ready = if self.session.key_entry_enabled() {
            self.session.key_entry_can_continue()
        } else {
            self.session.capabilities().demo_token
        };
        // A result of the last action on a key, such as removing it, stands
        // where the next problem with a key would.
        let message = self.session.key_message().or_else(|| {
            let notice = self.session.settings_notice()?;
            Some((Tone::Quiet, notice.to_owned()))
        });

        card(theme)
            .w(px(400.))
            .max_w_full()
            .p(px(28.))
            .gap(px(18.))
            .child(
                div()
                    .text_size(px(20.))
                    .line_height(px(28.))
                    .font_weight(WEIGHT_SEMIBOLD)
                    .text_center()
                    .child(copy.connect_title()),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(13.))
                            .text_color(color(theme.soft))
                            .child(copy.key_label())
                            .child(self.web_link(
                                "btn-create-key",
                                ButtonLabel::CreateKey,
                                "console/keys",
                                look,
                                cx,
                            )),
                    )
                    .child(self.key_field(look, window, cx))
                    .children(message.map(|(tone, text)| key_message_line(tone, text, look)))
                    .when(self.session.key_entry_can_load(), |this| {
                        this.child(
                            div().flex().child(
                                self.tap("btn-load-key", cx)
                                    .surface(
                                        theme,
                                        6.,
                                        Some(theme.active_bg),
                                        cx.listener(|this, _: &ClickEvent, _, cx| {
                                            this.start_key_load(cx);
                                        }),
                                    )
                                    .ml(px(-6.))
                                    .px(px(6.))
                                    .text_size(px(13.))
                                    .line_height(px(24.))
                                    .text_color(color(theme.accent_text))
                                    .child(look.label(ButtonLabel::LoadSavedKey)),
                            ),
                        )
                    }),
            )
            .when(self.session.remember_key_available(), |this| {
                this.child(self.remember_checkbox(look, cx))
            })
            .child(
                self.button(
                    Button::primary(
                        "btn-continue-key",
                        look.label(if busy {
                            ButtonLabel::Connecting
                        } else {
                            ButtonLabel::Continue
                        }),
                    )
                    .wide()
                    .busy(busy)
                    .enabled(ready),
                    look,
                    cx,
                    |this, window, cx| this.continue_from_gate(window, cx),
                ),
            )
            .into_any_element()
    }

    fn remember_checkbox(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let theme = look.theme;
        div()
            .flex()
            .child(
                self.tap("toggle-remember-key", cx)
                    .surface(
                        theme,
                        6.,
                        None,
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.session.toggle_remember_key();
                            cx.notify();
                        }),
                    )
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .text_size(px(13.))
                    .line_height(px(20.))
                    .text_color(color(theme.soft))
                    .child(checkbox(
                        self.session.remember_key_on(),
                        "remember-key-check",
                        theme,
                    ))
                    .child(look.copy.remember_label()),
            )
            .into_any_element()
    }

    /// The private key field: one dot per character, a caret while it has the
    /// keyboard, and Paste.
    fn key_field(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let focus = self.focus_for("key-input-field", cx);
        let focused = focus.is_focused(window);
        let editable = self.session.key_entry_can_input() && self.session.key_entry_accepts_edits();
        let bad = matches!(self.session.key_message(), Some((Tone::Bad, _)));
        let draft = self.session.key_entry_draft_chars();
        let value = if draft > 0 {
            Some("•".repeat(draft))
        } else {
            self.session.masked_key()
        };
        let border = if bad {
            theme.danger
        } else if focused && editable {
            theme.accent
        } else {
            theme.input_line
        };
        let lit = focused && editable && !bad;

        div()
            .id("key-input-field")
            .debug_selector(|| "key-input-field".to_owned())
            .flex()
            .items_center()
            .gap(px(10.))
            .h(px(42.))
            .pl(px(12.))
            .pr(px(6.))
            .rounded(px(8.))
            .border_1()
            .border_color(color(border))
            .bg(color(theme.app_bg))
            .cursor_text()
            .track_focus(&focus)
            .tab_stop(editable)
            .on_click({
                let focus = focus.clone();
                move |_: &ClickEvent, window, cx| {
                    if editable {
                        focus.focus(window, cx);
                    }
                }
            })
            .on_key_down(cx.listener(Self::on_key_entry_key_down))
            .child(self.focus_probe("key-input-field"))
            .child(icon(assets::ICON_KEY, 16., color(theme.muted)))
            .child(
                // The content is at least as wide as the field, so short input
                // starts at the left; longer input keeps its end and the caret
                // in view.
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .flex()
                    .justify_end()
                    .text_size(px(14.))
                    .child(
                        div()
                            .flex_none()
                            .min_w_full()
                            .flex()
                            .items_center()
                            .gap(px(2.))
                            .whitespace_nowrap()
                            .children(value.clone().map(|value| {
                                div()
                                    .debug_selector(|| "key-input-value".to_owned())
                                    .font(mono())
                                    .text_size(px(13.))
                                    .child(value)
                            }))
                            .when(focused && editable, |this| {
                                this.child(
                                    div()
                                        .debug_selector(|| "key-input-caret".to_owned())
                                        .flex_none()
                                        .mr(px(2.))
                                        .w(px(1.5))
                                        .h(px(18.))
                                        .bg(color(theme.accent)),
                                )
                            })
                            .when(value.is_none(), |this| {
                                this.child(
                                    div()
                                        .text_color(color(theme.muted))
                                        .child(copy.key_placeholder()),
                                )
                            }),
                    ),
            )
            .when(editable && self.session.key_entry_has_draft(), |this| {
                this.child(
                    self.tap("btn-clear-key", cx)
                        .surface(
                            theme,
                            6.,
                            Some(theme.active_bg),
                            cx.listener(|this, _: &ClickEvent, window, cx| {
                                this.session.clear_key_draft();
                                this.focus_for("key-input-field", cx).focus(window, cx);
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        )
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .size(px(28.))
                        .child(icon(assets::ICON_X_CIRCLE, 15., color(theme.muted))),
                )
            })
            .when(editable && KEY_PASTE_SUPPORTED, |this| {
                this.child(self.button(
                    Button::outline("btn-paste-key", look.label(ButtonLabel::Paste)),
                    look,
                    cx,
                    |this, window, cx| this.paste_key_from_clipboard(window, cx),
                ))
            })
            .with_spring("key-input-halo", spring(lit), move |this, on| {
                this.shadow(field_halo(theme, on.0.clamp(0.0, 1.0)))
            })
            .into_any_element()
    }

    fn key_storage_hint(&self, look: Look) -> AnyElement {
        let theme = look.theme;
        div()
            .debug_selector(|| "key-storage-note".to_owned())
            .flex()
            .items_center()
            .gap(px(7.))
            .max_w(px(400.))
            .child(icon(assets::ICON_LOCK, 13., color(theme.muted)))
            .child(hint(self.session.key_storage_line(), theme))
            .into_any_element()
    }
}

/// One line under the field; a problem gets its mark.
fn key_message_line(tone: Tone, text: String, look: Look) -> AnyElement {
    let ink = color(look.tone(tone));
    let mark = match tone {
        Tone::Bad => Some(assets::ICON_X_CIRCLE),
        Tone::Warn => Some(assets::ICON_WARNING),
        Tone::Quiet | Tone::Good => None,
    };
    enter(
        div()
            .debug_selector(|| "key-message".to_owned())
            .flex()
            .items_start()
            .gap(px(7.))
            .text_size(px(13.))
            .line_height(px(20.))
            .text_color(ink)
            .children(mark.map(|path| div().flex_none().pt(px(3.)).child(icon(path, 14., ink))))
            .child(div().flex_1().min_w(px(0.)).child(text.clone())),
        text,
        motion::PAGE_MS,
        -4.,
    )
}
