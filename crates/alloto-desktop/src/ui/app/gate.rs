//! The window before there is a verified key: signing in, waiting for the
//! browser, an account without a plan, and pasting a key by hand.

use super::super::model::SignInStage;
use super::widgets::*;
use super::*;

/// The width of what a person reads and presses here.
const COLUMN: f32 = 340.;

impl AllotoApp {
    pub(super) fn gate(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = look.theme;
        let stage = self.session.sign_in_stage();
        let content = if stage == SignInStage::Manual {
            self.paste_page(look, window, cx)
        } else {
            self.sign_in_page(stage, look, cx)
        };
        // Programs that use Alloto can be switched back without signing in.
        let settings = !self.session.targets_set_up().is_empty() || !self.session.can_sign_in();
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
                            .px(px(24.))
                            // Keeps the content below the controls in the corner.
                            .py(px(56.))
                            .child(content),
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
                    .when(settings, |this| {
                        this.child(
                            self.button(
                                Button::quiet(
                                    "nav-settings",
                                    look.copy.screen_title(Screen::Settings),
                                )
                                .icon(assets::ICON_SETTINGS),
                                look,
                                cx,
                                |this, _, cx| this.open_screen(Screen::Settings, cx),
                            ),
                        )
                    })
                    .child(self.button(
                        Button::quiet("btn-help", look.label(ButtonLabel::Help)),
                        look,
                        cx,
                        |this, _, cx| this.open_support(None, cx),
                    ))
                    .child(self.language_picker(look, true, cx)),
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

    /// One thing to read and one thing to do.
    fn sign_in_page(&self, stage: SignInStage, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let session = &self.session;
        let (title, text) = session.sign_in_text();
        let notice = session
            .sign_in_notice()
            .map(|notice| (Tone::Bad, copy.sign_in_notice(notice).to_owned()))
            .or_else(|| {
                session
                    .key_message()
                    .filter(|(tone, _)| stage == SignInStage::Welcome && *tone == Tone::Bad)
            });
        let actions = match stage {
            SignInStage::Welcome => self.welcome_actions(look, cx),
            SignInStage::Waiting => self.waiting_actions(look, cx),
            SignInStage::NoPlan => self.no_plan_actions(look, cx),
            SignInStage::Preparing | SignInStage::Manual => Vec::new(),
        };
        let waits = matches!(stage, SignInStage::Waiting | SignInStage::Preparing);
        div()
            .debug_selector(move || format!("sign-in-{stage:?}"))
            .w_full()
            .max_w(px(460.))
            .flex()
            .flex_col()
            .items_center()
            .gap(px(24.))
            .child(brand_mark(48., theme))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(8.))
                    .text_center()
                    .child(
                        div()
                            .text_size(px(22.))
                            .line_height(px(30.))
                            .font_weight(WEIGHT_SEMIBOLD)
                            .child(title),
                    )
                    .child(div().text_color(color(theme.muted)).child(text)),
            )
            .children(waits.then(|| spinner(22., color(theme.accent_text))))
            .children(notice.map(|(tone, text)| {
                div().w_full().max_w(px(COLUMN)).child(notice_bar(
                    tone,
                    text,
                    "sign-in-notice",
                    look,
                ))
            }))
            .child(
                div()
                    .w_full()
                    .max_w(px(COLUMN))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(12.))
                    .children(actions),
            )
            .into_any_element()
    }

    fn welcome_actions(&self, look: Look, cx: &mut Context<Self>) -> Vec<AnyElement> {
        // The system may still be taking out the last key.
        let ready = !self.session.key_entry_is_pending();
        vec![
            self.button(
                Button::primary("btn-sign-in", look.label(ButtonLabel::SignIn))
                    .wide()
                    .enabled(ready),
                look,
                cx,
                |this, _, cx| this.start_sign_in(cx),
            ),
            hint(look.copy.welcome_note(), look.theme)
                .text_center()
                .into_any_element(),
            self.button(
                Button::quiet("btn-enter-key", look.label(ButtonLabel::EnterKey)).enabled(ready),
                look,
                cx,
                |this, _, cx| {
                    this.session.enter_key_by_hand();
                    cx.notify();
                },
            ),
        ]
    }

    fn waiting_actions(&self, look: Look, cx: &mut Context<Self>) -> Vec<AnyElement> {
        vec![
            self.button(
                Button::quiet("btn-open-again", look.label(ButtonLabel::OpenAgain))
                    .enabled(self.session.sign_in_address().is_some()),
                look,
                cx,
                |this, _, cx| this.open_sign_in_page(cx),
            ),
            self.button(
                Button::quiet("btn-cancel-sign-in", look.label(ButtonLabel::Cancel)),
                look,
                cx,
                |this, _, cx| {
                    this.session.show_welcome(None);
                    cx.notify();
                },
            ),
        ]
    }

    fn no_plan_actions(&self, look: Look, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let asking = self.session.asking_about_plan();
        vec![
            self.button(
                Button::primary("btn-choose-plan", look.label(ButtonLabel::ChoosePlan))
                    .icon_after(assets::ICON_EXTERNAL)
                    .wide(),
                look,
                cx,
                |this, _, cx| this.open_plans(cx),
            ),
            hint(look.copy.no_plan_note(), look.theme)
                .text_center()
                .into_any_element(),
            self.button(
                Button::outline("btn-bought", look.label(ButtonLabel::Bought)).busy(asking),
                look,
                cx,
                |this, _, cx| {
                    this.session.ask_about_plan();
                    this.check_account(false, cx);
                    cx.notify();
                },
            ),
            self.button(
                Button::quiet("btn-other-account", look.label(ButtonLabel::OtherAccount)),
                look,
                cx,
                |this, _, cx| this.sign_out(cx),
            ),
        ]
    }

    pub(super) fn open_plans(&self, cx: &mut Context<Self>) {
        cx.open_url(&website_page(self.session.copy().language, "pricing"));
    }

    /// Getting a key from the website and pasting it, one step above the other.
    fn paste_page(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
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
        let [create, paste] = copy.paste_steps();
        let step = |number: &'static str, [title, text]: [&'static str; 2]| {
            div()
                .flex()
                .gap(px(12.))
                .child(
                    div()
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(24.))
                        .rounded_full()
                        .bg(color(theme.track))
                        .text_size(px(13.))
                        .font_weight(WEIGHT_SEMIBOLD)
                        .child(number),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .flex()
                        .flex_col()
                        .gap(px(3.))
                        .child(div().font_weight(WEIGHT_SEMIBOLD).child(title))
                        .child(
                            div()
                                .text_size(px(13.))
                                .line_height(px(20.))
                                .text_color(color(theme.muted))
                                .child(text),
                        ),
                )
        };

        let steps = card(theme)
            .w_full()
            .p(px(24.))
            .gap(px(20.))
            .child(
                step("1", create).child(
                    self.button(
                        Button::outline("btn-create-key", look.label(ButtonLabel::CreateKey))
                            .icon_after(assets::ICON_EXTERNAL),
                        look,
                        cx,
                        |this, _, cx| {
                            cx.open_url(&website_page(
                                this.session.copy().language,
                                "console/keys",
                            ));
                        },
                    ),
                ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .child(step("2", paste))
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
            );
        div()
            .w_full()
            .max_w(px(440.))
            .flex()
            .flex_col()
            .items_center()
            .gap(px(18.))
            .child(brand_mark(40., theme))
            .child(steps)
            .child(self.key_storage_hint(look))
            .when(self.session.can_sign_in(), |this| {
                this.child(self.button(
                    Button::quiet("btn-use-browser", look.label(ButtonLabel::UseBrowser)),
                    look,
                    cx,
                    |this, _, cx| {
                        this.session.show_welcome(None);
                        cx.notify();
                    },
                ))
            })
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
