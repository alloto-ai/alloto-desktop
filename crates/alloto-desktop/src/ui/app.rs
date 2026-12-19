//! GPUI view for the D2 trial.
//!
//! The view is deliberately a development slice: it is not wired into
//! `main.rs`, it uses the fake core in `mock.rs`, and it never touches the
//! keychain, the network, or a real client configuration.

use gpui::prelude::*;
use gpui::{
    AnyElement, App, ClickEvent, ClipboardItem, Context, Div, FocusHandle, Focusable, KeyDownEvent,
    Window, div, px,
};

use super::contract::{ClientId, ClientStatus, OutcomeStatus, Scope, Target, TargetOutcome};
use super::copy::{ButtonLabel, Copy, LanguageSetting};
use super::model::{KeyState, STEPS_BASE_URL, Screen, UiSession};
use super::theme::{
    ACCENT, ACCENT_DEEP, ACCENT_WASH, APP_BG, BORDER, BORDER_SOFT, CHIP, DANGER, DANGER_WASH,
    FAINT, INFO, MUTED, SIDEBAR_BG, SUCCESS, SURFACE, SURFACE_ALT, TEXT, WARN, WARN_WASH,
    WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, color,
};

pub struct AllotoApp {
    session: UiSession,
    focus_handle: FocusHandle,
}

impl AllotoApp {
    pub fn new(session: UiSession, cx: &mut Context<Self>) -> Self {
        Self {
            session,
            focus_handle: cx.focus_handle(),
        }
    }

    pub fn session(&self) -> &UiSession {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut UiSession {
        &mut self.session
    }

    fn handle_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) {
        if (event.keystroke.modifiers.platform || event.keystroke.modifiers.control)
            && event.keystroke.key.eq_ignore_ascii_case("v")
            && let Some(text) = cx
                .read_from_clipboard()
                .and_then(|item| item.text())
                .map(|text| text.trim().to_owned())
                .filter(|text| !text.is_empty())
        {
            self.session.set_key_input(text);
            cx.notify();
            return;
        }
        if event.keystroke.modifiers.platform || event.keystroke.modifiers.control {
            return;
        }
        if event.keystroke.modifiers.modified() {
            return;
        }
        match event.keystroke.key.as_str() {
            "backspace" => self.session.backspace_key(),
            "enter" => {
                let _ = self.session.submit_key();
            }
            _ => {
                if let Some(character) = event.keystroke.key_char.as_deref() {
                    self.session.push_key_char(character);
                }
            }
        }
        cx.notify();
    }

    fn shell(&self, copy: Copy, cx: &mut Context<Self>) -> AnyElement {
        let content = self.screen_content(cx);
        let offline = self.session.state.status.network == super::contract::NetworkState::Offline;
        div()
            .size_full()
            .flex()
            .flex_row()
            .bg(color(APP_BG))
            .text_color(color(TEXT))
            .child(self.sidebar(copy, cx))
            .child(div().w(px(1.)).bg(color(BORDER_SOFT)))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .flex()
                    .flex_col()
                    .child(self.header(copy))
                    .child(
                        div()
                            .id("content-scroll")
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scroll()
                            .p(px(28.))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    .when(offline, |this| {
                                        this.child(warning_banner(
                                            copy.network_guidance().to_owned(),
                                        ))
                                    })
                                    .child(content),
                            ),
                    )
                    .child(self.footer(copy)),
            )
            .into_any_element()
    }

    fn sidebar(&self, copy: Copy, cx: &mut Context<Self>) -> AnyElement {
        let mut nav = div().flex().flex_col().gap_1();
        for screen in Screen::ALL {
            let active = screen == self.session.state.screen;
            let handler = cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.session.set_screen(screen);
                cx.notify();
            });
            nav = nav.child(
                div()
                    .id(format!("nav-{}", screen.name()))
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(if active {
                        color(ACCENT_WASH)
                    } else {
                        color(SIDEBAR_BG)
                    })
                    .border_1()
                    .border_color(if active {
                        color(ACCENT)
                    } else {
                        color(SIDEBAR_BG)
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(color(SURFACE_ALT)))
                    .on_click(handler)
                    .child(
                        div()
                            .size(px(22.))
                            .rounded_md()
                            .flex()
                            .items_center()
                            .justify_center()
                            .bg(if active { color(ACCENT) } else { color(CHIP) })
                            .text_xs()
                            .font_weight(WEIGHT_BOLD)
                            .text_color(if active { color(APP_BG) } else { color(MUTED) })
                            .child(screen_number(screen)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .text_sm()
                            .font_weight(if active {
                                WEIGHT_SEMIBOLD
                            } else {
                                WEIGHT_MEDIUM
                            })
                            .text_color(if active { color(TEXT) } else { color(MUTED) })
                            .child(copy.nav_label(screen)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if active { color(ACCENT) } else { color(FAINT) })
                            .child(screen_hint(self.session.state.screen, screen, copy)),
                    ),
            );
        }

        div()
            .w(px(248.))
            .flex()
            .flex_col()
            .gap_5()
            .p(px(18.))
            .bg(color(SIDEBAR_BG))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .size(px(38.))
                            .rounded_md()
                            .flex()
                            .items_center()
                            .justify_center()
                            .bg(color(ACCENT))
                            .text_xl()
                            .font_weight(WEIGHT_BOLD)
                            .text_color(color(APP_BG))
                            .child("A"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(WEIGHT_BOLD)
                                    .text_color(color(TEXT))
                                    .child("Alloto"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(color(MUTED))
                                    .child("Desktop · D2 trial"),
                            ),
                    ),
            )
            .child(nav)
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_3()
                    .rounded_md()
                    .bg(color(SURFACE_ALT))
                    .border_1()
                    .border_color(color(BORDER_SOFT))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(WEIGHT_SEMIBOLD)
                            .text_color(color(WARN))
                            .child(copy.trial_badge()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .line_height(px(17.))
                            .text_color(color(FAINT))
                            .child(copy.trial_note()),
                    ),
            )
            .into_any_element()
    }

    fn header(&self, copy: Copy) -> AnyElement {
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_6()
            .px(px(28.))
            .py(px(20.))
            .bg(color(APP_BG))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(WEIGHT_SEMIBOLD)
                            .text_color(color(ACCENT))
                            .child(copy.screen_kicker(self.session.state.screen)),
                    )
                    .child(
                        div()
                            .text_2xl()
                            .font_weight(WEIGHT_BOLD)
                            .text_color(color(TEXT))
                            .child(copy.screen_title(self.session.state.screen)),
                    )
                    .child(
                        div()
                            .text_sm()
                            .line_height(px(21.))
                            .text_color(color(MUTED))
                            .child(copy.screen_subtitle(self.session.state.screen)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(badge(
                        copy.language_current(self.session.state.language),
                        INFO,
                        CHIP,
                    ))
                    .child(badge(copy.trial_badge().to_owned(), WARN, WARN_WASH)),
            )
            .into_any_element()
    }

    fn footer(&self, copy: Copy) -> AnyElement {
        let network = match self.session.state.status.network {
            super::contract::NetworkState::Online => copy.text("网络：在线", "Network: online"),
            super::contract::NetworkState::Offline => copy.text("网络：不通", "Network: offline"),
            super::contract::NetworkState::Unknown => copy.text("网络：未知", "Network: unknown"),
        };
        let network_color = match self.session.state.status.network {
            super::contract::NetworkState::Online => SUCCESS,
            super::contract::NetworkState::Offline => DANGER,
            super::contract::NetworkState::Unknown => FAINT,
        };
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_4()
            .px(px(28.))
            .py(px(10.))
            .bg(color(SURFACE_ALT))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(dot(network_color))
                            .child(div().text_xs().text_color(color(MUTED)).child(network)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(color(FAINT))
                            .child(copy.key_storage_note()),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(color(FAINT))
                    .child("Alloto Desktop · 0.1.0-d2-preview"),
            )
            .into_any_element()
    }

    fn screen_content(&self, cx: &mut Context<Self>) -> AnyElement {
        match self.session.state.screen {
            Screen::Key => self.screen_key(cx),
            Screen::Clients => self.screen_clients(cx),
            Screen::Results => self.screen_results(cx),
            Screen::Steps => self.screen_steps(cx),
            Screen::Settings => self.screen_settings(cx),
        }
    }

    fn screen_key(&self, cx: &mut Context<Self>) -> AnyElement {
        let copy = self.session.copy();
        let state = &self.session.state;
        let input_display = if !state.key_input.is_empty() {
            mask_input(&state.key_input)
        } else if let Some(masked) = self.session.masked_key() {
            masked
        } else {
            copy.key_placeholder().to_owned()
        };
        let input_empty = state.key_input.is_empty() && self.session.masked_key().is_none();

        let input = div()
            .id("key-input")
            .track_focus(&self.focus_handle)
            .flex()
            .items_center()
            .h(px(46.))
            .px_3()
            .rounded_md()
            .bg(color(SURFACE_ALT))
            .border_1()
            .border_color(if matches!(state.key_state, KeyState::Invalid(_)) {
                color(DANGER)
            } else {
                color(BORDER)
            })
            .cursor_text()
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                window.focus(&this.focus_handle, cx);
            }))
            .on_key_down(cx.listener(|this, event, _, cx| this.handle_key(event, cx)))
            .child(
                div()
                    .flex_1()
                    .text_sm()
                    .text_color(if input_empty {
                        color(FAINT)
                    } else {
                        color(TEXT)
                    })
                    .child(input_display),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(color(FAINT))
                    .child(copy.text("点击后直接键入", "Click, then type")),
            );

        let continue_button = action_button(
            "btn-continue",
            ButtonLabel::Continue.text(state.language),
            true,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                let _ = this.session.submit_key();
                cx.notify();
            }),
        );
        let demo_button = action_button(
            "btn-demo-key",
            ButtonLabel::UseDemoKey.text(state.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                let _ = this.session.use_demo_key();
                cx.notify();
            }),
        );

        let mut card = panel()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xl()
                                    .font_weight(WEIGHT_BOLD)
                                    .child(copy.key_heading()),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(color(MUTED))
                                    .child(copy.key_guidance()),
                            ),
                    )
                    .child(badge(
                        copy.text("只验证一次", "One validation"),
                        ACCENT,
                        ACCENT_WASH,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(WEIGHT_SEMIBOLD)
                            .text_color(color(MUTED))
                            .child(copy.key_label()),
                    )
                    .child(input),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(continue_button)
                    .child(demo_button),
            );

        if let KeyState::Invalid(issue) = &state.key_state {
            card = card.child(error_panel(copy, issue));
        }

        let mut children = vec![card.into_any_element()];
        children.push(
            panel()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(badge(copy.text("凭据", "Credentials"), INFO, CHIP))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(WEIGHT_SEMIBOLD)
                                .child(copy.text(
                                    "本次会话只在内存里使用 Key",
                                    "The key is used from memory for this session only",
                                )),
                        ),
                )
                .child(
                    div()
                        .text_sm()
                        .line_height(px(20.))
                        .text_color(color(MUTED))
                        .child(copy.key_storage_note()),
                )
                .child(
                    div()
                        .text_sm()
                        .line_height(px(20.))
                        .text_color(color(FAINT))
                        .child(copy.key_validation_note()),
                )
                .into_any_element(),
        );
        children.push(
            div()
                .p_3()
                .rounded_md()
                .bg(color(SURFACE_ALT))
                .border_1()
                .border_color(color(BORDER_SOFT))
                .child(
                    div()
                        .text_xs()
                        .line_height(px(18.))
                        .text_color(color(FAINT))
                        .child(copy.trial_note()),
                )
                .into_any_element(),
        );

        div()
            .id("screen-key")
            .flex()
            .flex_col()
            .gap_4()
            .max_w(px(860.))
            .child(
                div()
                    .text_xs()
                    .font_weight(WEIGHT_SEMIBOLD)
                    .text_color(color(WARN))
                    .child(copy.trial_badge()),
            )
            .children(children)
            .into_any_element()
    }

    fn screen_clients(&self, cx: &mut Context<Self>) -> AnyElement {
        let copy = self.session.copy();
        let installed = self.session.installed_clients();
        let uninstalled_count = self.session.uninstalled_count();

        let refresh = action_button(
            "btn-refresh-clients",
            ButtonLabel::Refresh.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.refresh_status();
                cx.notify();
            }),
        );
        let select_all = action_button(
            "btn-select-all",
            ButtonLabel::SelectAll.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.select_all_installed();
                cx.notify();
            }),
        );
        let clear = action_button(
            "btn-clear-selection",
            ButtonLabel::Clear.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.clear_selection();
                cx.notify();
            }),
        );
        let configure = action_button(
            "btn-configure",
            ButtonLabel::ConfigureSelected.text(copy.language),
            true,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                let _ = this.session.configure();
                cx.notify();
            }),
        );

        let toolbar = panel()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(WEIGHT_SEMIBOLD)
                                    .child(copy.selection_summary(
                                        self.session.selected_target_count(),
                                        installed.len(),
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(color(MUTED))
                                    .child(copy.text(
                                        "默认选中所有已安装的客户端与 WSL 发行版。",
                                        "All installed clients and WSL distributions are selected by default.",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(select_all)
                            .child(clear)
                            .child(refresh),
                    ),
            )
            .child(configure);

        if installed.is_empty() {
            let refresh_empty = action_button(
                "btn-refresh-clients-empty",
                ButtonLabel::Refresh.text(copy.language),
                false,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.session.refresh_status();
                    cx.notify();
                }),
            );
            let expand = action_button(
                "btn-expand-uninstalled-empty",
                ButtonLabel::Expand.text(copy.language),
                false,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.session.toggle_uninstalled();
                    cx.notify();
                }),
            );
            return div()
                .id("screen-clients")
                .flex()
                .flex_col()
                .gap_4()
                .max_w(px(980.))
                .when(self.session.masked_key().is_none(), |this| {
                    this.child(guidance_panel(
                        copy.text("先验证 Key", "Validate a key first"),
                        copy.no_key_guidance(),
                        WARN,
                        WARN_WASH,
                    ))
                })
                .child(toolbar)
                .child(
                    guidance_panel(
                        copy.clients_empty_title(),
                        copy.clients_empty_guidance(),
                        INFO,
                        ACCENT_WASH,
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(refresh_empty)
                            .child(expand),
                    ),
                )
                .into_any_element();
        }

        let mut rows = div().flex().flex_col().gap_2();
        for status in self.session.visible_clients() {
            if status.installed {
                rows = rows.child(self.client_row(status, cx));
            }
        }

        let mut list = panel()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(WEIGHT_SEMIBOLD)
                            .child(copy.installed_heading()),
                    )
                    .child(div().text_xs().text_color(color(FAINT)).child(copy.text(
                        "已安装的客户端默认全部显示",
                        "Installed clients are shown by default",
                    ))),
            )
            .child(rows);

        if uninstalled_count > 0 {
            if self.session.state.show_uninstalled {
                let mut uninstalled = div().flex().flex_col().gap_2();
                for status in self.session.uninstalled_clients() {
                    uninstalled = uninstalled.child(self.uninstalled_row(status, copy));
                }
                list = list
                    .child(div().h(px(1.)).bg(color(BORDER_SOFT)).mt_2())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(WEIGHT_SEMIBOLD)
                                    .child(copy.uninstalled_heading()),
                            )
                            .child(action_button(
                                "btn-collapse-uninstalled",
                                ButtonLabel::Collapse.text(copy.language),
                                false,
                                cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.session.toggle_uninstalled();
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(uninstalled);
            } else {
                list = list.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .p_3()
                        .rounded_md()
                        .bg(color(SURFACE_ALT))
                        .border_1()
                        .border_color(color(BORDER_SOFT))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(WEIGHT_SEMIBOLD)
                                        .child(copy.uninstalled_summary(uninstalled_count)),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .line_height(px(18.))
                                        .text_color(color(MUTED))
                                        .child(copy.uninstalled_disclosure(uninstalled_count)),
                                ),
                        )
                        .child(action_button(
                            "btn-expand-uninstalled",
                            ButtonLabel::Expand.text(copy.language),
                            false,
                            cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.session.toggle_uninstalled();
                                cx.notify();
                            }),
                        )),
                );
            }
        }

        let has_wsl = self.session.installed_clients().iter().any(|status| {
            status
                .scopes
                .iter()
                .any(|scope| matches!(scope, Scope::Wsl { .. }))
        });
        if has_wsl {
            list = list.child(guidance_panel(
                copy.wsl_heading(),
                copy.wsl_note(),
                INFO,
                CHIP,
            ));
        }

        div()
            .id("screen-clients")
            .flex()
            .flex_col()
            .gap_4()
            .max_w(px(980.))
            .when(self.session.masked_key().is_none(), |this| {
                this.child(guidance_panel(
                    copy.text("先验证 Key", "Validate a key first"),
                    copy.no_key_guidance(),
                    WARN,
                    WARN_WASH,
                ))
            })
            .child(toolbar)
            .child(list)
            .into_any_element()
    }

    fn client_row(&self, status: &ClientStatus, cx: &mut Context<Self>) -> AnyElement {
        let copy = self.session.copy();
        let client = status.client;
        let selected = self.session.is_client_selected(client);
        let toggle = cx.listener(move |this, _: &ClickEvent, _, cx| {
            this.session.toggle_client(client);
            cx.notify();
        });

        let mut scopes = div().flex().items_center().gap_2();
        for scope in &status.scopes {
            if scope.is_native() {
                scopes = scopes.child(badge(
                    copy.scope_label(scope),
                    if selected { ACCENT } else { FAINT },
                    if selected { ACCENT_WASH } else { CHIP },
                ));
            }
        }

        let top = div()
            .id(format!("client-row-{}", client.as_str()))
            .flex()
            .items_center()
            .gap_3()
            .cursor_pointer()
            .on_click(toggle)
            .child(checkbox(selected))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(WEIGHT_SEMIBOLD)
                                    .child(copy.client_name(client)),
                            )
                            .when(status.configured, |this| {
                                this.child(badge(copy.configured_note().to_owned(), SUCCESS, CHIP))
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(color(MUTED))
                            .child(copy.method_explanation(status.method)),
                    ),
            )
            .child(badge(
                copy.method_badge(status.method).to_owned(),
                method_color(status.method),
                CHIP,
            ))
            .child(scopes);

        let mut row = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_md()
            .bg(color(SURFACE_ALT))
            .border_1()
            .border_color(if selected {
                color(ACCENT)
            } else {
                color(BORDER_SOFT)
            })
            .child(top);

        for scope in status
            .scopes
            .iter()
            .filter(|scope| matches!(scope, Scope::Wsl { .. }))
        {
            let target = Target {
                client,
                scope: scope.clone(),
            };
            let scope_selected = self.session.is_scope_selected(&target);
            let toggle_scope = cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.session.toggle_scope(target.clone());
                cx.notify();
            });
            row = row.child(
                div()
                    .id(format!(
                        "scope-row-{}-{}",
                        client.as_str(),
                        scope_index(scope)
                    ))
                    .flex()
                    .items_center()
                    .gap_2()
                    .pl(px(30.))
                    .cursor_pointer()
                    .on_click(toggle_scope)
                    .child(checkbox(scope_selected))
                    .child(
                        div()
                            .text_xs()
                            .text_color(color(MUTED))
                            .child(copy.scope_label(scope)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(color(FAINT))
                            .child(copy.scope_note(scope)),
                    ),
            );
        }

        if let Some(warning) = copy.client_warning(client) {
            row = row.child(warning_banner(warning));
        }

        row.into_any_element()
    }

    fn uninstalled_row(&self, status: &ClientStatus, copy: Copy) -> AnyElement {
        div()
            .id(format!("client-uninstalled-{}", status.client.as_str()))
            .flex()
            .items_center()
            .gap_3()
            .p_3()
            .rounded_md()
            .bg(color(SURFACE_ALT))
            .border_1()
            .border_color(color(BORDER_SOFT))
            .opacity(0.78)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(WEIGHT_SEMIBOLD)
                            .child(copy.client_name(status.client)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .line_height(px(18.))
                            .text_color(color(MUTED))
                            .child(copy.not_installed_note()),
                    ),
            )
            .child(badge(
                copy.method_badge(status.method).to_owned(),
                FAINT,
                CHIP,
            ))
            .into_any_element()
    }

    fn screen_results(&self, cx: &mut Context<Self>) -> AnyElement {
        let copy = self.session.copy();
        let Some(report) = self.session.state.results.as_ref() else {
            let mut panel = guidance_panel(
                copy.results_empty_title(),
                copy.results_empty_guidance(),
                INFO,
                ACCENT_WASH,
            );
            if self.session.masked_key().is_none() {
                panel = panel.child(
                    div()
                        .text_xs()
                        .line_height(px(19.))
                        .text_color(color(WARN))
                        .child(copy.no_key_guidance()),
                );
            }
            return div()
                .id("screen-results")
                .flex()
                .flex_col()
                .gap_4()
                .max_w(px(980.))
                .child(panel)
                .into_any_element();
        };

        let undo_all = action_button(
            "btn-undo-all",
            ButtonLabel::UndoAll.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.undo_all();
                cx.notify();
            }),
        );
        let back = action_button(
            "btn-back-to-clients",
            ButtonLabel::BackToClients.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.back_to_clients();
                cx.notify();
            }),
        );

        let mut content = div()
            .id("screen-results")
            .flex()
            .flex_col()
            .gap_4()
            .max_w(px(980.));

        for warning in self.session.visible_warnings() {
            content = content.child(warning_banner(warning));
        }

        content = content.child(
            panel()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(div().text_sm().font_weight(WEIGHT_SEMIBOLD).child(
                                    copy.results_summary(
                                        report.configured_count(),
                                        report.failed_count(),
                                        report.manual_count(),
                                    ),
                                ))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(color(MUTED))
                                        .child(copy.undo_note()),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(back)
                                .child(undo_all),
                        ),
                )
                .child(div().h(px(1.)).bg(color(BORDER_SOFT)).my_2())
                .children(
                    report
                        .outcomes
                        .iter()
                        .map(|outcome| self.result_row(outcome, cx)),
                ),
        );

        content.into_any_element()
    }

    fn result_row(&self, outcome: &TargetOutcome, cx: &mut Context<Self>) -> AnyElement {
        let copy = self.session.copy();
        let target = outcome.target.clone();
        let status_color = match outcome.status {
            OutcomeStatus::Configured => SUCCESS,
            OutcomeStatus::NeedsRestart => WARN,
            OutcomeStatus::ManualSteps => INFO,
            OutcomeStatus::AwaitingConfirmation => INFO,
            OutcomeStatus::Failed => DANGER,
            OutcomeStatus::Undone => FAINT,
            OutcomeStatus::Skipped => FAINT,
        };

        let mut actions = div().flex().items_center().gap_2();
        if outcome.status == OutcomeStatus::Failed {
            actions = actions.child(action_button(
                "btn-retry-target",
                ButtonLabel::Retry.text(copy.language),
                false,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.retry_target(target.clone());
                    cx.notify();
                }),
            ));
        }
        if outcome.status == OutcomeStatus::NeedsRestart
            && outcome.target.client.as_str() == "claude-desktop"
        {
            let client = outcome.target.client;
            actions = actions.child(action_button(
                "btn-restart-claude",
                ButtonLabel::RestartClaudeDesktop.text(copy.language),
                false,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.request_restart(client);
                    cx.notify();
                }),
            ));
        }
        if outcome.status == OutcomeStatus::AwaitingConfirmation
            && outcome.target.client.as_str() == "cherry-studio"
        {
            actions = actions.child(action_button(
                "btn-open-cherry",
                ButtonLabel::OpenCherryStudio.text(copy.language),
                false,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.session.request_cherry_confirmation();
                    cx.notify();
                }),
            ));
        }
        if outcome.status == OutcomeStatus::ManualSteps
            && matches!(outcome.target.client.as_str(), "cursor" | "cline")
        {
            let client = outcome.target.client;
            actions = actions.child(action_button(
                "btn-view-steps",
                ButtonLabel::ViewSteps.text(copy.language),
                false,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.open_steps(client);
                    cx.notify();
                }),
            ));
        }
        if outcome.status != OutcomeStatus::Undone {
            let undo_target = outcome.target.clone();
            actions = actions.child(action_button(
                "btn-undo-target",
                ButtonLabel::Undo.text(copy.language),
                false,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.undo_target(undo_target.clone());
                    cx.notify();
                }),
            ));
        }

        div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_md()
            .bg(color(SURFACE_ALT))
            .border_1()
            .border_color(if outcome.status == OutcomeStatus::Failed {
                color(DANGER)
            } else {
                color(BORDER_SOFT)
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(WEIGHT_SEMIBOLD)
                            .child(copy.client_name(outcome.target.client)),
                    )
                    .child(badge(
                        copy.result_status(outcome.status).to_owned(),
                        status_color,
                        CHIP,
                    ))
                    .child(badge(copy.scope_label(&outcome.target.scope), FAINT, CHIP))
                    .child(div().flex_1())
                    .child(actions),
            )
            .child(
                div()
                    .text_xs()
                    .line_height(px(19.))
                    .text_color(color(MUTED))
                    .child(copy.result_next_step(outcome)),
            )
            .when_some(outcome.backup.as_ref(), |this, backup| {
                this.child(
                    div()
                        .text_xs()
                        .text_color(color(FAINT))
                        .child(format!("Backup: {}", backup.path)),
                )
            })
            .into_any_element()
    }

    fn screen_steps(&self, cx: &mut Context<Self>) -> AnyElement {
        let copy = self.session.copy();
        let key = self.session.key_for_copy().map(str::to_owned);
        let model = self
            .session
            .state
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.first_model_id())
            .map(str::to_owned);

        let back = action_button(
            "btn-back-results",
            ButtonLabel::BackToResults.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.back_to_results();
                cx.notify();
            }),
        );
        let back_clients = action_button(
            "btn-steps-back-clients",
            ButtonLabel::BackToClients.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.back_to_clients();
                cx.notify();
            }),
        );

        let mut content = div()
            .id("screen-steps")
            .flex()
            .flex_col()
            .gap_4()
            .max_w(px(980.))
            .child(
                panel().child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(WEIGHT_SEMIBOLD)
                                        .child(copy.steps_intro()),
                                )
                                .child(div().text_xs().text_color(color(MUTED)).child(copy.text(
                                    "这些值不会被写入 Cursor 或 Cline。",
                                    "These values are not written into Cursor or Cline.",
                                ))),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(back_clients)
                                .child(back),
                        ),
                ),
            );

        if key.is_none() {
            content = content.child(guidance_panel(
                copy.text("还没有 Key", "No key yet"),
                copy.steps_no_key(),
                WARN,
                WARN_WASH,
            ));
            return content.into_any_element();
        }

        let key = key.unwrap_or_default();
        let model =
            model.unwrap_or_else(|| copy.text("等待模型清单", "Waiting for catalog").to_owned());

        let values = panel()
            .child(
                div()
                    .text_sm()
                    .font_weight(WEIGHT_SEMIBOLD)
                    .child(copy.text("要填的值", "Values to enter")),
            )
            .child(value_row(
                copy,
                copy.base_url_label(),
                STEPS_BASE_URL.to_owned(),
                STEPS_BASE_URL.to_owned(),
                "btn-copy-base-url",
            ))
            .child(value_row(
                copy,
                copy.key_label(),
                self.session
                    .masked_key()
                    .unwrap_or_else(|| "••••••••".to_owned()),
                key.clone(),
                "btn-copy-key",
            ))
            .child(value_row(
                copy,
                copy.model_label(),
                model.clone(),
                model.clone(),
                "btn-copy-model",
            ))
            .child(
                div()
                    .text_xs()
                    .line_height(px(18.))
                    .text_color(color(FAINT))
                    .child(copy.key_storage_note()),
            );

        let steps_focus = self.session.state.steps_focus;
        let cursor_active =
            steps_focus.is_none() || steps_focus == Some(ClientId::from_static("cursor"));
        let cline_active =
            steps_focus.is_none() || steps_focus == Some(ClientId::from_static("cline"));

        content
            .child(values)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .child(step_card(
                        copy,
                        "Cursor",
                        &copy.cursor_steps(),
                        cursor_active,
                        cx,
                        ClientId::from_static("cursor"),
                    ))
                    .child(step_card(
                        copy,
                        "Cline",
                        &copy.cline_steps(),
                        cline_active,
                        cx,
                        ClientId::from_static("cline"),
                    )),
            )
            .into_any_element()
    }

    fn screen_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let copy = self.session.copy();
        let state = &self.session.state;

        let change_key = action_button(
            "btn-change-key",
            ButtonLabel::ChangeKey.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.set_screen(Screen::Key);
                cx.notify();
            }),
        );
        let sync_now = action_button(
            "btn-sync-now",
            ButtonLabel::SyncNow.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.sync_models_now();
                cx.notify();
            }),
        );
        let check_updates = action_button(
            "btn-check-updates",
            ButtonLabel::CheckForUpdates.text(copy.language),
            false,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.check_for_updates();
                cx.notify();
            }),
        );

        let toggle_sync = toggle_row(
            copy,
            "toggle-sync-models",
            copy.settings_sync_heading(),
            state.settings.sync_new_models,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.toggle_sync_new_models();
                cx.notify();
            }),
        );
        let toggle_update = toggle_row(
            copy,
            "toggle-auto-update",
            copy.text("自动更新", "Automatic updates"),
            state.settings.auto_update,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.toggle_auto_update();
                cx.notify();
            }),
        );

        let mut language = div().flex().items_center().gap_2();
        for setting in [
            LanguageSetting::System,
            LanguageSetting::English,
            LanguageSetting::Chinese,
        ] {
            let active = state.language_setting == setting;
            language = language.child(
                div()
                    .id(format!("language-{}", language_setting_name(setting)))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(if active {
                        color(ACCENT_WASH)
                    } else {
                        color(SURFACE_ALT)
                    })
                    .border_1()
                    .border_color(if active {
                        color(ACCENT)
                    } else {
                        color(BORDER_SOFT)
                    })
                    .cursor_pointer()
                    .text_xs()
                    .font_weight(if active {
                        WEIGHT_SEMIBOLD
                    } else {
                        WEIGHT_REGULAR
                    })
                    .text_color(if active { color(TEXT) } else { color(MUTED) })
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.session.set_language_setting(setting);
                        cx.notify();
                    }))
                    .child(copy.language_setting_label(setting)),
            );
        }

        let key_section = panel()
            .child(section_heading(
                copy,
                copy.settings_key_heading(),
                if self.session.masked_key().is_some() {
                    Some((copy.settings_key_present().to_owned(), SUCCESS))
                } else {
                    Some((copy.settings_key_missing().to_owned(), WARN))
                },
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div().text_sm().text_color(color(MUTED)).child(
                            self.session
                                .masked_key()
                                .unwrap_or_else(|| copy.text("未填写", "Not set").to_owned()),
                        ),
                    )
                    .child(change_key),
            )
            .child(
                div()
                    .text_xs()
                    .line_height(px(18.))
                    .text_color(color(FAINT))
                    .child(copy.key_storage_note()),
            );

        let sync_section = panel()
            .child(section_heading(copy, copy.settings_sync_heading(), None))
            .child(toggle_sync)
            .child(
                div()
                    .text_xs()
                    .text_color(color(MUTED))
                    .child(copy.settings_sync_note()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .text_xs()
                            .text_color(color(FAINT))
                            .child(copy.settings_sync_last(state.settings.last_sync.as_deref())),
                    )
                    .child(sync_now),
            );

        let update_section = panel()
            .child(section_heading(copy, copy.settings_update_heading(), None))
            .child(toggle_update)
            .child(
                div()
                    .text_xs()
                    .line_height(px(18.))
                    .text_color(color(MUTED))
                    .child(copy.settings_update_note()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .text_xs()
                            .text_color(color(FAINT))
                            .child(copy.update_state(&state.settings.update)),
                    )
                    .child(check_updates),
            );

        let mut backups = div().flex().flex_col().gap_2();
        if state.status.backups.is_empty() {
            backups = backups.child(
                div()
                    .text_xs()
                    .text_color(color(MUTED))
                    .child(copy.backup_empty()),
            );
        } else {
            for backup in &state.status.backups {
                let target = Target::native(backup.client);
                backups = backups.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .p_3()
                        .rounded_md()
                        .bg(color(SURFACE_ALT))
                        .border_1()
                        .border_color(color(BORDER_SOFT))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(WEIGHT_SEMIBOLD)
                                        .child(copy.client_name(backup.client)),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(color(MUTED))
                                        .child(format!("{} · {}", backup.created_at, backup.path)),
                                ),
                        )
                        .child(action_button(
                            "btn-restore-backup",
                            ButtonLabel::Undo.text(copy.language),
                            false,
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.session.undo_target(target.clone());
                                cx.notify();
                            }),
                        )),
                );
            }
        }
        let backups_section = panel()
            .child(section_heading(copy, copy.settings_backup_heading(), None))
            .child(backups);

        let language_section = panel()
            .child(section_heading(
                copy,
                copy.settings_language_heading(),
                None,
            ))
            .child(language)
            .child(
                div()
                    .text_xs()
                    .text_color(color(MUTED))
                    .child(copy.language_current(state.language)),
            );

        let mut about = div().flex().flex_col().gap_2();
        about = about.child(
            div()
                .text_sm()
                .font_weight(WEIGHT_SEMIBOLD)
                .child(format!("Alloto Desktop {}", copy.about_version())),
        );
        for line in copy.about_lines() {
            about = about.child(
                div()
                    .text_xs()
                    .line_height(px(18.))
                    .text_color(color(MUTED))
                    .child(line),
            );
        }
        let about_section = panel()
            .child(section_heading(copy, copy.settings_about_heading(), None))
            .child(about);

        let mut content = div()
            .id("screen-settings")
            .flex()
            .flex_col()
            .gap_4()
            .max_w(px(980.))
            .child(key_section)
            .child(sync_section)
            .child(update_section)
            .child(backups_section)
            .child(language_section)
            .child(about_section);

        if let Some(notice) = &state.settings.notice {
            content = content.child(guidance_panel(
                copy.text("提示", "Notice"),
                notice,
                INFO,
                ACCENT_WASH,
            ));
        }
        content.into_any_element()
    }
}

impl Focusable for AllotoApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for AllotoApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let copy = self.session.copy();
        self.shell(copy, cx)
    }
}

fn screen_number(screen: Screen) -> &'static str {
    match screen {
        Screen::Key => "1",
        Screen::Clients => "2",
        Screen::Results => "3",
        Screen::Steps => "4",
        Screen::Settings => "S",
    }
}

fn screen_hint(current: Screen, screen: Screen, copy: Copy) -> &'static str {
    match (current, screen) {
        (_, Screen::Key) => copy.text("Key", "Key"),
        (Screen::Key, Screen::Clients) => copy.text("先验证", "Validate first"),
        (_, Screen::Clients) => copy.text("安装", "Install"),
        (Screen::Results, Screen::Results) => copy.text("看结果", "Results"),
        (_, Screen::Results) => copy.text("结果", "Results"),
        (_, Screen::Steps) => copy.text("手动", "Manual"),
        (_, Screen::Settings) => copy.text("偏好", "Prefs"),
    }
}

fn method_color(method: super::contract::ConfigureMethod) -> u32 {
    match method {
        super::contract::ConfigureMethod::Automatic => SUCCESS,
        super::contract::ConfigureMethod::AutomaticRestart => WARN,
        super::contract::ConfigureMethod::Confirm => INFO,
        super::contract::ConfigureMethod::Steps => INFO,
    }
}

fn panel() -> Div {
    div()
        .flex()
        .flex_col()
        .gap_3()
        .p_5()
        .rounded_lg()
        .bg(color(SURFACE))
        .border_1()
        .border_color(color(BORDER))
}

fn action_button(
    id: &'static str,
    label: String,
    primary: bool,
    handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let background = if primary { color(ACCENT) } else { color(CHIP) };
    let foreground = if primary { color(APP_BG) } else { color(TEXT) };
    let border = if primary {
        color(ACCENT)
    } else {
        color(BORDER)
    };
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .flex()
        .items_center()
        .justify_center()
        .h(px(34.))
        .px_4()
        .rounded_md()
        .bg(background)
        .border_1()
        .border_color(border)
        .text_xs()
        .font_weight(WEIGHT_SEMIBOLD)
        .text_color(foreground)
        .cursor_pointer()
        .hover(move |style| {
            style.bg(if primary {
                color(ACCENT_DEEP)
            } else {
                color(SURFACE_ALT)
            })
        })
        .on_click(handler)
        .child(label)
        .into_any_element()
}

fn badge(label: impl Into<String>, tone: u32, wash: u32) -> AnyElement {
    div()
        .px_2()
        .py_1()
        .rounded_md()
        .bg(color(wash))
        .border_1()
        .border_color(color(tone))
        .text_xs()
        .font_weight(WEIGHT_MEDIUM)
        .text_color(color(tone))
        .child(label.into())
        .into_any_element()
}

fn dot(tone: u32) -> AnyElement {
    div()
        .size(px(7.))
        .rounded_md()
        .bg(color(tone))
        .into_any_element()
}

fn checkbox(checked: bool) -> AnyElement {
    div()
        .size(px(18.))
        .flex()
        .items_center()
        .justify_center()
        .rounded_md()
        .border_1()
        .border_color(if checked {
            color(ACCENT)
        } else {
            color(BORDER)
        })
        .bg(if checked {
            color(ACCENT)
        } else {
            color(SURFACE_ALT)
        })
        .text_xs()
        .font_weight(WEIGHT_BOLD)
        .text_color(color(APP_BG))
        .when(checked, |this| this.child("✓"))
        .into_any_element()
}

fn warning_banner(text: String) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap_3()
        .p_3()
        .rounded_md()
        .bg(color(WARN_WASH))
        .border_1()
        .border_color(color(WARN))
        .child(
            div()
                .size(px(20.))
                .flex()
                .items_center()
                .justify_center()
                .rounded_md()
                .bg(color(WARN))
                .text_xs()
                .font_weight(WEIGHT_BOLD)
                .text_color(color(APP_BG))
                .child("!"),
        )
        .child(
            div()
                .flex_1()
                .text_xs()
                .line_height(px(19.))
                .text_color(color(TEXT))
                .child(text),
        )
        .into_any_element()
}

fn guidance_panel(title: &str, body: &str, tone: u32, wash: u32) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_4()
        .rounded_md()
        .bg(color(wash))
        .border_1()
        .border_color(color(tone))
        .child(
            div()
                .text_sm()
                .font_weight(WEIGHT_SEMIBOLD)
                .text_color(color(tone))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_xs()
                .line_height(px(19.))
                .text_color(color(TEXT))
                .child(body.to_owned()),
        )
}

fn error_panel(copy: Copy, issue: &super::contract::Issue) -> AnyElement {
    let error = copy.error(issue);
    let mut panel = guidance_panel(&error.title, &error.guidance, DANGER, DANGER_WASH);
    if let Some(original) = &error.original {
        panel = panel.child(
            div()
                .text_xs()
                .text_color(color(MUTED))
                .child(format!("{}: {original}", copy.text("原文", "Original"))),
        );
    }
    panel.into_any_element()
}

fn section_heading(_copy: Copy, title: &str, status: Option<(String, u32)>) -> AnyElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .text_sm()
                .font_weight(WEIGHT_SEMIBOLD)
                .child(title.to_owned()),
        )
        .when_some(status, |this, (label, tone)| {
            this.child(div().text_xs().text_color(color(tone)).child(label))
        })
        .into_any_element()
}

fn toggle_row(
    copy: Copy,
    id: &'static str,
    label: &str,
    value: bool,
    handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .child(
            div()
                .text_sm()
                .text_color(color(TEXT))
                .child(label.to_owned()),
        )
        .child(
            div()
                .id(id)
                .flex()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .on_click(handler)
                .child(
                    div()
                        .text_xs()
                        .text_color(color(if value { SUCCESS } else { FAINT }))
                        .child(if value {
                            copy.text("开", "ON").to_owned()
                        } else {
                            copy.text("关", "OFF").to_owned()
                        }),
                )
                .child(
                    div()
                        .w(px(38.))
                        .h(px(20.))
                        .rounded_md()
                        .bg(if value { color(ACCENT) } else { color(CHIP) })
                        .border_1()
                        .border_color(if value { color(ACCENT) } else { color(BORDER) })
                        .flex()
                        .items_center()
                        .when(value, |this| this.justify_end())
                        .when(!value, |this| this.justify_start())
                        .p(px(2.))
                        .child(div().size(px(14.)).rounded_md().bg(if value {
                            color(APP_BG)
                        } else {
                            color(MUTED)
                        })),
                ),
        )
        .into_any_element()
}

fn value_row(
    copy: Copy,
    label: &str,
    display_value: String,
    clipboard_value: String,
    id: &'static str,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .p_3()
        .rounded_md()
        .bg(color(SURFACE_ALT))
        .border_1()
        .border_color(color(BORDER_SOFT))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .font_weight(WEIGHT_SEMIBOLD)
                        .text_color(color(MUTED))
                        .child(label.to_owned()),
                )
                .child(div().text_sm().text_color(color(TEXT)).child(display_value)),
        )
        .child(action_button(
            id,
            ButtonLabel::Copy.text(copy.language),
            false,
            move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                cx.write_to_clipboard(ClipboardItem::new_string(clipboard_value.clone()));
            },
        ))
        .into_any_element()
}

fn step_card(
    copy: Copy,
    title: &str,
    steps: &[&'static str],
    active: bool,
    cx: &mut Context<AllotoApp>,
    client: ClientId,
) -> AnyElement {
    let mut list = div().flex().flex_col().gap_2();
    for (index, step) in steps.iter().enumerate() {
        list = list.child(
            div()
                .flex()
                .items_start()
                .gap_2()
                .child(
                    div()
                        .size(px(20.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded_md()
                        .bg(if active {
                            color(ACCENT_WASH)
                        } else {
                            color(CHIP)
                        })
                        .text_xs()
                        .font_weight(WEIGHT_BOLD)
                        .text_color(if active { color(ACCENT) } else { color(MUTED) })
                        .child(format!("{}", index + 1)),
                )
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .line_height(px(19.))
                        .text_color(color(MUTED))
                        .child((*step).to_owned()),
                ),
        );
    }

    panel()
        .flex_1()
        .min_w(px(0.))
        .border_color(if active { color(ACCENT) } else { color(BORDER) })
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_base()
                        .font_weight(WEIGHT_BOLD)
                        .child(title.to_owned()),
                )
                .child(badge(
                    copy.text("手动", "Manual"),
                    if active { INFO } else { FAINT },
                    CHIP,
                )),
        )
        .child(list)
        .child(div().text_xs().text_color(color(FAINT)).child(copy.text(
            "不会改动这个客户端的配置。",
            "This client's configuration is not changed.",
        )))
        .child(
            div()
                .id(format!("steps-{}", client.as_str()))
                .flex()
                .items_center()
                .gap_2()
                .text_xs()
                .text_color(color(FAINT))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.set_steps_focus(client);
                    cx.notify();
                }))
                .child(copy.text("聚焦这一家", "Focus this client")),
        )
        .into_any_element()
}

fn scope_index(scope: &Scope) -> String {
    match scope {
        Scope::Native => "native".to_owned(),
        Scope::Wsl { distro } => sanitize(distro),
    }
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '-'
            }
        })
        .collect()
}

fn language_setting_name(setting: LanguageSetting) -> &'static str {
    match setting {
        LanguageSetting::System => "system",
        LanguageSetting::English => "english",
        LanguageSetting::Chinese => "chinese",
    }
}

fn mask_input(value: &str) -> String {
    let characters: Vec<char> = value.chars().collect();
    if characters.len() <= 8 {
        return "•".repeat(characters.len().max(4));
    }
    let head: String = characters.iter().take(3).collect();
    let tail: String = characters.iter().rev().take(4).rev().collect();
    format!("{head}••••{tail}")
}
