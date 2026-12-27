//! Use the same compact and keyboard-accessible language picker on the first
//! launch screen and in Settings. Locale names are always in their own script.
use super::*;
use gpui::{Anchor, anchored};

const TRIGGER: &str = "language-picker";

fn option_id(setting: LanguageSetting) -> String {
    format!("language-{}", setting.preference())
}

impl AllotoApp {
    pub(super) fn language_picker(
        &self,
        look: Look,
        gate: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let setting = self.session.state.language_setting;
        let label = if gate {
            look.copy.language.name()
        } else {
            look.copy.language_setting_label(setting)
        };
        self.button(
            Button::outline(TRIGGER, label).icon_after(assets::ICON_CHEVRON_DOWN),
            look,
            cx,
            move |this, window, cx| {
                if this.language_menu_open {
                    this.close_language_menu(window, cx);
                } else {
                    this.language_menu_open = true;
                    window.focus(&this.focus_for(&option_id(setting), cx), cx);
                    cx.notify();
                }
            },
        )
    }

    fn close_language_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.language_menu_open = false;
        window.focus(&self.focus_for(TRIGGER, cx), cx);
        cx.notify();
    }

    pub(super) fn move_language_focus(
        &self,
        step: isize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.language_menu_open {
            return false;
        }
        let options = LanguageSetting::ALL;
        let current = options
            .iter()
            .position(|setting| self.focus_for(&option_id(*setting), cx).is_focused(window))
            .unwrap_or(0);
        let index = (current as isize + step).rem_euclid(options.len() as isize) as usize;
        window.focus(&self.focus_for(&option_id(options[index]), cx), cx);
        cx.notify();
        true
    }

    pub(super) fn language_menu_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.language_menu_open {
            return;
        }
        match event.keystroke.key.as_str() {
            "escape" => self.close_language_menu(window, cx),
            "up" => {
                self.move_language_focus(-1, window, cx);
            }
            "down" => {
                self.move_language_focus(1, window, cx);
            }
            _ => return,
        }
        cx.stop_propagation();
    }

    pub(super) fn language_menu(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.language_menu_open {
            return None;
        }
        let (bounds, _) = self.focus_tracking.bounds_for(TRIGGER)?;
        let Look { copy, theme } = look;
        let mut list = div()
            .id("language-menu")
            .occlude()
            .w(px(212.))
            .max_h(px(360.))
            .overflow_y_scroll()
            .rounded(px(10.))
            .bg(color(theme.card))
            .border_1()
            .border_color(color(theme.line))
            .shadow_lg()
            .p(px(5.))
            .on_mouse_down_out(cx.listener(
                move |this, event: &gpui::MouseDownEvent, window, cx| {
                    if !bounds.contains(&event.position) {
                        this.close_language_menu(window, cx);
                    }
                },
            ));
        for &setting in LanguageSetting::ALL {
            let active = setting == self.session.state.language_setting;
            let language = setting.resolve(copy.language);
            list = list.child(
                self.tap(option_id(setting), cx)
                    .surface(
                        theme,
                        6.,
                        Some(theme.active_bg),
                        cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.session.set_language_setting(setting);
                            this.close_language_menu(window, cx);
                        }),
                    )
                    .flex()
                    .h(px(32.))
                    .items_center()
                    .justify_between()
                    .px(px(10.))
                    .font(sans(language))
                    .text_size(px(13.))
                    .child(div().relative().child(copy.language_setting_label(setting)))
                    .when(active, |row| {
                        row.child(
                            icon(assets::ICON_CHECK, 14., color(theme.accent_text)).relative(),
                        )
                    }),
            );
        }
        Some(
            anchored()
                .anchor(Anchor::TopRight)
                .attach(bounds, Anchor::BottomRight)
                .offset(point(px(0.), px(5.)))
                .snap_to_window_with_margin(px(8.))
                .child(list)
                .into_any_element(),
        )
    }
}
