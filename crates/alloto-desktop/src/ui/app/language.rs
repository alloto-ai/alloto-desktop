//! Use the same compact and keyboard-accessible language picker on the first
//! launch screen and in Settings. Locale names are always in their own script.
use super::*;
use gpui::{Anchor, anchored};

const TRIGGER: &str = "language-picker";

fn option_id(setting: LanguageSetting) -> String {
    format!("language-{}", setting.preference())
}

impl AllotoApp {
    fn language_label(&self, look: Look, setting: LanguageSetting) -> Div {
        let language = setting.resolve(self.session.state.system_language);
        let label = div()
            .relative()
            .flex()
            .flex_none()
            .items_center()
            .whitespace_nowrap();
        if setting != LanguageSetting::System {
            return label.font(sans(language)).child(language.name());
        }

        // The prefix follows the UI. The native name can use a different script.
        let prefix = look.copy.language_setting_label(setting);
        let detail = format!(" · {}", language.name());
        label
            .debug_selector(|| format!("language-label-{prefix}{detail}"))
            .child(prefix)
            .child(
                div()
                    .font(sans(language))
                    .font_weight(WEIGHT_REGULAR)
                    .text_color(color(look.theme.muted))
                    .child(detail),
            )
    }

    pub(super) fn language_picker(
        &self,
        look: Look,
        gate: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let setting = self.session.state.language_setting;
        let shown = if gate {
            look.copy.language.setting()
        } else {
            setting
        };
        let theme = look.theme;
        self.tap(TRIGGER, cx)
            .surface(
                theme,
                7.,
                Some(theme.active_bg),
                cx.listener(move |this, _: &ClickEvent, window, cx| {
                    if this.language_menu_open {
                        this.close_language_menu(window, cx);
                    } else {
                        this.language_menu_open = true;
                        window.focus(&this.focus_for(&option_id(setting), cx), cx);
                        cx.notify();
                    }
                }),
            )
            .flex()
            .flex_none()
            .items_center()
            .h(px(30.))
            .px(px(11.))
            .border_1()
            .border_color(color(theme.input_line))
            .bg(color(theme.card))
            .child(widgets::enter(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .text_size(px(12.5))
                    .child(icon(assets::ICON_GLOBE, 14., color(theme.text)))
                    .child(self.language_label(look, shown).font_weight(WEIGHT_MEDIUM))
                    .child(icon(assets::ICON_CHEVRON_DOWN, 12., color(theme.text))),
                shown.preference(),
                motion::SWAP_MS,
                0.,
            ))
            .into_any_element()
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
        // The focus probe is inset by the trigger's 1px border.
        let bounds = bounds.dilate(px(1.));
        let theme = look.theme;
        let (selected_bg, shadow) = if theme.dark {
            (theme.line, color(0).opacity(0.5))
        } else {
            (theme.active_bg, color(theme.text).opacity(0.14))
        };
        let mut list = div()
            .id("language-menu")
            .debug_selector(|| "language-menu".to_owned())
            .occlude()
            .w(px(240.))
            .rounded(px(10.))
            .bg(color(theme.card))
            .border_1()
            .border_color(color(theme.line))
            .shadow(vec![
                BoxShadow::new(px(0.), px(10.), shadow.into()).blur_radius(px(30.)),
            ])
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
            list = list.child(
                self.tap(option_id(setting), cx)
                    .surface(
                        theme,
                        6.,
                        (!active).then_some(theme.active_bg),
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
                    .text_size(px(13.))
                    .child(self.language_label(look, setting))
                    .when(active, |row| {
                        row.bg(color(selected_bg)).child(
                            icon(assets::ICON_CHECK, 14., color(theme.accent_text)).relative(),
                        )
                    }),
            );
            if setting == LanguageSetting::System {
                list = list.child(div().mx(px(10.)).my(px(5.)).h(px(1.)).bg(color(theme.line)));
            }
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
