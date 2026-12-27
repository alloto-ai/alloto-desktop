//! The values to fill in by hand for clients Alloto does not write.

use super::widgets::*;
use super::*;

/// Horizontal padding inside each manual-step tab, so every pair of labels
/// gets the same visible gap regardless of how long each name is.
const TAB_PADDING: f32 = 5.;
const CONTENT_PADDING: f32 = 32.;
const HEADER_GAP: f32 = 8.;
const BACK_BUTTON: f32 = 30.;
const BACK_PULL: f32 = 8.;
const TAB_CONTROL_PADDING: f32 = 4.;
const STEP_TABS: [(&str, &str, &str); 5] = [
    ("cursor", "Cursor", "cursor"),
    ("cline", "Cline", "cline"),
    ("openhands", "OpenHands", "openhands"),
    ("zoo-code", "Zoo Code", "zoo-code"),
    ("qoder", "Qoder", "qoder"),
];

impl AllotoApp {
    pub(super) fn steps_page(
        &self,
        look: Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let client = self.session.steps_client();
        let config = self.session.manual_config();
        let tab_widths: Vec<f32> = STEP_TABS
            .iter()
            .map(|(_, label, _)| {
                text_width(window, copy.language, label, 12., WEIGHT_REGULAR).ceil()
                    + 2. * TAB_PADDING
            })
            .collect();
        let segments_width = TAB_CONTROL_PADDING + tab_widths.iter().sum::<f32>();
        let viewport_width: f32 = window.viewport_size().width.into();
        let content_width = (viewport_width - SIDEBAR_WIDTH - 2. * CONTENT_PADDING).max(0.);
        let fixed_header = (BACK_BUTTON - BACK_PULL) + 2. * HEADER_GAP + segments_width;
        let available_title = (content_width - fixed_header).max(0.);
        // Keep the title consistent across the five tabs: show the client
        // names only when the longest one fits, otherwise just the page name.
        let widest_title = STEP_TABS
            .iter()
            .map(|(_, _, id)| {
                text_width(
                    window,
                    copy.language,
                    &copy.manual_title(ClientId::from_static(id)),
                    22.,
                    WEIGHT_SEMIBOLD,
                )
            })
            .fold(0.0, f32::max);
        let client_fits = widest_title + 1. <= available_title;
        let title = copy.manual_heading(client, client_fits);
        let stack =
            text_width(window, copy.language, &title, 22., WEIGHT_SEMIBOLD) + 1. > available_title;
        let title_selector = if client_fits {
            "steps-title-specific"
        } else {
            "steps-title-generic"
        };
        let steps: Vec<Div> = copy
            .manual_steps(client)
            .into_iter()
            .enumerate()
            .map(|(index, (text, field))| {
                let value = field.zip(config.as_ref().ok()).map(|(field, config)| {
                    self.value_box(field, config.value(field).to_owned(), look, cx)
                });
                div()
                    .debug_selector(move || format!("steps-step-{}", index + 1))
                    .flex()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex_none()
                            .size(px(22.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded_full()
                            .border_1()
                            .border_color(color(theme.input_line))
                            .font(mono())
                            .text_size(px(12.))
                            .text_color(color(theme.soft))
                            .child((index + 1).to_string()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .flex()
                            .flex_col()
                            .gap(px(10.))
                            .child(div().line_height(px(22.)).child(text))
                            .children(value),
                    )
            })
            .collect();

        page_column()
            .child(
                page_header("")
                    .gap(px(HEADER_GAP))
                    .when(stack, |row| row.flex_wrap())
                    .child(div().ml(px(-BACK_PULL)).child(self.icon_button(
                        "btn-back-to-clients",
                        ButtonLabel::Back,
                        icon(assets::ICON_ARROW_LEFT, 18., color(theme.muted)).into_any_element(),
                        look,
                        cx,
                        |this, _, cx| this.leave_steps(cx),
                    )))
                    .child(
                        page_title(title)
                            .debug_selector(move || title_selector.to_owned())
                            .when(!stack, |title| title.flex_1())
                            .when(stack, |title| {
                                title.w(px(content_width - BACK_BUTTON - HEADER_GAP))
                            }),
                    )
                    .child(self.segments_sized(
                        "steps",
                        &STEP_TABS,
                        &tab_widths,
                        Some(client.as_str()),
                        look,
                        cx,
                        |this, client, _| {
                            this.session.set_steps_focus(ClientId::from_static(client));
                        },
                    )),
            )
            .children(config.as_ref().err().map(|reason| {
                notice_bar(
                    Tone::Warn,
                    copy.manual_copy_unavailable(*reason).combined(),
                    "steps-unavailable",
                    look,
                )
            }))
            .child(
                card(theme)
                    .rounded(px(10.))
                    .px(px(20.))
                    .py(px(22.))
                    .gap(px(20.))
                    .children(steps),
            )
            .child(div().flex().justify_end().child(self.button(
                Button::primary("btn-steps-done", look.label(ButtonLabel::FilledIn)),
                look,
                cx,
                |this, _, cx| this.leave_steps(cx),
            )))
            .into_any_element()
    }

    fn leave_steps(&mut self, cx: &mut Context<Self>) {
        self.session.back_to_clients();
        cx.notify();
    }

    fn value_box(
        &self,
        field: ManualField,
        value: String,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let copied = self.copied == Some(field);
        let (label, mark) = if copied {
            (ButtonLabel::Copied, assets::ICON_CHECK)
        } else {
            (ButtonLabel::Copy, assets::ICON_COPY)
        };
        let id = match field {
            ManualField::BaseUrl => "btn-copy-base-url",
            ManualField::Key => "btn-copy-key",
            ManualField::Model => "btn-copy-model",
        };
        div()
            .flex()
            .items_center()
            .gap(px(12.))
            .rounded(px(8.))
            .border_1()
            .border_color(color(theme.line))
            .bg(color(theme.app_bg))
            .py(px(6.))
            .pr(px(6.))
            .pl(px(14.))
            .child(hint(copy.field_label(field), theme).flex_none().w(px(74.)))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .truncate()
                    .font(mono())
                    .text_size(px(13.))
                    .child(value),
            )
            .child(self.button(
                Button::outline(id, look.label(label)).icon(mark),
                look,
                cx,
                move |this, _, cx| this.copy_value(field, cx),
            ))
            .into_any_element()
    }

    /// Copy one value and say so on its button for a moment.
    fn copy_value(&mut self, field: ManualField, cx: &mut Context<Self>) {
        let copied = self.session.copy_manual_value(field, |value| {
            cx.write_to_clipboard(ClipboardItem::new_string(value.to_owned()));
        });
        if copied.is_err() {
            cx.notify();
            return;
        }
        self.copied = Some(field);
        self.copies += 1;
        let copy = self.copies;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(motion::COPIED_MS))
                .await;
            let _ = this.update(cx, |this, cx| {
                // A later copy restarts the message.
                if this.copies == copy {
                    this.copied = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }
}
