//! The key in use and the models it can reach.

use super::widgets::*;
use super::*;

impl AllotoApp {
    pub(super) fn connection_page(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let copy = look.copy;
        page_column()
            .child(
                page_header("")
                    .child(
                        self.button(
                            Button::quiet("btn-back-settings", look.label(ButtonLabel::Back))
                                .icon(assets::ICON_ARROW_LEFT),
                            look,
                            cx,
                            |this, _, cx| this.open_screen(Screen::Settings, cx),
                        ),
                    )
                    .child(page_title(copy.settings_key_and_models())),
            )
            .children(
                self.session
                    .connection_notice()
                    .map(|text| notice_bar(Tone::Warn, text.to_owned(), "connection-notice", look)),
            )
            .children(
                self.session
                    .key_message()
                    .map(|(tone, text)| notice_bar(tone, text, "connection-key-status", look)),
            )
            .child(self.key_card(look, cx))
            .child(self.models_card(look, cx))
            .into_any_element()
    }

    fn key_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let session = &self.session;
        let busy = session.key_entry_is_pending();
        card(theme)
            .rounded(px(10.))
            .child(
                row(theme, true, 60.)
                    .gap(px(10.))
                    .child(row_text(copy.key_label(), None, theme))
                    .children(session.masked_key().map(|mask| {
                        div()
                            .font(mono())
                            .text_size(px(13.))
                            .text_color(color(theme.muted))
                            .mr(px(4.))
                            .child(mask)
                    }))
                    .when(session.can_remove_saved_key(), |this| {
                        this.child(
                            self.button(
                                Button::outline(
                                    "btn-remove-key",
                                    look.label(ButtonLabel::RemoveKey),
                                )
                                .enabled(!busy),
                                look,
                                cx,
                                |this, _, cx| this.start_key_remove(cx),
                            ),
                        )
                    })
                    .child(
                        self.button(
                            Button::outline("btn-change-key", look.label(ButtonLabel::ChangeKey))
                                .enabled(!busy),
                            look,
                            cx,
                            |this, _, cx| {
                                this.session.change_key();
                                this.session.enter_key_by_hand();
                                cx.notify();
                            },
                        ),
                    ),
            )
            .child(
                row(theme, false, 60.)
                    .debug_selector(|| "key-storage-note".to_owned())
                    .child(row_text(
                        if session.remember_key_available() {
                            copy.remember_label()
                        } else {
                            copy.key_storage_heading()
                        },
                        Some(session.connected_key_storage_line()),
                        theme,
                    ))
                    .when(session.remember_key_available(), |this| {
                        this.child(switch_face(
                            self.tap("toggle-remember-key", cx).surface(
                                theme,
                                10.,
                                None,
                                cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.toggle_remember(cx);
                                }),
                            ),
                            "toggle-remember-key",
                            session.remember_key_on(),
                            theme,
                        ))
                    }),
            )
            .into_any_element()
    }

    /// Turning remembering on for a key that is in use also stores it, so the
    /// switch does what it says without a second visit to the key field.
    fn toggle_remember(&mut self, cx: &mut Context<Self>) {
        self.session.toggle_remember_key();
        if let Some(job) = self.session.begin_remembered_key_save() {
            self.run_key_job(job, cx);
        }
        cx.notify();
    }

    fn models_card(&self, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let session = &self.session;
        let refresh = session
            .capabilities()
            .sync_models
            .then(|| self.models_refresh("btn-sync-now", look, cx));
        let models = session
            .state
            .catalog
            .iter()
            .flat_map(|catalog| &catalog.models)
            .map(|model| {
                div()
                    .w(gpui::relative(0.5))
                    .pr(px(24.))
                    .truncate()
                    .font(mono())
                    .text_size(px(13.))
                    .line_height(px(34.))
                    .text_color(color(theme.soft))
                    .child(model.id.clone())
            });
        card(theme)
            .rounded(px(10.))
            .child(
                card_header(copy.models_heading(), session.model_count(), look)
                    .pr(px(10.))
                    .child(div().flex_1())
                    .children(refresh),
            )
            .child(
                div()
                    .debug_selector(|| "key-model-list".to_owned())
                    .flex()
                    .flex_wrap()
                    .pl(px(18.))
                    .py(px(8.))
                    .children(models),
            )
            .into_any_element()
    }
}
