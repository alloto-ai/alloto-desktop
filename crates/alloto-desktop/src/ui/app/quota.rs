//! A verified connection owns a single refresh loop. The quota is never
//! persisted and a transport failure cannot affect the model catalog.
use super::super::copy::message;
use super::*;
use alloto_core::models::{QuotaWindow, SubscriptionQuota};
use jiff::{Timestamp, tz::TimeZone};

const SUMMARY: f32 = 38.;
const GAP: f32 = 12.;
const STATUS: f32 = 1. + 12. + 18.;
const CONSOLE_BOTTOM: f32 = 14. + STATUS + GAP;
const ROW: f32 = 56.;
const NOTICE: f32 = 52.;
const META: f32 = 18.;
const REFRESH: u64 = 60;
const MAX_STALE: i64 = 300;

#[derive(Default)]
pub(super) struct SidebarQuota {
    source: Option<(u64, u64)>,
    data: Option<SubscriptionQuota>,
    failed: bool,
    busy: bool,
    folded: bool,
    flyout: bool,
    // Cancelling a timer never detaches the next poll. An already running
    // blocking request can finish, but cannot deliver to a different key.
    refresh: Option<gpui::Task<()>>,
    update_height: Rc<Cell<Pixels>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Layout {
    Expanded,
    Summary,
    Shared,
}

fn fit(height: f32, update: f32, details: f32, folded: bool) -> Layout {
    // Same fixed dimensions as the three navigation rows and footer in app.rs.
    // Keep both 20px gaps around the flexible spacer, even at its minimum.
    let nav = SIDEBAR_TOP + 21. + 20. + NAV_HEIGHT * 3. + NAV_GAP * 2. + 40.;
    let free = height - nav - CONSOLE_BOTTOM - NAV_HEIGHT - update - GAP;
    if free < SUMMARY {
        Layout::Shared
    } else if folded || free < details {
        Layout::Summary
    } else {
        Layout::Expanded
    }
}

fn now() -> i64 {
    Timestamp::now().as_second()
}

fn local(copy: Copy, seconds: i64, date: bool) -> String {
    Timestamp::from_second(seconds)
        .map(|t| {
            let zone = TimeZone::system();
            let local = t.to_zoned(zone.clone());
            let show_date = date && local.date() != Timestamp::now().to_zoned(zone).date();
            let time = local.strftime("%H:%M").to_string();
            if show_date {
                let month = local.strftime("%m").to_string();
                let day = local.strftime("%d").to_string();
                message!(copy, "desktop-quota-date", day, month, time)
            } else {
                time
            }
        })
        .unwrap_or_default()
}

fn windows(
    data: &SubscriptionQuota,
    copy: Copy,
    compact: bool,
) -> impl Iterator<Item = (&'static str, QuotaWindow)> {
    [
        (
            copy.label(if compact {
                "desktop-quota-hours-short"
            } else {
                "desktop-quota-hours"
            }),
            data.window_5h,
        ),
        (copy.label("desktop-quota-weekly"), data.window_7d),
        (copy.label("desktop-quota-monthly"), Some(data.month)),
    ]
    .into_iter()
    .filter_map(|(label, value)| value.map(|w| (label, w)))
}

impl SidebarQuota {
    fn visible(&self, at: i64) -> Option<&SubscriptionQuota> {
        self.data.as_ref().filter(|q| {
            q.month.resets_at.is_some_and(|end| at < end)
                && (!self.failed || at.saturating_sub(q.as_of) < MAX_STALE)
        })
    }

    fn accept(
        &mut self,
        source: (u64, u64),
        result: Result<Option<SubscriptionQuota>, alloto_core::models::Issue>,
        at: i64,
    ) {
        if self.source != Some(source) {
            return;
        }
        self.busy = false;
        self.failed = result.is_err();
        if let Ok(data) = result {
            self.data = data;
        }
        if self.visible(at).is_none() {
            self.data = None;
            self.flyout = false;
        }
    }

    fn next_poll(&self, at: i64) -> Duration {
        let mut seconds = if self.failed || self.data.is_some() {
            REFRESH
        } else {
            300
        };
        if let Some(q) = &self.data {
            for reset in [
                q.month.resets_at,
                q.window_5h.and_then(|w| w.resets_at),
                q.window_7d.and_then(|w| w.resets_at),
            ]
            .into_iter()
            .flatten()
            {
                if reset > at {
                    seconds = seconds.min((reset - at) as u64);
                }
            }
        }
        Duration::from_secs(seconds)
    }
}

impl AllotoApp {
    pub(super) fn sync_quota(&mut self, window: &Window, cx: &mut Context<Self>) {
        let source = self.session.quota_identity();
        if self.quota.source != source {
            self.quota = SidebarQuota {
                source,
                folded: self.quota.folded,
                ..Default::default()
            };
            if source.is_some() {
                self.refresh_quota(cx);
            }
        }
        if self.quota.flyout && self.quota_layout(window, false) == Layout::Expanded {
            self.quota.flyout = false;
        }
    }

    fn refresh_quota(&mut self, cx: &mut Context<Self>) {
        if self.quota.busy {
            return;
        }
        let Some(source) = self.quota.source else {
            return;
        };
        let Some(read) = self.session.quota_job() else {
            return;
        };
        self.quota.busy = true;
        let worker = cx.background_spawn(async move { read() });
        self.quota.refresh = Some(cx.spawn(async move |this, cx| {
            let result = worker.await;
            let Ok(Some(delay)) = this.update(cx, |this, cx| {
                if this.session.quota_identity() != Some(source) {
                    return None;
                }
                let at = now();
                this.quota.accept(source, result, at);
                cx.notify();
                Some(this.quota.next_poll(at))
            }) else {
                return;
            };
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |this, cx| {
                if this.session.quota_identity() == Some(source) {
                    this.refresh_quota(cx);
                    cx.notify();
                }
            });
        }));
    }

    pub(super) fn measure_update(&self, cx: &Context<Self>) -> AnyElement {
        let height = self.quota.update_height.clone();
        let view = cx.entity().downgrade();
        canvas(
            move |bounds, window, _| {
                if height.replace(bounds.size.height) != bounds.size.height {
                    window.on_next_frame(move |_, cx| {
                        let _ = view.update(cx, |_, cx| cx.notify());
                    });
                }
            },
            |_, _, _, _| {},
        )
        .absolute()
        .inset_0()
        .size_full()
        .into_any_element()
    }

    fn quota_layout(&self, window: &Window, folded: bool) -> Layout {
        let update = match self.session.state.settings.update {
            UpdateState::Staged(_) | UpdateState::Restarting | UpdateState::RestartRequested => {
                GAP + f32::from(self.quota.update_height.get()).max(84.)
            }
            _ => 0.,
        };
        let rows = self.quota.data.as_ref().map_or(0, |q| {
            1 + usize::from(q.window_5h.is_some()) + usize::from(q.window_7d.is_some())
        });
        let elapsed = self
            .quota
            .data
            .as_ref()
            .is_some_and(|q| q.term_elapsed_percent.is_some());
        let details = 2.
            + 16.
            + 24.
            + ROW * rows as f32
            + if self.quota.failed { NOTICE } else { META }
            + if elapsed { META } else { 0. };
        fit(
            window.viewport_size().height.into(),
            update,
            details,
            folded,
        )
    }

    pub(super) fn dismiss_quota(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if event.keystroke.key == "escape" && self.quota.flyout {
            self.close_quota(window, cx);
            cx.stop_propagation();
        }
    }

    fn close_quota(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.quota.flyout = false;
        window.focus(&self.focus_for("quota-summary", cx), cx);
        cx.notify();
    }

    pub(super) fn quota_and_console(
        &self,
        look: Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(data) = self.quota.visible(now()) else {
            return self.console_row(look, false, cx);
        };
        let layout = self.quota_layout(window, self.quota.folded);
        let show = match layout {
            Layout::Expanded => self.quota_details(data, false, look, cx),
            _ => self.quota_summary(
                data,
                layout == Layout::Shared,
                self.quota_layout(window, false) != Layout::Expanded,
                look,
                cx,
            ),
        };
        let console = self.console_row(look, layout == Layout::Shared, cx);
        if layout == Layout::Shared {
            div()
                .flex()
                .items_center()
                .justify_between()
                .h(px(NAV_HEIGHT))
                .child(console)
                .child(show)
                .into_any_element()
        } else {
            div()
                .flex()
                .flex_col()
                .gap(px(GAP))
                .child(show)
                .child(console)
                .into_any_element()
        }
    }

    pub(super) fn quota_popup(
        &self,
        look: Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.quota.flyout {
            return None;
        }
        let data = self.quota.visible(now())?;
        let below = CONSOLE_BOTTOM
            + if self.quota_layout(window, false) == Layout::Shared {
                0.
            } else {
                NAV_HEIGHT + GAP
            };
        Some(
            div()
                .absolute()
                .left(px(SIDEBAR_WIDTH + 8.))
                .bottom(px(below))
                .w(px(226.))
                .id("quota-flyout")
                .occlude()
                .shadow_lg()
                .rounded(px(10.))
                .max_h(window.viewport_size().height - px(below + 24.))
                .overflow_y_scroll()
                .on_mouse_down_out(cx.listener(|this, event: &gpui::MouseDownEvent, _, cx| {
                    if !this
                        .focus_tracking
                        .bounds_for("quota-summary")
                        .is_some_and(|(b, _)| b.contains(&event.position))
                    {
                        this.quota.flyout = false;
                        cx.notify();
                    }
                }))
                .child(self.quota_details(data, true, look, cx))
                .into_any_element(),
        )
    }
    fn quota_summary(
        &self,
        data: &SubscriptionQuota,
        shared: bool,
        compact: bool,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let exhausted = windows(data, copy, true).find(|(_, w)| w.used_percent >= 100);
        let (summary, ink) = if self.quota.failed {
            (
                copy.label("desktop-quota-refresh-failed").to_owned(),
                theme.warn,
            )
        } else if let Some((label, limit)) = exhausted {
            let time = limit
                .resets_at
                .map(|t| format!(" · {}", local(copy, t, true)))
                .unwrap_or_default();
            (
                if shared {
                    copy.label("desktop-quota-at-limit").to_owned()
                } else {
                    message!(copy, "desktop-quota-limit", label, time)
                },
                theme.danger,
            )
        } else if shared {
            (copy.label("desktop-quota-title").to_owned(), theme.text)
        } else {
            let used = data.month.used_percent;
            (message!(copy, "desktop-quota-month-used", used), theme.text)
        };

        self.tap("quota-summary", cx)
            .surface(
                theme,
                8.,
                Some(theme.active_bg),
                cx.listener(move |this, _: &ClickEvent, window, cx| {
                    if compact {
                        this.quota.flyout = !this.quota.flyout;
                        if this.quota.flyout {
                            window.focus(&this.focus_for("quota-close", cx), cx);
                        }
                    } else {
                        this.quota.folded = false;
                        window.focus(&this.focus_for("quota-fold", cx), cx);
                    }
                    cx.notify();
                }),
            )
            .flex()
            .items_center()
            .gap(px(if shared { 3. } else { 5. }))
            .border_1()
            .border_color(color(theme.line))
            .bg(color(theme.card))
            .h(px(if shared { 32. } else { SUMMARY }))
            .px(px(if shared { 3. } else { 9. }))
            .when(shared, |el| el.max_w(px(76.)))
            .when(!shared, |el| el.w_full())
            .text_size(px(12.))
            .line_height(px(18.))
            .text_color(color(ink))
            .when(self.quota.failed, |el| {
                el.child(icon(assets::ICON_WARNING, 13., color(ink)))
            })
            .when(!shared && !self.quota.failed && exhausted.is_none(), |el| {
                el.child(plan_badge(data, theme))
            })
            .child(div().relative().min_w(px(0.)).truncate().child(
                if shared && self.quota.failed {
                    copy.label("desktop-quota-title").to_owned()
                } else {
                    summary
                },
            ))
            .child(
                div()
                    .relative()
                    .ml_auto()
                    .child(if compact { "›" } else { "⌄" }),
            )
            .into_any_element()
    }

    fn quota_details(
        &self,
        data: &SubscriptionQuota,
        popup: bool,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { theme, copy } = look;
        let header = self
            .tap(if popup { "quota-close" } else { "quota-fold" }, cx)
            .surface(
                theme,
                6.,
                Some(theme.active_bg),
                cx.listener(move |this, _: &ClickEvent, window, cx| {
                    if popup {
                        this.close_quota(window, cx);
                    } else {
                        this.quota.folded = true;
                        window.focus(&this.focus_for("quota-summary", cx), cx);
                        cx.notify();
                    }
                }),
            )
            .flex()
            .items_center()
            .h(px(24.))
            .gap(px(6.))
            .px(px(3.))
            .font_weight(WEIGHT_SEMIBOLD)
            .child(div().relative().child(copy.label("desktop-quota-usage")))
            .child(plan_badge(data, theme))
            .child(
                div()
                    .relative()
                    .ml_auto()
                    .child(if popup { "×" } else { "⌄" }),
            );
        let rows = windows(data, copy, false).map(|(label, w)| {
            let fill = if w.used_percent >= 100 {
                theme.danger
            } else {
                theme.accent
            };
            let time = match w.resets_at {
                None => copy.label("desktop-quota-starts").to_owned(),
                Some(t) => {
                    let at = local(copy, t, true);
                    message!(copy, "desktop-quota-reset", at)
                }
            };
            div()
                .flex()
                .flex_col()
                .h(px(ROW))
                .px(px(3.))
                .pt(px(8.))
                .gap(px(3.))
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(label)
                        .child(
                            div()
                                .text_color(color(if w.used_percent >= 100 {
                                    theme.danger
                                } else {
                                    theme.soft
                                }))
                                .child({
                                    let used = w.used_percent;
                                    message!(copy, "desktop-quota-used-percent", used)
                                }),
                        ),
                )
                .child(
                    div().h(px(4.)).rounded_full().bg(color(theme.track)).child(
                        div()
                            .h_full()
                            .rounded_full()
                            .bg(color(fill))
                            .w(gpui::relative(w.used_percent.min(100) as f32 / 100.)),
                    ),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .line_height(px(16.))
                        .text_color(color(theme.muted))
                        .child(time),
                )
        });
        let time = local(copy, data.as_of, true);
        let updated = message!(copy, "desktop-quota-updated-at", time);
        let meta = |text: String| {
            div()
                .h(px(META))
                .px(px(3.))
                .text_size(px(11.))
                .line_height(px(META))
                .text_color(color(theme.muted))
                .truncate()
                .child(text)
        };
        card(theme)
            .debug_selector(|| "quota-details".to_owned())
            .flex_none()
            .w_full()
            .rounded(px(10.))
            .p(px(8.))
            .text_size(px(12.))
            .line_height(px(18.))
            .child(header)
            .children(rows)
            .when_some(data.term_elapsed_percent, |el, elapsed| {
                el.child(
                    meta(message!(copy, "desktop-quota-term-elapsed", elapsed))
                        .debug_selector(|| "quota-term-elapsed".to_owned()),
                )
            })
            .when(!self.quota.failed, |el| {
                el.child(meta(updated.clone()).debug_selector(|| "quota-updated".to_owned()))
            })
            .when(self.quota.failed, |el| {
                el.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .h(px(NOTICE))
                        .border_t_1()
                        .border_color(color(theme.line))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .text_color(color(theme.warn))
                                        .child(copy.label("desktop-quota-refresh-failed")),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(color(theme.muted))
                                        .child(updated),
                                ),
                        )
                        .child(self.icon_button(
                            "quota-retry",
                            ButtonLabel::Retry,
                            if self.quota.busy {
                                spinner(16., color(theme.muted))
                            } else {
                                icon(assets::ICON_REFRESH, 16., color(theme.muted))
                                    .into_any_element()
                            },
                            look,
                            cx,
                            |this, _, cx| {
                                this.refresh_quota(cx);
                                cx.notify();
                            },
                        )),
                )
            })
            .into_any_element()
    }
}

fn plan_badge(data: &SubscriptionQuota, theme: Theme) -> Div {
    div()
        .relative()
        .min_w(px(0.))
        .max_w(px(54.))
        .truncate()
        .rounded(px(4.))
        .bg(color(theme.track))
        .px(px(4.))
        .text_size(px(11.))
        .line_height(px(16.))
        .child(data.plan.clone())
}

#[cfg(test)]
impl AllotoApp {
    pub fn set_test_quota(&mut self, data: Option<SubscriptionQuota>, failed: bool, flyout: bool) {
        self.quota.data = data;
        self.quota.failed = failed;
        self.quota.flyout = flyout;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> SubscriptionQuota {
        SubscriptionQuota {
            plan: "Go".to_owned(),
            as_of: 1000,
            term_elapsed_percent: None,
            window_5h: None,
            window_7d: None,
            month: QuotaWindow {
                used_percent: 100,
                resets_at: Some(2000),
            },
        }
    }

    #[test]
    fn quota_cannot_cross_a_key_change_or_survive_withdrawal() {
        let mut state = SidebarQuota {
            source: Some((2, 3)),
            ..Default::default()
        };
        state.accept((1, 2), Ok(Some(fixture())), 1001);
        assert!(state.visible(1001).is_none());
        state.accept((2, 3), Ok(Some(fixture())), 1001);
        assert_eq!(state.visible(1001).unwrap().month.used_percent, 100);
        assert!(state.visible(2000).is_none());
        state.accept(
            (2, 3),
            Err(alloto_core::models::Issue::code(
                alloto_core::models::ErrorCode::Network,
            )),
            1010,
        );
        assert!(state.failed && state.visible(1010).is_some());
        assert!(state.visible(1300).is_none());
        state.accept((2, 3), Ok(None), 1100);
        assert!(!state.failed && state.data.is_none());
    }

    #[test]
    fn quota_space_is_budgeted_before_rendering_the_optional_card() {
        assert_eq!(fit(700., 96., 210., false), Layout::Expanded);
        assert_eq!(fit(700., 96., 262., false), Layout::Expanded);
        assert_eq!(fit(640., 96., 262., false), Layout::Summary);
        assert_eq!(fit(700., 0., 210., true), Layout::Summary);
        assert_eq!(fit(480., 0., 210., false), Layout::Summary);
        assert_eq!(fit(480., 0., 98., false), Layout::Expanded);
        assert_eq!(fit(480., 136., 262., false), Layout::Shared);
    }
}
