//! GPUI view for the desktop client.
//!
//! Presentation only. The ordinary Key screen delegates explicit credential
//! reads and saves to `UiSession`'s credential lifecycle on the background
//! executor. The view itself does not perform network I/O, write client
//! configuration, or start an application, and no other screen persists a key.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui::prelude::*;
use gpui::{
    Animation, AnimationExt, AnyElement, App, Bounds, BoxShadow, ClickEvent, ClipboardItem,
    Context, Div, ElementId, FocusHandle, Font, FontFallbacks, FontWeight, KeyBinding,
    KeyDownEvent, Pixels, ScrollHandle, SharedString, Subscription, TimedTransformation,
    Transformation, Window, WindowAppearance, actions, canvas, div, point, px, size, svg,
};
use zeroize::Zeroizing;

use super::assets;
use super::contract::{
    ClientId, ClientStatus, ConfigureMethod, NetworkState, OutcomeStatus, Scope, Target,
    TargetOutcome,
};
use super::copy::{ButtonLabel, Copy, ErrorText, LanguageSetting};
use super::credentials::{CredentialAvailability, CredentialJob, KeyEntryStatus};
use super::model::{KeyState, ManualField, Screen, UiSession, UpdateJob, UpdateState};
use super::theme::{ButtonState, Theme, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, color};

const SIDEBAR_WIDTH: f32 = 220.0;
/// Smallest ordinary-window size covered by the headless layout harness.
/// Shared with the production `WindowOptions` so the enforced minimum matches
/// the tested layouts, including the supported 760x480 smaller-screen case.
pub const MIN_WINDOW_WIDTH: f32 = 760.0;
pub const MIN_WINDOW_HEIGHT: f32 = 480.0;
const CARD_RADIUS: f32 = 14.0;
const FIELD_RADIUS: f32 = 16.0;
const BUTTON_RADIUS: f32 = 10.0;
const LOGO_RADIUS: f32 = 9.0;
const SEGMENT_RADIUS: f32 = 10.0;
// Paste is available only where the native clipboard can be inspected and
// decoded without GPUI's lossy text projection; typing still works everywhere.
const KEY_PASTE_SUPPORTED: bool = cfg!(any(test, target_os = "macos", target_os = "windows"));

// Motion timings from the approved motion table. They are only ever applied to
// opacity, offset and (for SVG) scale, and all use the same ease-out curve.
const MOTION_CHECK_MS: u64 = 160;
const MOTION_STEP_MS: u64 = 240;
const MOTION_PAGE_MS: u64 = 220;
const MOTION_ROW_MS: u64 = 220;
const MOTION_ROW_STAGGER_MS: u64 = 40;
const MOTION_FOCUS_MS: u64 = 120;

actions!(alloto_ui, [FocusNext, FocusPrevious]);

/// One frame's worth of focus bookkeeping.
///
/// `mounted` records every focus key requested while building the current
/// element tree. `bounds` records where each focusable control was painted (in
/// window coordinates) together with the content scroll offset used for that
/// paint, so Tab can reveal an offscreen control by the smallest amount.
type FocusBounds = Rc<RefCell<HashMap<String, (Bounds<Pixels>, Pixels)>>>;

#[derive(Clone, Default)]
struct FocusTracking {
    mounted: Rc<RefCell<HashSet<String>>>,
    bounds: FocusBounds,
}

impl FocusTracking {
    fn begin_frame(&self) {
        self.mounted.borrow_mut().clear();
    }

    fn mark_mounted(&self, key: &str) {
        self.mounted.borrow_mut().insert(key.to_owned());
    }

    fn is_mounted(&self, key: &str) -> bool {
        self.mounted.borrow().contains(key)
    }

    /// An invisible child that reports its parent's painted bounds. It is
    /// absolutely positioned, so it never changes the parent's layout.
    fn probe(&self, key: impl Into<String>, scroll: ScrollHandle) -> AnyElement {
        let entries = self.bounds.clone();
        let key = key.into();
        canvas(
            move |bounds, _window, _cx| {
                entries
                    .borrow_mut()
                    .insert(key.clone(), (bounds, scroll.offset().y));
            },
            |_, _, _, _| {},
        )
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .into_any_element()
    }

    fn bounds_for(&self, key: &str) -> Option<(Bounds<Pixels>, Pixels)> {
        self.bounds.borrow().get(key).copied()
    }
}

pub struct AllotoApp {
    session: UiSession,
    demo_badge: bool,
    focus_handles: RefCell<HashMap<String, FocusHandle>>,
    focus_tracking: FocusTracking,
    content_scroll: ScrollHandle,
    appearance_subscription: Option<Subscription>,
    active_validation_attempt: Option<u64>,
    next_validation_attempt: u64,
    keys_bound: Cell<bool>,
    last_screen: Cell<Option<Screen>>,
    page_animation_enabled: Cell<bool>,
    startup_key_load_started: bool,
    #[cfg(test)]
    rendered_result_scopes: RefCell<Vec<String>>,
    #[cfg(test)]
    appearance_notifications: Cell<usize>,
    #[cfg(test)]
    key_clipboard_metadata: Option<(usize, &'static [&'static str])>,
    #[cfg(test)]
    update_progress_notifications: Cell<usize>,
}

impl AllotoApp {
    pub fn new(session: UiSession) -> Self {
        let demo_badge = session.state.simulated;
        Self {
            session,
            demo_badge,
            focus_handles: RefCell::new(HashMap::new()),
            focus_tracking: FocusTracking::default(),
            content_scroll: ScrollHandle::new(),
            appearance_subscription: None,
            active_validation_attempt: None,
            next_validation_attempt: 0,
            keys_bound: Cell::new(false),
            last_screen: Cell::new(None),
            page_animation_enabled: Cell::new(false),
            startup_key_load_started: false,
            #[cfg(test)]
            rendered_result_scopes: RefCell::new(Vec::new()),
            #[cfg(test)]
            appearance_notifications: Cell::new(0),
            #[cfg(test)]
            key_clipboard_metadata: None,
            #[cfg(test)]
            update_progress_notifications: Cell::new(0),
        }
    }

    /// One focus handle per interactive element id, kept across renders so
    /// keyboard focus survives `cx.notify()`. Pinned GPUI's `FocusHandle`
    /// defaults to not being a tab stop, so every handle opts in explicitly.
    fn focus_for(&self, key: &str, cx: &Context<Self>) -> FocusHandle {
        self.focus_tracking.mark_mounted(key);
        let mut handles = self.focus_handles.borrow_mut();
        handles
            .entry(key.to_owned())
            .or_insert_with(|| cx.focus_handle().tab_stop(true))
            .clone()
    }

    /// The window root is focusable but is not a tab stop. Starting the frame
    /// focused here lets the first Tab keystroke reach the root action handler,
    /// which then moves focus to the first real control.
    fn root_focus(&self, cx: &Context<Self>) -> FocusHandle {
        self.focus_tracking.mark_mounted("app-root");
        let mut handles = self.focus_handles.borrow_mut();
        handles
            .entry("app-root".to_owned())
            .or_insert_with(|| cx.focus_handle().tab_stop(false))
            .clone()
    }

    fn focus_key_for(&self, handle: &FocusHandle) -> Option<String> {
        self.focus_handles
            .borrow()
            .iter()
            .find(|(_, cached)| *cached == handle)
            .map(|(key, _)| key.clone())
    }

    #[cfg(test)]
    pub fn focus_handle_for(&self, key: &str) -> Option<FocusHandle> {
        self.focus_handles.borrow().get(key).cloned()
    }

    #[cfg(test)]
    pub fn is_focus_mounted(&self, key: &str) -> bool {
        self.focus_tracking.is_mounted(key)
    }

    #[cfg(test)]
    pub fn content_scroll_offset(&self) -> gpui::Point<Pixels> {
        self.content_scroll.offset()
    }

    /// Test-only content-scroll viewport bounds in window coordinates.
    #[cfg(test)]
    pub fn content_scroll_bounds(&self) -> Bounds<Pixels> {
        self.content_scroll.bounds()
    }

    /// Drive the real scroll handle to its maximum, like a user dragging the
    /// scrollbar to the end. The test must draw once afterwards so prepaint
    /// applies the new offset.
    #[cfg(test)]
    pub fn scroll_content_to_bottom(&self) {
        self.content_scroll.scroll_to_bottom();
    }

    #[cfg(test)]
    pub fn scroll_content_to_top(&self) {
        self.content_scroll.set_offset(point(px(0.), px(0.)));
    }

    #[cfg(test)]
    pub fn content_max_offset(&self) -> gpui::Point<Pixels> {
        self.content_scroll.max_offset()
    }

    /// Test-only invariant for the keyboard reveal: is the focused control
    /// fully inside the content viewport after the last paint?
    #[cfg(test)]
    pub fn focused_control_is_visible(&self, window: &Window, cx: &Context<Self>) -> Option<bool> {
        let focused = window.focused(cx)?;
        let key = self.focus_key_for(&focused)?;
        let (bounds, recorded_offset_y) = self.focus_tracking.bounds_for(&key)?;
        let viewport = self.content_scroll.bounds();
        if viewport.size.height <= px(0.) {
            return None;
        }
        let shift_y = self.content_scroll.offset().y - recorded_offset_y;
        Some(
            bounds.top() + shift_y >= viewport.top()
                && bounds.bottom() + shift_y <= viewport.bottom(),
        )
    }

    #[cfg(test)]
    pub fn rendered_result_scopes(&self) -> Vec<String> {
        self.rendered_result_scopes.borrow().clone()
    }

    #[cfg(test)]
    pub fn appearance_notifications(&self) -> usize {
        self.appearance_notifications.get()
    }

    /// How many bounded download-progress reports reached the session while it
    /// was actually in the Downloading state. Proves off-thread reports are
    /// forwarded to the UI thread, not just the final result.
    #[cfg(test)]
    pub fn update_progress_notifications(&self) -> usize {
        self.update_progress_notifications.get()
    }

    #[cfg(test)]
    pub fn validation_pending(&self) -> bool {
        self.active_validation_attempt.is_some()
    }

    fn focus_probe(&self, key: &str) -> AnyElement {
        self.focus_tracking.probe(key, self.content_scroll.clone())
    }

    /// A focused control can disappear when an action changes the screen or the
    /// disclosure state. The cached handle keeps `window.focused` pointing at
    /// an unmounted node, which leaves the root Tab handler unreachable.
    /// Restore focus to the always-mounted root so the next Tab starts from the
    /// first real control instead of doing nothing.
    fn restore_focus_if_unmounted(&self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(focused) = window.focused(cx) else {
            return;
        };
        let Some(key) = self.focus_key_for(&focused) else {
            return;
        };
        if self.focus_tracking.is_mounted(&key) {
            return;
        }
        let root = self.root_focus(cx);
        window.focus(&root, cx);
    }

    /// Reveal a newly focused content control by the smallest scroll needed.
    fn reveal_focused(&self, window: &Window, cx: &mut Context<Self>) {
        let Some(focused) = window.focused(cx) else {
            return;
        };
        let Some(key) = self.focus_key_for(&focused) else {
            return;
        };
        let Some((bounds, recorded_offset_y)) = self.focus_tracking.bounds_for(&key) else {
            return;
        };
        let viewport = self.content_scroll.bounds();
        if viewport.size.height <= px(0.) {
            return;
        }
        let offset = self.content_scroll.offset();
        // `bounds` were painted with `recorded_offset_y`; correct for any
        // scroll applied since then (for example, several Tabs in one batch).
        let shift_y = offset.y - recorded_offset_y;
        let top = bounds.top() + shift_y;
        let bottom = bounds.bottom() + shift_y;
        let mut target_y = offset.y;
        if top < viewport.top() {
            target_y += viewport.top() - top;
        } else if bottom > viewport.bottom() {
            target_y -= bottom - viewport.bottom();
        } else {
            return;
        }
        let max = self.content_scroll.max_offset();
        target_y = target_y.clamp(-max.y, px(0.));
        if target_y != offset.y {
            self.content_scroll.set_offset(point(offset.x, target_y));
            cx.notify();
        }
    }

    /// Paint one real loading frame, then run the unchanged synchronous demo
    /// dispatch. The attempt is view-local: the model keeps its normal transition,
    /// and the tag prevents queued callbacks from acting on a later attempt.
    fn begin_demo_validation(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.session.capabilities().demo_token
            || self.active_validation_attempt.is_some()
            || self.session.state.screen != Screen::Key
            || self.session.state.key_state == KeyState::Validating
        {
            return;
        }
        let attempt = self.next_validation_attempt;
        self.next_validation_attempt += 1;
        self.active_validation_attempt = Some(attempt);
        self.schedule_validation_stage(window, cx, attempt, false);
        cx.notify();
    }

    fn schedule_validation_stage(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        attempt: u64,
        dispatch: bool,
    ) {
        cx.on_next_frame(window, move |this, window, cx| {
            if this.active_validation_attempt != Some(attempt) {
                return;
            }
            if this.session.state.screen != Screen::Key {
                this.active_validation_attempt = None;
                cx.notify();
                return;
            }
            if dispatch {
                this.active_validation_attempt = None;
                let _ = this.session.use_demo_token();
                cx.notify();
            } else {
                // Re-arm so the next frame paints the loading state before
                // the synchronous dispatch runs on the frame after it.
                this.schedule_validation_stage(window, cx, attempt, true);
                cx.notify();
            }
        });
    }

    /// Run one credential request on the background executor and deliver its
    /// secret-free outcome back to the view. `KeyEntry` serializes requests,
    /// and a stale read result is released and ignored when it arrives.
    ///
    /// The detached task may finish after the window closes. Process exit can
    /// leave the save unconfirmed.
    fn run_key_job(&mut self, job: CredentialJob, cx: &mut Context<Self>) {
        let task = cx.background_spawn(async move { job.execute().await });
        cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |this, cx| {
                // A save or load result is never a validation result. The user
                // must press Test explicitly, so retained storage status never
                // starts network I/O.
                this.session.apply_key_outcome(outcome);
                cx.notify();
            });
        })
        .detach();
    }

    fn start_key_test(&mut self, cx: &mut Context<Self>) {
        self.start_key_test_job(cx, false);
    }

    /// Continue uses the same explicit Test when the current Key is not yet
    /// verified. A verified Key runs the automatic Save Key step when the
    /// policy allows it, then enters Clients; a failed or stale result stays
    /// on Connection.
    fn start_key_continue(&mut self, cx: &mut Context<Self>) {
        if self.session.state.screen != Screen::Key || !self.session.key_entry_can_continue() {
            return;
        }
        if self.session.key_entry_current_verified() {
            self.session.continue_from_verified_key();
            if let Some(job) = self.session.take_key_continue_save_job() {
                self.run_key_job(job, cx);
            }
            cx.notify();
            return;
        }
        self.start_key_test_job(cx, true);
    }

    fn start_key_test_job(&mut self, cx: &mut Context<Self>, continuing: bool) {
        let job = if continuing {
            self.session.begin_key_continue()
        } else {
            self.session.begin_key_test()
        };
        let Some(job) = job else {
            return;
        };
        let task = cx.background_spawn(async move { job.execute() });
        cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |this, cx| {
                this.session.apply_key_test(outcome);
                if let Some(job) = this.session.take_key_continue_save_job() {
                    this.run_key_job(job, cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Run the ordinary Settings sync through the same background model
    /// transport as an explicit Key Test. A core that answers inline (the
    /// preview) returns no job and has already applied its own result.
    fn start_sync(&mut self, cx: &mut Context<Self>) {
        let Some(job) = self.session.sync_models_now() else {
            return;
        };
        let task = cx.background_spawn(async move { job.execute() });
        cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |this, cx| {
                this.session.apply_sync_outcome(outcome);
                cx.notify();
            });
        })
        .detach();
    }

    /// Run one signed-update step on the background executor. A backend that is
    /// absent (the ordinary launch) returns no job, so nothing is spawned.
    ///
    /// A download keeps only the latest report for its own attempt. The UI
    /// samples it at most once per tick without draining a worker-side queue.
    fn start_update_job(&mut self, job: UpdateJob, cx: &mut Context<Self>) {
        match job {
            UpdateJob::Download(job) => {
                let attempt = job.attempt();
                let latest = Arc::new(Mutex::new(None));
                let worker_latest = latest.clone();
                let task = cx.background_spawn(async move {
                    job.execute_with_progress(|progress| {
                        *worker_latest.lock().expect("update progress slot") = Some(progress);
                    })
                });
                cx.spawn(async move |this, cx| {
                    loop {
                        // Check completion first so the final report cannot race
                        // past the last read of the slot.
                        let finished = task.is_ready();
                        let progress = latest.lock().expect("update progress slot").take();
                        if let Some(progress) = progress {
                            let _ = this.update(cx, |this, cx| {
                                if this.session.apply_update_progress(attempt, progress) {
                                    #[cfg(test)]
                                    this.update_progress_notifications
                                        .set(this.update_progress_notifications.get() + 1);
                                    cx.notify();
                                }
                            });
                        } else if finished {
                            break;
                        }
                        cx.background_executor()
                            .timer(Duration::from_millis(16))
                            .await;
                    }
                    let outcome = task.await;
                    let _ = this.update(cx, |this, cx| {
                        if this.session.apply_update_outcome(outcome) {
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
            other => {
                let task = cx.background_spawn(async move { other.execute() });
                cx.spawn(async move |this, cx| {
                    let outcome = task.await;
                    let _ = this.update(cx, |this, cx| {
                        if this.session.apply_update_outcome(outcome) {
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
        }
        cx.notify();
    }

    fn start_automatic_update_check(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_automatic_update_check() {
            self.start_update_job(UpdateJob::Check(job), cx);
        }
    }

    fn start_update_check(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_update_check() {
            self.start_update_job(UpdateJob::Check(job), cx);
        } else {
            cx.notify();
        }
    }

    fn start_update_download(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_update_download() {
            self.start_update_job(UpdateJob::Download(job), cx);
        } else {
            cx.notify();
        }
    }

    fn start_update_restart(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_update_restart() {
            self.start_update_job(UpdateJob::Restart(job), cx);
        } else {
            cx.notify();
        }
    }

    fn start_update_retry(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.retry_update() {
            self.start_update_job(job, cx);
        } else {
            cx.notify();
        }
    }

    fn start_key_load(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_key_load() {
            self.run_key_job(job, cx);
        }
        cx.notify();
    }

    /// Attempt the one non-interactive saved-key read after the first frame.
    /// The session refuses this unless the loaded remember-key preference is
    /// on; a denial or required interaction is shown and never retried here.
    fn start_startup_key_load(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_startup_key_load() {
            self.run_key_job(job, cx);
        }
    }

    fn start_key_save(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_key_save() {
            self.run_key_job(job, cx);
        }
        cx.notify();
    }

    fn start_key_remove(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_key_remove() {
            self.run_key_job(job, cx);
        }
        cx.notify();
    }

    /// Reading the clipboard only happens from this explicit action or the
    /// explicit paste shortcut. GPUI's converted clipboard item is not proof
    /// of what was on the native clipboard.
    fn paste_key_from_clipboard(&mut self, cx: &mut Context<Self>) {
        if !KEY_PASTE_SUPPORTED || !self.session.key_entry_accepts_edits() {
            return;
        }

        #[cfg(all(not(test), target_os = "macos"))]
        let bytes = read_macos_key_clipboard();
        #[cfg(all(not(test), target_os = "windows"))]
        let bytes = read_windows_key_clipboard();
        #[cfg(all(not(test), not(any(target_os = "macos", target_os = "windows"))))]
        let bytes: Option<Zeroizing<Vec<u8>>> = None;
        #[cfg(test)]
        let bytes = self.key_clipboard_metadata.and_then(|(count, formats)| {
            read_single_plain_item(
                count,
                formats
                    .iter()
                    .map(|format| *format == "public.utf8-plain-text"),
                || {
                    let item = cx.read_from_clipboard()?;
                    let [gpui::ClipboardEntry::String(value)]: [_; 1] =
                        item.entries.try_into().ok()?
                    else {
                        return None;
                    };
                    Some(Zeroizing::new(value.text.into_bytes()))
                },
            )
        });

        apply_key_clipboard_bytes(&mut self.session, bytes);
        cx.notify();
    }

    fn on_key_entry_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.session.key_entry_enabled() || !self.session.key_entry_accepts_edits() {
            return;
        }
        let Some(field) = self.focus_handles.borrow().get("key-input-field").cloned() else {
            return;
        };
        if !field.is_focused(window) {
            // Key events bubble from the nested Save/Load/Paste controls. Only
            // the field itself may edit the secret, so Space on Save never
            // appends a space.
            return;
        }

        let key = event.keystroke.key.as_str();
        let modifiers = event.keystroke.modifiers;
        #[cfg(target_os = "windows")]
        let paste_shortcut = windows_key_paste_shortcut(key, modifiers);
        #[cfg(not(target_os = "windows"))]
        let paste_shortcut = modifiers.secondary(cx) && key.eq_ignore_ascii_case("v");
        if paste_shortcut {
            self.paste_key_from_clipboard(cx);
            return;
        }
        // Printable Shift input is allowed. Command/Control, Alt, and Function
        // combinations are not; copy, cut, reveal, and select-all are
        // intentionally unavailable for the secret.
        if modifiers.control || modifiers.alt || modifiers.platform || modifiers.function {
            return;
        }
        match key {
            "backspace" => {
                self.session.backspace_key();
                cx.notify();
            }
            "enter" => self.start_key_save(cx),
            _ => {
                if let Some(text) = event.keystroke.key_char.as_deref() {
                    self.session.append_key_text(text);
                    cx.notify();
                }
            }
        }
    }

    #[cfg(test)]
    pub fn start_key_load_for_test(&mut self, cx: &mut Context<Self>) {
        self.start_key_load(cx);
    }

    #[cfg(test)]
    pub fn start_key_save_for_test(&mut self, cx: &mut Context<Self>) {
        self.start_key_save(cx);
    }

    #[cfg(test)]
    pub fn start_key_test_for_test(&mut self, cx: &mut Context<Self>) {
        self.start_key_test(cx);
    }

    /// Put the state machine into the real in-flight save state without calling
    /// a backend. Used only to inspect the Saving UI deterministically.
    #[cfg(test)]
    pub fn enter_saving_state_for_test(&mut self, cx: &mut Context<Self>) {
        let _ = self.session.begin_key_save();
        cx.notify();
    }

    #[cfg(test)]
    pub fn set_key_clipboard_metadata_for_test(
        &mut self,
        metadata: Option<(usize, &'static [&'static str])>,
    ) {
        self.key_clipboard_metadata = metadata;
    }

    fn on_focus_next(&mut self, _: &FocusNext, window: &mut Window, cx: &mut Context<Self>) {
        window.focus_next(cx);
        self.reveal_focused(window, cx);
    }

    fn on_focus_previous(
        &mut self,
        _: &FocusPrevious,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus_prev(cx);
        self.reveal_focused(window, cx);
    }

    /// Preview-only presentation switch. Production sessions never show the
    /// demo label; the preview shows it only when `--scenario` was explicit.
    pub fn with_demo_badge(mut self, show: bool) -> Self {
        self.demo_badge = show;
        self
    }

    pub fn shows_demo_badge(&self) -> bool {
        self.demo_badge
    }

    pub fn session(&self) -> &UiSession {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut UiSession {
        &mut self.session
    }

    fn shell(
        &self,
        copy: Copy,
        theme: Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let screen = self.session.state.screen;
        // The launch surface is already settled: the 220 ms fade belongs to
        // moving between pages. Once the user has navigated at least once,
        // every page change (including returning to the first page) animates.
        if self.last_screen.get() != Some(screen) {
            self.page_animation_enabled
                .set(self.last_screen.get().is_some());
            self.last_screen.set(Some(screen));
        }
        let content = self.screen_content(copy, theme, window, cx);
        let root_focus = self.root_focus(cx);
        let offline = self.session.state.status.network == NetworkState::Offline;
        let width = content_width(screen);
        let top = content_top(screen);
        let page_ms = if self.page_animation_enabled.get() {
            MOTION_PAGE_MS
        } else {
            1
        };
        let page = div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(content)
            .with_animation(
                ElementId::Name(SharedString::from(format!("page-{}", screen.name()))),
                Animation::new(Duration::from_millis(page_ms)).with_easing(ease_out),
                |this, delta| this.opacity(delta).relative().top(px(8.0 * (1.0 - delta))),
            );

        div()
            .id("app-root")
            .size_full()
            .flex()
            .flex_row()
            .bg(color(theme.app_bg))
            .text_color(color(theme.text))
            .track_focus(&root_focus)
            .on_action(cx.listener(Self::on_focus_next))
            .on_action(cx.listener(Self::on_focus_previous))
            .child(self.sidebar(copy, theme, cx))
            .child(
                div()
                    .id("content-scroll")
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .overflow_y_scroll()
                    .track_scroll(&self.content_scroll)
                    .flex()
                    .flex_col()
                    .items_center()
                    .px(px(40.))
                    .child(
                        div()
                            .w_full()
                            .max_w(px(width))
                            // Padding, not margin: GPUI computes a scroll
                            // container's extent from its children's layout
                            // bounds, so a top margin would leave the last
                            // `top` points permanently below the reachable
                            // bottom.
                            .pt(px(top))
                            .pb(px(40.))
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .when(offline, |this| {
                                this.child(warning_note(
                                    theme,
                                    self.session.network_guidance_text(),
                                ))
                            })
                            .child(page),
                    ),
            )
            .into_any_element()
    }

    fn sidebar(&self, copy: Copy, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let mut nav = div().flex().flex_col().gap(px(2.));
        for screen in [Screen::Key, Screen::Clients, Screen::Results, Screen::Steps] {
            nav = nav.child(self.nav_item(screen, copy, theme, cx));
        }

        div()
            .w(px(SIDEBAR_WIDTH))
            .flex_none()
            .flex()
            .flex_col()
            .bg(color(theme.sidebar_bg))
            .border_r_1()
            .border_color(color(theme.line))
            .px(px(12.))
            .pt(px(44.))
            .pb(px(16.))
            .child(
                div()
                    .font(serif(WEIGHT_MEDIUM))
                    .text_size(px(22.))
                    .text_color(color(theme.text))
                    .px(px(10.))
                    .pb(px(22.))
                    .child("Alloto"),
            )
            .child(nav)
            .child(div().flex_1())
            .child(self.nav_item(Screen::Settings, copy, theme, cx))
            .when(self.demo_badge, |this| {
                this.child(
                    div()
                        .text_size(px(12.))
                        .text_color(color(theme.muted))
                        .px(px(10.))
                        .pt(px(12.))
                        .child(copy.demo_data_badge()),
                )
            })
            .into_any_element()
    }

    fn nav_item(
        &self,
        screen: Screen,
        copy: Copy,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let active = self.session.state.screen == screen;
        let tone = if active { theme.text } else { theme.muted };
        let id = format!("nav-{}", screen.name());
        let focus = self.focus_for(&id, cx);
        let handler = cx.listener(move |this, _: &ClickEvent, _, cx| {
            if screen != Screen::Key {
                this.active_validation_attempt = None;
            }
            this.session.set_screen(screen);
            cx.notify();
        });

        div()
            .id(id)
            .debug_selector({
                let value = format!("nav-{}", screen.name());
                move || value.clone()
            })
            .flex()
            .items_center()
            .gap(px(10.))
            .h(px(36.))
            .px(px(10.))
            .rounded(px(8.))
            .when(active, |this| this.bg(color(theme.active_bg)))
            .hover(move |style| style.bg(color(theme.active_bg)))
            .cursor_pointer()
            .track_focus(&focus)
            .tab_stop(true)
            .focus_visible({
                let ring = focus_ring(theme);
                move |style| style.shadow(ring.clone())
            })
            .on_click(handler)
            .child(icon(screen_icon(screen), 18.0, tone))
            .child(
                div()
                    .text_size(px(14.))
                    .font_weight(if active {
                        WEIGHT_MEDIUM
                    } else {
                        WEIGHT_REGULAR
                    })
                    .text_color(color(tone))
                    .child(copy.nav_label(screen)),
            )
            .into_any_element()
    }

    fn page_header(
        &self,
        copy: Copy,
        theme: Theme,
        screen: Screen,
        subtitle: Option<String>,
    ) -> AnyElement {
        let mut column = div().flex().flex_col().gap(px(12.));

        if screen != Screen::Settings {
            let step = screen_step(screen);
            let mut bars = div().flex().gap(px(4.));
            for index in 1..=4 {
                bars = bars.child(step_bar(index, step, theme));
            }
            column = column.child(
                div().flex().items_center().gap(px(12.)).child(bars).child(
                    div()
                        .text_size(px(13.))
                        .text_color(color(theme.muted))
                        .child(copy.screen_kicker(screen)),
                ),
            );
        }

        column
            .child(
                div()
                    .font(serif(WEIGHT_REGULAR))
                    .text_size(px(36.))
                    .line_height(px(43.))
                    .text_color(color(theme.text))
                    .child(copy.screen_title(screen)),
            )
            .child(
                div()
                    .text_size(px(15.))
                    .line_height(px(24.))
                    .text_color(color(theme.muted))
                    .child(subtitle.unwrap_or_else(|| copy.screen_subtitle(screen).to_owned())),
            )
            .into_any_element()
    }

    fn screen_content(
        &self,
        copy: Copy,
        theme: Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match self.session.state.screen {
            Screen::Key => self.screen_key(copy, theme, window, cx),
            Screen::Clients => self.screen_clients(copy, theme, cx),
            Screen::Results => self.screen_results(copy, theme, cx),
            Screen::Steps => self.screen_steps(copy, theme, cx),
            Screen::Settings => self.screen_settings(copy, theme, cx),
        }
    }

    fn screen_key(
        &self,
        copy: Copy,
        theme: Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let state = &self.session.state;
        let error = match &state.key_state {
            KeyState::Invalid(issue) => Some(self.session.error_text(issue)),
            _ => None,
        };
        let offline = state.status.network == NetworkState::Offline;
        let model_count = state
            .catalog
            .as_ref()
            .map(|catalog| catalog.models.len())
            .unwrap_or_default();
        let input_focus = self.focus_for("key-input-field", cx);
        let focused = input_focus.is_focused(window);
        let can_validate = self.session.capabilities().demo_token;
        let key_entry = self.session.key_entry_enabled();
        let availability = self
            .session
            .key_entry_availability()
            .unwrap_or(CredentialAvailability::Unavailable);
        let key_status = self
            .session
            .key_entry_status()
            .cloned()
            .unwrap_or(KeyEntryStatus::Idle);
        let key_pending = self.session.key_entry_is_pending();
        let key_accepts_edits = self.session.key_entry_accepts_edits();
        let key_validating = self.session.key_entry_is_validating();
        let can_test = self.session.key_entry_can_test();
        let can_save = self.session.key_entry_can_save();

        // A click sets a view-local pending flag and paints one loading frame
        // before the synchronous demo dispatch runs, so the spinner is real
        // without changing the state machine. Only the preview core advertises
        // this seam; the ordinary launch renders a disabled action instead.
        let validating = can_validate
            && (self.active_validation_attempt.is_some()
                || state.key_state == KeyState::Validating);
        let (border, trailing, helper, helper_tone) = if key_entry {
            let text = copy.key_entry_status_text(
                &key_status,
                self.session.key_entry_has_draft(),
                self.session.key_entry_has_active(),
                availability,
            );
            match &key_status {
                KeyEntryStatus::Loading | KeyEntryStatus::Saving | KeyEntryStatus::Removing => (
                    theme.input_line,
                    Some(assets::ICON_SPINNER),
                    text,
                    theme.muted,
                ),
                KeyEntryStatus::Loaded | KeyEntryStatus::Saved => (
                    theme.success,
                    Some(assets::ICON_CHECK_CIRCLE),
                    text,
                    theme.success,
                ),
                KeyEntryStatus::Denied
                | KeyEntryStatus::Unsaved(_)
                | KeyEntryStatus::Failed(_)
                | KeyEntryStatus::ManualFixtureOnly
                | KeyEntryStatus::Invalid(_) => (
                    theme.danger,
                    Some(assets::ICON_X_CIRCLE),
                    text,
                    theme.danger,
                ),
                KeyEntryStatus::InteractionRequired => {
                    (theme.warn, Some(assets::ICON_WARNING), text, theme.warn)
                }
                KeyEntryStatus::SessionOnly => {
                    (theme.input_line, Some(assets::ICON_INFO), text, theme.muted)
                }
                KeyEntryStatus::Unavailable => {
                    (theme.input_line, Some(assets::ICON_INFO), text, theme.muted)
                }
                KeyEntryStatus::Idle | KeyEntryStatus::Missing => {
                    (theme.input_line, None, text, theme.muted)
                }
            }
        } else if validating {
            (
                theme.input_line,
                Some(assets::ICON_SPINNER),
                copy.text("正在验证…", "Validating…").to_owned(),
                theme.muted,
            )
        } else if !can_validate {
            (
                theme.input_line,
                Some(assets::ICON_INFO),
                copy.key_unavailable_guidance().to_owned(),
                theme.muted,
            )
        } else {
            match &state.key_state {
                KeyState::Missing if offline => (
                    theme.input_line,
                    Some(assets::ICON_WARNING),
                    self.session.network_guidance_text().to_owned(),
                    theme.warn,
                ),
                KeyState::Missing | KeyState::Ready => (
                    theme.input_line,
                    None,
                    copy.key_guidance().to_owned(),
                    theme.muted,
                ),
                KeyState::Validating => (
                    theme.input_line,
                    Some(assets::ICON_SPINNER),
                    copy.text("正在验证…", "Validating…").to_owned(),
                    theme.muted,
                ),
                KeyState::Valid => (
                    theme.success,
                    Some(assets::ICON_CHECK_CIRCLE),
                    match copy.language {
                        super::copy::Language::Chinese => {
                            format!("Key 有效，可用 {model_count} 个模型。")
                        }
                        super::copy::Language::English => {
                            format!("The key is valid and can use {model_count} models.")
                        }
                    },
                    theme.success,
                ),
                KeyState::Invalid(issue) => {
                    let tone = match issue.code {
                        super::contract::ErrorCode::Network
                        | super::contract::ErrorCode::NoModels => theme.warn,
                        _ => theme.danger,
                    };
                    let status_icon = match issue.code {
                        super::contract::ErrorCode::Network
                        | super::contract::ErrorCode::NoModels => assets::ICON_WARNING,
                        _ => assets::ICON_X_CIRCLE,
                    };
                    (
                        tone,
                        Some(status_icon),
                        error
                            .as_ref()
                            .map(|error| error.guidance.clone())
                            .unwrap_or_default(),
                        tone,
                    )
                }
            }
        };
        let focusable_field = (key_entry && self.session.key_entry_can_input())
            || (can_validate
                && (validating
                    || matches!(
                        state.key_state,
                        KeyState::Missing | KeyState::Ready | KeyState::Validating
                    )));
        let border = if focused && focusable_field {
            theme.accent
        } else {
            border
        };
        let border_width = if focused || border == theme.danger {
            1.5
        } else {
            1.0
        };

        let masked = self.session.masked_key();
        let value = masked
            .clone()
            .unwrap_or_else(|| copy.key_placeholder().to_owned());
        let value_tone = if masked.is_some() {
            theme.text
        } else {
            theme.muted
        };

        let mut field = div()
            .id("key-input-field")
            .debug_selector(|| "key-input-field".to_owned())
            .flex()
            .items_center()
            .gap(px(12.))
            .min_h(px(46.))
            .pl(px(16.))
            .pr(px(12.))
            .py(px(11.))
            .rounded(px(FIELD_RADIUS))
            .bg(color(theme.card))
            .border(px(border_width))
            .border_color(color(border))
            .cursor_text()
            .track_focus(&input_focus)
            .tab_stop(focusable_field)
            .focus_visible({
                let ring = focus_ring(theme);
                move |style| style.shadow(ring.clone())
            })
            .on_click({
                let handle = input_focus.clone();
                move |_: &ClickEvent, window, cx| {
                    if focusable_field {
                        handle.focus(window, cx);
                    }
                }
            })
            .when(key_entry, |this| {
                this.on_key_down(cx.listener(Self::on_key_entry_key_down))
            })
            .child(self.focus_probe("key-input-field"))
            .child(icon(assets::ICON_KEY, 18.0, theme.muted))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .text_size(px(14.))
                    .text_color(color(value_tone))
                    .when(masked.is_some(), |this| this.font(mono()))
                    .child(value),
            )
            .when_some(trailing, |this, trailing| {
                this.child(if trailing == assets::ICON_SPINNER {
                    spinner_icon(18.0, helper_tone)
                } else {
                    icon(trailing, 18.0, helper_tone)
                })
            });

        if key_entry {
            if key_pending {
                field = field.child(loading_button(
                    copy.text("处理中…", "Working…").to_owned(),
                    theme,
                ));
            } else {
                if can_save {
                    let label = if availability == CredentialAvailability::SessionOnly {
                        ButtonLabel::UseSessionKey
                    } else {
                        ButtonLabel::SaveKey
                    };
                    field = field.child(primary_button(
                        "btn-save-key".to_owned(),
                        self.focus_for("btn-save-key", cx),
                        self.focus_probe("btn-save-key"),
                        label.text(copy.language),
                        Some(assets::ICON_CHECK_CIRCLE),
                        theme,
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.start_key_save(cx);
                        }),
                    ));
                } else {
                    let label = if availability == CredentialAvailability::SessionOnly {
                        ButtonLabel::UseSessionKey
                    } else {
                        ButtonLabel::SaveKey
                    };
                    field = field.child(disabled_button(
                        "btn-save-key-disabled",
                        label.text(copy.language),
                        Some(assets::ICON_CHECK_CIRCLE),
                        theme,
                    ));
                }
                // Test is an explicit action independent of saving/loading.
                // Only this button can start the one model-list request.
                if key_validating {
                    field = field.child(loading_button(
                        ButtonLabel::Validating.text(copy.language),
                        theme,
                    ));
                } else if can_test {
                    field = field.child(secondary_button(
                        "btn-test-key".to_owned(),
                        self.focus_for("btn-test-key", cx),
                        self.focus_probe("btn-test-key"),
                        ButtonLabel::TestKey.text(copy.language),
                        Some(assets::ICON_BOLT),
                        theme,
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.start_key_test(cx);
                        }),
                    ));
                } else {
                    field = field.child(disabled_button(
                        "btn-test-key-disabled",
                        ButtonLabel::TestKey.text(copy.language),
                        Some(assets::ICON_BOLT),
                        theme,
                    ));
                }
            }
            // Continue runs the same explicit Test when the current Key is not
            // verified yet; a verified current Key advances without another probe.
            let can_continue = self.session.key_entry_can_continue();
            if can_continue {
                field = field.child(primary_button(
                    "btn-continue-key".to_owned(),
                    self.focus_for("btn-continue-key", cx),
                    self.focus_probe("btn-continue-key"),
                    ButtonLabel::Continue.text(copy.language),
                    Some(assets::ICON_ARROW_RIGHT),
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.start_key_continue(cx);
                    }),
                ));
            } else {
                field = field.child(disabled_button(
                    "btn-continue-key-disabled",
                    ButtonLabel::Continue.text(copy.language),
                    Some(assets::ICON_ARROW_RIGHT),
                    theme,
                ));
            }
        } else if validating {
            field = field.child(loading_button(
                ButtonLabel::Validating.text(copy.language),
                theme,
            ));
        } else if can_validate {
            let label = ButtonLabel::Continue.text(copy.language);
            field = field.child(primary_button(
                "btn-demo-token".to_owned(),
                self.focus_for("btn-demo-token", cx),
                self.focus_probe("btn-demo-token"),
                label,
                Some(assets::ICON_ARROW_RIGHT),
                theme,
                cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.begin_demo_validation(window, cx);
                }),
            ));
        } else {
            field = field.child(disabled_button(
                "btn-continue-unavailable",
                ButtonLabel::Continue.text(copy.language),
                Some(assets::ICON_ARROW_RIGHT),
                theme,
            ));
        }

        let field = if focused {
            div()
                .relative()
                .child(
                    div()
                        .absolute()
                        .top(px(-4.))
                        .right(px(-4.))
                        .bottom(px(-4.))
                        .left(px(-4.))
                        .rounded(px(FIELD_RADIUS + 4.0))
                        .with_animation(
                            ElementId::Name(SharedString::from("key-input-halo")),
                            Animation::new(Duration::from_millis(MOTION_FOCUS_MS))
                                .with_easing(ease_out),
                            move |this, delta| this.bg(theme.focus_halo().opacity(delta)),
                        ),
                )
                .child(field)
                .into_any_element()
        } else {
            field.into_any_element()
        };

        let storage_note = if key_entry {
            self.session.key_entry_storage_notice(availability)
        } else {
            copy.key_storage_note().to_owned()
        };

        let mut content = div()
            .id("screen-key")
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(self.page_header(copy, theme, Screen::Key, None))
            .child(field)
            .child(
                div()
                    .text_size(px(12.))
                    .line_height(px(18.))
                    .text_color(color(helper_tone))
                    .px(px(4.))
                    .min_h(px(36.))
                    .child(helper),
            );

        if key_entry {
            match &state.key_state {
                KeyState::Validating => {
                    content = content.child(
                        div()
                            .id("key-validation-running")
                            .debug_selector(|| "key-validation-running".to_owned())
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .px(px(4.))
                            .text_size(px(12.))
                            .text_color(color(theme.muted))
                            .child(spinner_icon(16.0, theme.muted))
                            .child(copy.key_validation_running()),
                    );
                }
                KeyState::Invalid(issue) => {
                    let error = self.session.key_entry_error_text(issue);
                    content = content.child(error_panel(theme, copy, &error)).child(
                        div()
                            .px(px(4.))
                            .text_size(px(12.))
                            .text_color(color(theme.muted))
                            .child(copy.key_not_copyable_note()),
                    );
                }
                KeyState::Valid => {
                    if let Some(catalog) = &state.catalog {
                        content = content.child(
                            div()
                                .id("key-validation-success")
                                .debug_selector(|| "key-validation-success".to_owned())
                                .px(px(4.))
                                .text_size(px(13.))
                                .text_color(color(theme.success))
                                .child(copy.key_validation_success(catalog.models.len())),
                        );
                        let mut rows = Vec::with_capacity(catalog.models.len());
                        for model in &catalog.models {
                            let mut row = div()
                                .id(format!("key-model-{}", model.id))
                                .debug_selector({
                                    let id = model.id.clone();
                                    move || format!("key-model-{id}")
                                })
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(12.))
                                .px(px(18.))
                                .py(px(9.))
                                .text_size(px(13.))
                                .child(
                                    div()
                                        .min_w(px(0.))
                                        .truncate()
                                        .font(mono())
                                        .text_color(color(theme.text))
                                        .child(model.id.clone()),
                                );
                            if model.display_name != model.id {
                                row = row.child(
                                    div()
                                        .flex_none()
                                        .text_size(px(12.))
                                        .text_color(color(theme.muted))
                                        .child(model.display_name.clone()),
                                );
                            }
                            rows.push(row.into_any_element());
                        }
                        if !rows.is_empty() {
                            content = content.child(
                                list_card(theme)
                                    .debug_selector(|| "key-model-list".to_owned())
                                    .children(rows),
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        if key_entry && key_accepts_edits {
            let mut actions = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(12.))
                .px(px(4.));
            if availability == CredentialAvailability::Persistent {
                actions = actions.child(link_button(
                    "btn-load-key".to_owned(),
                    self.focus_for("btn-load-key", cx),
                    self.focus_probe("btn-load-key"),
                    ButtonLabel::LoadSavedKey.text(copy.language),
                    Some(assets::ICON_REFRESH),
                    theme.muted,
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.start_key_load(cx);
                    }),
                ));
            }
            if KEY_PASTE_SUPPORTED {
                actions = actions.child(link_button(
                    "btn-paste-key".to_owned(),
                    self.focus_for("btn-paste-key", cx),
                    self.focus_probe("btn-paste-key"),
                    ButtonLabel::PasteKey.text(copy.language),
                    None,
                    theme.muted,
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.paste_key_from_clipboard(cx);
                    }),
                ));
            }
            actions = actions.child(link_button(
                "btn-clear-key".to_owned(),
                self.focus_for("btn-clear-key", cx),
                self.focus_probe("btn-clear-key"),
                ButtonLabel::Clear.text(copy.language),
                None,
                theme.muted,
                theme,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.session.clear_key_draft();
                    cx.notify();
                }),
            ));
            content = content.child(actions);
        }

        content
            .child(key_storage_note(theme, &storage_note))
            .into_any_element()
    }

    fn screen_clients(&self, copy: Copy, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let installed = self.session.installed_clients();
        let uninstalled_count = self.session.uninstalled_count();
        let installed_is_empty = installed.is_empty();
        let can_write = self.session.capabilities().configure;
        let can_configure = can_write && self.session.selected_target_count() > 0;

        let mut content = div()
            .id("screen-clients")
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(self.page_header(copy, theme, Screen::Clients, None));

        if self.session.masked_key().is_none() {
            content = content.child(warning_note(
                theme,
                if self.session.capabilities().demo_token {
                    copy.no_key_guidance()
                } else if self.session.key_entry_enabled() {
                    copy.key_entry_missing_guidance()
                } else {
                    copy.key_unavailable_guidance()
                },
            ));
        }

        if let Some(warning) = self.session.key_continue_unsaved_notice() {
            content = content.child(
                div()
                    .debug_selector(|| "key-continue-unsaved-warning".to_owned())
                    .child(warning_note(theme, warning)),
            );
        }

        if installed_is_empty {
            let detection = self.session.state.status.install_detection;
            let (title, guidance) = if detection == super::contract::InstallDetection::Unsupported {
                (
                    copy.clients_no_detection_title(),
                    copy.clients_no_detection_guidance(),
                )
            } else {
                (copy.clients_empty_title(), copy.clients_empty_guidance())
            };
            content = content.child(guidance_panel(theme, title, guidance, theme.warn));
        } else {
            let mut rows: Vec<AnyElement> = Vec::new();
            for (index, status) in installed.iter().enumerate() {
                if index > 0 {
                    rows.push(divider(theme));
                }
                rows.push(self.client_row(status, theme, cx));
            }
            content = content.child(list_card(theme).children(rows));
        }

        if uninstalled_count > 0 {
            content = content.child(self.uninstalled_section(copy, theme, cx));
        }

        if self.session.state.status.install_detection == super::contract::InstallDetection::Partial
        {
            content = content.child(guidance_panel(
                theme,
                copy.clients_partial_title(),
                copy.clients_partial_guidance(),
                theme.warn,
            ));
        }

        if self.session.has_wsl_scopes() {
            content = content.child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(6.))
                    .px(px(4.))
                    .text_size(px(12.))
                    .line_height(px(18.))
                    .text_color(color(theme.muted))
                    .child(icon(assets::ICON_INFO, 15.0, theme.muted))
                    .child(copy.wsl_note(self.session.wsl_setup_selectable())),
            );
        }

        let mut footer =
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(16.))
                .child(
                    div()
                        .text_size(px(14.))
                        .text_color(color(theme.muted))
                        .child(copy.selection_summary(
                            self.session.selected_target_count(),
                            installed.len(),
                        )),
                )
                .child(link_button(
                    "btn-select-all".to_owned(),
                    self.focus_for("btn-select-all", cx),
                    self.focus_probe("btn-select-all"),
                    ButtonLabel::SelectAll.text(copy.language),
                    None,
                    theme.muted,
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.session.select_all_installed();
                        cx.notify();
                    }),
                ))
                .child(link_button(
                    "btn-clear-selection".to_owned(),
                    self.focus_for("btn-clear-selection", cx),
                    self.focus_probe("btn-clear-selection"),
                    ButtonLabel::Clear.text(copy.language),
                    None,
                    theme.muted,
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.session.clear_selection();
                        cx.notify();
                    }),
                ))
                .child(link_button(
                    "btn-refresh-clients".to_owned(),
                    self.focus_for("btn-refresh-clients", cx),
                    self.focus_probe("btn-refresh-clients"),
                    ButtonLabel::Refresh.text(copy.language),
                    Some(assets::ICON_REFRESH),
                    theme.muted,
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.session.refresh_status();
                        cx.notify();
                    }),
                ));

        footer = footer.child(div().flex_1());
        if can_configure {
            footer = footer.child(primary_button(
                "btn-configure".to_owned(),
                self.focus_for("btn-configure", cx),
                self.focus_probe("btn-configure"),
                ButtonLabel::ConfigureSelected.text(copy.language),
                Some(assets::ICON_ARROW_RIGHT),
                theme,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    let _ = this.session.configure();
                    cx.notify();
                }),
            ));
        } else {
            footer = footer.child(disabled_button(
                "btn-configure-disabled",
                ButtonLabel::ConfigureSelected.text(copy.language),
                Some(assets::ICON_ARROW_RIGHT),
                theme,
            ));
        }

        content = content.child(footer);
        if !can_configure {
            content = content.child(
                div()
                    .debug_selector(|| "no-selection-guidance".to_owned())
                    .px(px(4.))
                    .text_size(px(13.))
                    .line_height(px(19.))
                    .text_color(color(if can_write { theme.muted } else { theme.warn }))
                    .child(if can_write {
                        copy.no_selection_guidance()
                    } else {
                        copy.configure_unavailable_guidance()
                    }),
            );
        }

        if let Some(notice) = &self.session.state.notice {
            content = content.child(guidance_panel(
                theme,
                copy.text("提示", "Notice"),
                notice,
                theme.accent_text,
            ));
        }

        content.into_any_element()
    }

    fn client_row(
        &self,
        status: &ClientStatus,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let copy = self.session.copy();
        let client = status.client;
        let selected = self.session.is_client_selected(client);
        let method = self.session.client_method(status);
        let manual = method == ConfigureMethod::Steps;
        let client_selectable = self.session.client_has_setup_supported(client);
        let row_id = format!("client-row-{}", client.as_str());
        let row_focus = client_selectable.then(|| self.focus_for(&row_id, cx));
        let row_probe = client_selectable.then(|| self.focus_probe(&row_id));
        let toggle = cx.listener(move |this, _: &ClickEvent, _, cx| {
            this.session.toggle_client(client);
            cx.notify();
        });

        let (badge_icon, badge_label, badge_tone) = if status.configured {
            (
                assets::ICON_CHECK_CIRCLE,
                format!(
                    "{} · {}",
                    copy.configured_note(),
                    copy.text("重新配置", "Reconfigure")
                ),
                theme.success,
            )
        } else {
            (method_icon(method), method_label(copy, method), theme.muted)
        };

        let mut cells: Vec<AnyElement> = Vec::new();
        if let Some(probe) = row_probe {
            cells.push(probe);
        } else {
            cells.push(selection_spacer());
        }
        if client_selectable {
            cells.push(checkbox(
                selected,
                theme,
                &format!("client-{}-check", client.as_str()),
            ));
        }
        cells.push(logo_square(
            client,
            32.0,
            18.0,
            theme.app_bg,
            theme.line,
            logo_tone(client, theme),
        ));
        cells.push(
            div()
                .flex_1()
                .min_w(px(0.))
                .text_size(px(15.))
                .font_weight(WEIGHT_MEDIUM)
                .text_color(color(theme.text))
                .truncate()
                .child(copy.client_name(client))
                .into_any_element(),
        );
        cells.push(method_badge(
            badge_icon,
            badge_label,
            badge_tone,
            format!("client-method-{}", client.as_str()),
        ));
        if manual && status.scopes.iter().any(Scope::is_native) {
            cells.push(self.client_steps_button(client, &Scope::Native, copy, theme, cx));
        }

        let header_base = div()
            .flex()
            .items_center()
            .gap(px(14.))
            .min_w(px(0.))
            .h(px(52.))
            .px(px(18.));
        let header = if let Some(focus) = row_focus {
            let ring = focus_ring(theme);
            header_base
                .id(row_id)
                .debug_selector({
                    let value = format!("client-row-{}", client.as_str());
                    move || value.clone()
                })
                .cursor_pointer()
                .track_focus(&focus)
                .tab_stop(true)
                .focus_visible(move |style| style.shadow(ring.clone()))
                .on_click(toggle)
                .children(cells)
        } else {
            header_base
                .id(format!("client-header-{}", client.as_str()))
                .debug_selector({
                    let value = format!("client-header-{}", client.as_str());
                    move || value.clone()
                })
                .children(cells)
        };
        let mut row = div()
            .flex()
            .flex_col()
            .min_w(px(0.))
            .when(selected && client_selectable, |this| {
                this.bg(color(theme.selected_row))
            })
            .when(client_selectable, |this| {
                this.hover(move |style| style.bg(color(theme.active_bg)))
            })
            .child(header);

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
            let scope_method = self.session.scope_method(status, scope);
            let scope_manual = scope_method == ConfigureMethod::Steps;
            let scope_selectable = self.session.is_setup_supported(&target);
            let scope_id = format!("scope-row-{}-{}", client.as_str(), scope_index(scope));
            let scope_focus = scope_selectable.then(|| self.focus_for(&scope_id, cx));
            let scope_probe = scope_selectable.then(|| self.focus_probe(&scope_id));
            let toggle_scope = cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.session.toggle_scope(target.clone());
                cx.notify();
            });

            let mut scope_cells: Vec<AnyElement> = Vec::new();
            if let Some(probe) = scope_probe {
                scope_cells.push(probe);
            } else {
                scope_cells.push(selection_spacer());
            }
            if scope_selectable {
                scope_cells.push(checkbox(
                    scope_selected,
                    theme,
                    &format!("scope-{}-{}-check", client.as_str(), scope_index(scope)),
                ));
            }
            scope_cells.push(
                div()
                    .text_size(px(13.))
                    .text_color(color(theme.muted))
                    .child(copy.scope_label(scope))
                    .into_any_element(),
            );
            scope_cells.push(method_badge(
                method_icon(scope_method),
                method_label(copy, scope_method),
                theme.muted,
                format!("scope-method-{}-{}", client.as_str(), scope_index(scope)),
            ));
            if scope_manual {
                scope_cells.push(self.client_steps_button(client, scope, copy, theme, cx));
            }
            scope_cells.push(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .truncate()
                    .text_size(px(12.))
                    .text_color(color(theme.muted))
                    .child(copy.scope_note(scope, scope_method))
                    .into_any_element(),
            );

            let scope_base = div()
                .flex()
                .items_center()
                .gap(px(10.))
                .h(px(38.))
                .pl(px(62.))
                .pr(px(18.));
            let scope_row = if let Some(focus) = scope_focus {
                let ring = focus_ring(theme);
                scope_base
                    .id(scope_id)
                    .debug_selector({
                        let value = format!("scope-row-{}-{}", client.as_str(), scope_index(scope));
                        move || value.clone()
                    })
                    .cursor_pointer()
                    .track_focus(&focus)
                    .tab_stop(true)
                    .focus_visible(move |style| style.shadow(ring.clone()))
                    .on_click(toggle_scope)
                    .children(scope_cells)
            } else {
                let value = format!("scope-header-{}-{}", client.as_str(), scope_index(scope));
                scope_base
                    .id(value.clone())
                    .debug_selector(move || value.clone())
                    .children(scope_cells)
            };
            row = row.child(divider(theme)).child(scope_row);
        }

        if let Some(warning) = copy.client_warning(client) {
            row = row.child(
                div()
                    .px(px(18.))
                    .pb(px(10.))
                    .pl(px(62.))
                    .child(warning_inline(theme, warning)),
            );
        }

        row.into_any_element()
    }

    /// The existing manual-steps action, mounted on a Cursor/Cline client or
    /// WSL row. Its stable id matches the Results action for the same target.
    fn client_steps_button(
        &self,
        client: ClientId,
        scope: &Scope,
        copy: Copy,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let id = format!("btn-view-steps-{}-{}", client.as_str(), scope_index(scope));
        link_button(
            id.clone(),
            self.focus_for(&id, cx),
            self.focus_probe(&id),
            ButtonLabel::ViewSteps.text(copy.language),
            Some(assets::ICON_ARROW_RIGHT),
            theme.accent_text,
            theme,
            cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.session.open_steps(client);
                cx.notify();
            }),
        )
    }

    fn uninstalled_section(&self, copy: Copy, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let uninstalled = self.session.uninstalled_clients();
        let count = uninstalled.len();

        if self.session.state.show_uninstalled {
            let mut rows: Vec<AnyElement> = Vec::new();
            for (index, status) in uninstalled.iter().enumerate() {
                if index > 0 {
                    rows.push(divider(theme));
                }
                rows.push(self.uninstalled_row(status, copy, theme));
            }
            return div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(4.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(color(theme.muted))
                                .child(copy.uninstalled_heading()),
                        )
                        .child(link_button(
                            "btn-collapse-uninstalled".to_owned(),
                            self.focus_for("btn-uninstalled-disclosure", cx),
                            self.focus_probe("btn-uninstalled-disclosure"),
                            ButtonLabel::Collapse.text(copy.language),
                            None,
                            theme.muted,
                            theme,
                            cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.session.toggle_uninstalled();
                                cx.notify();
                            }),
                        )),
                )
                .child(list_card(theme).children(rows))
                .into_any_element();
        }

        let mut stack = div().flex().items_center();
        for (index, status) in uninstalled.iter().take(7).enumerate() {
            stack = stack.child(
                div()
                    .when(index > 0, |this| this.ml(px(-8.)))
                    .child(logo_square(
                        status.client,
                        24.0,
                        15.0,
                        theme.app_bg,
                        theme.line,
                        theme.muted,
                    )),
            );
        }

        div()
            .id("btn-expand-uninstalled")
            .debug_selector(|| "btn-expand-uninstalled".to_owned())
            .flex()
            .items_center()
            .gap(px(10.))
            .px(px(4.))
            .py(px(4.))
            .cursor_pointer()
            .track_focus(&self.focus_for("btn-uninstalled-disclosure", cx))
            .tab_stop(true)
            .focus_visible({
                let ring = focus_ring(theme);
                move |style| style.shadow(ring.clone())
            })
            .hover(move |style| style.bg(color(theme.selected_row)))
            .rounded(px(8.))
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.toggle_uninstalled();
                cx.notify();
            }))
            .child(self.focus_probe("btn-uninstalled-disclosure"))
            .child(stack)
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(color(theme.muted))
                    .child(copy.uninstalled_summary(count)),
            )
            .child(icon(assets::ICON_CHEVRON_DOWN, 16.0, theme.muted))
            .into_any_element()
    }

    fn uninstalled_row(&self, status: &ClientStatus, copy: Copy, theme: Theme) -> AnyElement {
        div()
            .id(format!("client-uninstalled-{}", status.client.as_str()))
            .debug_selector(|| format!("uninstalled-row-{}", status.client.as_str()))
            .flex()
            .items_center()
            .gap(px(14.))
            .min_h(px(48.))
            .min_w(px(0.))
            .px(px(18.))
            .py(px(8.))
            .opacity(0.72)
            .child(checkbox(
                false,
                theme,
                &format!("uninstalled-{}-check", status.client.as_str()),
            ))
            .child(logo_square(
                status.client,
                32.0,
                18.0,
                theme.app_bg,
                theme.line,
                theme.muted,
            ))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .text_size(px(15.))
                    .font_weight(WEIGHT_MEDIUM)
                    .text_color(color(theme.text))
                    .truncate()
                    .child(copy.client_name(status.client)),
            )
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(color(theme.muted))
                    .child(copy.no_install_evidence()),
            )
            .into_any_element()
    }

    fn screen_results(&self, copy: Copy, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(report) = self.session.state.results.as_ref() else {
            let mut panel = guidance_panel(
                theme,
                copy.results_empty_title(),
                copy.results_empty_guidance(),
                theme.accent_text,
            );
            if self.session.masked_key().is_none() {
                panel = panel.child(
                    div()
                        .text_size(px(12.))
                        .line_height(px(18.))
                        .text_color(color(theme.warn))
                        .child(if self.session.capabilities().demo_token {
                            copy.no_key_guidance()
                        } else if self.session.key_entry_enabled() {
                            copy.key_entry_missing_guidance()
                        } else {
                            copy.key_unavailable_guidance()
                        }),
                );
            }
            return div()
                .id("screen-results")
                .flex()
                .flex_col()
                .gap(px(12.))
                .child(self.page_header(copy, theme, Screen::Results, None))
                .child(panel)
                .into_any_element();
        };

        let mut content = div()
            .id("screen-results")
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(self.page_header(
                copy,
                theme,
                Screen::Results,
                Some(copy.results_summary(&report.stats())),
            ));

        if let Some(issue) = &report.issue {
            let error = self.session.error_text(issue);
            content = content.child(error_panel(theme, copy, &error));
        }
        if let Some(notice) = &self.session.state.notice {
            content = content.child(
                guidance_panel(
                    theme,
                    copy.text("提示", "Notice"),
                    notice,
                    theme.accent_text,
                )
                .debug_selector(|| "results-notice".to_owned()),
            );
        }

        let mut rows: Vec<AnyElement> = Vec::new();
        let animate_rows = self.page_animation_enabled.get();
        for (index, outcome) in report.outcomes.iter().enumerate() {
            if index > 0 {
                rows.push(divider(theme));
            }
            // Three Claude Code rows (this device, Ubuntu, Debian) share one
            // name; show the scope only when the client appears more than once.
            let show_scope = report
                .outcomes
                .iter()
                .filter(|other| other.target.client == outcome.target.client)
                .count()
                > 1;
            rows.push(self.result_row(outcome, index, animate_rows, show_scope, theme, cx));
        }

        if !rows.is_empty() {
            content = content.child(list_card(theme).children(rows));
        }

        let mut footer = div().flex().flex_wrap().items_center().gap(px(16.));
        if self.session.capabilities().undo {
            footer = footer.child(link_button(
                "btn-undo-all".to_owned(),
                self.focus_for("btn-undo-all", cx),
                self.focus_probe("btn-undo-all"),
                ButtonLabel::UndoAll.text(copy.language),
                Some(assets::ICON_UNDO),
                theme.muted,
                theme,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.session.undo_all();
                    cx.notify();
                }),
            ));
        }
        content = content.child(footer.child(div().flex_1()).child(primary_button(
            "btn-back-to-clients".to_owned(),
            self.focus_for("btn-back-to-clients", cx),
            self.focus_probe("btn-back-to-clients"),
            ButtonLabel::Done.text(copy.language),
            Some(assets::ICON_ARROW_RIGHT),
            theme,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.session.back_to_clients();
                cx.notify();
            }),
        )));

        content.into_any_element()
    }

    fn result_row(
        &self,
        outcome: &TargetOutcome,
        row_index: usize,
        animate: bool,
        show_scope: bool,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let copy = self.session.copy();
        let target = outcome.target.clone();
        let (status_icon, status_tone) = result_status_visual(theme, outcome.status);
        let scope = scope_index(&outcome.target.scope);
        let client = outcome.target.client.as_str();
        let scope_key = format!("{client}-{scope}");
        let action_id = |name: &str| format!("btn-{name}-{scope_key}");
        #[cfg(test)]
        if show_scope {
            self.rendered_result_scopes
                .borrow_mut()
                .push(copy.scope_label(&outcome.target.scope));
        }

        let mut actions = div().flex().items_center().gap(px(12.));
        if outcome.status == OutcomeStatus::Failed {
            let id = action_id("retry-target");
            actions = actions.child(link_button(
                id.clone(),
                self.focus_for(&id, cx),
                self.focus_probe(&id),
                ButtonLabel::Retry.text(copy.language),
                Some(assets::ICON_REFRESH),
                theme.accent_text,
                theme,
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
            let id = action_id("restart-claude");
            actions = actions.child(link_button(
                id.clone(),
                self.focus_for(&id, cx),
                self.focus_probe(&id),
                ButtonLabel::RestartClaudeDesktop.text(copy.language),
                Some(assets::ICON_RESTART),
                theme.accent_text,
                theme,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.request_restart(client);
                    cx.notify();
                }),
            ));
        }
        if outcome.status == OutcomeStatus::AwaitingConfirmation
            && outcome.target.client.as_str() == "cherry-studio"
        {
            let id = action_id("open-cherry");
            actions = actions.child(link_button(
                id.clone(),
                self.focus_for(&id, cx),
                self.focus_probe(&id),
                ButtonLabel::OpenCherryStudio.text(copy.language),
                Some(assets::ICON_EXTERNAL),
                theme.accent_text,
                theme,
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
            let id = action_id("view-steps");
            actions = actions.child(link_button(
                id.clone(),
                self.focus_for(&id, cx),
                self.focus_probe(&id),
                ButtonLabel::ViewSteps.text(copy.language),
                Some(assets::ICON_ARROW_RIGHT),
                theme.accent_text,
                theme,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.open_steps(client);
                    cx.notify();
                }),
            ));
        }
        if outcome.can_undo && self.session.capabilities().undo {
            let undo_target = outcome.target.clone();
            let id = action_id("undo-target");
            actions = actions.child(link_button(
                id.clone(),
                self.focus_for(&id, cx),
                self.focus_probe(&id),
                ButtonLabel::Undo.text(copy.language),
                Some(assets::ICON_UNDO),
                theme.muted,
                theme,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.session.undo_target(undo_target.clone());
                    cx.notify();
                }),
            ));
        }

        let mut row = div()
            .flex()
            .items_center()
            .gap(px(14.))
            .min_h(px(64.))
            .px(px(18.))
            .py(px(12.))
            .child(logo_square(
                outcome.target.client,
                32.0,
                18.0,
                theme.app_bg,
                theme.line,
                logo_tone(outcome.target.client, theme),
            ))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.))
                            .text_size(px(15.))
                            .font_weight(WEIGHT_MEDIUM)
                            .text_color(color(theme.text))
                            .child(copy.client_name(outcome.target.client))
                            .when(show_scope, |this| {
                                this.child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(WEIGHT_REGULAR)
                                        .text_color(color(theme.muted))
                                        .child(copy.scope_label(&outcome.target.scope)),
                                )
                            })
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.))
                                    .text_size(px(13.))
                                    .font_weight(WEIGHT_MEDIUM)
                                    .text_color(color(status_tone))
                                    .child(icon(status_icon, 15.0, status_tone))
                                    .child(copy.result_status(outcome.status)),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .line_height(px(19.))
                            .text_color(color(theme.muted))
                            .child(copy.result_next_step(outcome)),
                    )
                    .when_some(
                        copy.client_warning(outcome.target.client),
                        |this, warning| {
                            let selector = format!(
                                "result-warning-{}-{}",
                                outcome.target.client.as_str(),
                                scope_index(&outcome.target.scope)
                            );
                            this.child(
                                div()
                                    .id(selector.clone())
                                    .debug_selector(move || selector)
                                    .pt(px(2.))
                                    .child(warning_inline(theme, warning)),
                            )
                        },
                    ),
            )
            .child(actions);

        row = row.when(outcome.status == OutcomeStatus::Failed, |this| {
            this.bg(color(theme.selected_row))
        });

        if !animate {
            return row.into_any_element();
        }

        row.with_animation(
            ElementId::Name(SharedString::from(format!(
                "result-row-{row_index}-{scope_key}"
            ))),
            Animation::new(Duration::from_millis(MOTION_ROW_MS))
                .with_easing(row_reveal_easing(row_index)),
            |this, delta| this.opacity(delta).relative().top(px(6.0 * (1.0 - delta))),
        )
        .into_any_element()
    }

    fn screen_steps(&self, copy: Copy, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let key = self.session.has_key();
        let has_results = self.session.state.results.is_some();
        let manual = self.session.manual_config();
        let focus = self
            .session
            .state
            .steps_focus
            .unwrap_or_else(|| ClientId::from_static("cursor"));

        let mut header = div().flex().flex_col().gap(px(12.));
        let mut bars = div().flex().gap(px(4.));
        for index in 1..=4 {
            bars = bars.child(step_bar(index, 4, theme));
        }
        header = header
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(bars)
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(color(theme.muted))
                            .child(copy.screen_kicker(Screen::Steps)),
                    ),
            )
            .child(
                div()
                    .font(serif(WEIGHT_REGULAR))
                    .text_size(px(36.))
                    .line_height(px(43.))
                    .text_color(color(theme.text))
                    .child(format!(
                        "{} {}",
                        copy.text("手动配置", "Manual setup"),
                        copy.client_name(focus)
                    )),
            )
            .child(
                div()
                    .text_size(px(15.))
                    .line_height(px(24.))
                    .text_color(color(theme.muted))
                    .child(match copy.language {
                        super::copy::Language::Chinese => format!(
                            "{} 的配置 Alloto 不会替你写，照下面三步填一次。",
                            copy.client_name(focus)
                        ),
                        super::copy::Language::English => format!(
                            "Alloto does not write {}'s configuration; fill it in once using the three steps below.",
                            copy.client_name(focus)
                        ),
                    }),
            );

        let mut content = div()
            .id("screen-steps")
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(header);

        if !key {
            content = content
                .child(warning_note(
                    theme,
                    if self.session.capabilities().demo_token {
                        copy.steps_no_key()
                    } else if self.session.key_entry_enabled() {
                        copy.key_entry_missing_guidance()
                    } else {
                        copy.key_unavailable_guidance()
                    },
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .child(secondary_button(
                            "btn-steps-back-clients".to_owned(),
                            self.focus_for("btn-steps-back-clients", cx),
                            self.focus_probe("btn-steps-back-clients"),
                            ButtonLabel::BackToClients.text(copy.language),
                            Some(assets::ICON_ARROW_LEFT),
                            theme,
                            cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.session.back_to_clients();
                                cx.notify();
                            }),
                        ))
                        .child(primary_button(
                            "btn-back-results".to_owned(),
                            self.focus_for("btn-back-results", cx),
                            self.focus_probe("btn-back-results"),
                            ButtonLabel::FilledIn.text(copy.language),
                            Some(assets::ICON_ARROW_RIGHT),
                            theme,
                            cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.session.back_to_results();
                                cx.notify();
                            }),
                        )),
                );
            return content.into_any_element();
        }

        let manual_available = manual.is_ok();
        let base_url = manual
            .as_ref()
            .map(|config| config.value(ManualField::BaseUrl).to_owned())
            .unwrap_or_else(|_| "—".to_owned());
        let model = manual
            .as_ref()
            .map(|config| config.value(ManualField::Model).to_owned())
            .unwrap_or_else(|_| "—".to_owned());

        let cursor_id = ClientId::from_static("cursor");
        let cline_id = ClientId::from_static("cline");
        let segment = div()
            .flex()
            .items_center()
            .gap(px(2.))
            .p(px(3.))
            .rounded(px(SEGMENT_RADIUS))
            .bg(color(theme.active_bg))
            .self_start()
            .child(self.step_segment(cursor_id, focus, theme, cx))
            .child(self.step_segment(cline_id, focus, theme, cx));

        let values = list_card(theme)
            .child(self.manual_value_row(
                copy.base_url_label(),
                base_url,
                ManualField::BaseUrl,
                manual_available,
                "btn-copy-base-url".to_owned(),
                self.focus_for("btn-copy-base-url", cx),
                self.focus_probe("btn-copy-base-url"),
                None,
                theme,
                cx,
            ))
            .child(divider(theme))
            .child(self.manual_value_row(
                copy.model_label(),
                model,
                ManualField::Model,
                manual_available,
                "btn-copy-model".to_owned(),
                self.focus_for("btn-copy-model", cx),
                self.focus_probe("btn-copy-model"),
                None,
                theme,
                cx,
            ));

        let steps: &[&'static str] = if focus.as_str() == "cline" {
            &copy.cline_steps()
        } else {
            &copy.cursor_steps()
        };

        let mut step_list = div().flex().flex_col().gap(px(10.)).mt(px(6.));
        for (index, step) in steps.iter().enumerate() {
            step_list = step_list.child(
                div()
                    .id(format!("steps-step-{}", index + 1))
                    .debug_selector(move || format!("steps-step-{}", index + 1))
                    .flex()
                    .items_start()
                    .gap(px(12.))
                    .min_w(px(0.))
                    .child(
                        div()
                            .size(px(22.))
                            .flex_none()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded_full()
                            .border_1()
                            .border_color(color(theme.input_line))
                            .text_size(px(12.))
                            .text_color(color(theme.muted))
                            .child(format!("{}", index + 1)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .pt(px(1.))
                            .text_size(px(14.))
                            .line_height(px(22.))
                            .text_color(color(theme.text))
                            .child((*step).to_owned()),
                    ),
            );
        }

        if let Err(reason) = &manual {
            let unavailable = copy.manual_copy_unavailable(*reason);
            content = content.child(guidance_panel(
                theme,
                &unavailable.title,
                &unavailable.guidance,
                theme.warn,
            ));
        }

        content = content.child(segment).child(values).child(step_list).child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(12.))
                .mt(px(10.))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(12.))
                        .child(secondary_button(
                            "btn-steps-back-clients".to_owned(),
                            self.focus_for("btn-steps-back-clients", cx),
                            self.focus_probe("btn-steps-back-clients"),
                            ButtonLabel::BackToClients.text(copy.language),
                            Some(assets::ICON_ARROW_LEFT),
                            theme,
                            cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.session.back_to_clients();
                                cx.notify();
                            }),
                        ))
                        .when(has_results, |this| {
                            this.child(link_button(
                                "btn-back-results-link".to_owned(),
                                self.focus_for("btn-back-results-link", cx),
                                self.focus_probe("btn-back-results-link"),
                                ButtonLabel::BackToResults.text(copy.language),
                                None,
                                theme.muted,
                                theme,
                                cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.session.back_to_results();
                                    cx.notify();
                                }),
                            ))
                        }),
                )
                .child(primary_button(
                    "btn-back-results".to_owned(),
                    self.focus_for("btn-back-results", cx),
                    self.focus_probe("btn-back-results"),
                    ButtonLabel::FilledIn.text(copy.language),
                    Some(assets::ICON_ARROW_RIGHT),
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.session.back_to_results();
                        cx.notify();
                    }),
                )),
        );

        content.into_any_element()
    }

    fn step_segment(
        &self,
        client: ClientId,
        focus: ClientId,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let selected = client == focus;
        let copy = self.session.copy();
        let id = format!("steps-{}", client.as_str());
        let focus_handle = self.focus_for(&id, cx);
        let probe = self.focus_probe(&id);
        div()
            .id(id)
            .flex()
            .items_center()
            .gap(px(8.))
            .h(px(30.))
            .px(px(12.))
            .rounded(px(8.))
            .when(selected, |this| {
                this.bg(color(theme.card)).shadow(vec![BoxShadow {
                    color: color(theme.line).into(),
                    offset: point(px(0.), px(1.)),
                    blur_radius: px(2.),
                    spread_radius: px(0.),
                    inset: false,
                }])
            })
            .cursor_pointer()
            .track_focus(&focus_handle)
            .tab_stop(true)
            .focus_visible({
                let ring = focus_ring(theme);
                move |style| style.shadow(ring.clone())
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.session.set_steps_focus(client);
                cx.notify();
            }))
            .child(probe)
            .child(logo_square(
                client,
                22.0,
                15.0,
                theme.app_bg,
                theme.line,
                logo_tone(client, theme),
            ))
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(WEIGHT_MEDIUM)
                    .text_color(color(if selected { theme.text } else { theme.muted }))
                    .child(copy.client_name(client)),
            )
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn manual_value_row(
        &self,
        label: &str,
        display_value: String,
        field: ManualField,
        enabled: bool,
        id: String,
        focus: FocusHandle,
        probe: AnyElement,
        extra_icon: Option<&'static str>,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let mut button = div()
            .id(id.clone())
            .debug_selector({
                let value = id.clone();
                move || value.clone()
            })
            .size(px(32.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(8.));
        if enabled {
            let ring = focus_ring(theme);
            button = button
                .cursor_pointer()
                .track_focus(&focus)
                .tab_stop(true)
                .focus_visible(move |style| style.shadow(ring.clone()))
                .hover(move |style| style.bg(color(theme.selected_row)))
                .active(move |style| style.opacity(0.97))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    let _ = this.session.copy_manual_value(field, |value| {
                        cx.write_to_clipboard(ClipboardItem::new_string(value.to_owned()));
                    });
                }));
        } else {
            button = button.opacity(0.45);
        }
        button = button
            .child(icon(assets::ICON_COPY, 18.0, theme.muted))
            .child(probe);

        let mut row = div()
            .flex()
            .items_center()
            .gap(px(12.))
            .min_h(px(56.))
            .min_w(px(0.))
            .px(px(18.))
            .py(px(10.))
            .child(
                div()
                    .w(px(84.))
                    .flex_none()
                    .text_size(px(13.))
                    .text_color(color(theme.muted))
                    .child(label.to_owned()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .font(mono())
                    .text_size(px(14.))
                    .text_color(color(theme.text))
                    .truncate()
                    .child(display_value),
            );
        if let Some(path) = extra_icon {
            row = row.child(icon(path, 18.0, theme.muted));
        }
        row.child(button).into_any_element()
    }

    fn screen_settings(&self, copy: Copy, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.session.state;
        let capabilities = self.session.capabilities();
        let change_key = link_button(
            "btn-change-key".to_owned(),
            self.focus_for("btn-change-key", cx),
            self.focus_probe("btn-change-key"),
            ButtonLabel::ChangeKey.text(copy.language),
            None,
            theme.accent_text,
            theme,
            cx.listener(|this, _: &ClickEvent, _, cx| {
                // Asking to change the key withdraws the old pair immediately.
                // Cancelling or leaving the key screen must not make the old
                // values copyable again.
                this.session.change_key();
                cx.notify();
            }),
        );
        let mut key_actions = div().flex().items_center().gap(px(12.)).child(change_key);
        if self.session.can_remove_saved_key() {
            key_actions = key_actions.child(link_button(
                "btn-remove-key".to_owned(),
                self.focus_for("btn-remove-key", cx),
                self.focus_probe("btn-remove-key"),
                ButtonLabel::RemoveKey.text(copy.language),
                Some(assets::ICON_X_CIRCLE),
                theme.danger,
                theme,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.start_key_remove(cx);
                }),
            ));
        }
        let key_actions = key_actions.into_any_element();
        let key_subtitle = self
            .session
            .masked_key()
            .unwrap_or_else(|| copy.text("未填写", "Not set").to_owned());
        let sync_toggle_available = self.session.sync_toggle_available();
        let sync_trailing = if capabilities.sync_models {
            let mut trailing = div().flex().items_center().gap(px(12.)).child(link_button(
                "btn-sync-now".to_owned(),
                self.focus_for("btn-sync-now", cx),
                self.focus_probe("btn-sync-now"),
                ButtonLabel::SyncNow.text(copy.language),
                None,
                theme.muted,
                theme,
                cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.start_sync(cx);
                    cx.notify();
                }),
            ));
            // A switch is interactive only when a durable store can retain the
            // choice. Without one it is painted off and disabled, never as an
            // in-memory "enabled" preference.
            trailing = if sync_toggle_available {
                trailing.child(switch(
                    "toggle-sync-models".to_owned(),
                    self.focus_for("toggle-sync-models", cx),
                    self.focus_probe("toggle-sync-models"),
                    self.session.sync_new_models_on(),
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.session.toggle_sync_new_models();
                        cx.notify();
                    }),
                ))
            } else {
                trailing.child(switch_disabled("toggle-sync-models-disabled", false, theme))
            };
            Some(trailing.into_any_element())
        } else {
            Some(switch_disabled("toggle-sync-models-disabled", false, theme).into_any_element())
        };
        let sync_subtitle = if sync_toggle_available {
            copy.settings_sync_last(state.settings.last_sync.as_deref())
        } else if capabilities.sync_models {
            copy.settings_sync_automatic_unavailable().to_owned()
        } else {
            copy.sync_unavailable_guidance().to_owned()
        };
        let sync_subtitle = div().child(sync_subtitle).when(
            capabilities.sync_models && !sync_toggle_available,
            |this| {
                this.when_some(state.settings.last_sync.as_deref(), |this, last_sync| {
                    this.child(
                        div()
                            .debug_selector(|| "settings-manual-sync-time".to_owned())
                            .child(copy.settings_sync_last(Some(last_sync))),
                    )
                })
            },
        );
        // Native Windows saves the key in Credential Manager. Without a loaded
        // preference store a disabled remember switch would wrongly imply the
        // key is not retained, so show the Windows storage heading and the
        // disabled/unconfirmed copy because this state fails closed without an
        // automatic load.
        let remember_row = if self.session.native_windows_storage_note() {
            settings_row(
                theme,
                assets::ICON_KEY,
                copy.settings_native_windows_heading(),
                settings_storage_note(theme, &self.session.windows_key_storage_notice()),
                None,
            )
        } else {
            // The remember-key choice is saved only when both a durable store
            // is loaded and the platform can persist the key. Otherwise this
            // build cannot make the promise, so the switch stays off and
            // disabled.
            let remember_available = self.session.remember_key_available();
            let remember_trailing = if remember_available {
                switch(
                    "toggle-remember-key".to_owned(),
                    self.focus_for("toggle-remember-key", cx),
                    self.focus_probe("toggle-remember-key"),
                    self.session.remember_key_on(),
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.session.toggle_remember_key();
                        cx.notify();
                    }),
                )
                .into_any_element()
            } else {
                switch_disabled("toggle-remember-key-disabled", false, theme).into_any_element()
            };
            let remember_subtitle = if remember_available {
                if copy.is_windows() {
                    settings_storage_note(theme, &self.session.windows_key_storage_notice())
                } else {
                    settings_storage_note(theme, copy.settings_remember_note())
                }
            } else {
                settings_storage_note(theme, copy.settings_remember_unavailable())
            };
            settings_row(
                theme,
                assets::ICON_KEY,
                copy.settings_remember_heading(),
                remember_subtitle,
                Some(remember_trailing),
            )
        };
        let account = list_card(theme)
            .child(settings_row(
                theme,
                assets::ICON_KEY,
                copy.settings_key_heading(),
                key_subtitle,
                Some(key_actions),
            ))
            .child(divider(theme))
            .child(remember_row)
            .child(divider(theme))
            .child(settings_row(
                theme,
                assets::ICON_BOX,
                copy.settings_sync_heading(),
                sync_subtitle,
                sync_trailing,
            ));

        let auto_update_toggle_available = self.session.auto_update_toggle_available();
        let update_supported = self.session.update_supported();
        let update_restart_supported = self.session.update_restart_supported();
        let update_restart_requested = self.session.update_restart_requested();
        let update_busy =
            self.session.update_pending() || state.settings.update == UpdateState::Restarting;
        let update_locked = update_busy || update_restart_requested;
        let update_trailing = if update_supported || update_locked {
            let mut trailing = div().flex().items_center().gap(px(12.));
            if update_busy {
                trailing = trailing.child(loading_button(
                    copy.text("处理中…", "Working…").to_owned(),
                    theme,
                ));
            } else if update_restart_requested {
                // The backend accepted the restart; nothing else may start in
                // this run, and the label never claims the app is current.
                trailing = trailing.child(loading_button(
                    copy.update_restart_succeeded().to_owned(),
                    theme,
                ));
            } else {
                trailing = trailing.child(link_button(
                    "btn-check-updates".to_owned(),
                    self.focus_for("btn-check-updates", cx),
                    self.focus_probe("btn-check-updates"),
                    ButtonLabel::CheckForUpdates.text(copy.language),
                    None,
                    theme.muted,
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.start_update_check(cx);
                    }),
                ));
            }
            match &state.settings.update {
                UpdateState::Available(_) if !update_locked => {
                    trailing = trailing.child(secondary_button(
                        "btn-download-update".to_owned(),
                        self.focus_for("btn-download-update", cx),
                        self.focus_probe("btn-download-update"),
                        ButtonLabel::DownloadUpdate.text(copy.language),
                        Some(assets::ICON_ARROW_RIGHT),
                        theme,
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.start_update_download(cx);
                        }),
                    ));
                    // Leaving the selected release staged for later: clears the
                    // offer without downloading, restarting, or writing anything.
                    trailing = trailing.child(link_button(
                        "btn-download-update-later".to_owned(),
                        self.focus_for("btn-download-update-later", cx),
                        self.focus_probe("btn-download-update-later"),
                        ButtonLabel::UpdateLater.text(copy.language),
                        None,
                        theme.muted,
                        theme,
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.session.leave_update_for_later();
                            cx.notify();
                        }),
                    ));
                }
                UpdateState::Staged(_) if !update_locked && update_restart_supported => {
                    trailing = trailing.child(primary_button(
                        "btn-restart-update".to_owned(),
                        self.focus_for("btn-restart-update", cx),
                        self.focus_probe("btn-restart-update"),
                        ButtonLabel::RestartToUpdate.text(copy.language),
                        Some(assets::ICON_REFRESH),
                        theme,
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.start_update_restart(cx);
                        }),
                    ));
                }
                UpdateState::Failed(_) if !update_locked => {
                    trailing = trailing.child(link_button(
                        "btn-retry-update".to_owned(),
                        self.focus_for("btn-retry-update", cx),
                        self.focus_probe("btn-retry-update"),
                        ButtonLabel::Retry.text(copy.language),
                        Some(assets::ICON_REFRESH),
                        theme.accent_text,
                        theme,
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.start_update_retry(cx);
                        }),
                    ));
                }
                _ => {}
            }
            trailing = if auto_update_toggle_available {
                trailing.child(switch(
                    "toggle-auto-update".to_owned(),
                    self.focus_for("toggle-auto-update", cx),
                    self.focus_probe("toggle-auto-update"),
                    self.session.auto_update_on(),
                    theme,
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.session.toggle_auto_update();
                        cx.notify();
                    }),
                ))
            } else {
                trailing.child(switch_disabled("toggle-auto-update-disabled", false, theme))
            };
            Some(trailing.into_any_element())
        } else {
            Some(switch_disabled("toggle-auto-update-disabled", false, theme).into_any_element())
        };
        let update_subtitle = if update_supported || update_locked {
            match &state.settings.update {
                UpdateState::RestartRequested => self
                    .session
                    .update_handoff_version()
                    .map(|version| copy.update_restart_requested_for(version))
                    .unwrap_or_else(|| copy.update_state(&state.settings.update)),
                UpdateState::Staged(_) if !update_restart_supported => {
                    copy.update_staged_handoff_pending().to_owned()
                }
                _ => copy.update_state(&state.settings.update),
            }
        } else {
            copy.update_unavailable_guidance().to_owned()
        };
        let updates = list_card(theme)
            .child(settings_row(
                theme,
                assets::ICON_REFRESH,
                copy.settings_update_heading(),
                update_subtitle,
                update_trailing,
            ))
            .when(!state.status.backups.is_empty(), |this| {
                let count = state.status.backups.len();
                let summary = match copy.language {
                    super::copy::Language::Chinese => {
                        format!("每次写入前自动备份，现有 {count} 份")
                    }
                    super::copy::Language::English => {
                        format!("Backed up before every write; {count} available")
                    }
                };
                let mut card = this.child(divider(theme)).child(settings_row(
                    theme,
                    assets::ICON_UNDO,
                    copy.settings_backup_heading(),
                    summary,
                    None,
                ));
                for backup in &state.status.backups {
                    let restore_id =
                        format!("btn-restore-{}", sanitize(&backup.reference.mutation_id));
                    let restore_backup = backup.clone();
                    let restore_focus = self.focus_for(&restore_id, cx);
                    let restore_probe = self.focus_probe(&restore_id);
                    card = card.child(divider(theme)).child(settings_row(
                        theme,
                        assets::ICON_UNDO,
                        copy.client_name(backup.reference.target.client).to_owned(),
                        format!(
                            "{} · {} · {}",
                            copy.backup_scope_label(&backup.reference.target.scope),
                            backup.created_at,
                            backup.path
                        ),
                        Some(link_button(
                            restore_id,
                            restore_focus,
                            restore_probe,
                            ButtonLabel::Undo.text(copy.language),
                            None,
                            theme.accent_text,
                            theme,
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.session.restore_backup(restore_backup.clone());
                                cx.notify();
                            }),
                        )),
                    ));
                }
                card
            })
            .when(state.status.backups.is_empty(), |this| {
                this.child(divider(theme)).child(settings_row(
                    theme,
                    assets::ICON_UNDO,
                    copy.settings_backup_heading(),
                    copy.backup_empty().to_owned(),
                    None,
                ))
            });

        let mut language = div()
            .flex()
            .items_center()
            .gap(px(2.))
            .p(px(3.))
            .rounded(px(SEGMENT_RADIUS))
            .bg(color(theme.active_bg));
        for setting in [
            LanguageSetting::System,
            LanguageSetting::English,
            LanguageSetting::Chinese,
        ] {
            let active = state.language_setting == setting;
            let id = format!("language-{}", language_setting_name(setting));
            let focus = self.focus_for(&id, cx);
            let probe = self.focus_probe(&id);
            language = language.child(
                div()
                    .id(id)
                    .h(px(28.))
                    .px(px(12.))
                    .flex()
                    .items_center()
                    .rounded(px(8.))
                    .when(active, |this| {
                        this.bg(color(theme.card)).shadow(vec![BoxShadow {
                            color: color(theme.line).into(),
                            offset: point(px(0.), px(1.)),
                            blur_radius: px(2.),
                            spread_radius: px(0.),
                            inset: false,
                        }])
                    })
                    .cursor_pointer()
                    .track_focus(&focus)
                    .tab_stop(true)
                    .focus_visible({
                        let ring = focus_ring(theme);
                        move |style| style.shadow(ring.clone())
                    })
                    .text_size(px(13.))
                    .font_weight(WEIGHT_MEDIUM)
                    .text_color(color(if active { theme.text } else { theme.muted }))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.session.set_language_setting(setting);
                        cx.notify();
                    }))
                    .child(probe)
                    .child(copy.language_setting_label(setting)),
            );
        }

        let general = list_card(theme)
            .child(settings_row(
                theme,
                assets::ICON_GLOBE,
                copy.settings_language_heading(),
                copy.language_current(state.language),
                Some(language.into_any_element()),
            ))
            .child(divider(theme))
            .child(
                div()
                    .debug_selector(|| "settings-about-row".to_owned())
                    .child(settings_row(
                        theme,
                        assets::ICON_INFO,
                        copy.settings_about_heading(),
                        format!("{} {}", copy.text("版本", "Version"), copy.about_version()),
                        None,
                    )),
            );

        let mut content = div()
            .id("screen-settings")
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(self.page_header(copy, theme, Screen::Settings, None))
            .when_some(
                self.session.settings_preferences_warning(),
                |this, warning| {
                    this.child(
                        guidance_panel(theme, copy.text("提示", "Notice"), warning, theme.warn)
                            .debug_selector(|| "settings-preferences-warning".to_owned()),
                    )
                },
            )
            .child(section_label(
                theme,
                copy.text("账号与模型", "Account and models"),
            ))
            .child(account)
            .child(section_label(
                theme,
                copy.text("更新与备份", "Updates and backups"),
            ))
            .child(updates)
            .when_some(state.status.issue.as_ref(), |this, issue| {
                this.child(guidance_panel(
                    theme,
                    copy.text("备份状态", "Backup status"),
                    &copy.error(issue).combined(),
                    theme.warn,
                ))
            })
            .when_some(self.session.settings_restore(), |this, feedback| {
                this.child(guidance_panel(
                    theme,
                    copy.text("恢复结果", "Restore result"),
                    feedback.message.as_str(),
                    if feedback.restored {
                        theme.accent_text
                    } else {
                        theme.warn
                    },
                ))
            })
            .child(section_label(theme, copy.text("通用", "General")))
            .child(general);

        if (capabilities.sync_models || self.session.update_supported())
            && !self.session.preferences_available()
        {
            content = content.child(guidance_panel(
                theme,
                copy.text("提示", "Notice"),
                copy.settings_preferences_unavailable(),
                theme.warn,
            ));
        }
        if let Some(notice) = self.session.settings_notice() {
            content = content.child(guidance_panel(
                theme,
                copy.text("提示", "Notice"),
                notice,
                theme.accent_text,
            ));
        }

        content.into_any_element()
    }
}

impl Render for AllotoApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.keys_bound.get() {
            cx.bind_keys([
                KeyBinding::new("tab", FocusNext, None),
                KeyBinding::new("shift-tab", FocusPrevious, None),
            ]);
            self.keys_bound.set(true);
        }
        // One subscription keeps the cached theme in sync when the system
        // switches between light and dark appearance.
        if self.appearance_subscription.is_none() {
            self.appearance_subscription =
                Some(cx.observe_window_appearance(window, |_this, _window, cx| {
                    #[cfg(test)]
                    _this
                        .appearance_notifications
                        .set(_this.appearance_notifications.get() + 1);
                    cx.notify();
                }));
        }
        self.focus_tracking.begin_frame();
        #[cfg(test)]
        self.rendered_result_scopes.borrow_mut().clear();
        if !self.startup_key_load_started {
            self.startup_key_load_started = true;
            self.start_startup_key_load(cx);
            // The one automatic update check after launch. The session allows
            // it only with a supported backend and a saved opt-in; the
            // ordinary launch has neither, so nothing starts there.
            self.start_automatic_update_check(cx);
        }
        let copy = self.session.copy();
        let theme = Theme::from_appearance(window_appearance(window));
        let root_focus = self.root_focus(cx);
        if window.focused(cx).is_none() {
            window.focus(&root_focus, cx);
        }
        let root = self.shell(copy, theme, window, cx);
        self.restore_focus_if_unmounted(window, cx);
        root
    }
}

fn window_appearance(window: &Window) -> WindowAppearance {
    window.appearance()
}

fn screen_icon(screen: Screen) -> &'static str {
    match screen {
        Screen::Key => assets::ICON_CONNECT,
        Screen::Clients => assets::ICON_CLIENTS,
        Screen::Results => assets::ICON_RESULTS,
        Screen::Steps => assets::ICON_STEPS,
        Screen::Settings => assets::ICON_SETTINGS,
    }
}

fn screen_step(screen: Screen) -> usize {
    match screen {
        Screen::Key => 1,
        Screen::Clients => 2,
        Screen::Results => 3,
        Screen::Steps | Screen::Settings => 4,
    }
}

fn content_width(screen: Screen) -> f32 {
    match screen {
        Screen::Key => 560.0,
        Screen::Clients => 620.0,
        Screen::Results | Screen::Steps | Screen::Settings => 640.0,
    }
}

fn content_top(screen: Screen) -> f32 {
    match screen {
        Screen::Key => 150.0,
        Screen::Clients | Screen::Results => 48.0,
        Screen::Steps | Screen::Settings => 40.0,
    }
}

fn serif(weight: FontWeight) -> Font {
    let mut font = gpui::font(assets::SERIF_FAMILY);
    font.weight = weight;
    font.fallbacks = Some(FontFallbacks::from_fonts(vec![
        "Songti SC".to_owned(),
        "STSong".to_owned(),
        "SimSun".to_owned(),
        "Noto Serif CJK SC".to_owned(),
        "Georgia".to_owned(),
        "Times New Roman".to_owned(),
    ]));
    font
}

fn mono() -> Font {
    let mut font = gpui::font("Menlo");
    font.fallbacks = Some(FontFallbacks::from_fonts(vec![
        "Consolas".to_owned(),
        "Courier New".to_owned(),
    ]));
    font
}

fn icon(path: &'static str, size: f32, tone: u32) -> AnyElement {
    svg()
        .path(path)
        .size(px(size))
        .text_color(color(tone))
        .into_any_element()
}

fn spinner_icon(size: f32, tone: u32) -> AnyElement {
    svg()
        .path(assets::ICON_SPINNER)
        .size(px(size))
        .text_color(color(tone))
        .with_timed_transformation(TimedTransformation::rotation(
            Duration::from_millis(900),
            Transformation::default(),
        ))
        .into_any_element()
}

/// The motion curve used everywhere: quint ease-out, no overshoot.
fn ease_out(delta: f32) -> f32 {
    1.0 - (1.0 - delta).powi(5)
}

/// Staggered result rows share one 220 ms timeline. Row `index` starts 40 ms
/// after the previous one; the start is capped so an arbitrarily long result
/// list still finishes inside the same 220 ms.
fn row_reveal_easing(index: usize) -> impl Fn(f32) -> f32 {
    let start = (index as f32 * MOTION_ROW_STAGGER_MS as f32 / MOTION_ROW_MS as f32).min(0.85);
    move |delta| {
        let local = ((delta - start) / (1.0 - start)).clamp(0.0, 1.0);
        ease_out(local)
    }
}

/// The check mark dips in and returns to its normal size, without overshooting.
fn check_scale(delta: f32) -> f32 {
    1.0 - 0.12 * (std::f32::consts::PI * delta).sin()
}

/// One 28 px step bar. The current step fills left-to-right over 240 ms by
/// scaling a full-width SVG about its left edge; completed steps render solid.
fn step_bar(index: usize, current: usize, theme: Theme) -> AnyElement {
    let track = div()
        .w(px(28.))
        .h(px(3.))
        .flex_none()
        .rounded(px(2.))
        .overflow_hidden()
        .bg(color(if index < current {
            theme.accent
        } else {
            theme.line
        }));
    if index != current {
        return track.into_any_element();
    }
    let fill = svg()
        .path(assets::ICON_PROGRESS)
        .size(px(28.))
        .text_color(color(theme.accent))
        .with_animation(
            ElementId::Name(SharedString::from(format!("step-fill-{current}-{index}"))),
            Animation::new(Duration::from_millis(MOTION_STEP_MS)).with_easing(ease_out),
            |this, delta| {
                this.with_transformation(
                    Transformation::scale(size(delta, 1.0))
                        .with_translation(point(px(-14.0 * (1.0 - delta)), px(0.))),
                )
            },
        )
        .into_any_element();
    track.child(fill).into_any_element()
}

fn inherited_icon(path: &'static str, size: f32) -> AnyElement {
    svg().path(path).size(px(size)).into_any_element()
}

fn logo_tone(client: ClientId, theme: Theme) -> u32 {
    if matches!(client.as_str(), "claude-code" | "claude-desktop") {
        theme.accent
    } else {
        theme.text
    }
}

fn placeholder(client: ClientId) -> &'static str {
    match client.as_str() {
        "cursor" => "Cu",
        "cline" => "Cl",
        "kilo-code" => "Ki",
        "roo-code" => "Ro",
        "cherry-studio" => "Ch",
        "hermes-agent" => "He",
        _ => "??",
    }
}

fn logo_square(
    client: ClientId,
    size: f32,
    icon_size: f32,
    bg: u32,
    border: u32,
    tone: u32,
) -> AnyElement {
    let mut square = div()
        .size(px(size))
        .flex_none()
        .rounded(px(LOGO_RADIUS))
        .flex()
        .items_center()
        .justify_center()
        .bg(color(bg))
        .border_1()
        .border_color(color(border));

    if let Some(path) = assets::logo_path(client.as_str()) {
        square = square.child(svg().path(path).size(px(icon_size)).text_color(color(tone)));
    } else {
        square = square.child(
            div()
                .text_size(px(if size > 28.0 { 11.0 } else { 10.0 }))
                .font_weight(WEIGHT_SEMIBOLD)
                .text_color(color(tone))
                .child(placeholder(client)),
        );
    }

    square.into_any_element()
}

fn selection_spacer() -> AnyElement {
    div().size(px(20.)).flex_none().into_any_element()
}

fn method_badge(icon_path: &'static str, label: String, tone: u32, selector: String) -> AnyElement {
    div()
        .debug_selector(move || selector.clone())
        .flex()
        .items_center()
        .gap(px(6.))
        .min_w(px(0.))
        .text_size(px(13.))
        .text_color(color(tone))
        .child(icon(icon_path, 15.0, tone))
        .child(div().min_w(px(0.)).truncate().child(label))
        .into_any_element()
}

fn checkbox(checked: bool, theme: Theme, key: &str) -> AnyElement {
    let mut box_ = div()
        .debug_selector({
            let value = key.to_owned();
            move || value.clone()
        })
        .size(px(20.))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(6.))
        .border(px(1.5))
        .border_color(color(if checked {
            theme.accent
        } else {
            theme.input_line
        }))
        .when(checked, |this| this.bg(color(theme.accent)));
    if checked {
        box_ = box_.child(
            svg()
                .path(assets::ICON_CHECK)
                .size(px(14.))
                .text_color(color(theme.accent_ink))
                .with_animation(
                    ElementId::Name(SharedString::from(format!("{key}-check-fill"))),
                    Animation::new(Duration::from_millis(MOTION_CHECK_MS)).with_easing(ease_out),
                    |this, delta| {
                        let scale = check_scale(delta);
                        this.with_transformation(Transformation::scale(size(scale, scale)))
                    },
                ),
        );
    }
    box_.into_any_element()
}

fn divider(theme: Theme) -> AnyElement {
    div()
        .h(px(1.))
        .w_full()
        .bg(color(theme.line))
        .into_any_element()
}

fn list_card(theme: Theme) -> Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .rounded(px(CARD_RADIUS))
        .bg(color(theme.card))
        .border_1()
        .border_color(color(theme.line))
        .overflow_hidden()
        .shadow(card_shadow(theme))
}

fn card_shadow(theme: Theme) -> Vec<BoxShadow> {
    vec![BoxShadow {
        color: color(if theme.dark { 0x000000 } else { 0x2B2A25 })
            .opacity(if theme.dark { 0.20 } else { 0.05 })
            .into(),
        offset: point(px(0.), px(1.)),
        blur_radius: px(2.),
        spread_radius: px(0.),
        inset: false,
    }]
}

fn focus_ring(theme: Theme) -> Vec<BoxShadow> {
    vec![
        BoxShadow {
            color: color(theme.app_bg).into(),
            offset: point(px(0.), px(0.)),
            blur_radius: px(0.),
            spread_radius: px(2.),
            inset: false,
        },
        BoxShadow {
            color: color(theme.accent).into(),
            offset: point(px(0.), px(0.)),
            blur_radius: px(0.),
            spread_radius: px(4.),
            inset: false,
        },
    ]
}

fn primary_button(
    id: String,
    focus: FocusHandle,
    probe: AnyElement,
    label: String,
    trailing_icon: Option<&'static str>,
    theme: Theme,
    handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let (ink, background) = theme.primary_button_colors(ButtonState::Default);
    let (_, hover) = theme.primary_button_colors(ButtonState::Hover);
    let (pressed_ink, pressed) = theme.primary_button_colors(ButtonState::Pressed);
    let ring = focus_ring(theme);
    let mut button = div()
        .id(id.clone())
        .debug_selector({
            let value = id.clone();
            move || value.clone()
        })
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .h(px(40.))
        .px(px(18.))
        .rounded(px(BUTTON_RADIUS))
        .bg(color(background))
        .text_size(px(14.))
        .font_weight(WEIGHT_MEDIUM)
        .text_color(color(ink))
        .cursor_pointer()
        .track_focus(&focus)
        .tab_stop(true)
        .focus_visible(move |style| style.shadow(ring.clone()))
        .hover(move |style| style.bg(color(hover)))
        .active(move |style| {
            style
                .bg(color(pressed))
                .text_color(color(pressed_ink))
                .opacity(0.97)
        })
        .on_click(handler)
        .child(label);
    if let Some(path) = trailing_icon {
        button = button.child(inherited_icon(path, 16.0));
    }
    button.child(probe).into_any_element()
}

/// The validating state of the primary button. It keeps the accent surface but
/// is not a tab stop and has no click handler, because the demo-token flow is
/// already in flight.
fn loading_button(label: String, theme: Theme) -> AnyElement {
    let (ink, background) = theme.primary_button_colors(ButtonState::Default);
    div()
        .debug_selector(|| "btn-continue-loading".to_owned())
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .h(px(40.))
        .px(px(18.))
        .rounded(px(BUTTON_RADIUS))
        .bg(color(background))
        .text_size(px(14.))
        .font_weight(WEIGHT_MEDIUM)
        .text_color(color(ink))
        .opacity(0.7)
        .cursor_default()
        .child(spinner_icon(16.0, ink))
        .child(label)
        .into_any_element()
}

/// An unavailable primary action: same shape as the accent button but dimmed,
/// with no focus handle and no click handler, so it is not a tab stop.
fn disabled_button(
    id: &'static str,
    label: String,
    trailing_icon: Option<&'static str>,
    theme: Theme,
) -> AnyElement {
    let (ink, background) = theme.primary_button_colors(ButtonState::Default);
    let mut button = div()
        .debug_selector(move || id.to_owned())
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .h(px(40.))
        .px(px(18.))
        .rounded(px(BUTTON_RADIUS))
        .bg(color(background))
        .text_size(px(14.))
        .font_weight(WEIGHT_MEDIUM)
        .text_color(color(ink))
        .opacity(0.45)
        .cursor_default()
        .child(label);
    if let Some(path) = trailing_icon {
        button = button.child(inherited_icon(path, 16.0));
    }
    button.into_any_element()
}

/// A switch whose setting cannot take effect in this build: same shape, no
/// focus handle and no click handler.
fn switch_disabled(id: &'static str, value: bool, theme: Theme) -> impl IntoElement {
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .w(px(38.))
        .h(px(22.))
        .flex_none()
        .rounded_full()
        .bg(color(theme.line))
        .flex()
        .items_center()
        .when(value, |this| this.justify_end())
        .when(!value, |this| this.justify_start())
        .p(px(2.))
        .opacity(0.6)
        .cursor_default()
        .child(div().size(px(18.)).rounded_full().bg(color(theme.muted)))
}

fn secondary_button(
    id: String,
    focus: FocusHandle,
    probe: AnyElement,
    label: String,
    leading_icon: Option<&'static str>,
    theme: Theme,
    handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let ring = focus_ring(theme);
    let mut button = div()
        .id(id.clone())
        .debug_selector({
            let value = id.clone();
            move || value.clone()
        })
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .gap(px(7.))
        .h(px(40.))
        .px(px(14.))
        .rounded(px(BUTTON_RADIUS))
        .bg(color(theme.card))
        .border_1()
        .border_color(color(theme.input_line))
        .text_size(px(14.))
        .font_weight(WEIGHT_MEDIUM)
        .text_color(color(theme.text))
        .cursor_pointer()
        .track_focus(&focus)
        .tab_stop(true)
        .focus_visible(move |style| style.shadow(ring.clone()))
        .hover(move |style| style.bg(color(theme.selected_row)))
        .active(move |style| style.bg(color(theme.active_bg)).opacity(0.97))
        .on_click(handler);
    if let Some(path) = leading_icon {
        button = button.child(icon(path, 16.0, theme.muted));
    }
    button.child(label).child(probe).into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn link_button(
    id: String,
    focus: FocusHandle,
    probe: AnyElement,
    label: String,
    leading_icon: Option<&'static str>,
    tone: u32,
    theme: Theme,
    handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let ring = focus_ring(theme);
    let mut button = div()
        .id(id.clone())
        .debug_selector({
            let value = id.clone();
            move || value.clone()
        })
        .flex()
        .flex_none()
        .items_center()
        .gap(px(5.))
        .h(px(30.))
        .px(px(4.))
        .rounded(px(6.))
        .text_size(px(13.))
        .font_weight(WEIGHT_MEDIUM)
        .text_color(color(tone))
        .cursor_pointer()
        .track_focus(&focus)
        .tab_stop(true)
        .focus_visible(move |style| style.shadow(ring.clone()))
        .hover(move |style| style.bg(color(theme.selected_row)))
        .active(move |style| style.opacity(0.97))
        .on_click(handler);
    if let Some(path) = leading_icon {
        button = button.child(icon(path, 15.0, tone));
    }
    button.child(label).child(probe).into_any_element()
}

/// Shared wrapped layout for the credential-storage notice on the Key screen.
fn key_storage_note(theme: Theme, text: &str) -> AnyElement {
    div()
        .debug_selector(|| "key-storage-note".to_owned())
        .flex()
        .items_start()
        .gap(px(6.))
        .min_w(px(0.))
        .px(px(4.))
        .text_size(px(13.))
        .line_height(px(18.))
        .text_color(color(theme.muted))
        .child(icon(assets::ICON_LOCK, 15.0, theme.muted))
        .child(
            div()
                .debug_selector(|| "key-storage-note-text".to_owned())
                .flex_1()
                .min_w(px(0.))
                .child(text.to_owned()),
        )
        .into_any_element()
}

/// Shared wrapped Settings subtitle for the key-storage notice so the long
/// approved Windows copy stays inside the minimum content width.
fn settings_storage_note(theme: Theme, text: &str) -> AnyElement {
    div()
        .debug_selector(|| "settings-key-note".to_owned())
        .w_full()
        .min_w(px(0.))
        .text_size(px(13.))
        .line_height(px(18.))
        .text_color(color(theme.muted))
        .child(text.to_owned())
        .into_any_element()
}

fn warning_inline(theme: Theme, text: impl Into<String>) -> AnyElement {
    div()
        .flex()
        .items_start()
        .gap(px(6.))
        .min_w(px(0.))
        .text_size(px(12.))
        .line_height(px(18.))
        .text_color(color(theme.muted))
        .child(icon(assets::ICON_WARNING, 15.0, theme.warn))
        .child(div().flex_1().min_w(px(0.)).child(text.into()))
        .into_any_element()
}

fn warning_note(theme: Theme, text: &str) -> AnyElement {
    div()
        .flex()
        .items_start()
        .gap(px(10.))
        .p(px(12.))
        .rounded(px(12.))
        .bg(color(theme.card))
        .border_1()
        .border_color(color(theme.warn))
        .text_size(px(13.))
        .line_height(px(20.))
        .text_color(color(theme.text))
        .child(icon(assets::ICON_WARNING, 18.0, theme.warn))
        .child(div().flex_1().min_w(px(0.)).child(text.to_owned()))
        .into_any_element()
}

fn guidance_panel(theme: Theme, title: &str, body: &str, tone: u32) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .p(px(18.))
        .rounded(px(CARD_RADIUS))
        .bg(color(theme.card))
        .border_1()
        .border_color(color(tone))
        .child(
            div()
                .text_size(px(15.))
                .font_weight(WEIGHT_MEDIUM)
                .text_color(color(tone))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(px(13.))
                .line_height(px(20.))
                .text_color(color(theme.muted))
                .child(body.to_owned()),
        )
}

fn error_panel(theme: Theme, copy: Copy, error: &ErrorText) -> AnyElement {
    let mut panel = guidance_panel(theme, &error.title, &error.guidance, theme.danger)
        .debug_selector(|| format!("error-panel: {} — {}", error.title, error.guidance));
    if let Some(original) = &error.original {
        panel = panel.child(
            div()
                .text_size(px(12.))
                .text_color(color(theme.muted))
                .child(format!("{}: {original}", copy.text("原文", "Original"))),
        );
    }
    panel.into_any_element()
}

fn section_label(theme: Theme, label: &str) -> AnyElement {
    div()
        .text_size(px(13.))
        .font_weight(WEIGHT_MEDIUM)
        .text_color(color(theme.muted))
        .px(px(4.))
        .pt(px(6.))
        .child(label.to_owned())
        .into_any_element()
}

fn settings_row(
    theme: Theme,
    icon_path: &'static str,
    title: impl Into<String>,
    subtitle: impl IntoElement,
    trailing: Option<AnyElement>,
) -> AnyElement {
    let title = title.into();
    div()
        .flex()
        .items_center()
        .gap(px(14.))
        .min_h(px(60.))
        .px(px(18.))
        .py(px(10.))
        .child(icon(icon_path, 20.0, theme.muted))
        .child(
            div()
                .flex_1()
                .min_w(px(0.))
                .flex()
                .flex_col()
                .gap(px(1.))
                .child(
                    div()
                        .text_size(px(15.))
                        .font_weight(WEIGHT_MEDIUM)
                        .text_color(color(theme.text))
                        .child(title),
                )
                .child(
                    div()
                        .min_w(px(0.))
                        .text_size(px(13.))
                        .line_height(px(18.))
                        .text_color(color(theme.muted))
                        .child(subtitle),
                ),
        )
        .when_some(trailing, |this, trailing| this.child(trailing))
        .into_any_element()
}

#[cfg(any(test, target_os = "macos"))]
fn read_single_plain_item(
    item_count: usize,
    mut is_plain_text: impl Iterator<Item = bool>,
    read: impl FnOnce() -> Option<Zeroizing<Vec<u8>>>,
) -> Option<Zeroizing<Vec<u8>>> {
    if item_count != 1 || is_plain_text.next() != Some(true) || is_plain_text.next().is_some() {
        return None;
    }
    read()
}

/// Apply an explicitly requested clipboard payload to the private key draft.
///
/// Malformed UTF-8 is ignored, and form/size/credential validation remains in
/// the session so a rejected paste never replaces the previous draft.
fn apply_key_clipboard_bytes(session: &mut UiSession, bytes: Option<Zeroizing<Vec<u8>>>) {
    if let Some(bytes) = bytes
        && let Ok(text) = std::str::from_utf8(&bytes)
    {
        let _ = session.paste_key_text(text);
    }
}

/// Match only Windows Ctrl+V: Ctrl is held and no other modifier is present.
/// Windows AltGr arrives as Ctrl+Alt and must never trigger a secret paste.
#[cfg(any(test, target_os = "windows"))]
fn windows_key_paste_shortcut(key: &str, modifiers: gpui::Modifiers) -> bool {
    key.eq_ignore_ascii_case("v")
        && modifiers.control
        && !modifiers.alt
        && !modifiers.shift
        && !modifiers.platform
        && !modifiers.function
}

#[cfg(any(test, target_os = "windows"))]
const WINDOWS_KEY_CLIPBOARD_MAX_UNITS: usize = alloto_credentials::MAX_SECRET_BYTES + 1;
#[cfg(any(test, target_os = "windows"))]
const WINDOWS_KEY_CLIPBOARD_MAX_BYTES: usize =
    WINDOWS_KEY_CLIPBOARD_MAX_UNITS * std::mem::size_of::<u16>();

/// Decode one clipboard allocation that was requested as `CF_UNICODETEXT`.
///
/// `bytes` is the OS-reported allocation, not a trusted string length. Only
/// the first `MAX_SECRET_BYTES + 1` UTF-16 units are examined: enough for a
/// maximum-length key plus its NUL terminator. A missing terminator inside
/// that bound, an odd allocation, or malformed UTF-16 is rejected instead of
/// being truncated or replaced. The returned UTF-8 bytes are zeroized on drop.
#[cfg(any(test, target_os = "windows"))]
fn decode_windows_key_clipboard(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = (bytes.len() / 2).min(WINDOWS_KEY_CLIPBOARD_MAX_UNITS);
    let bounded = &bytes[..units * 2];
    let (pairs, _) = bounded.as_chunks::<2>();
    let terminator = pairs.iter().position(|unit| unit[0] == 0 && unit[1] == 0)?;
    // One BMP UTF-16 unit encodes to at most 3 UTF-8 bytes (a surrogate pair
    // uses 2 units for 4 bytes). Allocate once before decoding so plaintext is
    // never left in a freed growth allocation.
    let mut utf8 = Zeroizing::new(Vec::with_capacity(terminator * 3));
    for decoded in char::decode_utf16(
        pairs[..terminator]
            .iter()
            .map(|pair| u16::from_le_bytes(*pair)),
    ) {
        let character = decoded.ok()?;
        let mut scratch = Zeroizing::new([0u8; 4]);
        let encoded = character.encode_utf8(&mut scratch[..]);
        utf8.extend_from_slice(encoded.as_bytes());
    }
    Some(utf8)
}

#[cfg(all(not(test), target_os = "windows"))]
fn read_windows_key_clipboard() -> Option<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::HGLOBAL;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: the guard is created only after OpenClipboard succeeds
            // and closes that one open clipboard on every exit path.
            unsafe { CloseClipboard() };
        }
    }

    struct GlobalLockGuard(HGLOBAL);
    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            // SAFETY: the guard is created only after GlobalLock succeeds for
            // this clipboard-owned handle, and unlocks it exactly once.
            unsafe { GlobalUnlock(self.0) };
        }
    }

    // SAFETY: null associates the clipboard with this task. Opening does not
    // modify clipboard contents.
    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return None;
    }
    let _clipboard = ClipboardGuard;

    // SAFETY: the clipboard is open. Request only CF_UNICODETEXT; no other
    // clipboard format is enumerated, inspected, or converted explicitly.
    let handle = unsafe { GetClipboardData(u32::from(CF_UNICODETEXT)) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: handle is a clipboard-owned HGLOBAL valid while the clipboard is
    // open. GlobalSize only reads its allocation size; the handle is never
    // freed or used after CloseClipboard.
    let allocation = unsafe { GlobalSize(handle) };
    if allocation == 0 || !allocation.is_multiple_of(2) {
        return None;
    }
    // GlobalSize may include allocation rounding; never examine past the
    // declared key limit even if the reported block is larger.
    let bounded_bytes = allocation.min(WINDOWS_KEY_CLIPBOARD_MAX_BYTES);

    // SAFETY: the handle is still owned by the open clipboard. GlobalLock
    // returns null on failure and otherwise a pointer valid for the allocation.
    let pointer = unsafe { GlobalLock(handle) };
    if pointer.is_null() {
        return None;
    }
    let _locked = GlobalLockGuard(handle);

    // Copy bytes with ReadProcessMemory instead of making a Rust slice over
    // clipboard-owned capacity: GlobalSize may include padding the producer
    // did not initialize. The current-process pseudo handle has
    // PROCESS_ALL_ACCESS and must not be closed. Only this locked clipboard
    // HGLOBAL address is read; there is no other-process path or fallback.
    let mut bytes = Zeroizing::new(vec![0u8; bounded_bytes]);
    let mut copied = 0usize;
    // SAFETY: GetCurrentProcess returns the current-process pseudo handle.
    // `pointer` is the GlobalLock address of this clipboard HGLOBAL and
    // `bounded_bytes <= GlobalSize(handle)`. `bytes` is a distinct,
    // initialized, writable buffer of exactly bounded_bytes, and `copied` is
    // a valid out-pointer. The clipboard stays open and the global locked
    // until after the copy and decode.
    let copied_all = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            pointer.cast_const(),
            bytes.as_mut_ptr().cast(),
            bounded_bytes,
            &mut copied,
        )
    };
    if copied_all == 0 || copied != bounded_bytes {
        // `bytes` is zeroized on drop, before the global is unlocked and the
        // clipboard is closed.
        return None;
    }
    decode_windows_key_clipboard(&bytes)
}

#[cfg(all(not(test), target_os = "macos"))]
fn read_macos_key_clipboard() -> Option<Zeroizing<Vec<u8>>> {
    use objc2::{class, msg_send, rc::Retained};
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};

    // SAFETY: This is AppKit's class getter. Accept nil as unavailable rather
    // than asserting that a general pasteboard exists.
    let pasteboard: Option<Retained<NSPasteboard>> =
        unsafe { msg_send![class!(NSPasteboard), generalPasteboard] };
    let pasteboard = pasteboard?;
    let revision = pasteboard.changeCount();
    let items = pasteboard.pasteboardItems()?;
    let item = items.firstObject()?;
    // Inspect every advertised format (including legacy flavors); the gate
    // requires exactly one native item, not one GPUI entry.
    let types = pasteboard.types()?;
    // SAFETY: AppKit exports this immutable NSString constant.
    let text_type = unsafe { NSPasteboardTypeString };
    read_single_plain_item(
        items.len(),
        types.iter().map(|kind| &*kind == text_type),
        || {
            if pasteboard.changeCount() != revision {
                return None;
            }
            // Read the inspected item, not the pasteboard's aggregate text.
            let data = item.dataForType(text_type)?;
            (pasteboard.changeCount() == revision).then(|| Zeroizing::new(data.to_vec()))
        },
    )
}

fn switch(
    id: String,
    focus: FocusHandle,
    probe: AnyElement,
    value: bool,
    theme: Theme,
    handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let ring = focus_ring(theme);
    div()
        .id(id.clone())
        .debug_selector({
            let value = id.clone();
            move || value.clone()
        })
        .w(px(38.))
        .h(px(22.))
        .flex_none()
        .rounded_full()
        .bg(color(if value { theme.accent } else { theme.line }))
        .flex()
        .items_center()
        .when(value, |this| this.justify_end())
        .when(!value, |this| this.justify_start())
        .p(px(2.))
        .cursor_pointer()
        .track_focus(&focus)
        .tab_stop(true)
        .focus_visible(move |style| style.shadow(ring.clone()))
        .on_click(handler)
        .child(div().size(px(18.)).rounded_full().bg(color(if value {
            theme.card
        } else {
            theme.muted
        })))
        .child(probe)
        .into_any_element()
}

fn method_icon(method: ConfigureMethod) -> &'static str {
    match method {
        ConfigureMethod::Automatic => assets::ICON_BOLT,
        ConfigureMethod::AutomaticRestart => assets::ICON_RESTART,
        ConfigureMethod::Confirm => assets::ICON_INFO,
        ConfigureMethod::Steps => assets::ICON_PENCIL,
        ConfigureMethod::Unsupported => assets::ICON_INFO,
    }
}

fn method_label(copy: Copy, method: ConfigureMethod) -> String {
    copy.method_badge(method).to_owned()
}

fn result_status_visual(theme: Theme, status: OutcomeStatus) -> (&'static str, u32) {
    match status {
        OutcomeStatus::Configured => (assets::ICON_CHECK_CIRCLE, theme.success),
        OutcomeStatus::NeedsRestart => (assets::ICON_WARNING, theme.warn),
        OutcomeStatus::ManualSteps => (assets::ICON_PENCIL, theme.muted),
        OutcomeStatus::AwaitingConfirmation => (assets::ICON_WARNING, theme.warn),
        OutcomeStatus::Failed => (assets::ICON_X_CIRCLE, theme.danger),
        OutcomeStatus::Undone => (assets::ICON_UNDO, theme.muted),
        OutcomeStatus::Skipped => (assets::ICON_INFO, theme.muted),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::copy::LanguageSetting;
    use crate::ui::mock::{Scenario, preview_session};

    #[test]
    fn demo_badge_is_a_presentation_switch_not_a_session_fact() {
        let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
        assert!(session.state.simulated);
        assert!(AllotoApp::new(session).shows_demo_badge());

        let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
        assert!(
            !AllotoApp::new(session)
                .with_demo_badge(false)
                .shows_demo_badge()
        );
    }

    #[test]
    fn motion_timings_match_the_approved_table() {
        assert_eq!(MOTION_CHECK_MS, 160);
        assert_eq!(MOTION_STEP_MS, 240);
        assert_eq!(MOTION_PAGE_MS, 220);
        assert_eq!(MOTION_ROW_MS, 220);
        assert_eq!(MOTION_ROW_STAGGER_MS, 40);
        assert_eq!(MOTION_FOCUS_MS, 120);
    }

    #[test]
    fn ease_out_is_a_clean_deceleration_without_overshoot() {
        assert_eq!(ease_out(0.0), 0.0);
        assert_eq!(ease_out(1.0), 1.0);
        let mut previous = 0.0;
        for step in 0..=20 {
            let value = ease_out(step as f32 / 20.0);
            assert!((0.0..=1.0).contains(&value), "ease-out left 0..1: {value}");
            assert!(value >= previous, "ease-out must not reverse");
            previous = value;
        }
        assert!(ease_out(0.5) > 0.5, "ease-out should start quickly");
    }

    #[test]
    fn checkbox_presses_in_without_overshooting() {
        assert!((check_scale(0.0) - 1.0).abs() < 1e-6);
        assert!((check_scale(1.0) - 1.0).abs() < 1e-6);
        for step in 0..=20 {
            let scale = check_scale(step as f32 / 20.0);
            assert!(
                (0.8..=1.0).contains(&scale),
                "check scale left range: {scale}"
            );
        }
        assert!(check_scale(0.5) < 0.9);
    }

    #[test]
    fn every_result_row_finishes_inside_the_same_220ms_timeline() {
        for index in 0..13 {
            let easing = row_reveal_easing(index);
            assert_eq!(easing(0.0), 0.0, "row {index} must start hidden");
            assert_eq!(easing(1.0), 1.0, "row {index} must end visible");
        }
        // The second row waits for the first 40 ms slice before moving.
        assert_eq!(row_reveal_easing(1)(0.1), 0.0);
        assert!(row_reveal_easing(1)(0.3) > 0.0);
    }

    fn windows_clipboard_bytes(text: &str, nul_terminated: bool) -> Vec<u8> {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        if nul_terminated {
            bytes.extend_from_slice(&[0, 0]);
        }
        bytes
    }

    #[test]
    fn windows_clipboard_decodes_utf16_and_ignores_trailing_allocation_bytes() {
        let bytes = windows_clipboard_bytes("sk-密钥-🔑", true);
        let decoded = decode_windows_key_clipboard(&bytes).expect("valid UTF-16 clipboard");
        assert_eq!(
            std::str::from_utf8(&decoded).expect("decoded UTF-8"),
            "sk-密钥-🔑"
        );

        let mut padded = bytes;
        padded.extend_from_slice(&[0x41, 0x00, 0x42, 0x00]);
        let decoded = decode_windows_key_clipboard(&padded).expect("terminated UTF-16 clipboard");
        assert_eq!(
            std::str::from_utf8(&decoded).expect("decoded UTF-8"),
            "sk-密钥-🔑"
        );
    }

    #[test]
    fn windows_clipboard_allocates_fixed_utf8_capacity_before_decode() {
        let text = "密".repeat(1000);
        let bytes = windows_clipboard_bytes(&text, true);
        let decoded = decode_windows_key_clipboard(&bytes).expect("non-ASCII UTF-16 clipboard");
        assert_eq!(std::str::from_utf8(&decoded).expect("decoded UTF-8"), text);
        assert_eq!(
            decoded.capacity(),
            text.encode_utf16().count() * 3,
            "UTF-8 output must be preallocated once instead of reallocating plaintext"
        );
    }

    #[test]
    fn windows_key_paste_shortcut_is_exact_control_v() {
        let control = gpui::Modifiers {
            control: true,
            ..Default::default()
        };
        assert!(windows_key_paste_shortcut("v", control));
        assert!(windows_key_paste_shortcut("V", control));
        for modifiers in [
            gpui::Modifiers {
                control: true,
                alt: true,
                ..Default::default()
            },
            gpui::Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
            gpui::Modifiers {
                control: true,
                platform: true,
                ..Default::default()
            },
            gpui::Modifiers {
                control: true,
                function: true,
                ..Default::default()
            },
            gpui::Modifiers {
                alt: true,
                ..Default::default()
            },
            gpui::Modifiers {
                platform: true,
                ..Default::default()
            },
            gpui::Modifiers {
                shift: true,
                ..Default::default()
            },
            gpui::Modifiers::default(),
        ] {
            assert!(
                !windows_key_paste_shortcut("v", modifiers),
                "accepted {modifiers:?}"
            );
        }
        assert!(!windows_key_paste_shortcut("c", control));
    }

    #[test]
    fn windows_clipboard_rejects_malformed_utf16() {
        assert!(decode_windows_key_clipboard(&[]).is_none());
        assert!(decode_windows_key_clipboard(&[b'a', 0, b'b']).is_none());
        assert!(
            decode_windows_key_clipboard(&windows_clipboard_bytes("sk-unterminated", false))
                .is_none()
        );
        assert!(decode_windows_key_clipboard(&[0x3d, 0xd8, 0, 0]).is_none());
        assert!(decode_windows_key_clipboard(&[0x00, 0xdc, 0, 0]).is_none());
        assert!(
            decode_windows_key_clipboard(&[0x00, 0xdc, 0x3d, 0xd8, 0, 0]).is_none(),
            "a reversed surrogate pair is not valid UTF-16"
        );
    }

    #[test]
    fn windows_clipboard_bounds_reads_by_declared_key_limit() {
        let max = alloto_credentials::MAX_SECRET_BYTES;
        let at_limit = windows_clipboard_bytes(&"a".repeat(max), true);
        let decoded = decode_windows_key_clipboard(&at_limit).expect("at the key limit");
        assert_eq!(decoded.len(), max);

        let over_limit = windows_clipboard_bytes(&"a".repeat(max + 1), true);
        assert!(
            decode_windows_key_clipboard(&over_limit).is_none(),
            "a terminator beyond the declared key limit must not be reached"
        );

        let large_unterminated = vec![0x61; (max + 4096) * 2];
        assert!(decode_windows_key_clipboard(&large_unterminated).is_none());
    }

    #[test]
    fn windows_clipboard_paste_uses_existing_validation_and_preserves_the_draft() {
        use crate::ui::copy::Language;
        use crate::ui::credentials::SyntheticCredentials;
        use crate::ui::mock::FakeCore;
        use alloto_credentials::KeyIssue;

        let api = Arc::new(SyntheticCredentials::persistent(None));
        let mut session =
            UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
                .with_key_entry(api.clone());

        apply_key_clipboard_bytes(
            &mut session,
            decode_windows_key_clipboard(&windows_clipboard_bytes("sk-good-draft", true)),
        );
        assert!(session.key_entry_has_draft());

        apply_key_clipboard_bytes(
            &mut session,
            decode_windows_key_clipboard(&[0x3d, 0xd8, 0, 0]),
        );
        assert!(
            session.key_entry_has_draft(),
            "malformed UTF-16 must keep the draft"
        );

        apply_key_clipboard_bytes(&mut session, decode_windows_key_clipboard(&[0, 0]));
        assert!(session.key_entry_has_draft());
        assert_eq!(
            session.key_entry_status(),
            Some(&KeyEntryStatus::Invalid(KeyIssue::Empty))
        );

        apply_key_clipboard_bytes(
            &mut session,
            decode_windows_key_clipboard(&windows_clipboard_bytes("sk-one\r\nsk-two", true)),
        );
        assert!(session.key_entry_has_draft());
        assert_eq!(
            session.key_entry_status(),
            Some(&KeyEntryStatus::Invalid(KeyIssue::ControlCharacter))
        );

        let oversized_utf8 = "密".repeat(1000);
        let decoded = decode_windows_key_clipboard(&windows_clipboard_bytes(&oversized_utf8, true))
            .expect("within the UTF-16 read bound");
        assert!(decoded.len() > alloto_credentials::MAX_SECRET_BYTES);
        apply_key_clipboard_bytes(&mut session, Some(decoded));
        assert!(session.key_entry_has_draft());
        assert_eq!(
            session.key_entry_status(),
            Some(&KeyEntryStatus::Invalid(KeyIssue::TooLong))
        );

        assert!(
            api.calls().is_empty(),
            "pasting only edits the draft and never persists it"
        );
    }
}
