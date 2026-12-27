//! GPUI view for the desktop client.
//!
//! Presentation only. The ordinary Key screen delegates explicit credential
//! reads and saves to `UiSession`'s credential lifecycle on the background
//! executor. The view itself does not perform network I/O, write client
//! configuration, or start an application, and no other screen persists a key.
//!
//! This file holds the window: its state, the background jobs, the sidebar and
//! the change of pages. Each page has its own module under `app/`.

mod clients;
mod connection;
mod dialog;
mod gate;
mod language;
mod models;
mod quota;
mod settings;
mod sign_in;
mod steps;
mod widgets;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui::prelude::*;
use gpui::{
    Animation, AnimationElement, AnimationExt, AnyElement, App, Bounds, BoxShadow, ClickEvent,
    ClipboardItem, Context, Div, ElementId, FocusHandle, Font, FontFallbacks, KeyDownEvent, Pixels,
    Point, Rgba, ScrollHandle, SharedString, Stateful, Subscription, TimedTransformation,
    TitlebarOptions, Transformation, Window, WindowAppearance, canvas, div, img, point, px, size,
    svg,
};
use zeroize::Zeroizing;

use super::assets;
use super::clipboard;
use super::contract::{ClientId, ClientStatus, Scope, Target};
use super::copy::{ButtonLabel, Copy, Language, LanguageSetting};
use super::credentials::{CredentialJob, KeyEntryStatus, KeyValidationJob};
use super::menu::{
    self, CloseWindow, FocusNext, FocusPrevious, MinimizeWindow, OpenSettings, Paste,
};
use super::model::{
    KeyState, ManualField, RowState, Screen, SignInStage, Tone, UiSession, UpdateJob, UpdateState,
    website_page,
};
use super::motion;
use super::theme::{Theme, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, color};
pub(crate) use widgets::sans;
use widgets::{
    Button, Look, brand_mark, card, chip, hint, icon, mix, spinner, spring, window_drag_strip,
};

/// Smallest ordinary-window size covered by the headless layout harness.
/// Shared with the production `WindowOptions` so the enforced minimum matches
/// the tested layouts, including the supported 760x480 smaller-screen case.
pub const MIN_WINDOW_WIDTH: f32 = 760.0;
pub const MIN_WINDOW_HEIGHT: f32 = 480.0;

/// On macOS the app draws up to the top edge, below the three window buttons.
const TRANSPARENT_TITLE_BAR: bool = cfg!(target_os = "macos");
const SIDEBAR_WIDTH: f32 = 200.0;
const SIDEBAR_TOP: f32 = if TRANSPARENT_TITLE_BAR { 50.0 } else { 20.0 };
const CONTENT_TOP: f32 = 26.0;
const NAV_HEIGHT: f32 = 34.0;
const NAV_GAP: f32 = 2.0;
// Paste is available only where the native clipboard can be inspected and
// decoded without GPUI's lossy text projection; typing still works everywhere.
const KEY_PASTE_SUPPORTED: bool = cfg!(any(test, target_os = "macos", target_os = "windows"));
/// How often to look whether Codex has closed the chats that had to wait.
const CHATS_INTERVAL: Duration = Duration::from_secs(5);
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyCheck {
    Startup,
    Continue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    /// Signs in, or asks for a key, and fills the window.
    Gate,
    Connection,
    Clients,
    Models,
    Steps,
    Settings,
}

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
    quota: quota::SidebarQuota,
    demo_badge: bool,
    focus_handles: RefCell<HashMap<String, FocusHandle>>,
    focus_tracking: FocusTracking,
    content_scroll: ScrollHandle,
    appearance_subscription: Option<Subscription>,
    fixed_appearance: Option<WindowAppearance>,
    active_validation_attempt: Option<u64>,
    next_validation_attempt: u64,
    keys_bound: Cell<bool>,
    menu_language: Cell<Option<Language>>,
    language_menu_open: bool,
    last_page: Cell<Option<Page>>,
    last_stage: Cell<Option<SignInStage>>,
    pages_move: Cell<bool>,
    sidebar_moves: Cell<bool>,
    activation_subscription: Option<Subscription>,
    /// Controls under the pointer, by element id.
    hovered: RefCell<HashSet<SharedString>>,
    /// The row shown as being written until the write that was asked for runs.
    writing: Option<Target>,
    /// Clients a saved choice of models still has to reach, after `writing`.
    to_write: VecDeque<Target>,
    /// Whether the app looks again and again for chats Codex has closed.
    following_chats: bool,
    /// The same for the plan a new account still has to buy.
    following_plan: bool,
    /// One non-interactive startup read and one bounded retry timer per window.
    loading_cleanup: bool,
    cleanup_timer: bool,
    cleanup_delay: u64,
    /// The question that covers the page.
    dialog: Option<dialog::Dialog>,
    dialogs: usize,
    /// Whether the settings for people who look after files are shown.
    more_settings: bool,
    /// The value whose copy button says so at the moment.
    copied: Option<ManualField>,
    copies: usize,
    /// The Zed row whose Copy key button says so at the moment.
    copied_key: Option<Target>,
    key_copies: usize,
    refreshes: usize,
    /// Natural height of the disclosed client names.
    others_height: Rc<Cell<Pixels>>,
    startup_key_load_started: bool,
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
            quota: quota::SidebarQuota::default(),
            demo_badge,
            focus_handles: RefCell::new(HashMap::new()),
            focus_tracking: FocusTracking::default(),
            content_scroll: ScrollHandle::new(),
            appearance_subscription: None,
            fixed_appearance: None,
            active_validation_attempt: None,
            next_validation_attempt: 0,
            keys_bound: Cell::new(false),
            menu_language: Cell::new(None),
            language_menu_open: false,
            last_page: Cell::new(None),
            last_stage: Cell::new(None),
            pages_move: Cell::new(false),
            sidebar_moves: Cell::new(false),
            activation_subscription: None,
            hovered: RefCell::new(HashSet::new()),
            writing: None,
            to_write: VecDeque::new(),
            following_chats: false,
            following_plan: false,
            loading_cleanup: false,
            cleanup_timer: false,
            cleanup_delay: 5,
            dialog: None,
            dialogs: 0,
            more_settings: false,
            copied: None,
            copies: 0,
            copied_key: None,
            key_copies: 0,
            refreshes: 0,
            others_height: Rc::new(Cell::new(px(0.))),
            startup_key_load_started: false,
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

    /// The focus of a control, for tests and pictures.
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
                if this.session.use_demo_token().is_ok() {
                    this.session.set_screen(Screen::Clients);
                }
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
        let startup = self.session.reading_startup_key();
        let checkpoint = self.session.prepare_cleanup(&job);
        let task = cx.background_spawn(async move {
            if let Some(save) = checkpoint
                && let Err(error) = save()
            {
                use super::credentials::CredentialOutcome;
                let outcome = match job {
                    CredentialJob::Save { generation, .. } => CredentialOutcome::Save {
                        generation,
                        result: Err(error),
                    },
                    CredentialJob::Remove { generation, .. } => CredentialOutcome::Remove {
                        generation,
                        result: Err(error),
                    },
                    CredentialJob::Load { .. } => unreachable!("loads do not replace credentials"),
                };
                return (outcome, true);
            }
            (job.execute().await, false)
        });
        cx.spawn(async move |this, cx| {
            let (outcome, failed) = task.await;
            let _ = this.update(cx, |this, cx| {
                if failed {
                    this.session.cleanup_write_failed();
                }
                if this.session.apply_key_outcome(outcome)
                    && startup
                    && this.session.key_entry_status() == Some(&KeyEntryStatus::Loaded)
                    && let Some(check) = this.session.begin_key_test()
                {
                    // Show the inventory immediately. Setup still requires the
                    // catalog returned by this exact key's background check.
                    if this.session.state.screen == Screen::Key {
                        this.session.set_screen(Screen::Clients);
                    }
                    this.run_key_check(check, KeyCheck::Startup, cx);
                }
                if this.session.sign_in_needs_account() {
                    this.start_key_continue(cx);
                }
                this.retire_previous_logins(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Check the key, store it when the user wants it remembered, and open the
    /// client list. A key that was refused, or a result for a key that is no
    /// longer the one entered, stays on this page.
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
        let Some(job) = self.session.begin_key_continue() else {
            return;
        };
        self.run_key_check(job, KeyCheck::Continue, cx);
        cx.notify();
    }

    fn run_key_check(&mut self, job: KeyValidationJob, source: KeyCheck, cx: &mut Context<Self>) {
        let task = cx.background_spawn(async move { job.execute() });
        cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |this, cx| {
                if !this.session.apply_key_test(outcome) {
                    return;
                }
                // Only a rejected key or an empty account needs another page.
                // A connection failure leaves the list and its undo there.
                this.session.follow_key_problem(source == KeyCheck::Startup);
                this.follow_plan(cx);
                if let Some(job) = this.session.take_key_continue_save_job() {
                    this.run_key_job(job, cx);
                }
                this.to_write.extend(this.session.take_targets_to_renew());
                this.retire_previous_logins(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Read the model list again through the same background transport that
    /// checked the key. A core that answers inline (the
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
                let restarting = matches!(other, UpdateJob::Restart(_));
                let task = cx.background_spawn(async move { other.execute() });
                cx.spawn(async move |this, cx| {
                    let outcome = task.await;
                    let _ = this.update(cx, |this, cx| {
                        if this.session.apply_update_outcome(outcome) {
                            this.continue_update(restarting, cx);
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
        }
        cx.notify();
    }

    /// What follows a check or a restart without another click.
    fn continue_update(&mut self, restarting: bool, cx: &mut Context<Self>) {
        match self.session.state.settings.update {
            UpdateState::Available(_) if self.session.auto_update_on() => {
                self.start_update_download(cx);
            }
            // The new version is in place and opens when this one has ended.
            UpdateState::RestartRequested => cx.quit(),
            // The sidebar has no room for the reason; the settings page does.
            UpdateState::Failed(_) if restarting => self.open_screen(Screen::Settings, cx),
            _ => {}
        }
    }

    fn update_automatically(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_automatic_update_check() {
            self.start_update_job(UpdateJob::Check(job), cx);
        }
    }

    /// Check right after launch, then a few times a day while the app stays
    /// open. The session refuses whenever the switch is off.
    fn start_automatic_updates(&mut self, cx: &mut Context<Self>) {
        if !self.session.update_supported() {
            return;
        }
        cx.spawn(async move |this, cx| {
            while this
                .update(cx, |this, cx| this.update_automatically(cx))
                .is_ok()
            {
                cx.background_executor().timer(UPDATE_CHECK_INTERVAL).await;
            }
        })
        .detach();
    }

    fn sync_earlier_chats(&mut self, cx: &mut Context<Self>) {
        if self.writing.is_none() && self.session.sync_earlier_chats() {
            cx.notify();
        }
        self.follow_earlier_chats(cx);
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

    /// Start the single non-interactive read before choosing the first page.
    fn start_startup_key_load(&mut self, cx: &mut Context<Self>) {
        if let Some(load) = self.session.read_cleanup() {
            self.loading_cleanup = true;
            let task = cx.background_spawn(async move { load() });
            cx.spawn(async move |this, cx| {
                let read = task.await;
                let _ = this.update(cx, |this, cx| {
                    this.loading_cleanup = false;
                    this.session.cleanup_loaded(read);
                    this.load_saved_login(cx);
                    cx.notify();
                });
            })
            .detach();
        } else {
            self.load_saved_login(cx);
        }
    }

    fn load_saved_login(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_startup_key_load() {
            self.run_key_job(job, cx);
        } else {
            self.retire_previous_logins(cx);
        }
    }

    fn start_key_remove(&mut self, cx: &mut Context<Self>) {
        if let Some(job) = self.session.begin_key_remove() {
            self.run_key_job(job, cx);
        }
        cx.notify();
    }

    /// Read the clipboard only for an explicit Paste: the button, the menu
    /// item, or its shortcut.
    fn paste_key_from_clipboard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.state.screen != Screen::Key
            || !KEY_PASTE_SUPPORTED
            || !self.session.key_entry_accepts_edits()
        {
            return;
        }
        self.focus_for("key-input-field", cx).focus(window, cx);

        #[cfg(not(test))]
        let bytes = clipboard::read_clipboard_text();
        #[cfg(test)]
        let bytes = self.read_test_clipboard(cx);

        apply_key_clipboard_bytes(&mut self.session, bytes);
        cx.notify();
    }

    /// The test application's clipboard has no native flavor list, so the test
    /// supplies one and the production rule decides whether to read.
    #[cfg(test)]
    fn read_test_clipboard(&self, cx: &App) -> Option<Zeroizing<Vec<u8>>> {
        let (count, flavors) = self.key_clipboard_metadata?;
        if !clipboard::is_single_text_item(count, flavors.iter().copied()) {
            return None;
        }
        let text = cx.read_from_clipboard()?.text()?;
        Some(Zeroizing::new(text.into_bytes()))
    }

    fn on_paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        self.paste_key_from_clipboard(window, cx);
        self.paste_into_model_find(window, cx);
    }

    fn on_open_settings(&mut self, _: &OpenSettings, _: &mut Window, cx: &mut Context<Self>) {
        self.open_screen(Screen::Settings, cx);
    }

    fn open_screen(&mut self, screen: Screen, cx: &mut Context<Self>) {
        if screen != Screen::Key {
            self.active_validation_attempt = None;
        }
        self.session.set_screen(screen);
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
            // Key events bubble from the controls inside the field. Only the
            // field itself may edit the secret, so Space on Paste never
            // appends a space.
            return;
        }

        // Printable Shift input is allowed. Command/Control, Alt, and Function
        // combinations are not; copy, cut, reveal, and select-all are
        // intentionally unavailable for the secret.
        let modifiers = event.keystroke.modifiers;
        if modifiers.control || modifiers.alt || modifiers.platform || modifiers.function {
            return;
        }
        match event.keystroke.key.as_str() {
            "backspace" => self.session.backspace_key(),
            "enter" => self.start_key_continue(cx),
            _ => {
                let Some(text) = event.keystroke.key_char.as_deref() else {
                    return;
                };
                if text.chars().any(char::is_control) {
                    return;
                }
                self.session.append_key_text(text);
            }
        }
        // The key is used up here. Passing it on would also hand it to the
        // system input method, which opens a candidate window over the field
        // when a Chinese or Japanese input source is active.
        cx.stop_propagation();
        cx.notify();
    }

    #[cfg(test)]
    pub fn start_key_load_for_test(&mut self, cx: &mut Context<Self>) {
        self.start_key_load(cx);
    }

    /// Whether the pointer is over a control, for tests and pictures.
    pub fn hovered_for_test(&self, id: &str) -> bool {
        self.hovered.borrow().contains(id)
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
        if self.move_language_focus(1, window, cx) {
            return;
        }
        self.step_focus(Window::focus_next, window, cx);
        self.reveal_focused(window, cx);
    }

    fn on_focus_previous(
        &mut self,
        _: &FocusPrevious,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.move_language_focus(-1, window, cx) {
            return;
        }
        self.step_focus(Window::focus_prev, window, cx);
        self.reveal_focused(window, cx);
    }

    /// Move the keyboard to the next control. While a question covers the page
    /// only its own controls can have it.
    fn step_focus(
        &self,
        step: fn(&mut Window, &mut App),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for _ in 0..=self.focus_handles.borrow().len() {
            step(window, cx);
            if self.dialog.is_none()
                || window
                    .focused(cx)
                    .and_then(|handle| self.focus_key_for(&handle))
                    .is_some_and(|key| key.starts_with("dialog-"))
            {
                return;
            }
        }
    }

    /// Draw in one appearance instead of following the window. GPUI's test
    /// platform is always light, so pictures and tests use this.
    pub fn with_appearance(mut self, appearance: WindowAppearance) -> Self {
        self.fixed_appearance = Some(appearance);
        self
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

    /// The page the current state shows. The key screen fills the window until
    /// a key is verified, and describes that key afterwards, as a part of the
    /// settings.
    fn page(&self) -> Page {
        match self.session.state.screen {
            Screen::Key if !self.session.connected() => Page::Gate,
            Screen::Key => Page::Connection,
            Screen::Clients => Page::Clients,
            Screen::Models => Page::Models,
            Screen::Steps => Page::Steps,
            Screen::Settings => Page::Settings,
        }
    }

    /// What Return does on the page before there is a key.
    fn gate_focus(&self) -> Option<&'static str> {
        match self.session.sign_in_stage() {
            SignInStage::Welcome => Some("btn-sign-in"),
            SignInStage::NoPlan => Some("btn-choose-plan"),
            SignInStage::Manual => self
                .session
                .key_entry_can_input()
                .then_some("key-input-field"),
            SignInStage::Waiting | SignInStage::Preparing => None,
        }
    }

    /// Whether Continue is working, in the ordinary app or in the preview.
    fn connecting(&self) -> bool {
        self.session.connecting() || self.active_validation_attempt.is_some()
    }

    fn continue_from_gate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.key_entry_enabled() {
            self.start_key_continue(cx);
        } else {
            self.begin_demo_validation(window, cx);
        }
    }

    fn shell(&self, look: Look, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let page = self.page();
        // The window opens on a settled page. Every later change of page
        // moves, and so does the sidebar when it first appears.
        let previous = self.last_page.replace(Some(page));
        if previous.is_some_and(|previous| previous != page) {
            self.pages_move.set(true);
            if previous == Some(Page::Gate) {
                self.sidebar_moves.set(true);
            }
            self.content_scroll.set_offset(point(px(0.), px(0.)));
            if [previous, Some(page)].contains(&Some(Page::Gate)) {
                // Every control is new and somewhere else, although some keep
                // their name. The pointer is not over the old ones any more.
                self.hovered.borrow_mut().clear();
            }
        }
        let theme = look.theme;
        let root_focus = self.root_focus(cx);
        let mut name = format!("page-{page:?}");
        if page == Page::Gate {
            let stage = self.session.sign_in_stage();
            let previous = self.last_stage.replace(Some(stage));
            self.pages_move
                .set(self.pages_move.get() || previous.is_some_and(|previous| previous != stage));
            name = format!("{name}-{stage:?}");
        }
        let content = match page {
            Page::Gate => self.gate(look, window, cx),
            Page::Connection => self.connection_page(look, cx),
            Page::Clients => self.clients_page(look, cx),
            Page::Models => self.models_page(look, window, cx),
            Page::Steps => self.steps_page(look, window, cx),
            Page::Settings => self.settings_page(look, cx),
        };
        let content = arriving(
            div()
                .w_full()
                .when(page == Page::Gate, |this| this.h_full()),
            name,
            self.pages_move.get(),
            point(px(0.), px(motion::PAGE_RISE)),
        )
        .child(content);

        let root = div()
            .id("app-root")
            .size_full()
            .flex()
            .bg(color(theme.app_bg))
            .text_color(color(theme.text))
            .font(sans(look.copy.language))
            .text_size(px(14.))
            .line_height(px(21.))
            .track_focus(&root_focus)
            .on_key_down(cx.listener(Self::dialog_key))
            .on_key_down(cx.listener(Self::dismiss_quota))
            .on_key_down(cx.listener(Self::language_menu_key))
            .on_action(cx.listener(Self::on_focus_next))
            .on_action(cx.listener(Self::on_focus_previous))
            .on_action(cx.listener(Self::on_paste))
            .on_action(cx.listener(Self::on_open_settings))
            .on_action(cx.listener(|_, _: &MinimizeWindow, window, _| window.minimize_window()))
            .on_action(cx.listener(|_, _: &CloseWindow, window, _| window.remove_window()));
        if page == Page::Gate {
            return root
                .child(content)
                .children(self.language_menu(look, cx))
                .children(self.dialog(look, cx))
                .into_any_element();
        }
        root.child(self.sidebar(page, look, window, cx))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .h_full()
                    // Only the empty space above the title moves the window.
                    .child(window_drag_strip(CONTENT_TOP))
                    .child(
                        div()
                            .id("content-scroll")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.content_scroll)
                            // Padding, not margin: GPUI computes a scroll
                            // container's extent from its children's layout
                            // bounds, so a margin would leave the last points
                            // permanently below the reachable bottom.
                            .child(
                                div()
                                    .w_full()
                                    .px(px(32.))
                                    .pt(px(CONTENT_TOP))
                                    .pb(px(32.))
                                    .child(content),
                            ),
                    ),
            )
            .children(self.quota_popup(look, window, cx))
            .children(self.language_menu(look, cx))
            .children(self.dialog(look, cx))
            .into_any_element()
    }

    fn sidebar(
        &self,
        page: Page,
        look: Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Look { copy, theme } = look;
        let connected = self.session.connected();
        let items = [
            (Screen::Clients, assets::ICON_CLIENTS),
            (Screen::Models, assets::ICON_MODELS),
            (Screen::Settings, assets::ICON_SETTINGS),
        ];
        let at = match page {
            Page::Clients | Page::Steps => 0.,
            Page::Models => 1.,
            Page::Settings | Page::Connection | Page::Gate => 2.,
        };
        let new_models = self.session.new_models().len();
        // One highlight slides between the rows.
        let mut nav = div().flex().flex_col().gap(px(NAV_GAP)).child(
            div()
                .absolute()
                .left_0()
                .w_full()
                .h(px(NAV_HEIGHT))
                .rounded(px(8.))
                .bg(color(theme.active_bg))
                .with_spring(
                    "nav-highlight",
                    spring(px(at * (NAV_HEIGHT + NAV_GAP))),
                    |this, top| this.top(top),
                ),
        );
        for (index, (screen, path)) in items.into_iter().enumerate() {
            let selected = index as f32 == at;
            nav = nav.child(
                self.tap(format!("nav-{}", screen.name()), cx)
                    .surface(
                        theme,
                        8.,
                        // Only the page that is open has a fill here.
                        None,
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.open_screen(screen, cx);
                        }),
                    )
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .h(px(NAV_HEIGHT))
                    .px(px(10.))
                    .with_spring(
                        SharedString::from(format!("nav-{}-tone", screen.name())),
                        spring(selected),
                        move |this, on| {
                            let ink = mix(theme.muted, theme.text, on.0);
                            this.child(icon(path, 16., ink).relative())
                                .child(
                                    div()
                                        .relative()
                                        .flex_1()
                                        .text_color(ink)
                                        .child(copy.screen_title(screen)),
                                )
                                .when(screen == Screen::Models && new_models > 0, |this| {
                                    this.child(
                                        div().debug_selector(|| "nav-models-new".to_owned()).child(
                                            chip(
                                                new_models.to_string(),
                                                Some(Tone::Warn),
                                                format!("nav-models-new-{new_models}"),
                                                None,
                                                0,
                                                look,
                                            ),
                                        ),
                                    )
                                })
                        },
                    ),
            );
        }

        arriving(
            div()
                .w(px(SIDEBAR_WIDTH))
                .h_full()
                .flex_none()
                .flex()
                .flex_col()
                .gap(px(20.))
                .bg(color(theme.sidebar_bg))
                .border_r_1()
                .border_color(color(theme.line))
                .px(px(12.))
                .pt(px(SIDEBAR_TOP))
                .pb(px(14.)),
            "sidebar",
            self.sidebar_moves.get(),
            point(px(-12.), px(0.)),
        )
        .child(window_drag_strip(SIDEBAR_TOP))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .px(px(10.))
                .text_size(px(16.))
                .font_weight(WEIGHT_SEMIBOLD)
                .child(brand_mark(20., theme))
                .child("Alloto"),
        )
        .child(nav.flex_none())
        .child(div().flex_1().min_h(px(0.)))
        .when_some(
            self.demo_badge.then(|| copy.demo_data_badge()),
            |this, badge| this.child(hint(badge, theme).px(px(10.))),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(12.))
                .flex_none()
                .children(self.update_card(look, cx))
                .child(self.quota_and_console(look, window, cx))
                .child(
                    div()
                        .debug_selector(|| "connection-status".to_owned())
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .border_t_1()
                        .border_color(color(theme.line))
                        .px(px(10.))
                        .pt(px(12.))
                        .child(div().flex_none().size(px(6.)).rounded_full().with_spring(
                            "connection-dot",
                            spring(connected),
                            move |dot, on| dot.bg(mix(theme.muted, theme.success, on.0)),
                        ))
                        .child(hint(self.session.connection_status(), theme)),
                ),
        )
        .into_any_element()
    }

    /// Opens the web console in the browser. It looks like a sidebar entry but
    /// is not one: no page of the app is behind it.
    fn console_row(&self, look: Look, shared: bool, cx: &mut Context<Self>) -> AnyElement {
        let Look { copy, theme } = look;
        let url = website_page(copy.language, "console");
        self.tap("btn-console", cx)
            .surface(
                theme,
                8.,
                Some(theme.active_bg),
                cx.listener(move |_, _: &ClickEvent, _, cx| cx.open_url(&url)),
            )
            .flex()
            .items_center()
            .gap(px(if shared { 2. } else { 10. }))
            .h(px(NAV_HEIGHT))
            .px(px(if shared { 3. } else { 10. }))
            .text_color(color(theme.muted))
            .child(icon(assets::ICON_EXTERNAL, 16., color(theme.muted)))
            .child(
                div()
                    .debug_selector(|| "console-label".to_owned())
                    .flex_none()
                    .whitespace_nowrap()
                    .child(copy.console_link()),
            )
            .into_any_element()
    }

    /// Outside the settings page an update is mentioned only once a restart is
    /// all that is left to do: here, and in the corner of the key page.
    fn update_card(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        let state = &self.session.state.settings.update;
        let text = match state {
            UpdateState::Staged(_) => look.copy.update_ready().to_owned(),
            UpdateState::Restarting | UpdateState::RestartRequested => self.session.update_text(),
            _ => return None,
        };
        Some(
            card(look.theme)
                .debug_selector(|| "update-ready".to_owned())
                .child(self.measure_update(cx))
                .rounded(px(10.))
                .p(px(12.))
                .gap(px(10.))
                .child(hint(text, look.theme))
                .children(self.update_button(look, cx))
                .into_any_element(),
        )
    }

    fn update_button(&self, look: Look, cx: &mut Context<Self>) -> Option<AnyElement> {
        match self.session.state.settings.update {
            UpdateState::Staged(_) => Some(self.button(
                Button::outline("btn-update-ready", look.label(ButtonLabel::RestartToUpdate)),
                look,
                cx,
                |this, _, cx| this.start_update_restart(cx),
            )),
            UpdateState::Restarting => Some(spinner(16., color(look.theme.muted))),
            _ => None,
        }
    }
}

/// A part of the window that comes in when `moves` is set, and is otherwise
/// simply there. The wrapper stays in both cases, so what is inside keeps its
/// state.
fn arriving(
    part: Div,
    id: impl Into<SharedString>,
    moves: bool,
    from: Point<Pixels>,
) -> AnimationElement<Div> {
    part.with_animation(
        ElementId::Name(id.into()),
        Animation::new(Duration::from_millis(if moves {
            motion::PAGE_MS
        } else {
            1
        }))
        .with_easing(motion::ease_out),
        move |part, delta| {
            if !moves {
                return part;
            }
            part.opacity(delta)
                .relative()
                .top(from.y * (1.0 - delta))
                .left(from.x * (1.0 - delta))
        },
    )
}

/// The title bar of the app window. macOS draws only its three buttons over
/// the app's own background; Windows keeps the system title bar.
pub fn titlebar(title: impl Into<SharedString>) -> TitlebarOptions {
    TitlebarOptions {
        title: Some(title.into()),
        appears_transparent: TRANSPARENT_TITLE_BAR,
        traffic_light_position: TRANSPARENT_TITLE_BAR.then(|| point(px(18.), px(18.))),
    }
}

impl Render for AllotoApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.keys_bound.get() {
            menu::install(cx);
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
        if self.last_page.get() != Some(self.page()) {
            self.language_menu_open = false;
        }
        self.focus_tracking.begin_frame();
        if self.activation_subscription.is_none() {
            // The person may have changed the setting while in another app.
            self.activation_subscription =
                Some(cx.observe_window_activation(window, |this, window, cx| {
                    motion::follow_system(cx);
                    if window.is_window_active() {
                        this.window_returned(cx);
                    }
                }));
            motion::follow_system(cx);
        }
        if !self.startup_key_load_started {
            self.startup_key_load_started = true;
            self.start_startup_key_load(cx);
            self.start_automatic_updates(cx);
            // Codex may have closed its chats since the last run.
            self.sync_earlier_chats(cx);
        }
        let copy = self.session.copy();
        if self.menu_language.replace(Some(copy.language)) != Some(copy.language) {
            cx.set_menus(menu::menus(copy));
        }
        let look = Look {
            copy,
            theme: Theme::from_appearance(
                self.fixed_appearance.unwrap_or_else(|| window.appearance()),
            ),
        };
        // Only the local read decides which page to mount. Never flash the
        // key form or focus its field while a saved key is being restored.
        if self.session.state.screen == Screen::Key
            && (self.loading_cleanup || self.session.reading_startup_key())
        {
            return div()
                .size_full()
                .bg(color(look.theme.app_bg))
                .into_any_element();
        }
        let first = (self.page() == Page::Gate)
            .then(|| self.gate_focus())
            .flatten();
        if let Some(first) = first
            && (self.last_page.get() != Some(Page::Gate)
                || self.last_stage.get() != Some(self.session.sign_in_stage())
                || window.focused(cx).is_none())
        {
            self.focus_for(first, cx).focus(window, cx);
        } else if window.focused(cx).is_none() {
            self.root_focus(cx).focus(window, cx);
        }
        self.sync_quota(window, cx);
        if !self.to_write.is_empty() {
            cx.defer_in(window, |this, window, cx| this.write_next_menu(window, cx));
        }
        let root = self.shell(look, window, cx);
        self.restore_focus_if_unmounted(window, cx);
        // A control that left the page never reports that the pointer left it.
        let mounted = &self.focus_tracking;
        self.hovered.get_mut().retain(|key| mounted.is_mounted(key));
        root
    }
}

fn apply_key_clipboard_bytes(session: &mut UiSession, bytes: Option<Zeroizing<Vec<u8>>>) {
    match bytes.as_deref().map(|bytes| std::str::from_utf8(bytes)) {
        Some(Ok(text)) => {
            let _ = session.paste_key_text(text);
        }
        _ => session.note_nothing_to_paste(),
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
    fn windows_clipboard_paste_uses_existing_validation_and_preserves_the_draft() {
        use crate::ui::copy::Language;
        use crate::ui::credentials::{KeyEntryStatus, SyntheticCredentials};
        use crate::ui::mock::FakeCore;
        use alloto_credentials::KeyIssue;

        let api = Arc::new(SyntheticCredentials::persistent(None));
        let mut session =
            UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
                .with_key_entry(api.clone());

        apply_key_clipboard_bytes(
            &mut session,
            clipboard::decode_windows_key_clipboard(&clipboard::windows_clipboard_bytes(
                "sk-good-draft",
                true,
            )),
        );
        assert!(session.key_entry_has_draft());

        apply_key_clipboard_bytes(
            &mut session,
            clipboard::decode_windows_key_clipboard(&[0x3d, 0xd8, 0, 0]),
        );
        assert!(
            session.key_entry_has_draft(),
            "malformed UTF-16 must keep the draft"
        );

        apply_key_clipboard_bytes(
            &mut session,
            clipboard::decode_windows_key_clipboard(&[0, 0]),
        );
        assert!(session.key_entry_has_draft());
        assert_eq!(
            session.key_entry_status(),
            Some(&KeyEntryStatus::Invalid(KeyIssue::Empty))
        );

        apply_key_clipboard_bytes(
            &mut session,
            clipboard::decode_windows_key_clipboard(&clipboard::windows_clipboard_bytes(
                "sk-one\r\nsk-two",
                true,
            )),
        );
        assert!(session.key_entry_has_draft());
        assert_eq!(
            session.key_entry_status(),
            Some(&KeyEntryStatus::Invalid(KeyIssue::ControlCharacter))
        );

        let oversized_utf8 = "密".repeat(1000);
        let decoded = clipboard::decode_windows_key_clipboard(&clipboard::windows_clipboard_bytes(
            &oversized_utf8,
            true,
        ))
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
