//! GPUI headless tests for the D2 UI slice.
//!
//! Run with:
//!
//! ```sh
//! cargo test --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml
//! ```
//!
//! The harness lives outside the main workspace because GPUI's `test-support`
//! feature is not enabled by the production package yet. This keeps the main
//! `cargo nextest --workspace` run unchanged while still exercising the real
//! GPUI test application and a real first draw of every screen.

#[path = "../../alloto-desktop/src/ui/mod.rs"]
mod ui;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration as StdDuration;
use std::time::Instant;

use alloto_core::install::Detection;
use alloto_core::setup::ModelChoice;
use alloto_credentials::CredentialError;
use gpui::{AppContext as _, Render, TestAppContext, WindowHandle};

use ui::contract::{
    ApiKey, AvailableUpdate, Catalog, ClientStatus, ConfigureMethod, CoreApi, InstallDetection,
    Issue, KeyValidation, KeyValidator, Model, NetworkState, OutcomeStatus, Report, Scope,
    Selection, StagedUpdate, Target, TargetOutcome, UpdateAvailability, UpdateBackend, UpdateCheck,
    UpdateProgress, ValidatedEndpoint,
};
use ui::copy::{CopyPlatform, Language, LanguageSetting};
use ui::credentials::{
    CredentialApi, CredentialJob, CredentialOutcome, KEY_MASK, KeyEditError, KeyEntryStatus,
    SyntheticCredentials,
};
use ui::mock::{FakeCore, FakeStats, Scenario, preview_session};
use ui::model::{KeyState, ManualCopyUnavailable, ManualField, Screen, UiSession, UpdateState};
use ui::preferences::{PreferenceApi, SyntheticPreferences};
use ui::{AllotoApp, Capabilities, ErrorCode, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH};

/// A test core with a service address. It delegates the rest to the fixed
/// preview fixture; ordinary launches never use it.
struct ServiceCore {
    inner: FakeCore,
    base_url: &'static str,
}

impl ServiceCore {
    fn new(base_url: &'static str) -> Self {
        Self {
            inner: FakeCore::new(Scenario::Full),
            base_url,
        }
    }
}

impl CoreApi for ServiceCore {
    fn status(&self) -> Report {
        self.inner.status()
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        let mut validation = self.inner.fetch_models(key)?;
        validation.endpoint = Some(ValidatedEndpoint {
            base_url: self.base_url.to_owned(),
            network: NetworkState::Online,
        });
        Ok(validation)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
}

// An in-memory signed-update fixture for the settings controls. It never
// reaches a socket, a file, or a process.
#[derive(Default)]
struct HeadlessUpdateBackend {
    up_to_date: bool,
    check_calls: AtomicUsize,
    download_calls: AtomicUsize,
    restart_calls: AtomicUsize,
}

impl UpdateBackend for HeadlessUpdateBackend {
    fn availability(&self) -> UpdateAvailability {
        UpdateAvailability::Supported
    }

    fn automatic_checks_supported(&self) -> bool {
        true
    }

    fn check(&self) -> Result<UpdateCheck, Issue> {
        self.check_calls.fetch_add(1, Ordering::SeqCst);
        if self.up_to_date {
            return Ok(UpdateCheck::UpToDate);
        }
        Ok(UpdateCheck::Available(AvailableUpdate {
            version: "9.9.9".to_owned(),
        }))
    }

    fn download(
        &self,
        _update: &AvailableUpdate,
        progress: &mut dyn FnMut(UpdateProgress),
    ) -> Result<StagedUpdate, Issue> {
        self.download_calls.fetch_add(1, Ordering::SeqCst);
        for downloaded in 1..=4096 {
            progress(UpdateProgress::new(downloaded, 4096));
        }
        Ok(StagedUpdate {
            version: "9.9.9".to_owned(),
        })
    }

    fn restart(&self, _staged: &StagedUpdate) -> Result<(), Issue> {
        self.restart_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn keystrokes(cx: &TestAppContext, window: &WindowHandle<AllotoApp>, keys: &str) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual.simulate_keystrokes(keys);
}

/// Div click activation is synthesized from a matching Enter/Space down and up
/// pair, so action tests must release the key as well as press it.
fn press(cx: &TestAppContext, window: &WindowHandle<AllotoApp>, key: &'static str) {
    let keystroke = gpui::Keystroke::parse(key).expect("test keystroke");
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual.simulate_event(gpui::KeyDownEvent {
        keystroke: keystroke.clone(),
        is_held: false,
        prefer_character_input: false,
    });
    visual.simulate_event(gpui::KeyUpEvent { keystroke });
}

fn focused(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) -> Option<gpui::FocusHandle> {
    window
        .update(cx, |_, window, cx| window.focused(cx))
        .expect("window update/read")
}

/// An ordinary core whose explicit Test succeeds without network I/O. The
/// headless Key tests use it so the persistent Save gate can be exercised
/// without a loopback server.
struct KeyEntryCore {
    inner: ui::ordinary::OrdinaryCore,
}

impl CoreApi for KeyEntryCore {
    fn status(&self) -> Report {
        self.inner.status()
    }

    fn fetch_models(&mut self, _key: &ApiKey) -> Result<KeyValidation, Issue> {
        Ok(test_validation())
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        self.inner.undo(selection)
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        Some(Arc::new(AcceptingKeyValidator))
    }
}

struct AcceptingKeyValidator;

impl KeyValidator for AcceptingKeyValidator {
    fn validate(&self, _key: &ApiKey) -> Result<KeyValidation, Issue> {
        Ok(test_validation())
    }
}

/// A safe active setup fixture for the mixed-client UI regression. Model
/// validation uses the existing literal loopback ordinary core; configuration
/// records the routed targets instead of touching a client file. The support
/// policy is still the setup core's own.
struct MixedSetupCore {
    inner: ui::ordinary::OrdinaryCore,
    detection: Detection,
    configured: Rc<RefCell<Vec<Target>>>,
    subscription: bool,
}

impl MixedSetupCore {
    fn new(port: u16, detection: Detection, configured: Rc<RefCell<Vec<Target>>>) -> Self {
        Self {
            inner: ui::ordinary::OrdinaryCore::with_test_endpoint(detection.clone(), port)
                .expect("literal loopback endpoint"),
            detection,
            configured,
            subscription: false,
        }
    }
}

struct SubscriptionValidator(Arc<dyn KeyValidator>);

impl KeyValidator for SubscriptionValidator {
    fn validate(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.0.validate(key)
    }

    fn subscription_reads(&self) -> bool {
        true
    }
}

impl CoreApi for MixedSetupCore {
    fn status(&self) -> Report {
        ui::ordinary::status_report_from(self.detection.clone())
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, _targets: &[Target]) -> Report {
        panic!("the validated fixture must not use the presentation configure path");
    }

    fn configure_validated(
        &mut self,
        key: &ApiKey,
        catalog: &alloto_core::models::Catalog,
        targets: &[Target],
    ) -> Option<Report> {
        let parsed = alloto_core::models::ApiKey::parse(key.expose()).ok()?;
        if !catalog.belongs_to(&parsed) {
            return Some(Report {
                issue: Some(Issue::new(ErrorCode::InvalidKey)),
                ..Report::default()
            });
        }
        self.configured.borrow_mut().extend(targets.iter().cloned());
        let mut report = self.status();
        report.outcomes = targets
            .iter()
            .map(|target| TargetOutcome {
                target: target.clone(),
                status: OutcomeStatus::Configured,
                issue: None,
                backup: None,
                note: None,
                can_undo: true,
            })
            .collect();
        Some(report)
    }

    fn undo(&mut self, _selection: Selection) -> Report {
        Report::default()
    }

    fn setup_supported(&self, target: &Target) -> bool {
        ui::ordinary::setup_target_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            demo_token: false,
            configure: true,
            undo: true,
            sync_models: false,
            automatic_sync_models: false,
            check_updates: false,
        }
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        let validator = self.inner.key_validator()?;
        if self.subscription {
            Some(Arc::new(SubscriptionValidator(validator)))
        } else {
            Some(validator)
        }
    }
}

fn test_validation() -> KeyValidation {
    KeyValidation {
        catalog: Catalog {
            models: vec![Model {
                id: "test-model".to_owned(),
                display_name: "Test Model".to_owned(),
            }],
        },
        shared_catalog: None,
        endpoint: None,
    }
}

fn ordinary_key_session(api: Arc<SyntheticCredentials>) -> UiSession {
    UiSession::new(
        Box::new(KeyEntryCore {
            inner: ui::ordinary::OrdinaryCore::with_detection(Detection {
                rows: Vec::new(),
                issues: Vec::new(),
                chatgpt_app: None,
            }),
        }),
        Language::Chinese,
    )
    .with_key_entry(api)
}

/// The same session with the remember choice loaded, so Continue also stores.
fn remembering_key_session(api: Arc<SyntheticCredentials>) -> UiSession {
    ordinary_key_session(api).with_preferences(Arc::new(SyntheticPreferences::default()))
}

fn type_text(cx: &TestAppContext, window: &WindowHandle<AllotoApp>, text: &str) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual.simulate_input(text);
}

fn type_shifted(cx: &TestAppContext, window: &WindowHandle<AllotoApp>, key: &str, text: &str) {
    let keystroke = gpui::Keystroke {
        modifiers: gpui::Modifiers {
            shift: true,
            ..Default::default()
        },
        key: key.to_owned(),
        key_char: Some(text.to_owned()),
    };
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual.simulate_event(gpui::KeyDownEvent {
        keystroke: keystroke.clone(),
        is_held: false,
        prefer_character_input: false,
    });
    visual.simulate_event(gpui::KeyUpEvent { keystroke });
}

#[cfg(target_os = "macos")]
fn has_debug_bounds(
    cx: &TestAppContext,
    window: &WindowHandle<AllotoApp>,
    selector: &'static str,
) -> bool {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual.debug_bounds(selector).is_some()
}

fn debug_bounds(
    cx: &TestAppContext,
    window: &WindowHandle<AllotoApp>,
    selector: &'static str,
) -> gpui::Bounds<gpui::Pixels> {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual
        .debug_bounds(selector)
        .unwrap_or_else(|| panic!("{selector} is not painted"))
}

fn draw<W: Render + 'static>(window: &WindowHandle<W>, cx: &mut TestAppContext) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    cx.update_window(handle, |_, window, cx| {
        let clear = window.draw(cx);
        clear.clear(cx);
    })
    .expect("test window is open");
    cx.background_executor.run_until_parked();
}

/// Draw a real frame while a delayed background validation stays queued.
#[cfg(target_os = "macos")]
fn draw_without_parking(window: &WindowHandle<AllotoApp>, cx: &mut TestAppContext) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    cx.update_window(handle, |_, window, cx| {
        let clear = window.draw(cx);
        clear.clear(cx);
    })
    .expect("test window is open");
}

/// Deliver one frame's queued `on_next_frame` callbacks before drawing.
fn next_frame(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) -> usize {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let count = cx
        .update_window(handle, |_, window, cx| window.simulate_next_frame(cx))
        .expect("test window is open");
    cx.background_executor.run_until_parked();
    count
}

/// Press Tab until the control has the keyboard, like a person who cannot see
/// how many stops there are.
#[track_caller]
fn tab_to(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>, id: &str) {
    for _ in 0..30 {
        keystrokes(cx, window, "tab");
        draw(window, cx);
        let wanted = window
            .read_with(cx, |app, _| app.focus_handle_for(id))
            .expect("window read");
        if wanted.is_some() && focused(cx, window) == wanted {
            return;
        }
    }
    panic!("Tab never reached {id}");
}

/// Show the apps for people who write code, which start folded away.
fn open_tools(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
    window
        .update(cx, |app, _, cx| {
            if !app.session().tools_open() {
                app.session_mut().toggle_tools();
                cx.notify();
            }
        })
        .expect("window update");
    draw(window, cx);
}

/// Go to the page about the key in use: Settings, Advanced, Key and models.
fn open_key_page(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
    for control in ["nav-settings", "btn-more-settings", "btn-open-key"] {
        tab_to(cx, window, control);
        press(cx, window, "enter");
        draw(window, cx);
    }
}

/// Let a write that was just asked for run: one frame shows the rows as being
/// written, and the write follows on the next.
fn finish_write(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
    for _ in 0..2 {
        next_frame(cx, window);
        draw(window, cx);
    }
    settle(cx, window);
}

#[gpui::test]
async fn every_page_draws_in_every_language(cx: &mut TestAppContext) {
    for &language in Language::ALL {
        let setting = language.setting();
        for screen in Screen::ALL {
            let session = preview_session(Scenario::Full, screen, setting);
            let window = cx.add_window(|_, _| AllotoApp::new(session));
            // add_window already draws once; draw again to exercise a refresh.
            draw(&window, cx);
            window
                .read_with(cx, |app, _| {
                    assert_eq!(app.session().state.screen, screen);
                    let title = app.session().copy().screen_title(screen);
                    assert!(!title.is_empty() && !title.starts_with("desktop-"));
                    assert_eq!(app.session().state.language, language);
                })
                .expect("window update/read");
        }

        // With a verified key, the key screen describes it instead.
        let mut session = preview_session(Scenario::Full, Screen::Clients, setting);
        session.set_screen(Screen::Key);
        let window = cx.add_window(|_, _| AllotoApp::new(session));
        draw(&window, cx);
        window
            .read_with(cx, |app, _| {
                assert!(app.is_focus_mounted("btn-change-key"));
                assert!(!app.is_focus_mounted("btn-continue-key"));
            })
            .expect("window read");
    }
}

#[gpui::test]
async fn empty_and_partial_failure_screens_draw(cx: &mut TestAppContext) {
    for scenario in [
        Scenario::EmptyMachine,
        Scenario::PartialFailure,
        Scenario::NoNetwork,
    ] {
        for screen in Screen::ALL {
            let session = preview_session(scenario, screen, LanguageSetting::Chinese);
            let window = cx.add_window(|_, _| AllotoApp::new(session));
            draw(&window, cx);
            window
                .read_with(cx, |app, _| {
                    assert!(!app.session().text_snapshot().is_empty());
                })
                .expect("window update/read");
        }
    }
}

#[gpui::test]
async fn key_validation_and_configure_rerender_without_refetching(cx: &mut TestAppContext) {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::Full, stats.clone());
    let session = UiSession::new(Box::new(core), Language::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    window
        .update(cx, |app, _window, cx| {
            app.session_mut()
                .use_demo_token()
                .expect("valid demo token");
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert_eq!(stats.borrow().fetch_calls, 1);
        })
        .expect("window update/read");

    window
        .update(cx, |app, _window, cx| {
            let claude = Target::native(ui::ClientId::from_static("claude-code"));
            app.session_mut()
                .write_target(&claude)
                .expect("fake configuration");
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(app.session().state.results.is_some());
            assert_eq!(stats.borrow().fetch_calls, 1);
            assert_eq!(stats.borrow().configure_calls, 1);
            assert!(!app.session().clients_notes().is_empty());
        })
        .expect("window update/read");
}

/// The ring must be a stroke around the control. A filled one covers the label
/// of every control that has no background, which is most of them.
#[gpui::test]
async fn the_keyboard_ring_is_a_stroke_around_the_control(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::English);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    tab_to(cx, &window, "nav-settings");
    let control = debug_bounds(cx, &window, "nav-settings");
    let handle: gpui::AnyWindowHandle = window.into();
    let rings = cx
        .update_window(handle, |_, window, _| {
            let scale = window.scale_factor();
            let around = control.dilate(gpui::px(4.)).scale(scale);
            window
                .painted_quads()
                .into_iter()
                .filter(|quad| quad.bounds == around)
                .map(|quad| {
                    (
                        quad.background,
                        quad.border_widths.top == gpui::px(2.).scale(scale),
                    )
                })
                .collect::<Vec<_>>()
        })
        .expect("test window is open");
    // GPUI paints a stroke in pieces; none of them may have a filling.
    assert!(!rings.is_empty(), "no ring around the focused control");
    let stroke = (gpui::transparent_black().into(), true);
    assert!(rings.iter().all(|ring| *ring == stroke), "{rings:?}");
}

#[gpui::test]
async fn keyboard_language_picker_preserves_the_draft_and_returns_to_system(
    cx: &mut TestAppContext,
) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = ordinary_key_session(api.clone());
    session
        .paste_key_text("synthetic-language-draft")
        .expect("draft");
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    draw(&window, cx);
    settle(cx, &window);
    tab_to(cx, &window, "language-picker");

    press(cx, &window, "enter");
    draw(&window, cx);
    #[cfg(target_os = "macos")]
    for option in ["language-system", "language-pt-BR", "language-fr"] {
        assert_fully_visible(cx, &window, option);
    }
    press(cx, &window, "up");
    draw(&window, cx);
    let last = window
        .read_with(cx, |app, _| app.focus_handle_for("language-fr"))
        .unwrap();
    assert_eq!(focused(cx, &window), last);
    press(cx, &window, "escape");
    draw(&window, cx);
    let trigger = window
        .read_with(cx, |app, _| app.focus_handle_for("language-picker"))
        .unwrap();
    assert_eq!(focused(cx, &window), trigger);
    for &setting in LanguageSetting::ALL
        .iter()
        .skip(1)
        .chain([&LanguageSetting::System])
    {
        for key in ["enter", "down", "enter"] {
            press(cx, &window, key);
            draw(&window, cx);
        }
        window
            .read_with(cx, |app, _| {
                let state = &app.session().state;
                assert_eq!(state.language_setting, setting);
                assert_eq!(state.language, setting.resolve(Language::Chinese));
                assert!(app.session().key_entry_has_draft());
                assert!(!app.is_focus_mounted("language-system"));
            })
            .expect("window read");
    }
    assert!(
        api.calls().is_empty(),
        "language changes cannot touch credentials"
    );
}

#[gpui::test]
async fn language_picker_keeps_the_system_name_under_a_manual_override(cx: &mut TestAppContext) {
    let mut session = ordinary_key_session(Arc::new(SyntheticCredentials::persistent(None)));
    session.set_language_setting(LanguageSetting::Ja);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    tab_to(cx, &window, "language-picker");
    press(cx, &window, "enter");
    draw(&window, cx);
    let row = debug_bounds(cx, &window, "language-system");
    let label = debug_bounds(cx, &window, "language-label-システム設定 · 简体中文");
    assert!(row.contains(&label.center()));
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn language_picker_fits_all_ten_rows_and_the_full_system_name(cx: &mut TestAppContext) {
    use gpui::px;
    // The default test text system gives every character the same width.
    let cx = &mut TestAppContext::build_with_text_system(
        cx.dispatcher.clone(),
        cx.test_function_name(),
        Arc::new(gpui_platform_apple::AppleTextSystem::new()),
    );
    assert!(cx.update(ui::assets::install_fonts));
    let system_label = "language-label-Sistema · Português (Brasil)";
    for (screen, appearance, highlight) in [
        (Screen::Key, gpui::WindowAppearance::Light, 0xEBECEF),
        (Screen::Settings, gpui::WindowAppearance::Dark, 0x1C1F24),
    ] {
        let mut session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::PtBr)
            .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)));
        session.set_screen(screen);
        let window = cx.add_window(|_, _| AllotoApp::new(session).with_appearance(appearance));
        resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
        draw(&window, cx);
        settle(cx, &window);
        assert_fully_visible(cx, &window, "language-picker");
        let trigger = painted(cx, &window, "language-picker");
        if screen == Screen::Settings {
            let label = painted(cx, &window, system_label);
            assert!(label.left() >= trigger.left() + px(32.));
            assert!(label.right() <= trigger.right() - px(30.));
            assert!(label.size.height < trigger.size.height);
        } else {
            assert!(!has_debug_bounds(cx, &window, system_label));
        }

        click(cx, &window, "language-picker");
        draw(&window, cx);
        settle(cx, &window);
        assert_fully_visible(cx, &window, "language-menu");
        let menu = painted(cx, &window, "language-menu");
        assert_eq!(menu.size.width, px(240.));
        assert_eq!(menu.right(), trigger.right());
        // Below the control, or as far up as the whole list needs.
        assert!(menu.top() <= trigger.bottom() + px(5.));
        assert!(
            menu.top() == trigger.bottom() + px(5.)
                || menu.bottom() >= px(MIN_WINDOW_HEIGHT) - px(20.),
            "{menu:?}"
        );
        let mut y = menu.top() + px(6.);
        for option in [
            "language-system",
            "language-english",
            "language-chinese",
            "language-zh-Hant",
            "language-ja",
            "language-ko",
            "language-es",
            "language-pt-BR",
            "language-de",
            "language-fr",
        ] {
            assert_fully_visible(cx, &window, option);
            let row = painted(cx, &window, option);
            assert_eq!(row.top(), y, "{option}");
            assert_eq!(row.size.height, px(32.), "{option}");
            y = row.bottom();
            if option == "language-system" {
                let label = painted(cx, &window, system_label);
                assert!(label.size.width > px(150.));
                assert!(label.left() >= row.left() + px(10.));
                // Reserve the checkmark and the right inset on a single line.
                assert!(label.right() <= row.right() - px(24.));
                assert!(label.size.height < row.size.height);
                window
                    .update(cx, |_, window, _| {
                        let bounds = row.scale(window.scale_factor());
                        assert!(
                            window.painted_quads().iter().any(|quad| {
                                quad.bounds == bounds
                                    && quad.background == gpui::rgb(highlight).into()
                            }),
                            "selected row must stay highlighted without hover"
                        );
                    })
                    .unwrap();
                y += px(11.);
            }
        }
        assert_eq!(y + px(6.), menu.bottom());
    }
    cx.quit();
}

#[gpui::test]
async fn language_switch_rerenders_the_whole_view(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Settings, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.language, Language::Chinese);
        })
        .expect("window update/read");

    window
        .update(cx, |app, _window, cx| {
            app.session_mut()
                .set_language_setting(LanguageSetting::English);
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.language, Language::English);
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("Settings"))
            );
        })
        .expect("window update/read");
}

#[gpui::test]
async fn network_error_renders_chinese_guidance(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::NoNetwork, Screen::Key, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    window
        .update(cx, |app, _window, cx| {
            let issue = app
                .session_mut()
                .use_demo_token()
                .expect_err("offline scenario must fail");
            assert_eq!(issue.code, ErrorCode::Network);
            assert!(matches!(
                app.session().state.key_state,
                KeyState::Invalid(_)
            ));
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            let snapshot = app.session().text_snapshot();
            assert!(snapshot.iter().any(|line| line.contains("--scenario full")));
            assert!(!snapshot.iter().any(|line| line.contains("Retry")));
        })
        .expect("window update/read");
}

#[gpui::test]
async fn copy_button_uses_the_test_clipboard_and_change_key_withdraws_values(
    cx: &mut TestAppContext,
) {
    let mut session = UiSession::new(
        Box::new(ServiceCore::new("http://127.0.0.1:9443/v1")),
        Language::Chinese,
    );
    session.set_test_key_input("sk-harness-key");
    session.submit_key().expect("the service core validates");
    session.set_screen(Screen::Steps);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    let activate = |cx: &mut TestAppContext, id| {
        draw(&window, cx);
        window
            .update(cx, |app, window, cx| {
                let handle = app
                    .focus_handle_for(id)
                    .expect("control has a focus handle");
                window.focus(&handle, cx);
            })
            .expect("test window is open");
        press(cx, &window, "enter");
    };

    // The real button handler writes through the platform seam, which the GPUI
    // test app backs with an in-memory clipboard.
    activate(cx, "btn-copy-base-url");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some("http://127.0.0.1:9443/v1")
    );

    let sentinel = "clipboard sentinel before Change Key";
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(sentinel.to_owned()));

    // Change Key withdraws the pair before any replacement is validated.
    open_key_page(cx, &window);
    activate(cx, "btn-change-key");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(!app.session().has_key());
            assert!(app.session().state.key_input.is_empty());
            assert_eq!(
                app.session().manual_config(),
                Err(ManualCopyUnavailable::NoKey)
            );
        })
        .expect("window update/read");

    // Leaving the key screen without validating is the cancel path. The old
    // button is gone, and pressing its stale handle writes nothing.
    activate(cx, "nav-settings");
    activate(cx, "nav-clients");
    open_tools(cx, &window);
    activate(cx, "btn-view-steps-cursor");
    activate(cx, "btn-copy-base-url");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(sentinel),
        "cancelling Change Key must not copy the withdrawn values again"
    );
    window
        .read_with(cx, |app, _| {
            for field in ManualField::ALL {
                assert_eq!(
                    app.session()
                        .copy_manual_value(field, |_| panic!("withdrawn values must not write")),
                    Err(ManualCopyUnavailable::NoKey)
                );
            }
        })
        .expect("window update/read");
}

#[gpui::test]
async fn an_empty_machine_still_names_all_twenty_seven_clients(cx: &mut TestAppContext) {
    let session = preview_session(
        Scenario::EmptyMachine,
        Screen::Clients,
        LanguageSetting::Chinese,
    );
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    window
        .update(cx, |app, _window, cx| {
            assert_eq!(app.session().others_count(), 27);
            app.session_mut().toggle_others();
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    settle(cx, &window);

    #[cfg(target_os = "macos")]
    for selector in [
        "other-client-claude-code",
        "other-client-workbuddy",
        "other-client-zcode",
        "downloads-card",
    ] {
        assert!(has_debug_bounds(cx, &window, selector), "{selector}");
    }
}

#[gpui::test]
async fn each_result_is_shown_in_its_own_row(cx: &mut TestAppContext) {
    // A rendering fixture, not a write: one row waits for a restart and the
    // other one failed.
    let mut session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let row = |client, status, issue| TargetOutcome {
        target: Target::native(ui::ClientId::from_static(client)),
        status,
        issue,
        backup: None,
        note: None,
        can_undo: status == OutcomeStatus::NeedsRestart,
    };
    session.state.results = Some(Report {
        outcomes: vec![
            row("claude-desktop", OutcomeStatus::NeedsRestart, None),
            row(
                "codex",
                OutcomeStatus::Failed,
                Some(Issue::new(ErrorCode::PermissionDenied)),
            ),
        ],
        ..Report::default()
    });
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            let snapshot = app.session().text_snapshot();
            let copy = app.session().copy();
            let restart = copy.restart_client(ui::ClientId::from_static("claude-desktop"), true);
            assert!(snapshot.iter().any(|line| line == restart));
            assert!(app.is_focus_mounted("btn-undo-claude-desktop"));
            assert!(app.is_focus_mounted("btn-write-cherry-studio"));
            assert!(app.is_focus_mounted("btn-contact-codex"));
            assert!(app.is_focus_mounted("btn-write-codex"));
            assert!(!app.is_focus_mounted("btn-undo-codex"));
        })
        .expect("window update/read");
}

#[gpui::test]
async fn the_preview_sets_up_cherry_without_opening_it(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    tab_to(cx, &window, "btn-write-cherry-studio");
    press(cx, &window, "enter");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(session.state.screen, Screen::Clients);
            assert!(app.is_focus_mounted("btn-undo-cherry-studio"));
            assert!(!app.is_focus_mounted("btn-copy-key-cherry-studio"));
        })
        .expect("window update/read");
    assert_eq!(cx.opened_url(), None);
}

#[gpui::test]
async fn tab_focus_reaches_nav_and_enter_or_space_activates(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    keystrokes(cx, &window, "tab tab");
    let nav_models = window
        .read_with(cx, |app, _| app.focus_handle_for("nav-models"))
        .expect("window update/read")
        .expect("nav-models has a focus handle");
    assert!(nav_models.tab_stop, "nav reached by Tab must be a tab stop");
    assert_eq!(focused(cx, &window), Some(nav_models));

    press(cx, &window, "enter");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Models)
        })
        .expect("window update/read");

    keystrokes(cx, &window, "tab");
    press(cx, &window, "space");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Settings)
        })
        .expect("window update/read");
}

#[gpui::test]
async fn tab_leaves_the_key_field_and_reaches_continue(cx: &mut TestAppContext) {
    let session = ordinary_key_session(Arc::new(SyntheticCredentials::persistent(None)));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    type_text(cx, &window, "sk-test-1234");
    draw(&window, cx);

    tab_to(cx, &window, "btn-paste-key");
    tab_to(cx, &window, "btn-continue-key");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
        })
        .expect("window update/read");
}

#[gpui::test]
async fn earlier_codex_chats_change_once_codex_closes_them(cx: &mut TestAppContext) {
    let open = Rc::new(std::cell::Cell::new(2));
    let core = FakeCore::new(Scenario::Full).with_earlier_chats(5, open.clone());
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.use_demo_token().expect("demo token");
    session.set_screen(Screen::Clients);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    tab_to(cx, &window, "earlier-chats");
    press(cx, &window, "space");
    press(cx, &window, "space");
    click(cx, &window, "earlier-chats");
    window
        .read_with(cx, |app, _| assert!(app.session().earlier_chats_on()))
        .expect("window read");
    click(cx, &window, "btn-write-codex");
    finish_write(cx, &window);
    let shows = |cx: &mut TestAppContext, moved, open| {
        draw(&window, cx);
        window
            .read_with(cx, |app, _| {
                let text = app.session().copy().earlier_chats_moved(moved, open, true);
                assert!(snapshot_contains(app.session(), &text), "{text}");
            })
            .expect("window read");
    };
    shows(cx, 3, 2);
    // Nobody touches Alloto; it notices by itself.
    open.set(0);
    cx.background_executor
        .advance_clock(StdDuration::from_secs(6));
    cx.background_executor.run_until_parked();
    shows(cx, 5, 0);
}

#[gpui::test]
async fn tab_reaches_the_button_of_every_supported_client(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::English);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    open_tools(cx, &window);

    for client in [
        "claude-code",
        "claude-desktop",
        "codex",
        "opencode",
        "kilo-code",
        "cherry-studio",
    ] {
        tab_to(cx, &window, &format!("btn-write-{client}"));
    }
    window
        .read_with(cx, |app, _| {
            // Clients this build does not write are listed but are no targets.
            for client in ["cursor", "cline", "openhands", "zoo-code", "qoder"] {
                assert!(
                    app.focus_handle_for(&format!("btn-write-{client}"))
                        .is_none(),
                    "{client}"
                );
            }
        })
        .expect("window update/read");
}

/// Opening the list writes nothing. One press writes one client, and the
/// others keep their buttons where they are.
#[gpui::test]
async fn one_press_writes_one_client(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    open_tools(cx, &window);
    settle(cx, &window);
    #[cfg(target_os = "macos")]
    let place = |cx: &mut TestAppContext| debug_bounds(cx, &window, "btn-write-codex");
    #[cfg(target_os = "macos")]
    let before = place(cx);

    tab_to(cx, &window, "btn-write-claude-code");
    press(cx, &window, "enter");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(
                app.session().state.results.is_none(),
                "one frame shows the row as being written first"
            );
            for client in ["claude-code", "claude-desktop", "codex"] {
                assert!(
                    !app.is_focus_mounted(&format!("btn-write-{client}")),
                    "{client} waits for the write that is running"
                );
            }
        })
        .expect("window update/read");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            let report = app.session().state.results.as_ref().expect("results");
            assert_eq!(report.outcomes.len(), 1);
            assert_eq!(report.outcomes[0].target.client.as_str(), "claude-code");
            assert!(!app.is_focus_mounted("btn-write-claude-code"));
            assert!(app.is_focus_mounted("btn-undo-claude-code"));
            assert!(app.is_focus_mounted("btn-write-claude-desktop"));
            assert!(app.is_focus_mounted("btn-write-codex"));
            assert!(!app.is_focus_mounted("btn-undo-all"));
        })
        .expect("window update/read");
    #[cfg(target_os = "macos")]
    assert_eq!(place(cx), before, "the next button does not move");

    click(cx, &window, "btn-write-codex");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert!(app.is_focus_mounted("btn-undo-codex"));
        })
        .expect("window update/read");
    // Everything at once is in the settings.
    click(cx, &window, "nav-settings");
    draw(&window, cx);
    settle(cx, &window);
    click(cx, &window, "btn-undo-all");
    draw(&window, cx);
    settle(cx, &window);
    click(cx, &window, "dialog-confirm");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(!app.is_focus_mounted("btn-undo-all"));
        })
        .expect("window update/read");
    click(cx, &window, "nav-clients");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(app.is_focus_mounted("btn-write-claude-code"));
            assert!(app.is_focus_mounted("btn-write-codex"));
            assert!(!app.is_focus_mounted("btn-undo-all"));
        })
        .expect("window update/read");
}

#[gpui::test]
async fn uninstalled_rows_are_not_keyboard_targets(cx: &mut TestAppContext) {
    let session = preview_session(
        Scenario::EmptyMachine,
        Screen::Clients,
        LanguageSetting::Chinese,
    );
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    window
        .update(cx, |app, _window, cx| {
            app.session_mut().toggle_others();
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            assert!(app.focus_handle_for("btn-other-clients").is_some());
            for client in [
                "claude-code",
                "codex",
                "cursor",
                "kilo-code",
                "hermes-agent",
                "workbuddy",
                "omp",
                "goose",
            ] {
                assert!(
                    app.focus_handle_for(&format!("other-client-{client}"))
                        .is_none(),
                    "{client} is uninstalled and must not accept keyboard focus"
                );
            }
        })
        .expect("window update/read");
}

#[gpui::test]
async fn validating_key_state_draws_the_loading_button_without_a_tab_stop(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    window
        .update(cx, |app, _window, cx| {
            app.session_mut().state.key_state = KeyState::Validating;
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            assert!(app.session().connecting());
            assert!(!app.is_focus_mounted("btn-continue-key"));
        })
        .expect("window update/read");
    #[cfg(target_os = "macos")]
    assert!(has_debug_bounds(cx, &window, "btn-continue-key-loading"));
}

#[gpui::test]
async fn reduced_motion_still_draws_every_screen_and_state(cx: &mut TestAppContext) {
    cx.update(|cx| cx.set_reduce_motion(true));
    for scenario in [Scenario::Full, Scenario::NoNetwork, Scenario::NoModels] {
        for screen in Screen::ALL {
            let session = preview_session(scenario, screen, LanguageSetting::Chinese);
            let window = cx.add_window(|_, _| AllotoApp::new(session));
            draw(&window, cx);
            window
                .read_with(cx, |app, _| {
                    assert!(!app.session().text_snapshot().is_empty());
                })
                .expect("window update/read");
        }
    }
}

#[gpui::test]
async fn tab_works_after_a_focused_continue_control_leaves(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    tab_to(cx, &window, "btn-continue-key");
    press(cx, &window, "enter");
    // The loading frame paints, then the synchronous demo dispatch runs on the
    // following frame, exactly like the platform frame loop.
    next_frame(cx, &window);
    draw(&window, cx);
    next_frame(cx, &window);
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
        })
        .expect("window update/read");

    let root = window
        .read_with(cx, |app, _| app.focus_handle_for("app-root"))
        .expect("window update/read")
        .expect("root has a focus handle");
    assert_eq!(
        focused(cx, &window),
        Some(root),
        "focus must not remain on the unmounted Continue button"
    );

    keystrokes(cx, &window, "tab");
    let first = window
        .read_with(cx, |app, _| app.focus_handle_for("nav-clients"))
        .expect("window update/read")
        .expect("nav-clients has a focus handle");
    assert_eq!(focused(cx, &window), Some(first));
}

#[gpui::test]
async fn other_clients_disclosure_keeps_focus_and_tab_continues(cx: &mut TestAppContext) {
    let session = preview_session(
        Scenario::EmptyMachine,
        Screen::Clients,
        LanguageSetting::Chinese,
    );
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    tab_to(cx, &window, "btn-other-clients");
    let disclosure = focused(cx, &window);
    press(cx, &window, "space");
    draw(&window, cx);
    settle(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert!(app.session().state.show_others);
            assert!(app.is_focus_mounted("btn-other-clients"));
        })
        .expect("window update/read");
    assert_eq!(
        focused(cx, &window),
        disclosure,
        "the disclosure keeps the keyboard when it opens"
    );

    // It is the last control of the page, so Tab starts over.
    keystrokes(cx, &window, "tab");
    let first = window
        .read_with(cx, |app, _| app.focus_handle_for("nav-clients"))
        .expect("window update/read");
    assert_eq!(focused(cx, &window), first);
}

#[gpui::test]
async fn tabbing_to_the_other_clients_below_the_fold_scrolls_them_into_view(
    cx: &mut TestAppContext,
) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::English);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    let handle: gpui::AnyWindowHandle = *window;
    // The default test window is tall enough for the whole list; shrink it so
    // the disclosure after the installed rows really starts below the fold.
    {
        let visual = gpui::VisualTestContext::from_window(handle, cx);
        visual.simulate_resize(gpui::size(gpui::px(900.), gpui::px(480.)));
    }
    draw(&window, cx);
    open_tools(cx, &window);

    tab_to(cx, &window, "btn-other-clients");
    draw(&window, cx);
    let offset = window
        .read_with(cx, |app, _| app.content_scroll_offset())
        .expect("window update/read");
    assert!(
        offset.y < gpui::px(0.),
        "content must scroll to reveal the focused disclosure, got {offset:?}"
    );

    #[cfg(target_os = "macos")]
    {
        let mut visual = gpui::VisualTestContext::from_window(handle, cx);
        let bounds = visual
            .debug_bounds("btn-other-clients")
            .expect("disclosure was painted");
        let viewport = cx
            .update_window(handle, |_, window, _| window.viewport_size())
            .expect("window open");
        assert!(
            bounds.top() >= gpui::px(0.),
            "row top offscreen: {bounds:?}"
        );
        assert!(
            bounds.bottom() <= viewport.height + gpui::px(1.),
            "row bottom offscreen: {bounds:?} viewport {viewport:?}"
        );
    }
}

#[gpui::test]
async fn system_appearance_change_notifies_the_view(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    let before = window
        .read_with(cx, |app, _| app.appearance_notifications())
        .expect("window update/read");
    let handle: gpui::AnyWindowHandle = *window;
    cx.simulate_window_decorations_change(handle, gpui::Decorations::default());
    cx.run_until_parked();

    let after = window
        .read_with(cx, |app, _| app.appearance_notifications())
        .expect("window update/read");
    assert!(
        after > before,
        "appearance observer must notify and refresh the view"
    );
}

#[gpui::test]
async fn continue_paints_one_loading_frame_then_dispatches_once(cx: &mut TestAppContext) {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let core = FakeCore::with_stats(Scenario::Full, stats.clone());
    let session = UiSession::new(Box::new(core), Language::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    tab_to(cx, &window, "btn-continue-key");
    press(cx, &window, "enter");

    window
        .read_with(cx, |app, _| {
            assert!(app.validation_pending());
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(matches!(
                app.session().state.key_state,
                KeyState::Missing | KeyState::Ready
            ));
        })
        .expect("window update/read");

    // Frame one shows the loading state; the dispatch waits for the frame
    // after it.
    next_frame(cx, &window);
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(app.validation_pending());
            assert_eq!(app.session().state.screen, Screen::Key);
        })
        .expect("window update/read");
    #[cfg(target_os = "macos")]
    {
        assert!(has_debug_bounds(cx, &window, "btn-continue-key-loading"));
    }

    next_frame(cx, &window);
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(!app.validation_pending());
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(app.session().masked_key().is_some());
        })
        .expect("window update/read");
    assert_eq!(stats.borrow().fetch_calls, 1, "validation must run once");
}

#[gpui::test]
async fn leaving_connect_cancels_validation_without_affecting_a_retry(cx: &mut TestAppContext) {
    for loading_frame_painted in [false, true] {
        let stats = Rc::new(RefCell::new(FakeStats::default()));
        let core = FakeCore::with_stats(Scenario::Full, stats.clone());
        let session = UiSession::new(Box::new(core), Language::Chinese);
        let window = cx.add_window(|_, _| AllotoApp::new(session));
        let activate = |cx: &mut TestAppContext, id| {
            draw(&window, cx);
            window
                .update(cx, |app, window, cx| {
                    let handle = app
                        .focus_handle_for(id)
                        .expect("control has a focus handle");
                    window.focus(&handle, cx);
                })
                .expect("test window is open");
            press(cx, &window, "enter");
        };

        activate(cx, "btn-continue-key");
        if loading_frame_painted {
            next_frame(cx, &window);
        }
        activate(cx, "nav-settings");
        activate(cx, "btn-go-sign-in");
        window
            .read_with(cx, |app, _| {
                assert_eq!(app.session().state.screen, Screen::Key);
                assert!(
                    !app.validation_pending(),
                    "leaving Connect must cancel validation"
                );
            })
            .expect("test window is open");

        // The old callback is still queued when the new attempt starts.
        activate(cx, "btn-continue-key");
        next_frame(cx, &window);
        draw(&window, cx);
        assert_eq!(
            stats.borrow().fetch_calls,
            0,
            "old callback must not dispatch"
        );
        window
            .read_with(cx, |app, _| {
                assert!(app.validation_pending(), "retry must stay pending")
            })
            .expect("test window is open");

        next_frame(cx, &window);
        window
            .read_with(cx, |app, _| {
                assert!(!app.validation_pending());
                assert_eq!(app.session().state.screen, Screen::Clients);
            })
            .expect("test window is open");
        assert_eq!(stats.borrow().fetch_calls, 1, "only the retry may dispatch");
    }
}

// ---------------------------------------------------------------------------
// Batch 1 regressions: honest ordinary launch, reachable bottom controls, and
// one shared result count.
// ---------------------------------------------------------------------------

fn resize(cx: &TestAppContext, window: &WindowHandle<AllotoApp>, width: f32, height: f32) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    {
        let visual = gpui::VisualTestContext::from_window(handle, cx);
        visual.simulate_resize(gpui::size(gpui::px(width), gpui::px(height)));
    }
    cx.background_executor.run_until_parked();
}

/// Let every page/row/checkbox animation finish before asserting layout.
fn settle(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
    cx.dispatcher
        .advance_clock(std::time::Duration::from_millis(600));
    next_frame(cx, window);
    draw(window, cx);
    draw(window, cx);
}

#[cfg(target_os = "macos")]
fn viewport(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) -> gpui::Size<gpui::Pixels> {
    let handle: gpui::AnyWindowHandle = (*window).into();
    cx.update_window(handle, |_, window, _| window.viewport_size())
        .expect("window open")
}

#[cfg(target_os = "macos")]
fn content_scroll_viewport(
    cx: &mut TestAppContext,
    window: &WindowHandle<AllotoApp>,
) -> gpui::Bounds<gpui::Pixels> {
    window
        .read_with(cx, |app, _| app.content_scroll_bounds())
        .expect("window read")
}

#[cfg(target_os = "macos")]
fn click(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>, selector: &'static str) {
    let bounds = painted(cx, window, selector);
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual.simulate_click(bounds.center(), gpui::Modifiers::default());
}

/// Deliver the same visible button click without draining the queued
/// background validation, so the test can exercise user actions while it is
/// still pending.
#[cfg(target_os = "macos")]
fn click_without_parking(
    cx: &mut TestAppContext,
    window: &WindowHandle<AllotoApp>,
    selector: &'static str,
) {
    use gpui::InputEvent as _;

    let bounds = painted(cx, window, selector);
    let handle: gpui::AnyWindowHandle = (*window).into();
    cx.update_window(handle, |_, window, cx| {
        window.dispatch_event(
            gpui::MouseDownEvent {
                position: bounds.center(),
                modifiers: gpui::Modifiers::default(),
                button: gpui::MouseButton::Left,
                click_count: 1,
                first_mouse: false,
            }
            .to_platform_input(),
            cx,
        );
        window.dispatch_event(
            gpui::MouseUpEvent {
                position: bounds.center(),
                modifiers: gpui::Modifiers::default(),
                button: gpui::MouseButton::Left,
                click_count: 1,
            }
            .to_platform_input(),
            cx,
        );
    })
    .expect("test window is open");
}

#[cfg(target_os = "macos")]
fn painted(
    cx: &TestAppContext,
    window: &WindowHandle<AllotoApp>,
    selector: &'static str,
) -> gpui::Bounds<gpui::Pixels> {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let mut visual = gpui::VisualTestContext::from_window(handle, cx);
    visual
        .debug_bounds(selector)
        .unwrap_or_else(|| panic!("{selector} was not painted"))
}

#[cfg(target_os = "macos")]
fn assert_fully_visible(
    cx: &mut TestAppContext,
    window: &WindowHandle<AllotoApp>,
    selector: &'static str,
) {
    let bounds = painted(cx, window, selector);
    let viewport = viewport(cx, window);
    assert!(
        bounds.top() >= gpui::px(0.),
        "{selector} starts above the viewport: {bounds:?}"
    );
    assert!(
        bounds.bottom() <= viewport.height + gpui::px(1.),
        "{selector} is cut off at the bottom: {bounds:?}, viewport {viewport:?}"
    );
    assert!(
        bounds.left() >= gpui::px(0.),
        "{selector} starts left of the viewport: {bounds:?}"
    );
    assert!(
        bounds.right() <= viewport.width + gpui::px(1.),
        "{selector} overflows to the right: {bounds:?}, viewport {viewport:?}"
    );
}

#[cfg(target_os = "macos")]
fn assert_horizontally_inside(
    cx: &mut TestAppContext,
    window: &WindowHandle<AllotoApp>,
    selector: &'static str,
) {
    let bounds = painted(cx, window, selector);
    let viewport = viewport(cx, window);
    assert!(
        bounds.left() >= gpui::px(0.),
        "{selector} starts left of the viewport: {bounds:?}"
    );
    assert!(
        bounds.right() <= viewport.width + gpui::px(1.),
        "{selector} overflows to the right: {bounds:?}, viewport {viewport:?}"
    );
}

fn scroll_to_bottom(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
    window
        .update(cx, |app, _window, cx| {
            app.scroll_content_to_bottom();
            cx.notify();
        })
        .expect("window update");
    // The first draw turns the request into a real offset; the second paints
    // the scrolled frame the way the platform frame loop does.
    draw(window, cx);
    draw(window, cx);
}

#[gpui::test]
async fn ordinary_launch_draws_real_state_and_disables_unwired_actions(cx: &mut TestAppContext) {
    let session = ui::ordinary::ordinary_session_with_language(Language::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            assert!(!app.shows_demo_badge());
            assert!(!app.session().state.simulated);
            assert!(app.session().state.results.is_none());
            assert!(app.session().state.status.outcomes.is_empty());
            assert!(app.session().state.status.backups.is_empty());
            assert!(app.session().state.settings.last_sync.is_none());
            assert_eq!(app.session().state.settings.update, ui::UpdateState::Idle);
            assert!(app.session().key_entry_enabled());
            assert!(app.session().masked_key().is_none());
            let snapshot = app.session().text_snapshot();
            assert!(
                !snapshot.iter().any(|line| line == "演示数据"),
                "ordinary launch must not claim demo data: {snapshot:?}"
            );
        })
        .expect("window update/read");

    #[cfg(target_os = "macos")]
    {
        assert!(has_debug_bounds(cx, &window, "btn-continue-key-disabled"));
        assert!(!has_debug_bounds(cx, &window, "btn-continue-key"));
    }

    // Enter on the control after the field makes up no key.
    keystrokes(cx, &window, "tab");
    press(cx, &window, "enter");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(app.session().masked_key().is_none());
            assert!(app.session().state.results.is_none());
        })
        .expect("window update/read");
}

#[gpui::test]
async fn a_typed_key_is_stored_by_continue_and_never_shown(cx: &mut TestAppContext) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = remembering_key_session(api.clone());
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    drain_background(cx, &window);
    assert_eq!(api.calls(), ["read_noninteractive"]);

    // The field has the focus at launch; nobody has to click it first.
    let field = window
        .read_with(cx, |app, _| {
            assert!(!app.is_focus_mounted("btn-clear-key"), "nothing to clear");
            app.focus_handle_for("key-input-field")
        })
        .expect("window update/read")
        .expect("key field has a focus handle");
    assert_eq!(focused(cx, &window), Some(field));

    type_text(cx, &window, "sk-test-1234");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().masked_key().as_deref(), Some(KEY_MASK));
            assert!(app.session().key_entry_has_draft());
            assert!(app.is_focus_mounted("btn-clear-key"));
            assert_eq!(api.calls().len(), 1, "typing must not touch the store");
            let snapshot = app.session().text_snapshot();
            assert!(!snapshot.iter().any(|line| line.contains("sk-test-1234")));
            assert!(snapshot.iter().any(|line| line.contains(KEY_MASK)));
        })
        .expect("window update/read");

    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Saved)
            );
            assert_eq!(api.calls(), ["read_noninteractive", "store"]);
            assert!(api.stored_matches("sk-test-1234"));
            assert!(app.session().key_for_copy().is_none());
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("sk-test-1234"))
            );
        })
        .expect("window update/read");
}

#[gpui::test]
async fn the_key_field_accepts_shift_input_and_space_on_a_button_never_edits(
    cx: &mut TestAppContext,
) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let window = cx.add_window(|_, _| AllotoApp::new(remembering_key_session(api.clone())));
    drain_background(cx, &window);

    type_text(cx, &window, "ab");
    type_shifted(cx, &window, "c", "C");
    draw(&window, cx);
    tab_to(cx, &window, "btn-continue-key");
    press(cx, &window, "space");
    drain_background(cx, &window);
    assert!(
        api.stored_matches("abC"),
        "Shift input must be accepted and Space on Continue must not edit"
    );
}

#[gpui::test]
async fn a_save_in_progress_blocks_edits_and_says_so(cx: &mut TestAppContext) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = ordinary_key_session(api.clone());
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    window
        .update(cx, |app, _window, cx| {
            app.session_mut()
                .paste_key_text("first-key")
                .expect("first draft");
            let job = app
                .session_mut()
                .begin_key_test()
                .expect("Test before save");
            assert!(app.session_mut().apply_key_test(job.execute()));
            app.enter_saving_state_for_test(cx);
            assert!(app.session().key_entry_is_saving());
            assert!(!app.session().key_entry_accepts_edits());
            assert_eq!(
                app.session_mut().paste_key_text("other-key"),
                Err(KeyEditError::Busy)
            );
            app.session_mut().backspace_key();
            app.session_mut().clear_key_draft();
            assert!(
                app.session().key_entry_has_draft(),
                "an in-flight save cannot clear the draft"
            );
            assert!(app.session_mut().begin_key_save().is_none());
            cx.notify();
        })
        .expect("window update");

    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Saving)
            );
            assert!(snapshot_contains(app.session(), "正在保存密钥"));
            assert!(api.calls().is_empty(), "no synthetic store call was made");
        })
        .expect("window update/read");
}

#[gpui::test]
async fn ordinary_key_paste_is_explicit_single_line_and_never_snapshots_plaintext(
    cx: &mut TestAppContext,
) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = ordinary_key_session(api.clone());
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        "clipboard-secret-key".to_owned(),
    ));
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            assert!(
                app.session().masked_key().is_none(),
                "launch must not read the clipboard"
            );
            assert!(api.calls().is_empty());
        })
        .expect("window update/read");

    #[cfg(target_os = "macos")]
    let paste = "cmd-v";
    #[cfg(not(target_os = "macos"))]
    let paste = "ctrl-v";

    keystrokes(cx, &window, paste);
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().masked_key().as_deref(), Some(KEY_MASK));
            assert!(app.session().key_entry_has_draft());
            assert!(api.calls().is_empty());
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("clipboard-secret-key"))
            );
        })
        .expect("window update/read");

    window
        .update(cx, |app, _window, cx| {
            app.session_mut().clear_key_draft();
            cx.notify();
        })
        .expect("window update");
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        "line-one\nline-two".to_owned(),
    ));
    keystrokes(cx, &window, paste);
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(!app.session().key_entry_has_draft());
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Invalid(
                    alloto_credentials::KeyIssue::ControlCharacter
                ))
            );
            let snapshot = app.session().text_snapshot();
            assert!(snapshot.iter().any(|line| line.contains("不能有换行")));
            assert!(!snapshot.iter().any(|line| line.contains("line-one")));
            assert!(!snapshot.iter().any(|line| line.contains("line-two")));
        })
        .expect("window update/read");
}

#[cfg(target_os = "macos")]
const PASTE: &str = "cmd-v";
#[cfg(not(target_os = "macos"))]
const PASTE: &str = "ctrl-v";

#[gpui::test]
async fn paste_shortcut_reaches_the_key_field_only_on_the_connection_screen(
    cx: &mut TestAppContext,
) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = ordinary_key_session(api.clone());
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        "clipboard-secret-key".to_owned(),
    ));
    draw(&window, cx);

    // No other screen reads the clipboard.
    window
        .update(cx, |app, _, cx| {
            app.session_mut().set_screen(Screen::Settings);
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);
    keystrokes(cx, &window, PASTE);
    window
        .update(cx, |app, _, cx| {
            assert!(!app.session().key_entry_has_draft());
            app.session_mut().set_screen(Screen::Key);
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);

    // With the focus on a sidebar entry, the field still gets the key and the
    // focus moves to it.
    keystrokes(cx, &window, "tab");
    keystrokes(cx, &window, PASTE);
    draw(&window, cx);
    let field = window
        .read_with(cx, |app, _| {
            assert!(app.session().key_entry_has_draft());
            assert!(api.calls().is_empty());
            app.focus_handle_for("key-input-field")
        })
        .expect("window read");
    assert_eq!(focused(cx, &window), field);
}

/// macOS lists several flavors for every copied text. The rule once accepted
/// only a list of exactly one, which no real copy produces, so paste never
/// worked while a one-entry test list passed.
#[gpui::test]
async fn ordinary_key_paste_accepts_real_macos_flavor_lists(cx: &mut TestAppContext) {
    let shapes: [&[&str]; 4] = [
        &["public.utf8-plain-text", "NSStringPboardType"],
        &[
            "public.rtf",
            "NeXT Rich Text Format v1.0 pasteboard type",
            "public.utf8-plain-text",
            "NSStringPboardType",
        ],
        &["public.html", "public.utf8-plain-text"],
        &["public.utf8-plain-text", "public.png"],
    ];
    for flavors in shapes {
        let api = Arc::new(SyntheticCredentials::persistent(None));
        let session = ordinary_key_session(api.clone());
        let window = cx.add_window(|_, _| {
            let mut app = AllotoApp::new(session);
            app.set_key_clipboard_metadata_for_test(Some((1, flavors)));
            app
        });
        // A line copied from a terminal brings its line end along.
        cx.write_to_clipboard(gpui::ClipboardItem::new_string("copied-key\n".into()));
        draw(&window, cx);
        keystrokes(cx, &window, PASTE);
        window
            .read_with(cx, |app, _| {
                assert!(app.session().key_entry_has_draft(), "refused {flavors:?}");
                assert_eq!(app.session().key_entry_draft_chars(), "copied-key".len());
                assert!(api.calls().is_empty());
            })
            .expect("window read");
    }
}

#[gpui::test]
async fn ordinary_key_paste_without_text_says_so_and_keeps_the_draft(cx: &mut TestAppContext) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = ordinary_key_session(api.clone());
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    type_text(cx, &window, "draft");

    // GPUI projects each of these native shapes to the same single text entry.
    cx.write_to_clipboard(gpui::ClipboardItem::new_string("projected-text".into()));
    let shapes: [Option<(usize, &[&str])>; 5] = [
        None,
        Some((0, &[])),
        Some((1, &["public.png"])),
        Some((2, &["public.utf8-plain-text"])),
        Some((1, &["public.utf8-plain-text", "public.file-url"])),
    ];
    for metadata in shapes {
        window
            .update(cx, |app, _, _| {
                app.set_key_clipboard_metadata_for_test(metadata)
            })
            .expect("window update");
        keystrokes(cx, &window, PASTE);
        window
            .update(cx, |app, _, _| {
                assert_eq!(
                    app.session().key_entry_draft_chars(),
                    "draft".len(),
                    "changed by {metadata:?}"
                );
                assert_eq!(
                    app.session().key_entry_status(),
                    Some(&KeyEntryStatus::NothingToPaste)
                );
                assert!(
                    app.session()
                        .text_snapshot()
                        .iter()
                        .any(|line| line.contains("剪贴板里没有文字"))
                );
                assert!(api.calls().is_empty());
                // The next edit clears the message.
                app.session_mut().append_key_text("x");
                app.session_mut().backspace_key();
                assert_eq!(
                    app.session().key_entry_status(),
                    Some(&KeyEntryStatus::Idle)
                );
            })
            .expect("window update");
    }
}

#[gpui::test]
async fn typing_a_key_is_visible_and_long_input_keeps_the_caret_in_view(cx: &mut TestAppContext) {
    let session = ordinary_key_session(Arc::new(SyntheticCredentials::persistent(None)));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    assert!(
        has_debug_bounds(cx, &window, "key-input-caret"),
        "the field shows a caret at launch, before any click"
    );

    let mut previous = gpui::px(0.);
    for _ in 0..3 {
        type_text(cx, &window, "s");
        draw(&window, cx);
        let width = debug_bounds(cx, &window, "key-input-value").size.width;
        assert!(width > previous, "one more character must be visible");
        previous = width;
    }

    type_text(cx, &window, &"k".repeat(120));
    draw(&window, cx);
    let field = debug_bounds(cx, &window, "key-input-field");
    let caret = debug_bounds(cx, &window, "key-input-caret");
    assert!(
        caret.left() >= field.left() && caret.right() <= field.right(),
        "caret {caret:?} left the field {field:?}"
    );
}

#[gpui::test]
async fn enter_in_the_key_field_runs_continue(cx: &mut TestAppContext) {
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = ordinary_key_session(api.clone());
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    // Nothing entered: Enter does nothing.
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
        })
        .expect("window read");

    type_text(cx, &window, "sk-test-1234");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
        })
        .expect("window read");
}

/// Command-Q once did nothing: macOS sends it to the application menu, and
/// there was none.
#[gpui::test]
async fn application_menu_follows_the_language_and_its_shortcuts_work(cx: &mut TestAppContext) {
    fn titles(cx: &mut TestAppContext) -> Vec<String> {
        let menus = cx.update(|cx| cx.get_menus()).expect("the menu is set");
        menus
            .iter()
            .flat_map(|menu| &menu.items)
            .filter_map(|item| match item {
                gpui::OwnedMenuItem::Action { name, .. } => Some(name.to_string()),
                _ => None,
            })
            .collect()
    }

    let session = ordinary_key_session(Arc::new(SyntheticCredentials::persistent(None)));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    for title in ["设置…", "退出 Alloto", "粘贴", "最小化", "关闭"] {
        assert!(titles(cx).iter().any(|item| item == title), "no {title}");
    }
    window
        .update(cx, |app, _, cx| {
            app.session_mut()
                .set_language_setting(LanguageSetting::English);
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);
    for title in ["Settings…", "Quit Alloto", "Paste", "Minimize", "Close"] {
        assert!(titles(cx).iter().any(|item| item == title), "no {title}");
    }

    #[cfg(target_os = "macos")]
    {
        let quits = Rc::new(RefCell::new(0));
        cx.update(|cx| {
            let quits = quits.clone();
            cx.on_action(move |_: &ui::menu::Quit, cx| {
                *quits.borrow_mut() += 1;
                cx.propagate();
            });
        });
        keystrokes(cx, &window, "cmd-q");
        assert_eq!(*quits.borrow(), 1, "Command-Q must reach Quit");

        keystrokes(cx, &window, "cmd-,");
        window
            .read_with(cx, |app, _| {
                assert_eq!(app.session().state.screen, Screen::Settings);
            })
            .expect("window read");
        keystrokes(cx, &window, "cmd-w");
        cx.run_until_parked();
        assert!(cx.windows().is_empty(), "Command-W must close the window");
    }
}

fn harness_detection(installed: &[&str]) -> Detection {
    Detection {
        rows: alloto_core::CLIENTS
            .iter()
            .map(|client| alloto_core::install::ClientInstall {
                client_id: client.id.to_owned(),
                scope: alloto_core::install::SCOPE_NATIVE.to_owned(),
                installed: installed.contains(&client.id),
            })
            .collect(),
        issues: Vec::new(),
        chatgpt_app: None,
    }
}

fn snapshot_contains(session: &UiSession, text: &str) -> bool {
    session
        .text_snapshot()
        .iter()
        .any(|line| line.contains(text))
}

#[cfg(target_os = "macos")]
fn snapshot_has(snapshot: &[String], expected: &str) -> bool {
    snapshot.iter().any(|line| line == expected)
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn ordinary_key_continue_paste_select_and_write_through_visible_controls(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code"]),
        configured.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        HARNESS_LOOPBACK_KEY.to_owned(),
    ));
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    draw(&window, cx);

    // Empty Key: Continue is painted but not actionable.
    assert!(has_debug_bounds(cx, &window, "btn-continue-key-disabled"));
    assert!(!has_debug_bounds(cx, &window, "btn-continue-key"));
    window
        .read_with(cx, |app, _| {
            assert!(!app.session().key_entry_can_continue());
            assert!(!app.is_focus_mounted("btn-continue-key"));
            assert!(app.session().masked_key().is_none());
        })
        .expect("window read");

    // Visible Paste action fills the private draft; Continue becomes actionable.
    click(cx, &window, "btn-paste-key");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(app.session().key_entry_has_draft());
            assert_eq!(app.session().masked_key().as_deref(), Some(KEY_MASK));
            assert!(app.session().key_entry_can_continue());
            assert!(app.is_focus_mounted("btn-continue-key"));
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");
    assert!(has_debug_bounds(cx, &window, "btn-continue-key"));
    assert!(!has_debug_bounds(cx, &window, "btn-continue-key-disabled"));

    // First use: Continue runs the existing Test once, then the existing Save
    // Key path, and only then enters Clients.
    click(cx, &window, "btn-continue-key");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert_eq!(app.session().state.key_state, KeyState::Valid);
            assert!(app.session().key_entry_current_verified());
            assert!(
                !app.session().key_entry_has_draft(),
                "Continue auto-save clears the verified draft"
            );
            assert!(app.session().key_entry_has_active());
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Saved)
            );
            assert_eq!(
                api.calls(),
                ["read_noninteractive", "store"],
                "the ordinary startup read precedes Continue's save"
            );
            assert!(api.stored_matches(HARNESS_LOOPBACK_KEY));
            assert!(app.session().key_continue_unsaved_notice().is_none());
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");
    assert!(!has_debug_bounds(
        cx,
        &window,
        "key-continue-unsaved-warning"
    ));
    assert_eq!(count.load(Ordering::SeqCst), 1);

    let target = Target::native(ui::ClientId::from_static("claude-code"));
    settle(cx, &window);

    // Visible write action reaches the validated setup boundary.
    click(cx, &window, "btn-write-claude-code");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            let report = app.session().state.results.as_ref().expect("results");
            assert_eq!(
                report.outcome_for(&target).map(|outcome| outcome.status),
                Some(OutcomeStatus::Configured)
            );
            let snapshot = app.session().text_snapshot();
            assert!(snapshot.iter().any(|line| line.contains("已配置 Alloto")));
            assert!(
                !snapshot
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");
    assert_eq!(*configured.borrow(), vec![target]);
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {}", HARNESS_LOOPBACK_KEY))
    );
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn ordinary_key_continue_failure_stays_on_connection_with_redacted_reason(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![harness_response("401 Unauthorized", "")]);
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code"]),
        configured.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        HARNESS_LOOPBACK_KEY.to_owned(),
    ));
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    draw(&window, cx);

    click(cx, &window, "btn-paste-key");
    draw(&window, cx);
    click(cx, &window, "btn-continue-key");
    drain_background(cx, &window);

    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            let KeyState::Invalid(issue) = &app.session().state.key_state else {
                panic!(
                    "expected an invalid Key state, got {:?}",
                    app.session().state.key_state
                );
            };
            assert_eq!(issue.code, ErrorCode::InvalidKey);
            let expected = app.session().copy().key_problem(issue);
            assert!(snapshot_has(&app.session().text_snapshot(), &expected));
            assert!(app.session().key_entry_has_draft());
            assert_eq!(app.session().masked_key().as_deref(), Some(KEY_MASK));
            assert!(
                app.session().key_entry_can_continue(),
                "a failed Key stays on Connection for an explicit retry"
            );
            assert!(!app.session().key_entry_current_verified());
            assert!(!app.session().key_entry_can_save());
            let snapshot = app.session().text_snapshot();
            assert!(
                !snapshot
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");
    assert!(has_debug_bounds(cx, &window, "btn-continue-key"));
    assert!(has_debug_bounds(cx, &window, "key-message"));
    assert!(configured.borrow().is_empty());
    assert_eq!(
        api.calls(),
        ["read_noninteractive"],
        "an auth failure never reaches the credential store"
    );
    assert!(!api.stored_is_some());
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn a_stored_key_opens_clients_without_ever_showing_key_entry(cx: &mut TestAppContext) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::persistent(Some(HARNESS_LOOPBACK_KEY)));
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code"]),
        configured.clone(),
    );
    let session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw_without_parking(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Loading)
            );
            assert!(!app.is_focus_mounted("key-input-field"));
        })
        .expect("window read");

    // Stop between the local read and the network response, even on a fast host.
    while window
        .read_with(cx, |app, _| app.session().reading_startup_key())
        .expect("window read")
    {
        assert!(cx.background_executor.tick(), "startup read stalled");
    }
    draw_without_parking(&window, cx);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(session.state.screen, Screen::Clients);
            assert_eq!(session.connection_status(), "正在连接");
            assert!(!session.connected());
            assert!(session.clients_guidance().is_none());
            assert!(!app.is_focus_mounted("btn-write-claude-code"));
        })
        .expect("window read");
    assert!(has_debug_bounds(
        cx,
        &window,
        "btn-write-claude-code-disabled"
    ));

    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(app.session().connected());
            assert_eq!(app.session().model_count(), 1);
            assert_eq!(app.session().masked_key().as_deref(), Some(KEY_MASK));
            assert!(app.is_focus_mounted("btn-refresh-clients"));
            assert!(app.is_focus_mounted("btn-write-claude-code"));
            // Handles survive unmounting, so this also catches a one-frame flash.
            assert!(app.focus_handle_for("key-input-field").is_none());
            assert!(app.focus_handle_for("btn-continue-key").is_none());
            assert!(!snapshot_contains(app.session(), HARNESS_LOOPBACK_KEY));
        })
        .expect("window read");

    // The connection page describes this key; nothing there checks it again.
    settle(cx, &window);
    open_key_page(cx, &window);
    settle(cx, &window);
    assert!(has_debug_bounds(cx, &window, "btn-change-key"));
    assert!(has_debug_bounds(cx, &window, "btn-remove-key"));
    assert!(!has_debug_bounds(cx, &window, "btn-continue-key"));
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(configured.borrow().is_empty());
    assert_eq!(handle.join().expect("loopback server").len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[gpui::test]
async fn a_network_failure_keeps_clients_open_and_the_saved_key_available_for_retry(
    cx: &mut TestAppContext,
) {
    let (port, count, server) = harness_loopback(vec![
        harness_response("503 Service Unavailable", ""),
        harness_response("200 OK", r#"{"data":[{"id":"alpha"}]}"#),
    ]);
    let api = Arc::new(SyntheticCredentials::persistent(Some(HARNESS_LOOPBACK_KEY)));
    let session = loopback_key_session(port, api.clone())
        .with_platform(CopyPlatform::Windows)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(app.focus_handle_for("key-input-field").is_none());
            assert!(!app.session().connected());
            assert!(snapshot_contains(
                app.session(),
                "连不上 Alloto，请检查网络"
            ));
        })
        .expect("window read");
    assert_eq!(count.load(Ordering::SeqCst), 1);

    tab_to(cx, &window, "btn-retry-connection");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(app.session().connected());
        })
        .expect("window read");
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert_eq!(server.join().expect("loopback server").len(), 2);
}

#[gpui::test]
async fn a_rejected_stored_key_can_be_replaced_without_a_second_startup_attempt(
    cx: &mut TestAppContext,
) {
    let (port, count, server) = harness_loopback(vec![harness_response("401 Unauthorized", "")]);
    let api = Arc::new(SyntheticCredentials::persistent(Some(HARNESS_LOOPBACK_KEY)));
    let session = loopback_key_session(port, api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    drain_background(cx, &window);

    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(!app.session().connected());
            assert!(app.session().state.catalog.is_none());
            assert!(snapshot_contains(app.session(), "这个密钥无效"));
            assert!(!snapshot_contains(app.session(), HARNESS_LOOPBACK_KEY));
            assert!(app.is_focus_mounted("btn-continue-key"));
        })
        .expect("window read");
    type_text(cx, &window, "replacement");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| assert!(app.session().key_entry_has_draft()))
        .expect("window read");
    assert_eq!(api.calls(), ["read_noninteractive"]);
    assert!(api.stored_matches(HARNESS_LOOPBACK_KEY));
    assert_eq!(server.join().expect("loopback server").len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn ordinary_continue_departure_and_return_does_not_advance_on_delayed_success(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code"]),
        configured.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        HARNESS_LOOPBACK_KEY.to_owned(),
    ));
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    draw(&window, cx);
    click(cx, &window, "btn-paste-key");
    draw(&window, cx);

    // Start Continue, then leave and return while the response is delayed.
    click_without_parking(cx, &window, "btn-continue-key");
    draw_without_parking(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(app.session().key_entry_is_validating());
            assert!(!app.session().key_entry_can_continue());
        })
        .expect("window read");
    assert!(has_debug_bounds(cx, &window, "btn-continue-key-loading"));

    click_without_parking(cx, &window, "nav-settings");
    draw_without_parking(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Settings);
        })
        .expect("window read");

    click_without_parking(cx, &window, "btn-go-sign-in");
    draw_without_parking(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(app.session().key_entry_is_validating());
        })
        .expect("window read");

    // The delayed success lands after returning to Connection.
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session().state.screen,
                Screen::Key,
                "leaving and returning must not rearm the automatic advance"
            );
            assert_eq!(app.session().state.key_state, KeyState::Valid);
            assert!(app.session().key_entry_current_verified());
            assert!(app.session().has_key(), "valid evidence must be retained");
            assert!(app.session().state.catalog.is_some());
            assert_eq!(
                api.calls(),
                ["read_noninteractive", "store"],
                "the key is remembered as asked, whichever page is open"
            );
            assert!(app.session().key_entry_has_active());
            assert!(app.is_focus_mounted("btn-change-key"));
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let requests = handle.join().expect("loopback server");
    assert_eq!(requests.len(), 1);
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn ordinary_continue_selection_touch_keeps_claude_only_write_target(cx: &mut TestAppContext) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code", "codex"]),
        configured.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    session.toggle_tools();
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        HARNESS_LOOPBACK_KEY.to_owned(),
    ));
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    draw(&window, cx);
    click(cx, &window, "btn-paste-key");
    draw(&window, cx);

    // Start Continue, and switch to Clients before the key is checked.
    click_without_parking(cx, &window, "btn-continue-key");
    draw_without_parking(&window, cx);
    click_without_parking(cx, &window, "nav-settings");
    draw_without_parking(&window, cx);
    click_without_parking(cx, &window, "nav-clients");
    draw_without_parking(&window, cx);

    let claude = Target::native(ui::ClientId::from_static("claude-code"));
    let codex = Target::native(ui::ClientId::from_static("codex"));
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(app.session().key_entry_is_validating());
            assert!(!app.is_focus_mounted("btn-write-claude-code"));
            assert!(!app.is_focus_mounted("btn-write-codex"));
        })
        .expect("window read");

    assert!(has_debug_bounds(
        cx,
        &window,
        "btn-write-claude-code-disabled"
    ));

    // Success writes nothing by itself. It only turns the buttons on.
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert_eq!(app.session().state.key_state, KeyState::Valid);
            assert!(app.session().key_entry_current_verified());
            assert!(app.session().state.results.is_none());
            assert!(app.is_focus_mounted("btn-write-claude-code"));
            assert!(app.is_focus_mounted("btn-write-codex"));
            assert_eq!(api.calls(), ["read_noninteractive", "store"]);
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");

    // The visible write action receives only Claude Code, not Codex.
    settle(cx, &window);
    click(cx, &window, "btn-write-claude-code");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            let report = app.session().state.results.as_ref().expect("results");
            assert_eq!(
                report.outcome_for(&claude).map(|outcome| outcome.status),
                Some(OutcomeStatus::Configured)
            );
            assert_eq!(report.outcome_for(&codex), None);
        })
        .expect("window read");
    assert_eq!(*configured.borrow(), vec![claude]);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let requests = handle.join().expect("loopback server");
    assert_eq!(requests.len(), 1);
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn ordinary_key_continue_save_failure_enters_clients_with_visible_warning(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code"]),
        configured.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        HARNESS_LOOPBACK_KEY.to_owned(),
    ));
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    draw(&window, cx);
    click(cx, &window, "btn-paste-key");
    draw(&window, cx);
    api.fail_next(CredentialError::AccessDenied);
    click(cx, &window, "btn-continue-key");
    drain_background(cx, &window);

    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session().state.screen,
                Screen::Clients,
                "a save failure still enters Clients"
            );
            assert_eq!(app.session().state.key_state, KeyState::Valid);
            assert!(matches!(
                app.session().key_entry_status(),
                Some(KeyEntryStatus::Unsaved(CredentialError::AccessDenied))
            ));
            assert!(app.session().key_entry_has_draft());
            assert!(!app.session().key_entry_has_active());
            assert!(
                app.session().key_entry_current_verified(),
                "the exact verified draft stays current after the failed save"
            );
            assert_eq!(api.calls(), ["read_noninteractive", "store"]);
            assert!(!api.stored_is_some());
            let warning = app
                .session()
                .key_continue_unsaved_notice()
                .expect("the Clients screen shows the unsaved warning");
            assert_eq!(warning, app.session().copy().key_continue_unsaved_warning());
            let snapshot = app.session().text_snapshot();
            assert!(snapshot_has(&snapshot, warning));
            assert!(
                !snapshot
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");
    assert!(has_debug_bounds(
        cx,
        &window,
        "key-continue-unsaved-warning"
    ));

    // The visible Configure action still succeeds now with the exact verified
    // draft even though the Key was not saved for next time.
    let target = Target::native(ui::ClientId::from_static("claude-code"));
    settle(cx, &window);
    assert!(has_debug_bounds(cx, &window, "btn-write-claude-code"));
    click(cx, &window, "btn-write-claude-code");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            let report = app.session().state.results.as_ref().expect("results");
            assert_eq!(
                report.outcome_for(&target).map(|outcome| outcome.status),
                Some(OutcomeStatus::Configured)
            );
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains(HARNESS_LOOPBACK_KEY))
            );
        })
        .expect("window read");
    assert_eq!(*configured.borrow(), vec![target]);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let requests = handle.join().expect("loopback server");
    assert_eq!(requests.len(), 1);
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn a_key_is_not_stored_until_remembering_is_turned_on(cx: &mut TestAppContext) {
    let old = "stored-secret-old";
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code"]),
        configured.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(Some(old)));
    let preferences = Arc::new(SyntheticPreferences::default());
    preferences
        .save_remember_key(false)
        .expect("record the explicit off choice");
    let session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(preferences.clone());
    let preference_calls = preferences.calls();
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
        HARNESS_LOOPBACK_KEY.to_owned(),
    ));
    let window = cx.add_window(|_, _| {
        let mut app = AllotoApp::new(session);
        app.set_key_clipboard_metadata_for_test(Some((1, &["public.utf8-plain-text"])));
        app
    });
    draw(&window, cx);
    click(cx, &window, "btn-paste-key");
    draw(&window, cx);
    click(cx, &window, "btn-continue-key");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert_eq!(app.session().state.key_state, KeyState::Valid);
            assert!(app.session().key_entry_current_verified());
            assert!(app.session().key_entry_has_draft());
            assert!(api.calls().is_empty(), "explicit off must not auto-save");
            assert!(api.stored_matches(old));
            assert!(app.session().key_continue_unsaved_notice().is_none());
        })
        .expect("window read");
    assert!(!has_debug_bounds(
        cx,
        &window,
        "key-continue-unsaved-warning"
    ));
    let after_continue = preferences.calls();
    assert_eq!(
        &after_continue[..preference_calls.len()],
        &preference_calls[..]
    );
    assert!(
        after_continue[preference_calls.len()..]
            .iter()
            .all(|call| *call == "load"),
        "Continue only re-reads the durable preference: {after_continue:?}"
    );

    // Turning the switch on stores the key in use at once.
    settle(cx, &window);
    open_key_page(cx, &window);
    settle(cx, &window);
    click(cx, &window, "toggle-remember-key");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Saved)
            );
            assert_eq!(api.calls(), ["store"]);
            assert!(api.stored_matches(HARNESS_LOOPBACK_KEY));
        })
        .expect("window read");
    assert_eq!(preferences.current_remember_key(), Some(true));
    assert!(configured.borrow().is_empty());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let requests = handle.join().expect("loopback server");
    assert_eq!(requests.len(), 1);
}

#[gpui::test]
async fn ordinary_key_failed_save_keeps_the_old_value_and_a_masked_retry_draft(
    cx: &mut TestAppContext,
) {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let window = cx.add_window(|_, _| AllotoApp::new(remembering_key_session(api.clone())));
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Loaded)
            );
        })
        .expect("window update/read");

    open_key_page(cx, &window);
    tab_to(cx, &window, "btn-change-key");
    press(cx, &window, "enter");
    draw(&window, cx);
    type_text(cx, &window, "replacement-secret");
    api.fail_next(CredentialError::AccessDenied);
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert!(matches!(
                app.session().key_entry_status(),
                Some(KeyEntryStatus::Unsaved(CredentialError::AccessDenied))
            ));
            assert_eq!(app.session().masked_key().as_deref(), Some(KEY_MASK));
            assert!(app.session().key_entry_has_draft());
            assert!(api.stored_matches("stored-secret-old"));
            assert!(snapshot_contains(
                app.session(),
                app.session().copy().key_continue_unsaved_warning()
            ));
            assert!(!snapshot_contains(app.session(), "replacement-secret"));
            assert!(!snapshot_contains(app.session(), "stored-secret-old"));
        })
        .expect("window update/read");
}

#[gpui::test]
async fn continue_stores_exactly_the_bytes_it_checked(cx: &mut TestAppContext) {
    let (port, count, server) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let mut session = loopback_key_session(port, api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    session
        .paste_key_text(" \u{a0}synthetic-replacement-key \u{a0}")
        .expect("single-line padded draft");
    assert!(session.begin_key_save().is_none(), "the draft is untested");
    assert!(api.stored_matches("stored-secret-old"));

    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    tab_to(cx, &window, "btn-continue-key");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    assert_eq!(
        api.calls().iter().filter(|call| **call == "store").count(),
        1
    );
    let requests = server.join().expect("loopback server");
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "only the check sends a GET"
    );
    let wire_key = requests[0]
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, value)| value.strip_prefix(" Bearer "))
        .expect("the check sent the authorization header");
    assert_eq!(wire_key, "synthetic-replacement-key");
    assert!(
        api.stored_matches(wire_key),
        "the stored bytes are the checked bytes"
    );
}

#[gpui::test]
async fn ordinary_startup_uses_the_noninteractive_read_and_explicit_retry_uses_the_interactive_one(
    cx: &mut TestAppContext,
) {
    let api = Arc::new(SyntheticCredentials::persistent(Some("stored-secret-old")));
    let session = ordinary_key_session(api.clone())
        .with_platform(CopyPlatform::MacOs)
        .with_preferences(Arc::new(ui::preferences::SyntheticPreferences::default()));
    api.fail_next(CredentialError::AccessDenied);

    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Denied)
            );
            assert_eq!(
                api.calls(),
                ["read_noninteractive"],
                "the startup read must never use the interactive path"
            );
            assert!(api.stored_matches("stored-secret-old"));
            assert!(!api.calls().contains(&"store"));
        })
        .expect("window update/read");

    window
        .update(cx, |app, _window, cx| {
            app.start_key_load_for_test(cx);
        })
        .expect("window update");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session().key_entry_status(),
                Some(&KeyEntryStatus::Loaded)
            );
            assert_eq!(
                api.calls(),
                ["read_noninteractive", "read"],
                "only the explicit retry may use the interactive read"
            );
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(!app.session().connected());
            assert!(api.stored_matches("stored-secret-old"));
            assert!(!api.calls().contains(&"store"));
            let snapshot = app.session().text_snapshot();
            assert!(
                !snapshot
                    .iter()
                    .any(|line| line.contains("stored-secret-old"))
            );
        })
        .expect("window update/read");
}

#[gpui::test]
async fn a_key_that_cannot_be_stored_says_so_and_still_connects(cx: &mut TestAppContext) {
    let api = Arc::new(SyntheticCredentials::session_only());
    let window = cx.add_window(|_, _| AllotoApp::new(ordinary_key_session(api.clone())));
    draw(&window, cx);

    type_text(cx, &window, "session-only-secret");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(!app.is_focus_mounted("toggle-remember-key"));
            assert!(snapshot_contains(app.session(), "退出后需要重新输入"));
        })
        .expect("window update/read");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .update(cx, |app, _, cx| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(api.calls().is_empty(), "nothing may be persisted");
            app.session_mut().set_screen(Screen::Key);
            assert!(snapshot_contains(app.session(), "退出后需要重新输入"));
            assert!(!snapshot_contains(app.session(), "session-only-secret"));
            cx.notify();
        })
        .expect("window update/read");
}

#[cfg(all(target_os = "macos", debug_assertions))]
#[gpui::test]
async fn a_refused_key_that_cannot_be_stored_shows_its_reason(cx: &mut TestAppContext) {
    let (port, _, server) = harness_loopback(vec![harness_response("401 Unauthorized", "")]);
    let api = Arc::new(SyntheticCredentials::session_only());
    let mut session = loopback_key_session(port, api.clone());
    session
        .paste_key_text("synthetic-rejected-key")
        .expect("single-line draft");
    assert!(session.begin_key_save().is_none(), "use for this run only");
    assert_eq!(
        session.key_entry_status(),
        Some(&KeyEntryStatus::SessionOnly)
    );
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    click(cx, &window, "btn-continue-key");
    drain_background(cx, &window);
    assert!(api.calls().is_empty(), "session-only never touches a store");
    server.join().expect("loopback server");
    assert!(has_debug_bounds(cx, &window, "key-message"));
    window
        .read_with(cx, |app, _| {
            assert!(snapshot_contains(app.session(), "这个密钥无效"));
        })
        .expect("window read");
}

#[gpui::test]
async fn ordinary_settings_show_no_control_that_cannot_work(cx: &mut TestAppContext) {
    let preferences = Arc::new(SyntheticPreferences::default());
    preferences.fail_every_load();
    let mut session = ui::ordinary::ordinary_session_with_language(Language::Chinese)
        .with_preferences(preferences);
    session.set_screen(Screen::Settings);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            for id in ["language-picker", "btn-downloads"] {
                assert!(app.is_focus_mounted(id), "{id}");
            }
            for id in ["btn-check-updates", "toggle-auto-update"] {
                assert!(!app.is_focus_mounted(id), "{id}");
            }
            let up_to_date = app.session().copy().update_state(&UpdateState::UpToDate);
            assert!(
                !snapshot_contains(app.session(), &up_to_date),
                "the ordinary launch must not claim to be current"
            );
        })
        .expect("window update/read");

    #[cfg(target_os = "macos")]
    {
        assert!(!has_debug_bounds(cx, &window, "settings-update-row"));
        assert!(has_debug_bounds(cx, &window, "settings-about-row"));
        assert!(has_debug_bounds(cx, &window, "settings-notice"));
    }
}

#[gpui::test]
async fn refreshing_the_models_updates_the_list_and_keeps_it_when_it_fails(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![
        harness_response("200 OK", r#"{"data":[{"id":"alpha"}]}"#),
        harness_response("200 OK", r#"{"data":[{"id":"alpha"},{"id":"beta"}]}"#),
        harness_response("401 Unauthorized", ""),
    ]);
    let api = Arc::new(SyntheticCredentials::persistent(Some(HARNESS_LOOPBACK_KEY)));
    let session = loopback_key_session(port, api.clone())
        .with_platform(CopyPlatform::Windows)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    drain_background(cx, &window);
    window
        .update(cx, |app, _, cx| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert_eq!(app.session().model_count(), 1);
            assert!(app.focus_handle_for("key-input-field").is_none());
            app.session_mut().set_screen(Screen::Key);
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);

    tab_to(cx, &window, "btn-sync-now");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert!(!app.session().key_entry_is_syncing());
            assert_eq!(
                app.session().model_count(),
                2,
                "the list follows the answer"
            );
            assert_eq!(app.session().settings_notice(), None);
        })
        .expect("window read");

    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(session.model_count(), 2, "a failure changes nothing");
            assert_eq!(
                session.settings_notice(),
                Some(session.copy().settings_sync_failed())
            );
            assert!(!session.key_entry_is_syncing());
        })
        .expect("window read");
    #[cfg(target_os = "macos")]
    assert!(has_debug_bounds(cx, &window, "connection-notice"));

    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 3, "startup and two refreshes");
    for request in &requests {
        assert!(request.starts_with("GET /v1/models HTTP/1.1"), "{request}");
        assert!(
            request.to_ascii_lowercase().contains(&format!(
                "authorization: bearer {}",
                HARNESS_LOOPBACK_KEY.to_ascii_lowercase()
            )),
            "{request}"
        );
    }
}

#[gpui::test]
async fn ordinary_settings_abandoned_sync_then_replacement_clears_the_running_notice(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![
        harness_response("401 Unauthorized", ""),
        harness_response("200 OK", r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#),
    ]);
    let api = Arc::new(SyntheticCredentials::persistent(Some(HARNESS_LOOPBACK_KEY)));
    let core = ui::ordinary::OrdinaryCore::with_test_endpoint(
        Detection {
            rows: Vec::new(),
            issues: Vec::new(),
            chatgpt_app: None,
        },
        port,
    )
    .expect("literal loopback endpoint");
    let mut session = UiSession::new(Box::new(core), Language::Chinese).with_key_entry(api.clone());
    let job = session.begin_key_load().expect("explicit load starts");
    let CredentialJob::Load { generation, .. } = job else {
        panic!("expected a load job");
    };
    assert!(session.apply_key_outcome(CredentialOutcome::Load {
        generation,
        result: api.read(),
    }));
    session.set_screen(Screen::Settings);

    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    let running = window
        .read_with(cx, |app, _| app.session().copy().settings_sync_running())
        .expect("window read");

    // The first request is live, then an explicit replacement draft abandons it
    // before its result can be applied.
    let abandoned = window
        .update(cx, |app, _window, cx| {
            let job = app.session_mut().sync_models_now().expect("sync starts");
            cx.notify();
            job
        })
        .expect("window update");
    window
        .read_with(cx, |app, _| {
            assert!(app.session().key_entry_is_syncing());
            assert_eq!(app.session().settings_notice(), Some(running));
        })
        .expect("window read");
    window
        .update(cx, |app, _window, cx| {
            app.session_mut()
                .paste_key_text("replacement-draft")
                .expect("single-line replacement");
            cx.notify();
        })
        .expect("window update");
    window
        .read_with(cx, |app, _| {
            assert!(!app.session().key_entry_is_syncing());
            assert_eq!(app.session().settings_notice(), None);
            assert_ne!(
                app.session().state.settings.notice.as_deref(),
                Some(running),
                "an abandoned request must not leave a running notice"
            );
        })
        .expect("window read");
    window
        .update(cx, |app, _window, cx| {
            assert!(
                !app.session_mut().apply_sync_outcome(abandoned.execute()),
                "the abandoned result must be discarded"
            );
            cx.notify();
        })
        .expect("window update");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().settings_notice(), None);
            assert!(app.session().state.settings.last_sync.is_none());
        })
        .expect("window read");

    // A replacement request uses the still-active key and records only its own
    // verified result; the abandoned failure must not surface.
    let replacement = window
        .update(cx, |app, _window, cx| {
            let job = app.session_mut().sync_models_now().expect("sync restarts");
            cx.notify();
            job
        })
        .expect("window update");
    window
        .update(cx, |app, _window, cx| {
            assert!(app.session_mut().apply_sync_outcome(replacement.execute()));
            cx.notify();
        })
        .expect("window update");
    window
        .read_with(cx, |app, _| {
            assert!(!app.session().key_entry_is_syncing());
            assert!(app.session().state.settings.last_sync.is_some());
            assert_eq!(app.session().settings_notice(), None);
        })
        .expect("window read");

    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 2, "one GET per request");
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert!(request.starts_with("GET /v1/models HTTP/1.1"), "{request}");
        assert!(
            request.to_ascii_lowercase().contains(&format!(
                "authorization: bearer {}",
                HARNESS_LOOPBACK_KEY.to_ascii_lowercase()
            )),
            "{request}"
        );
    }
}

#[gpui::test]
async fn settings_buttons_reach_the_service_and_show_only_its_results(cx: &mut TestAppContext) {
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let backend = Arc::new(HeadlessUpdateBackend::default());
    let mut session = UiSession::new(
        Box::new(FakeCore::with_stats(Scenario::Full, stats.clone())),
        Language::Chinese,
    )
    .with_preferences(Arc::new(ui::preferences::SyntheticPreferences::with_value(
        ui::preferences::SettingsPreferences {
            sync_new_models: false,
            auto_update: false,
        },
    )))
    .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);
    session.use_demo_token().expect("the preview key is valid");
    session.set_screen(Screen::Key);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    let activate = |cx: &mut TestAppContext, id| {
        draw(&window, cx);
        window
            .update(cx, |app, window, cx| {
                let handle = app
                    .focus_handle_for(id)
                    .expect("control has a focus handle");
                window.focus(&handle, cx);
            })
            .expect("test window is open");
        press(cx, &window, "enter");
    };

    // Activating the rendered button must issue exactly one service request and
    // paint only the value the service returned.
    activate(cx, "btn-sync-now");
    window
        .read_with(cx, |app, _| {
            assert_eq!(stats.borrow().sync_calls, 1);
            assert_eq!(
                app.session().state.settings.last_sync.as_deref(),
                Some("2026-12-19 10:20")
            );
        })
        .expect("window update/read");

    activate(cx, "nav-settings");
    activate(cx, "btn-check-updates");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                app.session().state.settings.update,
                ui::UpdateState::Available("9.9.9".to_owned())
            );
        })
        .expect("window update/read");
}

#[gpui::test]
async fn startup_update_check_needs_a_supported_backend_and_a_saved_opt_in(
    cx: &mut TestAppContext,
) {
    // A saved opt-in alone does not check: the ordinary launch has no backend.
    let no_backend_preferences = Arc::new(ui::preferences::SyntheticPreferences::with_value(
        ui::preferences::SettingsPreferences {
            sync_new_models: false,
            auto_update: true,
        },
    ));
    let no_backend = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(no_backend_preferences);
    let window = cx.add_window(|_, _| AllotoApp::new(no_backend));
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert!(!app.session().update_supported());
            assert_eq!(app.session().state.settings.update, UpdateState::Idle);
        })
        .expect("window read");

    // Even the preview's inline check is manual-only.
    let stats = Rc::new(RefCell::new(FakeStats::default()));
    let mut preview = UiSession::new(
        Box::new(FakeCore::with_stats(Scenario::Full, stats.clone())),
        Language::Chinese,
    )
    .with_preferences(Arc::new(ui::preferences::SyntheticPreferences::with_value(
        ui::preferences::SettingsPreferences {
            sync_new_models: false,
            auto_update: true,
        },
    )));
    preview.state.simulated = true;
    assert!(preview.update_supported());
    let window = cx.add_window(|_, _| AllotoApp::new(preview));
    drain_background(cx, &window);
    assert_eq!(stats.borrow().update_calls, 0);
    window
        .update(cx, |app, _, _| {
            assert_eq!(app.session().state.settings.update, UpdateState::Idle);
            assert!(app.session_mut().begin_update_check().is_none());
        })
        .expect("window update");
    assert_eq!(stats.borrow().update_calls, 1);

    // A supported backend without the saved opt-in does not check either.
    let off_backend = Arc::new(HeadlessUpdateBackend::default());
    let off = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(Arc::new(ui::preferences::SyntheticPreferences::with_value(
            ui::preferences::SettingsPreferences {
                sync_new_models: false,
                auto_update: false,
            },
        )))
        .with_update_backend(Arc::clone(&off_backend) as Arc<dyn UpdateBackend>);
    let window = cx.add_window(|_, _| AllotoApp::new(off));
    drain_background(cx, &window);
    assert_eq!(off_backend.check_calls.load(Ordering::SeqCst), 0);

    // Both together allow exactly one automatic check at startup.
    let on_backend = Arc::new(HeadlessUpdateBackend::default());
    let on = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(Arc::new(ui::preferences::SyntheticPreferences::with_value(
            ui::preferences::SettingsPreferences {
                sync_new_models: false,
                auto_update: true,
            },
        )))
        .with_update_backend(Arc::clone(&on_backend) as Arc<dyn UpdateBackend>);
    let window = cx.add_window(|_, _| AllotoApp::new(on));
    drain_background(cx, &window);
    for _ in 0..2 {
        cx.background_executor
            .advance_clock(StdDuration::from_millis(16));
        drain_background(cx, &window);
    }

    // The new version is fetched too, and then waits for the person.
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(on_backend.check_calls.load(Ordering::SeqCst), 1);
            assert_eq!(on_backend.download_calls.load(Ordering::SeqCst), 1);
            assert_eq!(on_backend.restart_calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                app.session().state.settings.update,
                UpdateState::Staged("9.9.9".to_owned())
            );
            // The key page shows this line under the key, where news about an
            // update would read as a remark about the key.
            assert_eq!(app.session().settings_notice(), None);
        })
        .expect("window read");

    // The next checks of the day leave it alone.
    cx.background_executor
        .advance_clock(StdDuration::from_secs(24 * 60 * 60));
    drain_background(cx, &window);
    assert_eq!(on_backend.check_calls.load(Ordering::SeqCst), 1);

    // Someone who never connected a key can still update, and so can everyone
    // else, from any page.
    for connected in [false, true] {
        window
            .update(cx, |app, _, cx| {
                assert_eq!(app.session().connected(), connected);
                cx.notify();
            })
            .expect("window update");
        draw(&window, cx);
        window
            .read_with(cx, |app, _| {
                assert!(app.is_focus_mounted("btn-update-ready"))
            })
            .expect("window read");
        window
            .update(cx, |app, _, cx| {
                app.session_mut().use_demo_token().expect("the preview key");
                cx.notify();
            })
            .expect("window update");
    }
    draw(&window, cx);
    window
        .update(cx, |app, window, cx| {
            let handle = app
                .focus_handle_for("btn-update-ready")
                .expect("the restart button is on the page");
            window.focus(&handle, cx);
        })
        .expect("window update");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    assert_eq!(on_backend.restart_calls.load(Ordering::SeqCst), 1);
}

#[gpui::test]
async fn an_open_app_keeps_checking_for_updates(cx: &mut TestAppContext) {
    let backend = Arc::new(HeadlessUpdateBackend {
        up_to_date: true,
        ..Default::default()
    });
    let session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(Arc::new(ui::preferences::SyntheticPreferences::with_value(
            ui::preferences::SettingsPreferences {
                sync_new_models: false,
                auto_update: true,
            },
        )))
        .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    drain_background(cx, &window);
    for checks in 1..4 {
        assert_eq!(backend.check_calls.load(Ordering::SeqCst), checks);
        cx.background_executor
            .advance_clock(StdDuration::from_secs(6 * 60 * 60));
        drain_background(cx, &window);
    }

    // Turning the switch off stops them.
    window
        .update(cx, |app, _, _| app.session_mut().toggle_auto_update())
        .expect("window update");
    let checks = backend.check_calls.load(Ordering::SeqCst);
    cx.background_executor
        .advance_clock(StdDuration::from_secs(24 * 60 * 60));
    drain_background(cx, &window);
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), checks);

    // Turning it on again checks at once.
    window
        .update(cx, |app, _, cx| {
            app.session_mut().set_screen(Screen::Settings);
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);
    window
        .update(cx, |app, window, cx| {
            let handle = app
                .focus_handle_for("toggle-auto-update")
                .expect("the switch is on the page");
            window.focus(&handle, cx);
        })
        .expect("window update");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    assert_eq!(backend.check_calls.load(Ordering::SeqCst), checks + 1);
}

#[gpui::test]
async fn update_controls_dispatch_only_the_explicit_step(cx: &mut TestAppContext) {
    let backend = Arc::new(HeadlessUpdateBackend::default());
    let session = UiSession::new(Box::new(FakeCore::new(Scenario::Full)), Language::Chinese)
        .with_preferences(Arc::new(ui::preferences::SyntheticPreferences::with_value(
            ui::preferences::SettingsPreferences {
                sync_new_models: false,
                auto_update: false,
            },
        )))
        .with_update_backend(Arc::clone(&backend) as Arc<dyn UpdateBackend>);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    window
        .update(cx, |app, _window, cx| {
            app.session_mut().set_screen(Screen::Settings);
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);

    let activate = |cx: &mut TestAppContext, id| {
        draw(&window, cx);
        window
            .update(cx, |app, window, cx| {
                let handle = app
                    .focus_handle_for(id)
                    .expect("control has a focus handle");
                window.focus(&handle, cx);
            })
            .expect("test window is open");
        press(cx, &window, "enter");
    };

    // The rendered manual check is one background action. It requests no
    // artifact and does not restart anything.
    activate(cx, "btn-check-updates");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(backend.check_calls.load(Ordering::SeqCst), 1);
            assert_eq!(backend.download_calls.load(Ordering::SeqCst), 0);
            assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                app.session().state.settings.update,
                UpdateState::Available("9.9.9".to_owned())
            );
            assert!(app.is_focus_mounted("btn-download-update"));
        })
        .expect("window read");

    // Download is a second explicit action and stages the verified bytes
    // without restarting. The off-thread partial reports were forwarded to the
    // UI thread while the session was still Downloading.
    activate(cx, "btn-download-update");
    drain_background(cx, &window);
    // The first look can come before the worker's first report.
    if window
        .read_with(cx, |app, _| app.update_progress_notifications() == 0)
        .expect("window read")
    {
        cx.background_executor
            .advance_clock(StdDuration::from_millis(16));
        drain_background(cx, &window);
    }
    window
        .read_with(cx, |app, _| {
            assert_eq!(backend.download_calls.load(Ordering::SeqCst), 1);
            assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                app.update_progress_notifications(),
                1,
                "the worker's burst reached the UI as one coalesced update"
            );
            assert_eq!(
                app.session().state.settings.update,
                UpdateState::Downloading {
                    version: "9.9.9".to_owned(),
                    progress: UpdateProgress::new(4096, 4096),
                },
                "the newest report is visible before the outcome is delivered"
            );
        })
        .expect("window read");
    cx.background_executor
        .advance_clock(StdDuration::from_millis(16));
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session().state.settings.update,
                UpdateState::Staged("9.9.9".to_owned())
            );
            assert!(app.is_focus_mounted("btn-restart-update"));
        })
        .expect("window read");

    // Only the rendered restart action reaches the backend, and acceptance
    // means a restart was requested rather than the app already being current.
    activate(cx, "btn-restart-update");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(backend.restart_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                app.session().state.settings.update,
                UpdateState::RestartRequested
            );
            assert_ne!(app.session().state.settings.update, UpdateState::UpToDate);
            assert!(app.session().update_restart_requested());
            assert!(!app.is_focus_mounted("btn-restart-update"));
            assert!(!app.is_focus_mounted("btn-check-updates"));
            assert!(!app.is_focus_mounted("btn-retry-update"));
            assert!(!app.session().text_snapshot().iter().any(|line| {
                line == &app.session().copy().update_state(&UpdateState::UpToDate)
            }));
        })
        .expect("window read");
}

#[gpui::test]
async fn scrolling_to_bottom_reveals_the_last_control_on_every_page(cx: &mut TestAppContext) {
    let backup = {
        let session = preview_session(Scenario::Full, Screen::Settings, LanguageSetting::English);
        let backups = &session.state.status.backups;
        let last = backups.last().expect("the full scenario has a backup");
        format!("btn-restore-{}", last.reference.mutation_id)
    };
    let backup: &'static str = Box::leak(backup.into_boxed_str());
    let cases = [
        (Scenario::Full, Screen::Key, "key-storage-note"),
        (Scenario::Full, Screen::Clients, "btn-other-clients"),
        (Scenario::EmptyMachine, Screen::Clients, "btn-other-clients"),
        (Scenario::Full, Screen::Steps, "btn-steps-done"),
        (Scenario::Full, Screen::Settings, backup),
    ];

    for (width, height) in [
        (1080., 700.),
        (1180., 820.),
        (900., 480.),
        (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT),
        // Shorter than the window allows, so every page has to scroll.
        (MIN_WINDOW_WIDTH, 260.),
    ] {
        for (scenario, screen, selector) in cases {
            let session = preview_session(scenario, screen, LanguageSetting::English);
            let window = cx.add_window(|_, _| AllotoApp::new(session));
            resize(cx, &window, width, height);
            draw(&window, cx);
            if screen == Screen::Settings {
                // Backups are folded away.
                tab_to(cx, &window, "btn-more-settings");
                press(cx, &window, "enter");
                draw(&window, cx);
            }
            settle(cx, &window);
            scroll_to_bottom(cx, &window);

            let offset = window
                .read_with(cx, |app, _| app.content_scroll_offset())
                .expect("window update/read");
            assert!(
                offset.y <= gpui::px(0.),
                "{scenario:?}/{screen:?} at {width}x{height} scrolled the wrong way: {offset:?}"
            );
            #[cfg(target_os = "macos")]
            assert_fully_visible(cx, &window, selector);
        }
    }
}

#[gpui::test]
async fn the_sidebar_opens_the_web_console_in_the_app_language(cx: &mut TestAppContext) {
    for (setting, url) in [
        (LanguageSetting::Chinese, "https://alloto.ai/zh/console"),
        (LanguageSetting::English, "https://alloto.ai/console"),
        (LanguageSetting::ZhHant, "https://alloto.ai/zh-hant/console"),
        (LanguageSetting::Ja, "https://alloto.ai/ja/console"),
        (LanguageSetting::Ko, "https://alloto.ai/ko/console"),
        (LanguageSetting::Es, "https://alloto.ai/es/console"),
        (LanguageSetting::PtBr, "https://alloto.ai/pt-br/console"),
        (LanguageSetting::De, "https://alloto.ai/de/console"),
        (LanguageSetting::Fr, "https://alloto.ai/fr/console"),
    ] {
        let session = preview_session(Scenario::Full, Screen::Clients, setting);
        let window = cx.add_window(|_, _| AllotoApp::new(session));
        draw(&window, cx);
        tab_to(cx, &window, "btn-console");
        press(cx, &window, "enter");
        assert_eq!(cx.opened_url().as_deref(), Some(url));
    }
}

#[gpui::test]
async fn narrow_windows_have_no_horizontal_overflow(cx: &mut TestAppContext) {
    for &language in Language::ALL {
        for (screen, selectors) in [
            (
                Screen::Key,
                &["btn-continue-key", "nav-settings", "language-picker"][..],
            ),
            (
                Screen::Clients,
                &[
                    "btn-refresh-clients",
                    "btn-write-claude-code",
                    "btn-write-codex",
                    "btn-inspect-codex",
                    "btn-inspect-claude-code",
                    "client-row-codex",
                    "btn-view-steps-cursor",
                    "btn-other-clients",
                    "btn-console",
                ][..],
            ),
            (
                Screen::Steps,
                &[
                    "btn-back-to-clients",
                    "steps-cursor",
                    "steps-cline",
                    "steps-openhands",
                    "steps-zoo-code",
                    "steps-qoder",
                    "btn-steps-done",
                ][..],
            ),
            (
                Screen::Models,
                &["models-card", "menus-card", "btn-refresh-models"][..],
            ),
            (Screen::Settings, &["language-picker", "btn-downloads"][..]),
        ] {
            let session = preview_session(Scenario::Full, screen, language.setting());
            let window = cx.add_window(|_, _| AllotoApp::new(session));
            resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
            draw(&window, cx);
            open_tools(cx, &window);
            settle(cx, &window);

            #[cfg(target_os = "macos")]
            {
                for selector in selectors {
                    assert_horizontally_inside(cx, &window, selector);
                }
            }
        }
    }
}

#[gpui::test]
async fn shift_tab_reveals_the_newly_focused_control(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::English);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    resize(cx, &window, 900., 300.);
    draw(&window, cx);
    settle(cx, &window);
    scroll_to_bottom(cx, &window);

    let last = window
        .update(cx, |app, window, cx| {
            let last = app
                .focus_handle_for("btn-other-clients")
                .expect("the last control has a focus handle");
            window.focus(&last, cx);
            last
        })
        .expect("window update");
    draw(&window, cx);
    assert_eq!(focused(cx, &window), Some(last));

    // Move the scroll back to the top so the focused control is below the fold,
    // then let Shift+Tab reveal the control it moves to.
    window
        .update(cx, |app, _window, cx| {
            app.scroll_content_to_top();
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);
    draw(&window, cx);

    keystrokes(cx, &window, "shift-tab");
    draw(&window, cx);
    let (visible, offset) = window
        .update(cx, |app, window, cx| {
            (
                app.focused_control_is_visible(window, cx),
                app.content_scroll_offset(),
            )
        })
        .expect("window update/read");
    assert_eq!(
        visible,
        Some(true),
        "Shift+Tab must scroll the newly focused control into view"
    );
    assert!(
        offset.y < gpui::px(0.),
        "revealing a control above the fold must scroll: {offset:?}"
    );
}

/// Every step, every value and all five switch tabs stay inside the window, in
/// both languages and in both appearances.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn manual_steps_and_their_values_fit_the_window(cx: &mut TestAppContext) {
    let tabs = [
        "steps-cursor",
        "steps-cline",
        "steps-openhands",
        "steps-zoo-code",
        "steps-qoder",
    ];
    for appearance in [gpui::WindowAppearance::Light, gpui::WindowAppearance::Dark] {
        for language in [Language::Chinese, Language::English] {
            for client in ["cursor", "cline", "openhands", "zoo-code", "qoder"] {
                for (width, height) in [(1080., 700.), (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)] {
                    let mut session = UiSession::new(
                        Box::new(ServiceCore::new("http://127.0.0.1:9443/v1")),
                        language,
                    );
                    session.set_test_key_input("sk-harness-key");
                    session.submit_key().expect("the service core validates");
                    session.open_steps(ui::ClientId::from_static(client));
                    let window =
                        cx.add_window(|_, _| AllotoApp::new(session).with_appearance(appearance));
                    resize(cx, &window, width, height);
                    draw(&window, cx);
                    settle(cx, &window);
                    let page = content_scroll_viewport(cx, &window);
                    let title_selector = if width == MIN_WINDOW_WIDTH {
                        "steps-title-generic"
                    } else {
                        "steps-title-specific"
                    };
                    assert!(
                        has_debug_bounds(cx, &window, title_selector),
                        "{client}/{language:?} at {width}x{height} should show {title_selector}"
                    );
                    assert_horizontally_inside(cx, &window, title_selector);
                    let title_bounds = painted(cx, &window, title_selector);
                    let first_tab = painted(cx, &window, tabs[0]);
                    assert!(
                        title_bounds.right() <= first_tab.left() + gpui::px(1.),
                        "{client}/{language:?} title overlaps the tabs at {width}x{height}: {title_bounds:?}, first tab {first_tab:?}"
                    );
                    let mut previous_right = None;
                    for tab in tabs {
                        let bounds = painted(cx, &window, tab);
                        assert!(
                            bounds.left() >= page.left() - gpui::px(1.)
                                && bounds.right() <= page.right() + gpui::px(1.),
                            "{client}/{language:?} tab {tab} leaves the content width at {width}x{height}: {bounds:?}, page {page:?}"
                        );
                        if let Some(right) = previous_right {
                            assert!(
                                bounds.left() >= right - gpui::px(1.),
                                "{client}/{language:?} tab {tab} overlaps the previous tab at {width}x{height}: {bounds:?}, previous right {right:?}"
                            );
                        }
                        previous_right = Some(bounds.right());
                    }
                    for selector in [
                        "steps-step-1",
                        "steps-step-2",
                        "steps-step-3",
                        "btn-copy-base-url",
                        "btn-copy-model",
                    ] {
                        assert_horizontally_inside(cx, &window, selector);
                    }
                    scroll_to_bottom(cx, &window);
                    assert_fully_visible(cx, &window, "btn-steps-done");
                }
            }
        }
    }
}

/// The five switch tabs change the manual page in place at the smallest window.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn manual_step_tabs_switch_between_five_clients_at_the_minimum_width(
    cx: &mut TestAppContext,
) {
    for (tab, client) in [
        ("steps-cursor", "cursor"),
        ("steps-cline", "cline"),
        ("steps-openhands", "openhands"),
        ("steps-zoo-code", "zoo-code"),
        ("steps-qoder", "qoder"),
    ] {
        let session = preview_session(Scenario::Full, Screen::Steps, LanguageSetting::Chinese);
        let window = cx.add_window(|_, _| AllotoApp::new(session));
        resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
        draw(&window, cx);
        settle(cx, &window);
        click(cx, &window, tab);
        draw(&window, cx);
        settle(cx, &window);
        window
            .read_with(cx, |app, _| {
                assert_eq!(app.session().state.screen, Screen::Steps);
                assert_eq!(app.session().steps_client().as_str(), client);
            })
            .expect("window read");
        assert!(has_debug_bounds(cx, &window, "steps-title-generic"));
        let tab_bounds = painted(cx, &window, tab);
        let thumb_bounds = painted(cx, &window, "steps-thumb");
        assert!(
            (thumb_bounds.left() - tab_bounds.left()).abs() <= gpui::px(1.)
                && ((thumb_bounds.right() - thumb_bounds.left())
                    - (tab_bounds.right() - tab_bounds.left()))
                .abs()
                    <= gpui::px(1.),
            "{tab} thumb should match the selected tab: thumb {thumb_bounds:?}, tab {tab_bounds:?}"
        );
        for step in ["steps-step-1", "steps-step-2", "steps-step-3"] {
            assert_horizontally_inside(cx, &window, step);
        }
    }
}

/// Where the key is kept is always readable, before and after connecting, on
/// both systems, for every remember choice, at the smallest window. This
/// measures layout with the test platform's text system; it is not a
/// native-font proof.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn the_key_storage_note_fits_the_window_in_every_case(cx: &mut TestAppContext) {
    #[derive(Clone, Copy, Debug)]
    enum Remember {
        On,
        Off,
        Unreadable,
    }
    for language in [Language::English, Language::Chinese] {
        for platform in [CopyPlatform::MacOs, CopyPlatform::Windows] {
            for remember in [Remember::On, Remember::Off, Remember::Unreadable] {
                for connected in [false, true] {
                    let case = format!("{language:?}/{platform:?}/{remember:?}/{connected}");
                    let preferences = Arc::new(SyntheticPreferences::default());
                    match remember {
                        Remember::On => {}
                        Remember::Off => {
                            preferences.save_remember_key(false).expect("record off");
                        }
                        Remember::Unreadable => preferences.fail_every_load(),
                    }
                    let mut session = UiSession::new(
                        Box::new(KeyEntryCore {
                            inner: ui::ordinary::OrdinaryCore::with_detection(Detection {
                                rows: Vec::new(),
                                issues: Vec::new(),
                                chatgpt_app: None,
                            }),
                        }),
                        language,
                    )
                    .with_platform(platform)
                    .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
                    .with_preferences(preferences);
                    if connected {
                        session.paste_key_text("sk-note").expect("one line");
                        let job = session.begin_key_test().expect("the check starts");
                        assert!(session.apply_key_test(job.execute()));
                    }
                    let expected = if connected {
                        session.connected_key_storage_line()
                    } else {
                        session.key_storage_line()
                    };

                    let window = cx.add_window(|_, _| AllotoApp::new(session));
                    resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
                    draw(&window, cx);
                    settle(cx, &window);
                    if !connected {
                        scroll_to_bottom(cx, &window);
                    }
                    window
                        .read_with(cx, |app, _| {
                            assert!(snapshot_contains(app.session(), expected), "{case}");
                        })
                        .expect("window read");
                    let note = painted(cx, &window, "key-storage-note");
                    let page = content_scroll_viewport(cx, &window);
                    assert!(
                        note.left() >= page.left() && note.right() <= page.right(),
                        "{case}: {note:?} is wider than {page:?}"
                    );
                    assert!(
                        note.top() >= page.top() && note.bottom() <= page.bottom(),
                        "{case}: {note:?} is cut off by {page:?}"
                    );
                    assert!(note.size.height >= gpui::px(18.), "{case}: {note:?}");
                }
            }
        }
    }
}

/// A retry that fails at request level keeps every row and paints its error
/// once, not once per row.
#[gpui::test]
async fn retry_request_failure_draws_one_error_and_keeps_rows(cx: &mut TestAppContext) {
    let mut session = preview_session(
        Scenario::ActionRequestFailed,
        Screen::Clients,
        LanguageSetting::Chinese,
    );
    for client in ["claude-code", "claude-desktop", "codex"] {
        session
            .write_target(&Target::native(ui::ClientId::from_static(client)))
            .expect("the first write works");
    }
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    let (before_len, before_stats, error) = window
        .read_with(cx, |app, _| {
            let report = app.session().state.results.as_ref().expect("results");
            (
                report.outcomes.len(),
                report.stats(),
                app.session()
                    .copy()
                    .error(&ui::Issue::new(ui::ErrorCode::PermissionDenied))
                    .combined(),
            )
        })
        .expect("window update/read");
    assert_eq!(before_len, 3);

    window
        .update(cx, |app, _window, cx| {
            app.session_mut()
                .write_target(&ui::Target::native(ui::ClientId::from_static("codex")));
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            let report = app.session().state.results.as_ref().expect("results");
            assert_eq!(report.outcomes.len(), before_len);
            assert_eq!(report.stats(), before_stats);
            let snapshot = app.session().text_snapshot();
            assert_eq!(
                snapshot.iter().filter(|line| **line == error).count(),
                1,
                "the request error must appear once: {snapshot:?}"
            );
        })
        .expect("window update/read");

    #[cfg(target_os = "macos")]
    {
        assert!(has_debug_bounds(cx, &window, "write-issue"));
    }
}

// ---------------------------------------------------------------------------
// Ordinary Key validation over the literal loopback endpoint, with the GPUI
// test clipboard. The ordinary core only gets a loopback address through the
// test-only constructor; a test build without it fails closed.
// ---------------------------------------------------------------------------

const HARNESS_LOOPBACK_KEY: &str = "sk-harness-loopback";

fn harness_response(status: &str, body: &str) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body.as_bytes());
    response
}

fn loopback_key_session(port: u16, api: Arc<SyntheticCredentials>) -> UiSession {
    let core = ui::ordinary::OrdinaryCore::with_test_endpoint(
        Detection {
            rows: Vec::new(),
            issues: Vec::new(),
            chatgpt_app: None,
        },
        port,
    )
    .expect("literal loopback endpoint");
    UiSession::new(Box::new(core), Language::Chinese).with_key_entry(api)
}

/// The next request that is not for the list of a single client. Those are
/// optional, and this service has none.
fn accept_models_request(listener: &TcpListener) -> std::io::Result<(TcpStream, String)> {
    loop {
        let (mut stream, _) = listener.accept()?;
        stream.set_nonblocking(false).ok();
        stream
            .set_read_timeout(Some(StdDuration::from_secs(2)))
            .ok();
        let mut buf = [0u8; 8192];
        let size = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..size]).into_owned();
        if !request.starts_with("GET /v1/models?") {
            return Ok((stream, request));
        }
        stream
            .write_all(&harness_response("404 Not Found", "{}"))
            .ok();
    }
}

fn harness_loopback(replies: Vec<Vec<u8>>) -> (u16, Arc<AtomicUsize>, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("loopback address").port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, request) =
                accept_models_request(&listener).expect("accept model request");
            seen.fetch_add(1, Ordering::SeqCst);
            requests.push(request);
            stream.write_all(&reply).ok();
            stream.flush().ok();
        }
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let deadline = Instant::now() + StdDuration::from_millis(200);
        while Instant::now() < deadline {
            match accept_models_request(&listener) {
                Ok(_) => panic!("a second model request was sent"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(StdDuration::from_millis(5));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        }
        requests
    });
    (port, count, handle)
}

fn drain_background(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
    for _ in 0..4 {
        draw(window, cx);
        cx.background_executor.run_until_parked();
    }
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn cherry_studio_uses_setup_without_a_link_or_clipboard(cx: &mut TestAppContext) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(
        port,
        harness_detection(&["claude-code", "cherry-studio"]),
        configured.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = UiSession::new(Box::new(core), Language::Chinese).with_key_entry(api);
    session
        .paste_key_text(HARNESS_LOOPBACK_KEY)
        .expect("single-line test key");
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    click(cx, &window, "btn-continue-key");
    drain_background(cx, &window);
    resize(cx, &window, 1180., 820.);
    draw(&window, cx);
    open_tools(cx, &window);
    settle(cx, &window);

    let cherry_studio = ui::ClientId::from_static("cherry-studio");
    let claude_target = Target::native(ui::ClientId::from_static("claude-code"));
    window
        .read_with(cx, |app, _| {
            assert!(app.is_focus_mounted("btn-write-claude-code"));
            assert!(app.is_focus_mounted("btn-write-cherry-studio"));
            assert!(snapshot_contains(app.session(), "Claude Code — 启用"));
            assert!(snapshot_contains(app.session(), "Cherry Studio — 启用"));
            assert!(!snapshot_contains(app.session(), "暂不支持"));
        })
        .expect("window read");
    assert_eq!(cx.opened_url(), None, "drawing the row opens nothing");

    // The native setup must not hand credentials to other apps.
    let sentinel = "clipboard sentinel before copying the key";
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(sentinel.to_owned()));
    let clipboard = |cx: &mut TestAppContext| {
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .expect("clipboard text")
    };
    click(cx, &window, "btn-write-cherry-studio");
    finish_write(cx, &window);
    assert_eq!(cx.opened_url(), None);
    assert_eq!(clipboard(cx), sentinel);
    window
        .read_with(cx, |app, _| {
            assert!(!app.is_focus_mounted("btn-copy-key-cherry-studio"));
            assert!(app.is_focus_mounted("btn-undo-cherry-studio"));
        })
        .expect("window read");
    assert_eq!(*configured.borrow(), vec![Target::native(cherry_studio)]);

    // The same mixed list reaches a successful Claude Code write boundary.
    draw(&window, cx);
    settle(cx, &window);
    click(cx, &window, "btn-write-claude-code");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            let report = app.session().state.results.as_ref().expect("results");
            assert_eq!(
                report
                    .outcome_for(&Target::native(cherry_studio))
                    .map(|row| row.status),
                Some(OutcomeStatus::Configured),
                "another client's write leaves the row as it was"
            );
            assert_eq!(
                report.outcome_for(&claude_target).map(|row| row.status),
                Some(OutcomeStatus::Configured)
            );
        })
        .expect("window read");
    assert_eq!(
        *configured.borrow(),
        vec![Target::native(cherry_studio), claude_target]
    );
    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
}

/// A synthetic WSL-aware core for the GUI end-to-end row route proof. It never
/// touches a file, credential, distribution, or socket for setup: model
/// validation uses the existing literal loopback ordinary core, and configure
/// and undo only record the exact scoped targets they were sent.
#[cfg(target_os = "macos")]
struct SyntheticWslCore {
    inner: ui::ordinary::OrdinaryCore,
    status: Report,
    supported: Vec<Target>,
    events: Rc<RefCell<Vec<String>>>,
}

#[cfg(target_os = "macos")]
fn synthetic_target_name(target: &Target) -> String {
    match &target.scope {
        Scope::Native => format!("{}@native", target.client.as_str()),
        Scope::Wsl { distro } => format!("{}@wsl:{distro}", target.client.as_str()),
    }
}

#[cfg(target_os = "macos")]
impl SyntheticWslCore {
    fn new(
        port: u16,
        status: Report,
        supported: Vec<Target>,
        events: Rc<RefCell<Vec<String>>>,
    ) -> Self {
        Self {
            inner: ui::ordinary::OrdinaryCore::with_test_endpoint(
                Detection {
                    rows: Vec::new(),
                    issues: Vec::new(),
                    chatgpt_app: None,
                },
                port,
            )
            .expect("literal loopback endpoint"),
            status,
            supported,
            events,
        }
    }

    fn base(&self) -> Report {
        let mut report = self.status.clone();
        report.key_present = true;
        report
    }
}

#[cfg(target_os = "macos")]
impl CoreApi for SyntheticWslCore {
    fn status(&self) -> Report {
        self.events.borrow_mut().push("status".to_owned());
        self.base()
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.events.borrow_mut().push("fetch".to_owned());
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, _key: &ApiKey, _catalog: &Catalog, _targets: &[Target]) -> Report {
        panic!("the validated fixture must not use the presentation configure path");
    }

    fn configure_validated(
        &mut self,
        key: &ApiKey,
        catalog: &alloto_core::models::Catalog,
        targets: &[Target],
    ) -> Option<Report> {
        let parsed = alloto_core::models::ApiKey::parse(key.expose()).ok()?;
        if !catalog.belongs_to(&parsed) {
            return Some(Report {
                issue: Some(Issue::new(ErrorCode::InvalidKey)),
                ..Report::default()
            });
        }
        self.events.borrow_mut().push(format!(
            "configure:{}",
            targets
                .iter()
                .map(synthetic_target_name)
                .collect::<Vec<_>>()
                .join(",")
        ));
        let mut report = self.base();
        report.outcomes = targets
            .iter()
            .map(|target| TargetOutcome {
                target: target.clone(),
                status: OutcomeStatus::Configured,
                issue: None,
                backup: None,
                note: None,
                can_undo: true,
            })
            .collect();
        Some(report)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        let names = if selection.all_recorded_changes {
            "all".to_owned()
        } else {
            selection
                .targets
                .iter()
                .map(synthetic_target_name)
                .collect::<Vec<_>>()
                .join(",")
        };
        self.events.borrow_mut().push(format!("undo:{names}"));
        // Model the core dropping the applied record after a successful undo so
        // the refreshed status no longer carries that exact backup.
        if selection.all_recorded_changes {
            self.status.backups.clear();
        } else {
            for target in &selection.targets {
                self.status
                    .backups
                    .retain(|backup| &backup.reference.target != target);
            }
        }
        let mut report = self.base();
        if !selection.all_recorded_changes {
            report.outcomes = selection
                .targets
                .iter()
                .map(|target| TargetOutcome {
                    target: target.clone(),
                    status: OutcomeStatus::Undone,
                    issue: None,
                    backup: None,
                    note: None,
                    can_undo: false,
                })
                .collect();
        }
        report
    }

    fn setup_supported(&self, target: &Target) -> bool {
        self.supported.contains(target)
    }

    fn sync_earlier_chats(
        &mut self,
        _follow: Option<bool>,
        _catalog: Option<&alloto_core::models::Catalog>,
    ) -> Result<ui::contract::ChatSync, Issue> {
        self.events
            .borrow_mut()
            .push("sync-earlier-chats".to_owned());
        Ok(Default::default())
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            demo_token: false,
            configure: true,
            undo: true,
            sync_models: false,
            automatic_sync_models: false,
            check_updates: false,
        }
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        self.inner.key_validator()
    }
}

/// The synthetic status snapshot for the GUI row reroute proof: a current row
/// read from a running distribution (`Ubuntu-22.04`), a stopped last-known row
/// (`Debian`), and the host's native row. The host config path is present on
/// the status so the test can prove it is never shown or used for the WSL rows.
#[cfg(target_os = "macos")]
fn synthetic_wsl_status() -> Report {
    Report {
        key_present: false,
        network: NetworkState::Online,
        clients: vec![ClientStatus {
            client: ui::ClientId::from_static("claude-code"),
            installed: true,
            method: ConfigureMethod::Automatic,
            scopes: vec![
                Scope::Native,
                Scope::wsl("Ubuntu-22.04"),
                Scope::wsl("Debian"),
            ],
            configured: false,
            config_path: Some("~/.claude/settings.json".to_owned()),
            menu_broken: false,
            command_line_only: false,
            // Ubuntu-22.04 is a fresh running-probe row; Debian is last-known
            // and the safe list confirmed it stopped.
            last_known_scopes: vec![Scope::wsl("Debian")],
            wsl_not_running_scopes: vec![Scope::wsl("Debian")],
        }],
        outcomes: Vec::new(),
        backups: Vec::new(),
        issue: None,
        install_detection: InstallDetection::Supported,
    }
}

/// Cold reopen: a fresh app status carries only the offline exact-target backup
/// records. The native config path/backup must not mark a WSL row, while the
/// exact WSL record makes that named row Undo-able; Undo routes only it and
/// never syncs unrelated native Codex chats.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn reopened_wsl_row_undo_uses_its_exact_backup_and_no_native_sync(cx: &mut TestAppContext) {
    let events = Rc::new(RefCell::new(Vec::new()));
    let native = Target::native(ui::ClientId::from_static("claude-code"));
    let running = Target::wsl(ui::ClientId::from_static("claude-code"), "Ubuntu-22.04");
    let stopped = Target::wsl(ui::ClientId::from_static("claude-code"), "Debian");
    let mut status = synthetic_wsl_status();
    let claude = status
        .clients
        .iter_mut()
        .find(|status| status.client.as_str() == "claude-code")
        .expect("claude status");
    claude.configured = true;
    claude.config_path = Some("~/.claude/settings.json".to_owned());
    status.backups = vec![
        ui::contract::Backup {
            reference: ui::contract::BackupRef {
                mutation_id: "native-generation".to_owned(),
                target: native.clone(),
            },
            path: "~/.alloto/backups/claude-code/native/baseline".to_owned(),
            created_at: "2026-12-26 10:00".to_owned(),
        },
        ui::contract::Backup {
            reference: ui::contract::BackupRef {
                mutation_id: "wsl-generation".to_owned(),
                target: stopped.clone(),
            },
            path: "~/.alloto/backups/claude-code/wsl-Debian/baseline".to_owned(),
            created_at: "2026-12-26 10:01".to_owned(),
        },
    ];
    let core = SyntheticWslCore::new(
        1,
        status,
        vec![native.clone(), running.clone(), stopped.clone()],
        events.clone(),
    );
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_screen(Screen::Clients);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    resize(cx, &window, 1180., 820.);
    draw(&window, cx);
    settle(cx, &window);

    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(session.row_state(&stopped), ui::model::RowState::Written);
            assert!(session.can_undo(&stopped));
            assert!(app.is_focus_mounted("btn-undo-claude-code-Debian"));
            assert_eq!(
                session.row_state(&running),
                ui::model::RowState::NotWritten,
                "another distribution's backup never marks this row"
            );
            assert!(!session.can_undo(&running));
            assert_eq!(session.row_state(&native), ui::model::RowState::Written);
            let snapshot = session.text_snapshot();
            assert!(
                snapshot
                    .iter()
                    .any(|value| value == "Claude Code · WSL · Debian — 已配置 Alloto")
            );
            assert!(
                snapshot
                    .iter()
                    .any(|value| value == "Claude Code · WSL · Ubuntu-22.04 — 启用")
            );
        })
        .expect("window read");

    // Ignore the window-open startup events (the existing intentional native
    // Codex chat check) and assert only what the reopened WSL row Undo causes.
    events.borrow_mut().clear();
    click(cx, &window, "btn-undo-claude-code-Debian");
    draw(&window, cx);
    settle(cx, &window);
    assert!(has_debug_bounds(cx, &window, "dialog-review"));
    assert!(
        !events
            .borrow()
            .iter()
            .any(|event| event.starts_with("undo"))
    );
    click(cx, &window, "dialog-confirm");
    draw(&window, cx);
    settle(cx, &window);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            let report = session.state.results.as_ref().expect("results");
            assert_eq!(
                report.outcome_for(&stopped).map(|outcome| outcome.status),
                Some(OutcomeStatus::Undone)
            );
            assert!(report.outcome_for(&native).is_none());
            assert!(report.outcome_for(&running).is_none());
            assert_eq!(session.row_state(&stopped), ui::model::RowState::NotWritten);
            assert_eq!(session.row_state(&native), ui::model::RowState::Written);
        })
        .expect("window read");
    {
        let events = events.borrow();
        let routed: Vec<String> = events
            .iter()
            .filter(|event| event.starts_with("undo:"))
            .cloned()
            .collect();
        assert_eq!(
            routed,
            vec!["undo:claude-code@wsl:Debian".to_owned()],
            "the reopened row Undo sends only its exact client + distribution"
        );
        assert!(
            !events.iter().any(|event| event == "sync-earlier-chats"),
            "a WSL-only Undo never syncs unrelated native Codex chats: {:?}",
            *events
        );
        assert!(
            !events.iter().any(|event| event.contains("native")),
            "no native target is routed from a WSL row: {:?}",
            *events
        );
    }
}

/// GUI end to end: the running/current and stopped/last-known WSL rows keep the
/// min-window layout, show only their own scoped Replace/Undo, route exactly
/// that client + distribution (never native, never the other scope), and reuse
/// the refreshed status without losing the row.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn synthetic_wsl_rows_keep_min_layout_and_reroute_only_the_named_scope(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#,
    )]);
    let events = Rc::new(RefCell::new(Vec::new()));
    let native = Target::native(ui::ClientId::from_static("claude-code"));
    let running = Target::wsl(ui::ClientId::from_static("claude-code"), "Ubuntu-22.04");
    let stopped = Target::wsl(ui::ClientId::from_static("claude-code"), "Debian");
    // The fixture validates the key against the literal loopback endpoint on
    // the port this server bound, so exactly one request reaches it.
    let core = SyntheticWslCore::new(
        port,
        synthetic_wsl_status(),
        vec![native.clone(), running.clone(), stopped.clone()],
        events.clone(),
    );
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let mut session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api.clone())
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    session
        .paste_key_text(HARNESS_LOOPBACK_KEY)
        .expect("private draft");
    // Use the explicit Test job (not Continue) so no automatic-save handoff
    // is left pending; this test proves the setup route, while the Key screen
    // flow has its own harness test.
    let job = session.begin_key_test().expect("Test starts");
    session.set_screen(Screen::Clients);
    assert!(session.apply_key_test(job.execute()));
    assert_eq!(session.state.screen, Screen::Clients);
    assert_eq!(session.state.key_state, KeyState::Valid);

    let window = cx.add_window(|_, _| AllotoApp::new(session));
    resize(cx, &window, 1180., 820.);
    draw(&window, cx);
    settle(cx, &window);

    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(session.row_state(&native), ui::model::RowState::NotWritten);
            assert_eq!(session.row_state(&running), ui::model::RowState::NotWritten);
            assert_eq!(session.row_state(&stopped), ui::model::RowState::NotWritten);
            assert!(!session.is_last_known_scope(&running));
            assert!(!session.is_wsl_not_running_scope(&running));
            assert!(session.is_last_known_scope(&stopped));
            assert!(session.is_wsl_not_running_scope(&stopped));
            let snapshot = session.text_snapshot();
            for line in [
                "Claude Code · WSL · Ubuntu-22.04 — 启用",
                "Claude Code · WSL · Debian — 启用",
            ] {
                assert!(
                    snapshot.iter().any(|value| value == line),
                    "missing WSL row {line}: {snapshot:?}"
                );
            }
            let stopped_hint = session.copy().wsl_not_running_hint(true);
            assert_eq!(
                snapshot.iter().filter(|value| *value == stopped_hint).count(),
                1,
                "only the stopped row explains it is last-known and Replace may start it: {snapshot:?}"
            );
            let last_known_hint = session.copy().wsl_last_known_hint();
            assert!(
                !snapshot.iter().any(|value| value == last_known_hint),
                "the current row is not shown as stale and the stopped row uses its own hint: {snapshot:?}"
            );
            let status = session
                .status_for(ui::ClientId::from_static("claude-code"))
                .expect("claude status");
            assert_eq!(
                session.row_detail(status, &running),
                None,
                "the running row shows no host config path and no stale hint"
            );
            assert!(
                !snapshot
                    .iter()
                    .any(|value| value.contains("Ubuntu-22.04") && value.contains("settings.json")),
                "the host config path never appears on a WSL row: {snapshot:?}"
            );
        })
        .expect("window read");

    // The same rows fit the minimum window without horizontal overflow.
    resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
    draw(&window, cx);
    settle(cx, &window);
    assert_horizontally_inside(cx, &window, "btn-write-claude-code-Ubuntu-22-04");
    assert_horizontally_inside(cx, &window, "btn-write-claude-code-Debian");
    resize(cx, &window, 1180., 820.);
    draw(&window, cx);
    settle(cx, &window);

    // Replace on the stopped row routes only that client + distribution. The
    // refreshed status keeps both WSL rows and the native row is untouched.
    // Ignore the window-open startup events (the existing intentional native
    // Codex chat check) so this asserts only what the WSL actions cause.
    events.borrow_mut().clear();
    let status_before = events
        .borrow()
        .iter()
        .filter(|event| event.as_str() == "status")
        .count();
    click(cx, &window, "btn-write-claude-code-Debian");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            let report = session.state.results.as_ref().expect("results");
            assert_eq!(
                report.outcome_for(&stopped).map(|outcome| outcome.status),
                Some(OutcomeStatus::Configured)
            );
            assert!(report.outcome_for(&native).is_none());
            assert!(report.outcome_for(&running).is_none());
            assert_eq!(session.row_state(&stopped), ui::model::RowState::Written);
            assert_eq!(session.row_state(&native), ui::model::RowState::NotWritten);
            assert_eq!(session.row_state(&running), ui::model::RowState::NotWritten);
            assert!(session.can_undo(&stopped));
            let snapshot = session.text_snapshot();
            assert!(
                snapshot
                    .iter()
                    .any(|value| value == "Claude Code · WSL · Ubuntu-22.04 — 启用")
            );
            assert!(
                snapshot
                    .iter()
                    .any(|value| value.starts_with("Claude Code · WSL · Debian — "))
            );
        })
        .expect("window read");
    {
        let events = events.borrow();
        let writes: Vec<String> = events
            .iter()
            .filter(|event| event.starts_with("configure:"))
            .cloned()
            .collect();
        assert_eq!(
            writes,
            vec!["configure:claude-code@wsl:Debian".to_owned()],
            "only the named stopped WSL target was routed"
        );
        let status_after = events
            .iter()
            .filter(|event| event.as_str() == "status")
            .count();
        assert!(
            status_after > status_before,
            "the write refreshes status to reuse the same rows"
        );
    }

    // Undo sends only the same named WSL target; the native and running rows
    // are still untouched and the refreshed status keeps both WSL rows.
    click(cx, &window, "btn-undo-claude-code-Debian");
    draw(&window, cx);
    settle(cx, &window);
    assert!(has_debug_bounds(cx, &window, "dialog-review"));
    assert!(
        !events
            .borrow()
            .iter()
            .any(|event| event.starts_with("undo"))
    );
    click(cx, &window, "dialog-confirm");
    draw(&window, cx);
    settle(cx, &window);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            let report = session.state.results.as_ref().expect("results");
            assert_eq!(
                report.outcome_for(&stopped).map(|outcome| outcome.status),
                Some(OutcomeStatus::Undone)
            );
            assert!(report.outcome_for(&native).is_none());
            assert!(report.outcome_for(&running).is_none());
            assert_eq!(session.row_state(&stopped), ui::model::RowState::NotWritten);
            assert_eq!(session.row_state(&native), ui::model::RowState::NotWritten);
            assert_eq!(session.row_state(&running), ui::model::RowState::NotWritten);
            let snapshot = session.text_snapshot();
            assert!(
                snapshot
                    .iter()
                    .any(|value| value == "Claude Code · WSL · Ubuntu-22.04 — 启用")
            );
            assert!(
                snapshot
                    .iter()
                    .any(|value| value == "Claude Code · WSL · Debian — 启用")
            );
        })
        .expect("window read");
    {
        let events = events.borrow();
        let undos: Vec<String> = events
            .iter()
            .filter(|event| event.starts_with("undo:"))
            .cloned()
            .collect();
        assert_eq!(
            undos,
            vec!["undo:claude-code@wsl:Debian".to_owned()],
            "only the named stopped WSL target was undone"
        );
        assert!(
            events
                .iter()
                .filter(|event| event.starts_with("configure:") || event.starts_with("undo:"))
                .all(|event| !event.contains("native") && !event.contains("Ubuntu-22.04")),
            "no native or other WSL row was routed: {:?}",
            *events
        );
    }

    // Replace on the running/current row routes only that scope too.
    click(cx, &window, "btn-write-claude-code-Ubuntu-22-04");
    finish_write(cx, &window);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            let report = session.state.results.as_ref().expect("results");
            assert_eq!(
                report.outcome_for(&running).map(|outcome| outcome.status),
                Some(OutcomeStatus::Configured)
            );
            assert!(report.outcome_for(&native).is_none());
            assert_eq!(
                report.outcome_for(&stopped).map(|outcome| outcome.status),
                Some(OutcomeStatus::Undone),
                "the earlier stopped-row outcome is kept, not rewritten as a new write"
            );
            assert_eq!(session.row_state(&running), ui::model::RowState::Written);
            assert_eq!(session.row_state(&native), ui::model::RowState::NotWritten);
            assert_eq!(session.row_state(&stopped), ui::model::RowState::NotWritten);
        })
        .expect("window read");
    assert_eq!(
        events
            .borrow()
            .iter()
            .filter(|event| event.starts_with("configure:"))
            .cloned()
            .collect::<Vec<_>>(),
        vec![
            "configure:claude-code@wsl:Debian".to_owned(),
            "configure:claude-code@wsl:Ubuntu-22.04".to_owned(),
        ]
    );
    assert!(
        !events
            .borrow()
            .iter()
            .any(|event| event == "sync-earlier-chats"),
        "WSL-only Replace/Undo must not sync unrelated native Codex chats: {:?}",
        *events.borrow()
    );

    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {}", HARNESS_LOOPBACK_KEY))
    );
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn wsl_and_manual_rows_have_no_button_and_manual_ones_open_their_steps(
    cx: &mut TestAppContext,
) {
    let mut rows: Vec<alloto_core::install::ClientInstall> = alloto_core::CLIENTS
        .iter()
        .map(|client| alloto_core::install::ClientInstall {
            client_id: client.id.to_owned(),
            scope: alloto_core::install::SCOPE_NATIVE.to_owned(),
            installed: matches!(
                client.id,
                "claude-code" | "cursor" | "cline" | "openhands" | "zoo-code" | "qoder"
            ),
        })
        .collect();
    rows.extend([
        alloto_core::install::ClientInstall {
            client_id: "claude-code".to_owned(),
            scope: alloto_core::install::wsl_scope("Ubuntu-22.04"),
            installed: true,
        },
        alloto_core::install::ClientInstall {
            client_id: "opencode".to_owned(),
            scope: alloto_core::install::wsl_scope("Debian"),
            installed: true,
        },
        alloto_core::install::ClientInstall {
            client_id: "cursor".to_owned(),
            scope: alloto_core::install::wsl_scope("Debian"),
            installed: true,
        },
    ]);
    let detection = Detection {
        rows,
        issues: Vec::new(),
        chatgpt_app: None,
    };
    let configured = Rc::new(RefCell::new(Vec::new()));
    let core = MixedSetupCore::new(47831, detection, configured);
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_screen(Screen::Clients);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    resize(cx, &window, 1180., 820.);
    draw(&window, cx);
    settle(cx, &window);

    window
        .read_with(cx, |app, _| {
            let snapshot = app.session().text_snapshot();
            for line in [
                "Claude Code — 启用",
                "Claude Code · WSL · Ubuntu-22.04 — 暂不支持",
                "Cursor — 需要手动填写",
                "Cline — 需要手动填写",
                "OpenHands — 需要手动填写",
                "Zoo Code — 需要手动填写",
                "Qoder — 需要手动填写",
            ] {
                assert!(
                    snapshot.iter().any(|value| value == line),
                    "missing label {line}: {snapshot:?}"
                );
            }
            assert!(
                !snapshot.iter().any(|value| value.contains("wsl.localhost")),
                "no unsupported WSL row may promise a write: {snapshot:?}"
            );
            for id in [
                "btn-write-claude-code-Ubuntu-22-04",
                "btn-write-cursor",
                "btn-write-cline",
                "btn-write-opencode",
            ] {
                assert!(
                    app.focus_handle_for(id).is_none(),
                    "{id} must not be a focus target"
                );
            }
        })
        .expect("window read");

    // The unsupported place is listed and a click on it changes nothing.
    click(cx, &window, "client-row-claude-code-Ubuntu-22-04");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(app.session().state.results.is_none());
        })
        .expect("window read");

    for (button, client) in [
        ("btn-view-steps-cursor", "cursor"),
        ("btn-view-steps-cline", "cline"),
        ("btn-view-steps-openhands", "openhands"),
        ("btn-view-steps-zoo-code", "zoo-code"),
        ("btn-view-steps-qoder", "qoder"),
    ] {
        click(cx, &window, button);
        draw(&window, cx);
        settle(cx, &window);
        window
            .read_with(cx, |app, _| {
                assert_eq!(app.session().state.screen, Screen::Steps);
                assert_eq!(app.session().steps_client().as_str(), client);
            })
            .expect("window read");
        click(cx, &window, "btn-steps-done");
        draw(&window, cx);
        settle(cx, &window);
        window
            .read_with(cx, |app, _| {
                assert_eq!(app.session().state.screen, Screen::Clients);
                assert!(app.session().state.results.is_none());
            })
            .expect("window read");
    }
}

#[gpui::test]
async fn manual_values_copy_for_the_verified_key_and_go_with_a_replacement(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![
        harness_response("200 OK", r#"{"data":[{"id":"alpha","name":"Alpha"}]}"#),
        harness_response("401 Unauthorized", ""),
    ]);
    let api = Arc::new(SyntheticCredentials::persistent(None));
    let core = ui::ordinary::OrdinaryCore::with_test_endpoint(
        Detection {
            rows: Vec::new(),
            issues: Vec::new(),
            chatgpt_app: None,
        },
        port,
    )
    .expect("literal loopback endpoint");
    let mut session = UiSession::new(Box::new(core), Language::Chinese).with_key_entry(api.clone());
    session
        .paste_key_text(HARNESS_LOOPBACK_KEY)
        .expect("single-line test key");
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    tab_to(cx, &window, "btn-continue-key");
    press(cx, &window, "enter");
    drain_background(cx, &window);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.key_state, KeyState::Valid);
            assert!(app.session().has_key());
            assert!(app.session().key_for_copy().is_none());
            assert_eq!(app.session().model_count(), 1);
        })
        .expect("window read");

    // The real button handler writes through the platform seam, which the GPUI
    // test app backs with an in-memory clipboard.
    window
        .update(cx, |app, _window, cx| {
            app.session_mut().set_screen(Screen::Steps);
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(
                app.focus_handle_for("btn-copy-key").is_none(),
                "Steps must not mount a key copy control"
            );
        })
        .expect("window read");
    let activate = |cx: &mut TestAppContext, id: &str| {
        draw(&window, cx);
        window
            .update(cx, |app, window, cx| {
                let handle = app
                    .focus_handle_for(id)
                    .expect("control has a focus handle");
                window.focus(&handle, cx);
            })
            .expect("test window is open");
        press(cx, &window, "enter");
    };
    activate(cx, "btn-copy-base-url");
    let expected_base = format!("http://127.0.0.1:{port}/v1");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(expected_base.as_str())
    );

    // The key row is not copyable, and a rejected replacement revokes the
    // address and model again.
    let sentinel = "clipboard sentinel before replacement";
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(sentinel.to_owned()));
    window
        .read_with(cx, |app, _| {
            assert_eq!(
                app.session()
                    .copy_manual_value(ManualField::Key, |_| panic!("key must not copy")),
                Err(ManualCopyUnavailable::KeyNotCopyable)
            );
        })
        .expect("window read");

    window
        .update(cx, |app, _window, cx| {
            app.session_mut().change_key();
            app.session_mut()
                .paste_key_text("sk-replacement")
                .expect("replacement draft");
            cx.notify();
        })
        .expect("window update");
    draw(&window, cx);
    tab_to(cx, &window, "btn-continue-key");
    press(cx, &window, "enter");
    drain_background(cx, &window);

    window
        .read_with(cx, |app, _| {
            assert!(matches!(
                app.session().state.key_state,
                KeyState::Invalid(_)
            ));
            assert!(app.session().manual_config().is_err());
            for field in ManualField::ALL {
                assert!(
                    app.session()
                        .copy_manual_value(field, |_| panic!("withdrawn values must not write"))
                        .is_err()
                );
            }
        })
        .expect("window read");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(sentinel),
        "a failed replacement must not write a value to the clipboard"
    );

    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 2, "one GET per submit");
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert!(request.starts_with("GET /v1/models HTTP/1.1"), "{request}");
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer "),
            "{request}"
        );
    }
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {}", HARNESS_LOOPBACK_KEY)),
        "{}",
        requests[0]
    );
    assert!(
        requests[1]
            .to_ascii_lowercase()
            .contains("authorization: bearer sk-replacement"),
        "{}",
        requests[1]
    );
}

/// A page comes in from slightly below and ends in its place. With reduced
/// motion it is simply there.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn opening_a_page_moves_it_into_place_unless_motion_is_reduced(cx: &mut TestAppContext) {
    for reduced in [false, true] {
        cx.update(|cx| cx.set_reduce_motion(reduced));
        let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
        let window = cx.add_window(|_, _| AllotoApp::new(session));
        draw(&window, cx);
        settle(cx, &window);

        click(cx, &window, "nav-settings");
        draw(&window, cx);
        let first = painted(cx, &window, "settings-about-row");
        settle(cx, &window);
        let last = painted(cx, &window, "settings-about-row");
        if reduced {
            assert_eq!(first, last, "nothing may move");
        } else {
            assert!(first.top() > last.top(), "{first:?} {last:?}");
            assert_eq!(first.left(), last.left());
        }
    }
}

/// The first page and the sidebar both have a Settings control. The pointer is
/// still over the first one when the second appears somewhere else.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn the_sidebar_does_not_inherit_the_pointer_from_the_first_page(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    settle(cx, &window);

    let hovered = |cx: &mut TestAppContext| {
        window
            .read_with(cx, |app, _| app.hovered_for_test("nav-settings"))
            .expect("window read")
    };
    let button = painted(cx, &window, "nav-settings");
    let mut visual = gpui::VisualTestContext::from_window(*window, cx);
    visual.simulate_mouse_move(button.center(), None, gpui::Modifiers::none());
    assert!(hovered(cx), "the pointer is over the button");

    click(cx, &window, "nav-settings");
    settle(cx, &window);
    assert!(!painted(cx, &window, "nav-settings").contains(&button.center()));
    assert!(!hovered(cx), "nothing is under the pointer any more");
}

/// The disclosure grows to its own height and closes to nothing.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn the_other_clients_open_and_close_completely(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    settle(cx, &window);
    assert!(!has_debug_bounds(cx, &window, "other-client-workbuddy"));

    click(cx, &window, "btn-other-clients");
    draw(&window, cx);
    settle(cx, &window);
    assert!(has_debug_bounds(cx, &window, "other-client-workbuddy"));

    click(cx, &window, "btn-other-clients");
    draw(&window, cx);
    settle(cx, &window);
    assert!(!has_debug_bounds(cx, &window, "other-client-workbuddy"));
}

/// The pointer fills the disclosure's row. The card does not cut that fill to
/// its round corners, so the fill keeps clear of them, and of the names below.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn the_other_clients_row_keeps_clear_of_the_card_and_the_names(cx: &mut TestAppContext) {
    // Nothing is above the row on an empty machine, so it has the top corners.
    let session = preview_session(
        Scenario::EmptyMachine,
        Screen::Clients,
        LanguageSetting::Chinese,
    );
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    settle(cx, &window);
    click(cx, &window, "btn-other-clients");
    draw(&window, cx);
    settle(cx, &window);

    let card = painted(cx, &window, "other-clients-card");
    let row = painted(cx, &window, "btn-other-clients");
    let names = painted(cx, &window, "other-clients-names");
    let name = painted(cx, &window, "other-client-opencode");
    let clear = gpui::px(4.);
    assert!(row.top() - card.top() >= clear, "{row:?} in {card:?}");
    assert!(row.left() - card.left() >= clear, "{row:?} in {card:?}");
    assert!(card.right() - row.right() >= clear, "{row:?} in {card:?}");
    assert!(names.top() >= row.bottom(), "{names:?} under {row:?}");
    assert!(
        name.top() - row.bottom() >= gpui::px(8.),
        "{name:?} under {row:?}"
    );
}

/// The controls in the corner of the first page lie over the strip that moves
/// the window. The test window panics when a press reaches that strip.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn a_press_on_a_control_never_moves_the_window(cx: &mut TestAppContext) {
    let session = ordinary_key_session(Arc::new(SyntheticCredentials::persistent(None)));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    click(cx, &window, "language-picker");
    draw(&window, cx);
    click(cx, &window, "language-english");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.language, Language::English);
        })
        .expect("window read");
    click(cx, &window, "nav-settings");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Settings);
        })
        .expect("window read");
}

// ---------------------------------------------------------------------------
// Batch 2: Zed's pending row and its explicit Copy key button.
// ---------------------------------------------------------------------------

const HARNESS_ZED_KEY: &str = "sk-zed-sample-key";

struct ZedHarnessValidator {
    port: u16,
}

impl KeyValidator for ZedHarnessValidator {
    fn validate(&self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        let parsed = alloto_core::models::ApiKey::parse(key.expose())
            .map_err(|_| Issue::new(ErrorCode::InvalidKey))?;
        let endpoint = alloto_core::models::Endpoint::test_loopback(self.port)
            .map_err(|_| Issue::new(ErrorCode::InvalidKey))?;
        let shared = alloto_core::models::fetch_models_at(&parsed, &endpoint)
            .map_err(|_| Issue::new(ErrorCode::Network))?;
        let models = shared
            .models()
            .iter()
            .map(|model| Model {
                id: model.id.clone(),
                display_name: model.name.clone().unwrap_or_else(|| model.id.clone()),
            })
            .collect();
        Ok(KeyValidation {
            catalog: Catalog { models },
            shared_catalog: Some(shared),
            endpoint: Some(ValidatedEndpoint {
                base_url: endpoint.v1(),
                network: NetworkState::Online,
            }),
        })
    }
}

/// A reopened Zed row that already points at Alloto and still waits for the
/// user to paste the key inside Zed.
struct ZedHarnessCore {
    inner: FakeCore,
    port: u16,
    configured: Rc<std::cell::Cell<bool>>,
}

impl CoreApi for ZedHarnessCore {
    fn status(&self) -> Report {
        let mut report = self.inner.status();
        for status in &mut report.clients {
            if status.client.as_str() == "zed" {
                status.installed = true;
                status.method = ui::contract::configure_method(status.client);
                status.scopes = vec![ui::contract::Scope::Native];
                status.configured = self.configured.get();
                status.config_path = Some("~/.config/zed/settings.json".to_owned());
            }
        }
        if self.configured.get() {
            report.backups.push(ui::contract::Backup {
                reference: ui::contract::BackupRef {
                    mutation_id: "backup-zed-native".to_owned(),
                    target: Target::native(ui::ClientId::from_static("zed")),
                },
                path: "~/.alloto/backups/zed/native/2026-12-26T01-00-00.bak".to_owned(),
                created_at: "2026-12-26 01:00".to_owned(),
            });
        }
        report
    }

    fn fetch_models(&mut self, key: &ApiKey) -> Result<KeyValidation, Issue> {
        self.inner.fetch_models(key)
    }

    fn configure(&mut self, key: &ApiKey, catalog: &Catalog, targets: &[Target]) -> Report {
        self.inner.configure(key, catalog, targets)
    }

    fn undo(&mut self, selection: Selection) -> Report {
        let report = self.inner.undo(selection);
        if report.outcomes.iter().any(|outcome| {
            outcome.status == OutcomeStatus::Undone && outcome.target.client.as_str() == "zed"
        }) {
            self.configured.set(false);
        }
        report
    }

    fn setup_supported(&self, target: &Target) -> bool {
        (target.scope.is_native() && target.client.as_str() == "zed")
            || self.inner.setup_supported(target)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            demo_token: false,
            configure: true,
            undo: true,
            sync_models: false,
            automatic_sync_models: false,
            check_updates: false,
        }
    }

    fn key_validator(&self) -> Option<Arc<dyn KeyValidator>> {
        Some(Arc::new(ZedHarnessValidator { port: self.port }))
    }
}

/// The manual Zed handoff and the automatic Cherry setup both need room
/// for instructions and the actions available at each step.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn rows_that_wait_for_a_key_stay_readable_in_the_smallest_window(cx: &mut TestAppContext) {
    for language in [Language::Chinese, Language::English] {
        for (client, parts) in [
            (
                "zed",
                ["client-text-zed", "btn-copy-key-zed", "btn-undo-zed"],
            ),
            (
                "cherry-studio",
                [
                    "client-text-cherry-studio",
                    "btn-write-cherry-studio",
                    "btn-undo-cherry-studio",
                ],
            ),
        ] {
            let (port, _, handle) = harness_loopback(vec![harness_response(
                "200 OK",
                r#"{"data":[{"id":"claude-sonnet-4-5","name":"Claude Sonnet 4.5"}]}"#,
            )]);
            let core: Box<dyn CoreApi> = if client == "zed" {
                Box::new(ZedHarnessCore {
                    inner: FakeCore::new(Scenario::EmptyMachine),
                    port,
                    configured: Rc::new(std::cell::Cell::new(true)),
                })
            } else {
                Box::new(MixedSetupCore::new(
                    port,
                    harness_detection(&[client]),
                    Rc::new(RefCell::new(Vec::new())),
                ))
            };
            let mut session = UiSession::new(core, language)
                .with_key_entry(Arc::new(SyntheticCredentials::session_only()));
            session
                .paste_key_text(HARNESS_ZED_KEY)
                .expect("single-line test key");
            let job = session.begin_key_test().expect("one explicit Test starts");
            assert!(session.apply_key_test(job.execute()));
            handle.join().expect("loopback server");
            session.set_screen(Screen::Clients);
            let window = cx.add_window(|_, _| AllotoApp::new(session));
            resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
            draw(&window, cx);
            settle(cx, &window);
            if client == "cherry-studio" {
                assert_fully_visible(cx, &window, parts[1]);
                let notice = painted(cx, &window, parts[0]);
                assert!(notice.size.width >= gpui::px(280.));
                assert!(!painted(cx, &window, parts[1]).intersects(&notice));
                click(cx, &window, "btn-write-cherry-studio");
                finish_write(cx, &window);
            }

            let text = parts[0];
            let buttons = if client == "cherry-studio" {
                &parts[2..]
            } else {
                &parts[1..]
            };
            let words = painted(cx, &window, text);
            assert!(
                words.size.width >= gpui::px(280.),
                "{language:?} {text}: {words:?}"
            );
            for &button in buttons {
                assert_fully_visible(cx, &window, button);
                assert!(
                    !painted(cx, &window, button).intersects(&words),
                    "{language:?} {button} covers the text"
                );
            }
        }
    }
}

#[gpui::test]
async fn zed_row_waits_for_key_and_only_copy_key_click_writes_the_clipboard(
    cx: &mut TestAppContext,
) {
    let (port, count, handle) = harness_loopback(vec![harness_response(
        "200 OK",
        r#"{"data":[{"id":"claude-sonnet-4-5","name":"Claude Sonnet 4.5"}]}"#,
    )]);
    let api = Arc::new(SyntheticCredentials::session_only());
    let mut session = UiSession::new(
        Box::new(ZedHarnessCore {
            inner: FakeCore::new(Scenario::EmptyMachine),
            port,
            configured: Rc::new(std::cell::Cell::new(true)),
        }),
        Language::Chinese,
    )
    .with_key_entry(api);
    session
        .paste_key_text(HARNESS_ZED_KEY)
        .expect("single-line test key");
    let job = session.begin_key_test().expect("one explicit Test starts");
    assert!(session.apply_key_test(job.execute()));
    session.set_screen(Screen::Clients);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    let zed = Target::native(ui::ClientId::from_static("zed"));
    let sentinel = "clipboard sentinel before copying the Zed key";
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(sentinel.to_owned()));
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(
                session.row_state(&zed),
                ui::model::RowState::NeedsConfirmation
            );
            assert!(session.can_copy_key(&zed));
            assert!(app.is_focus_mounted("btn-copy-key-zed"));
            assert!(app.is_focus_mounted("btn-undo-zed"));
            let snapshot = session.text_snapshot();
            assert!(
                snapshot
                    .iter()
                    .any(|line| line.starts_with("Zed — 等待在 Zed 里填密钥")),
                "{snapshot:?}"
            );
            assert!(
                snapshot
                    .iter()
                    .any(|line| line == session.copy().zed_paste_guidance()),
                "{snapshot:?}"
            );
            assert!(!snapshot.iter().any(|line| line == "Zed — 正在用 Alloto"));
        })
        .expect("window read");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(sentinel),
        "drawing the waiting row must not copy the key"
    );
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(sentinel)
    );

    // The explicit Copy key click copies the verified key once.
    let activate = |cx: &mut TestAppContext, id: &str| {
        draw(&window, cx);
        window
            .update(cx, |app, window, cx| {
                let handle = app
                    .focus_handle_for(id)
                    .expect("control has a focus handle");
                window.focus(&handle, cx);
            })
            .expect("test window is open");
        press(cx, &window, "enter");
    };
    activate(cx, "btn-copy-key-zed");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(HARNESS_ZED_KEY)
    );
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(sentinel.to_owned()));
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(
                session.row_state(&zed),
                ui::model::RowState::NeedsConfirmation,
                "copying does not prove the key was pasted"
            );
            assert!(session.can_copy_key(&zed));
            assert!(session.key_for_copy().is_none());
            let snapshot = session.text_snapshot();
            assert!(
                snapshot
                    .iter()
                    .any(|line| line == session.copy().zed_paste_guidance())
            );
            assert!(!snapshot.iter().any(|line| line.contains(HARNESS_ZED_KEY)));
        })
        .expect("window read");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(sentinel),
        "redrawing the pending row must not copy the key again"
    );

    // Undo restores the row and does not touch the clipboard; the reminder
    // names the key stored in Zed.
    activate(cx, "btn-undo-zed");
    activate(cx, "dialog-confirm");
    window
        .read_with(cx, |app, _| {
            let session = app.session();
            assert_eq!(session.row_state(&zed), ui::model::RowState::NotWritten);
            assert!(!session.can_copy_key(&zed));
            assert!(!app.is_focus_mounted("btn-copy-key-zed"));
            let snapshot = session.text_snapshot();
            assert!(
                snapshot
                    .iter()
                    .any(|line| line == session.copy().zed_undo_next_step())
            );
        })
        .expect("window read");
    assert_eq!(
        cx.read_from_clipboard()
            .and_then(|item| item.text())
            .as_deref(),
        Some(sentinel),
        "Undo must not copy or clear the clipboard"
    );

    let requests = handle.join().expect("loopback server");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(requests[0].starts_with("GET /v1/models HTTP/1.1"));
}

/// Clients whose next write fails, and why.
type Failures = Rc<RefCell<BTreeMap<&'static str, ErrorCode>>>;

/// Two clients use Alloto, one of them in a way that cannot be written now,
/// and the models page is open.
fn models_window(
    cx: &mut TestAppContext,
    stored: ModelChoice,
) -> (WindowHandle<AllotoApp>, Rc<RefCell<ModelChoice>>, Failures) {
    let choice = Rc::new(RefCell::new(stored));
    let failures = Failures::default();
    let core = FakeCore::new(Scenario::Full)
        .with_model_choice(Rc::clone(&choice))
        .with_failures(Rc::clone(&failures));
    let mut session = UiSession::new(Box::new(core), Language::English);
    session.use_demo_token().expect("valid demo token");
    for client in ["claude-code", "codex"] {
        let target = Target::native(ui::ClientId::from_static(client));
        session.write_target(&target).expect("the client is set up");
    }
    session.set_screen(Screen::Models);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    settle(cx, &window);
    (window, choice, failures)
}

fn menu_texts(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) -> Vec<String> {
    window
        .read_with(cx, |app, _| {
            let rows = app.session().menu_rows().into_iter();
            rows.map(|row| row.text).collect()
        })
        .expect("window read")
}

fn mounted(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>, id: &str) -> bool {
    window
        .read_with(cx, |app, _| app.is_focus_mounted(id))
        .expect("window read")
}

#[gpui::test]
async fn a_choice_is_made_saved_and_written_from_the_keyboard(cx: &mut TestAppContext) {
    let (window, choice, failures) = models_window(cx, ModelChoice::All);
    assert!(!mounted(cx, &window, "btn-save-models"));
    assert!(!mounted(cx, &window, "model-qwen3-coder"), "plain text");

    tab_to(cx, &window, "models-mode-only");
    press(cx, &window, "enter");
    draw(&window, cx);
    assert!(mounted(cx, &window, "btn-save-models"));
    tab_to(cx, &window, "model-qwen3-coder");
    press(cx, &window, "space");
    draw(&window, cx);
    assert_eq!(
        menu_texts(cx, &window),
        ["2 Claude models", "4 models · default gpt-5.1-codex"]
    );

    // Leaving the page and coming back keeps what is not saved.
    tab_to(cx, &window, "nav-clients");
    press(cx, &window, "enter");
    draw(&window, cx);
    tab_to(cx, &window, "nav-models");
    press(cx, &window, "enter");
    draw(&window, cx);
    assert_eq!(*choice.borrow(), ModelChoice::All);

    failures.borrow_mut().insert("codex", ErrorCode::FileBusy);
    tab_to(cx, &window, "btn-save-models");
    press(cx, &window, "enter");
    draw(&window, cx);
    // The clients follow one another, and nothing else can start meanwhile.
    finish_write(cx, &window);
    finish_write(cx, &window);
    assert_eq!(
        menu_texts(cx, &window),
        ["2 Claude models · in effect", "Not updated: file in use"]
    );
    assert!(!mounted(cx, &window, "btn-save-models"));
    let ModelChoice::Only { picked, known } = choice.borrow().clone() else {
        panic!("a selection is stored");
    };
    assert_eq!((picked.len(), known.len()), (4, 5));
    assert!(!picked.contains(&"qwen3-coder".to_owned()));

    failures.borrow_mut().clear();
    tab_to(cx, &window, "btn-retry-menu-codex");
    press(cx, &window, "enter");
    draw(&window, cx);
    finish_write(cx, &window);
    assert_eq!(menu_texts(cx, &window)[1], "4 models · restart to apply");
    assert!(!mounted(cx, &window, "btn-retry-menu-codex"));
}

#[gpui::test]
async fn the_model_search_takes_typing_and_paste_and_escape_clears_it(cx: &mut TestAppContext) {
    let (window, _, _) = models_window(cx, ModelChoice::All);
    let find = |cx: &mut TestAppContext| {
        window
            .read_with(cx, |app, _| {
                let session = app.session();
                let rows = session
                    .model_groups()
                    .iter()
                    .map(|group| group.rows.len())
                    .sum();
                (session.models_find().to_owned(), rows)
            })
            .expect("window read")
    };
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(" codex\n".to_owned()));
    // The field is not focused yet, so nothing on the page takes the text.
    keystrokes(cx, &window, PASTE);
    draw(&window, cx);
    assert_eq!(find(cx), (String::new(), 5));

    tab_to(cx, &window, "models-find");
    type_text(cx, &window, "gptx");
    keystrokes(cx, &window, "backspace");
    draw(&window, cx);
    assert_eq!(find(cx), ("gpt".to_owned(), 1));
    keystrokes(cx, &window, "escape");
    keystrokes(cx, &window, PASTE);
    draw(&window, cx);
    assert_eq!(find(cx), ("codex".to_owned(), 1));
    type_text(cx, &window, "zz");
    draw(&window, cx);
    assert_eq!(find(cx).1, 0);

    // Tab leaves the field without typing into it.
    keystrokes(cx, &window, "tab");
    draw(&window, cx);
    assert_eq!(find(cx).0, "codexzz");
    let field = window
        .read_with(cx, |app, _| app.focus_handle_for("models-find"))
        .expect("window read");
    assert_ne!(focused(cx, &window), field);
}

#[gpui::test]
async fn new_models_are_offered_on_the_page_and_counted_in_the_sidebar(cx: &mut TestAppContext) {
    let ids = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
    let stored = ModelChoice::Only {
        picked: ids(&["claude-opus-4-1"]),
        known: ids(&["claude-opus-4-1", "claude-sonnet-4-5", "gpt-5.1-codex"]),
    };
    let (window, choice, _) = models_window(cx, stored.clone());
    #[cfg(target_os = "macos")]
    assert!(has_debug_bounds(cx, &window, "nav-models-new"));
    tab_to(cx, &window, "btn-select-new");
    press(cx, &window, "enter");
    draw(&window, cx);
    assert!(!mounted(cx, &window, "btn-select-new"));
    assert_eq!(*choice.borrow(), stored, "ticking alone stores nothing");
    tab_to(cx, &window, "btn-discard-models");
    press(cx, &window, "enter");
    draw(&window, cx);

    tab_to(cx, &window, "btn-ignore-new");
    press(cx, &window, "enter");
    draw(&window, cx);
    settle(cx, &window);
    assert!(!mounted(cx, &window, "btn-ignore-new"));
    #[cfg(target_os = "macos")]
    assert!(!has_debug_bounds(cx, &window, "nav-models-new"));
    let ModelChoice::Only { picked, known } = choice.borrow().clone() else {
        panic!("a selection is stored");
    };
    assert_eq!((picked.len(), known.len()), (1, 5));
}

/// The menus stand beside the list in a wide window and under it in a narrow
/// one, and nothing sticks out of either card.
#[cfg(target_os = "macos")]
#[gpui::test]
async fn the_menus_move_under_the_model_list_in_a_narrow_window(cx: &mut TestAppContext) {
    let (window, _, _) = models_window(cx, ModelChoice::All);
    window
        .update(cx, |app, _, cx| {
            app.session_mut().set_models_only(true);
            cx.notify();
        })
        .expect("window update");
    for (width, beside) in [(1080., true), (1040., true), (1039., false), (760., false)] {
        resize(cx, &window, width, 700.);
        draw(&window, cx);
        settle(cx, &window);
        let list = debug_bounds(cx, &window, "models-card");
        let menus = debug_bounds(cx, &window, "menus-card");
        if beside {
            assert!(menus.left() >= list.right() + gpui::px(18.) - gpui::px(0.5));
            assert_eq!(menus.size.width, gpui::px(284.));
            assert_eq!(menus.top(), list.top());
        } else {
            assert!(menus.top() >= list.bottom());
            assert_eq!(menus.size.width, list.size.width);
        }
        for name in ["model-claude-opus-4-1", "model-qwen3-coder", "models-find"] {
            let row = debug_bounds(cx, &window, name);
            assert!(
                row.left() >= list.left() && row.right() <= list.right(),
                "{name} at {width}: {row:?} in {list:?}"
            );
        }
        for row in ["menu-row-claude-code", "menu-row-codex"] {
            let row = debug_bounds(cx, &window, row);
            assert!(row.left() >= menus.left() && row.right() <= menus.right());
        }
    }
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn subscription_quota_keeps_navigation_and_footer_at_minimum_height(cx: &mut TestAppContext) {
    use alloto_core::models::{QuotaWindow, SubscriptionQuota};
    // Text widths matter when the account link and quota share one row.
    let cx = &mut TestAppContext::build_with_text_system(
        cx.dispatcher.clone(),
        cx.test_function_name(),
        Arc::new(gpui_platform_apple::AppleTextSystem::new()),
    );
    assert!(cx.update(ui::assets::install_fonts));
    for &language in Language::ALL {
        let session = preview_session(Scenario::Full, Screen::Clients, language.setting());
        let window = cx.add_window(|_, _| AllotoApp::new(session).with_demo_badge(false));
        resize(cx, &window, MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT);
        settle(cx, &window);
        let console = debug_bounds(cx, &window, "btn-console");
        let full_label = debug_bounds(cx, &window, "console-label");
        assert!(full_label.size.height < console.size.height);
        assert!(full_label.left() >= console.left() && full_label.right() <= console.right());
        let status = debug_bounds(cx, &window, "connection-status");
        assert!(!has_debug_bounds(cx, &window, "quota-summary"));
        let at = jiff::Timestamp::now().as_second();
        let quota = SubscriptionQuota {
            plan: "A long display name for the current plan".into(),
            as_of: at,
            term_elapsed_percent: Some(43),
            window_5h: Some(QuotaWindow {
                used_percent: 100,
                resets_at: Some(at + 1800),
            }),
            window_7d: Some(QuotaWindow {
                used_percent: 50,
                resets_at: Some(at + 250000),
            }),
            month: QuotaWindow {
                used_percent: 58,
                resets_at: Some(at + 900000),
            },
        };
        window
            .update(cx, |app, _, cx| {
                app.set_test_quota(Some(quota.clone()), true, false);
                app.session_mut().state.settings.update = UpdateState::Staged("1.2.3".into());
                cx.notify();
            })
            .unwrap();
        settle(cx, &window);
        let shared = debug_bounds(cx, &window, "quota-summary");
        let current = debug_bounds(cx, &window, "btn-console");
        let label = debug_bounds(cx, &window, "console-label");
        assert_eq!(label.size, full_label.size, "{language:?}");
        assert!(label.left() >= current.left() && label.right() <= current.right());
        assert_eq!(current.origin.y, console.origin.y);
        assert_eq!(status, debug_bounds(cx, &window, "connection-status"));
        // Above the link, or beside it where the update needs a second line.
        // Reserve the 4px keyboard focus ring between adjacent controls.
        assert!(
            shared.bottom() + gpui::px(4.) <= current.top()
                || current.right() + gpui::px(4.) <= shared.left(),
            "{language:?}: {current:?} {shared:?}"
        );
        assert!(
            shared.right() <= console.right(),
            "{language:?}: {shared:?}"
        );
        assert!(
            debug_bounds(cx, &window, "nav-settings").bottom()
                <= debug_bounds(cx, &window, "update-ready").top()
        );
        assert!(debug_bounds(cx, &window, "btn-update-ready").bottom() <= current.top());
        click(cx, &window, "quota-summary");
        settle(cx, &window);
        let panel = debug_bounds(cx, &window, "quota-details");
        assert!(
            panel.left() >= gpui::px(200.)
                && panel.top() > gpui::px(0.)
                && panel.bottom() <= gpui::px(480.),
            "{panel:?}"
        );
        let retry = debug_bounds(cx, &window, "quota-retry");
        assert!(retry.left() >= panel.left() && retry.right() <= panel.right());
        assert_eq!(debug_bounds(cx, &window, "btn-console"), current);
        press(cx, &window, "escape");
        draw(&window, cx);
        assert!(!has_debug_bounds(cx, &window, "quota-details"));
        window
            .update(cx, |app, _, cx| {
                app.set_test_quota(Some(quota), false, false);
                app.session_mut().state.settings.update = UpdateState::Idle;
                cx.notify();
            })
            .unwrap();
        settle(cx, &window);
        assert!(debug_bounds(cx, &window, "quota-summary").bottom() <= console.top());
        click(cx, &window, "quota-summary");
        settle(cx, &window);
        click(cx, &window, "nav-settings");
        settle(cx, &window);
        assert!(!has_debug_bounds(cx, &window, "quota-details"));
        resize(cx, &window, 1080., 700.);
        settle(cx, &window);
        assert!(debug_bounds(cx, &window, "quota-details").right() <= gpui::px(200.));
        let term = debug_bounds(cx, &window, "quota-term-elapsed");
        let updated = debug_bounds(cx, &window, "quota-updated");
        assert!(
            term.bottom() <= updated.top()
                && updated.bottom() <= debug_bounds(cx, &window, "quota-details").bottom()
        );
        click(cx, &window, "quota-fold");
        resize(cx, &window, 760., 480.);
        resize(cx, &window, 1080., 700.);
        settle(cx, &window);
        assert!(has_debug_bounds(cx, &window, "quota-summary"));
        assert!(!has_debug_bounds(cx, &window, "quota-details"));
        click(cx, &window, "quota-summary");
        settle(cx, &window);
        assert!(has_debug_bounds(cx, &window, "quota-details"));
    }
}

#[cfg(target_os = "macos")]
#[gpui::test]
async fn subscription_quota_tracks_verified_startup_refresh_and_removal(cx: &mut TestAppContext) {
    let now = jiff::Timestamp::now().as_second();
    let quota = format!(
        r#"{{"plan":"Go","as_of":{now},"month":{{"used_percent":58,"resets_at":{}}}}}"#,
        now + 86400
    );
    let (port, count, handle) = harness_loopback(vec![
        harness_response("200 OK", r#"{"data":[{"id":"alpha"}]}"#),
        harness_response("200 OK", &quota),
        harness_response("503 Service Unavailable", "{}"),
        harness_response("204 No Content", ""),
    ]);
    let mut core = MixedSetupCore::new(
        port,
        harness_detection(&[]),
        Rc::new(RefCell::new(Vec::new())),
    );
    core.subscription = true;
    let api = Arc::new(SyntheticCredentials::persistent(Some(HARNESS_LOOPBACK_KEY)));
    let session = UiSession::new(Box::new(core), Language::Chinese)
        .with_key_entry(api)
        .with_preferences(Arc::new(SyntheticPreferences::default()));
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    resize(cx, &window, 1080., 700.);
    drain_background(cx, &window);
    settle(cx, &window);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert!(has_debug_bounds(cx, &window, "quota-details"));
    assert!(!has_debug_bounds(cx, &window, "quota-retry"));

    cx.background_executor
        .advance_clock(StdDuration::from_secs(61));
    drain_background(cx, &window);
    settle(cx, &window);
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert!(has_debug_bounds(cx, &window, "quota-details"));
    assert!(has_debug_bounds(cx, &window, "quota-retry"));
    click(cx, &window, "quota-retry");
    drain_background(cx, &window);
    settle(cx, &window);
    assert_eq!(count.load(Ordering::SeqCst), 4);
    assert!(!has_debug_bounds(cx, &window, "quota-details"));
    assert!(!has_debug_bounds(cx, &window, "quota-summary"));
    let requests = handle.join().expect("local model and quota responses");
    assert!(requests[0].starts_with("GET /v1/models "));
    assert!(
        requests[1..]
            .iter()
            .all(|request| request.starts_with("GET /v1/desktop/quota "))
    );
}

#[gpui::test]
async fn connection_checks_are_read_only_and_undo_waits_for_a_separate_confirmation(
    cx: &mut TestAppContext,
) {
    let core = FakeCore::new(Scenario::Full);
    let stats = core.stats();
    let mut session = UiSession::new(Box::new(core), Language::Chinese);
    session.set_test_key_input("sk-test-CANARY");
    session.submit_key().unwrap();
    let target = Target::native(ui::ClientId::from_static("claude-code"));
    session.write_target(&target).unwrap();
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    open_tools(cx, &window);
    let chat_syncs = stats.borrow().chat_sync_calls;
    for button in ["btn-inspect-claude-code", "btn-inspect-codex"] {
        tab_to(cx, &window, button);
        press(cx, &window, "enter");
        draw(&window, cx);
        window
            .read_with(cx, |app, _| {
                assert!(!app.is_focus_mounted("dialog-confirm"));
                assert!(app.is_focus_mounted("dialog-cancel"));
            })
            .unwrap();
        press(cx, &window, "escape");
        draw(&window, cx);
    }
    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(stats.borrow().configure_calls, 1);
    for confirm in [false, true] {
        tab_to(cx, &window, "btn-undo-claude-code");
        press(cx, &window, "enter");
        draw(&window, cx);
        assert_eq!(stats.borrow().undo_calls, 0);
        window
            .read_with(cx, |app, _| assert!(app.is_focus_mounted("dialog-confirm")))
            .unwrap();
        press(cx, &window, if confirm { "enter" } else { "escape" });
        draw(&window, cx);
    }
    assert_eq!(stats.borrow().undo_calls, 1);
    assert_eq!(stats.borrow().fetch_calls, 1);
    assert_eq!(stats.borrow().chat_sync_calls, chat_syncs);
    assert_eq!(cx.opened_url(), None);
}

#[gpui::test]
async fn restoring_without_a_detailed_preview_rechecks_which_apps_are_open(
    cx: &mut TestAppContext,
) {
    use ui::contract::DesktopApp;
    use ui::mock::FakeApps;

    let apps = FakeApps::running(&[DesktopApp::Claude]);
    let core = FakeCore::new(Scenario::Full);
    let stats = core.stats();
    let mut session =
        UiSession::new(Box::new(core), Language::Chinese).with_apps(Some(apps.clone()));
    session.use_demo_token().unwrap();
    session.set_screen(Screen::Clients);
    session
        .write_target(&Target::native(ui::ClientId::from_static("claude-desktop")))
        .unwrap();
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    tab_to(cx, &window, "btn-undo-claude-desktop");
    press(cx, &window, "enter");
    draw(&window, cx);

    // The user closes the app, then starts it again. Neither changed list
    // authorizes a write or a quit, even for an adapter without a preview.
    for running in [false, true] {
        if running {
            apps.running.lock().unwrap().push(DesktopApp::Claude);
            tab_to(cx, &window, "dialog-confirm");
        } else {
            apps.close(DesktopApp::Claude);
        }
        press(cx, &window, "enter");
        draw(&window, cx);
        assert_eq!(stats.borrow().undo_calls, 0);
        assert!(apps.log().is_empty());
        window
            .read_with(cx, |app, _| {
                assert!(app.is_focus_mounted("dialog-confirm"));
                assert!(app.is_focus_mounted("dialog-cancel"));
            })
            .unwrap();
    }
    press(cx, &window, "escape");
    draw(&window, cx);
    assert!(apps.log().is_empty());
    assert_eq!(stats.borrow().undo_calls, 0);
}
