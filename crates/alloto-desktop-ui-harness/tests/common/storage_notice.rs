//! Shared storage-notice fixtures and four-edge bounds assertions.
//!
//! The default headless suite (Noop text system) and the opt-in native-font
//! target render the same platform-copy branches at the shared supported sizes
//! and compare against the same exact expected copy.

use std::sync::Arc;

use alloto_core::install::Detection;
use gpui::{AppContext as _, Render, TestAppContext, WindowHandle};

use crate::ui;
use ui::copy::{Copy, CopyPlatform, Language};
use ui::credentials::{CredentialAvailability, SyntheticCredentials};
use ui::model::{Screen, UiSession};
use ui::preferences::PreferenceApi as _;
use ui::{AllotoApp, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH};

pub const STORAGE_NOTICE_SIZES: &[(f32, f32)] =
    &[(900.0, 480.0), (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)];

/// One rendered copy branch for the Windows/macOS storage notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageNoticeCase {
    MacRememberOff,
    WindowsAutoLoad,
    WindowsRememberOff,
    WindowsPreferencesUnreadable,
}

impl StorageNoticeCase {
    pub const ALL: [Self; 4] = [
        Self::MacRememberOff,
        Self::WindowsAutoLoad,
        Self::WindowsRememberOff,
        Self::WindowsPreferencesUnreadable,
    ];

    pub fn platform(self) -> CopyPlatform {
        match self {
            Self::MacRememberOff => CopyPlatform::MacOs,
            Self::WindowsAutoLoad
            | Self::WindowsRememberOff
            | Self::WindowsPreferencesUnreadable => CopyPlatform::Windows,
        }
    }
}

/// Build a session that renders the platform's storage notice without any
/// credential-store access. The Windows cases cover the exact approved notice
/// with automatic load on, the explicit-off exception, and the unreadable
/// preference exception (the fail-closed state).
pub fn storage_notice_session(
    case: StorageNoticeCase,
    language: Language,
    screen: Screen,
) -> UiSession {
    let preferences = Arc::new(ui::preferences::SyntheticPreferences::default());
    match case {
        StorageNoticeCase::MacRememberOff | StorageNoticeCase::WindowsRememberOff => {
            preferences
                .save_remember_key(false)
                .expect("record an explicit off");
        }
        StorageNoticeCase::WindowsPreferencesUnreadable => preferences.fail_next_load(),
        StorageNoticeCase::WindowsAutoLoad => {}
    }
    let mut session = UiSession::new(
        Box::new(ui::ordinary::OrdinaryCore::with_detection(Detection {
            rows: Vec::new(),
            issues: Vec::new(),
        })),
        language,
    )
    .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
    .with_preferences(preferences);
    if case.platform() != CopyPlatform::current() {
        #[cfg(test)]
        {
            session = session.with_platform(case.platform());
        }
        #[cfg(not(test))]
        {
            panic!(
                "storage notice case {case:?} targets {:?}, but this build only renders {:?}",
                case.platform(),
                CopyPlatform::current()
            );
        }
    }
    session.set_screen(screen);
    session
}

pub fn storage_notice_expected(
    case: StorageNoticeCase,
    language: Language,
    screen: Screen,
) -> String {
    let copy = Copy::for_platform(language, case.platform());
    match (case, screen) {
        (StorageNoticeCase::MacRememberOff, Screen::Key) => copy
            .key_entry_storage_note(CredentialAvailability::Persistent)
            .to_owned(),
        (StorageNoticeCase::MacRememberOff, Screen::Settings) => {
            copy.settings_remember_note().to_owned()
        }
        _ => copy.windows_key_storage_notice(case == StorageNoticeCase::WindowsAutoLoad),
    }
}

/// Render one notice case at `width`x`height`, assert its exact expected copy
/// and meaningful geometry, then verify all four content edges and the shared
/// 18px full-line minimum. Returns the painted notice bounds.
pub fn render_storage_notice(
    cx: &mut TestAppContext,
    case: StorageNoticeCase,
    language: Language,
    screen: Screen,
    width: f32,
    height: f32,
) -> gpui::Bounds<gpui::Pixels> {
    let note_selector = match screen {
        Screen::Key => "key-storage-note",
        Screen::Settings => "settings-key-note",
        other => panic!("storage notice is not rendered on {other:?}"),
    };
    let session = storage_notice_session(case, language, screen);
    let expected_notice = storage_notice_expected(case, language, screen);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    resize(cx, &window, width, height);
    draw(&window, cx);
    settle(cx, &window);
    if screen == Screen::Key {
        scroll_to_bottom(cx, &window);
    }
    let lines = window
        .read_with(cx, |app, _| app.session().text_snapshot())
        .expect("window read");
    assert!(
        lines.iter().any(|line| line == &expected_notice),
        "{case:?}/{language:?}/{screen:?} did not render its expected notice: {lines:?}"
    );

    let viewport = viewport(cx, &window);
    assert!(
        (viewport.width.as_f32() - width).abs() <= 1.0
            && (viewport.height.as_f32() - height).abs() <= 1.0,
        "{case:?}/{language:?}/{screen:?} test viewport {viewport:?} did not match requested {width}x{height}"
    );
    let bounds = painted(cx, &window, note_selector);
    let scroll = content_scroll_viewport(cx, &window);
    let geometry = [
        bounds.left(),
        bounds.right(),
        bounds.top(),
        bounds.bottom(),
        bounds.size.width,
        bounds.size.height,
        scroll.left(),
        scroll.right(),
        scroll.top(),
        scroll.bottom(),
        scroll.size.width,
        scroll.size.height,
    ];
    assert!(
        geometry.iter().all(|value| value.as_f32().is_finite()),
        "{case:?}/{language:?}/{screen:?} produced non-finite bounds at {width}x{height}: notice {bounds:?}, content scroll {scroll:?}"
    );
    assert!(
        bounds.size.width > gpui::px(0.) && bounds.size.height >= gpui::px(18.),
        "{case:?}/{language:?}/{screen:?} notice bounds were not meaningful at {width}x{height}: {bounds:?}"
    );
    assert!(
        scroll.size.width > gpui::px(0.) && scroll.size.height > gpui::px(0.),
        "{case:?}/{language:?}/{screen:?} content scroll viewport was not meaningful at {width}x{height}: {scroll:?}"
    );
    assert!(
        bounds.left() >= scroll.left() + gpui::px(40.) - gpui::px(1.),
        "{case:?}/{language:?}/{screen:?} notice crossed the left content edge at {width}x{height}: {bounds:?}, content scroll {scroll:?}"
    );
    assert!(
        bounds.right() <= scroll.right() - gpui::px(40.) + gpui::px(1.),
        "{case:?}/{language:?}/{screen:?} notice crossed the right content edge at {width}x{height}: {bounds:?}, content scroll {scroll:?}"
    );
    assert!(
        bounds.top() >= scroll.top() - gpui::px(1.),
        "{case:?}/{language:?}/{screen:?} notice starts above the content scroll viewport at {width}x{height}: {bounds:?}, content scroll {scroll:?}"
    );
    assert!(
        bounds.bottom() <= scroll.bottom() + gpui::px(1.),
        "{case:?}/{language:?}/{screen:?} notice is clipped below the content scroll viewport at {width}x{height}: {bounds:?}, content scroll {scroll:?}"
    );
    bounds
}

pub fn resize(cx: &TestAppContext, window: &WindowHandle<AllotoApp>, width: f32, height: f32) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    {
        let visual = gpui::VisualTestContext::from_window(handle, cx);
        visual.simulate_resize(gpui::size(gpui::px(width), gpui::px(height)));
    }
    cx.background_executor.run_until_parked();
}

/// Let every page/row/checkbox animation finish before asserting layout.
pub fn settle(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
    cx.dispatcher
        .advance_clock(std::time::Duration::from_millis(600));
    next_frame(cx, window);
    draw(window, cx);
    draw(window, cx);
}

pub fn viewport(
    cx: &mut TestAppContext,
    window: &WindowHandle<AllotoApp>,
) -> gpui::Size<gpui::Pixels> {
    let handle: gpui::AnyWindowHandle = (*window).into();
    cx.update_window(handle, |_, window, _| window.viewport_size())
        .expect("window open")
}

fn content_scroll_viewport(
    cx: &mut TestAppContext,
    window: &WindowHandle<AllotoApp>,
) -> gpui::Bounds<gpui::Pixels> {
    window
        .read_with(cx, |app, _| app.content_scroll_bounds())
        .expect("window read")
}

pub fn painted(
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

pub fn scroll_to_bottom(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) {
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

pub fn draw<W: Render + 'static>(window: &WindowHandle<W>, cx: &mut TestAppContext) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    cx.update_window(handle, |_, window, cx| {
        let clear = window.draw(cx);
        clear.clear(cx);
    })
    .expect("test window is open");
    cx.background_executor.run_until_parked();
}

/// Deliver one frame's queued `on_next_frame` callbacks before drawing.
pub fn next_frame(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) -> usize {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let count = cx
        .update_window(handle, |_, window, cx| window.simulate_next_frame(cx))
        .expect("test window is open");
    cx.background_executor.run_until_parked();
    count
}
