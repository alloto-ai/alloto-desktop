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
use std::rc::Rc;

use gpui::{AppContext as _, Render, TestAppContext, WindowHandle};

use ui::copy::{Language, LanguageSetting};
use ui::mock::{FakeCore, FakeStats, Scenario, preview_session};
use ui::model::{KeyState, Screen, UiSession};
use ui::{AllotoApp, ErrorCode};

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

fn draw<W: Render + 'static>(window: &WindowHandle<W>, cx: &mut TestAppContext) {
    let handle: gpui::AnyWindowHandle = (*window).into();
    cx.update_window(handle, |_, window, cx| {
        let clear = window.draw(cx);
        clear.clear(cx);
    })
    .expect("test window is open");
    cx.background_executor.run_until_parked();
}

#[gpui::test]
async fn every_screen_draws_in_both_languages(cx: &mut TestAppContext) {
    for screen in Screen::ALL {
        for setting in [LanguageSetting::Chinese, LanguageSetting::English] {
            let session = preview_session(Scenario::Full, screen, setting);
            let window = cx.add_window(|_, _| AllotoApp::new(session));
            // add_window already draws once; draw again to exercise a refresh.
            draw(&window, cx);
            window
                .read_with(cx, |app, _| {
                    assert_eq!(app.session().state.screen, screen);
                    assert!(app.session().copy().screen_title(screen).len() > 4);
                })
                .expect("window update/read");
        }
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
            app.session_mut().configure().expect("fake configuration");
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Results);
            assert_eq!(stats.borrow().fetch_calls, 1);
            assert_eq!(stats.borrow().configure_calls, 1);
            assert_eq!(app.session().visible_warnings().len(), 2);
        })
        .expect("window update/read");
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
            assert!(snapshot.iter().any(|line| line == "离线演示场景"));
            assert!(snapshot.iter().any(|line| line.contains("--scenario full")));
            assert!(!snapshot.iter().any(|line| line.contains("Retry")));
        })
        .expect("window update/read");
}

#[gpui::test]
async fn empty_disclosure_draws_all_thirteen_rows(cx: &mut TestAppContext) {
    let session = preview_session(
        Scenario::EmptyMachine,
        Screen::Clients,
        LanguageSetting::Chinese,
    );
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    window
        .update(cx, |app, _window, cx| {
            app.session_mut().toggle_uninstalled();
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().visible_clients().len(), 13);
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("WorkBuddy"))
            );
        })
        .expect("window update/read");

    #[cfg(target_os = "macos")]
    {
        assert!(has_debug_bounds(cx, &window, "uninstalled-row-workbuddy"));
    }
}

#[gpui::test]
async fn restart_and_cherry_notices_draw_in_results(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Results, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));

    window
        .update(cx, |app, _window, cx| {
            app.session_mut()
                .request_restart(ui::ClientId::from_static("claude-desktop"));
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("重启操作只在本预览里记录"))
            );
        })
        .expect("window update/read");
    #[cfg(target_os = "macos")]
    {
        assert!(has_debug_bounds(cx, &window, "results-notice"));
    }

    window
        .update(cx, |app, _window, cx| {
            app.session_mut().request_cherry_confirmation();
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("不会真的打开 Cherry Studio"))
            );
        })
        .expect("window update/read");
    #[cfg(target_os = "macos")]
    {
        assert!(has_debug_bounds(cx, &window, "results-notice"));
    }
}

#[gpui::test]
async fn opencode_only_results_have_no_session_warnings(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    window
        .update(cx, |app, _window, cx| {
            app.session_mut().clear_selection();
            app.session_mut()
                .toggle_client(ui::ClientId::from_static("opencode"));
            app.session_mut().configure().expect("opencode report");
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Results);
            assert!(app.session().visible_warnings().is_empty());
            assert!(
                !app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("什么都不会删"))
            );
        })
        .expect("window update/read");
    #[cfg(target_os = "macos")]
    {
        assert!(!has_debug_bounds(
            cx,
            &window,
            "result-warning-codex-native"
        ));
        assert!(!has_debug_bounds(
            cx,
            &window,
            "result-warning-claude-desktop-native"
        ));
    }
}
