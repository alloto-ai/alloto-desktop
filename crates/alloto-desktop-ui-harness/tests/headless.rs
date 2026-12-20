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

/// Deliver one frame's queued `on_next_frame` callbacks before drawing.
fn next_frame(cx: &mut TestAppContext, window: &WindowHandle<AllotoApp>) -> usize {
    let handle: gpui::AnyWindowHandle = (*window).into();
    let count = cx
        .update_window(handle, |_, window, cx| window.simulate_next_frame(cx))
        .expect("test window is open");
    cx.background_executor.run_until_parked();
    count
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
            let copy = app.session().copy();
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains(copy.restart_note()))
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
            let copy = app.session().copy();
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains(copy.cherry_note()))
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

#[gpui::test]
async fn tab_focus_reaches_nav_and_enter_or_space_activates(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    keystrokes(cx, &window, "tab tab");
    let nav_clients = window
        .read_with(cx, |app, _| app.focus_handle_for("nav-clients"))
        .expect("window update/read")
        .expect("nav-clients has a focus handle");
    assert!(
        nav_clients.tab_stop,
        "nav reached by Tab must be a tab stop"
    );
    assert_eq!(focused(cx, &window), Some(nav_clients));

    press(cx, &window, "enter");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients)
        })
        .expect("window update/read");

    keystrokes(cx, &window, "tab");
    press(cx, &window, "space");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Results)
        })
        .expect("window update/read");
}

#[gpui::test]
async fn tab_focus_reaches_the_key_field_and_continue(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Key, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    // Five sidebar stops come first; the read-only token field is the sixth.
    keystrokes(cx, &window, "tab tab tab tab tab tab");
    let field = window
        .read_with(cx, |app, _| app.focus_handle_for("key-input-field"))
        .expect("window update/read")
        .expect("key field has a focus handle");
    assert!(field.tab_stop);
    assert_eq!(focused(cx, &window), Some(field));
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key);
            assert!(app.session().masked_key().is_none());
        })
        .expect("window update/read");

    press(cx, &window, "space");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Key)
        })
        .expect("window update/read");

    keystrokes(cx, &window, "tab");
    press(cx, &window, "enter");
    // The click paints one loading frame, then dispatches on the next frame.
    next_frame(cx, &window);
    draw(&window, cx);
    next_frame(cx, &window);
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Clients);
            assert!(app.session().masked_key().is_some());
        })
        .expect("window update/read");
}

#[gpui::test]
async fn tab_and_space_toggle_a_client_row(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);
    let claude_code = ui::ClientId::from_static("claude-code");
    window
        .read_with(cx, |app, _| {
            assert!(app.session().is_client_selected(claude_code))
        })
        .expect("window update/read");

    // Five sidebar stops, then the first installed client row.
    keystrokes(cx, &window, "tab tab tab tab tab tab");
    press(cx, &window, "space");
    window
        .read_with(cx, |app, _| {
            assert!(!app.session().is_client_selected(claude_code))
        })
        .expect("window update/read");

    press(cx, &window, "space");
    window
        .read_with(cx, |app, _| {
            assert!(app.session().is_client_selected(claude_code))
        })
        .expect("window update/read");
}

#[gpui::test]
async fn tab_reaches_the_last_client_row_below_the_fold(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::English);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    // Five sidebar stops, then the installed rows and their WSL scopes in
    // render order. Cherry Studio is the last installed row (16th stop).
    keystrokes(
        cx,
        &window,
        "tab tab tab tab tab tab tab tab tab tab tab tab tab tab tab tab",
    );
    let last_row = window
        .read_with(cx, |app, _| {
            app.focus_handle_for("client-row-cherry-studio")
        })
        .expect("window update/read")
        .expect("last row has a focus handle");
    assert!(last_row.tab_stop);
    assert_eq!(focused(cx, &window), Some(last_row));
}

#[gpui::test]
async fn configure_button_keyboard_action_uses_its_stable_handle(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    let button = window
        .update(cx, |app, window, cx| {
            let button = app
                .focus_handle_for("btn-configure")
                .expect("configure button has a focus handle");
            assert!(button.tab_stop);
            window.focus(&button, cx);
            button
        })
        .expect("window update/read");
    draw(&window, cx);
    assert_eq!(focused(cx, &window), Some(button));

    press(cx, &window, "enter");
    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().state.screen, Screen::Results)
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
            app.session_mut().toggle_uninstalled();
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            assert!(app.focus_handle_for("btn-uninstalled-disclosure").is_some());
            for client in [
                "claude-code",
                "codex",
                "cursor",
                "kilo-code",
                "hermes-agent",
                "workbuddy",
            ] {
                assert!(
                    app.focus_handle_for(&format!("client-uninstalled-{client}"))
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
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.contains("正在验证"))
            );
            // The validating state keeps the spinner and a dimmed label, but
            // the Continue button is gone from the tab order. Six stops reach
            // the field; the seventh wraps to the first sidebar item.
            let first_nav = app
                .focus_handle_for("nav-key")
                .expect("nav-key has a focus handle");
            assert!(first_nav.tab_stop);
        })
        .expect("window update/read");

    keystrokes(cx, &window, "tab tab tab tab tab tab tab");
    let first_nav = window
        .read_with(cx, |app, _| app.focus_handle_for("nav-key"))
        .expect("window update/read")
        .expect("nav-key has a focus handle");
    assert_eq!(focused(cx, &window), Some(first_nav));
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

    keystrokes(cx, &window, "tab tab tab tab tab tab tab");
    let continue_handle = window
        .read_with(cx, |app, _| app.focus_handle_for("btn-demo-token"))
        .expect("window update/read")
        .expect("continue has a focus handle");
    assert_eq!(focused(cx, &window), Some(continue_handle));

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
    let nav_key = window
        .read_with(cx, |app, _| app.focus_handle_for("nav-key"))
        .expect("window update/read")
        .expect("nav-key has a focus handle");
    assert_eq!(focused(cx, &window), Some(nav_key));
}

#[gpui::test]
async fn uninstalled_disclosure_keeps_focus_and_tab_continues(cx: &mut TestAppContext) {
    let session = preview_session(
        Scenario::EmptyMachine,
        Screen::Clients,
        LanguageSetting::Chinese,
    );
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    keystrokes(cx, &window, "tab tab tab tab tab tab");
    let disclosure = window
        .read_with(cx, |app, _| {
            app.focus_handle_for("btn-uninstalled-disclosure")
        })
        .expect("window update/read")
        .expect("disclosure has a stable focus handle");
    assert_eq!(focused(cx, &window), Some(disclosure));

    press(cx, &window, "space");
    draw(&window, cx);

    let disclosure_after = window
        .read_with(cx, |app, _| {
            assert!(app.is_focus_mounted("btn-uninstalled-disclosure"));
            app.focus_handle_for("btn-uninstalled-disclosure")
        })
        .expect("window update/read")
        .expect("disclosure is still mounted after expanding");
    assert_eq!(
        focused(cx, &window),
        Some(disclosure_after),
        "the stable disclosure id keeps focus across expand/collapse"
    );

    keystrokes(cx, &window, "tab");
    let select_all = window
        .read_with(cx, |app, _| app.focus_handle_for("btn-select-all"))
        .expect("window update/read")
        .expect("select-all has a focus handle");
    assert_eq!(
        focused(cx, &window),
        Some(select_all),
        "Tab must move to the next mounted control after the disclosure"
    );
}

#[gpui::test]
async fn tabbing_to_a_below_fold_client_row_scrolls_it_into_view(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::English);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    let handle: gpui::AnyWindowHandle = *window;
    // The default test window is tall enough for the whole list; shrink it so
    // the last row really starts below the fold.
    {
        let visual = gpui::VisualTestContext::from_window(handle, cx);
        visual.simulate_resize(gpui::size(gpui::px(900.), gpui::px(480.)));
    }
    draw(&window, cx);

    keystrokes(
        cx,
        &window,
        "tab tab tab tab tab tab tab tab tab tab tab tab tab tab tab tab",
    );
    let last_row = window
        .read_with(cx, |app, _| {
            app.focus_handle_for("client-row-cherry-studio")
        })
        .expect("window update/read")
        .expect("last row has a focus handle");
    assert_eq!(focused(cx, &window), Some(last_row));

    draw(&window, cx);
    let offset = window
        .read_with(cx, |app, _| app.content_scroll_offset())
        .expect("window update/read");
    assert!(
        offset.y < gpui::px(0.),
        "content must scroll to reveal the focused row, got {offset:?}"
    );

    #[cfg(target_os = "macos")]
    {
        let mut visual = gpui::VisualTestContext::from_window(handle, cx);
        let bounds = visual
            .debug_bounds("client-row-cherry-studio")
            .expect("last row was painted");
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
async fn duplicate_client_results_render_scope_labels(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Results, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            let scopes = app.rendered_result_scopes();
            assert!(
                scopes.iter().any(|scope| scope == "本机"),
                "native scope missing: {scopes:?}"
            );
            assert!(
                scopes.iter().any(|scope| scope.contains("Ubuntu-22.04")),
                "Ubuntu scope missing: {scopes:?}"
            );
            assert!(
                scopes.iter().any(|scope| scope.contains("Debian")),
                "Debian scope missing: {scopes:?}"
            );
        })
        .expect("window update/read");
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

    keystrokes(cx, &window, "tab tab tab tab tab tab tab");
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
        assert!(has_debug_bounds(cx, &window, "btn-continue-loading"));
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

        activate(cx, "btn-demo-token");
        if loading_frame_painted {
            next_frame(cx, &window);
        }
        activate(cx, "nav-settings");
        activate(cx, "nav-key");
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
        activate(cx, "btn-demo-token");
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

#[gpui::test]
async fn empty_selection_disables_configure_and_shows_next_step(cx: &mut TestAppContext) {
    let session = preview_session(Scenario::Full, Screen::Clients, LanguageSetting::Chinese);
    let window = cx.add_window(|_, _| AllotoApp::new(session));
    draw(&window, cx);

    let guidance = window
        .read_with(cx, |app, _| app.session().copy().no_selection_guidance())
        .expect("window update/read");

    window
        .update(cx, |app, _window, cx| {
            app.session_mut().clear_selection();
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);

    window
        .read_with(cx, |app, _| {
            assert_eq!(app.session().selected_target_count(), 0);
            assert!(
                !app.is_focus_mounted("btn-configure"),
                "configure must not be a tab stop with an empty selection"
            );
            assert!(
                app.session()
                    .text_snapshot()
                    .iter()
                    .any(|line| line.as_str() == guidance)
            );
        })
        .expect("window update/read");
    #[cfg(target_os = "macos")]
    {
        assert!(has_debug_bounds(cx, &window, "btn-configure-disabled"));
        assert!(has_debug_bounds(cx, &window, "no-selection-guidance"));
    }

    window
        .update(cx, |app, _window, cx| {
            app.session_mut().select_all_installed();
            cx.notify();
        })
        .expect("window update/read");
    draw(&window, cx);
    window
        .read_with(cx, |app, _| {
            assert!(
                app.is_focus_mounted("btn-configure"),
                "configure returns once a target is selected"
            );
        })
        .expect("window update/read");
}
