//! Drive the real macOS window with real key events.
//!
//! The headless tests replace the platform, so they cannot notice a missing
//! menu bar or a clipboard shape that real macOS never produces. This opens the
//! ordinary window with a synthetic key store, posts native key events to this
//! process only, and checks typing, Command-V and Command-Q.
//!
//! It exits with 0 only when Command-Q ended the application after every other
//! check passed. It never prints the clipboard.
//!
//! The window comes to the front, so somebody using this Mac at the same time
//! can type into it or take the focus away. A check that fails then exits with 2
//! and says so: it proves nothing either way.
//!
//! ```sh
//! cargo run --manifest-path crates/alloto-desktop-ui-harness/Cargo.toml \
//!   --features native-window --example native_window
//! ```
//!
//! With `--expect-paste TEXT` the general clipboard must already hold TEXT, for
//! example after `printf %s TEXT | pbcopy`; Command-V then has to take exactly
//! that many characters.

#[cfg(target_os = "macos")]
#[path = "../../alloto-desktop/src/ui/mod.rs"]
mod ui;

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("native_window: macOS only");
}

#[cfg(target_os = "macos")]
fn main() {
    macos::run();
}

#[cfg(target_os = "macos")]
mod macos {
    use std::process::exit;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Duration;

    use alloto_core::install::Detection;
    use gpui::{AppContext as _, AsyncApp, QuitMode, WindowHandle, WindowOptions};
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSEvent, NSEventModifierFlags, NSEventType};
    use objc2_foundation::{NSPoint, NSString};

    use super::ui::{
        AllotoApp, Language, OrdinaryCore, Screen, UiSession, assets,
        credentials::{KeyEntryStatus, SyntheticCredentials},
    };

    /// Set right before Command-Q, so an early exit is not taken for success.
    static READY_TO_QUIT: AtomicBool = AtomicBool::new(false);
    /// Key presses and clicks on the real keyboard and mouse before the window
    /// opened. The events posted below are not hardware events and do not count.
    static HARDWARE_INPUT: AtomicU32 = AtomicU32::new(0);

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventSourceCounterForEventType(state: i32, event_type: u32) -> u32;
    }

    /// How often the real keyboard or mouse was pressed since login. Only the
    /// count is read, never which key.
    fn hardware_input() -> u32 {
        const HID_SYSTEM_STATE: i32 = 1;
        const LEFT_MOUSE_DOWN: u32 = 1;
        const KEY_DOWN: u32 = 10;
        const FLAGS_CHANGED: u32 = 12;
        [LEFT_MOUSE_DOWN, KEY_DOWN, FLAGS_CHANGED]
            .into_iter()
            // SAFETY: a plain C call that takes two integers by value.
            .map(|kind| unsafe { CGEventSourceCounterForEventType(HID_SYSTEM_STATE, kind) })
            .fold(0, u32::wrapping_add)
    }

    pub fn run() {
        let mut arguments = std::env::args().skip(1);
        let expected_paste = match (arguments.next().as_deref(), arguments.next()) {
            (None, _) => None,
            (Some("--expect-paste"), Some(text)) => Some(text.chars().count()),
            _ => fail("usage: native_window [--expect-paste TEXT]"),
        };
        HARDWARE_INPUT.store(hardware_input(), Ordering::SeqCst);
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(20));
            fail("timed out: Command-Q did not end the application");
        });

        gpui_platform::application()
            .with_assets(assets::UiAssets)
            .with_quit_mode(QuitMode::LastWindowClosed)
            .run(move |cx| {
                assets::install_fonts(cx);
                // macOS sends menu shortcuts only to the active application.
                cx.activate(true);
                cx.on_app_quit(|_| async {
                    if !READY_TO_QUIT.load(Ordering::SeqCst) {
                        fail("the application quit before Command-Q");
                    }
                    println!("native_window: typing, Command-V and Command-Q work");
                })
                .detach();
                let opening = cx.open_window(WindowOptions::default(), |_, cx| {
                    cx.new(|_| AllotoApp::new(session()))
                });
                cx.spawn(async move |cx| match opening.await {
                    Ok(window) => drive(window, expected_paste, cx).await,
                    Err(error) => fail(&format!("no window: {error}")),
                })
                .detach();
            });
    }

    fn session() -> UiSession {
        let core = OrdinaryCore::with_detection(Detection {
            rows: Vec::new(),
            issues: Vec::new(),
            chatgpt_app: None,
        });
        UiSession::new(Box::new(core), Language::English)
            .with_key_entry(Arc::new(SyntheticCredentials::persistent(None)))
    }

    async fn drive(
        window: WindowHandle<AllotoApp>,
        expected_paste: Option<usize>,
        cx: &mut AsyncApp,
    ) {
        pause(cx).await;

        // No click first: the key field is ready at launch.
        for (character, key_code) in [("s", 1), ("k", 40), ("1", 18)] {
            post(character, key_code, NSEventModifierFlags::empty());
        }
        until(cx, |cx| draft_chars(window, cx) >= 3).await;
        pause(cx).await;
        let typed = draft_chars(window, cx);
        if typed != 3 {
            fail_check(&format!("typed 3 characters, the field has {typed}"));
        }

        post("v", 9, NSEventModifierFlags::Command);
        until(cx, |cx| {
            key_entry(window, cx) != (Some(KeyEntryStatus::Idle), 3)
        })
        .await;
        pause(cx).await;
        let (status, pasted) = key_entry(window, cx);
        match expected_paste {
            Some(expected) if pasted != expected => fail_check(&format!(
                "Command-V: expected {expected} characters, the field has {pasted} ({status:?})"
            )),
            // Whatever the clipboard holds, Command-V must have an effect.
            None if pasted == 3 && status == Some(KeyEntryStatus::Idle) => {
                fail_check("Command-V did nothing")
            }
            _ => {}
        }

        post(",", 43, NSEventModifierFlags::Command);
        let settings = |cx: &mut AsyncApp| {
            window
                .update(cx, |app, _, _| {
                    app.session().state.screen == Screen::Settings
                })
                .unwrap_or_else(|_| fail("the window closed"))
        };
        until(cx, settings).await;
        if !settings(cx) {
            fail_check("Command-comma did not open Settings");
        }

        READY_TO_QUIT.store(true, Ordering::SeqCst);
        post("q", 12, NSEventModifierFlags::Command);
    }

    async fn pause(cx: &AsyncApp) {
        cx.background_executor()
            .timer(Duration::from_millis(400))
            .await;
    }

    /// Wait until the condition holds, or give up after about three seconds and
    /// let the check that follows report it.
    async fn until(cx: &mut AsyncApp, holds: impl Fn(&mut AsyncApp) -> bool) {
        for _ in 0..60 {
            if holds(cx) {
                return;
            }
            cx.background_executor()
                .timer(Duration::from_millis(50))
                .await;
        }
    }

    fn key_entry(
        window: WindowHandle<AllotoApp>,
        cx: &mut AsyncApp,
    ) -> (Option<KeyEntryStatus>, usize) {
        window
            .update(cx, |app, _, _| {
                let session = app.session();
                (
                    session.key_entry_status().cloned(),
                    session.key_entry_draft_chars(),
                )
            })
            .unwrap_or_else(|_| fail("the window closed"))
    }

    fn draft_chars(window: WindowHandle<AllotoApp>, cx: &mut AsyncApp) -> usize {
        window
            .update(cx, |app, _, _| app.session().key_entry_draft_chars())
            .unwrap_or_else(|_| fail("the window closed"))
    }

    /// Queue one native key press for this application only. It takes the same
    /// path as a real key: menu shortcuts first, then the window.
    fn post(characters: &str, key_code: u16, modifiers: NSEventModifierFlags) {
        let app = NSApplication::sharedApplication(
            MainThreadMarker::new().expect("the driver runs on the main thread"),
        );
        let window_number = app
            .windows()
            .firstObject()
            .unwrap_or_else(|| fail("no native window"))
            .windowNumber();
        let characters = NSString::from_str(characters);
        for kind in [NSEventType::KeyDown, NSEventType::KeyUp] {
            let event = NSEvent::keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode(
                kind,
                NSPoint::new(0., 0.),
                modifiers,
                0.,
                window_number,
                None,
                &characters,
                &characters,
                false,
                key_code,
            )
            .unwrap_or_else(|| fail("no native key event"));
            app.postEvent_atStart(&event, false);
        }
    }

    /// Fail, unless somebody was using the Mac: then the check proves nothing.
    fn fail_check(message: &str) -> ! {
        let pressed = hardware_input().wrapping_sub(HARDWARE_INPUT.load(Ordering::SeqCst));
        let active = NSApplication::sharedApplication(
            MainThreadMarker::new().expect("the driver runs on the main thread"),
        )
        .isActive();
        if pressed == 0 && active {
            fail(message);
        }
        eprintln!(
            "native_window: inconclusive: {message}; {pressed} real key presses or clicks \
             during the run, window in front: {active}"
        );
        exit(2);
    }

    fn fail(message: &str) -> ! {
        eprintln!("native_window: {message}");
        exit(1);
    }
}
