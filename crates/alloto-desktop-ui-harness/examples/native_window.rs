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
    use std::sync::atomic::{AtomicBool, Ordering};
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

    pub fn run() {
        let mut arguments = std::env::args().skip(1);
        let expected_paste = match (arguments.next().as_deref(), arguments.next()) {
            (None, _) => None,
            (Some("--expect-paste"), Some(text)) => Some(text.chars().count()),
            _ => fail("usage: native_window [--expect-paste TEXT]"),
        };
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
        pause(cx).await;
        let typed = draft_chars(window, cx);
        if typed != 3 {
            fail(&format!("typed 3 characters, the field has {typed}"));
        }

        post("v", 9, NSEventModifierFlags::Command);
        pause(cx).await;
        let (status, pasted) = window
            .update(cx, |app, _, _| {
                let session = app.session();
                (
                    session.key_entry_status().cloned(),
                    session.key_entry_draft_chars(),
                )
            })
            .unwrap_or_else(|_| fail("the window closed"));
        match expected_paste {
            Some(expected) if pasted != expected => fail(&format!(
                "Command-V: expected {expected} characters, the field has {pasted} ({status:?})"
            )),
            // Whatever the clipboard holds, Command-V must have an effect.
            None if pasted == 3 && status == Some(KeyEntryStatus::Idle) => {
                fail("Command-V did nothing")
            }
            _ => {}
        }

        post(",", 43, NSEventModifierFlags::Command);
        pause(cx).await;
        let screen = window
            .update(cx, |app, _, _| app.session().state.screen)
            .unwrap_or_else(|_| fail("the window closed"));
        if screen != Screen::Settings {
            fail("Command-comma did not open Settings");
        }

        READY_TO_QUIT.store(true, Ordering::SeqCst);
        post("q", 12, NSEventModifierFlags::Command);
    }

    async fn pause(cx: &AsyncApp) {
        cx.background_executor()
            .timer(Duration::from_millis(400))
            .await;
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

    fn fail(message: &str) -> ! {
        eprintln!("native_window: {message}");
        exit(1);
    }
}
