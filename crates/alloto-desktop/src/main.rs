//! D0 window scaffold plus the D1 install-status command.
//!
//! The default mode opens one real GPUI window and stays until it is closed.
//! `status` prints a read-only JSON install report and exits without opening a
//! window or reading a key. `configure` and `undo` apply a setup request
//! through the reviewed, compile-time-gated core; `configure` reads the key
//! only from a non-interactive standard-input pipe or file after target
//! preflight, and rejects a terminal before any read. A `test-endpoint` build
//! instead requires the shared hosted loopback and disposable-root guard before
//! any inventory, standard input, or setup IO.
//! `--probe-ready-file` and
//! `--probe-hold-seconds` let a hosted CI job capture the desktop while the
//! app runs. The marker file only gates when to capture. The probe window
//! also paints a product-owned three-color marker
//! row; the CI screenshot validator requires that row in the PNG, so a blank
//! image or an unrelated desktop image fails instead of passing silently. The
//! probe never touches any client or user configuration.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use alloto_core::{CLIENTS, PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
use alloto_desktop::ui::{
    AllotoApp, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, UiSession,
    assets::{self as ui_assets, UiAssets},
};
use gpui::prelude::FluentBuilder;
use gpui::{
    App, AppContext, Bounds, Context, IntoElement, ParentElement, QuitMode, Render, Styled,
    TaskExt, TitlebarOptions, Window, WindowBounds, WindowOptions, div, px, rgb, size,
};
use gpui_platform::application;

mod cli;
mod setup_cli;
mod status_cli;

const WINDOW_TITLE: &str = "Alloto Desktop";
const PROBE_WINDOW_TITLE: &str = "Alloto Desktop — D0 probe";
const DEFAULT_PROBE_HOLD_SECONDS: u64 = 30;
const MARKER_BLOCK_WIDTH: f32 = 96.0;
const MARKER_BLOCK_HEIGHT: f32 = 40.0;

fn rgb_from(color: [u8; 3]) -> gpui::Rgba {
    rgb(u32::from_be_bytes([0, color[0], color[1], color[2]]))
}

struct AllotoDesktop {
    title: &'static str,
}

impl AllotoDesktop {
    fn new(title: &'static str) -> Self {
        Self { title }
    }
}

impl Render for AllotoDesktop {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_col()
            .justify_center()
            .items_center()
            .gap_4()
            .bg(rgb_from(WINDOW_BACKGROUND_RGB))
            .text_color(rgb(0xf9fafb))
            .child(div().text_3xl().child(self.title))
            .child(
                div()
                    .text_xl()
                    .text_color(rgb(0x9ca3af))
                    .child("D0 scaffold: no product functionality yet"),
            )
            .when(self.title == PROBE_WINDOW_TITLE, |this| {
                this.child(
                    div()
                        .text_xl()
                        .text_color(rgb(0xfbbf24))
                        .child("Automated CI capture marker below"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_none()
                        .child(
                            div()
                                .w(px(MARKER_BLOCK_WIDTH))
                                .h(px(MARKER_BLOCK_HEIGHT))
                                .bg(rgb_from(PROBE_MARKER_COLORS[0])),
                        )
                        .child(
                            div()
                                .w(px(MARKER_BLOCK_WIDTH))
                                .h(px(MARKER_BLOCK_HEIGHT))
                                .bg(rgb_from(PROBE_MARKER_COLORS[1])),
                        )
                        .child(
                            div()
                                .w(px(MARKER_BLOCK_WIDTH))
                                .h(px(MARKER_BLOCK_HEIGHT))
                                .bg(rgb_from(PROBE_MARKER_COLORS[2])),
                        ),
                )
            })
            .child(div().text_xl().text_color(rgb(0x60a5fa)).child(format!(
                "Target clients registered in code: {}",
                CLIENTS.len()
            )))
    }
}

#[derive(Debug, Default)]
struct ProbeOptions {
    ready_file: Option<PathBuf>,
    hold_seconds: Option<u64>,
}

enum Invocation {
    Run,
    Probe(ProbeOptions),
    /// The manual acceptance window. Only a `test-endpoint` build compiles
    /// this variant; every other build keeps rejecting the argument.
    #[cfg(feature = "test-endpoint")]
    Manual(PathBuf),
    Help,
}

fn parse_invocation(arguments: &[OsString]) -> Result<Invocation, String> {
    let mut probe = ProbeOptions::default();
    let mut saw_probe_argument = false;
    #[cfg(feature = "test-endpoint")]
    let mut manual_root: Option<PathBuf> = None;
    let mut index = 0;

    while index < arguments.len() {
        let argument = arguments[index]
            .to_str()
            .ok_or_else(|| "argument must be valid Unicode".to_owned())?;
        match argument {
            "--help" | "-h" => return Ok(Invocation::Help),
            "--manual-synthetic-home" => {
                #[cfg(not(feature = "test-endpoint"))]
                return Err(format!("unknown argument: {argument}"));
                #[cfg(feature = "test-endpoint")]
                {
                    if manual_root.is_some() || saw_probe_argument {
                        return Err(
                            "--manual-synthetic-home cannot be combined with another launch argument"
                                .to_owned(),
                        );
                    }
                    index += 1;
                    let path = arguments
                        .get(index)
                        .ok_or_else(|| "--manual-synthetic-home needs a path".to_owned())?;
                    manual_root = Some(PathBuf::from(path.as_os_str()));
                }
            }
            "--probe" => saw_probe_argument = true,
            "--probe-ready-file" => {
                index += 1;
                let path = arguments
                    .get(index)
                    .ok_or_else(|| "--probe-ready-file needs a path".to_owned())?;
                probe.ready_file = Some(PathBuf::from(path.as_os_str()));
                saw_probe_argument = true;
            }
            "--probe-hold-seconds" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| "--probe-hold-seconds needs a number".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--probe-hold-seconds value must be valid Unicode".to_owned())?;
                let seconds = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --probe-hold-seconds value: {value}"))?;
                probe.hold_seconds = Some(seconds);
                saw_probe_argument = true;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }

    #[cfg(feature = "test-endpoint")]
    if let Some(path) = manual_root {
        if saw_probe_argument {
            return Err(
                "--manual-synthetic-home cannot be combined with another launch argument"
                    .to_owned(),
            );
        }
        return Ok(Invocation::Manual(path));
    }

    if saw_probe_argument {
        Ok(Invocation::Probe(probe))
    } else {
        Ok(Invocation::Run)
    }
}

fn print_help() {
    println!(
        "Alloto Desktop\n\
         \n\
         Usage: alloto-desktop status\n\
         \x20      alloto-desktop [--probe-ready-file PATH] [--probe-hold-seconds N]\n\
         \n\
         status                   Print one read-only JSON install report and exit; no window.\n\
         configure, undo          Configure or undo a supported native client; no window.\n\
         configure --key-stdin    Read the key from a non-interactive pipe or file only; a terminal is rejected before any read.\n\
         --probe-ready-file PATH  Write a marker after the frame callback (gates the screenshot; the captured PNG is still validated).\n\
         --probe-hold-seconds N   Exit after N seconds (default {DEFAULT_PROBE_HOLD_SECONDS}).\n\
         --help                   Show this help.\n\
         \n\
         On Windows, status lists command-line clients inside running WSL2 distributions from a\n\
         bounded check (cold invocations wait for it) and shows last-seen rows for stopped ones;\n\
         a stopped distribution is never started by status or rescan. WSL2 Replace/Undo only\n\
         acts on the named client + distribution row, and the explicit configure/undo --wsl CLI\n\
         entry may start that named registered distribution; WSL2 setup remains a local candidate\n\
         until the separate windows-2025 acceptance has actually passed."
    );
    #[cfg(feature = "test-endpoint")]
    println!(
        "\
         \n\
         --manual-synthetic-home R  Manual acceptance window against the exact validated synthetic root R;\n\
         \x20                         reaches only the fixed 127.0.0.1:{} loopback fixture. Bad arguments or\n\
         \x20                         environment exit before any inventory, key, preference, store, or network.",
        alloto_desktop::ui::ordinary::MANUAL_WINDOW_PORT
    );
}

/// Setup commands own a JSON contract, so they are routed before the window
/// and the probe parser.
fn is_setup_command(arguments: &[OsString]) -> bool {
    arguments.first().is_some_and(|argument| {
        argument.as_os_str() == OsStr::new("configure")
            || argument.as_os_str() == OsStr::new("undo")
    })
}

/// Keeps CI from hanging if the window or screenshot step fails.
fn arm_probe_shutdown(hold_seconds: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(hold_seconds));
        std::process::exit(0);
    });
}

fn ordinary_session() -> UiSession {
    // Real install evidence only. The demo token, fake status, and fake writes
    // stay in the explicitly marked preview example and the tests.
    //
    // The product updater attaches only when this build has a trusted key (or
    // the explicitly gated hosted test seam does); otherwise the session is
    // returned unchanged and every update control stays unavailable.
    alloto_desktop::updater::attach_ordinary(alloto_desktop::ui::ordinary::ordinary_session())
}

fn ordinary_app() -> AllotoApp {
    AllotoApp::new(ordinary_session())
}

fn open_probe_window(cx: &mut App, ready_file: Option<PathBuf>) {
    let bounds = Bounds::centered(None, size(px(760.0), px(420.0)), cx);
    let window_options = WindowOptions {
        titlebar: Some(TitlebarOptions {
            title: Some(PROBE_WINDOW_TITLE.into()),
            ..Default::default()
        }),
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        ..Default::default()
    };

    cx.open_window(window_options, move |window, cx| {
        if let Some(path) = ready_file {
            window.on_next_frame(move |_, _| {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let content = format!(
                    "alloto-desktop probe marker\nframe_callback=observed\n\
                     capture=only\nvisual_check=required\nos={}\narch={}\n",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
                match fs::write(&path, content) {
                    Ok(()) => eprintln!(
                        "PROBE_FRAME_CALLBACK path={} capture=only visual_check=required",
                        path.display()
                    ),
                    Err(error) => eprintln!(
                        "PROBE_MARKER_WRITE_FAILED path={} error={error}",
                        path.display()
                    ),
                }
            });
        }

        cx.new(|_| AllotoDesktop::new(PROBE_WINDOW_TITLE))
    })
    .detach_and_log_err(cx);
}

/// Enforced minimum for the ordinary window. Shared with the headless layout
/// harness so the supported 760x480 smaller-screen layout stays reachable.
fn ordinary_window_min_size() -> gpui::Size<gpui::Pixels> {
    size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))
}

fn open_ordinary_window(cx: &mut App, manual_session: Option<UiSession>) {
    let bounds = Bounds::centered(None, size(px(1080.0), px(700.0)), cx);
    let window_options = WindowOptions {
        titlebar: Some(alloto_desktop::ui::titlebar(WINDOW_TITLE)),
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(ordinary_window_min_size()),
        ..Default::default()
    };

    cx.open_window(window_options, move |_window, cx| {
        cx.new(move |_| match manual_session {
            Some(session) => AllotoApp::new(session),
            None => ordinary_app(),
        })
    })
    .detach_and_log_err(cx);
}

fn main() {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|argument| argument.as_os_str() == OsStr::new("status"))
    {
        std::process::exit(status_cli::run(&arguments[1..]));
    }

    if is_setup_command(&arguments) {
        std::process::exit(setup_cli::run(&arguments));
    }

    let invocation = match parse_invocation(&arguments) {
        Ok(invocation) => invocation,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    let (probe, manual_session) = match invocation {
        Invocation::Help => {
            print_help();
            return;
        }
        Invocation::Run => (None, None),
        Invocation::Probe(probe) => (Some(probe), None),
        #[cfg(feature = "test-endpoint")]
        Invocation::Manual(path) => {
            // The shared root/environment proof runs before the GPUI app, any
            // install inventory read, any key read, a preference or credential
            // store, or a network request. A refusal exits; there is no
            // fallback to the hosted or production launch.
            match alloto_desktop::ui::ordinary::manual_window_session(&path) {
                Ok(session) => (None, Some(session)),
                Err(error) => {
                    eprintln!("manual window launch refused: {:?}", error.code);
                    std::process::exit(1);
                }
            }
        }
    };

    let probe_mode = probe.is_some();
    let ready_file = probe.as_ref().and_then(|probe| probe.ready_file.clone());

    if let Some(probe) = probe {
        arm_probe_shutdown(
            probe
                .hold_seconds
                .unwrap_or(DEFAULT_PROBE_HOLD_SECONDS)
                .max(5),
        );
    }

    application()
        .with_assets(UiAssets)
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            if !ui_assets::install_fonts(cx) {
                eprintln!(
                    "UI_FONT_FALLBACK families={},{}",
                    ui_assets::SANS_FAMILY,
                    ui_assets::MONO_FAMILY
                );
            }

            if probe_mode {
                open_probe_window(cx, ready_file);
            } else {
                open_ordinary_window(cx, manual_session);
            }
            cx.activate(true);
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloto_core::install::{ClientInstall, Detection, SCOPE_NATIVE};
    use alloto_desktop::ui::contract::{ClientId, InstallDetection, Target};
    use alloto_desktop::ui::{KeyState, Language, LanguageSetting, Scope, Screen, UpdateState};

    fn fixture_detection() -> Detection {
        let installed = ["claude-code", "codex"];
        Detection {
            rows: CLIENTS
                .iter()
                .map(|client| ClientInstall {
                    client_id: client.id.to_owned(),
                    scope: SCOPE_NATIVE.to_owned(),
                    installed: installed.contains(&client.id),
                })
                .collect(),
            issues: Vec::new(),
            chatgpt_app: None,
        }
    }

    #[test]
    fn ordinary_launch_shows_real_state_without_fake_data_or_demo_logic() {
        // Drive the same ordinary mapping with a fixture instead of this host's
        // inventory, so the test is deterministic on every runner.
        let mut app = AllotoApp::new(
            alloto_desktop::ui::ordinary::ordinary_session_with_detection(
                fixture_detection(),
                Language::Chinese,
            ),
        );
        assert!(!app.shows_demo_badge());

        let session = app.session();
        assert!(!session.state.simulated);
        assert_eq!(session.state.screen, Screen::Key);
        assert_eq!(session.state.language_setting, LanguageSetting::System);
        assert!(session.state.key_state == KeyState::Missing);
        assert!(session.masked_key().is_none());
        assert!(session.state.status.backups.is_empty());
        assert!(session.state.results.is_none());
        assert!(session.state.settings.last_sync.is_none());
        assert_eq!(session.state.settings.update, UpdateState::Idle);
        assert_eq!(session.state.status.outcomes.len(), 0);
        assert_eq!(
            session.state.status.install_detection,
            InstallDetection::Supported,
            "a complete fixture must not report a partial scan"
        );

        // The client rows come from the detection fixture through the same
        // mapping the ordinary core uses, not from a second live scan.
        assert_eq!(session.state.status.clients.len(), CLIENTS.len());
        for (status, client) in session.state.status.clients.iter().zip(CLIENTS) {
            assert_eq!(status.client.as_str(), client.id);
            assert_eq!(
                status.installed,
                matches!(client.id, "claude-code" | "codex")
            );
            assert_eq!(status.scopes, vec![Scope::Native]);
        }

        // No demo success and no fabricated write result are reachable.
        let session = app.session_mut();
        assert!(session.use_demo_token().is_err());
        assert!(session.masked_key().is_none());
        assert!(
            session
                .write_target(&Target::native(ClientId::from_static("claude-code")))
                .is_none()
        );
        assert!(session.state.results.is_none());
        session.undo_all();
        assert!(session.state.results.is_none());
    }

    #[test]
    fn ordinary_window_enforces_the_shared_supported_minimum() {
        let minimum = ordinary_window_min_size();
        assert_eq!(minimum.width, px(MIN_WINDOW_WIDTH));
        assert_eq!(minimum.height, px(MIN_WINDOW_HEIGHT));
        assert_eq!((MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT), (760.0, 480.0));
    }

    #[test]
    fn setup_commands_route_before_the_probe_parser() {
        assert!(is_setup_command(&[OsString::from("configure")]));
        assert!(is_setup_command(&[OsString::from("undo")]));
        assert!(!is_setup_command(&[]));
        assert!(!is_setup_command(&[OsString::from("status")]));
        assert!(!is_setup_command(&[
            OsString::from("--probe-ready-file"),
            OsString::from("marker.txt"),
        ]));
    }

    #[test]
    fn probe_arguments_stay_on_the_probe_path() {
        assert!(matches!(parse_invocation(&[]), Ok(Invocation::Run)));

        let arguments = [
            OsString::from("--probe-ready-file"),
            OsString::from("marker.txt"),
            OsString::from("--probe-hold-seconds"),
            OsString::from("25"),
        ];
        match parse_invocation(&arguments) {
            Ok(Invocation::Probe(probe)) => {
                assert_eq!(
                    probe.ready_file.as_deref(),
                    Some(std::path::Path::new("marker.txt"))
                );
                assert_eq!(probe.hold_seconds, Some(25));
            }
            _ => panic!("probe arguments must select the probe path"),
        }
    }

    #[test]
    #[cfg(not(feature = "test-endpoint"))]
    fn manual_home_argument_does_not_exist_in_a_production_build() {
        // The default build keeps its unknown-argument path and never gains a
        // manual or endpoint override.
        assert!(
            parse_invocation(&[
                OsString::from("--manual-synthetic-home"),
                OsString::from("/tmp/alloto-installed-smoke-Ab12cd"),
            ])
            .is_err()
        );
    }

    #[test]
    #[cfg(feature = "test-endpoint")]
    fn manual_home_argument_is_exclusive_and_requires_a_path() {
        let path = std::path::PathBuf::from("/tmp/alloto-installed-smoke-Ab12cd");
        match parse_invocation(&[
            OsString::from("--manual-synthetic-home"),
            path.clone().into_os_string(),
        ]) {
            Ok(Invocation::Manual(parsed)) => assert_eq!(parsed, path),
            _ => panic!("the manual argument must select the manual launch"),
        }
        assert!(parse_invocation(&[OsString::from("--manual-synthetic-home")]).is_err());
        assert!(
            parse_invocation(&[
                OsString::from("--manual-synthetic-home"),
                path.into_os_string(),
                OsString::from("--probe"),
            ])
            .is_err()
        );
    }
}
