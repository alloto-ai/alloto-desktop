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
#[cfg(target_os = "macos")]
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::time::Duration;

use alloto_core::{CLIENTS, PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
use alloto_desktop::ui::{
    AllotoApp, UiSession,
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
         WSL2 inventory is unsupported_or_unverified in this install-only build."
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

fn open_ordinary_window(
    cx: &mut App,
    ready: Option<UpdateReady>,
    manual_session: Option<UiSession>,
    startup_recovery: Option<StartupRecovery>,
) {
    let bounds = Bounds::centered(None, size(px(1080.0), px(700.0)), cx);
    let window_options = WindowOptions {
        titlebar: Some(TitlebarOptions {
            title: Some(WINDOW_TITLE.into()),
            ..Default::default()
        }),
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        ..Default::default()
    };

    cx.open_window(window_options, move |window, cx| {
        if let Some(ready) = ready {
            arm_update_ready(window, ready);
        }
        if let Some(recovery) = startup_recovery {
            arm_startup_recovery(window, recovery);
        }
        cx.new(move |_| match manual_session {
            Some(session) => AllotoApp::new(session),
            None => ordinary_app(),
        })
    })
    .detach_and_log_err(cx);
}

/// The verified swapped transaction an ordinary new startup may finish only
/// after this ordinary window's first-frame readiness point.
#[cfg(target_os = "macos")]
type StartupRecovery = alloto_desktop::updater::InplaceStartupRecovery;
#[cfg(not(target_os = "macos"))]
struct StartupRecovery;

/// Mirror the helper child's two-frame readiness point: the first callback
/// registers the second; the second runs after the first frame's synchronous
/// draw and present returned. The exact process/txn second-frame event is
/// emitted before any commit initiation, and a journal or flush failure never
/// blocks or closes the ordinary window.
#[cfg(target_os = "macos")]
fn arm_startup_recovery(window: &Window, recovery: StartupRecovery) {
    window.on_next_frame(move |window, _cx| {
        window.on_next_frame(move |_window, _cx| {
            if recovery.mark_second_frame() {
                let _ = recovery.finish();
            }
        });
    });
}

#[cfg(not(target_os = "macos"))]
fn arm_startup_recovery(_: &Window, _: StartupRecovery) {}

/// The private inherited first-window channel from the update helper. The
/// helper only accepts a READY line naming its exact transaction and exact
/// spawned child; anything else leaves the candidate uncommitted.
#[cfg(target_os = "macos")]
struct UpdateReady {
    fd: RawFd,
    txn: String,
}

#[cfg(target_os = "macos")]
fn fd_is_socket(fd: RawFd) -> bool {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat only writes into the owned stat buffer for the live fd.
    let result = unsafe { libc::fstat(fd, &mut stat) };
    result == 0 && (stat.st_mode & libc::S_IFMT) == libc::S_IFSOCK
}

#[cfg(target_os = "macos")]
fn update_ready_target() -> Option<UpdateReady> {
    let fd = std::env::var("ALLOTO_UPDATE_READY_FD")
        .ok()?
        .parse::<i32>()
        .ok()?;
    if fd < 3 || !fd_is_socket(fd) {
        return None;
    }
    let txn = std::env::var("ALLOTO_UPDATE_TXN").ok()?;
    if txn.is_empty()
        || txn.len() > 64
        || !txn
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    #[cfg(feature = "update-test")]
    if std::env::var("ALLOTO_UPDATE_TEST_CASE").as_deref() == Ok("no-ready") {
        return None;
    }
    Some(UpdateReady { fd, txn })
}

/// Signal READY once the exact ordinary window's frame pipeline has started.
///
/// GPUI runs `on_next_frame` callbacks before it draws and presents the current
/// frame, so the first callback only registers a second callback; the second
/// one runs on the following frame, after the first frame's synchronous draw
/// and present for this exact window returned. That is the startup-liveness
/// evidence the helper's readiness timeout waits for: the app reached its
/// windowed main loop. It is not a claim that the pinned renderer proved
/// pixels on screen or exported a drawable presentation event.
#[cfg(target_os = "macos")]
fn arm_update_ready(window: &Window, ready: UpdateReady) {
    window.on_next_frame(move |window, _cx| {
        window.on_next_frame(move |_window, _cx| signal_update_ready(ready));
    });
}

#[cfg(target_os = "macos")]
fn signal_update_ready(ready: UpdateReady) {
    let line = format!("READY {} {}\n", ready.txn, std::process::id());
    let mut bytes = line.as_bytes();
    let mut ok = true;
    while !bytes.is_empty() {
        // SAFETY: the inherited descriptor and the remaining bytes are valid
        // for the requested length; the helper owns the other end.
        let written = unsafe { libc::write(ready.fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            ok = false;
            break;
        }
        if written == 0 {
            ok = false;
            break;
        }
        bytes = &bytes[written as usize..];
    }
    // The same inherited channel carries the startup handoff: the app's own
    // handoff guard owns the descriptor and closes it when the helper's
    // terminal line arrives, so the READY ack only writes and never closes it.
    eprintln!(
        "{}",
        if ok {
            "ALLOTO_UPDATE_WINDOW_READY"
        } else {
            "ALLOTO_UPDATE_WINDOW_READY_FAILED"
        }
    );
}

#[cfg(not(target_os = "macos"))]
struct UpdateReady;

#[cfg(not(target_os = "macos"))]
fn arm_update_ready(_: &Window, _: UpdateReady) {}

fn main() {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    #[cfg(feature = "inplace-update-test")]
    {
        // Every fixture proof entry and helper relaunch that names any of the
        // three case variables must first prove the positive hosted Intel case
        // root and exact installed executable. A launch with none of them (the
        // observer's baseline) still uses the same in-memory synthetic session
        // and attaches no backend, so no preference, credential, Keychain item,
        // real inventory, or network route is reachable in this build either.
        let case_variables_present = [
            "ALLOTO_UPDATE_TEST_ROOT",
            "ALLOTO_UPDATE_TEST_PORT",
            "ALLOTO_UPDATE_TEST_CASE",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some());
        if case_variables_present && !alloto_desktop::updater::update_test_route_available() {
            eprintln!("ALLOTO_UPDATE_TEST_REFUSED stage=guard reason=Guard");
            std::process::exit(2);
        }
        if arguments
            .first()
            .and_then(|argument| argument.to_str())
            .is_some_and(|command| matches!(command, "status" | "configure" | "undo"))
        {
            eprintln!("ALLOTO_UPDATE_TEST_REFUSED stage=guard reason=Command");
            std::process::exit(2);
        }
    }
    #[cfg(target_os = "macos")]
    if !alloto_desktop::updater::accept_inplace_child_handoff() {
        eprintln!("ALLOTO_INPLACE_ERROR reason=child-handoff");
        std::process::exit(2);
    }
    #[cfg(target_os = "macos")]
    let (startup_recovery, recovery_state_seen) = if arguments.is_empty() {
        alloto_desktop::updater::prepare_inplace_startup_recovery()
    } else {
        (None, false)
    };
    #[cfg(not(target_os = "macos"))]
    let (startup_recovery, recovery_state_seen): (Option<StartupRecovery>, bool) = (None, false);
    #[cfg(not(all(target_os = "macos", feature = "inplace-update-test")))]
    let _ = recovery_state_seen;
    #[cfg(all(target_os = "macos", feature = "inplace-update-test"))]
    {
        // The installed-app proof trigger is the ordinary zero-argument launch
        // with the three case variables present. The helper's new child carries
        // the inherited ready descriptor, the restored old child carries
        // ALLOTO_UPDATE_FAILED, and a baseline launch carries no case variable.
        if std::env::var_os("ALLOTO_UPDATE_READY_FD").is_some()
            && std::env::var("ALLOTO_UPDATE_TEST_CASE").as_deref() == Ok("no-ready")
        {
            // The no-ready fixture never paints a window and never emits a
            // READY ack. It stays live in the installed new bundle until the
            // helper's actual 30-second readiness timeout terminates it; it
            // never exits early and never supplies readiness by a timer.
            eprintln!("ALLOTO_UPDATE_TEST_NO_READY");
            loop {
                std::thread::park();
            }
        }
        let case_trigger = arguments.is_empty()
            && std::env::var_os("ALLOTO_UPDATE_TEST_CASE").is_some()
            && std::env::var_os("ALLOTO_UPDATE_READY_FD").is_none()
            && std::env::var_os("ALLOTO_UPDATE_FAILED").is_none()
            && !recovery_state_seen;
        if case_trigger && alloto_desktop::updater::run_update_trial_from_env() == 0 {
            return;
        }
        // A rejected check/download/restart falls through to the ordinary
        // in-memory window so the old installed app stays live and windowed.
    }
    if arguments.first().is_some_and(|argument| {
        argument.as_os_str() == OsStr::new("update-trial")
            || argument.as_os_str() == OsStr::new("--inplace-test")
    }) {
        #[cfg(feature = "inplace-update-test")]
        std::process::exit(alloto_desktop::updater::run_update_trial_from_env());
        #[cfg(not(feature = "inplace-update-test"))]
        {
            eprintln!("update-trial is compiled out of this build");
            std::process::exit(2);
        }
    }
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
    #[cfg(target_os = "macos")]
    let update_ready = if probe_mode {
        None
    } else {
        update_ready_target()
    };
    #[cfg(not(target_os = "macos"))]
    let update_ready = None;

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
                    "UI_FONT_FALLBACK family={} asset={}",
                    ui_assets::SERIF_FAMILY,
                    ui_assets::FONT_PATH
                );
            }

            if probe_mode {
                open_probe_window(cx, ready_file);
            } else {
                open_ordinary_window(cx, update_ready, manual_session, startup_recovery);
            }
            cx.activate(true);
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloto_core::install::{ClientInstall, Detection, SCOPE_NATIVE};
    use alloto_desktop::ui::contract::InstallDetection;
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
        assert!(session.configure().is_none());
        assert!(session.state.results.is_none());
        session.undo_all();
        assert!(session.state.results.is_none());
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
