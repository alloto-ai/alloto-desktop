//! D0 window scaffold plus the D1 install-status command.
//!
//! The default mode opens one real GPUI window and stays until it is closed.
//! `status` prints a read-only JSON install report and exits without opening a
//! window. `--probe-ready-file` and `--probe-hold-seconds` let a hosted CI job
//! capture the desktop while the app runs. The marker file only gates when to
//! capture. The probe window also paints a product-owned three-color marker
//! row; the CI screenshot validator requires that row in the PNG, so a blank
//! image or an unrelated desktop image fails instead of passing silently. The
//! probe never touches any client or user configuration.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use alloto_core::{CLIENTS, PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
use gpui::prelude::FluentBuilder;
use gpui::{
    App, AppContext, Bounds, Context, IntoElement, ParentElement, QuitMode, Render, Styled,
    TaskExt, TitlebarOptions, Window, WindowBounds, WindowOptions, div, px, rgb, size,
};
use gpui_platform::application;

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
    Help,
}

fn parse_invocation(arguments: &[OsString]) -> Result<Invocation, String> {
    let mut probe = ProbeOptions::default();
    let mut saw_probe_argument = false;
    let mut index = 0;

    while index < arguments.len() {
        let argument = arguments[index]
            .to_str()
            .ok_or_else(|| "argument must be valid Unicode".to_owned())?;
        match argument {
            "--help" | "-h" => return Ok(Invocation::Help),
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
         --probe-ready-file PATH  Write a marker after the frame callback (gates the screenshot; the captured PNG is still validated).\n\
         --probe-hold-seconds N   Exit after N seconds (default {DEFAULT_PROBE_HOLD_SECONDS}).\n\
         --help                   Show this help.\n\
         \n\
         WSL2 inventory is unsupported_or_unverified in this install-only build."
    );
}

/// Keeps CI from hanging if the window or screenshot step fails.
fn arm_probe_shutdown(hold_seconds: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(hold_seconds));
        std::process::exit(0);
    });
}

fn main() {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|argument| argument.as_os_str() == OsStr::new("status"))
    {
        std::process::exit(status_cli::run(&arguments[1..]));
    }

    let invocation = match parse_invocation(&arguments) {
        Ok(invocation) => invocation,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    let probe = match invocation {
        Invocation::Help => {
            print_help();
            return;
        }
        Invocation::Run => None,
        Invocation::Probe(probe) => Some(probe),
    };

    let ready_file = probe.as_ref().and_then(|probe| probe.ready_file.clone());
    let title = if probe.is_some() {
        PROBE_WINDOW_TITLE
    } else {
        WINDOW_TITLE
    };

    if let Some(probe) = probe {
        arm_probe_shutdown(
            probe
                .hold_seconds
                .unwrap_or(DEFAULT_PROBE_HOLD_SECONDS)
                .max(5),
        );
    }

    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(760.0), px(420.0)), cx);
            let window_options = WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some(title.into()),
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

                cx.new(move |_| AllotoDesktop::new(title))
            })
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
