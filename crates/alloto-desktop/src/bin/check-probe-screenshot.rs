//! Validate a D0 hosted-runner screenshot.
//!
//! Usage: check-probe-screenshot <screenshot.png>
//!
//! Exits 0 only when the PNG contains the probe window background and the
//! three product-owned marker blocks. A blank image, a screenshot of another
//! desktop, or a probe window that never painted all fail.

use std::path::PathBuf;
use std::process::ExitCode;

use alloto_core::{PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
use alloto_desktop::probe_image::{
    COLOR_TOLERANCE, MIN_BACKGROUND_PIXELS, MIN_MARKER_PIXELS, ProbeImage, validate_probe_image,
};

fn main() -> ExitCode {
    let Some(path) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: check-probe-screenshot <screenshot.png>");
        return ExitCode::from(2);
    };

    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("could not open {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    let image = match ProbeImage::decode_png(file) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("could not decode {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{}: {}x{} pixels",
        path.display(),
        image.width(),
        image.height()
    );
    let background = image.color_stats(WINDOW_BACKGROUND_RGB, COLOR_TOLERANCE);
    println!(
        "background {WINDOW_BACKGROUND_RGB:?}: {} pixels (need {MIN_BACKGROUND_PIXELS})",
        background.count
    );
    for (index, color) in PROBE_MARKER_COLORS.iter().copied().enumerate() {
        let stats = image.color_stats(color, COLOR_TOLERANCE);
        println!(
            "marker {index} {color:?}: {} pixels, bbox {}x{} at ({}, {}) (need {MIN_MARKER_PIXELS} pixels)",
            stats.count,
            stats.width(),
            stats.height(),
            stats.min_x,
            stats.min_y
        );
    }

    match validate_probe_image(&image) {
        Ok(()) => {
            println!("PASS: probe window and marker row are visible");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("FAIL: {error}");
            ExitCode::FAILURE
        }
    }
}
