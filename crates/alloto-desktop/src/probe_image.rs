//! Fail-closed checks for the D0 hosted-runner screenshot.
//!
//! The probe window paints three product-owned marker blocks. A captured PNG
//! only passes when the validator finds all three colors, on one row, in the
//! documented order, plus enough of the probe window background to show that
//! the marker was not a stray wallpaper pattern. The check never assumes a
//! particular desktop resolution or window position.

use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::path::Path;

use alloto_core::{PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};

/// Per-channel tolerance for matching painted colors after screenshot capture.
pub const COLOR_TOLERANCE: u8 = 12;
/// The macOS 15 Intel hosted display profile paints the cyan marker as
/// `[13, 229, 255]` instead of `[0, 229, 255]`. Accept that one extra red step
/// only for the cyan marker; the background and the other markers keep
/// `COLOR_TOLERANCE` unchanged.
const CYAN_MARKER_RED_TOLERANCE: u8 = 13;
/// Minimum exact-ish background pixels required from the probe window.
pub const MIN_BACKGROUND_PIXELS: u64 = 5_000;
/// Minimum pixels required for each marker block.
pub const MIN_MARKER_PIXELS: u64 = 1_000;
/// Minimum marker bounding-box width in image pixels.
pub const MIN_MARKER_WIDTH: u32 = 24;
/// Minimum marker bounding-box height in image pixels.
pub const MIN_MARKER_HEIGHT: u32 = 12;
/// Maximum horizontal gap between adjacent marker bounding boxes.
pub const MAX_MARKER_GAP_PX: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColorStats {
    pub count: u64,
    pub min_x: u32,
    pub max_x: u32,
    pub min_y: u32,
    pub max_y: u32,
}

impl ColorStats {
    fn empty() -> Self {
        Self {
            count: 0,
            min_x: u32::MAX,
            max_x: 0,
            min_y: u32::MAX,
            max_y: 0,
        }
    }

    pub fn width(&self) -> u32 {
        if self.count == 0 {
            0
        } else {
            self.max_x - self.min_x + 1
        }
    }

    pub fn height(&self) -> u32 {
        if self.count == 0 {
            0
        } else {
            self.max_y - self.min_y + 1
        }
    }
}

#[derive(Debug)]
pub struct ProbeImage {
    width: u32,
    height: u32,
    pixels: Vec<[u8; 3]>,
}

impl ProbeImage {
    /// Decode any 8/16-bit PNG (including indexed and alpha variants).
    pub fn decode_png(mut reader: impl Read + Seek) -> Result<Self, String> {
        let mut decoder = png::Decoder::new(BufReader::new(&mut reader));
        decoder.set_transformations(png::Transformations::normalize_to_color8());
        let mut png_reader = decoder
            .read_info()
            .map_err(|error| format!("could not read PNG header: {error}"))?;
        let buffer_size = png_reader
            .output_buffer_size()
            .ok_or_else(|| "PNG output buffer is too large".to_owned())?;
        let mut buffer = vec![0_u8; buffer_size];
        let info = png_reader
            .next_frame(&mut buffer)
            .map_err(|error| format!("could not decode PNG: {error}"))?;
        if info.bit_depth != png::BitDepth::Eight {
            return Err(format!(
                "unsupported PNG bit depth after normalization: {:?}",
                info.bit_depth
            ));
        }

        let data = &buffer[..info.buffer_size()];
        let pixel_count = info.width as usize * info.height as usize;
        let mut pixels = Vec::with_capacity(pixel_count);

        match info.color_type {
            png::ColorType::Rgb => {
                for chunk in data.as_chunks::<3>().0 {
                    pixels.push([chunk[0], chunk[1], chunk[2]]);
                }
            }
            png::ColorType::Rgba => {
                for chunk in data.as_chunks::<4>().0 {
                    pixels.push([chunk[0], chunk[1], chunk[2]]);
                }
            }
            png::ColorType::Grayscale => {
                for &value in data {
                    pixels.push([value, value, value]);
                }
            }
            png::ColorType::GrayscaleAlpha => {
                for chunk in data.as_chunks::<2>().0 {
                    pixels.push([chunk[0], chunk[0], chunk[0]]);
                }
            }
            other => {
                return Err(format!(
                    "unsupported PNG color type after normalization: {other:?}"
                ));
            }
        }

        if pixels.len() != pixel_count {
            return Err(format!(
                "decoded {} pixels but expected {pixel_count}",
                pixels.len()
            ));
        }

        Ok(Self {
            width: info.width,
            height: info.height,
            pixels,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn color_stats(&self, color: [u8; 3], tolerance: u8) -> ColorStats {
        self.stats_matching(|pixel| color_matches(pixel, color, tolerance))
    }

    fn marker_color_stats(&self, marker_index: usize, color: [u8; 3]) -> ColorStats {
        self.stats_matching(|pixel| marker_color_matches(pixel, marker_index, color))
    }

    fn stats_matching(&self, mut matches: impl FnMut([u8; 3]) -> bool) -> ColorStats {
        let mut stats = ColorStats::empty();
        for (index, pixel) in self.pixels.iter().enumerate() {
            if matches(*pixel) {
                let x = (index % self.width as usize) as u32;
                let y = (index / self.width as usize) as u32;
                stats.count += 1;
                stats.min_x = stats.min_x.min(x);
                stats.max_x = stats.max_x.max(x);
                stats.min_y = stats.min_y.min(y);
                stats.max_y = stats.max_y.max(y);
            }
        }
        stats
    }
}

fn color_matches(pixel: [u8; 3], color: [u8; 3], tolerance: u8) -> bool {
    pixel
        .iter()
        .zip(color)
        .all(|(&actual, expected)| actual.abs_diff(expected) <= tolerance)
}

fn marker_color_matches(pixel: [u8; 3], marker_index: usize, color: [u8; 3]) -> bool {
    pixel
        .iter()
        .zip(color)
        .enumerate()
        .all(|(channel, (&actual, expected))| {
            let tolerance = if marker_index == 0 && channel == 0 {
                CYAN_MARKER_RED_TOLERANCE
            } else {
                COLOR_TOLERANCE
            };
            actual.abs_diff(expected) <= tolerance
        })
}

/// Validate that the image shows the D0 probe window and its marker row.
pub fn validate_probe_image(image: &ProbeImage) -> Result<(), String> {
    let background = image.color_stats(WINDOW_BACKGROUND_RGB, COLOR_TOLERANCE);
    if background.count < MIN_BACKGROUND_PIXELS {
        return Err(format!(
            "probe window background not found: {} pixels within tolerance, need at least {MIN_BACKGROUND_PIXELS}",
            background.count
        ));
    }

    let mut markers = Vec::with_capacity(PROBE_MARKER_COLORS.len());
    for (index, color) in PROBE_MARKER_COLORS.iter().copied().enumerate() {
        let stats = image.marker_color_stats(index, color);
        if stats.count < MIN_MARKER_PIXELS {
            return Err(format!(
                "marker color {index} {color:?} not found: {} pixels, need at least {MIN_MARKER_PIXELS}",
                stats.count
            ));
        }
        if stats.width() < MIN_MARKER_WIDTH || stats.height() < MIN_MARKER_HEIGHT {
            return Err(format!(
                "marker color {index} {color:?} is too small: {}x{} pixels, need at least {MIN_MARKER_WIDTH}x{MIN_MARKER_HEIGHT}",
                stats.width(),
                stats.height()
            ));
        }
        markers.push(stats);
    }

    let overlap_top = markers.iter().map(|stats| stats.min_y).max().unwrap_or(0);
    let overlap_bottom = markers.iter().map(|stats| stats.max_y).min().unwrap_or(0);
    if overlap_top > overlap_bottom {
        return Err("marker colors are not painted on the same row".to_owned());
    }
    let smallest_height = markers
        .iter()
        .map(|stats| stats.height())
        .min()
        .unwrap_or(0);
    let overlap_height = overlap_bottom - overlap_top + 1;
    if overlap_height * 2 < smallest_height {
        return Err(format!(
            "marker colors overlap by only {overlap_height} rows; they are not the probe marker row"
        ));
    }

    for (index, pair) in markers.windows(2).enumerate() {
        let left = pair[0];
        let right = pair[1];
        if left.max_x >= right.min_x {
            return Err(format!(
                "marker colors {} and {} are out of order or overlapping",
                index,
                index + 1
            ));
        }
        let gap = right.min_x - left.max_x - 1;
        if gap > MAX_MARKER_GAP_PX {
            return Err(format!(
                "marker colors {} and {} are {gap} pixels apart, more than {MAX_MARKER_GAP_PX}",
                index,
                index + 1
            ));
        }
    }

    Ok(())
}

pub fn validate_probe_png(path: &Path) -> Result<(), String> {
    let file = File::open(path)
        .map_err(|error| format!("could not open screenshot {}: {error}", path.display()))?;
    let image = ProbeImage::decode_png(file)?;
    validate_probe_image(&image).map_err(|error| {
        format!(
            "{} does not show the D0 probe window: {error}",
            path.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;

    const TEST_WIDTH: u32 = 320;
    const TEST_HEIGHT: u32 = 200;

    fn encode_rgb(width: u32, height: u32, pixels: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut bytes, width, height);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().expect("write PNG header");
            writer.write_image_data(pixels).expect("write PNG pixels");
        }
        bytes
    }

    fn background() -> Vec<u8> {
        let mut pixels = vec![0_u8; (TEST_WIDTH * TEST_HEIGHT * 3) as usize];
        for chunk in pixels.as_chunks_mut::<3>().0 {
            chunk.copy_from_slice(&WINDOW_BACKGROUND_RGB);
        }
        pixels
    }

    fn paint_block(
        pixels: &mut [u8],
        x_start: u32,
        y_start: u32,
        width: u32,
        height: u32,
        color: [u8; 3],
    ) {
        for y in y_start..(y_start + height) {
            for x in x_start..(x_start + width) {
                let offset = ((y * TEST_WIDTH + x) * 3) as usize;
                pixels[offset..offset + 3].copy_from_slice(&color);
            }
        }
    }

    fn probe_image_with_markers(colors: [[u8; 3]; 3]) -> ProbeImage {
        let mut pixels = background();
        for (index, color) in colors.into_iter().enumerate() {
            paint_block(&mut pixels, 40 + (index as u32) * 48, 80, 48, 32, color);
        }
        ProbeImage::decode_png(Cursor::new(encode_rgb(TEST_WIDTH, TEST_HEIGHT, &pixels)))
            .expect("decode synthetic probe image")
    }

    fn probe_image() -> ProbeImage {
        probe_image_with_markers(PROBE_MARKER_COLORS)
    }

    #[test]
    fn marker_row_passes() {
        validate_probe_image(&probe_image()).expect("marker row should pass");
    }

    // Exact marker centers sampled from the macOS 15 Intel hosted screenshot:
    // only the cyan marker's red channel is shifted, by 13.
    #[test]
    fn intel_cyan_red_shift_passes() {
        let mut colors = PROBE_MARKER_COLORS;
        colors[0] = [13, 229, 255];
        validate_probe_image(&probe_image_with_markers(colors))
            .expect("the observed macOS 15 Intel marker row should pass");
    }

    #[test]
    fn intel_cyan_red_shift_is_bounded() {
        let mut colors = PROBE_MARKER_COLORS;
        colors[0] = [14, 229, 255];
        let error = validate_probe_image(&probe_image_with_markers(colors))
            .expect_err("a red shift beyond the observed cyan delta must fail");
        assert!(error.contains("marker color 0"), "{error}");
    }

    #[test]
    fn intel_cyan_red_tolerance_is_scoped_to_cyan() {
        let mut colors = PROBE_MARKER_COLORS;
        colors[2] = [13, 255, 102];
        let error = validate_probe_image(&probe_image_with_markers(colors))
            .expect_err("the wider red tolerance must not apply to the green marker");
        assert!(error.contains("marker color 2"), "{error}");
    }

    #[test]
    fn blank_image_fails() {
        let pixels = vec![0xff_u8; (TEST_WIDTH * TEST_HEIGHT * 3) as usize];
        let image =
            ProbeImage::decode_png(Cursor::new(encode_rgb(TEST_WIDTH, TEST_HEIGHT, &pixels)))
                .expect("decode blank image");
        let error = validate_probe_image(&image).expect_err("blank image must fail");
        assert!(error.contains("background"), "{error}");
    }

    #[test]
    fn unrelated_desktop_image_fails() {
        let mut pixels = vec![0_u8; (TEST_WIDTH * TEST_HEIGHT * 3) as usize];
        for (index, chunk) in pixels.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            let x = index % TEST_WIDTH as usize;
            let y = index / TEST_WIDTH as usize;
            chunk.copy_from_slice(&[(x % 251) as u8, (y % 251) as u8, ((x + y) % 251) as u8]);
        }
        let image =
            ProbeImage::decode_png(Cursor::new(encode_rgb(TEST_WIDTH, TEST_HEIGHT, &pixels)))
                .expect("decode desktop image");
        let error = validate_probe_image(&image).expect_err("unrelated image must fail");
        assert!(
            error.contains("marker") || error.contains("background"),
            "{error}"
        );
    }

    #[test]
    fn missing_marker_color_fails() {
        let mut pixels = background();
        for (index, color) in PROBE_MARKER_COLORS.iter().copied().take(2).enumerate() {
            paint_block(&mut pixels, 40 + (index as u32) * 48, 80, 48, 32, color);
        }
        let image =
            ProbeImage::decode_png(Cursor::new(encode_rgb(TEST_WIDTH, TEST_HEIGHT, &pixels)))
                .expect("decode partial marker image");
        let error = validate_probe_image(&image).expect_err("missing marker must fail");
        assert!(error.contains("marker color 2"), "{error}");
    }

    #[test]
    fn marker_out_of_order_fails() {
        let mut pixels = background();
        let order = [
            PROBE_MARKER_COLORS[1],
            PROBE_MARKER_COLORS[0],
            PROBE_MARKER_COLORS[2],
        ];
        for (index, color) in order.into_iter().enumerate() {
            paint_block(&mut pixels, 40 + (index as u32) * 48, 80, 48, 32, color);
        }
        let image =
            ProbeImage::decode_png(Cursor::new(encode_rgb(TEST_WIDTH, TEST_HEIGHT, &pixels)))
                .expect("decode out-of-order marker image");
        let error = validate_probe_image(&image).expect_err("out-of-order marker must fail");
        assert!(error.contains("out of order"), "{error}");
    }

    // Run with ALLOTO_PROBE_FIXTURE_DIR=<downloaded artifact directory> to
    // check the real hosted-runner PNGs. CI has no fixture directory and skips
    // this test; the synthetic tests above remain the always-on coverage.
    #[test]
    fn real_hosted_runner_pngs_contain_the_probe_window() {
        let Some(dir) = std::env::var_os("ALLOTO_PROBE_FIXTURE_DIR") else {
            eprintln!("skipping: ALLOTO_PROBE_FIXTURE_DIR is not set");
            return;
        };
        let mut paths = Vec::new();
        collect_pngs(Path::new(&dir), &mut paths);
        assert!(
            paths.len() >= 3,
            "expected at least three real probe PNGs under {}, found {}",
            Path::new(&dir).display(),
            paths.len()
        );
        for path in paths {
            let file = File::open(&path).expect("open real fixture");
            let image = ProbeImage::decode_png(file).expect("decode real fixture");
            let stats = image.color_stats(WINDOW_BACKGROUND_RGB, COLOR_TOLERANCE);
            assert!(
                stats.count >= MIN_BACKGROUND_PIXELS,
                "{} has only {} probe background pixels",
                path.display(),
                stats.count
            );
        }
    }

    fn collect_pngs(dir: &Path, paths: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_pngs(&path, paths);
            } else if path.extension().is_some_and(|extension| extension == "png") {
                paths.push(path);
            }
        }
    }
}
