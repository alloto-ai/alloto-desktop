//! Fail-closed checks for the D0 hosted-runner screenshot.
//!
//! The probe window paints three product-owned marker blocks. A captured PNG
//! only passes when the validator finds all three colors, on one row, in the
//! documented order, plus enough of the probe window background to show that
//! the marker was not a stray wallpaper pattern. The check never assumes a
//! particular desktop resolution or window position.
//!
//! A display color profile can change a saturated marker's chroma and value
//! while keeping its hue. When one exact marker color is absent, the validator
//! accepts a strongly colored block of the same hue in that marker's slot: the
//! block must be on the row of an exact neighboring marker and within the
//! documented gap and size, so a blank, off-layout, or missing block still
//! fails.

use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::path::Path;

use alloto_core::{PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};

/// Per-channel tolerance for matching painted colors after screenshot capture.
pub const COLOR_TOLERANCE: u8 = 12;
/// Hue window for a color-profile-shifted marker. The window is smaller than
/// half the closest pair of marker hues, so the marker hue windows do not
/// overlap and a shifted block cannot be mistaken for a neighboring color.
pub const PROFILE_HUE_TOLERANCE_DEGREES: f32 = 20.0;
/// Minimum channel spread for a color-profile-shifted marker. Background and
/// washed-out pixels are not strongly colored enough to be the marker.
pub const PROFILE_MIN_CHANNEL_SPREAD: u8 = 96;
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

    fn record(&mut self, x: u32, y: u32) {
        self.count += 1;
        self.min_x = self.min_x.min(x);
        self.max_x = self.max_x.max(x);
        self.min_y = self.min_y.min(y);
        self.max_y = self.max_y.max(y);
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
        let mut stats = ColorStats::empty();
        for (index, pixel) in self.pixels.iter().enumerate() {
            if color_matches(*pixel, color, tolerance) {
                let x = (index % self.width as usize) as u32;
                let y = (index / self.width as usize) as u32;
                stats.record(x, y);
            }
        }
        stats
    }

    fn color_profile_stats(
        &self,
        expected: [u8; 3],
        x_start: u32,
        x_end: u32,
        y_start: u32,
        y_end: u32,
    ) -> ColorStats {
        let mut stats = ColorStats::empty();
        let x_start = x_start.min(self.width);
        let x_end = x_end.min(self.width);
        let y_start = y_start.min(self.height);
        let y_end = y_end.min(self.height);

        for y in y_start..y_end {
            let row = y as usize * self.width as usize;
            for x in x_start..x_end {
                let pixel = self.pixels[row + x as usize];
                if color_profile_matches(pixel, expected) {
                    stats.record(x, y);
                }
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

fn channel_spread(pixel: [u8; 3]) -> u8 {
    let max = pixel[0].max(pixel[1]).max(pixel[2]);
    let min = pixel[0].min(pixel[1]).min(pixel[2]);
    max - min
}

fn hue_degrees(pixel: [u8; 3]) -> f32 {
    let red = f32::from(pixel[0]) / 255.0;
    let green = f32::from(pixel[1]) / 255.0;
    let blue = f32::from(pixel[2]) / 255.0;
    let max = red.max(green).max(blue);
    let min = red.min(green).min(blue);
    let delta = max - min;
    if delta == 0.0 {
        return 0.0;
    }

    let hue = if max == red {
        60.0 * (((green - blue) / delta) % 6.0)
    } else if max == green {
        60.0 * ((blue - red) / delta + 2.0)
    } else {
        60.0 * ((red - green) / delta + 4.0)
    };
    hue.rem_euclid(360.0)
}

fn color_profile_matches(pixel: [u8; 3], expected: [u8; 3]) -> bool {
    if channel_spread(pixel) < PROFILE_MIN_CHANNEL_SPREAD {
        return false;
    }
    let delta = (hue_degrees(pixel) - hue_degrees(expected)).abs();
    delta.min(360.0 - delta) <= PROFILE_HUE_TOLERANCE_DEGREES
}

fn marker_stats_are_complete(stats: &ColorStats) -> bool {
    stats.count >= MIN_MARKER_PIXELS
        && stats.width() >= MIN_MARKER_WIDTH
        && stats.height() >= MIN_MARKER_HEIGHT
}

fn profile_shifted_marker_stats(
    image: &ProbeImage,
    index: usize,
    exact_markers: &[ColorStats],
) -> Option<ColorStats> {
    let left = index
        .checked_sub(1)
        .and_then(|left| exact_markers.get(left))
        .filter(|stats| marker_stats_are_complete(stats));
    let right = exact_markers
        .get(index + 1)
        .filter(|stats| marker_stats_are_complete(stats));
    let (row_top, row_bottom) = match (left, right) {
        (Some(left), Some(right)) => {
            let top = left.min_y.max(right.min_y);
            let bottom = left.max_y.min(right.max_y);
            if top > bottom {
                return None;
            }
            (top, bottom)
        }
        (Some(stats), None) | (None, Some(stats)) => (stats.min_y, stats.max_y),
        (None, None) => return None,
    };
    let (x_start, x_end) = match (left, right) {
        (Some(left), Some(right)) => (left.max_x.saturating_add(1), right.min_x),
        (None, Some(right)) => {
            let width = right.width().max(MIN_MARKER_WIDTH);
            let start = right
                .min_x
                .saturating_sub(MAX_MARKER_GAP_PX.saturating_add(width));
            (start, right.min_x)
        }
        (Some(left), None) => {
            let width = left.width().max(MIN_MARKER_WIDTH);
            let start = left.max_x.saturating_add(1);
            (
                start,
                start
                    .saturating_add(MAX_MARKER_GAP_PX)
                    .saturating_add(width),
            )
        }
        (None, None) => return None,
    };
    if x_start >= x_end {
        return None;
    }

    let stats = image.color_profile_stats(
        PROBE_MARKER_COLORS[index],
        x_start,
        x_end,
        row_top,
        row_bottom.saturating_add(1),
    );
    (stats.count > 0).then_some(stats)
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

    let exact_markers: Vec<ColorStats> = PROBE_MARKER_COLORS
        .iter()
        .copied()
        .map(|color| image.color_stats(color, COLOR_TOLERANCE))
        .collect();

    let mut markers = Vec::with_capacity(PROBE_MARKER_COLORS.len());
    for (index, color) in PROBE_MARKER_COLORS.iter().copied().enumerate() {
        let exact = exact_markers[index];
        if exact.count >= MIN_MARKER_PIXELS {
            if exact.width() < MIN_MARKER_WIDTH || exact.height() < MIN_MARKER_HEIGHT {
                return Err(format!(
                    "marker color {index} {color:?} is too small: {}x{} pixels, need at least {MIN_MARKER_WIDTH}x{MIN_MARKER_HEIGHT}",
                    exact.width(),
                    exact.height()
                ));
            }
            markers.push(exact);
            continue;
        }

        let Some(stats) = profile_shifted_marker_stats(image, index, &exact_markers)
            .filter(marker_stats_are_complete)
        else {
            return Err(format!(
                "marker color {index} {color:?} not found: {} pixels, need at least {MIN_MARKER_PIXELS}",
                exact.count
            ));
        };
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

    fn image_from_pixels(pixels: &[u8]) -> ProbeImage {
        ProbeImage::decode_png(Cursor::new(encode_rgb(TEST_WIDTH, TEST_HEIGHT, pixels)))
            .expect("decode synthetic probe image")
    }

    fn probe_image_with_markers(colors: [[u8; 3]; 3]) -> ProbeImage {
        let mut pixels = background();
        for (index, color) in colors.into_iter().enumerate() {
            paint_block(&mut pixels, 40 + (index as u32) * 48, 80, 48, 32, color);
        }
        image_from_pixels(&pixels)
    }

    fn probe_image() -> ProbeImage {
        probe_image_with_markers(PROBE_MARKER_COLORS)
    }

    #[test]
    fn marker_row_passes() {
        validate_probe_image(&probe_image()).expect("marker row should pass");
    }

    // The macos-15-intel runner captured magenta and green exactly, but no
    // pixel within the per-channel tolerance of cyan. A display color profile
    // can change a saturated color's chroma and value while keeping its hue, so
    // a strongly colored block in the missing marker's expected slot is valid.
    #[test]
    fn color_profile_shifted_marker_passes() {
        let shifts = [
            (0, [0, 255, 255]),
            (0, [104, 226, 251]),
            (0, [28, 224, 255]),
            (0, [153, 211, 249]),
            (1, [235, 68, 147]),
        ];
        for (index, shifted) in shifts {
            let mut colors = PROBE_MARKER_COLORS;
            colors[index] = shifted;
            validate_probe_image(&probe_image_with_markers(colors)).unwrap_or_else(|error| {
                panic!("shifted marker {index} {shifted:?} should pass: {error}")
            });
        }
    }

    #[test]
    fn color_profile_fallback_rejects_wrong_hue() {
        let mut colors = PROBE_MARKER_COLORS;
        colors[0] = [0, 0, 255];
        let error = validate_probe_image(&probe_image_with_markers(colors))
            .expect_err("blue must not stand in for cyan");
        assert!(error.contains("marker color 0"), "{error}");
    }

    #[test]
    fn color_profile_fallback_requires_the_missing_block() {
        let mut pixels = background();
        paint_block(&mut pixels, 40 + 48, 80, 48, 32, PROBE_MARKER_COLORS[1]);
        paint_block(&mut pixels, 40 + 96, 80, 48, 32, PROBE_MARKER_COLORS[2]);
        let error =
            validate_probe_image(&image_from_pixels(&pixels)).expect_err("missing cyan must fail");
        assert!(error.contains("marker color 0"), "{error}");
    }

    #[test]
    fn color_profile_fallback_rejects_off_row_block() {
        let mut pixels = background();
        paint_block(&mut pixels, 40, 40, 48, 32, [0, 255, 255]);
        paint_block(&mut pixels, 40 + 48, 80, 48, 32, PROBE_MARKER_COLORS[1]);
        paint_block(&mut pixels, 40 + 96, 80, 48, 32, PROBE_MARKER_COLORS[2]);
        let error =
            validate_probe_image(&image_from_pixels(&pixels)).expect_err("off-row cyan must fail");
        assert!(error.contains("marker color 0"), "{error}");
    }

    #[test]
    fn color_profile_fallback_rejects_block_outside_the_marker_slot() {
        let mut pixels = background();
        paint_block(&mut pixels, 200, 80, 48, 32, [0, 255, 255]);
        paint_block(&mut pixels, 40, 80, 48, 32, PROBE_MARKER_COLORS[1]);
        paint_block(&mut pixels, 40 + 48, 80, 48, 32, PROBE_MARKER_COLORS[2]);
        let error = validate_probe_image(&image_from_pixels(&pixels))
            .expect_err("cyan outside the marker row must fail");
        assert!(error.contains("marker color 0"), "{error}");
    }

    #[test]
    fn color_profile_fallback_rejects_too_small_block() {
        let mut pixels = background();
        paint_block(&mut pixels, 40, 80, 16, 8, [0, 255, 255]);
        paint_block(&mut pixels, 40 + 48, 80, 48, 32, PROBE_MARKER_COLORS[1]);
        paint_block(&mut pixels, 40 + 96, 80, 48, 32, PROBE_MARKER_COLORS[2]);
        let error = validate_probe_image(&image_from_pixels(&pixels))
            .expect_err("too-small cyan must fail");
        assert!(error.contains("marker color 0"), "{error}");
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
