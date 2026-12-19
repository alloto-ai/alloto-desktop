//! Shared contract for the D0 hosted-runner screenshot probe.
//!
//! `alloto-desktop` paints these colors in probe mode, and the CI screenshot
//! validator requires them in the captured PNG. Keep the values stable: the
//! validator fails closed when any one of them is missing.

/// Background painted by the D0 probe window.
pub const WINDOW_BACKGROUND_RGB: [u8; 3] = [0x11, 0x18, 0x27];

/// Three product-owned marker blocks, painted left to right in probe mode.
///
/// The screenshot check requires all three colors, in this order, on one row.
/// They are deliberately not colors used by the rest of the scaffold UI, so a
/// blank image or an unrelated desktop image cannot satisfy the check.
pub const PROBE_MARKER_COLORS: [[u8; 3]; 3] =
    [[0x00, 0xe5, 0xff], [0xff, 0x2d, 0x95], [0x00, 0xff, 0x66]];
