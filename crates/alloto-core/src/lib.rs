//! Alloto desktop core.
//!
//! D0 provides the client registry that the README parity test and the window
//! scaffold share. D1 adds a read-only install inventory and the JSON `status`
//! report. Configuration writing is intentionally still absent.

mod clients;
pub mod install;
mod probe;

pub use clients::{CLIENTS, ClientSpec};
pub use probe::{PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
