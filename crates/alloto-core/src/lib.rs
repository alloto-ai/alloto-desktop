//! Alloto desktop core.
//!
//! D0 provides the client registry that the README parity test and the window
//! scaffold share. D1 adds a read-only install inventory and the JSON `status`
//! report. Configuration writing is intentionally still absent. The
//! `models` module provides the read-only model-list transport that setup and
//! the window will share. The private `claude_desktop` module prepares the
//! pure byte-preserving Claude Desktop profile edit without an active writer.

mod claude_desktop;
mod clients;
pub mod install;
pub mod models;
mod probe;

pub use clients::{CLIENTS, ClientSpec};
pub use probe::{PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
