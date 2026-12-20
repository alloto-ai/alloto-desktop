//! Alloto desktop core.
//!
//! D0 provides the client registry that the README parity test and the window
//! scaffold share. D1 adds a read-only install inventory and the JSON `status`
//! report. The setup core adds validated model discovery, transactional client
//! configuration and undo for the clients enabled in its batch.

mod clients;
pub mod install;
mod probe;
pub mod setup;

pub use clients::{CLIENTS, ClientSpec};
pub use probe::{PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
