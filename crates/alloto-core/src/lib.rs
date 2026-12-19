//! Alloto desktop core.
//!
//! D0 only provides the client registry that the README parity test and the
//! window scaffold share. Configuration writing and installation detection
//! belong to D1 and are intentionally absent here.

mod clients;
mod probe;

pub use clients::{CLIENTS, ClientSpec};
pub use probe::{PROBE_MARKER_COLORS, WINDOW_BACKGROUND_RGB};
