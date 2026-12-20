//! `alloto-desktop status`: read-only install JSON report, no window.
//!
//! Detection covers application bundles, `PATH` command shims and VS Code
//! family extension directories on macOS/Linux, plus the Windows uninstall
//! registry, `PATH` and WSL2 distributions on Windows. It never reads client
//! configuration, starts a client, touches the network, or writes to disk.
//! Arguments are only inspected for presence: rejected extras are never echoed,
//! so a non-Unicode argument cannot leak into the report.

use std::ffi::OsString;

use alloto_core::install::{ErrorCode, Issue, Report, status};

/// Run the status command with the arguments after `status`.
pub fn run(args: &[OsString]) -> i32 {
    let report = if args.is_empty() {
        status()
    } else {
        Report::failed(
            "status",
            Issue::new(ErrorCode::InvalidConfig, "status takes no arguments."),
        )
    };
    let code = report.exit_code();
    match report.to_json() {
        Ok(json) => {
            println!("{json}");
            code
        }
        Err(_) => 1,
    }
}
