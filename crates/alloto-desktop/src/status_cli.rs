//! `alloto-desktop status`: install-only JSON report, no window.
//!
//! This is the D1 install-status milestone. It never reads client
//! configuration, starts a client, touches the network, or writes to disk.

use alloto_core::install::{ErrorCode, Issue, Report, status};

/// Run the status command with the arguments after `status`.
pub fn run(args: &[String]) -> i32 {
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
