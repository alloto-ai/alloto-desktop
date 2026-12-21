//! `alloto-desktop configure|undo`: the native setup CLI entry points.
//!
//! A parsed request maps onto the established setup-core types:
//!
//! * `configure --client ID [--wsl DISTRO] --key-stdin` checks the shared pure
//!   support policy, reads the key from standard input (never from an
//!   argument), fetches the model catalog, and configures the one requested
//!   target.
//! * `undo --client ID [--wsl DISTRO]` selects that one target; `undo --all`
//!   selects every target Alloto recorded.
//!
//! Two independent gates keep setup writes off in every shipped build: the
//! compile-time constant below, and the matching gate inside
//! `alloto_core::setup`. Both must open together in a reviewed change that also
//! lands the isolation and owner-only recovery evidence. While either gate is
//! closed, this command never reads standard input, opens a client
//! configuration file, starts a client, or touches the network, and a valid
//! request can never look like a successful setup.

use std::ffi::OsString;
use std::io::{self, Read};

use alloto_core::models::{self, MAX_KEY_BYTES};
use alloto_core::setup::{self, ApiKey, ErrorCode, Issue, Report, Selection, Target};
use zeroize::Zeroizing;

use crate::cli::{self, Command, ConfigureRequest, UndoRequest};

const WRITES_DISABLED: &str =
    "Setup writes are disabled in this build; no configuration was read or changed.";

/// The largest raw standard-input payload: the shared key limit plus the one
/// line ending (`"\n"` or `"\r\n"`) that a pipe or editor may add. A longer
/// payload is rejected, never truncated.
const RAW_KEY_LIMIT: usize = MAX_KEY_BYTES + 2;

/// Whether this build may perform setup writes.
///
/// A compile-time constant rather than a runtime setting: no argument,
/// environment variable or user preference can turn it on. Enabling writes is
/// a reviewed source change that opens this gate, the gate inside
/// `alloto_core::setup`, and the evidence together.
const SETUP_WRITES_AVAILABLE: bool = false;

/// Flipping the constant alone fails to compile, so the live route and its
/// evidence cannot silently change the contract without this guard moving too.
const _: () = assert!(!SETUP_WRITES_AVAILABLE);

/// Run `configure` or `undo` with the arguments after the executable name.
pub fn run(args: &[OsString]) -> i32 {
    emit(report(args))
}

fn report(args: &[OsString]) -> Report {
    match cli::parse(args) {
        Ok(command) => dispatch(&command),
        Err(error) => Report::failed(
            error.command(),
            Issue::new(ErrorCode::InvalidConfig, error.message()),
        ),
    }
}

/// The only route a parsed request takes: the disabled report, or, when the
/// compile-time gate is opened by a reviewed change, the live setup core.
fn dispatch(command: &Command) -> Report {
    if !SETUP_WRITES_AVAILABLE {
        return unavailable(command);
    }
    perform(command)
}

/// The live route to `alloto_core::setup::{configure, undo}`. It is statically
/// unreachable while either compile-time gate is closed.
fn perform(command: &Command) -> Report {
    match command {
        Command::Configure(request) => configure(request),
        Command::Undo(request) => undo(request),
    }
}

fn configure(request: &ConfigureRequest) -> Report {
    let (target, key) = match prepare_configure(request, &mut DirectStdin) {
        Ok(prepared) => prepared,
        Err(issue) => return Report::failed("configure", issue),
    };
    let catalog = match setup::fetch_models(&key) {
        Ok(catalog) => catalog,
        Err(issue) => return Report::failed("configure", issue),
    };
    setup::configure(&key, &catalog, std::slice::from_ref(&target))
}

/// A stateless reader so constructing it before target preflight does no I/O.
struct DirectStdin;

impl Read for DirectStdin {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::ffi::{c_int, c_void};

            const STDIN_FILENO: c_int = 0;
            unsafe extern "C" {
                fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
            }

            // Bypass Rust's shared stdin read-ahead buffer. SAFETY: the slice
            // is writable for its length; POSIX read retains neither the
            // pointer nor ownership of fd 0 and errors if the descriptor is invalid.
            let count = unsafe { read(STDIN_FILENO, buffer.as_mut_ptr().cast(), buffer.len()) };
            if count < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(count as usize)
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = buffer;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

/// Validate the request against the shared pure support policy, then read the
/// key from the bounded reader. An unsupported or WSL target is rejected
/// before any standard input is consumed, so a secret is never read for a
/// request the core cannot apply.
fn prepare_configure(
    request: &ConfigureRequest,
    input: &mut impl Read,
) -> Result<(Target, ApiKey), Issue> {
    let target = target(&request.client, request.wsl.as_deref())?;
    setup::supported(&target)?;
    let key = read_key_from(input)?;
    Ok((target, key))
}

fn undo(request: &UndoRequest) -> Report {
    let selection = match selection(request) {
        Ok(selection) => selection,
        Err(issue) => return Report::failed("undo", issue),
    };
    if let Err(issue) = check_selection(&selection) {
        return Report::failed("undo", issue);
    }
    setup::undo(selection)
}

/// Apply the shared support policy to a selection of user-named targets before
/// the core resolves a home directory. `--all` discovers its own recorded
/// targets, so it has nothing to check here.
fn check_selection(selection: &Selection) -> Result<(), Issue> {
    match selection {
        Selection::All => Ok(()),
        Selection::Targets(targets) => targets.iter().try_for_each(setup::supported),
    }
}

/// Read the key from standard input, the only acquisition path the CLI
/// contract offers. The buffer is bounded before anything is allocated to
/// end-of-file, and it is cleared on every outcome: a short or failed read, an
/// over-long payload, invalid text, or a rejected key.
fn read_key_from(input: &mut impl Read) -> Result<ApiKey, Issue> {
    // One extra byte detects overflow. Every read writes into this allocation.
    let mut raw = Zeroizing::new(vec![0; RAW_KEY_LIMIT + 1]);
    let mut used = 0;
    while used < raw.len() {
        match input.read(&mut raw[used..]) {
            Ok(0) => break,
            Ok(count) => used += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(Issue::new(
                    ErrorCode::PermissionDenied,
                    "The API key could not be read from standard input.",
                ));
            }
        }
    }
    if used > RAW_KEY_LIMIT {
        return Err(too_long());
    }
    let text = std::str::from_utf8(&raw[..used])
        .map_err(|_| Issue::new(ErrorCode::InvalidKey, "The API key is not valid text."))?;
    ApiKey::parse(text.to_owned()).map_err(setup_issue)
}

/// The same rejection `ApiKey::parse` applies to a key over the shared limit,
/// used when the raw payload itself is over the allowance. A test compares it
/// with the core message so the two cannot drift.
fn too_long() -> Issue {
    Issue::new(ErrorCode::InvalidKey, "The API key is too long.")
}

/// Widen a fixed, redacted model-client error onto the setup report's code
/// set, matching the mapping the setup core applies to `fetch_models`. The
/// message is already free of the key and transport bytes, so it is carried
/// as-is.
fn setup_issue(issue: models::Issue) -> Issue {
    let code = match issue.code {
        models::ErrorCode::InvalidKey => ErrorCode::InvalidKey,
        models::ErrorCode::Network => ErrorCode::Network,
        models::ErrorCode::NoModels => ErrorCode::NoModels,
        models::ErrorCode::InvalidConfig => ErrorCode::InvalidConfig,
    };
    Issue::new(code, issue.message)
}

/// Map one parsed request onto a core target. The core validates the client id
/// and the WSL distribution before any filesystem access and never echoes a
/// rejected value.
fn target(client: &str, wsl: Option<&str>) -> Result<Target, Issue> {
    match wsl {
        Some(distro) => Target::wsl(client, distro),
        None => Target::native(client),
    }
}

/// `undo --all` stays one whole selection; `undo --client` is exactly one
/// explicit target, the same scope shape `status` reports rows in.
fn selection(request: &UndoRequest) -> Result<Selection, Issue> {
    match request {
        UndoRequest::All => Ok(Selection::All),
        UndoRequest::Client { client, wsl } => {
            Ok(Selection::Targets(vec![target(client, wsl.as_deref())?]))
        }
    }
}

/// The only route a parsed write request can take while writes are disabled.
fn unavailable(command: &Command) -> Report {
    let command = match command {
        Command::Configure(_) => "configure",
        Command::Undo(_) => "undo",
    };
    Report::failed(
        command,
        Issue::new(ErrorCode::PermissionDenied, WRITES_DISABLED),
    )
}

fn emit(report: Report) -> i32 {
    let code = report.exit_code();
    match serde_json::to_string(&report) {
        Ok(json) => {
            println!("{json}");
            code
        }
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        check_selection, prepare_configure, read_key_from, report, selection, target, undo,
    };
    use crate::cli::{ConfigureRequest, UndoRequest};
    use alloto_core::models::{ApiKey, MAX_KEY_BYTES};
    use alloto_core::setup::{ErrorCode, Selection, Target};
    use std::ffi::OsString;
    use std::io::{self, Read};

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_valid_configure_request_fails_without_reporting_success() {
        let report = report(&args(&[
            "configure",
            "--client",
            "claude-code",
            "--key-stdin",
        ]));

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.command, "configure");
        assert!(report.results.is_empty(), "no row may claim success");
        assert_eq!(report.exit_code(), 1);

        let issue = report
            .error
            .as_ref()
            .expect("the disabled guard reports an issue");
        assert_eq!(issue.code, ErrorCode::PermissionDenied);
        assert_eq!(issue.message, super::WRITES_DISABLED);

        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains("claude-code"));
    }

    #[test]
    fn a_valid_undo_request_fails_without_reporting_success() {
        let report = report(&args(&["undo", "--all"]));

        assert_eq!(report.command, "undo");
        assert!(report.results.is_empty());
        assert_eq!(report.exit_code(), 1);
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("the disabled guard reports an issue")
                .code,
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn an_invalid_request_also_produces_one_redacted_failure() {
        let secret = "sk-not-a-real-key";
        let report = report(&args(&[
            "configure",
            "--client",
            "claude-code",
            "--key",
            secret,
            "--key-stdin",
        ]));

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.command, "configure");
        assert!(report.results.is_empty());
        assert_eq!(report.exit_code(), 1);
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("a parser issue is reported")
                .code,
            ErrorCode::InvalidConfig
        );

        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains(secret));
        assert!(!json.contains("claude-code"));
    }

    #[test]
    fn a_non_unicode_argument_cannot_be_echoed() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;

            let report = report(&[
                OsString::from("configure"),
                OsString::from("--client"),
                OsString::from_vec(vec![b'x', 0xff, b'y']),
                OsString::from("--key-stdin"),
            ]);

            assert_eq!(report.command, "configure");
            assert_eq!(report.exit_code(), 1);
            let json = serde_json::to_string(&report).expect("report serializes");
            assert!(!json.contains('\u{FFFD}'));
        }
    }

    #[test]
    fn configure_routes_to_one_native_target() {
        assert_eq!(
            target("claude-code", None).expect("valid target"),
            Target::native("claude-code").expect("registered client")
        );
        assert_eq!(
            target("codex", None).expect("valid target"),
            Target::native("codex").expect("registered client")
        );
    }

    #[test]
    fn configure_routes_to_one_wsl_target() {
        assert_eq!(
            target("codex", Some("Ubuntu")).expect("valid target"),
            Target::wsl("codex", "Ubuntu").expect("valid target")
        );
    }

    #[test]
    fn undo_all_routes_to_the_whole_selection() {
        assert_eq!(
            selection(&UndoRequest::All).expect("valid selection"),
            Selection::All
        );
    }

    #[test]
    fn undo_one_routes_to_exactly_one_target() {
        assert_eq!(
            selection(&UndoRequest::Client {
                client: "claude-code".to_owned(),
                wsl: None,
            })
            .expect("valid selection"),
            Selection::Targets(vec![
                Target::native("claude-code").expect("registered client")
            ])
        );
        assert_eq!(
            selection(&UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            })
            .expect("valid selection"),
            Selection::Targets(vec![Target::wsl("codex", "Ubuntu").expect("valid target")])
        );
    }

    #[test]
    fn an_unknown_client_is_rejected_without_echo() {
        let issue = target("not-a-client", None).expect_err("client must be registered");
        assert_eq!(issue.code, ErrorCode::InvalidConfig);
        assert_eq!(issue.message, "Unknown client id.");
        assert!(!format!("{issue:?}").contains("not-a-client"));
    }

    #[test]
    fn an_unsafe_wsl_distribution_is_rejected_without_echo() {
        let issue = target("codex", Some("../escape")).expect_err("distro must be one component");
        assert_eq!(issue.code, ErrorCode::UnsafePath);
        assert!(!format!("{issue:?}").contains("../escape"));
    }

    #[test]
    fn a_disabled_request_does_not_run_target_validation() {
        // The gate must answer before any mapping, so an unrecognised client
        // cannot turn the disabled report into a validation report and reveal
        // whether a value would be accepted.
        let report = report(&args(&[
            "configure",
            "--client",
            "not-a-client",
            "--key-stdin",
        ]));

        let issue = report
            .error
            .as_ref()
            .expect("the disabled guard reports an issue");
        assert_eq!(issue.code, ErrorCode::PermissionDenied);
        assert_eq!(issue.message, super::WRITES_DISABLED);
        let json = serde_json::to_string(&report).expect("report serializes");
        assert!(!json.contains("not-a-client"));
    }

    /// A reader that fails the test if a disabled or unsupported request
    /// reaches standard input.
    struct NoRead;

    impl Read for NoRead {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            panic!("standard input must not be read");
        }
    }

    /// A pipe that yields bytes and then closes mid-key.
    struct PartialThenFail {
        bytes: Vec<u8>,
        sent: bool,
    }

    impl Read for PartialThenFail {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.sent {
                return Err(io::Error::other("pipe closed"));
            }
            self.sent = true;
            let count = buffer.len().min(self.bytes.len());
            buffer[..count].copy_from_slice(&self.bytes[..count]);
            Ok(count)
        }
    }

    fn configure_request(client: &str, wsl: Option<&str>) -> ConfigureRequest {
        ConfigureRequest {
            client: client.to_owned(),
            wsl: wsl.map(str::to_owned),
        }
    }

    #[test]
    fn a_key_with_one_line_ending_is_accepted() {
        for ending in ["\n", "\r\n"] {
            let mut input = io::Cursor::new(format!("sk-test{ending}").into_bytes());
            let key = read_key_from(&mut input).expect("a piped key is accepted");
            assert_eq!(format!("{key:?}"), "ApiKey(<redacted>)");
        }
    }

    #[test]
    fn the_longest_key_plus_a_line_ending_fits_the_bound() {
        let payload = format!("{}{}", "a".repeat(MAX_KEY_BYTES), "\r\n");
        let mut input = io::Cursor::new(payload.into_bytes());
        assert!(read_key_from(&mut input).is_ok());
    }

    #[test]
    fn input_over_the_allowance_is_rejected_not_truncated() {
        let payload = "a".repeat(MAX_KEY_BYTES + 16);
        let mut input = io::Cursor::new(payload.into_bytes());
        let error = read_key_from(&mut input).expect_err("over-long input is rejected");
        assert_eq!(input.position(), (MAX_KEY_BYTES + 3) as u64);
        assert_eq!(error.code, ErrorCode::InvalidKey);
        let canonical = ApiKey::parse("a".repeat(MAX_KEY_BYTES + 1)).expect_err("core rejects");
        assert_eq!(error.message, canonical.message);
    }

    #[test]
    fn a_failed_read_after_partial_input_does_not_echo_it() {
        let mut input = PartialThenFail {
            bytes: b"sk-partial-secret".to_vec(),
            sent: false,
        };
        let error = read_key_from(&mut input).expect_err("a failed read is reported");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(!error.message.contains("sk-partial"));
        assert!(!format!("{error:?}").contains("sk-partial"));
    }

    #[test]
    fn non_utf8_input_is_rejected_without_echo() {
        let mut input = io::Cursor::new(vec![b's', b'k', b'-', 0xff, 0xfe]);
        let error = read_key_from(&mut input).expect_err("invalid text is rejected");
        assert_eq!(error.code, ErrorCode::InvalidKey);
        assert_eq!(error.message, "The API key is not valid text.");
        assert!(!format!("{error:?}").contains('\u{FFFD}'));
    }

    #[test]
    fn wsl_is_rejected_before_standard_input_is_read() {
        let error = prepare_configure(&configure_request("codex", Some("Ubuntu")), &mut NoRead)
            .expect_err("WSL has no native fallback");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
        assert_eq!(
            error.message,
            "WSL setup is not supported yet; the native target was not changed."
        );
    }

    #[test]
    fn a_registered_but_unimplemented_client_is_rejected_before_standard_input_is_read() {
        let error = prepare_configure(&configure_request("cursor", None), &mut NoRead)
            .expect_err("no adapter");
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert_eq!(error.message, "This client is not supported yet.");
    }

    #[test]
    fn a_supported_native_request_reads_the_bounded_key() {
        let mut input = io::Cursor::new(b"sk-test\n".to_vec());
        let (target, _key) = prepare_configure(&configure_request("claude-code", None), &mut input)
            .expect("supported native request");
        assert_eq!(
            target,
            Target::native("claude-code").expect("registered client")
        );
    }

    #[test]
    fn undo_checks_the_pure_policy_before_the_core_gate() {
        let report = undo(&UndoRequest::Client {
            client: "codex".to_owned(),
            wsl: Some("Ubuntu".to_owned()),
        });
        assert_eq!(report.command, "undo");
        assert!(report.results.is_empty());
        assert_eq!(
            report
                .error
                .as_ref()
                .expect("policy issue is reported")
                .code,
            ErrorCode::UnsupportedReplace
        );
    }

    #[test]
    fn undo_all_has_no_user_named_target_to_check() {
        assert!(check_selection(&Selection::All).is_ok());
        let unimplemented = check_selection(&Selection::Targets(vec![
            Target::native("cursor").expect("registered client"),
        ]))
        .expect_err("no adapter");
        assert_eq!(unimplemented.code, ErrorCode::InvalidConfig);
    }
}
