//! Standalone argument parser for `configure` and `undo`.
//!
//! This module is deliberately inert: it never reads standard input, opens a
//! configuration file, starts a client, or touches the network. It only turns
//! the arguments after the executable name into a typed request, or a stable
//! error that the entry point can turn into a JSON report.
//!
//! `status` is intentionally not routed here. The existing status command is
//! handled separately and must stay that way.
//!
//! Accepted client ids and WSL distribution names are kept as raw strings.
//! They are validated by `alloto_core::setup` before any filesystem access, so
//! this parser stays independent of the setup core and can be checked on its
//! own:
//!
//! ```text
//! rustc --edition 2024 --test crates/alloto-desktop/src/cli.rs -o /tmp/cli-tests
//! /tmp/cli-tests
//! ```
//!
//! No error message echoes an argument. Messages are `&'static str`, so a
//! rejected value (including a non-Unicode argument or an API key passed on
//! the command line) cannot reappear in a report or a log.

use std::ffi::OsStr;
use std::fmt;

const NON_UNICODE: &str = "argument must be valid Unicode.";
const UNKNOWN_COMMAND: &str = "Unknown command.";
const UNKNOWN_ARGUMENT: &str = "Unknown argument.";
const KEY_FROM_ARGV: &str = "The API key is only read from standard input; pass --key-stdin.";

/// A request parsed from the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Configure(ConfigureRequest),
    Undo(UndoRequest),
}

/// `configure --client ID [--wsl DISTRO] --key-stdin`.
///
/// The key itself is never part of the request: `configure` only succeeds when
/// `--key-stdin` was given, and the caller reads the key from standard input
/// after parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigureRequest {
    /// Raw client id, validated later by the setup core.
    pub client: String,
    /// Raw WSL distribution name, validated later by the setup core.
    pub wsl: Option<String>,
}

/// `undo --client ID [--wsl DISTRO]` or `undo --all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoRequest {
    /// Undo every target Alloto recorded.
    All,
    /// Undo one client, optionally inside a WSL distribution.
    Client {
        /// Raw client id, validated later by the setup core.
        client: String,
        /// Raw WSL distribution name, validated later by the setup core.
        wsl: Option<String>,
    },
}

/// A command-line rejection with a stable command label and message.
///
/// Both fields are static, which makes it impossible for this type to carry a
/// raw argument value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    command: &'static str,
    message: &'static str,
}

impl ParseError {
    const fn new(command: &'static str, message: &'static str) -> Self {
        Self { command, message }
    }

    /// The command the rejection belongs to: `configure`, `undo`, or `cli`
    /// when no command could be recognised.
    pub fn command(&self) -> &'static str {
        self.command
    }

    /// A fixed, user-safe explanation. It never contains an argument value.
    pub fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.command, self.message)
    }
}

/// Parse the arguments after the executable name.
///
/// Only `configure` and `undo` are recognised. Every argument is inspected as
/// [`OsStr`] and must be valid Unicode; a rejected argument is never echoed.
pub fn parse<S: AsRef<OsStr>>(args: &[S]) -> Result<Command, ParseError> {
    let Some(command) = args.first() else {
        return Err(ParseError::new("cli", "A command is required."));
    };
    let Some(command) = command.as_ref().to_str() else {
        return Err(ParseError::new("cli", NON_UNICODE));
    };
    match command {
        "configure" => parse_configure(&args[1..]),
        "undo" => parse_undo(&args[1..]),
        _ => Err(ParseError::new("cli", UNKNOWN_COMMAND)),
    }
}

fn parse_configure<S: AsRef<OsStr>>(args: &[S]) -> Result<Command, ParseError> {
    const COMMAND: &str = "configure";
    let mut client = None;
    let mut wsl = None;
    let mut key_stdin = false;
    let mut index = 0;

    while index < args.len() {
        let Some(argument) = args[index].as_ref().to_str() else {
            return Err(ParseError::new(COMMAND, NON_UNICODE));
        };
        match argument {
            "--client" => {
                if client.is_some() {
                    return Err(ParseError::new(
                        COMMAND,
                        "--client was given more than once.",
                    ));
                }
                client = Some(argument_value(
                    args,
                    index,
                    COMMAND,
                    "--client needs an id.",
                )?);
                index += 1;
            }
            "--wsl" => {
                if wsl.is_some() {
                    return Err(ParseError::new(COMMAND, "--wsl was given more than once."));
                }
                wsl = Some(argument_value(
                    args,
                    index,
                    COMMAND,
                    "--wsl needs a distribution.",
                )?);
                index += 1;
            }
            "--key-stdin" => {
                if key_stdin {
                    return Err(ParseError::new(
                        COMMAND,
                        "--key-stdin was given more than once.",
                    ));
                }
                key_stdin = true;
            }
            "--key" | "--api-key" => {
                return Err(ParseError::new(COMMAND, KEY_FROM_ARGV));
            }
            _ if is_argv_key_assignment(argument) => {
                return Err(ParseError::new(COMMAND, KEY_FROM_ARGV));
            }
            _ => return Err(ParseError::new(COMMAND, UNKNOWN_ARGUMENT)),
        }
        index += 1;
    }

    let Some(client) = client else {
        return Err(ParseError::new(COMMAND, "configure needs --client ID."));
    };
    if !key_stdin {
        return Err(ParseError::new(
            COMMAND,
            "configure needs --key-stdin to read the key from standard input.",
        ));
    }
    Ok(Command::Configure(ConfigureRequest { client, wsl }))
}

fn parse_undo<S: AsRef<OsStr>>(args: &[S]) -> Result<Command, ParseError> {
    const COMMAND: &str = "undo";
    let mut client = None;
    let mut wsl = None;
    let mut all = false;
    let mut index = 0;

    while index < args.len() {
        let Some(argument) = args[index].as_ref().to_str() else {
            return Err(ParseError::new(COMMAND, NON_UNICODE));
        };
        match argument {
            "--all" => {
                if all {
                    return Err(ParseError::new(COMMAND, "--all was given more than once."));
                }
                all = true;
            }
            "--client" => {
                if client.is_some() {
                    return Err(ParseError::new(
                        COMMAND,
                        "--client was given more than once.",
                    ));
                }
                client = Some(argument_value(
                    args,
                    index,
                    COMMAND,
                    "--client needs an id.",
                )?);
                index += 1;
            }
            "--wsl" => {
                if wsl.is_some() {
                    return Err(ParseError::new(COMMAND, "--wsl was given more than once."));
                }
                wsl = Some(argument_value(
                    args,
                    index,
                    COMMAND,
                    "--wsl needs a distribution.",
                )?);
                index += 1;
            }
            "--key" | "--api-key" => {
                return Err(ParseError::new(COMMAND, KEY_FROM_ARGV));
            }
            _ if is_argv_key_assignment(argument) => {
                return Err(ParseError::new(COMMAND, KEY_FROM_ARGV));
            }
            _ => return Err(ParseError::new(COMMAND, UNKNOWN_ARGUMENT)),
        }
        index += 1;
    }

    if all {
        if client.is_some() || wsl.is_some() {
            return Err(ParseError::new(
                COMMAND,
                "Use either --all or --client, not both.",
            ));
        }
        return Ok(Command::Undo(UndoRequest::All));
    }
    let Some(client) = client else {
        return Err(ParseError::new(COMMAND, "undo needs --client ID or --all."));
    };
    Ok(Command::Undo(UndoRequest::Client { client, wsl }))
}

/// Read the value after `args[index]` without echoing it.
///
/// Empty values and values that look like another flag are rejected with the
/// option-specific message, so `--client --wsl Ubuntu` cannot silently treat a
/// flag as a client id.
fn argument_value<S: AsRef<OsStr>>(
    args: &[S],
    index: usize,
    command: &'static str,
    missing: &'static str,
) -> Result<String, ParseError> {
    let Some(value) = args.get(index + 1) else {
        return Err(ParseError::new(command, missing));
    };
    let Some(value) = value.as_ref().to_str() else {
        return Err(ParseError::new(command, NON_UNICODE));
    };
    if value.is_empty() || value.starts_with('-') {
        return Err(ParseError::new(command, missing));
    }
    Ok(value.to_owned())
}

/// `--key=...` / `--api-key=...` also carry a secret on the command line.
fn is_argv_key_assignment(argument: &str) -> bool {
    argument.starts_with("--key=") || argument.starts_with("--api-key=")
}

#[cfg(test)]
mod tests {
    use super::{Command, ConfigureRequest, ParseError, UndoRequest, parse};

    fn error(args: &[&str]) -> ParseError {
        parse(args).expect_err("arguments should be rejected")
    }

    #[test]
    fn configure_accepts_a_native_client() {
        assert_eq!(
            parse(&["configure", "--client", "claude-code", "--key-stdin"]),
            Ok(Command::Configure(ConfigureRequest {
                client: "claude-code".to_owned(),
                wsl: None,
            }))
        );
    }

    #[test]
    fn configure_accepts_options_in_any_order() {
        assert_eq!(
            parse(&[
                "configure",
                "--key-stdin",
                "--wsl",
                "Ubuntu",
                "--client",
                "codex",
            ]),
            Ok(Command::Configure(ConfigureRequest {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            }))
        );
    }

    #[test]
    fn configure_needs_a_client() {
        assert_eq!(
            error(&["configure", "--key-stdin"]).message(),
            "configure needs --client ID."
        );
    }

    #[test]
    fn configure_needs_key_stdin() {
        assert_eq!(
            error(&["configure", "--client", "claude-code"]).message(),
            "configure needs --key-stdin to read the key from standard input."
        );
    }

    #[test]
    fn configure_rejects_a_missing_option_value() {
        assert_eq!(
            error(&["configure", "--client"]).message(),
            "--client needs an id."
        );
        assert_eq!(
            error(&[
                "configure",
                "--client",
                "claude-code",
                "--wsl",
                "--key-stdin"
            ])
            .message(),
            "--wsl needs a distribution."
        );
    }

    #[test]
    fn configure_rejects_an_empty_option_value() {
        assert_eq!(
            error(&["configure", "--client", "", "--key-stdin"]).message(),
            "--client needs an id."
        );
        assert_eq!(
            error(&["configure", "--client", "claude-code", "--wsl", ""]).message(),
            "--wsl needs a distribution."
        );
    }

    #[test]
    fn configure_rejects_an_api_key_on_the_command_line() {
        let error = error(&[
            "configure",
            "--client",
            "claude-code",
            "--key",
            "sk-secret",
            "--key-stdin",
        ]);
        assert_eq!(
            error.message(),
            "The API key is only read from standard input; pass --key-stdin."
        );
        assert!(!format!("{error:?}").contains("sk-secret"));
    }

    #[test]
    fn configure_rejects_an_api_key_assignment() {
        let error = error(&[
            "configure",
            "--api-key=sk-secret",
            "--client",
            "claude-code",
            "--key-stdin",
        ]);
        assert_eq!(
            error.message(),
            "The API key is only read from standard input; pass --key-stdin."
        );
        assert!(!format!("{error:?}").contains("sk-secret"));
    }

    #[test]
    fn configure_rejects_unknown_arguments_without_echoing_them() {
        let error = error(&[
            "configure",
            "--client",
            "claude-code",
            "--key-stdin",
            "--secret-value",
        ]);
        assert_eq!(error.message(), "Unknown argument.");
        assert!(!format!("{error:?}").contains("secret-value"));
    }

    #[test]
    fn configure_rejects_undo_only_options() {
        assert_eq!(
            error(&[
                "configure",
                "--all",
                "--client",
                "claude-code",
                "--key-stdin"
            ])
            .message(),
            "Unknown argument."
        );
    }

    #[test]
    fn configure_rejects_duplicate_options() {
        assert_eq!(
            error(&[
                "configure",
                "--client",
                "claude-code",
                "--client",
                "codex",
                "--key-stdin",
            ])
            .message(),
            "--client was given more than once."
        );
        assert_eq!(
            error(&[
                "configure",
                "--client",
                "claude-code",
                "--wsl",
                "Ubuntu",
                "--wsl",
                "Debian",
                "--key-stdin",
            ])
            .message(),
            "--wsl was given more than once."
        );
        assert_eq!(
            error(&[
                "configure",
                "--client",
                "claude-code",
                "--key-stdin",
                "--key-stdin",
            ])
            .message(),
            "--key-stdin was given more than once."
        );
    }

    #[test]
    fn undo_accepts_one_client() {
        assert_eq!(
            parse(&["undo", "--client", "claude-code"]),
            Ok(Command::Undo(UndoRequest::Client {
                client: "claude-code".to_owned(),
                wsl: None,
            }))
        );
    }

    #[test]
    fn undo_accepts_one_client_in_wsl() {
        assert_eq!(
            parse(&["undo", "--wsl", "Ubuntu", "--client", "codex"]),
            Ok(Command::Undo(UndoRequest::Client {
                client: "codex".to_owned(),
                wsl: Some("Ubuntu".to_owned()),
            }))
        );
    }

    #[test]
    fn undo_accepts_all() {
        assert_eq!(
            parse(&["undo", "--all"]),
            Ok(Command::Undo(UndoRequest::All))
        );
    }

    #[test]
    fn undo_rejects_all_with_a_client_or_wsl() {
        assert_eq!(
            error(&["undo", "--all", "--client", "claude-code"]).message(),
            "Use either --all or --client, not both."
        );
        assert_eq!(
            error(&["undo", "--all", "--wsl", "Ubuntu"]).message(),
            "Use either --all or --client, not both."
        );
    }

    #[test]
    fn undo_needs_a_client_or_all() {
        assert_eq!(
            error(&["undo"]).message(),
            "undo needs --client ID or --all."
        );
        assert_eq!(
            error(&["undo", "--wsl", "Ubuntu"]).message(),
            "undo needs --client ID or --all."
        );
    }

    #[test]
    fn undo_rejects_a_missing_option_value() {
        assert_eq!(
            error(&["undo", "--client"]).message(),
            "--client needs an id."
        );
        assert_eq!(
            error(&["undo", "--client", "claude-code", "--wsl"]).message(),
            "--wsl needs a distribution."
        );
    }

    #[test]
    fn undo_rejects_configure_only_and_argv_key_options() {
        assert_eq!(
            error(&["undo", "--all", "--key-stdin"]).message(),
            "Unknown argument."
        );
        assert_eq!(
            error(&["undo", "--client", "claude-code", "--key", "sk-secret"]).message(),
            "The API key is only read from standard input; pass --key-stdin."
        );
    }

    #[test]
    fn undo_rejects_duplicate_options() {
        assert_eq!(
            error(&["undo", "--all", "--all"]).message(),
            "--all was given more than once."
        );
        assert_eq!(
            error(&["undo", "--client", "claude-code", "--client", "codex"]).message(),
            "--client was given more than once."
        );
        assert_eq!(
            error(&[
                "undo",
                "--client",
                "claude-code",
                "--wsl",
                "Ubuntu",
                "--wsl",
                "Debian",
            ])
            .message(),
            "--wsl was given more than once."
        );
    }

    #[test]
    fn command_names_are_required_and_not_echoed() {
        assert_eq!(error(&[]).message(), "A command is required.");
        let error = error(&["status"]);
        assert_eq!(error.command(), "cli");
        assert_eq!(error.message(), "Unknown command.");
        assert!(!format!("{error:?}").contains("status"));
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_arguments_are_rejected_without_echo() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let error = parse(&[
            OsString::from("configure"),
            OsString::from("--client"),
            OsString::from_vec(vec![b'x', 0xff, b'y']),
            OsString::from("--key-stdin"),
        ])
        .expect_err("a non-Unicode value is rejected");
        assert_eq!(error.command(), "configure");
        assert_eq!(error.message(), "argument must be valid Unicode.");
        assert!(!format!("{error:?}").contains('\u{FFFD}'));

        let error = parse(&[OsString::from_vec(vec![0xff])])
            .expect_err("a non-Unicode command is rejected");
        assert_eq!(error.command(), "cli");
        assert_eq!(error.message(), "argument must be valid Unicode.");
        assert!(!format!("{error:?}").contains('\u{FFFD}'));
    }
}
