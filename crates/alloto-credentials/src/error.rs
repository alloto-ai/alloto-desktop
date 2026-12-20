use std::error;
use std::fmt;

/// Why a candidate API key was rejected before it reached the native store.
///
/// The rejected value itself is never retained by this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyIssue {
    /// The key is empty or contains only whitespace.
    Empty,
    /// The key contains an ASCII or Unicode control character.
    ControlCharacter,
    /// The key is longer than [`crate::MAX_SECRET_BYTES`].
    TooLong,
}

/// A typed, secret-free credential-store failure.
///
/// These values are safe to log, serialize, and show in a report. They never
/// contain the API key, the stored bytes, or a platform-provided message that
/// might embed unrelated user data. `Platform` keeps only the numeric status
/// code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialError {
    /// The caller supplied a value that is not a usable API key.
    InvalidKey(KeyIssue),
    /// The stored item exists but is empty, too large, or not UTF-8.
    InvalidStoredValue,
    /// The operating system denied access, or the user cancelled a prompt.
    AccessDenied,
    /// The keychain is locked or otherwise requires user interaction, including
    /// an item this app build is not yet authorized to decrypt. A background
    /// read cannot tell those cases apart; offer unlock, Authorize, and re-enter.
    InteractionRequired,
    /// The credential service is not available in this session.
    Unavailable,
    /// The backend could not confirm the target item in the pinned store.
    /// Nothing was written in plaintext.
    WriteNotConfirmed,
    /// Any other native status code. The code is platform-specific and safe.
    Platform {
        /// The raw status returned by the native credential API.
        code: i64,
    },
}

impl fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(issue) => match issue {
                KeyIssue::Empty => formatter.write_str("The API key is empty."),
                KeyIssue::ControlCharacter => {
                    formatter.write_str("The API key contains a control character.")
                }
                KeyIssue::TooLong => formatter.write_str("The API key is too long."),
            },
            Self::InvalidStoredValue => {
                formatter.write_str("The stored Alloto API key is not valid.")
            }
            Self::AccessDenied => {
                formatter.write_str("The operating system denied access to the Alloto API key.")
            }
            Self::InteractionRequired => formatter.write_str(
                "The credential store is locked; the user must unlock it and try again.",
            ),
            Self::Unavailable => {
                formatter.write_str("The credential store is not available in this session.")
            }
            Self::WriteNotConfirmed => formatter
                .write_str("The Alloto API key could not be confirmed in the credential store."),
            Self::Platform { code } => {
                write!(formatter, "The credential store failed with status {code}.")
            }
        }
    }
}

impl error::Error for CredentialError {}
