use std::fmt;

use zeroize::Zeroize;

use crate::error::{CredentialError, KeyIssue};

/// Largest API key accepted by this crate.
///
/// Windows Credential Manager caps a generic credential blob at 2560 bytes, so
/// the same bound is applied on every platform instead of failing only when the
/// Windows backend is used. Real Alloto keys are far smaller.
pub const MAX_SECRET_BYTES: usize = 2560;

/// The Alloto API key held in memory.
///
/// The value is intentionally not `Clone`, `Copy`, `Serialize`, or `Display`.
/// Its `Debug` implementation is redacted, and `Drop` zeroizes the bytes. Use
/// [`ApiKey::expose`] only at the exact call site that needs the secret (for
/// example the D1 HTTP request), and never log or persist the result.
pub struct ApiKey {
    value: String,
}

impl ApiKey {
    /// Validate and take ownership of an API key supplied by the caller.
    ///
    /// The crate does not trim or otherwise rewrite the value. It only rejects
    /// empty or whitespace-only values, control characters, and values above
    /// [`MAX_SECRET_BYTES`]. No network request is made.
    pub fn parse(value: impl Into<String>) -> Result<Self, CredentialError> {
        let mut value = value.into();
        match Self::validate(&value) {
            Ok(()) => Ok(Self { value }),
            Err(issue) => {
                value.zeroize();
                Err(CredentialError::InvalidKey(issue))
            }
        }
    }

    /// Borrow the secret for the one operation that needs it.
    ///
    /// The caller must not log, serialize, or write the returned string.
    pub fn expose(&self) -> &str {
        &self.value
    }

    #[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
    pub(crate) fn from_stored(mut value: String) -> Result<Self, CredentialError> {
        match Self::validate(&value) {
            Ok(()) => Ok(Self { value }),
            Err(_) => {
                value.zeroize();
                Err(CredentialError::InvalidStoredValue)
            }
        }
    }

    fn validate(value: &str) -> Result<(), KeyIssue> {
        if value.trim().is_empty() {
            return Err(KeyIssue::Empty);
        }
        if value.chars().any(char::is_control) {
            return Err(KeyIssue::ControlCharacter);
        }
        if value.len() > MAX_SECRET_BYTES {
            return Err(KeyIssue::TooLong);
        }
        Ok(())
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKey(<redacted>)")
    }
}

impl Drop for ApiKey {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}
