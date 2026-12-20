//! Stable, path-free errors for the pure profile field editor.
//!
//! No variant carries a path, a file name, a profile value, or any returned
//! profile bytes.

use std::fmt;

/// Why a pure profile edit or restore was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// The document is not strict UTF-8 JSON.
    InvalidJson,
    /// An object repeats a key. Duplicate keys make field ownership ambiguous.
    DuplicateKey,
    /// The document root is not a single JSON object.
    RootNotObject,
    /// An existing `inferenceModels` value is not an array.
    InferenceModelsNotArray,
}

impl ErrorCode {
    /// The stable machine-readable string for this code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid_json",
            Self::DuplicateKey => "duplicate_key",
            Self::RootNotObject => "root_not_object",
            Self::InferenceModelsNotArray => "inference_models_not_array",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::InvalidJson => "The configuration is not strict JSON.",
            Self::DuplicateKey => "The configuration repeats an object key.",
            Self::RootNotObject => "The configuration root is not an object.",
            Self::InferenceModelsNotArray => "The existing inferenceModels value is not an array.",
        }
    }
}

/// A path-free editor error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    code: ErrorCode,
}

impl Error {
    pub(crate) fn new(code: ErrorCode) -> Self {
        Self { code }
    }

    /// The stable code for this error.
    pub fn code(self) -> ErrorCode {
        self.code
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for Error {}
