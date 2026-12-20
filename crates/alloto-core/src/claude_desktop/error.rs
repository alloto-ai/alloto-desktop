//! Stable, path-free errors for the Claude Desktop configuration transaction.
//!
//! No variant carries a path, a file name, a profile value, or credential
//! material. Callers can map [`ErrorCode`] to their own user-facing text.

use std::fmt;

/// Why a profile read, edit, write, or restore was refused.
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
    /// `_meta.json` is malformed or does not describe exactly one active profile.
    InvalidMeta,
    /// `_meta.json` has no usable `appliedId`.
    MissingAppliedProfile,
    /// A profile id is not a single safe path component.
    InvalidProfileId,
    /// More than one profile or entry could be the active profile.
    AmbiguousProfile,
    /// The active profile file does not exist.
    MissingProfileFile,
    /// The active profile is not the documented Alloto gateway profile.
    NotCanonicalGateway,
    /// The active profile or its bytes changed after the caller read them.
    StaleProfile,
    /// The caller chose no models. Writing an empty list would hide every model.
    NoModels,
    /// The caller chose more than the Claude Desktop schema limit.
    TooManyModels,
    /// Two rows have the same model name.
    DuplicateModel,
    /// A row has an empty name, `behavesAs`, or `labelOverride`.
    EmptyModelField,
    /// This host or build has no proven atomic/ACL replacement path.
    UnsupportedHost,
    /// A bounded filesystem operation failed. The underlying path is not exposed.
    Io,
}

impl ErrorCode {
    /// The stable machine-readable string for this code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid_json",
            Self::DuplicateKey => "duplicate_key",
            Self::RootNotObject => "root_not_object",
            Self::InferenceModelsNotArray => "inference_models_not_array",
            Self::InvalidMeta => "invalid_meta",
            Self::MissingAppliedProfile => "missing_applied_profile",
            Self::InvalidProfileId => "invalid_profile_id",
            Self::AmbiguousProfile => "ambiguous_profile",
            Self::MissingProfileFile => "missing_profile_file",
            Self::NotCanonicalGateway => "not_canonical_gateway",
            Self::StaleProfile => "stale_profile",
            Self::NoModels => "no_models",
            Self::TooManyModels => "too_many_models",
            Self::DuplicateModel => "duplicate_model",
            Self::EmptyModelField => "empty_model_field",
            Self::UnsupportedHost => "unsupported_host",
            Self::Io => "io",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::InvalidJson => "The configuration is not strict JSON.",
            Self::DuplicateKey => "The configuration repeats an object key.",
            Self::RootNotObject => "The configuration root is not an object.",
            Self::InferenceModelsNotArray => "The existing inferenceModels value is not an array.",
            Self::InvalidMeta => "_meta.json does not describe exactly one active profile.",
            Self::MissingAppliedProfile => "_meta.json has no usable appliedId.",
            Self::InvalidProfileId => "The active profile id is not a safe file name.",
            Self::AmbiguousProfile => "The active profile is ambiguous.",
            Self::MissingProfileFile => "The active profile file is missing.",
            Self::NotCanonicalGateway => "The active profile is not the documented Alloto gateway.",
            Self::StaleProfile => "The active profile changed before it could be replaced.",
            Self::NoModels => "No models were selected.",
            Self::TooManyModels => "Too many models were selected.",
            Self::DuplicateModel => "A model name is duplicated.",
            Self::EmptyModelField => "A model field is empty.",
            Self::UnsupportedHost => "This host has no proven safe configuration writer.",
            Self::Io => "A bounded filesystem operation failed.",
        }
    }
}

/// A path-free transaction error.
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
