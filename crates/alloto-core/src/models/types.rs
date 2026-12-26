//! Public data types for the read-only model catalog.
//!
//! Nothing here ever serializes an API key, and nothing logs one. `ApiKey`
//! deliberately does not implement `Serialize`, its `Debug` output is
//! redacted, and its buffer is zeroized on drop.

use std::fmt;

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

/// Stable error codes for exactly one model-list request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidKey,
    Network,
    NoModels,
    InvalidConfig,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidKey => "invalid_key",
            Self::Network => "network",
            Self::NoModels => "no_models",
            Self::InvalidConfig => "invalid_config",
        }
    }
}

/// A safe, serializable transport error. It never carries the key, the
/// endpoint, response bytes, or transport text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub code: ErrorCode,
    pub message: String,
}

impl Issue {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn code(code: ErrorCode) -> Self {
        Self::new(code, default_message(code))
    }
}

fn default_message(code: ErrorCode) -> String {
    match code {
        ErrorCode::InvalidKey => "The API key was rejected.",
        ErrorCode::Network => "The model list could not be reached.",
        ErrorCode::NoModels => "The account has no available models.",
        ErrorCode::InvalidConfig => "The endpoint is not an allowed Alloto endpoint.",
    }
    .to_owned()
}

/// An API key supplied by the GUI or CLI.
///
/// Parsing rejects empty values, values longer than [`MAX_KEY_BYTES`], and
/// anything that is not printable ASCII, so a key can never inject a header or
/// be mangled by transport encoding. The value is cleared when dropped.
#[derive(Clone)]
pub struct ApiKey(Zeroizing<String>);

/// The longest accepted API key, in bytes, before trimming.
///
/// Front ends that read a key from standard input bound their buffer with this
/// same limit so an over-long input is rejected instead of truncated.
pub const MAX_KEY_BYTES: usize = 512;

impl ApiKey {
    pub fn parse(raw: impl Into<String>) -> Result<Self, Issue> {
        let mut raw = raw.into();
        let outcome = (|| {
            let value = raw.trim();
            if value.is_empty() {
                return Err(Issue::new(ErrorCode::InvalidKey, "The API key is empty."));
            }
            if value.len() > MAX_KEY_BYTES {
                return Err(Issue::new(
                    ErrorCode::InvalidKey,
                    "The API key is too long.",
                ));
            }
            if !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
                return Err(Issue::new(
                    ErrorCode::InvalidKey,
                    "The API key contains characters that cannot be sent in a header.",
                ));
            }
            Ok(Self(Zeroizing::new(value.to_owned())))
        })();
        // The caller's buffer may have held the key longer than this value.
        raw.zeroize();
        outcome
    }

    /// The value is only readable inside this crate, immediately before it is
    /// placed in exactly one `Authorization` header.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    /// A one-way binding used to prove a `Catalog` came from this exact key.
    /// The digest is never printed.
    fn binding(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"alloto-models-catalog-v1\0");
        hasher.update(self.0.as_bytes());
        hasher.finalize().into()
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKey(<redacted>)")
    }
}

/// One model from `GET /v1/models`.
///
/// The two public fields are deliberately unchanged: the pure Desktop profile
/// editor builds `Model { id, name }` literals and must keep compiling against
/// the same transport type. The gateway's optional transport metadata is
/// retained on the [`Catalog`] instead, parallel to the models it describes.
/// `name` keeps the preexisting generic display selection (`name`, then
/// `display_name`); the exact `display_name` is tracked separately for the
/// Claude Desktop label override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Model {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Optional transport-only metadata for one catalog row.
///
/// This is private to the crate: the pure profile editor keeps building
/// two-field [`Model`] values, and the inference mapping reads the exact
/// display name from here rather than from [`Model::name`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RowMetadata {
    /// The raw gateway `behaves_as` annotation, if any.
    pub(crate) behaves_as: Option<String>,
    /// The exact gateway `display_name` field, if any. Unlike [`Model::name`],
    /// this is never populated from the generic `name` field.
    pub(crate) display_name: Option<String>,
}

/// One row of the list the service gives Claude's own clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeModel {
    /// The id Claude sends, for example `claude-opus-5-6[Eco]`.
    pub id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    /// The tier Claude files the model under, such as `opus`.
    pub family: Option<String>,
}

impl ClaudeModel {
    /// The same model's id everywhere else. Only Claude's list writes `[Eco]`,
    /// because Claude looks a model up without a trailing `[...]`.
    pub fn plain_id(&self) -> String {
        match self.id.strip_suffix("[Eco]") {
            Some(base) => format!("{base}-eco"),
            None => self.id.clone(),
        }
    }
}

/// The validated model list. Construction is private so a caller cannot
/// fabricate a catalog for a different key or endpoint.
#[derive(Clone)]
pub struct Catalog {
    models: Vec<Model>,
    /// Optional gateway metadata for each model, in the same order as `models`.
    metadata: Vec<RowMetadata>,
    /// What the service lists for Claude's own clients. `None`: not read.
    claude: Option<Vec<ClaudeModel>>,
    /// What the service lists for Codex, in Codex's own format. `None`: not read.
    codex: Option<Vec<serde_json::Value>>,
    endpoint: Endpoint,
    binding: [u8; 32],
}

impl Catalog {
    /// Build a catalog with no transport annotations. The pure profile editor
    /// and its tests keep constructing catalogs this way.
    pub(crate) fn new(models: Vec<Model>, endpoint: Endpoint, key: &ApiKey) -> Self {
        let metadata = vec![RowMetadata::default(); models.len()];
        Self {
            models,
            metadata,
            claude: None,
            codex: None,
            endpoint,
            binding: key.binding(),
        }
    }

    /// A list that came with no key, for a preview with made-up names. It
    /// belongs to nobody, so nothing can be written with it.
    pub fn unbound(models: Vec<Model>) -> Self {
        Self {
            metadata: vec![RowMetadata::default(); models.len()],
            models,
            claude: None,
            codex: None,
            endpoint: Endpoint::production(),
            // A key's binding is a hash, which is never all zero.
            binding: [0; 32],
        }
    }

    /// Build a catalog that also carries the gateway's optional transport
    /// metadata. `metadata` is aligned one-to-one with `models`.
    pub(crate) fn new_with_metadata(
        models: Vec<Model>,
        metadata: Vec<RowMetadata>,
        endpoint: Endpoint,
        key: &ApiKey,
    ) -> Self {
        debug_assert_eq!(models.len(), metadata.len());
        let mut catalog = Self::new(models, endpoint, key);
        catalog.metadata = metadata;
        catalog
    }

    pub(crate) fn with_client_lists(
        mut self,
        claude: Option<Vec<ClaudeModel>>,
        codex: Option<Vec<serde_json::Value>>,
    ) -> Self {
        self.claude = claude;
        self.codex = codex;
        self
    }

    pub fn models(&self) -> &[Model] {
        &self.models
    }

    /// What Claude's own clients list, or `None` when it could not be read.
    /// Some of these names work only in those clients.
    pub fn claude_models(&self) -> Option<&[ClaudeModel]> {
        self.claude.as_deref()
    }

    /// Codex's own entries for this key's GPT models, exactly as the service
    /// sent them, or `None` when they could not be read.
    pub(crate) fn codex_entries(&self) -> Option<&[serde_json::Value]> {
        self.codex.as_deref()
    }

    /// The optional gateway metadata aligned with each model in [`Self::models`].
    pub(crate) fn metadata(&self) -> &[RowMetadata] {
        &self.metadata
    }

    #[cfg(test)]
    fn row_metadata(&self, id: &str) -> Option<&RowMetadata> {
        self.models
            .iter()
            .position(|model| model.id == id)
            .and_then(|index| self.metadata.get(index))
    }

    /// The gateway `behaves_as` annotation for one model id, when present.
    #[cfg(test)]
    pub(crate) fn behaves_as(&self, id: &str) -> Option<&str> {
        self.row_metadata(id)
            .and_then(|metadata| metadata.behaves_as.as_deref())
    }

    /// The exact gateway `display_name` for one model id, when present.
    #[cfg(test)]
    pub(crate) fn display_name(&self, id: &str) -> Option<&str> {
        self.row_metadata(id)
            .and_then(|metadata| metadata.display_name.as_deref())
    }

    pub fn is_empty(&self) -> bool {
        self.models.is_empty()
    }

    pub fn primary_model(&self) -> Option<&Model> {
        self.models.first()
    }

    /// The exact service the successful request used, for display and for the
    /// manual-configuration evidence check.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Verify that this catalog belongs to `key`. A catalog fetched with one
    /// key can never be used to write a different key's configuration.
    pub fn belongs_to(&self, key: &ApiKey) -> bool {
        self.binding == key.binding()
    }
}

impl fmt::Debug for Catalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Catalog")
            .field("models", &self.models.len())
            .finish_non_exhaustive()
    }
}

/// The single validated API endpoint.
///
/// The production value is a compile-time HTTPS literal. Product builds have
/// no environment or arbitrary-URL override. Only the `test-endpoint` feature
/// (or this crate's tests) can build the literal loopback value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    url: String,
}

impl Endpoint {
    pub const PRODUCTION: &'static str = "https://api.alloto.ai";

    pub fn production() -> Self {
        Self {
            url: Self::PRODUCTION.to_owned(),
        }
    }

    #[cfg(any(test, feature = "test-endpoint"))]
    fn loopback(port: u16) -> Result<Self, Issue> {
        if port == 0 {
            return Err(Issue::new(
                ErrorCode::InvalidConfig,
                "The loopback endpoint needs a nonzero port.",
            ));
        }
        Ok(Self {
            url: format!("http://127.0.0.1:{port}"),
        })
    }

    /// Construct the literal loopback endpoint used by hosted isolation and
    /// integration tests. The address is fixed to `127.0.0.1`; there is no
    /// hostname, environment variable, proxy, or arbitrary URL input.
    #[cfg(any(test, feature = "test-endpoint"))]
    pub fn test_loopback(port: u16) -> Result<Self, Issue> {
        Self::loopback(port)
    }

    pub fn models_url(&self) -> String {
        format!("{}/v1/models", self.url)
    }

    pub fn origin(&self) -> &str {
        &self.url
    }

    pub fn v1(&self) -> String {
        format!("{}/v1", self.url)
    }

    pub(crate) fn is_https(&self) -> bool {
        self.url.starts_with("https://")
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_parsing_trims_and_rejects_unsafe_header_bytes() {
        assert!(ApiKey::parse("  sk-test  ").is_ok());
        assert_eq!(
            ApiKey::parse("   ").unwrap_err().code,
            ErrorCode::InvalidKey
        );
        for bad in [
            "sk test",
            "sk\ttest",
            "sk\ntest",
            "sk\rtest",
            "sk-\u{7f}",
            "sk-\u{e9}",
            "sk-\u{4e2d}",
        ] {
            let error = ApiKey::parse(bad.to_owned()).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidKey, "accepted {bad:?}");
            assert!(!error.message.contains(bad), "echoed the key");
        }
        let longest = "a".repeat(MAX_KEY_BYTES);
        assert!(ApiKey::parse(longest).is_ok());
        let long = "a".repeat(MAX_KEY_BYTES + 1);
        assert_eq!(ApiKey::parse(long).unwrap_err().code, ErrorCode::InvalidKey);
    }

    #[test]
    fn api_key_debug_is_redacted() {
        let key = ApiKey::parse("sk-test").unwrap();
        assert_eq!(format!("{key:?}"), "ApiKey(<redacted>)");
        assert!(!format!("{key:?}").contains("sk-test"));
    }

    #[test]
    fn a_catalog_is_bound_to_the_key_that_fetched_it() {
        let first = ApiKey::parse("sk-first").unwrap();
        let second = ApiKey::parse("sk-second").unwrap();
        let catalog = Catalog::new(
            vec![Model {
                id: "m1".to_owned(),
                name: None,
            }],
            Endpoint::production(),
            &first,
        );
        assert!(catalog.belongs_to(&first));
        assert!(!catalog.belongs_to(&second));
        assert_eq!(catalog.primary_model().unwrap().id, "m1");
        assert_eq!(catalog.endpoint(), &Endpoint::production());
        assert_eq!(format!("{catalog:?}"), "Catalog { models: 1, .. }");
    }

    #[test]
    fn production_endpoint_is_the_fixed_https_literal() {
        let endpoint = Endpoint::production();
        assert_eq!(endpoint.origin(), "https://api.alloto.ai");
        assert_eq!(endpoint.models_url(), "https://api.alloto.ai/v1/models");
        assert_eq!(endpoint.v1(), "https://api.alloto.ai/v1");
        assert_eq!(format!("{endpoint}"), "https://api.alloto.ai");
        assert!(endpoint.is_https());
    }

    #[test]
    fn loopback_endpoint_needs_an_explicit_nonzero_port() {
        assert!(Endpoint::test_loopback(0).is_err());
        let endpoint = Endpoint::test_loopback(8080).unwrap();
        assert_eq!(endpoint.origin(), "http://127.0.0.1:8080");
        assert_eq!(endpoint.models_url(), "http://127.0.0.1:8080/v1/models");
        assert!(!endpoint.is_https());
    }
}
