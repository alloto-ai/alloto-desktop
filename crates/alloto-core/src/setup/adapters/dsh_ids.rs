//! Identifiers read from the shipped DeepSeek Harness reference tables.
//!
//! These are public product identifiers (a plugin entry id and a model id),
//! kept in one generated table so adapters and tests never spell them twice.

/// The registered client id of the harness in Alloto's own inventory.
pub(crate) const CLIENT_ID: &str = "deepseek-harness";

/// The built-in provider adapter row Alloto configures in both profiles.
pub(crate) const PROVIDER_ENTRY_ID: &str = "llm-pi-ai";

/// The entry that selects the default model for new sessions.
pub(crate) const DEFAULT_MODEL_ENTRY_ID: &str = "agent-default-model";

/// The Alloto model new DeepSeek Harness sessions prefer when the key has it.
pub(crate) const PREFERRED_MODEL_ID: &str = "deepseek-v4.1-flash";

/// The credential reference the provider row reads its key from.
pub(crate) const API_KEY_REF: &str = "ALLOTO_API_KEY";

/// The provider route key in the `providers` mapping.
pub(crate) const PROVIDER_ROUTE: &str = "alloto";

/// The profile patch files Alloto writes under the harness home.
pub(crate) const PROFILE_NAMES: [&str; 2] = ["web", "desktop"];
