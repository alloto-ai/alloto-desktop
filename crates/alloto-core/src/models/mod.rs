//! Read-only model discovery.
//!
//! This module owns the only runtime HTTP client for the model list. Setup
//! code adopts it instead of keeping a second copy:
//!
//! ```text
//! models::fetch_models(&models::ApiKey) -> Result<models::Catalog, models::Issue>
//! ```
//!
//! * The production endpoint is the immutable `https://api.alloto.ai` literal.
//!   There is no environment, proxy, or arbitrary-URL override.
//! * `fetch_models` makes exactly one `GET /v1/models` per call. Redirects are
//!   disabled, ambient proxies are ignored, retries are not attempted, and only
//!   a 2xx response with a JSON model array is accepted.
//! * `with_client_lists` adds what the service lists for Claude's own clients
//!   and for Codex: two more reads of the same address, one with Claude's
//!   version header and one with Codex's version parameter.
//! * Hyper parses HTTP/1.1 with tracing compiled out. Total HTTP input is
//!   capped at 2 MiB per connection, including response framing and trailers.
//!   The response head and trailers each have a 64 KiB limit, and response
//!   data is capped at 1 MiB.
//! * Errors are fixed, redacted messages; they never contain the key, the
//!   endpoint, transport text, or response bytes. A model id or display name
//!   that contains the exact submitted key is rejected as credential
//!   material.
//! * `ApiKey` does not implement `Serialize`, its `Debug` output is redacted,
//!   and its buffer is zeroized on drop.
//! * `Catalog` is bound to the key that fetched it (via `Catalog::belongs_to`)
//!   and exposes the endpoint that produced it (`Catalog::endpoint`).
//!
//! The `test-endpoint` feature adds `Endpoint::test_loopback(u16)` and
//! `fetch_models_at`. The address is the literal, nonzero `127.0.0.1:<port>`;
//! no other test endpoint can be constructed.
//!
//! `plan_inference_models` is the pure Claude Desktop `inferenceModels` mapping.
//! It performs no I/O. A successful catalog is unannotated - and must never
//! write the existing list - when it has no eligible canonical `claude-` row
//! with a valid, explicit `behaves_as` anywhere, including when it has zero
//! eligible Claude rows. With at least one such annotation it scans all
//! eligible rows before a stable, deduplicated 200-row selection (reserving one
//! slot for the first late annotated row when no annotated row is in the first
//! 200). The gateway's optional `behaves_as` turns that row into an object
//! whose label comes only from the exact gateway `display_name` (never the
//! generic `name`). A non-prefix alias is parsed but never published. Errors
//! never produce a `Catalog`, so transport, invalid, and empty responses cannot
//! authorize any cleanup or write.

mod http;
mod inference;
mod quota;
pub use quota::{QuotaWindow, SubscriptionQuota, fetch_quota};
mod types;

#[cfg(any(test, feature = "test-endpoint"))]
pub use http::fetch_models_at;
pub(crate) use http::{call as call_service, fetch_models_at_endpoint};
pub use http::{fetch_models, with_client_lists};
pub use inference::{
    INFERENCE_MODELS_LIMIT, InferenceModels, InferenceModelsUpdate, eligible_inference_model_ids,
    inference_models_match, plan_inference_models,
};
#[cfg(test)]
pub(crate) use types::RowMetadata;
pub use types::{ApiKey, Catalog, ClaudeModel, Endpoint, ErrorCode, Issue, MAX_KEY_BYTES, Model};
