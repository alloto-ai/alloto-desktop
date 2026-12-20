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
//! * Exactly one `GET /v1/models` is made per call. Redirects are disabled,
//!   ambient proxies are ignored, retries are not attempted, and only a 2xx
//!   response with a JSON model array is accepted.
//! * HTTP/1.1 framing is parsed by `ureq` 3 / `ureq-proto`. The status line
//!   and response headers are capped at 64 KiB, chunk-size lines and chunked
//!   framing are bounded by the library, and the decoded body is capped at
//!   1 MiB. No framing parser lives in this module.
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

mod http;
mod types;

pub use http::fetch_models;
#[cfg(any(test, feature = "test-endpoint"))]
pub use http::fetch_models_at;
pub use types::{ApiKey, Catalog, Endpoint, ErrorCode, Issue, Model};
