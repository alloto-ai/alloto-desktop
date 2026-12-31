//! Bounded requests for the model catalog, subscription quota and signing in.
//!
//! Exactly one request is made per call. Redirects are disabled and
//! only a 2xx response is accepted. TLS is verified by the bundled roots,
//! ambient proxies are ignored, and production always uses the immutable
//! HTTPS literal.
//!
//! Hyper parses HTTP/1.1 with tracing compiled out. The input limit sits
//! between the socket (or TLS stream) and the parser, so it counts response
//! bytes before HTTP decoding or buffering and includes all framing.

use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, HeaderValue};
use hyper::{Method, Request, Response, Uri};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto::ring, pki_types::ServerName};
use zeroize::{Zeroize, Zeroizing};

use super::types::{ApiKey, Catalog, ClaudeModel, Endpoint, ErrorCode, Issue, Model, RowMetadata};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Separate limits on the response head and chunked trailers.
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;

/// Total HTTP input per connection (after TLS decryption, before HTTP parsing).
const MAX_HTTP_INPUT_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum response data, excluding HTTP framing.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// One fixed read, and how much may come back.
#[derive(Clone, Copy)]
struct Ask {
    target: &'static str,
    /// Claude's own clients send this header, and get their own list for it.
    claude: bool,
    timeout: Duration,
    input_limit: u64,
    body_limit: usize,
}

const PLAIN: Ask = Ask {
    target: "/v1/models",
    claude: false,
    timeout: REQUEST_TIMEOUT,
    input_limit: MAX_HTTP_INPUT_BYTES,
    body_limit: MAX_RESPONSE_BYTES,
};

/// Asked for right after [`PLAIN`] was answered, so a slow answer is given up
/// on sooner.
const CLAUDE: Ask = Ask {
    target: "/v1/models?limit=1000",
    claude: true,
    timeout: Duration::from_secs(10),
    ..PLAIN
};

/// Codex's list carries each model's full instructions, about 66 KB a model.
/// The version only selects the newest list the service has.
const CODEX: Ask = Ask {
    target: "/v1/models?client_version=999.0.0",
    claude: false,
    timeout: Duration::from_secs(10),
    input_limit: 9 * 1024 * 1024,
    body_limit: 8 * 1024 * 1024,
};

/// Fetch the model list for `key` from the fixed production endpoint.
pub fn fetch_models(key: &ApiKey) -> Result<Catalog, Issue> {
    fetch_models_at_endpoint(key, &Endpoint::production())
}

/// Fetch from an explicit endpoint. Only compiled for this crate's tests and
/// the explicit `test-endpoint` feature; the only non-production endpoint
/// that can be built is the literal nonzero loopback address.
#[cfg(any(test, feature = "test-endpoint"))]
pub fn fetch_models_at(key: &ApiKey, endpoint: &Endpoint) -> Result<Catalog, Issue> {
    fetch_models_at_endpoint(key, endpoint)
}

pub(crate) fn fetch_models_at_endpoint(
    key: &ApiKey,
    endpoint: &Endpoint,
) -> Result<Catalog, Issue> {
    fetch_with_input_limit(key, endpoint, MAX_HTTP_INPUT_BYTES)
}

/// Read what the service lists for Claude's own clients and for Codex, and
/// attach both to a catalog that was just fetched with `key`. Two more reads.
/// A list that cannot be read stays absent; the catalog itself is unaffected.
pub fn with_client_lists(key: &ApiKey, catalog: Catalog) -> Catalog {
    if !catalog.belongs_to(key) {
        return catalog;
    }
    let endpoint = catalog.endpoint().clone();
    let read = |ask: Ask| {
        let body = request_body(key, &endpoint, ask).ok()?;
        let value: Value = serde_json::from_slice(&body).ok()?;
        (!mentions(&value, key.expose())).then_some(value)
    };
    let (claude, codex) = std::thread::scope(|scope| {
        let spawn = |ask| {
            std::thread::Builder::new()
                .spawn_scoped(scope, move || read(ask))
                .ok()
        };
        let (claude, codex) = (spawn(CLAUDE), spawn(CODEX));
        let join = |thread: Option<std::thread::ScopedJoinHandle<'_, Option<Value>>>| {
            thread.and_then(|thread| thread.join().ok()).flatten()
        };
        (join(claude), join(codex))
    });
    catalog.with_client_lists(
        claude.as_ref().and_then(claude_rows),
        codex.and_then(codex_rows),
    )
}

/// The endpoint is the one that just validated this key. No environment
/// override, redirect or proxy can forward a credential to another host.
pub(super) fn quota_body(key: &ApiKey, endpoint: &Endpoint) -> Result<Zeroizing<Vec<u8>>, Issue> {
    request_body(
        key,
        endpoint,
        Ask {
            target: super::quota::PATH,
            claude: false,
            timeout: Duration::from_secs(8),
            input_limit: 80 * 1024,
            body_limit: 8 * 1024,
        },
    )
}

/// Whether any key or text in `value` contains the submitted key.
fn mentions(value: &Value, secret: &str) -> bool {
    match value {
        Value::String(text) => text.contains(secret),
        Value::Array(items) => items.iter().any(|item| mentions(item, secret)),
        Value::Object(members) => members
            .iter()
            .any(|(name, item)| name.contains(secret) || mentions(item, secret)),
        _ => false,
    }
}

/// An id that can be shown and written into a client's settings.
fn usable_id(id: &str) -> Option<&str> {
    let id = id.trim();
    (!id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)).then_some(id)
}

fn claude_rows(value: &Value) -> Option<Vec<ClaudeModel>> {
    let mut seen = HashSet::new();
    let rows = value.get("data")?.as_array()?.iter().filter_map(|row| {
        let text = |name: &str| {
            row.get(name)
                .and_then(Value::as_str)
                .filter(|text| !text.trim().is_empty() && !text.chars().any(char::is_control))
                .map(str::to_owned)
        };
        let id = usable_id(row.get("id")?.as_str()?)?;
        // The service without a list of its own for Claude sends every model.
        (id.starts_with("claude-") && seen.insert(id.to_owned())).then(|| ClaudeModel {
            id: id.to_owned(),
            display_name: text("display_name"),
            description: text("description"),
            family: text("anthropic_family_tier"),
        })
    });
    Some(rows.collect())
}

fn codex_rows(value: Value) -> Option<Vec<Value>> {
    let Value::Object(mut members) = value else {
        return None;
    };
    let Some(Value::Array(rows)) = members.remove("models") else {
        return None;
    };
    rows.iter()
        .all(|row| row.get("slug").and_then(Value::as_str).is_some())
        .then_some(rows)
}

fn fetch_with_input_limit(key: &ApiKey, endpoint: &Endpoint, limit: u64) -> Result<Catalog, Issue> {
    let ask = Ask {
        input_limit: limit,
        ..PLAIN
    };
    // Keep this blocking API callable even from within an existing Tokio runtime.
    let body = if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || request_body(key, endpoint, ask))
                .map_err(|_| unreachable())?
                .join()
                .map_err(|_| unreachable())?
        })?
    } else {
        request_body(key, endpoint, ask)?
    };
    let parsed = parse_models(std::str::from_utf8(&body).map_err(|_| read_failed())?);
    drop(body); // The raw response may itself contain the submitted key.
    let parsed = reject_key_echo(parsed?, key)?;
    if parsed.is_empty() {
        return Err(Issue::code(ErrorCode::NoModels));
    }
    let (models, metadata) = split_parsed(parsed);
    Ok(Catalog::new_with_metadata(
        models,
        metadata,
        endpoint.clone(),
        key,
    ))
}

/// One parsed row plus the optional gateway metadata. The metadata is kept out
/// of [`Model`] so the public two-field transport type stays unchanged for the
/// pure profile editor.
struct ParsedModel {
    model: Model,
    behaves_as: Option<String>,
    /// The exact `display_name` field, retained separately from [`Model::name`].
    display_name: Option<String>,
}

fn split_parsed(parsed: Vec<ParsedModel>) -> (Vec<Model>, Vec<RowMetadata>) {
    let mut models = Vec::with_capacity(parsed.len());
    let mut metadata = Vec::with_capacity(parsed.len());
    for row in parsed {
        models.push(row.model);
        metadata.push(RowMetadata {
            behaves_as: row.behaves_as,
            display_name: row.display_name,
        });
    }
    (models, metadata)
}

fn request_body(key: &ApiKey, endpoint: &Endpoint, ask: Ask) -> Result<Zeroizing<Vec<u8>>, Issue> {
    run(ask.timeout, async {
        let mut request = request(Method::GET, ask.target, Some(key))?;
        if ask.claude {
            request = request.header("anthropic-version", "2023-06-01");
        }
        let response = dial(endpoint, request, Vec::new(), ask.input_limit).await?;
        let status = response.status();
        if ask.target == super::quota::PATH {
            match status.as_u16() {
                // Missing on an older service, explicitly hidden, or authority
                // withdrawn: never keep a previous snapshot in these cases.
                204 | 401 | 403 | 404 | 405 => return Ok(Zeroizing::new(Vec::new())),
                200 => {}
                _ => return Err(read_failed()),
            }
        }
        if !status.is_success() {
            return Err(status_issue(status.as_u16()));
        }
        let bytes = read_body(response, ask.body_limit).await?;
        if ask.target == super::quota::PATH && bytes.is_empty() {
            return Err(read_failed());
        }
        Ok(bytes)
    })
}

/// One small call for signing in, on the same connection rules as the reads
/// above. The caller decides what each status means. With a body it is a POST.
pub(crate) fn call(
    endpoint: &Endpoint,
    target: &'static str,
    key: Option<&ApiKey>,
    body: Option<Vec<u8>>,
) -> Result<(u16, Zeroizing<Vec<u8>>), Issue> {
    run(Duration::from_secs(15), async {
        let method = if body.is_some() {
            Method::POST
        } else {
            Method::GET
        };
        let request = request(method, target, key)?.header(CONTENT_TYPE, "application/json");
        let response = dial(endpoint, request, body.unwrap_or_default(), 80 * 1024).await?;
        let status = response.status().as_u16();
        Ok((status, read_body(response, 8 * 1024).await?))
    })
}

fn run<T>(limit: Duration, work: impl Future<Output = Result<T, Issue>>) -> Result<T, Issue> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| unreachable())?;
    let result = runtime.block_on(async {
        tokio::time::timeout(limit, work)
            .await
            .map_err(|_| unreachable())?
    });
    // DNS may still be in the OS resolver after the deadline. Don't wait for it.
    runtime.shutdown_background();
    result
}

fn request(
    method: Method,
    target: &'static str,
    key: Option<&ApiKey>,
) -> Result<hyper::http::request::Builder, Issue> {
    let mut request = Request::builder()
        .method(method)
        .uri(target)
        .header(ACCEPT, "application/json")
        .header(CONNECTION, "close");
    if let Some(key) = key {
        let bearer = Zeroizing::new(format!("Bearer {}", key.expose()));
        let mut authorization = HeaderValue::from_str(&bearer).map_err(|_| unreachable())?;
        authorization.set_sensitive(true);
        request = request.header(AUTHORIZATION, authorization);
    }
    Ok(request)
}

async fn dial(
    endpoint: &Endpoint,
    request: hyper::http::request::Builder,
    body: Vec<u8>,
    input_limit: u64,
) -> Result<Response<Incoming>, Issue> {
    let uri: Uri = endpoint.origin().parse().map_err(|_| unreachable())?;
    let authority = uri.authority().ok_or_else(unreachable)?;
    let request = request
        .header(HOST, authority.as_str())
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| unreachable())?;
    // Direct dialing: no proxy discovery, pool, redirect or HTTP retry layer.
    let socket = TcpStream::connect((authority.host(), authority.port_u16().unwrap_or(443)))
        .await
        .map_err(|_| unreachable())?;

    if !endpoint.is_https() {
        #[cfg(any(test, feature = "test-endpoint"))]
        return send_request(socket, request, input_limit).await;
        #[cfg(not(any(test, feature = "test-endpoint")))]
        return Err(unreachable());
    }

    #[allow(
        deprecated,
        reason = "Keep the existing Rustls ring provider without a process-wide default"
    )]
    let provider = ring::default_provider();
    let tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| unreachable())?
        .with_root_certificates(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
        .with_no_client_auth();
    let server = ServerName::try_from(authority.host().to_owned()).map_err(|_| unreachable())?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(server, socket)
        .await
        .map_err(|_| unreachable())?;
    send_request(stream, request, input_limit).await
}

/// Tokio enforces the byte limit; turn exhaustion into a read error instead
/// of EOF so even a close-delimited response cannot be silently truncated.
struct BoundedInput<R>(Take<R>);

impl<R: AsyncRead + Unpin> AsyncRead for BoundedInput<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0.limit() == 0 && buf.remaining() != 0 {
            return Poll::Ready(Err(io::Error::other("HTTP input limit reached")));
        }
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

async fn send_request<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: T,
    request: Request<Full<Bytes>>,
    input_limit: u64,
) -> Result<Response<Incoming>, Issue> {
    let (read, write) = tokio::io::split(stream);
    let io = TokioIo::new(tokio::io::join(BoundedInput(read.take(input_limit)), write));
    let (mut sender, connection) = http1::Builder::new()
        .max_header_size(MAX_RESPONSE_HEADER_BYTES)
        .handshake(io)
        .await
        .map_err(|_| unreachable())?;
    tokio::spawn(connection);
    sender
        .send_request(request)
        .await
        .map_err(|_| unreachable())
}

async fn read_body(
    response: Response<Incoming>,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, Issue> {
    let mut body = response.into_body();
    // Read through the final frame (including trailers) before accepting any JSON.
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|_| read_failed())?.into_data() {
            if data.len() > limit - bytes.len() {
                return Err(payload_too_large());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes)
}

fn status_issue(status: u16) -> Issue {
    if status == 401 || status == 403 {
        return Issue::new(
            ErrorCode::InvalidKey,
            "The model list rejected this API key.",
        );
    }
    if (300..400).contains(&status) {
        return Issue::new(
            ErrorCode::Network,
            "The model list endpoint returned a redirect.",
        );
    }
    Issue::new(
        ErrorCode::Network,
        format!("The model list endpoint answered HTTP {status}."),
    )
}

fn unreachable() -> Issue {
    Issue::new(
        ErrorCode::Network,
        "The model list endpoint could not be reached.",
    )
}

fn payload_too_large() -> Issue {
    Issue::new(ErrorCode::Network, "The model list response is too large.")
}

fn read_failed() -> Issue {
    Issue::new(
        ErrorCode::Network,
        "The model list response could not be read.",
    )
}

/// A model id, generic name, exact display name, or `behaves_as` annotation is
/// free-form server data. It must never carry the exact submitted key into the
/// UI, a report, or a generated client configuration, even when the chosen UI
/// name differs from the retained string. The comparison is against the live
/// key only; the error deliberately contains no response text.
fn reject_key_echo(mut parsed: Vec<ParsedModel>, key: &ApiKey) -> Result<Vec<ParsedModel>, Issue> {
    let secret = key.expose();
    let echoed = parsed.iter().any(|row| {
        row.model.id.contains(secret)
            || row
                .model
                .name
                .as_deref()
                .is_some_and(|name| name.contains(secret))
            || row
                .display_name
                .as_deref()
                .is_some_and(|display_name| display_name.contains(secret))
            || row
                .behaves_as
                .as_deref()
                .is_some_and(|behaves_as| behaves_as.contains(secret))
    });
    if echoed {
        for row in &mut parsed {
            row.model.id.zeroize();
            if let Some(name) = row.model.name.as_mut() {
                name.zeroize();
            }
            if let Some(display_name) = row.display_name.as_mut() {
                display_name.zeroize();
            }
            if let Some(behaves_as) = row.behaves_as.as_mut() {
                behaves_as.zeroize();
            }
        }
        return Err(Issue::new(
            ErrorCode::Network,
            "The model list response contained credential material.",
        ));
    }
    Ok(parsed)
}

fn parse_models(body: &str) -> Result<Vec<ParsedModel>, Issue> {
    let value: Value = serde_json::from_str(body).map_err(|_| {
        Issue::new(
            ErrorCode::Network,
            "The model list response is not valid JSON.",
        )
    })?;
    let list = value
        .get("data")
        .or_else(|| value.get("models"))
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .ok_or_else(|| {
            Issue::new(
                ErrorCode::Network,
                "The model list response has no model array.",
            )
        })?;

    let mut seen: HashSet<String> = HashSet::new();
    let mut parsed = Vec::new();
    for item in list {
        let (id, name, display_name, behaves_as) = if let Some(id) = item.as_str() {
            (id.to_owned(), None, None, None)
        } else {
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            // Keep the preexisting generic display selection for the rest of
            // the desktop UI: `name` first, then `display_name`. The exact
            // `display_name` is retained separately for `labelOverride`.
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| item.get("display_name").and_then(Value::as_str))
                .map(str::to_owned);
            let display_name = item
                .get("display_name")
                .and_then(Value::as_str)
                .map(str::to_owned);
            // Retain the raw string only. The inference mapping validates the
            // target; keeping it here lets credential echo rejection cover it.
            let behaves_as = item
                .get("behaves_as")
                .and_then(Value::as_str)
                .map(str::to_owned);
            (id.to_owned(), name, display_name, behaves_as)
        };
        let Some(id) = usable_id(&id).map(str::to_owned) else {
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        parsed.push(ParsedModel {
            model: Model {
                id,
                name: name.filter(|name| !name.trim().is_empty()),
            },
            behaves_as,
            display_name,
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_openai_and_plain_shapes() {
        let openai = parse_models(r#"{"data":[{"id":"a","name":"A"},{"id":"b"}]}"#).unwrap();
        assert_eq!(openai.len(), 2);
        let plain = parse_models(r#"["a","b"]"#).unwrap();
        assert_eq!(plain[0].model.id, "a");
    }

    #[test]
    fn generic_name_is_selected_for_ui_while_display_name_is_retained_separately() {
        let parsed = parse_models(
            r#"{"data":[{"id":"a","name":"A","display_name":"Shown","behaves_as":"claude-b"}]}"#,
        )
        .unwrap();
        // The preexisting generic UI selection is name-first.
        assert_eq!(parsed[0].model.name.as_deref(), Some("A"));
        assert_eq!(parsed[0].display_name.as_deref(), Some("Shown"));
        assert_eq!(parsed[0].behaves_as.as_deref(), Some("claude-b"));
    }

    #[test]
    fn display_name_still_fills_the_generic_name_when_name_is_absent() {
        let parsed = parse_models(r#"{"data":[{"id":"a","display_name":"Shown"}]}"#).unwrap();
        assert_eq!(parsed[0].model.name.as_deref(), Some("Shown"));
        assert_eq!(parsed[0].display_name.as_deref(), Some("Shown"));
    }

    #[test]
    fn deduplicates_and_skips_unsafe_model_ids() {
        let models = parse_models(
            r#"{"data":[{"id":"a"},{"id":"a"},{"id":" "},{"id":"x\ny"},{"name":"no id"},{"id":"ok","name":"  "}]}"#,
        )
        .unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].model.id, "a");
        assert_eq!(models[1].model.id, "ok");
        assert_eq!(models[1].model.name, None);
    }
}

#[cfg(test)]
mod loopback_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration as StdDuration, Instant};

    use serde_json::json;

    use crate::models::{InferenceModelsUpdate, plan_inference_models};

    /// How long to wait for an additional request after the first response.
    const QUIET_WINDOW: StdDuration = StdDuration::from_millis(100);

    /// Read one request head, however the client splits it across TCP reads.
    ///
    /// One `read` is not a request: a loaded runner can deliver the head in
    /// several segments, or nothing at all until a short socket timeout
    /// expires. Wait for the blank line that ends the head under a single
    /// bounded deadline so the fixture never asserts on a truncated or empty
    /// request.
    fn read_request_head(stream: &mut TcpStream) -> String {
        const HEADER_DEADLINE: StdDuration = StdDuration::from_secs(2);
        const MAX_HEAD_BYTES: usize = 4096;
        let deadline = Instant::now() + HEADER_DEADLINE;
        let mut head = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out reading request head: {:?}",
                String::from_utf8_lossy(&head)
            );
            stream.set_read_timeout(Some(remaining)).ok();
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => {
                    head.extend_from_slice(&chunk[..size]);
                    if head.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                    assert!(
                        head.len() < MAX_HEAD_BYTES,
                        "request head exceeded {MAX_HEAD_BYTES} bytes"
                    );
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    // A per-read timeout under load is not a failed request;
                    // keep waiting under the overall deadline.
                }
                Err(error) => panic!("reading request head failed: {error}"),
            }
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    fn response_with_body(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn chunked_response(body: &[u8]) -> Vec<u8> {
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nTrailer: X-Model-Count\r\nConnection: close\r\n\r\n".to_vec();
        response.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        response.extend_from_slice(body);
        response.extend_from_slice(b"\r\n0\r\nX-Model-Count: 1\r\n\r\n");
        response
    }

    /// Serve exactly the given bytes for every request and count connections.
    /// The fixture verifies the request shape, so a second request would fail
    /// the count assertion instead of silently passing.
    fn serve(response: Vec<u8>) -> (u16, Arc<AtomicUsize>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, 0);
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            // The first request must arrive promptly; after a response, only
            // a short quiet window remains to catch a duplicate request.
            let mut deadline = Instant::now() + StdDuration::from_secs(2);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        seen.fetch_add(1, Ordering::SeqCst);
                        // macOS may inherit nonblocking from the listener.
                        stream.set_nonblocking(false).unwrap();
                        let text = read_request_head(&mut stream);
                        assert!(text.starts_with("GET /v1/models HTTP/1.1"), "{text}");
                        let lower = text.to_ascii_lowercase();
                        assert!(lower.contains("authorization: bearer sk-test"), "{text}");
                        assert!(
                            !lower.contains("anthropic-version"),
                            "the plain model list must not send anthropic-version: {text}"
                        );
                        // A client that stops at the payload cap closes early.
                        stream.write_all(&response).ok();
                        stream.flush().ok();
                        deadline = Instant::now() + QUIET_WINDOW;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(StdDuration::from_millis(1));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            }
        });
        (port, count, handle)
    }

    #[test]
    fn desktop_quota_is_one_bounded_key_read_with_no_redirect_or_session() {
        use super::super::quota::fetch_quota;
        let read = |reply: Vec<u8>| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let head = read_request_head(&mut stream).to_ascii_lowercase();
                assert!(head.starts_with("get /v1/desktop/quota http/1.1\r\n"));
                assert!(head.contains("authorization: bearer sk-test\r\n"));
                assert!(!head.contains("cookie:"));
                stream.write_all(&reply).ok();
            });
            let result = fetch_quota(
                &ApiKey::parse("sk-test").unwrap(),
                &Endpoint::test_loopback(port).unwrap(),
            );
            server.join().unwrap();
            result
        };
        let body = br#"{"plan":"Go","as_of":1800000000,"window_5h":{"used_percent":100,"resets_at":1800000600},"month":{"used_percent":58,"resets_at":1801000000}}"#;
        let quota = read(response_with_body(body)).unwrap().unwrap();
        assert!(quota.window_7d.is_none());
        assert_eq!(quota.window_5h.unwrap().used_percent, 100);
        assert_eq!(quota.month.used_percent, 58);
        assert_eq!(quota.term_elapsed_percent, None);
        let mut fixed: serde_json::Value = serde_json::from_slice(body).unwrap();
        fixed["term_elapsed_percent"] = 43.into();
        let snapshot = read(response_with_body(&serde_json::to_vec(&fixed).unwrap()))
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.term_elapsed_percent, Some(43));
        fixed["term_elapsed_percent"] = 101.into();
        assert!(read(response_with_body(&serde_json::to_vec(&fixed).unwrap())).is_err());
        for status in [204, 401, 403, 404, 405] {
            assert!(
                read(format!("HTTP/1.1 {status} Hidden\r\nContent-Length: 0\r\n\r\n").into_bytes())
                    .unwrap()
                    .is_none()
            );
        }
        for status in [302, 429, 503] {
            assert!(read(format!("HTTP/1.1 {status} Error\r\nLocation: https://example.org\r\nContent-Length: 0\r\n\r\n").into_bytes()).is_err());
        }
        assert!(read(response_with_body(b"")).is_err());
        assert!(read(response_with_body(&vec![b'x'; 8193])).is_err());
        let echo = String::from_utf8(body.to_vec())
            .unwrap()
            .replace("Go", "sk-test");
        assert!(read(response_with_body(echo.as_bytes())).is_err());
    }

    fn fetch(port: u16) -> Result<Catalog, Issue> {
        let key = ApiKey::parse("sk-test").unwrap();
        fetch_models_at(&key, &Endpoint::test_loopback(port).unwrap())
    }

    /// Answer the plain list, Claude's list and Codex's list, each once, by
    /// what the request looks like. An empty body is a refused request.
    fn serve_client_lists(
        claude: &'static str,
        codex: &'static str,
    ) -> (u16, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut heads = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let head = read_request_head(&mut stream).to_ascii_lowercase();
                let body = if head.contains("client_version=") {
                    codex
                } else if head.contains("anthropic-version: 2023-06-01") {
                    claude
                } else {
                    r#"{"data":[{"id":"claude-opus-5-6-eco"},{"id":"gpt-6"}]}"#
                };
                if body.is_empty() {
                    stream
                        .write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else {
                    stream
                        .write_all(&response_with_body(body.as_bytes()))
                        .unwrap();
                }
                heads.push(head);
            }
            heads.sort();
            heads
        });
        (port, handle)
    }

    fn fetch_all(claude: &'static str, codex: &'static str) -> (Catalog, Vec<String>) {
        let (port, server) = serve_client_lists(claude, codex);
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = with_client_lists(&key, fetch(port).unwrap());
        (catalog, server.join().unwrap())
    }

    const CLAUDE_LIST: &str = r#"{"data":[
        {"id":"claude-opus-5-6[Eco]","display_name":"Opus 5.6 [Eco]","description":"Opus 5.6 Eco","anthropic_family_tier":"opus"},
        {"id":"claude-opus-5-6[Eco]"},{"id":"gpt-6"},{"id":"claude-bad\u0007"},{"name":"no id"}]}"#;
    const CODEX_LIST: &str = r#"{"models":[{"slug":"gpt-6","priority":1}]}"#;

    #[test]
    fn reads_the_list_each_kind_of_client_gets() {
        let (catalog, heads) = fetch_all(CLAUDE_LIST, CODEX_LIST);
        assert_eq!(catalog.models().len(), 2);
        let claude = catalog.claude_models().unwrap();
        assert_eq!(claude.len(), 1);
        assert_eq!(claude[0].id, "claude-opus-5-6[Eco]");
        assert_eq!(claude[0].plain_id(), "claude-opus-5-6-eco");
        assert_eq!(claude[0].display_name.as_deref(), Some("Opus 5.6 [Eco]"));
        assert_eq!(claude[0].family.as_deref(), Some("opus"));
        assert_eq!(
            catalog.codex_entries().unwrap(),
            [json!({ "slug": "gpt-6", "priority": 1 })]
        );
        // One request for each list, and only Claude's carries Claude's header.
        assert!(heads[0].starts_with("get /v1/models http/1.1"), "{heads:?}");
        assert!(heads[1].starts_with("get /v1/models?client_version="));
        assert!(heads[2].starts_with("get /v1/models?limit=1000"));
        for (head, claude) in heads.iter().zip([false, false, true]) {
            assert!(head.contains("authorization: bearer sk-test"));
            assert_eq!(head.contains("anthropic-version"), claude, "{head}");
        }
    }

    #[test]
    fn a_client_list_that_cannot_be_used_leaves_the_rest_alone() {
        let (catalog, _) = fetch_all("", CODEX_LIST);
        assert!(catalog.claude_models().is_none());
        assert_eq!(catalog.codex_entries().unwrap().len(), 1);

        for codex in [
            "",
            "not json",
            r#"{"data":[{"id":"gpt-6"}]}"#,
            r#"{"models":[{"slug":"gpt-6"},{"id":"no slug"}]}"#,
            // An answer that repeats the key is never written into a file.
            r#"{"models":[{"slug":"gpt-6","description":"for sk-test"}]}"#,
            r#"{"models":[{"slug":"gpt-6","sk-test":1}]}"#,
        ] {
            let (catalog, _) = fetch_all(CLAUDE_LIST, codex);
            assert!(catalog.codex_entries().is_none(), "{codex}");
            assert_eq!(catalog.claude_models().unwrap().len(), 1);
            assert_eq!(catalog.models().len(), 2);
        }

        // A key without GPT models gets an empty list, which is an answer.
        let (catalog, _) = fetch_all(CLAUDE_LIST, r#"{"models":[]}"#);
        assert_eq!(catalog.codex_entries(), Some(&[][..]));
    }

    #[test]
    fn a_catalog_of_another_key_is_not_extended() {
        let catalog = Catalog::new(
            vec![Model {
                id: "gpt-6".to_owned(),
                name: None,
            }],
            Endpoint::test_loopback(9).unwrap(),
            &ApiKey::parse("sk-other").unwrap(),
        );
        let catalog = with_client_lists(&ApiKey::parse("sk-test").unwrap(), catalog);
        assert!(catalog.claude_models().is_none() && catalog.codex_entries().is_none());
    }

    #[test]
    fn makes_exactly_one_get_and_hides_the_key() {
        let (port, count, handle) = serve(response_with_body(br#"{"data":[{"id":"m1"}]}"#));
        let catalog = fetch(port).unwrap();
        handle.join().unwrap();
        assert_eq!(catalog.models()[0].id, "m1");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(!format!("{catalog:?}").contains("sk-test"));
    }

    #[test]
    fn maps_401_to_invalid_key() {
        let (port, _, handle) = serve(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        );
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidKey);
        assert!(!error.message.contains("sk-test"));
        assert!(!error.message.contains("127.0.0.1"));
    }

    #[test]
    fn server_errors_use_a_fixed_message_without_the_endpoint() {
        let (port, _, handle) = serve(
            b"HTTP/1.1 500 Internal Server Error\r\nX-Echo: sk-test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        );
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(error.message, "The model list endpoint answered HTTP 500.");
        assert!(!error.message.contains("127.0.0.1"));
        assert!(!error.message.contains("sk-test"));
        assert!(!error.message.contains("X-Echo"));
    }

    #[test]
    fn refuses_redirects() {
        let (port, _, handle) = serve(
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        );
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list endpoint returned a redirect."
        );
        assert!(!error.message.contains("example.com"));
    }

    #[test]
    fn transport_failures_are_fixed_and_redacted() {
        // A port that was just released refuses connections.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = fetch(port).unwrap_err();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list endpoint could not be reached."
        );
        assert!(!error.message.contains("127.0.0.1"));
        assert!(!error.message.contains("sk-test"));
    }

    #[test]
    fn a_closed_connection_mid_response_is_fixed_and_redacted() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                // Close without writing any response bytes.
            }
        });
        let error = fetch(port).unwrap_err();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list endpoint could not be reached."
        );
        assert!(!error.message.contains("sk-test"));
    }

    #[test]
    fn rejects_a_payload_over_the_cap_without_keeping_it() {
        let mut body = Vec::with_capacity(MAX_RESPONSE_BYTES + 1);
        body.resize(MAX_RESPONSE_BYTES + 1, b'a');
        let (port, _, handle) = serve(response_with_body(&body));
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(error.message, "The model list response is too large.");
        assert!(!error.message.contains("127.0.0.1"));
    }

    #[test]
    fn an_empty_model_list_is_no_models() {
        let (port, _, handle) = serve(response_with_body(br#"{"data":[]}"#));
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::NoModels);
    }

    #[test]
    fn decodes_a_chunked_response_with_library_framing() {
        let response = chunked_response(br#"{"data":[{"id":"m1"}]}"#);
        let limit = response.len() as u64;
        let (port, _, handle) = serve(response);
        let endpoint = Endpoint::test_loopback(port).unwrap();
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = fetch_with_input_limit(&key, &endpoint, limit).unwrap();
        handle.join().unwrap();
        assert_eq!(catalog.models()[0].id, "m1");
    }

    #[test]
    fn total_input_budget_includes_the_end_of_trailers() {
        let response = chunked_response(br#"{"data":[{"id":"m1"}]}"#);
        let limit = response.len() as u64 - 1;
        let (port, count, handle) = serve(response);
        let endpoint = Endpoint::test_loopback(port).unwrap();
        let key = ApiKey::parse("sk-test").unwrap();
        let result = fetch_with_input_limit(&key, &endpoint, limit);
        handle.join().unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(error.message, "The model list response could not be read.");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn exhausted_input_budget_is_not_a_connection_close() {
        let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[\"m1\"]";
        let (port, _, handle) = serve(response.to_vec());
        let endpoint = Endpoint::test_loopback(port).unwrap();
        let key = ApiKey::parse("sk-test").unwrap();
        let result = fetch_with_input_limit(&key, &endpoint, response.len() as u64);
        handle.join().unwrap();
        assert_eq!(
            result.unwrap_err(),
            Issue::new(
                ErrorCode::Network,
                "The model list response could not be read."
            )
        );
    }

    #[test]
    fn rejects_a_model_id_that_echoes_the_key() {
        let (port, _, handle) = serve(response_with_body(
            br#"{"data":[{"id":"sk-test-model"},{"id":"m2"}]}"#,
        ));
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list response contained credential material."
        );
        assert!(!error.message.contains("sk-test"));
        assert!(!error.message.contains("127.0.0.1"));
    }

    #[test]
    fn rejects_a_model_name_that_echoes_the_key() {
        let (port, _, handle) = serve(response_with_body(
            br#"{"data":[{"id":"m1","name":"sk-test display"}]}"#,
        ));
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list response contained credential material."
        );
        assert!(!error.message.contains("sk-test"));
    }

    #[test]
    fn rejects_a_behaves_as_that_echoes_the_key() {
        let (port, _, handle) = serve(response_with_body(
            br#"{"data":[{"id":"claude-a","behaves_as":"sk-test-model"}]}"#,
        ));
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list response contained credential material."
        );
        assert!(!error.message.contains("sk-test"));
    }

    #[test]
    fn retains_display_name_for_the_label_and_rejects_a_nonselected_echo() {
        // The generic UI name is selected (name-first) and is clean, but the
        // separately retained `display_name` echoes the key. Every retained
        // string must be checked, not only the chosen UI name.
        let (port, _, handle) = serve(response_with_body(
            br#"{"data":[{"id":"claude-a","name":"Visible UI","display_name":"sk-test hidden"}]}"#,
        ));
        let error = fetch(port).unwrap_err();
        handle.join().unwrap();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list response contained credential material."
        );
        assert!(!error.message.contains("sk-test"));
    }

    #[test]
    fn both_name_and_display_name_use_the_exact_display_name_for_the_label() {
        // Parser-to-plan regression: the generic `name` is what the rest of
        // the UI shows, but `labelOverride` must be the exact `display_name`.
        let fixture = br#"{"data":[
            {"id":"claude-a","name":"Generic UI","display_name":"Exact Label","behaves_as":"claude-b"}
        ]}"#;
        let (port, count, handle) = serve(response_with_body(fixture));
        let catalog = fetch(port).unwrap();
        handle.join().unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);

        assert_eq!(
            catalog.models()[0].name.as_deref(),
            Some("Generic UI"),
            "the preexisting generic UI selection is unchanged"
        );
        assert_eq!(catalog.display_name("claude-a"), Some("Exact Label"));

        let InferenceModelsUpdate::Replace(models) = plan_inference_models(&catalog, None) else {
            panic!("expected a replacement list");
        };
        assert_eq!(
            models.to_json(),
            json!([{
                "name": "claude-a",
                "behavesAs": "claude-b",
                "labelOverride": "Exact Label"
            }])
        );
        assert!(!models.to_json().to_string().contains("Generic UI"));
        assert!(!models.to_json().to_string().contains("supports1m"));
    }

    #[test]
    fn an_old_gateway_without_metadata_is_unannotated_and_never_writes() {
        // Pre-#356 gateways send only `id`/`name`, with no `display_name` or
        // `behaves_as`. A successful catalog with no eligible explicit
        // annotation is unannotated: the desktop mapping must not write a
        // plain-string list.
        let (port, _, handle) = serve(response_with_body(
            br#"{"data":[{"id":"claude-a","name":"Display A"},{"id":"claude-b"}]}"#,
        ));
        let catalog = fetch(port).unwrap();
        handle.join().unwrap();

        let update = plan_inference_models(&catalog, Some(&json!(["claude-old"])));
        assert_eq!(update, InferenceModelsUpdate::NoExplicitAnnotation);
        assert!(update.is_unannotated());
        assert!(!update.should_write());
        assert_eq!(update.replacement(), None);
    }

    #[test]
    fn gateway_fixture_publishes_only_eligible_claude_rows() {
        // Mirrors the #356 discovery shape: `display_name` on every row, and
        // `behaves_as` only on rows that are not already the official model.
        // The non-prefix alias is a real gateway fixture; it must be parsed but
        // never published. A canonical Claude id with an explicit annotation
        // becomes an object carrying the exact display name.
        let fixture = br#"{"data":[
            {"id":"alias","object":"model","display_name":"alias"},
            {"id":"ca1-messages-legacy","display_name":"Served Legacy","owned_by":"alloto-gateway","behaves_as":"claude-opus-5-5"},
            {"id":"claude-opus-5-5","display_name":"Claude Opus 5.5","owned_by":"alloto-gateway"},
            {"id":"deepseek-v4.1-flash","display_name":"DeepSeek V4.1 Flash"},
            {"id":"gpt-6.1-sol","display_name":"GPT 6.1 Sol","behaves_as":"claude-sonnet-5-5"},
            {"id":"claude-legacy-alias","display_name":"Legacy Alias","behaves_as":"claude-sonnet-4-6"}
        ]}"#;
        let (port, count, handle) = serve(response_with_body(fixture));
        let catalog = fetch(port).unwrap();
        handle.join().unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // The non-prefix alias and its annotation are retained on the catalog
        // so credential and display handling still applies to them.
        let legacy = catalog
            .models()
            .iter()
            .find(|model| model.id == "ca1-messages-legacy")
            .expect("the parsed catalog keeps the non-prefix row");
        assert_eq!(legacy.name.as_deref(), Some("Served Legacy"));
        assert_eq!(
            catalog.behaves_as("ca1-messages-legacy"),
            Some("claude-opus-5-5")
        );

        let InferenceModelsUpdate::Replace(models) = plan_inference_models(&catalog, None) else {
            panic!("expected a replacement list");
        };
        assert_eq!(
            models.to_json(),
            json!([
                "claude-opus-5-5",
                {
                    "name": "claude-legacy-alias",
                    "behavesAs": "claude-sonnet-4-6",
                    "labelOverride": "Legacy Alias"
                }
            ]),
            "the excluded non-prefix alias must not be inferred as a Claude row"
        );
        assert!(!models.to_json().to_string().contains("supports1m"));
    }
}
