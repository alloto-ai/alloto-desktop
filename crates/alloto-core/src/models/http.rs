//! The single model-list request.
//!
//! Exactly one `GET /v1/models` is made per call. Redirects are disabled and
//! only a 2xx response is accepted: ureq 2.12 returns a 3xx response as
//! `Ok` when `redirects(0)` is set, so the status must be checked explicitly.
//! TLS is verified by the bundled roots, environment proxies are ignored, and
//! production always uses the immutable HTTPS literal.

use std::io::Read;
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use super::types::{ApiKey, Catalog, Endpoint, ErrorCode, Issue, Model};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A model list is a few kilobytes. Anything larger is rejected without
/// keeping the bytes, so a misbehaving endpoint cannot exhaust memory.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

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

fn fetch_models_at_endpoint(key: &ApiKey, endpoint: &Endpoint) -> Result<Catalog, Issue> {
    let mut builder = ureq::AgentBuilder::new()
        .redirects(0)
        .try_proxy_from_env(false)
        .timeout(REQUEST_TIMEOUT);
    if endpoint.is_https() {
        builder = builder.https_only(true);
    }
    let agent = builder.build();

    // The header value necessarily contains the key. Keep our copy in a
    // zeroizing buffer so it is cleared when this function returns.
    let authorization = Zeroizing::new(format!("Bearer {}", key.expose()));
    let response = agent
        .get(&endpoint.models_url())
        .set("Authorization", authorization.as_str())
        .set("Accept", "application/json")
        .call();

    let response = match response {
        Ok(response) => response,
        Err(ureq::Error::Status(status, response)) => {
            drop(response);
            return Err(status_issue(status));
        }
        Err(ureq::Error::Transport(_)) => {
            // Never include the transport text: it can carry the endpoint,
            // proxy details, or other host configuration.
            return Err(unreachable());
        }
    };

    // ureq reports 4xx/5xx as `Error::Status`, but with redirects disabled a
    // 3xx response is returned as `Ok`. Insist on 2xx here as well.
    let status = response.status();
    if !(200..300).contains(&status) {
        drop(response);
        return Err(status_issue(status));
    }

    let body = read_body(response)?;
    let models = parse_models(&body)?;
    if models.is_empty() {
        return Err(Issue::code(ErrorCode::NoModels));
    }
    Ok(Catalog::new(models, endpoint.clone(), key))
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

fn read_body(response: ureq::Response) -> Result<String, Issue> {
    // Response bytes and transport text may mention the endpoint, a proxy, or
    // an upstream header value. Reports get a fixed message instead.
    let limit = MAX_RESPONSE_BYTES as u64 + 1;
    let mut bytes = Vec::new();
    if response
        .into_reader()
        .take(limit)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Err(read_failed());
    }
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(Issue::new(
            ErrorCode::Network,
            "The model list response is too large.",
        ));
    }
    String::from_utf8(bytes).map_err(|_| read_failed())
}

fn read_failed() -> Issue {
    Issue::new(
        ErrorCode::Network,
        "The model list response could not be read.",
    )
}

fn parse_models(body: &str) -> Result<Vec<Model>, Issue> {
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

    let mut models = Vec::new();
    for item in list {
        let (id, name) = if let Some(id) = item.as_str() {
            (id.to_owned(), None)
        } else {
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| item.get("display_name").and_then(Value::as_str))
                .map(str::to_owned);
            (id.to_owned(), name)
        };
        let id = id.trim();
        if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
            continue;
        }
        if models.iter().any(|model: &Model| model.id == id) {
            continue;
        }
        models.push(Model {
            id: id.to_owned(),
            name: name.filter(|name| !name.trim().is_empty()),
        });
    }
    Ok(models)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_openai_and_plain_shapes() {
        let openai = parse_models(r#"{"data":[{"id":"a","name":"A"},{"id":"b"}]}"#).unwrap();
        assert_eq!(openai.len(), 2);
        let plain = parse_models(r#"["a","b"]"#).unwrap();
        assert_eq!(plain[0].id, "a");
    }

    #[test]
    fn deduplicates_and_skips_unsafe_model_ids() {
        let models = parse_models(
            r#"{"data":[{"id":"a"},{"id":"a"},{"id":" "},{"id":"x\ny"},{"name":"no id"},{"id":"ok","name":"  "}]}"#,
        )
        .unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].id, "a");
        assert_eq!(models[1].id, "ok");
        assert_eq!(models[1].name, None);
    }
}

#[cfg(test)]
mod loopback_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration as StdDuration, Instant};

    /// How long to wait for an additional request after the first response.
    const QUIET_WINDOW: StdDuration = StdDuration::from_millis(100);

    fn response_with_body(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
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
                        stream.set_read_timeout(Some(QUIET_WINDOW)).ok();
                        let mut request = [0u8; 4096];
                        let size = stream.read(&mut request).unwrap_or(0);
                        let text = String::from_utf8_lossy(&request[..size]);
                        assert!(text.starts_with("GET /v1/models HTTP/1.1"), "{text}");
                        assert!(text.contains("Authorization: Bearer sk-test"), "{text}");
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

    fn fetch(port: u16) -> Result<Catalog, Issue> {
        let key = ApiKey::parse("sk-test").unwrap();
        fetch_models_at(&key, &Endpoint::test_loopback(port).unwrap())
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
    fn refuses_redirects_even_though_ureq_returns_them_as_ok() {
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
}
