//! The single model-list request.
//!
//! Exactly one `GET /v1/models` is made per `fetch_models` call. Redirects are
//! disabled, TLS is verified by the default Rustls roots, and only the
//! explicit production HTTPS endpoint (or the feature-gated CI loopback) is
//! accepted.

use std::time::Duration;

use serde_json::Value;

use super::types::{ApiKey, Catalog, Endpoint, ErrorCode, Issue, Model};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub fn fetch_models(key: &ApiKey) -> Result<Catalog, Issue> {
    let endpoint = Endpoint::active()?;
    fetch_models_at(key, &endpoint)
}

fn fetch_models_at(key: &ApiKey, endpoint: &Endpoint) -> Result<Catalog, Issue> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(REQUEST_TIMEOUT)
        .build();
    let url = endpoint.models_url();
    let response = agent
        .get(&url)
        .set("Authorization", &format!("Bearer {}", key.expose()))
        .set("Accept", "application/json")
        .call();

    let body = match response {
        Ok(response) => read_body(response)?,
        Err(ureq::Error::Status(status, response)) => {
            let _ = read_body(response);
            if status == 401 || status == 403 {
                return Err(Issue::new(
                    ErrorCode::InvalidKey,
                    "The model list rejected this API key.",
                ));
            }
            if (300..400).contains(&status) {
                return Err(Issue::new(
                    ErrorCode::Network,
                    "The model list endpoint returned a redirect.",
                ));
            }
            return Err(Issue::new(
                ErrorCode::Network,
                format!("The model list endpoint answered HTTP {status}."),
            ));
        }
        Err(ureq::Error::Transport(_)) => {
            // Never include the transport text: it can carry the endpoint,
            // proxy details, or other host configuration.
            return Err(Issue::new(
                ErrorCode::Network,
                "The model list endpoint could not be reached.",
            ));
        }
    };

    let models = parse_models(&body)?;
    if models.is_empty() {
        return Err(Issue::code(ErrorCode::NoModels));
    }
    Ok(Catalog::new(models, endpoint.clone(), key))
}

fn read_body(response: ureq::Response) -> Result<String, Issue> {
    // Response bytes and transport text may mention the endpoint, a proxy, or
    // an upstream header value. Reports get a fixed message instead.
    response.into_string().map_err(|_| {
        Issue::new(
            ErrorCode::Network,
            "The model list response could not be read.",
        )
    })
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
    fn deduplicates_model_ids() {
        let models = parse_models(r#"{"data":[{"id":"a"},{"id":"a"}]}"#).unwrap();
        assert_eq!(models.len(), 1);
    }
}

#[cfg(test)]
mod loopback_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn serve(response: &'static str) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 4096];
                let size = stream.read(&mut request).unwrap_or(0);
                let text = String::from_utf8_lossy(&request[..size]);
                assert!(text.starts_with("GET /v1/models HTTP/1.1"));
                assert!(text.contains("Authorization: Bearer sk-test"));
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (format!("http://127.0.0.1:{port}"), count)
    }

    #[test]
    fn makes_exactly_one_get_and_hides_the_key() {
        let (url, count) = serve(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{\"data\":[{\"id\":\"m1\"}]}",
        );
        let key = ApiKey::parse("sk-test").unwrap();
        let catalog = fetch_models_at(&key, &Endpoint::from_test_url(url)).unwrap();
        assert_eq!(catalog.models()[0].id, "m1");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let debug = format!("{catalog:?}");
        assert!(!debug.contains("sk-test"));
    }

    #[test]
    fn maps_401_to_invalid_key() {
        let (url, _) =
            serve("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let key = ApiKey::parse("sk-test").unwrap();
        let error = fetch_models_at(&key, &Endpoint::from_test_url(url)).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidKey);
        assert!(!error.message.contains("sk-test"));
    }

    #[test]
    fn server_errors_use_a_fixed_message_without_the_endpoint() {
        let (url, _) = serve(
            "HTTP/1.1 500 Internal Server Error\r\nX-Echo: sk-test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let key = ApiKey::parse("sk-test").unwrap();
        let error = fetch_models_at(&key, &Endpoint::from_test_url(url)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(error.message, "The model list endpoint answered HTTP 500.");
        assert!(!error.message.contains("127.0.0.1"));
        assert!(!error.message.contains("sk-test"));
        assert!(!error.message.contains("X-Echo"));
    }

    #[test]
    fn transport_failures_are_fixed_and_redacted() {
        // A port that was just released refuses connections.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        drop(listener);
        let key = ApiKey::parse("sk-test").unwrap();
        let error = fetch_models_at(&key, &Endpoint::from_test_url(url)).unwrap_err();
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
        let key = ApiKey::parse("sk-test").unwrap();
        let error = fetch_models_at(
            &key,
            &Endpoint::from_test_url(format!("http://127.0.0.1:{port}")),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Network);
        assert_eq!(
            error.message,
            "The model list endpoint could not be reached."
        );
        assert!(!error.message.contains("sk-test"));
    }

    #[test]
    fn refuses_redirects() {
        let (url, _) = serve(
            "HTTP/1.1 302 Found\r\nLocation: https://example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let key = ApiKey::parse("sk-test").unwrap();
        let error = fetch_models_at(&key, &Endpoint::from_test_url(url)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Network);
    }
}
