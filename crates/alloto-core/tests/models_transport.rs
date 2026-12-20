//! Public transport seam for hosted isolation and integration tests.
//!
//! Compiled only with the explicit `test-endpoint` feature. The endpoint is
//! always the literal `127.0.0.1:<nonzero port>`; there is no environment or
//! arbitrary-URL override.

#![cfg(feature = "test-endpoint")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use alloto_core::models::{ApiKey, Endpoint, ErrorCode, fetch_models_at};

const QUIET_WINDOW: Duration = Duration::from_millis(100);

fn serve(response: Vec<u8>) -> (u16, JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_ne!(port, 0);
    let handle = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut deadline = Instant::now() + Duration::from_secs(2);
        let mut count = 0;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    count += 1;
                    // macOS may inherit nonblocking from the listener.
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(QUIET_WINDOW)).ok();
                    let mut request = [0u8; 4096];
                    let size = stream.read(&mut request).unwrap_or(0);
                    let text = String::from_utf8_lossy(&request[..size]);
                    assert!(text.starts_with("GET /v1/models HTTP/1.1"), "{text}");
                    let lower = text.to_ascii_lowercase();
                    assert!(lower.contains("authorization: bearer sk-test"), "{text}");
                    stream.write_all(&response).ok();
                    stream.flush().ok();
                    deadline = Instant::now() + QUIET_WINDOW;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        }
        count
    });
    (port, handle)
}

fn body_response(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

#[test]
fn loopback_transport_makes_exactly_one_request() {
    let (port, handle) = serve(body_response(br#"{"data":[{"id":"m1","name":"M1"}]}"#));
    let endpoint = Endpoint::test_loopback(port).unwrap();
    let key = ApiKey::parse("sk-test").unwrap();
    let catalog = fetch_models_at(&key, &endpoint).unwrap();

    assert_eq!(catalog.models().len(), 1);
    assert_eq!(catalog.models()[0].id, "m1");
    assert_eq!(catalog.primary_model().unwrap().name.as_deref(), Some("M1"));
    assert_eq!(catalog.endpoint().origin(), endpoint.origin());
    assert!(catalog.belongs_to(&key));
    assert_eq!(handle.join().unwrap(), 1);
    assert!(!format!("{catalog:?}").contains("sk-test"));
}

#[test]
fn loopback_transport_refuses_a_redirect() {
    let (port, handle) = serve(
        b"HTTP/1.1 302 Found\r\nLocation: https://example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
    );
    let endpoint = Endpoint::test_loopback(port).unwrap();
    let key = ApiKey::parse("sk-test").unwrap();
    let error = fetch_models_at(&key, &endpoint).unwrap_err();

    assert_eq!(error.code, ErrorCode::Network);
    assert_eq!(
        error.message,
        "The model list endpoint returned a redirect."
    );
    assert!(!error.message.contains("example.com"));
    assert_eq!(handle.join().unwrap(), 1);
}

#[test]
fn loopback_endpoint_rejects_a_zero_port() {
    assert!(Endpoint::test_loopback(0).is_err());
}
