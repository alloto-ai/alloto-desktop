//! Public transport seam for hosted isolation and integration tests.
//!
//! Compiled only with the explicit `test-endpoint` feature. The endpoint is
//! always the literal `127.0.0.1:<nonzero port>`; there is no environment or
//! arbitrary-URL override.

#![cfg(feature = "test-endpoint")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use alloto_core::models::{ApiKey, Endpoint, ErrorCode, fetch_models_at};

const QUIET_WINDOW: Duration = Duration::from_millis(100);

/// Read one request head, however the client splits it across TCP reads.
///
/// One `read` is not a request: a loaded runner can deliver the head in several
/// segments, or nothing at all until a short socket timeout expires. Wait for
/// the blank line that ends the head under a single bounded deadline so the
/// fixture never asserts on a truncated or empty request.
fn read_request_head(stream: &mut TcpStream) -> String {
    const HEADER_DEADLINE: Duration = Duration::from_secs(2);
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
                // A per-read timeout under load is not a failed request; keep
                // waiting under the overall deadline.
            }
            Err(error) => panic!("reading request head failed: {error}"),
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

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
                    let text = read_request_head(&mut stream);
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
fn loopback_fixture_reads_a_late_and_split_request_head() {
    // Regression for the hosted-runner failure where the old fixture did one
    // `read` with a 100 ms timeout, saw zero bytes, and panicked before it
    // answered. A late first segment followed by a split authorization line
    // must still be read as one request.
    let (port, handle) = serve(body_response(br#"{"data":[{"id":"m1"}]}"#));
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    std::thread::sleep(Duration::from_millis(150));
    client
        .write_all(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    client
        .write_all(b"Authorization: Bearer sk-test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert_eq!(handle.join().unwrap(), 1);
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
