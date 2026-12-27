//! Signing in through the browser.
//!
//! The app opens a page of the website and listens on a port of this computer
//! that only this computer can reach. The person allows the app on that page,
//! which then sends the browser to the port (RFC 8252, section 7.3) with a code
//! that works once, for a minute, and only together with a secret that never
//! left this process (RFC 7636). The app trades both for a key of its own, so
//! the key itself is never in an address, a file or the clipboard.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio_rustls::rustls::crypto::ring;
use zeroize::Zeroizing;

use crate::models::{ApiKey, Endpoint, call_service, fetch_models_at_endpoint};

const TOKEN: &str = "/v1/desktop/token";
const ACCOUNT: &str = "/v1/desktop/account";
const SIGN_OUT: &str = "/v1/desktop/sign-out";

/// How long the page of the website takes an answer.
const PAGE_LIFETIME: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(100);
const REQUEST_LIMIT: Duration = Duration::from_secs(5);
const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// Browsers open spare connections that never ask for anything.
const MAX_CONNECTIONS: usize = 8;
/// How long the service may take to learn of a key it has just issued.
const NEW_KEY_LIMIT: Duration = Duration::from_secs(20);
/// The website takes no longer name.
const MAX_NAME_BYTES: usize = 100;

/// Why signing in or out did not work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The service could not be reached, or gave no usable answer.
    Offline,
    /// The person did not allow this computer.
    Denied,
    /// Nobody answered in time, or the answer came too late.
    Expired,
    /// The account cannot hold another key.
    KeyLimit,
    /// The account may not be used.
    Suspended,
    /// The service has no such sign-in yet, or this computer cannot listen.
    Unavailable,
    /// The person gave up waiting.
    Cancelled,
}

/// What a sign-in leaves behind. It has no `Debug`, like every other key.
pub struct SignedIn {
    pub key: Zeroizing<String>,
    pub email: String,
}

/// What the account behind a key can pay for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    /// A plan or a balance.
    Ready,
    /// Neither.
    Empty,
    /// The service does not know the key, or not yet.
    Unknown,
}

/// One sign-in, from opening the page to its answer.
pub struct Attempt {
    endpoint: Endpoint,
    listener: TcpListener,
    state: String,
    verifier: Zeroizing<String>,
    started: Instant,
}

impl Attempt {
    /// Make sure the service can do this before a browser opens, then listen.
    pub fn start(endpoint: &Endpoint) -> Result<Self, Problem> {
        match call(endpoint, ACCOUNT, None, None)?.0 {
            401 => {}
            404 | 405 => return Err(Problem::Unavailable),
            _ => return Err(Problem::Offline),
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.set_nonblocking(true).map(|()| listener))
            .map_err(|_| Problem::Unavailable)?;
        Ok(Self {
            endpoint: endpoint.clone(),
            listener,
            state: random()?,
            verifier: Zeroizing::new(random()?),
            started: Instant::now(),
        })
    }

    /// The query the website needs to ask the person and to send the answer.
    pub fn query(&self) -> String {
        let port = self.listener.local_addr().map_or(0, |addr| addr.port());
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let os = if cfg!(windows) { "windows" } else { "macos" };
        format!(
            "challenge={}&state={}&port={port}&device={}&os={os}&t={now}",
            base64url(&Sha256::digest(self.verifier.as_bytes())),
            self.state,
            encode(&computer_name()),
        )
    }

    /// Wait for the browser, trade its code for a key, and send the browser on
    /// to `page`, which tells the person how it went. Blocks for up to ten
    /// minutes, or until `cancelled` is set.
    pub fn finish(self, page: &str, cancelled: &AtomicBool) -> Result<SignedIn, Problem> {
        let (answer, browser) = self.wait(cancelled)?;
        let result = match answer {
            Answer::Denied => Err(Problem::Denied),
            Answer::Allowed(code) => self.exchange(&code),
        };
        let word = match &result {
            Ok(_) => "linked",
            Err(Problem::Denied) => "denied",
            Err(_) => "failed",
        };
        send_on(browser, &format!("{page}?result={word}"));
        result
    }

    fn wait(&self, cancelled: &AtomicBool) -> Result<(Answer, TcpStream), Problem> {
        let (sender, answers) = mpsc::channel();
        let open = Arc::new(AtomicUsize::new(0));
        while self.started.elapsed() < PAGE_LIFETIME {
            if cancelled.load(Ordering::Relaxed) {
                return Err(Problem::Cancelled);
            }
            if open.load(Ordering::Relaxed) < MAX_CONNECTIONS
                && let Ok((stream, _)) = self.listener.accept()
            {
                let (sender, open, state) = (sender.clone(), open.clone(), self.state.clone());
                open.fetch_add(1, Ordering::Relaxed);
                let _ = std::thread::Builder::new().spawn(move || {
                    if let Some(answer) = read_answer(stream, &state) {
                        let _ = sender.send(answer);
                    }
                    open.fetch_sub(1, Ordering::Relaxed);
                });
            }
            if let Ok(answer) = answers.recv_timeout(POLL) {
                return Ok(answer);
            }
        }
        Err(Problem::Expired)
    }

    fn exchange(&self, code: &str) -> Result<SignedIn, Problem> {
        #[derive(Deserialize)]
        struct Token {
            key: String,
            email: String,
        }
        let body = serde_json::json!({ "code": code, "code_verifier": *self.verifier });
        let (status, body) = call(
            &self.endpoint,
            TOKEN,
            None,
            Some(body.to_string().into_bytes()),
        )?;
        match status {
            201 => {
                let Token { key, email } =
                    serde_json::from_slice(&body).map_err(|_| Problem::Offline)?;
                let key = Zeroizing::new(key);
                ApiKey::parse(key.as_str()).map_err(|_| Problem::Offline)?;
                let shown = email.len() <= 320 && !email.chars().any(char::is_control);
                Ok(SignedIn {
                    key,
                    email: if shown { email } else { String::new() },
                })
            }
            400 => Err(Problem::Expired),
            403 => Err(Problem::Suspended),
            409 => Err(Problem::KeyLimit),
            404 | 405 => Err(Problem::Unavailable),
            _ => Err(Problem::Offline),
        }
    }
}

/// Whether the account behind `key` has a plan or a balance now.
pub fn account(endpoint: &Endpoint, key: &ApiKey) -> Result<Account, Problem> {
    #[derive(Deserialize)]
    struct Answer {
        ready: bool,
    }
    let (status, body) = call(endpoint, ACCOUNT, Some(key), None)?;
    match status {
        200 => serde_json::from_slice(&body)
            .map(|Answer { ready }| {
                if ready {
                    Account::Ready
                } else {
                    Account::Empty
                }
            })
            .map_err(|_| Problem::Offline),
        401 => Ok(Account::Unknown),
        404 | 405 => Err(Problem::Unavailable),
        _ => Err(Problem::Offline),
    }
}

/// [`account`] for a key or a plan that is seconds old. Every part of the
/// service has to hear of it before the models can be listed.
pub fn new_account(endpoint: &Endpoint, key: &ApiKey) -> Result<Account, Problem> {
    let started = Instant::now();
    loop {
        let answer = account(endpoint, key);
        let done = match answer {
            Ok(Account::Empty) => true,
            Ok(Account::Ready) => fetch_models_at_endpoint(key, endpoint).is_ok(),
            _ => false,
        };
        if done || started.elapsed() >= NEW_KEY_LIMIT {
            return answer;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Names a key without giving it away, to tell whose account a saved key is.
pub fn fingerprint(key: &str) -> String {
    base64url(&Sha256::digest(key.as_bytes())[..15])
}

/// Make the service refuse `key` from now on. One it no longer knows is fine.
pub fn sign_out(endpoint: &Endpoint, key: &ApiKey) -> Result<(), Problem> {
    match call(endpoint, SIGN_OUT, Some(key), Some(Vec::new()))?.0 {
        204 | 401 => Ok(()),
        404 | 405 => Err(Problem::Unavailable),
        _ => Err(Problem::Offline),
    }
}

fn call(
    endpoint: &Endpoint,
    target: &'static str,
    key: Option<&ApiKey>,
    body: Option<Vec<u8>>,
) -> Result<(u16, Zeroizing<Vec<u8>>), Problem> {
    call_service(endpoint, target, key, body).map_err(|_| Problem::Offline)
}

enum Answer {
    Allowed(String),
    Denied,
}

/// Read one request. Anything but the answer to this sign-in is turned away,
/// and the wait goes on.
fn read_answer(mut stream: TcpStream, state: &str) -> Option<(Answer, TcpStream)> {
    // macOS hands on the listener's mode.
    stream.set_nonblocking(false).ok()?;
    stream.set_write_timeout(Some(REQUEST_LIMIT)).ok()?;
    let started = Instant::now();
    let mut request = Vec::new();
    let mut chunk = [0; 1024];
    while !request.windows(4).any(|end| end == b"\r\n\r\n") {
        let left = REQUEST_LIMIT.checked_sub(started.elapsed())?;
        stream
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(size) => request.extend_from_slice(&chunk[..size]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
        if request.len() > MAX_REQUEST_BYTES {
            return None;
        }
    }
    let answer = request
        .split(|&byte| byte == b'\r')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .and_then(|line| line.strip_prefix("GET ")?.strip_suffix(" HTTP/1.1"))
        .and_then(|target| parse_answer(target, state));
    let Some(answer) = answer else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return None;
    };
    Some((answer, stream))
}

fn parse_answer(target: &str, state: &str) -> Option<Answer> {
    let query = target.strip_prefix("/callback?")?;
    let value = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
    };
    if value("state") != Some(state) {
        return None;
    }
    if value("error").is_some() {
        return Some(Answer::Denied);
    }
    let code = value("code")?;
    ((1..=256).contains(&code.len()) && code.bytes().all(unreserved))
        .then(|| Answer::Allowed(code.to_owned()))
}

fn send_on(mut browser: TcpStream, url: &str) {
    let _ = browser.write_all(
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {url}\r\nCache-Control: no-store\r\n\
             Referrer-Policy: no-referrer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
}

/// The name the person gave this computer, for telling their keys apart.
fn computer_name() -> String {
    let name = if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        std::process::Command::new("/usr/sbin/scutil")
            .args(["--get", "ComputerName"])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
    };
    short_name(name.as_deref().unwrap_or_default())
}

fn short_name(name: &str) -> String {
    let mut short = String::new();
    for character in name.trim().chars().filter(|c| !c.is_control()) {
        if short.len() + character.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        short.push(character);
    }
    let short = short.trim_end();
    if short.is_empty() {
        if cfg!(windows) { "Windows PC" } else { "Mac" }.to_owned()
    } else {
        short.to_owned()
    }
}

/// 32 random bytes, as the 43 characters both the website and the service ask
/// for.
#[allow(
    deprecated,
    reason = "Keep the existing Rustls ring provider without a process-wide default"
)]
fn random() -> Result<String, Problem> {
    let mut bytes = Zeroizing::new([0; 32]);
    ring::default_provider()
        .secure_random
        .fill(&mut *bytes)
        .map_err(|_| Problem::Unavailable)?;
    Ok(base64url(&*bytes))
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let byte = |index: usize| u32::from(*chunk.get(index).unwrap_or(&0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for index in 0..=chunk.len() {
            text.push(ALPHABET[(bits >> (18 - 6 * index) & 63) as usize] as char);
        }
    }
    text
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encode text for a query.
pub fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if unreserved(byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::thread::JoinHandle;

    use super::*;

    const PAGE: &str = "https://alloto.ai/zh/console/connect";

    /// Answer one request after another with a status and a body, and keep
    /// what was asked.
    fn service(replies: Vec<(u16, &'static str)>) -> (Endpoint, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = Endpoint::test_loopback(listener.local_addr().unwrap().port()).unwrap();
        let served = std::thread::spawn(move || {
            replies
                .into_iter()
                .map(|(status, body)| {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = Vec::new();
                    let mut chunk = [0; 1024];
                    loop {
                        let size = stream.read(&mut chunk).unwrap();
                        request.extend_from_slice(&chunk[..size]);
                        let text = String::from_utf8_lossy(&request).into_owned();
                        let Some((head, sent)) = text.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let length = head
                            .to_ascii_lowercase()
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: ")?.parse().ok())
                            .unwrap_or(0);
                        if sent.len() >= length {
                            break;
                        }
                    }
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .unwrap();
                    String::from_utf8(request).unwrap()
                })
                .collect()
        });
        (endpoint, served)
    }

    fn fields(query: &str) -> HashMap<String, String> {
        query
            .split('&')
            .map(|pair| pair.split_once('=').unwrap())
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    fn browse(port: &str, target: &str) -> String {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        write!(
            stream,
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    }

    #[test]
    fn the_browser_brings_a_code_that_becomes_a_key() {
        let (endpoint, served) = service(vec![
            (401, "{}"),
            (201, r#"{"key":"sk-is-new","email":"mia@example.com"}"#),
        ]);
        let attempt = Attempt::start(&endpoint).unwrap();
        let query = fields(&attempt.query());
        for name in ["challenge", "state"] {
            assert_eq!(query[name].len(), 43, "{name}");
        }
        assert_ne!(query["challenge"], query["state"]);
        assert!(query["port"].parse::<u16>().unwrap() >= 1024);
        assert!(!query["device"].is_empty());
        let verifier = attempt.verifier.clone();
        assert_eq!(
            query["challenge"],
            base64url(&Sha256::digest(verifier.as_bytes()))
        );

        let browser = std::thread::spawn({
            let query = query.clone();
            move || {
                let port = &query["port"];
                // A spare connection, a wrong path and somebody else's answer
                // must not end the wait.
                let _spare = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
                assert!(browse(port, "/favicon.ico").starts_with("HTTP/1.1 404"));
                let foreign = "/callback?code=stolen&state=other";
                assert!(browse(port, foreign).starts_with("HTTP/1.1 404"));
                browse(
                    port,
                    &format!("/callback?code=c0de&state={}", query["state"]),
                )
            }
        });
        let signed_in = attempt.finish(PAGE, &AtomicBool::new(false)).ok().unwrap();
        assert_eq!(signed_in.key.as_str(), "sk-is-new");
        assert_eq!(signed_in.email, "mia@example.com");
        let shown = browser.join().unwrap();
        assert!(shown.starts_with("HTTP/1.1 302"), "{shown}");
        assert!(shown.contains(&format!("\r\nLocation: {PAGE}?result=linked\r\n")));

        let asked = served.join().unwrap();
        assert!(asked[0].starts_with("GET /v1/desktop/account HTTP/1.1\r\n"));
        assert!(!asked[0].to_ascii_lowercase().contains("authorization"));
        assert!(asked[1].starts_with("POST /v1/desktop/token HTTP/1.1\r\n"));
        let sent: serde_json::Value =
            serde_json::from_str(asked[1].split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({ "code": "c0de", "code_verifier": *verifier })
        );
    }

    #[test]
    fn a_refusal_ends_the_sign_in_without_asking_for_a_key() {
        let (endpoint, served) = service(vec![(401, "{}")]);
        let attempt = Attempt::start(&endpoint).unwrap();
        let query = fields(&attempt.query());
        let browser = std::thread::spawn(move || {
            let target = format!("/callback?error=access_denied&state={}", query["state"]);
            browse(&query["port"], &target)
        });
        let result = attempt.finish(PAGE, &AtomicBool::new(false));
        assert_eq!(result.err(), Some(Problem::Denied));
        assert!(browser.join().unwrap().contains("?result=denied\r\n"));
        assert_eq!(served.join().unwrap().len(), 1);
    }

    #[test]
    fn a_refused_code_says_why_and_the_browser_hears_of_it() {
        for (status, problem) in [
            (400, Problem::Expired),
            (403, Problem::Suspended),
            (409, Problem::KeyLimit),
            (503, Problem::Offline),
        ] {
            let (endpoint, served) = service(vec![(401, "{}"), (status, "{}")]);
            let attempt = Attempt::start(&endpoint).unwrap();
            let query = fields(&attempt.query());
            let browser = std::thread::spawn(move || {
                let target = format!("/callback?code=c0de&state={}", query["state"]);
                browse(&query["port"], &target)
            });
            let result = attempt.finish(PAGE, &AtomicBool::new(false));
            assert_eq!(result.err(), Some(problem));
            assert!(browser.join().unwrap().contains("?result=failed\r\n"));
            served.join().unwrap();
        }
    }

    #[test]
    fn giving_up_ends_the_wait_and_frees_the_port() {
        let (endpoint, served) = service(vec![(401, "{}")]);
        let attempt = Attempt::start(&endpoint).unwrap();
        let port = fields(&attempt.query())["port"].clone();
        let result = attempt.finish(PAGE, &AtomicBool::new(true));
        assert_eq!(result.err(), Some(Problem::Cancelled));
        assert!(TcpStream::connect(format!("127.0.0.1:{port}")).is_err());
        served.join().unwrap();
    }

    #[test]
    fn a_service_without_this_sign_in_is_told_from_one_out_of_reach() {
        for (status, problem) in [(404, Problem::Unavailable), (503, Problem::Offline)] {
            let (endpoint, served) = service(vec![(status, "{}")]);
            assert_eq!(Attempt::start(&endpoint).err(), Some(problem));
            served.join().unwrap();
        }
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let endpoint = Endpoint::test_loopback(port).unwrap();
        assert_eq!(Attempt::start(&endpoint).err(), Some(Problem::Offline));
    }

    #[test]
    fn a_new_key_is_asked_about_until_the_service_knows_it() {
        let key = ApiKey::parse("sk-is-new").unwrap();
        let (endpoint, served) =
            service(vec![(401, "{}"), (503, "{}"), (200, r#"{"ready":false}"#)]);
        assert_eq!(new_account(&endpoint, &key), Ok(Account::Empty));
        for request in served.join().unwrap() {
            assert!(request.starts_with("GET /v1/desktop/account HTTP/1.1\r\n"));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer sk-is-new\r\n")
            );
        }
        let (endpoint, served) = service(vec![(200, r#"{"ready":true}"#)]);
        assert_eq!(account(&endpoint, &key), Ok(Account::Ready));
        served.join().unwrap();
    }

    #[test]
    fn signing_out_names_only_this_key_and_may_be_repeated() {
        let key = ApiKey::parse("sk-is-old").unwrap();
        for (status, result) in [
            (204, Ok(())),
            (401, Ok(())),
            (404, Err(Problem::Unavailable)),
            (503, Err(Problem::Offline)),
        ] {
            let (endpoint, served) = service(vec![(status, "")]);
            assert_eq!(sign_out(&endpoint, &key), result);
            let request = served.join().unwrap().remove(0);
            assert!(request.starts_with("POST /v1/desktop/sign-out HTTP/1.1\r\n"));
        }
    }

    #[test]
    fn the_challenge_matches_the_published_example() {
        // RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            base64url(&Sha256::digest(verifier.as_bytes())),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(base64url(b"a"), "YQ");
        assert_eq!(base64url(b"ab"), "YWI");
    }

    #[test]
    fn a_computer_name_fits_the_page_and_stays_on_one_line() {
        assert_eq!(short_name("  Mia’s Mac\n"), "Mia’s Mac");
        assert_eq!(short_name("a\tb"), "ab");
        assert_eq!(short_name(&"电".repeat(50)).len(), 99);
        assert!(!short_name(" \n").is_empty());
        assert!(!computer_name().is_empty());
        assert_eq!(encode("Mia’s 电脑"), "Mia%E2%80%99s%20%E7%94%B5%E8%84%91");
    }
}
