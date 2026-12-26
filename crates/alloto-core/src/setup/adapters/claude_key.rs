//! The small script Claude Desktop runs to get its key.
//!
//! Claude Desktop reads the model list when it starts and again when its
//! credential changes, and at no other time. A key written into its settings
//! never changes, so new models only show after a restart. With a script the
//! credential is a mark of the current list, and the menu follows the list by
//! itself. The script sits in Alloto's own folder and needs neither the app
//! running nor the app installed.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::super::paths::{Platform, TargetContext};
use super::Wire;

/// Seconds Claude Desktop keeps what the script printed. At 120 or less it
/// does not run the script again in front of a message.
const KEEP_SECONDS: u32 = 120;

pub(super) fn script_path(context: &TargetContext) -> PathBuf {
    let name = match context.platform {
        Platform::Windows => "key.ps1",
        Platform::MacOs | Platform::Linux => "key.sh",
    };
    context.state_root.join("claude-desktop").join(name)
}

/// The mark of the list the script last saw. The script keeps it current.
pub(super) fn seen_path(context: &TargetContext) -> PathBuf {
    script_path(context).with_extension("seen")
}

pub(super) fn script(context: &TargetContext, wire: &Wire<'_>) -> Vec<u8> {
    let key = wire.key.expose();
    let url = wire.endpoint.models_url();
    let headers = json!({ "Authorization": format!("Bearer {key}") }).to_string();
    match context.platform {
        Platform::Windows => {
            let quote = |text: &str| format!("'{}'", text.replace('\'', "''"));
            format!(
                "$key = {}\r\n$headers = {}\r\n$url = {}\r\n{}",
                quote(key),
                quote(&headers),
                quote(&url),
                include_str!("claude_key.ps1")
                    .replace("\r\n", "\n")
                    .replace('\n', "\r\n"),
            )
        }
        Platform::MacOs | Platform::Linux => {
            let quote = |text: &str| format!("'{}'", text.replace('\'', r"'\''"));
            format!(
                "#!/bin/sh\nkey={}\nheaders={}\nurl={}\n{}",
                quote(key),
                quote(&headers),
                quote(&url),
                include_str!("claude_key.sh").replace("\r\n", "\n"),
            )
        }
    }
    .into_bytes()
}

/// The settings that make Claude Desktop take its key from the script.
pub(super) fn settings(context: &TargetContext) -> Value {
    let script = script_path(context);
    let mut settings = json!({
        "inferenceCredentialHelperTtlSec": KEEP_SECONDS,
        "inferenceCredentialKind": "helper-script",
        // The mark goes out as `x-api-key`. As a bearer token it would take
        // the place of the key in the script's own Authorization header.
        "inferenceGatewayAuthScheme": "x-api-key",
    });
    if context.platform == Platform::Windows {
        // The app starts PowerShell for a `.ps1` file by itself.
        settings["inferenceCredentialHelper"] = json!(script);
    } else {
        // Every file Alloto writes is readable by its owner and nothing else,
        // so the script is handed to the shell and not run on its own.
        settings["inferenceCredentialHelper"] = json!("/bin/sh");
        settings["inferenceCredentialHelperArgs"] = json!([script]);
    }
    settings
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::process::Command;

    use super::*;
    use crate::setup::execute::{test_context, test_tempdir};
    use crate::setup::types::{ApiKey, Endpoint};

    /// Answer one request per entry, then stop listening.
    fn serve(answers: Vec<(&'static str, &'static str)>) -> (u16, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut seen = String::new();
            for (status, body) in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    let read = stream.read(&mut buffer).unwrap();
                    assert!(read > 0, "the request ended early");
                    request.extend_from_slice(&buffer[..read]);
                }
                seen.push_str(&String::from_utf8(request).unwrap());
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            seen
        });
        (port, server)
    }

    /// Start the script the way Claude Desktop does.
    fn run(script: &Path) -> Value {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("powershell.exe");
            command.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy"]);
            command.args(["Bypass", "-File"]);
            command
        } else {
            Command::new("/bin/sh")
        };
        let output = command.arg(script).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
    }

    #[test]
    fn the_token_follows_the_list_and_the_key_is_always_given() {
        let temp = test_tempdir();
        // A folder name as people have them, and a key with every quote.
        let home = temp.path().join("用户 home");
        let context = test_context(
            "claude-desktop",
            &home,
            &home.join("state"),
            Platform::current(),
        );
        let raw = r#"sk-'"$x`%\"#;
        let one = r#"{"data":[{"id":"claude-opus-5-5"}]}"#;
        let two = r#"{"data":[{"id":"claude-opus-5-5"},{"id":"claude-sonnet-5-5"}]}"#;
        let (port, server) = serve(vec![
            ("200 OK", one),
            ("200 OK", one),
            ("200 OK", two),
            ("401 Unauthorized", "{}"),
        ]);
        let endpoint = Endpoint::test_loopback(port).unwrap();
        let wire = Wire {
            key: &ApiKey::parse(raw).unwrap(),
            endpoint: &endpoint,
            models: &[],
            menu: None,
        };
        let script_path = script_path(&context);
        std::fs::create_dir_all(script_path.parent().unwrap()).unwrap();
        std::fs::write(&script_path, script(&context, &wire)).unwrap();
        std::fs::write(seen_path(&context), "").unwrap();

        // The last run finds nobody listening.
        let answers: Vec<Value> = (0..5).map(|_| run(&script_path)).collect();
        let requests = server.join().unwrap();
        for answer in &answers {
            assert_eq!(
                answer["headers"],
                json!({ "Authorization": format!("Bearer {raw}") })
            );
        }
        let token = |index: usize| answers[index]["token"].as_str().unwrap();
        assert!(token(0).len() > "list-".len(), "{answers:?}");
        assert_eq!(token(0), token(1), "the same list keeps its mark");
        assert_ne!(token(1), token(2), "another list has another mark");
        assert_eq!(token(2), token(3), "a refusal keeps the last mark");
        assert_eq!(token(2), token(4), "no connection keeps the last mark");
        assert!(!token(2).contains("sk-"));
        assert_eq!(requests.matches("GET /v1/models HTTP/1.1").count(), 4);
        assert_eq!(requests.matches(&format!(": Bearer {raw}\r\n")).count(), 4);
        assert_eq!(requests.matches(": 2023-06-01\r\n").count(), 4);
    }

    #[test]
    fn each_system_gets_a_script_it_can_start() {
        let temp = test_tempdir();
        let home = temp.path();
        let on = |platform| {
            let context = test_context("claude-desktop", home, &home.join("state"), platform);
            (settings(&context), json!(script_path(&context)))
        };
        let (mac, script) = on(Platform::MacOs);
        assert_eq!(mac["inferenceCredentialHelper"], "/bin/sh");
        assert_eq!(mac["inferenceCredentialHelperArgs"], json!([script]));
        let (windows, script) = on(Platform::Windows);
        assert_eq!(windows["inferenceCredentialHelper"], script);
        assert!(script.as_str().unwrap().ends_with(".ps1"));
        assert_eq!(windows.get("inferenceCredentialHelperArgs"), None);
    }
}
