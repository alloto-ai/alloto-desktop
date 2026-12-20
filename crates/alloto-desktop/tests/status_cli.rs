#[cfg(unix)]
use std::ffi::OsString;
use std::process::Command;

#[cfg(unix)]
fn non_unicode_argument() -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(vec![b'x', 0xff, b'y'])
}

#[test]
fn status_rejects_extra_arguments_with_json_before_any_window() {
    // `status` must be handled before GPUI starts. Passing an extra argument
    // keeps this test away from real host discovery: it exercises only the
    // command routing and the JSON error envelope.
    let output = Command::new(env!("CARGO_BIN_EXE_alloto-desktop"))
        .args(["status", "unexpected"])
        .output()
        .expect("run alloto-desktop");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    let stdout = stdout.trim();
    assert!(stdout.contains("\"command\":\"status\""), "{stdout}");
    assert!(stdout.contains("\"code\":\"invalid_config\""), "{stdout}");
    assert!(stdout.contains("\"results\":[]"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn status_rejects_a_non_unicode_extra_argument_without_echoing_it() {
    let output = Command::new(env!("CARGO_BIN_EXE_alloto-desktop"))
        .arg("status")
        .arg(non_unicode_argument())
        .output()
        .expect("run alloto-desktop");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    assert!(stdout.contains("\"code\":\"invalid_config\""), "{stdout}");
    assert!(!stdout.contains('\u{FFFD}'), "{stdout}");
    assert!(!stdout.contains("0xff"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn non_status_non_unicode_argument_is_rejected_without_echo() {
    let output = Command::new(env!("CARGO_BIN_EXE_alloto-desktop"))
        .arg(non_unicode_argument())
        .output()
        .expect("run alloto-desktop");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    assert!(stderr.contains("valid Unicode"), "{stderr}");
    assert!(!stderr.contains('\u{FFFD}'), "{stderr}");
    assert!(!stderr.contains("0xff"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn status_prints_one_v1_envelope_for_this_host() {
    // This runs real, read-only detection on macOS/Linux. It asserts the
    // envelope contract and a registry-ordered native sequence, not whether any
    // client is installed: fixture tests cover known positives and partial
    // Windows runs. Windows CLI determinism is covered by the fixture-free
    // argument tests and the core detection tests.
    let output = Command::new(env!("CARGO_BIN_EXE_alloto-desktop"))
        .arg("status")
        .output()
        .expect("run alloto-desktop");

    let code = output.status.code();
    assert!(matches!(code, Some(0) | Some(1)), "{code:?}");
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    let stdout = stdout.trim();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(
        stdout.starts_with("{\"schema_version\":1,\"command\":\"status\",\"results\":["),
        "{stdout}"
    );
    assert!(stdout.ends_with('}'), "{stdout}");

    // Parse the flat v1 rows without a JSON dependency. Omitted clients make
    // the native sequence a registry-ordered subsequence, never a reorder.
    let rows: Vec<&str> = stdout.split("{\"client_id\":\"").skip(1).collect();
    let mut previous_native = None;
    for row in &rows {
        let (client_id, rest) = row.split_once('"').expect("client_id string");
        let index = alloto_core::CLIENTS
            .iter()
            .position(|client| client.id == client_id)
            .unwrap_or_else(|| panic!("unknown client id {client_id}"));
        let rest = rest
            .strip_prefix(",\"scope\":\"")
            .expect("scope follows client_id");
        let (scope, rest) = rest.split_once('"').expect("scope string");
        assert!(
            scope == "native" || scope.starts_with("wsl:"),
            "unexpected scope {scope}"
        );
        assert!(
            rest.starts_with(",\"installed\":true}") || rest.starts_with(",\"installed\":false}"),
            "{rest}"
        );
        if scope == "native" {
            if let Some(previous) = previous_native {
                assert!(index > previous, "native order drifted at {client_id}");
            }
            previous_native = Some(index);
        }
    }
    if code == Some(0) {
        assert_eq!(previous_native, Some(alloto_core::CLIENTS.len() - 1));
        assert!(!stdout.contains("\"error\":"), "{stdout}");
    } else {
        assert!(stdout.contains("\"error\":{\"code\":\""), "{stdout}");
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home = home.to_string_lossy();
        assert!(!stdout.contains(home.as_ref()), "{stdout}");
    }
}
