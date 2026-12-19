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
