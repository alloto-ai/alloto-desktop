use std::process::Command;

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
