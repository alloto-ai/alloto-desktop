//! Trusted minimal Rust fixture for the hosted runner preflight.
//!
//! The `ok` and unit-test paths exercise both reviewed dependency sources.
//! The remaining modes deliberately leave a child process behind so the
//! trusted parent can prove whole-process-group teardown on non-zero exit,
//! timeout, and bounded-output overflow.

use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const GIT_MARKER: &str = "alloto-preflight-git-v1";

fn dependency_marker() -> &'static str {
    cfg_if::cfg_if! {
        if #[cfg(unix)] {
            "cfg-if-unix"
        } else {
            "cfg-if-other"
        }
    }
}

fn spawn_child(marker: Option<&str>) {
    let child = Command::new("/bin/sleep")
        .arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn synthetic child");
    if let Some(path) = marker {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .expect("create child marker");
        writeln!(file, "{}", child.id()).expect("record child pid");
    }
}

fn main() {
    let mode = env::args().nth(1).unwrap_or_else(|| "ok".to_owned());
    match mode.as_str() {
        "ok" => {
            assert_eq!(dependency_marker(), "cfg-if-unix");
            assert_eq!(alloto_preflight_git::MARKER, GIT_MARKER);
            println!("fixture-ok {GIT_MARKER}");
        }
        "fail" => {
            spawn_child(env::args().nth(2).as_deref());
            eprintln!("fixture-deliberate-failure");
            std::process::exit(7);
        }
        "hang" => {
            spawn_child(env::args().nth(2).as_deref());
            println!("fixture-hang");
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
        "overflow" => {
            spawn_child(env::args().nth(2).as_deref());
            let mut stdout = std::io::stdout();
            loop {
                stdout
                    .write_all(&[b'x'; 1024])
                    .expect("write bounded-output overflow");
                stdout.flush().expect("flush overflow");
            }
        }
        other => {
            eprintln!("unknown fixture mode: {other}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_dependency_closure_resolves() {
        assert_eq!(dependency_marker(), "cfg-if-unix");
        assert_eq!(alloto_preflight_git::MARKER, GIT_MARKER);
    }
}
