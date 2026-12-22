//! Dedicated tests for the native current-account preferences path.
//!
//! Every expected path below uses a fixture home directory, never this user's
//! home. No test creates a directory below the fixture path, reads `HOME`,
//! writes a real user directory, or touches a credential. The one native-account
//! assertion asks Darwin for the effective user's home and checks the path
//! composition; it does not create or read anything under that home.

#[path = "../src/ui/preferences/platform_path.rs"]
mod platform_path;

use std::fs;
#[cfg(any(unix, windows))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use platform_path::{
    PREFERENCES_FILE_NAME, PathResolveError, current_account_home, current_account_local_app_data,
    current_account_preferences_path, preferences_path_in_home, preferences_path_in_local_app_data,
};

const FIXTURE_HOME: &str = "/Users/alloto-fixture";

#[cfg(unix)]
fn expected_fixture_path() -> PathBuf {
    PathBuf::from(FIXTURE_HOME)
        .join("Library")
        .join("Application Support")
        .join("Alloto")
        .join("desktop")
        .join(PREFERENCES_FILE_NAME)
}

/// A private temporary directory that is removed even when an assertion fails.
struct TempRoot {
    root: PathBuf,
}

impl TempRoot {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let root = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temporary directory")
            .join(format!(
                "alloto-preferences-platform-path-{}-{nanos}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).expect("create temporary fixture root");
        Self { root }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn every_error_has_a_fixed_secret_free_message() {
    let cases = [
        (
            PathResolveError::UnsupportedPlatform,
            "the native current-account preferences path is not available on this platform",
        ),
        (
            PathResolveError::AccountUnavailable,
            "the effective account's preferences location could not be resolved",
        ),
        (
            PathResolveError::InvalidHome,
            "the account home or local app data directory is not an absolute path without '..'",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
        assert!(
            !error.to_string().contains(FIXTURE_HOME),
            "an error must not echo an account or path"
        );
    }
}

#[cfg(unix)]
#[test]
fn exact_path_for_a_fixture_home() {
    assert_eq!(
        preferences_path_in_home(Path::new(FIXTURE_HOME)).expect("absolute fixture home"),
        expected_fixture_path()
    );
}

#[cfg(unix)]
#[test]
fn trailing_separator_does_not_change_the_exact_path() {
    let with_separator = format!("{FIXTURE_HOME}/");
    assert_eq!(
        preferences_path_in_home(Path::new(&with_separator)).expect("absolute fixture home"),
        expected_fixture_path()
    );
}

#[cfg(unix)]
#[test]
fn the_record_sits_directly_in_the_shared_desktop_root() {
    let path = preferences_path_in_home(Path::new(FIXTURE_HOME)).expect("absolute fixture home");
    assert_eq!(
        path.file_name(),
        Some(std::ffi::OsStr::new(PREFERENCES_FILE_NAME))
    );
    let expected_parent = Path::new(FIXTURE_HOME)
        .join("Library")
        .join("Application Support")
        .join("Alloto")
        .join("desktop");
    assert_eq!(path.parent(), Some(expected_parent.as_path()));
    assert!(path.ends_with("Library/Application Support/Alloto/desktop/preferences"));
}

#[cfg(unix)]
#[test]
fn relative_empty_root_and_parent_homes_are_refused() {
    for home in [
        Path::new("Users/alloto-fixture"),
        Path::new(""),
        Path::new("/"),
        Path::new("/Users/alloto-fixture/.."),
        Path::new("/Users/alloto-fixture/../elsewhere"),
        Path::new("/Users/alloto-fixture/sub/../../elsewhere"),
    ] {
        assert_eq!(
            preferences_path_in_home(home),
            Err(PathResolveError::InvalidHome),
            "home must be refused: {home:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_home_bytes_are_preserved() {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let mut raw_home = FIXTURE_HOME.as_bytes().to_vec();
    raw_home.push(0xff);
    let home = PathBuf::from(OsString::from_vec(raw_home.clone()));
    let path = preferences_path_in_home(&home).expect("absolute fixture home");

    let mut expected = raw_home;
    expected.extend_from_slice(b"/Library/Application Support/Alloto/desktop/preferences");
    assert_eq!(path.as_os_str().as_bytes(), expected.as_slice());
}

#[cfg(unix)]
#[test]
fn nul_bytes_in_a_home_are_refused() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let home = PathBuf::from(OsString::from_vec(b"/Users/alloto-fixture\0decoy".to_vec()));
    assert_eq!(
        preferences_path_in_home(&home),
        Err(PathResolveError::InvalidHome)
    );
}

#[test]
fn resolution_creates_nothing() {
    let tree = TempRoot::new();
    let missing_home = tree.root.join("home");

    let path = preferences_path_in_home(&missing_home).expect("absolute temporary home");

    assert_eq!(
        path,
        missing_home
            .join("Library")
            .join("Application Support")
            .join("Alloto")
            .join("desktop")
            .join(PREFERENCES_FILE_NAME)
    );
    assert!(!missing_home.exists(), "resolution must not create a home");
    assert!(!path.exists(), "resolution must not create the record");
    assert_eq!(
        fs::read_dir(&tree.root)
            .expect("read temporary fixture root")
            .count(),
        0,
        "resolution must leave the temporary home absent"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn native_current_account_path_uses_the_exact_shared_root() {
    let home = current_account_home().expect("Darwin resolves the effective account");
    assert!(home.is_absolute());
    assert_ne!(home, PathBuf::from("/"));

    let path = current_account_preferences_path().expect("native path resolves");
    assert_eq!(
        path,
        preferences_path_in_home(&home).expect("native home is absolute without '..'")
    );
    assert!(path.ends_with("Library/Application Support/Alloto/desktop/preferences"));
    assert_eq!(
        path.file_name(),
        Some(std::ffi::OsStr::new(PREFERENCES_FILE_NAME))
    );
}

#[cfg(not(windows))]
#[test]
fn local_app_data_lookup_is_windows_only() {
    assert_eq!(
        current_account_local_app_data(),
        Err(PathResolveError::UnsupportedPlatform)
    );
    assert_eq!(
        preferences_path_in_local_app_data(Path::new("/tmp/fixture-local-app-data"))
            .expect("absolute fixture local app data"),
        Path::new("/tmp/fixture-local-app-data")
            .join("AllotoData")
            .join("desktop")
            .join(PREFERENCES_FILE_NAME)
    );
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[test]
fn unsupported_target_has_no_native_current_account_path() {
    assert_eq!(
        current_account_home(),
        Err(PathResolveError::UnsupportedPlatform)
    );
    assert_eq!(
        current_account_preferences_path(),
        Err(PathResolveError::UnsupportedPlatform)
    );
}

#[cfg(windows)]
#[test]
fn exact_path_for_a_fixture_local_app_data() {
    let local_app_data = PathBuf::from(r"C:\Users\fixture\AppData\Local");
    assert_eq!(
        preferences_path_in_local_app_data(&local_app_data)
            .expect("absolute fixture local app data"),
        local_app_data
            .join("AllotoData")
            .join("desktop")
            .join(PREFERENCES_FILE_NAME)
    );
}

#[cfg(windows)]
#[test]
fn relative_and_parent_local_app_data_is_refused() {
    for local_app_data in [
        Path::new(r"AppData\Local"),
        Path::new(r""),
        Path::new(r"C:\"),
        Path::new(r"C:\Users\fixture\..\elsewhere"),
    ] {
        assert_eq!(
            preferences_path_in_local_app_data(local_app_data),
            Err(PathResolveError::InvalidHome),
            "local app data must be refused: {local_app_data:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn native_current_account_path_uses_local_app_data_outside_the_install_root() {
    let local_app_data = current_account_local_app_data().expect("Windows resolves LocalAppData");
    assert!(local_app_data.is_absolute());

    let path = current_account_preferences_path().expect("native path resolves");
    assert_eq!(
        path,
        preferences_path_in_local_app_data(&local_app_data)
            .expect("native local app data is absolute without '..'")
    );
    assert_eq!(
        path.file_name(),
        Some(std::ffi::OsStr::new(PREFERENCES_FILE_NAME))
    );
    assert_eq!(
        path.parent(),
        Some(local_app_data.join("AllotoData").join("desktop").as_path())
    );
    assert!(path.starts_with(local_app_data.join("AllotoData")));
    assert!(
        !path.starts_with(local_app_data.join("Alloto")),
        "the record must stay outside the default %LOCALAPPDATA%\\Alloto NSIS install root"
    );

    let home = current_account_home().expect("Windows resolves the profile");
    assert!(home.is_absolute());
    assert!(path.starts_with(&local_app_data));
}
