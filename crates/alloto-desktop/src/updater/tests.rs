use std::{
    io::Cursor,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use alloto_updater::{
    CATALOG_URL, HttpRequest, HttpResponse, MACOS_MINIMUM, Os, TransportFailure, WINDOWS_MINIMUM,
};

use super::*;

const CATALOG: &[u8] = include_bytes!("../../../alloto-updater/fixtures/sample-envelope.json");
const PACKAGE: &[u8] = include_bytes!("../../../alloto-updater/fixtures/sample-artifact.bin");
const KEY: &str = include_str!("../../../alloto-updater/fixtures/test-public-key.txt");
const VERSION: &str = "0.3.0";

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "alloto-update-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().canonicalize().unwrap().join(name);
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Answers from memory and counts the package requests.
#[derive(Default)]
struct Server {
    broken: AtomicBool,
    packages: AtomicU64,
}

impl HttpTransport for Server {
    fn get(&self, request: HttpRequest) -> Result<HttpResponse, TransportFailure> {
        let mut body = CATALOG.to_vec();
        if request.url != CATALOG_URL {
            self.packages.fetch_add(1, Ordering::Relaxed);
            body = PACKAGE.to_vec();
            if self.broken.load(Ordering::Relaxed) {
                body[0] ^= 1;
            }
        }
        Ok(HttpResponse {
            status: 200,
            location: None,
            body: Box::new(Cursor::new(body)),
        })
    }
}

type Installed = Arc<Mutex<Vec<(PathBuf, String)>>>;

fn updater(folder: &Folder) -> (Updater, Arc<Server>, Installed) {
    let server = Arc::new(Server::default());
    let installed = Installed::default();
    let log = installed.clone();
    let target = if cfg!(windows) {
        Target::new(Os::Windows, Arch::X86_64, WINDOWS_MINIMUM)
    } else {
        Target::new(Os::Macos, ARCH, MACOS_MINIMUM)
    };
    let updater = Updater::new(
        UpdateKey::from_base64(KEY.trim()).unwrap(),
        target,
        &folder.0.join("updater"),
        server.clone(),
        Box::new(move |package, version| {
            log.lock()
                .unwrap()
                .push((package.to_path_buf(), version.to_owned()));
            Ok(())
        }),
    );
    (updater, server, installed)
}

fn offer(updater: &Updater) -> AvailableUpdate {
    match updater.check().unwrap() {
        UpdateCheck::Available(update) => update,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_new_version_is_checked_then_downloaded_then_installed() {
    let folder = Folder::new();
    let (updater, server, installed) = updater(&folder);
    let update = offer(&updater);
    assert_eq!(update.version, VERSION);
    assert_eq!(server.packages.load(Ordering::Relaxed), 0);

    let mut seen = Vec::new();
    let staged = updater
        .download(&update, &mut |progress| seen.push(progress))
        .unwrap();
    assert!(seen.last().unwrap().is_complete());
    assert!(installed.lock().unwrap().is_empty());

    // A later check does not throw away what is ready to install.
    offer(&updater);
    updater.restart(&staged).unwrap();
    let installed = installed.lock().unwrap();
    let [(package, version)] = installed.as_slice() else {
        panic!("{installed:?}")
    };
    assert_eq!(version, VERSION);
    assert!(package.starts_with(&folder.0));
    assert_eq!(fs::read(package).unwrap(), PACKAGE);
}

/// Letting go of the real connection waits for a name lookup that is still
/// running, which takes many seconds when no name server answers.
#[test]
fn closing_the_app_does_not_wait_for_the_connection() {
    struct Connection(Arc<AtomicBool>);
    impl HttpTransport for Connection {
        fn get(&self, _: HttpRequest) -> Result<HttpResponse, TransportFailure> {
            Err(TransportFailure::new("offline"))
        }
    }
    impl Drop for Connection {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let folder = Folder::new();
    let waited = Arc::new(AtomicBool::new(false));
    let updater = Updater::new(
        UpdateKey::from_base64(KEY.trim()).unwrap(),
        Target::new(Os::Macos, ARCH, MACOS_MINIMUM),
        &folder.0.join("updater"),
        Arc::new(Connection(waited.clone())),
        Box::new(|_, _| Ok(())),
    );
    assert!(updater.check().is_err());
    drop(updater);
    assert!(!waited.load(Ordering::Relaxed));
}

#[test]
fn a_changed_package_is_neither_kept_nor_installed() {
    let folder = Folder::new();
    let (updater, server, installed) = updater(&folder);
    let update = offer(&updater);
    server.broken.store(true, Ordering::Relaxed);
    let issue = updater.download(&update, &mut |_| {}).unwrap_err();
    assert_eq!(issue.code, ErrorCode::Conflict);
    assert!(!updater.downloads.exists());

    // Changed on disk between the download and the restart.
    server.broken.store(false, Ordering::Relaxed);
    let staged = updater.download(&update, &mut |_| {}).unwrap();
    let package = lock(&updater.ready).clone().unwrap().1;
    fs::write(&package, b"something else").unwrap();
    let issue = updater.restart(&staged).unwrap_err();
    assert_eq!(issue.code, ErrorCode::Conflict);
    assert!(installed.lock().unwrap().is_empty());
}

#[test]
fn only_the_offered_version_is_downloaded_or_installed() {
    let folder = Folder::new();
    let (updater, server, installed) = updater(&folder);
    let other = || "9.9.9".to_owned();
    let download = |version| updater.download(&AvailableUpdate { version }, &mut |_| {});
    assert!(download(VERSION.to_owned()).is_err(), "nothing was checked");
    offer(&updater);
    assert!(download(other()).is_err());
    assert_eq!(server.packages.load(Ordering::Relaxed), 0);
    assert!(updater.restart(&StagedUpdate { version: other() }).is_err());
    assert!(installed.lock().unwrap().is_empty());
}

#[test]
fn the_next_start_clears_what_the_last_update_left() {
    let folder = Folder::new();
    let (first, ..) = updater(&folder);
    let update = offer(&first);
    first.download(&update, &mut |_| {}).unwrap();
    assert!(first.downloads.exists());
    let (next, ..) = updater(&folder);
    offer(&next);
    assert!(!next.downloads.exists());
}

#[test]
fn a_build_that_was_not_installed_never_updates() {
    assert!(platform::installed().is_none());
    assert!(super::updater().is_none());
}
