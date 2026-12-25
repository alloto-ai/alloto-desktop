//! Updates for the installed app.
//!
//! * `check` reads the signed catalog and remembers the newest release for
//!   this computer. It never downloads one.
//! * `download` fetches exactly that release, verifies its size, digest and
//!   signature, and keeps it in the updater's own folder.
//! * `restart` verifies the file again and puts the new version in place. The
//!   window closes itself afterwards, and then the new version opens.
//!
//! Only a build with the release public key, running as an installed app, gets
//! an updater ([`attach_ordinary`]). Every other build does nothing here.

#[cfg_attr(target_os = "macos", path = "updater/macos.rs")]
#[cfg_attr(windows, path = "updater/windows.rs")]
#[cfg_attr(not(any(target_os = "macos", windows)), path = "updater/other.rs")]
mod platform;

use std::{
    fs, io,
    mem::ManuallyDrop,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use alloto_updater::{
    Arch, ArtifactDownload, ArtifactProgress, ArtifactProgressObserver, CatalogStateStore,
    CheckError, CheckStatus, DownloadError, HttpTransport, ReleaseSources, ReqwestTransport,
    StateError, Target, TransportConfig, UpdateAvailability, UpdateKey, UpdatePlan,
    check_update_persisted, fetch_verified_artifact_with_progress, trusted_update_key,
    verify_artifact,
};

use crate::ui::{
    contract::{
        AvailableUpdate, ErrorCode, Issue, StagedUpdate,
        UpdateAvailability as UiUpdateAvailability, UpdateBackend, UpdateCheck, UpdateProgress,
    },
    model::UiSession,
};

/// The release mirror, used when the first download address does not answer.
const GITHUB: (&str, &str) = ("alloto-ai", "alloto-desktop");

/// Puts a verified package in place and opens the new version.
type Install = Box<dyn Fn(&Path, &str) -> Result<(), Issue> + Send + Sync>;

struct Updater {
    key: UpdateKey,
    sources: ReleaseSources,
    target: Target,
    store: CatalogStateStore,
    /// Kept until the process ends. Dropping the last one waits for a name lookup
    /// that is still running, and the app could not quit until that gave up.
    transport: ManuallyDrop<Arc<dyn HttpTransport + Send + Sync>>,
    config: TransportConfig,
    /// Holds the one downloaded package. Its parent is private to the account.
    downloads: PathBuf,
    offer: Mutex<Option<UpdatePlan>>,
    ready: Mutex<Option<(UpdatePlan, PathBuf)>>,
    install: Install,
}

impl Updater {
    fn new(
        key: UpdateKey,
        target: Target,
        folder: &Path,
        transport: Arc<dyn HttpTransport + Send + Sync>,
        install: Install,
    ) -> Self {
        Self {
            key,
            sources: ReleaseSources::new(GITHUB.0, GITHUB.1).expect("fixed repository name"),
            target,
            store: CatalogStateStore::new_private(folder.join("catalog-state.json")),
            transport: ManuallyDrop::new(transport),
            config: TransportConfig::default(),
            downloads: folder.join("download"),
            offer: Mutex::new(None),
            ready: Mutex::new(None),
            install,
        }
    }

    fn clear_downloads(&self) -> io::Result<()> {
        match fs::remove_dir_all(&self.downloads) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

impl UpdateBackend for Updater {
    fn availability(&self) -> UiUpdateAvailability {
        UiUpdateAvailability::Supported
    }

    fn automatic_checks_supported(&self) -> bool {
        true
    }

    fn check(&self) -> Result<UpdateCheck, Issue> {
        self.store.prepare_private_root().map_err(state_issue)?;
        if lock(&self.ready).is_none() {
            // Left over from the last update: the package, and on a Mac the
            // version it replaced. Whatever is still in use goes next time.
            let _ = self.clear_downloads();
        }
        let status = check_update_persisted(
            self.transport.as_ref(),
            &self.config,
            &self.key,
            self.target,
            env!("CARGO_PKG_VERSION")
                .parse()
                .expect("the product version is SemVer"),
            &self.store,
        )
        .map_err(check_issue)?;
        let (offer, check) = match status {
            CheckStatus::UpToDate => (None, UpdateCheck::UpToDate),
            CheckStatus::NoCompatibleRelease => (None, UpdateCheck::NoCompatibleRelease),
            CheckStatus::Available(plan) => {
                let version = plan.version().to_string();
                (
                    Some(*plan),
                    UpdateCheck::Available(AvailableUpdate { version }),
                )
            }
        };
        *lock(&self.offer) = offer;
        Ok(check)
    }

    fn download(
        &self,
        update: &AvailableUpdate,
        progress: &mut dyn FnMut(UpdateProgress),
    ) -> Result<StagedUpdate, Issue> {
        let plan = lock(&self.offer)
            .clone()
            .filter(|plan| plan.version().to_string() == update.version)
            .ok_or_else(|| Issue::new(ErrorCode::Conflict))?;
        let downloaded = fetch_verified_artifact_with_progress(
            &plan,
            &self.sources,
            self.transport.as_ref(),
            &self.config,
            &self.key,
            &mut Progress(progress),
        )
        .map_err(check_issue)?;
        let ArtifactDownload::Verified(bytes) = downloaded else {
            return Err(Issue::new(ErrorCode::Network));
        };
        let path = &plan.artifact().path;
        let name = path.rsplit('/').next().unwrap_or(path);
        let package = self.downloads.join(name);
        *lock(&self.ready) = None;
        self.clear_downloads()
            .and_then(|()| fs::create_dir(&self.downloads))
            .and_then(|()| fs::write(&package, bytes))
            .map_err(io_issue)?;
        let version = plan.version().to_string();
        *lock(&self.ready) = Some((plan, package));
        Ok(StagedUpdate { version })
    }

    fn restart(&self, staged: &StagedUpdate) -> Result<(), Issue> {
        let (plan, package) = lock(&self.ready)
            .clone()
            .filter(|(plan, _)| plan.version().to_string() == staged.version)
            .ok_or_else(|| Issue::new(ErrorCode::Conflict))?;
        let bytes = fs::read(&package).map_err(io_issue)?;
        verify_artifact(&plan, &bytes, &self.key).map_err(|_| Issue::new(ErrorCode::Conflict))?;
        (self.install)(&package, &staged.version)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A retry on the mirror starts again at zero.
struct Progress<'a>(&'a mut dyn FnMut(UpdateProgress));

impl ArtifactProgressObserver for Progress<'_> {
    fn attempt_started(&mut self, progress: ArtifactProgress) {
        (self.0)(UpdateProgress::new(0, progress.total()));
    }

    fn bytes_downloaded(&mut self, progress: ArtifactProgress) {
        (self.0)(UpdateProgress::new(progress.downloaded(), progress.total()));
    }
}

fn io_issue(error: io::Error) -> Issue {
    Issue::new(match error.kind() {
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
            ErrorCode::PermissionDenied
        }
        io::ErrorKind::InvalidInput => ErrorCode::UnsafePath,
        _ => ErrorCode::Unknown,
    })
}

fn state_issue(error: StateError) -> Issue {
    match error {
        StateError::Io(error) => io_issue(error),
        StateError::Locked => Issue::new(ErrorCode::FileBusy),
        StateError::Stale { .. } | StateError::Conflict { .. } | StateError::Corrupt { .. } => {
            Issue::new(ErrorCode::Conflict)
        }
        StateError::InvalidGeneration => Issue::new(ErrorCode::Unknown),
    }
}

fn check_issue(error: CheckError) -> Issue {
    match error {
        CheckError::Download(DownloadError::InvalidUrl { .. } | DownloadError::Redirect { .. }) => {
            Issue::new(ErrorCode::UnsafePath)
        }
        CheckError::Download(_) => Issue::new(ErrorCode::Network),
        CheckError::Verify(_) => Issue::new(ErrorCode::Conflict),
        CheckError::Persist(_) => Issue::new(ErrorCode::Unknown),
        CheckError::State(error) => state_issue(error),
    }
}

/// The architecture this build was made for, which is also what it updates to.
const ARCH: Arch = if cfg!(target_arch = "aarch64") {
    Arch::Aarch64
} else {
    Arch::X86_64
};

fn updater() -> Option<Updater> {
    // The key comes first: without one nothing else is looked at.
    let UpdateAvailability::Available(key) = trusted_update_key() else {
        return None;
    };
    let installed = platform::installed()?;
    let transport = ReqwestTransport::new(&TransportConfig::default()).ok()?;
    Some(Updater::new(
        key,
        platform::target()?,
        &platform::folder()?,
        Arc::new(transport),
        Box::new(move |package, version| platform::install(&installed, package, version)),
    ))
}

/// Give the ordinary window an updater when this build can have one.
pub fn attach_ordinary(session: UiSession) -> UiSession {
    match updater() {
        Some(updater) => session.with_update_backend(Arc::new(updater)),
        None => session,
    }
}

#[cfg(all(test, any(target_os = "macos", windows)))]
mod tests;
