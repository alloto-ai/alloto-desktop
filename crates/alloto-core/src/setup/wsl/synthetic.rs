//! Synthetic WSL world for proof tests. It lives under a caller-supplied
//! temporary root that mimics one Linux filesystem per distribution and a
//! shared Windows `C:` drive:
//!
//! ```text
//! <root>/dists/<distro>/<linux path>   ->  \\wsl.localhost\<distro>\<linux path>
//! <root>/drives/c/<relative path>      ->  C:\<relative path>
//! ```
//!
//! Linux symlinks are real local symlinks in the distro tree, so the resolver
//! follows them the way the distro would. Paths under `/mnt/<letter>/...` map
//! to the drive. `stat` never follows a link at the final component and no
//! operation can touch an object owned by another user.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::{
    WslBackendKind, WslDirId, WslDistro, WslLocation, WslObjectRef, WslStat, WslWorld,
    location_key, valid_host_path, valid_logical,
};
use crate::setup::fsops::{
    self, AntigravityGatewayEnvPresence, GooseProviderKind, GooseProviderLeaf,
    GooseProvidersListing,
};
use crate::setup::paths::read_view::ProbeKind;
use crate::setup::paths::wsl_paths::is_windows_safe_name;
use crate::setup::types::{ErrorCode, Issue};

#[derive(Default)]
pub(crate) struct SyntheticFaults {
    /// Next `chmod_owner_only` fails (after the stage rename).
    pub fail_next_chmod: bool,
    /// Next `rename_no_replace` fails before renaming.
    pub fail_next_rename: bool,
    /// The Nth (0-based) `rename_no_replace` call fails before renaming.
    pub fail_rename_at: Option<usize>,
    /// Re-register the target distribution with this GUID during the next
    /// `fill_stage`, before any publish (simulates a mid-transaction
    /// re-registration race).
    pub re_register_on_next_fill: Option<String>,
    /// Write a `.json` Goose provider sibling into the fixed provider folder
    /// during the next stage creation (before publication; simulates a sibling
    /// appearing between proof and publish).
    pub inject_goose_sibling_on_next_stage: Option<Vec<u8>>,
    /// Make the fixed Antigravity admin settings path present during the next
    /// stage creation.
    pub inject_admin_present_on_next_stage: bool,
    /// Replace the Antigravity gateway environment presence during the next
    /// stage creation.
    pub inject_gateway_env_on_next_stage: Option<AntigravityGatewayEnvPresence>,
    /// Edit the rename source's bytes in place (same inode and mode) just
    /// before the Nth (0-based) `rename_no_replace` call.
    pub mutate_before_rename: Option<(usize, Vec<u8>)>,
    /// Make the next `remove_if_match` fail before removing anything.
    pub fail_next_remove: bool,
    /// Simulate an already-open writer just before the next removal.
    pub mutate_before_remove: Option<Vec<u8>>,
}

struct SyntheticDistro {
    guid: String,
    home: String,
    running: Cell<bool>,
}

pub(crate) struct SyntheticWorld {
    root: PathBuf,
    distros: RefCell<BTreeMap<String, SyntheticDistro>>,
    faults: RefCell<SyntheticFaults>,
    started: RefCell<Vec<String>>,
    links: RefCell<BTreeMap<String, String>>,
    rename_calls: Cell<usize>,
    antigravity_env: RefCell<AntigravityGatewayEnvPresence>,
    native_home: RefCell<Option<PathBuf>>,
    #[cfg(not(unix))]
    modes: RefCell<BTreeMap<String, u32>>,
}

fn unsafe_path() -> Issue {
    Issue::new(
        ErrorCode::UnsafePath,
        "A WSL path is a link or not an owner file; nothing was changed.",
    )
}

fn io_issue(path: &Path, error: &std::io::Error) -> Issue {
    Issue::io(path, error)
}

impl SyntheticWorld {
    pub(crate) fn new(root: &Path) -> Self {
        let world_root = root.to_path_buf();
        fs::create_dir_all(world_root.join("drives").join("c")).expect("synthetic drive");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                fs::set_permissions(world_root.join("drives"), fs::Permissions::from_mode(0o700));
        }
        Self {
            root: world_root,
            distros: RefCell::new(BTreeMap::new()),
            faults: RefCell::new(SyntheticFaults::default()),
            started: RefCell::new(Vec::new()),
            links: RefCell::new(BTreeMap::new()),
            rename_calls: Cell::new(0),
            antigravity_env: RefCell::new(AntigravityGatewayEnvPresence::Absent),
            native_home: RefCell::new(None),
            #[cfg(not(unix))]
            modes: RefCell::new(BTreeMap::new()),
        }
    }

    /// Set the nonsecret presence flags returned by the synthetic
    /// Antigravity gateway environment proof.
    pub(crate) fn set_antigravity_gateway_env(&self, presence: AntigravityGatewayEnvPresence) {
        *self.antigravity_env.borrow_mut() = presence;
    }

    pub(crate) fn inject_goose_sibling_on_next_stage(&self, bytes: &[u8]) {
        self.faults.borrow_mut().inject_goose_sibling_on_next_stage = Some(bytes.to_vec());
    }

    pub(crate) fn inject_admin_present_on_next_stage(&self) {
        self.faults.borrow_mut().inject_admin_present_on_next_stage = true;
    }

    pub(crate) fn inject_gateway_env_on_next_stage(&self, presence: AntigravityGatewayEnvPresence) {
        self.faults.borrow_mut().inject_gateway_env_on_next_stage = Some(presence);
    }

    /// A real distribution only answers for the paths its fixed probe reports,
    /// so a client file missing from that list has to fail here as well.
    fn probed(&self, distro: &WslDistro, logical: &str) -> Result<(), Issue> {
        let relative = logical
            .strip_prefix(&distro.home)
            .and_then(|rest| rest.strip_prefix('/'));
        match relative {
            Some(relative) if !crate::wsl::PROBE_PATHS.contains(&relative) => Err(Issue::new(
                ErrorCode::UnsupportedReplace,
                "The WSL path was not part of the verified distribution probe; nothing was changed.",
            )),
            _ => Ok(()),
        }
    }

    fn verify_distro_identity(&self, distro: &WslDistro) -> Result<(), Issue> {
        let distros = self.distros.borrow();
        let registered = distros.get(&distro.name).ok_or_else(unsafe_path)?;
        if registered.guid != distro.registration_guid || registered.home != distro.home {
            return Err(unsafe_path());
        }
        Ok(())
    }

    /// Reject a logical path whose leaf or any ancestor is a recorded or real
    /// symbolic link. Returns `Ok(false)` when a directory component up to the
    /// leaf is proven absent.
    fn unlinked_prefix(&self, distro: &WslDistro, logical: &str) -> Result<bool, Issue> {
        let mut prefix = String::new();
        for part in logical.split('/').skip(1) {
            prefix.push('/');
            prefix.push_str(part);
            if self
                .links
                .borrow()
                .contains_key(&format!("{}\0{prefix}", distro.name))
            {
                return Err(unsafe_path());
            }
            let local = self.view_path(&distro.name, &prefix);
            match fs::symlink_metadata(&local) {
                Ok(meta) if meta.file_type().is_symlink() => return Err(unsafe_path()),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(io_issue(&local, &error)),
            }
        }
        Ok(true)
    }

    pub(crate) fn add_distro(&self, name: &str, guid: &str, home: &str, running: bool) {
        let home_local = self.virtual_to_local_for(name, home).expect("home");
        fs::create_dir_all(&home_local).expect("distro home");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let distro_root = self.root.join("dists").join(name);
            let _ = fs::set_permissions(&distro_root, fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&home_local, fs::Permissions::from_mode(0o700));
        }
        self.distros.borrow_mut().insert(
            name.to_owned(),
            SyntheticDistro {
                guid: guid.to_ascii_lowercase(),
                home: home.to_owned(),
                running: Cell::new(running),
            },
        );
    }

    pub(crate) fn re_register(&self, name: &str, guid: &str) {
        if let Some(distro) = self.distros.borrow_mut().get_mut(name) {
            distro.guid = guid.to_ascii_lowercase();
        }
    }

    pub(crate) fn set_running(&self, name: &str, running: bool) {
        if let Some(distro) = self.distros.borrow().get(name) {
            distro.running.set(running);
        }
    }

    pub(crate) fn is_running(&self, name: &str) -> bool {
        self.distros
            .borrow()
            .get(name)
            .is_some_and(|distro| distro.running.get())
    }

    pub(crate) fn started(&self) -> Vec<String> {
        self.started.borrow().clone()
    }

    pub(crate) fn fail_rename_at(&self, index: Option<usize>) {
        self.faults.borrow_mut().fail_rename_at = index;
        self.rename_calls.set(0);
    }

    pub(crate) fn clear_started(&self) {
        self.started.borrow_mut().clear();
    }

    pub(crate) fn take_fault_chmod(&self, set: bool) {
        self.faults.borrow_mut().fail_next_chmod = set;
    }

    pub(crate) fn take_fault_rename(&self, set: bool) {
        self.faults.borrow_mut().fail_next_rename = set;
    }

    pub(crate) fn take_fault_remove(&self, set: bool) {
        self.faults.borrow_mut().fail_next_remove = set;
    }

    pub(crate) fn mutate_next_remove(&self, bytes: &[u8]) {
        self.faults.borrow_mut().mutate_before_remove = Some(bytes.to_vec());
    }

    pub(crate) fn mutate_next_rename(&self, bytes: &[u8]) {
        self.faults.borrow_mut().mutate_before_rename = Some((usize::MAX, bytes.to_vec()));
    }

    /// Set the synthetic Windows native profile root for the fixed native
    /// configuration guard, or clear it with `None`.
    pub(crate) fn set_native_home(&self, home: Option<&str>) {
        *self.native_home.borrow_mut() = home.map(PathBuf::from);
    }

    /// Overwrite an existing synthetic object's bytes in place, keeping its
    /// inode and mode (a stable-identity user edit).
    pub(crate) fn write_physical_in_place(&self, physical: &str, bytes: &[u8]) {
        let local = self
            .physical_to_local(physical)
            .expect("synthetic physical path");
        fs::write(&local, bytes).expect("in-place synthetic edit");
    }

    pub(crate) fn read_physical(&self, physical: &str) -> Option<Vec<u8>> {
        let local = self.physical_to_local(physical)?;
        fs::read(local).ok()
    }

    /// Re-register the distribution with a different GUID during the next
    /// `fill_stage` (after the stage is reserved, before any rename).
    pub(crate) fn re_register_on_next_fill(&self, guid: &str) {
        self.faults.borrow_mut().re_register_on_next_fill = Some(guid.to_owned());
    }

    pub(crate) fn view_home(&self, name: &str) -> PathBuf {
        let home = self
            .distros
            .borrow()
            .get(name)
            .expect("distro")
            .home
            .clone();
        self.virtual_to_local_for(name, &home).expect("home view")
    }

    pub(crate) fn distro_root_local(&self, name: &str) -> PathBuf {
        self.root.join("dists").join(name)
    }

    pub(crate) fn drive_local(&self, relative: &str) -> PathBuf {
        let mut path = self.root.join("drives").join("c");
        for part in relative.split('/').filter(|part| !part.is_empty()) {
            path.push(part);
        }
        path
    }

    pub(crate) fn view_path(&self, name: &str, logical: &str) -> PathBuf {
        self.virtual_to_local_for(name, logical).expect("view path")
    }

    /// Write a fixture file under a logical Linux path (following nothing).
    pub(crate) fn write_file(&self, name: &str, logical: &str, bytes: &[u8], mode: u32) {
        let local = self.view_path(name, logical);
        if let Some(parent) = local.parent() {
            fs::create_dir_all(parent).expect("fixture parent");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        fs::write(&local, bytes).expect("fixture write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&local, fs::Permissions::from_mode(mode)).expect("fixture mode");
        }
        #[cfg(not(unix))]
        {
            let id = self.local_stat_id(&local);
            self.modes.borrow_mut().insert(id, mode);
        }
    }

    pub(crate) fn read_file(&self, name: &str, logical: &str) -> Option<Vec<u8>> {
        fs::read(self.view_path(name, logical)).ok()
    }

    pub(crate) fn write_drive_file(&self, relative: &str, bytes: &[u8], mode: u32) {
        let local = self.drive_local(relative);
        if let Some(parent) = local.parent() {
            fs::create_dir_all(parent).expect("drive parent");
        }
        fs::write(&local, bytes).expect("drive write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&local, fs::Permissions::from_mode(mode)).expect("drive mode");
        }
        #[cfg(not(unix))]
        {
            let id = self.local_stat_id(&local);
            self.modes.borrow_mut().insert(id, mode);
        }
    }

    pub(crate) fn read_drive_file(&self, relative: &str) -> Option<Vec<u8>> {
        fs::read(self.drive_local(relative)).ok()
    }

    /// Record that `link_logical` is a Linux symlink to `target_logical`
    /// inside `name`. The adapter-visible file is placed separately (the
    /// fixture writes it at the logical path), so this records only the link
    /// the world resolver follows; it is never removed by a mutation.
    pub(crate) fn link(&self, name: &str, link_logical: &str, target_logical: &str) {
        self.links
            .borrow_mut()
            .insert(format!("{name}\0{link_logical}"), target_logical.to_owned());
    }

    pub(crate) fn link_target(&self, name: &str, link_logical: &str) -> Option<String> {
        self.links
            .borrow()
            .get(&format!("{name}\0{link_logical}"))
            .cloned()
    }

    fn virtual_to_local_for(&self, name: &str, virtual_path: &str) -> Option<PathBuf> {
        let mut path;
        if let Some((letter, tail)) = split_mount(virtual_path) {
            path = self.root.join("drives").join(letter.to_ascii_lowercase());
            for part in tail.split('/').filter(|part| !part.is_empty()) {
                path.push(part);
            }
        } else {
            path = self.root.join("dists").join(name);
            for part in virtual_path.split('/').filter(|part| !part.is_empty()) {
                path.push(part);
            }
        }
        Some(path)
    }

    fn physical_to_local(&self, physical: &str) -> Option<PathBuf> {
        if let Some(rest) = physical
            .strip_prefix(r"\\wsl.localhost\")
            .or_else(|| physical.strip_prefix(r"\\wsl$\"))
        {
            let (distro, tail) = rest.split_once('\\')?;
            let mut path = self.root.join("dists").join(distro);
            for part in tail.split('\\').filter(|part| !part.is_empty()) {
                path.push(part);
            }
            return Some(path);
        }
        let bytes = physical.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            let letter = (bytes[0] as char).to_ascii_lowercase();
            let mut path = self.root.join("drives").join(letter.to_string());
            for part in physical[3..].split('\\').filter(|part| !part.is_empty()) {
                path.push(part);
            }
            return Some(path);
        }
        None
    }

    fn parent_local(local: &Path) -> Option<&Path> {
        local.parent()
    }

    #[cfg(unix)]
    fn local_stat_id(&self, local: &Path) -> String {
        use std::os::unix::fs::MetadataExt;
        match fs::symlink_metadata(local) {
            Ok(meta) => format!("{}:{}", meta.dev(), meta.ino()),
            Err(_) => String::new(),
        }
    }

    #[cfg(not(unix))]
    fn local_stat_id(&self, local: &Path) -> String {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            GetFileInformationByHandle,
        };
        // The stable Win32 handle identity matches `MetadataExt`'s unstable
        // volume serial and file index without following a reparse point.
        let Ok(file) = fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(local)
        else {
            return String::new();
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return String::new();
        }
        let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
        format!("w:{}:{}", info.dwVolumeSerialNumber, index)
    }

    fn local_mode(&self, local: &Path) -> u32 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let id = self.local_stat_id(local);
            let _ = local;
            let _ = id;
            fs::symlink_metadata(local)
                .map(|meta| meta.permissions().mode() & 0o7777)
                .unwrap_or(0)
        }
        #[cfg(not(unix))]
        {
            let id = self.local_stat_id(local);
            let default = fs::symlink_metadata(local)
                .map(|meta| if meta.is_dir() { 0o700 } else { 0o644 })
                .unwrap_or(0o644);
            self.modes.borrow().get(&id).copied().unwrap_or(default)
        }
    }

    fn owned(meta: &fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let euid = unsafe { libc::geteuid() };
            meta.uid() == euid
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            true
        }
    }

    fn stat_local(&self, local: &Path) -> Result<Option<WslStat>, Issue> {
        let meta = match fs::symlink_metadata(local) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_issue(local, &error)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() || !Self::owned(&meta) {
            return Err(unsafe_path());
        }
        let id = self.local_stat_id(local);
        if id.is_empty() {
            return Err(unsafe_path());
        }
        Ok(Some(WslStat {
            id,
            mode: self.local_mode(local),
        }))
    }

    fn physical_of_share(&self, distro: &str, virtual_path: &str) -> String {
        format!(
            r"\\wsl.localhost\{distro}\{}",
            virtual_path
                .trim_start_matches('/')
                .split('/')
                .collect::<Vec<_>>()
                .join(r"\")
        )
    }

    fn physical_of_drive(&self, virtual_path: &str) -> Option<String> {
        let (letter, tail) = split_mount(virtual_path)?;
        if tail.is_empty() {
            return Some(format!("{}:\\", letter.to_ascii_uppercase()));
        }
        Some(format!(
            "{}:\\{}",
            letter.to_ascii_uppercase(),
            tail.split('/').collect::<Vec<_>>().join(r"\")
        ))
    }

    fn ensure_local_dirs(&self, root_local: &Path, components: &[&str]) -> Result<PathBuf, Issue> {
        let mut cursor = root_local.to_path_buf();
        for component in components {
            cursor.push(component);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() || !Self::owned(&meta) {
                        return Err(unsafe_path().at_path(cursor.display().to_string()));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt;
                        fs::DirBuilder::new()
                            .mode(0o700)
                            .create(&cursor)
                            .map_err(|error| io_issue(&cursor, &error))?;
                    }
                    #[cfg(not(unix))]
                    {
                        fs::create_dir(&cursor).map_err(|error| io_issue(&cursor, &error))?;
                    }
                    if let Some(parent) = cursor.parent() {
                        self.sync_local_dir(parent)?;
                    }
                }
                Err(error) => return Err(io_issue(&cursor, &error)),
            }
        }
        Ok(cursor)
    }

    fn local_drive_path(&self, local: &Path) -> Option<(char, String)> {
        let relative = local.strip_prefix(self.root.join("drives")).ok()?;
        let mut components = relative.components();
        let letter = components
            .next()?
            .as_os_str()
            .to_string_lossy()
            .chars()
            .next()?;
        let tail: Vec<String> = components
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        Some((letter.to_ascii_lowercase(), tail.join("/")))
    }

    fn local_distro_tail(&self, name: &str, local: &Path) -> Option<String> {
        let relative = local
            .strip_prefix(self.root.join("dists").join(name))
            .ok()?;
        let parts: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        Some(parts.join("/"))
    }

    fn sync_local_dir(&self, directory: &Path) -> Result<(), Issue> {
        #[cfg(unix)]
        {
            let file = fs::File::open(directory).map_err(|error| io_issue(directory, &error))?;
            file.sync_all().map_err(|error| io_issue(directory, &error))
        }
        #[cfg(not(unix))]
        {
            let _ = directory;
            Ok(())
        }
    }
}

fn split_mount(virtual_path: &str) -> Option<(&str, &str)> {
    let rest = virtual_path.strip_prefix("/mnt/")?;
    let (letter, tail) = match rest.split_once('/') {
        Some((letter, tail)) => (letter, tail),
        None => (rest, ""),
    };
    if letter.len() == 1 && letter.as_bytes()[0].is_ascii_alphabetic() {
        Some((letter, tail))
    } else {
        None
    }
}

fn virtual_parent(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(index) => path[..index].to_owned(),
    }
}

fn synthetic_goose_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= fsops::MAX_GOOSE_PROVIDER_NAME_BYTES
        && name != "."
        && name != ".."
        && !name.chars().any(char::is_control)
        && !name.contains('/')
        && !name.contains('\\')
        && is_windows_safe_name(name)
}

fn synthetic_is_goose_json(name: &str) -> bool {
    match name.rsplit_once('.') {
        Some((stem, extension)) => !stem.is_empty() && extension == "json",
        None => false,
    }
}

impl WslWorld for SyntheticWorld {
    fn distro(&self, name: &str, action_may_start: bool) -> Result<WslDistro, Issue> {
        let distros = self.distros.borrow();
        let Some(distro) = distros.get(name) else {
            return Err(Issue::new(
                ErrorCode::UnsupportedReplace,
                "The WSL distribution is not registered.",
            ));
        };
        if !distro.running.get() {
            if !action_may_start {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    "The WSL distribution is not running; nothing was changed.",
                ));
            }
            distro.running.set(true);
            self.started.borrow_mut().push(name.to_owned());
        }
        Ok(WslDistro {
            name: name.to_owned(),
            registration_guid: distro.guid.clone(),
            home: distro.home.clone(),
        })
    }

    fn logical_of_view(&self, distro: &WslDistro, view: &Path) -> Result<String, Issue> {
        let root = self.distro_root_local(&distro.name);
        let relative = view.strip_prefix(&root).map_err(|_| unsafe_path())?;
        let mut logical = String::from("/");
        let parts: Vec<_> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        if parts.is_empty() {
            return Err(unsafe_path());
        }
        logical.push_str(&parts.join("/"));
        Ok(logical)
    }

    fn cached_distro(&self, name: &str) -> Option<WslDistro> {
        let distros = self.distros.borrow();
        let distro = distros.get(name)?;
        distro.running.get().then(|| WslDistro {
            name: name.to_owned(),
            registration_guid: distro.guid.clone(),
            home: distro.home.clone(),
        })
    }

    fn location(
        &self,
        _distro: &WslDistro,
        physical: &str,
        backend: WslBackendKind,
    ) -> Result<WslLocation, Issue> {
        if !valid_host_path(physical) {
            return Err(unsafe_path());
        }
        Ok(WslLocation {
            logical: String::new(),
            physical: physical.to_owned(),
            backend,
        })
    }

    fn resolve(&self, distro: &WslDistro, logical: &str) -> Result<WslLocation, Issue> {
        self.probed(distro, logical)?;
        if !valid_logical(logical) {
            return Err(unsafe_path());
        }
        let mut cur = "/".to_owned();
        let mut queue: VecDeque<String> = logical.split('/').skip(1).map(str::to_owned).collect();
        let mut depth = 0usize;
        while let Some(component) = queue.pop_front() {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                cur = virtual_parent(&cur);
                continue;
            }
            let candidate = if cur == "/" {
                format!("/{component}")
            } else {
                format!("{cur}/{component}")
            };
            if split_mount(&candidate).is_some() {
                cur = candidate;
                continue;
            }
            let link_key = format!("{}\0{candidate}", distro.name);
            if let Some(target_virtual) = self.links.borrow().get(&link_key).cloned() {
                depth += 1;
                if depth > 40 || !target_virtual.starts_with('/') {
                    return Err(unsafe_path());
                }
                cur = "/".to_owned();
                for part in target_virtual
                    .split('/')
                    .skip(1)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                {
                    if !part.is_empty() {
                        queue.push_front(part.to_owned());
                    }
                }
                continue;
            }
            let local = self
                .virtual_to_local_for(&distro.name, &candidate)
                .ok_or_else(unsafe_path)?;
            match fs::symlink_metadata(&local) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    depth += 1;
                    if depth > 40 {
                        return Err(unsafe_path());
                    }
                    let target = fs::read_link(&local).map_err(|error| io_issue(&local, &error))?;
                    let target_text = target.to_str().ok_or_else(unsafe_path)?;
                    let target_virtual = if target.is_absolute() {
                        target_text.to_owned()
                    } else {
                        // Relative links made by the fixture point at another
                        // local fixture path; translate that back into the
                        // virtual Linux/drive namespace.
                        let lexical = local.parent().ok_or_else(unsafe_path)?.join(&target);
                        if let Some((letter, tail)) = self.local_drive_path(&lexical) {
                            format!("/mnt/{letter}/{tail}")
                        } else if let Some(virtual_tail) =
                            self.local_distro_tail(&distro.name, &lexical)
                        {
                            format!("/{virtual_tail}")
                        } else {
                            return Err(unsafe_path());
                        }
                    };
                    if !target_virtual.starts_with('/') {
                        return Err(unsafe_path());
                    }
                    cur = "/".to_owned();
                    for part in target_virtual
                        .split('/')
                        .skip(1)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                    {
                        if !part.is_empty() {
                            queue.push_front(part.to_owned());
                        }
                    }
                }
                Ok(meta) if !meta.is_dir() && !queue.is_empty() => return Err(unsafe_path()),
                Ok(_) => cur = candidate,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => cur = candidate,
                Err(error) => return Err(io_issue(&local, &error)),
            }
        }
        if cur == "/" {
            return Err(unsafe_path());
        }
        if let Some(physical) = self.physical_of_drive(&cur) {
            if !valid_host_path(&physical) {
                return Err(unsafe_path());
            }
            return Ok(WslLocation {
                logical: logical.to_owned(),
                physical,
                backend: WslBackendKind::WindowsDrive,
            });
        }
        let physical = self.physical_of_share(&distro.name, &cur);
        if !valid_host_path(&physical) {
            return Err(unsafe_path());
        }
        Ok(WslLocation {
            logical: logical.to_owned(),
            physical,
            backend: WslBackendKind::WslShare,
        })
    }

    fn parents(&self, _distro: &WslDistro, location: &WslLocation) -> Result<Vec<WslDirId>, Issue> {
        if !valid_host_path(&location.physical) {
            return Err(unsafe_path());
        }
        let (root_virtual, root_local, components): (String, PathBuf, Vec<String>) =
            match location.backend {
                WslBackendKind::WslShare => {
                    let rest = location
                        .physical
                        .strip_prefix(r"\\wsl.localhost\")
                        .or_else(|| location.physical.strip_prefix(r"\\wsl$\"))
                        .ok_or_else(unsafe_path)?;
                    let (distro, tail) = rest.split_once('\\').ok_or_else(unsafe_path)?;
                    let parts: Vec<String> = tail.split('\\').map(str::to_owned).collect();
                    let parent_parts = parts[..parts.len().saturating_sub(1)].to_vec();
                    (
                        format!(r"\\wsl.localhost\{distro}"),
                        self.root.join("dists").join(distro),
                        parent_parts,
                    )
                }
                WslBackendKind::WindowsDrive => {
                    let letter = location.physical.as_bytes()[0].to_ascii_uppercase() as char;
                    let parts: Vec<String> = location.physical[3..]
                        .split('\\')
                        .filter(|part| !part.is_empty())
                        .map(str::to_owned)
                        .collect();
                    let parent_parts = parts[..parts.len().saturating_sub(1)].to_vec();
                    (
                        format!("{letter}:\\"),
                        self.root
                            .join("drives")
                            .join(letter.to_ascii_lowercase().to_string()),
                        parent_parts,
                    )
                }
            };
        if components.is_empty() {
            return Err(unsafe_path());
        }
        let mut chain = Vec::new();
        let mut virtual_dir = root_virtual;
        let mut local_dir = root_local;
        let mut push = |virtual_dir: &str, local_dir: &Path| -> Result<(), Issue> {
            let meta =
                fs::symlink_metadata(local_dir).map_err(|error| io_issue(local_dir, &error))?;
            if meta.file_type().is_symlink() || !meta.is_dir() || !Self::owned(&meta) {
                return Err(unsafe_path());
            }
            let id = self.local_stat_id(local_dir);
            if id.is_empty() {
                return Err(unsafe_path());
            }
            chain.push(WslDirId {
                path: virtual_dir.to_owned(),
                id,
            });
            Ok(())
        };
        for part in &components {
            let separator = if location.backend == WslBackendKind::WindowsDrive
                && virtual_dir.ends_with('\\')
            {
                ""
            } else {
                "\\"
            };
            virtual_dir = format!("{virtual_dir}{separator}{part}");
            local_dir.push(part);
            push(&virtual_dir, &local_dir)?;
        }
        if chain.is_empty() {
            return Err(unsafe_path());
        }
        Ok(chain)
    }

    fn stat(&self, _distro: &WslDistro, location: &WslLocation) -> Result<Option<WslStat>, Issue> {
        let local = self
            .physical_to_local(&location.physical)
            .ok_or_else(unsafe_path)?;
        self.stat_local(&local)
    }

    /// Test-only leaf evidence from the synthetic world's own recorded link map
    /// and filesystem mirror. The leaf's own link-ness is checked first so a
    /// recorded or real link leaf is always a `Symlink`, never an inferred
    /// `File` from the resolved target; only an ordinary object behind an
    /// approved linked directory reports its own kind. Unknown or unregistered
    /// evidence fails closed.
    #[cfg_attr(not(test), allow(dead_code))]
    fn probe_logical_leaf(
        &self,
        distro: &WslDistro,
        logical: &str,
    ) -> Result<Option<ProbeKind>, Issue> {
        {
            let distros = self.distros.borrow();
            let registered = distros.get(&distro.name).ok_or_else(unsafe_path)?;
            if registered.guid != distro.registration_guid || registered.home != distro.home {
                return Err(unsafe_path());
            }
        }
        if !valid_logical(logical) {
            return Err(unsafe_path());
        }
        let prefix = format!("{}/", distro.home);
        if logical.strip_prefix(&prefix).is_none_or(str::is_empty) {
            return Err(unsafe_path());
        }
        self.probed(distro, logical)?;
        let kind_of = |meta: &fs::Metadata| -> ProbeKind {
            if meta.file_type().is_symlink() {
                ProbeKind::Symlink
            } else if meta.is_file() {
                ProbeKind::File
            } else if meta.is_dir() {
                ProbeKind::Directory
            } else {
                ProbeKind::Other
            }
        };
        if self
            .links
            .borrow()
            .contains_key(&format!("{}\0{logical}", distro.name))
        {
            return Ok(Some(ProbeKind::Symlink));
        }
        let local_leaf = self.view_path(&distro.name, logical);
        match fs::symlink_metadata(&local_leaf) {
            Ok(meta) => return Ok(Some(kind_of(&meta))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_issue(&local_leaf, &error)),
        }
        // Nothing at the literal leaf path: resolve through the world (which
        // follows approved directory links) and report the kind of the
        // resolved object, or a proven absence. An unresolvable path errors.
        let location = self.resolve(distro, logical)?;
        let local = self
            .physical_to_local(&location.physical)
            .ok_or_else(unsafe_path)?;
        match fs::symlink_metadata(&local) {
            Ok(meta) => Ok(Some(kind_of(&meta))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io_issue(&local, &error)),
        }
    }

    fn goose_custom_providers(
        &self,
        distro: &WslDistro,
    ) -> Result<Option<GooseProvidersListing>, Issue> {
        self.verify_distro_identity(distro)?;
        let logical = fsops::goose_custom_providers_logical_dir(distro)?;
        if !self.unlinked_prefix(distro, &logical)? {
            return Ok(None);
        }
        let local = self.view_path(&distro.name, &logical);
        let meta = match fs::symlink_metadata(&local) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_issue(&local, &error)),
        };
        if meta.file_type().is_symlink() || !meta.is_dir() || !Self::owned(&meta) {
            return Err(unsafe_path());
        }
        let mode = self.local_mode(&local);
        if mode & 0o022 != 0 || mode & 0o500 != 0o500 {
            return Err(unsafe_path());
        }
        let directory_id = self.local_stat_id(&local);
        if directory_id.is_empty() {
            return Err(unsafe_path());
        }
        let entries = fs::read_dir(&local).map_err(|error| io_issue(&local, &error))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| io_issue(&local, &error))?;
            let name = entry.file_name().into_string().map_err(|_| unsafe_path())?;
            names.push(name);
        }
        names.sort();
        if names.len() > fsops::MAX_GOOSE_PROVIDER_ENTRIES {
            return Err(Issue::new(
                ErrorCode::UnsupportedReplace,
                "The WSL Goose provider folder has too many entries to inspect safely; nothing was changed.",
            ));
        }
        let mut seen_folded = std::collections::BTreeSet::new();
        let mut leaves = Vec::new();
        let mut total = 0usize;
        for name in names {
            if !synthetic_goose_name_valid(&name) {
                return Err(unsafe_path());
            }
            if !seen_folded.insert(name.to_lowercase()) {
                return Err(unsafe_path());
            }
            let entry_local = local.join(&name);
            let entry_meta = fs::symlink_metadata(&entry_local)
                .map_err(|error| io_issue(&entry_local, &error))?;
            let id = self.local_stat_id(&entry_local);
            if id.is_empty() {
                return Err(unsafe_path());
            }
            let (kind, entry_mode) = if entry_meta.file_type().is_symlink() {
                (GooseProviderKind::Symlink, 0)
            } else if entry_meta.is_file() {
                if !Self::owned(&entry_meta) {
                    return Err(unsafe_path());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if entry_meta.nlink() != 1 {
                        return Err(unsafe_path());
                    }
                }
                let mode = self.local_mode(&entry_local);
                if mode & 0o022 != 0 {
                    return Err(unsafe_path());
                }
                (GooseProviderKind::File, mode)
            } else if entry_meta.is_dir() {
                (GooseProviderKind::Directory, self.local_mode(&entry_local))
            } else {
                (GooseProviderKind::Other, 0)
            };
            if !synthetic_is_goose_json(&name) {
                continue;
            }
            let content = if kind == GooseProviderKind::File {
                let bytes =
                    fs::read(&entry_local).map_err(|error| io_issue(&entry_local, &error))?;
                if bytes.len() > fsops::MAX_GOOSE_PROVIDER_FILE_BYTES {
                    return Err(Issue::new(
                        ErrorCode::UnsupportedReplace,
                        "A WSL Goose provider file is larger than the bounded read allows; nothing was changed.",
                    ));
                }
                total = total.saturating_add(bytes.len());
                if total > fsops::MAX_GOOSE_PROVIDER_TOTAL_BYTES {
                    return Err(Issue::new(
                        ErrorCode::UnsupportedReplace,
                        "The WSL Goose provider folder contents are larger than the bounded read allows; nothing was changed.",
                    ));
                }
                Some(bytes)
            } else {
                None
            };
            leaves.push(GooseProviderLeaf {
                name,
                kind,
                id,
                mode: entry_mode,
                content,
            });
        }
        if self.local_stat_id(&local) != directory_id {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL Goose provider folder changed while it was inspected; nothing was changed.",
            ));
        }
        Ok(Some(GooseProvidersListing {
            directory_id,
            entries: leaves,
        }))
    }

    fn grok_system_requirements(&self, distro: &WslDistro) -> Result<Option<Vec<u8>>, Issue> {
        self.verify_distro_identity(distro)?;
        let logical = fsops::GROK_SYSTEM_REQUIREMENTS_PATH;
        if !self.unlinked_prefix(distro, logical)? {
            return Ok(None);
        }
        let local = self.view_path(&distro.name, logical);
        let meta = match fs::symlink_metadata(&local) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_issue(&local, &error)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() || !Self::owned(&meta) {
            return Err(unsafe_path());
        }
        let bytes = fs::read(&local).map_err(|error| io_issue(&local, &error))?;
        if bytes.len() > fsops::MAX_GROK_REQUIREMENTS_BYTES {
            return Err(Issue::new(
                ErrorCode::UnsupportedReplace,
                "The WSL Grok system policy is larger than the bounded read allows; nothing was changed.",
            ));
        }
        Ok(Some(bytes))
    }

    fn antigravity_admin_settings_present(&self, distro: &WslDistro) -> Result<bool, Issue> {
        self.verify_distro_identity(distro)?;
        let local = self.view_path(&distro.name, fsops::ANTIGRAVITY_ADMIN_SETTINGS_PATH);
        match fs::symlink_metadata(&local) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(io_issue(&local, &error)),
        }
    }

    fn antigravity_gateway_env_presence(
        &self,
        distro: &WslDistro,
    ) -> Result<AntigravityGatewayEnvPresence, Issue> {
        self.verify_distro_identity(distro)?;
        Ok(*self.antigravity_env.borrow())
    }

    fn create_stage(
        &self,
        distro: &WslDistro,
        target: &WslLocation,
        name: &str,
    ) -> Result<WslStat, Issue> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(unsafe_path());
        }
        let local_target = self
            .physical_to_local(&target.physical)
            .ok_or_else(unsafe_path)?;
        let local_parent = Self::parent_local(&local_target).ok_or_else(unsafe_path)?;
        let (root_local, components): (PathBuf, Vec<String>) = match target.backend {
            WslBackendKind::WslShare => {
                let rest = target
                    .physical
                    .strip_prefix(r"\\wsl.localhost\")
                    .or_else(|| target.physical.strip_prefix(r"\\wsl$\"))
                    .ok_or_else(unsafe_path)?;
                let (distro, tail) = rest.split_once('\\').ok_or_else(unsafe_path)?;
                let mut parent_parts: Vec<String> = tail.split('\\').map(str::to_owned).collect();
                parent_parts.pop();
                (self.root.join("dists").join(distro), parent_parts)
            }
            WslBackendKind::WindowsDrive => {
                let letter = target.physical.as_bytes()[0].to_ascii_lowercase() as char;
                let mut parent_parts: Vec<String> = target.physical[3..]
                    .split('\\')
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned)
                    .collect();
                parent_parts.pop();
                (
                    self.root.join("drives").join(letter.to_string()),
                    parent_parts,
                )
            }
        };
        let parents: Vec<&str> = components.iter().map(String::as_str).collect();
        let ensured = self.ensure_local_dirs(&root_local, &parents)?;
        if ensured != local_parent {
            return Err(unsafe_path());
        }
        let stage_local = ensured.join(name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&stage_local)
            .map_err(|error| io_issue(&stage_local, &error))?;
        file.sync_all()
            .map_err(|error| io_issue(&stage_local, &error))?;
        #[cfg(not(unix))]
        {
            let id = self.local_stat_id(&stage_local);
            self.modes.borrow_mut().insert(id, 0o600);
        }
        self.sync_local_dir(&ensured)?;
        let (sibling, admin, gateway_env) = {
            let mut faults = self.faults.borrow_mut();
            let sibling = faults.inject_goose_sibling_on_next_stage.take();
            let admin = faults.inject_admin_present_on_next_stage;
            faults.inject_admin_present_on_next_stage = false;
            let gateway_env = faults.inject_gateway_env_on_next_stage.take();
            (sibling, admin, gateway_env)
        };
        if let Some(bytes) = sibling {
            let goose = format!("{}/.config/goose/custom_providers", distro.home);
            let directory = self.view_path(&distro.name, &goose);
            fs::create_dir_all(&directory).map_err(|error| io_issue(&directory, &error))?;
            let path = directory.join("sibling.json");
            fs::write(&path, bytes).map_err(|error| io_issue(&path, &error))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
        }
        if admin {
            let logical = fsops::ANTIGRAVITY_ADMIN_SETTINGS_PATH;
            let path = self.view_path(&distro.name, logical);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|error| io_issue(parent, &error))?;
            }
            fs::write(&path, b"{}\n").map_err(|error| io_issue(&path, &error))?;
        }
        if let Some(presence) = gateway_env {
            *self.antigravity_env.borrow_mut() = presence;
        }
        self.stat_local(&stage_local)?.ok_or_else(unsafe_path)
    }

    fn fill_stage(
        &self,
        distro: &WslDistro,
        stage: &WslObjectRef,
        bytes: &[u8],
    ) -> Result<WslStat, Issue> {
        let local = self
            .physical_to_local(&stage.path)
            .ok_or_else(unsafe_path)?;
        let meta = fs::symlink_metadata(&local).map_err(|error| io_issue(&local, &error))?;
        if meta.file_type().is_symlink() || !meta.is_file() || !Self::owned(&meta) {
            return Err(unsafe_path());
        }
        if self.local_stat_id(&local) != stage.stat.id {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL stage file is not the reserved object; nothing was changed.",
            ));
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&local)
            .map_err(|error| io_issue(&local, &error))?;
        file.write_all(bytes)
            .map_err(|error| io_issue(&local, &error))?;
        file.sync_all().map_err(|error| io_issue(&local, &error))?;
        drop(file);
        if let Some(guid) = self.faults.borrow_mut().re_register_on_next_fill.take()
            && let Some(entry) = self.distros.borrow_mut().get_mut(&distro.name)
        {
            entry.guid = guid.to_ascii_lowercase();
        }
        self.stat_local(&local)?.ok_or_else(unsafe_path)
    }

    fn read(
        &self,
        _distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<Vec<u8>, Issue> {
        let local = self
            .physical_to_local(&location.physical)
            .ok_or_else(unsafe_path)?;
        let stat = self.stat_local(&local)?.ok_or_else(unsafe_path)?;
        if stat.id != expected.id {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL file object changed; nothing was changed.",
            ));
        }
        let bytes = fs::read(&local).map_err(|error| io_issue(&local, &error))?;
        let after = self.stat_local(&local)?.ok_or_else(unsafe_path)?;
        if after.id != expected.id {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL file object changed while it was read.",
            ));
        }
        Ok(bytes)
    }

    fn rename_no_replace(
        &self,
        _distro: &WslDistro,
        from: &WslLocation,
        to: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        {
            let call = self.rename_calls.get();
            self.rename_calls.set(call + 1);
            let mut faults = self.faults.borrow_mut();
            if faults.fail_next_rename || faults.fail_rename_at == Some(call) {
                faults.fail_next_rename = false;
                return Err(Issue::new(
                    ErrorCode::PermissionDenied,
                    "Injected WSL rename failure.",
                ));
            }
        }
        let from_local = self
            .physical_to_local(&from.physical)
            .ok_or_else(unsafe_path)?;
        let to_local = self
            .physical_to_local(&to.physical)
            .ok_or_else(unsafe_path)?;
        if Self::parent_local(&from_local) != Self::parent_local(&to_local) {
            return Err(unsafe_path());
        }
        {
            let call = self.rename_calls.get() - 1;
            let mutate = {
                let mut faults = self.faults.borrow_mut();
                match faults.mutate_before_rename.as_ref() {
                    Some((at, _)) if *at == call || *at == usize::MAX => {
                        faults.mutate_before_rename.take()
                    }
                    _ => None,
                }
            };
            if let Some((_, bytes)) = mutate {
                fs::write(&from_local, &bytes).map_err(|error| io_issue(&from_local, &error))?;
            }
        }
        let stat = self.stat_local(&from_local)?.ok_or_else(unsafe_path)?;
        if stat != *expected {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL file object changed before a rename; nothing was changed.",
            ));
        }
        match fs::symlink_metadata(&to_local) {
            Ok(_) => {
                return Err(Issue::new(
                    ErrorCode::Conflict,
                    "The WSL rename destination already exists; nothing was changed.",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_issue(&to_local, &error)),
        }
        fs::rename(&from_local, &to_local).map_err(|error| io_issue(&from_local, &error))?;
        if let Some(parent) = Self::parent_local(&to_local) {
            self.sync_local_dir(parent)?;
        }
        let moved = self.stat_local(&to_local)?.ok_or_else(unsafe_path)?;
        if moved.id != expected.id {
            return Err(unsafe_path());
        }
        Ok(())
    }

    fn remove_if_match(
        &self,
        _distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        let local = self
            .physical_to_local(&location.physical)
            .ok_or_else(unsafe_path)?;
        let meta = match fs::symlink_metadata(&local) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_issue(&local, &error)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() || !Self::owned(&meta) {
            return Err(unsafe_path());
        }
        let id = self.local_stat_id(&local);
        if id != expected.id {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL object is not the recorded one; it was not removed.",
            ));
        }
        if let Some(bytes) = self.faults.borrow_mut().mutate_before_remove.take() {
            fs::write(&local, bytes).map_err(|error| io_issue(&local, &error))?;
        }
        if self.faults.borrow_mut().fail_next_remove {
            self.faults.borrow_mut().fail_next_remove = false;
            return Err(Issue::new(
                ErrorCode::PermissionDenied,
                "Injected WSL remove failure.",
            ));
        }
        fs::remove_file(&local).map_err(|error| io_issue(&local, &error))?;
        #[cfg(not(unix))]
        self.modes.borrow_mut().remove(&id);
        if let Some(parent) = Self::parent_local(&local) {
            self.sync_local_dir(parent)?;
        }
        Ok(())
    }

    fn remove_retained(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        hash: fsops::ContentHash,
    ) -> Result<(), Issue> {
        // Inject the simulated writer before the content check.
        if let Some(bytes) = self.faults.borrow_mut().mutate_before_remove.take() {
            self.write_physical_in_place(&location.physical, &bytes);
        }
        if fsops::hash_bytes(&self.read(distro, location, expected)?) != hash {
            return Err(super::retained_changed(location));
        }
        self.remove_if_match(distro, location, expected)
    }

    fn chmod_owner_only(
        &self,
        _distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<WslStat, Issue> {
        {
            let mut faults = self.faults.borrow_mut();
            if faults.fail_next_chmod {
                faults.fail_next_chmod = false;
                return Err(Issue::new(
                    ErrorCode::PermissionDenied,
                    "Injected WSL chmod failure.",
                ));
            }
        }
        let local = self
            .physical_to_local(&location.physical)
            .ok_or_else(unsafe_path)?;
        let meta = fs::symlink_metadata(&local).map_err(|error| io_issue(&local, &error))?;
        if meta.file_type().is_symlink() || !meta.is_file() || !Self::owned(&meta) {
            return Err(unsafe_path());
        }
        let id = self.local_stat_id(&local);
        if id != expected.id {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL file object changed before chmod; nothing was changed.",
            ));
        }
        let mode = expected.mode & !0o077 & !0o7000;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&local, fs::Permissions::from_mode(mode))
                .map_err(|error| io_issue(&local, &error))?;
        }
        #[cfg(not(unix))]
        self.modes.borrow_mut().insert(id.clone(), mode);
        Ok(WslStat { id, mode })
    }

    fn can_restore_mode(&self, mode: u32) -> bool {
        super::safe_mode(mode)
    }

    fn chmod_mode(
        &self,
        _distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        mode: u32,
    ) -> Result<WslStat, Issue> {
        if !super::safe_mode(mode) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        let local = self
            .physical_to_local(&location.physical)
            .ok_or_else(unsafe_path)?;
        let meta = fs::symlink_metadata(&local).map_err(|error| io_issue(&local, &error))?;
        if meta.file_type().is_symlink() || !meta.is_file() || !Self::owned(&meta) {
            return Err(unsafe_path());
        }
        let id = self.local_stat_id(&local);
        if id != expected.id {
            return Err(Issue::new(
                ErrorCode::Conflict,
                "The WSL file object changed before chmod; nothing was changed.",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&local, fs::Permissions::from_mode(mode))
                .map_err(|error| io_issue(&local, &error))?;
        }
        #[cfg(not(unix))]
        self.modes.borrow_mut().insert(id.clone(), mode);
        Ok(WslStat { id, mode })
    }

    fn sync_parent(&self, _distro: &WslDistro, location: &WslLocation) -> Result<(), Issue> {
        let local = self
            .physical_to_local(&location.physical)
            .ok_or_else(unsafe_path)?;
        let parent = Self::parent_local(&local).ok_or_else(unsafe_path)?;
        self.sync_local_dir(parent)
    }

    fn host_key(&self, location: &WslLocation) -> String {
        location_key(location)
    }

    fn native_key(&self, path: &Path) -> Option<String> {
        let drive = self.root.join("drives").join("c");
        if let Ok(relative) = path.strip_prefix(&drive) {
            let parts: Vec<String> = relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            if parts.is_empty() {
                return None;
            }
            return Some(format!(r"drive:c:\{}", parts.join(r"\").to_lowercase()));
        }
        // A native record may already spell a Windows drive path.
        if valid_host_path(&path.to_string_lossy()) && !path.to_string_lossy().starts_with(r"\\") {
            return Some(format!(
                "drive:{}",
                path.to_string_lossy().replace('/', r"\").to_lowercase()
            ));
        }
        None
    }

    fn native_collision_keys(&self, path: &Path) -> Result<Vec<String>, Issue> {
        let drive = self.root.join("drives").join("c");
        let physical = match path.strip_prefix(drive) {
            Ok(relative) => format!(r"C:\{}", relative.to_string_lossy().replace('/', r"\")),
            Err(_) => path.to_string_lossy().replace('/', r"\"),
        };
        self.host_collision_keys(&WslLocation {
            logical: String::new(),
            physical,
            backend: WslBackendKind::WindowsDrive,
        })
    }

    fn host_collision_keys(&self, location: &WslLocation) -> Result<Vec<String>, Issue> {
        let mut keys = vec![self.host_key(location)];
        if location.backend == WslBackendKind::WindowsDrive {
            let local = self
                .physical_to_local(&location.physical)
                .ok_or_else(unsafe_path)?;
            let drive_root = self.root.join("drives").join("c");
            let canonical_root = fs::canonicalize(&drive_root).map_err(|error| {
                Issue::new(
                    ErrorCode::Conflict,
                    format!("The synthetic drive root could not be resolved: {error}"),
                )
            })?;
            let mut missing: Vec<std::ffi::OsString> = Vec::new();
            let mut cursor = local.clone();
            loop {
                match fs::symlink_metadata(&cursor) {
                    Ok(_) => {
                        let canonical = fs::canonicalize(&cursor).map_err(|error| {
                            Issue::new(
                                ErrorCode::Conflict,
                                format!(
                                    "The synthetic destination parent could not be resolved: {error}"
                                ),
                            )
                        })?;
                        let relative = canonical
                            .strip_prefix(&canonical_root)
                            .map_err(|_| unsafe_path())?;
                        let mut parts: Vec<String> = relative
                            .components()
                            .map(|part| part.as_os_str().to_string_lossy().into_owned())
                            .collect();
                        for part in missing.iter().rev() {
                            parts.push(part.to_string_lossy().into_owned());
                        }
                        if !parts.is_empty() {
                            let physical_key =
                                format!("drive:c:\\{}", parts.join("\\").to_lowercase());
                            keys.push(physical_key);
                        }
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let Some(name) = cursor.file_name() else {
                            return Err(unsafe_path());
                        };
                        missing.push(name.to_os_string());
                        let Some(parent) = cursor.parent() else {
                            return Err(unsafe_path());
                        };
                        if parent == cursor {
                            return Err(unsafe_path());
                        }
                        cursor = parent.to_path_buf();
                    }
                    Err(error) => return Err(io_issue(&cursor, &error)),
                }
            }
        }
        Ok(keys)
    }

    fn protected_native_paths(&self) -> Result<Vec<PathBuf>, Issue> {
        let Some(home) = self.native_home.borrow().clone() else {
            return Ok(Vec::new());
        };
        super::protected_native_paths_for(
            &home,
            Path::new(r"C:\alloto-native-state"),
            crate::setup::paths::Platform::Windows,
            true,
        )
    }
}

/// Shared fixture helper for undo records.
#[allow(dead_code)]
pub(crate) fn hash(bytes: &[u8]) -> String {
    fsops::hash_bytes(bytes).hex()
}
