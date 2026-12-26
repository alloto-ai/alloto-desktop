//! Windows implementation of the WSL2 transport world.
//!
//! Every meaningful path resolution takes a fresh probe and compares the actual
//! registry GUID, logical home, resolved Linux home, target resolution and
//! mount facts with the runtime proof established when the world was paired;
//! the initial `ActionProbe` paths are never reused as a link proof. Action
//! worlds are explicit Replace/Undo and may start a stopped distribution; a
//! passive world is paired with the scanner's `RunningObservation`, rechecks it
//! with the non-starting running list when stale (including before a fallback
//! share-root probe), and never knowingly starts a stopped distribution.
//!
//! Share operations are path-based plus Linux `ls` verification around each
//! operation, with the owner-only/write-safe parent proof and the exact inode
//! identity compared immediately before and after. This is not a lock on guest
//! writes: a displaced original is removed after its identity and bytes are
//! checked, and a write made in between through an older handle is lost.
//! Windows drive targets use the existing native pinned-parent DACL proofs.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BAD_NET_NAME, ERROR_BAD_NETPATH,
    ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_FUNCTION, ERROR_INVALID_NAME,
    ERROR_INVALID_PARAMETER, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND,
    ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileDispositionInfo, FileDispositionInfoEx, FlushFileBuffers, GetFileAttributesW,
    GetFileInformationByHandle, MoveFileExW, SYNCHRONIZE, SetFileInformationByHandle,
};

use super::super::super::paths::read_view::ProbeKind;
use super::super::super::paths::wsl_paths::{
    LinuxPath, WSL_SHARE_PROBE_TIMEOUT, WslHostMount, WslRuntimeProof, WslShareRoot,
    resolve_share_root_with,
};
use super::super::super::wsl::{
    WslBackendKind, WslDirId, WslDistro, WslLocation, WslObjectRef, WslStat, canonical_guid,
    valid_host_path,
};
use super::super::{ErrorCode, Issue, ObjectIdentity, PinnedParent, SecurityProof, hash_bytes};
use super::linux_meta::{LinuxInspect, LinuxStat, parse_inspect};
use super::probe::ProbePool;
use super::protective::{
    ANTIGRAVITY_ADMIN_SETTINGS_PATH, AntigravityGatewayEnvPresence, GROK_SYSTEM_REQUIREMENTS_PATH,
    GROK_SYSTEM_STATE_DIR, GooseProviderKind, GooseProvidersListing, MAX_GOOSE_PROVIDER_FILE_BYTES,
    MAX_GOOSE_PROVIDER_TOTAL_BYTES, MAX_GROK_REQUIREMENTS_BYTES, SH_GATEWAY_ENV_PRESENCE,
    SYSTEM_ETC_DIR, parse_existence_marker, parse_gateway_env_marker, parse_goose_providers_output,
    prove_goose_providers_logical_dir, prove_grok_requirements,
};
use super::{
    ensure_share_distro, is_windows_drive_path, logical_leaf_kind, prove_fresh_target,
    runtime_proof_for, split_share_host, verify_fresh_runtime,
};
use crate::wsl::{
    MAX_PROBE_OUTPUT, PROBE_TIMEOUT, ProcessRunner, RunningObservation, SystemClock, WslCommand,
    WslLimits, WslProbe, WslRunError, WslRunner,
};

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const OPEN_RP: u32 = FILE_FLAG_OPEN_REPARSE_POINT;
const OPEN_DIR: u32 = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WSL_HELPER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HELPER_OUTPUT: usize = 64 * 1024;

/// One bounded pool for UNC root probes. A timed-out worker stays accounted
/// here, but the fallback spelling is still independently probeable while a
/// slot remains and the total thread count never exceeds the pool limit.
static SHARE_PROBE_POOL: ProbePool = ProbePool::new();

/// Fixed helper scripts. They contain only static commands; paths are passed
/// as positional arguments and bytes are never passed on any command line.
const SH_INSPECT: &str = r#"uid=$(id -u) || exit 4
printf 'uid\t%s\n' "$uid"
for p in "$@"; do
  if [ -e "$p" ] || [ -L "$p" ]; then
    info=$(LC_ALL=C ls -ldin "$p" 2>/dev/null) || exit 5
    set -- $info
    printf 'e\t%s\t%s\t%s\t%s\t%s\n' "$p" "$1" "$2" "$3" "$4"
  fi
done
"#;

const SH_CREATE_OWNER_ONLY: &str = r#"if [ -e "$1" ] || [ -L "$1" ]; then exit 17; fi
set -C || exit 2
umask 077 || exit 2
: > "$1" 2>/dev/null || exit 3
"#;

const SH_MKDIR_PRIVATE: &str = r#"umask 077 || exit 2
mkdir -p "$1" 2>/dev/null || exit 3
"#;

/// Fixed metadata helper for the fixed system paths (`/etc`, `/etc/grok` and
/// the Grok policy file). It never reads file contents and also refuses an
/// existing directory the current user cannot traverse (unknown, not absent).
const SH_SYSTEM_INSPECT: &str = r#"uid=$(id -u) || exit 4
printf 'uid\t%s\n' "$uid"
for p in "$@"; do
  case "$p" in /*) ;; *) exit 7;; esac
  if [ -d "$p" ] && [ ! -x "$p" ]; then exit 6; fi
  if [ -e "$p" ] || [ -L "$p" ]; then
    info=$(LC_ALL=C ls -ldin -- "$p" 2>/dev/null) || exit 5
    set -- $info
    printf 'e\t%s\t%s\t%s\t%s\t%s\n' "$p" "$1" "$2" "$3" "$4"
  fi
done
"#;

/// Fixed existence-only helper for the Antigravity administrator file. It
/// never opens the file and reports `absent` only when the parent is a
/// readable, traversable directory (or does not exist).
const SH_EXISTS: &str = r#"p="$1"
case "$p" in /*) ;; *) exit 2;; esac
if [ -L "$p" ] || [ -e "$p" ]; then printf 'present\n'; exit 0; fi
d=${p%/*}
[ -n "$d" ] || d=/
if [ -e "$d" ] || [ -L "$d" ]; then
  if [ ! -d "$d" ]; then exit 6; fi
  if [ ! -x "$d" ] || [ ! -r "$d" ]; then exit 6; fi
fi
printf 'absent\n'
"#;

/// Fixed listing helper for Goose's one provider folder. The path is the
/// single separate positional argument; names are validated in the parser and
/// only metadata is printed (never file bytes). The entry bound matches
/// `MAX_GOOSE_PROVIDER_ENTRIES`.
const SH_GOOSE_LIST: &str = r#"d="$1"
case "$d" in /*) ;; *) exit 2;; esac
if [ -L "$d" ]; then exit 3; fi
if [ ! -e "$d" ]; then printf 'absent\n'; exit 0; fi
if [ ! -d "$d" ]; then exit 4; fi
[ -r "$d" ] && [ -x "$d" ] || exit 9
real=$(readlink -f -- "$d" 2>/dev/null) || real=$(readlink -m -- "$d" 2>/dev/null) || exit 5
[ -n "$real" ] || exit 5
uid=$(id -u) || exit 4
info=$(LC_ALL=C ls -ldin -- "$d" 2>/dev/null) || exit 5
set -- $info
printf 'uid\t%s\n' "$uid"
printf 'real\t%s\n' "$real"
printf 'before\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4"
nl='
'
tab=$(printf '\t')
n=0
for p in "$d"/* "$d"/.[!.]* "$d"/..?*; do
  [ -e "$p" ] || [ -L "$p" ] || continue
  name=${p##*/}
  [ "$name" = "." ] && continue
  [ "$name" = ".." ] && continue
  case "$name" in *"$nl"*|*"$tab"*) exit 6;; esac
  n=$((n + 1))
  [ "$n" -le 64 ] || exit 8
  einfo=$(LC_ALL=C ls -ldin -- "$p" 2>/dev/null) || exit 7
  set -- $einfo
  printf 'e\t%s\t%s\t%s\t%s\t%s\n' "$name" "$1" "$2" "$3" "$4"
done
info=$(LC_ALL=C ls -ldin -- "$d" 2>/dev/null) || exit 5
set -- $info
printf 'after\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4"
real2=$(readlink -f -- "$d" 2>/dev/null) || real2=$(readlink -m -- "$d" 2>/dev/null) || exit 5
printf 'real2\t%s\n' "$real2"
"#;

enum AccessMode {
    /// Explicit user Replace/Undo. A fresh registered action probe may start a
    /// stopped distribution.
    Action,
    /// Scanner-supplied running observation. Never knowingly starts a stopped
    /// distribution; stale observations are rechecked with the non-starting
    /// running list.
    #[allow(dead_code)]
    Passive {
        observation: Mutex<RunningObservation>,
    },
}

struct PairedContext {
    distro: WslDistro,
    guid: String,
    /// Runtime proof established at pairing. Every later fresh probe is
    /// compared against this before any read, undo or publish.
    initial: WslRuntimeProof,
    mode: AccessMode,
}

pub(super) struct WorldState {
    paired: Option<PairedContext>,
    share_roots: Mutex<BTreeMap<String, (String, WslShareRoot)>>,
}

impl WorldState {
    pub(super) fn new() -> Self {
        Self {
            paired: None,
            share_roots: Mutex::new(BTreeMap::new()),
        }
    }

    /// Pair exactly one selected registration with its freshly verified
    /// explicit action probe. No process, share or network call is made here;
    /// the registration list is a local registry read used only to bind the
    /// selected name to its GUID. The probe is kept only as the initial
    /// runtime identity baseline; its paths are never reused as a fresh link
    /// proof.
    pub(super) fn from_action_probe(
        action: crate::wsl::action::ActionProbe,
    ) -> Result<Self, Issue> {
        crate::setup::types::Scope::wsl(action.distro.clone())?;
        if action.runtime != crate::wsl::WslRunState::Running {
            return Err(Issue::new(
                ErrorCode::FileBusy,
                "The WSL distribution is not running; it was not started.",
            ));
        }
        let guid = registered_guid(&action.distro)?;
        let home = LinuxPath::parse(&action.probe.home)?;
        if home.is_root() || !home.is_windows_safe() {
            return Err(unsafe_path(
                "The WSL Linux home directory cannot be addressed safely; nothing was changed.",
            ));
        }
        let distro = WslDistro {
            name: action.distro.clone(),
            registration_guid: guid.clone(),
            home: action.probe.home.clone(),
        };
        let initial = runtime_proof_for(&distro, &action.probe)?;
        Ok(Self {
            paired: Some(PairedContext {
                distro,
                guid,
                initial,
                mode: AccessMode::Action,
            }),
            share_roots: Mutex::new(BTreeMap::new()),
        })
    }

    /// Pair a passive world with the scanner's fresh running confirmation.
    /// This constructor performs one passive probe (after the observation is
    /// rechecked; a stale observation is refreshed only with the non-starting
    /// running list) to establish the initial runtime identity. It never calls
    /// the explicit action probe and never intentionally starts a stopped
    /// distribution.
    #[allow(dead_code)]
    pub(super) fn from_running_observation(
        name: &str,
        observation: &RunningObservation,
    ) -> Result<Self, Issue> {
        crate::setup::types::Scope::wsl(name.to_owned())?;
        if observation.distro() != name {
            return Err(conflict(
                "The WSL running observation belongs to a different distribution; nothing was changed.",
            ));
        }
        let guid = registered_guid(name)?;
        let observation = Mutex::new(observation.clone());
        let (probe, actual) = passive_probe(name, &guid, &observation)?;
        if actual != guid {
            return Err(recovery(
                "The WSL distribution registration changed; nothing was changed.",
            ));
        }
        let distro = WslDistro {
            name: name.to_owned(),
            registration_guid: guid.clone(),
            home: probe.home.clone(),
        };
        let initial = runtime_proof_for(&distro, &probe)?;
        Ok(Self {
            paired: Some(PairedContext {
                distro,
                guid,
                initial,
                mode: AccessMode::Passive { observation },
            }),
            share_roots: Mutex::new(BTreeMap::new()),
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn recovery(message: &str) -> Issue {
    Issue::new(ErrorCode::RecoveryRequired, message)
}

fn conflict(message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

fn unsafe_path(message: &str) -> Issue {
    Issue::new(ErrorCode::UnsafePath, message)
}

fn permission(message: &str) -> Issue {
    Issue::new(ErrorCode::PermissionDenied, message)
}

fn issue_at(message: &str, path: &str, code: ErrorCode) -> Issue {
    Issue::new(code, message).at_path(path.to_owned())
}

fn registered_distros() -> Result<Vec<crate::wsl::RegisteredDistro>, Issue> {
    crate::install::wsl_registered_distros().map_err(|_| {
        Issue::new(
            ErrorCode::UnsupportedReplace,
            "WSL distributions could not be listed; nothing was changed.",
        )
    })
}

fn guid_for(registered: &[crate::wsl::RegisteredDistro], name: &str) -> Result<String, Issue> {
    let mut matches = registered.iter().filter(|entry| entry.id == name);
    let entry = matches.next().ok_or_else(|| {
        Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL distribution is not registered; nothing was changed.",
        )
    })?;
    if matches.next().is_some() {
        return Err(recovery(
            "More than one WSL registration matches the selected distribution; nothing was changed.",
        ));
    }
    canonical_guid(&entry.registration)
        .ok_or_else(|| recovery("The WSL distribution registration identity is not valid."))
}

fn registered_guid(name: &str) -> Result<String, Issue> {
    let registered = registered_distros()?;
    guid_for(&registered, name)
}

fn action_issue(error: crate::wsl::action::ActionError) -> Issue {
    use crate::wsl::action::ActionError;
    match error {
        ActionError::InvalidDistro => unsafe_path("The WSL distribution name is not valid."),
        ActionError::NotRegistered => Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL distribution is not registered; nothing was changed.",
        ),
        ActionError::Unavailable => Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL distribution could not be probed; nothing was changed.",
        ),
        ActionError::ProbeTimedOut => Issue::new(
            ErrorCode::FileBusy,
            "The WSL distribution probe timed out; nothing was changed.",
        ),
        ActionError::ProbeFailed => Issue::new(
            ErrorCode::PermissionDenied,
            "The WSL distribution could not be probed; nothing was changed.",
        ),
        ActionError::ProbeInvalid => recovery(
            "The WSL distribution probe returned an unexpected result; nothing was changed.",
        ),
    }
}

fn running_issue(error: crate::wsl::RunningCheckError) -> Issue {
    use crate::wsl::RunningCheckError;
    match error {
        RunningCheckError::InvalidDistro => unsafe_path("The WSL distribution name is not valid."),
        RunningCheckError::NotRegistered => Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL distribution is not registered; nothing was changed.",
        ),
        RunningCheckError::ListTimedOut | RunningCheckError::ListFailed => Issue::new(
            ErrorCode::FileBusy,
            "The WSL running list could not be read; nothing was changed.",
        ),
        RunningCheckError::NotRunning => Issue::new(
            ErrorCode::FileBusy,
            "The WSL distribution is not running; it was not started.",
        ),
        RunningCheckError::Unavailable => Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL distribution could not be checked; nothing was changed.",
        ),
    }
}

fn probe_run_issue(error: WslRunError) -> Issue {
    match error {
        WslRunError::Timeout => Issue::new(
            ErrorCode::FileBusy,
            "The WSL distribution probe timed out; nothing was changed.",
        ),
        WslRunError::Unavailable | WslRunError::OutputTooLarge | WslRunError::Failed => Issue::new(
            ErrorCode::PermissionDenied,
            "The WSL distribution could not be probed; nothing was changed.",
        ),
    }
}

fn fresh_action_probe(name: &str, expected_guid: &str) -> Result<(WslProbe, String), Issue> {
    let registered = registered_distros()?;
    let actual = guid_for(&registered, name)?;
    if actual != expected_guid {
        return Err(recovery(
            "The WSL distribution registration changed; nothing was changed.",
        ));
    }
    // Explicit Replace/Undo is the only caller; this may start a stopped
    // distribution and then produce a fresh probe.
    let action = crate::wsl::action::probe_registered(name, &registered, &ProcessRunner)
        .map_err(action_issue)?;
    if action.runtime != crate::wsl::WslRunState::Running {
        return Err(Issue::new(
            ErrorCode::FileBusy,
            "The WSL distribution is not running; it was not started.",
        ));
    }
    Ok((action.probe, actual))
}

/// Run one passive probe only after an authoritative non-starting running
/// confirmation. The observation is refreshed (with the running list only)
/// when stale; a stopped distribution is refused before any `-d` command.
fn passive_probe(
    name: &str,
    expected_guid: &str,
    observation: &Mutex<RunningObservation>,
) -> Result<(WslProbe, String), Issue> {
    let registered = registered_distros()?;
    let actual = guid_for(&registered, name)?;
    if actual != expected_guid {
        return Err(recovery(
            "The WSL distribution registration changed; nothing was changed.",
        ));
    }
    let fresh = {
        let current = lock(observation);
        crate::wsl::recheck_running(&current, &registered, &ProcessRunner, &SystemClock)
            .map_err(running_issue)?
    };
    *lock(observation) = fresh.clone();
    if !fresh.permits(name, Instant::now()) {
        return Err(Issue::new(
            ErrorCode::FileBusy,
            "The WSL distribution is not running; it was not started.",
        ));
    }
    // The running confirmation is fresh immediately before this call. A
    // distribution that stopped in the tiny remaining window is the accepted
    // rare race; no knowingly stopped distribution is started.
    let bytes = ProcessRunner
        .run(
            &WslCommand::Probe {
                distro: name.to_owned(),
            },
            WslLimits {
                timeout: PROBE_TIMEOUT,
                max_output: MAX_PROBE_OUTPUT,
            },
        )
        .map_err(probe_run_issue)?;
    let probe = crate::wsl::parse_probe_output(&bytes).map_err(|_| {
        recovery("The WSL distribution probe returned an unexpected result; nothing was changed.")
    })?;
    Ok((probe, actual))
}

impl WorldState {
    fn paired(&self) -> Result<&PairedContext, Issue> {
        self.paired.as_ref().ok_or_else(|| {
            Issue::new(
                ErrorCode::UnsupportedReplace,
                "No verified WSL action context was supplied; nothing was changed.",
            )
        })
    }

    /// Passive access gate: while the scanner's running observation is fresh
    /// (at most three seconds) no process runs; once stale, one authoritative
    /// non-starting running list is read again. A stopped distribution is
    /// refused before any UNC probe, share open, `wsl.exe -d` probe or read.
    fn passive_gate(&self, distro: &WslDistro) -> Result<(), Issue> {
        let paired = self.paired()?;
        let AccessMode::Passive { observation } = &paired.mode else {
            return Ok(());
        };
        let registered = registered_distros()?;
        let actual = guid_for(&registered, &distro.name)?;
        if actual != paired.guid {
            return Err(recovery(
                "The WSL distribution registration changed; nothing was changed.",
            ));
        }
        let fresh = {
            let current = lock(observation);
            crate::wsl::recheck_running(&current, &registered, &ProcessRunner, &SystemClock)
                .map_err(running_issue)?
        };
        *lock(observation) = fresh.clone();
        if !fresh.permits(&distro.name, Instant::now()) {
            return Err(Issue::new(
                ErrorCode::FileBusy,
                "The WSL distribution is not running; it was not started.",
            ));
        }
        Ok(())
    }

    fn verify_identity(&self, distro: &WslDistro) -> Result<(), Issue> {
        let paired = self.paired()?;
        let guid = canonical_guid(&distro.registration_guid)
            .ok_or_else(|| recovery("The WSL distribution identity is not valid."))?;
        if paired.distro.name != distro.name
            || paired.guid != guid
            || paired.distro.home != distro.home
        {
            return Err(conflict(
                "The WSL distribution is not the verified action target; nothing was changed.",
            ));
        }
        let actual = registered_guid(&distro.name)?;
        if actual != paired.guid {
            return Err(recovery(
                "The WSL distribution registration changed; nothing was changed.",
            ));
        }
        self.passive_gate(distro)
    }

    fn cached_probe(&self, distro: &WslDistro) -> Result<WslProbe, Issue> {
        let paired = self.paired()?;
        let guid = canonical_guid(&distro.registration_guid)
            .ok_or_else(|| recovery("The WSL distribution identity is not valid."))?;
        if paired.distro.name != distro.name
            || paired.guid != guid
            || paired.distro.home != distro.home
        {
            return Err(conflict(
                "The WSL distribution is not the verified action target; nothing was changed.",
            ));
        }
        let (probe, actual) = match &paired.mode {
            AccessMode::Action => fresh_action_probe(&distro.name, &paired.guid)?,
            AccessMode::Passive { observation } => {
                passive_probe(&distro.name, &paired.guid, observation)?
            }
        };
        if actual != paired.guid {
            return Err(recovery(
                "The WSL distribution registration changed; nothing was changed.",
            ));
        }
        verify_fresh_runtime(&paired.initial, distro, &probe, &actual)?;
        Ok(probe)
    }

    pub(super) fn distro(&self, name: &str, action_may_start: bool) -> Result<WslDistro, Issue> {
        let paired = self.paired()?;
        if paired.distro.name != name {
            return Err(conflict(
                "This WSL distribution is not the verified action target; nothing was changed.",
            ));
        }
        if action_may_start {
            match &paired.mode {
                AccessMode::Action => {
                    let (probe, actual) = fresh_action_probe(name, &paired.guid)?;
                    verify_fresh_runtime(&paired.initial, &paired.distro, &probe, &actual)?;
                }
                AccessMode::Passive { .. } => {
                    return Err(Issue::new(
                        ErrorCode::UnsupportedReplace,
                        "Passive WSL access never starts a stopped distribution; nothing was changed.",
                    ));
                }
            }
        } else {
            let (probe, actual) = match &paired.mode {
                AccessMode::Action => {
                    // An action world asked for a non-starting check still
                    // reads only the running list before its fresh probe.
                    let observation = crate::wsl::observe_running(name).map_err(running_issue)?;
                    let observation = Mutex::new(observation);
                    passive_probe(name, &paired.guid, &observation)?
                }
                AccessMode::Passive { observation } => {
                    passive_probe(name, &paired.guid, observation)?
                }
            };
            verify_fresh_runtime(&paired.initial, &paired.distro, &probe, &actual)?;
        }
        Ok(paired.distro.clone())
    }

    #[allow(dead_code)]
    pub(super) fn cached_distro(&self, name: &str) -> Option<WslDistro> {
        let paired = self.paired.as_ref()?;
        if paired.distro.name != name {
            return None;
        }
        match &paired.mode {
            AccessMode::Action => Some(paired.distro.clone()),
            AccessMode::Passive { observation } => {
                let observation = lock(observation);
                observation
                    .permits(name, Instant::now())
                    .then(|| paired.distro.clone())
            }
        }
    }

    fn share_root_for(
        &self,
        distro: &WslDistro,
        proof: &WslRuntimeProof,
    ) -> Result<WslShareRoot, Issue> {
        let guid = proof.distro_guid().to_owned();
        if let Some((cached_guid, root)) = lock(&self.share_roots).get(&distro.name)
            && cached_guid == &guid
        {
            return Ok(root.clone());
        }
        // A timed-out primary probe can consume the three second passive
        // running observation. Recheck the non-starting running list before
        // each share-root attempt (including the fallback) and abort without
        // touching the fallback spelling if the distribution stopped.
        let aborted: Mutex<Option<Issue>> = Mutex::new(None);
        let root = resolve_share_root_with(proof, |root| {
            if let Some(issue) = lock(&aborted).clone() {
                return Err(issue);
            }
            if let Err(issue) = self.passive_gate(distro) {
                *lock(&aborted) = Some(issue.clone());
                return Err(issue);
            }
            probe_unc_with_timeout(root)
        });
        if let Some(issue) = lock(&aborted).take() {
            return Err(issue);
        }
        let root = root?;
        let mut roots = lock(&self.share_roots);
        if let Some((cached_guid, existing)) = roots.get(&distro.name)
            && cached_guid == &guid
        {
            return Ok(existing.clone());
        }
        roots.insert(distro.name.clone(), (guid, root.clone()));
        Ok(root)
    }

    pub(super) fn resolve(&self, distro: &WslDistro, logical: &str) -> Result<WslLocation, Issue> {
        self.verify_identity(distro)?;
        // Every resolve is a fresh physical link proof. The initial action
        // probe's paths are never reused after a symlink may have retargeted.
        let probe = self.cached_probe(distro)?;
        let (proof, target) = prove_fresh_target(distro, &probe, logical)?;
        let location = target.location();
        let (physical, backend) = match location.mount() {
            WslHostMount::WindowsDrive { windows, .. } => {
                (windows.clone(), WslBackendKind::WindowsDrive)
            }
            WslHostMount::DistroShare { .. } => {
                let root = self.share_root_for(distro, &proof)?;
                (root.host_path(location)?, WslBackendKind::WslShare)
            }
        };
        if !valid_host_path(&physical) {
            return Err(unsafe_path(
                "The WSL path did not produce a valid Windows host spelling; nothing was changed.",
            ));
        }
        Ok(WslLocation {
            logical: logical.to_owned(),
            physical,
            backend,
        })
    }

    /// Explicit read-only logical leaf evidence from the freshest verified
    /// distribution probe. This only looks at the probe's in-distribution
    /// metadata for the logical leaf; no host spelling is derived and no
    /// native filesystem call is made.
    pub(super) fn probe_logical_leaf(
        &self,
        distro: &WslDistro,
        logical: &str,
    ) -> Result<Option<ProbeKind>, Issue> {
        self.verify_identity(distro)?;
        let probe = self.cached_probe(distro)?;
        logical_leaf_kind(distro, &probe, logical)
    }

    pub(super) fn parents(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
    ) -> Result<Vec<WslDirId>, Issue> {
        self.verify_identity(distro)?;
        match location.backend {
            WslBackendKind::WindowsDrive => drive_parents(location),
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &location.physical)?;
                share_parents(distro, &location.physical)
            }
        }
    }

    pub(super) fn stat(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
    ) -> Result<Option<WslStat>, Issue> {
        self.verify_identity(distro)?;
        match location.backend {
            WslBackendKind::WindowsDrive => drive_stat(location),
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &location.physical)?;
                share_stat(distro, &location.physical)
            }
        }
    }

    pub(super) fn create_stage(
        &self,
        distro: &WslDistro,
        target: &WslLocation,
        name: &str,
    ) -> Result<WslStat, Issue> {
        self.verify_identity(distro)?;
        if !valid_generated_component(name) {
            return Err(unsafe_path(
                "The WSL stage name is not a single safe path component.",
            ));
        }
        if !target.logical.is_empty() {
            // Re-prove the target link immediately before creating a stage in
            // its physical directory; a retargeted link is refused before the
            // first write of any kind.
            let fresh = self.resolve(distro, &target.logical)?;
            if fresh.backend != target.backend || fresh.physical != target.physical {
                return Err(conflict(
                    "The WSL path now resolves somewhere else; nothing was changed.",
                )
                .at_path(target.logical.clone()));
            }
        }
        match target.backend {
            WslBackendKind::WindowsDrive => drive_create_stage(target, name),
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &target.physical)?;
                share_create_stage(distro, &target.physical, name)
            }
        }
    }

    pub(super) fn fill_stage(
        &self,
        distro: &WslDistro,
        stage: &WslObjectRef,
        bytes: &[u8],
    ) -> Result<WslStat, Issue> {
        self.verify_identity(distro)?;
        if !valid_host_path(&stage.path) {
            return Err(unsafe_path("The WSL stage path is not a valid host path."));
        }
        if !stage.stat.valid() {
            return Err(recovery("The WSL stage metadata is not valid."));
        }
        if is_windows_drive_path(&stage.path) {
            let expected = parse_stat(&stage.stat)?;
            drive_fill_stage(&stage.path, expected, stage.stat.mode, bytes)
        } else {
            ensure_share_distro(distro, &stage.path)?;
            share_fill_stage(distro, &stage.path, &stage.stat.id, stage.stat.mode, bytes)
        }
    }

    pub(super) fn read(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<Vec<u8>, Issue> {
        self.verify_identity(distro)?;
        if !expected.valid() {
            return Err(recovery("The WSL object metadata is not valid."));
        }
        let mode = expected.mode;
        match location.backend {
            WslBackendKind::WindowsDrive => {
                let identity = parse_stat(expected)?;
                drive_read(&location.physical, identity, mode)
            }
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &location.physical)?;
                share_read_bounded(distro, &location.physical, &expected.id, mode, usize::MAX)
            }
        }
    }

    pub(super) fn rename_no_replace(
        &self,
        distro: &WslDistro,
        from: &WslLocation,
        to: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        self.verify_identity(distro)?;
        if !expected.valid() {
            return Err(recovery("The WSL object metadata is not valid."));
        }
        let mode = expected.mode;
        if from.backend != to.backend {
            return Err(unsafe_path(
                "A WSL rename cannot cross between backend kinds; nothing was moved.",
            ));
        }
        match from.backend {
            WslBackendKind::WindowsDrive => {
                let identity = parse_stat(expected)?;
                drive_rename(&from.physical, &to.physical, identity)
            }
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &from.physical)?;
                ensure_share_distro(distro, &to.physical)?;
                share_rename(distro, &from.physical, &to.physical, &expected.id, mode)
            }
        }
    }

    pub(super) fn remove_if_match(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<(), Issue> {
        self.verify_identity(distro)?;
        if !expected.valid() {
            return Err(recovery("The WSL object metadata is not valid."));
        }
        match location.backend {
            WslBackendKind::WindowsDrive => {
                let expected = parse_stat(expected)?;
                drive_remove(&location.physical, expected)
            }
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &location.physical)?;
                share_remove(distro, &location.physical, &expected.id)
            }
        }
    }

    pub(super) fn remove_retained(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        hash: super::super::ContentHash,
    ) -> Result<(), Issue> {
        // A share mode is not a Linux write lock, so the share path checks the
        // bytes and then removes the exact object. A Windows drive file can be
        // held against writers for both steps.
        if location.backend == WslBackendKind::WslShare {
            if super::super::hash_bytes(&self.read(distro, location, expected)?) != hash {
                return Err(super::super::super::wsl::retained_changed(location));
            }
            return self.remove_if_match(distro, location, expected);
        }
        self.verify_identity(distro)?;
        if !expected.valid() || expected.mode != 0o600 {
            return Err(recovery("The retained WSL original metadata is not valid."));
        }
        let parts = parse_drive_host(&location.physical)?;
        let parent = PinnedParent::open(&parts.parent_path)?;
        parent.verify_owned_config()?;
        parent.unlink_wsl_retained(&OsString::from(&parts.leaf), parse_stat(expected)?, hash)
    }

    pub(super) fn chmod_owner_only(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
    ) -> Result<WslStat, Issue> {
        self.verify_identity(distro)?;
        if !expected.valid() {
            return Err(recovery("The WSL object metadata is not valid."));
        }
        match location.backend {
            WslBackendKind::WindowsDrive => {
                let identity = parse_stat(expected)?;
                drive_chmod_proof(&location.physical, identity)
            }
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &location.physical)?;
                share_chmod_owner_only(distro, &location.physical, &expected.id)
            }
        }
    }

    pub(super) fn chmod_mode(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
        expected: &WslStat,
        mode: u32,
    ) -> Result<WslStat, Issue> {
        self.verify_identity(distro)?;
        if !crate::setup::wsl::safe_mode(mode) {
            return Err(Issue::code(ErrorCode::RecoveryRequired));
        }
        if !expected.valid() {
            return Err(recovery("The WSL object metadata is not valid."));
        }
        match location.backend {
            WslBackendKind::WindowsDrive => {
                let identity = parse_stat(expected)?;
                if mode != 0o600 {
                    return Err(Issue::new(
                        ErrorCode::UnsupportedReplace,
                        "A Windows-drive WSL target uses only the native owner-only DACL proof; no Unix mode was changed.",
                    ));
                }
                // Always re-prove the native owner-only DACL on the published
                // object, even when the virtual private marker already matches.
                drive_chmod_proof(&location.physical, identity)
            }
            WslBackendKind::WslShare => {
                if expected.mode == mode {
                    return Ok(expected.clone());
                }
                ensure_share_distro(distro, &location.physical)?;
                share_chmod_mode(distro, &location.physical, &expected.id, mode)
            }
        }
    }

    pub(super) fn sync_parent(
        &self,
        distro: &WslDistro,
        location: &WslLocation,
    ) -> Result<(), Issue> {
        self.verify_identity(distro)?;
        match location.backend {
            WslBackendKind::WindowsDrive => drive_sync_parent(&location.physical),
            WslBackendKind::WslShare => {
                ensure_share_distro(distro, &location.physical)?;
                share_sync_parent(&location.physical)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

fn valid_generated_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && name.encode_utf16().count() <= 255
        && !name.contains('/')
        && !name.contains('\\')
        && crate::setup::paths::wsl_paths::is_windows_safe_name(name)
}

fn parse_stat(stat: &WslStat) -> Result<ObjectIdentity, Issue> {
    if !stat.valid() {
        return Err(recovery("The WSL object metadata is not valid."));
    }
    let (device, inode) = stat
        .id
        .split_once(':')
        .ok_or_else(|| recovery("The WSL object identity is not valid."))?;
    let device: u64 = device
        .parse()
        .map_err(|_| recovery("The WSL object identity is not valid."))?;
    let inode: u64 = inode
        .parse()
        .map_err(|_| recovery("The WSL object identity is not valid."))?;
    if device == 0 || inode == 0 {
        return Err(recovery("The WSL object identity is not valid."));
    }
    Ok(ObjectIdentity { device, inode })
}

fn identity_string(identity: ObjectIdentity) -> String {
    format!("{}:{}", identity.device, identity.inode)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_with(host: &str, access: u32, share: u32, flags: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access)
        .share_mode(share)
        .custom_flags(flags)
        .open(host)
}

fn is_missing(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(raw)
            if raw as u32 == ERROR_FILE_NOT_FOUND
                || raw as u32 == ERROR_PATH_NOT_FOUND
                || raw as u32 == ERROR_INVALID_NAME
                || raw as u32 == ERROR_BAD_NETPATH
                || raw as u32 == ERROR_BAD_NET_NAME
    )
}

fn is_already_exists(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AlreadyExists
        || matches!(
            error.raw_os_error(),
            Some(raw) if raw as u32 == ERROR_FILE_EXISTS || raw as u32 == ERROR_ALREADY_EXISTS
        )
}

fn io_issue(error: &io::Error, label: &str, message: &str) -> Issue {
    let code = match error.raw_os_error() {
        Some(raw) if raw as u32 == ERROR_SHARING_VIOLATION => ErrorCode::FileBusy,
        Some(raw) if raw as u32 == ERROR_ACCESS_DENIED => ErrorCode::PermissionDenied,
        _ => ErrorCode::PermissionDenied,
    };
    issue_at(message, label, code)
}

struct HandleInfo {
    attributes: u32,
}

fn handle_info(file: &File, label: &str) -> Result<HandleInfo, Issue> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io_issue(
            &io::Error::last_os_error(),
            label,
            "The WSL file metadata could not be read; nothing was changed.",
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(issue_at(
            "A link is not allowed in a WSL target path; nothing was changed.",
            label,
            ErrorCode::UnsafePath,
        ));
    }
    Ok(HandleInfo {
        attributes: info.dwFileAttributes,
    })
}

/// Structural check of an open share handle: the object must be a regular
/// non-reparse file. Its identity and owner proof comes from the Linux stat
/// metadata taken in the same distribution snapshot, not from the share's
/// synthesized file index.
fn check_regular_handle(file: &File, label: &str) -> Result<(), Issue> {
    let info = handle_info(file, label)?;
    if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(issue_at(
            "The WSL path is not a regular file; nothing was changed.",
            label,
            ErrorCode::UnsafePath,
        ));
    }
    Ok(())
}

fn read_handle_bytes(file: &File, label: &str) -> Result<Vec<u8>, Issue> {
    let mut bytes = Vec::new();
    let mut offset = 0u64;
    let mut chunk = [0u8; 8192];
    loop {
        let read = file.seek_read(&mut chunk, offset).map_err(|error| {
            io_issue(
                &error,
                label,
                "The WSL file could not be read; nothing was changed.",
            )
        })?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
        offset = offset.saturating_add(read as u64);
    }
    Ok(bytes)
}

/// Bounded read of an open share handle. More than `max` bytes is refused
/// rather than truncated, so a policy file is never silently cut short.
fn read_handle_bytes_bounded(file: &File, label: &str, max: usize) -> Result<Vec<u8>, Issue> {
    let mut bytes = Vec::new();
    let mut offset = 0u64;
    let mut chunk = [0u8; 8192];
    loop {
        let read = file.seek_read(&mut chunk, offset).map_err(|error| {
            io_issue(
                &error,
                label,
                "The WSL file could not be read; nothing was changed.",
            )
        })?;
        if read == 0 {
            break;
        }
        if bytes.len().saturating_add(read) > max {
            return Err(issue_at(
                "The WSL file is larger than the bounded read allows; nothing was changed.",
                label,
                ErrorCode::UnsupportedReplace,
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
        offset = offset.saturating_add(read as u64);
    }
    Ok(bytes)
}

fn write_handle_bytes(file: &File, bytes: &[u8], label: &str) -> Result<(), Issue> {
    file.set_len(0).map_err(|error| {
        io_issue(
            &error,
            label,
            "The WSL stage could not be written; nothing was published.",
        )
    })?;
    let mut offset = 0usize;
    while offset < bytes.len() {
        let written = file
            .seek_write(&bytes[offset..], offset as u64)
            .map_err(|error| {
                io_issue(
                    &error,
                    label,
                    "The WSL stage could not be written; nothing was published.",
                )
            })?;
        if written == 0 {
            return Err(permission(
                "The WSL stage could not be written completely; nothing was published.",
            ));
        }
        offset += written;
    }
    file.sync_all().map_err(|error| {
        io_issue(
            &error,
            label,
            "The WSL stage could not be flushed; nothing was published.",
        )
    })
}

/// Remove one opened exact path object without following a final link or
/// deleting a directory. The handle is opened first, then `verify` proves the
/// Linux identity/parent immediately before the delete disposition is applied,
/// so a path swapped to another object is refused without deleting it.
fn delete_object_handle<F>(host: &str, label: &str, verify: F) -> Result<bool, Issue>
where
    F: FnOnce() -> Result<(), Issue>,
{
    let file = match open_with(
        host,
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        SHARE_ALL,
        OPEN_RP,
    ) {
        Ok(file) => file,
        Err(error) if is_missing(&error) => return Ok(false),
        Err(error) => {
            return Err(io_issue(
                &error,
                label,
                "The WSL object could not be opened for removal; nothing was changed.",
            ));
        }
    };
    let info = handle_info(&file, label)?;
    if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(issue_at(
            "A directory is never removed by the WSL file transport; nothing was changed.",
            label,
            ErrorCode::UnsafePath,
        ));
    }
    verify()?;
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const disposition).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } != 0
    {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    let retry = matches!(
        error.raw_os_error(),
        Some(raw)
            if raw as u32 == ERROR_INVALID_PARAMETER
                || raw as u32 == ERROR_NOT_SUPPORTED
                || raw as u32 == ERROR_INVALID_FUNCTION
    );
    if retry {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const disposition).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } != 0
        {
            return Ok(true);
        }
    }
    Err(io_issue(
        &io::Error::last_os_error(),
        label,
        "The exact WSL object could not be removed; it was left in place.",
    ))
}

// ---------------------------------------------------------------------------
// Share root probe: primary with an independent bounded fallback
// ---------------------------------------------------------------------------

/// Probe one UNC root exactly as spelled. A reachable root must be a directory
/// that is not a reparse point; this never substitutes a different spelling.
fn probe_unc_raw(root: &str) -> bool {
    let wide_root = wide(root);
    let attributes = unsafe { GetFileAttributesW(wide_root.as_ptr()) };
    attributes != u32::MAX
        && attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

/// Probe one share root with the five second bound. A timeout returns
/// `FileBusy` after accounting for the still-blocked worker in the bounded
/// pool; the caller's fallback spelling then runs in its own independent
/// worker while a slot remains, instead of being blocked behind the hung
/// primary probe.
fn probe_unc_with_timeout(root: &str) -> Result<bool, Issue> {
    let root = root.to_owned();
    SHARE_PROBE_POOL.probe(WSL_SHARE_PROBE_TIMEOUT, move || probe_unc_raw(&root))
}

// ---------------------------------------------------------------------------
// Host path parts
// ---------------------------------------------------------------------------

struct ShareParts {
    relative: String,
    linux: LinuxPath,
    linux_parent: LinuxPath,
    /// Host path of the immediate parent, keeping the share spelling.
    parent_host: String,
}

fn parse_share_host(distro: &WslDistro, physical: &str) -> Result<ShareParts, Issue> {
    let (name, tail) = split_share_host(physical)?;
    if !name.eq_ignore_ascii_case(&distro.name) {
        return Err(recovery(
            "The WSL share path belongs to a different distribution.",
        ));
    }
    let components: Vec<&str> = tail.split('\\').collect();
    if components.is_empty()
        || components.iter().any(|component| {
            component.is_empty()
                || *component == "."
                || *component == ".."
                || !crate::setup::paths::wsl_paths::is_windows_safe_name(component)
        })
    {
        return Err(unsafe_path(
            "The WSL share path contains an unsafe component.",
        ));
    }
    let linux = LinuxPath::parse(&format!("/{}", components.join("/")))?;
    let linux_parent = linux
        .parent()
        .ok_or_else(|| unsafe_path("The WSL share file has no parent directory."))?;
    if linux_parent.is_root() {
        return Err(unsafe_path(
            "A WSL file cannot sit at the distribution root.",
        ));
    }
    let relative = components.join("\\");
    let parent_host = match physical.rfind('\\') {
        Some(index) if index > 0 => physical[..index].to_owned(),
        _ => return Err(unsafe_path("The WSL share path has no parent.")),
    };
    Ok(ShareParts {
        relative,
        linux,
        linux_parent,
        parent_host,
    })
}

struct DriveParts {
    parent_path: PathBuf,
    leaf: String,
    full_path: PathBuf,
}

fn parse_drive_host(physical: &str) -> Result<DriveParts, Issue> {
    if !is_windows_drive_path(physical) {
        return Err(unsafe_path(
            "The WSL Windows-drive path is not a canonical drive path.",
        ));
    }
    let bytes = physical.as_bytes();
    let drive = (bytes[0] as char).to_ascii_uppercase();
    let rest = &physical[3..];
    let components: Vec<&str> = rest.split('\\').collect();
    if components.len() < 2
        || components.iter().any(|component| {
            component.is_empty()
                || *component == "."
                || *component == ".."
                || !crate::setup::paths::wsl_paths::is_windows_safe_name(component)
        })
    {
        return Err(unsafe_path(
            "The WSL Windows-drive path contains an unsafe component.",
        ));
    }
    let leaf = components.last().unwrap().to_string();
    let parent_label = format!(
        "{drive}:\\{}",
        components[..components.len() - 1].join("\\")
    );
    Ok(DriveParts {
        parent_path: PathBuf::from(&parent_label),
        leaf,
        full_path: PathBuf::from(physical),
    })
}

// ---------------------------------------------------------------------------
// Linux metadata helper through wsl.exe (paths and static options only)
// ---------------------------------------------------------------------------

enum ExecError {
    Timeout,
    Failed,
    Unavailable,
}

fn run_wsl(distro: &str, program: &str, args: &[String]) -> Result<Vec<u8>, ExecError> {
    let mut command = std::process::Command::new("wsl.exe");
    command.arg("-d").arg(distro).arg("-e").arg(program);
    for argument in args {
        command.arg(argument);
    }
    command
        .env("WSL_UTF8", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    command.creation_flags(CREATE_NO_WINDOW);
    let deadline = Instant::now() + WSL_HELPER_TIMEOUT;
    let mut child = command.spawn().map_err(|_| ExecError::Unavailable)?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut output = Vec::new();
                if let Some(stdout) = child.stdout.take() {
                    stdout
                        .take((MAX_HELPER_OUTPUT + 1) as u64)
                        .read_to_end(&mut output)
                        .map_err(|_| ExecError::Failed)?;
                }
                if output.len() > MAX_HELPER_OUTPUT {
                    return Err(ExecError::Failed);
                }
                if status.success() {
                    return Ok(output);
                }
                return Err(ExecError::Failed);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ExecError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ExecError::Failed);
            }
        }
    }
}

fn run_sh(distro: &str, script: &str, paths: &[String]) -> Result<Vec<u8>, ExecError> {
    let mut args = Vec::with_capacity(paths.len() + 3);
    args.push("-c".to_owned());
    args.push(script.to_owned());
    args.push("alloto-wsl".to_owned());
    args.extend(paths.iter().cloned());
    run_wsl(distro, "sh", &args)
}

fn exec_issue(error: ExecError, label: &str, failed_message: &str) -> Issue {
    match error {
        ExecError::Timeout => issue_at(
            "The WSL helper timed out; nothing was changed.",
            label,
            ErrorCode::FileBusy,
        ),
        ExecError::Unavailable => issue_at(
            "The WSL helper could not start; nothing was changed.",
            label,
            ErrorCode::UnsupportedReplace,
        ),
        ExecError::Failed => issue_at(failed_message, label, ErrorCode::PermissionDenied),
    }
}

/// The gateway environment scan has no logical path label: the only fixed
/// names involved are the two constant overrides, so the failure carries the
/// same run/timeout categories without pretending an environment answer.
fn gateway_env_issue(error: ExecError) -> Issue {
    match error {
        ExecError::Timeout => Issue::new(
            ErrorCode::FileBusy,
            "The WSL helper timed out; nothing was changed.",
        ),
        ExecError::Unavailable => Issue::new(
            ErrorCode::UnsupportedReplace,
            "The WSL helper could not start; nothing was changed.",
        ),
        ExecError::Failed => Issue::new(
            ErrorCode::PermissionDenied,
            "The WSL Antigravity gateway environment could not be checked; nothing was changed.",
        ),
    }
}

fn inspect_linux(distro: &str, paths: &[String]) -> Result<LinuxInspect, Issue> {
    let output = run_sh(distro, SH_INSPECT, paths).map_err(|error| {
        exec_issue(
            error,
            paths.first().map(String::as_str).unwrap_or("/"),
            "The WSL file metadata could not be read; nothing was changed.",
        )
    })?;
    parse_inspect(&output)
}

fn check_owner(inspect: &LinuxInspect, stat: &LinuxStat, label: &str) -> Result<(), Issue> {
    if stat.owner != inspect.uid {
        return Err(issue_at(
            "A WSL object is owned by another user; nothing was changed.",
            label,
            ErrorCode::PermissionDenied,
        ));
    }
    Ok(())
}

fn check_parent_dir(inspect: &LinuxInspect, parent: &str, label: &str) -> Result<(), Issue> {
    let stat = inspect.entries.get(parent).ok_or_else(|| {
        issue_at(
            "The WSL parent directory is missing; nothing was changed.",
            label,
            ErrorCode::PermissionDenied,
        )
    })?;
    if stat.kind != 'd' {
        return Err(issue_at(
            "The WSL parent is not a real directory; nothing was changed.",
            label,
            ErrorCode::UnsafePath,
        ));
    }
    check_owner(inspect, stat, label)?;
    if stat.mode & 0o022 != 0 {
        return Err(issue_at(
            "The WSL parent directory allows group or other writes; nothing was changed.",
            label,
            ErrorCode::UnsafePath,
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared share-path operations
// ---------------------------------------------------------------------------

fn join_host(parent: &str, name: &str) -> String {
    format!("{parent}\\{name}")
}

fn share_open_file_read(host: &str) -> io::Result<File> {
    open_with(host, GENERIC_READ, SHARE_ALL, OPEN_RP)
}

fn share_open_regular_read(host: &str, label: &str) -> Result<Option<File>, Issue> {
    let file = match share_open_file_read(host) {
        Ok(file) => file,
        Err(error) if is_missing(&error) => return Ok(None),
        Err(error) => {
            return Err(io_issue(
                &error,
                label,
                "The WSL file could not be opened; nothing was changed.",
            ));
        }
    };
    check_regular_handle(&file, label)?;
    Ok(Some(file))
}

fn share_parents(distro: &WslDistro, physical: &str) -> Result<Vec<WslDirId>, Issue> {
    let parts = parse_share_host(distro, physical)?;
    let (name, _) = split_share_host(physical)?;
    let components: Vec<&str> = parts.relative.split('\\').collect();
    if components.len() < 2 {
        return Err(unsafe_path(
            "The WSL share file has no parent directory chain.",
        ));
    }
    let prefix = if physical.starts_with(r"\\wsl.localhost\") {
        r"\\wsl.localhost\"
    } else {
        r"\\wsl$\"
    };
    let mut linux_prefixes = Vec::new();
    let mut host_prefixes = Vec::new();
    let mut linux = String::new();
    let mut host = format!("{prefix}{name}");
    for component in &components[..components.len() - 1] {
        if !crate::setup::paths::wsl_paths::is_windows_safe_name(component) {
            return Err(unsafe_path(
                "The WSL share path contains an unsafe component.",
            ));
        }
        linux.push('/');
        linux.push_str(component);
        host = format!("{host}\\{component}");
        linux_prefixes.push(linux.clone());
        host_prefixes.push(host.clone());
    }
    let inspect = inspect_linux(&distro.name, &linux_prefixes)?;
    let last_index = linux_prefixes.len().saturating_sub(1);
    let mut chain = Vec::with_capacity(linux_prefixes.len());
    for (index, (linux, host)) in linux_prefixes.into_iter().zip(host_prefixes).enumerate() {
        let stat = inspect.entries.get(&linux).ok_or_else(|| {
            issue_at(
                "The WSL parent directory chain is incomplete; nothing was changed.",
                &linux,
                ErrorCode::PermissionDenied,
            )
        })?;
        if stat.kind != 'd' {
            return Err(issue_at(
                "A WSL parent path is not a real directory; nothing was changed.",
                &linux,
                ErrorCode::UnsafePath,
            ));
        }
        // Every ancestor in the recorded chain is a real directory that grants
        // no group/other write; the immediate parent must be owned by the
        // running user and non-final ancestors may be root-owned.
        if stat.mode & 0o022 != 0 || stat.mode & 0o7000 != 0 {
            return Err(issue_at(
                "A WSL parent directory allows group or other writes; nothing was changed.",
                &linux,
                ErrorCode::UnsafePath,
            ));
        }
        let owner_ok = stat.owner == inspect.uid || (index != last_index && stat.owner == 0);
        if !owner_ok {
            return Err(issue_at(
                "A WSL parent directory is owned by another user; nothing was changed.",
                &linux,
                ErrorCode::PermissionDenied,
            ));
        }
        chain.push(WslDirId {
            path: host,
            id: stat.id.clone(),
        });
    }
    Ok(chain)
}

fn share_stat(distro: &WslDistro, physical: &str) -> Result<Option<WslStat>, Issue> {
    let parts = parse_share_host(distro, physical)?;
    let label = parts.linux.to_string();
    let inspect = inspect_linux(
        &distro.name,
        &[parts.linux_parent.as_str().to_owned(), label.clone()],
    )?;
    let Some(stat) = inspect.entries.get(label.as_str()).cloned() else {
        // The Linux stat said absent. Confirm through the share spelling that
        // nothing is visible there either; a disagreement is a race.
        match share_open_regular_read(physical, &label)? {
            None => return Ok(None),
            Some(_) => {
                return Err(issue_at(
                    "The WSL path changed while it was inspected; nothing was changed.",
                    &label,
                    ErrorCode::Conflict,
                ));
            }
        }
    };
    check_parent_dir(&inspect, parts.linux_parent.as_str(), &label)?;
    if stat.kind != '-' {
        return Err(issue_at(
            "The WSL target is not a regular file; nothing was changed.",
            &label,
            ErrorCode::UnsafePath,
        ));
    }
    check_owner(&inspect, &stat, &label)?;
    if stat.links != 1 {
        return Err(issue_at(
            "A hard-linked WSL file is not accepted; nothing was changed.",
            &label,
            ErrorCode::UnsafePath,
        ));
    }
    if stat.mode & 0o022 != 0 {
        return Err(issue_at(
            "The WSL file allows group or other writes; nothing was changed.",
            &label,
            ErrorCode::UnsafePath,
        ));
    }
    // Structural open through the share spelling proves the host can reach
    // the exact non-reparse regular file; identity comes from the Linux inode.
    if share_open_regular_read(physical, &label)?.is_none() {
        return Err(issue_at(
            "The WSL file disappeared while it was inspected; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    Ok(Some(WslStat {
        id: stat.id,
        mode: stat.mode,
    }))
}

fn share_read_bounded(
    distro: &WslDistro,
    physical: &str,
    expected_id: &str,
    expected_mode: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, Issue> {
    let parts = parse_share_host(distro, physical)?;
    let label = parts.linux.to_string();
    let inspect = inspect_linux(
        &distro.name,
        &[parts.linux_parent.as_str().to_owned(), label.clone()],
    )?;
    check_parent_dir(&inspect, parts.linux_parent.as_str(), &label)?;
    let stat = inspect
        .entries
        .get(label.as_str())
        .cloned()
        .ok_or_else(|| {
            issue_at(
                "The WSL file disappeared before it could be read; nothing was changed.",
                &label,
                ErrorCode::Conflict,
            )
        })?;
    if stat.kind != '-' || stat.id != expected_id {
        return Err(issue_at(
            "The WSL file no longer names the verified object; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    check_owner(&inspect, &stat, &label)?;
    if stat.links != 1 || stat.mode != expected_mode {
        return Err(issue_at(
            "The WSL file changed before it could be read; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    let parent_before = inspect
        .entries
        .get(parts.linux_parent.as_str())
        .map(|parent| parent.id.clone());
    let file = share_open_file_read(physical).map_err(|error| {
        io_issue(
            &error,
            &label,
            "The WSL file could not be opened; nothing was changed.",
        )
    })?;
    check_regular_handle(&file, &label)?;
    let bytes = read_handle_bytes_bounded(&file, &label, max_bytes)?;
    let after = inspect_linux(
        &distro.name,
        &[parts.linux_parent.as_str().to_owned(), label.clone()],
    )?;
    check_parent_dir(&after, parts.linux_parent.as_str(), &label)?;
    if after
        .entries
        .get(parts.linux_parent.as_str())
        .map(|parent| Some(parent.id.clone()))
        != Some(parent_before)
    {
        return Err(issue_at(
            "The WSL parent directory changed while the file was read; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    let still = after.entries.get(label.as_str()).cloned().ok_or_else(|| {
        issue_at(
            "The WSL file changed while it was read; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        )
    })?;
    if still.kind != '-'
        || still.id != expected_id
        || still.mode != expected_mode
        || still.links != 1
        || still.owner != after.uid
    {
        return Err(issue_at(
            "The WSL file changed while it was read; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    Ok(bytes)
}

fn share_tighten_mode(distro: &WslDistro, label: &str, linux: &str) -> Result<(), Issue> {
    run_wsl(
        &distro.name,
        "chmod",
        &["go-rwx".to_owned(), linux.to_owned()],
    )
    .map_err(|error| {
        exec_issue(
            error,
            label,
            "The WSL permission command failed; nothing was changed.",
        )
    })?;
    Ok(())
}

fn share_fill_stage(
    distro: &WslDistro,
    physical: &str,
    expected_id: &str,
    expected_mode: u32,
    bytes: &[u8],
) -> Result<WslStat, Issue> {
    let parts = parse_share_host(distro, physical)?;
    let label = parts.linux.to_string();
    let parent = parts.linux_parent.to_string();
    let inspect = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&inspect, &parent, &label)?;
    let parent_before = inspect
        .entries
        .get(&parent)
        .map(|entry| entry.id.clone())
        .ok_or_else(|| recovery("The WSL stage parent disappeared; nothing was written."))?;
    let stat = inspect
        .entries
        .get(label.as_str())
        .cloned()
        .ok_or_else(|| {
            issue_at(
                "The WSL stage disappeared before it could be filled; nothing was changed.",
                &label,
                ErrorCode::Conflict,
            )
        })?;
    if stat.kind != '-' || stat.id != expected_id {
        return Err(issue_at(
            "The WSL stage path no longer names the recorded object; nothing was written.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    check_owner(&inspect, &stat, &label)?;
    if stat.links != 1
        || stat.mode != expected_mode
        || stat.mode & 0o077 != 0
        || stat.mode & 0o7000 != 0
    {
        return Err(issue_at(
            "The WSL stage is not owner-only; nothing was written.",
            &label,
            ErrorCode::PermissionDenied,
        ));
    }
    let file = open_with(
        physical,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        OPEN_RP,
    )
    .map_err(|error| {
        io_issue(
            &error,
            &label,
            "The WSL stage could not be opened for writing; nothing was written.",
        )
    })?;
    check_regular_handle(&file, &label)?;
    // The share has no descriptor-relative inode proof on Windows, so prove
    // the Linux parent and exact owner-only stage object again after the
    // handle is open and immediately before the first secret byte is written.
    let before_write = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&before_write, &parent, &label)?;
    let before_stat = before_write
        .entries
        .get(label.as_str())
        .cloned()
        .ok_or_else(|| {
            issue_at(
                "The WSL stage disappeared before it could be filled; nothing was written.",
                &label,
                ErrorCode::RecoveryRequired,
            )
        })?;
    let parent_same = before_write
        .entries
        .get(&parent)
        .map(|entry| entry.id.as_str())
        == Some(parent_before.as_str());
    if !parent_same
        || before_stat.kind != '-'
        || before_stat.id != expected_id
        || before_stat.links != 1
        || before_stat.owner != before_write.uid
        || before_stat.mode != expected_mode
        || before_stat.mode & 0o077 != 0
        || before_stat.mode & 0o7000 != 0
    {
        return Err(issue_at(
            "The WSL stage changed before writing; nothing was written.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    write_handle_bytes(&file, bytes, &label)?;
    let after_bytes = read_handle_bytes(&file, &label)?;
    if after_bytes != bytes || hash_bytes(&after_bytes) != hash_bytes(bytes) {
        return Err(issue_at(
            "The WSL stage bytes did not match after writing; nothing was published.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    let recheck = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&recheck, &parent, &label)?;
    let parent_after = recheck.entries.get(&parent).map(|entry| entry.id.as_str());
    let after_stat = recheck
        .entries
        .get(label.as_str())
        .cloned()
        .ok_or_else(|| {
            recovery("The WSL stage disappeared after writing; nothing was published.")
        })?;
    if parent_after != Some(parent_before.as_str())
        || after_stat.kind != '-'
        || after_stat.id != expected_id
        || after_stat.links != 1
        || after_stat.owner != recheck.uid
        || after_stat.mode != expected_mode
        || after_stat.mode & 0o077 != 0
        || after_stat.mode & 0o7000 != 0
    {
        return Err(issue_at(
            "The WSL stage is no longer the owner-only recorded object after writing; nothing was published.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    Ok(WslStat {
        id: expected_id.to_owned(),
        mode: after_stat.mode,
    })
}

fn share_create_stage(
    distro: &WslDistro,
    target_physical: &str,
    name: &str,
) -> Result<WslStat, Issue> {
    let parts = parse_share_host(distro, target_physical)?;
    let parent = parts.linux_parent.to_string();
    ensure_share_parent_dirs(distro, &parts.linux_parent)?;
    let before = inspect_linux(&distro.name, std::slice::from_ref(&parent))?;
    check_parent_dir(&before, &parent, name)?;
    let parent_before = before
        .entries
        .get(&parent)
        .map(|entry| entry.id.clone())
        .ok_or_else(|| recovery("The WSL stage parent disappeared; nothing was changed."))?;
    let stage_linux = parts.linux_parent.join_relative(name)?;
    let stage_host = join_host(&parts.parent_host, name);
    let stage_label = stage_linux.to_string();
    if run_sh(
        &distro.name,
        SH_CREATE_OWNER_ONLY,
        std::slice::from_ref(&stage_label),
    )
    .is_err()
    {
        let inspect = inspect_linux(&distro.name, std::slice::from_ref(&stage_label))?;
        if inspect.entries.contains_key(stage_label.as_str())
            || share_open_regular_read(&stage_host, &stage_label)?.is_some()
        {
            return Err(conflict(
                "The WSL stage name already exists; nothing was changed.",
            ));
        }
        return Err(issue_at(
            "The WSL stage file could not be created; nothing was changed.",
            &stage_label,
            ErrorCode::PermissionDenied,
        ));
    }
    let inspect = inspect_linux(&distro.name, &[parent.clone(), stage_label.clone()])?;
    check_parent_dir(&inspect, &parent, &stage_label)?;
    let created = inspect.entries.get(stage_label.as_str()).cloned();
    if inspect.entries.get(&parent).map(|entry| entry.id.as_str()) != Some(parent_before.as_str()) {
        let cleanup = delete_object_handle(&stage_host, &stage_label, || {
            let current = inspect_linux(&distro.name, std::slice::from_ref(&stage_label))?;
            match (&created, current.entries.get(stage_label.as_str())) {
                (Some(expected), Some(stat)) if stat.kind == '-' && stat.id == expected.id => {
                    Ok(())
                }
                _ => Err(issue_at(
                    "The WSL stage path no longer names the object Alloto created; it was left in place.",
                    &stage_label,
                    ErrorCode::RecoveryRequired,
                )),
            }
        });
        if cleanup.is_err() {
            return Err(issue_at(
                "The WSL parent directory changed while the stage was created and the empty stage could not be cleaned up; recovery is required.",
                &stage_label,
                ErrorCode::RecoveryRequired,
            ));
        }
        return Err(issue_at(
            "The WSL parent directory changed while the stage was created; the empty stage was removed.",
            &stage_label,
            ErrorCode::RecoveryRequired,
        ));
    }
    let valid = created.as_ref().is_some_and(|stat| {
        stat.kind == '-' && stat.owner == inspect.uid && stat.links == 1 && stat.mode == 0o600
    });
    if !valid {
        // The stage is empty at this point and never contained secret bytes.
        // Remove only the exact object addressed by its path, if it can be
        // opened; otherwise leave the empty object for review.
        let cleanup = delete_object_handle(&stage_host, &stage_label, || {
            let current = inspect_linux(&distro.name, std::slice::from_ref(&stage_label))?;
            match (&created, current.entries.get(stage_label.as_str())) {
                (Some(expected), Some(stat)) if stat.kind == '-' && stat.id == expected.id => {
                    Ok(())
                }
                _ => Err(issue_at(
                    "The WSL stage path no longer names the object Alloto created; it was left in place.",
                    &stage_label,
                    ErrorCode::RecoveryRequired,
                )),
            }
        });
        if cleanup.is_err() {
            return Err(issue_at(
                "The new WSL stage file is not an owner-only regular file and could not be cleaned up safely; recovery is required.",
                &stage_label,
                ErrorCode::RecoveryRequired,
            ));
        }
        return Err(issue_at(
            "The new WSL stage file is not an owner-only regular file; nothing was changed.",
            &stage_label,
            ErrorCode::UnsafePath,
        ));
    }
    let created = created.unwrap();
    if share_open_regular_read(&stage_host, &stage_label)?.is_none() {
        // Clean up the exact empty object we just proved and created; it never
        // held secret bytes. A failure here is reported rather than hidden.
        let cleanup = delete_object_handle(&stage_host, &stage_label, || {
            let current = inspect_linux(&distro.name, std::slice::from_ref(&stage_label))?;
            match current.entries.get(stage_label.as_str()) {
                None => Ok(()),
                Some(stat) if stat.kind == '-' && stat.id == created.id => Ok(()),
                _ => Err(issue_at(
                    "The WSL stage path no longer names the object Alloto created; it was left in place.",
                    &stage_label,
                    ErrorCode::RecoveryRequired,
                )),
            }
        });
        if cleanup.is_err() {
            return Err(issue_at(
                "The new WSL stage path is not reachable through the share and could not be cleaned up; recovery is required.",
                &stage_label,
                ErrorCode::RecoveryRequired,
            ));
        }
        return Err(issue_at(
            "The new WSL stage path is not reachable through the share; the empty stage was removed.",
            &stage_label,
            ErrorCode::RecoveryRequired,
        ));
    }
    Ok(WslStat {
        id: created.id,
        mode: 0o600,
    })
}

fn ensure_share_parent_dirs(distro: &WslDistro, parent: &LinuxPath) -> Result<(), Issue> {
    let mut prefixes = Vec::new();
    let mut cursor = String::new();
    for component in parent.components() {
        cursor.push('/');
        cursor.push_str(component);
        prefixes.push(cursor.clone());
    }
    let inspect = inspect_linux(&distro.name, &prefixes)?;
    let mut missing = Vec::new();
    for (index, prefix) in prefixes.iter().enumerate() {
        match inspect.entries.get(prefix) {
            Some(stat) => {
                if stat.kind != 'd' {
                    return Err(issue_at(
                        "A WSL parent path is not a real directory; nothing was changed.",
                        prefix,
                        ErrorCode::UnsafePath,
                    ));
                }
                if stat.mode & 0o022 != 0 {
                    return Err(issue_at(
                        "A WSL parent directory allows group or other writes; nothing was changed.",
                        prefix,
                        ErrorCode::UnsafePath,
                    ));
                }
                let is_final = index + 1 == prefixes.len();
                let owner_ok = stat.owner == inspect.uid || (!is_final && stat.owner == 0);
                if !owner_ok {
                    return Err(issue_at(
                        "A WSL parent directory is owned by another user; nothing was changed.",
                        prefix,
                        ErrorCode::PermissionDenied,
                    ));
                }
            }
            None => missing.push(prefix.clone()),
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let parent_text = parent.to_string();
    run_sh(
        &distro.name,
        SH_MKDIR_PRIVATE,
        std::slice::from_ref(&parent_text),
    )
    .map_err(|error| {
        exec_issue(
            error,
            &parent_text,
            "The WSL configuration directory could not be created; nothing was changed.",
        )
    })?;
    let recheck = inspect_linux(&distro.name, &missing)?;
    for prefix in &missing {
        let stat = recheck.entries.get(prefix).ok_or_else(|| {
            issue_at(
                "A new WSL directory is missing after creation; nothing was changed.",
                prefix,
                ErrorCode::PermissionDenied,
            )
        })?;
        if stat.kind != 'd' || stat.owner != recheck.uid || stat.mode != 0o700 {
            return Err(issue_at(
                "A new WSL directory is not owner-only; nothing was changed.",
                prefix,
                ErrorCode::UnsafePath,
            ));
        }
    }
    Ok(())
}

fn move_no_replace(from: &str, to: &str, label: &str) -> Result<(), Issue> {
    let from_wide = wide(from);
    let to_wide = wide(to);
    let result = unsafe { MoveFileExW(from_wide.as_ptr(), to_wide.as_ptr(), 0) };
    if result != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if is_already_exists(&error) {
        return Err(issue_at(
            "The WSL destination already exists; nothing was moved.",
            label,
            ErrorCode::Conflict,
        ));
    }
    if error.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE as i32) {
        return Err(issue_at(
            "The WSL rename would cross filesystems; nothing was moved.",
            label,
            ErrorCode::UnsupportedReplace,
        ));
    }
    Err(io_issue(
        &error,
        label,
        "The WSL rename did not complete; nothing was moved.",
    ))
}

fn share_rename(
    distro: &WslDistro,
    from: &str,
    to: &str,
    expected_id: &str,
    expected_mode: u32,
) -> Result<(), Issue> {
    let from_parts = parse_share_host(distro, from)?;
    let to_parts = parse_share_host(distro, to)?;
    if from_parts.parent_host != to_parts.parent_host
        || from_parts.linux_parent != to_parts.linux_parent
    {
        return Err(unsafe_path(
            "A WSL rename must stay in the same physical directory; nothing was moved.",
        ));
    }
    if from_parts.linux == to_parts.linux {
        return Err(unsafe_path(
            "The WSL rename source and destination are equal.",
        ));
    }
    let parent = from_parts.linux_parent.as_str().to_owned();
    let label = from_parts.linux.to_string();
    let destination_label = to_parts.linux.to_string();
    let inspect = inspect_linux(
        &distro.name,
        &[parent.clone(), label.clone(), destination_label.clone()],
    )?;
    check_parent_dir(&inspect, &parent, &label)?;
    let parent_before = inspect
        .entries
        .get(&parent)
        .map(|entry| entry.id.clone())
        .ok_or_else(|| recovery("The WSL rename parent disappeared; nothing was moved."))?;
    let stat = inspect
        .entries
        .get(label.as_str())
        .cloned()
        .ok_or_else(|| {
            issue_at(
                "The WSL rename source disappeared; nothing was moved.",
                &label,
                ErrorCode::Conflict,
            )
        })?;
    if stat.kind != '-'
        || stat.id != expected_id
        || stat.links != 1
        || stat.owner != inspect.uid
        || stat.mode != expected_mode
    {
        return Err(issue_at(
            "The WSL rename source no longer names the recorded object; nothing was moved.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    check_owner(&inspect, &stat, &label)?;
    if inspect.entries.contains_key(destination_label.as_str()) {
        return Err(issue_at(
            "The WSL rename destination already exists; nothing was moved.",
            &destination_label,
            ErrorCode::Conflict,
        ));
    }
    // Structural open proves the source is a regular non-reparse file at the
    // moment of the move. It is dropped before MoveFileExW so the share is
    // not asked to rename an object through our read handle. Linux identity,
    // destination absence and parent identity are verified immediately before
    // and after the move.
    if share_open_regular_read(from, &label)?.is_none() {
        return Err(issue_at(
            "The WSL rename source disappeared; nothing was moved.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    // Final compare immediately before the path-based move: the parent is
    // still the same verified directory, the source is still the exact
    // recorded object and the destination is still absent.
    let recheck = inspect_linux(
        &distro.name,
        &[parent.clone(), label.clone(), destination_label.clone()],
    )?;
    check_parent_dir(&recheck, &parent, &label)?;
    let still_source = recheck.entries.get(label.as_str());
    if recheck.entries.get(&parent).map(|entry| entry.id.as_str()) != Some(parent_before.as_str())
        || recheck.entries.contains_key(destination_label.as_str())
        || !still_source.is_some_and(|stat| {
            stat.kind == '-'
                && stat.id == expected_id
                && stat.links == 1
                && stat.owner == recheck.uid
                && stat.mode == expected_mode
        })
    {
        return Err(issue_at(
            "The WSL rename source or destination changed before the move; nothing was moved.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    if let Err(issue) = move_no_replace(from, to, &label) {
        // Some share providers report access denied instead of already-exists
        // when the no-replace destination appeared after the stat check.
        let destination_exists =
            inspect_linux(&distro.name, std::slice::from_ref(&destination_label))
                .ok()
                .is_some_and(|check| check.entries.contains_key(destination_label.as_str()));
        if destination_exists {
            return Err(issue_at(
                "The WSL rename destination already exists; nothing was moved.",
                &destination_label,
                ErrorCode::Conflict,
            ));
        }
        return Err(issue);
    }
    let verified = match inspect_linux(
        &distro.name,
        &[parent.clone(), label.clone(), destination_label.clone()],
    ) {
        Ok(after) => {
            check_parent_dir(&after, &parent, &destination_label).is_ok()
                && after.entries.get(&parent).map(|entry| entry.id.as_str())
                    == Some(parent_before.as_str())
                && !after.entries.contains_key(label.as_str())
                && after
                    .entries
                    .get(destination_label.as_str())
                    .is_some_and(|stat| {
                        stat.kind == '-'
                            && stat.id == expected_id
                            && stat.links == 1
                            && stat.owner == after.uid
                            && stat.mode == expected_mode
                    })
        }
        Err(_) => false,
    };
    if !verified {
        // Put the object back at its original name only while that name is
        // still free and the moved object still has the expected identity;
        // otherwise leave both names untouched for the transaction recovery
        // observer and return RecoveryRequired.
        let moved_back = move_no_replace(to, from, &label).is_ok();
        let restored = moved_back
            && inspect_linux(
                &distro.name,
                &[parent, label.clone(), destination_label.clone()],
            )
            .ok()
            .is_some_and(|check| {
                !check.entries.contains_key(destination_label.as_str())
                    && check.entries.get(label.as_str()).is_some_and(|stat| {
                        stat.kind == '-' && stat.id == expected_id && stat.links == 1
                    })
            });
        let _ = share_sync_parent_best_effort(to);
        return Err(issue_at(
            if restored {
                "The WSL renamed object could not be verified; the move was reversed."
            } else {
                "The WSL renamed object could not be verified or reversed; recovery is required."
            },
            &destination_label,
            ErrorCode::RecoveryRequired,
        ));
    }
    let _ = share_sync_parent_best_effort(to);
    Ok(())
}

fn share_remove(distro: &WslDistro, physical: &str, expected_id: &str) -> Result<(), Issue> {
    let parts = parse_share_host(distro, physical)?;
    let label = parts.linux.to_string();
    let parent = parts.linux_parent.to_string();
    let inspect = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&inspect, &parent, &label)?;
    let Some(stat) = inspect.entries.get(label.as_str()).cloned() else {
        return Ok(());
    };
    if stat.kind != '-' {
        return Err(issue_at(
            "Only a regular WSL file can be removed; nothing was changed.",
            &label,
            ErrorCode::UnsafePath,
        ));
    }
    if stat.id != expected_id || stat.links != 1 || stat.owner != inspect.uid {
        return Err(issue_at(
            "The WSL path no longer names the exact recorded object; it was left in place.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    check_owner(&inspect, &stat, &label)?;
    let parent_before = inspect
        .entries
        .get(&parent)
        .map(|entry| entry.id.clone())
        .ok_or_else(|| recovery("The WSL removal parent disappeared; nothing was changed."))?;
    let deleted = delete_object_handle(physical, &label, || {
        // Re-prove the Linux parent and exact object after the delete handle
        // is open and before the disposition is applied.
        let current = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
        check_parent_dir(&current, &parent, &label)?;
        if current.entries.get(&parent).map(|entry| entry.id.as_str())
            != Some(parent_before.as_str())
        {
            return Err(issue_at(
                "The WSL parent directory changed before removal; nothing was changed.",
                &label,
                ErrorCode::RecoveryRequired,
            ));
        }
        match current.entries.get(label.as_str()) {
            Some(entry)
                if entry.kind == '-'
                    && entry.id == expected_id
                    && entry.links == 1
                    && entry.owner == current.uid =>
            {
                Ok(())
            }
            Some(_) => Err(issue_at(
                "The WSL path no longer names the exact recorded object; it was left in place.",
                &label,
                ErrorCode::RecoveryRequired,
            )),
            None => Err(issue_at(
                "The WSL object disappeared before removal; nothing was changed.",
                &label,
                ErrorCode::Conflict,
            )),
        }
    })?;
    if !deleted {
        return Ok(());
    }
    let after = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&after, &parent, &label)?;
    if after.entries.get(&parent).map(|entry| entry.id.as_str()) != Some(parent_before.as_str()) {
        return Err(issue_at(
            "The WSL parent directory changed during removal; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    if after.entries.contains_key(label.as_str()) {
        return Err(issue_at(
            "The WSL object is still present after removal; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    let _ = share_sync_parent_best_effort(physical);
    Ok(())
}

fn share_chmod_mode(
    distro: &WslDistro,
    physical: &str,
    expected_id: &str,
    mode: u32,
) -> Result<WslStat, Issue> {
    if !crate::setup::wsl::safe_mode(mode) {
        return Err(Issue::code(ErrorCode::RecoveryRequired));
    }
    let parts = parse_share_host(distro, physical)?;
    let label = parts.linux.to_string();
    let parent = parts.linux_parent.to_string();
    let inspect = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&inspect, &parent, &label)?;
    let parent_before = inspect
        .entries
        .get(&parent)
        .map(|entry| entry.id.clone())
        .ok_or_else(|| recovery("The published WSL parent disappeared; nothing was changed."))?;
    let before = inspect.entries.get(label.as_str()).cloned().ok_or_else(|| {
        issue_at(
            "The published WSL file disappeared before its mode could be restored; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        )
    })?;
    if before.kind != '-'
        || before.id != expected_id
        || before.owner != inspect.uid
        || before.links != 1
    {
        return Err(issue_at(
            "The WSL path no longer names the published object; nothing was changed.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    check_owner(&inspect, &before, &label)?;
    // The octal mode is a static argument derived from a safe mode; no
    // configuration bytes or key material ever appear on any command line.
    let mode_argument = format!("{mode:04o}");
    run_wsl(&distro.name, "chmod", &[mode_argument, label.clone()]).map_err(|error| {
        exec_issue(
            error,
            &label,
            "The WSL permission command failed; nothing was changed.",
        )
    })?;
    let after = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&after, &parent, &label)?;
    if after.entries.get(&parent).map(|entry| entry.id.as_str()) != Some(parent_before.as_str()) {
        return Err(issue_at(
            "The WSL parent directory changed during chmod; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    let stat = after.entries.get(label.as_str()).cloned().ok_or_else(|| {
        issue_at(
            "The published WSL file disappeared after its mode changed; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        )
    })?;
    if stat.kind != '-' || stat.id != expected_id || stat.owner != after.uid || stat.links != 1 {
        return Err(issue_at(
            "The published WSL file is no longer owned safely; nothing was changed.",
            &label,
            ErrorCode::PermissionDenied,
        ));
    }
    if stat.mode != mode {
        return Err(issue_at(
            "The WSL file mode does not match the recorded mode; nothing was changed.",
            &label,
            ErrorCode::PermissionDenied,
        ));
    }
    Ok(WslStat {
        id: expected_id.to_owned(),
        mode: stat.mode,
    })
}

fn share_chmod_owner_only(
    distro: &WslDistro,
    physical: &str,
    expected_id: &str,
) -> Result<WslStat, Issue> {
    let parts = parse_share_host(distro, physical)?;
    let label = parts.linux.to_string();
    let parent = parts.linux_parent.to_string();
    let inspect = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&inspect, &parent, &label)?;
    let parent_before = inspect
        .entries
        .get(&parent)
        .map(|entry| entry.id.clone())
        .ok_or_else(|| recovery("The published WSL parent disappeared; nothing was changed."))?;
    let before = inspect.entries.get(label.as_str()).cloned().ok_or_else(|| {
        issue_at(
            "The published WSL file disappeared before permission tightening; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        )
    })?;
    if before.kind != '-'
        || before.id != expected_id
        || before.owner != inspect.uid
        || before.links != 1
    {
        return Err(issue_at(
            "The WSL path no longer names the published object; nothing was changed.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    check_owner(&inspect, &before, &label)?;
    share_tighten_mode(distro, &label, &label)?;
    let after = inspect_linux(&distro.name, &[parent.clone(), label.clone()])?;
    check_parent_dir(&after, &parent, &label)?;
    if after.entries.get(&parent).map(|entry| entry.id.as_str()) != Some(parent_before.as_str()) {
        return Err(issue_at(
            "The WSL parent directory changed during chmod; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        ));
    }
    let stat = after.entries.get(label.as_str()).cloned().ok_or_else(|| {
        issue_at(
            "The published WSL file disappeared after permission tightening; recovery is required.",
            &label,
            ErrorCode::RecoveryRequired,
        )
    })?;
    if stat.kind != '-' || stat.id != expected_id || stat.owner != after.uid || stat.links != 1 {
        return Err(issue_at(
            "The published WSL file is no longer owned safely; nothing was changed.",
            &label,
            ErrorCode::PermissionDenied,
        ));
    }
    if stat.mode & 0o077 != 0 || stat.mode & 0o7000 != 0 {
        return Err(issue_at(
            "The WSL file is still readable by group or others after chmod; nothing was changed.",
            &label,
            ErrorCode::PermissionDenied,
        ));
    }
    Ok(WslStat {
        id: expected_id.to_owned(),
        mode: stat.mode,
    })
}

fn share_sync_parent(physical: &str) -> Result<(), Issue> {
    let parent = match physical.rfind('\\') {
        Some(index) if index > 0 => &physical[..index],
        _ => return Err(unsafe_path("The WSL share path has no parent.")),
    };
    let file = match open_with(
        parent,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        SHARE_ALL,
        OPEN_DIR,
    ) {
        Ok(file) => file,
        Err(error) => {
            // Some share providers refuse opening a directory handle for
            // flushing. The file bytes were already flushed before rename and
            // the renamed object identity and hash are verified afterwards.
            if matches!(
                error.raw_os_error(),
                Some(raw) if raw == 6
                    || raw as u32 == ERROR_ACCESS_DENIED
                    || raw as u32 == ERROR_INVALID_FUNCTION
                    || raw as u32 == ERROR_NOT_SUPPORTED
            ) {
                return Ok(());
            }
            return Err(io_issue(
                &error,
                parent,
                "The WSL parent directory could not be opened for syncing.",
            ));
        }
    };
    if unsafe { FlushFileBuffers(file.as_raw_handle() as HANDLE) } == 0 {
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(raw) if raw == 6
                || raw as u32 == ERROR_ACCESS_DENIED
                || raw as u32 == ERROR_INVALID_FUNCTION
                || raw as u32 == ERROR_NOT_SUPPORTED
                || raw as u32 == ERROR_INVALID_PARAMETER
        ) {
            return Err(io_issue(
                &error,
                parent,
                "The WSL parent directory could not be synced.",
            ));
        }
    }
    Ok(())
}

fn share_sync_parent_best_effort(physical: &str) -> Result<(), Issue> {
    share_sync_parent(physical)
}

// ---------------------------------------------------------------------------
// Windows-drive operations: the existing native Windows owner-only DACL and
// atomic target protection. No Unix mode is fabricated; mode 0o600 is the
// same virtual private marker the native Windows backend records.
// ---------------------------------------------------------------------------

fn drive_parent_chain(chain: &[super::super::DirectoryIdentity]) -> Vec<WslDirId> {
    chain
        .iter()
        .filter(|entry| entry.path.len() > 3)
        .map(|entry| WslDirId {
            path: entry.path.clone(),
            id: format!("{}:{}", entry.device, entry.inode),
        })
        .collect()
}

fn drive_parents(location: &WslLocation) -> Result<Vec<WslDirId>, Issue> {
    let parts = parse_drive_host(&location.physical)?;
    // Use the same pinned directory handle and native owner-controlled proof
    // as every Windows-drive operation; reparse points are refused while the
    // chain is opened, and the recorded identities come from that handle.
    let parent = PinnedParent::open(&parts.parent_path)?;
    parent.verify_owned_config()?;
    let chain = drive_parent_chain(parent.chain());
    if chain.is_empty() {
        return Err(unsafe_path(
            "The WSL Windows-drive parent chain could not be verified; nothing was changed.",
        ));
    }
    Ok(chain)
}

fn drive_stat(location: &WslLocation) -> Result<Option<WslStat>, Issue> {
    let parts = parse_drive_host(&location.physical)?;
    let Some(parent) = PinnedParent::open_optional(&parts.parent_path)? else {
        return Ok(None);
    };
    parent.verify_owned_config()?;
    if parent
        .object_identity(&OsString::from(&parts.leaf))?
        .is_none()
    {
        return Ok(None);
    }
    let file = parent.open_metadata(&OsString::from(&parts.leaf))?;
    super::super::private_win32::retention_eligible(&file, &parts.full_path, false)?;
    let metadata = file
        .metadata()
        .map_err(|error| Issue::io(&parts.full_path, &error))?;
    if !metadata.is_file() {
        return Err(unsafe_path(
            "The WSL Windows-drive target is not a regular file; nothing was changed.",
        ));
    }
    let identity =
        super::super::private_win32::object_identity_from_handle(&file, &parts.full_path)?;
    let _ = metadata.file_attributes();
    Ok(Some(WslStat {
        id: identity_string(identity),
        mode: super::super::mode_from_metadata(&metadata),
    }))
}

fn drive_create_stage(target: &WslLocation, name: &str) -> Result<WslStat, Issue> {
    let parts = parse_drive_host(&target.physical)?;
    super::super::ensure_private_dirs(&parts.parent_path)?;
    let parent = PinnedParent::open(&parts.parent_path)?;
    parent.verify_owned_config()?;
    let name_os = OsString::from(name);
    let (file, object) = parent.create(&name_os, 0o600)?;
    drop(file);
    parent.sync()?;
    Ok(WslStat {
        id: identity_string(object),
        mode: 0o600,
    })
}

fn drive_fill_stage(
    stage_path: &str,
    expected: ObjectIdentity,
    expected_mode: u32,
    bytes: &[u8],
) -> Result<WslStat, Issue> {
    if expected_mode != 0o600 {
        return Err(unsafe_path(
            "The Windows-drive WSL stage must use the native owner-only proof.",
        ));
    }
    let parts = parse_drive_host(stage_path)?;
    let parent = PinnedParent::open(&parts.parent_path)?;
    parent.verify_owned_config()?;
    let mut file = parent.open_existing_rdwr(&OsString::from(&parts.leaf))?;
    super::super::private_win32::verify_private_file(&file, &parts.full_path)?;
    let identity =
        super::super::private_win32::object_identity_from_handle(&file, &parts.full_path)?;
    if identity != expected {
        return Err(issue_at(
            "The WSL stage handle does not name the recorded object; nothing was written.",
            &parts.full_path.display().to_string(),
            ErrorCode::RecoveryRequired,
        ));
    }
    file.set_len(0)
        .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all())
        .map_err(|error| Issue::io(&parts.full_path, &error))?;
    let after = read_handle_bytes(&file, &parts.full_path.display().to_string())?;
    if after != bytes || hash_bytes(&after) != hash_bytes(bytes) {
        return Err(issue_at(
            "The WSL stage bytes did not match after writing; nothing was published.",
            &parts.full_path.display().to_string(),
            ErrorCode::RecoveryRequired,
        ));
    }
    let after_identity =
        super::super::private_win32::object_identity_from_handle(&file, &parts.full_path)?;
    if after_identity != expected {
        return Err(issue_at(
            "The WSL stage identity changed after writing; nothing was published.",
            &parts.full_path.display().to_string(),
            ErrorCode::RecoveryRequired,
        ));
    }
    super::super::private_win32::verify_private_file(&file, &parts.full_path)?;
    parent.sync()?;
    Ok(WslStat {
        id: identity_string(expected),
        mode: 0o600,
    })
}

fn drive_read(
    physical: &str,
    expected: ObjectIdentity,
    expected_mode: u32,
) -> Result<Vec<u8>, Issue> {
    let parts = parse_drive_host(physical)?;
    let label = parts.full_path.display().to_string();
    if expected_mode != 0o600 {
        return Err(issue_at(
            "The WSL Windows-drive metadata mode is not the native private marker.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    let parent = PinnedParent::open(&parts.parent_path)?;
    parent.verify_owned_config()?;
    let captured = parent
        .read_captured(&OsString::from(&parts.leaf))?
        .ok_or_else(|| {
            issue_at(
                "The WSL file disappeared before it could be read; nothing was changed.",
                &label,
                ErrorCode::Conflict,
            )
        })?;
    super::super::private_win32::retention_eligible(
        captured.file.as_ref(),
        &parts.full_path,
        false,
    )?;
    if captured.identity != expected {
        return Err(issue_at(
            "The WSL file no longer names the verified object; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    if captured.mode != expected_mode {
        return Err(issue_at(
            "The WSL file mode does not match its recorded metadata; nothing was changed.",
            &label,
            ErrorCode::Conflict,
        ));
    }
    Ok(captured.bytes)
}

fn drive_rename(from: &str, to: &str, expected: ObjectIdentity) -> Result<(), Issue> {
    let from_parts = parse_drive_host(from)?;
    let to_parts = parse_drive_host(to)?;
    if !super::super::same_path(&from_parts.parent_path, &to_parts.parent_path) {
        return Err(unsafe_path(
            "A WSL rename must stay in the same physical directory; nothing was moved.",
        ));
    }
    if from_parts.leaf.eq_ignore_ascii_case(&to_parts.leaf) && from_parts.leaf != to_parts.leaf {
        return Err(unsafe_path(
            "The WSL rename destination differs only by case; nothing was moved.",
        ));
    }
    let parent = PinnedParent::open(&from_parts.parent_path)?;
    parent.verify_owned_config()?;
    parent.rename_noclobber_to(
        &OsString::from(&from_parts.leaf),
        &parent,
        &OsString::from(&to_parts.leaf),
        Some((expected, SecurityProof::ExistingConfig)),
    )?;
    parent.sync()?;
    Ok(())
}

fn drive_remove(physical: &str, expected: ObjectIdentity) -> Result<(), Issue> {
    let parts = parse_drive_host(physical)?;
    let parent = PinnedParent::open(&parts.parent_path)?;
    parent.verify_owned_config()?;
    let removed = parent.unlink_if_object(&OsString::from(&parts.leaf), expected)?;
    if removed {
        parent.sync()?;
    }
    Ok(())
}

fn drive_chmod_proof(physical: &str, expected: ObjectIdentity) -> Result<WslStat, Issue> {
    let parts = parse_drive_host(physical)?;
    let parent = PinnedParent::open(&parts.parent_path)?;
    parent.verify_owned_config()?;
    let file = parent.open_metadata(&OsString::from(&parts.leaf))?;
    super::super::private_win32::verify_private_file(&file, &parts.full_path)?;
    let identity =
        super::super::private_win32::object_identity_from_handle(&file, &parts.full_path)?;
    if identity != expected {
        return Err(issue_at(
            "The Windows-drive WSL file changed before its owner-only proof was checked; nothing was changed.",
            &parts.full_path.display().to_string(),
            ErrorCode::RecoveryRequired,
        ));
    }
    // The approved native DACL is the protection; the recorded 0o600 is the
    // native Windows virtual private marker, not a fabricated Unix chmod.
    let metadata = file
        .metadata()
        .map_err(|error| Issue::io(&parts.full_path, &error))?;
    Ok(WslStat {
        id: identity_string(identity),
        mode: super::super::mode_from_metadata(&metadata),
    })
}

fn drive_sync_parent(physical: &str) -> Result<(), Issue> {
    let parts = parse_drive_host(physical)?;
    let parent = PinnedParent::open(&parts.parent_path)?;
    parent.verify_owned_config()?;
    parent.sync()
}

// ---------------------------------------------------------------------------
// Fixed, read-only protective probes (no caller-supplied path API)
// ---------------------------------------------------------------------------

/// Build a share host spelling for one fixed, constant Linux path (or, for
/// Goose, a fixed home-relative folder plus a validated leaf name) from the
/// currently chosen share root. Every component is revalidated; no
/// caller-supplied arbitrary path ever reaches this helper.
fn fixed_share_host(root: &WslShareRoot, components: &[&str]) -> Result<String, Issue> {
    if components.len() < 2 {
        return Err(unsafe_path(
            "A fixed WSL path cannot sit at the distribution root.",
        ));
    }
    for component in components {
        if component.is_empty()
            || *component == "."
            || *component == ".."
            || component.len() > 255
            || component.chars().any(char::is_control)
            || !crate::setup::paths::wsl_paths::is_windows_safe_name(component)
        {
            return Err(unsafe_path(
                "A fixed WSL path contains an unsafe component.",
            ));
        }
    }
    let host = format!(r"{}\{}", root.root_unc(), components.join("\\"));
    if !valid_host_path(&host) {
        return Err(unsafe_path(
            "A fixed WSL path did not produce a valid host spelling.",
        ));
    }
    Ok(host)
}

fn fixed_system_share_host(root: &WslShareRoot, logical: &str) -> Result<String, Issue> {
    let rest = logical
        .strip_prefix('/')
        .ok_or_else(|| unsafe_path("A fixed WSL system path must be absolute."))?;
    let components: Vec<&str> = rest.split('/').collect();
    fixed_share_host(root, &components)
}

/// Share spelling of one validated Goose provider leaf directly under the
/// fixed provider folder. The leaf name came from the validated listing.
fn goose_provider_share_host(
    root: &WslShareRoot,
    logical_dir: &str,
    leaf_name: &str,
) -> Result<String, Issue> {
    let rest = logical_dir
        .strip_prefix('/')
        .ok_or_else(|| unsafe_path("The fixed WSL Goose provider folder must be absolute."))?;
    let mut components: Vec<&str> = rest.split('/').collect();
    components.push(leaf_name);
    fixed_share_host(root, &components)
}

/// Run the fixed metadata helper for system paths. Its arguments are the
/// compile-time constant `/etc`, `/etc/grok` and Grok policy paths; no
/// caller-supplied path or file contents cross argv.
fn inspect_system_linux(distro: &str, paths: &[String]) -> Result<LinuxInspect, Issue> {
    let label = paths
        .last()
        .map(String::as_str)
        .unwrap_or(GROK_SYSTEM_REQUIREMENTS_PATH);
    let output = run_sh(distro, SH_SYSTEM_INSPECT, paths).map_err(|error| {
        exec_issue(
            error,
            label,
            "The WSL system file metadata could not be read; nothing was changed.",
        )
    })?;
    parse_inspect(&output)
}

/// Strict absence of one exact entry through the share handle. A bad network
/// path, access denial or other error is unknown, not absent.
fn is_entry_missing(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(raw)
            if raw as u32 == ERROR_FILE_NOT_FOUND || raw as u32 == ERROR_PATH_NOT_FOUND
    )
}

impl WorldState {
    /// Enumerate Goose's fixed default provider folder. There is no path
    /// argument: the folder is always `$HOME/.config/goose/custom_providers`
    /// below the freshly verified Linux home. The fresh probe proves the
    /// folder is a real, unaliased directory; the fixed helper snapshots its
    /// identity and `.json` leaves around the listing. Each regular `.json`
    /// leaf's bounded bytes are captured through a no-reparse share handle (the
    /// only place sensitive content crosses, never argv or a diagnostic) so the
    /// caller can drive the existing sibling content hash verification; skipped
    /// link/directory/other leaves are never read. A final metadata snapshot
    /// must still match before the listing is returned.
    pub(super) fn goose_custom_providers(
        &self,
        distro: &WslDistro,
    ) -> Result<Option<GooseProvidersListing>, Issue> {
        self.verify_identity(distro)?;
        let probe = self.cached_probe(distro)?;
        let proof = runtime_proof_for(distro, &probe)?;
        let Some(logical) = prove_goose_providers_logical_dir(distro, &probe)? else {
            return Ok(None);
        };
        let output = run_sh(&distro.name, SH_GOOSE_LIST, std::slice::from_ref(&logical)).map_err(
            |error| {
                exec_issue(
                    error,
                    &logical,
                    "The WSL Goose provider folder could not be inspected; nothing was changed.",
                )
            },
        )?;
        let Some(mut listing) = parse_goose_providers_output(&logical, &output)? else {
            // The fresh probe said the directory exists; the helper answering
            // `absent` is a race and must not become a false absence.
            return Err(issue_at(
                "The WSL Goose provider folder changed while it was inspected; nothing was changed.",
                &logical,
                ErrorCode::Conflict,
            ));
        };
        if listing
            .entries
            .iter()
            .any(|leaf| leaf.kind == GooseProviderKind::File)
        {
            let root = self.share_root_for(distro, &proof)?;
            let mut total = 0usize;
            for leaf in &mut listing.entries {
                if leaf.kind != GooseProviderKind::File {
                    continue;
                }
                let host = goose_provider_share_host(&root, &logical, &leaf.name)?;
                let bytes = share_read_bounded(
                    distro,
                    &host,
                    &leaf.id,
                    leaf.mode,
                    MAX_GOOSE_PROVIDER_FILE_BYTES,
                )?;
                total = total.saturating_add(bytes.len());
                if total > MAX_GOOSE_PROVIDER_TOTAL_BYTES {
                    return Err(issue_at(
                        "The WSL Goose provider folder contents are larger than the bounded read allows; nothing was changed.",
                        &logical,
                        ErrorCode::UnsupportedReplace,
                    ));
                }
                leaf.content = Some(bytes);
            }
            // The content reads take time; prove the directory identity, leaf
            // identities and modes did not change before returning the snapshot.
            let after_output =
                run_sh(&distro.name, SH_GOOSE_LIST, std::slice::from_ref(&logical)).map_err(
                    |error| {
                        exec_issue(
                            error,
                            &logical,
                            "The WSL Goose provider folder could not be rechecked; nothing was changed.",
                        )
                    },
                )?;
            let Some(after) = parse_goose_providers_output(&logical, &after_output)? else {
                return Err(issue_at(
                    "The WSL Goose provider folder changed while it was read; nothing was changed.",
                    &logical,
                    ErrorCode::Conflict,
                ));
            };
            if !listing.same_snapshot(&after) {
                return Err(issue_at(
                    "The WSL Goose provider folder changed while it was read; nothing was changed.",
                    &logical,
                    ErrorCode::Conflict,
                ));
            }
        }
        Ok(Some(listing))
    }

    /// Existence only for the fixed Antigravity administrator file. The file
    /// is never opened or read; `Ok(false)` is returned only for a proven
    /// absence in a readable, traversable parent directory.
    pub(super) fn antigravity_admin_settings_present(
        &self,
        distro: &WslDistro,
    ) -> Result<bool, Issue> {
        self.verify_identity(distro)?;
        self.cached_probe(distro)?;
        let path = ANTIGRAVITY_ADMIN_SETTINGS_PATH.to_owned();
        let output = run_sh(&distro.name, SH_EXISTS, std::slice::from_ref(&path)).map_err(
            |error| {
                exec_issue(
                    error,
                    &path,
                    "The WSL administrator settings path could not be checked; nothing was changed.",
                )
            },
        )?;
        parse_existence_marker(&output)
    }

    /// Nonsecret presence of the two fixed `AGY_LLM_GATEWAY_*` overrides in
    /// the environment a direct, non-login `sh` started through
    /// `wsl.exe -d <distro> -e` inherits as the verified default user — the
    /// same direct scoped execution every other fixed helper here uses. A
    /// defined-but-empty variable counts as present; both proven absent is the
    /// only absence. No value is read on the host or in the distribution,
    /// nothing is passed on a command line, and the one-line flag marker is
    /// never logged.
    ///
    /// This is not a launcher-equivalent shell view: assignments in
    /// `~/.bashrc`, `~/.profile`, `/etc/profile`, PAM environment files or
    /// dotenv files are not sourced and are not visible, and an assignment made
    /// after this scan (or in a separately launched shell) is not seen. A probe
    /// that fails or answers anything unexpected is an error, never absence.
    pub(super) fn antigravity_gateway_env_presence(
        &self,
        distro: &WslDistro,
    ) -> Result<AntigravityGatewayEnvPresence, Issue> {
        self.verify_identity(distro)?;
        self.cached_probe(distro)?;
        let output =
            run_sh(&distro.name, SH_GATEWAY_ENV_PRESENCE, &[]).map_err(gateway_env_issue)?;
        parse_gateway_env_marker(&output)
    }

    /// Read the fixed, bounded Grok enterprise policy
    /// `/etc/grok/requirements.toml`. The Linux metadata helper proves the
    /// real system directories and a regular non-symlink leaf (or a proven
    /// absence, confirmed through the share spelling too); the share handle is
    /// opened without following a reparse point and read with a byte bound.
    /// The contents are returned only to the caller's parser and are never
    /// logged or copied into an issue message.
    pub(super) fn grok_system_requirements(
        &self,
        distro: &WslDistro,
    ) -> Result<Option<Vec<u8>>, Issue> {
        self.verify_identity(distro)?;
        let probe = self.cached_probe(distro)?;
        let proof = runtime_proof_for(distro, &probe)?;
        let system_paths = [
            SYSTEM_ETC_DIR.to_owned(),
            GROK_SYSTEM_STATE_DIR.to_owned(),
            GROK_SYSTEM_REQUIREMENTS_PATH.to_owned(),
        ];
        let before = prove_grok_requirements(&inspect_system_linux(&distro.name, &system_paths)?)?;
        let root = self.share_root_for(distro, &proof)?;
        let host = fixed_system_share_host(&root, GROK_SYSTEM_REQUIREMENTS_PATH)?;
        if !before.leaf_present() {
            // Confirm the Linux-proven absence through the share spelling; a
            // disagreement or unreachable share is an error, never a silent
            // absence.
            return match share_open_file_read(&host) {
                Ok(_) => Err(issue_at(
                    "The WSL Grok policy changed while it was inspected; nothing was changed.",
                    GROK_SYSTEM_REQUIREMENTS_PATH,
                    ErrorCode::Conflict,
                )),
                Err(error) if is_entry_missing(&error) => Ok(None),
                Err(error) => Err(io_issue(
                    &error,
                    GROK_SYSTEM_REQUIREMENTS_PATH,
                    "The WSL Grok policy could not be checked; nothing was changed.",
                )),
            };
        }
        let file = match share_open_file_read(&host) {
            Ok(file) => file,
            Err(error) if is_entry_missing(&error) => {
                return Err(issue_at(
                    "The WSL Grok policy disappeared while it was inspected; nothing was changed.",
                    GROK_SYSTEM_REQUIREMENTS_PATH,
                    ErrorCode::Conflict,
                ));
            }
            Err(error) => {
                return Err(io_issue(
                    &error,
                    GROK_SYSTEM_REQUIREMENTS_PATH,
                    "The WSL Grok policy could not be opened; nothing was changed.",
                ));
            }
        };
        check_regular_handle(&file, GROK_SYSTEM_REQUIREMENTS_PATH)?;
        let bytes = read_handle_bytes_bounded(
            &file,
            GROK_SYSTEM_REQUIREMENTS_PATH,
            MAX_GROK_REQUIREMENTS_BYTES,
        )?;
        let after = prove_grok_requirements(&inspect_system_linux(&distro.name, &system_paths)?)?;
        if after != before {
            return Err(issue_at(
                "The WSL Grok policy changed while it was read; nothing was changed.",
                GROK_SYSTEM_REQUIREMENTS_PATH,
                ErrorCode::Conflict,
            ));
        }
        Ok(Some(bytes))
    }
}
