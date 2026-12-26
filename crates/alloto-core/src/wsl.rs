//! WSL2 detection, passive discovery and probe evidence for Alloto Desktop.
//!
//! WSL2 has two very different kinds of facts:
//!
//! * Runtime facts: which registered distributions are listed as running
//!   right now. This is a single non-starting `wsl.exe -l --running -q` read
//!   with a 10 second bound. WSL does not expose an atomic no-start runtime
//!   API, so the list is only a snapshot: a distribution can stop between the
//!   list and any later command (or be restarted by `-d` after that race).
//!   That rare accepted race does not hide the rule below: a distribution is
//!   never knowingly woken while stopped.
//! * Last-known client ids: a minimal cross-launch cache keyed by the registry
//!   registration GUID. It is written by every successful probe (passive
//!   discovery while running, or an explicit [`action::probe`]), contains only
//!   client ids, never paths, mounts or home directories, and is never used
//!   for a write.
//!
//! A running confirmation is fresh for at most [`RUNNING_MAX_AGE`] (3
//! seconds, the same window used by the reference implementation). Passive
//! discovery, [`WslMonitor::refresh`] and [`status_blocking`] run one bounded
//! cycle: with at least one usable WSL2 registration, run
//! `wsl.exe -l --running -q`; only a fresh successful list that names a
//! distribution authorizes probing it, and each live distribution is probed
//! at most once per cycle with `wsl.exe -d <id> -e sh -lc <fixed script>`.
//! Immediately before every probe, the list is checked again on the
//! monitor's monotonic clock when it has gone stale (for example after a slow
//! earlier probe); a stale list is never reused, and a failed recheck stops
//! probing. List failure or a stopped distribution runs no shell, opens no
//! share and keeps the last-known client ids accurate. With no registered
//! distributions, no `wsl.exe` process runs at all.
//!
//! [`RunningObservation`] and [`check_running`]/[`recheck_running`] expose the
//! exact same three-second confirmation to backend code that is about to do a
//! passive share or configuration read; it runs only the non-starting list
//! and never probes. The cached [`WslMonitor::snapshot`]/[`status`] path stays
//! nonblocking and single-flight for the window, while [`status_blocking`]
//! completes one bounded cycle synchronously for a cold CLI `status`.
//!
//! Write authorization stays separate: path/transaction code uses only a
//! fresh explicit [`action::probe`] result. A passive snapshot's `live` probe
//! is discovery evidence, never a stale proof for a write.
//!
//! The probe script is a fixed trusted program: no distribution name, client
//! id, environment token or configuration path is interpolated into it. It
//! prints only path metadata (`stat`/`readlink`), executable locations and the
//! distribution's own mount layout from `/proc/self/mountinfo`; it never opens
//! a client configuration or credential file. Output is bounded and every line
//! is validated, so unexpected stdout never reaches an issue message or report.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Bound for `wsl.exe -l --running -q`.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound for one distribution's fixed probe.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum bytes accepted from the running list.
pub const MAX_LIST_OUTPUT: usize = 64 * 1024;

/// Maximum bytes accepted from one probe.
pub const MAX_PROBE_OUTPUT: usize = 128 * 1024;

/// How long a successful running list (or a [`RunningObservation`]) stays
/// fresh. Mirrors the reference client's 3 second running window.
pub const RUNNING_MAX_AGE: Duration = Duration::from_secs(3);

/// How long a successful running list is treated as fresh. Same value as
/// [`RUNNING_MAX_AGE`]; kept under its existing public name.
pub const LIST_MAX_AGE: Duration = RUNNING_MAX_AGE;

/// How long a failed/timed-out running list waits before another attempt.
pub const LIST_RETRY_AFTER_FAIL: Duration = Duration::from_secs(30);

/// How long a distribution whose probe failed or timed out waits before a
/// later discovery cycle asks it again. A fresh list that shows it stopped
/// clears this backoff, so a restarted distribution is probed again at once.
pub const PROBE_RETRY: Duration = Duration::from_secs(10 * 60);

/// The user-visible explanation for a distribution that has no live probe.
pub const STOPPED_MESSAGE: &str = "The distribution is not running; showing its last known result.";

/// One CLI client Alloto may detect in a WSL2 distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslCliClient {
    /// Registered client id.
    pub client_id: &'static str,
    /// Fixed command names that prove the CLI is installed.
    pub commands: &'static [&'static str],
    /// Default configuration directories relative to the Linux home.
    pub config_dirs: &'static [&'static str],
    /// Default configuration target files relative to the Linux home.
    pub target_paths: &'static [&'static str],
    /// True for the CLI clients Alloto can configure; false for a
    /// detect-only command such as the desktop-bound harness.
    pub writable: bool,
}

/// The fixed CLI clients in WSL2 scope. Desktop apps, VS Code extensions and
/// manual-guide clients are deliberately absent.
pub const CLIENTS: &[WslCliClient] = &[
    WslCliClient {
        client_id: "claude-code",
        commands: &["claude"],
        config_dirs: &[".claude"],
        target_paths: &[".claude/settings.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "codex",
        commands: &["codex"],
        config_dirs: &[".codex"],
        target_paths: &[
            ".codex/config.toml",
            ".codex/auth.json",
            ".codex/alloto-models.json",
        ],
        writable: true,
    },
    WslCliClient {
        client_id: "opencode",
        commands: &["opencode"],
        config_dirs: &[".config/opencode"],
        target_paths: &[
            ".config/opencode/opencode.jsonc",
            ".config/opencode/opencode.json",
        ],
        writable: true,
    },
    WslCliClient {
        client_id: "kilo-code",
        commands: &["kilo"],
        config_dirs: &[".config/kilo"],
        target_paths: &[".config/kilo/kilo.jsonc", ".config/kilo/kilo.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "openclaw",
        commands: &["openclaw"],
        config_dirs: &[".openclaw"],
        target_paths: &[".openclaw/openclaw.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "codebuddy",
        commands: &["codebuddy"],
        config_dirs: &[".codebuddy"],
        target_paths: &[".codebuddy/models.json", ".codebuddy/settings.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "pi",
        commands: &["pi"],
        config_dirs: &[".pi/agent"],
        target_paths: &[".pi/agent/models.json", ".pi/agent/settings.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "antigravity",
        commands: &["agy"],
        config_dirs: &[".gemini/config"],
        target_paths: &[".gemini/config/config.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "qwen-code",
        commands: &["qwen"],
        config_dirs: &[".qwen"],
        target_paths: &[".qwen/settings.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "copilot-cli",
        commands: &["copilot"],
        config_dirs: &[".copilot"],
        target_paths: &[".copilot/providers.json", ".copilot/settings.json"],
        writable: true,
    },
    WslCliClient {
        client_id: "hermes-agent",
        commands: &["hermes"],
        config_dirs: &[".hermes"],
        target_paths: &[".hermes/config.yaml", ".hermes/.env"],
        writable: true,
    },
    WslCliClient {
        client_id: "grok-build",
        commands: &["grok"],
        config_dirs: &[".grok"],
        target_paths: &[".grok/config.toml"],
        writable: true,
    },
    WslCliClient {
        client_id: "kimi-code",
        commands: &["kimi"],
        config_dirs: &[".kimi-code"],
        target_paths: &[".kimi-code/config.toml"],
        writable: true,
    },
    WslCliClient {
        client_id: "omp",
        commands: &["omp"],
        config_dirs: &[".omp", ".omp/agent"],
        target_paths: &[
            ".omp/agent/models.yml",
            ".omp/agent/models.yaml",
            ".omp/agent/config.yml",
            ".omp/agent/config.yaml",
        ],
        writable: true,
    },
    WslCliClient {
        client_id: "goose",
        commands: &["goose"],
        config_dirs: &[".config/goose"],
        target_paths: &[
            ".config/goose/config.yaml",
            ".config/goose/custom_providers/alloto.json",
        ],
        writable: true,
    },
    // Detect-only: the harness is bound to the desktop profile invariant and is
    // not a WSL write scope in this batch.
    WslCliClient {
        client_id: "deepseek-harness",
        commands: &["dsh", "DeepSeek Harness"],
        config_dirs: &[],
        target_paths: &[],
        writable: false,
    },
];

/// Every relative path the fixed probe reports metadata for.
pub const PROBE_PATHS: &[&str] = &[
    ".claude",
    ".claude/settings.json",
    ".codex",
    ".codex/config.toml",
    ".codex/auth.json",
    ".codex/alloto-models.json",
    ".config/opencode",
    ".config/opencode/opencode.jsonc",
    ".config/opencode/opencode.json",
    ".config/kilo",
    ".config/kilo/kilo.jsonc",
    ".config/kilo/kilo.json",
    ".kilo/kilo.jsonc",
    ".kilo/kilo.json",
    ".kilo/opencode.jsonc",
    ".kilo/opencode.json",
    ".kilo/config.json",
    ".kilocode/kilo.jsonc",
    ".kilocode/kilo.json",
    ".kilocode/opencode.jsonc",
    ".kilocode/opencode.json",
    ".kilocode/config.json",
    ".openclaw",
    ".openclaw/openclaw.json",
    ".codebuddy",
    ".codebuddy/models.json",
    ".codebuddy/settings.json",
    ".pi/agent",
    ".pi/agent/models.json",
    ".pi/agent/settings.json",
    ".gemini/config",
    ".gemini/config/config.json",
    ".qwen",
    ".qwen/settings.json",
    ".copilot",
    ".copilot/providers.json",
    ".copilot/settings.json",
    ".hermes",
    ".hermes/config.yaml",
    ".hermes/.env",
    ".grok",
    ".grok/config.toml",
    ".grok/requirements.toml",
    ".kimi-code",
    ".kimi-code/config.toml",
    ".omp",
    ".omp/agent",
    ".omp/agent/models.yml",
    ".omp/agent/models.yaml",
    ".omp/agent/config.yml",
    ".omp/agent/config.yaml",
    ".omp/agent/models.json",
    ".omp/agent/settings.json",
    ".config/goose",
    ".config/goose/config.yaml",
    ".config/goose/custom_providers",
    ".config/goose/custom_providers/alloto.json",
];

/// Look up one fixed CLI client table entry.
pub fn cli_client(client_id: &str) -> Option<&'static WslCliClient> {
    CLIENTS.iter().find(|client| client.client_id == client_id)
}

/// Whether a client id has a WSL2 scope (the writable CLI clients plus the
/// detect-only harness command).
pub fn is_wsl_scope_client(client_id: &str) -> bool {
    cli_client(client_id).is_some()
}

/// The primary command name for a fixed client, used to turn retained client
/// ids back into command evidence for the install inventory.
pub fn primary_command(client_id: &str) -> Option<&'static str> {
    cli_client(client_id).and_then(|client| client.commands.first().copied())
}

/// Whether a distribution id is safe to use as an exact WSL distribution id
/// and as one argv element after `-d`. The id is never rewritten.
pub fn valid_distro_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && !id.starts_with('-')
        && !id.chars().any(char::is_control)
        && !id.chars().any(|character| {
            matches!(
                character,
                '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        })
}

/// Registry GUID key validation. Registry subkeys under `Lxss` are GUID
/// strings; the cache never uses a distribution name as its key.
pub fn valid_registration_guid(guid: &str) -> bool {
    !guid.is_empty()
        && guid.len() <= 80
        && guid.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '{' | '}')
        })
}

/// One WSL2 registration passed in by the platform registry layer.
///
/// The distribution id is exact and validated; the registration is the
/// `Lxss` subkey GUID used only as a cache key so uninstalling and reinstalling
/// a distribution with the same name does not inherit stale retained evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredDistro {
    pub registration: String,
    pub id: String,
}

impl RegisteredDistro {
    /// Construct a registration entry after sanitizing both fields. Returns
    /// `None` for an unsafe name or GUID, in which case the caller must not run
    /// `wsl.exe` for it.
    pub fn new(registration: impl Into<String>, id: impl Into<String>) -> Option<Self> {
        let registration = registration.into();
        let id = id.into();
        if !valid_registration_guid(&registration) || !valid_distro_id(&id) {
            return None;
        }
        Some(Self { registration, id })
    }
}

/// Runtime state of one registered distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WslRunState {
    Running,
    Stopped,
    Unknown,
}

/// Why a distribution has no live probe result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WslReason {
    NotRunning,
    NotListedYet,
    ListTimedOut,
    ListFailed,
    /// The running list has not named this distribution yet in the current
    /// cycle, so it has not been probed.
    NotProbed,
    ProbePending,
    ProbeFailed,
    ProbeTimedOut,
    ProbeInvalid,
}

impl WslReason {
    /// A safe, user-facing sentence. It never includes raw stdout/stderr.
    pub fn message(self) -> &'static str {
        match self {
            Self::NotRunning => STOPPED_MESSAGE,
            Self::NotListedYet => {
                "The distribution has not been checked yet; showing its last known result."
            }
            Self::ListTimedOut => {
                "The WSL distribution list timed out; showing the last known result."
            }
            Self::ListFailed => {
                "The WSL distribution list could not be read; showing the last known result."
            }
            Self::NotProbed => {
                "The distribution has not been probed in this check; showing its last known result."
            }
            Self::ProbePending => "The distribution is being checked.",
            Self::ProbeFailed => "The running distribution could not be probed.",
            Self::ProbeTimedOut => "The running distribution probe timed out.",
            Self::ProbeInvalid => "The running distribution probe returned an unexpected result.",
        }
    }
}

/// What kind of filesystem object a probed path is, following links for the
/// kind and reporting link-ness separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslPathKind {
    Missing,
    File,
    Directory,
    Other,
}

/// Metadata for one fixed configuration directory or target path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslPathInfo {
    /// Path relative to the Linux home.
    pub relative: String,
    /// Whether the path itself (or a dangling link) exists.
    pub exists: bool,
    /// Kind of the object the path resolves to.
    pub kind: WslPathKind,
    /// Whether the path itself is a symbolic link.
    pub symlink: bool,
    /// Real path as reported by the running distribution, if it could be
    /// resolved. Never a cached value; only present in a live probe.
    pub resolved: Option<String>,
}

/// A path whose link chain could not be resolved inside the distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslPathError {
    pub relative: String,
    pub kind: WslPathErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslPathErrorKind {
    Unresolved,
}

/// What role one proven mount record plays in the distribution's mount
/// namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslMountKind {
    /// A verified whole-drive Windows DriveFs mount: mount root `/`, `9p` with
    /// `aname=drvfs;path=<drive>:\` super options or `drvfs` filesystem type,
    /// and a source naming the same `<drive>:\`.
    WindowsDrive,
    /// The vetted distribution root filesystem mounted at `/` (`ext4`, `ext3`,
    /// `ext2`, `xfs`, `btrfs` or `f2fs` on a `/dev/` block device).
    DistroRoot,
    /// Any other mount (bind mount, nested filesystem, pseudo filesystem,
    /// unverified or inconsistent DriveFs record). Paths at or beneath it have
    /// no verified Windows mapping and are refused.
    Unmapped,
}

/// One proven mount record inside the distribution's mount namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslMount {
    /// Linux mount point, for example `/mnt/c` or `/`.
    pub linux: String,
    /// Uppercase drive identity, for example `C:`, for a
    /// [`WslMountKind::WindowsDrive`] record; empty for every other record.
    pub drive: String,
    /// Role of this record in the proven layout.
    pub kind: WslMountKind,
}

/// A validated, fresh probe of one running distribution. It never contains
/// file contents, environment values or raw probe output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslProbe {
    /// Verified absolute Linux `$HOME`, normalized without a trailing slash.
    pub home: String,
    /// Verified absolute canonical home (`readlink -f` of `$HOME`).
    pub home_resolved: String,
    /// Fixed configuration directory and target path metadata, keyed by the
    /// relative path from [`PROBE_PATHS`].
    pub paths: BTreeMap<String, WslPathInfo>,
    /// Proven mount layout records from the distribution's own mount
    /// namespace: verified whole-drive Windows DriveFs mounts, the vetted
    /// distribution root mount when present, and any other mount as an
    /// unmapped boundary. Mapping always uses the effective deepest mount for
    /// a path and refuses stacked or ambiguous mount points.
    pub mounts: Vec<WslMount>,
    /// Fixed command name to non-Windows absolute locations found in the
    /// distribution.
    pub commands: BTreeMap<String, Vec<String>>,
    /// Per-path resolution errors; a transaction must refuse a path listed
    /// here rather than guess through a link.
    pub path_errors: Vec<WslPathError>,
}

impl WslProbe {
    /// Metadata for one fixed relative path.
    pub fn path(&self, relative: &str) -> Option<&WslPathInfo> {
        self.paths.get(relative)
    }

    /// Metadata for a client's first default configuration directory.
    pub fn config_dir(&self, client_id: &str) -> Option<&WslPathInfo> {
        let client = cli_client(client_id)?;
        self.path(client.config_dirs.first()?)
    }

    /// Metadata for all configured target paths of a fixed client.
    pub fn target_paths(&self, client_id: &str) -> Vec<&WslPathInfo> {
        let Some(client) = cli_client(client_id) else {
            return Vec::new();
        };
        client
            .target_paths
            .iter()
            .filter_map(|relative| self.paths.get(*relative))
            .collect()
    }

    /// First recorded non-Windows location for a fixed command name.
    pub fn command(&self, name: &str) -> Option<&str> {
        self.commands
            .get(name)
            .and_then(|locations| locations.first())
            .map(String::as_str)
    }

    /// Fixed client ids detected by a non-Windows command location, in table
    /// order.
    pub fn installed_clients(&self) -> Vec<&'static str> {
        CLIENTS
            .iter()
            .filter(|client| {
                client
                    .commands
                    .iter()
                    .any(|command| self.commands.contains_key(*command))
            })
            .map(|client| client.client_id)
            .collect()
    }

    /// Turn a Linux path in the distribution into the Windows drive path only
    /// when the path's effective deepest mount is a verified whole-drive
    /// Windows DriveFs mount. Paths whose effective mount is the distribution
    /// root, an unmapped mount or a stacked/ambiguous mount point return
    /// `None` and must be opened through the WSL filesystem share (or refused)
    /// by the caller.
    pub fn windows_path(&self, linux_absolute: &str) -> Option<String> {
        let path = valid_absolute_linux_path(linux_absolute)?;
        let mount = effective_mount(&path, &self.mounts)?;
        if mount.kind != WslMountKind::WindowsDrive {
            return None;
        }
        let rest = path
            .strip_prefix(&mount.linux)
            .unwrap_or_default()
            .trim_start_matches('/');
        if rest.is_empty() {
            Some(format!("{}\\", mount.drive))
        } else {
            Some(format!(
                "{}\\{}",
                mount.drive,
                rest.split('/').collect::<Vec<_>>().join("\\")
            ))
        }
    }
}

/// The effective deepest mount record for a canonical absolute Linux path.
/// A mount point claimed by more than one record is stacked and ambiguous, so
/// no effective mount can be proven and `None` is returned.
fn effective_mount<'a>(path: &str, mounts: &'a [WslMount]) -> Option<&'a WslMount> {
    let mut best: Option<&WslMount> = None;
    let mut ambiguous = false;
    for mount in mounts {
        if !path_under(path, &mount.linux) {
            continue;
        }
        match best {
            None => {
                best = Some(mount);
                ambiguous = false;
            }
            Some(current) if mount.linux.len() > current.linux.len() => {
                best = Some(mount);
                ambiguous = false;
            }
            Some(current) if mount.linux.len() == current.linux.len() => {
                ambiguous = true;
            }
            Some(_) => {}
        }
    }
    if ambiguous { None } else { best }
}

/// One registered distribution's status snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistroStatus {
    /// Registry GUID cache key.
    pub registration: String,
    /// Sanitized exact distribution id.
    pub id: String,
    pub state: WslRunState,
    /// Why there is no live probe result; `None` only for a live running probe.
    pub reason: Option<WslReason>,
    /// Fresh discovery probe captured in the current cycle while running.
    /// Passive discovery fills this only after a fresh successful running
    /// list named the distribution. It is display/detection evidence only and
    /// is never a stale proof for a write: path/transaction code must still
    /// use an explicit [`action::probe`] result.
    pub live: Option<WslProbe>,
    /// Last known installed client ids (from a successful probe recorded in
    /// the minimal GUID cache), for display while stopped, unprobed or after
    /// a failed probe.
    pub last_known: Option<Vec<String>>,
}

impl WslDistroStatus {
    /// True only when this snapshot carries a fresh probe from the current
    /// discovery cycle while the running list named the distribution.
    pub fn is_live(&self) -> bool {
        self.state == WslRunState::Running && self.live.is_some() && self.reason.is_none()
    }

    /// User-visible reason when there is no fresh probe in this snapshot.
    pub fn stopped_reason(&self) -> Option<&'static str> {
        if self.is_live() {
            None
        } else {
            Some(self.reason.unwrap_or(WslReason::ProbePending).message())
        }
    }

    /// Retained client ids for display; empty when never seen.
    pub fn retained_clients(&self) -> &[String] {
        self.last_known.as_deref().unwrap_or(&[])
    }
}

/// A status snapshot in the same order as the registered input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslSnapshot {
    pub distributions: Vec<WslDistroStatus>,
}

impl WslSnapshot {
    pub fn status(&self, id: &str) -> Option<&WslDistroStatus> {
        self.distributions.iter().find(|distro| distro.id == id)
    }
}

/// The command passed to [`WslRunner`]. There are exactly two shapes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslCommand {
    /// `wsl.exe -l --running -q` — never starts a distribution. This is the
    /// only command a running confirmation or the cycle's list step runs.
    ListRunning,
    /// `wsl.exe -d <id> -e sh -lc <fixed script>` — starts a stopped
    /// distribution or restarts one that stopped after the list. A discovery
    /// cycle runs it only immediately after a fresh successful list named the
    /// distribution; [`action::probe_registered`] runs it only for an
    /// explicit user request.
    Probe { distro: String },
}

/// Bounds passed to a runner for one command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslLimits {
    pub timeout: Duration,
    pub max_output: usize,
}

/// Failure categories from the `wsl.exe` runner. Raw stderr/stdout is never
/// carried into an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRunError {
    Timeout,
    Unavailable,
    OutputTooLarge,
    Failed,
}

/// Runs fixed `wsl.exe` commands. Production uses [`ProcessRunner`]; tests
/// supply a mock so no real distribution is ever started.
pub trait WslRunner: Send + Sync {
    fn run(&self, command: &WslCommand, limits: WslLimits) -> Result<Vec<u8>, WslRunError>;
}

/// Monotonic clock used for cache freshness and retry delays.
pub trait WslClock: Send + Sync {
    fn now(&self) -> Instant;
}

/// Production monotonic clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl WslClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// The real `wsl.exe` runner.
///
/// It sets `WSL_UTF8=1`, reads stdout, discards stderr, caps output and kills
/// the child at the timeout. On non-Windows hosts it never spawns anything.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessRunner;

impl WslRunner for ProcessRunner {
    fn run(&self, command: &WslCommand, limits: WslLimits) -> Result<Vec<u8>, WslRunError> {
        #[cfg(windows)]
        {
            process_run(command, limits)
        }
        #[cfg(not(windows))]
        {
            let _ = (command, limits);
            Err(WslRunError::Unavailable)
        }
    }
}

#[cfg(windows)]
fn process_run(command: &WslCommand, limits: WslLimits) -> Result<Vec<u8>, WslRunError> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut process = Command::new("wsl.exe");
    match command {
        WslCommand::ListRunning => {
            process.args(["-l", "--running", "-q"]);
        }
        WslCommand::Probe { distro } => {
            if !valid_distro_id(distro) {
                return Err(WslRunError::Failed);
            }
            process
                .arg("-d")
                .arg(distro)
                .args(["-e", "sh", "-lc", PROBE_SCRIPT]);
        }
    }
    process.env("WSL_UTF8", "1");
    process
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    process.creation_flags(CREATE_NO_WINDOW);

    let started = Instant::now();
    let deadline = started + limits.timeout;
    let mut child = process.spawn().map_err(|_| WslRunError::Unavailable)?;
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(WslRunError::Unavailable);
    };
    let max = limits.max_output;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 8192];
        let result = loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break Ok(bytes),
                Ok(read) => {
                    if bytes.len().saturating_add(read) > max {
                        break Err(WslRunError::OutputTooLarge);
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                }
                Err(_) => break Err(WslRunError::Failed),
            }
        };
        let _ = sender.send(result);
    });

    let read = match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WslRunError::Timeout);
        }
    };
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if Instant::now() > deadline {
                    return Err(WslRunError::Timeout);
                }
                return if status.success() {
                    Ok(bytes)
                } else {
                    Err(WslRunError::Failed)
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(WslRunError::Timeout);
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(WslRunError::Failed);
            }
        }
    }
}

/// The fixed probe program. It must stay a compile-time constant with no
/// runtime interpolation: `-d <id>` is a separate argv element and the script
/// itself contains only fixed commands, fixed path lists, `/proc/mounts` for
/// the command-skip heuristic and `/proc/self/mountinfo` for the bounded mount
/// layout proof.
pub const PROBE_SCRIPT: &str = r##"h="$HOME"; case "$h" in /*) ;; *) exit 3;; esac
printf 'home\t%s\n' "$h"
hr=$(readlink -f -- "$h" 2>/dev/null) || hr=
printf 'home_resolved\t%s\n' "$hr"
wm=$(awk '$1 ~ /^[A-Za-z]:/ {print $2}' /proc/mounts 2>/dev/null)
wslwin() { p="$1"; case "$p" in /mnt/[A-Za-z]/*|/mnt/[A-Za-z]) return 0;; esac; for m in $wm; do case "$p/" in "$m"/*) return 0;; esac; done; return 1; }
res() { r=$(readlink -m -- "$1" 2>/dev/null) || r=; [ -z "$r" ] && r=$(readlink -f -- "$1" 2>/dev/null); printf '%s' "$r"; }
pinfo() { rel="$1"; p="$h/$rel"; if [ -L "$p" ]; then sy=1; else sy=0; fi; if [ -e "$p" ] || [ -L "$p" ]; then ex=1; else ex=0; fi; if [ -d "$p" ]; then k=dir; elif [ -f "$p" ]; then k=file; elif [ -e "$p" ]; then k=other; else k=missing; fi; r=$(res "$p"); printf 'path\t%s\t%s\t%s\t%s\t%s\n' "$rel" "$ex" "$k" "$sy" "$r"; }
pinfo .claude
pinfo .claude/settings.json
pinfo .codex
pinfo .codex/config.toml
pinfo .codex/auth.json
pinfo .codex/alloto-models.json
pinfo .config/opencode
pinfo .config/opencode/opencode.jsonc
pinfo .config/opencode/opencode.json
pinfo .config/kilo
pinfo .config/kilo/kilo.jsonc
pinfo .config/kilo/kilo.json
pinfo .kilo/kilo.jsonc
pinfo .kilo/kilo.json
pinfo .kilo/opencode.jsonc
pinfo .kilo/opencode.json
pinfo .kilo/config.json
pinfo .kilocode/kilo.jsonc
pinfo .kilocode/kilo.json
pinfo .kilocode/opencode.jsonc
pinfo .kilocode/opencode.json
pinfo .kilocode/config.json
pinfo .openclaw
pinfo .openclaw/openclaw.json
pinfo .codebuddy
pinfo .codebuddy/models.json
pinfo .codebuddy/settings.json
pinfo .pi/agent
pinfo .pi/agent/models.json
pinfo .pi/agent/settings.json
pinfo .gemini/config
pinfo .gemini/config/config.json
pinfo .qwen
pinfo .qwen/settings.json
pinfo .copilot
pinfo .copilot/providers.json
pinfo .copilot/settings.json
pinfo .hermes
pinfo .hermes/config.yaml
pinfo .hermes/.env
pinfo .grok
pinfo .grok/config.toml
pinfo .grok/requirements.toml
pinfo .kimi-code
pinfo .kimi-code/config.toml
pinfo .omp
pinfo .omp/agent
pinfo .omp/agent/models.yml
pinfo .omp/agent/models.yaml
pinfo .omp/agent/config.yml
pinfo .omp/agent/config.yaml
pinfo .omp/agent/models.json
pinfo .omp/agent/settings.json
pinfo .config/goose
pinfo .config/goose/config.yaml
pinfo .config/goose/custom_providers
pinfo .config/goose/custom_providers/alloto.json
awk 'NR <= 1024 {printf "mi\t%s\n", $0} END {if (NR > 1024) printf "miover\t1\n"}' /proc/self/mountinfo 2>/dev/null
inpath() { c="$1"; o=$IFS; IFS=:; r=; for d in $PATH; do case "$d" in /*) ;; *) continue;; esac; wslwin "$d" && continue; if [ -f "$d/$c" ] && [ -x "$d/$c" ]; then r="$d/$c"; break; fi; done; IFS=$o; [ -n "$r" ] && printf '%s\n' "$r"; return 0; }
fallback() { c="$1"; for d in "$h/.local/bin" "$h/.claude/local" "$h/.opencode/bin" "$h/.pi/agent/bin" "$h/.npm-global/bin" "$h/.npm/bin" "$h/.bun/bin" "$h/.volta/bin" "$h/.local/share/pnpm" "$h/.asdf/shims" "$h/.local/share/mise/shims" "$h/.cargo/bin" "$h/.deno/bin" "/home/linuxbrew/.linuxbrew/bin" "$h/.linuxbrew/bin" "/usr/local/bin" "/usr/bin" "/bin"; do wslwin "$d" && continue; if [ -f "$d/$c" ] && [ -x "$d/$c" ]; then printf '%s\n' "$d/$c"; return 0; fi; done; return 1; }
versioned() { c="$1"; for base in "$h/.nvm/versions/node" "$h/.local/share/fnm/node-versions" "$h/.fnm/node-versions" "$h/.local/share/mise/installs/node"; do [ -d "$base" ] || continue; for v in $(ls -1r "$base" 2>/dev/null); do case "$base" in *fnm*) p="$base/$v/installation/bin/$c";; *) p="$base/$v/bin/$c";; esac; wslwin "$p" && continue; if [ -f "$p" ] && [ -x "$p" ]; then printf '%s\n' "$p"; return 0; fi; done; done; for d in "$h/.local/share/fnm/aliases/default/bin" "$h/.fnm/aliases/default/bin"; do p="$d/$c"; wslwin "$p" && continue; if [ -f "$p" ] && [ -x "$p" ]; then printf '%s\n' "$p"; return 0; fi; done; return 1; }
findcmd() { c="$1"; p=$(inpath "$c"); if [ -n "$p" ]; then printf '%s\n' "$p"; return 0; fi; p=$(fallback "$c"); if [ -n "$p" ]; then printf '%s\n' "$p"; return 0; fi; versioned "$c"; }
for c in claude codex dsh "DeepSeek Harness" opencode kilo openclaw codebuddy pi agy qwen copilot hermes grok kimi omp goose; do p=$(findcmd "$c"); if [ -n "$p" ]; then printf 'cmd\t%s\t%s\n' "$c" "$p"; fi; done
printf 'ok\t1\n'
"##;

fn list_limits() -> WslLimits {
    WslLimits {
        timeout: LIST_TIMEOUT,
        max_output: MAX_LIST_OUTPUT,
    }
}

fn probe_limits() -> WslLimits {
    WslLimits {
        timeout: PROBE_TIMEOUT,
        max_output: MAX_PROBE_OUTPUT,
    }
}

fn decode_wsl_text(bytes: &[u8]) -> String {
    let utf16le = bytes.len() >= 2
        && ((bytes[0] == 0xff && bytes[1] == 0xfe) || (bytes[0] != 0 && bytes[1] == 0));
    if utf16le {
        let data = if bytes[0] == 0xff && bytes[1] == 0xfe {
            &bytes[2..]
        } else {
            bytes
        };
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let data = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        String::from_utf8_lossy(data).into_owned()
    }
}

/// Parse `wsl.exe -l --running -q` output into running distribution names.
/// Docker Desktop's internal distributions are ignored.
pub fn parse_running_list(bytes: &[u8]) -> Vec<String> {
    let text = decode_wsl_text(bytes);
    let mut names = Vec::new();
    for line in text.split('\n') {
        let cleaned: String = line
            .chars()
            .filter(|character| *character != '\0' && *character != '\u{feff}')
            .collect();
        let name = cleaned.trim();
        if name.is_empty() || name.to_ascii_lowercase().starts_with("docker-desktop") {
            continue;
        }
        if valid_distro_id(name) && !names.iter().any(|seen| seen == name) {
            names.push(name.to_owned());
        }
    }
    names
}

fn valid_absolute_linux_path(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > 4096 || !value.starts_with('/') {
        return None;
    }
    if value.chars().any(char::is_control) {
        return None;
    }
    let body = value.strip_prefix('/')?;
    let body = body.strip_suffix('/').unwrap_or(body);
    if body.is_empty() {
        return Some("/".to_owned());
    }
    for part in body.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
    }
    Some(format!("/{body}"))
}

fn path_under(path: &str, directory: &str) -> bool {
    if directory == "/" {
        return path.starts_with('/');
    }
    path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn on_windows_drive(path: &str, mounts: &[WslMount]) -> bool {
    if mounts
        .iter()
        .any(|mount| mount.kind == WslMountKind::WindowsDrive && path_under(path, &mount.linux))
    {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/mnt/") {
        let bytes = rest.as_bytes();
        if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
            return true;
        }
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b'/' {
            return true;
        }
    }
    false
}

fn known_command(name: &str) -> bool {
    CLIENTS.iter().any(|client| client.commands.contains(&name))
}

/// Maximum length of one mountinfo record accepted from the probe.
const MAX_MOUNTINFO_LINE: usize = 4096;

/// Maximum mount records accepted from one probe.
const MAX_MOUNTINFO_RECORDS: usize = 1024;

/// One strictly parsed `/proc/self/mountinfo` record. `root`, `linux` and
/// `source` are already unescaped; `super_options` is the raw remainder after
/// fstype and source (upstream 9p super options may contain a raw space).
struct MountInfoRecord {
    id: u32,
    parent: u32,
    linux: String,
    root: String,
    fstype: String,
    source: String,
    super_options: String,
}

fn digits_only(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit())
}

/// Decode one kernel-escaped mountinfo field. Only the four kernel escape
/// sequences are accepted; any other backslash sequence is malformed.
fn decode_mountinfo_field(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' {
            let escape = bytes.get(index + 1..index + 4)?;
            let decoded = match escape {
                [b'0', b'4', b'0'] => b' ',
                [b'0', b'1', b'1'] => b'\t',
                [b'0', b'1', b'2'] => b'\n',
                [b'1', b'3', b'4'] => b'\\',
                _ => return None,
            };
            out.push(decoded);
            index += 4;
        } else {
            if byte < 0x20 || byte == 0x7f {
                return None;
            }
            out.push(byte);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A canonical absolute Linux path from mount metadata. Mount points must also
/// be spellable as a [`crate::setup::paths::wsl_paths::LinuxPath`], so a
/// backslash is rejected; otherwise the layout could not be compared.
fn canonical_mountinfo_path(raw: &str, reject_backslash: bool) -> Option<String> {
    if raw.is_empty() || raw.len() > 4096 || !raw.starts_with('/') {
        return None;
    }
    if raw.chars().any(char::is_control) {
        return None;
    }
    if reject_backslash && raw.contains('\\') {
        return None;
    }
    if raw != "/" {
        if raw.ends_with('/') {
            return None;
        }
        for part in raw[1..].split('/') {
            if part.is_empty() || part == "." || part == ".." || part.len() > 255 {
                return None;
            }
        }
    }
    Some(raw.to_owned())
}

fn parse_mountinfo_line(line: &str) -> Option<MountInfoRecord> {
    if line.is_empty() || line.len() > MAX_MOUNTINFO_LINE {
        return None;
    }
    if line.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return None;
    }
    let separator = line.find(" - ")?;
    let left = &line[..separator];
    let right = &line[separator + 3..];
    let left_fields: Vec<&str> = left.split(' ').collect();
    if left_fields.len() < 6 {
        return None;
    }
    if !digits_only(left_fields[0]) || !digits_only(left_fields[1]) {
        return None;
    }
    let id = left_fields[0].parse().ok()?;
    let parent = left_fields[1].parse().ok()?;
    if id == 0 {
        return None;
    }
    let mut device = left_fields[2].split(':');
    let major = device.next()?;
    let minor = device.next()?;
    if device.next().is_some() || !digits_only(major) || !digits_only(minor) {
        return None;
    }
    let root = decode_mountinfo_field(left_fields[3])?;
    let root = canonical_mountinfo_path(&root, false)?;
    let linux = decode_mountinfo_field(left_fields[4])?;
    let linux = canonical_mountinfo_path(&linux, true)?;
    for field in &left_fields[5..] {
        if field.is_empty() || field.len() > 512 {
            return None;
        }
    }
    let (fstype, rest) = right.split_once(' ')?;
    if fstype.is_empty()
        || fstype.len() > 64
        || !fstype
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return None;
    }
    let (source_raw, super_options) = rest.split_once(' ')?;
    if super_options.is_empty() || super_options.len() > 2048 {
        return None;
    }
    let source = decode_mountinfo_field(source_raw)?;
    if source.is_empty() || source.len() > 1024 || source.chars().any(char::is_control) {
        return None;
    }
    Some(MountInfoRecord {
        id,
        parent,
        linux,
        root,
        fstype: fstype.to_owned(),
        source,
        super_options: super_options.to_owned(),
    })
}

/// A whole-drive Windows source or drvfs `path=` value: exactly `<X>:\`.
fn drive_root_letter(value: &str) -> Option<char> {
    let bytes = value.as_bytes();
    if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// The drive letter, only when the record is a verified whole-drive Windows
/// DriveFs mount: mount root `/`, a `<X>:\` source, and either WSL2 `9p` with
/// `aname=drvfs;path=<X>:\;...` super options naming the same drive or a WSL1
/// `drvfs` filesystem. Bind subsets, subdirectory roots, mismatched drives and
/// every other mount yield `None`.
fn verified_drive_letter(record: &MountInfoRecord) -> Option<char> {
    if record.root != "/" || record.linux == "/" {
        return None;
    }
    let source_drive = drive_root_letter(&record.source)?;
    match record.fstype.as_str() {
        "9p" => {
            let mut aname: Option<&str> = None;
            for option in record.super_options.split(',') {
                if let Some(value) = option.strip_prefix("aname=") {
                    if aname.is_some() {
                        return None;
                    }
                    aname = Some(value);
                }
            }
            let mut segments = aname?.split(';');
            if segments.next()? != "drvfs" {
                return None;
            }
            let mut path_drive: Option<char> = None;
            for segment in segments {
                if let Some(value) = segment.strip_prefix("path=") {
                    if path_drive.is_some() {
                        return None;
                    }
                    path_drive = Some(drive_root_letter(value)?);
                }
            }
            let path_drive = path_drive?;
            if path_drive != source_drive {
                return None;
            }
            Some(source_drive)
        }
        "drvfs" => Some(source_drive),
        _ => None,
    }
}

/// Vetted distro root storage: the `/` mount is a common local Linux
/// filesystem on a `/dev/` block device. Anything else (overlay, tmpfs, 9p,
/// a bind subset, an unlisted filesystem) is not treated as distro root.
fn vetted_distro_root(record: &MountInfoRecord) -> bool {
    if record.linux != "/" || record.root != "/" {
        return false;
    }
    if !matches!(
        record.fstype.as_str(),
        "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs"
    ) {
        return false;
    }
    let Some(rest) = record.source.strip_prefix("/dev/") else {
        return false;
    };
    if rest.is_empty() || rest.len() > 255 {
        return false;
    }
    rest.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '+'))
    })
}

fn mount_kind_rank(kind: WslMountKind) -> u8 {
    match kind {
        WslMountKind::WindowsDrive => 0,
        WslMountKind::DistroRoot => 1,
        WslMountKind::Unmapped => 2,
    }
}

fn classify_mount(record: &MountInfoRecord) -> WslMount {
    if let Some(letter) = verified_drive_letter(record) {
        return WslMount {
            linux: record.linux.clone(),
            drive: format!("{letter}:"),
            kind: WslMountKind::WindowsDrive,
        };
    }
    if vetted_distro_root(record) {
        return WslMount {
            linux: "/".to_owned(),
            drive: String::new(),
            kind: WslMountKind::DistroRoot,
        };
    }
    WslMount {
        linux: record.linux.clone(),
        drive: String::new(),
        kind: WslMountKind::Unmapped,
    }
}

/// Prove the distribution's mount layout from the fixed mountinfo records.
/// A mount is reachable only from its recorded parent. An overmount can hide
/// a child whose path still appears in mountinfo, even with no repeated path.
/// Keep every boundary, but don't grant authority through an unproven chain.
fn prove_mount_layout(lines: &[String]) -> Result<Vec<WslMount>, ProbeParseError> {
    if lines.is_empty() || lines.len() > MAX_MOUNTINFO_RECORDS {
        return Err(ProbeParseError);
    }
    let mut by_path = BTreeMap::<String, Vec<MountInfoRecord>>::new();
    let mut ids = BTreeSet::new();
    for line in lines {
        let record = parse_mountinfo_line(line).ok_or(ProbeParseError)?;
        if !ids.insert(record.id) {
            return Err(ProbeParseError);
        }
        by_path
            .entry(record.linux.clone())
            .or_default()
            .push(record);
    }
    if !by_path.contains_key("/") {
        return Err(ProbeParseError);
    }
    let mut proven = BTreeMap::<String, Option<u32>>::new();
    let mut mounts = Vec::with_capacity(lines.len());
    // A strict component prefix sorts before the paths beneath it.
    for (path, records) in by_path {
        let visible = records.len() == 1
            && (path == "/"
                || path
                    .rmatch_indices('/')
                    .find_map(|(index, _)| proven.get(&path[..index.max(1)]))
                    .is_some_and(|id| *id == Some(records[0].parent)));
        proven.insert(path, visible.then_some(records[0].id));
        for record in records {
            let mut mount = classify_mount(&record);
            if !visible {
                mount.kind = WslMountKind::Unmapped;
                mount.drive.clear();
            }
            mounts.push(mount);
        }
    }
    mounts.sort_by(|left, right| {
        left.linux
            .cmp(&right.linux)
            .then_with(|| mount_kind_rank(left.kind).cmp(&mount_kind_rank(right.kind)))
            .then_with(|| left.drive.cmp(&right.drive))
    });
    Ok(mounts)
}

/// The probe output was malformed, incomplete or untrusted. It carries no raw
/// stdout or stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeParseError;

/// Parse the fixed probe script's output. Any malformed, missing, unexpected
/// or truncated line rejects the whole probe; no raw output is kept.
pub fn parse_probe_output(bytes: &[u8]) -> Result<WslProbe, ProbeParseError> {
    let text = decode_wsl_text(bytes);
    if text.contains('\0') {
        return Err(ProbeParseError);
    }
    let mut home: Option<String> = None;
    let mut home_resolved: Option<String> = None;
    let mut paths = BTreeMap::new();
    let mut path_errors = Vec::new();
    let mut raw_mountinfo: Vec<String> = Vec::new();
    let mut raw_commands: Vec<(String, String)> = Vec::new();
    let mut saw_ok = false;
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if saw_ok {
            return Err(ProbeParseError);
        }
        if let Some(record) = line.strip_prefix("mi\t") {
            if raw_mountinfo.len() >= MAX_MOUNTINFO_RECORDS {
                return Err(ProbeParseError);
            }
            raw_mountinfo.push(record.to_owned());
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.first().copied() {
            Some("home") if fields.len() == 2 => {
                if home.is_some() {
                    return Err(ProbeParseError);
                }
                home = Some(valid_absolute_linux_path(fields[1]).ok_or(ProbeParseError)?);
            }
            Some("home_resolved") if fields.len() == 2 => {
                if home_resolved.is_some() {
                    return Err(ProbeParseError);
                }
                home_resolved = Some(valid_absolute_linux_path(fields[1]).ok_or(ProbeParseError)?);
            }
            Some("path") if fields.len() == 6 => {
                let relative = fields[1];
                if !PROBE_PATHS.contains(&relative) || paths.contains_key(relative) {
                    return Err(ProbeParseError);
                }
                let exists = match fields[2] {
                    "0" => false,
                    "1" => true,
                    _ => return Err(ProbeParseError),
                };
                let kind = match fields[3] {
                    "missing" => WslPathKind::Missing,
                    "file" => WslPathKind::File,
                    "dir" => WslPathKind::Directory,
                    "other" => WslPathKind::Other,
                    _ => return Err(ProbeParseError),
                };
                let symlink = match fields[4] {
                    "0" => false,
                    "1" => true,
                    _ => return Err(ProbeParseError),
                };
                if !exists && kind != WslPathKind::Missing {
                    return Err(ProbeParseError);
                }
                let resolved = if fields[5].is_empty() {
                    path_errors.push(WslPathError {
                        relative: relative.to_owned(),
                        kind: WslPathErrorKind::Unresolved,
                    });
                    None
                } else {
                    Some(valid_absolute_linux_path(fields[5]).ok_or(ProbeParseError)?)
                };
                paths.insert(
                    relative.to_owned(),
                    WslPathInfo {
                        relative: relative.to_owned(),
                        exists,
                        kind,
                        symlink,
                        resolved,
                    },
                );
            }
            Some("cmd") if fields.len() == 3 => {
                if !known_command(fields[1]) {
                    return Err(ProbeParseError);
                }
                let location = valid_absolute_linux_path(fields[2]).ok_or(ProbeParseError)?;
                raw_commands.push((fields[1].to_owned(), location));
            }
            Some("ok") if fields.len() == 2 && fields[1] == "1" => {
                saw_ok = true;
            }
            _ => return Err(ProbeParseError),
        }
    }
    if !saw_ok || home.is_none() || home_resolved.is_none() || paths.len() != PROBE_PATHS.len() {
        return Err(ProbeParseError);
    }
    let mounts = prove_mount_layout(&raw_mountinfo)?;
    let mut commands: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, location) in raw_commands {
        if on_windows_drive(&location, &mounts) {
            continue;
        }
        let locations = commands.entry(name).or_default();
        if !locations.contains(&location) {
            locations.push(location);
        }
    }
    path_errors.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(WslProbe {
        home: home.ok_or(ProbeParseError)?,
        home_resolved: home_resolved.ok_or(ProbeParseError)?,
        paths,
        mounts,
        commands,
        path_errors,
    })
}

/// Minimal persisted cross-launch cache: registration GUID to installed client
/// ids only. No path, home, mount or command location is ever persisted.
pub trait LastSeenStore: Send + Sync {
    fn load(&self) -> BTreeMap<String, Vec<String>>;
    fn save(&self, entries: &BTreeMap<String, Vec<String>>);
}

/// Normalize cached client ids to the fixed table order and drop unknown ids.
fn normalize_clients(clients: &[String]) -> Vec<String> {
    CLIENTS
        .iter()
        .filter(|client| clients.iter().any(|id| id == client.client_id))
        .map(|client| client.client_id.to_owned())
        .collect()
}

fn normalize_persisted(entries: BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    let mut normalized = BTreeMap::new();
    for (guid, clients) in entries {
        if normalized.len() >= 64 {
            break;
        }
        if valid_registration_guid(&guid) {
            normalized.insert(guid, normalize_clients(&clients));
        }
    }
    normalized
}

/// In-memory store for tests and non-persistent hosts.
#[derive(Debug, Default)]
pub struct MemoryLastSeen {
    entries: Mutex<BTreeMap<String, Vec<String>>>,
}

impl MemoryLastSeen {
    pub fn new(entries: BTreeMap<String, Vec<String>>) -> Self {
        Self {
            entries: Mutex::new(normalize_persisted(entries)),
        }
    }

    pub fn entries(&self) -> BTreeMap<String, Vec<String>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl LastSeenStore for MemoryLastSeen {
    fn load(&self) -> BTreeMap<String, Vec<String>> {
        self.entries()
    }

    fn save(&self, entries: &BTreeMap<String, Vec<String>>) {
        *self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            normalize_persisted(entries.clone());
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedCache {
    version: u32,
    distros: BTreeMap<String, PersistedEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedEntry {
    clients: Vec<String>,
}

/// Private app-state cache file. On ordinary Windows it lives under
/// `%LOCALAPPDATA%\Alloto\desktop\wsl-last-seen.json`; a compiled
/// `test-endpoint` Windows process uses only the validated hosted root's Core
/// state directory (the synthetic owner-only profile) and is disabled when that
/// root does not prove. Elsewhere it is disabled. Writes are atomic
/// (same-directory temporary file and rename).
#[derive(Debug, Clone)]
pub struct FileLastSeen {
    path: Option<std::path::PathBuf>,
}

impl FileLastSeen {
    /// The production app-state file, or a disabled store when the platform
    /// location (the ordinary Known Folder, or the validated hosted root in a
    /// `test-endpoint` Windows build) cannot be resolved.
    pub fn app_state() -> Self {
        Self {
            path: app_state_file(),
        }
    }

    /// A store at an explicit path, for tests.
    pub fn at(path: std::path::PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// The cache path, when persistence is enabled.
    pub fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }
}

impl LastSeenStore for FileLastSeen {
    fn load(&self) -> BTreeMap<String, Vec<String>> {
        let Some(path) = &self.path else {
            return BTreeMap::new();
        };
        let Ok(text) = std::fs::read_to_string(path) else {
            return BTreeMap::new();
        };
        let Ok(cache) = serde_json::from_str::<PersistedCache>(&text) else {
            return BTreeMap::new();
        };
        if cache.version != 1 {
            return BTreeMap::new();
        }
        let entries = cache
            .distros
            .into_iter()
            .map(|(guid, entry)| (guid, entry.clients))
            .collect();
        normalize_persisted(entries)
    }

    fn save(&self, entries: &BTreeMap<String, Vec<String>>) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let Some(path) = &self.path else {
            return;
        };
        let Some(directory) = path.parent() else {
            return;
        };
        // This is the setup state directory too. Creating it with inherited
        // permissions would make every later setup lock refuse it.
        if crate::setup::ensure_private_dirs(directory).is_err() {
            return;
        }
        let cache = PersistedCache {
            version: 1,
            distros: entries
                .iter()
                .map(|(guid, clients)| {
                    (
                        guid.clone(),
                        PersistedEntry {
                            clients: clients.clone(),
                        },
                    )
                })
                .collect(),
        };
        let Ok(bytes) = serde_json::to_vec(&cache) else {
            return;
        };
        let temp = directory.join(format!(
            ".wsl-last-seen-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        if std::fs::write(&temp, bytes).is_err() {
            let _ = std::fs::remove_file(&temp);
            return;
        }
        if std::fs::rename(&temp, path).is_err() {
            let _ = std::fs::remove_file(&temp);
        }
    }
}

/// Pure path join for the hosted `test-endpoint` cache file: the already
/// validated hosted Core state directory plus the last-seen filename. Split out
/// so the path/fixture test proves the confinement without a Windows host or a
/// native Known Folder.
#[cfg(any(test, all(feature = "test-endpoint", windows)))]
fn hosted_app_state_path(core_state: &std::path::Path) -> std::path::PathBuf {
    core_state.join("wsl-last-seen.json")
}

#[cfg(all(feature = "test-endpoint", windows))]
fn app_state_file() -> Option<std::path::PathBuf> {
    // A compiled `test-endpoint` Windows process is confined to the validated
    // synthetic hosted root: the cache lives in its Core state (under the
    // proven owner-only synthetic profile) or is disabled. It never falls back
    // to the real Known Folder. This only validates paths and joins one; it
    // runs no distribution command and starts no WSL.
    crate::setup::hosted::HostedRoot::validate()
        .ok()
        .map(|root| hosted_app_state_path(root.core_state()))
}

#[cfg(all(windows, not(feature = "test-endpoint")))]
fn app_state_file() -> Option<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath};

    let mut raw: *mut u16 = std::ptr::null_mut();
    let result =
        unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, std::ptr::null_mut(), &mut raw) };
    if result < 0 || raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *raw.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(raw, len);
        let value = OsString::from_wide(slice);
        CoTaskMemFree(raw.cast());
        Some(
            std::path::PathBuf::from(value)
                .join("Alloto")
                .join("desktop")
                .join("wsl-last-seen.json"),
        )
    }
}

#[cfg(not(windows))]
fn app_state_file() -> Option<std::path::PathBuf> {
    None
}

fn normalized_registered(registered: &[RegisteredDistro]) -> Vec<RegisteredDistro> {
    let mut seen_guids = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut out = Vec::new();
    for distro in registered {
        if !valid_registration_guid(&distro.registration) || !valid_distro_id(&distro.id) {
            continue;
        }
        if !seen_guids.insert(distro.registration.clone()) || !seen_ids.insert(distro.id.clone()) {
            continue;
        }
        out.push(distro.clone());
    }
    out
}

#[derive(Debug, Clone)]
struct EntryState {
    id: String,
    listed: bool,
    running: bool,
    last_known: Option<Vec<String>>,
    /// Fresh probe from the current discovery cycle. Cleared at the start of
    /// every cycle, whenever a fresh list stops naming the distribution, and
    /// on list failure or a failed probe.
    live: Option<WslProbe>,
    /// Last probe failure reason, kept so a backed-off running entry still
    /// explains why there is no fresh probe.
    probe_failure: Option<WslReason>,
    probe_failed_at: Option<Instant>,
}

struct MonitorState {
    entries: BTreeMap<String, EntryState>,
    persisted: BTreeMap<String, Vec<String>>,
    listed_signature: Vec<(String, String)>,
    last_list: Option<Instant>,
    last_list_ok: bool,
    list_failure: Option<WslReason>,
}

struct MonitorInner {
    runner: Arc<dyn WslRunner>,
    store: Arc<dyn LastSeenStore>,
    clock: Arc<dyn WslClock>,
    auto_refresh: bool,
    refresh_lock: Mutex<()>,
    refresh_in_flight: AtomicBool,
    state: Mutex<MonitorState>,
}

/// WSL2 discovery and status cache.
///
/// `snapshot` is the nonblocking path for the window: it returns the cached
/// snapshot and spawns at most one background discovery cycle when the
/// running list is stale. `refresh` runs one bounded synchronous cycle:
///
/// 1. With no usable registration no `wsl.exe` process runs at all.
/// 2. `wsl.exe -l --running -q` is queried (10 second bound). Failure or
///    timeout stops the cycle with no probe, no shell and no share access.
/// 3. Every registered distribution the fresh successful list names running
///    is probed at most once in that cycle (30 second bound each).
/// 4. Immediately before each probe, and once after the last probe, a list
///    older than [`RUNNING_MAX_AGE`] on the monotonic clock is queried again;
///    a failed recheck stops probing. A stopped or failed-list distribution
///    is never knowingly woken.
///
/// Successful probes update the GUID-keyed last-known client ids (never
/// paths) for stopped display. A snapshot's `live` probe is discovery
/// evidence only and never authorizes a write.
#[derive(Clone)]
pub struct WslMonitor {
    inner: Arc<MonitorInner>,
}

impl WslMonitor {
    /// Build a monitor. `auto_refresh` lets `snapshot` spawn a single
    /// background discovery cycle when its running list is stale; production
    /// sets it, tests usually call `refresh` directly.
    pub fn new(
        runner: Arc<dyn WslRunner>,
        store: Arc<dyn LastSeenStore>,
        clock: Arc<dyn WslClock>,
        auto_refresh: bool,
    ) -> Self {
        let persisted = normalize_persisted(store.load());
        Self {
            inner: Arc::new(MonitorInner {
                runner,
                store,
                clock,
                auto_refresh,
                refresh_lock: Mutex::new(()),
                refresh_in_flight: AtomicBool::new(false),
                state: Mutex::new(MonitorState {
                    entries: BTreeMap::new(),
                    persisted,
                    listed_signature: Vec::new(),
                    last_list: None,
                    last_list_ok: false,
                    list_failure: None,
                }),
            }),
        }
    }

    /// Current cached snapshot without waiting for `wsl.exe`. May spawn one
    /// background discovery cycle when the running list is stale. The window
    /// uses this path so it never blocks on WSL.
    pub fn snapshot(&self, registered: &[RegisteredDistro]) -> WslSnapshot {
        let regs = normalized_registered(registered);
        let (snapshot, persist) = {
            let mut state = self.lock_state();
            let mut persist = None;
            if sync_registry_locked(&mut state, &regs) {
                persist = Some(state.persisted.clone());
            }
            (build_snapshot(&state, &regs), persist)
        };
        if let Some(entries) = persist {
            self.inner.store.save(&entries);
        }
        self.maybe_spawn_refresh(&regs);
        snapshot
    }

    /// Run one synchronous bounded discovery cycle (list plus at most one
    /// probe per distribution the fresh list names running), returning a
    /// snapshot backed by a fresh running list at return. With no usable
    /// registration no `wsl.exe` runs.
    pub fn refresh(&self, registered: &[RegisteredDistro]) -> WslSnapshot {
        let regs = normalized_registered(registered);
        let _guard = self
            .inner
            .refresh_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.refresh_locked(&regs)
    }

    fn refresh_locked(&self, regs: &[RegisteredDistro]) -> WslSnapshot {
        let evicted = {
            let mut state = self.lock_state();
            let dirty = sync_registry_locked(&mut state, regs);
            // A new cycle never reuses a previous cycle's probe as fresh.
            for entry in state.entries.values_mut() {
                entry.live = None;
            }
            dirty.then(|| state.persisted.clone())
        };
        if let Some(entries) = evicted {
            self.inner.store.save(&entries);
        }
        if regs.is_empty() {
            // No registration means no wsl.exe at all.
            let mut state = self.lock_state();
            state.listed_signature.clear();
            state.last_list = None;
            state.last_list_ok = false;
            state.list_failure = None;
            for entry in state.entries.values_mut() {
                entry.listed = false;
                entry.running = false;
                entry.live = None;
                entry.probe_failure = None;
                entry.probe_failed_at = None;
            }
            return WslSnapshot {
                distributions: Vec::new(),
            };
        }
        // Initial authoritative running list. Failure stops here: no shell,
        // no share access and no running confirmation.
        if !self.list_once(regs) {
            return self.built_snapshot(regs);
        }
        let mut index = 0;
        while index < regs.len() {
            let distro = &regs[index];
            if !self.entry_is_running(distro) {
                index += 1;
                continue;
            }
            // A slow earlier probe may have made the list older than the
            // three-second window: recheck before this probe, and never probe
            // from a failed recheck.
            if self.list_is_stale() && !self.list_once(regs) {
                return self.built_snapshot(regs);
            }
            if !self.entry_is_running(distro) {
                index += 1;
                continue;
            }
            if self.probe_backed_off(distro) {
                index += 1;
                continue;
            }
            self.probe_once(distro);
            index += 1;
        }
        // A slow final probe leaves the list stale too; recheck once so the
        // returned running claims are backed by a fresh list.
        if self.list_is_stale() {
            let _ = self.list_once(regs);
        }
        self.built_snapshot(regs)
    }

    /// Run one `wsl.exe -l --running -q` and apply its result to the state.
    /// Returns false on failure/timeout. Failure clears every running claim
    /// and live probe, so no later step can probe or claim fresh running
    /// evidence; last-known client ids are kept.
    fn list_once(&self, regs: &[RegisteredDistro]) -> bool {
        let signature: Vec<(String, String)> = regs
            .iter()
            .map(|distro| (distro.registration.clone(), distro.id.clone()))
            .collect();
        let result = self
            .inner
            .runner
            .run(&WslCommand::ListRunning, list_limits());
        let observed_at = self.inner.clock.now();
        let mut state = self.lock_state();
        state.listed_signature = signature;
        state.last_list = Some(observed_at);
        match result {
            Ok(bytes) => {
                let running_names = parse_running_list(&bytes);
                state.last_list_ok = true;
                state.list_failure = None;
                for distro in regs {
                    let running = running_names.iter().any(|name| name == &distro.id);
                    if let Some(entry) = state.entries.get_mut(&distro.registration)
                        && entry.id == distro.id
                    {
                        entry.listed = true;
                        entry.running = running;
                        if !running {
                            // Stopped: no live proof and no failure backoff.
                            // A later start is probed again in a fresh cycle.
                            entry.live = None;
                            entry.probe_failure = None;
                            entry.probe_failed_at = None;
                        }
                    }
                }
                true
            }
            Err(error) => {
                state.last_list_ok = false;
                state.list_failure = Some(match error {
                    WslRunError::Timeout => WslReason::ListTimedOut,
                    _ => WslReason::ListFailed,
                });
                for entry in state.entries.values_mut() {
                    entry.listed = false;
                    entry.running = false;
                    entry.live = None;
                    entry.probe_failure = None;
                    entry.probe_failed_at = None;
                }
                false
            }
        }
    }

    fn entry_is_running(&self, distro: &RegisteredDistro) -> bool {
        let state = self.lock_state();
        state
            .entries
            .get(&distro.registration)
            .is_some_and(|entry| entry.id == distro.id && entry.listed && entry.running)
    }

    fn list_is_stale(&self) -> bool {
        let state = self.lock_state();
        let Some(last) = state.last_list else {
            return true;
        };
        if !state.last_list_ok {
            return true;
        }
        let age = self.inner.clock.now().saturating_duration_since(last);
        age >= RUNNING_MAX_AGE
    }

    fn probe_backed_off(&self, distro: &RegisteredDistro) -> bool {
        let state = self.lock_state();
        let Some(entry) = state.entries.get(&distro.registration) else {
            return true;
        };
        if entry.id != distro.id {
            return true;
        }
        let Some(failed_at) = entry.probe_failed_at else {
            return false;
        };
        let age = self.inner.clock.now().saturating_duration_since(failed_at);
        age < PROBE_RETRY
    }

    /// Probe one distribution the fresh running list just named. Success
    /// stores the fixed-path/command metadata for display and writes only the
    /// installed client ids to the GUID cache. Failure keeps the previous
    /// last-known ids and records a backoff; no physical path is persisted.
    fn probe_once(&self, distro: &RegisteredDistro) {
        let outcome = self.inner.runner.run(
            &WslCommand::Probe {
                distro: distro.id.clone(),
            },
            probe_limits(),
        );
        let finished_at = self.inner.clock.now();
        let parsed = match outcome {
            Ok(bytes) => parse_probe_output(&bytes).map_err(|_| WslReason::ProbeInvalid),
            Err(WslRunError::Timeout) => Err(WslReason::ProbeTimedOut),
            Err(_) => Err(WslReason::ProbeFailed),
        };
        let mut save: Option<BTreeMap<String, Vec<String>>> = None;
        {
            let mut state = self.lock_state();
            let Some(entry) = state.entries.get_mut(&distro.registration) else {
                return;
            };
            if entry.id != distro.id {
                return;
            }
            match parsed {
                Ok(probe) => {
                    let clients: Vec<String> = probe
                        .installed_clients()
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                    entry.live = Some(probe);
                    entry.probe_failure = None;
                    entry.probe_failed_at = None;
                    entry.last_known = Some(clients.clone());
                    if state.persisted.get(&distro.registration) != Some(&clients) {
                        state.persisted.insert(distro.registration.clone(), clients);
                        save = Some(state.persisted.clone());
                    }
                }
                Err(reason) => {
                    entry.live = None;
                    entry.probe_failure = Some(reason);
                    entry.probe_failed_at = Some(finished_at);
                }
            }
        }
        if let Some(entries) = save {
            self.inner.store.save(&entries);
        }
    }

    fn built_snapshot(&self, regs: &[RegisteredDistro]) -> WslSnapshot {
        let state = self.lock_state();
        build_snapshot(&state, regs)
    }

    /// Record a fresh explicit action probe's minimal client ids in the
    /// last-seen cache. Paths and runtime state stay governed by the next
    /// discovery cycle.
    pub fn record_action_probe(
        &self,
        registered: &[RegisteredDistro],
        result: &action::ActionProbe,
    ) {
        if result.runtime != WslRunState::Running {
            return;
        }
        let regs = normalized_registered(registered);
        let Some(distro) = regs.iter().find(|distro| distro.id == result.distro) else {
            return;
        };
        let clients: Vec<String> = result
            .probe
            .installed_clients()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let persist = {
            let mut state = self.lock_state();
            sync_registry_locked(&mut state, &regs);
            if let Some(entry) = state.entries.get_mut(&distro.registration)
                && entry.id == distro.id
            {
                entry.last_known = Some(clients.clone());
                entry.probe_failure = None;
                entry.probe_failed_at = None;
                state.persisted.insert(distro.registration.clone(), clients);
            }
            state.persisted.clone()
        };
        self.inner.store.save(&persist);
    }

    fn needs_refresh(&self, regs: &[RegisteredDistro]) -> bool {
        if regs.is_empty() {
            return false;
        }
        let state = self.lock_state();
        let signature: Vec<(String, String)> = regs
            .iter()
            .map(|distro| (distro.registration.clone(), distro.id.clone()))
            .collect();
        if state.listed_signature != signature {
            return true;
        }
        let Some(last) = state.last_list else {
            return true;
        };
        let age = self.inner.clock.now().saturating_duration_since(last);
        if state.last_list_ok {
            age >= RUNNING_MAX_AGE
        } else {
            age >= LIST_RETRY_AFTER_FAIL
        }
    }

    fn maybe_spawn_refresh(&self, regs: &[RegisteredDistro]) {
        if !self.inner.auto_refresh || !self.needs_refresh(regs) {
            return;
        }
        if self.inner.refresh_in_flight.swap(true, Ordering::SeqCst) {
            return;
        }
        let monitor = self.clone();
        let regs = regs.to_vec();
        let spawned = std::thread::Builder::new()
            .name("alloto-wsl-refresh".to_owned())
            .spawn(move || {
                let _ = monitor.refresh(&regs);
                monitor
                    .inner
                    .refresh_in_flight
                    .store(false, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.inner.refresh_in_flight.store(false, Ordering::SeqCst);
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, MonitorState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn sync_registry_locked(state: &mut MonitorState, regs: &[RegisteredDistro]) -> bool {
    let wanted: BTreeSet<&str> = regs
        .iter()
        .map(|distro| distro.registration.as_str())
        .collect();
    let mut dirty = false;
    let stale: Vec<String> = state
        .entries
        .keys()
        .filter(|guid| !wanted.contains(guid.as_str()))
        .cloned()
        .collect();
    for guid in stale {
        state.entries.remove(&guid);
        if state.persisted.remove(&guid).is_some() {
            dirty = true;
        }
    }
    let persisted_stale: Vec<String> = state
        .persisted
        .keys()
        .filter(|guid| !wanted.contains(guid.as_str()))
        .cloned()
        .collect();
    for guid in persisted_stale {
        state.persisted.remove(&guid);
        dirty = true;
    }
    for distro in regs {
        match state.entries.get_mut(&distro.registration) {
            Some(entry) => {
                if entry.id != distro.id {
                    entry.id = distro.id.clone();
                    entry.listed = false;
                    entry.running = false;
                    entry.live = None;
                    entry.probe_failure = None;
                    entry.probe_failed_at = None;
                }
            }
            None => {
                let last_known = state.persisted.get(&distro.registration).cloned();
                state.entries.insert(
                    distro.registration.clone(),
                    EntryState {
                        id: distro.id.clone(),
                        listed: false,
                        running: false,
                        last_known,
                        live: None,
                        probe_failure: None,
                        probe_failed_at: None,
                    },
                );
            }
        }
    }
    dirty
}

fn build_snapshot(state: &MonitorState, regs: &[RegisteredDistro]) -> WslSnapshot {
    let mut distributions = Vec::with_capacity(regs.len());
    for distro in regs {
        let Some(entry) = state.entries.get(&distro.registration) else {
            continue;
        };
        let (run_state, reason) = if state.last_list.is_none() {
            (WslRunState::Unknown, Some(WslReason::NotListedYet))
        } else if !state.last_list_ok {
            (
                WslRunState::Unknown,
                Some(state.list_failure.unwrap_or(WslReason::ListFailed)),
            )
        } else if !entry.listed {
            (WslRunState::Unknown, Some(WslReason::NotListedYet))
        } else if entry.running {
            if entry.live.is_some() {
                (WslRunState::Running, None)
            } else {
                (
                    WslRunState::Running,
                    Some(entry.probe_failure.unwrap_or(WslReason::ProbePending)),
                )
            }
        } else {
            (WslRunState::Stopped, Some(WslReason::NotRunning))
        };
        let live = if run_state == WslRunState::Running && reason.is_none() {
            entry.live.clone()
        } else {
            None
        };
        distributions.push(WslDistroStatus {
            registration: distro.registration.clone(),
            id: distro.id.clone(),
            state: run_state,
            reason,
            live,
            last_known: entry.last_known.clone(),
        });
    }
    WslSnapshot { distributions }
}

/// Errors from a fresh-running probe helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningProbeError {
    InvalidDistro,
    NotRegistered,
    ListTimedOut,
    ListFailed,
    NotRunning,
    ProbeTimedOut,
    ProbeFailed,
    ProbeInvalid,
    Unavailable,
}

impl RunningProbeError {
    /// The safe status reason for this failure, when applicable.
    pub fn reason(self) -> Option<WslReason> {
        match self {
            Self::InvalidDistro | Self::NotRegistered | Self::Unavailable => None,
            Self::ListTimedOut => Some(WslReason::ListTimedOut),
            Self::ListFailed => Some(WslReason::ListFailed),
            Self::NotRunning => Some(WslReason::NotRunning),
            Self::ProbeTimedOut => Some(WslReason::ProbeTimedOut),
            Self::ProbeFailed => Some(WslReason::ProbeFailed),
            Self::ProbeInvalid => Some(WslReason::ProbeInvalid),
        }
    }
}

/// Probe one registered distribution after a fresh authoritative
/// `wsl.exe -l --running -q` lists it as running. The list runs first with
/// its 10 second bound; a stopped, unlisted or failed-list distribution runs
/// no probe shell. Only a listed-running distribution is probed once (30
/// second bound) with the fixed script. The accepted race between the fresh
/// list and the probe is not hidden. This helper never touches a share or
/// client files, and does not write the last-seen cache.
pub fn probe_running_registered(
    distro: &str,
    registered: &[RegisteredDistro],
    runner: &dyn WslRunner,
) -> Result<WslProbe, RunningProbeError> {
    if !valid_distro_id(distro) {
        return Err(RunningProbeError::InvalidDistro);
    }
    let regs = normalized_registered(registered);
    if !regs.iter().any(|entry| entry.id == distro) {
        return Err(RunningProbeError::NotRegistered);
    }
    let list = runner
        .run(&WslCommand::ListRunning, list_limits())
        .map_err(|error| match error {
            WslRunError::Timeout => RunningProbeError::ListTimedOut,
            _ => RunningProbeError::ListFailed,
        })?;
    if !parse_running_list(&list).iter().any(|name| name == distro) {
        return Err(RunningProbeError::NotRunning);
    }
    let bytes = runner
        .run(
            &WslCommand::Probe {
                distro: distro.to_owned(),
            },
            probe_limits(),
        )
        .map_err(|error| match error {
            WslRunError::Timeout => RunningProbeError::ProbeTimedOut,
            _ => RunningProbeError::ProbeFailed,
        })?;
    parse_probe_output(&bytes).map_err(|_| RunningProbeError::ProbeInvalid)
}

/// Production fresh-list-then-probe helper. Reads the registry first so zero
/// registrations never run `wsl.exe`; only a registered distribution that a
/// fresh running list names is probed. Off Windows it returns `Unavailable`.
pub fn probe_running(distro: &str) -> Result<WslProbe, RunningProbeError> {
    if !valid_distro_id(distro) {
        return Err(RunningProbeError::InvalidDistro);
    }
    #[cfg(windows)]
    {
        let registered =
            crate::install::wsl_registered_distros().map_err(|_| RunningProbeError::Unavailable)?;
        probe_running_registered(distro, &registered, &ProcessRunner)
    }
    #[cfg(not(windows))]
    {
        Err(RunningProbeError::Unavailable)
    }
}

/// An authoritative `wsl.exe -l --running -q` result that named one chosen
/// distribution as running, timestamped on the monitor's monotonic clock.
///
/// Backend code that is about to do a passive share or configuration read can
/// hold this confirmation and call [`recheck_running`] (or check
/// [`is_fresh`](Self::is_fresh) with the current monotonic instant) immediately
/// before that read. A confirmation is good for at most [`RUNNING_MAX_AGE`]
/// (3 seconds); after that a fresh list must be read again. This type is not a
/// write proof: writes still require an explicit [`action::probe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningObservation {
    distro: String,
    observed_at: Instant,
}

impl RunningObservation {
    /// The exact sanitized distribution id the list named.
    pub fn distro(&self) -> &str {
        &self.distro
    }

    /// Monotonic instant at which the authoritative list answered.
    pub fn observed_at(&self) -> Instant {
        self.observed_at
    }

    /// True while `now` is no more than [`RUNNING_MAX_AGE`] after the list
    /// answered. Uses the monotonic clock only.
    pub fn is_fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.observed_at) <= RUNNING_MAX_AGE
    }

    /// True only when this observation is still fresh and was for `distro`.
    pub fn permits(&self, distro: &str, now: Instant) -> bool {
        self.distro == distro && self.is_fresh(now)
    }
}

/// Errors from a running confirmation or its recheck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningCheckError {
    InvalidDistro,
    NotRegistered,
    ListTimedOut,
    ListFailed,
    NotRunning,
    Unavailable,
}

impl RunningCheckError {
    /// The safe status reason for this failure, when applicable.
    pub fn reason(self) -> Option<WslReason> {
        match self {
            Self::InvalidDistro | Self::NotRegistered | Self::Unavailable => None,
            Self::ListTimedOut => Some(WslReason::ListTimedOut),
            Self::ListFailed => Some(WslReason::ListFailed),
            Self::NotRunning => Some(WslReason::NotRunning),
        }
    }
}

/// Run one authoritative, non-starting `wsl.exe -l --running -q` and require
/// `distro` to be registered and listed running. Never probes, never runs
/// `-d`, never touches a share. With no usable registration no process runs.
/// The returned observation is fresh for [`RUNNING_MAX_AGE`] from the
/// monotonic instant after the list answered.
pub fn check_running(
    distro: &str,
    registered: &[RegisteredDistro],
    runner: &dyn WslRunner,
    clock: &dyn WslClock,
) -> Result<RunningObservation, RunningCheckError> {
    if !valid_distro_id(distro) {
        return Err(RunningCheckError::InvalidDistro);
    }
    let regs = normalized_registered(registered);
    if !regs.iter().any(|entry| entry.id == distro) {
        return Err(RunningCheckError::NotRegistered);
    }
    let bytes = runner
        .run(&WslCommand::ListRunning, list_limits())
        .map_err(|error| match error {
            WslRunError::Timeout => RunningCheckError::ListTimedOut,
            _ => RunningCheckError::ListFailed,
        })?;
    let observed_at = clock.now();
    if !parse_running_list(&bytes).iter().any(|name| name == distro) {
        return Err(RunningCheckError::NotRunning);
    }
    Ok(RunningObservation {
        distro: distro.to_owned(),
        observed_at,
    })
}

/// Recheck a running observation before a passive share or configuration
/// read. While the observation is still fresh for the same registered
/// distribution, no process runs and the same observation is returned.
/// Once stale, one authoritative running list is read again; a failed list
/// or a distribution no longer listed returns the matching error and no
/// process is run inside the distribution.
pub fn recheck_running(
    observation: &RunningObservation,
    registered: &[RegisteredDistro],
    runner: &dyn WslRunner,
    clock: &dyn WslClock,
) -> Result<RunningObservation, RunningCheckError> {
    if !valid_distro_id(&observation.distro) {
        return Err(RunningCheckError::InvalidDistro);
    }
    let regs = normalized_registered(registered);
    if !regs.iter().any(|entry| entry.id == observation.distro) {
        return Err(RunningCheckError::NotRegistered);
    }
    let now = clock.now();
    if observation.is_fresh(now) {
        return Ok(observation.clone());
    }
    check_running(&observation.distro, &regs, runner, clock)
}

/// Production running confirmation for backend passive reads: reads the
/// registry (zero registrations never run `wsl.exe`) and runs one
/// authoritative running list against `ProcessRunner`/`SystemClock`. Never
/// probes or touches a share. Off Windows it returns `Unavailable`.
pub fn observe_running(distro: &str) -> Result<RunningObservation, RunningCheckError> {
    if !valid_distro_id(distro) {
        return Err(RunningCheckError::InvalidDistro);
    }
    #[cfg(windows)]
    {
        let registered =
            crate::install::wsl_registered_distros().map_err(|_| RunningCheckError::Unavailable)?;
        check_running(distro, &registered, &ProcessRunner, &SystemClock)
    }
    #[cfg(not(windows))]
    {
        Err(RunningCheckError::Unavailable)
    }
}

/// Explicit-start action API, only for a user-requested Replace or Undo on a
/// stopped distribution. Detection, status, snapshot and export never call it.
pub mod action {
    use super::*;

    /// Result of the action-only probe: fresh context plus runtime status.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ActionProbe {
        /// Sanitized exact registered distribution id.
        pub distro: String,
        /// Fresh probe captured after the user-requested start.
        pub probe: WslProbe,
        /// Runtime status after the probe answered: running.
        pub runtime: WslRunState,
        /// Whether the non-starting list said it was already running before
        /// the probe; `None` when that list could not be read.
        pub was_running: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ActionError {
        InvalidDistro,
        NotRegistered,
        Unavailable,
        ProbeTimedOut,
        ProbeFailed,
        ProbeInvalid,
    }

    /// Probe one registered distribution, starting it if it is stopped. Only
    /// call this after the user explicitly chose Replace/Undo for this scope.
    pub fn probe_registered(
        distro: &str,
        registered: &[RegisteredDistro],
        runner: &dyn WslRunner,
    ) -> Result<ActionProbe, ActionError> {
        if !valid_distro_id(distro) {
            return Err(ActionError::InvalidDistro);
        }
        let regs = normalized_registered(registered);
        if !regs.iter().any(|entry| entry.id == distro) {
            return Err(ActionError::NotRegistered);
        }
        let was_running = match runner.run(&WslCommand::ListRunning, list_limits()) {
            Ok(bytes) => Some(parse_running_list(&bytes).iter().any(|name| name == distro)),
            Err(_) => None,
        };
        let bytes = runner
            .run(
                &WslCommand::Probe {
                    distro: distro.to_owned(),
                },
                probe_limits(),
            )
            .map_err(|error| match error {
                WslRunError::Timeout => ActionError::ProbeTimedOut,
                _ => ActionError::ProbeFailed,
            })?;
        let probe = parse_probe_output(&bytes).map_err(|_| ActionError::ProbeInvalid)?;
        Ok(ActionProbe {
            distro: distro.to_owned(),
            probe,
            runtime: WslRunState::Running,
            was_running,
        })
    }

    /// Production action probe for a registered distribution. Returns
    /// `NotRegistered` for an unregistered id without running `wsl.exe`.
    pub fn probe(distro: &str) -> Result<ActionProbe, ActionError> {
        #[cfg(windows)]
        {
            let registered =
                crate::install::wsl_registered_distros().map_err(|_| ActionError::Unavailable)?;
            let result = probe_registered(distro, &registered, &ProcessRunner)?;
            production_monitor().record_action_probe(&registered, &result);
            Ok(result)
        }
        #[cfg(not(windows))]
        {
            let _ = distro;
            Err(ActionError::Unavailable)
        }
    }
}

/// The process-wide non-starting monitor used by status/detection on Windows.
pub fn production_monitor() -> &'static WslMonitor {
    static MONITOR: OnceLock<WslMonitor> = OnceLock::new();
    MONITOR.get_or_init(|| {
        WslMonitor::new(
            Arc::new(ProcessRunner),
            Arc::new(FileLastSeen::app_state()),
            Arc::new(SystemClock),
            true,
        )
    })
}

/// Non-blocking production snapshot for the registered WSL2 distributions:
/// returns the cache and lets at most one background discovery cycle run when
/// the running list is stale. Never waits for `wsl.exe`.
pub fn production_status(registered: &[RegisteredDistro]) -> WslSnapshot {
    production_monitor().snapshot(registered)
}

/// Synchronous production discovery for the registered WSL2 distributions:
/// completes one bounded cycle on the process-wide monitor. Bounds are the
/// list's 10 seconds, at most one 30 second probe per distribution a fresh
/// list names running, and a 10 second list recheck when stale. Runs no
/// `wsl.exe` when there are no registered distributions. Use this for a cold
/// CLI status so it returns actual rows instead of an empty pre-refresh
/// snapshot; the window keeps [`production_status`].
pub fn production_detect(registered: &[RegisteredDistro]) -> WslSnapshot {
    production_monitor().refresh(registered)
}

/// Why the public non-starting status could not read the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslStatusError {
    PermissionDenied,
    Unavailable,
    Unsupported,
}

#[cfg(windows)]
fn registered_wsl() -> Result<Vec<RegisteredDistro>, WslStatusError> {
    crate::install::wsl_registered_distros().map_err(|error| match error {
        crate::install::EvidenceError::PermissionDenied => WslStatusError::PermissionDenied,
        crate::install::EvidenceError::Unavailable => WslStatusError::Unavailable,
    })
}

/// Public non-blocking status for the window: reads the registry itself, then
/// returns the cached snapshot and starts at most one background discovery
/// cycle when stale. It never waits for `wsl.exe` and runs no `wsl.exe` at all
/// when there are no WSL2 registrations. A background or explicit cycle probes
/// only distributions a fresh successful running list names. Use
/// [`WslDistroStatus::stopped_reason`] and
/// [`WslDistroStatus::retained_clients`] for stopped display; never use
/// `last_known` or passive `live` for a write.
pub fn status() -> Result<WslSnapshot, WslStatusError> {
    #[cfg(windows)]
    {
        let registered = registered_wsl()?;
        Ok(production_status(&registered))
    }
    #[cfg(not(windows))]
    {
        Ok(WslSnapshot {
            distributions: Vec::new(),
        })
    }
}

/// Public synchronous status/detection flavor for a cold CLI `status`: reads
/// the registry itself and completes one bounded discovery cycle (list 10s,
/// each listed-running distribution probed at most once with 30s, stale list
/// rechecks 10s each). No background thread is involved. With no registered
/// distributions no `wsl.exe` process runs. Never starts a distribution the
/// running list does not name; never opens a share; list failure or a stopped
/// distribution runs no shell.
pub fn status_blocking() -> Result<WslSnapshot, WslStatusError> {
    #[cfg(windows)]
    {
        let registered = registered_wsl()?;
        Ok(production_detect(&registered))
    }
    #[cfg(not(windows))]
    {
        Ok(WslSnapshot {
            distributions: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::mpsc;

    type ProbeQueues = BTreeMap<String, VecDeque<Result<Vec<u8>, WslRunError>>>;

    struct MockRunner {
        calls: Mutex<Vec<(WslCommand, WslLimits)>>,
        list: Mutex<VecDeque<Result<Vec<u8>, WslRunError>>>,
        probes: Mutex<ProbeQueues>,
        gate: Option<MockGate>,
        probe_advance: Mutex<Option<(Arc<FakeClock>, Duration)>>,
        list_advance: Mutex<Option<(Arc<FakeClock>, Duration)>>,
    }

    struct MockGate {
        entered: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl MockRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                list: Mutex::new(VecDeque::new()),
                probes: Mutex::new(BTreeMap::new()),
                gate: None,
                probe_advance: Mutex::new(None),
                list_advance: Mutex::new(None),
            }
        }

        fn list_results(self, results: Vec<Result<Vec<u8>, WslRunError>>) -> Self {
            *self.list.lock().unwrap() = results.into();
            self
        }

        fn probe_results(self, distro: &str, results: Vec<Result<Vec<u8>, WslRunError>>) -> Self {
            self.probes
                .lock()
                .unwrap()
                .insert(distro.to_owned(), results.into());
            self
        }

        /// Simulate a probe that takes long enough to make the running list
        /// stale before the next probe: advance the fake monotonic clock on
        /// every probe call.
        fn advance_clock_on_probe(self, clock: Arc<FakeClock>, duration: Duration) -> Self {
            *self.probe_advance.lock().unwrap() = Some((clock, duration));
            self
        }

        /// Simulate a slow `wsl -l --running -q` answer.
        fn advance_clock_on_list(self, clock: Arc<FakeClock>, duration: Duration) -> Self {
            *self.list_advance.lock().unwrap() = Some((clock, duration));
            self
        }

        fn calls(&self) -> Vec<(WslCommand, WslLimits)> {
            self.calls.lock().unwrap().clone()
        }

        fn probe_count(&self) -> usize {
            self.calls()
                .iter()
                .filter(|(command, _)| matches!(command, WslCommand::Probe { .. }))
                .count()
        }

        fn list_count(&self) -> usize {
            self.calls()
                .iter()
                .filter(|(command, _)| matches!(command, WslCommand::ListRunning))
                .count()
        }
    }

    impl WslRunner for MockRunner {
        fn run(&self, command: &WslCommand, limits: WslLimits) -> Result<Vec<u8>, WslRunError> {
            self.calls.lock().unwrap().push((command.clone(), limits));
            match command {
                WslCommand::ListRunning => {
                    if let Some(gate) = &self.gate {
                        let sender = gate.entered.lock().unwrap().take();
                        let receiver = gate.release.lock().unwrap().take();
                        if let Some(sender) = sender {
                            let _ = sender.send(());
                        }
                        if let Some(receiver) = receiver {
                            let _ = receiver.recv_timeout(Duration::from_secs(5));
                        }
                    }
                    if let Some((clock, duration)) = self.list_advance.lock().unwrap().clone() {
                        clock.advance(duration);
                    }
                    self.list
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| Ok(b"".to_vec()))
                }
                WslCommand::Probe { distro } => {
                    if let Some((clock, duration)) = self.probe_advance.lock().unwrap().clone() {
                        clock.advance(duration);
                    }
                    self.probes
                        .lock()
                        .unwrap()
                        .get_mut(distro)
                        .and_then(|queue| queue.pop_front())
                        .unwrap_or(Err(WslRunError::Failed))
                }
            }
        }
    }

    struct FakeClock {
        now: Mutex<Instant>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                now: Mutex::new(Instant::now()),
            }
        }

        fn advance(&self, duration: Duration) {
            let mut now = self.now.lock().unwrap();
            *now += duration;
        }
    }

    impl WslClock for FakeClock {
        fn now(&self) -> Instant {
            *self.now.lock().unwrap()
        }
    }

    const GUID_A: &str = "{11111111-1111-1111-1111-111111111111}";
    const GUID_B: &str = "{22222222-2222-2222-2222-222222222222}";
    const GUID_C: &str = "{33333333-3333-3333-3333-333333333333}";

    fn registered(entries: &[(&str, &str)]) -> Vec<RegisteredDistro> {
        entries
            .iter()
            .map(|(guid, id)| RegisteredDistro::new(*guid, *id).unwrap())
            .collect()
    }

    fn line(kind: &str, rest: &str) -> String {
        format!("{kind}\t{rest}\n")
    }

    fn mountinfo_root_line() -> String {
        "1095 920 8:64 / / rw,relatime - ext4 /dev/sde rw,discard,errors=remount-ro,data=ordered"
            .to_owned()
    }

    fn mountinfo_drive_line(id: u32, linux: &str, drive: char) -> String {
        format!(
            r"{id} 1095 0:{id} / {linux} rw,noatime - 9p {drive}:\134 rw,dirsync,aname=drvfs;path={drive}:\;uid=1000;gid=1000;symlinkroot=/mnt/,mmap,access=client,msize=65536,trans=fd,rfd=8,wfd=8"
        )
    }

    fn sample_probe_output(
        home: &str,
        overrides: &[(&str, &str)],
        mounts: &[(&str, &str)],
        commands: &[(&str, &str)],
    ) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(&line("home", home));
        let home_resolved = overrides
            .iter()
            .find(|(key, _)| *key == "@home_resolved")
            .map(|(_, value)| *value)
            .unwrap_or(home);
        out.push_str(&line("home_resolved", home_resolved));
        for relative in PROBE_PATHS {
            if let Some((_, value)) = overrides.iter().find(|(key, _)| key == relative) {
                out.push_str(&line("path", &format!("{relative}\t{value}")));
            } else {
                out.push_str(&line(
                    "path",
                    &format!("{relative}\t0\tmissing\t0\t{home}/{relative}"),
                ));
            }
        }
        out.push_str(&line("mi", &mountinfo_root_line()));
        for (index, (linux, drive)) in mounts.iter().enumerate() {
            let letter = drive
                .chars()
                .next()
                .filter(|ch| ch.is_ascii_alphabetic())
                .unwrap_or('C')
                .to_ascii_uppercase();
            out.push_str(&line(
                "mi",
                &mountinfo_drive_line(1200 + index as u32, linux, letter),
            ));
        }
        for (name, location) in commands {
            out.push_str(&line("cmd", &format!("{name}\t{location}")));
        }
        out.push_str(&line("ok", "1"));
        out.into_bytes()
    }

    /// Build a probe output with explicit fixture mountinfo lines (one per
    /// element) so mount layout proofs are exercised with WSL2-shaped data.
    fn mountinfo_probe_output(
        home: &str,
        overrides: &[(&str, &str)],
        mountinfo: &[&str],
        commands: &[(&str, &str)],
    ) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(&line("home", home));
        let home_resolved = overrides
            .iter()
            .find(|(key, _)| *key == "@home_resolved")
            .map(|(_, value)| *value)
            .unwrap_or(home);
        out.push_str(&line("home_resolved", home_resolved));
        for relative in PROBE_PATHS {
            if let Some((_, value)) = overrides.iter().find(|(key, _)| key == relative) {
                out.push_str(&line("path", &format!("{relative}\t{value}")));
            } else {
                out.push_str(&line(
                    "path",
                    &format!("{relative}\t0\tmissing\t0\t{home}/{relative}"),
                ));
            }
        }
        for mount in mountinfo {
            out.push_str(&line("mi", mount));
        }
        for (name, location) in commands {
            out.push_str(&line("cmd", &format!("{name}\t{location}")));
        }
        out.push_str(&line("ok", "1"));
        out.into_bytes()
    }

    // Real WSL2 `/proc/self/mountinfo` shapes: an ext4 root on a block
    // device, pseudo filesystems, 9p drvfs whole-drive mounts with escaped
    // sources and raw `aname=drvfs;path=C:\;...` super options, WSL tooling
    // 9p mounts, and Docker Desktop's 9p mount whose super options carry an
    // unescaped space (upstream report: prometheus/procfs#872).
    const MI_ROOT: &str =
        r"1095 920 8:64 / / rw,relatime - ext4 /dev/sde rw,discard,errors=remount-ro,data=ordered";
    const MI_MNT_WSL: &str = r"1096 1095 0:18 / /mnt/wsl rw,relatime shared:1 - tmpfs tmpfs rw";
    const MI_PROC: &str = r"1404 1095 0:176 / /proc rw,nosuid,nodev,noexec,noatime - proc proc rw";
    const MI_WSL_LIB: &str = r"1413 1095 0:184 / /usr/lib/wsl/lib ro,nosuid,nodev,noatime - 9p lib ro,dirsync,aname=lib;fmask=222;dmask=222,mmap,access=client,msize=65536,trans=fd,rfd=4,wfd=4";
    const MI_MNT_C: &str = r"1517 1095 0:185 / /mnt/c rw,noatime - 9p C:\134 rw,dirsync,aname=drvfs;path=C:\;uid=1000;gid=1001;symlinkroot=/mnt/,mmap,access=client,msize=65536,trans=fd,rfd=8,wfd=8";
    const MI_MNT_D: &str = r"1518 1095 0:186 / /mnt/d rw,noatime - 9p D:\134 rw,dirsync,aname=drvfs;path=D:\;uid=1000;gid=1001;symlinkroot=/mnt/,mmap,access=client,msize=65536,trans=fd,rfd=8,wfd=8";
    const MI_DOCKER_HOST: &str = r"3196 80 0:172 / /Docker/host rw,noatime - 9p C:\134Program\040Files\134Docker\134Docker\134resources rw,aname=drvfs;path=C:\Program Files\Docker\Docker\resources;symlinkroot=/mnt/,cache=5,access=client,msize=65536,trans=fd,rfd=3,wfd=3";

    #[test]
    fn mountinfo_proves_standard_drivefs_and_refuses_bind_or_nested_subtrees() {
        let output = mountinfo_probe_output(
            "/home/me",
            &[],
            &[
                MI_ROOT,
                MI_MNT_WSL,
                MI_PROC,
                MI_WSL_LIB,
                MI_MNT_C,
                MI_MNT_D,
                MI_DOCKER_HOST,
            ],
            &[],
        );
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe
                .windows_path("/mnt/c/Users/me/.codex/config.toml")
                .as_deref(),
            Some(r"C:\Users\me\.codex\config.toml")
        );
        assert_eq!(
            probe.windows_path("/mnt/d/keys").as_deref(),
            Some(r"D:\keys")
        );
        assert_eq!(probe.windows_path("/home/me/.codex/config.toml"), None);
        assert_eq!(probe.windows_path("/usr/lib/wsl/lib/x"), None);
        assert_eq!(probe.windows_path("/Docker/host/x"), None);

        // A Windows subdirectory bind mount beneath a drive mount shadows the
        // drive prefix: the effective deepest mount is the bind, never C:.
        let bind = r"1700 1095 8:64 /home/me/proj /mnt/c/Users/me/.claude rw,relatime - ext4 /dev/sde rw,discard,errors=remount-ro,data=ordered";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, MI_MNT_C, bind], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/mnt/c/Users/me/.claude/settings.json"),
            None,
            "a bind mount beneath the drive prefix is not C:"
        );
        assert_eq!(
            probe
                .windows_path("/mnt/c/Users/me/other/config.toml")
                .as_deref(),
            Some(r"C:\Users\me\other\config.toml"),
            "paths outside the nested mount keep the verified drive mapping"
        );

        // A bind subset of a Windows drive (nonzero mount root) placed on the
        // distro side is not a whole-drive mapping and must not map to C:.
        let subset = r"1701 1095 0:185 /Users/me/proj /home/me/.claude rw,noatime - 9p C:\134 rw,dirsync,aname=drvfs;path=C:\;uid=1000;gid=1000;symlinkroot=/mnt/";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, MI_MNT_C, subset], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(probe.windows_path("/home/me/.claude/settings.json"), None);

        // A whole-drive 9p mount below the distro tree is a verified drive.
        let nested_drive = r"1702 1095 0:186 / /home/me/win rw,noatime - 9p D:\134 rw,dirsync,aname=drvfs;path=D:\;uid=1000;gid=1000;symlinkroot=/mnt/";
        let output =
            mountinfo_probe_output("/home/me", &[], &[MI_ROOT, MI_MNT_C, nested_drive], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/home/me/win/x/y.txt").as_deref(),
            Some(r"D:\x\y.txt")
        );

        // A nested non-drive filesystem beneath a distro path is unmapped.
        let tmpfs_home = r"1703 1095 0:18 / /home/me/.claude rw,relatime - tmpfs tmpfs rw";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, tmpfs_home], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(probe.windows_path("/home/me/.claude/settings.json"), None);
        assert_eq!(
            probe.windows_path("/home/me/.codex/config.toml"),
            None,
            "distro-internal paths still never map to a Windows drive"
        );
    }

    #[test]
    fn mountinfo_stacked_or_inconsistent_mounts_are_refused() {
        // Stacked mounts on one mount point are ambiguous: the effective
        // mount cannot be proven from one snapshot, so the prefix is refused.
        let stacked = r"1704 1095 0:200 / /mnt/c rw,relatime - tmpfs tmpfs rw";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, MI_MNT_C, stacked], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/mnt/c/Users/me/.codex/config.toml"),
            None
        );

        // Source and drvfs path must name the same whole drive.
        let mismatch = r"1705 1095 0:185 / /mnt/c rw,noatime - 9p C:\134 rw,dirsync,aname=drvfs;path=D:\;uid=1000;gid=1000;symlinkroot=/mnt/";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, mismatch], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/mnt/c/Users/me/.codex/config.toml"),
            None
        );

        // A subdirectory mount root (bind subset) is refused even when source
        // and options still spell the whole drive.
        let subset_root = r"1706 1095 0:185 /Users/me /mnt/c rw,noatime - 9p C:\134 rw,dirsync,aname=drvfs;path=C:\;uid=1000;gid=1000;symlinkroot=/mnt/";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, subset_root], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/mnt/c/Users/me/.codex/config.toml"),
            None
        );

        // `path=` must be the drive root, not a prefix of a longer path.
        let longer_path = r"1707 1095 0:185 / /mnt/c rw,noatime - 9p C:\134 rw,dirsync,aname=drvfs;path=C:\Users;uid=1000;gid=1000;symlinkroot=/mnt/";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, longer_path], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/mnt/c/Users/me/.codex/config.toml"),
            None
        );

        // A non-block root filesystem is not vetted distro root storage; the
        // probe still parses and verified whole-drive mounts still map.
        let tmpfs_root = r"1095 920 0:18 / / rw - tmpfs rootfs rw";
        let output = mountinfo_probe_output("/home/me", &[], &[tmpfs_root, MI_MNT_C], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/mnt/c/Users/me/x").as_deref(),
            Some(r"C:\Users\me\x")
        );

        // A WSL1 drvfs record (fstype `drvfs`, whole-drive source) is also a
        // legitimate whole-drive layout.
        let wsl1_drive = r"25 1095 0:30 / /mnt/e rw,noatime - drvfs E:\134 rw,noatime,uid=1000,gid=1000,metadata,umask=22,fmask=11";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, wsl1_drive], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(
            probe.windows_path("/mnt/e/tools").as_deref(),
            Some(r"E:\tools")
        );
    }

    #[test]
    fn mountinfo_framing_and_escapes_are_strict() {
        // A layout without a root mount record is unproven.
        let no_root = mountinfo_probe_output("/home/me", &[], &[MI_MNT_C], &[]);
        assert!(parse_probe_output(&no_root).is_err());

        for bad in [
            // Missing ` - ` separator, non-numeric ids and malformed device.
            r"1095 920 8:64 / / rw,relatime ext4 /dev/sde rw",
            r"abc 920 8:64 / / rw - ext4 /dev/sde rw",
            r"1095 x 8:64 / / rw - ext4 /dev/sde rw",
            r"1095 920 8 / / rw - ext4 /dev/sde rw",
            r"1095 920 8:64 / / rw - ext4 /dev/sde",
            r"1095 920 8:64 / / rw - ext4",
            // Relative, non-canonical, traversal or trailing-slash paths.
            r"1095 920 8:64 relative / rw - ext4 /dev/sde rw",
            r"1095 920 8:64 /../x / rw - ext4 /dev/sde rw",
            r"1095 920 8:64 / /mnt/c/ rw - ext4 /dev/sde rw",
            r"1095 920 8:64 / /mnt//c rw - ext4 /dev/sde rw",
            // Unknown or malformed octal escapes in escaped fields.
            r"1095 920 8:64 / /mnt/c\999 rw - ext4 /dev/sde rw",
            r"1095 920 8:64 / /mnt/c\04 rw - ext4 /dev/sde rw",
            r"1095 920 8:64 / /mnt/c rw - ext4 /dev/sde\999 rw",
            // Raw control characters never appear in a framed record.
            "1095 920 8:64 / /mnt/c\trw - ext4 /dev/sde rw",
        ] {
            let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, bad], &[]);
            assert!(
                parse_probe_output(&output).is_err(),
                "accepted malformed mountinfo line {bad:?}"
            );
        }

        // The fixed escaped forms decode to the real mount point and source.
        let spaced = r"1096 1095 8:64 / /mnt/My\040Drive rw - ext4 /dev/sde rw";
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, spaced], &[]);
        let probe = parse_probe_output(&output).unwrap();
        assert!(
            probe
                .mounts
                .iter()
                .any(|mount| mount.linux == "/mnt/My Drive")
        );

        // Oversized records and the script's overflow marker are rejected, so
        // a truncated mount table can never prove a layout.
        let oversized = format!(
            "1095 920 8:64 / /mnt/big rw - ext4 /dev/sde {}",
            "a".repeat(5000)
        );
        let output = mountinfo_probe_output("/home/me", &[], &[MI_ROOT, &oversized], &[]);
        assert!(parse_probe_output(&output).is_err());
        let mut overflow = mountinfo_probe_output("/home/me", &[], &[MI_ROOT], &[]);
        let marker = b"miover\t1\nok\t1\n";
        overflow.truncate(overflow.len() - b"ok\t1\n".len());
        overflow.extend_from_slice(marker);
        assert!(parse_probe_output(&overflow).is_err());
    }

    fn basic_probe() -> Vec<u8> {
        sample_probe_output(
            "/home/me",
            &[
                (".codex", "1\tdir\t1\t/mnt/c/Users/me/.codex"),
                (
                    ".codex/config.toml",
                    "1\tfile\t0\t/mnt/c/Users/me/.codex/config.toml",
                ),
                (".claude", "1\tdir\t1\t/opt/shared/claude"),
                (
                    ".claude/settings.json",
                    "1\tfile\t0\t/opt/shared/claude/settings.json",
                ),
                (".config/goose", "1\tdir\t0\t/home/me/.config/goose"),
            ],
            &[("/mnt/c", "C:")],
            &[
                ("claude", "/home/me/.local/bin/claude"),
                ("codex", "/usr/local/bin/codex"),
                // Windows npm shim on WSL's PATH is not the distribution's.
                ("pi", "/mnt/c/Users/me/AppData/Roaming/npm/pi"),
                ("dsh", "/home/me/.bun/bin/dsh"),
            ],
        )
    }

    fn test_monitor(
        runner: Arc<MockRunner>,
        store: Arc<dyn LastSeenStore>,
        clock: Arc<FakeClock>,
        auto_refresh: bool,
    ) -> WslMonitor {
        WslMonitor::new(runner, store, clock, auto_refresh)
    }

    #[test]
    fn empty_registry_runs_no_wsl_exe_and_evicts_cache() {
        let runner = Arc::new(MockRunner::new());
        let store = Arc::new(MemoryLastSeen::new(BTreeMap::from([(
            GUID_A.to_owned(),
            vec!["claude-code".to_owned()],
        )])));
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store.clone(), clock, true);
        let snapshot = monitor.refresh(&[]);
        assert!(snapshot.distributions.is_empty());
        assert!(
            runner.calls().is_empty(),
            "no wsl.exe for zero registrations"
        );
        assert!(store.entries().is_empty(), "unregistered GUID is evicted");
        let snapshot = monitor.snapshot(&[]);
        assert!(snapshot.distributions.is_empty());
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn invalid_registered_names_are_rejected_without_wsl_exe() {
        assert!(RegisteredDistro::new(GUID_A, "-Ubuntu").is_none());
        assert!(RegisteredDistro::new(GUID_A, "../Ubuntu").is_none());
        assert!(RegisteredDistro::new("bad guid", "Ubuntu").is_none());
        assert!(RegisteredDistro::new(GUID_A, "Ubuntu 24.04 LTS").is_some());
        let runner = Arc::new(MockRunner::new());
        let store = Arc::new(MemoryLastSeen::default());
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store, clock, false);
        let bad = vec![RegisteredDistro {
            registration: GUID_A.to_owned(),
            id: "../Ubuntu".to_owned(),
        }];
        assert!(monitor.refresh(&bad).distributions.is_empty());
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn first_running_distro_is_probed_once_after_fresh_list_and_cache_updated() {
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
                .probe_results("Ubuntu", vec![Ok(basic_probe())]),
        );
        let store = Arc::new(MemoryLastSeen::default());
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store.clone(), clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);

        let snapshot = monitor.refresh(&regs);
        let status = snapshot.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, None);
        assert!(status.is_live());
        assert_eq!(status.stopped_reason(), None);
        let live = status.live.as_ref().expect("fresh discovery probe");
        assert_eq!(live.home, "/home/me");
        assert_eq!(live.home_resolved, "/home/me");
        assert_eq!(
            live.installed_clients(),
            vec!["claude-code", "codex", "deepseek-harness"]
        );
        assert_eq!(
            live.config_dir("codex").unwrap().resolved.as_deref(),
            Some("/mnt/c/Users/me/.codex")
        );
        assert!(live.config_dir("codex").unwrap().symlink);
        assert_eq!(
            live.config_dir("claude-code").unwrap().resolved.as_deref(),
            Some("/opt/shared/claude")
        );
        assert_eq!(
            live.windows_path("/mnt/c/Users/me/.codex/config.toml")
                .as_deref(),
            Some("C:\\Users\\me\\.codex\\config.toml")
        );
        assert_eq!(live.windows_path("/home/me/.codex/config.toml"), None);
        assert!(
            !live.commands.contains_key("pi"),
            "Windows drive command excluded"
        );
        assert_eq!(
            status.last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ])
        );

        // Exactly one authoritative list, one probe, with the agreed bounds.
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, WslCommand::ListRunning);
        assert_eq!(calls[0].1, list_limits());
        assert_eq!(calls[0].1.timeout, LIST_TIMEOUT);
        assert_eq!(calls[0].1.max_output, MAX_LIST_OUTPUT);
        assert_eq!(
            calls[1].0,
            WslCommand::Probe {
                distro: "Ubuntu".to_owned()
            }
        );
        assert_eq!(calls[1].1, probe_limits());
        assert_eq!(calls[1].1.timeout, PROBE_TIMEOUT);
        assert_eq!(calls[1].1.max_output, MAX_PROBE_OUTPUT);

        // Only client ids are cached, keyed by registration GUID.
        let entries = store.entries();
        assert_eq!(
            entries.get(GUID_A).unwrap(),
            &vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ]
        );
        assert_eq!(entries.len(), 1);
        for clients in entries.values() {
            for client in clients {
                assert!(!client.contains('/'));
                assert!(!client.contains('\\'));
                assert!(!client.contains("Ubuntu"));
            }
        }
    }

    #[test]
    fn running_claim_clears_on_list_failure_without_probing() {
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec()), Err(WslRunError::Timeout)])
                .probe_results("Ubuntu", vec![Ok(basic_probe())]),
        );
        let store = Arc::new(MemoryLastSeen::new(BTreeMap::from([(
            GUID_A.to_owned(),
            vec!["claude-code".to_owned()],
        )])));
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store, clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let running = monitor.refresh(&regs);
        assert_eq!(
            running.status("Ubuntu").unwrap().state,
            WslRunState::Running
        );
        assert!(running.status("Ubuntu").unwrap().is_live());
        assert_eq!(runner.probe_count(), 1);
        let unknown = monitor.refresh(&regs);
        let status = unknown.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Unknown);
        assert_eq!(status.reason, Some(WslReason::ListTimedOut));
        assert!(status.live.is_none());
        assert_eq!(
            status.last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ]),
            "last-known reflects the freshest successful probe"
        );
        assert_eq!(runner.list_count(), 2);
        assert_eq!(runner.probe_count(), 1, "list failure never probes");
    }

    #[test]
    fn list_timeout_skips_round_and_retries_only_later() {
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Err(WslRunError::Timeout), Ok(b"Ubuntu\n".to_vec())])
                .probe_results("Ubuntu", vec![Ok(basic_probe())]),
        );
        let store = Arc::new(MemoryLastSeen::new(BTreeMap::from([(
            GUID_A.to_owned(),
            vec!["codex".to_owned()],
        )])));
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store, clock.clone(), false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let snapshot = monitor.refresh(&regs);
        let status = snapshot.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Unknown);
        assert_eq!(status.reason, Some(WslReason::ListTimedOut));
        assert!(status.live.is_none());
        assert_eq!(status.last_known, Some(vec!["codex".to_owned()]));
        assert_eq!(runner.list_count(), 1);
        assert_eq!(runner.probe_count(), 0);
        assert!(
            !monitor.needs_refresh(&regs),
            "no immediate retry while hung"
        );
        clock.advance(LIST_RETRY_AFTER_FAIL + Duration::from_secs(1));
        assert!(monitor.needs_refresh(&regs));
        let snapshot = monitor.refresh(&regs);
        let status = snapshot.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, None);
        assert!(status.is_live());
        assert_eq!(runner.list_count(), 2);
        assert_eq!(runner.probe_count(), 1, "recovered list probes once");
    }

    #[test]
    fn list_failures_never_probe_and_keep_last_known() {
        for error in [
            WslRunError::Failed,
            WslRunError::OutputTooLarge,
            WslRunError::Unavailable,
        ] {
            let runner = Arc::new(MockRunner::new().list_results(vec![Err(error)]));
            let store = Arc::new(MemoryLastSeen::new(BTreeMap::from([(
                GUID_A.to_owned(),
                vec!["claude-code".to_owned()],
            )])));
            let clock = Arc::new(FakeClock::new());
            let monitor = test_monitor(runner.clone(), store, clock, false);
            let snapshot = monitor.refresh(&registered(&[(GUID_A, "Ubuntu")]));
            let status = snapshot.status("Ubuntu").unwrap();
            assert_eq!(status.state, WslRunState::Unknown);
            assert_eq!(status.reason, Some(WslReason::ListFailed));
            assert!(!status.is_live());
            assert!(status.live.is_none());
            assert_eq!(status.last_known, Some(vec!["claude-code".to_owned()]));
            assert_eq!(runner.list_count(), 1);
            assert_eq!(runner.probe_count(), 0);
            assert!(!WslReason::ListFailed.message().contains("Ubuntu"));
        }
    }

    #[test]
    fn freshness_window_is_three_seconds_and_stale_cycle_rechecks_list() {
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec()), Ok(b"".to_vec())])
                .probe_results("Ubuntu", vec![Ok(basic_probe()), Ok(basic_probe())]),
        );
        let store = Arc::new(MemoryLastSeen::default());
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store, clock.clone(), false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);

        let first = monitor.refresh(&regs);
        assert!(first.status("Ubuntu").unwrap().is_live());
        assert_eq!(runner.list_count(), 1);
        assert_eq!(runner.probe_count(), 1);

        clock.advance(RUNNING_MAX_AGE - Duration::from_millis(1));
        assert!(!monitor.needs_refresh(&regs), "fresh within three seconds");
        clock.advance(Duration::from_millis(2));
        assert!(monitor.needs_refresh(&regs), "stale after three seconds");

        // The stale cycle re-lists before doing anything; the list now says
        // stopped, so no probe runs and the fresh live proof is cleared.
        let stale = monitor.refresh(&regs);
        let status = stale.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Stopped);
        assert_eq!(status.reason, Some(WslReason::NotRunning));
        assert!(status.live.is_none());
        assert_eq!(
            status.last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ])
        );
        assert_eq!(runner.list_count(), 2);
        assert_eq!(runner.probe_count(), 1, "stopped distro is never probed");
    }

    #[test]
    fn stopped_transition_clears_live_and_restart_probes_again_with_accurate_cache() {
        let codex_only =
            sample_probe_output("/home/me", &[], &[], &[("codex", "/usr/local/bin/codex")]);
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![
                    Ok(b"Ubuntu\n".to_vec()),
                    Ok(b"".to_vec()),
                    Ok(b"Ubuntu\n".to_vec()),
                ])
                .probe_results("Ubuntu", vec![Ok(basic_probe()), Ok(codex_only)]),
        );
        let store = Arc::new(MemoryLastSeen::default());
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store.clone(), clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);

        let running = monitor.refresh(&regs);
        assert!(running.status("Ubuntu").unwrap().is_live());
        assert_eq!(
            store.entries().get(GUID_A).unwrap(),
            &vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ]
        );

        let stopped = monitor.refresh(&regs);
        let status = stopped.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Stopped);
        assert_eq!(status.reason, Some(WslReason::NotRunning));
        assert_eq!(status.stopped_reason(), Some(STOPPED_MESSAGE));
        assert!(status.live.is_none());
        assert_eq!(
            status.last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ])
        );
        assert_eq!(runner.probe_count(), 1);
        assert_eq!(runner.list_count(), 2);

        let restarted = monitor.refresh(&regs);
        let status = restarted.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, None);
        assert!(status.is_live());
        assert_eq!(runner.probe_count(), 2, "restart asks the distro again");
        assert_eq!(
            status.last_known,
            Some(vec!["codex".to_owned()]),
            "last-known is replaced by the newest successful probe"
        );
        assert_eq!(
            store.entries().get(GUID_A).unwrap(),
            &vec!["codex".to_owned()],
            "old clients are not kept when the distro no longer has them"
        );
    }

    #[test]
    fn slow_earlier_probe_forces_fresh_list_recheck_before_next_probe() {
        let clock = Arc::new(FakeClock::new());
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![
                    Ok(b"Ubuntu\nDebian\n".to_vec()),
                    Ok(b"Ubuntu\n".to_vec()),
                ])
                .probe_results("Ubuntu", vec![Ok(basic_probe())])
                .probe_results("Debian", vec![Ok(basic_probe())])
                .advance_clock_on_probe(clock.clone(), Duration::from_secs(4)),
        );
        let store = Arc::new(MemoryLastSeen::default());
        let monitor = test_monitor(runner.clone(), store.clone(), clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu"), (GUID_B, "Debian")]);

        let snapshot = monitor.refresh(&regs);
        // Ubuntu was probed from the initial fresh list. That probe made the
        // list stale, so Debian's turn re-listed; the fresh recheck omitted
        // Debian, so Debian was not probed and stayed stopped.
        let ubuntu = snapshot.status("Ubuntu").unwrap();
        assert_eq!(ubuntu.state, WslRunState::Running);
        assert!(ubuntu.is_live());
        let debian = snapshot.status("Debian").unwrap();
        assert_eq!(debian.state, WslRunState::Stopped);
        assert_eq!(debian.reason, Some(WslReason::NotRunning));
        assert!(debian.live.is_none());
        assert_eq!(runner.list_count(), 2);
        assert_eq!(runner.probe_count(), 1);
        let commands: Vec<WslCommand> = runner.calls().into_iter().map(|(c, _)| c).collect();
        assert_eq!(
            commands,
            vec![
                WslCommand::ListRunning,
                WslCommand::Probe {
                    distro: "Ubuntu".to_owned()
                },
                WslCommand::ListRunning,
            ],
            "recheck happens before any second probe; Debian was not listed"
        );
        assert!(
            !store.entries().contains_key(GUID_B),
            "stopped Debian was never probed or cached"
        );
    }

    #[test]
    fn recheck_after_slow_probe_probes_second_distro_when_still_listed() {
        let clock = Arc::new(FakeClock::new());
        let debian_codex =
            sample_probe_output("/home/deb", &[], &[], &[("codex", "/usr/bin/codex")]);
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![
                    Ok(b"Ubuntu\nDebian\n".to_vec()),
                    Ok(b"Ubuntu\nDebian\n".to_vec()),
                    Ok(b"Ubuntu\nDebian\n".to_vec()),
                ])
                .probe_results("Ubuntu", vec![Ok(basic_probe())])
                .probe_results("Debian", vec![Ok(debian_codex)])
                .advance_clock_on_probe(clock.clone(), Duration::from_secs(4)),
        );
        let store = Arc::new(MemoryLastSeen::default());
        let monitor = test_monitor(runner.clone(), store.clone(), clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu"), (GUID_B, "Debian")]);

        let snapshot = monitor.refresh(&regs);
        assert!(snapshot.status("Ubuntu").unwrap().is_live());
        let debian = snapshot.status("Debian").unwrap();
        assert_eq!(debian.state, WslRunState::Running);
        assert!(debian.is_live());
        assert_eq!(debian.live.as_ref().unwrap().home, "/home/deb");
        assert_eq!(runner.list_count(), 3);
        assert_eq!(runner.probe_count(), 2, "each live distro once per cycle");
        // Ubuntu probe, recheck list, Debian probe, final stale recheck list.
        let commands: Vec<WslCommand> = runner.calls().into_iter().map(|(c, _)| c).collect();
        assert_eq!(
            commands,
            vec![
                WslCommand::ListRunning,
                WslCommand::Probe {
                    distro: "Ubuntu".to_owned()
                },
                WslCommand::ListRunning,
                WslCommand::Probe {
                    distro: "Debian".to_owned()
                },
                WslCommand::ListRunning,
            ]
        );
        assert_eq!(
            store.entries().get(GUID_B).unwrap(),
            &vec!["codex".to_owned()]
        );
    }

    #[test]
    fn failed_recheck_after_slow_probe_stops_further_probes() {
        let clock = Arc::new(FakeClock::new());
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![
                    Ok(b"Ubuntu\nDebian\n".to_vec()),
                    Err(WslRunError::Timeout),
                ])
                .probe_results("Ubuntu", vec![Ok(basic_probe())])
                .probe_results("Debian", vec![Ok(basic_probe())])
                .advance_clock_on_probe(clock.clone(), Duration::from_secs(4)),
        );
        let store = Arc::new(MemoryLastSeen::default());
        let monitor = test_monitor(runner.clone(), store.clone(), clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu"), (GUID_B, "Debian")]);

        let snapshot = monitor.refresh(&regs);
        for distro in ["Ubuntu", "Debian"] {
            let status = snapshot.status(distro).unwrap();
            assert_eq!(status.state, WslRunState::Unknown);
            assert_eq!(status.reason, Some(WslReason::ListTimedOut));
            assert!(status.live.is_none());
        }
        assert_eq!(
            snapshot.status("Ubuntu").unwrap().last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ]),
            "the probe that did succeed updated last-known accurately"
        );
        assert_eq!(snapshot.status("Debian").unwrap().last_known, None);
        assert_eq!(runner.list_count(), 2);
        assert_eq!(
            runner.probe_count(),
            1,
            "failed recheck probes nothing else"
        );
        assert_eq!(
            store.entries().get(GUID_A).unwrap(),
            &vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ]
        );
        assert!(!store.entries().contains_key(GUID_B));
    }

    #[test]
    fn slow_final_probe_rechecks_list_before_returning_running_claim() {
        let clock = Arc::new(FakeClock::new());
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec()), Ok(b"".to_vec())])
                .probe_results("Ubuntu", vec![Ok(basic_probe())])
                .advance_clock_on_probe(clock.clone(), Duration::from_secs(4)),
        );
        let store = Arc::new(MemoryLastSeen::default());
        let monitor = test_monitor(runner.clone(), store, clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);

        let snapshot = monitor.refresh(&regs);
        let status = snapshot.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Stopped);
        assert_eq!(status.reason, Some(WslReason::NotRunning));
        assert!(
            status.live.is_none(),
            "a stale list cannot support a returned running proof"
        );
        assert_eq!(
            status.last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ])
        );
        assert_eq!(runner.list_count(), 2);
        assert_eq!(runner.probe_count(), 1);
    }

    #[test]
    fn probe_timeout_backs_off_then_retries_and_recovers() {
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![
                    Ok(b"Ubuntu\n".to_vec()),
                    Ok(b"Ubuntu\n".to_vec()),
                    Ok(b"Ubuntu\n".to_vec()),
                ])
                .probe_results("Ubuntu", vec![Err(WslRunError::Timeout), Ok(basic_probe())]),
        );
        let store = Arc::new(MemoryLastSeen::new(BTreeMap::from([(
            GUID_A.to_owned(),
            vec!["codex".to_owned()],
        )])));
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store, clock.clone(), false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);

        let timed_out = monitor.refresh(&regs);
        let status = timed_out.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, Some(WslReason::ProbeTimedOut));
        assert!(status.live.is_none());
        assert_eq!(status.last_known, Some(vec!["codex".to_owned()]));
        assert_eq!(runner.list_count(), 1);
        assert_eq!(runner.probe_count(), 1);

        clock.advance(RUNNING_MAX_AGE + Duration::from_millis(1));
        let backed_off = monitor.refresh(&regs);
        let status = backed_off.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, Some(WslReason::ProbeTimedOut));
        assert!(status.live.is_none());
        assert_eq!(runner.list_count(), 2);
        assert_eq!(runner.probe_count(), 1, "failed probe waits before retry");

        clock.advance(PROBE_RETRY + Duration::from_secs(1));
        let recovered = monitor.refresh(&regs);
        let status = recovered.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, None);
        assert!(status.is_live());
        assert_eq!(runner.list_count(), 3);
        assert_eq!(runner.probe_count(), 2);
        assert_eq!(
            status.last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ])
        );
    }

    #[test]
    fn probe_failures_are_safe_reasons_without_raw_stdout() {
        for (result, reason) in [
            (Err(WslRunError::Failed), WslReason::ProbeFailed),
            (Err(WslRunError::OutputTooLarge), WslReason::ProbeFailed),
            (Err(WslRunError::Unavailable), WslReason::ProbeFailed),
            (Ok(b"secret-output\n".to_vec()), WslReason::ProbeInvalid),
            (Ok(b"home\t/home/me\n".to_vec()), WslReason::ProbeInvalid),
        ] {
            let runner = Arc::new(
                MockRunner::new()
                    .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
                    .probe_results("Ubuntu", vec![result]),
            );
            let store = Arc::new(MemoryLastSeen::new(BTreeMap::from([(
                GUID_A.to_owned(),
                vec!["claude-code".to_owned()],
            )])));
            let clock = Arc::new(FakeClock::new());
            let monitor = test_monitor(runner.clone(), store, clock, false);
            let snapshot = monitor.refresh(&registered(&[(GUID_A, "Ubuntu")]));
            let status = snapshot.status("Ubuntu").unwrap();
            assert_eq!(status.state, WslRunState::Running);
            assert_eq!(status.reason, Some(reason));
            assert!(status.live.is_none());
            assert_eq!(status.last_known, Some(vec!["claude-code".to_owned()]));
            assert!(!reason.message().contains("secret-output"));
            assert!(!format!("{status:?}").contains("secret-output"));
            assert_eq!(runner.probe_count(), 1);
        }
    }

    #[test]
    fn action_probe_failures_are_safe_reasons_without_raw_stdout() {
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        for error in [
            WslRunError::Failed,
            WslRunError::OutputTooLarge,
            WslRunError::Unavailable,
        ] {
            let runner = Arc::new(MockRunner::new().probe_results("Ubuntu", vec![Err(error)]));
            assert_eq!(
                action::probe_registered("Ubuntu", &regs, runner.as_ref()),
                Err(action::ActionError::ProbeFailed)
            );
            assert_eq!(
                runner.probe_count(),
                1,
                "explicit action is the only probe caller"
            );
        }
        // Malformed/truncated stdout is ProbeInvalid and never echoed.
        let mut truncated = basic_probe();
        truncated.truncate(truncated.len() - 5);
        let runner = Arc::new(MockRunner::new().probe_results("Ubuntu", vec![Ok(truncated)]));
        assert_eq!(
            action::probe_registered("Ubuntu", &regs, runner.as_ref()),
            Err(action::ActionError::ProbeInvalid)
        );
        let runner = Arc::new(
            MockRunner::new().probe_results("Ubuntu", vec![Ok(b"secret-output\n".to_vec())]),
        );
        assert_eq!(
            action::probe_registered("Ubuntu", &regs, runner.as_ref()),
            Err(action::ActionError::ProbeInvalid)
        );
        assert!(!format!("{:?}", action::ActionError::ProbeInvalid).contains("secret-output"));
    }

    #[test]
    fn recycled_guids_are_evicted_not_distro_names() {
        let codex_only =
            sample_probe_output("/home/me", &[], &[], &[("codex", "/usr/local/bin/codex")]);
        let store = Arc::new(MemoryLastSeen::new(BTreeMap::from([
            (GUID_A.to_owned(), vec!["claude-code".to_owned()]),
            (GUID_B.to_owned(), vec!["codex".to_owned()]),
        ])));
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
                .probe_results("Ubuntu", vec![Ok(codex_only)]),
        );
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store.clone(), clock, false);
        // Same distro name Ubuntu, different registration GUID: the old
        // GUID's retained clients are evicted and never carried over; the
        // fresh probe caches only under the new GUID.
        let regs = registered(&[(GUID_C, "Ubuntu")]);
        let snapshot = monitor.refresh(&regs);
        let status = snapshot.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, None);
        assert!(status.is_live());
        assert_eq!(status.last_known, Some(vec!["codex".to_owned()]));
        let persisted = store.entries();
        assert!(!persisted.contains_key(GUID_A));
        assert!(!persisted.contains_key(GUID_B));
        assert_eq!(persisted.get(GUID_C).unwrap(), &vec!["codex".to_owned()]);
        assert_eq!(persisted.len(), 1);
        assert_eq!(runner.probe_count(), 1);
        assert_eq!(runner.list_count(), 1);
    }

    #[test]
    fn hosted_app_state_cache_stays_under_the_validated_hosted_core_state() {
        // Fixture-shaped hosted Windows Core state:
        // $RUNNER_TEMP/alloto-installed-smoke-XXXXXX/home/AppData/Local/Alloto/desktop.
        let core_state = PathBuf::from("alloto-installed-smoke-Ab12cd")
            .join("home")
            .join("AppData")
            .join("Local")
            .join("Alloto")
            .join("desktop");
        let path = hosted_app_state_path(&core_state);
        assert_eq!(path, core_state.join("wsl-last-seen.json"));
        assert_eq!(
            path.parent(),
            Some(core_state.as_path()),
            "the cache is a direct child of the validated hosted Core state"
        );

        // The file-store fixture seam reads and writes only inside that
        // synthetic directory, never a native Known Folder.
        let scratch = crate::setup::test_tempdir();
        let fixture_core = scratch
            .path()
            .join("home")
            .join("AppData")
            .join("Local")
            .join("Alloto")
            .join("desktop");
        let cache_path = hosted_app_state_path(&fixture_core);
        let store = FileLastSeen::at(cache_path.clone());
        store.save(&BTreeMap::from([(
            GUID_A.to_owned(),
            vec!["claude-code".to_owned()],
        )]));
        assert!(cache_path.is_file());
        assert_eq!(
            FileLastSeen::at(cache_path).load().get(GUID_A),
            Some(&vec!["claude-code".to_owned()])
        );
    }

    #[test]
    fn a_cache_saved_first_leaves_the_state_folder_usable_for_setup() {
        // Discovery runs before the first setup, so on a fresh profile the
        // cache is what creates the shared state folder.
        let scratch = crate::setup::test_tempdir();
        let state = scratch.path().join("Alloto").join("desktop");
        FileLastSeen::at(state.join("wsl-last-seen.json")).save(&BTreeMap::from([(
            GUID_A.to_owned(),
            vec!["claude-code".to_owned()],
        )]));
        assert!(state.join("wsl-last-seen.json").is_file());
        crate::setup::verify_private_directory(&state)
            .expect("the cache creates an owner-only state folder");
        crate::setup::SetupLock::acquire(&state, Vec::<PathBuf>::new())
            .expect("setup can lock the folder the cache created");
    }

    #[test]
    fn persisted_file_cache_is_written_by_successful_probe_without_paths_and_validated() {
        let directory = crate::setup::test_tempdir();
        let path: PathBuf = directory
            .path()
            .join("Alloto")
            .join("desktop")
            .join("wsl-last-seen.json");
        let store = Arc::new(FileLastSeen::at(path.clone()));
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let clock = Arc::new(FakeClock::new());
        // Cold with a stopped list: no cache file, no fabricated evidence.
        let stopped = Arc::new(MockRunner::new().list_results(vec![Ok(b"".to_vec())]));
        let monitor = test_monitor(stopped.clone(), store.clone(), clock.clone(), false);
        let cold = monitor.refresh(&regs);
        assert_eq!(cold.status("Ubuntu").unwrap().last_known, None);
        assert!(!path.exists(), "a stopped distro writes no cache");
        assert_eq!(stopped.probe_count(), 0);
        // A fresh running list followed by a successful probe updates the
        // minimal GUID cache with client ids only.
        let running = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
                .probe_results("Ubuntu", vec![Ok(basic_probe())]),
        );
        let monitor = test_monitor(running.clone(), store.clone(), clock.clone(), false);
        let live = monitor.refresh(&regs);
        assert!(live.status("Ubuntu").unwrap().is_live());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(GUID_A));
        assert!(text.contains("\"claude-code\""));
        assert!(text.contains("\"codex\""));
        assert!(!text.contains("/home"));
        assert!(!text.contains("/mnt"));
        assert!(!text.contains("/opt"));
        assert!(!text.contains("Ubuntu"));
        assert!(!text.contains("settings.json"));
        // New process, distro stopped: retained ids come from the file and
        // the refresh runs only the running list, never a probe.
        let passive = Arc::new(MockRunner::new().list_results(vec![Ok(b"".to_vec())]));
        let monitor = test_monitor(passive.clone(), store, clock, false);
        let snapshot = monitor.refresh(&regs);
        let status = snapshot.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Stopped);
        assert_eq!(
            status.last_known,
            Some(vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ])
        );
        assert!(status.live.is_none());
        assert_eq!(passive.probe_count(), 0);
        // Corrupt or unknown-guid cache is ignored.
        std::fs::write(
            &path,
            r#"{"version":1,"distros":{"../bad":{"clients":["claude-code"]},"{}":{"clients":["not-a-client"]}}}"#,
        )
        .unwrap();
        let loaded = FileLastSeen::at(path).load();
        assert_eq!(loaded.get("{}"), Some(&Vec::new()));
        assert!(!loaded.contains_key("../bad"));
    }

    #[test]
    fn background_refresh_is_single_flight_and_probes_running_once() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let runner = Arc::new(MockRunner {
            calls: Mutex::new(Vec::new()),
            list: Mutex::new(VecDeque::from([Ok(b"Ubuntu\n".to_vec())])),
            probes: Mutex::new(BTreeMap::from([(
                "Ubuntu".to_owned(),
                VecDeque::from([Ok(basic_probe())]),
            )])),
            gate: Some(MockGate {
                entered: Mutex::new(Some(entered_tx)),
                release: Mutex::new(Some(release_rx)),
            }),
            probe_advance: Mutex::new(None),
            list_advance: Mutex::new(None),
        });
        let store = Arc::new(MemoryLastSeen::default());
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(runner.clone(), store, clock, true);
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let first = monitor.snapshot(&regs);
        assert_eq!(
            first.status("Ubuntu").unwrap().reason,
            Some(WslReason::NotListedYet)
        );
        // A second snapshot while the background refresh is blocked must not
        // start another wsl.exe.
        let _ = monitor.snapshot(&regs);
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(runner.list_count(), 1);
        let _ = monitor.snapshot(&regs);
        assert_eq!(runner.list_count(), 1, "one overlapping refresh at a time");
        release_tx.send(()).unwrap();
        // Wait until the background thread clears the in-flight flag.
        let deadline = Instant::now() + Duration::from_secs(2);
        while monitor.inner.refresh_in_flight.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(runner.list_count(), 1);
        assert_eq!(
            runner.probe_count(),
            1,
            "the background cycle probes a freshly listed running distro once"
        );
        let snapshot = monitor.snapshot(&regs);
        let status = snapshot.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Running);
        assert_eq!(status.reason, None);
        assert!(status.live.is_some());
        assert!(status.is_live());
        assert_eq!(runner.list_count(), 1, "fresh snapshot starts no new cycle");
        assert_eq!(runner.probe_count(), 1);
    }

    #[test]
    fn action_probe_starts_only_a_registered_requested_distro() {
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"".to_vec())])
                .probe_results("Ubuntu", vec![Ok(basic_probe())]),
        );
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let result = action::probe_registered("Ubuntu", &regs, runner.as_ref()).unwrap();
        assert_eq!(result.distro, "Ubuntu");
        assert_eq!(result.runtime, WslRunState::Running);
        assert_eq!(result.was_running, Some(false));
        assert_eq!(result.probe.home, "/home/me");
        assert_eq!(result.probe.home_resolved, "/home/me");
        assert_eq!(
            result.probe.installed_clients(),
            vec!["claude-code", "codex", "deepseek-harness"]
        );
        assert!(
            !result.probe.commands.contains_key("pi"),
            "Windows drive command excluded"
        );
        assert_eq!(
            result
                .probe
                .config_dir("codex")
                .unwrap()
                .resolved
                .as_deref(),
            Some("/mnt/c/Users/me/.codex")
        );
        assert!(result.probe.config_dir("codex").unwrap().symlink);
        assert_eq!(
            result
                .probe
                .config_dir("claude-code")
                .unwrap()
                .resolved
                .as_deref(),
            Some("/opt/shared/claude")
        );
        assert_eq!(result.probe.target_paths("goose").len(), 2);
        assert_eq!(
            result
                .probe
                .windows_path("/mnt/c/Users/me/.codex/config.toml")
                .as_deref(),
            Some("C:\\Users\\me\\.codex\\config.toml")
        );
        assert_eq!(
            result.probe.windows_path("/home/me/.codex/config.toml"),
            None
        );
        assert_eq!(
            result.probe.windows_path("/mnt/d/other"),
            None,
            "unmapped drive is not guessed"
        );
        assert_eq!(runner.list_count(), 1);
        assert_eq!(runner.probe_count(), 1);

        let runner = Arc::new(MockRunner::new());
        assert_eq!(
            action::probe_registered("Debian", &regs, runner.as_ref()),
            Err(action::ActionError::NotRegistered)
        );
        assert_eq!(
            action::probe_registered("-Ubuntu", &regs, runner.as_ref()),
            Err(action::ActionError::InvalidDistro)
        );
        assert!(runner.calls().is_empty(), "rejected action runs no wsl.exe");
    }

    #[test]
    fn action_probe_reports_timeout_and_invalid_output() {
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Err(WslRunError::Timeout)])
                .probe_results("Ubuntu", vec![Err(WslRunError::Timeout)]),
        );
        assert_eq!(
            action::probe_registered("Ubuntu", &regs, runner.as_ref()),
            Err(action::ActionError::ProbeTimedOut)
        );
        let runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
                .probe_results("Ubuntu", vec![Ok(b"garbage\n".to_vec())]),
        );
        assert_eq!(
            action::probe_registered("Ubuntu", &regs, runner.as_ref()),
            Err(action::ActionError::ProbeInvalid)
        );
    }

    #[test]
    fn running_probe_requires_fresh_list_and_probes_once() {
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let runner = MockRunner::new()
            .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
            .probe_results("Ubuntu", vec![Ok(basic_probe())]);
        let probe = probe_running_registered("Ubuntu", &regs, &runner).unwrap();
        assert_eq!(probe.home, "/home/me");
        assert_eq!(runner.list_count(), 1);
        assert_eq!(runner.probe_count(), 1);
        assert_eq!(runner.calls()[0].0, WslCommand::ListRunning);
        assert_eq!(
            runner.calls()[1].0,
            WslCommand::Probe {
                distro: "Ubuntu".to_owned()
            }
        );
        assert_eq!(runner.calls()[0].1, list_limits());
        assert_eq!(runner.calls()[1].1, probe_limits());

        // Stopped distribution: list says nothing running -> no probe shell.
        let runner = MockRunner::new()
            .list_results(vec![Ok(b"".to_vec())])
            .probe_results("Ubuntu", vec![Ok(basic_probe())]);
        assert_eq!(
            probe_running_registered("Ubuntu", &regs, &runner),
            Err(RunningProbeError::NotRunning)
        );
        assert_eq!(runner.list_count(), 1);
        assert_eq!(runner.probe_count(), 0);

        // List failure or timeout never probes.
        for (error, expected) in [
            (WslRunError::Timeout, RunningProbeError::ListTimedOut),
            (WslRunError::Failed, RunningProbeError::ListFailed),
            (WslRunError::OutputTooLarge, RunningProbeError::ListFailed),
            (WslRunError::Unavailable, RunningProbeError::ListFailed),
        ] {
            let runner = MockRunner::new()
                .list_results(vec![Err(error)])
                .probe_results("Ubuntu", vec![Ok(basic_probe())]);
            assert_eq!(
                probe_running_registered("Ubuntu", &regs, &runner),
                Err(expected)
            );
            assert_eq!(runner.probe_count(), 0);
        }

        // A fresh running list authorizes exactly one probe; its failures
        // have their own safe errors.
        for (result, expected) in [
            (Err(WslRunError::Timeout), RunningProbeError::ProbeTimedOut),
            (Err(WslRunError::Failed), RunningProbeError::ProbeFailed),
            (Ok(b"garbage\n".to_vec()), RunningProbeError::ProbeInvalid),
        ] {
            let runner = MockRunner::new()
                .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
                .probe_results("Ubuntu", vec![result]);
            assert_eq!(
                probe_running_registered("Ubuntu", &regs, &runner),
                Err(expected)
            );
            assert_eq!(runner.probe_count(), 1);
        }

        // Validation rejects before any process runs.
        let runner = MockRunner::new();
        assert_eq!(
            probe_running_registered("Debian", &regs, &runner),
            Err(RunningProbeError::NotRegistered)
        );
        assert_eq!(
            probe_running_registered("-Ubuntu", &regs, &runner),
            Err(RunningProbeError::InvalidDistro)
        );
        assert_eq!(
            probe_running_registered("Ubuntu", &[], &runner),
            Err(RunningProbeError::NotRegistered)
        );
        assert!(runner.calls().is_empty());
        assert_eq!(
            probe_running("-Ubuntu"),
            Err(RunningProbeError::InvalidDistro)
        );
        assert_eq!(probe_running(""), Err(RunningProbeError::InvalidDistro));
    }

    #[test]
    fn running_observation_is_fresh_for_three_seconds_and_rechecks_before_read() {
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let runner = MockRunner::new()
            .list_results(vec![
                Ok(b"Ubuntu\n".to_vec()),
                Ok(b"Ubuntu\n".to_vec()),
                Ok(b"".to_vec()),
            ])
            .probe_results("Ubuntu", vec![Ok(basic_probe())]);
        let clock = Arc::new(FakeClock::new());
        let first = check_running("Ubuntu", &regs, &runner, clock.as_ref()).unwrap();
        assert_eq!(first.distro(), "Ubuntu");
        assert_eq!(first.observed_at(), clock.now());
        assert!(first.is_fresh(clock.now()));
        assert!(first.permits("Ubuntu", clock.now()));
        assert!(!first.permits("Debian", clock.now()));
        assert_eq!(runner.list_count(), 1);
        assert_eq!(runner.probe_count(), 0, "running confirmation never probes");

        clock.advance(RUNNING_MAX_AGE);
        assert!(
            first.is_fresh(clock.now()),
            "exactly three seconds is fresh"
        );
        let same = recheck_running(&first, &regs, &runner, clock.as_ref()).unwrap();
        assert_eq!(same, first);
        assert_eq!(runner.list_count(), 1, "fresh recheck runs no process");

        clock.advance(Duration::from_millis(1));
        assert!(!first.is_fresh(clock.now()));
        let second = recheck_running(&first, &regs, &runner, clock.as_ref()).unwrap();
        assert_eq!(second.distro(), "Ubuntu");
        assert_eq!(second.observed_at(), clock.now());
        assert!(second.is_fresh(clock.now()));
        assert_eq!(runner.list_count(), 2);

        clock.advance(RUNNING_MAX_AGE + Duration::from_millis(1));
        assert_eq!(
            recheck_running(&second, &regs, &runner, clock.as_ref()),
            Err(RunningCheckError::NotRunning)
        );
        assert_eq!(runner.list_count(), 3);
        assert_eq!(runner.probe_count(), 0);

        // Argument/registration validation runs no process.
        let idle = MockRunner::new();
        assert_eq!(
            check_running("Debian", &regs, &idle, clock.as_ref()),
            Err(RunningCheckError::NotRegistered)
        );
        assert_eq!(
            check_running("-Ubuntu", &regs, &idle, clock.as_ref()),
            Err(RunningCheckError::InvalidDistro)
        );
        assert_eq!(
            check_running("Ubuntu", &[], &idle, clock.as_ref()),
            Err(RunningCheckError::NotRegistered)
        );
        assert_eq!(
            recheck_running(&second, &[], &idle, clock.as_ref()),
            Err(RunningCheckError::NotRegistered)
        );
        assert!(idle.calls().is_empty());

        // List failures map to safe errors without probing.
        let timeout = MockRunner::new().list_results(vec![Err(WslRunError::Timeout)]);
        assert_eq!(
            check_running("Ubuntu", &regs, &timeout, clock.as_ref()),
            Err(RunningCheckError::ListTimedOut)
        );
        assert_eq!(timeout.probe_count(), 0);
        let failed = MockRunner::new().list_results(vec![Err(WslRunError::Failed)]);
        assert_eq!(
            check_running("Ubuntu", &regs, &failed, clock.as_ref()),
            Err(RunningCheckError::ListFailed)
        );
        let unavailable = MockRunner::new().list_results(vec![Err(WslRunError::Unavailable)]);
        assert_eq!(
            check_running("Ubuntu", &regs, &unavailable, clock.as_ref()),
            Err(RunningCheckError::ListFailed)
        );
        assert_eq!(
            RunningCheckError::ListTimedOut.reason(),
            Some(WslReason::ListTimedOut)
        );
        assert_eq!(
            RunningCheckError::ListFailed.reason(),
            Some(WslReason::ListFailed)
        );
        assert_eq!(
            RunningCheckError::NotRunning.reason(),
            Some(WslReason::NotRunning)
        );
        assert_eq!(RunningCheckError::NotRegistered.reason(), None);
    }

    #[test]
    fn running_observation_timestamps_after_a_slow_list_answer() {
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        let clock = Arc::new(FakeClock::new());
        let runner = MockRunner::new()
            .list_results(vec![Ok(b"Ubuntu\n".to_vec())])
            .advance_clock_on_list(clock.clone(), Duration::from_secs(8));
        let observation = check_running("Ubuntu", &regs, &runner, clock.as_ref()).unwrap();
        assert_eq!(observation.observed_at(), clock.now());
        assert!(
            observation.is_fresh(clock.now()),
            "fresh from the answer, not from the ask"
        );
        clock.advance(RUNNING_MAX_AGE + Duration::from_millis(1));
        assert!(!observation.is_fresh(clock.now()));
        assert_eq!(runner.probe_count(), 0);
    }

    #[test]
    fn parse_rejects_bad_homes_unexpected_lines_and_windows_commands() {
        assert!(parse_probe_output(b"home\trelative\n").is_err());
        assert!(parse_probe_output(b"home\t/home/../root\n").is_err());
        assert!(parse_probe_output(b"home\t/home/me\nhome_resolved\t/home/me\nok\t1\n").is_err());
        let mut extra = basic_probe();
        extra.extend_from_slice(b"secret\tvalue\n");
        assert!(parse_probe_output(&extra).is_err());
        let mut duplicate = basic_probe();
        duplicate.extend_from_slice(b"home\t/home/other\n");
        assert!(parse_probe_output(&duplicate).is_err());

        // Custom Windows mount and /mnt/<letter> are excluded; only distro paths remain.
        let output = sample_probe_output(
            "/home/me",
            &[],
            &[("/c", "C:"), ("/media/win", "d:")],
            &[
                ("claude", "/c/Users/me/claude"),
                ("codex", "/media/win/codex"),
                ("qwen", "/mnt/e/tools/qwen"),
                ("kimi", "/home/me/.local/share/pnpm/kimi"),
                ("grok", "/opt/tools/grok"),
            ],
        );
        let probe = parse_probe_output(&output).unwrap();
        assert!(!probe.commands.contains_key("claude"));
        assert!(!probe.commands.contains_key("codex"));
        assert!(!probe.commands.contains_key("qwen"));
        assert_eq!(
            probe.command("kimi"),
            Some("/home/me/.local/share/pnpm/kimi")
        );
        assert_eq!(probe.command("grok"), Some("/opt/tools/grok"));
        assert_eq!(
            probe.mounts,
            vec![
                WslMount {
                    linux: "/".to_owned(),
                    drive: String::new(),
                    kind: WslMountKind::DistroRoot,
                },
                WslMount {
                    linux: "/c".to_owned(),
                    drive: "C:".to_owned(),
                    kind: WslMountKind::WindowsDrive,
                },
                WslMount {
                    linux: "/media/win".to_owned(),
                    drive: "D:".to_owned(),
                    kind: WslMountKind::WindowsDrive,
                },
            ]
        );
        assert_eq!(
            probe.windows_path("/c/Users/me/claude").as_deref(),
            Some("C:\\Users\\me\\claude")
        );
        assert_eq!(
            probe.windows_path("/media/win/codex").as_deref(),
            Some("D:\\codex")
        );
    }

    #[test]
    fn unresolved_paths_are_reported_as_path_errors_not_guessed() {
        let output = sample_probe_output(
            "/home/me",
            &[
                (".codex", "1\tdir\t1\t"),
                (".claude", "0\tmissing\t0\t /home/me/.claude"),
                (".claude/settings.json", "0\tmissing\t0\t"),
            ],
            &[],
            &[],
        );
        // A leading space in the resolved field is not an absolute path.
        assert!(parse_probe_output(&output).is_err());
        let output = sample_probe_output(
            "/home/me",
            &[
                (".codex", "1\tdir\t1\t"),
                (".claude", "0\tmissing\t0\t/home/me/.claude"),
                (
                    ".claude/settings.json",
                    "0\tmissing\t0\t/home/me/.claude/settings.json",
                ),
            ],
            &[],
            &[],
        );
        let probe = parse_probe_output(&output).unwrap();
        assert_eq!(probe.config_dir("codex").unwrap().resolved, None);
        assert!(probe.config_dir("codex").unwrap().symlink);
        assert_eq!(
            probe.path_errors,
            vec![WslPathError {
                relative: ".codex".to_owned(),
                kind: WslPathErrorKind::Unresolved,
            }]
        );
        assert_eq!(
            probe.config_dir("claude-code").unwrap().kind,
            WslPathKind::Missing
        );
        assert!(!probe.config_dir("claude-code").unwrap().exists);
    }

    #[test]
    fn running_list_parser_handles_utf8_utf16_whitespace_and_internal_distros() {
        assert_eq!(
            parse_running_list(
                b"\xef\xbb\xbfUbuntu\r\nDebian \nDocker-Desktop\n docker-desktop-data\n"
            ),
            vec!["Ubuntu".to_owned(), "Debian".to_owned()]
        );
        let mut utf16 = vec![0xff, 0xfe];
        for unit in "Ubuntu\r\n".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(parse_running_list(&utf16), vec!["Ubuntu".to_owned()]);
        assert_eq!(parse_running_list(b""), Vec::<String>::new());
        assert!(parse_running_list(b"-bad\n../escape\n").is_empty());
    }

    #[test]
    fn probe_script_is_fixed_and_covers_every_path_and_command() {
        for relative in PROBE_PATHS {
            assert!(
                PROBE_SCRIPT.contains(&format!("pinfo {relative}\n")),
                "script misses path {relative}"
            );
        }
        for client in CLIENTS {
            for command in client.commands {
                let needle = if command.contains(' ') {
                    format!("\"{command}\"")
                } else {
                    command.to_string()
                };
                let list = PROBE_SCRIPT
                    .split("for c in ")
                    .nth(1)
                    .and_then(|rest| rest.split(';').next())
                    .unwrap_or_default();
                assert!(list.contains(&needle), "script misses command {command}");
            }
            for relative in client.config_dirs.iter().chain(client.target_paths.iter()) {
                assert!(
                    PROBE_PATHS.contains(relative),
                    "table path not probed: {relative}"
                );
                assert!(PROBE_SCRIPT.contains(&format!("pinfo {relative}\n")));
            }
        }
        // The layout proof is a fixed bounded read of mountinfo, not a
        // user-configurable mount list, and the script never reads a
        // config/credential file and never embeds a distribution name or
        // substitution token.
        assert!(
            PROBE_SCRIPT.contains(r#"printf "mi\t%s\n""#)
                && PROBE_SCRIPT.contains("/proc/self/mountinfo 2>/dev/null"),
            "the probe must emit bounded mountinfo records"
        );
        assert!(
            !PROBE_SCRIPT.contains(r#""mount\t""#),
            "the old drive-only mount list must not be emitted"
        );
        for forbidden in ["cat ", "eval ", "forbidden", "SECRET", "wsl.exe"] {
            assert!(
                !PROBE_SCRIPT.contains(forbidden),
                "unexpected script token {forbidden}"
            );
        }
        assert!(!PROBE_SCRIPT.contains("WSL"));
    }

    #[test]
    fn probe_paths_cover_kilo_precedence_omp_legacy_grok_requirements_and_goose_provider_dir() {
        for folder in [".kilo/", ".kilocode/"] {
            let names: Vec<&str> = PROBE_PATHS
                .iter()
                .filter_map(|path| path.strip_prefix(folder))
                .collect();
            assert_eq!(
                names,
                vec![
                    "kilo.jsonc",
                    "kilo.json",
                    "opencode.jsonc",
                    "opencode.json",
                    "config.json",
                ],
                "unexpected probe paths under {folder}"
            );
        }
        let added = [
            ".kilo/kilo.jsonc",
            ".kilo/kilo.json",
            ".kilo/opencode.jsonc",
            ".kilo/opencode.json",
            ".kilo/config.json",
            ".kilocode/kilo.jsonc",
            ".kilocode/kilo.json",
            ".kilocode/opencode.jsonc",
            ".kilocode/opencode.json",
            ".kilocode/config.json",
            ".omp/agent/models.json",
            ".omp/agent/settings.json",
            ".grok/requirements.toml",
            ".config/goose/custom_providers",
        ];
        for relative in added {
            assert!(
                PROBE_PATHS.contains(&relative),
                "missing probe path {relative}"
            );
            assert_eq!(
                PROBE_PATHS.iter().filter(|path| **path == relative).count(),
                1,
                "duplicate probe path {relative}"
            );
            assert!(
                PROBE_SCRIPT.contains(&format!("pinfo {relative}\n")),
                "script misses path {relative}"
            );
        }

        let output = sample_probe_output(
            "/home/me",
            &[
                (".kilo/kilo.jsonc", "1\tfile\t1\t/opt/kilo/kilo.jsonc"),
                (".kilo/kilo.json", "1\tfile\t0\t/home/me/.kilo/kilo.json"),
                (
                    ".kilo/opencode.jsonc",
                    "1\tfile\t0\t/home/me/.kilo/opencode.jsonc",
                ),
                (
                    ".kilo/opencode.json",
                    "1\tfile\t0\t/home/me/.kilo/opencode.json",
                ),
                (
                    ".kilo/config.json",
                    "1\tfile\t0\t/home/me/.kilo/config.json",
                ),
                (
                    ".kilocode/kilo.jsonc",
                    "1\tfile\t0\t/home/me/.kilocode/kilo.jsonc",
                ),
                (
                    ".kilocode/kilo.json",
                    "1\tfile\t0\t/home/me/.kilocode/kilo.json",
                ),
                (
                    ".kilocode/opencode.jsonc",
                    "1\tfile\t0\t/home/me/.kilocode/opencode.jsonc",
                ),
                (
                    ".kilocode/opencode.json",
                    "1\tfile\t0\t/home/me/.kilocode/opencode.json",
                ),
                (
                    ".kilocode/config.json",
                    "1\tfile\t0\t/home/me/.kilocode/config.json",
                ),
                (
                    ".omp/agent/models.json",
                    "1\tfile\t0\t/home/me/.omp/agent/models.json",
                ),
                (
                    ".omp/agent/settings.json",
                    "1\tfile\t1\t/opt/omp/settings.json",
                ),
                (
                    ".grok/requirements.toml",
                    "1\tfile\t0\t/home/me/.grok/requirements.toml",
                ),
                (
                    ".config/goose/custom_providers",
                    "1\tdir\t0\t/home/me/.config/goose/custom_providers",
                ),
            ],
            &[],
            &[],
        );
        let probe = parse_probe_output(&output).unwrap();
        assert!(probe.path_errors.is_empty());
        for relative in added {
            assert!(
                probe.path(relative).is_some_and(|info| info.exists),
                "path was not parsed as present: {relative}"
            );
        }
        let kilo = probe.path(".kilo/kilo.jsonc").unwrap();
        assert_eq!(kilo.kind, WslPathKind::File);
        assert!(kilo.symlink);
        assert_eq!(kilo.resolved.as_deref(), Some("/opt/kilo/kilo.jsonc"));
        let omp_settings = probe.path(".omp/agent/settings.json").unwrap();
        assert_eq!(omp_settings.kind, WslPathKind::File);
        assert!(omp_settings.symlink);
        assert_eq!(
            omp_settings.resolved.as_deref(),
            Some("/opt/omp/settings.json")
        );
        let providers = probe.path(".config/goose/custom_providers").unwrap();
        assert_eq!(providers.kind, WslPathKind::Directory);
        assert!(!providers.symlink);
        assert_eq!(
            providers.resolved.as_deref(),
            Some("/home/me/.config/goose/custom_providers")
        );
        assert_eq!(
            probe.path(".grok/requirements.toml").unwrap().kind,
            WslPathKind::File
        );
    }

    #[test]
    fn fixed_clients_cover_only_the_wsl_cli_scope() {
        let ids: Vec<&str> = CLIENTS.iter().map(|client| client.client_id).collect();
        let expected = [
            "claude-code",
            "codex",
            "opencode",
            "kilo-code",
            "openclaw",
            "codebuddy",
            "pi",
            "antigravity",
            "qwen-code",
            "copilot-cli",
            "hermes-agent",
            "grok-build",
            "kimi-code",
            "omp",
            "goose",
            "deepseek-harness",
        ];
        assert_eq!(ids, expected);
        assert_eq!(
            CLIENTS.iter().filter(|client| client.writable).count(),
            15,
            "15 writable CLI clients; the harness stays detect-only"
        );
        let harness = cli_client("deepseek-harness").unwrap();
        assert!(!harness.writable);
        assert!(harness.config_dirs.is_empty());
        for excluded in [
            "claude-desktop",
            "cursor",
            "zed",
            "cline",
            "zoo-code",
            "qoder",
            "openhands",
            "workbuddy",
        ] {
            assert!(
                cli_client(excluded).is_none(),
                "{excluded} is out of WSL scope"
            );
        }
        for id in &ids {
            assert!(
                crate::CLIENTS.iter().any(|client| client.id == *id),
                "{id} must be registered"
            );
        }
        assert_eq!(cli_client("antigravity").unwrap().commands, &["agy"]);
        assert!(
            cli_client("antigravity")
                .unwrap()
                .target_paths
                .contains(&".gemini/config/config.json")
        );
        assert!(
            !cli_client("antigravity")
                .unwrap()
                .target_paths
                .contains(&".antigravity/settings.json")
        );
    }

    #[test]
    fn cold_no_evidence_explicit_bootstrap_then_retained_stopped() {
        let passive =
            Arc::new(MockRunner::new().list_results(vec![Ok(b"".to_vec()), Ok(b"".to_vec())]));
        let store = Arc::new(MemoryLastSeen::default());
        let clock = Arc::new(FakeClock::new());
        let monitor = test_monitor(passive.clone(), store.clone(), clock, false);
        let regs = registered(&[(GUID_A, "Ubuntu")]);
        // Cold: no cache, stopped list -> no evidence at all, not an empty or
        // fabricated result.
        let cold = monitor.refresh(&regs);
        let status = cold.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Stopped);
        assert_eq!(status.reason, Some(WslReason::NotRunning));
        assert_eq!(status.last_known, None);
        assert!(status.retained_clients().is_empty());
        assert!(status.live.is_none());
        assert!(
            store.entries().is_empty(),
            "a stopped refresh with no probe writes no cache"
        );
        // An explicit action probe also records its minimal client ids.
        let action_runner = Arc::new(
            MockRunner::new()
                .list_results(vec![Ok(b"".to_vec())])
                .probe_results("Ubuntu", vec![Ok(basic_probe())]),
        );
        let result = action::probe_registered("Ubuntu", &regs, action_runner.as_ref()).unwrap();
        monitor.record_action_probe(&regs, &result);
        assert_eq!(
            store.entries().get(GUID_A).unwrap(),
            &vec![
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ]
        );
        // Next passive refresh: stopped reason plus retained clients, never a
        // probe or start by the passive path.
        let stopped = monitor.refresh(&regs);
        let status = stopped.status("Ubuntu").unwrap();
        assert_eq!(status.state, WslRunState::Stopped);
        assert_eq!(status.reason, Some(WslReason::NotRunning));
        assert_eq!(status.stopped_reason(), Some(STOPPED_MESSAGE));
        assert!(status.live.is_none());
        assert_eq!(
            status.retained_clients(),
            [
                "claude-code".to_owned(),
                "codex".to_owned(),
                "deepseek-harness".to_owned()
            ]
        );
        assert_eq!(passive.list_count(), 2);
        assert_eq!(passive.probe_count(), 0);
    }
}
