//! Fixed, read-only protective WSL facts and their strict synthetic parsers.
//!
//! This is the platform-neutral half of four narrowly scoped WSL transport
//! queries the setup planner needs beyond client-owned files:
//!
//! * enumerate Goose's one fixed default provider directory
//!   `$HOME/.config/goose/custom_providers`;
//! * prove existence of the fixed Antigravity administrator file
//!   `/etc/antigravity/admin_settings.json` without reading it;
//! * report nonsecret presence of the two `AGY_LLM_GATEWAY_*` environment
//!   overrides in the environment a direct, non-login `sh` in the default
//!   distribution user inherits (names only, never values);
//! * read the fixed Grok enterprise policy `/etc/grok/requirements.toml` for
//!   the adapter's own parser.
//!
//! There is deliberately no caller-supplied path argument: every logical path
//! is a compile-time constant (or, for Goose, the fixed relative suffix below
//! the verified Linux home). The Windows side passes only fixed scripts and
//! validated separate arguments to `sh`; file contents are never placed in
//! argv and helper output is never logged or copied into an issue message.
//!
//! Parsing is fail-closed. `Ok(None)` is returned only for a proven absent
//! object; a malformed, unsafe, oversized or changed snapshot is an error and
//! must never be treated as absent.

#![cfg_attr(not(any(windows, test)), allow(dead_code))]

use std::collections::BTreeSet;

use crate::setup::paths::read_view::ProbeKind;
use crate::setup::paths::wsl_paths::{LinuxPath, is_windows_safe_name};
use crate::setup::types::{ErrorCode, Issue};
use crate::setup::wsl::{WslDistro, valid_logical};

use super::linux_meta::{LinuxInspect, LinuxStat, decode_helper_output, parse_ls_mode};
use super::logical_leaf_kind;

/// The one Goose provider folder this transport may enumerate.
pub(crate) const GOOSE_CUSTOM_PROVIDERS_RELATIVE: &str = ".config/goose/custom_providers";
/// Fixed Linux administrator settings file (existence only).
pub(crate) const ANTIGRAVITY_ADMIN_SETTINGS_PATH: &str = "/etc/antigravity/admin_settings.json";
/// The two fixed Antigravity gateway override names whose presence is scanned
/// in one order: `[0]` the URL override, `[1]` the API key override. Only
/// these constant names are ever referenced; values are never read, passed on
/// a command line, printed or logged.
pub(crate) const ANTIGRAVITY_GATEWAY_ENV_NAMES: [&str; 2] =
    ["AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_API_KEY"];
/// The fixed, non-login helper the Windows transport runs through
/// `wsl.exe -d <distro> -e sh -c` in the verified default user. It reads only
/// whether each constant name exists in the environment this direct `sh`
/// inherited: a defined-but-empty variable (`${name+x}` = `x`) counts as
/// present. No profile, `bashrc` or dotenv file is sourced, no value is
/// expanded into the output and nothing is passed on a command line. The
/// answer is exactly one `env<TAB><0|1><TAB><0|1>` marker line.
pub(super) const SH_GATEWAY_ENV_PRESENCE: &str = r#"if [ "${AGY_LLM_GATEWAY_URL+x}" = x ]; then u=1; else u=0; fi
if [ "${AGY_LLM_GATEWAY_API_KEY+x}" = x ]; then k=1; else k=0; fi
printf 'env\t%s\t%s\n' "$u" "$k"
"#;
/// The marker parser reads exactly these two names' flags, in order.
const _: () = assert!(ANTIGRAVITY_GATEWAY_ENV_NAMES.len() == 2);

/// Fixed Linux system root and Grok policy folder and file.
pub(super) const SYSTEM_ETC_DIR: &str = "/etc";
pub(super) const GROK_SYSTEM_STATE_DIR: &str = "/etc/grok";
pub(crate) const GROK_SYSTEM_REQUIREMENTS_PATH: &str = "/etc/grok/requirements.toml";
/// Maximum directory entries scanned in Goose's provider folder.
pub(crate) const MAX_GOOSE_PROVIDER_ENTRIES: usize = 64;
/// Maximum byte length of one Goose provider entry name.
pub(crate) const MAX_GOOSE_PROVIDER_NAME_BYTES: usize = 255;
/// Maximum bytes captured from one regular `.json` Goose provider leaf.
pub(crate) const MAX_GOOSE_PROVIDER_FILE_BYTES: usize = 512 * 1024;
/// Maximum bytes captured across all regular `.json` Goose provider leaves.
pub(crate) const MAX_GOOSE_PROVIDER_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Maximum bytes accepted for the fixed Grok enterprise policy file.
pub(crate) const MAX_GROK_REQUIREMENTS_BYTES: usize = 64 * 1024;

/// What one `.json` entry in Goose's provider folder is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GooseProviderKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// One captured `.json` leaf in Goose's fixed provider folder.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GooseProviderLeaf {
    /// Validated single component name (no path separators or controls).
    pub(crate) name: String,
    /// Object kind from the same listing snapshot.
    pub(crate) kind: GooseProviderKind,
    /// Linux inode identity (`ino:<n>`) captured with the leaf.
    pub(crate) id: String,
    /// Validated Unix permission bits from the same listing snapshot for a
    /// regular file or directory; zero for a skipped link or other object.
    pub(crate) mode: u32,
    /// Bounded captured bytes for a regular `.json` leaf only. `None` for a
    /// skipped link, directory or other object; the transport never captures
    /// content for those kinds.
    pub(crate) content: Option<Vec<u8>>,
}

/// Custom `Debug` keeps captured provider bytes out of any diagnostic: only
/// the content length (never the bytes) is formatted.
impl std::fmt::Debug for GooseProviderLeaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GooseProviderLeaf")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("mode", &self.mode)
            .field("content_len", &self.content.as_ref().map(Vec::len))
            .finish()
    }
}

/// A stable snapshot of Goose's fixed provider folder: directory identity plus
/// only its validated `.json` leaves. Regular `.json` leaves carry their
/// bounded content capture so the caller can drive the existing sibling
/// content hash verification without any dynamic path read API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GooseProvidersListing {
    /// Linux inode identity (`ino:<n>`) of the enumerated directory.
    pub(crate) directory_id: String,
    /// `.json` leaves only, in listing order.
    pub(crate) entries: Vec<GooseProviderLeaf>,
}

impl GooseProvidersListing {
    /// Whether two listings describe the same directory identity and the same
    /// validated leaf names, kinds, identities and modes (content excluded;
    /// content is re-verified by the caller's hash comparison).
    pub(crate) fn same_snapshot(&self, other: &Self) -> bool {
        self.directory_id == other.directory_id
            && self.entries.len() == other.entries.len()
            && self
                .entries
                .iter()
                .zip(&other.entries)
                .all(|(left, right)| {
                    left.name == right.name
                        && left.kind == right.kind
                        && left.id == right.id
                        && left.mode == right.mode
                })
    }
}

/// Nonsecret result of the Antigravity gateway environment question. No values
/// are ever read into this type: only whether each fixed name exists in the
/// scanned environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum AntigravityGatewayEnvPresence {
    /// Both overrides were faithfully proven absent.
    Absent,
    /// At least one override was faithfully proven present; booleans only. A
    /// defined-but-empty variable counts as present.
    Present { url: bool, api_key: bool },
    /// No faithful answer was established by this transport (for example a
    /// build without the Windows transport). A caller must refuse rather than
    /// read it as either absence or presence.
    Unsupported,
}

fn malformed(message: &str) -> Issue {
    Issue::new(ErrorCode::PermissionDenied, message)
}

fn unsafe_path(message: &str) -> Issue {
    Issue::new(ErrorCode::UnsafePath, message)
}

fn conflict(message: &str) -> Issue {
    Issue::new(ErrorCode::Conflict, message)
}

/// The fixed logical directory for Goose's custom providers under the verified
/// Linux home. No caller-supplied path is accepted.
pub(crate) fn goose_custom_providers_logical_dir(distro: &WslDistro) -> Result<String, Issue> {
    let home = LinuxPath::parse(&distro.home)?;
    if home.is_root() || !home.is_windows_safe() {
        return Err(unsafe_path(
            "The WSL home directory cannot address the Goose provider folder safely; nothing was changed.",
        ));
    }
    let logical = format!("{}/{}", distro.home, GOOSE_CUSTOM_PROVIDERS_RELATIVE);
    if !valid_logical(&logical) || !LinuxPath::parse(&logical)?.is_windows_safe() {
        return Err(unsafe_path(
            "The fixed WSL Goose provider folder is not a safe Linux path; nothing was changed.",
        ));
    }
    Ok(logical)
}

/// Prove the fixed Goose provider folder from one fresh probe. Returns
/// `Ok(None)` only when the probe proved it absent. A leaf or ancestor
/// symbolic link that changes the canonical resolution is refused rather than
/// followed, so the caller can never enumerate an aliased or colliding
/// directory through this API.
pub(super) fn prove_goose_providers_logical_dir(
    distro: &WslDistro,
    probe: &crate::wsl::WslProbe,
) -> Result<Option<String>, Issue> {
    let logical = goose_custom_providers_logical_dir(distro)?;
    match logical_leaf_kind(distro, probe, &logical)? {
        None => Ok(None),
        Some(ProbeKind::Directory) => {
            let prefix = format!("{}/", distro.home);
            let relative = logical.strip_prefix(&prefix).ok_or_else(|| {
                unsafe_path(
                    "The WSL Goose provider folder is outside the verified home; nothing was changed.",
                )
            })?;
            let info = probe.paths.get(relative).ok_or_else(|| {
                Issue::new(
                    ErrorCode::UnsupportedReplace,
                    "The WSL Goose provider folder was not part of the verified distribution probe; nothing was changed.",
                )
            })?;
            let resolved = info.resolved.as_deref().ok_or_else(|| {
                unsafe_path(
                    "The WSL Goose provider folder has no verified physical resolution; nothing was changed.",
                )
            })?;
            if resolved != logical {
                return Err(unsafe_path(
                    "The WSL Goose provider folder resolves through a symbolic link; nothing was changed.",
                ));
            }
            Ok(Some(logical))
        }
        Some(_) => Err(unsafe_path(
            "The WSL Goose provider folder is not a real directory; nothing was changed.",
        )),
    }
}

fn parse_u64(fields: &[&str], index: usize, message: &str) -> Result<u64, Issue> {
    fields
        .get(index)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| malformed(message))
}

fn take_line<'a>(lines: &[&'a str], index: &mut usize, message: &str) -> Result<&'a str, Issue> {
    let line = lines
        .get(*index)
        .copied()
        .ok_or_else(|| malformed(message))?;
    *index += 1;
    Ok(line)
}

fn parse_directory_snapshot(
    marker: &str,
    line: &str,
    uid: u64,
) -> Result<(u64, u32, u64, u64), Issue> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 5 || fields[0] != marker {
        return Err(malformed(
            "The WSL Goose provider folder metadata was not understood; nothing was changed.",
        ));
    }
    let inode = parse_u64(
        &fields,
        1,
        "The WSL Goose provider folder inode could not be read; nothing was changed.",
    )?;
    let (kind, mode) = parse_ls_mode(fields[2]).ok_or_else(|| {
        unsafe_path(
            "The WSL Goose provider folder has an unsupported kind, link, ACL or special mode bit; nothing was changed.",
        )
    })?;
    if kind != 'd' {
        return Err(unsafe_path(
            "The WSL Goose provider folder is not a real directory; nothing was changed.",
        ));
    }
    let links = parse_u64(
        &fields,
        3,
        "The WSL Goose provider folder link count could not be read; nothing was changed.",
    )?;
    let owner = parse_u64(
        &fields,
        4,
        "The WSL Goose provider folder owner could not be read; nothing was changed.",
    )?;
    if inode == 0 || links == 0 {
        return Err(malformed(
            "The WSL Goose provider folder metadata is not reliable; nothing was changed.",
        ));
    }
    if owner != uid {
        return Err(unsafe_path(
            "The WSL Goose provider folder is owned by another user; nothing was changed.",
        ));
    }
    if mode & 0o022 != 0 {
        return Err(unsafe_path(
            "The WSL Goose provider folder allows group or other writes; nothing was changed.",
        ));
    }
    if mode & 0o500 != 0o500 {
        return Err(unsafe_path(
            "The WSL Goose provider folder is not readable and traversable by its owner; nothing was changed.",
        ));
    }
    Ok((inode, mode, links, owner))
}

fn valid_goose_provider_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_GOOSE_PROVIDER_NAME_BYTES
        && name != "."
        && name != ".."
        && !name.chars().any(char::is_control)
        && !name.contains('/')
        && !name.contains('\\')
        && is_windows_safe_name(name)
}

fn is_goose_provider_json(name: &str) -> bool {
    match name.rsplit_once('.') {
        Some((stem, extension)) => !stem.is_empty() && extension == "json",
        None => false,
    }
}

fn check_non_file_mode(mode_text: &str) -> Result<(), Issue> {
    let bytes = mode_text.as_bytes();
    if bytes.len() < 10 || !bytes[1..10].iter().all(|byte| b"rwx-".contains(byte)) {
        return Err(unsafe_path(
            "A WSL Goose provider entry has an unsupported mode; nothing was changed.",
        ));
    }
    if bytes.len() > 10 && !bytes[10..].iter().all(|byte| *byte == b'.') {
        return Err(unsafe_path(
            "A WSL Goose provider entry has an ACL marker that is not accepted; nothing was changed.",
        ));
    }
    Ok(())
}

fn parse_goose_entry(
    fields: &[&str],
    uid: u64,
) -> Result<(String, GooseProviderKind, u64, u32), Issue> {
    if fields.len() != 6 || fields[0] != "e" {
        return Err(malformed(
            "A WSL Goose provider entry was not understood; nothing was changed.",
        ));
    }
    let name = fields[1];
    if !valid_goose_provider_name(name) {
        return Err(unsafe_path(
            "A WSL Goose provider folder entry name is not safe; nothing was changed.",
        ));
    }
    let inode = parse_u64(
        fields,
        2,
        "A WSL Goose provider entry inode could not be read; nothing was changed.",
    )?;
    if inode == 0 {
        return Err(malformed(
            "A WSL Goose provider entry inode is not reliable; nothing was changed.",
        ));
    }
    let mode_text = fields[3];
    let links = parse_u64(
        fields,
        4,
        "A WSL Goose provider entry link count could not be read; nothing was changed.",
    )?;
    let owner = parse_u64(
        fields,
        5,
        "A WSL Goose provider entry owner could not be read; nothing was changed.",
    )?;
    let (kind, mode) = match mode_text.as_bytes().first().copied() {
        Some(b'-') => {
            let (parsed, mode) = parse_ls_mode(mode_text).ok_or_else(|| {
                unsafe_path(
                    "A WSL Goose provider file has an unsupported mode; nothing was changed.",
                )
            })?;
            if parsed != '-' {
                return Err(unsafe_path(
                    "A WSL Goose provider file has an unsupported kind; nothing was changed.",
                ));
            }
            if links != 1 {
                return Err(unsafe_path(
                    "A hard-linked WSL Goose provider file is not accepted; nothing was changed.",
                ));
            }
            if owner != uid {
                return Err(unsafe_path(
                    "A WSL Goose provider file is owned by another user; nothing was changed.",
                ));
            }
            if mode & 0o022 != 0 {
                return Err(unsafe_path(
                    "A WSL Goose provider file allows group or other writes; nothing was changed.",
                ));
            }
            (GooseProviderKind::File, mode)
        }
        Some(b'd') => {
            let (parsed, mode) = parse_ls_mode(mode_text).ok_or_else(|| {
                unsafe_path(
                    "A WSL Goose provider directory has an unsupported mode; nothing was changed.",
                )
            })?;
            if parsed != 'd' {
                return Err(unsafe_path(
                    "A WSL Goose provider directory has an unsupported kind; nothing was changed.",
                ));
            }
            (GooseProviderKind::Directory, mode)
        }
        Some(b'l') => {
            check_non_file_mode(mode_text)?;
            (GooseProviderKind::Symlink, 0)
        }
        Some(b'p' | b's' | b'b' | b'c') => {
            check_non_file_mode(mode_text)?;
            (GooseProviderKind::Other, 0)
        }
        _ => {
            return Err(unsafe_path(
                "A WSL Goose provider entry has an unsupported object kind; nothing was changed.",
            ));
        }
    };
    Ok((name.to_owned(), kind, inode, mode))
}

/// Strict UTF-8 decode for the Goose listing helper. A lossy decode could
/// collapse an invalid byte name onto a real replacement-character name and
/// hide an alias, so invalid UTF-8 is refused instead.
fn decode_strict_helper_output(bytes: &[u8]) -> Result<String, Issue> {
    let data = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = std::str::from_utf8(data).map_err(|_| {
        malformed("The WSL Goose provider folder listing was not valid UTF-8; nothing was changed.")
    })?;
    Ok(text.replace('\r', ""))
}

/// Parse the fixed Goose listing helper output. The expected directory came
/// from [`prove_goose_providers_logical_dir`], never from caller input. Only
/// `.json` leaves are returned; non-JSON names are still validated (an unsafe
/// name anywhere in the folder fails closed) and counted against the bound.
pub(super) fn parse_goose_providers_output(
    expected_directory: &str,
    bytes: &[u8],
) -> Result<Option<GooseProvidersListing>, Issue> {
    let text = decode_strict_helper_output(bytes)?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.as_slice() == ["absent"] {
        return Ok(None);
    }
    if lines.contains(&"absent") {
        return Err(malformed(
            "The WSL Goose provider folder answer was not understood; nothing was changed.",
        ));
    }
    let mut index = 0usize;
    let uid_line = take_line(
        &lines,
        &mut index,
        "The WSL Goose provider folder metadata was empty; nothing was changed.",
    )?;
    let uid = uid_line
        .strip_prefix("uid\t")
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| {
            malformed(
                "The WSL Goose provider folder metadata was not understood; nothing was changed.",
            )
        })?;
    let real_line = take_line(
        &lines,
        &mut index,
        "The WSL Goose provider folder resolution was missing; nothing was changed.",
    )?;
    let real = real_line.strip_prefix("real\t").ok_or_else(|| {
        malformed(
            "The WSL Goose provider folder resolution was not understood; nothing was changed.",
        )
    })?;
    if real != expected_directory {
        return Err(conflict(
            "The WSL Goose provider folder did not resolve to its verified path; nothing was changed.",
        ));
    }
    let before_line = take_line(
        &lines,
        &mut index,
        "The WSL Goose provider folder metadata was incomplete; nothing was changed.",
    )?;
    let before = parse_directory_snapshot("before", before_line, uid)?;
    let mut seen = BTreeSet::new();
    let mut seen_folded = BTreeSet::new();
    let mut scanned = 0usize;
    let mut entries = Vec::new();
    let after = loop {
        let line = take_line(
            &lines,
            &mut index,
            "The WSL Goose provider folder snapshot was incomplete; nothing was changed.",
        )?;
        if line.starts_with("after\t") {
            break parse_directory_snapshot("after", line, uid)?;
        }
        if line.starts_with("real2\t") {
            return Err(malformed(
                "The WSL Goose provider folder snapshot was out of order; nothing was changed.",
            ));
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let (name, kind, inode, mode) = parse_goose_entry(&fields, uid)?;
        scanned += 1;
        if scanned > MAX_GOOSE_PROVIDER_ENTRIES {
            return Err(Issue::new(
                ErrorCode::UnsupportedReplace,
                "The WSL Goose provider folder has too many entries to inspect safely; nothing was changed.",
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(malformed(
                "The WSL Goose provider folder listing repeated an entry; nothing was changed.",
            ));
        }
        if !seen_folded.insert(name.to_lowercase()) {
            return Err(unsafe_path(
                "The WSL Goose provider folder has entry names that alias on a case-insensitive host; nothing was changed.",
            ));
        }
        if is_goose_provider_json(&name) {
            entries.push(GooseProviderLeaf {
                name,
                kind,
                id: format!("ino:{inode}"),
                mode,
                content: None,
            });
        }
    };
    if after != before {
        return Err(conflict(
            "The WSL Goose provider folder changed while it was inspected; nothing was changed.",
        ));
    }
    let real2_line = take_line(
        &lines,
        &mut index,
        "The WSL Goose provider folder resolution was incomplete; nothing was changed.",
    )?;
    let real2 = real2_line.strip_prefix("real2\t").ok_or_else(|| {
        malformed(
            "The WSL Goose provider folder resolution was not understood; nothing was changed.",
        )
    })?;
    if real2 != expected_directory || real2 != real {
        return Err(conflict(
            "The WSL Goose provider folder changed while it was inspected; nothing was changed.",
        ));
    }
    if index != lines.len() {
        return Err(malformed(
            "The WSL Goose provider folder listing had unexpected trailing output; nothing was changed.",
        ));
    }
    Ok(Some(GooseProvidersListing {
        directory_id: format!("ino:{}", before.0),
        entries,
    }))
}

/// Parse the single-token existence helper answer. Only an exact `present` or
/// `absent` is accepted; anything else is unknown and an error, never absent.
pub(super) fn parse_existence_marker(bytes: &[u8]) -> Result<bool, Issue> {
    let text = decode_helper_output(bytes);
    let lines: Vec<&str> = text.lines().collect();
    match lines.as_slice() {
        ["present"] => Ok(true),
        ["absent"] => Ok(false),
        _ => Err(malformed(
            "The WSL existence probe returned an unexpected result; nothing was changed.",
        )),
    }
}

/// Parse the fixed gateway environment helper answer. Only the exact marker
/// `env<TAB><0|1><TAB><0|1>` is accepted, in the
/// [`ANTIGRAVITY_GATEWAY_ENV_NAMES`] order: `1` means the variable exists in
/// the scanned environment, including a defined-but-empty value, and `0` means
/// it was proven absent. The marker never carries a value. Anything else —
/// empty, extra lines, other flags, a stray value or a partial answer — is
/// unknown and an error, never absence.
pub(super) fn parse_gateway_env_marker(
    bytes: &[u8],
) -> Result<AntigravityGatewayEnvPresence, Issue> {
    let text = decode_helper_output(bytes);
    let lines: Vec<&str> = text.lines().collect();
    let fields: Vec<&str> = match lines.as_slice() {
        [line] => line.split('\t').collect(),
        _ => Vec::new(),
    };
    if fields.len() != ANTIGRAVITY_GATEWAY_ENV_NAMES.len() + 1 || fields[0] != "env" {
        return Err(unexpected_gateway_env());
    }
    let url = gateway_env_flag(fields[1])?;
    let api_key = gateway_env_flag(fields[2])?;
    if !url && !api_key {
        Ok(AntigravityGatewayEnvPresence::Absent)
    } else {
        Ok(AntigravityGatewayEnvPresence::Present { url, api_key })
    }
}

fn gateway_env_flag(field: &str) -> Result<bool, Issue> {
    match field {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(unexpected_gateway_env()),
    }
}

fn unexpected_gateway_env() -> Issue {
    malformed(
        "The WSL Antigravity gateway environment probe returned an unexpected result; nothing was changed.",
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SystemEntrySnapshot {
    id: String,
    mode: u32,
    owner: u64,
    links: u64,
}

/// The validated metadata snapshot of the fixed `/etc/grok/requirements.toml`
/// state. Compared before and after the read so a changed parent, leaf
/// identity or mode is a conflict rather than a stale answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct GrokSystemRequirementsProof {
    root: SystemEntrySnapshot,
    parent: Option<SystemEntrySnapshot>,
    leaf: Option<SystemEntrySnapshot>,
}

impl GrokSystemRequirementsProof {
    /// Whether the fixed policy file is present as a validated regular file.
    pub(super) fn leaf_present(&self) -> bool {
        self.leaf.is_some()
    }
}

fn valid_system_dir(stat: &LinuxStat, uid: u64, label: &str) -> Result<(), Issue> {
    if stat.kind != 'd' {
        return Err(unsafe_path(
            "A WSL system policy directory is not a real directory; nothing was changed.",
        )
        .at_path(label.to_owned()));
    }
    if stat.owner != 0 && stat.owner != uid {
        return Err(unsafe_path(
            "A WSL system policy directory is owned by another user; nothing was changed.",
        )
        .at_path(label.to_owned()));
    }
    if stat.mode & 0o022 != 0 {
        return Err(unsafe_path(
            "A WSL system policy directory allows group or other writes; nothing was changed.",
        )
        .at_path(label.to_owned()));
    }
    if stat.mode & 0o111 == 0 {
        return Err(unsafe_path(
            "A WSL system policy directory is not traversable; nothing was changed.",
        )
        .at_path(label.to_owned()));
    }
    Ok(())
}

fn snapshot_of(stat: &LinuxStat) -> SystemEntrySnapshot {
    SystemEntrySnapshot {
        id: stat.id.clone(),
        mode: stat.mode,
        owner: stat.owner,
        links: stat.links,
    }
}

/// Validate the fixed Linux system metadata for Grok's enterprise policy. The
/// inspect output comes from the fixed system helper with the exact constant
/// paths `/etc`, `/etc/grok` and `/etc/grok/requirements.toml`. A symlink,
/// unreadable special object, hard-linked file or writable-by-others system
/// path is refused; absence is returned only when the real directories were
/// proven and the leaf itself was proven absent.
pub(super) fn prove_grok_requirements(
    inspect: &LinuxInspect,
) -> Result<GrokSystemRequirementsProof, Issue> {
    let root = inspect.entries.get(SYSTEM_ETC_DIR).ok_or_else(|| {
        malformed("The WSL system directory metadata was missing; nothing was changed.")
    })?;
    valid_system_dir(root, inspect.uid, SYSTEM_ETC_DIR)?;
    let root = snapshot_of(root);
    let parent = match inspect.entries.get(GROK_SYSTEM_STATE_DIR) {
        Some(stat) => {
            valid_system_dir(stat, inspect.uid, GROK_SYSTEM_STATE_DIR)?;
            Some(snapshot_of(stat))
        }
        None => None,
    };
    let leaf = match inspect.entries.get(GROK_SYSTEM_REQUIREMENTS_PATH) {
        Some(stat) => {
            if parent.is_none() {
                return Err(conflict(
                    "The WSL Grok policy metadata was inconsistent; nothing was changed.",
                ));
            }
            if stat.kind != '-' {
                return Err(unsafe_path(
                    "The WSL Grok policy is not a regular file; nothing was changed.",
                ));
            }
            if stat.owner != 0 && stat.owner != inspect.uid {
                return Err(unsafe_path(
                    "The WSL Grok policy is owned by another user; nothing was changed.",
                ));
            }
            if stat.links != 1 {
                return Err(unsafe_path(
                    "A hard-linked WSL Grok policy file is not accepted; nothing was changed.",
                ));
            }
            if stat.mode & 0o022 != 0 {
                return Err(unsafe_path(
                    "The WSL Grok policy allows group or other writes; nothing was changed.",
                ));
            }
            Some(snapshot_of(stat))
        }
        None => None,
    };
    Ok(GrokSystemRequirementsProof { root, parent, leaf })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const HOME: &str = "/home/alice";
    const DIR: &str = "/home/alice/.config/goose/custom_providers";

    fn distro() -> WslDistro {
        WslDistro {
            name: "Ubuntu-22.04".to_owned(),
            registration_guid: "12345678-1234-5678-9abc-123456789abc".to_owned(),
            home: HOME.to_owned(),
        }
    }

    fn goose_output(
        uid: u64,
        real: &str,
        before: (u64, &str, u64, u64),
        entries: &[(&str, u64, &str, u64, u64)],
        after: (u64, &str, u64, u64),
        real2: &str,
    ) -> String {
        let mut text = format!("uid\t{uid}\nreal\t{real}\n");
        text.push_str(&format!(
            "before\t{}\t{}\t{}\t{}\n",
            before.0, before.1, before.2, before.3
        ));
        for (name, inode, mode, links, owner) in entries {
            text.push_str(&format!("e\t{name}\t{inode}\t{mode}\t{links}\t{owner}\n"));
        }
        text.push_str(&format!(
            "after\t{}\t{}\t{}\t{}\n",
            after.0, after.1, after.2, after.3
        ));
        text.push_str(&format!("real2\t{real2}\n"));
        text
    }

    fn valid_goose() -> String {
        goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[
                ("alloto.json", 101, "-rw-------", 1, 1000),
                ("other.json", 102, "-rw-r--r--", 1, 1000),
                ("link.json", 103, "lrwxrwxrwx", 1, 1000),
                ("folder.json", 104, "drwx------", 2, 1000),
                ("stream.json", 105, "prw-r--r--", 1, 1000),
                ("README.md", 106, "-rw-r--r--", 1, 1000),
                (".json", 107, "-rw-------", 1, 1000),
            ],
            (77, "drwx------", 2, 1000),
            DIR,
        )
    }

    fn leaf<'a>(listing: &'a GooseProvidersListing, name: &str) -> &'a GooseProviderLeaf {
        listing
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .expect("leaf")
    }

    #[test]
    fn goose_listing_keeps_only_validated_json_leaves_and_captures_identity() {
        let listing = parse_goose_providers_output(DIR, valid_goose().as_bytes())
            .unwrap()
            .expect("present");
        assert_eq!(listing.directory_id, "ino:77");
        let names: Vec<&str> = listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        // Non-JSON files and a bare `.json` (no stem extension) are skipped.
        assert_eq!(
            names,
            vec![
                "alloto.json",
                "other.json",
                "link.json",
                "folder.json",
                "stream.json"
            ]
        );
        assert_eq!(leaf(&listing, "alloto.json").kind, GooseProviderKind::File);
        assert_eq!(leaf(&listing, "alloto.json").id, "ino:101");
        assert_eq!(leaf(&listing, "alloto.json").mode, 0o600);
        assert!(leaf(&listing, "alloto.json").content.is_none());
        assert_eq!(leaf(&listing, "other.json").kind, GooseProviderKind::File);
        assert_eq!(leaf(&listing, "other.json").mode, 0o644);
        assert_eq!(leaf(&listing, "link.json").kind, GooseProviderKind::Symlink);
        assert_eq!(
            leaf(&listing, "folder.json").kind,
            GooseProviderKind::Directory
        );
        assert_eq!(leaf(&listing, "folder.json").mode, 0o700);
        assert_eq!(leaf(&listing, "stream.json").kind, GooseProviderKind::Other);
        assert_eq!(leaf(&listing, "stream.json").mode, 0);

        // Snapshot comparison ignores captured content but not identity, mode,
        // kind or name; debug formatting never exposes captured bytes.
        let mut with_content = listing.clone();
        with_content.entries[0].content = Some(b"SECRET-PROVIDER-KEY".to_vec());
        assert!(listing.same_snapshot(&with_content));
        let debug = format!("{with_content:?}");
        assert!(!debug.contains("SECRET-PROVIDER-KEY"));
        assert!(debug.contains("content_len"));
        let mut changed_mode = listing.clone();
        changed_mode.entries[0].mode = 0o644;
        assert!(!listing.same_snapshot(&changed_mode));
        let mut changed_id = listing.clone();
        changed_id.entries[0].id = "ino:999".to_owned();
        assert!(!listing.same_snapshot(&changed_id));
        let mut changed_dir = listing.clone();
        changed_dir.directory_id = "ino:999".to_owned();
        assert!(!listing.same_snapshot(&changed_dir));

        // Helper output may carry a UTF-8 BOM and CRLF line endings.
        let mut crlf = b"\xef\xbb\xbf".to_vec();
        crlf.extend_from_slice(valid_goose().replace('\n', "\r\n").as_bytes());
        assert_eq!(
            parse_goose_providers_output(DIR, &crlf).unwrap(),
            Some(listing)
        );

        // An empty real directory is present, not absent.
        let empty = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[],
            (77, "drwx------", 2, 1000),
            DIR,
        );
        let listing = parse_goose_providers_output(DIR, empty.as_bytes())
            .unwrap()
            .expect("present");
        assert!(listing.entries.is_empty());

        // The helper's explicit absent marker is the only proven absence.
        assert_eq!(
            parse_goose_providers_output(DIR, b"absent\n").unwrap(),
            None
        );
    }

    #[test]
    fn goose_listing_rejects_unsafe_names_bad_modes_and_malformed_output() {
        // Unsafe names fail closed even when the entry is not a `.json` file.
        for bad_name in [
            "bad\\name.json",
            "CON.json",
            "aux.txt",
            "colon:name.json",
            &format!("{}.json", "a".repeat(251)),
            "tab\tname.json",
        ] {
            let text = goose_output(
                1000,
                DIR,
                (77, "drwx------", 2, 1000),
                &[
                    ("alloto.json", 101, "-rw-------", 1, 1000),
                    (bad_name, 102, "-rw-------", 1, 1000),
                ],
                (77, "drwx------", 2, 1000),
                DIR,
            );
            assert!(
                parse_goose_providers_output(DIR, text.as_bytes()).is_err(),
                "accepted entry name {bad_name:?}"
            );
        }

        // Unsafe regular file metadata: group write, ACL marker, hard link,
        // other owner, special bit, and unknown kind.
        for mode in [
            "-rw-rw-rw-",
            "-rw-r--r--+",
            "-rwSr--r--",
            "-rwxrwxrwx",
            "lrwxrwxrwx+",
            "zrw-------",
        ] {
            let text = goose_output(
                1000,
                DIR,
                (77, "drwx------", 2, 1000),
                &[("alloto.json", 101, mode, 1, 1000)],
                (77, "drwx------", 2, 1000),
                DIR,
            );
            let result = parse_goose_providers_output(DIR, text.as_bytes());
            if mode == "lrwxrwxrwx+" {
                assert!(result.is_err(), "accepted symlink ACL marker");
            } else if mode == "-rwxrwxrwx" || mode == "zrw-------" {
                // Group/other-writable or unknown kind fails closed too; the
                // former is a real ACL-free mode but still unsafe for a file.
                assert!(result.is_err(), "accepted {mode}");
            } else {
                assert!(result.is_err(), "accepted {mode}");
            }
        }
        let hard_link = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[("alloto.json", 101, "-rw-------", 2, 1000)],
            (77, "drwx------", 2, 1000),
            DIR,
        );
        assert!(parse_goose_providers_output(DIR, hard_link.as_bytes()).is_err());
        let other_owner = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[("alloto.json", 101, "-rw-------", 1, 1001)],
            (77, "drwx------", 2, 1000),
            DIR,
        );
        assert!(parse_goose_providers_output(DIR, other_owner.as_bytes()).is_err());

        // Malformed frames: missing lines, bad markers, zero inode, duplicate
        // names, wrong directory owner/mode and trailing output.
        let cases = [
            String::new(),
            "absent\nextra\n".to_owned(),
            "present\n".to_owned(),
            valid_goose().replace("uid\t1000\n", ""),
            valid_goose().replace("real2\t", "other2\t"),
            valid_goose().replace("before\t77", "before\t0"),
            valid_goose().replace(
                "after\t77\tdrwx------\t2\t1000",
                "after\t78\tdrwx------\t2\t1000",
            ),
            valid_goose().replace("drwx------\t2\t1000", "drwxrwxr-x\t2\t1000"),
            valid_goose().replace("drwx------\t2\t1000", "drwx------\t2\t1001"),
            valid_goose().replace("-rw-------", "-rw-------\t1\t1000\nx"),
            format!("{}{}", valid_goose(), "extra\n"),
            valid_goose().replace("real\t/home/alice", "real\t/home/other"),
            valid_goose().replace("real2\t/home/alice", "real2\t/home/other"),
            valid_goose().replace("after\t77", "after\t-"),
            valid_goose().replace(
                "before\t77\tdrwx------\t2\t1000\n",
                "before\t77\tdrwx------\t2\t1000\nbefore\t77\tdrwx------\t2\t1000\n",
            ),
        ];
        for bad in cases {
            assert!(
                parse_goose_providers_output(DIR, bad.as_bytes()).is_err(),
                "accepted malformed listing:\n{bad}"
            );
        }
    }

    #[test]
    fn goose_listing_rejects_changed_snapshot_duplicates_and_oversize() {
        // Directory identity changed during the listing.
        let changed_id = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[("alloto.json", 101, "-rw-------", 1, 1000)],
            (78, "drwx------", 2, 1000),
            DIR,
        );
        assert_eq!(
            parse_goose_providers_output(DIR, changed_id.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        // Directory mode changed during the listing.
        let changed_mode = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[("alloto.json", 101, "-rw-------", 1, 1000)],
            (77, "drwxr-xr-x", 2, 1000),
            DIR,
        );
        assert_eq!(
            parse_goose_providers_output(DIR, changed_mode.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        // Canonical resolution changed during the listing.
        let changed_real = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[("alloto.json", 101, "-rw-------", 1, 1000)],
            (77, "drwx------", 2, 1000),
            "/home/other/custom_providers",
        );
        assert_eq!(
            parse_goose_providers_output(DIR, changed_real.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );

        // Duplicate names are refused, and names that would alias on a
        // case-insensitive Windows view are refused as a collision.
        let duplicate = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[
                ("alloto.json", 101, "-rw-------", 1, 1000),
                ("alloto.json", 102, "-rw-------", 1, 1000),
            ],
            (77, "drwx------", 2, 1000),
            DIR,
        );
        assert!(parse_goose_providers_output(DIR, duplicate.as_bytes()).is_err());
        let case_collision = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &[
                ("alloto.json", 101, "-rw-------", 1, 1000),
                ("Alloto.json", 102, "-rw-------", 1, 1000),
            ],
            (77, "drwx------", 2, 1000),
            DIR,
        );
        assert_eq!(
            parse_goose_providers_output(DIR, case_collision.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        // An invalid UTF-8 name byte is refused, never lossily decoded.
        let mut invalid_utf8 = valid_goose().into_bytes();
        let position = invalid_utf8
            .windows(b"README.md".len())
            .position(|window| window == b"README.md")
            .unwrap();
        invalid_utf8[position] = 0xff;
        assert!(parse_goose_providers_output(DIR, &invalid_utf8).is_err());
        // A directory the owner cannot read and traverse fails closed.
        let unreadable = goose_output(
            1000,
            DIR,
            (77, "drw-------", 2, 1000),
            &[("alloto.json", 101, "-rw-------", 1, 1000)],
            (77, "drw-------", 2, 1000),
            DIR,
        );
        assert!(parse_goose_providers_output(DIR, unreadable.as_bytes()).is_err());

        // More than the bounded entry count is refused even for JSON leaves.
        let names: Vec<String> = (0..=MAX_GOOSE_PROVIDER_ENTRIES)
            .map(|index| format!("p{index}.json"))
            .collect();
        let entries: Vec<(&str, u64, &str, u64, u64)> = names
            .iter()
            .enumerate()
            .map(|(index, name)| (name.as_str(), 100 + index as u64, "-rw-------", 1, 1000))
            .collect();
        let oversize = goose_output(
            1000,
            DIR,
            (77, "drwx------", 2, 1000),
            &entries,
            (77, "drwx------", 2, 1000),
            DIR,
        );
        assert_eq!(
            parse_goose_providers_output(DIR, oversize.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedReplace
        );
    }

    fn probe_with(
        info: Option<(&str, crate::wsl::WslPathKind, bool, Option<&str>)>,
        home_resolved: &str,
        path_error: bool,
    ) -> crate::wsl::WslProbe {
        let mut paths = BTreeMap::new();
        if let Some((relative, kind, symlink, resolved)) = info {
            paths.insert(
                relative.to_owned(),
                crate::wsl::WslPathInfo {
                    relative: relative.to_owned(),
                    exists: true,
                    kind,
                    symlink,
                    resolved: resolved.map(str::to_owned),
                },
            );
        }
        crate::wsl::WslProbe {
            home: HOME.to_owned(),
            home_resolved: home_resolved.to_owned(),
            paths,
            mounts: vec![crate::wsl::WslMount {
                linux: "/".to_owned(),
                drive: String::new(),
                kind: crate::wsl::WslMountKind::DistroRoot,
            }],
            commands: BTreeMap::new(),
            path_errors: if path_error {
                vec![crate::wsl::WslPathError {
                    relative: ".config/goose/custom_providers".to_owned(),
                    kind: crate::wsl::WslPathErrorKind::Unresolved,
                }]
            } else {
                vec![]
            },
        }
    }

    #[test]
    fn goose_directory_proof_accepts_only_a_real_unaliased_directory() {
        use crate::wsl::WslPathKind;
        let distro = distro();
        let rel = ".config/goose/custom_providers";
        let dir = probe_with(
            Some((rel, WslPathKind::Directory, false, Some(DIR))),
            HOME,
            false,
        );
        assert_eq!(
            prove_goose_providers_logical_dir(&distro, &dir).unwrap(),
            Some(DIR.to_owned())
        );

        // A proven absent directory is `None`; an unresolved probe is not.
        let mut absent = probe_with(
            Some((rel, WslPathKind::Missing, false, Some(DIR))),
            HOME,
            false,
        );
        absent.paths.get_mut(rel).unwrap().exists = false;
        assert_eq!(
            prove_goose_providers_logical_dir(&distro, &absent).unwrap(),
            None
        );

        // The directory leaf itself being a link is refused.
        let symlink_dir = probe_with(
            Some((rel, WslPathKind::Directory, true, Some(DIR))),
            HOME,
            false,
        );
        assert_eq!(
            prove_goose_providers_logical_dir(&distro, &symlink_dir)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        // An ancestor link changes the canonical resolution and is refused.
        let aliased = probe_with(
            Some((
                rel,
                WslPathKind::Directory,
                false,
                Some("/home/alice/real/custom_providers"),
            )),
            "/home/alice/real",
            false,
        );
        assert_eq!(
            prove_goose_providers_logical_dir(&distro, &aliased)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        // A regular file at the fixed folder path is refused, not absent.
        let file = probe_with(
            Some((rel, WslPathKind::File, false, Some(DIR))),
            HOME,
            false,
        );
        assert_eq!(
            prove_goose_providers_logical_dir(&distro, &file)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        // An unresolved probe path is unknown, never absent.
        assert!(
            prove_goose_providers_logical_dir(
                &distro,
                &probe_with(
                    Some((rel, WslPathKind::Directory, false, Some(DIR))),
                    HOME,
                    true
                )
            )
            .is_err()
        );
    }

    #[test]
    fn existence_marker_accepts_only_a_single_exact_answer() {
        assert!(parse_existence_marker(b"present\n").unwrap());
        assert!(!parse_existence_marker(b"absent\n").unwrap());
        let mut crlf = b"\xef\xbb\xbf".to_vec();
        crlf.extend_from_slice(b"present\r\n");
        assert!(parse_existence_marker(&crlf).unwrap());
        for bad in [
            &b""[..],
            b"present\nextra\n",
            b"absent extra\n",
            b"yes\n",
            b"lrwxrwxrwx\n",
            b"present\0",
        ] {
            assert!(parse_existence_marker(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn gateway_env_marker_reports_presence_booleans_only() {
        // Both proven absent is the only answer that is absence.
        assert_eq!(
            parse_gateway_env_marker(b"env\t0\t0\n").unwrap(),
            AntigravityGatewayEnvPresence::Absent
        );
        // Each override is reported independently and never as a value.
        assert_eq!(
            parse_gateway_env_marker(b"env\t1\t0\n").unwrap(),
            AntigravityGatewayEnvPresence::Present {
                url: true,
                api_key: false
            }
        );
        assert_eq!(
            parse_gateway_env_marker(b"env\t0\t1\n").unwrap(),
            AntigravityGatewayEnvPresence::Present {
                url: false,
                api_key: true
            }
        );
        assert_eq!(
            parse_gateway_env_marker(b"env\t1\t1\n").unwrap(),
            AntigravityGatewayEnvPresence::Present {
                url: true,
                api_key: true
            }
        );
        // A marker that carries anything beside the two flags (for example a
        // leaked value or an extra line) is unknown, never a presence answer.
        for bad in [
            &b""[..],
            b"env\n",
            b"env\t0\n",
            b"env\t0\t0\t0\n",
            b"env\t0\t0\nenv\t0\t0\n",
            b"env\t2\t0\n",
            b"env\ttrue\tfalse\n",
            b"env\t\t\n",
            b"env\t0\t\n",
            b"env\t0\t0\0",
            b"env\t0\t0\thttps://gateway.invalid\n",
            b"present\n",
        ] {
            assert!(parse_gateway_env_marker(bad).is_err(), "accepted {bad:?}");
        }
    }

    /// The fixed script is exercised through a real POSIX `sh` so the
    /// empty-defined rule is proven on the shell side too, not only in the
    /// parser. Windows has no `sh`; the transport itself only runs it inside
    /// the distribution.
    #[cfg(unix)]
    #[test]
    fn gateway_env_script_counts_an_empty_definition_as_present() {
        use std::process::Command;

        let run = |vars: &[(&str, &str)]| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", SH_GATEWAY_ENV_PRESENCE]);
            command.env_clear();
            for (name, value) in vars {
                command.env(name, value);
            }
            let output = command.output().expect("run the fixed helper");
            assert!(output.status.success(), "the fixed helper must succeed");
            output.stdout
        };

        assert_eq!(run(&[]), b"env\t0\t0\n");
        // A defined-but-empty variable counts as present.
        assert_eq!(
            run(&[(ANTIGRAVITY_GATEWAY_ENV_NAMES[0], "")]),
            b"env\t1\t0\n"
        );
        assert_eq!(
            run(&[(ANTIGRAVITY_GATEWAY_ENV_NAMES[1], "")]),
            b"env\t0\t1\n"
        );
        let private = "synthetic-private-value-do-not-leak";
        let both = run(&[
            (ANTIGRAVITY_GATEWAY_ENV_NAMES[0], private),
            (ANTIGRAVITY_GATEWAY_ENV_NAMES[1], private),
        ]);
        assert_eq!(both, b"env\t1\t1\n");
        assert!(!String::from_utf8_lossy(&both).contains(private));
        assert_eq!(
            parse_gateway_env_marker(&both).unwrap(),
            AntigravityGatewayEnvPresence::Present {
                url: true,
                api_key: true
            }
        );
    }

    fn system_inspect(
        uid: u64,
        etc: Option<(&str, &str, u64, u64)>,
        grok: Option<(&str, &str, u64, u64)>,
        leaf: Option<(&str, &str, u64, u64)>,
    ) -> LinuxInspect {
        let mut entries = BTreeMap::new();
        let mut insert = |path: &str, value: Option<(&str, &str, u64, u64)>| {
            if let Some((kind, mode, links, owner)) = value {
                let id = format!("ino:{}", 100 + entries.len() as u64);
                entries.insert(
                    path.to_owned(),
                    LinuxStat {
                        id,
                        kind: kind.chars().next().unwrap(),
                        mode: u32::from_str_radix(mode, 8).unwrap(),
                        links,
                        owner,
                    },
                );
            }
        };
        insert(SYSTEM_ETC_DIR, etc);
        insert(GROK_SYSTEM_STATE_DIR, grok);
        insert(GROK_SYSTEM_REQUIREMENTS_PATH, leaf);
        LinuxInspect { uid, entries }
    }

    #[test]
    fn grok_policy_proof_accepts_only_safe_regular_or_proven_absent_files() {
        let present = system_inspect(
            1000,
            Some(("d", "755", 12, 0)),
            Some(("d", "755", 2, 0)),
            Some(("-", "644", 1, 0)),
        );
        let proof = prove_grok_requirements(&present).unwrap();
        assert!(proof.leaf_present());
        assert_eq!(proof, proof.clone());
        // A user-owned file/dir is also accepted; only another user is refused.
        let user_owned = system_inspect(
            1000,
            Some(("d", "755", 12, 0)),
            Some(("d", "755", 2, 1000)),
            Some(("-", "600", 1, 1000)),
        );
        assert!(prove_grok_requirements(&user_owned).unwrap().leaf_present());

        // Proven absence: parent absent, or parent present and leaf absent.
        let no_parent = system_inspect(1000, Some(("d", "755", 12, 0)), None, None);
        assert!(!prove_grok_requirements(&no_parent).unwrap().leaf_present());
        let no_leaf = system_inspect(
            1000,
            Some(("d", "755", 12, 0)),
            Some(("d", "755", 2, 0)),
            None,
        );
        assert!(!prove_grok_requirements(&no_leaf).unwrap().leaf_present());

        // A changed parent or leaf snapshot compares unequal.
        let changed_parent = system_inspect(
            1000,
            Some(("d", "755", 12, 0)),
            Some(("d", "750", 2, 0)),
            Some(("-", "644", 1, 0)),
        );
        assert_ne!(proof, prove_grok_requirements(&changed_parent).unwrap());
        let changed_leaf = system_inspect(
            1000,
            Some(("d", "755", 12, 0)),
            Some(("d", "755", 2, 0)),
            Some(("-", "600", 1, 0)),
        );
        assert_ne!(proof, prove_grok_requirements(&changed_leaf).unwrap());

        // Missing `/etc`, a non-directory parent, a directory leaf and unsafe
        // ownership/modes/links fail closed.
        let cases = [
            system_inspect(
                1000,
                None,
                Some(("d", "755", 2, 0)),
                Some(("-", "644", 1, 0)),
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("-", "755", 1, 0)),
                None,
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("d", "775", 2, 0)),
                None,
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("d", "700", 2, 1001)),
                None,
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("d", "600", 2, 0)),
                None,
            ),
            system_inspect(
                1000,
                Some(("d", "775", 12, 0)),
                Some(("d", "755", 2, 0)),
                None,
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("d", "755", 2, 0)),
                Some(("d", "755", 2, 0)),
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("d", "755", 2, 0)),
                Some(("-", "664", 1, 0)),
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("d", "755", 2, 0)),
                Some(("-", "644", 2, 0)),
            ),
            system_inspect(
                1000,
                Some(("d", "755", 12, 0)),
                Some(("d", "755", 2, 0)),
                Some(("-", "644", 1, 1001)),
            ),
        ];
        for bad in cases {
            assert!(
                prove_grok_requirements(&bad).is_err(),
                "accepted unsafe system policy snapshot: {bad:?}"
            );
        }

        // A leaf present without its parent entry is inconsistent.
        let orphan = system_inspect(
            1000,
            Some(("d", "755", 12, 0)),
            None,
            Some(("-", "644", 1, 0)),
        );
        assert_eq!(
            prove_grok_requirements(&orphan).unwrap_err().code,
            ErrorCode::Conflict
        );
    }

    #[test]
    fn fixed_paths_are_the_single_allowlisted_targets() {
        assert_eq!(
            ANTIGRAVITY_ADMIN_SETTINGS_PATH,
            "/etc/antigravity/admin_settings.json"
        );
        assert_eq!(GROK_SYSTEM_REQUIREMENTS_PATH, "/etc/grok/requirements.toml");
        assert_eq!(
            GOOSE_CUSTOM_PROVIDERS_RELATIVE,
            ".config/goose/custom_providers"
        );
        assert_eq!(MAX_GROK_REQUIREMENTS_BYTES, 64 * 1024);
        let distro = distro();
        assert_eq!(goose_custom_providers_logical_dir(&distro).unwrap(), DIR);
        // A root or Windows-unsafe home never yields a Goose provider path.
        let mut root = distro.clone();
        root.home = "/".to_owned();
        assert!(goose_custom_providers_logical_dir(&root).is_err());
        let mut unsafe_home = distro;
        unsafe_home.home = "/home/colon:name".to_owned();
        assert!(goose_custom_providers_logical_dir(&unsafe_home).is_err());
    }

    #[test]
    fn gateway_env_presence_enum_keeps_unsupported_distinct_from_absent() {
        assert_ne!(
            AntigravityGatewayEnvPresence::Unsupported,
            AntigravityGatewayEnvPresence::Absent
        );
        assert_ne!(
            AntigravityGatewayEnvPresence::Unsupported,
            AntigravityGatewayEnvPresence::Present {
                url: false,
                api_key: true
            }
        );
        assert_ne!(
            AntigravityGatewayEnvPresence::Present {
                url: true,
                api_key: false
            },
            AntigravityGatewayEnvPresence::Present {
                url: false,
                api_key: true
            }
        );
    }
}
