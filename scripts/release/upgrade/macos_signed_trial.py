#!/usr/bin/env python3
"""Test-only macOS ARM64 install/startup/restore driver for a staged update.

This is the I-side macOS trial seam for the update contract agreed with U:

* ``--phase bootstrap`` installs the starting (old) DMG into an owned scratch
  workspace, launches it with zero arguments, proves the live PID, installed
  executable, bundle version, and PID-owned window, stops it, and records the
  verified old bundle for the later phases.
* ``--phase apply`` stops any old process and stages a verified sibling candidate
  from a private re-verified snapshot of the new DMG or from a bounded
  no-follow extraction of the new ``.app.tar.gz`` payload. It atomically
  exchanges the installed bundle for the candidate, retaining the old bundle,
  then launches with zero arguments and proves the bundle version, installed
  path, and PID-owned window.
* ``--phase fail`` performs the same replacement, injects one exact controlled
  first-launch failure (exit 23 with a positively proven absent window) into the
  installed copy only, then automatically restores the verified old bundle to
  the same path and relaunches it. It reports ``restored`` only after the old
  version is proven again; any uncertainty fails closed and keeps the verified
  old bundle in the workspace.

Exactly one staged artifact is used: the DMG named by ``--staged-dmg`` or the
supported update payload named by ``--staged-archive``. It must be a regular
file inside ``--workspace``; there is no fallback to a source tree, build
output, or any other package. The DMG lane hashes its source during preflight
and allows up to the 4 GiB DMG ceiling. An ``.app.tar.gz`` preflight instead
reads no payload bytes and refuses anything above the archive validator's
128 MiB ceiling; its size and SHA-256 are proven only on the validator's bounded
``O_NOFOLLOW`` snapshot, then it is extracted into a private same-volume
candidate and published through the same atomic swap as the DMG lane. The
workspace is owned by the current user and every write is confined to it.

The controller runs one workspace per independent scenario:

* success lane: ``bootstrap(old DMG)`` then ``apply(new .app.tar.gz)``;
* failure lane: ``bootstrap(old DMG)`` then ``fail(new .app.tar.gz)`` in a
  second workspace.

``apply`` and ``fail`` require the workspace still to hold the verified old
bundle recorded by ``bootstrap``; they refuse a workspace that was already
consumed, so each scenario must start from its own ``bootstrap``. The
bootstrap checkpoint is the last write: ``run`` records it only after every
final isolation check has passed.

The driver refuses to mutate anything unless #63's positive disposable-Tart
check passes (native macOS arm64, ``kern.hv_vmm_present=1``, a ``VirtualMac*``
hardware model, and the mounted Tart runner job/source identity) and the
workspace itself sits on the guest-local APFS container of ``/`` rather than a
Tart artifacts/share mount. Product
launches use #63's isolated HOME/XDG/TMPDIR roots and network-deny sandbox, and
the real-home keychain/Alloto-named entries are compared before and after.

It is not an updater, installer product entry, release, or security downgrade.
It does not touch ``/Applications``, a real client config, a real credential, a
real keychain item, or a production update source. Stdout is one machine JSON
document; human status and tracebacks go to stderr. Exit status is non-zero
whenever readiness or restoration is not proven.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import stat
import sys
import time
import traceback
import types
from pathlib import Path

SCHEMA = 1
KIND = "alloto-macos-signed-trial"
STATE_KIND = "alloto-macos-signed-trial-state"
PHASES = ("bootstrap", "apply", "fail")
MAX_STAGED_BYTES = 4 * 1024 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
MIN_FREE_BYTES = 10 * 1024 * 1024 * 1024
REPO_ROOT = Path(__file__).resolve().parents[3]
HELPERS_PATH = REPO_ROOT / "scripts" / "upgrade-tests" / "macos-overlay" / "guest_trial.py"
ARCHIVE_HELPERS_PATH = REPO_ROOT / "scripts" / "release" / "upgrade" / "macos_archive_stage.py"


class DriverError(Exception):
    """The driver refused to run or an invariant failed."""


def fail(message: str) -> None:
    raise DriverError(message)


def exchange_directories(candidate: Path, installed: Path) -> None:
    if sys.platform != "darwin":
        fail("atomic directory exchange requires macOS renamex_np")
    try:
        rename = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True).renamex_np
    except (OSError, AttributeError) as exc:
        fail(f"atomic directory exchange is unavailable: {exc}")
    rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    rename_swap = 0x00000002  # RENAME_SWAP from macOS <stdio.h>.
    if rename(os.fsencode(candidate), os.fsencode(installed), rename_swap) != 0:
        fail(f"atomic directory exchange failed: {os.strerror(ctypes.get_errno())}")


def load_helpers(path: Path = HELPERS_PATH):
    """Load #63's isolated guest helpers read-only without writing bytecode.

    The helpers are not copied or edited: the same source the V trial uses is
    executed by path so the Tart identity, sandbox, window, PID, DMG, and
    fingerprint checks cannot drift between the two trials. The source is
    compiled and executed in memory instead of imported so that loading it
    cannot write a ``__pycache__`` entry before the disposable-Tart guard has
    run.
    """
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        fail(f"the #63 guest helpers are missing or a symlink: {path}")
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        fail(f"could not read the #63 guest helpers {path}: {exc}")
    module = types.ModuleType("alloto_macos_overlay_guest_trial")
    module.__file__ = str(path)
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception as exc:
        fail(f"could not load the #63 guest helpers {path}: {exc}")
    return module


def load_archive_helpers(path: Path = ARCHIVE_HELPERS_PATH):
    """Load the validated macOS archive extractor read-only.

    The same source the standalone archive validator uses is executed by path so
    its no-follow snapshot, bounds, tar-shape checks, and bundle verification
    cannot drift from the apply path. It is compiled in memory so loading it
    cannot write a ``__pycache__`` entry before the disposable-Tart guard runs.
    """
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        fail(f"the macOS archive helpers are missing or a symlink: {path}")
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        fail(f"could not read the macOS archive helpers {path}: {exc}")
    module = types.ModuleType("alloto_macos_archive_stage_helpers")
    module.__file__ = str(path)
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception as exc:
        fail(f"could not load the macOS archive helpers {path}: {exc}")
    return module


HELPERS = load_helpers()
ARCHIVE = load_archive_helpers()
COPY_CHUNK = 1024 * 1024


def version_key(value: str) -> tuple[int, int, int]:
    return tuple(int(part) for part in value.split("."))  # type: ignore[return-value]


def complete_tree_fingerprint(base: Path, *, max_depth: int) -> dict:
    """Fingerprint every entry in a tree, unlike the capped #63 evidence view.

    ``HELPERS.tree_fingerprint`` keeps only the first 300 entries for its
    evidence payload. Isolation decisions must see every native path in the
    watched directory, so the Alloto-named comparison below reads this complete
    list instead of an arbitrary prefix.
    """
    base = Path(base)
    if not base.exists():
        return {"exists": False, "count": 0, "sha256": None, "entries": []}
    if base.is_symlink() or not base.is_dir():
        fail(f"fingerprint root is not a real directory: {base}")
    entries: list[str] = []
    for current, dirs, files in os.walk(base, followlinks=False):
        current_path = Path(current)
        try:
            relative = current_path.relative_to(base)
        except ValueError:
            fail(f"walk escaped the fingerprint root: {current}")
        depth = len(relative.parts)
        dirs.sort()
        files.sort()
        if depth >= max_depth:
            dirs[:] = []
        for name in [*dirs, *files]:
            path = current_path / name
            info = path.lstat()
            entries.append(
                f"{path.relative_to(base)}|{stat.S_IFMT(info.st_mode):o}|"
                f"{info.st_mode & 0o777:o}|{info.st_size}|{info.st_mtime_ns}"
            )
    encoded = json.dumps(entries, separators=(",", ":")).encode()
    return {
        "exists": True,
        "count": len(entries),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "entries": entries,
    }


def complete_home_watch() -> dict:
    """Capture the complete real-home paths that isolation compares."""
    home = Path.home()
    watched = {
        "Application Support": complete_tree_fingerprint(
            home / "Library" / "Application Support", max_depth=2
        ),
        "Preferences": complete_tree_fingerprint(
            home / "Library" / "Preferences", max_depth=2
        ),
        "Caches": complete_tree_fingerprint(home / "Library" / "Caches", max_depth=2),
        "Keychains": complete_tree_fingerprint(
            home / "Library" / "Keychains", max_depth=1
        ),
    }
    keychain = home / "Library" / "Keychains" / "login.keychain-db"
    if keychain.exists() and not keychain.is_symlink():
        info = keychain.stat()
        watched["login.keychain-db"] = {
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
            "mode": info.st_mode & 0o777,
        }
    return watched


def validate_workspace(value: str) -> Path:
    """Accept only an existing, user-owned, private, non-symlink workspace."""
    raw = Path(value)
    if not raw.is_absolute():
        fail(f"--workspace must be absolute: {value!r}")
    if raw.is_symlink():
        fail(f"--workspace must not be a symlink: {raw}")
    workspace = raw.resolve()
    if not workspace.is_dir():
        fail(f"--workspace is not an existing directory: {workspace}")
    info = workspace.stat()
    if info.st_uid != os.getuid():
        fail(f"--workspace is not owned by the current user: {workspace}")
    if stat.S_IMODE(info.st_mode) & 0o022:
        fail(f"--workspace is group/world writable: {workspace}")
    if workspace == Path("/") or len(workspace.parts) < 3:
        fail(f"--workspace is too broad: {workspace}")
    forbidden = {
        Path("/"),
        Path("/Applications"),
        Path("/Library"),
        Path("/System"),
        Path("/Users"),
        Path("/Volumes"),
        Path("/private"),
        Path("/private/tmp"),
        Path("/private/var"),
        Path("/private/var/folders"),
        Path("/tmp"),
        Path("/var"),
    }
    home = Path.home().resolve()
    forbidden.update({home, home / "Library", home / "Library" / "Application Support"})
    protected = [
        home / "Library",
        home / "Documents",
        home / "Desktop",
        home / "Downloads",
        home / "Movies",
        home / "Music",
        home / "Pictures",
        home / "Public",
        home / ".ssh",
        home / ".config",
        home / ".claude",
        home / ".codex",
    ]
    if workspace in forbidden:
        fail(f"--workspace is a system or user root that must not be mutated: {workspace}")
    for root in protected:
        if workspace == root or root in workspace.parents:
            fail(f"--workspace is inside a protected user or system tree: {workspace}")
    return workspace


def select_staged_input(args: argparse.Namespace) -> tuple[str, str]:
    """Require exactly one of ``--staged-dmg`` and ``--staged-archive``."""
    dmg = getattr(args, "staged_dmg", None)
    archive = getattr(args, "staged_archive", None)
    if bool(dmg) == bool(archive):
        fail("exactly one of --staged-dmg or --staged-archive is required")
    return ("dmg", dmg) if dmg else ("archive", archive)


def require_archive_name(path: Path) -> None:
    name = Path(path).name
    if name.startswith(".") or not name.endswith(".app.tar.gz"):
        fail(f"--staged-archive must be named like an .app.tar.gz update payload: {name!r}")


def validate_staged(workspace: Path, value: str, expected_sha256: str,
                    expected_size: int, *, label: str = "--staged-dmg",
                    maximum_bytes: int = MAX_STAGED_BYTES,
                    verify_digest: bool = True) -> Path:
    """Require the one staged artifact to be a verified regular file in-workspace.

    The archive lane passes ``maximum_bytes=ARCHIVE.MAX_ARCHIVE_BYTES`` and
    ``verify_digest=False``: preflight reads no payload bytes, and the archive
    validator proves the digest on its own bounded ``O_NOFOLLOW`` snapshot
    before extraction. The DMG lane keeps its existing preflight hash.
    """
    workspace = Path(workspace).resolve()
    raw = Path(value)
    if not raw.is_absolute():
        fail(f"{label} must be absolute: {value!r}")
    if raw.is_symlink():
        fail(f"{label} must not be a symlink: {raw}")
    staged = raw.resolve()
    if workspace != staged and workspace not in staged.parents:
        fail(f"{label} escapes the owned workspace: {staged}")
    if not staged.is_file():
        fail(f"{label} is missing or not a regular file: {staged}")
    info = staged.lstat()
    if not stat.S_ISREG(info.st_mode):
        fail(f"{label} is not a regular file: {staged}")
    if info.st_size != expected_size:
        fail(f"{label} size {info.st_size} != --staged-size {expected_size}")
    if info.st_size <= 0 or info.st_size > maximum_bytes:
        fail(f"{label} size is out of bounds: {info.st_size}")
    if verify_digest:
        digest = HELPERS.sha256_file(staged)
        if digest != expected_sha256:
            fail(f"{label} sha256 {digest} != --staged-sha256 {expected_sha256}")
    return staged


def _private_directory(path: Path, workspace: Path) -> None:
    path = Path(path)
    HELPERS.within(workspace, path, "trial directory")
    if path.is_symlink():
        fail(f"trial directory must not be a symlink: {path}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        fail(f"trial path is not a directory: {path}")
    if info.st_uid != os.getuid():
        fail(f"trial directory is not owned by the current user: {path}")
    if stat.S_IMODE(info.st_mode) != 0o700:
        os.chmod(path, 0o700)


def read_state(path: Path, workspace: Path, install_app: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        fail(f"trial state is missing or a symlink: {path}")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        fail(f"trial state is not a regular file: {path}")
    if stat.S_IMODE(info.st_mode) & 0o077:
        fail(f"trial state is readable by other users: {path}")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"trial state is unreadable: {exc}")
    if not isinstance(state, dict):
        fail("trial state is not an object")
    if state.get("schema") != SCHEMA or state.get("kind") != STATE_KIND:
        fail("trial state has an unexpected schema or kind")
    if state.get("workspace") != str(workspace):
        fail("trial state belongs to a different workspace")
    old = state.get("old")
    if not isinstance(old, dict):
        fail("trial state has no verified old bundle")
    version = old.get("version")
    digest = old.get("executable_sha256")
    install_path = old.get("install_path")
    if not isinstance(version, str) or VERSION.fullmatch(version) is None:
        fail(f"trial state old version is not stable semver: {version!r}")
    if not isinstance(digest, str) or SHA256.fullmatch(digest) is None:
        fail(f"trial state old executable digest is not SHA-256: {digest!r}")
    if install_path != str(install_app):
        fail("trial state install path differs from this workspace layout")
    return state


def write_state(path: Path, workspace: Path, state: dict) -> None:
    HELPERS.within(workspace, path, "trial state")
    if path.is_symlink():
        fail(f"trial state must not be a symlink: {path}")
    if path.exists() and not path.is_file():
        fail(f"trial state must be a regular file: {path}")
    payload = json.dumps(state, indent=2, sort_keys=True) + "\n"
    temporary = workspace / f".trial-state.{os.getpid()}.{time.time_ns()}.tmp"
    if temporary.exists() or temporary.is_symlink():
        fail(f"temporary state path already exists: {temporary}")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(workspace, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary.exists():
            temporary.unlink()


def _volume(path: Path) -> dict:
    raw = HELPERS.must(
        [str(HELPERS.DISKUTIL), "info", "-plist", str(path)], timeout=30
    ).stdout
    volume = plistlib.loads(raw.encode())
    if not isinstance(volume, dict) or volume.get("MountPoint") != str(path):
        fail(f"diskutil did not describe the volume for {path}")
    filesystem = str(volume.get("FilesystemType", "")) or str(
        volume.get("FilesystemName", "")
    )
    if filesystem.lower() != "apfs":
        fail(f"the volume holding {path} is not APFS: {filesystem!r}")
    return volume


def prove_local_apfs_volume(directory: Path) -> dict:
    """Prove an existing directory is on the local APFS container of ``/``."""
    # df resolves the containing mount, including the Data volume behind
    # APFS firmlinks. diskutil accepts mount points, not arbitrary directories.
    lines = HELPERS.must(["/bin/df", "-P", str(directory)], timeout=30).stdout.splitlines()
    fields = lines[1].split(maxsplit=5) if len(lines) == 2 else []
    if (len(fields) != 6 or not fields[5].startswith("/")
            or re.fullmatch(r"/dev/disk\d+(?:s\d+)+", fields[0]) is None):
        fail(f"could not identify a local disk mount for --workspace: {directory}")
    device, mount = fields[0], Path(fields[5])
    root = _volume(Path("/"))
    workspace = _volume(mount)
    if workspace.get("DeviceNode") != device:
        fail(f"diskutil did not confirm the workspace mount device: {device}")
    root_container = root.get("APFSContainerReference")
    workspace_container = workspace.get("APFSContainerReference")
    if not isinstance(root_container, str) or not re.fullmatch(r"disk\d+", root_container):
        fail("the disposable root volume does not report an APFS container")
    if workspace_container != root_container:
        fail(
            f"--workspace is not on the guest-local APFS container of /: "
            f"{workspace_container!r} != {root_container!r}"
        )
    return {"root": root, "workspace": workspace}


def _window_helper(override, source: Path, label: str) -> Path:
    """Use the historical source helper unless a prebuilt executable is handed in."""
    if override is None:
        return HELPERS.regular_file(source, label)
    path = HELPERS.regular_file(Path(override), label)
    if not os.access(path, os.X_OK):
        fail(f"{label} must be owner-executable: {path}")
    return path


class MacSignedTrial(HELPERS.Trial):
    """One phase of the staging/launch/restore trial.

    The inherited methods are reused unchanged for the security-sensitive parts
    (Tart identity, DMG attach, bundle inspection, sandboxed zero-argument
    launch, PID/window proof, stop/absence proof, and the controlled exit-23
    failure). This class only owns the phase contract, workspace state, and the
    retain/restore decision.
    """

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.phase = args.phase
        self.expected_version = args.expected_version
        self.workspace = validate_workspace(args.workspace)
        self.artifact_kind, staged_value = select_staged_input(args)
        if self.artifact_kind == "archive":
            require_archive_name(Path(staged_value))
            self.staged = validate_staged(
                self.workspace, staged_value, args.staged_sha256, args.staged_size,
                label="--staged-archive",
                maximum_bytes=ARCHIVE.MAX_ARCHIVE_BYTES,
                verify_digest=False,
            )
            self.expected_executable_sha256 = getattr(
                args, "expected_executable_sha256", None
            )
        else:
            self.staged = validate_staged(
                self.workspace, staged_value, args.staged_sha256, args.staged_size,
            )
            self.expected_executable_sha256 = getattr(
                args, "expected_executable_sha256", None
            )
        self.root = self.workspace / "scratch"
        self.install_app = self.root / "Applications" / "Alloto.app"
        self.retained_app = self.root / "retained" / "Alloto-old.app"
        self.state_file = self.workspace / "trial-state.json"
        self.profile = self.root / "deny-network.sb"
        self.swift_cache = self.root / "swift-cache"
        self.shots_dir = self.root / "screenshots"
        self.foreground_helper = _window_helper(
            getattr(args, "window_foreground", None),
            REPO_ROOT / "scripts" / "release" / "macos-window-foreground.swift",
            "foreground window helper",
        )
        self.window_helper = _window_helper(
            getattr(args, "window_id", None),
            REPO_ROOT / "scripts" / "release" / "macos-window-id.swift",
            "window id helper",
        )
        self.minimum_check = HELPERS.regular_file(
            REPO_ROOT / "scripts" / "check-macos-minimum.sh", "minimum OS check"
        )
        self.lines: list[str] = []
        self.children: set[int] = set()
        self.processes: dict[int, object] = {}
        self.mounts: list[Path] = []
        self.guest: dict = {}
        self.network_witness = ""
        self.pending_state: dict | None = None

    # -- inherited logging must never pollute the machine JSON on stdout --

    def log(self, message: str, **fields: object) -> None:
        suffix = " ".join(f"{key}={value}" for key, value in fields.items())
        line = f"{message}{(' ' + suffix) if suffix else ''}"
        self.lines.append(line)
        print(line, file=sys.stderr, flush=True)

    # -- read-only preflight, before any workspace write --

    def prove_workspace_volume(self) -> dict:
        return prove_local_apfs_volume(self.workspace)

    def verify_guest(self) -> None:
        runner = HELPERS.verify_disposable_tart_runner()
        source = Path(runner["source_root"]).resolve()
        if self.workspace == source or source in self.workspace.parents:
            fail("--workspace must be outside the transferred Tart source snapshot")
        artifacts_value = runner.get("artifacts_root")
        if artifacts_value:
            artifacts = Path(artifacts_value).resolve()
            if self.workspace == artifacts or artifacts in self.workspace.parents:
                fail("--workspace must be outside the Tart artifacts/share volume")
        shared_value = getattr(HELPERS, "TART_SHARED", None)
        if shared_value is not None:
            shared = Path(shared_value).resolve()
            if self.workspace == shared or shared in self.workspace.parents:
                fail(
                    "--workspace must not be on the Tart artifacts/share volume: "
                    f"{self.workspace}"
                )
        if platform.machine() != "arm64":
            fail(f"this trial requires native macOS arm64, not {platform.machine()!r}")
        volume = self.prove_workspace_volume()
        root_volume = volume["root"]
        workspace_volume = volume["workspace"]
        filesystem = str(root_volume.get("FilesystemType", "")) or str(
            root_volume.get("FilesystemName", "")
        )
        gui = HELPERS.result(["launchctl", "print", f"gui/{os.getuid()}"], timeout=20)
        if gui.returncode != 0:
            fail("no GUI session is available for the installed app")
        free = shutil.disk_usage(self.workspace).free
        if free < MIN_FREE_BYTES:
            fail(f"less than {MIN_FREE_BYTES} bytes free in the owned workspace")
        self.guest = {
            "tart_runner": runner,
            "os": HELPERS.must(["sw_vers", "-productVersion"]).stdout.strip(),
            "os_build": HELPERS.must(["sw_vers", "-buildVersion"]).stdout.strip(),
            "arch": platform.machine(),
            "uid": os.getuid(),
            "console_user": HELPERS.must(
                ["stat", "-f", "%Su", "/dev/console"]
            ).stdout.strip(),
            "volume": {
                "filesystem": filesystem,
                "mount_point": root_volume.get("MountPoint"),
                "device": root_volume.get("DeviceIdentifier"),
                "apfs_container": root_volume.get("APFSContainerReference"),
            },
            "workspace_volume": {
                "filesystem": str(workspace_volume.get("FilesystemType", ""))
                or str(workspace_volume.get("FilesystemName", "")),
                "mount_point": workspace_volume.get("MountPoint"),
                "device": workspace_volume.get("DeviceIdentifier"),
                "apfs_container": workspace_volume.get("APFSContainerReference"),
            },
            "gui_session": True,
            "disk_free_bytes": free,
        }
        self.log("positive disposable Tart ARM64 guest verified", arch=platform.machine())

    # -- confined scratch setup --

    def _write_profile(self) -> None:
        if self.profile.is_symlink():
            fail(f"sandbox profile must not be a symlink: {self.profile}")
        real_home = Path.home()
        profile = "\n".join([
            "(version 1)",
            "(allow default)",
            "(deny network-outbound)",
            "(deny network-inbound)",
            "(deny file-write*)",
            f"(allow file-write* (subpath {json.dumps(str(self.root))}))",
            '(allow file-write* (subpath "/private/var/folders"))',
            '(allow file-write* (literal "/dev/null"))',
            f"(deny file-read* (subpath {json.dumps(str(real_home / 'Library' / 'Keychains'))}))",
            f"(deny file-read* (subpath {json.dumps(str(real_home / '.claude'))}))",
            f"(deny file-read* (subpath {json.dumps(str(real_home / '.codex'))}))",
            f"(deny file-read* (subpath {json.dumps(str(real_home / '.config'))}))",
            f"(deny file-read* (subpath {json.dumps(str(real_home / 'Library' / 'Application Support' / 'Claude'))}))",
            f"(deny file-read* (subpath {json.dumps(str(real_home / 'Library' / 'Application Support' / 'Claude-3p'))}))",
        ]) + "\n"
        self.profile.write_text(profile, encoding="utf-8")
        os.chmod(self.profile, 0o600)

    def ensure_dirs(self) -> None:
        directories = [
            self.root,
            self.root / "Applications",
            self.root / "logs",
            self.root / "shots",
            self.root / "cwd",
            self.root / "home",
            self.root / "tmp",
            self.root / "mnt",
            self.root / "retained",
            self.root / "failed",
            self.root / "backup",
            self.swift_cache,
            self.shots_dir,
        ]
        for name in ("config", "cache", "data", "state"):
            directories.append(self.root / "app-state" / name)
        for directory in directories:
            _private_directory(directory, self.workspace)
        self._write_profile()

    # -- state and version gates --

    def require_empty_bootstrap(self) -> None:
        for path in (self.state_file, self.install_app, self.retained_app):
            if path.exists() or path.is_symlink():
                fail(f"bootstrap requires an empty workspace, found: {path}")

    def load_state(self) -> dict:
        return read_state(self.state_file, self.workspace, self.install_app)

    def save_state(self, state: dict) -> None:
        write_state(self.state_file, self.workspace, state)

    def require_newer(self, old_version: str) -> None:
        if version_key(self.expected_version) <= version_key(old_version):
            fail(
                f"staged version {self.expected_version} is not newer than the "
                f"verified old version {old_version}"
            )

    def require_installed_old(self, old: dict) -> dict:
        if self.install_app.is_symlink() or not self.install_app.is_dir():
            fail(f"the installed old bundle is missing: {self.install_app}")
        return self.inspect_app(
            self.install_app,
            old["executable_sha256"],
            old["version"],
            "installed old before replacement",
        )

    # -- operations; overridable in tests without a guest or a real DMG --

    def stop_installed(self, app: Path) -> list[dict]:
        executable = (app / "Contents" / "MacOS" / "alloto-desktop").resolve()
        listing = HELPERS.must([str(HELPERS.PS), "-axo", "pid="], timeout=30).stdout
        stopped: list[dict] = []
        for token in listing.split():
            try:
                pid = int(token)
            except ValueError:
                continue
            if pid == os.getpid():
                continue
            try:
                runtime = Path(HELPERS.proc_pidpath(pid)).resolve()
            except (HELPERS.TrialError, OSError):
                continue
            if runtime != executable:
                continue
            record = self.stop_process(pid)
            absent = self.proven_absent_window(pid, "old before replacement")
            record["window_after_stop"] = "absent"
            record["window_lookup_after_stop"] = absent["lookup"]
            stopped.append(record)
        self.log("checked for running old processes", stopped=len(stopped))
        return stopped

    def replace_old(self, label: str, old: dict) -> tuple[dict, dict]:
        self.require_installed_old(old)
        if self.retained_app.exists() or self.retained_app.is_symlink():
            fail(f"the retained old bundle already exists: {self.retained_app}")
        self.stop_installed(self.install_app)
        installation = self.install_staged(label, self.expected_version, replacing=True)
        record = self.inspect_app(
            self.retained_app,
            old["executable_sha256"],
            old["version"],
            "retained old bundle",
        )
        self.log("retained the verified old bundle", path=self.retained_app)
        return installation, {
            "path": str(self.retained_app),
            "version": record["bundle_short_version"],
            "executable_sha256": record["executable_sha256"],
        }

    # -- verified, confined staging --

    @staticmethod
    def _assert_within(root: Path, candidate: Path, label: str) -> Path:
        root = Path(root).resolve()
        resolved = Path(candidate).resolve()
        if resolved != root and root not in resolved.parents:
            fail(f"{label} escapes {root}: {resolved}")
        return resolved

    def _reject_escaping_symlinks(self, root: Path, mount: Path, label: str) -> None:
        root = Path(root).resolve()
        for current, dirs, files in os.walk(root, followlinks=False):
            current_path = Path(current)
            for name in [*dirs, *files]:
                path = current_path / name
                if path.is_symlink():
                    self._assert_within(mount, path, f"{label} bundle symlink {path.name}")
            dirs[:] = [name for name in dirs if not (current_path / name).is_symlink()]

    def _verified_mounted_app(self, mount: Path, label: str) -> Path:
        mount = Path(mount)
        if mount.is_symlink() or not mount.is_dir():
            fail(f"{label}: the DMG mount point is missing or a symlink: {mount}")
        app = mount / "Alloto.app"
        if app.is_symlink():
            fail(f"{label}: the mounted app bundle is a symlink: {app}")
        resolved = self._assert_within(mount, app, f"{label} mounted app bundle")
        if not resolved.is_dir():
            fail(f"{label}: the mounted app bundle is missing: {resolved}")
        self._reject_escaping_symlinks(resolved, mount, label)
        return resolved

    def _candidate_app(self, label: str) -> Path:
        _private_directory(self.install_app.parent, self.workspace)
        candidate = self.install_app.parent / (
            f".{self.install_app.name}.candidate-{label}-{os.getpid()}-{time.time_ns()}"
        )
        HELPERS.within(self.workspace, candidate, "candidate app")
        if candidate.exists() or candidate.is_symlink():
            fail(f"{label}: the candidate app path already exists: {candidate}")
        return candidate

    @staticmethod
    def _discard(path: Path) -> None:
        if path.is_symlink() or path.is_file():
            path.unlink(missing_ok=True)
        elif path.is_dir():
            shutil.rmtree(path, ignore_errors=True)

    def _publish_candidate(self, candidate: Path, archive: Path | None) -> None:
        if archive is None:
            if self.install_app.exists() or self.install_app.is_symlink():
                fail("the install target appeared before the verified rename")
            os.replace(candidate, self.install_app)
            return
        if self.install_app.is_symlink() or not self.install_app.is_dir():
            fail(f"the bundle to exchange is missing or a symlink: {self.install_app}")
        if archive.exists() or archive.is_symlink():
            fail(f"the displaced bundle destination already exists: {archive}")
        # Put the candidate at the empty archive path first, so one successful
        # swap publishes the candidate and saves the displaced bundle together.
        os.replace(candidate, archive)
        try:
            exchange_directories(archive, self.install_app)
        except DriverError:  # A failed swap did not change either directory.
            self._discard(archive)
            raise

    def _snapshot_staged(self, label: str) -> Path:
        """Copy the staged DMG into a private, re-verified snapshot to mount.

        The DMG that was validated when the driver started is never the object
        handed to ``hdiutil``: a snapshot is streamed in without following
        symlinks and its digest and size are proven again before the mount.
        """
        snapshots = self.root / "mnt" / "snapshots"
        _private_directory(snapshots, self.workspace)
        destination = snapshots / f"{label}-{os.getpid()}-{time.time_ns()}.dmg"
        if destination.exists() or destination.is_symlink():
            fail(f"{label}: the private staged snapshot already exists: {destination}")
        try:
            source_fd = os.open(self.staged, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            fail(f"{label}: the staged DMG could not be opened without following symlinks: {exc}")
        target_fd = -1
        try:
            info = os.fstat(source_fd)
            if not stat.S_ISREG(info.st_mode):
                fail(f"{label}: the staged DMG is no longer a regular file")
            if info.st_size != self.args.staged_size:
                fail(f"{label}: the staged DMG size changed before the snapshot")
            target_fd = os.open(
                destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
            digest = hashlib.sha256()
            with os.fdopen(source_fd, "rb", closefd=False) as source, \
                    os.fdopen(target_fd, "wb") as target:
                target_fd = -1
                while chunk := source.read(COPY_CHUNK):
                    digest.update(chunk)
                    target.write(chunk)
                target.flush()
                os.fsync(target.fileno())
        except BaseException:
            if target_fd >= 0:
                os.close(target_fd)
            destination.unlink(missing_ok=True)
            raise
        finally:
            os.close(source_fd)
        if digest.hexdigest() != self.args.staged_sha256:
            destination.unlink(missing_ok=True)
            fail(f"{label}: the private staged snapshot does not match --staged-sha256")
        os.chmod(destination, 0o600)
        HELPERS.regular_file(destination, f"{label} private staged snapshot")
        return destination

    def install_staged(self, label: str, version: str, *, replacing: bool = False) -> dict:
        if not replacing and (self.install_app.exists() or self.install_app.is_symlink()):
            fail(f"{label}: the install target already exists")
        if self.artifact_kind == "archive":
            return self._install_archive_staged(label, version, replacing=replacing)
        snapshot = self._snapshot_staged(label)
        mount = self.root / "mnt" / label
        candidate = self._candidate_app(label)
        mounted = None
        candidate_record = None
        try:
            mounted = self.attach_dmg(snapshot, mount, self.args.staged_sha256, label)
            mounted_app = self._verified_mounted_app(mount, label)
            executable = HELPERS.regular_file(
                mounted_app / "Contents" / "MacOS" / "alloto-desktop",
                f"{label} mounted executable",
            )
            mounted_sha256 = HELPERS.sha256_file(executable)
            if (
                self.expected_executable_sha256 is not None
                and mounted_sha256 != self.expected_executable_sha256
            ):
                fail(
                    f"{label}: mounted executable sha256 {mounted_sha256} != "
                    f"expected {self.expected_executable_sha256}"
                )
            mounted_record = self.inspect_app(
                mounted_app, mounted_sha256, version, f"{label} mounted", check_minimum=False
            )
            completed = HELPERS.result(
                [str(HELPERS.DITTO), str(mounted_app), str(candidate)], timeout=180
            )
            if completed.returncode != 0:
                fail(f"{label}: ditto stage failed: {completed.stderr[-1000:]}")
            self._reject_escaping_symlinks(candidate, candidate, f"{label} candidate")
            candidate_record = self.inspect_app(
                candidate, mounted_sha256, version, f"{label} staged candidate"
            )
            self._publish_candidate(candidate, self.retained_app if replacing else None)
            installed_record = self.inspect_app(
                self.install_app, mounted_sha256, version, f"{label} installed"
            )
        finally:
            self._discard(candidate)
            if mounted is not None:
                self.detach_dmg(mount)
        self.log("installed the verified staged snapshot at the same path", label=label,
                 path=self.install_app, version=version)
        return {
            "staged": {
                "kind": "dmg",
                "path": str(self.staged),
                "sha256": self.args.staged_sha256,
                "size": self.args.staged_size,
            },
            "snapshot": str(snapshot),
            "mounted": mounted,
            "mounted_app": mounted_record,
            "staged_candidate": candidate_record,
            "installed_app": installed_record,
            "install_path": str(self.install_app),
        }

    def _install_archive_staged(self, label: str, version: str, *,
                                replacing: bool = False) -> dict:
        """Extract the verified archive to a same-volume candidate, then swap.

        The archive digest and size are proven again by the archive helper on a
        no-follow snapshot; extraction happens in a private directory on the
        workspace volume. The verified bundle is then published through the same
        atomic candidate/retained swap the DMG lane uses.
        """
        candidate = self._candidate_app(label)
        candidate_record = None
        try:
            try:
                extraction = ARCHIVE.extract_archive_to_candidate(
                    str(self.staged),
                    self.args.staged_sha256,
                    self.args.staged_size,
                    version,
                    str(candidate),
                    str(self.workspace),
                    self.expected_executable_sha256,
                )
            except ARCHIVE.ArchiveStageError as exc:
                fail(f"{label}: the staged archive was refused: {exc}")
            self._reject_escaping_symlinks(candidate, candidate, f"{label} candidate")
            executable_sha256 = extraction["app"]["executable"]["sha256"]
            candidate_record = self.inspect_app(
                candidate, executable_sha256, version, f"{label} staged candidate"
            )
            self._publish_candidate(candidate, self.retained_app if replacing else None)
            installed_record = self.inspect_app(
                self.install_app, executable_sha256, version, f"{label} installed"
            )
        finally:
            self._discard(candidate)
        self.log("installed the verified extracted archive at the same path", label=label,
                 path=self.install_app, version=version)
        return {
            "artifact": {
                "kind": "app.tar.gz",
                "path": str(self.staged),
                "sha256": self.args.staged_sha256,
                "size": self.args.staged_size,
            },
            "staged": {
                "kind": "app.tar.gz",
                "path": str(self.staged),
                "sha256": self.args.staged_sha256,
                "size": self.args.staged_size,
            },
            "extraction": extraction,
            "snapshot": None,
            "mounted": None,
            "mounted_app": None,
            "staged_candidate": candidate_record,
            "installed_app": installed_record,
            "install_path": str(self.install_app),
        }

    def launch_prove(self, label: str, version: str) -> dict:
        launch = self.launch(label, self.install_app, version)
        stopped = self.stop_and_verify(label, self.install_app, launch)
        record = dict(launch["record"])
        record["stop"] = stopped
        return record

    def controlled_failure(self, label: str) -> dict:
        record = self.controlled_failed_first_launch(label, self.install_app)
        if record.get("exit_code") != 23:
            fail(f"{label}: controlled failure did not exit exactly 23")
        if record.get("window_after_failure") != "absent":
            fail(f"{label}: controlled failure did not positively prove an absent window")
        return record

    def restore_old(self, old: dict, failed_version: str) -> dict:
        # Stage a verified copy; the retained backup survives any restore or
        # relaunch error.
        if self.retained_app.is_symlink() or not self.retained_app.is_dir():
            fail(f"the retained old bundle is missing or a symlink: {self.retained_app}")
        retained = self.inspect_app(
            self.retained_app,
            old["executable_sha256"],
            old["version"],
            "retained old before restore",
        )
        failed = self.root / "failed" / f"Alloto-failed-{failed_version}.app"
        if failed.exists() or failed.is_symlink():
            fail(f"the failed new bundle destination already exists: {failed}")
        _private_directory(failed.parent, self.workspace)
        candidate = self._candidate_app(f"restore-{failed_version}")
        try:
            completed = HELPERS.result(
                [str(HELPERS.DITTO), str(self.retained_app), str(candidate)], timeout=180
            )
            if completed.returncode != 0:
                fail(f"staging the verified old bundle failed: {completed.stderr[-1000:]}")
            self._reject_escaping_symlinks(candidate, candidate, "restore candidate")
            candidate_record = self.inspect_app(
                candidate,
                old["executable_sha256"],
                old["version"],
                "restored old staged candidate",
            )
            occupied = self.install_app.exists() or self.install_app.is_symlink()
            self._publish_candidate(candidate, failed if occupied else None)
            restored = self.inspect_app(
                self.install_app,
                old["executable_sha256"],
                old["version"],
                "restored old at the same path",
            )
        finally:
            self._discard(candidate)
        self.log("restored the verified old bundle to the same path",
                 path=self.install_app, version=old["version"])
        return {
            "retained": {
                "path": str(self.retained_app),
                "version": retained["bundle_short_version"],
                "executable_sha256": retained["executable_sha256"],
            },
            "staged_candidate": candidate_record,
            "failed": {"path": str(failed), "version": failed_version},
            "restored": {
                "path": str(self.install_app),
                "version": restored["bundle_short_version"],
                "executable_sha256": restored["executable_sha256"],
            },
        }

    # -- isolation evidence --

    def home_snapshot(self):
        return complete_home_watch()

    def check_isolation(self, before, after, home: Path | None = None) -> dict:
        if not isinstance(before, dict) or not isinstance(after, dict):
            return {}
        home = Path.home() if home is None else Path(home)
        if before.get("login.keychain-db") != after.get("login.keychain-db"):
            fail("the real login keychain metadata changed during the trial")
        allowed_preferences = {"ai.alloto.desktop.plist"}
        summary: dict = {}
        for name in ("Application Support", "Preferences", "Caches", "Keychains"):
            prior = {entry.split("|", 1)[0]: entry for entry in before[name]["entries"]}
            current = {entry.split("|", 1)[0]: entry for entry in after[name]["entries"]}
            prior_named = {
                entry.split("|", 1)[0]: entry
                for entry in HELPERS.alloto_named(list(prior.values()))
            }
            current_named = {
                entry.split("|", 1)[0]: entry
                for entry in HELPERS.alloto_named(list(current.values()))
            }
            added = sorted(set(current_named) - set(prior_named))
            removed = sorted(set(prior_named) - set(current_named))
            changed = sorted(
                path for path in set(prior_named) & set(current_named)
                if prior_named[path] != current_named[path]
            )
            unexpected_added = [
                path for path in added
                if not (name == "Preferences" and path in allowed_preferences)
            ]
            unexpected_changed = [
                path for path in changed
                if not (name == "Preferences" and path in allowed_preferences)
            ]
            if unexpected_added or removed or unexpected_changed:
                fail(
                    f"an unexpected Alloto-named entry changed in the real "
                    f"~/Library/{name}: added={unexpected_added} removed={removed} "
                    f"changed={unexpected_changed}"
                )
            summary[name] = {
                "alloto_named": sorted(current_named),
                "observed_added": added,
                "observed_removed": removed,
                "observed_changed": changed,
                "before": {
                    "exists": before[name].get("exists"),
                    "count": before[name].get("count"),
                    "sha256": before[name].get("sha256"),
                },
                "after": {
                    "exists": after[name].get("exists"),
                    "count": after[name].get("count"),
                    "sha256": after[name].get("sha256"),
                },
            }
        known = {}
        plist = home / "Library" / "Preferences" / "ai.alloto.desktop.plist"
        if plist.is_file() and not plist.is_symlink():
            with plist.open("rb") as stream:
                values = plistlib.load(stream)
            if set(values) != {"NSAutoFillHeuristicControllerEnabled"}:
                fail(f"the real app preference contains unexpected keys: {sorted(values)}")
            known = {
                "path": "~/Library/Preferences/ai.alloto.desktop.plist",
                "keys": values,
                "source": "the only real-home write attributable to the app in the "
                          "disposable guest account; it is not a product setting",
            }
        return {"real_home": summary, "known_appkit_preference": known,
                "login_keychain_unchanged": True}

    # -- per-phase hooks; the inert base keeps the historical paths unchanged --

    def prepare_phase(self) -> None:
        """Run before the real-home snapshot; the historical path does nothing."""

    def finish_phase(self, result: dict) -> None:
        """Run after the final isolation check; the historical path does nothing."""

    # -- phases --

    def common(self, phase: str, status: str, version: str, executable_sha256: str,
               proof: dict, old: dict | None = None) -> dict:
        result = {
            "schema": SCHEMA,
            "kind": KIND,
            "phase": phase,
            "status": status,
            "expected_version": self.expected_version,
            "verified_version": version,
            "installed_path": str(self.install_app),
            "executable_sha256": executable_sha256,
            "pid_proof": proof,
            "artifact_kind": self.artifact_kind,
            "staged": {
                "kind": self.artifact_kind,
                "path": str(self.staged),
                "sha256": self.args.staged_sha256,
                "size": self.args.staged_size,
            },
            "workspace": str(self.workspace),
            "guest": self.guest,
            "isolation": {
                "network_deny_control": self.network_witness,
            },
        }
        if old is not None:
            result["old"] = old
        return result

    def bootstrap(self) -> dict:
        self.ensure_dirs()
        self.require_empty_bootstrap()
        installation = self.install_staged("bootstrap-old", self.expected_version)
        proof = self.launch_prove("bootstrap-old-zero-arg", self.expected_version)
        if proof.get("runtime_bundle_version") != self.expected_version:
            fail("bootstrap launch did not report the expected bundle version")
        state = {
            "schema": SCHEMA,
            "kind": STATE_KIND,
            "workspace": str(self.workspace),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "old": {
                "version": self.expected_version,
                "executable_sha256": installation["installed_app"]["executable_sha256"],
                "install_path": str(self.install_app),
            },
            "bootstrap": {
                "staged": installation["staged"],
                "pid_proof": proof,
            },
        }
        # The checkpoint is written by run() only after the final isolation
        # comparison succeeds; a partially isolated bootstrap is not recorded.
        self.pending_state = state
        self.log("bootstrap ready", version=self.expected_version,
                 pid=proof.get("pid"), path=self.install_app)
        result = self.common("bootstrap", "ready", self.expected_version,
                             installation["installed_app"]["executable_sha256"], proof)
        result["installation"] = installation
        return result

    def apply(self) -> dict:
        self.ensure_dirs()
        state = self.load_state()
        old = state["old"]
        self.require_newer(old["version"])
        installation, retained = self.replace_old("apply-new", old)
        try:
            proof = self.launch_prove("apply-new-zero-arg", self.expected_version)
        except Exception as exc:
            raise DriverError(
                "the new version did not prove zero-argument startup; the verified "
                f"old bundle is retained at {self.retained_app}: {exc}"
            ) from exc
        if proof.get("runtime_bundle_version") != self.expected_version:
            fail("the new process did not report the expected bundle version")
        self.log("apply ready", version=self.expected_version,
                 pid=proof.get("pid"), path=self.install_app)
        result = self.common("apply", "ready", self.expected_version,
                             installation["installed_app"]["executable_sha256"],
                             proof, old)
        result["installation"] = installation
        result["retained_old"] = retained
        return result

    def fail(self) -> dict:
        self.ensure_dirs()
        state = self.load_state()
        old = state["old"]
        self.require_newer(old["version"])
        installation, retained = self.replace_old("fail-new", old)
        try:
            failure = self.controlled_failure("fail-new-first-launch")
        except Exception as exc:
            raise DriverError(
                "the controlled startup failure was not exact, so no restore was "
                f"claimed; the verified old bundle is retained at {self.retained_app}: {exc}"
            ) from exc
        try:
            restore = self.restore_old(old, self.expected_version)
        except Exception as exc:
            raise DriverError(
                "restoration is uncertain, so no restore was claimed; the verified "
                f"old bundle is retained at {self.retained_app}: {exc}"
            ) from exc
        try:
            proof = self.launch_prove("fail-restored-old-zero-arg", old["version"])
        except Exception as exc:
            raise DriverError(
                "the restored old version did not prove zero-argument startup; the "
                f"verified old bundle is retained at {self.retained_app}: {exc}"
            ) from exc
        if proof.get("runtime_bundle_version") != old["version"]:
            fail("the restored old process did not report the recorded old version")
        self.log("fail restored the old version", version=old["version"],
                 pid=proof.get("pid"), path=self.install_app)
        result = self.common("fail", "restored", old["version"],
                             old["executable_sha256"], proof, old)
        result["installation"] = installation
        result["attempted_version"] = self.expected_version
        result["retained_old"] = retained
        result["controlled_failure"] = failure
        result["restore"] = restore
        return result

    def run(self) -> dict:
        self.verify_guest()
        self.ensure_dirs()
        self.prepare_phase()
        before = self.home_snapshot()
        self.network_witness = self.network_control()
        if self.phase == "bootstrap":
            result = self.bootstrap()
        elif self.phase == "apply":
            result = self.apply()
        else:
            result = self.fail()
        after = self.home_snapshot()
        isolation = self.check_isolation(before, after)
        isolation["network_deny_control"] = self.network_witness
        result["isolation"] = isolation
        self.finish_phase(result)
        if self.pending_state is not None:
            # Bootstrap's checkpoint is the last write: it exists only once
            # every final isolation check has passed.
            self.save_state(self.pending_state)
            self.pending_state = None
        return result


def _sha256_argument(value: str) -> str:
    if SHA256.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("must be 64 lowercase hexadecimal characters")
    return value


def _version_argument(value: str) -> str:
    if VERSION.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("must be a stable X.Y.Z version")
    return value


def _size_argument(value: str) -> int:
    try:
        size = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a decimal byte count") from exc
    if size <= 0 or size > MAX_STAGED_BYTES:
        raise argparse.ArgumentTypeError(
            f"must be between 1 and {MAX_STAGED_BYTES} bytes"
        )
    return size


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--phase", required=True, choices=PHASES)
    parser.add_argument("--staged-dmg",
                        help="verified DMG staged inside --workspace")
    parser.add_argument("--staged-archive",
                        help="verified .app.tar.gz staged inside --workspace")
    parser.add_argument("--staged-sha256", required=True, type=_sha256_argument)
    parser.add_argument("--staged-size", required=True, type=_size_argument)
    parser.add_argument("--expected-executable-sha256", type=_sha256_argument,
                        help="optional pinned executable digest for the staged "
                             "archive or mounted DMG")
    parser.add_argument("--workspace", required=True,
                        help="existing private directory this trial may mutate")
    parser.add_argument("--expected-version", required=True, type=_version_argument)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    trial: MacSignedTrial | None = None
    try:
        trial = MacSignedTrial(args)
        result = trial.run()
    except Exception as exc:
        result = {
            "schema": SCHEMA,
            "kind": KIND,
            "phase": args.phase,
            "status": "failed",
            "error": str(exc),
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        traceback.print_exc(file=sys.stderr)
        return 1
    finally:
        if trial is not None:
            trial.cleanup()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
