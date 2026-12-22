#!/usr/bin/env python3
"""Prepare one synthetic baseline and observe one in-place update case.

The harness never performs the update, the restore, or the new-version
readiness. It only:

* copies the verified old build into an isolated Applications root before the
  trigger and proves that installed old bundle statically,
* launches the installed old app once in the explicitly inert fixture-feature
  baseline mode (none of the three case variables) with an allowlisted private
  environment, observes the old window, the running executable's actual OS
  vnode identity and path bound to the hashed installed file, and the
  PID-owned layer-0 window, then stops it; this is only allowed after the
  compiled fixture confinement contract is recognized statically and its
  marker strings are proven compiled into both the old and new executables,
* launches the installed old app exactly once per case with zero arguments and
  the allowlisted private environment plus the case/loopback variables,
* observes the product's own check, download, verification, install, relaunch,
  and recovery externally through Darwin ``proc_pidinfo`` start time,
  ``proc_pidpath``, ``lsof`` executable vnode identity, the installed bundle
  metadata and digest, complete HTTP GET deliveries, and the PID-owned window,
* reads the product's actual sanitized markers and durable
  ``updater/activation/<txn>/state.json`` record (never synthetic helper
  events), then stops the fixture and any process it launched; it never swaps,
  restores, rolls back, or launches the new build itself.

Cases:

* ``ready``: complete success means the durable record is ``committed`` with no
  failure and the exact original old pid/start and candidate child pid/start,
  the product markers show check available -> staged -> restart armed ->
  window ready -> committed, a distinct new process bound to the hashed
  installed new executable is live and owns one window at the same path, the
  original old process is gone, and the state holds stable.
* ``no-ready``: the candidate new process must be externally observed launched
  without ever painting a window, stay alive through the helper's 30 s
  readiness timeout, and exit; the durable record must record the terminal
  ``rolled-back`` phase with failure ``window-timeout`` (never ``child-exited``);
  the old bundle must be restored on disk within a separate monotonic 30 s
  restore bound after candidate exit; a distinct relaunched old process bound
  to the restored hashed file must be live and windowed within a separate
  monotonic 5 s relaunch bound; the ``ALLOTO_INPLACE_ROLLED_BACK`` marker and
  the complete phase evidence must be present and the state must hold stable.
  The current product defect (child exits after about 2 s with
  ``child-exited``) fails closed here instead of passing.
* ``tampered``: the exact signed catalog is served but the artifact body is
  altered by one byte; both the catalog and the altered artifact must be
  delivered as complete GET bodies (not HEAD or a disconnect), the product log
  must contain the actual ``ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED
  stage=download`` refusal and no staging/activation/helper mark, no durable
  activation record may exist, and the installed old bundle's inode and digest
  must remain unchanged with the exact same original PID/start alive and
  windowed and no handoff.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import plistlib
import pwd
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from contract import (  # noqa: E402
    ACTIVATION_DIR,
    CASE_ENV_CASE,
    CASE_ENV_NAMES,
    CASE_ENV_PORT,
    CASE_ENV_ROOT,
    CASE_VALUES,
    DEFAULT_FEATURE,
    HELPER_NAME,
    HELPER_READY_TIMEOUT_SECONDS,
    MARKER_CHECK,
    MARKER_COMMITTED,
    MARKER_INPLACE_ERROR,
    MARKER_INTEGRITY_REJECTED,
    MARKER_NO_READY,
    MARKER_RECOVERY_REQUIRED,
    MARKER_REFUSED,
    MARKER_RESTART_ARMED,
    MARKER_ROLLED_BACK,
    MARKER_STAGED,
    MARKER_WINDOW_READY,
    MARKER_WINDOW_READY_FAILED,
    STATE_FILE,
    STATE_SCHEMA,
    TRIAL_FAILURES,
    TRIAL_PHASES,
    TRIAL_RECORD_KEYS,
    UPDATER_DIR,
    compiled_marker_problems,
    fixture_source_problems,
)
from fixture import FixtureServer  # noqa: E402

INSTALLED_APP = Path("Applications") / "Alloto.app"
EXECUTABLE_REL = Path("Contents") / "MacOS" / "alloto-desktop"
HELPER_REL = Path("Contents") / "MacOS" / HELPER_NAME
INFO_PLIST_REL = Path("Contents") / "Info.plist"
WINDOW_HELPER_REL = Path("scripts") / "release" / "macos-window-id.swift"
MINIMUM_CHECK_REL = Path("scripts") / "check-macos-minimum.sh"
CASE_ROOT_ENV = CASE_ENV_ROOT
CASE_PORT_ENV = CASE_ENV_PORT
CASE_VALUE_ENV = CASE_ENV_CASE
MACHO_ARCH = "x86_64"
BUNDLE_IDENTIFIER = "ai.alloto.desktop"
MINIMUM_SYSTEM = "12.0"
SAMPLE_INTERVAL = 0.4
OLD_BASELINE_TIMEOUT = 30.0
READY_TIMEOUT = 150.0
NO_READY_TIMEOUT = 180.0
NO_READY_RESTORE_BUDGET = 30.0
NO_READY_RELAUNCH_SLACK = 5.0
NO_READY_TIMEOUT_TOLERANCE = 1.0
TAMPER_ARTIFACT_DEADLINE = 30.0
TAMPER_REJECTION_DEADLINE = 30.0
STABLE_HOLD = 1.0
START_CAPTURE_TIMEOUT = 5.0
HEX64 = re.compile(r"[0-9a-f]{64}")
TXN_RE = re.compile(r"[0-9]+-[0-9]+")
RUNNER_CONTEXT = {
    "GITHUB_ACTIONS": "true",
    "RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "macOS",
    "RUNNER_ARCH": "X64",
    "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
}
TOOL_ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
COMMON_APP_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "CFFIXED_USER_HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "CFPREFERENCES_AVOID_DAEMON",
        "LANG",
        "LC_ALL",
        "USER",
        "LOGNAME",
        "SHELL",
    }
)
ALLOWED_BASELINE_ENV_KEYS = COMMON_APP_ENV_KEYS
ALLOWED_APP_ENV_KEYS = frozenset(
    {
        *COMMON_APP_ENV_KEYS,
        *RUNNER_CONTEXT.keys(),
        "RUNNER_TEMP",
        CASE_ROOT_ENV,
        CASE_PORT_ENV,
        CASE_VALUE_ENV,
    }
)
READY_MARKER_SET = {
    MARKER_COMMITTED,
    MARKER_WINDOW_READY,
    MARKER_ROLLED_BACK,
}

_libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
_proc_pidpath = _libsystem.proc_pidpath
_proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
_proc_pidpath.restype = ctypes.c_int
_proc_pidinfo = _libsystem.proc_pidinfo
_proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
_proc_pidinfo.restype = ctypes.c_int

PROC_PIDTBSDINFO = 3
PROC_BSDINFO_SIZE = 136  # sizeof(struct proc_bsdinfo) on 64-bit Darwin; see sys/proc_info.h
SZOMB = 5


class _ProcBsdInfo(ctypes.Structure):
    """Darwin ``struct proc_bsdinfo`` from ``<sys/proc_info.h>``."""

    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


if ctypes.sizeof(_ProcBsdInfo) != PROC_BSDINFO_SIZE:
    raise RuntimeError("the Darwin proc_bsdinfo structure layout is not the expected 136 bytes")


class ObserveError(Exception):
    """The case cannot be observed or an invariant failed."""


def fail(message: str) -> None:
    raise ObserveError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def private_directory(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        fail(f"expected a real directory: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode != 0o700:
        fail(f"expected mode 0700, got {mode:03o}: {path}")
    if path.stat().st_uid != os.geteuid():
        fail(f"expected the current user to own: {path}")


def make_private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    private_directory(path)


def runner_temp() -> Path:
    value = os.environ.get("RUNNER_TEMP")
    if not value:
        fail("RUNNER_TEMP is not set")
    path = Path(value).resolve(strict=True)
    if not path.is_dir():
        fail(f"RUNNER_TEMP is not a directory: {path}")
    return path


def require_case_root(path: Path) -> Path:
    if not path.is_absolute():
        fail("--case-root must be absolute")
    path = path.resolve(strict=True)
    private_directory(path)
    temp = runner_temp()
    if path == temp or temp not in path.parents:
        fail(f"--case-root must be a strict descendant of RUNNER_TEMP: {path}")
    return path


def proc_pidpath(pid: int) -> str | None:
    buffer = ctypes.create_string_buffer(4096)
    length = _proc_pidpath(pid, buffer, len(buffer))
    if length <= 0:
        return None
    try:
        return buffer.value.decode("utf-8")
    except UnicodeDecodeError:
        return None


def process_bsd_info(pid: int) -> dict | None:
    info = _ProcBsdInfo()
    size = ctypes.sizeof(info)
    ctypes.set_errno(0)
    result = _proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(info), size)
    if result != size or int(info.pbi_pid) != pid:
        return None
    return {
        "pid": int(info.pbi_pid),
        "ppid": int(info.pbi_ppid),
        "status": int(info.pbi_status),
        "start_sec": int(info.pbi_start_tvsec),
        "start_usec": int(info.pbi_start_tvusec),
        "comm": bytes(info.pbi_comm).split(b"\0", 1)[0].decode("utf-8", "replace"),
    }


def identity_key(bsd: dict) -> tuple[int, int, int]:
    return (int(bsd["pid"]), int(bsd["start_sec"]), int(bsd["start_usec"]))


def identity_record(key: tuple[int, int, int]) -> dict:
    return {"pid": key[0], "start_sec": key[1], "start_usec": key[2]}


def record_key(record: dict) -> tuple[int, int, int]:
    return (int(record["pid"]), int(record["start_sec"]), int(record["start_usec"]))


def lookup_alive(key: tuple[int, int, int]) -> dict | None:
    bsd = process_bsd_info(key[0])
    if bsd is None:
        return None
    if (bsd["start_sec"], bsd["start_usec"]) != (key[1], key[2]):
        return None
    if bsd["status"] == SZOMB:
        return None
    return bsd


def list_all_pids() -> list[int]:
    completed = subprocess.run(
        ["/bin/ps", "-axo", "pid="],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=TOOL_ENV,
    )
    if completed.returncode != 0:
        fail(f"ps failed: {completed.stderr[-500:]}")
    pids: list[int] = []
    for line in completed.stdout.splitlines():
        token = line.strip()
        if token.isdigit():
            pids.append(int(token))
    return pids


def lsof_txt_mappings(pid: int) -> list[dict]:
    completed = subprocess.run(
        ["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-d", "txt", "-F", "pftDin"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=TOOL_ENV,
    )
    if completed.returncode not in (0, 1):
        fail(f"lsof failed for pid {pid} (exit {completed.returncode}): {completed.stderr[-500:]}")
    entries: list[dict] = []
    current: dict = {}

    def flush() -> None:
        if current:
            entries.append(dict(current))
            current.clear()

    for line in completed.stdout.splitlines():
        if not line:
            continue
        marker = line[0]
        value = line[1:]
        if marker == "p":
            continue
        if marker == "f":
            flush()
            current["fd"] = value
        elif marker == "t":
            current["type"] = value
        elif marker == "D":
            try:
                current["dev"] = int(value, 16)
            except ValueError:
                current["dev"] = None
        elif marker == "i":
            try:
                current["ino"] = int(value)
            except ValueError:
                current["ino"] = None
        elif marker == "n":
            current["path"] = value
    flush()
    return [
        entry
        for entry in entries
        if entry.get("type") == "REG"
        and isinstance(entry.get("dev"), int)
        and isinstance(entry.get("ino"), int)
        and isinstance(entry.get("path"), str)
        and entry["path"]
    ]


def hashed_file(path: Path, digest_cache: dict) -> dict | None:
    try:
        metadata = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(metadata.st_mode):
        return None
    cache_key = (
        str(path),
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
    )
    digest = digest_cache.get(cache_key)
    if digest is None:
        try:
            digest = sha256_file(path)
        except OSError:
            return None
        digest_cache[cache_key] = digest
    return {
        "path": str(path),
        "dev": metadata.st_dev,
        "ino": metadata.st_ino,
        "size": metadata.st_size,
        "mtime_ns": metadata.st_mtime_ns,
        "sha256": digest,
    }


def bundle_state(app: Path, digest_cache: dict) -> dict | None:
    executable = app / EXECUTABLE_REL
    helper = app / HELPER_REL
    info_path = app / INFO_PLIST_REL
    try:
        app_metadata = app.lstat()
        if not stat.S_ISDIR(app_metadata.st_mode):
            return None
        executable_identity = hashed_file(executable, digest_cache)
        if executable_identity is None:
            return None
        helper_identity = hashed_file(helper, digest_cache)
        if helper_identity is None:
            return None
        info_metadata = info_path.lstat()
        if not stat.S_ISREG(info_metadata.st_mode):
            return None
        raw_info = info_path.read_bytes()
        info = plistlib.loads(raw_info)
    except (OSError, plistlib.InvalidFileException):
        return None
    if not isinstance(info, dict):
        return None
    return {
        "app": {"dev": app_metadata.st_dev, "ino": app_metadata.st_ino},
        "executable": executable_identity,
        "helper": helper_identity,
        "info_sha256": hashlib.sha256(raw_info).hexdigest(),
        "version": info.get("CFBundleShortVersionString"),
        "bundle_identifier": info.get("CFBundleIdentifier"),
    }


def bundle_identity_equal(left: dict | None, right: dict | None) -> bool:
    if left is None or right is None:
        return False
    lx = left["executable"]
    rx = right["executable"]
    lh = left.get("helper")
    rh = right.get("helper")
    helper_equal = (
        isinstance(lh, dict)
        and isinstance(rh, dict)
        and lh["dev"] == rh["dev"]
        and lh["ino"] == rh["ino"]
        and lh["size"] == rh["size"]
        and lh["sha256"] == rh["sha256"]
    )
    return (
        left["app"] == right["app"]
        and lx["dev"] == rx["dev"]
        and lx["ino"] == rx["ino"]
        and lx["size"] == rx["size"]
        and lx["mtime_ns"] == rx["mtime_ns"]
        and lx["sha256"] == rx["sha256"]
        and helper_equal
        and left["info_sha256"] == right["info_sha256"]
        and left["version"] == right["version"]
        and left["bundle_identifier"] == right["bundle_identifier"]
    )


class IdentityRegistry:
    """Exact executable vnode identities bound to the hashed installed files."""

    def __init__(self) -> None:
        self.by_vnode: dict[tuple[int, int], dict] = {}

    def register(self, executable_identity: dict, version: object) -> None:
        if not isinstance(version, str) or not version:
            return
        key = (int(executable_identity["dev"]), int(executable_identity["ino"]))
        entry = {
            "dev": key[0],
            "ino": key[1],
            "sha256": executable_identity["sha256"],
            "version": version,
            "path": executable_identity["path"],
        }
        existing = self.by_vnode.get(key)
        if existing is not None:
            if existing["sha256"] != entry["sha256"] or existing["version"] != entry["version"]:
                fail(
                    f"executable vnode {key} changed content in place; the running image "
                    "can no longer be bound to one hashed installed file"
                )
            return
        self.by_vnode[key] = entry


def resolve_executable_image(pid: int, registry: IdentityRegistry, current_executable: dict | None) -> dict | None:
    matches: list[dict] = []
    for mapping in lsof_txt_mappings(pid):
        known = registry.by_vnode.get((mapping["dev"], mapping["ino"]))
        if known is None:
            continue
        matches.append(
            {
                "dev": mapping["dev"],
                "ino": mapping["ino"],
                "path": mapping["path"],
                "sha256": known["sha256"],
                "version": known["version"],
                "installed_identity_match": bool(
                    current_executable is not None
                    and mapping["dev"] == current_executable["dev"]
                    and mapping["ino"] == current_executable["ino"]
                ),
            }
        )
    if not matches:
        return None
    identities = {(match["sha256"], match["version"]) for match in matches}
    if len(identities) != 1:
        fail(f"pid {pid} maps more than one known application executable identity: {sorted(identities)}")
    image = matches[0]
    image["proc_pidpath"] = proc_pidpath(pid)
    return image


def inspect_static(app: Path, expected_version: str, expected_sha: str, repo: Path) -> dict:
    if app.is_symlink() or not app.is_dir():
        fail(f"installed app bundle is missing or a symlink: {app}")
    executable = app / EXECUTABLE_REL
    helper = app / HELPER_REL
    info_path = app / INFO_PLIST_REL
    for label, path in (("executable", executable), ("update helper", helper), ("Info.plist", info_path)):
        if path.is_symlink() or not path.is_file():
            fail(f"installed {label} is missing or not a regular file: {path}")
    with info_path.open("rb") as stream:
        info = plistlib.load(stream)
    digest = sha256_file(executable)
    helper_digest = sha256_file(helper)
    if digest != expected_sha:
        fail(f"installed executable sha256 {digest} != expected {expected_sha}")
    if info.get("CFBundleShortVersionString") != expected_version:
        fail(
            f"installed bundle version {info.get('CFBundleShortVersionString')!r} "
            f"!= expected {expected_version!r}"
        )
    if info.get("CFBundleIdentifier") != BUNDLE_IDENTIFIER:
        fail(f"unexpected installed CFBundleIdentifier {info.get('CFBundleIdentifier')!r}")
    if info.get("LSMinimumSystemVersion") != MINIMUM_SYSTEM:
        fail(f"installed LSMinimumSystemVersion is {info.get('LSMinimumSystemVersion')!r}")
    architectures = subprocess.run(
        ["/usr/bin/xcrun", "lipo", "-archs", str(executable)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        env=TOOL_ENV,
    )
    if architectures.returncode != 0 or architectures.stdout.split() != [MACHO_ARCH]:
        fail(f"installed executable is not only {MACHO_ARCH}: {architectures.stdout!r}")
    minimum = subprocess.run(
        ["/bin/bash", str(repo / MINIMUM_CHECK_REL), str(executable)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        env=TOOL_ENV,
    )
    if minimum.returncode != 0:
        fail(f"installed executable failed the macOS minimum check: {minimum.stderr[-1000:]}")
    return {
        "app": str(app),
        "executable": str(executable),
        "helper": str(helper),
        "executable_sha256": digest,
        "helper_sha256": helper_digest,
        "bundle_short_version": info.get("CFBundleShortVersionString"),
        "bundle_identifier": info.get("CFBundleIdentifier"),
        "minimum_system_version": info.get("LSMinimumSystemVersion"),
        "architectures": architectures.stdout.split(),
        "minimum_check": minimum.stdout.strip().splitlines()[-1] if minimum.stdout.strip() else "",
    }


def compile_window_helper(repo: Path, case_root: Path) -> Path:
    destination = case_root / "bin" / "window-id"
    if destination.is_file() and not destination.is_symlink():
        return destination
    make_private_directory(case_root / "bin")
    source = repo / WINDOW_HELPER_REL
    if source.is_symlink() or not source.is_file():
        fail(f"window helper source is missing: {source}")
    completed = subprocess.run(
        ["/usr/bin/xcrun", "swiftc", "-O", "-o", str(destination), str(source)],
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
        env=TOOL_ENV,
    )
    if completed.returncode != 0 or not destination.is_file():
        fail(
            "could not compile the tracked window helper: "
            f"{completed.stderr[-2000:]}"
        )
    os.chmod(destination, 0o700)
    return destination


def window_for(helper: Path, pid: int) -> dict | None:
    completed = subprocess.run(
        [str(helper), str(pid)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=TOOL_ENV,
    )
    if completed.returncode == 3:
        return None
    if completed.returncode != 0:
        fail(
            f"window lookup failed for pid {pid} (exit {completed.returncode}): "
            f"{completed.stderr[-500:]}"
        )
    parts = completed.stdout.strip().split()
    if len(parts) != 4:
        fail(f"window helper printed an unexpected line for pid {pid}: {completed.stdout!r}")
    try:
        number, owner, width, height = (int(value) for value in parts)
    except ValueError:
        fail(f"window helper printed non-numeric fields for pid {pid}: {completed.stdout!r}")
    if owner != pid or number <= 0 or width <= 0 or height <= 0:
        fail(f"window helper returned an unattributable window for pid {pid}: {completed.stdout!r}")
    return {"number": number, "owner": owner, "width": width, "height": height}


def verified_runner_context() -> dict[str, str]:
    for name, expected in RUNNER_CONTEXT.items():
        if os.environ.get(name) != expected:
            fail(f"the runner context is not positive: {name}={os.environ.get(name)!r}, expected {expected!r}")
    for name in CASE_ENV_NAMES:
        if name in os.environ:
            fail(f"an ambient {name} is set in the harness process environment")
    return dict(RUNNER_CONTEXT)


def common_app_environment(case_root: Path) -> dict[str, str]:
    home = case_root / "home"
    tmp = case_root / "tmp"
    user = pwd.getpwuid(os.geteuid()).pw_name
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "CFFIXED_USER_HOME": str(home),
        "TMPDIR": str(tmp) + "/",
        "TMP": str(tmp),
        "TEMP": str(tmp),
        "XDG_CONFIG_HOME": str(case_root / "config"),
        "XDG_CACHE_HOME": str(case_root / "cache"),
        "XDG_DATA_HOME": str(case_root / "data"),
        "XDG_STATE_HOME": str(case_root / "state"),
        "CFPREFERENCES_AVOID_DAEMON": "1",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "USER": user,
        "LOGNAME": user,
        "SHELL": "/bin/zsh",
    }


def baseline_environment(case_root: Path) -> dict[str, str]:
    """Allowlisted environment for the explicitly inert fixture baseline mode.

    None of the three case variables is present; the fixture-feature build's
    recognized synthetic session and no-backend path is the confinement, not
    HOME alone.
    """
    env = common_app_environment(case_root)
    if set(env) != set(ALLOWED_BASELINE_ENV_KEYS):
        fail("internal error: the baseline launch environment is not the exact allowlist")
    if any(name in env for name in CASE_ENV_NAMES):
        fail("internal error: the baseline launch environment must not carry case variables")
    return env


def launch_environment(case_root: Path, port: int, case: str) -> dict[str, str]:
    """Build the exact allowlisted case environment; never inherit os.environ."""
    if case not in CASE_VALUES:
        fail(f"unknown case for launch environment: {case!r}")
    context = verified_runner_context()
    temp = runner_temp()
    env = common_app_environment(case_root)
    env.update(
        {
            "GITHUB_ACTIONS": context["GITHUB_ACTIONS"],
            "RUNNER_ENVIRONMENT": context["RUNNER_ENVIRONMENT"],
            "RUNNER_OS": context["RUNNER_OS"],
            "RUNNER_ARCH": context["RUNNER_ARCH"],
            "GITHUB_REPOSITORY": context["GITHUB_REPOSITORY"],
            "RUNNER_TEMP": str(temp),
            CASE_ROOT_ENV: str(case_root),
            CASE_PORT_ENV: str(port),
            CASE_VALUE_ENV: case,
        }
    )
    if set(env) != set(ALLOWED_APP_ENV_KEYS):
        fail("internal error: the app launch environment is not the exact allowlist")
    return env


def log_path_for(case_root: Path, label: str) -> Path:
    return case_root / "logs" / f"{label}.log"


def launch_installed(
    installed_app: Path,
    case_root: Path,
    env: dict[str, str],
    label: str,
    *,
    require_case_vars: bool,
) -> tuple[int, subprocess.Popen, Path]:
    executable = installed_app / EXECUTABLE_REL
    if executable.is_symlink() or not executable.is_file():
        fail(f"installed executable is missing: {executable}")
    if not Path(env.get("HOME", "")).is_relative_to(case_root):
        fail("refusing to launch without the private case HOME")
    has_case_vars = [name for name in CASE_ENV_NAMES if name in env]
    if require_case_vars and len(has_case_vars) != len(CASE_ENV_NAMES):
        fail("the case launch environment is missing one or more case variables")
    if not require_case_vars and has_case_vars:
        fail("the inert baseline launch environment must not carry case variables")
    log_path = log_path_for(case_root, label)
    make_private_directory(log_path.parent)
    with log_path.open("ab") as stream:
        process = subprocess.Popen(
            [str(executable)],
            cwd=str(case_root / "cwd"),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    return process.pid, process, log_path


def discover_app_processes(
    case_root: Path,
    installed_app: Path,
    original_pid: int,
    observed_keys: set[tuple[int, int, int]],
    registry: IdentityRegistry,
    current_executable: dict | None,
    helper: Path,
) -> list[dict]:
    """Return each process whose executable is under the private case root.

    Every running executable is identified by its actual OS executable vnode
    mapping (device, inode, path from ``lsof -d txt``) bound to a hashed file,
    never by the installed pathname alone. The originally launched PID is
    always tracked even if its pathname changed or disappeared.
    """
    case_root_text = str(case_root)
    case_prefix = case_root_text + "/"
    installed_executable_text = str(installed_app / EXECUTABLE_REL)
    tracked_pids = {key[0] for key in observed_keys}
    records: list[dict] = []
    for pid in list_all_pids():
        if pid == os.getpid():
            continue
        runtime = proc_pidpath(pid)
        include = pid == original_pid or pid in tracked_pids
        if not include and runtime is not None:
            if runtime == installed_executable_text or runtime == case_root_text or runtime.startswith(case_prefix):
                include = True
            else:
                try:
                    resolved = Path(runtime).resolve(strict=False)
                except OSError:
                    resolved = None
                if resolved is not None and (resolved == case_root or case_root in resolved.parents):
                    include = True
        if not include:
            continue
        bsd = process_bsd_info(pid)
        if bsd is None:
            continue
        key = identity_key(bsd)
        if (pid == original_pid or pid in tracked_pids) and key not in observed_keys:
            under_root = runtime is not None and (
                runtime == installed_executable_text or runtime == case_root_text or runtime.startswith(case_prefix)
            )
            if not under_root:
                continue
        alive = bsd["status"] != SZOMB
        image = resolve_executable_image(pid, registry, current_executable) if alive else None
        window = window_for(helper, pid) if alive else None
        record = {
            "pid": bsd["pid"],
            "ppid": bsd["ppid"],
            "start_sec": bsd["start_sec"],
            "start_usec": bsd["start_usec"],
            "status": bsd["status"],
            "alive": alive,
            "proc_pidpath": runtime,
        }
        if image is not None:
            record["image"] = image
        if window is not None:
            record["window"] = window
        records.append(record)
        if alive:
            observed_keys.add(key)
    return records


def read_complete_lines(path: Path) -> list[str]:
    if not path.exists() and not path.is_symlink():
        return []
    if path.is_symlink() or not path.is_file():
        fail(f"expected a regular log file: {path}")
    try:
        raw = path.read_bytes()
    except OSError as error:
        fail(f"cannot read {path}: {error}")
    lines = raw.split(b"\n")[:-1]
    return [line.decode("utf-8", "replace").rstrip("\r") for line in lines]


def parse_markers(lines: list[str]) -> dict:
    parsed = {
        "check_available_versions": [],
        "check_current": 0,
        "check_no_compatible": 0,
        "staged_versions": [],
        "restart_armed_versions": [],
        "integrity_rejected_stages": [],
        "no_ready": 0,
        "refused": [],
        "window_ready": 0,
        "window_ready_failed": 0,
        "committed": 0,
        "rolled_back": 0,
        "recovery_required": [],
        "inplace_error": [],
    }
    for line in lines:
        if line.startswith(MARKER_CHECK + " available version="):
            parsed["check_available_versions"].append(line[len(MARKER_CHECK + " available version="):])
        elif line == MARKER_CHECK + " current":
            parsed["check_current"] += 1
        elif line == MARKER_CHECK + " no-compatible":
            parsed["check_no_compatible"] += 1
        elif line.startswith(MARKER_STAGED + " version="):
            parsed["staged_versions"].append(line[len(MARKER_STAGED + " version="):])
        elif line.startswith(MARKER_RESTART_ARMED + " version="):
            parsed["restart_armed_versions"].append(line[len(MARKER_RESTART_ARMED + " version="):])
        elif line.startswith(MARKER_INTEGRITY_REJECTED + " "):
            stage = line[len(MARKER_INTEGRITY_REJECTED + " "):]
            parsed["integrity_rejected_stages"].append(stage)
        elif line == MARKER_NO_READY:
            parsed["no_ready"] += 1
        elif line.startswith(MARKER_REFUSED + " "):
            parsed["refused"].append(line[len(MARKER_REFUSED + " "):])
        elif line == MARKER_WINDOW_READY:
            parsed["window_ready"] += 1
        elif line == MARKER_WINDOW_READY_FAILED:
            parsed["window_ready_failed"] += 1
        elif line == MARKER_COMMITTED:
            parsed["committed"] += 1
        elif line == MARKER_ROLLED_BACK:
            parsed["rolled_back"] += 1
        elif line.startswith(MARKER_RECOVERY_REQUIRED + " "):
            parsed["recovery_required"].append(line[len(MARKER_RECOVERY_REQUIRED + " "):])
        elif line.startswith(MARKER_INPLACE_ERROR + " "):
            parsed["inplace_error"].append(line[len(MARKER_INPLACE_ERROR + " "):])
    return parsed


def failure_markers(parsed: dict) -> list[str]:
    found: list[str] = []
    if parsed["window_ready_failed"]:
        found.append("ALLOTO_UPDATE_WINDOW_READY_FAILED")
    if parsed["recovery_required"]:
        found.append("ALLOTO_INPLACE_RECOVERY_REQUIRED")
    if parsed["inplace_error"]:
        found.append("ALLOTO_INPLACE_ERROR")
    return found


def activation_records(
    case_root: Path,
    installed_app: Path,
    new_version: str,
    new_archive_sha: str,
    new_archive_size: int,
    original_key: tuple[int, int, int] | None,
) -> list[dict]:
    activation = case_root / UPDATER_DIR / ACTIVATION_DIR
    if not activation.exists() and not activation.is_symlink():
        return []
    if activation.is_symlink() or not activation.is_dir():
        fail(f"the product activation directory is not a real directory: {activation}")
    records: list[dict] = []
    for entry in sorted(activation.iterdir()):
        if entry.is_symlink():
            fail(f"the product activation directory contains a symlink: {entry}")
        if entry.is_file() and entry.name == "current.lock":
            continue
        if not entry.is_dir():
            fail(f"unexpected entry in the product activation directory: {entry}")
        state_path = entry / STATE_FILE
        if state_path.is_symlink():
            fail(f"the product activation record is a symlink: {state_path}")
        if not state_path.exists():
            continue
        if not state_path.is_file():
            fail(f"the product activation record is not a regular file: {state_path}")
        try:
            record = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            fail(f"cannot read product activation record {state_path}: {error}")
        validate_state_record(
            record,
            entry.name,
            state_path,
            installed_app,
            new_version,
            new_archive_sha,
            new_archive_size,
            original_key,
        )
        record["_state_path"] = str(state_path)
        record["_txn_dir"] = str(entry)
        records.append(record)
    return records


def validate_state_record(
    record: object,
    txn_dir_name: str,
    state_path: Path,
    installed_app: Path,
    new_version: str,
    new_archive_sha: str,
    new_archive_size: int,
    original_key: tuple[int, int, int] | None,
) -> None:
    if not isinstance(record, dict):
        fail(f"product activation record is not a JSON object: {state_path}")
    keys = set(record)
    expected_keys = set(TRIAL_RECORD_KEYS)
    if keys != expected_keys:
        missing = sorted(expected_keys - keys)
        extra = sorted(keys - expected_keys)
        fail(f"product activation record fields differ from {STATE_SCHEMA}: missing={missing} extra={extra}")
    if record.get("schema") != STATE_SCHEMA:
        fail(f"product activation record schema {record.get('schema')!r} != {STATE_SCHEMA!r}")
    txn = record.get("txn")
    if not isinstance(txn, str) or txn != txn_dir_name or TXN_RE.fullmatch(txn) is None:
        fail("product activation record txn does not match its transaction directory")
    if record.get("phase") not in TRIAL_PHASES:
        fail(f"product activation record has an unknown phase {record.get('phase')!r}")
    if record.get("version") != new_version:
        fail(f"product activation record version {record.get('version')!r} != offered {new_version!r}")
    if record.get("installed_app") != str(installed_app):
        fail(f"product activation record installed_app {record.get('installed_app')!r} != {str(installed_app)!r}")
    expected_candidate = str(installed_app.parent / f".alloto-inplace-{txn}" / "Alloto.app")
    if record.get("candidate_app") != expected_candidate:
        fail("product activation record candidate_app is not the exact same-volume transaction sibling")
    if record.get("payload_sha256") != new_archive_sha:
        fail("product activation record payload_sha256 does not match the offered archive")
    if record.get("payload_size") != new_archive_size:
        fail("product activation record payload_size does not match the offered archive")
    helper_sha = record.get("helper_sha256")
    if not isinstance(helper_sha, str) or HEX64.fullmatch(helper_sha) is None:
        fail("product activation record helper_sha256 is not a lowercase SHA-256")
    for name in ("old_pid", "old_start_sec", "old_start_usec"):
        value = record.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            fail(f"product activation record {name} is not a non-negative integer")
    if original_key is not None and (
        record["old_pid"] != original_key[0]
        or record["old_start_sec"] != original_key[1]
        or record["old_start_usec"] != original_key[2]
    ):
        fail("product activation record old_pid/old_start does not match the original launched old process")
    child_pid = record.get("child_pid")
    child_sec = record.get("child_start_sec")
    child_usec = record.get("child_start_usec")
    if child_pid is not None:
        if isinstance(child_pid, bool) or not isinstance(child_pid, int) or child_pid <= 0:
            fail("product activation record child_pid is not a positive integer")
        for label, value in (("child_start_sec", child_sec), ("child_start_usec", child_usec)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                fail(f"product activation record {label} is not a non-negative integer")
    elif child_sec is not None or child_usec is not None:
        fail("product activation record has child start without child pid")
    failure = record.get("failure")
    if failure is not None and failure not in TRIAL_FAILURES:
        fail(f"product activation record has an unknown failure {failure!r}")
    helper_path = state_path.parent / HELPER_NAME
    if helper_path.is_symlink() or not helper_path.is_file():
        fail(f"the product transaction root does not hold the copied helper: {helper_path}")
    try:
        copied_sha = sha256_file(helper_path)
    except OSError as error:
        fail(f"cannot hash the copied helper {helper_path}: {error}")
    if copied_sha != helper_sha:
        fail("the copied helper digest does not match the product activation record helper_sha256")


def verify_contract(repo: Path, executables: list[tuple[str, Path]], feature: str | None = None) -> dict:
    source_problems = fixture_source_problems(repo, feature or os.environ.get("ALLOTO_INPLACE_FIXTURE_FEATURE", DEFAULT_FEATURE))
    if source_problems:
        fail(
            "the recognized compiled fixture confinement contract is absent or incomplete; "
            "refusing any launch: " + "; ".join(source_problems)
        )
    embedded: list[str] = []
    for label, executable in executables:
        if executable.is_symlink() or not executable.is_file():
            fail(f"the {label} executable is missing or not a regular file: {executable}")
        try:
            payload = executable.read_bytes()
        except OSError as error:
            fail(f"cannot read the {label} executable {executable}: {error}")
        marker_problems = compiled_marker_problems(payload)
        if marker_problems:
            fail(
                f"the {label} executable does not carry the compiled fixture contract markers; "
                "refusing any launch: " + "; ".join(marker_problems)
            )
        embedded.append(label)
    return {
        "feature": feature or os.environ.get("ALLOTO_INPLACE_FIXTURE_FEATURE", DEFAULT_FEATURE),
        "source_contract": "recognized",
        "compiled_markers_in": embedded,
    }


def stop_app_processes(
    case_root: Path,
    observed_keys: set[tuple[int, int, int]],
    installed_app: Path,
    timeout: float = 10.0,
) -> tuple[list[dict], list[dict]]:
    case_root_text = str(case_root)
    prefix = case_root_text + "/"
    installed_executable_text = str(installed_app / EXECUTABLE_REL)
    tracked_pids = {key[0] for key in observed_keys}

    def living() -> list[tuple[int, tuple[int, int, int]]]:
        alive: list[tuple[int, tuple[int, int, int]]] = []
        for pid in list_all_pids():
            if pid == os.getpid():
                continue
            runtime = proc_pidpath(pid)
            include = pid in tracked_pids
            if not include and runtime is not None:
                if runtime == installed_executable_text or runtime == case_root_text or runtime.startswith(prefix):
                    include = True
                else:
                    try:
                        resolved = Path(runtime).resolve(strict=False)
                    except OSError:
                        resolved = None
                    if resolved is not None and (resolved == case_root or case_root in resolved.parents):
                        include = True
            if not include:
                continue
            bsd = process_bsd_info(pid)
            if bsd is None or bsd["status"] == SZOMB:
                continue
            key = identity_key(bsd)
            if pid in tracked_pids and key not in observed_keys:
                under_root = runtime is not None and (
                    runtime == installed_executable_text or runtime == case_root_text or runtime.startswith(prefix)
                )
                if not under_root:
                    continue
            alive.append((pid, key))
        return alive

    stopped: list[dict] = []
    for pid, key in living():
        try:
            os.kill(pid, signal.SIGTERM)
            stopped.append({**identity_record(key), "signal": "TERM"})
        except ProcessLookupError:
            continue
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not living():
            break
        time.sleep(0.2)
    for pid, key in living():
        try:
            os.kill(pid, signal.SIGKILL)
            stopped.append({**identity_record(key), "signal": "KILL"})
        except ProcessLookupError:
            continue
    if stopped:
        time.sleep(0.3)
    remaining = [{**identity_record(key)} for _, key in living()]
    return stopped, remaining


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_verdict(case_root: Path, verdict: dict) -> None:
    path = case_root / "verdict.json"
    path.write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def prepare_case_directories(case_root: Path) -> None:
    for name in ("Applications", "logs", "home", "tmp", "cwd", "config", "cache", "data", "state", "bin"):
        make_private_directory(case_root / name)


def baseline(args: argparse.Namespace) -> int:
    """Copy, statically prove, and inert-launch the old baseline once."""
    case_root = require_case_root(args.case_root)
    if (case_root / "Applications").exists() or (case_root / "Applications").is_symlink():
        fail("baseline requires an empty case root without Applications")
    prepare_case_directories(case_root)
    manifest = load_json(args.manifest)
    old = manifest.get("old", {})
    new = manifest.get("new", {})
    old_app = Path(old.get("app", ""))
    new_app = Path(new.get("app", ""))
    expected_version = old.get("version")
    expected_sha = old.get("bundle", {}).get("executable_sha256")
    new_version = new.get("version")
    new_sha = new.get("bundle", {}).get("executable_sha256")
    if not old_app.is_dir() or old_app.is_symlink():
        fail(f"old app bundle from the build manifest is missing: {old_app}")
    if not new_app.is_dir() or new_app.is_symlink():
        fail(f"new app bundle from the build manifest is missing: {new_app}")
    if not isinstance(expected_version, str) or not isinstance(expected_sha, str):
        fail("build manifest old version or executable digest is missing")
    if not isinstance(new_version, str) or not isinstance(new_sha, str):
        fail("build manifest new version or executable digest is missing")

    contract = verify_contract(
        args.repo,
        [
            ("old", old_app / EXECUTABLE_REL),
            ("new", new_app / EXECUTABLE_REL),
        ],
    )

    installed_app = case_root / INSTALLED_APP
    completed = subprocess.run(
        ["/usr/bin/ditto", "--rsrc", "--extattr", "--acl", str(old_app), str(installed_app)],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        env=TOOL_ENV,
    )
    if completed.returncode != 0:
        fail(f"copying the verified old baseline failed: {completed.stderr[-1000:]}")
    inspected = inspect_static(installed_app, expected_version, expected_sha, args.repo)
    digest_cache: dict = {}
    facts = bundle_state(installed_app, digest_cache)
    if facts is None or facts["version"] != expected_version or facts["executable"]["sha256"] != expected_sha:
        fail("the copied old baseline does not have the expected version and executable digest")
    verify_contract(args.repo, [("installed old", installed_app / EXECUTABLE_REL)])
    helper_binary = compile_window_helper(args.repo, case_root)
    registry = IdentityRegistry()
    registry.register(facts["executable"], expected_version)

    env = baseline_environment(case_root)
    launch_pid, launch_process, baseline_log = launch_installed(
        installed_app, case_root, env, "baseline", require_case_vars=False
    )
    observed_keys: set[tuple[int, int, int]] = set()
    proven: dict | None = None
    stopped: list[dict] = []
    remaining: list[dict] = []
    failure: str | None = None
    try:
        capture_deadline = time.monotonic() + START_CAPTURE_TIMEOUT
        original_bsd = None
        while time.monotonic() < capture_deadline:
            bsd = process_bsd_info(launch_pid)
            if bsd is not None and bsd["status"] != SZOMB:
                original_bsd = bsd
                break
            if launch_process.poll() is not None:
                break
            time.sleep(0.05)
        if original_bsd is None:
            raise ObserveError("the inert baseline app exited before its PID/start could be recorded")
        baseline_key = identity_key(original_bsd)
        observed_keys.add(baseline_key)
        deadline = time.monotonic() + OLD_BASELINE_TIMEOUT
        while time.monotonic() < deadline:
            launch_process.poll()
            if lookup_alive(baseline_key) is None:
                raise ObserveError("the inert baseline app exited before its window proof")
            bundle = bundle_state(installed_app, digest_cache)
            if not bundle_identity_equal(bundle, facts):
                raise ObserveError("the installed old bundle changed during the inert baseline proof")
            assert bundle is not None
            image = resolve_executable_image(launch_pid, registry, bundle["executable"])
            if image is not None and (
                image["sha256"] != expected_sha
                or image["version"] != expected_version
                or not image["installed_identity_match"]
            ):
                raise ObserveError("the inert baseline executable image is not bound to the hashed installed old file")
            markers = parse_markers(read_complete_lines(baseline_log))
            bad_markers = failure_markers(markers)
            if bad_markers:
                raise ObserveError(f"the inert baseline emitted failure markers: {bad_markers}")
            if any(
                (
                    markers["refused"],
                    markers["integrity_rejected_stages"],
                    markers["no_ready"],
                    markers["window_ready"],
                    markers["committed"],
                    markers["rolled_back"],
                )
            ):
                raise ObserveError("the inert baseline emitted fixture case markers; it is not inert")
            window = window_for(helper_binary, launch_pid) if image is not None else None
            if image is not None and window is not None:
                proven = {
                    "identity": identity_record(baseline_key),
                    "image": image,
                    "window": window,
                    "bundle": bundle,
                    "mode": "inert-fixture-confined",
                }
                break
            time.sleep(SAMPLE_INTERVAL)
        if proven is None:
            raise ObserveError(
                "the installed old baseline never proved its window and hashed installed "
                "executable image in the explicitly inert fixture mode"
            )
        time.sleep(1.0)
        if lookup_alive(baseline_key) is None:
            raise ObserveError("the inert baseline app did not stay live")
        if window_for(helper_binary, baseline_key[0]) is None:
            raise ObserveError("the inert baseline window disappeared")
    except Exception as error:
        failure = str(error)
    finally:
        launch_process.poll()
        stopped, remaining = stop_app_processes(case_root, observed_keys, installed_app)
    if failure is not None or remaining:
        detail = failure or "an inert baseline process is still live after cleanup"
        if remaining:
            detail += f"; remaining={remaining}"
        fail(detail)
    assert proven is not None

    record = {
        "schema": "alloto-mac-inplace-intel-proof-baseline/v3",
        "mode": "inert-fixture-confined",
        "commit": manifest.get("commit"),
        "case_root": str(case_root),
        "installed_app": str(installed_app),
        "installed": inspected,
        "bundle": facts,
        "contract": contract,
        "launch_count": 1,
        "baseline": proven,
        "stopped": stopped,
        "prepared_at_unix": time.time(),
    }
    path = case_root / "baseline.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    print(
        f"baseline=proven mode=inert-fixture-confined version={inspected['bundle_short_version']} "
        f"pid={proven['identity']['pid']} start={proven['identity']['start_sec']}.{proven['identity']['start_usec']} "
        f"window={proven['window']['number']} sha256={inspected['executable_sha256']} "
        f"inode={facts['executable']['ino']}",
        flush=True,
    )
    return 0


def run_case(args: argparse.Namespace) -> int:
    case_root = require_case_root(args.case_root)
    case = args.case
    baseline_record = load_json(case_root / "baseline.json")
    manifest = load_json(args.manifest)
    fixture_record = load_json(args.fixture_root / "fixture.json")
    new = manifest.get("new", {})
    new_version = new.get("version")
    new_sha = new.get("bundle", {}).get("executable_sha256")
    old_version = baseline_record["installed"]["bundle_short_version"]
    old_sha = baseline_record["installed"]["executable_sha256"]
    prepared_bundle = baseline_record.get("bundle")
    if not isinstance(new_version, str) or not isinstance(new_sha, str):
        fail("build manifest new version or executable digest is missing")
    if not isinstance(prepared_bundle, dict):
        fail("prepared baseline has no static bundle identity")
    if baseline_record.get("mode") != "inert-fixture-confined" or baseline_record.get("launch_count") != 1:
        fail("baseline record is not the proved inert-fixture-confined baseline")
    if baseline_record.get("baseline", {}).get("mode") != "inert-fixture-confined":
        fail("baseline proof is not the inert fixture-confined mode")
    if fixture_record.get("version") != new_version:
        fail("fixture version does not match the new build manifest")
    new_archive = new.get("archive", {})
    new_archive_sha = new_archive.get("sha256")
    new_archive_size = new_archive.get("size")
    if not isinstance(new_archive_sha, str) or not isinstance(new_archive_size, int):
        fail("build manifest new archive digest or size is missing")
    if fixture_record.get("archive", {}).get("sha256") != new_archive_sha:
        fail("fixture archive digest does not match the new build manifest")
    if fixture_record.get("archive", {}).get("size") != new_archive_size:
        fail("fixture archive size does not match the new build manifest")

    installed_app = case_root / INSTALLED_APP
    executable = installed_app / EXECUTABLE_REL
    before = inspect_static(installed_app, old_version, old_sha, args.repo)
    digest_cache: dict = {}
    current_bundle = bundle_state(installed_app, digest_cache)
    if not bundle_identity_equal(current_bundle, prepared_bundle):
        fail("the installed old bundle no longer matches the prepared baseline identity before the trigger")
    new_executable = Path(new.get("app", "")) / EXECUTABLE_REL
    contract = verify_contract(
        args.repo,
        [
            ("installed old", executable),
            ("new candidate", new_executable),
        ],
    )

    catalog_envelope = Path(fixture_record["catalog"]["envelope_path"]).read_bytes()
    artifact_path = Path(fixture_record["archive"]["path"])
    artifact = artifact_path.read_bytes()
    if sha256_file(artifact_path) != fixture_record["archive"]["sha256"]:
        fail("fixture archive bytes changed after signing")
    request_log = case_root / "logs" / "fixture-requests.jsonl"
    helper = compile_window_helper(args.repo, case_root)
    registry = IdentityRegistry()
    registry.register(prepared_bundle["executable"], old_version)

    server = FixtureServer(
        catalog_envelope=catalog_envelope,
        artifact=artifact,
        artifact_path=fixture_record["artifact_path"],
        case=case,
        request_log=request_log,
    )
    port = server.start()
    try:
        env = launch_environment(case_root, port, case)
    except Exception:
        server.stop()
        raise

    verdict: dict = {
        "schema": "alloto-mac-inplace-intel-proof-verdict/v3",
        "case": case,
        "commit": manifest.get("commit"),
        "case_root": str(case_root),
        "fixture_port": port,
        "contract": contract,
        "expected_old": {"version": old_version, "sha256": old_sha},
        "expected_new": {"version": new_version, "sha256": new_sha},
        "before": before,
        "checks": {},
        "timings": {},
        "requests": {},
        "markers": {},
        "state_records": [],
        "phase_history": {},
        "passed": False,
        "reason": "not evaluated",
    }
    samples_path = case_root / "samples.jsonl"
    launch_process: subprocess.Popen | None = None
    trigger_log: Path | None = None
    original_key: tuple[int, int, int] | None = None
    observed_keys: set[tuple[int, int, int]] = set()
    stopped: list[dict] = []
    final_state: dict | None = None
    final_records: list[dict] = []
    final_markers: dict = parse_markers([])
    final_state_records: list[dict] = []
    final_phase_history: dict = {}
    final_snapshot: dict = {}
    failure_reason: str | None = None
    stop_reason = "timeout"
    samples = 0
    candidate: dict | None = None
    candidate_exit_elapsed: float | None = None
    restored_bundle_elapsed: float | None = None
    restored_bundle_state: dict | None = None
    relaunch: dict | None = None
    new_ready_seen = False
    restore_bound_ok: bool | None = None
    relaunch_bound_ok: bool | None = None
    t0 = time.monotonic()

    try:
        launch_pid, launch_process, trigger_log = launch_installed(
            installed_app, case_root, env, f"trigger-{case}", require_case_vars=True
        )
        verdict["trigger_pid"] = launch_pid
        capture_deadline = time.monotonic() + START_CAPTURE_TIMEOUT
        original_bsd: dict | None = None
        while time.monotonic() < capture_deadline:
            bsd = process_bsd_info(launch_pid)
            if bsd is not None and bsd["status"] != SZOMB:
                original_bsd = bsd
                break
            if launch_process.poll() is not None:
                break
            time.sleep(0.05)
        if original_bsd is None:
            raise ObserveError("the launched old app exited before its original PID/start could be recorded")
        original_key = identity_key(original_bsd)
        observed_keys.add(original_key)
        verdict["original_identity"] = identity_record(original_key)
        t0 = time.monotonic()
        verdict["trigger_at_unix"] = time.time()

        deadline_elapsed = {
            "ready": READY_TIMEOUT,
            "no-ready": NO_READY_TIMEOUT,
            "tampered": TAMPER_ARTIFACT_DEADLINE + TAMPER_REJECTION_DEADLINE + STABLE_HOLD + 5.0,
        }[case]
        complete_since: float | None = None
        last_signature: tuple | None = None
        phase_history: dict[str, list] = {}

        with samples_path.open("w", encoding="utf-8") as sample_stream:
            while True:
                now_mono = time.monotonic()
                elapsed = now_mono - t0
                if elapsed >= deadline_elapsed:
                    break
                launch_process.poll()
                bundle = bundle_state(installed_app, digest_cache)
                if bundle is not None:
                    registry.register(bundle["executable"], bundle["version"])
                current_executable = bundle["executable"] if bundle is not None else None
                records = discover_app_processes(
                    case_root,
                    installed_app,
                    launch_pid,
                    observed_keys,
                    registry,
                    current_executable,
                    helper,
                )
                for record in records:
                    observed_keys.add(record_key(record))

                signature = (
                    None
                    if bundle is None
                    else (
                        bundle["app"]["ino"],
                        bundle["executable"]["dev"],
                        bundle["executable"]["ino"],
                        bundle["executable"]["size"],
                        bundle["executable"]["mtime_ns"],
                        bundle["executable"]["sha256"],
                        bundle["helper"]["sha256"],
                        bundle["info_sha256"],
                        bundle["version"],
                    ),
                    tuple(
                        sorted(
                            (
                                record["pid"],
                                record["start_sec"],
                                record["start_usec"],
                                record["alive"],
                                None
                                if record.get("image") is None
                                else (
                                    record["image"]["dev"],
                                    record["image"]["ino"],
                                    record["image"]["sha256"],
                                    record["image"]["version"],
                                    record["image"]["installed_identity_match"],
                                ),
                                None if record.get("window") is None else record["window"]["number"],
                            )
                            for record in records
                        )
                    ),
                )
                if signature != last_signature:
                    sample_stream.write(
                        json.dumps(
                            {
                                "t": round(elapsed, 3),
                                "bundle": bundle,
                                "processes": records,
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                    )
                    sample_stream.flush()
                    last_signature = signature
                samples += 1

                assert trigger_log is not None
                markers = parse_markers(read_complete_lines(trigger_log))
                state_records = activation_records(
                    case_root,
                    installed_app,
                    new_version,
                    new_archive_sha,
                    new_archive_size,
                    original_key,
                )
                for record in state_records:
                    history = phase_history.setdefault(record["txn"], [])
                    if not history or history[-1]["phase"] != record["phase"]:
                        history.append(
                            {
                                "observed_elapsed": round(elapsed, 3),
                                "phase": record["phase"],
                                "failure": record["failure"],
                                "child_pid": record["child_pid"],
                            }
                        )

                snapshot = server.snapshot()
                for kind in ("catalog", "artifact"):
                    completed_at = snapshot["first_complete_monotonic"].get(kind)
                    if completed_at is not None and f"{kind}_complete_get" not in verdict["timings"]:
                        verdict["timings"][f"{kind}_complete_get"] = round(completed_at - t0, 3)

                original_alive = lookup_alive(original_key) is not None
                alive_records = [record for record in records if record["alive"]]
                fatal_markers = failure_markers(markers)

                if case == "tampered":
                    if not bundle_identity_equal(bundle, prepared_bundle):
                        failure_reason = "the installed bundle inode or digest changed during the tampered case"
                        break
                    if not original_alive:
                        failure_reason = "the original old process exited during the tampered case"
                        break
                    handoff_process = None
                    for record in records:
                        key = record_key(record)
                        image = record.get("image")
                        if record["alive"] and key != original_key and (
                            image is not None or record.get("window") is not None
                        ):
                            handoff_process = record
                            break
                        if image is not None and image["sha256"] != old_sha:
                            handoff_process = record
                            break
                    if handoff_process is not None:
                        failure_reason = (
                            "another application process or executable image appeared during the "
                            f"tampered case: pid {handoff_process['pid']}"
                        )
                        break
                    if state_records:
                        failure_reason = "a durable activation record appeared during the tampered case"
                        break
                    if fatal_markers:
                        failure_reason = f"product failure markers appeared during the tampered case: {fatal_markers}"
                        break
                    bad_refused = [
                        entry
                        for entry in markers["refused"]
                        if entry != "stage=download reason=Conflict"
                    ]
                    if bad_refused:
                        failure_reason = f"unexpected product refusal markers during the tampered case: {bad_refused}"
                        break
                    if (
                        markers["staged_versions"]
                        or markers["restart_armed_versions"]
                        or markers["committed"]
                        or markers["rolled_back"]
                        or markers["window_ready"]
                        or markers["no_ready"]
                    ):
                        failure_reason = "staging, restart, or handoff markers appeared during the tampered case"
                        break
                    integrity_download = "stage=download" in markers["integrity_rejected_stages"]
                    integrity_check = "stage=check" in markers["integrity_rejected_stages"]
                    if integrity_check:
                        failure_reason = (
                            "the product rejected the catalog at stage=check instead of the tampered artifact at stage=download"
                        )
                        break
                    catalog_complete = snapshot["complete_get"]["catalog"] >= 1
                    artifact_complete = snapshot["complete_get"]["artifact"] >= 1
                    if not catalog_complete and elapsed > TAMPER_ARTIFACT_DEADLINE:
                        failure_reason = (
                            f"the app never completed a GET of the catalog within {TAMPER_ARTIFACT_DEADLINE:.0f} s"
                        )
                        break
                    if not artifact_complete and elapsed > TAMPER_ARTIFACT_DEADLINE:
                        failure_reason = (
                            "the app never completed a GET of the tampered artifact body within "
                            f"{TAMPER_ARTIFACT_DEADLINE:.0f} s"
                        )
                        break
                    if artifact_complete and not integrity_download:
                        artifact_completed = snapshot["first_complete_monotonic"]["artifact"]
                        if elapsed - (artifact_completed - t0) > TAMPER_REJECTION_DEADLINE:
                            failure_reason = (
                                "no ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED stage=download marker appeared "
                                f"within {TAMPER_REJECTION_DEADLINE:.0f} s of the complete tampered GET"
                            )
                            break
                    original_record = next(
                        (record for record in records if record_key(record) == original_key and record["alive"]),
                        None,
                    )
                    if (
                        catalog_complete
                        and artifact_complete
                        and integrity_download
                        and original_record is not None
                        and original_record.get("window") is not None
                        and original_record.get("image") is not None
                        and original_record["image"]["sha256"] == old_sha
                        and original_record["image"]["version"] == old_version
                        and original_record["image"]["installed_identity_match"]
                    ):
                        if complete_since is None:
                            complete_since = elapsed
                        elif elapsed - complete_since >= STABLE_HOLD:
                            stop_reason = "complete"
                            break
                    else:
                        complete_since = None

                elif case == "ready":
                    if fatal_markers:
                        failure_reason = f"product failure markers appeared during the ready case: {fatal_markers}"
                        break
                    if markers["refused"] or markers["integrity_rejected_stages"] or markers["no_ready"] or markers["rolled_back"]:
                        failure_reason = "refusal, integrity, no-ready, or rollback markers appeared during the ready case"
                        break
                    bundle_is_new = (
                        bundle is not None
                        and bundle["version"] == new_version
                        and bundle["executable"]["sha256"] == new_sha
                    )
                    new_windowed = []
                    old_alive = False
                    all_bound_new = True
                    for record in alive_records:
                        key = record_key(record)
                        image = record.get("image")
                        if key == original_key or (image is not None and image["sha256"] == old_sha):
                            old_alive = True
                        if image is not None:
                            if not (
                                image["sha256"] == new_sha
                                and image["version"] == new_version
                                and image["installed_identity_match"]
                            ):
                                all_bound_new = False
                            elif key != original_key and record.get("window") is not None:
                                new_windowed.append(record)
                    markers_ok = (
                        new_version in markers["check_available_versions"]
                        and new_version in markers["staged_versions"]
                        and new_version in markers["restart_armed_versions"]
                        and markers["window_ready"] >= 1
                        and markers["committed"] >= 1
                    )
                    state_ok = False
                    state_child_pid = None
                    if len(state_records) == 1:
                        record = state_records[0]
                        state_child_pid = record["child_pid"]
                        state_ok = (
                            record["phase"] == "committed"
                            and record["failure"] is None
                            and record["child_pid"] is not None
                            and record["child_start_sec"] is not None
                            and record["child_start_usec"] is not None
                        )
                    child_ok = False
                    if state_ok and new_windowed:
                        for record in new_windowed:
                            if (
                                record["pid"] == state_child_pid
                                and record["start_sec"] == state_records[0]["child_start_sec"]
                                and record["start_usec"] == state_records[0]["child_start_usec"]
                            ):
                                child_ok = True
                    complete = bool(
                        bundle_is_new
                        and new_windowed
                        and not old_alive
                        and all_bound_new
                        and markers_ok
                        and state_ok
                        and child_ok
                    )
                    if complete:
                        if complete_since is None:
                            complete_since = elapsed
                        elif elapsed - complete_since >= STABLE_HOLD:
                            stop_reason = "complete"
                            break
                    else:
                        complete_since = None

                elif case == "no-ready":
                    if fatal_markers:
                        failure_reason = f"product failure markers appeared during the no-ready case: {fatal_markers}"
                        break
                    if (
                        markers["refused"]
                        or markers["integrity_rejected_stages"]
                        or markers["window_ready"]
                        or markers["committed"]
                    ):
                        failure_reason = (
                            "refusal, integrity, window-ready, or committed markers appeared during the no-ready case"
                        )
                        break
                    if len(state_records) > 1:
                        failure_reason = "more than one durable activation record exists during the no-ready case"
                        break
                    new_ready_record = None
                    for record in alive_records:
                        if record_key(record) == original_key:
                            continue
                        image = record.get("image")
                        if image is None or image["sha256"] != new_sha or image["version"] != new_version:
                            continue
                        if record.get("window") is not None:
                            new_ready_record = record
                            break
                        if candidate is None:
                            candidate = {
                                "identity": identity_record(record_key(record)),
                                "key": record_key(record),
                                "image": image,
                                "first_alive_elapsed": elapsed,
                            }
                            observed_keys.add(record_key(record))
                    if new_ready_record is not None:
                        new_ready_seen = True
                        failure_reason = "the new version painted a ready window during the no-ready case"
                        break
                    if candidate is not None and candidate_exit_elapsed is None:
                        if lookup_alive(candidate["key"]) is None:
                            candidate_exit_elapsed = elapsed
                            verdict["timings"]["candidate_exit"] = round(elapsed, 3)
                    if (
                        candidate is not None
                        and candidate_exit_elapsed is not None
                        and restored_bundle_elapsed is None
                        and bundle is not None
                        and bundle["version"] == old_version
                        and bundle["executable"]["sha256"] == old_sha
                    ):
                        restored_bundle_elapsed = elapsed
                        restored_bundle_state = bundle
                        registry.register(bundle["executable"], old_version)
                        verdict["timings"]["old_bundle_restored"] = round(elapsed, 3)
                    if restored_bundle_elapsed is not None and relaunch is None:
                        for record in alive_records:
                            key = record_key(record)
                            if key == original_key or (candidate is not None and key == candidate["key"]):
                                continue
                            image = record.get("image")
                            if (
                                image is not None
                                and image["version"] == old_version
                                and image["sha256"] == old_sha
                                and image["installed_identity_match"]
                                and record.get("window") is not None
                            ):
                                relaunch = {
                                    "identity": identity_record(key),
                                    "key": key,
                                    "image": image,
                                    "window": record["window"],
                                    "first_windowed_elapsed": elapsed,
                                }
                                observed_keys.add(key)
                                verdict["timings"]["restored_old_relaunch_window"] = round(elapsed, 3)
                                break
                    if candidate is not None and restored_bundle_elapsed is not None and restore_bound_ok is None:
                        restore_bound_ok = (
                            restored_bundle_elapsed - candidate_exit_elapsed <= NO_READY_RESTORE_BUDGET
                            if candidate_exit_elapsed is not None
                            else False
                        )
                        verdict["timings"]["restore_after_candidate_exit"] = round(
                            restored_bundle_elapsed - (candidate_exit_elapsed or restored_bundle_elapsed), 3
                        )
                        if not restore_bound_ok:
                            failure_reason = (
                                "the old bundle was restored "
                                f"{restored_bundle_elapsed - (candidate_exit_elapsed or restored_bundle_elapsed):.1f} s "
                                f"after candidate exit, beyond the {NO_READY_RESTORE_BUDGET:.0f} s restore budget"
                            )
                            break
                    if relaunch is not None and restored_bundle_elapsed is not None and relaunch_bound_ok is None:
                        relaunch_bound_ok = (
                            relaunch["first_windowed_elapsed"] - restored_bundle_elapsed <= NO_READY_RELAUNCH_SLACK
                        )
                        verdict["timings"]["relaunch_after_restore"] = round(
                            relaunch["first_windowed_elapsed"] - restored_bundle_elapsed, 3
                        )
                        if not relaunch_bound_ok:
                            failure_reason = (
                                "the restored old version was not relaunched and windowed within "
                                f"{NO_READY_RELAUNCH_SLACK:.0f} s of the old bundle restore"
                            )
                            break
                    helper_rolled_back = markers["rolled_back"] >= 1
                    state_final = len(state_records) == 1 and state_records[0]["phase"] == "rolled-back"
                    if state_final and helper_rolled_back:
                        record = state_records[0]
                        if record["failure"] != "window-timeout":
                            failure_reason = (
                                f"the product durable record recorded failure {record['failure']!r} instead of "
                                f"'window-timeout'; the candidate exited before the {HELPER_READY_TIMEOUT_SECONDS} s "
                                "helper timeout and this does not prove the timeout recovery path"
                            )
                            break
                        if candidate is None or candidate_exit_elapsed is None:
                            failure_reason = "the candidate process was never externally observed launched and exiting"
                            break
                        candidate_span = candidate_exit_elapsed - candidate["first_alive_elapsed"]
                        verdict["timings"]["candidate_alive"] = round(candidate_span, 3)
                        if candidate_span < HELPER_READY_TIMEOUT_SECONDS - NO_READY_TIMEOUT_TOLERANCE:
                            failure_reason = (
                                f"the candidate stayed alive only {candidate_span:.1f} s; this does not prove the "
                                f"{HELPER_READY_TIMEOUT_SECONDS} s helper timeout"
                            )
                            break
                    markers_ok = (
                        new_version in markers["check_available_versions"]
                        and new_version in markers["staged_versions"]
                        and new_version in markers["restart_armed_versions"]
                        and markers["no_ready"] >= 1
                        and markers["rolled_back"] >= 1
                    )
                    state_ok = False
                    if state_final:
                        record = state_records[0]
                        state_ok = (
                            record["failure"] == "window-timeout"
                            and candidate is not None
                            and record["child_pid"] == candidate["identity"]["pid"]
                            and record["child_start_sec"] == candidate["identity"]["start_sec"]
                            and record["child_start_usec"] == candidate["identity"]["start_usec"]
                        )
                    relaunch_alive_windowed = False
                    if relaunch is not None:
                        for record in alive_records:
                            if record_key(record) != relaunch["key"]:
                                continue
                            image = record.get("image")
                            if (
                                image is not None
                                and image["version"] == old_version
                                and image["sha256"] == old_sha
                                and image["installed_identity_match"]
                                and record.get("window") is not None
                            ):
                                relaunch_alive_windowed = True
                    any_new_alive = any(
                        record["image"]["sha256"] == new_sha
                        for record in alive_records
                        if record.get("image") is not None
                    )
                    current_bundle_old = (
                        bundle is not None
                        and bundle["version"] == old_version
                        and bundle["executable"]["sha256"] == old_sha
                    )
                    original_gone = lookup_alive(original_key) is None
                    spawned_seen = any(
                        any(entry["phase"] == "spawned" for entry in history)
                        for history in phase_history.values()
                    )
                    complete = bool(
                        candidate is not None
                        and candidate_exit_elapsed is not None
                        and restored_bundle_elapsed is not None
                        and relaunch is not None
                        and current_bundle_old
                        and relaunch_alive_windowed
                        and original_gone
                        and not any_new_alive
                        and markers_ok
                        and state_ok
                        and spawned_seen
                        and restore_bound_ok is True
                        and relaunch_bound_ok is True
                    )
                    if complete:
                        if complete_since is None:
                            complete_since = elapsed
                        elif elapsed - complete_since >= STABLE_HOLD:
                            stop_reason = "complete"
                            break
                    else:
                        complete_since = None

                time.sleep(SAMPLE_INTERVAL)

        assert trigger_log is not None
        final_state = bundle_state(installed_app, digest_cache)
        final_records = discover_app_processes(
            case_root,
            installed_app,
            launch_pid,
            observed_keys,
            registry,
            final_state["executable"] if final_state is not None else None,
            helper,
        )
        final_markers = parse_markers(read_complete_lines(trigger_log))
        final_state_records = activation_records(
            case_root,
            installed_app,
            new_version,
            new_archive_sha,
            new_archive_size,
            original_key,
        )
        for record in final_state_records:
            history = phase_history.setdefault(record["txn"], [])
            if not history or history[-1]["phase"] != record["phase"]:
                history.append(
                    {
                        "observed_elapsed": round(time.monotonic() - t0, 3),
                        "phase": record["phase"],
                        "failure": record["failure"],
                        "child_pid": record["child_pid"],
                    }
                )
        final_phase_history = phase_history
        final_snapshot = server.snapshot()
    except Exception as error:
        failure_reason = f"observation error: {error}"
    finally:
        server.stop()
        stopped, remaining = stop_app_processes(case_root, observed_keys, installed_app)
        if launch_process is not None:
            launch_process.poll()
        verdict["cleanup"] = {"stopped": stopped, "remaining": remaining}
        if final_snapshot == {}:
            final_snapshot = server.snapshot()

    if failure_reason is not None:
        stop_reason = "failed"
        verdict["reason"] = failure_reason
    elif stop_reason != "complete":
        verdict["reason"] = "the case did not reach its corroborated terminal outcome before the timeout"

    verdict["final_bundle"] = final_state
    verdict["final_processes"] = [
        {
            "pid": record["pid"],
            "start_sec": record["start_sec"],
            "start_usec": record["start_usec"],
            "alive": record["alive"],
            "proc_pidpath": record.get("proc_pidpath"),
            "image": record.get("image"),
            "window": record.get("window"),
        }
        for record in final_records
    ]
    verdict["final_windows"] = [
        {"pid": record["pid"], **record["window"]}
        for record in final_records
        if record["alive"] and record.get("window") is not None
    ]
    verdict["samples"] = {"drawn": samples, "stop_reason": stop_reason}
    verdict["markers"] = final_markers
    verdict["state_records"] = [
        {key: value for key, value in record.items() if not key.startswith("_")}
        for record in final_state_records
    ]
    verdict["state_paths"] = [record["_state_path"] for record in final_state_records]
    verdict["phase_history"] = final_phase_history
    verdict["requests"] = {
        "requests": final_snapshot.get("requests", {}),
        "complete_get": final_snapshot.get("complete_get", {}),
    }
    verdict["timings"].update(
        {
            "no_ready_restore_budget": NO_READY_RESTORE_BUDGET,
            "no_ready_relaunch_slack": NO_READY_RELAUNCH_SLACK,
            "helper_ready_timeout": HELPER_READY_TIMEOUT_SECONDS,
        }
    )
    if candidate is not None:
        verdict["candidate"] = {
            "identity": candidate["identity"],
            "image": candidate["image"],
            "first_alive_elapsed": round(candidate["first_alive_elapsed"], 3),
            "exit_elapsed": None if candidate_exit_elapsed is None else round(candidate_exit_elapsed, 3),
        }
        verdict["timings"].setdefault("candidate_launch", round(candidate["first_alive_elapsed"], 3))
    if restored_bundle_state is not None:
        verdict["restored_bundle"] = restored_bundle_state
    if relaunch is not None:
        verdict["restored_old_relaunch"] = {
            "identity": relaunch["identity"],
            "image": relaunch["image"],
            "window": relaunch["window"],
        }

    checks: dict[str, bool] = {}
    checks["old_baseline_static"] = before["executable_sha256"] == old_sha
    checks["contract_recognized"] = bool(contract.get("source_contract"))
    checks["catalog_complete_get"] = final_snapshot.get("complete_get", {}).get("catalog", 0) >= 1
    checks["artifact_complete_get"] = final_snapshot.get("complete_get", {}).get("artifact", 0) >= 1
    passed = False

    if case == "ready":
        final_new = (
            final_state is not None
            and final_state["version"] == new_version
            and final_state["executable"]["sha256"] == new_sha
        )
        final_new_windowed = None
        for record in final_records:
            if not record["alive"]:
                continue
            image = record.get("image")
            if (
                record_key(record) != original_key
                and image is not None
                and image["version"] == new_version
                and image["sha256"] == new_sha
                and image["installed_identity_match"]
                and record.get("window") is not None
            ):
                final_new_windowed = record
                break
        final_old_alive = any(
            record["alive"]
            and (
                record_key(record) == original_key
                or (record.get("image") is not None and record["image"]["sha256"] == old_sha)
            )
            for record in final_records
        )
        bound_alive = [
            record
            for record in final_records
            if record["alive"] and record.get("image") is not None
        ]
        only_new_bound = bool(bound_alive) and all(
            record["image"]["version"] == new_version
            and record["image"]["sha256"] == new_sha
            and record["image"]["installed_identity_match"]
            for record in bound_alive
        )
        markers_ok = (
            new_version in final_markers["check_available_versions"]
            and new_version in final_markers["staged_versions"]
            and new_version in final_markers["restart_armed_versions"]
            and final_markers["window_ready"] >= 1
            and final_markers["committed"] >= 1
            and not final_markers["refused"]
            and not final_markers["integrity_rejected_stages"]
            and not final_markers["no_ready"]
            and not final_markers["rolled_back"]
            and not failure_markers(final_markers)
        )
        state_ok = False
        if len(final_state_records) == 1 and final_new_windowed is not None:
            record = final_state_records[0]
            state_ok = (
                record["phase"] == "committed"
                and record["failure"] is None
                and record["child_pid"] == final_new_windowed["pid"]
                and record["child_start_sec"] == final_new_windowed["start_sec"]
                and record["child_start_usec"] == final_new_windowed["start_usec"]
            )
        checks.update(
            {
                "new_bundle_installed": final_new,
                "new_live_window": final_new_windowed is not None,
                "old_process_gone": not final_old_alive,
                "only_new_bound_processes": only_new_bound,
                "marker_sequence_ready": markers_ok,
                "durable_record_committed": state_ok,
            }
        )
        passed = bool(
            stop_reason == "complete"
            and failure_reason is None
            and final_new
            and final_new_windowed is not None
            and not final_old_alive
            and only_new_bound
            and markers_ok
            and state_ok
            and checks["catalog_complete_get"]
            and checks["artifact_complete_get"]
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the new version did not reach a corroborated complete ready outcome at the "
                "same installed path with committed durable record, markers, and live window"
            )

    elif case == "no-ready":
        final_bundle_old = (
            final_state is not None
            and final_state["version"] == old_version
            and final_state["executable"]["sha256"] == old_sha
        )
        final_relaunch = None
        for record in final_records:
            if not record["alive"] or relaunch is None:
                continue
            image = record.get("image")
            if (
                record_key(record) == relaunch["key"]
                and image is not None
                and image["version"] == old_version
                and image["sha256"] == old_sha
                and image["installed_identity_match"]
                and record.get("window") is not None
            ):
                final_relaunch = record
                break
        final_candidate_alive = any(
            record["alive"]
            and record.get("image") is not None
            and record["image"]["sha256"] == new_sha
            for record in final_records
        )
        final_original_alive = any(
            record["alive"] and record_key(record) == original_key for record in final_records
        )
        candidate_span = (
            None
            if candidate is None or candidate_exit_elapsed is None
            else candidate_exit_elapsed - candidate["first_alive_elapsed"]
        )
        timeout_proven = bool(
            final_state_records
            and len(final_state_records) == 1
            and final_state_records[0]["phase"] == "rolled-back"
            and final_state_records[0]["failure"] == "window-timeout"
            and candidate_span is not None
            and candidate_span >= HELPER_READY_TIMEOUT_SECONDS - NO_READY_TIMEOUT_TOLERANCE
        )
        markers_ok = (
            new_version in final_markers["check_available_versions"]
            and new_version in final_markers["staged_versions"]
            and new_version in final_markers["restart_armed_versions"]
            and final_markers["no_ready"] >= 1
            and final_markers["rolled_back"] >= 1
            and not final_markers["window_ready"]
            and not final_markers["committed"]
            and not final_markers["refused"]
            and not final_markers["integrity_rejected_stages"]
            and not failure_markers(final_markers)
        )
        state_child_ok = bool(
            len(final_state_records) == 1
            and candidate is not None
            and final_state_records[0]["child_pid"] == candidate["identity"]["pid"]
            and final_state_records[0]["child_start_sec"] == candidate["identity"]["start_sec"]
            and final_state_records[0]["child_start_usec"] == candidate["identity"]["start_usec"]
        )
        spawned_seen = any(
            any(entry["phase"] == "spawned" for entry in history)
            for history in final_phase_history.values()
        )
        checks.update(
            {
                "candidate_launch_confirmed": candidate is not None,
                "candidate_exit_confirmed": candidate_exit_elapsed is not None,
                "candidate_never_windowed": not new_ready_seen,
                "candidate_alive_seconds": round(candidate_span, 3) if candidate_span is not None else None,
                "helper_timeout_window_timeout": timeout_proven,
                "phase_spawned_observed": spawned_seen,
                "old_bundle_restored": restored_bundle_elapsed is not None,
                "distinct_old_relaunch_window": final_relaunch is not None,
                "original_old_gone": not final_original_alive,
                "candidate_gone": not final_candidate_alive,
                "old_bundle_final": final_bundle_old,
                "marker_sequence_no_ready": markers_ok,
                "durable_record_matches_candidate": state_child_ok,
                "restore_within_budget": restore_bound_ok is True,
                "relaunch_within_slack": relaunch_bound_ok is True,
            }
        )
        passed = bool(
            stop_reason == "complete"
            and failure_reason is None
            and candidate is not None
            and candidate_exit_elapsed is not None
            and restored_bundle_elapsed is not None
            and relaunch is not None
            and final_bundle_old
            and final_relaunch is not None
            and not final_candidate_alive
            and not final_original_alive
            and not new_ready_seen
            and timeout_proven
            and spawned_seen
            and state_child_ok
            and markers_ok
            and restore_bound_ok is True
            and relaunch_bound_ok is True
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the no-ready sequence did not reach a corroborated terminal outcome: candidate "
                "launch without a window, durable window-timeout rollback, restored old bundle, "
                "distinct relaunched old window, and helper done within the separate monotonic bounds"
            )

    elif case == "tampered":
        final_unchanged = bundle_identity_equal(final_state, prepared_bundle)
        final_original = None
        for record in final_records:
            if not record["alive"] or record_key(record) != original_key:
                continue
            image = record.get("image")
            if (
                image is not None
                and image["dev"] == prepared_bundle["executable"]["dev"]
                and image["ino"] == prepared_bundle["executable"]["ino"]
                and image["sha256"] == old_sha
                and image["version"] == old_version
                and image["installed_identity_match"]
                and record.get("window") is not None
            ):
                final_original = record
                break
        final_other = any(
            record["alive"]
            and record_key(record) != original_key
            and (record.get("image") is not None or record.get("window") is not None)
            for record in final_records
        )
        integrity_download = "stage=download" in final_markers["integrity_rejected_stages"]
        integrity_check = "stage=check" in final_markers["integrity_rejected_stages"]
        refused_ok = all(entry == "stage=download reason=Conflict" for entry in final_markers["refused"])
        handoff_markers_absent = not (
            final_markers["staged_versions"]
            or final_markers["restart_armed_versions"]
            or final_markers["committed"]
            or final_markers["rolled_back"]
            or final_markers["window_ready"]
            or final_markers["no_ready"]
            or failure_markers(final_markers)
        )
        checks.update(
            {
                "tampered_bundle_inode_digest_unchanged": final_unchanged,
                "same_original_pid_start_window": final_original is not None,
                "no_other_app_process": not final_other,
                "integrity_rejected_download_marker": integrity_download and not integrity_check,
                "refusal_is_download_conflict": refused_ok,
                "no_staging_or_handoff_marker": handoff_markers_absent,
                "no_durable_activation_record": len(final_state_records) == 0,
                "catalog_complete_get_for_tampered": checks["catalog_complete_get"],
                "tampered_artifact_complete_get": checks["artifact_complete_get"],
            }
        )
        passed = bool(
            stop_reason == "complete"
            and failure_reason is None
            and final_unchanged
            and final_original is not None
            and not final_other
            and integrity_download
            and not integrity_check
            and refused_ok
            and handoff_markers_absent
            and len(final_state_records) == 0
            and checks["catalog_complete_get"]
            and checks["artifact_complete_get"]
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the tampered case did not corroborate a complete GET of the tampered artifact, "
                "actual integrity rejection at stage=download, no activation record, unchanged "
                "bundle inode/digest, and the exact same old PID/start windowed with no handoff"
            )

    verdict["checks"] = checks
    verdict["passed"] = passed
    if passed:
        verdict["reason"] = "corroborated terminal outcome reached"
    verdict["completed_at_unix"] = time.time()
    write_verdict(case_root, verdict)
    requests = verdict["requests"].get("requests", {})
    complete = verdict["requests"].get("complete_get", {})
    print(
        f"case={case} result={'PASS' if passed else 'FAIL'} "
        f"reason={verdict['reason']} catalog_requests={requests.get('catalog', 0)} "
        f"catalog_complete_get={complete.get('catalog', 0)} "
        f"artifact_requests={requests.get('artifact', 0)} "
        f"artifact_complete_get={complete.get('artifact', 0)}",
        flush=True,
    )
    return 0 if passed else 1


def summary(args: argparse.Namespace) -> int:
    root = args.root
    lines: list[str] = []
    for case in CASE_VALUES:
        path = root / "cases" / case / "verdict.json"
        if not path.is_file() or path.is_symlink():
            lines.append(f"- `{case}`: NOT RUN — no verdict file was produced.")
            continue
        try:
            verdict = load_json(path)
        except (OSError, json.JSONDecodeError) as error:
            lines.append(f"- `{case}`: NOT PROVEN — unreadable verdict ({error}).")
            continue
        status = "PASS" if verdict.get("passed") is True else "FAIL"
        old = verdict.get("expected_old", {})
        new = verdict.get("expected_new", {})
        requests = verdict.get("requests", {})
        if not isinstance(requests, dict):
            requests = {}
        request_counts = requests.get("requests", {}) if isinstance(requests.get("requests"), dict) else {}
        complete_counts = requests.get("complete_get", {}) if isinstance(requests.get("complete_get"), dict) else {}
        windows = verdict.get("final_windows", [])
        window_text = ", ".join(
            f"pid {item.get('pid')} window {item.get('window', item.get('number'))}"
            for item in windows
            if isinstance(item, dict)
        ) or "none"
        actual = verdict.get("final_bundle") or {}
        original = verdict.get("original_identity") or {}
        final_pids = [
            f"{process.get('pid')}@{process.get('start_sec')}.{process.get('start_usec')}"
            for process in verdict.get("final_processes", [])
            if process.get("alive")
        ]
        identity = (
            f"expected old {old.get('version')} `{old.get('sha256')}` "
            f"(original pid {original.get('pid')} start {original.get('start_sec')}.{original.get('start_usec')}) "
            f"→ expected new {new.get('version')} `{new.get('sha256')}`; "
            f"final {actual.get('version')} `{(actual.get('executable') or {}).get('sha256')}` "
            f"at live pids {', '.join(final_pids) or 'none'}"
        )
        records = verdict.get("state_records", [])
        phase_text = (
            f"durable phase={records[0].get('phase')!r} failure={records[0].get('failure')!r} "
            f"txn={records[0].get('txn')!r}"
            if isinstance(records, list) and len(records) == 1 and isinstance(records[0], dict)
            else f"durable_records={len(records) if isinstance(records, list) else 'unknown'}"
        )
        lines.append(
            f"- `{case}`: **{status}** — {identity}; {phase_text}; "
            f"catalog GET complete={complete_counts.get('catalog', 0)}/{request_counts.get('catalog', 0)}, "
            f"artifact GET complete={complete_counts.get('artifact', 0)}/{request_counts.get('artifact', 0)}; "
            f"final window: {window_text}; reason: {verdict.get('reason')}"
        )
        checks = verdict.get("checks", {})
        if isinstance(checks, dict) and checks:
            lines.append(
                "  checks: "
                + ", ".join(f"{key}={'true' if value else 'false'}" for key, value in checks.items())
            )
        timings = verdict.get("timings", {})
        if isinstance(timings, dict) and timings:
            lines.append(
                "  timings: "
                + ", ".join(f"{key}={value}s" for key, value in sorted(timings.items()))
            )
    print("\n".join(lines))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser(
        "baseline", help="copy and inert-confined-launch the old baseline once"
    )
    baseline_parser.add_argument("--repo", type=Path, required=True)
    baseline_parser.add_argument("--manifest", type=Path, required=True)
    baseline_parser.add_argument("--case-root", type=Path, required=True)
    baseline_parser.set_defaults(function=baseline)

    run_parser = subparsers.add_parser("run", help="launch the old app once and observe one case")
    run_parser.add_argument("--repo", type=Path, required=True)
    run_parser.add_argument("--manifest", type=Path, required=True)
    run_parser.add_argument("--fixture-root", type=Path, required=True)
    run_parser.add_argument("--case-root", type=Path, required=True)
    run_parser.add_argument("--case", choices=CASE_VALUES, required=True)
    run_parser.set_defaults(function=run_case)

    summary_parser = subparsers.add_parser("summary", help="print verdict markdown")
    summary_parser.add_argument("--root", type=Path, required=True)
    summary_parser.set_defaults(function=summary)

    arguments = parser.parse_args()
    try:
        return arguments.function(arguments)
    except (ObserveError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
