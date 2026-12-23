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
  with unambiguous zero-window probes and exit; the durable record must record
  the terminal ``rolled-back`` phase with failure ``window-timeout`` (never
  ``child-exited``) and the helper's test-feature ``ALLOTO_INPLACE_READY_TIMEOUT``
  mark for the exact transaction/child must report at least 30000 elapsed
  milliseconds measured from the same monotonic ``Instant`` that formed its
  30 s deadline; the old bundle must be restored on disk within a separate
  monotonic 30 s restore bound after candidate exit; a distinct relaunched old
  process bound to the restored hashed file must be live and windowed within a
  separate monotonic 5 s relaunch bound; the ``ALLOTO_INPLACE_ROLLED_BACK``
  marker and the complete phase evidence must be present and the state must
  hold stable. The exact durable helper identity must be gone naturally after
  the terminal state in both positive cases, before the observer signals any
  process.
* ``tampered``: the exact signed catalog is served but the artifact body is
  altered by one byte; both the catalog and the altered artifact must be
  delivered as complete GET bodies (not HEAD or a disconnect), the product log
  must contain the actual ``ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED
  stage=download reason=artifact-integrity`` event and no staging/activation/helper mark, no durable
  activation record may exist, and the installed old bundle's inode and digest
  must remain unchanged with the exact same original PID/start alive and
  windowed and no handoff.
* ``startup-recovery``: the helper pauses at the bounded fixture-only
  rendezvous after the verified swap and durable ``swapped`` record before
  child spawn; the observer externally corroborates both pinned slots, the
  exact old process exit, the owned helper and its separate direct parent.
  The observer authorizes that supervisor to publish the self-SIGKILL command
  and requires its bounded monotonic ``waitpid`` evidence with ``WIFSIGNALED`` and
  ``WTERMSIG=SIGKILL`` inside the evidence's own deadline (never disappearance
  or 137). It then launches the installed new app with zero arguments on the
  standard path (no handoff, no auto-trigger). Success requires the verified
  image, the exact PID-owned window, the exact new process/txn bound
  second-frame acknowledgment before commit, the post-flush success receipt
  after checked persistence, and the same transaction's startup-written
  durable committed record with both pinned bundles and the journal intact.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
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
    APP_COMPILED_MARKERS,
    ARTIFACT_INTEGRITY,
    CASE_ENV_CASE,
    CASE_ENV_NAMES,
    CASE_ENV_PORT,
    CASE_ENV_ROOT,
    CASE_VALUES,
    DEFAULT_FEATURE,
    HELPER_NAME,
    HELPER_COMPILED_MARKERS,
    HELPER_READY_TIMEOUT_SECONDS,
    MARKER_CHECK,
    MARKER_COMMITTED,
    MARKER_INPLACE_ERROR,
    MARKER_INTEGRITY_REJECTED,
    MARKER_NO_READY,
    MARKER_READY_TIMEOUT,
    MARKER_RECOVERY_REQUIRED,
    MARKER_REFUSED,
    MARKER_RESTART_ARMED,
    MARKER_ROLLED_BACK,
    MARKER_STAGED,
    MARKER_STARTUP_COMMITTED,
    MARKER_STARTUP_FRAME,
    MARKER_WINDOW_READY,
    MARKER_WINDOW_READY_FAILED,
    RENDEZVOUS_ENV,
    STARTUP_RECOVERY_CASE,
    STATE_FILE,
    STATE_SCHEMA,
    TRIAL_FAILURES,
    TRIAL_PHASES,
    TRIAL_RECORD_KEYS,
    UPDATER_DIR,
    bundle_token_from_state,
    compiled_marker_problems,
    fixture_source_problems,
    parse_swap_token,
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
STARTUP_RECOVERY_TIMEOUT = 150.0
HELPER_SIGKILL_TIMEOUT = 10.0
HELPER_SIGKILL_DEADLINE_MS = 10000
REAP_EVIDENCE_SCHEMA = "alloto-fixture-helper-reap/v2"
REAP_EVIDENCE_MAX_BYTES = 4096
REAP_EVIDENCE_KEYS = frozenset(
    {
        "schema",
        "txn",
        "parent_pid",
        "parent_start_sec",
        "parent_start_usec",
        "helper_pid",
        "helper_start_sec",
        "helper_start_usec",
        "reaped",
        "exited",
        "exit_code",
        "signaled",
        "termsig",
        "waitpid_error",
        "command_published_before_reap",
        "command_dev",
        "command_ino",
        "command_sha256",
        "command_to_reap_ms",
        "deadline_ms",
        "within_deadline",
    }
)
SUPERVISOR_EXIT_TIMEOUT = 5.0
HELPER_GONE_EVIDENCE_TIMEOUT = 5.0
NO_READY_RESTORE_BUDGET = 30.0
NO_READY_RELAUNCH_SLACK = 5.0
READY_TIMEOUT_MIN_ELAPSED_MS = HELPER_READY_TIMEOUT_SECONDS * 1000
READY_TIMEOUT_MAX_ELAPSED_MS = 2**64 - 1
READY_TIMEOUT_MARKER_RE = re.compile(
    r"txn=([0-9]+-[0-9]+) child_pid=([1-9][0-9]*) elapsed_ms=([0-9]{1,20})"
)
STARTUP_FIELDS_RE = re.compile(
    r"txn=([0-9]+-[0-9]+) pid=([1-9][0-9]*) start_sec=([1-9][0-9]*) start_usec=([0-9]{1,6})"
)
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
ALLOWED_RENDEZVOUS_ENV_KEYS = ALLOWED_APP_ENV_KEYS | {RENDEZVOUS_ENV}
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


def process_bsd_info(pid: int, *, strict: bool = False) -> dict | None:
    info = _ProcBsdInfo()
    size = ctypes.sizeof(info)
    ctypes.set_errno(0)
    result = _proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(info), size)
    if result != size or int(info.pbi_pid) != pid:
        error = ctypes.get_errno()
        if strict and not (result <= 0 and error == errno.ESRCH):
            fail(f"ambiguous PID/start probe for {pid}: size={result}, errno={error}")
        return None
    return {
        "pid": int(info.pbi_pid),
        "ppid": int(info.pbi_ppid),
        "uid": int(info.pbi_uid),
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
    bsd = process_bsd_info(key[0], strict=True)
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
        and lh["mtime_ns"] == rh["mtime_ns"]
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
    identities = {(match["dev"], match["ino"], match["path"]) for match in matches}
    if len(identities) != 1:
        fail(f"pid {pid} maps more than one known application executable identity: {sorted(identities)}")
    image = matches[0]
    image["proc_pidpath"] = proc_pidpath(pid)
    return image


def image_at_install(record: dict, executable: Path, bundle: dict | None, version: str, sha: str) -> bool:
    image = record.get("image")
    return bool(
        bundle is not None
        and bundle["version"] == version
        and bundle["executable"]["sha256"] == sha
        and image is not None
        and image["version"] == version
        and image["sha256"] == sha
        and image["installed_identity_match"]
        and (image["dev"], image["ino"]) == (bundle["executable"]["dev"], bundle["executable"]["ino"])
        and record["proc_pidpath"] == image["proc_pidpath"] == image["path"] == str(executable)
    )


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
    for name in (*CASE_ENV_NAMES, RENDEZVOUS_ENV):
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


def launch_environment(
    case_root: Path, port: int, case: str, rendezvous: Path | None = None
) -> dict[str, str]:
    """Build the exact allowlisted case environment; never inherit os.environ."""
    if case not in CASE_VALUES:
        fail(f"unknown case for launch environment: {case!r}")
    if rendezvous is not None and case != STARTUP_RECOVERY_CASE:
        fail("only the startup-recovery case may carry a rendezvous directory")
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
    expected = ALLOWED_APP_ENV_KEYS
    if rendezvous is not None:
        env[RENDEZVOUS_ENV] = str(rendezvous)
        expected = ALLOWED_RENDEZVOUS_ENV_KEYS
    if set(env) != set(expected):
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
        bsd = process_bsd_info(pid, strict=True)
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
        window_probed = alive and (image is not None or runtime == installed_executable_text)
        window = window_for(helper, pid) if window_probed else None
        window_observed = time.monotonic() if window_probed else None
        if alive:
            alive = lookup_alive(key) is not None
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
        if alive and window_observed is not None:
            record["window_observed_monotonic"] = window_observed
        if alive and window is not None:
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
        "ready_timeouts": [],
        "startup_frame": [],
        "startup_committed": [],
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
        elif line == MARKER_INTEGRITY_REJECTED or line.startswith(MARKER_INTEGRITY_REJECTED + " "):
            parsed["integrity_rejected_stages"].append(line.removeprefix(MARKER_INTEGRITY_REJECTED).removeprefix(" "))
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
        elif line == MARKER_READY_TIMEOUT or line.startswith(MARKER_READY_TIMEOUT + " "):
            parsed["ready_timeouts"].append(
                line.removeprefix(MARKER_READY_TIMEOUT).removeprefix(" ")
            )
        elif line.startswith(MARKER_STARTUP_FRAME):
            parsed["startup_frame"].append(line[len(MARKER_STARTUP_FRAME):].removeprefix(" "))
        elif line.startswith(MARKER_STARTUP_COMMITTED):
            parsed["startup_committed"].append(
                line[len(MARKER_STARTUP_COMMITTED):].removeprefix(" ")
            )
    return parsed


def ready_timeout_evidence(
    markers: dict, record: dict | None, candidate: dict | None
) -> dict | None:
    """Bind the helper's test-feature monotonic deadline mark to this transaction/child.

    The helper emits it at ``ReadyOutcome::Timeout`` with elapsed milliseconds
    measured from the same ``Instant`` that formed its 30 s deadline. It is not
    a sampled liveness estimate.
    """
    entries = markers.get("ready_timeouts", [])
    if len(entries) != 1 or record is None or candidate is None:
        return None
    match = READY_TIMEOUT_MARKER_RE.fullmatch(entries[0])
    if match is None:
        return None
    txn, child_text, elapsed_text = match.groups()
    elapsed_ms = int(elapsed_text)
    child_pid = int(child_text)
    if (
        elapsed_ms < READY_TIMEOUT_MIN_ELAPSED_MS
        or elapsed_ms > READY_TIMEOUT_MAX_ELAPSED_MS
        or txn != record["txn"]
        or child_pid != record["child_pid"]
        or child_pid != candidate["identity"]["pid"]
    ):
        return None
    return {"txn": txn, "child_pid": child_pid, "elapsed_ms": elapsed_ms}


def startup_markers_clean(parsed: dict) -> bool:
    """The ordinary startup recovery launch may emit only its exact startup
    ordering events; it must not emit any fixture trigger, refusal, helper
    readiness, rollback, or failure mark."""
    return not (
        parsed["check_available_versions"]
        or parsed["check_current"]
        or parsed["check_no_compatible"]
        or parsed["staged_versions"]
        or parsed["restart_armed_versions"]
        or parsed["integrity_rejected_stages"]
        or parsed["no_ready"]
        or parsed["refused"]
        or parsed["window_ready"]
        or parsed["window_ready_failed"]
        or parsed["committed"]
        or parsed["rolled_back"]
        or parsed["recovery_required"]
        or parsed["inplace_error"]
        or parsed["ready_timeouts"]
    )


def parse_startup_events(
    lines: list[str], txn: str, identity: tuple[int, int, int]
) -> list[dict]:
    """Parse the exact new-process/txn startup recovery event lines in log order."""
    expected = (txn, int(identity[0]), int(identity[1]), int(identity[2]))
    events: list[dict] = []
    for index, line in enumerate(lines):
        kind = None
        prefix = None
        if line.startswith(MARKER_STARTUP_FRAME):
            kind, prefix = "frame", MARKER_STARTUP_FRAME
        elif line.startswith(MARKER_STARTUP_COMMITTED):
            kind, prefix = "receipt", MARKER_STARTUP_COMMITTED
        else:
            continue
        rest = line[len(prefix):]
        if not rest.startswith(" "):
            fail(f"malformed startup {kind} marker line")
        match = STARTUP_FIELDS_RE.fullmatch(rest[1:])
        if match is None:
            fail(f"malformed startup {kind} marker fields")
        txn_text, pid_text, sec_text, usec_text = match.groups()
        usec = int(usec_text)
        if usec >= 1_000_000:
            fail("startup marker start_usec is out of range")
        fields = (txn_text, int(pid_text), int(sec_text), usec)
        if fields != expected:
            fail("startup marker is not bound to the exact startup process and transaction")
        events.append(
            {
                "kind": kind,
                "line_index": index,
                "txn": txn_text,
                "pid": int(pid_text),
                "start_sec": int(sec_text),
                "start_usec": usec,
            }
        )
    return events


class StartupRecoveryOrder:
    """Monotonic event-sequence state for ordinary startup recovery.

    The durable committed terminal may only be relied on after the exact new
    process/txn second-frame event, and the post-flush success receipt may only
    be accepted after that durable terminal was observed. Any violation is
    permanent: later window or receipt evidence cannot repair an early commit
    or an early receipt.
    """

    def __init__(self, txn: str, identity: tuple[int, int, int], baseline: dict) -> None:
        self.txn = txn
        self.identity = (int(identity[0]), int(identity[1]), int(identity[2]))
        self.baseline = dict(baseline)
        self.frame: dict | None = None
        self.frame_gate: float | None = None
        self.terminal: dict | None = None
        self.receipt: dict | None = None
        self.window: dict | None = None

    def expected_terminal(self) -> dict:
        expected = dict(self.baseline)
        expected.update(
            {
                "phase": "committed",
                "failure": None,
                "child_pid": self.identity[0],
                "child_start_sec": self.identity[1],
                "child_start_usec": self.identity[2],
            }
        )
        return expected

    def observe_frame(self, elapsed: float) -> None:
        elapsed = float(elapsed)
        if self.frame is not None:
            fail("second-frame event was observed more than once")
        if self.receipt is not None:
            fail("second-frame event observed after the post-flush success receipt")
        if self.terminal is not None:
            fail("early commit: durable committed terminal observed before the second-frame event")
        self.frame = {"elapsed": elapsed}

    def acknowledge_frame(self, elapsed: float, record: object) -> None:
        if self.frame is None or self.frame_gate is not None or elapsed < self.frame["elapsed"]:
            fail("missing, repeated or nonmonotonic second-frame acknowledgment")
        if record != self.baseline:
            fail("early commit or changed swapped record before the second-frame gate")
        self.frame_gate = elapsed

    def observe_terminal(self, elapsed: float, record: object) -> None:
        if not isinstance(record, dict) or record != self.expected_terminal():
            fail("durable committed terminal does not match the exact transaction/process")
        elapsed = float(elapsed)
        if self.terminal is not None:
            if self.terminal["record"] != record:
                fail("durable committed terminal changed")
            return
        if self.frame_gate is None or elapsed < self.frame_gate:
            fail("early commit: durable committed terminal observed before the second-frame gate")
        if self.receipt is not None:
            fail("durable committed terminal observed after the post-flush success receipt")
        self.terminal = {"elapsed": elapsed, "record": dict(record)}

    def observe_receipt(self, elapsed: float) -> None:
        elapsed = float(elapsed)
        if self.receipt is not None:
            fail("post-flush success receipt was observed more than once")
        if self.frame is None:
            fail("success receipt observed before the second-frame event")
        if self.terminal is None:
            fail("early receipt: success receipt observed before checked persistence")
        if elapsed < self.terminal["elapsed"]:
            fail("success receipt observation is not monotonic after the durable terminal")
        self.receipt = {"elapsed": elapsed}

    def observe_window(self, elapsed: float) -> None:
        elapsed = float(elapsed)
        if self.window is None:
            self.window = {"elapsed": elapsed}

    def summary(self) -> dict:
        if self.frame is None or self.frame_gate is None:
            fail("missing the exact new-process/txn second-frame event")
        if self.terminal is None:
            fail("missing the durable committed terminal record")
        if self.receipt is None:
            fail("visible committed terminal is unconfirmed: missing the post-flush success receipt")
        if self.window is None:
            fail("missing the ordinary window evidence")
        if not (
            self.frame["elapsed"]
            <= self.frame_gate
            <= self.terminal["elapsed"]
            <= self.receipt["elapsed"]
        ):
            fail("startup event ordering is not monotonic")
        return {
            "txn": self.txn,
            "identity": identity_record(self.identity),
            "second_frame_before_commit": True,
            "receipt_after_checked_persistence": True,
            "frame_elapsed": round(self.frame["elapsed"], 3),
            "frame_gate_elapsed": round(self.frame_gate, 3),
            "terminal_elapsed": round(self.terminal["elapsed"], 3),
            "receipt_elapsed": round(self.receipt["elapsed"], 3),
            "window_elapsed": round(self.window["elapsed"], 3),
        }


def validate_startup_trace(
    events: list[dict],
    *,
    txn: str,
    identity: tuple[int, int, int],
    baseline: dict,
) -> dict:
    """Replay an ordered observation trace through the startup state machine."""
    order = StartupRecoveryOrder(txn, identity, baseline)
    for event in events:
        if not isinstance(event, dict):
            fail("startup trace event is not an object")
        kind = event.get("kind")
        elapsed = event.get("elapsed")
        if type(elapsed) not in (int, float):
            fail("startup trace event elapsed is not numeric")
        if kind == "frame":
            order.observe_frame(elapsed)
        elif kind == "frame-ack":
            order.acknowledge_frame(elapsed, event.get("record"))
        elif kind == "terminal":
            order.observe_terminal(elapsed, event.get("record"))
        elif kind == "receipt":
            order.observe_receipt(elapsed)
        elif kind == "window":
            order.observe_window(elapsed)
        else:
            fail(f"unknown startup trace event kind: {kind!r}")
    return order.summary()


def validate_helper_reap_evidence(
    evidence: object,
    *,
    txn: str,
    helper_key: tuple[int, int, int],
    parent_key: tuple[int, int, int],
    command_identity: dict,
) -> dict:
    """Validate the direct parent's waitpid evidence for the exact helper.

    Acceptance requires the parent's own bounded waitpid status: WIFSIGNALED
    with WTERMSIG=SIGKILL, a bound command file, and the supervisor's own
    monotonic command-to-reap deadline. Process disappearance or a plain exit
    code such as 137 is never wait status evidence.
    """
    if not isinstance(evidence, dict):
        fail("helper reap evidence is not a JSON object")
    if set(evidence) != REAP_EVIDENCE_KEYS:
        fail("helper reap evidence fields differ from the exact direct-parent schema")
    if evidence["schema"] != REAP_EVIDENCE_SCHEMA:
        fail("helper reap evidence schema is not the fixture direct-parent schema")
    if evidence["txn"] != txn:
        fail("helper reap evidence transaction does not match the durable transaction")

    def exact_int(value: object, label: str) -> int:
        if type(value) is not int:
            fail(f"helper reap evidence {label} is not an exact integer")
        return value

    parent = (
        exact_int(evidence["parent_pid"], "parent_pid"),
        exact_int(evidence["parent_start_sec"], "parent_start_sec"),
        exact_int(evidence["parent_start_usec"], "parent_start_usec"),
    )
    helper = (
        exact_int(evidence["helper_pid"], "helper_pid"),
        exact_int(evidence["helper_start_sec"], "helper_start_sec"),
        exact_int(evidence["helper_start_usec"], "helper_start_usec"),
    )
    if parent != tuple(parent_key):
        fail("helper reap evidence parent identity is not the exact direct supervisor")
    if helper != tuple(helper_key):
        fail("helper reap evidence helper identity is not the exact owned helper")
    for name in ("reaped", "exited", "signaled", "command_published_before_reap", "within_deadline"):
        if type(evidence[name]) is not bool:
            fail(f"helper reap evidence {name} is not a boolean")
    if evidence["reaped"] is not True:
        fail("helper was not reaped by its direct parent")
    if evidence["signaled"] is not True or evidence["exited"] is not False:
        fail("helper wait status is not a signaled exit")
    if evidence["exit_code"] is not None:
        fail("helper reap evidence carries an exit code for a signaled child")
    termsig = exact_int(evidence["termsig"], "termsig")
    if termsig != int(signal.SIGKILL):
        fail("helper wait status WTERMSIG is not SIGKILL")
    if evidence["waitpid_error"] is not None:
        fail("helper reap evidence reports a waitpid error")
    if evidence["command_published_before_reap"] is not True:
        fail("the supervisor did not publish the fixture SIGKILL command before reap")
    command_dev = exact_int(evidence["command_dev"], "command_dev")
    command_ino = exact_int(evidence["command_ino"], "command_ino")
    if command_dev != int(command_identity["dev"]) or command_ino != int(command_identity["ino"]):
        fail("helper reap evidence command vnode is not the exact published command file")
    command_sha = evidence["command_sha256"]
    if not isinstance(command_sha, str) or command_sha != command_identity["sha256"]:
        fail("helper reap evidence command digest is not the exact published command")
    deadline_ms = exact_int(evidence["deadline_ms"], "deadline_ms")
    if deadline_ms != HELPER_SIGKILL_DEADLINE_MS:
        fail("helper reap evidence deadline is not the bounded SIGKILL deadline")
    elapsed_ms = exact_int(evidence["command_to_reap_ms"], "command_to_reap_ms")
    if not 0 < elapsed_ms <= deadline_ms:
        fail("helper reap evidence command-to-reap elapsed is outside its own deadline")
    if evidence["within_deadline"] is not True:
        fail("helper reap evidence reports the SIGKILL wait status outside its own deadline")
    return {
        "schema": REAP_EVIDENCE_SCHEMA,
        "txn": txn,
        "helper": identity_record(helper_key),
        "parent": identity_record(parent_key),
        "reaped": True,
        "exited": False,
        "exit_code": None,
        "signaled": True,
        "termsig": termsig,
        "waitpid_error": None,
        "command_published_before_reap": True,
        "command_dev": command_dev,
        "command_ino": command_ino,
        "command_sha256": command_sha,
        "command_to_reap_ms": elapsed_ms,
        "deadline_ms": deadline_ms,
        "within_deadline": True,
    }


def failure_markers(parsed: dict) -> list[str]:
    found: list[str] = []
    if parsed["window_ready_failed"]:
        found.append("ALLOTO_UPDATE_WINDOW_READY_FAILED")
    if parsed["recovery_required"]:
        found.append("ALLOTO_INPLACE_RECOVERY_REQUIRED")
    if parsed["inplace_error"]:
        found.append("ALLOTO_INPLACE_ERROR")
    return found


def grouped_failure_marks(parsed: dict) -> str:
    # Report only the product's fixed mark vocabulary, never the trigger log's raw suffixes.
    marks = set()
    for entry in parsed["refused"]:
        refusal, _, detail = entry.partition(" detail=")
        if not re.fullmatch(
            r"stage=(guard|check|download|restart) reason="
            r"(Guard|Command|Network|FileBusy|PermissionDenied|Conflict|UnsafePath|"
            r"UnsupportedReplace|RecoveryRequired|Unknown)", refusal
        ):
            marks.add(MARKER_REFUSED)
            continue
        if refusal == "stage=restart reason=Conflict" and re.fullmatch(
            r"staged-mismatch|archive-(app|checksum|decoded|destination|duplicate|empty|escape|"
            r"executable|expanded|extension|extract|file-size|format|gzip|headers|link|members|"
            r"mode|owner|path|plist|shape|size|terminator|trailing|tree|truncated|type)|"
            r"preflight-(UnsupportedPlatform|InvalidOfferedVersion|UnsafePath|TeamMismatch|"
            r"WrongIdentifier|WrongExecutable|WrongPackageType|WrongVersion|UnsupportedMinimumOs|"
            r"ArchitectureMismatch|Signature\((Unavailable|Rejected|IdentityUnreadable|TeamMissing|"
            r"TeamMismatch|MetadataUnreadable|MetadataInvalid)\))", detail
        ):
            refusal = entry
        marks.add(f"{MARKER_REFUSED} {refusal}")
    marks.update(marker for key, marker in (
        ("integrity_rejected_stages", MARKER_INTEGRITY_REJECTED),
        ("no_ready", MARKER_NO_READY),
        ("window_ready", MARKER_WINDOW_READY),
        ("committed", MARKER_COMMITTED),
        ("rolled_back", MARKER_ROLLED_BACK),
        ("ready_timeouts", MARKER_READY_TIMEOUT),
    ) if parsed[key])
    return ", ".join(sorted(marks))


def tamper_handoff(
    case_root: Path, records: list[dict], original_key: tuple[int, int, int], parsed: dict
) -> bool:
    activation = case_root / UPDATER_DIR / ACTIVATION_DIR
    return bool(
        activation.is_symlink()
        or (activation.exists() and any(activation.iterdir()))
        or any((case_root / INSTALLED_APP.parent).glob(".alloto-inplace-*"))
        or any(record_key(record) != original_key for record in records)
        or parsed["staged_versions"]
        or parsed["restart_armed_versions"]
        or parsed["committed"]
        or parsed["rolled_back"]
        or parsed["window_ready"]
        or parsed["no_ready"]
        or parsed["ready_timeouts"]
        or failure_markers(parsed)
    )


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
    if record.get("architecture") not in ("x86_64", "aarch64"):
        fail(f"product activation record architecture {record.get('architecture')!r} is not a native architecture")
    try:
        parse_swap_token(record.get("bundle_token"))
    except ValueError as error:
        fail(f"product activation record bundle_token is malformed: {error}")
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
    exact_helper_key(record)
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


def validate_record_token_evidence(record: dict, old_sha: str, new_sha: str) -> None:
    """Bind the recorded pre-swap PinnedSwap evidence to this proof's bundles."""
    if record.get("architecture") != MACHO_ARCH:
        fail(
            f"product activation record architecture {record.get('architecture')!r} "
            f"!= native {MACHO_ARCH!r}"
        )
    try:
        token = parse_swap_token(record.get("bundle_token"))
    except ValueError as error:
        fail(f"product activation record bundle_token is malformed: {error}")
    if token["old"]["digest"] != old_sha:
        fail("product activation record bundle_token old digest does not match the old build")
    if token["new"]["digest"] != new_sha:
        fail("product activation record bundle_token new digest does not match the offered new build")


def corroborate_old_exit(
    lines: list[str],
    txn: str,
    old_key: tuple[int, int, int],
    exit_code: int | None,
    old_alive: bool,
) -> dict:
    prefix = "ALLOTO_INPLACE_OLD_EXIT"
    expected = f"{prefix} txn={txn} pid={old_key[0]} start_sec={old_key[1]} start_usec={old_key[2]}"
    if exit_code != 0 or old_alive or [line for line in lines if line.startswith(prefix)] != [expected]:
        fail("rendezvous lacks the exact old app's successful exit and helper NOTE_EXIT evidence")
    return {"identity": identity_record(old_key), "exit_code": exit_code, "helper_note_exit": True}


def publish_fixture_message(directory: Path, name: str, message: bytes) -> None:
    temporary = directory / f".{name}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(message)
        stream.flush()
        os.fsync(stream.fileno())
    path = directory / name
    if path.exists() or path.is_symlink():
        fail(f"fixture message {name} was already published")
    os.rename(temporary, path)


def corroborate_rendezvous_slots(
    installed_app: Path,
    record: dict,
    digest_cache: dict,
    old_version: str,
    old_sha: str,
    new_version: str,
    new_sha: str,
    helper_key: tuple[int, int, int],
    original_key: tuple[int, int, int],
    alive_records: list[dict],
) -> dict:
    """Externally corroborate the pinned slots, exact owned helper, and its
    exact original direct parent while the fixture-only rendezvous is held
    after the durable ``swapped`` record."""
    txn = record["txn"]
    token = parse_swap_token(record["bundle_token"])
    parent = installed_app.parent
    candidate_root = parent / f".alloto-inplace-{txn}"
    candidate_app = candidate_root / "Alloto.app"
    if record["candidate_app"] != str(candidate_app):
        fail("rendezvous record candidate_app is not the exact transaction sibling")
    try:
        parent_metadata = parent.lstat()
        candidate_root_metadata = candidate_root.lstat()
    except OSError as error:
        fail(f"rendezvous pinned directories are missing: {error}")
    if not stat.S_ISDIR(parent_metadata.st_mode) or not stat.S_ISDIR(candidate_root_metadata.st_mode):
        fail("rendezvous pinned directories are not real directories")
    if (parent_metadata.st_dev, parent_metadata.st_ino) != (
        token["parent"]["dev"],
        token["parent"]["ino"],
    ):
        fail("rendezvous installed parent vnode does not match the recorded pinned identity")
    if (candidate_root_metadata.st_dev, candidate_root_metadata.st_ino) != (
        token["candidate"]["dev"],
        token["candidate"]["ino"],
    ):
        fail("rendezvous candidate root vnode does not match the recorded pinned identity")
    installed_slot = bundle_state(installed_app, digest_cache)
    if installed_slot is None or installed_slot["version"] != new_version or installed_slot["executable"]["sha256"] != new_sha:
        fail("rendezvous installed slot is not the exact offered new bundle")
    if bundle_token_from_state(installed_slot) != token["new"]:
        fail("rendezvous installed slot does not match the recorded new pinned identity")
    candidate_slot = bundle_state(candidate_app, digest_cache)
    if candidate_slot is None or candidate_slot["version"] != old_version or candidate_slot["executable"]["sha256"] != old_sha:
        fail("rendezvous candidate slot is not the exact old bundle")
    if bundle_token_from_state(candidate_slot) != token["old"]:
        fail("rendezvous candidate slot does not match the recorded old pinned identity")
    if record.get("child_pid") is not None or record.get("failure") is not None:
        fail("rendezvous durable swapped record unexpectedly names a child or failure")
    helper_pid = helper_key[0]
    bsd = lookup_alive(helper_key)
    if bsd is None or bsd["uid"] != os.geteuid():
        fail("rendezvous helper is not the exact live owned helper")
    parent_bsd = process_bsd_info(bsd["ppid"], strict=True)
    if (
        parent_bsd is None
        or parent_bsd["status"] == SZOMB
        or parent_bsd["uid"] != os.geteuid()
        or parent_bsd["pid"] in (original_key[0], helper_pid)
    ):
        fail("rendezvous helper has no separate live owned direct supervisor")
    parent_key = identity_key(parent_bsd)
    helper_path = Path(record["_txn_dir"]) / HELPER_NAME
    if helper_path.is_symlink() or not helper_path.is_file():
        fail("rendezvous transaction root does not hold the copied helper")
    helper_metadata = helper_path.lstat()
    helper_digest = sha256_file(helper_path)
    if helper_digest != record["helper_sha256"]:
        fail("rendezvous copied helper digest does not match the durable record")
    for key in (helper_key, parent_key):
        if proc_pidpath(key[0]) != str(helper_path):
            fail("rendezvous helper or supervisor path is not the exact copied helper")
        mappings = lsof_txt_mappings(key[0])
        pinned_mapping = any(
            (mapping["dev"], mapping["ino"], mapping["path"])
            == (helper_metadata.st_dev, helper_metadata.st_ino, str(helper_path))
            for mapping in mappings
        )
        if not pinned_mapping or lookup_alive(key) is None:
            fail("rendezvous helper or supervisor executable mapping is not the exact live copy")
    other_alive = [
        record
        for record in alive_records
        if record_key(record) not in (helper_key, parent_key)
        and lookup_alive(record_key(record)) is not None
    ]
    if other_alive:
        fail(f"rendezvous found unexpected live fixture processes: {[record['pid'] for record in other_alive]}")
    current_helper = lookup_alive(helper_key)
    if current_helper is None or current_helper["ppid"] != parent_key[0] or lookup_alive(parent_key) is None:
        fail("rendezvous helper or supervisor changed during vnode checks")
    return {
        "txn": txn,
        "helper": {
            "identity": identity_record(helper_key),
            "uid": bsd["uid"],
            "path": str(helper_path),
            "dev": helper_metadata.st_dev,
            "ino": helper_metadata.st_ino,
            "sha256": helper_digest,
            "proc_pidpath": proc_pidpath(helper_pid),
            "direct_parent_pid": bsd["ppid"],
        },
        "direct_parent": {
            "identity": identity_record(parent_key),
            "path": str(helper_path),
            "dev": helper_metadata.st_dev,
            "ino": helper_metadata.st_ino,
            "sha256": helper_digest,
        },
        "installed_bundle": installed_slot,
        "candidate_bundle": candidate_slot,
        "token": token,
    }


def exact_helper_key(record: dict) -> tuple[int, int, int] | None:
    pid, sec, usec = (record[name] for name in ("helper_pid", "helper_start_sec", "helper_start_usec"))
    if pid is None and sec is None and usec is None and record["phase"] == "prepared":
        return None
    if (
        any(type(value) is not int for value in (pid, sec, usec))
        or not 0 < pid < 2**31
        or sec <= 0
        or not 0 <= usec < 1_000_000
        or (pid, sec, usec) == (record["old_pid"], record["old_start_sec"], record["old_start_usec"])
        or (pid, sec, usec) == (record["child_pid"], record["child_start_sec"], record["child_start_usec"])
    ):
        fail("product activation record lacks a distinct exact helper PID/start identity")
    return pid, sec, usec


def terminal_helper_exit(
    record: dict, key: tuple[int, int, int], phase: str, marked: bool, t0: float
) -> dict | None:
    if record["phase"] != phase or not marked:
        return None
    if exact_helper_key(record) != key:
        fail("the terminal activation record changed the exact helper identity")
    terminal_observed = time.monotonic() - t0
    if lookup_alive(key) is not None:
        return None
    return {
        "identity": identity_record(key),
        "txn": record["txn"],
        "phase": phase,
        "terminal_observed_elapsed": terminal_observed,
        "exit_confirmed_elapsed": time.monotonic() - t0,
    }


def verify_contract(repo: Path, bundles: list[tuple[str, Path]], feature: str | None = None) -> dict:
    source_problems = fixture_source_problems(repo, feature or os.environ.get("ALLOTO_INPLACE_FIXTURE_FEATURE", DEFAULT_FEATURE))
    if source_problems:
        fail(
            "the recognized compiled fixture confinement contract is absent or incomplete; "
            "refusing any launch: " + "; ".join(source_problems)
        )
    embedded: dict[str, list[str]] = {"app": [], "helper": []}
    for label, bundle in bundles:
        for role, relative, marks in (
            ("app", EXECUTABLE_REL, APP_COMPILED_MARKERS),
            ("helper", HELPER_REL, HELPER_COMPILED_MARKERS),
        ):
            executable = bundle / relative
            if executable.is_symlink() or not executable.is_file():
                fail(f"the {label} {role} is missing or not a regular file: {executable}")
            try:
                payload = executable.read_bytes()
            except OSError as error:
                fail(f"cannot read the {label} {role} {executable}: {error}")
            marker_problems = compiled_marker_problems(payload, marks)
            if marker_problems:
                fail(
                    f"the {label} {role} lacks compiled fixture evidence; refusing any launch: "
                    + "; ".join(marker_problems)
                )
            embedded[role].append(label)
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
    *,
    normal_app: tuple[int, int, int] | None = None,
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
            bsd = process_bsd_info(pid, strict=True)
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
        if normal_app is not None and any(key != normal_app for _, key in alive):
            fail("normal app-only teardown found another live fixture process; refusing to signal it")
        return alive

    stopped: list[dict] = []
    for pid, key in living():
        if lookup_alive(key) is None:
            continue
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
        if lookup_alive(key) is None:
            continue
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
            ("old", old_app),
            ("new", new_app),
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
    verify_contract(args.repo, [("installed old", installed_app)])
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
                    markers["ready_timeouts"],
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
    contract = verify_contract(
        args.repo,
        [
            ("installed old", installed_app),
            ("new candidate", Path(new.get("app", ""))),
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

    startup_recovery_case = case == STARTUP_RECOVERY_CASE
    rendezvous_dir: Path | None = None
    if startup_recovery_case:
        rendezvous_dir = case_root / "rendezvous"
        make_private_directory(rendezvous_dir)
        if any(rendezvous_dir.iterdir()):
            fail("the rendezvous directory must be empty before the trigger")

    server = FixtureServer(
        catalog_envelope=catalog_envelope,
        artifact=artifact,
        artifact_path=fixture_record["artifact_path"],
        case=case,
        request_log=request_log,
    )
    port = server.start()
    try:
        env = launch_environment(case_root, port, case, rendezvous=rendezvous_dir)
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
    candidate_last_alive: float | None = None
    candidate_exit_elapsed: float | None = None
    last_candidate_bundle_probe_started: float | None = None
    restored_bundle_elapsed: float | None = None
    restored_bundle_state: dict | None = None
    relaunch: dict | None = None
    new_ready_seen = False
    restore_bound_ok: bool | None = None
    relaunch_bound_ok: bool | None = None
    typed_rejection_observed: float | None = None
    unchanged_window: int | None = None
    final_tamper_handoff_absent = False
    recorded_helper: tuple[int, int, int] | None = None
    recorded_txn: str | None = None
    helper_exit: dict | None = None
    normal_app: tuple[int, int, int] | None = None
    rendezvous_evidence: dict | None = None
    kill_requested_elapsed: float | None = None
    supervisor_key: tuple[int, int, int] | None = None
    helper_killed: dict | None = None
    helper_gone_elapsed: float | None = None
    supervisor_gone_elapsed: float | None = None
    startup_order: StartupRecoveryOrder | None = None
    startup_events_seen = 0
    startup_order_summary: dict | None = None
    pre_startup_snapshot: dict | None = None
    pre_startup_record: dict | None = None
    pre_startup_candidate_state: dict | None = None
    startup_process: subprocess.Popen | None = None
    startup_log: Path | None = None
    startup_key: tuple[int, int, int] | None = None
    startup_stage = "trigger" if startup_recovery_case else "normal"
    startup_window: dict | None = None
    startup_terminal_elapsed: float | None = None
    startup_launched_elapsed: float | None = None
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
            STARTUP_RECOVERY_CASE: STARTUP_RECOVERY_TIMEOUT,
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
                if startup_process is not None:
                    startup_process.poll()
                bundle_probe_started = time.monotonic() - t0
                bundle = bundle_state(installed_app, digest_cache)
                if (
                    case == "no-ready" and restored_bundle_elapsed is None and bundle is not None
                    and bundle["version"] == new_version and bundle["executable"]["sha256"] == new_sha
                ):
                    last_candidate_bundle_probe_started = bundle_probe_started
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
                markers_observed = time.monotonic() - t0
                state_records = activation_records(
                    case_root,
                    installed_app,
                    new_version,
                    new_archive_sha,
                    new_archive_size,
                    original_key,
                )
                state_observed = time.monotonic() - t0
                if len(state_records) > 1:
                    fail("more than one durable activation record appeared")
                for record in state_records:
                    validate_record_token_evidence(record, old_sha, new_sha)
                    key = exact_helper_key(record)
                    if recorded_txn is not None and record["txn"] != recorded_txn:
                        fail("the durable activation transaction changed")
                    recorded_txn = record["txn"]
                    if recorded_helper is not None and key != recorded_helper:
                        fail("the durable activation record changed its helper identity")
                    recorded_helper = key
                    if record["helper_sha256"] != prepared_bundle["helper"]["sha256"]:
                        fail("the durable record does not bind the copied helper to the gated installed old helper")
                    history = phase_history.setdefault(record["txn"], [])
                    if not history or history[-1]["phase"] != record["phase"]:
                        history.append(
                            {
                                "observed_elapsed": round(state_observed, 3),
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
                elapsed = time.monotonic() - t0
                if elapsed >= deadline_elapsed:
                    break
                helper_exit = None
                if case in ("ready", "no-ready") and recorded_helper is not None and state_records:
                    phase, mark = ("committed", "committed") if case == "ready" else ("rolled-back", "rolled_back")
                    helper_exit = terminal_helper_exit(state_records[0], recorded_helper, phase, bool(markers[mark]), t0)

                if case == "tampered":
                    if not bundle_identity_equal(bundle, prepared_bundle):
                        failure_reason = "the installed bundle inode or digest changed during the tampered case"
                        break
                    if not original_alive:
                        failure_reason = "the original old process exited during the tampered case"
                        break
                    if state_records or tamper_handoff(case_root, records, original_key, markers):
                        failure_reason = "activation, another fixture process, or handoff evidence appeared during the tampered case"
                        break
                    bad_refused = [
                        entry
                        for entry in markers["refused"]
                        if entry != "stage=download reason=Conflict"
                    ]
                    if bad_refused:
                        failure_reason = f"unexpected product refusal markers during the tampered case: {bad_refused}"
                        break
                    integrity = markers["integrity_rejected_stages"]
                    if integrity and integrity != [ARTIFACT_INTEGRITY]:
                        failure_reason = f"unexpected integrity evidence in the tampered case: {integrity}"
                        break
                    if integrity and typed_rejection_observed is None:
                        typed_rejection_observed = markers_observed
                        verdict["timings"]["typed_integrity_rejection_observed"] = round(markers_observed, 3)
                    delivered = snapshot["first_complete_monotonic"]
                    for kind in ("catalog", "artifact"):
                        if delivered.get(kind, t0 + elapsed) - t0 > TAMPER_ARTIFACT_DEADLINE:
                            fail(f"no timely complete GET of the {kind} body")
                    artifact_completed = delivered.get("artifact")
                    if artifact_completed is not None and (
                        (typed_rejection_observed if typed_rejection_observed is not None else elapsed)
                        - (artifact_completed - t0) > TAMPER_REJECTION_DEADLINE
                    ):
                        fail("no timely typed artifact-integrity rejection after the complete tampered GET")
                    original_record = next(
                        (record for record in records if record_key(record) == original_key and record["alive"]),
                        None,
                    )
                    window = original_record.get("window") if original_record is not None else None
                    if window is not None and image_at_install(original_record, executable, bundle, old_version, old_sha):
                        if unchanged_window is None:
                            unchanged_window = window["number"]
                        elif window["number"] != unchanged_window:
                            fail("the original old app's observed window changed in the tampered case")
                    elif unchanged_window is not None:
                        fail("the original old app lost its observed window or installed image in the tampered case")
                    if (
                        "catalog" in delivered and artifact_completed is not None and integrity
                        and window is not None and unchanged_window is not None
                    ):
                        if complete_since is None:
                            complete_since = elapsed
                        elif elapsed - complete_since >= STABLE_HOLD:
                            stop_reason = "complete"
                            normal_app = original_key
                            break
                    else:
                        complete_since = None

                elif case == "ready":
                    if fatal_markers:
                        failure_reason = f"product failure markers appeared during the ready case: {fatal_markers}"
                        break
                    if (
                        markers["refused"]
                        or markers["integrity_rejected_stages"]
                        or markers["no_ready"]
                        or markers["rolled_back"]
                        or markers["ready_timeouts"]
                    ):
                        failure_reason = (
                            "refusal, integrity, no-ready, rollback, or timeout markers appeared during the ready case: "
                            f"{grouped_failure_marks(markers)}"
                        )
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
                        and not markers["ready_timeouts"]
                    )
                    state_ok = False
                    state_child_key = None
                    if len(state_records) == 1:
                        record = state_records[0]
                        state_child_key = (record["child_pid"], record["child_start_sec"], record["child_start_usec"])
                        state_ok = (
                            record["phase"] == "committed"
                            and record["failure"] is None
                            and record["child_pid"] is not None
                            and record["child_start_sec"] is not None
                            and record["child_start_usec"] is not None
                        )
                    child_ok = any(record_key(record) == state_child_key for record in new_windowed)
                    complete = bool(
                        bundle_is_new
                        and new_windowed
                        and not old_alive
                        and all_bound_new
                        and markers_ok
                        and state_ok
                        and child_ok
                        and helper_exit is not None
                    )
                    if complete:
                        if complete_since is None:
                            complete_since = elapsed
                        elif elapsed - complete_since >= STABLE_HOLD:
                            stop_reason = "complete"
                            normal_app = state_child_key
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
                            "refusal, integrity, window-ready, or committed markers appeared during the no-ready case: "
                            f"{grouped_failure_marks(markers)}"
                        )
                        break
                    new_images = [
                        record for record in alive_records
                        if record.get("image", {}).get("sha256") == new_sha
                        or (candidate is not None and record_key(record) == candidate["key"])
                    ]
                    if len(new_images) > 1:
                        fail("multiple live candidate identities in the no-ready case")
                    if new_images:
                        if candidate_exit_elapsed is not None:
                            fail("a live candidate image appeared after the original candidate exited")
                        record = new_images[0]
                        key = record_key(record)
                        if key == original_key or (candidate is not None and key != candidate["key"]):
                            fail("the no-ready candidate identity changed")
                        if record.get("window") is not None:
                            new_ready_seen = True
                            fail("the new version painted a window during the no-ready case")
                        if "window_observed_monotonic" not in record or not image_at_install(
                            record, executable, bundle, new_version, new_sha
                        ):
                            fail("no-ready candidate lacks a zero-window probe bound to the installed image")
                        if not bundle_identity_equal(bundle, bundle_state(installed_app, digest_cache)):
                            fail("the installed candidate bundle changed across the no-ready window probe")
                        live_probe_started = time.monotonic() - t0
                        if lookup_alive(key) is not None:
                            observed_alive = time.monotonic() - t0
                            if candidate is None:
                                candidate = {
                                    "identity": identity_record(key),
                                    "key": key,
                                    "image": record["image"],
                                    "first_alive_elapsed": observed_alive,
                                }
                            # Use the beginning of the last successful live probe for conservative elapsed bounds.
                            candidate_last_alive = live_probe_started
                    if candidate is not None and candidate_exit_elapsed is None:
                        alive = lookup_alive(candidate["key"]) is not None
                        observed_exit = time.monotonic() - t0
                        if not alive:
                            candidate_exit_elapsed = observed_exit
                            verdict["timings"]["candidate_exit_confirmed"] = round(observed_exit, 3)
                        elif not new_images:
                            fail("the live no-ready candidate could not be observed unambiguously")
                    if candidate_exit_elapsed is not None and restored_bundle_elapsed is None:
                        restored = bundle_state(installed_app, digest_cache)
                        observed_restore = time.monotonic() - t0
                        assert candidate_last_alive is not None
                        upper = observed_restore - candidate_last_alive
                        if upper > NO_READY_RESTORE_BUDGET:
                            fail("old bundle restoration was not proven within the separate 30 s bound after candidate exit")
                        if bundle_identity_equal(restored, prepared_bundle):
                            restored_bundle_elapsed = observed_restore
                            restored_bundle_state = restored
                            restore_bound_ok = True
                            verdict["timings"]["old_bundle_restored"] = round(observed_restore, 3)
                            verdict["timings"]["restore_after_candidate_exit_upper_bound"] = round(upper, 3)
                    if restored_bundle_elapsed is not None and relaunch is None:
                        assert last_candidate_bundle_probe_started is not None
                        for record in alive_records:
                            key = record_key(record)
                            if key == original_key or (candidate is not None and key == candidate["key"]):
                                continue
                            if (
                                record.get("window") is not None
                                and bundle_identity_equal(bundle, restored_bundle_state)
                                and image_at_install(record, executable, bundle, old_version, old_sha)
                            ):
                                window_observed = record["window_observed_monotonic"] - t0
                                if window_observed < restored_bundle_elapsed:
                                    continue
                                upper = window_observed - last_candidate_bundle_probe_started
                                if upper > NO_READY_RELAUNCH_SLACK:
                                    fail("the restored old window was not proven within the separate 5 s bound after restore")
                                relaunch = {
                                    "identity": identity_record(key),
                                    "key": key,
                                    "image": record["image"],
                                    "window": record["window"],
                                }
                                verdict["timings"]["restored_old_relaunch_window"] = round(window_observed, 3)
                                verdict["timings"]["relaunch_after_restore_upper_bound"] = round(upper, 3)
                                relaunch_bound_ok = True
                                break
                        if relaunch is None and time.monotonic() - t0 - restored_bundle_elapsed > NO_READY_RELAUNCH_SLACK:
                            fail("no unambiguous old-app window was observed after restoration within the 5 s bound")
                    helper_rolled_back = markers["rolled_back"] >= 1
                    state_final = len(state_records) == 1 and state_records[0]["phase"] == "rolled-back"
                    if state_final and helper_rolled_back:
                        record = state_records[0]
                        if record["failure"] != "window-timeout":
                            failure_reason = (
                                f"the product durable record recorded failure {record['failure']!r} instead of "
                                "'window-timeout'; this does not prove the timeout recovery path"
                            )
                            break
                        if candidate is None or candidate_exit_elapsed is None:
                            failure_reason = "the candidate process was never externally observed launched and exiting"
                            break
                        if ready_timeout_evidence(markers, record, candidate) is None:
                            failure_reason = (
                                "the durable window-timeout lacks exactly one test-feature helper "
                                "monotonic deadline marker for this exact transaction and child with "
                                f"at least {READY_TIMEOUT_MIN_ELAPSED_MS} ms elapsed"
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
                            if record.get("window") is not None and image_at_install(record, executable, bundle, old_version, old_sha):
                                relaunch_alive_windowed = True
                    any_new_alive = any(
                        record["image"]["sha256"] == new_sha
                        for record in alive_records
                        if record.get("image") is not None
                    )
                    current_bundle_old = bundle_identity_equal(bundle, restored_bundle_state)
                    original_gone = not original_alive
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
                        and helper_exit is not None
                    )
                    if complete:
                        if complete_since is None:
                            complete_since = elapsed
                        elif elapsed - complete_since >= STABLE_HOLD:
                            stop_reason = "complete"
                            normal_app = relaunch["key"]
                            break
                    else:
                        complete_since = None

                elif case == STARTUP_RECOVERY_CASE:
                    assert rendezvous_dir is not None
                    if fatal_markers:
                        failure_reason = f"product failure markers appeared during the startup-recovery case: {fatal_markers}"
                        break
                    if (
                        markers["refused"]
                        or markers["integrity_rejected_stages"]
                        or markers["no_ready"]
                        or markers["rolled_back"]
                        or markers["ready_timeouts"]
                    ):
                        failure_reason = (
                            "refusal, integrity, no-ready, rollback, or timeout markers appeared during the startup-recovery case: "
                            f"{grouped_failure_marks(markers)}"
                        )
                        break
                    if startup_stage == "trigger":
                        if markers["window_ready"] or markers["committed"]:
                            failure_reason = "window-ready or committed markers appeared before the helper rendezvous kill"
                            break
                        ready_marker = rendezvous_dir / "swapped"
                        if ready_marker.exists() or ready_marker.is_symlink():
                            if ready_marker.is_symlink() or not ready_marker.is_file():
                                fail("the rendezvous swapped marker is not a regular file")
                            raw_marker = ready_marker.read_bytes()
                            if len(raw_marker) > 128:
                                fail("the rendezvous swapped marker is overlong")
                            # Re-read the durable record after the marker appeared so
                            # a concurrent state.json rename cannot be observed stale.
                            fresh_records = activation_records(
                                case_root,
                                installed_app,
                                new_version,
                                new_archive_sha,
                                new_archive_size,
                                original_key,
                            )
                            if len(fresh_records) != 1 or fresh_records[0]["phase"] != "swapped":
                                fail("the rendezvous marker appeared without the single durable swapped record")
                            record = fresh_records[0]
                            validate_record_token_evidence(record, old_sha, new_sha)
                            if raw_marker != f"{record['txn']}\n".encode():
                                fail("the rendezvous marker does not name the durable transaction")
                            helper_key = exact_helper_key(record)
                            if helper_key is None:
                                fail("the durable swapped record lacks an exact helper identity")
                            recorded_txn = record["txn"]
                            recorded_helper = helper_key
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
                            old_exit = corroborate_old_exit(
                                read_complete_lines(trigger_log),
                                recorded_txn,
                                original_key,
                                launch_process.poll(),
                                lookup_alive(original_key) is not None,
                            )
                            rendezvous_evidence = corroborate_rendezvous_slots(
                                installed_app,
                                record,
                                digest_cache,
                                old_version,
                                old_sha,
                                new_version,
                                new_sha,
                                helper_key,
                                original_key,
                                alive_records,
                            )
                            rendezvous_evidence["old_exit"] = old_exit
                            parent = rendezvous_evidence["direct_parent"]["identity"]
                            supervisor_key = (parent["pid"], parent["start_sec"], parent["start_usec"])
                            observed_keys.update((helper_key, supervisor_key))
                            rendezvous_evidence["observed_elapsed"] = round(elapsed, 3)
                            pre_startup_record = {
                                key: value for key, value in record.items() if not key.startswith("_")
                            }
                            verdict["rendezvous"] = rendezvous_evidence
                            verdict["timings"]["rendezvous_observed"] = round(elapsed, 3)
                            publish_fixture_message(
                                rendezvous_dir, "kill-request",
                                f"{recorded_txn} {helper_key[0]} {helper_key[1]} {helper_key[2]}\n".encode(),
                            )
                            kill_requested_elapsed = time.monotonic() - t0
                            verdict["timings"]["rendezvous_sigkill_requested"] = round(
                                kill_requested_elapsed, 3
                            )
                            startup_stage = "helper-kill"
                    elif startup_stage == "helper-kill":
                        assert (
                            recorded_helper is not None
                            and pre_startup_record is not None
                            and original_key is not None
                            and supervisor_key is not None
                            and kill_requested_elapsed is not None
                        )
                        if len(state_records) != 1 or state_records[0]["phase"] != "swapped":
                            fail("the durable swapped record changed before the helper was killed")
                        current_record = {
                            key: value for key, value in state_records[0].items() if not key.startswith("_")
                        }
                        if current_record != pre_startup_record:
                            fail("the durable swapped record changed before the helper was killed")
                        if helper_killed is None:
                            evidence_path = rendezvous_dir / "reap.json"
                            if evidence_path.exists() or evidence_path.is_symlink():
                                if evidence_path.is_symlink() or not evidence_path.is_file():
                                    fail("the direct-parent reap evidence is not a regular file")
                                raw_evidence = evidence_path.read_bytes()
                                if len(raw_evidence) > REAP_EVIDENCE_MAX_BYTES:
                                    fail("the direct-parent reap evidence is overlong")
                                try:
                                    parsed_evidence = json.loads(raw_evidence.decode("utf-8"))
                                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                                    fail(f"cannot parse direct-parent reap evidence: {error}")
                                command_path = rendezvous_dir / "command"
                                command_metadata = command_path.lstat()
                                if (
                                    not stat.S_ISREG(command_metadata.st_mode)
                                    or command_metadata.st_uid != os.geteuid()
                                    or command_metadata.st_mode & 0o077
                                    or command_metadata.st_size != len(b"SIGKILL\n")
                                    or command_path.read_bytes() != b"SIGKILL\n"
                                ):
                                    fail("the supervisor did not publish the exact private SIGKILL command")
                                validated = validate_helper_reap_evidence(
                                    parsed_evidence,
                                    txn=pre_startup_record["txn"],
                                    helper_key=recorded_helper,
                                    parent_key=supervisor_key,
                                    command_identity={
                                        "dev": command_metadata.st_dev,
                                        "ino": command_metadata.st_ino,
                                        "sha256": hashlib.sha256(b"SIGKILL\n").hexdigest(),
                                    },
                                )
                                if lookup_alive(recorded_helper) is not None:
                                    fail("direct-parent reap evidence appeared while the exact helper is still live")
                                helper_killed = {
                                    **validated,
                                    "identity": identity_record(recorded_helper),
                                    "record_phase": "swapped",
                                    "confirmed_elapsed": round(elapsed, 3),
                                    "evidence_observed_elapsed": round(elapsed, 3),
                                }
                                verdict["helper_kill"] = helper_killed
                                verdict["timings"]["helper_sigkill_confirmed"] = round(elapsed, 3)
                            else:
                                if lookup_alive(recorded_helper) is not None:
                                    if (
                                        elapsed - kill_requested_elapsed > HELPER_SIGKILL_TIMEOUT
                                    ):
                                        fail("the exact helper did not exit by SIGKILL within the bounded command window")
                                else:
                                    if helper_gone_elapsed is None:
                                        helper_gone_elapsed = elapsed
                                    elif elapsed - helper_gone_elapsed > HELPER_GONE_EVIDENCE_TIMEOUT:
                                        fail("the exact helper disappeared without direct-parent waitpid evidence")
                        if helper_killed is not None:
                            if lookup_alive(supervisor_key) is not None:
                                if supervisor_gone_elapsed is None:
                                    supervisor_gone_elapsed = elapsed
                                elif elapsed - supervisor_gone_elapsed > SUPERVISOR_EXIT_TIMEOUT:
                                    fail("the direct-parent supervisor did not exit after reaping the helper")
                            else:
                                candidate_app = Path(pre_startup_record["candidate_app"])
                                pre_startup_candidate_state = bundle_state(candidate_app, digest_cache)
                                token = parse_swap_token(pre_startup_record["bundle_token"])
                                if (
                                    pre_startup_candidate_state is None
                                    or bundle_token_from_state(pre_startup_candidate_state) != token["old"]
                                ):
                                    fail("the pinned old candidate bundle did not remain in the candidate slot after helper SIGKILL")
                                if bundle is None or bundle_token_from_state(bundle) != token["new"]:
                                    fail("the pinned new bundle is not installed at the ordinary path after helper SIGKILL")
                                pre_startup_snapshot = server.snapshot()
                                env2 = launch_environment(
                                    case_root, port, case, rendezvous=rendezvous_dir
                                )
                                startup_pid, startup_process, startup_log = launch_installed(
                                    installed_app, case_root, env2, "startup-recovery", require_case_vars=True
                                )
                                capture_deadline2 = time.monotonic() + START_CAPTURE_TIMEOUT
                                startup_bsd: dict | None = None
                                while time.monotonic() < capture_deadline2:
                                    candidate_bsd = process_bsd_info(startup_pid)
                                    if candidate_bsd is not None and candidate_bsd["status"] != SZOMB:
                                        startup_bsd = candidate_bsd
                                        break
                                    if startup_process.poll() is not None:
                                        break
                                    time.sleep(0.05)
                                if startup_bsd is None:
                                    raise ObserveError(
                                        "the ordinary startup recovery app exited before its PID/start could be recorded"
                                    )
                                startup_key = identity_key(startup_bsd)
                                observed_keys.add(startup_key)
                                startup_launched_elapsed = time.monotonic() - t0
                                verdict["startup_identity"] = identity_record(startup_key)
                                verdict["timings"]["startup_launch"] = round(
                                    startup_launched_elapsed, 3
                                )
                                startup_order = StartupRecoveryOrder(
                                    pre_startup_record["txn"],
                                    startup_key,
                                    pre_startup_record,
                                )
                                startup_stage = "startup"
                    elif startup_stage == "startup":
                        assert (
                            startup_key is not None
                            and startup_process is not None
                            and startup_log is not None
                            and pre_startup_record is not None
                            and pre_startup_candidate_state is not None
                            and pre_startup_snapshot is not None
                        )
                        if startup_process.poll() is not None or lookup_alive(startup_key) is None:
                            failure_reason = (
                                "the ordinary startup recovery app exited before its terminal state"
                            )
                            break
                        assert startup_order is not None
                        # Consume the raw state sample before newer buffered log events.
                        if len(state_records) == 1 and state_records[0]["phase"] == "committed":
                            startup_order.observe_terminal(
                                state_observed,
                                {key: value for key, value in state_records[0].items() if not key.startswith("_")},
                            )
                        startup_lines = read_complete_lines(startup_log)
                        startup_markers = parse_markers(startup_lines)
                        if not startup_markers_clean(startup_markers):
                            failure_reason = (
                                "the ordinary startup recovery launch emitted fixture trigger or auto-trigger markers"
                            )
                            break
                        startup_events = parse_startup_events(
                            startup_lines,
                            pre_startup_record["txn"],
                            startup_key,
                        )
                        if len(startup_events) < startup_events_seen:
                            fail("the startup recovery event log lost previously observed events")
                        new_events = startup_events[startup_events_seen:]
                        fresh_state_records: list[dict] | None = None
                        if new_events:
                            fresh_state_records = activation_records(
                                case_root,
                                installed_app,
                                new_version,
                                new_archive_sha,
                                new_archive_size,
                                original_key,
                            )
                        fresh_record = None
                        if fresh_state_records is not None and len(fresh_state_records) == 1:
                            fresh_record = {
                                key: value for key, value in fresh_state_records[0].items()
                                if not key.startswith("_")
                            }
                        for event in new_events:
                            now_elapsed = time.monotonic() - t0
                            if event["kind"] == "frame":
                                startup_order.observe_frame(now_elapsed)
                                if any(item["kind"] == "receipt" for item in new_events):
                                    fail("success receipt appeared before the second-frame gate")
                                startup_order.acknowledge_frame(now_elapsed, fresh_record)
                                publish_fixture_message(
                                    rendezvous_dir, "frame-ack",
                                    f"{pre_startup_record['txn']} {startup_key[0]} {startup_key[1]} {startup_key[2]}\n".encode(),
                                )
                            elif event["kind"] == "receipt":
                                if fresh_record is None or fresh_record["phase"] != "committed":
                                    fail(
                                        "early receipt: success receipt observed before checked durable persistence"
                                    )
                                startup_order.observe_terminal(now_elapsed, fresh_record)
                                startup_order.observe_receipt(now_elapsed)
                        startup_events_seen = len(startup_events)
                        snapshot = server.snapshot()
                        if (
                            snapshot["requests"] != pre_startup_snapshot["requests"]
                            or snapshot["complete_get"] != pre_startup_snapshot["complete_get"]
                        ):
                            failure_reason = (
                                "the ordinary startup recovery launch auto-triggered update network requests"
                            )
                            break
                        startup_record = next(
                            (record for record in records if record_key(record) == startup_key),
                            None,
                        )
                        startup_record_alive = startup_record is not None and startup_record["alive"]
                        if (
                            startup_record_alive
                            and startup_record.get("window") is not None
                            and image_at_install(
                                startup_record, executable, bundle, new_version, new_sha
                            )
                        ):
                            if startup_window is None:
                                startup_window = {
                                    "identity": identity_record(startup_key),
                                    "image": startup_record["image"],
                                    "window": startup_record["window"],
                                    "observed_elapsed": round(elapsed, 3),
                                }
                                startup_order.observe_window(elapsed)
                                verdict["timings"]["startup_window_observed"] = round(
                                    elapsed, 3
                                )
                            elif (
                                startup_record["window"]["number"]
                                != startup_window["window"]["number"]
                            ):
                                fail("the ordinary startup recovery window changed")
                        terminal_ok = False
                        journal_present = False
                        if len(state_records) == 1:
                            record = state_records[0]
                            journal_present = (
                                Path(record["_txn_dir"]).is_dir()
                                and Path(record["_state_path"]).is_file()
                                and (Path(record["_txn_dir"]) / HELPER_NAME).is_file()
                            )
                            terminal_ok = (
                                record["phase"] == "committed"
                                and record["failure"] is None
                                and record["txn"] == pre_startup_record["txn"]
                                and record["helper_pid"] == pre_startup_record["helper_pid"]
                                and record["helper_start_sec"] == pre_startup_record["helper_start_sec"]
                                and record["helper_start_usec"] == pre_startup_record["helper_start_usec"]
                                and record["old_pid"] == pre_startup_record["old_pid"]
                                and record["old_start_sec"] == pre_startup_record["old_start_sec"]
                                and record["old_start_usec"] == pre_startup_record["old_start_usec"]
                                and record["architecture"] == pre_startup_record["architecture"]
                                and record["bundle_token"] == pre_startup_record["bundle_token"]
                                and record["child_pid"] == startup_key[0]
                                and record["child_start_sec"] == startup_key[1]
                                and record["child_start_usec"] == startup_key[2]
                            )
                            if terminal_ok and startup_terminal_elapsed is None:
                                startup_terminal_elapsed = elapsed
                                verdict["timings"]["startup_terminal_record"] = round(
                                    elapsed, 3
                                )
                        candidate_app = Path(pre_startup_record["candidate_app"])
                        candidate_now = bundle_state(candidate_app, digest_cache)
                        token = parse_swap_token(pre_startup_record["bundle_token"])
                        pinned_remain = bool(
                            bundle is not None
                            and bundle_token_from_state(bundle) == token["new"]
                            and candidate_now is not None
                            and bundle_identity_equal(candidate_now, pre_startup_candidate_state)
                            and bundle_token_from_state(candidate_now) == token["old"]
                            and lookup_alive(recorded_helper) is None
                        )
                        startup_order_complete = (
                            startup_order.frame is not None
                            and startup_order.terminal is not None
                            and startup_order.receipt is not None
                            and startup_order.window is not None
                        )
                        if startup_order_complete:
                            startup_order_summary = startup_order.summary()
                        complete = bool(
                            startup_window is not None
                            and terminal_ok
                            and pinned_remain
                            and journal_present
                            and startup_order_complete
                        )
                        if complete:
                            if complete_since is None:
                                complete_since = elapsed
                            elif elapsed - complete_since >= STABLE_HOLD:
                                stop_reason = "complete"
                                normal_app = startup_key
                                break
                        else:
                            complete_since = None

                time.sleep(SAMPLE_INTERVAL)

        if (
            case == STARTUP_RECOVERY_CASE
            and failure_reason is None
            and startup_order is not None
            and startup_order.terminal is not None
            and startup_order.receipt is None
        ):
            failure_reason = (
                "visible committed terminal is unconfirmed by a post-flush success receipt"
            )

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
        if case == "tampered":
            assert original_key is not None
            final_tamper_handoff_absent = not tamper_handoff(case_root, final_records, original_key, final_markers)
            if stop_reason == "complete" and (
                not final_tamper_handoff_absent
                or not bundle_identity_equal(bundle_state(installed_app, digest_cache), prepared_bundle)
                or lookup_alive(original_key) is None
            ):
                fail("the original bundle, process or absence of handoff did not hold before tampered case teardown")
        if stop_reason == "complete" and case in ("ready", "no-ready"):
            phase, mark = ("committed", "committed") if case == "ready" else ("rolled-back", "rolled_back")
            if (
                len(final_state_records) != 1 or recorded_helper is None or helper_exit is None
                or final_state_records[0]["txn"] != recorded_txn
                or final_state_records[0]["helper_sha256"] != prepared_bundle["helper"]["sha256"]
                or terminal_helper_exit(final_state_records[0], recorded_helper, phase, bool(final_markers[mark]), t0) is None
            ):
                helper_exit = None
                fail("the terminal state and exact helper's natural exit were not corroborated before teardown")
            if case == "no-ready" and (candidate is None or lookup_alive(candidate["key"]) is not None):
                fail("the exact no-ready candidate was not confirmed gone before teardown")
        if stop_reason == "complete" and case == STARTUP_RECOVERY_CASE:
            if (
                startup_key is None
                or pre_startup_record is None
                or pre_startup_candidate_state is None
                or recorded_helper is None
                or startup_window is None
                or startup_terminal_elapsed is None
                or startup_order is None
                or startup_order_summary is None
            ):
                fail("the startup recovery evidence was incomplete before teardown")
            startup_order_summary = startup_order.summary()
            if len(final_state_records) != 1:
                fail("the startup recovery did not leave one durable terminal record before teardown")
            record = final_state_records[0]
            stripped_final = {
                key: value for key, value in record.items() if not key.startswith("_")
            }
            if (
                record["phase"] != "committed"
                or record["failure"] is not None
                or record["txn"] != pre_startup_record["txn"]
                or record["helper_pid"] != pre_startup_record["helper_pid"]
                or record["helper_start_sec"] != pre_startup_record["helper_start_sec"]
                or record["helper_start_usec"] != pre_startup_record["helper_start_usec"]
                or record["old_pid"] != pre_startup_record["old_pid"]
                or record["old_start_sec"] != pre_startup_record["old_start_sec"]
                or record["old_start_usec"] != pre_startup_record["old_start_usec"]
                or record["architecture"] != pre_startup_record["architecture"]
                or record["bundle_token"] != pre_startup_record["bundle_token"]
                or record["child_pid"] != startup_key[0]
                or record["child_start_sec"] != startup_key[1]
                or record["child_start_usec"] != startup_key[2]
                or stripped_final != startup_order.expected_terminal()
            ):
                fail("the startup-written terminal record changed before teardown")
            if lookup_alive(recorded_helper) is not None:
                fail("the SIGKILLed helper is live before startup recovery teardown")
            final_startup = next(
                (
                    candidate_record
                    for candidate_record in final_records
                    if record_key(candidate_record) == startup_key
                    and candidate_record["alive"]
                    and candidate_record.get("window") is not None
                    and image_at_install(
                        candidate_record, executable, final_state, new_version, new_sha
                    )
                ),
                None,
            )
            if final_startup is None:
                fail("the exact startup recovery PID window or image did not hold before teardown")
            candidate_now = bundle_state(Path(pre_startup_record["candidate_app"]), digest_cache)
            token = parse_swap_token(pre_startup_record["bundle_token"])
            if (
                final_state is None
                or bundle_token_from_state(final_state) != token["new"]
                or candidate_now is None
                or not bundle_identity_equal(candidate_now, pre_startup_candidate_state)
                or bundle_token_from_state(candidate_now) != token["old"]
            ):
                fail("the pinned installed or candidate bundle did not remain before startup recovery teardown")
    except Exception as error:
        failure_reason = f"observation error: {error}"
    finally:
        normal = stop_reason == "complete" and failure_reason is None and normal_app is not None
        cleanup_ok = False
        verdict["cleanup"] = {"mode": "normal-app-only" if normal else "failure-cleanup"}
        try:
            server.stop()
            if normal and recorded_helper is not None and lookup_alive(recorded_helper) is not None:
                fail("the exact helper is still live before normal teardown; refusing to signal it")
            stopped, remaining = stop_app_processes(
                case_root, observed_keys, installed_app, normal_app=normal_app if normal else None
            )
            if launch_process is not None:
                launch_process.poll()
            if startup_process is not None:
                startup_process.poll()
            verdict["cleanup"].update(stopped=stopped, remaining=remaining)
            cleanup_ok = not remaining
        except (ObserveError, OSError, subprocess.SubprocessError) as error:
            verdict["cleanup"]["error"] = str(error)
        if not cleanup_ok:
            failure_reason = (failure_reason + "; " if failure_reason else "") + "scoped cleanup not proven"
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
    verdict["helper_natural_exit_before_cleanup"] = helper_exit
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
    if startup_window is not None:
        verdict["startup_recovery"] = {
            "identity": startup_window["identity"],
            "image": startup_window["image"],
            "window": startup_window["window"],
            "observed_elapsed": startup_window["observed_elapsed"],
        }
    if startup_order_summary is not None:
        verdict["startup_order"] = startup_order_summary

    checks: dict[str, bool] = {}
    checks["old_baseline_static"] = before["executable_sha256"] == old_sha
    checks["contract_recognized"] = bool(contract.get("source_contract"))
    checks["catalog_complete_get"] = final_snapshot.get("complete_get", {}).get("catalog", 0) >= 1
    checks["artifact_complete_get"] = final_snapshot.get("complete_get", {}).get("artifact", 0) >= 1
    if case in ("ready", "no-ready"):
        checks["exact_helper_natural_exit_before_cleanup"] = helper_exit is not None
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
            and not final_markers["ready_timeouts"]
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
            and helper_exit is not None
            and checks["catalog_complete_get"]
            and checks["artifact_complete_get"]
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the new version did not reach a corroborated complete ready outcome at the "
                "same installed path with committed durable record, markers, and live window"
            )

    elif case == "no-ready":
        final_bundle_old = bundle_identity_equal(final_state, restored_bundle_state)
        final_relaunch = None
        for record in final_records:
            if not record["alive"] or relaunch is None:
                continue
            if (
                record_key(record) == relaunch["key"]
                and image_at_install(record, executable, final_state, old_version, old_sha)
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
        timeout_record = final_state_records[0] if len(final_state_records) == 1 else None
        timeout_marker = ready_timeout_evidence(final_markers, timeout_record, candidate)
        timeout_proven = bool(
            timeout_record is not None
            and timeout_record["phase"] == "rolled-back"
            and timeout_record["failure"] == "window-timeout"
            and timeout_marker is not None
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
                "candidate_zero_window_observed": candidate is not None and not new_ready_seen,
                "helper_timeout_elapsed_marker": timeout_marker is not None,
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
            and helper_exit is not None
            and restore_bound_ok is True
            and relaunch_bound_ok is True
            and checks["catalog_complete_get"]
            and checks["artifact_complete_get"]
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
            if (
                image_at_install(record, executable, final_state, old_version, old_sha)
                and record.get("window") is not None
                and record["window"]["number"] == unchanged_window
            ):
                final_original = record
                break
        integrity_download = final_markers["integrity_rejected_stages"] == [ARTIFACT_INTEGRITY]
        refused_ok = all(entry == "stage=download reason=Conflict" for entry in final_markers["refused"])
        checks.update(
            {
                "tampered_bundle_inode_digest_unchanged": final_unchanged,
                "same_original_pid_start_window": final_original is not None,
                "typed_artifact_integrity_rejection": integrity_download,
                "no_staging_or_handoff": final_tamper_handoff_absent,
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
            and integrity_download
            and refused_ok
            and final_tamper_handoff_absent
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

    elif case == STARTUP_RECOVERY_CASE:
        token = None
        if pre_startup_record is not None:
            try:
                token = parse_swap_token(pre_startup_record["bundle_token"])
            except (KeyError, ValueError):
                token = None
        final_installed_pinned = bool(
            final_state is not None
            and token is not None
            and final_state["version"] == new_version
            and final_state["executable"]["sha256"] == new_sha
            and bundle_token_from_state(final_state) == token["new"]
        )
        final_candidate_pinned = False
        if pre_startup_record is not None and pre_startup_candidate_state is not None and token is not None:
            candidate_now = bundle_state(Path(pre_startup_record["candidate_app"]), digest_cache)
            final_candidate_pinned = bool(
                candidate_now is not None
                and bundle_identity_equal(candidate_now, pre_startup_candidate_state)
                and bundle_token_from_state(candidate_now) == token["old"]
            )
        final_startup = None
        if startup_key is not None:
            for record in final_records:
                if not record["alive"] or record_key(record) != startup_key:
                    continue
                if record.get("window") is not None and image_at_install(
                    record, executable, final_state, new_version, new_sha
                ):
                    final_startup = record
                    break
        final_record = final_state_records[0] if len(final_state_records) == 1 else None
        startup_terminal = bool(
            final_record is not None
            and pre_startup_record is not None
            and startup_key is not None
            and final_record["phase"] == "committed"
            and final_record["failure"] is None
            and final_record["txn"] == pre_startup_record["txn"]
            and final_record["helper_pid"] == pre_startup_record["helper_pid"]
            and final_record["helper_start_sec"] == pre_startup_record["helper_start_sec"]
            and final_record["helper_start_usec"] == pre_startup_record["helper_start_usec"]
            and final_record["old_pid"] == pre_startup_record["old_pid"]
            and final_record["old_start_sec"] == pre_startup_record["old_start_sec"]
            and final_record["old_start_usec"] == pre_startup_record["old_start_usec"]
            and final_record["architecture"] == pre_startup_record["architecture"]
            and final_record["bundle_token"] == pre_startup_record["bundle_token"]
            and final_record["child_pid"] == startup_key[0]
            and final_record["child_start_sec"] == startup_key[1]
            and final_record["child_start_usec"] == startup_key[2]
        )
        trigger_markers_ok = (
            new_version in final_markers["check_available_versions"]
            and new_version in final_markers["staged_versions"]
            and new_version in final_markers["restart_armed_versions"]
            and not final_markers["window_ready"]
            and not final_markers["committed"]
            and not final_markers["rolled_back"]
            and not final_markers["no_ready"]
            and not final_markers["refused"]
            and not final_markers["integrity_rejected_stages"]
            and not final_markers["ready_timeouts"]
            and not final_markers["startup_frame"]
            and not final_markers["startup_committed"]
            and not failure_markers(final_markers)
        )
        startup_log_clean = bool(
            startup_log is not None
            and startup_markers_clean(parse_markers(read_complete_lines(startup_log)))
            and startup_order is not None
            and startup_order_summary is not None
        )
        no_auto_trigger = bool(
            pre_startup_snapshot is not None
            and final_snapshot.get("requests") == pre_startup_snapshot.get("requests")
            and final_snapshot.get("complete_get") == pre_startup_snapshot.get("complete_get")
            and startup_log_clean
        )
        journal_present = bool(
            final_record is not None
            and Path(final_record["_txn_dir"]).is_dir()
            and Path(final_record["_state_path"]).is_file()
            and (Path(final_record["_txn_dir"]) / HELPER_NAME).is_file()
        )
        helper_dead = bool(
            recorded_helper is not None and lookup_alive(recorded_helper) is None
        )
        startup_second_frame_bound = bool(
            startup_order_summary is not None
            and startup_order_summary.get("second_frame_before_commit") is True
            and startup_order_summary.get("txn") == pre_startup_record["txn"]
            and startup_order_summary.get("identity") == identity_record(startup_key)
        )
        startup_receipt_after_persistence = bool(
            startup_order_summary is not None
            and startup_order_summary.get("receipt_after_checked_persistence") is True
        )
        helper_sigkill_wait_status = bool(
            helper_killed is not None
            and helper_killed.get("reaped") is True
            and helper_killed.get("signaled") is True
            and helper_killed.get("exited") is False
            and helper_killed.get("termsig") == int(signal.SIGKILL)
            and helper_killed.get("within_deadline") is True
            and helper_killed.get("deadline_ms") == HELPER_SIGKILL_DEADLINE_MS
        )
        checks.update(
            {
                "rendezvous_after_durable_swapped": bool(
                    rendezvous_evidence is not None
                    and pre_startup_record is not None
                    and pre_startup_record["phase"] == "swapped"
                ),
                "rendezvous_pinned_slots_and_owned_helper": rendezvous_evidence is not None,
                "helper_direct_parent_sigkill_wait_status": helper_sigkill_wait_status,
                "helper_self_sigkill_confirmed": (
                    helper_killed is not None and helper_dead and helper_sigkill_wait_status
                ),
                "helper_never_spawned_child": bool(
                    pre_startup_record is not None and pre_startup_record["child_pid"] is None
                ),
                "startup_image_and_pid_window": final_startup is not None,
                "startup_written_terminal_same_txn": startup_terminal,
                "startup_second_frame_bound_before_commit": startup_second_frame_bound,
                "startup_post_flush_receipt_after_persistence": startup_receipt_after_persistence,
                "startup_no_handoff_auto_trigger": no_auto_trigger,
                "installed_new_bundle_pinned_remains": final_installed_pinned,
                "candidate_old_bundle_pinned_remains": final_candidate_pinned,
                "journal_remains": journal_present,
                "trigger_marker_sequence": trigger_markers_ok,
            }
        )
        passed = bool(
            stop_reason == "complete"
            and failure_reason is None
            and rendezvous_evidence is not None
            and helper_killed is not None
            and helper_dead
            and helper_sigkill_wait_status
            and final_startup is not None
            and startup_terminal
            and startup_second_frame_bound
            and startup_receipt_after_persistence
            and no_auto_trigger
            and final_installed_pinned
            and final_candidate_pinned
            and journal_present
            and trigger_markers_ok
            and checks["catalog_complete_get"]
            and checks["artifact_complete_get"]
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the startup-recovery case did not corroborate the bounded rendezvous after the "
                "durable swapped record, the exact owned helper's self-SIGKILL before child spawn, "
                "or the zero-argument startup's verified image, exact PID-owned window, and "
                "startup-written durable committed record for the same transaction with both "
                "pinned bundles and the journal remaining"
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
    return 0 if passed else 1 if cleanup_ok else 2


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
