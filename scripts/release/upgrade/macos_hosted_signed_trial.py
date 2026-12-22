#!/usr/bin/env python3
"""Test-only GitHub-hosted macOS driver for a staged install/restore.

This is the host-only sibling of ``macos_signed_trial.py``. It reuses that
driver's verified staging, same-volume atomic bundle exchange, PID/window/version
proof, exact exit-23 controlled failure, and old-bundle restoration unchanged.
Only the positive host contract differs:

* the historical driver proves a disposable Tart guest (``TART_CI=1``,
  ``kern.hv_vmm_present``, a ``VirtualMac*`` model, and the Tart runner's shared
  input volume);
* this driver proves a GitHub-hosted macOS runner instead. It requires every
  hosted marker to agree (``GITHUB_ACTIONS=true``,
  ``RUNNER_ENVIRONMENT=github-hosted``, ``RUNNER_OS=macOS``, this repository's
  ``GITHUB_REPOSITORY``, a numeric run id/attempt, and a job name) and refuses an
  environment that also carries the Tart marker. ``RUNNER_ARCH`` is ``ARM64`` on
  ``macos-15`` and ``X64`` on ``macos-15-intel``; both normalize to one native
  Mach-O slice (``arm64`` or ``x86_64``) and to the artifact suffix
  (``aarch64`` or ``x64``). A marker without the matching native machine is
  refused. ``--workspace`` must be a strict descendant of ``RUNNER_TEMP`` and
  outside ``GITHUB_WORKSPACE``, so both lanes write only to disposable runner
  scratch on the local APFS container of ``/``.

The reused checks still run: the native GUI session, adequate free space, and
the workspace sharing the root APFS container. Two independent workspaces are
required:

* success lane: ``bootstrap(old DMG)`` then ``apply(new .app.tar.gz)``;
* failure lane: ``bootstrap(old DMG)`` then ``fail(new .app.tar.gz)`` in a
  second workspace, with the exact exit-23 first-launch fault, positively
  absent window, restored old bundle, and a proven relaunch of the old version.

With ``--retention-seed`` the ordinary no-click settings path is proven on the
*actual* GitHub-hosted account home (Darwin's account database, never ``HOME``):
the lane's ``bootstrap`` phase requires the approved ``Alloto`` root to be
absent and seeds one independent v1 record at
``~/Library/Application Support/Alloto/desktop/preferences`` with the pinned
Chinese values, then the later ``apply``/``fail`` phase reuses that same
byte-identical record without rewriting it. At each launch the real installed
PID's window is captured and read with the system Vision OCR helper, and the
exact file SHA-256 is checked again after the process stops. The record is
removed only at the end of the lane, and only that owned tree is removed. A
missing screenshot or OCR result is reported as ``unproven``, never as a pass;
an English window is a contradiction and fails. There is still no click, key
input, Accessibility prompt, TCC change, or Settings automation of any kind.

The future Developer ID sign job may opt in to reviewed prebuilt Swift helpers
(``--window-id``, ``--window-foreground``, ``--ocr-helper``) so no Swift
compiler/interpreter runs there, and to an external exit-23 launcher
(``--external-launcher-failure``) so a signed bundle is never rewritten. Those
flags require all three helpers and are otherwise absent, leaving the historical
source-helper and in-bundle injection defaults unchanged.

It does not run on a Tart guest, a local Mac, or a self-hosted runner, and it
introduces no production key, environment, update source, install path, release,
deploy, or product route. Stdout is one machine JSON document; human status and
tracebacks go to stderr. Exit status is non-zero whenever the host or any proof
is not established.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time
import traceback
import types
from pathlib import Path

KIND = "alloto-macos-hosted-signed-trial"
REPOSITORY = "alloto-ai/alloto-desktop"
HOSTED_ENVIRONMENT = "github-hosted"
HOSTED_OS = "macOS"
TART_MARKER = "TART_CI"
BASE_DRIVER_PATH = Path(__file__).resolve().with_name("macos_signed_trial.py")
RUN_ID = re.compile(r"[1-9]\d{0,19}")
JOB_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
OS_VERSION = re.compile(r"(\d+)(?:\.\d+)*")
# Runner name -> one native Mach-O slice -> cargo-packager artifact suffix.
# Only these two native slices are packaged by this trial.
HOSTED_ARCHITECTURES = {
    "ARM64": {"native": "arm64", "macho": "arm64", "artifact": "aarch64"},
    "X64": {"native": "x86_64", "macho": "x86_64", "artifact": "x64"},
}
NATIVE_ARCHITECTURES = {
    entry["native"]: entry for entry in HOSTED_ARCHITECTURES.values()
}
# The approved production location, relative to the effective account home.
PREFERENCES_COMPONENTS = (
    "Library", "Application Support", "Alloto", "desktop", "preferences",
)
PREFERENCES_FILE = "preferences"
PREFERENCES_LOCK = ".preferences.lock"
RETENTION_MODE = "seeded-native-preferences-no-click"
RETENTION_SCHEMA = 1
RETENTION_CHECKPOINT = "retention-seed-checkpoint.json"
CHECKPOINT_SCHEMA = 1
CHECKPOINT_KIND = "alloto-macos-hosted-retention-seed/v1"
# Exactly the canonical v1 record this build writes: Chinese, both switches
# false, no explicit model, native scope. It never contains a key or catalog.
RETENTION_SEED = (
    "version = 1\n"
    "language = chinese\n"
    "sync_new_models = false\n"
    "auto_update = false\n"
    "remember_key = false\n"
    "selected_model =\n"
    "target_scope = native\n"
).encode("utf-8")
RETENTION_VALUES = {
    "version": 1,
    "language": "chinese",
    "sync_new_models": False,
    "auto_update": False,
    "remember_key": False,
    "selected_model": "",
    "target_scope": "native",
}
SEED_KEYS = tuple(RETENTION_VALUES)
# The ordinary first screen at both the old (#72) and the reviewed new build.
# Exact whole-entry OCR text only; Chinese and English labels are disjoint.
CHINESE_TITLE = "连接你的 Alloto 账号"
ENGLISH_TITLE = "Connect your Alloto account"
CHINESE_MARKERS = (CHINESE_TITLE, "继续", "获取密钥", "连接", "客户端")
ENGLISH_MARKERS = (
    ENGLISH_TITLE, "Continue", "Get API key", "Connect", "Clients",
)
ROLES = {"bootstrap": "old-bootstrap", "apply": "new-apply", "fail": "restored-old"}
OCR_HELPER = (
    Path(__file__).resolve().parents[2]
    / "upgrade-tests" / "macos-overlay" / "macos-ocr-text.swift"
)
OCR_LANGUAGES = ("zh-Hans", "en-US")
OCR_UPSCALE = 3
OBSERVED_LIMIT = 200


def load_base_driver(path: Path = BASE_DRIVER_PATH):
    """Execute the verified signed-trial driver read-only, without bytecode.

    The historical driver is not copied or edited: the same source owns the
    archive staging, atomic swap, launch/PID/window checks, exit-23 fault, and
    restoration. It is compiled and executed in memory, as its own helper
    loading does, so this adapter cannot write a ``__pycache__`` entry before
    the hosted-runner guard has passed.
    """
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"the signed-trial driver is missing or a symlink: {path}")
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError(f"could not read the signed-trial driver {path}: {exc}") from exc
    module = types.ModuleType("alloto_macos_signed_trial_base")
    module.__file__ = str(path)
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception as exc:
        raise RuntimeError(f"could not load the signed-trial driver {path}: {exc}") from exc
    return module


SIGNED = load_base_driver()
DriverError = SIGNED.DriverError
fail = SIGNED.fail


def _marker(environ, name: str) -> str:
    value = environ.get(name)
    if not isinstance(value, str) or not value:
        fail(f"the GitHub-hosted runner marker {name} is not set")
    return value


def _exact_marker(environ, name: str, expected: str) -> str:
    value = environ.get(name)
    if value != expected:
        fail(
            f"the GitHub-hosted runner marker {name} must be {expected!r}, "
            f"got {value!r}"
        )
    return value


def _absolute(environ, name: str) -> Path:
    value = _marker(environ, name)
    path = Path(value)
    if not path.is_absolute():
        fail(f"the GitHub-hosted runner marker {name} must be absolute: {value!r}")
    return path


def _prebuilt_executable(value, label: str) -> Path:
    """One reviewed prepared helper; the sign job never compiles Swift."""
    path = Path(value)
    if not path.is_absolute():
        fail(f"{label} must be an absolute prebuilt executable: {path}")
    path = SIGNED.HELPERS.regular_file(path, label)
    if not os.access(path, os.X_OK):
        fail(f"{label} must be owner-executable: {path}")
    return path


def hosted_marker_proof(environ) -> dict:
    """Prove the positive GitHub-hosted identity from environment markers only.

    Every marker is required; a missing, empty, or different value fails. The
    Tart guest marker is refused so the two host contracts cannot be confused,
    and a local shell cannot opt in by setting a single variable.
    """
    if environ.get(TART_MARKER) == "1":
        fail(
            f"this hosted trial refuses the Tart guest marker {TART_MARKER}=1; "
            "run macos_signed_trial.py inside the guest instead"
        )
    _exact_marker(environ, "GITHUB_ACTIONS", "true")
    _exact_marker(environ, "RUNNER_ENVIRONMENT", HOSTED_ENVIRONMENT)
    _exact_marker(environ, "RUNNER_OS", HOSTED_OS)
    runner_arch = _marker(environ, "RUNNER_ARCH")
    mapping = HOSTED_ARCHITECTURES.get(runner_arch)
    if mapping is None:
        fail(
            f"RUNNER_ARCH must be one of {sorted(HOSTED_ARCHITECTURES)}, "
            f"got {runner_arch!r}"
        )
    _exact_marker(environ, "GITHUB_REPOSITORY", REPOSITORY)
    run_id = _marker(environ, "GITHUB_RUN_ID")
    if RUN_ID.fullmatch(run_id) is None:
        fail(f"GITHUB_RUN_ID is not a numeric run identifier: {run_id!r}")
    attempt = _marker(environ, "GITHUB_RUN_ATTEMPT")
    if RUN_ID.fullmatch(attempt) is None:
        fail(f"GITHUB_RUN_ATTEMPT is not a numeric attempt count: {attempt!r}")
    job = _marker(environ, "GITHUB_JOB")
    if JOB_NAME.fullmatch(job) is None:
        fail(f"GITHUB_JOB is not a plain job name: {job!r}")
    _absolute(environ, "RUNNER_TEMP")
    _absolute(environ, "GITHUB_WORKSPACE")
    return {
        "kind": HOSTED_ENVIRONMENT,
        "repository": REPOSITORY,
        "run_id": run_id,
        "run_attempt": attempt,
        "job": job,
        "workflow": environ.get("GITHUB_WORKFLOW") or None,
        "runner_name": environ.get("RUNNER_NAME") or None,
        "runner_environment": HOSTED_ENVIRONMENT,
        "runner_os": HOSTED_OS,
        "runner_arch": runner_arch,
        "native_arch": mapping["native"],
        "macho_arch": mapping["macho"],
        "artifact_arch": mapping["artifact"],
        "proof": (
            f"GITHUB_ACTIONS=true + RUNNER_ENVIRONMENT={HOSTED_ENVIRONMENT} + "
            f"RUNNER_OS={HOSTED_OS} + RUNNER_ARCH={runner_arch} "
            f"({mapping['native']}/{mapping['macho']}/{mapping['artifact']}) + "
            f"GITHUB_REPOSITORY={REPOSITORY} + numeric run id/attempt and job name"
        ),
    }


def hosted_scratch_proof(workspace, environ) -> dict:
    """Prove the workspace is disposable runner scratch, not source or root.

    Each lane uses its own strict descendant of ``RUNNER_TEMP``, outside the
    checked-out ``GITHUB_WORKSPACE``. This function proves one lane and never
    creates a path.
    """
    workspace = Path(workspace).resolve()
    raw_temp = _absolute(environ, "RUNNER_TEMP")
    runner_temp = raw_temp.resolve()
    source = _absolute(environ, "GITHUB_WORKSPACE").resolve()
    if workspace == runner_temp or runner_temp not in workspace.parents:
        fail(f"--workspace must be a strict descendant of RUNNER_TEMP: {workspace}")
    if (
        workspace == source
        or source in workspace.parents
        or workspace in source.parents
    ):
        fail(f"--workspace must be outside the checked-out GITHUB_WORKSPACE: {workspace}")
    if raw_temp.is_symlink():
        fail(f"RUNNER_TEMP must not be a symlink: {raw_temp}")
    if not raw_temp.is_dir():
        fail(f"RUNNER_TEMP is missing: {raw_temp}")
    if raw_temp.stat().st_uid != os.getuid():
        fail(f"RUNNER_TEMP is not owned by the current user: {raw_temp}")
    return {
        "workspace": str(workspace),
        "runner_temp": str(runner_temp),
        "source": str(source),
    }


def hosted_local_proof(*, machine: str, os_version: str, os_build: str,
                       gui_available: bool, free_bytes: int,
                       expected_machine: str | None = None) -> dict:
    """Prove the local host preconditions this adapter still needs.

    ``machine`` is the native ``platform.machine()`` value. When the caller has
    already normalized ``RUNNER_ARCH``, ``expected_machine`` must agree with it;
    a runner marker that disagrees with the machine is refused rather than
    labelled with the wrong architecture.
    """
    mapping = NATIVE_ARCHITECTURES.get(machine)
    if mapping is None:
        fail(f"this trial requires a native arm64 or x86_64 macOS host, not {machine!r}")
    if expected_machine is not None and machine != expected_machine:
        fail(
            f"the runner reports native {expected_machine!r}, but this host is "
            f"{machine!r}"
        )
    match = OS_VERSION.fullmatch(os_version)
    if match is None or int(match.group(1)) < 12:
        fail(f"the hosted runner macOS version is unusable: {os_version!r}")
    if not gui_available:
        fail("no GUI session is available for the installed app")
    if free_bytes < SIGNED.MIN_FREE_BYTES:
        fail(f"less than {SIGNED.MIN_FREE_BYTES} bytes free in the owned workspace")
    return {
        "os": os_version,
        "os_build": os_build,
        "arch": machine,
        "macho_arch": mapping["macho"],
        "artifact_arch": mapping["artifact"],
        "gui_session": True,
        "disk_free_bytes": free_bytes,
    }


def verify_hosted_runner(workspace, environ=None) -> dict:
    """Prove the positive hosted markers, scratch, and local preconditions."""
    environ = os.environ if environ is None else environ
    markers = hosted_marker_proof(environ)
    scratch = hosted_scratch_proof(workspace, environ)
    os_version = SIGNED.HELPERS.must(["sw_vers", "-productVersion"]).stdout.strip()
    os_build = SIGNED.HELPERS.must(["sw_vers", "-buildVersion"]).stdout.strip()
    gui = SIGNED.HELPERS.result(
        ["launchctl", "print", f"gui/{os.getuid()}"], timeout=20
    )
    free = shutil.disk_usage(workspace).free
    local = hosted_local_proof(
        machine=platform.machine(),
        os_version=os_version,
        os_build=os_build,
        gui_available=gui.returncode == 0,
        free_bytes=free,
        expected_machine=markers["native_arch"],
    )
    console_user = SIGNED.HELPERS.must(
        ["stat", "-f", "%Su", "/dev/console"]
    ).stdout.strip()
    record = {**markers, **scratch, **local,
              "uid": os.getuid(), "console_user": console_user}
    record["proof"] = (
        f"{markers['proof']} + {local['arch']}/{local['macho_arch']} + a GUI "
        f"session, {SIGNED.MIN_FREE_BYTES} free bytes, and scratch under "
        "RUNNER_TEMP"
    )
    return record


def resolve_account_home() -> Path:
    """Require one literal path for the product, sandbox, and home snapshot."""
    try:
        raw = pwd.getpwuid(os.geteuid()).pw_dir
    except (KeyError, OSError) as exc:
        fail(f"the effective account home could not be resolved: {exc}")
    home = Path(raw)
    if (
        not home.is_absolute()
        or home == Path("/")
        or ".." in home.parts
        or home.anchor != "/"
    ):
        fail(f"the effective account home is not a usable absolute path: {raw!r}")
    if home.is_symlink() or not home.is_dir():
        fail(f"the effective account home is not a real directory: {home}")
    if home.stat().st_uid != os.geteuid():
        fail(f"the effective account home is not owned by this user: {home}")
    try:
        canonical = home.resolve(strict=True)
    except OSError as exc:
        fail(f"the passwd account home could not be resolved: {exc}")
    if raw != str(canonical):
        fail(f"the passwd account home is not literal and canonical: {raw!r}")
    if os.environ.get("HOME") != raw:
        fail("the inherited HOME must exactly match the canonical passwd account home")
    return canonical


def preferences_path(home: Path) -> Path:
    return Path(home).joinpath(*PREFERENCES_COMPONENTS)


def parse_retention_seed(payload: bytes) -> dict:
    """Return the pinned values only when the bytes are exactly the v1 record."""
    try:
        text = payload.decode("utf-8")
    except UnicodeError as exc:
        fail(f"the seeded preferences are not UTF-8: {exc}")
    if not text.endswith("\n") or "\r" in text or "\r\n" in text:
        fail("the seeded preferences must be LF-terminated without CR")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) != len(SEED_KEYS):
        fail(f"the seeded preferences must have exactly {len(SEED_KEYS)} lines")
    values: dict[str, object] = {}
    for line, key in zip(lines, SEED_KEYS):
        name, separator, raw = line.partition(" =")
        if separator != " =" or name != key:
            fail(f"the seeded preferences line {line!r} is not the pinned {key!r}")
        raw = raw[1:] if raw.startswith(" ") else raw
        if key in ("sync_new_models", "auto_update", "remember_key"):
            if raw not in ("true", "false"):
                fail(f"the seeded preferences {key} is not a boolean: {raw!r}")
            values[key] = raw == "true"
        elif key == "version":
            if raw != "1":
                fail(f"the seeded preferences version is not 1: {raw!r}")
            values[key] = 1
        else:
            values[key] = raw
    if values != RETENTION_VALUES:
        fail(f"the seeded preferences values are not pinned: {values!r}")
    return values


def _dir_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _open_directory(path: Path, label: str, device: int) -> int:
    try:
        descriptor = os.open(path, _dir_flags())
    except OSError as exc:
        fail(f"{label} could not be opened without following symlinks: {exc}")
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode):
        os.close(descriptor)
        fail(f"{label} is not a real directory: {path}")
    if info.st_uid != os.geteuid():
        os.close(descriptor)
        fail(f"{label} is not owned by the current user: {path}")
    if info.st_dev != device:
        os.close(descriptor)
        fail(f"{label} is not on the account home's volume: {path}")
    if stat.S_IMODE(info.st_mode) & 0o022:
        os.close(descriptor)
        fail(f"{label} is group/world writable: {path}")
    return descriptor


def _open_child(parent_fd: int, name: str, label: str, device: int) -> int:
    try:
        descriptor = os.open(name, _dir_flags(), dir_fd=parent_fd)
    except OSError as exc:
        fail(f"{label} could not be opened without following symlinks: {exc}")
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode):
        os.close(descriptor)
        fail(f"{label} is not a real directory")
    if info.st_uid != os.geteuid():
        os.close(descriptor)
        fail(f"{label} is not owned by the current user")
    if info.st_dev != device:
        os.close(descriptor)
        fail(f"{label} is not on the account home's volume")
    if stat.S_IMODE(info.st_mode) & 0o022:
        os.close(descriptor)
        fail(f"{label} is group/world writable")
    return descriptor


def _identity(info: os.stat_result) -> dict:
    """A stable dev/inode/mode/uid witness for one directory or file."""
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "uid": info.st_uid,
    }


def _file_identity(info: os.stat_result) -> dict:
    return {**_identity(info), "size": info.st_size}


def _identity_matches(info: os.stat_result, expected: dict) -> bool:
    if not isinstance(expected, dict):
        return False
    if info.st_dev != expected.get("device") or info.st_ino != expected.get("inode"):
        return False
    if "size" in expected and info.st_size != expected.get("size"):
        return False
    return True


def _descriptor_record(parent_fd: int, relative: str, descriptor: int) -> dict:
    info = os.fstat(descriptor)
    return {"path": relative, **_identity(info)}


def _fresh_preferences_descriptor(desktop_fd: int, path: Path, created: list[dict]) -> dict:
    """Create the seed before launch without replacing any directory entry."""
    try:
        descriptor = os.open(
            PREFERENCES_FILE,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=desktop_fd,
        )
    except OSError as exc:
        fail(f"the seeded preferences could not be created: {exc}")
    try:
        # A partial write changes size, not the identity used for rollback.
        entry = {"path": PREFERENCES_FILE, "kind": "file", **_identity(os.fstat(descriptor))}
        created.append(entry)
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(RETENTION_SEED)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(desktop_fd)
        record = _read_seeded_preferences(desktop_fd, path)
        if not _identity_matches_files(record["identity"], entry):
            fail("the created preferences changed identity while seeding")
        return record
    finally:
        os.close(descriptor)


def seed_native_preferences(home: Path) -> dict:
    """Seed one independent v1 record at the approved real-account path.

    The ``Alloto`` root must be absent before anything is created. Only the two
    product directories are made (0700); the record is written through a fresh
    0600 no-follow descriptor at the final path. Nothing else is read or
    written. Creation is journalled from the exclusive ``mkdir``/``open`` so
    a failure removes only the exact entries this call created; a pre-existing
    ``Alloto`` tree, even an empty or byte-identical one, is never adopted or
    cleaned.
    """
    home = Path(home)
    created: list[dict] = []
    try:
        return _seed_native_preferences(home, created)
    except BaseException:
        try:
            _discard_created_seed(home, created)
        except Exception:
            pass
        raise


def _seed_native_preferences(home: Path, created: list[dict]) -> dict:
    home = Path(home)
    device = home.stat().st_dev
    path = preferences_path(home)
    if path != home.joinpath(*PREFERENCES_COMPONENTS):
        fail(f"the seeded path is not the approved account-home path: {path}")
    fd = _open_directory(home, "the account home", device)
    chain: list[dict] = []
    alloto_fd = desktop_fd = app_support_fd = -1
    try:
        library_fd = _open_child(fd, "Library", "~/Library", device)
        chain.append(_descriptor_record(fd, "Library", library_fd))
        try:
            app_support_fd = _open_child(
                library_fd, "Application Support", "~/Library/Application Support", device
            )
            chain.append(_descriptor_record(
                library_fd, "Library/Application Support", app_support_fd
            ))
        finally:
            os.close(library_fd)
        try:
            occupied = os.stat("Alloto", dir_fd=app_support_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        except OSError as exc:
            fail(f"the Alloto root could not be inspected: {exc}")
        else:
            witness = _identity(occupied)
            fail(
                "the Alloto root must be absent before seeding: "
                f"{path.parent.parent} (observed device={witness['device']} "
                f"inode={witness['inode']}; inspected only and left unchanged)"
            )
        try:
            os.mkdir("Alloto", 0o700, dir_fd=app_support_fd)
        except FileExistsError:
            fail("the Alloto root appeared while seeding; refusing to adopt it")
        alloto_info = os.stat("Alloto", dir_fd=app_support_fd, follow_symlinks=False)
        created.append({"path": "Alloto", "kind": "dir", **_identity(alloto_info)})
        os.fsync(app_support_fd)
        alloto_fd = _open_child(app_support_fd, "Alloto", "the seeded Alloto root", device)
        if not _identity_matches(os.fstat(alloto_fd), created[-1]):
            fail("the created Alloto root changed identity while seeding")
        if stat.S_IMODE(os.fstat(alloto_fd).st_mode) != 0o700:
            fail("the seeded Alloto root is not 0700")
        chain.append(_descriptor_record(app_support_fd, "Library/Application Support/Alloto",
                                        alloto_fd))
        try:
            os.mkdir("desktop", 0o700, dir_fd=alloto_fd)
        except FileExistsError:
            fail("the desktop root appeared while seeding; refusing to adopt it")
        desktop_info = os.stat("desktop", dir_fd=alloto_fd, follow_symlinks=False)
        created.append({"path": "desktop", "kind": "dir", **_identity(desktop_info)})
        os.fsync(alloto_fd)
        desktop_fd = _open_child(alloto_fd, "desktop", "the seeded desktop root", device)
        if not _identity_matches(os.fstat(desktop_fd), created[-1]):
            fail("the created desktop root changed identity while seeding")
        if stat.S_IMODE(os.fstat(desktop_fd).st_mode) != 0o700:
            fail("the seeded desktop root is not 0700")
        chain.append(_descriptor_record(alloto_fd, "Library/Application Support/Alloto/desktop",
                                        desktop_fd))
        record = _fresh_preferences_descriptor(desktop_fd, path, created)
        record["root"] = _identity(os.fstat(alloto_fd))
        record["desktop"] = _identity(os.fstat(desktop_fd))
    finally:
        for descriptor in (desktop_fd, alloto_fd, app_support_fd, fd):
            if descriptor >= 0:
                os.close(descriptor)
    record["dir_chain"] = chain
    record["root_absent_before"] = True
    record["created"] = [entry["path"] for entry in created]
    record["created_identity"] = [*created[:-1], {**created[-1], "size": record["bytes"]}]
    record["account"] = {
        "home": str(home), "uid": os.geteuid(), "device": device,
    }
    return record


def _discard_created_seed(home: Path, created: list[dict]) -> None:
    """Remove only the exact entries this seed call created, if still ours."""
    if not created:
        return
    by_path = {entry["path"]: entry for entry in created}
    home = Path(home)
    try:
        device = home.stat().st_dev
        fd = os.open(home, _dir_flags())
    except OSError:
        return
    library_fd = app_support_fd = alloto_fd = desktop_fd = -1
    try:
        try:
            library_fd = os.open("Library", _dir_flags(), dir_fd=fd)
            app_support_fd = os.open(
                "Application Support", _dir_flags(), dir_fd=library_fd
            )
        except OSError:
            return
        alloto_entry = by_path.get("Alloto")
        desktop_entry = by_path.get("desktop")
        file_entry = by_path.get(PREFERENCES_FILE)
        if alloto_entry is None:
            return
        try:
            alloto_fd = os.open("Alloto", _dir_flags(), dir_fd=app_support_fd)
        except OSError:
            return
        if not _identity_matches(os.fstat(alloto_fd), alloto_entry):
            return
        if desktop_entry is not None or file_entry is not None:
            try:
                desktop_fd = os.open("desktop", _dir_flags(), dir_fd=alloto_fd)
            except OSError:
                desktop_fd = -1
            if desktop_fd >= 0:
                if desktop_entry is not None and not _identity_matches(
                    os.fstat(desktop_fd), desktop_entry
                ):
                    return
                if file_entry is not None:
                    try:
                        info = os.stat(
                            PREFERENCES_FILE, dir_fd=desktop_fd, follow_symlinks=False
                        )
                    except FileNotFoundError:
                        info = None
                    if info is not None and _identity_matches(info, file_entry):
                        os.unlink(PREFERENCES_FILE, dir_fd=desktop_fd)
                        with contextlib.suppress(OSError):
                            os.fsync(desktop_fd)
                if desktop_entry is not None and not os.listdir(desktop_fd):
                    os.close(desktop_fd)
                    desktop_fd = -1
                    os.rmdir("desktop", dir_fd=alloto_fd)
                    with contextlib.suppress(OSError):
                        os.fsync(alloto_fd)
        if not os.listdir(alloto_fd):
            os.close(alloto_fd)
            alloto_fd = -1
            os.rmdir("Alloto", dir_fd=app_support_fd)
            os.fsync(app_support_fd)
    except OSError:
        return
    finally:
        for descriptor in (desktop_fd, alloto_fd, app_support_fd, library_fd, fd):
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


def _read_seeded_preferences(desktop_fd: int, path: Path) -> dict:
    try:
        descriptor = os.open(
            PREFERENCES_FILE, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=desktop_fd
        )
    except OSError as exc:
        fail(f"the seeded preferences could not be read: {exc}")
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            fail("the seeded preferences is not a regular file")
        if info.st_uid != os.geteuid():
            fail("the seeded preferences is not owned by the current user")
        if stat.S_IMODE(info.st_mode) != 0o600:
            fail(f"the seeded preferences mode is not 0600: "
                 f"{stat.S_IMODE(info.st_mode):04o}")
        if info.st_size != len(RETENTION_SEED):
            fail(f"the seeded preferences size is {info.st_size}, "
                 f"expected {len(RETENTION_SEED)}")
        payload = b""
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 65536):
            payload += chunk
            digest.update(chunk)
    finally:
        os.close(descriptor)
    digest_hex = digest.hexdigest()
    if digest_hex != hashlib.sha256(RETENTION_SEED).hexdigest():
        fail("the seeded preferences digest does not match the pinned seed")
    values = parse_retention_seed(payload)
    return {
        "schema": RETENTION_SCHEMA,
        "mode": RETENTION_MODE,
        "path": str(path),
        "sha256": digest_hex,
        "bytes": len(RETENTION_SEED),
        "file_mode": "0600",
        "uid": os.geteuid(),
        "identity": _file_identity(info),
        "values": values,
    }


def retention_checkpoint_path(workspace) -> Path:
    return Path(workspace) / RETENTION_CHECKPOINT


def write_retention_checkpoint(workspace, checkpoint: dict) -> Path:
    """Persist the seed ownership checkpoint inside its own lane workspace."""
    workspace = Path(workspace)
    path = retention_checkpoint_path(workspace)
    SIGNED.write_state(path, workspace, checkpoint)
    return path


def read_retention_checkpoint(workspace, home: Path) -> dict:
    """Read only the private bootstrap checkpoint for this lane and account."""
    workspace = Path(workspace)
    path = retention_checkpoint_path(workspace)
    if workspace.resolve() != workspace:
        fail("the retention checkpoint workspace is not canonical")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        fail(
            f"could not open the lane checkpoint {path}: {exc}"
        )
    uid = os.geteuid()
    try:
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != uid
                or stat.S_IMODE(info.st_mode) & 0o077
            ):
                fail(f"the retention checkpoint is not an owned private file: {path}")
            checkpoint = json.load(stream)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        fail(f"the retention checkpoint is unreadable: {exc}")
    if not isinstance(checkpoint, dict):
        fail("the retention checkpoint must be a JSON object")
    if (
        checkpoint.get("schema") != CHECKPOINT_SCHEMA
        or checkpoint.get("kind") != CHECKPOINT_KIND
        or checkpoint.get("mode") != RETENTION_MODE
        or checkpoint.get("phase") != "bootstrap"
        or checkpoint.get("role") != ROLES["bootstrap"]
    ):
        fail("the retention checkpoint is not the expected lane format")
    if checkpoint.get("workspace") != str(workspace):
        fail("the retention checkpoint belongs to a different lane workspace")
    account = checkpoint.get("account")
    if not isinstance(account, dict):
        fail("the retention checkpoint has no account binding")
    if type(account.get("uid")) is not int or account["uid"] != uid:
        fail("the retention checkpoint belongs to a different account")
    if account.get("home") != str(home):
        fail("the retention checkpoint binds a different passwd account home")
    device = home.stat().st_dev
    if type(account.get("device")) is not int or account["device"] != device:
        fail("the retention checkpoint binds a different account-home volume")
    for key in ("root", "desktop", "file"):
        entry = checkpoint.get(key)
        if (
            not isinstance(entry, dict)
            or type(entry.get("device")) is not int or entry["device"] != device
            or type(entry.get("inode")) is not int or entry["inode"] <= 0
            or type(entry.get("uid")) is not int or entry["uid"] != uid
            or entry.get("mode") != ("0600" if key == "file" else "0700")
        ):
            fail(f"the retention checkpoint has no valid {key} identity")
    file_entry = checkpoint["file"]
    if (
        file_entry.get("path") != str(preferences_path(home))
        or type(file_entry.get("size")) is not int or file_entry["size"] != len(RETENTION_SEED)
        or file_entry.get("values") != RETENTION_VALUES
        or checkpoint.get("seed_sha256") != hashlib.sha256(RETENTION_SEED).hexdigest()
    ):
        fail("the retention checkpoint does not bind the pinned seed")
    return checkpoint


def checkpoint_record(home: Path, workspace, phase: str, role: str, seed: dict) -> dict:
    return {
        "schema": CHECKPOINT_SCHEMA,
        "kind": CHECKPOINT_KIND,
        "mode": RETENTION_MODE,
        "phase": phase,
        "role": role,
        "workspace": str(Path(workspace).resolve()),
        "account": {
            "home": str(Path(home).resolve()),
            "uid": os.geteuid(),
            "device": seed["account"]["device"],
        },
        "root": seed["root"],
        "desktop": seed["desktop"],
        "file": {**seed["identity"], "path": seed["path"], "values": seed["values"]},
        "created": seed["created_identity"],
        "seed_sha256": seed["sha256"],
    }


def _require_open_identity(descriptor: int, expected: dict, label: str) -> None:
    if not _identity_matches(os.fstat(descriptor), expected):
        fail(f"{label} is not the identity the checkpoint recorded")


def _require_preferences_identity(desktop_fd: int, expected: dict) -> None:
    try:
        info = os.stat(PREFERENCES_FILE, dir_fd=desktop_fd, follow_symlinks=False)
    except OSError as exc:
        fail(f"the seeded preferences identity could not be read: {exc}")
    if not _identity_matches(info, expected):
        fail("the seeded preferences is not the identity the checkpoint recorded")


def _require_desktop_entries(desktop_fd: int, label: str) -> None:
    entries = sorted(os.listdir(desktop_fd))
    unexpected = [
        entry for entry in entries if entry not in (PREFERENCES_FILE, PREFERENCES_LOCK)
    ]
    if unexpected:
        fail(f"{label} contains unexpected entries: {unexpected}")


def load_native_preferences(home: Path, workspace) -> dict:
    """Load the exact seed a previous phase left; never create or rewrite it.

    A missing, foreign, or mismatched checkpoint is refused rather than treated
    as ours. The passwd home, the seeded directory/file dev+inode identities,
    the pinned bytes, and the lane workspace must all still agree.
    """
    home = Path(home)
    device = home.stat().st_dev
    path = preferences_path(home)
    checkpoint = read_retention_checkpoint(workspace, home)
    fd = _open_directory(home, "the account home", device)
    library_fd = app_support_fd = alloto_fd = desktop_fd = -1
    chain: list[dict] = []
    try:
        library_fd = _open_child(fd, "Library", "~/Library", device)
        chain.append(_descriptor_record(fd, "Library", library_fd))
        try:
            app_support_fd = _open_child(
                library_fd, "Application Support", "~/Library/Application Support", device
            )
            chain.append(_descriptor_record(
                library_fd, "Library/Application Support", app_support_fd
            ))
        finally:
            os.close(library_fd)
        alloto_fd = _open_child(
            app_support_fd, "Alloto", "the seeded Alloto root", device
        )
        if sorted(os.listdir(alloto_fd)) != ["desktop"]:
            fail("the seeded Alloto root is not the checkpoint's tree")
        _require_open_identity(alloto_fd, checkpoint["root"], "the seeded Alloto root")
        chain.append(_descriptor_record(
            app_support_fd, "Library/Application Support/Alloto", alloto_fd
        ))
        desktop_fd = _open_child(
            alloto_fd, "desktop", "the seeded desktop root", device
        )
        _require_open_identity(desktop_fd, checkpoint["desktop"], "the seeded desktop root")
        _require_desktop_entries(desktop_fd, "the seeded desktop root")
        _require_preferences_identity(desktop_fd, checkpoint["file"])
        chain.append(_descriptor_record(
            alloto_fd, "Library/Application Support/Alloto/desktop", desktop_fd
        ))
        record = _read_seeded_preferences(desktop_fd, path)
        if not _identity_matches_files(record["identity"], checkpoint["file"]):
            fail("the seeded preferences identity changed before reuse")
    finally:
        for descriptor in (desktop_fd, alloto_fd, app_support_fd, fd):
            if descriptor >= 0:
                os.close(descriptor)
    if record["sha256"] != checkpoint["seed_sha256"]:
        fail("the seeded preferences digest changed before reuse")
    if record["values"] != checkpoint["file"].get("values"):
        fail("the seeded preferences values changed before reuse")
    record["dir_chain"] = chain
    record["root_absent_before"] = False
    record["created"] = []
    record["created_identity"] = []
    record["root"] = checkpoint["root"]
    record["desktop"] = checkpoint["desktop"]
    record["account"] = {
        "home": str(home), "uid": os.geteuid(), "device": device,
    }
    record["checkpoint"] = str(retention_checkpoint_path(workspace))
    return record


def _identity_matches_files(recorded: dict, expected: dict) -> bool:
    """Compare a read-back file identity to the checkpoint's file identity."""
    if not isinstance(recorded, dict) or not isinstance(expected, dict):
        return False
    for key in ("device", "inode", "size"):
        if key in expected and recorded.get(key) != expected[key]:
            return False
    return True


def recheck_native_preferences(home: Path, expected_sha256: str,
                               expected_identity: dict | None = None) -> dict:
    """Prove the exact seeded file is still present, byte-identical, and unchanged.

    ``expected_identity`` binds the exact dev+inode+size+mode+uid read before
    the launch, so an app that replaces the record with identical bytes, or
    rewrites it in place, is detected as a write rather than accepted.
    """
    home = Path(home)
    device = home.stat().st_dev
    path = preferences_path(home)
    fd = _open_directory(home, "the account home", device)
    alloto_fd = desktop_fd = app_support_fd = library_fd = -1
    try:
        library_fd = _open_child(fd, "Library", "~/Library", device)
        try:
            app_support_fd = _open_child(
                library_fd, "Application Support", "~/Library/Application Support", device
            )
        finally:
            os.close(library_fd)
        alloto_fd = _open_child(app_support_fd, "Alloto", "the seeded Alloto root", device)
        desktop_fd = _open_child(alloto_fd, "desktop", "the seeded desktop root", device)
        record = _read_seeded_preferences(desktop_fd, path)
        if record["sha256"] != expected_sha256:
            fail(
                "the seeded preferences changed during the phase: "
                f"{record['sha256']} != {expected_sha256}"
            )
        if expected_identity is not None:
            if not _identity_matches(os.stat(
                PREFERENCES_FILE, dir_fd=desktop_fd, follow_symlinks=False
            ), expected_identity):
                fail("the seeded preferences was replaced or rewritten during the phase")
            for key in ("mode", "uid"):
                if record["identity"].get(key) != expected_identity.get(key):
                    fail("the seeded preferences metadata changed during the phase")
    finally:
        for descriptor in (desktop_fd, alloto_fd, app_support_fd, fd):
            if descriptor >= 0:
                os.close(descriptor)
    return {
        "sha256": record["sha256"],
        "bytes": record["bytes"],
        "mode": record["file_mode"],
        "uid": record["uid"],
        "identity": record["identity"],
        "unchanged": True,
    }


def _require_cleanup_ownership(account_home: Path, ownership) -> None:
    if not isinstance(ownership, dict):
        fail("refusing to delete a seed without its ownership record")
    account = ownership.get("account")
    if not isinstance(account, dict):
        fail("the seed ownership record has no account binding")
    if Path(str(account.get("home", ""))).resolve() != Path(account_home).resolve():
        fail("the seed ownership record binds a different account home")
    if account.get("uid") != os.geteuid():
        fail("the seed ownership record binds a different account")
    for key in ("root", "desktop"):
        entry = ownership.get(key)
        if not isinstance(entry, dict):
            fail(f"the seed ownership record has no {key} identity")
        if (
            isinstance(entry.get("device"), bool)
            or not isinstance(entry.get("device"), int)
            or isinstance(entry.get("inode"), bool)
            or not isinstance(entry.get("inode"), int)
        ):
            fail(f"the seed ownership record {key} identity is not numeric")
    file_entry = ownership.get("file_identity", ownership.get("identity"))
    if not isinstance(file_entry, dict):
        fail("the seed ownership record has no file identity")
    if (
        isinstance(file_entry.get("device"), bool)
        or not isinstance(file_entry.get("device"), int)
        or isinstance(file_entry.get("inode"), bool)
        or not isinstance(file_entry.get("inode"), int)
    ):
        fail("the seed ownership record file identity is not numeric")


def cleanup_native_preferences(home: Path, expected_sha256: str, *,
                               allow_missing_preferences: bool = False,
                               ownership=None) -> dict:
    """Remove only the seeded ``Alloto`` tree; refuse anything else.

    The record must still be byte-identical to the pinned seed. The only other
    entry accepted is the product's documented sibling ``.preferences.lock``;
    an unexpected file means the tree is not ours to delete. ``ownership``
    binds the exact account home, root/desktop directory dev+inode, and file
    dev+inode of the seed this phase created; without a matching identity the
    tree is neither adopted nor deleted.
    """
    home = Path(home)
    device = home.stat().st_dev
    path = preferences_path(home)
    if ownership is not None:
        _require_cleanup_ownership(home, ownership)
        if ownership["account"].get("device") != device:
            fail("the seed ownership record binds a different account-home volume")
        expected_file = ownership.get("file_identity", ownership.get("identity"))
    else:
        expected_file = None
    fd = _open_directory(home, "the account home", device)
    library_fd = app_support_fd = alloto_fd = desktop_fd = -1
    removed: list[str] = []
    try:
        library_fd = _open_child(fd, "Library", "~/Library", device)
        try:
            app_support_fd = _open_child(
                library_fd, "Application Support", "~/Library/Application Support", device
            )
        finally:
            os.close(library_fd)
        try:
            os.stat("Alloto", dir_fd=app_support_fd, follow_symlinks=False)
        except FileNotFoundError:
            return {
                "removed": [], "paths_absent_after": True, "refused": False,
            }
        alloto_fd = _open_child(app_support_fd, "Alloto", "the seeded Alloto root", device)
        if ownership is not None:
            _require_open_identity(alloto_fd, ownership["root"], "the seeded Alloto root")
        entries = sorted(os.listdir(alloto_fd))
        if not entries:
            os.rmdir("Alloto", dir_fd=app_support_fd)
            os.fsync(app_support_fd)
            return {
                "removed": ["Alloto"],
                "paths_absent_after": True,
                "refused": False,
            }
        if entries != ["desktop"]:
            fail(f"the seeded Alloto root contains unexpected entries: {entries}")
        desktop_fd = _open_child(alloto_fd, "desktop", "the seeded desktop root", device)
        if ownership is not None:
            _require_open_identity(
                desktop_fd, ownership["desktop"], "the seeded desktop root"
            )
        entries = sorted(os.listdir(desktop_fd))
        unexpected = [entry for entry in entries
                      if entry not in (PREFERENCES_FILE, PREFERENCES_LOCK)]
        if unexpected:
            fail(f"the seeded desktop root contains unexpected entries: {unexpected}")
        if PREFERENCES_FILE in entries:
            if expected_file is not None:
                _require_preferences_identity(desktop_fd, expected_file)
            record = _read_seeded_preferences(desktop_fd, path)
            if expected_file is not None and not _identity_matches_files(
                record["identity"], expected_file
            ):
                fail("the seeded preferences changed identity before cleanup")
            if record["sha256"] != expected_sha256:
                fail("the preferences digest changed; refusing to delete data that "
                     "this phase does not own")
        elif not allow_missing_preferences:
            fail("the seeded preferences is missing; refusing to delete a partial tree")
        if PREFERENCES_LOCK in entries:
            lock_info = os.stat(
                PREFERENCES_LOCK, dir_fd=desktop_fd, follow_symlinks=False
            )
            if (
                not stat.S_ISREG(lock_info.st_mode)
                or lock_info.st_uid != os.geteuid()
                or stat.S_IMODE(lock_info.st_mode) != 0o600
            ):
                fail("the sibling preferences lock is not an owned 0600 file")
            os.unlink(PREFERENCES_LOCK, dir_fd=desktop_fd)
            removed.append(PREFERENCES_LOCK)
        if PREFERENCES_FILE in entries:
            os.unlink(PREFERENCES_FILE, dir_fd=desktop_fd)
            removed.insert(0, PREFERENCES_FILE)
        os.fsync(desktop_fd)
        os.rmdir("desktop", dir_fd=alloto_fd)
        removed.append("desktop")
        os.fsync(alloto_fd)
        os.rmdir("Alloto", dir_fd=app_support_fd)
        removed.append("Alloto")
        os.fsync(app_support_fd)
        try:
            os.stat("Alloto", dir_fd=app_support_fd, follow_symlinks=False)
        except FileNotFoundError:
            absent = True
        else:
            absent = False
        return {
            "removed": removed,
            "paths_absent_after": absent,
            "refused": False,
        }
    finally:
        for descriptor in (desktop_fd, alloto_fd, app_support_fd, fd):
            if descriptor >= 0:
                os.close(descriptor)


def normalize_ocr_text(text: str) -> str:
    return " ".join(str(text).split()).casefold()


def ocr_language_witness(entries) -> dict:
    """Classify exact OCR text as Chinese, English, or not enough evidence."""
    observed: list[str] = []
    normalized: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        text = entry.get("text")
        if isinstance(text, str) and text:
            observed.append(text)
            normalized.append(normalize_ocr_text(text))
    localized = {
        "title": normalize_ocr_text(CHINESE_TITLE),
        "continue": normalize_ocr_text("继续"),
        "get": normalize_ocr_text("获取密钥"),
        "nav": normalize_ocr_text("连接"),
        "clients": normalize_ocr_text("客户端"),
    }
    english_text = normalize_ocr_text(ENGLISH_TITLE)
    chinese = [text for text in (CHINESE_TITLE,) if localized["title"] in normalized]
    for marker in CHINESE_MARKERS[1:]:
        if normalize_ocr_text(marker) in normalized:
            chinese.append(marker)
    english = [ENGLISH_TITLE] if english_text in normalized else []
    for marker in ENGLISH_MARKERS[1:]:
        if normalize_ocr_text(marker) in normalized:
            english.append(marker)
    if english:
        verdict = "contradicted"
        reason = f"English action text was visible: {english[0]!r}"
    elif localized["title"] in normalized or len(chinese) >= 2:
        verdict = "proven"
        reason = None
    elif not observed:
        verdict = "unproven"
        reason = "Vision OCR returned no text"
    else:
        verdict = "unproven"
        reason = "OCR text did not contain enough exact Chinese labels"
    return {
        "verdict": verdict,
        "reason": reason,
        "chinese": chinese,
        "english": english,
        "observed": observed[:OBSERVED_LIMIT],
    }


class HostedTrial(SIGNED.MacSignedTrial):
    """The verified signed-trial phases behind a GitHub-hosted host contract.

    Every security-sensitive operation is inherited unchanged. This subclass
    only replaces the Tart guest proof with the hosted marker/scratch proof,
    normalizes the hosted architecture names, and adds the opt-in no-click
    retention witness.
    """

    def __init__(self, args) -> None:
        super().__init__(args)
        prebuilt = {
            "window_id": getattr(args, "window_id", None),
            "window_foreground": getattr(args, "window_foreground", None),
            "ocr_helper": getattr(args, "ocr_helper", None),
        }
        supplied = {name: value for name, value in prebuilt.items() if value is not None}
        if supplied and len(supplied) != len(prebuilt):
            fail(
                "prebuilt native helpers must be supplied together: "
                "--window-id, --window-foreground, --ocr-helper"
            )
        self.prebuilt_native_helpers = bool(supplied)
        if self.prebuilt_native_helpers:
            self.window_helper = _prebuilt_executable(
                prebuilt["window_id"], "the prebuilt window-id helper"
            )
            self.foreground_helper = _prebuilt_executable(
                prebuilt["window_foreground"], "the prebuilt window-foreground helper"
            )
            self.ocr_helper = _prebuilt_executable(
                prebuilt["ocr_helper"], "the prebuilt Vision OCR helper"
            )
        else:
            self.ocr_helper = SIGNED.HELPERS.regular_file(
                OCR_HELPER, "the Vision OCR helper"
            )
        self.external_launcher_failure = bool(
            getattr(args, "external_launcher_failure", False)
        )
        self.retention_enabled = bool(getattr(args, "retention_seed", False))
        self.native_home: Path | None = None
        self.retention_seed: dict | None = None
        self.retention_windows: dict[str, dict] = {}
        self.retention_file: dict | None = None
        self.retention_volume: dict | None = None
        self.retention_cleanup_record: dict | None = None
        self.retention_cleaned = False
        self.retention_finished = False
        self.retention_lifecycle: str | None = None
        self.completed = False

    def verify_guest(self) -> None:
        host = verify_hosted_runner(self.workspace)
        volume = self.prove_workspace_volume()
        root_volume = volume["root"]
        workspace_volume = volume["workspace"]
        host["volume"] = {
            "filesystem": _filesystem(root_volume),
            "mount_point": root_volume.get("MountPoint"),
            "device": root_volume.get("DeviceIdentifier"),
            "apfs_container": root_volume.get("APFSContainerReference"),
        }
        host["workspace_volume"] = {
            "filesystem": _filesystem(workspace_volume),
            "mount_point": workspace_volume.get("MountPoint"),
            "device": workspace_volume.get("DeviceIdentifier"),
            "apfs_container": workspace_volume.get("APFSContainerReference"),
        }
        host["proof"] = (
            f"{host['proof']} + the workspace shares the local APFS container of /"
        )
        self.guest = host
        self.log(
            "positive GitHub-hosted runner verified",
            run_id=host["run_id"],
            job=host["job"],
            arch=host["arch"],
            macho=host.get("macho_arch"),
            artifact=host.get("artifact_arch"),
        )

    def common(self, phase: str, status: str, version: str,
               executable_sha256: str, proof: dict, old: dict | None = None) -> dict:
        result = super().common(
            phase, status, version, executable_sha256, proof, old
        )
        host = result.pop("guest", None)
        result["kind"] = KIND
        result["host"] = host
        return result

    def expected_executable_architectures(self) -> list[str]:
        guest = getattr(self, "guest", None) or {}
        macho = guest.get("macho_arch")
        return [macho] if macho else ["arm64"]

    def swift_command(self, helper: Path) -> list[str]:
        """Run a reviewed prebuilt helper directly; keep the historical default."""
        prebuilt = (
            getattr(self, "window_helper", None),
            getattr(self, "foreground_helper", None),
            getattr(self, "ocr_helper", None),
        )
        if self.prebuilt_native_helpers and any(
            helper == path for path in prebuilt if path is not None
        ):
            return [str(helper)]
        return super().swift_command(helper)

    def retention_home(self) -> Path:
        if self.native_home is None:
            self.native_home = resolve_account_home()
        return self.native_home

    def prepare_phase(self) -> None:
        if not self.retention_enabled:
            return
        home = self.retention_home()
        volume = SIGNED.prove_local_apfs_volume(home)
        account_volume = volume["workspace"]
        self.retention_volume = {
            "filesystem": _filesystem(account_volume),
            "mount_point": account_volume.get("MountPoint"),
            "device": account_volume.get("DeviceIdentifier"),
            "apfs_container": account_volume.get("APFSContainerReference"),
        }
        SIGNED.HELPERS.regular_file(self.ocr_helper, "the Vision OCR helper")
        if self.phase == "bootstrap":
            self.retention_seed = seed_native_preferences(home)
            self.retention_lifecycle = "seeded"
            checkpoint_path = write_retention_checkpoint(self.workspace, checkpoint_record(
                home, self.workspace, self.phase, ROLES[self.phase], self.retention_seed,
            ))
            self.log(
                "seeded the pinned Chinese v1 preferences on the account home",
                path=self.retention_seed["path"],
                sha256=self.retention_seed["sha256"],
                checkpoint=str(checkpoint_path),
            )
        else:
            self.retention_seed = load_native_preferences(home, self.workspace)
            self.retention_lifecycle = "preserved"
            self.log(
                "reused the bootstrap's pinned Chinese v1 preferences",
                path=self.retention_seed["path"],
                sha256=self.retention_seed["sha256"],
                checkpoint=self.retention_seed["checkpoint"],
            )

    def retention_launch_env(self) -> dict[str, str]:
        env = self.native_env()
        env["LANG"] = "en_US.UTF-8"
        env["LC_ALL"] = "en_US.UTF-8"
        env.pop("LC_MESSAGES", None)
        return env

    def try_screenshot(self, pid: int, window_id: str, label: str) -> dict:
        """Treat an unavailable hosted capture as missing evidence, not a crash.

        Screen Recording permission is the host's decision; a missing or timed
        out capture is reported as unproven by the retention lane. It is never
        turned into a pass, and no TCC setting is changed here.
        """
        try:
            return super().try_screenshot(pid, window_id, label)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.log("window screenshot unavailable", label=label, error=str(exc)[-300:])
            return {"ok": False, "returncode": None,
                    "error": f"screenshot unavailable: {exc}"}

    def external_launcher_fault(self, label: str) -> dict:
        """Inject exit 23 from outside the signed bundle and prove it untouched.

        The sealed Developer ID app and its executable are never rewritten. A
        run-owned launcher outside the bundle exits exactly 23, the harness
        proves the launcher PID has no window, and the signed bundle identity is
        compared byte-for-byte before and after. This is an external launcher
        fault, not a product crash.
        """
        if self.artifact_kind != "archive":
            fail(f"{label}: the external launcher fault requires the new archive lane")
        if self.expected_executable_sha256 is None:
            fail(f"{label}: the signed executable digest is required before the fault")
        before = SIGNED.HELPERS.tree_fingerprint(
            self.install_app, max_depth=16, content=True
        )
        authentic = self.inspect_app(
            self.install_app,
            self.expected_executable_sha256,
            self.expected_version,
            f"{label} signed artifact before external launcher",
        )
        fault_root = self.root / "external-launcher"
        SIGNED._private_directory(fault_root, self.workspace)
        launcher = fault_root / f"{label}.sh"
        if launcher.exists() or launcher.is_symlink():
            fail(f"{label}: the external launcher path already exists: {launcher}")
        launcher.write_text("#!/bin/sh\nexit 23\n", encoding="utf-8")
        os.chmod(launcher, 0o700)
        launcher_sha = SIGNED.HELPERS.sha256_file(launcher)
        out_log = self.root / "logs" / f"{label}-external-launcher.out.log"
        err_log = self.root / "logs" / f"{label}-external-launcher.err.log"
        env = self.retention_launch_env() if self.retention_enabled else self.launch_env()
        self.log(
            f"{label}: starting the external launcher; the signed bundle stays untouched",
            launcher=str(launcher), exit=23,
        )
        started = time.monotonic()
        with out_log.open("xb") as stdout, err_log.open("xb") as stderr:
            process = subprocess.Popen(
                [str(SIGNED.HELPERS.SANDBOX_EXEC), "-f", str(self.profile),
                 str(launcher)],
                cwd=str(self.root / "cwd"), env=env,
                stdout=stdout, stderr=stderr, start_new_session=True,
            )
        self.children.add(process.pid)
        self.processes[process.pid] = process
        try:
            exit_code = process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.stop_process(process.pid)
            fail(f"{label}: the external launcher did not exit within 20 seconds")
        self.children.discard(process.pid)
        self.processes.pop(process.pid, None)
        elapsed = time.monotonic() - started
        if exit_code != 23:
            fail(f"{label}: the external launcher exited {exit_code}, expected exactly 23")
        absent = self.proven_absent_window(process.pid, f"{label} external launcher")
        after = SIGNED.HELPERS.tree_fingerprint(
            self.install_app, max_depth=16, content=True
        )
        unchanged = (
            before.get("exists") is True
            and after.get("exists") is True
            and isinstance(before.get("root"), dict)
            and before.get("root") == after.get("root")
            and before.get("sha256") == after.get("sha256")
            and before.get("count") == after.get("count")
        )
        if not unchanged:
            fail(f"{label}: the signed bundle changed during the external launcher fault")
        confirmed = self.inspect_app(
            self.install_app,
            self.expected_executable_sha256,
            self.expected_version,
            f"{label} signed artifact after external launcher",
        )
        if confirmed["executable_sha256"] != authentic["executable_sha256"]:
            fail(f"{label}: the signed executable changed during the external launcher fault")
        record = {
            "authentic_installed_executable_sha256": authentic["executable_sha256"],
            "external_launcher_sha256": launcher_sha,
            "fault_injection": "external-launcher-exit-23",
            "external_launcher_fault": True,
            "product_crash": False,
            "signed_artifact_modified": False,
            "signed_artifact_intact": True,
            "signed_bundle_content_sensitive": True,
            "signed_bundle_tree_identity": before.get("root"),
            "signed_bundle_tree_sha256_before": before.get("sha256"),
            "signed_bundle_tree_sha256_after": after.get("sha256"),
            "exit_code": exit_code,
            "elapsed_seconds": round(elapsed, 3),
            "window_after_failure": "absent",
            "window_lookup_after_failure": absent["lookup"],
            "window_lookup_exit_code": absent["exit_code"],
            "stdout_log": out_log.name,
            "stderr_log": err_log.name,
            "fault_scope": (
                "external launcher only; the signed app bundle and executable "
                "were not modified"
            ),
        }
        self.log(
            "observed the external launcher fault", exit_code=exit_code,
            signed_artifact_intact=True, launcher_sha256=launcher_sha,
        )
        return record

    def controlled_failure(self, label: str) -> dict:
        if self.external_launcher_failure:
            return self.external_launcher_fault(label)
        return super().controlled_failure(label)

    def _record_retention_window(self, role: str, version: str, record: dict,
                                 screenshot, ocr: dict) -> None:
        self.retention_windows[role] = {
            "role": role,
            "phase": self.phase,
            "version": version,
            "pid": record.get("pid"),
            "window": record.get("window"),
            "environment_mode": record.get("environment_mode"),
            "environment_witness": record.get("environment_witness"),
            "screenshot": screenshot,
            "ocr": ocr,
        }

    def capture_retention_window(self, label: str, version: str,
                                record: dict) -> None:
        role = ROLES[self.phase]
        if role in self.retention_windows:
            fail(f"the retention window {role} was already witnessed")
        screenshot = record.get("screenshot")
        if not isinstance(screenshot, dict) or screenshot.get("ok") is not True:
            reason = "the window-only screenshot was unavailable"
            if isinstance(screenshot, dict) and screenshot.get("error"):
                reason = f"{reason}: {screenshot['error']}"
            self._record_retention_window(role, version, record, screenshot, {
                "verdict": "unproven",
                "reason": reason,
                "chinese": [],
                "english": [],
                "observed": [],
            })
            self.log("retention OCR is unproven", role=role, reason=reason)
            return
        source = self.root / "shots" / f"{label}.png"
        if source.is_symlink() or not source.is_file():
            fail(f"the retention screenshot is missing: {source}")
        upscaled = self.shots_dir / f"{label}-upscaled.png"
        if upscaled.exists() or upscaled.is_symlink():
            fail(f"the retention OCR input already exists: {upscaled}")
        try:
            shutil.copyfile(source, upscaled)
            width, height = screenshot["dimensions"].split("x")
            scaled = SIGNED.HELPERS.result(
                [str(SIGNED.HELPERS.SIPS), "-z",
                 str(int(height) * OCR_UPSCALE), str(int(width) * OCR_UPSCALE),
                 str(upscaled)],
                timeout=60,
            )
            if scaled.returncode != 0:
                raise DriverError(
                    f"the screenshot could not be upscaled: {scaled.stderr[-300:]}"
                )
            os.chmod(upscaled, 0o600)
            completed = SIGNED.HELPERS.result(
                [*self.swift_command(self.ocr_helper),
                 str(upscaled), *OCR_LANGUAGES],
                env=self.swift_env(), timeout=180,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired, DriverError) as exc:
            reason = f"Vision OCR was unavailable: {exc}"
            self._record_retention_window(role, version, record, screenshot, {
                "verdict": "unproven",
                "reason": reason,
                "chinese": [],
                "english": [],
                "observed": [],
            })
            self.log("retention OCR is unproven", role=role, reason=reason)
            return
        output = self.shots_dir / f"{label}.ocr.json"
        payload = completed.stdout.encode("utf-8")
        with output.open("xb") as stream:
            stream.write(payload)
        os.chmod(output, 0o600)
        if completed.returncode != 0:
            witness = {
                "verdict": "unproven",
                "reason": f"Vision OCR failed: {completed.stderr.strip()[-400:]}",
                "chinese": [], "english": [], "observed": [],
            }
        else:
            try:
                entries = json.loads(completed.stdout)
            except json.JSONDecodeError:
                entries = None
            if not isinstance(entries, list):
                witness = {
                    "verdict": "unproven",
                    "reason": "Vision OCR returned no JSON array",
                    "chinese": [], "english": [], "observed": [],
                }
            else:
                witness = ocr_language_witness(entries)
        witness["input"] = {
            "file": f"screenshots/{upscaled.name}",
            "sha256": SIGNED.HELPERS.sha256_file(upscaled),
        }
        witness["output"] = {
            "file": f"screenshots/{output.name}",
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        self._record_retention_window(role, version, record, screenshot, witness)
        if witness["verdict"] == "contradicted":
            fail(
                f"{label}: the seeded Chinese preferences did not reach the "
                f"window: {witness['reason']}"
            )
        self.log(
            "retention OCR witness",
            role=role,
            verdict=witness["verdict"],
            chinese="|".join(witness["chinese"])[:200],
            english="|".join(witness["english"])[:200],
        )

    def launch_prove(self, label: str, version: str) -> dict:
        if not self.retention_enabled:
            return super().launch_prove(label, version)
        launch = self.launch(
            label, self.install_app, version,
            env=self.retention_launch_env(), environment_mode="native",
        )
        try:
            self.capture_retention_window(label, version, launch["record"])
        finally:
            stopped = self.stop_and_verify(label, self.install_app, launch)
        if self.retention_seed is None:
            fail("the retention seed was not recorded before the launch")
        self.retention_file = recheck_native_preferences(
            self.retention_home(), self.retention_seed["sha256"],
            self.retention_seed["identity"],
        )
        record = dict(launch["record"])
        record["stop"] = stopped
        return record

    def retention_cleanup(self) -> dict:
        if self.retention_seed is None:
            return {"performed": False, "removed": [],
                    "paths_absent_after": True, "refused": False}
        if self.retention_cleaned and self.retention_cleanup_record is not None:
            return self.retention_cleanup_record
        record = cleanup_native_preferences(
            self.retention_home(), self.retention_seed["sha256"],
            ownership=self.retention_seed,
        )
        record["performed"] = True
        self.retention_cleanup_record = record
        self.retention_cleaned = True
        self.log(
            "removed the seeded preferences tree",
            removed=len(record["removed"]),
            absent=record["paths_absent_after"],
        )
        return record

    def finish_phase(self, result: dict) -> None:
        if not self.retention_enabled:
            return
        if self.retention_seed is None or self.retention_file is None:
            fail("the seeded retention phase left no file witness")
        if self.phase in ("apply", "fail"):
            cleanup = self.retention_cleanup()
            if not cleanup["paths_absent_after"]:
                fail("the seeded preferences tree was not removed after the phase")
        else:
            cleanup = {
                "performed": False,
                "removed": [],
                "paths_absent_after": False,
                "retained_for_next_phase": True,
                "refused": False,
            }
        role = ROLES[self.phase]
        window = self.retention_windows.get(role)
        if window is None:
            fail(f"the retention window {role} was not witnessed")
        status = "proven" if window["ocr"]["verdict"] == "proven" else "unproven"
        if self.retention_file["sha256"] != self.retention_seed["sha256"]:
            fail("the seeded preferences file changed during the phase")
        checkpoint_path = retention_checkpoint_path(self.workspace)
        ownership = {
            "account": self.retention_seed["account"],
            "root": self.retention_seed["root"],
            "desktop": self.retention_seed["desktop"],
            "file_identity": self.retention_seed["identity"],
            "created": self.retention_seed["created_identity"],
            "workspace": str(Path(self.workspace).resolve()),
            "checkpoint": str(checkpoint_path),
        }
        result["retention"] = {
            "schema": RETENTION_SCHEMA,
            "mode": RETENTION_MODE,
            "enabled": True,
            "role": role,
            "phase": self.phase,
            "status": status,
            "lifecycle": self.retention_lifecycle,
            "account_home": str(self.retention_home()),
            "volume": self.retention_volume,
            "root_absent_before": self.retention_seed["root_absent_before"],
            "seed": {
                "path": self.retention_seed["path"],
                "sha256": self.retention_seed["sha256"],
                "bytes": self.retention_seed["bytes"],
                "file_mode": self.retention_seed["file_mode"],
                "uid": self.retention_seed["uid"],
                "values": self.retention_seed["values"],
                "dir_chain": self.retention_seed["dir_chain"],
            },
            "ownership": ownership,
            "checkpoint": str(self.retention_seed.get("checkpoint", checkpoint_path)),
            "locale": {
                "LANG": "en_US.UTF-8",
                "LC_ALL": "en_US.UTF-8",
                "LC_MESSAGES": None,
                "system_language": "english",
                "selected_language": "chinese",
            },
            "window": window,
            "file": self.retention_file,
            "cleanup": cleanup,
        }
        self.retention_finished = True
        self.log("retention phase recorded", role=role, status=status,
                 lifecycle=self.retention_lifecycle)

    def cleanup(self) -> None:
        if (
            self.retention_enabled
            and self.retention_seed is not None
            and not self.retention_cleaned
            and (not self.retention_finished or not self.completed)
        ):
            try:
                self.retention_cleanup()
            except Exception as exc:  # Never hide the original failure.
                print(f"retention cleanup failed: {exc}", file=sys.stderr)
        super().cleanup()


def _pop_option(argv: list[str], flag: str) -> str | None:
    """Remove one hosted-only option/value pair before the base parser runs."""
    if flag not in argv:
        return None
    index = argv.index(flag)
    if index + 1 >= len(argv):
        raise DriverError(f"{flag} requires a value")
    value = argv[index + 1]
    if not value or value.startswith("--"):
        raise DriverError(f"{flag} requires a non-empty value")
    del argv[index:index + 2]
    return value


def parse_hosted_args(argv: list[str] | None = None):
    """Parse the base driver's arguments plus the opt-in hosted witnesses."""
    argv = list(sys.argv[1:] if argv is None else argv)
    retention = "--retention-seed" in argv
    if retention:
        argv.remove("--retention-seed")
    external_launcher = "--external-launcher-failure" in argv
    if external_launcher:
        argv.remove("--external-launcher-failure")
    prebuilt = {
        "window_id": _pop_option(argv, "--window-id"),
        "window_foreground": _pop_option(argv, "--window-foreground"),
        "ocr_helper": _pop_option(argv, "--ocr-helper"),
    }
    args = SIGNED.parse_args(argv)
    args.retention_seed = retention
    args.external_launcher_failure = external_launcher
    for name, value in prebuilt.items():
        setattr(args, name, value)
    return args


def _filesystem(volume: dict) -> str:
    return str(volume.get("FilesystemType", "")) or str(
        volume.get("FilesystemName", "")
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_hosted_args(sys.argv[1:] if argv is None else argv)
    trial: HostedTrial | None = None
    try:
        trial = HostedTrial(args)
        result = trial.run()
        trial.completed = True
    except Exception as exc:
        result = {
            "schema": SIGNED.SCHEMA,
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
