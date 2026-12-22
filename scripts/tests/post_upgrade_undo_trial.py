#!/usr/bin/env python3
"""Hosted native CLI post-upgrade undo trial.

The trial is one disposable GitHub-hosted `macOS` job on one explicitly chosen
image:

* `macos-15-intel` (native x86_64) is the default and first choice;
* `macos-15` (native arm64) remains available through the same harness.

The selected label must match the runner's native machine exactly, so an
emulated or mislabelled host fails closed. The job:

* snapshot the pinned old commit and the reviewed successor with
  `git archive`, prove both setup write gates are open, then build one
  unsigned real DMG per snapshot on the selected runner with
  `scripts/release/package-macos.sh --test-endpoint`;
* install the old DMG into one scratch `Alloto.app`, run only that installed
  CLI to configure both Claude Code and Codex against the #74 loopback
  fixture, and inspect the writer journal, records, baselines, and original
  Codex auth bytes;
* append non-managed edits, install the successor over the same scratch
  `Alloto.app` path, re-check the old journal and backup identity, and run the
  installed successor's `undo --all`;
* require both rows to be `not_configured`, the complete old configure records
  archived in history, the exact pre-undo journal bytes retained as a prefix,
  managed fields removed, later user edits preserved, and the original auth
  bytes restored at 0600.

Only an actually executed installed CLI is reported. `status` is never used,
because it cannot prove that the successor recognized the old journal. This
tool is inert unless the GitHub-hosted macOS, `RUNNER_ARCH`, and
`RUNNER_ENVIRONMENT=github-hosted` markers plus the selected native machine all
match. It never reads a real client configuration or credential, never signs,
never uploads, and writes only under one private `RUNNER_TEMP` child.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import secrets
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import time
import tomllib
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

PINNED_OLD_SHA = "b95fb552cdc50f322dd0f8ab4e269a0570579d06e6929d087ea4f6404e9840f1"
OLD_VERSION = "0.1.0"
NEW_VERSION = "0.1.1"
CLIENTS = ("claude-code", "codex")
# The exact hosted macOS images this trial accepts. Each value is
# (RUNNER_ARCH, native machine, cargo-packager arch suffix). The packager names
# the test-endpoint DMG with the third field, so both pinned builds on the same
# selected runner must produce that native artifact.
RUNNER_TARGETS = {
    "macos-15-intel": ("X64", "x86_64", "x64"),
    "macos-15": ("ARM64", "arm64", "aarch64"),
}
FULL_SHA = re.compile(r"[0-9a-f]{64}")
BACKUP_ID = re.compile(r"[A-Za-z0-9-]{1,80}")
BASELINE_NAME = re.compile(r"[0-9]+\.baseline")
OFFICIAL_NAME = re.compile(r"official-[A-Za-z0-9-]{1,80}")
# cargo-packager 0.11.8 writes a UTC `[year][month][day].[hour][minute][second]`
# timestamp as CFBundleVersion, independent of the semantic marketing version it
# writes to CFBundleShortVersionString.
PACKAGER_BUILD_NUMBER = re.compile(r"[0-9]{8}\.[0-9]{6}")
GATE_FILES = (
    "crates/alloto-core/src/setup/execute.rs",
    "crates/alloto-desktop/src/setup_cli.rs",
)
GATE_TRUE = re.compile(r"const SETUP_WRITES_AVAILABLE: bool = true;")
# Check each snapshot's compiled test-endpoint CLI gate before packaging.
DESKTOP_ORDINARY_GATE = "crates/alloto-desktop/src/ui/ordinary.rs"
GATE_SOME_ARCH = re.compile(r"Some\(([^)\n]*)\)")
FORBIDDEN_ENV = (
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "HERMES_HOME",
    "CLAUDE_DESKTOP_CONFIG_DIR",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "ALLOTO_TEST_ENDPOINT_PORT",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "ALLOTO_API_KEY",
)
ORIGINAL_AUTH = b"\x00synthetic-official-auth\xff"
ORIGINAL_CLAUDE = {"env": {"KEEP": "yes"}, "other": 1}
ORIGINAL_CODEX = 'approval_policy = "never"\n'
LOOPBACK_MODEL = "alloto-loopback-fixture-model"


class TrialError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise TrialError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def require_private_dir(path: Path) -> None:
    check_private_dir(path, path.lstat())


def check_private_dir(path: Path | str, info: os.stat_result) -> None:
    if not stat.S_ISDIR(info.st_mode):
        fail(f"not a real directory: {path}")
    if info.st_uid != os.geteuid():
        fail(f"directory is not owned by the runner: {path}")
    if stat.S_IMODE(info.st_mode) != 0o700:
        fail(f"directory is not 0700: {path}")


@contextmanager
def open_private_dir(path: Path | str, *, dir_fd: int | None = None):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as error:
        fail(f"cannot open private directory {path}: {error}")
    try:
        check_private_dir(path, os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_scratch_dir(root: Path, path: Path):
    if not root.is_absolute() or not path.is_relative_to(root) or ".." in path.parts:
        fail("state path escapes the private scratch root")
    # Only the canonical scratch root is opened by absolute path.
    with ExitStack() as stack:
        fd = stack.enter_context(open_private_dir(root))
        for part in path.relative_to(root).parts:
            fd = stack.enter_context(open_private_dir(part, dir_fd=fd))
        yield fd


def check_private_file(name: str, info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        fail(f"state entry is not an owned private single-link regular file: {name}")


@contextmanager
def open_private_file(name: str, directory: int):
    try:
        check_private_file(name, os.lstat(name, dir_fd=directory))
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=directory)
    except OSError as error:
        fail(f"cannot open private state file {name}: {error}")
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        check_private_file(name, info)
        os.set_blocking(fd, True)
        yield stream, info


def write_private_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    if path.is_symlink() or path.exists():
        fail(f"refusing to replace an existing path: {path}")
    parent = path.parent
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        fail(f"parent is not a real directory: {parent}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def rewrite_private_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        fail(f"not a real regular file: {path}")
    if info.st_uid != os.geteuid():
        fail(f"file is not owned by the runner: {path}")
    temporary = path.with_name(f".{path.name}.trial-{os.getpid()}")
    write_private_file(temporary, data, mode)
    os.replace(temporary, path)
    os.chmod(path, mode)


def require_digest(path: Path, expected: str | None, label: str) -> str:
    try:
        info = path.lstat()
    except FileNotFoundError:
        fail(f"{label} is missing: {path}")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        fail(f"{label} is not a regular file: {path}")
    if info.st_uid != os.geteuid():
        fail(f"{label} is not owned by the runner: {path}")
    digest = sha256_file(path)
    if expected is not None and digest != expected:
        fail(f"{label} digest changed: {path}")
    return digest


def read_private_backup(
    root: Path, state: Path, raw: Any, *, target_key: str, role: str
) -> bytes:
    if not isinstance(raw, str) or not raw:
        fail("backup path is missing")
    path = Path(raw)
    if not path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        fail("backup path is not an absolute safe path")
    target_root = state / "backups" / sha256_bytes(target_key.encode())
    try:
        relative = path.relative_to(target_root)
    except ValueError:
        fail("backup path escapes the private target backup directory")
    parts = relative.parts
    if len(parts) != 3 or BACKUP_ID.fullmatch(parts[0]) is None:
        fail("backup path is not one private mutation")
    kind, name = parts[1], parts[2]
    if role == "baseline":
        if kind != "files" or BASELINE_NAME.fullmatch(name) is None:
            fail("configuration baseline path has an unexpected shape")
    elif role == "official":
        if kind != "rollback" or OFFICIAL_NAME.fullmatch(name) is None:
            fail("official auth backup path has an unexpected shape")
    else:
        fail("unknown private backup role")
    with open_scratch_dir(root, path.parent) as directory:
        with open_private_file(path.name, directory) as (stream, info):
            if role == "official" and stat.S_IMODE(info.st_mode) != 0o600:
                fail("original Codex auth backup is not 0600")
            return stream.read()


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def check_pair(old_sha: str, new_sha: str) -> None:
    for label, value in (("old", old_sha), ("new", new_sha)):
        if not FULL_SHA.fullmatch(value):
            fail(f"{label} SHA must be a full lowercase 64-hex commit SHA-256")
    if old_sha != PINNED_OLD_SHA:
        fail(f"old SHA must be the pinned #108 trial baseline ({PINNED_OLD_SHA})")
    if old_sha == new_sha:
        fail("old and new reviewed commitments must be distinct")
    dispatch = os.environ.get("GITHUB_SHA")
    if dispatch and new_sha != dispatch:
        fail("new SHA must equal the main dispatch GITHUB_SHA")


def require_hosted(runner: str) -> tuple[str, str]:
    if runner not in RUNNER_TARGETS:
        fail(f"unknown runner selection {runner!r}; expected one of {sorted(RUNNER_TARGETS)}")
    expected_arch, expected_machine, _ = RUNNER_TARGETS[runner]
    if os.environ.get("GITHUB_ACTIONS") != "true":
        fail("this trial requires GITHUB_ACTIONS=true")
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        fail("this trial requires RUNNER_ENVIRONMENT=github-hosted")
    if os.environ.get("RUNNER_OS") != "macOS":
        fail("this trial requires RUNNER_OS=macOS")
    if os.environ.get("RUNNER_ARCH") != expected_arch:
        fail(f"runner {runner} requires native RUNNER_ARCH={expected_arch}")
    if sys.platform != "darwin" or platform.machine() != expected_machine:
        fail(f"runner {runner} requires a native macOS {expected_machine} runner")
    return expected_machine, RUNNER_TARGETS[runner][2]


def prepare_layout(runner_temp: Path) -> Path:
    if not runner_temp.is_absolute() or not runner_temp.is_dir():
        fail("RUNNER_TEMP must be an absolute directory")
    canonical = runner_temp.resolve(strict=True)
    # The shared #91/#98 hosted guard accepts only its exact installed-smoke
    # prefix plus six alphanumeric characters.
    alphabet = string.ascii_letters + string.digits
    root = None
    for _ in range(100):
        candidate = canonical / (
            "alloto-installed-smoke-" + "".join(secrets.choice(alphabet) for _ in range(6))
        )
        try:
            os.mkdir(candidate, 0o700)
        except FileExistsError:
            continue
        root = candidate
        break
    if root is None:
        fail("could not create a unique installed-smoke root under RUNNER_TEMP")
    if root.parent != canonical or root.name.startswith("."):
        fail("the trial root must be a direct, visible child of canonical RUNNER_TEMP")
    require_private_dir(root)
    if root.lstat().st_dev != canonical.lstat().st_dev:
        fail("the trial root must remain on the runner temporary filesystem")
    for relative in ("home", "tmp", "app-state"):
        directory = root / relative
        directory.mkdir(mode=0o700)
        require_private_dir(directory)
    for relative in ("config", "cache", "data", "state"):
        directory = root / "app-state" / relative
        directory.mkdir(mode=0o700)
        require_private_dir(directory)
    return root


def fixture_env(root: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["RUNNER_TEMP"] = str(root.parent)
    for name in FORBIDDEN_ENV:
        env.pop(name, None)
    home = root / "home"
    state = root / "app-state"
    env.update(
        HOME=str(home),
        CFFIXED_USER_HOME=str(home),
        TMPDIR=str(root / "tmp") + "/",
        TMP=str(root / "tmp"),
        TEMP=str(root / "tmp"),
        XDG_CONFIG_HOME=str(state / "config"),
        XDG_CACHE_HOME=str(state / "cache"),
        XDG_DATA_HOME=str(state / "data"),
        XDG_STATE_HOME=str(state / "state"),
        CFPREFERENCES_AVOID_DAEMON="1",
    )
    local_bin = home / ".local" / "bin"
    env["PATH"] = f"{local_bin}:/usr/bin:/bin:/usr/sbin:/sbin"
    return env


def prepare_fixtures(root: Path, env: dict[str, str]) -> dict[str, Any]:
    home = Path(env["HOME"])
    smoke = root / "smoke"
    smoke.mkdir(mode=0o700)
    require_private_dir(smoke)
    claude_dir = home / ".claude"
    codex_dir = home / ".codex"
    local_bin = home / ".local" / "bin"
    for directory in (claude_dir, codex_dir, home / ".local", local_bin, root / "cli-cwd"):
        directory.mkdir(mode=0o700)
        require_private_dir(directory)
    claude = claude_dir / "settings.json"
    codex = codex_dir / "config.toml"
    auth = codex_dir / "auth.json"
    claude_bytes = (json.dumps(ORIGINAL_CLAUDE, indent=2) + "\n").encode()
    codex_bytes = ORIGINAL_CODEX.encode()
    write_private_file(claude, claude_bytes)
    write_private_file(codex, codex_bytes)
    write_private_file(auth, ORIGINAL_AUTH)
    for name in ("claude", "codex"):
        write_private_file(local_bin / name, b"#!/bin/sh\nexit 0\n", 0o700)
    write_private_file(smoke / "auth.original", ORIGINAL_AUTH)
    write_private_file(smoke / "codex.original", codex_bytes)
    write_private_file(smoke / "claude.original", claude_bytes)
    return {
        "home": home,
        "claude": claude,
        "codex": codex,
        "auth": auth,
        "claude_bytes": claude_bytes,
        "codex_bytes": codex_bytes,
        "auth_bytes": ORIGINAL_AUTH,
    }


def _load_build_two_versions():
    sibling = Path(__file__).resolve().parents[1] / "upgrade-tests"
    if str(sibling) not in sys.path:
        sys.path.insert(0, str(sibling))
    import build_two_versions  # noqa: PLC0415

    return build_two_versions


def workspace_version(source: Path) -> str:
    with (source / "Cargo.toml").open("rb") as stream:
        document = tomllib.load(stream)
    version = document.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str):
        fail(f"workspace version is missing in {source / 'Cargo.toml'}")
    return version


def packaging_version(source: Path) -> str:
    with (source / "packaging" / "macos" / "Packager.toml").open("rb") as stream:
        document = tomllib.load(stream)
    version = document.get("version")
    if not isinstance(version, str):
        fail("macOS packaging version is missing")
    return version


def assert_write_gates(source: Path) -> None:
    for relative in GATE_FILES:
        text = (source / relative).read_text(encoding="utf-8")
        if not GATE_TRUE.search(text):
            fail(f"the two setup write gates are not open in {relative}")


def accepted_cli_arches(text: str) -> set[str]:
    """Return the RUNNER_ARCH tokens some `Some(...)` expression accepts.

    This reads the pinned test-endpoint source, so the preflight reflects the
    snapshot the trial actually builds rather than a hard-coded assumption.
    """
    arches: set[str] = set()
    for match in GATE_SOME_ARCH.finditer(text):
        body = match.group(1)
        for token in ("ARM64", "X64"):
            if f'"{token}"' in body:
                arches.add(token)
    return arches


def assert_cli_arch_gate(source: Path, side: str, sha: str, machine: str) -> None:
    path = source / DESKTOP_ORDINARY_GATE
    if path.is_symlink() or not path.is_file():
        fail(f"{side} snapshot is missing the test-endpoint CLI gate: {DESKTOP_ORDINARY_GATE}")
    token = "ARM64" if machine == "arm64" else "X64"
    arches = accepted_cli_arches(path.read_text(encoding="utf-8"))
    if token not in arches:
        fail(
            f"{side} snapshot {sha} test-endpoint CLI gate "
            f"({DESKTOP_ORDINARY_GATE}) accepts {sorted(arches) or 'no architecture token'}, "
            f"not RUNNER_ARCH={token}; its installed configure/undo cannot run on this "
            "native host."
        )


def native_architectures(path: Path) -> list[str]:
    result = subprocess.run(
        ["/usr/bin/xcrun", "lipo", "-archs", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        fail(f"xcrun lipo could not read {path}: {result.stderr.strip()[-1000:]}")
    return result.stdout.split()


def require_native_macho(path: Path, expected_machine: str, label: str) -> list[str]:
    architectures = native_architectures(path)
    if architectures != [expected_machine]:
        fail(
            f"{label} is not one native {expected_machine} Mach-O slice: {architectures!r}"
        )
    return architectures


def find_test_endpoint_dmg(source: Path, version: str, arch: str) -> Path:
    stage = source / "target" / "packager"
    if not stage.is_dir() or stage.is_symlink():
        fail(f"missing packaging staging root: {stage}")
    attempts = [
        path
        for path in stage.glob("macos-*")
        if path.is_dir() and not path.is_symlink()
    ]
    if len(attempts) != 1:
        fail(f"expected exactly one macOS packaging attempt, found {len(attempts)}")
    out = attempts[0] / "out"
    dmg = out / f"Alloto_{version}_{arch}-test-endpoint.dmg"
    if dmg.is_symlink() or not dmg.is_file() or dmg.stat().st_size == 0:
        fail(f"missing nonempty test-endpoint DMG: {dmg}")
    app = out / "Alloto.app"
    if app.is_symlink() or not app.is_dir():
        fail(f"missing packaged app bundle: {app}")
    for entry in out.rglob("*"):
        if entry.suffix == ".sig":
            fail(f"unexpected signature artifact: {entry}")
        if entry.name.endswith(".app.tar.gz"):
            fail(f"test-endpoint build produced an updater archive: {entry}")
    return dmg


def read_bundle_version(app: Path) -> str:
    """Return the marketing version, validating the packager build number.

    cargo-packager 0.11.8 derives ``CFBundleVersion`` from a UTC timestamp, so
    it intentionally differs from the semantic ``CFBundleShortVersionString``.
    The expected marketing version stays checked against the caller's argument;
    the build number only has to be present and well-formed.
    """
    info_path = app / "Contents" / "Info.plist"
    if info_path.is_symlink() or not info_path.is_file():
        fail(f"missing Info.plist: {info_path}")
    with info_path.open("rb") as stream:
        info = plistlib.load(stream)
    short = info.get("CFBundleShortVersionString")
    build = info.get("CFBundleVersion")
    if not isinstance(short, str):
        fail("bundle marketing version is not a string")
    if not isinstance(build, str) or PACKAGER_BUILD_NUMBER.fullmatch(build) is None:
        fail(f"bundle build number is not a packager timestamp: {build!r}")
    return short


def build_side(
    repo: Path,
    root: Path,
    side: str,
    sha: str,
    version: str,
    *,
    patch: bool,
    expected_machine: str,
    arch: str,
) -> dict[str, Any]:
    btv = _load_build_two_versions()
    destination = root / "build" / f"{side}-src"
    source, source_digest = btv.snapshot_source(repo, sha, destination)
    assert_write_gates(source)
    assert_cli_arch_gate(source, side, sha, expected_machine)
    before = workspace_version(source)
    if before != OLD_VERSION:
        fail(f"{side} snapshot workspace version is {before!r}, expected {OLD_VERSION!r}")
    if patch:
        btv.patch_versions(source, version)
    after = workspace_version(source)
    packaged = packaging_version(source)
    if after != version or packaged != version:
        fail(f"{side} snapshot versions are {after!r}/{packaged!r}, expected {version!r}")
    work = root / "build" / f"{side}-work"
    work.mkdir(mode=0o700)
    require_private_dir(work)
    env = btv._build_env(work / "env")
    logs = root / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    require_private_dir(logs)
    log_path = logs / f"{side}-package.log"
    with log_path.open("xb") as log:
        result = subprocess.run(
            ["/bin/bash", str(source / "scripts" / "release" / "package-macos.sh"), "--test-endpoint"],
            cwd=source,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
        )
    if result.returncode != 0:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        fail(f"{side} test-endpoint packaging failed (exit {result.returncode})\n{tail}")
    dmg = find_test_endpoint_dmg(source, version, arch)
    app = dmg.parent / "Alloto.app"
    if read_bundle_version(app) != version:
        fail(f"{side} packaged app bundle version is not {version}")
    staged_executable = app / "Contents" / "MacOS" / "alloto-desktop"
    staged_digest = require_digest(staged_executable, None, f"{side} staged executable")
    staged_architectures = require_native_macho(
        staged_executable, expected_machine, f"{side} staged executable"
    )
    return {
        "side": side,
        "sha": sha,
        "version": version,
        "arch": arch,
        "native_machine": expected_machine,
        "source_sha256": source_digest,
        "dmg": dmg,
        "dmg_sha256": sha256_file(dmg),
        "dmg_bytes": dmg.stat().st_size,
        "staged_executable_sha256": staged_digest,
        "staged_executable_architectures": staged_architectures,
        "app_version": read_bundle_version(app),
        "log": log_path,
    }


def _attach(dmg: Path, mount: Path) -> None:
    require_private_dir(mount)
    result = subprocess.run(
        [
            "/usr/bin/hdiutil",
            "attach",
            "-nobrowse",
            "-readonly",
            "-mountpoint",
            str(mount),
            str(dmg),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        fail(f"hdiutil attach failed for {dmg.name}: {result.stderr.strip()[-1000:]}")


def _detach(mount: Path) -> None:
    last = ""
    for _ in range(5):
        result = subprocess.run(
            ["/usr/bin/hdiutil", "detach", str(mount), "-force"],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0:
            return
        last = result.stderr.strip()
        time.sleep(0.5)
    fail(f"hdiutil detach failed for {mount}: {last[-1000:]}")


def _reject_symlinks(app: Path) -> None:
    for base, directories, files in os.walk(app, followlinks=False):
        for name in directories + files:
            path = Path(base) / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                fail(f"installed bundle contains a symlink: {path}")
            if name in directories and not stat.S_ISDIR(info.st_mode):
                fail(f"installed bundle directory changed type: {path}")
            if name in files and not stat.S_ISREG(info.st_mode):
                fail(f"installed bundle file changed type: {path}")


def assert_installed_bundle(
    app: Path,
    expected_version: str,
    expected_digest: str,
    expected_machine: str,
    mounted: os.stat_result,
    hash_root: Path,
) -> dict[str, Any]:
    if app.is_symlink() or not app.is_dir():
        fail(f"installed app is not a real directory: {app}")
    resolved = app.resolve(strict=True)
    try:
        resolved.relative_to(hash_root.resolve(strict=True))
    except ValueError:
        fail("installed app escaped the scratch install root")
    _reject_symlinks(app)
    if (app / "Contents" / "_CodeSignature").exists():
        fail("test-endpoint build unexpectedly carries a code signature")
    if read_bundle_version(app) != expected_version:
        fail(f"installed bundle version is not {expected_version}")
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    info = executable.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        fail("installed executable is not a regular file")
    if info.st_nlink != 1:
        fail("installed executable is hard-linked or cloned with another name")
    if info.st_mode & 0o111 == 0:
        fail("installed executable is not executable")
    if (info.st_dev, info.st_ino) == (mounted.st_dev, mounted.st_ino):
        fail("installed executable still names the mounted source inode")
    digest = sha256_file(executable)
    if digest != expected_digest:
        fail("installed executable digest differs from the staged executable")
    architectures = require_native_macho(executable, expected_machine, "installed executable")
    return {
        "version": read_bundle_version(app),
        "executable_sha256": digest,
        "executable_architectures": architectures,
        "executable_device": info.st_dev,
        "executable_inode": info.st_ino,
        "executable_links": info.st_nlink,
        "mounted_device": mounted.st_dev,
        "mounted_inode": mounted.st_ino,
    }


def install_dmg(
    dmg: Path,
    app_path: Path,
    expected_version: str,
    expected_dmg_sha256: str,
    expected_executable_sha256: str,
    expected_machine: str,
) -> dict[str, Any]:
    require_digest(dmg, expected_dmg_sha256, "DMG before mount")
    install_root = app_path.parent
    install_root.mkdir(mode=0o700, exist_ok=True)
    require_private_dir(install_root)
    mount = Path(tempfile.mkdtemp(prefix=".mount-", dir=install_root))
    _attach(dmg, mount)
    try:
        mounted_app = mount / "Alloto.app"
        if mounted_app.is_symlink() or not mounted_app.is_dir():
            fail("mounted DMG does not contain a real Alloto.app")
        if read_bundle_version(mounted_app) != expected_version:
            fail(f"mounted bundle version is not {expected_version}")
        mounted_exe = mounted_app / "Contents" / "MacOS" / "alloto-desktop"
        mounted_info = mounted_exe.lstat()
        mounted_digest = require_digest(
            mounted_exe, expected_executable_sha256, "mounted executable"
        )
        require_native_macho(mounted_exe, expected_machine, "mounted executable")
        if app_path.is_symlink():
            fail("scratch install path is a symlink")
        if app_path.exists():
            shutil.rmtree(app_path)
        result = subprocess.run(
            [
                "/usr/bin/ditto",
                "--noclone",
                "--noextattr",
                "--noacl",
                "--noqtn",
                str(mounted_app),
                str(app_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            fail(f"ditto failed: {result.stderr.strip()[-1000:]}")
    finally:
        _detach(mount)
        shutil.rmtree(mount, ignore_errors=True)
    witness = assert_installed_bundle(
        app_path,
        expected_version,
        expected_executable_sha256,
        expected_machine,
        mounted_info,
        install_root,
    )
    witness.update(
        mounted_executable_sha256=mounted_digest,
        dmg_sha256=expected_dmg_sha256,
    )
    return witness


def start_loopback(repo: Path, root: Path, env: dict[str, str]) -> tuple[subprocess.Popen, int, str, Path, Path]:
    config = root / "smoke" / "loopback.json"
    errors = root / "smoke" / "loopback.err"
    config_fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    error_fd = os.open(errors, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    process = subprocess.Popen(
        [sys.executable, "-B", str(repo / "scripts" / "client-verification" / "loopback_server.py")],
        env=env,
        stdout=config_fd,
        stderr=error_fd,
        start_new_session=True,
    )
    os.close(config_fd)
    os.close(error_fd)
    try:
        for _ in range(100):
            if config.stat().st_size > 0:
                break
            if process.poll() is not None:
                fail(f"loopback fixture exited early: {errors.read_text(errors='replace')[-1000:]}")
            time.sleep(0.1)
        if config.stat().st_size == 0:
            fail("loopback fixture did not print its configuration")
        if process.poll() is not None:
            fail(f"loopback fixture exited early: {errors.read_text(errors='replace')[-1000:]}")
        document = read_json(config)
        if document.get("loopback_only") is not True:
            fail("the model fixture is not loopback-only")
        if document.get("openai_base_url") != document.get("url", "") + "/v1":
            fail("the loopback fixture base URLs disagree")
        url = document.get("url")
        if not isinstance(url, str) or not url.startswith("http://127.0.0.1:"):
            fail("the loopback fixture is not on 127.0.0.1")
        port = int(url.rsplit(":", 1)[1])
        key = document.get("api_key")
        if port <= 0 or not isinstance(key, str) or not key:
            fail("the loopback fixture did not provide a port and key")
        keyfile = root / "smoke" / "key"
        write_private_file(keyfile, (key + "\n").encode())
    except BaseException:
        process.terminate()
        try:
            process.wait(timeout=5)
        except Exception:
            process.kill()
        raise
    return process, port, key, keyfile, config


def stop_loopback(process: subprocess.Popen, keyfile: Path, config: Path) -> None:
    try:
        process.terminate()
        process.wait(timeout=5)
    except Exception:
        try:
            process.kill()
        except Exception:
            pass
    keyfile.unlink(missing_ok=True)
    config.unlink(missing_ok=True)


def run_cli(
    name: str,
    app: Path,
    args: list[str],
    env: dict[str, str],
    root: Path,
    expected_digest: str,
    *,
    stdin_path: Path | None = None,
) -> tuple[int, Path, Path]:
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    require_digest(executable, expected_digest, "installed executable before launch")
    smoke = root / "smoke"
    output = smoke / f"{name}.json"
    errors = smoke / f"{name}.err"
    with output.open("xb") as out, errors.open("xb") as err:
        stdin = stdin_path.open("rb") if stdin_path else subprocess.DEVNULL
        try:
            result = subprocess.run(
                [str(executable), *args],
                cwd=root / "cli-cwd",
                env=env,
                stdin=stdin,
                stdout=out,
                stderr=err,
                check=False,
            )
        finally:
            if stdin_path:
                stdin.close()
    os.chmod(output, 0o600)
    os.chmod(errors, 0o600)
    write_private_file(smoke / f"{name}.exit", f"{result.returncode}\n".encode())
    with (smoke / "steps.log").open("a", encoding="utf-8") as stream:
        stream.write(f"{name}\t{result.returncode}\n")
    print(f"{name}: exit {result.returncode}")
    return result.returncode, output, errors


def load_report(path: Path) -> dict[str, Any]:
    document = read_json(path)
    if not isinstance(document, dict):
        fail("report is not an object")
    if set(document) - {"schema_version", "command", "results", "error"}:
        fail("report has unexpected fields")
    if document.get("schema_version") != 1:
        fail("report schema_version is not 1")
    if not isinstance(document.get("results"), list):
        fail("report results is not a list")
    return document


def assert_report(
    path: Path,
    exit_code: int,
    expected_exit: int,
    command: str,
    expected: dict[str, str],
) -> dict[str, Any]:
    if exit_code != expected_exit:
        fail(f"{command} exited {exit_code}, expected {expected_exit}")
    report = load_report(path)
    if report.get("command") != command:
        fail(f"report command is {report.get('command')!r}, expected {command!r}")
    rows: dict[str, dict[str, Any]] = {}
    for row in report["results"]:
        if not isinstance(row, dict) or set(row) - {
            "client_id",
            "scope",
            "state",
            "can_undo",
            "next_action",
            "error",
        }:
            fail("unexpected report row")
        client = row.get("client_id")
        if client in rows or row.get("scope") != "native":
            fail("duplicate or non-native report row")
        if client not in expected:
            fail(f"unexpected report client: {client!r}")
        rows[client] = row
    if set(rows) != set(expected):
        fail(f"report clients {sorted(rows)}, expected {sorted(expected)}")
    for client, state in expected.items():
        row = rows[client]
        if row.get("state") != state:
            fail(f"{client} state is {row.get('state')!r}, expected {state!r}")
        if not isinstance(row.get("can_undo"), bool):
            fail(f"{client} can_undo is not a bool")
        if row.get("error") is not None:
            fail(f"{client} carries an error")
        if state == "configured" and row["can_undo"] is not True:
            fail(f"{client} should be undoable after configure")
        if state == "not_configured" and row["can_undo"] is not False:
            fail(f"{client} should not be undoable after undo")
    if report.get("error") is not None:
        fail("report carries a top-level error")
    return report


def load_records(root: Path, path: Path) -> dict[str, tuple[dict[str, Any], bytes]]:
    records: dict[str, tuple[dict[str, Any], bytes]] = {}
    with open_scratch_dir(root, path) as directory:
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".json"):
                continue
            with open_private_file(name, directory) as (stream, _):
                contents = stream.read()
            document = json.loads(contents)
            if not isinstance(document, dict):
                fail("record is not an object")
            mutation = document.get("mutation_id")
            if not isinstance(mutation, str) or mutation in records:
                fail("record has a missing or duplicate mutation ID")
            records[mutation] = document, contents
    return records


def read_journal_bytes(root: Path, state: Path) -> bytes:
    with open_scratch_dir(root, state) as directory:
        with open_private_file("journal.jsonl", directory) as (stream, _):
            return stream.read()


def parse_journal_bytes(data: bytes) -> list[dict[str, Any]]:
    if not data.endswith(b"\n"):
        fail("the setup journal has an incomplete trailing line")
    lines: list[dict[str, Any]] = []
    for raw in data.splitlines():
        if not raw:
            fail("the setup journal has an empty line")
        try:
            line = json.loads(raw)
        except json.JSONDecodeError as error:
            fail(f"the setup journal has an unreadable line: {error}")
        if not isinstance(line, dict) or not {"mutation_id", "target_key", "phase"} <= set(line):
            fail("the setup journal has an unexpected line")
        lines.append(line)
    return lines


def parse_journal(root: Path, state: Path) -> list[dict[str, Any]]:
    return parse_journal_bytes(read_journal_bytes(root, state))


def assert_private_state(state: Path) -> dict[str, int]:
    require_private_dir(state)
    required = ("targets", "backups", "history", "locks")
    for name in required:
        require_private_dir(state / name)
    journal = state / "journal.jsonl"
    if journal.is_symlink() or not journal.is_file() or mode_of(journal) & 0o077:
        fail("the setup journal is not a private regular file")
    files = 0
    locks = 0
    for base, directories, names in os.walk(state, followlinks=False):
        base_path = Path(base)
        require_private_dir(base_path)
        for name in directories:
            require_private_dir(base_path / name)
        for name in names:
            path = base_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                fail(f"state entry is not a regular file: {path}")
            if info.st_uid != os.geteuid():
                fail(f"state file is not owned by the runner: {path}")
            if base_path == state / "locks" and name.endswith(".lock"):
                locks += 1
                if info.st_size != 0 or stat.S_IMODE(info.st_mode) not in (0o600, 0o644):
                    fail("lock file is not an empty owner-private lock")
                continue
            if stat.S_IMODE(info.st_mode) & 0o077:
                fail(f"state file is accessible to group or other: {path}")
            files += 1
    return {"files": files, "locks": locks}


def inspect_writer(root: Path, state: Path, fixtures: dict[str, Any]) -> dict[str, Any]:
    records = load_records(root, state / "targets")
    if len(records) != 2:
        fail(f"expected two active configure records, found {len(records)}")
    by_client: dict[str, dict[str, Any]] = {}
    for record, _ in records.values():
        client = record.get("client_id")
        if client not in CLIENTS or client in by_client:
            fail("active records are not the two supported clients")
        if (
            record.get("schema_version") != 2
            or record.get("operation") != "configure"
            or record.get("status") != "applied"
            or record.get("phase") != "applied"
            or not isinstance(record.get("mutation_id"), str)
            or not record["mutation_id"]
            or not isinstance(record.get("target_key"), str)
        ):
            fail("active configure record is not an applied v2 transaction")
        by_client[client] = record
    if set(by_client) != set(CLIENTS):
        fail("both Claude Code and Codex must have an active record")

    lines = parse_journal(root, state)
    begins = [line for line in lines if line.get("phase") == "begin"]
    configure_begins = [
        line
        for line in begins
        if isinstance(line.get("record"), dict)
        and line["record"].get("operation") == "configure"
    ]
    begin_by_mutation: dict[str, list[dict[str, Any]]] = {}
    for line in configure_begins:
        record = line["record"]
        mutation = record.get("mutation_id")
        if (
            not isinstance(mutation, str)
            or line.get("mutation_id") != mutation
            or line.get("target_key") != record.get("target_key")
            or record.get("client_id") not in CLIENTS
        ):
            fail("configure journal line disagrees with its record")
        begin_by_mutation.setdefault(mutation, []).append(line)
    mutation_ids = {record["mutation_id"] for record in by_client.values()}
    if set(begin_by_mutation) != mutation_ids:
        fail("configure journal mutations do not match the active records")
    records_by_mutation = {
        record["mutation_id"]: record for record in by_client.values()
    }
    if len(records_by_mutation) != len(CLIENTS):
        fail("configure journal did not cover both clients")
    for mutation, group in begin_by_mutation.items():
        phases = [line["record"].get("phase") for line in group]
        if sorted(phases) != ["staged", "written"]:
            fail(f"configure mutation {mutation} does not have staged and written journal begins")
        record = records_by_mutation[mutation]
        for line in group:
            if line["record"].get("client_id") != record["client_id"]:
                fail("configure journal record names a different client")
    commits = [line for line in lines if line.get("phase") == "commit"]
    abort = [line for line in lines if line.get("phase") == "abort"]
    committed = {
        line.get("mutation_id")
        for line in commits
        if line.get("mutation_id") in mutation_ids
    }
    if committed != mutation_ids or any(
        line.get("mutation_id") in mutation_ids for line in abort
    ):
        fail("configure journal is not fully committed")

    auth_backups: list[str] = []
    config_backups: list[str] = []
    for client, record in by_client.items():
        expected_config = fixtures["claude_bytes"] if client == "claude-code" else fixtures["codex_bytes"]
        config_seen = False
        for file in record.get("files", []):
            if not isinstance(file, dict) or not isinstance(file.get("path"), str):
                fail("record file entry is malformed")
            if file.get("credential"):
                if file.get("backup") is not None or file.get("before_hash") is not None:
                    fail("credential record must not retain or hash bytes")
                continue
            backup = read_private_backup(
                root, state, file.get("backup"), target_key=record["target_key"], role="baseline"
            )
            if file.get("before_hash") != sha256_bytes(backup):
                fail("configuration baseline hash disagrees with the record")
            if backup != expected_config:
                fail("configuration baseline is not the synthetic original")
            config_seen = True
            config_backups.append(str(Path(file["backup"]).relative_to(state)))
        if not config_seen:
            fail(f"{client} has no configuration baseline")
        for opaque in record.get("opaque", []):
            if not isinstance(opaque, dict) or not isinstance(opaque.get("path"), str):
                fail("opaque record entry is malformed")
            backup = read_private_backup(
                root, state, opaque.get("backup"), target_key=record["target_key"], role="official"
            )
            if backup != fixtures["auth_bytes"]:
                fail("original Codex auth backup bytes changed")
            auth_backups.append(str(Path(opaque["backup"]).relative_to(state)))
    if len(auth_backups) != 1:
        fail("expected exactly one original Codex auth backup")
    return {
        "records": by_client,
        "record_bytes": {mutation: raw for mutation, (_, raw) in records.items()},
        "journal": lines,
        "auth_backups": auth_backups,
        "config_backups": config_backups,
    }


def state_identity(root: Path, state: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []

    def add_file(path: Path, directory: int) -> None:
        with open_private_file(path.name, directory) as (stream, info):
            entries.append(
                {
                    "path": str(path),
                    "kind": "file",
                    "mode": stat.S_IMODE(info.st_mode),
                    "size": info.st_size,
                    "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                }
            )

    def add_backup_dir(path: Path, parent: int) -> None:
        with open_private_dir(path.name, dir_fd=parent) as directory:
            entries.append({"path": str(path), "kind": "dir", "mode": 0o700})
            for name in os.listdir(directory):
                if stat.S_ISDIR(os.lstat(name, dir_fd=directory).st_mode):
                    add_backup_dir(path / name, directory)
                else:
                    add_file(path / name, directory)

    with open_scratch_dir(root, state) as directory:
        add_file(Path("journal.jsonl"), directory)
        add_backup_dir(Path("backups"), directory)
    return sorted(entries, key=lambda entry: entry["path"])


def inspect_undo(
    root: Path, state: Path, writer: dict[str, Any], pre_undo_journal: bytes
) -> dict[str, Any]:
    if load_records(root, state / "targets"):
        fail("redo active records remain after undo --all")
    old_records = writer["record_bytes"]
    archived = load_records(root, state / "history")
    if archived.keys() != old_records.keys():
        fail("the old configure records were not all archived")
    # Core renames the active record into history without reserializing it.
    for mutation, (_, raw) in archived.items():
        if raw != old_records[mutation]:
            fail("archived old configure record does not match the pre-undo bytes")

    data = read_journal_bytes(root, state)
    if not pre_undo_journal or not data.startswith(pre_undo_journal):
        fail("the successor did not retain the exact pre-undo journal bytes")
    old_lines = parse_journal_bytes(pre_undo_journal)
    appended = data[len(pre_undo_journal):]
    lines = parse_journal_bytes(appended) if appended else []
    undo_groups: dict[str, list[dict[str, Any]]] = {}
    for line in lines:
        if line["phase"] == "begin" and line["mutation_id"] in old_records:
            fail("the successor reopened an old configure journal mutation")
        if (
            line.get("phase") == "begin"
            and isinstance(line.get("record"), dict)
            and line["record"].get("operation") == "undo"
        ):
            undo_groups.setdefault(line["mutation_id"], []).append(line)
    if len(undo_groups) != 2:
        fail(f"expected two distinct undo mutations, found {len(undo_groups)}")
    undone: set[str] = set()
    for mutation, group in undo_groups.items():
        phases = [line["record"].get("phase") for line in group]
        if sorted(phases) != ["staged", "written"]:
            fail("undo journal does not have staged and written begins")
        for line in group:
            undo_of = line["record"].get("undo_of")
            if undo_of not in old_records:
                fail("undo journal names an unknown old configure mutation")
            undone.add(undo_of)
    if undone != set(old_records):
        fail("undo journal does not name both old configure mutations")
    committed = {
        line.get("mutation_id")
        for line in lines
        if line.get("phase") == "commit" and line.get("mutation_id") in undo_groups
    }
    if committed != set(undo_groups):
        fail("undo journal is not fully committed")
    return {
        "archived": archived,
        "undo_begins": len(undo_groups),
        "undo_begin_lines": sum(len(group) for group in undo_groups.values()),
        "old_journal_lines": len(old_lines),
        "journal_lines": len(old_lines) + len(lines),
    }


def validate_claude(path: Path, key: str) -> None:
    document = read_json(path)
    if not isinstance(document, dict):
        fail("claude-code settings are not an object")
    env = document.get("env")
    if not isinstance(env, dict) or env.get("KEEP") != "yes":
        fail("claude-code undo dropped the unrelated environment value")
    for field in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ALLOTO_MANAGED"):
        if field in env:
            fail(f"claude-code undo left the managed field {field}")
    if document.get("other") != 1:
        fail("claude-code undo dropped an unrelated top-level value")
    if document.get("editor", {}).get("fontSize") != 14:
        fail("claude-code undo dropped the later editor edit")
    if document.get("later", {}).get("note") != "keep":
        fail("claude-code undo dropped the later user note")
    if key.encode() in path.read_bytes():
        fail("claude-code config still contains the synthetic key")
    if mode_of(path) & 0o077:
        fail("claude-code config is not owner-private after undo")


def validate_codex(path: Path, key: str) -> None:
    with path.open("rb") as stream:
        document = tomllib.load(stream)
    if document.get("approval_policy") != "never":
        fail("codex undo dropped the unrelated approval policy")
    if document.get("sandbox_mode") != "read-only":
        fail("codex undo dropped the later sandbox edit")
    for field in ("openai_base_url", "model"):
        if field in document:
            fail(f"codex undo left the managed field {field}")
    if key.encode() in path.read_bytes():
        fail("codex config still contains the synthetic key")
    if mode_of(path) & 0o077:
        fail("codex config is not owner-private after undo")


def add_later_edits(fixtures: dict[str, Any]) -> None:
    claude = read_json(fixtures["claude"])
    claude.setdefault("editor", {})["fontSize"] = 14
    claude.setdefault("later", {})["note"] = "keep"
    rewrite_private_file(
        fixtures["claude"],
        (json.dumps(claude, indent=2) + "\n").encode(),
    )
    text = fixtures["codex"].read_text(encoding="utf-8")
    if not text.endswith("\n"):
        text += "\n"
    text += 'sandbox_mode = "read-only"\n'
    tomllib.loads(text)
    rewrite_private_file(fixtures["codex"], text.encode())


def assert_no_secret(key: str, smoke: Path) -> None:
    needle = key.encode()
    checked = 0
    for path in sorted(smoke.iterdir()):
        if path.name in ("key", "loopback.json") or path.suffix not in (".json", ".err", ".log"):
            continue
        if not path.is_file():
            continue
        checked += 1
        if needle in path.read_bytes():
            fail(f"the synthetic key appeared in an output file: {path.name}")
    print(f"no synthetic key in {checked} output files")


def summary(
    path: Path,
    old: dict[str, Any],
    new: dict[str, Any],
    old_install: dict[str, Any],
    new_install: dict[str, Any],
    writer: dict[str, Any],
    undo: dict[str, Any],
    steps: list[tuple[str, int]],
    *,
    runner: str,
) -> None:
    _, machine, arch = RUNNER_TARGETS[runner]
    arch_label = "Intel x86_64" if machine == "x86_64" else "ARM64"
    lines = [
        f"### {arch_label} post-upgrade undo trial (observed CLI witness)",
        "",
        f"Selected hosted runner: `{runner}` (native `{machine}`, DMG suffix `{arch}`).",
        "",
        "Only the installed executables below ran; no GUI, Settings, Key,",
        "Windows, signing, notarization, release, or updater result is claimed.",
        "",
        "| Item | Observed |",
        "| --- | --- |",
        f"| Old commit | `{old['sha']}` |",
        f"| New commit | `{new['sha']}` |",
        f"| Old DMG | `{old['version']}` `{old['dmg_sha256']}` ({old['dmg_bytes']} bytes) |",
        f"| New DMG | `{new['version']}` `{new['dmg_sha256']}` ({new['dmg_bytes']} bytes) |",
        f"| Old native Mach-O architectures | `{old['staged_executable_architectures']}` |",
        f"| New native Mach-O architectures | `{new['staged_executable_architectures']}` |",
        f"| Old installed executable | `{old_install['executable_sha256']}` |",
        f"| New installed executable | `{new_install['executable_sha256']}` |",
        f"| Old configure journal mutations | {len(writer['records'])} applied v2 records |",
        f"| Original auth backups | {len(writer['auth_backups'])} at 0600 |",
        f"| Archived old configure records | {len(undo['archived'])} |",
        f"| Undo mutations | {undo['undo_begins']} |",
        f"| Undo begin rows | {undo['undo_begin_lines']} |",
        f"| Old journal lines retained | {undo['old_journal_lines']} |",
        f"| Final journal lines | {undo['journal_lines']} |",
        "",
        "The successor installed over the same scratch `Alloto.app` path and its",
        "installed CLI ran `undo --all` in the same synthetic fixture HOME.",
        "The old journal and backup identity was re-checked after the overlay.",
        "The original Codex auth bytes were restored at 0600; the later Claude",
        "editor/note and Codex sandbox edits were preserved while managed fields",
        "were removed from both configs.",
        "",
        "The read-only `status` command was not used as proof: it cannot show",
        "that the successor recognized the old journal.",
        "",
        "| Command | Exit |",
        "| --- | --- |",
    ]
    for name, code in steps:
        lines.append(f"| `{name}` | {code} |")
    text = "\n".join(lines) + "\n"
    with path.open("a", encoding="utf-8") as stream:
        stream.write(text)


def run_trial(
    repo: Path,
    runner_temp: Path,
    runner: str,
    old_sha: str,
    new_sha: str,
    old_version: str,
    new_version: str,
    github_summary: Path | None,
) -> None:
    os.umask(0o077)
    expected_machine, arch = require_hosted(runner)
    check_pair(old_sha, new_sha)
    if (old_version, new_version) != (OLD_VERSION, NEW_VERSION):
        fail("only the reviewed 0.1.0 -> 0.1.1 snapshot version pair is allowed")
    if not repo.is_dir():
        fail("the repository root is missing")
    root = prepare_layout(runner_temp)
    process: subprocess.Popen | None = None
    keyfile: Path | None = None
    loopback_config: Path | None = None
    error: BaseException | None = None
    steps: list[tuple[str, int]] = []
    result: tuple[Any, Any, Any, Any, Any, Any, Any] | None = None
    try:
        env = fixture_env(root)
        fixtures = prepare_fixtures(root, env)
        print(f"trial root: {root}")
        old = build_side(
            repo,
            root,
            "old",
            old_sha,
            old_version,
            patch=False,
            expected_machine=expected_machine,
            arch=arch,
        )
        new = build_side(
            repo,
            root,
            "new",
            new_sha,
            new_version,
            patch=True,
            expected_machine=expected_machine,
            arch=arch,
        )
        if old["dmg_sha256"] == new["dmg_sha256"]:
            fail("old and new DMGs are not distinct")
        install_root = root / "install"
        app = install_root / "Alloto.app"
        old_install = install_dmg(
            old["dmg"],
            app,
            old_version,
            old["dmg_sha256"],
            old["staged_executable_sha256"],
            expected_machine,
        )
        if old_install["executable_sha256"] != old["staged_executable_sha256"]:
            fail("old installed executable does not match the staged build")
        process, port, key, keyfile, loopback_config = start_loopback(repo, root, env)
        session_env = dict(env, ALLOTO_TEST_ENDPOINT_PORT=str(port))

        code, path, _ = run_cli(
            "old-configure-claude",
            app,
            ["configure", "--client", "claude-code", "--key-stdin"],
            session_env,
            root,
            old["staged_executable_sha256"],
            stdin_path=keyfile,
        )
        assert_report(path, code, 0, "configure", {"claude-code": "configured"})
        steps.append(("old configure claude-code", code))
        code, path, _ = run_cli(
            "old-configure-codex",
            app,
            ["configure", "--client", "codex", "--key-stdin"],
            session_env,
            root,
            old["staged_executable_sha256"],
            stdin_path=keyfile,
        )
        assert_report(path, code, 0, "configure", {"codex": "configured"})
        steps.append(("old configure codex", code))

        claude_document = read_json(fixtures["claude"])
        claude_env = claude_document.get("env", {})
        if claude_env.get("ANTHROPIC_BASE_URL") != f"http://127.0.0.1:{port}":
            fail("claude-code is not on the loopback fixture")
        if claude_env.get("ANTHROPIC_AUTH_TOKEN") != key or claude_env.get("ALLOTO_MANAGED") != "1":
            fail("claude-code managed fields are wrong")
        with fixtures["codex"].open("rb") as stream:
            codex_document = tomllib.load(stream)
        if codex_document.get("openai_base_url") != f"http://127.0.0.1:{port}/v1":
            fail("codex is not on the loopback fixture")
        if codex_document.get("model") != LOOPBACK_MODEL:
            fail("codex did not select the fixture model")
        if codex_document.get("approval_policy") != "never":
            fail("codex configure dropped an unrelated setting")
        if read_json(fixtures["auth"]) != {"OPENAI_API_KEY": key}:
            fail("codex auth is not the synthetic key")
        if "api.alloto.ai" in fixtures["claude"].read_text(encoding="utf-8"):
            fail("claude-code reached the production origin")
        if "api.alloto.ai" in fixtures["codex"].read_text(encoding="utf-8"):
            fail("codex reached the production origin")

        state = fixtures["home"] / "Library" / "Application Support" / "Alloto" / "desktop"
        private = assert_private_state(state)
        writer = inspect_writer(root, state, fixtures)
        before_overlay = state_identity(root, state)
        print(
            f"writer journal: {len(writer['journal'])} lines; "
            f"{len(writer['records'])} records; {private['files']} private files"
        )

        add_later_edits(fixtures)
        new_install = install_dmg(
            new["dmg"],
            app,
            new_version,
            new["dmg_sha256"],
            new["staged_executable_sha256"],
            expected_machine,
        )
        if new_install["executable_sha256"] == old_install["executable_sha256"]:
            fail("the successor executable did not change")
        if new_install["version"] == old_install["version"]:
            fail("the successor bundle version did not change")
        if state_identity(root, state) != before_overlay:
            fail("the old journal or backup identity changed during the overlay")
        pre_undo_journal = read_journal_bytes(root, state)
        pre_undo_record_bytes = {
            mutation: raw for mutation, (_, raw) in load_records(root, state / "targets").items()
        }
        if pre_undo_record_bytes != writer["record_bytes"]:
            fail("the old configure record bytes changed during the overlay")

        code, path, _ = run_cli(
            "new-undo-all",
            app,
            ["undo", "--all"],
            session_env,
            root,
            new["staged_executable_sha256"],
        )
        assert_report(
            path,
            code,
            0,
            "undo",
            {"claude-code": "not_configured", "codex": "not_configured"},
        )
        steps.append(("new installed undo --all", code))
        undo = inspect_undo(root, state, writer, pre_undo_journal)

        validate_claude(fixtures["claude"], key)
        validate_codex(fixtures["codex"], key)
        if fixtures["auth"].read_bytes() != fixtures["auth_bytes"]:
            fail("codex auth was not restored to the original bytes")
        if mode_of(fixtures["auth"]) != 0o600:
            fail("restored codex auth is not 0600")
        private_after = assert_private_state(state)
        assert_no_secret(key, root / "smoke")
        result = (old, new, old_install, new_install, writer, undo, steps)
        print(
            "ok    old writer -> new installed undo --all; "
            f"{len(undo['archived'])} archived configure records; "
            f"{private_after['locks']} empty lock files; auth restored at 0600"
        )
    except BaseException as caught:
        error = caught
    finally:
        if process is not None and keyfile is not None and loopback_config is not None:
            stop_loopback(process, keyfile, loopback_config)
    if error is not None:
        raise error
    if github_summary:
        summary(github_summary, *result, runner=runner)  # type: ignore[arg-type]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--runner-temp", type=Path, required=True)
    parser.add_argument("--runner", required=True, choices=tuple(RUNNER_TARGETS))
    parser.add_argument("--old-sha", required=True)
    parser.add_argument("--new-sha", required=True)
    parser.add_argument("--old-version", default=OLD_VERSION)
    parser.add_argument("--new-version", default=NEW_VERSION)
    parser.add_argument("--github-summary", type=Path)
    args = parser.parse_args(argv)
    try:
        run_trial(
            args.repo.resolve(strict=True),
            args.runner_temp,
            args.runner,
            args.old_sha,
            args.new_sha,
            args.old_version,
            args.new_version,
            args.github_summary,
        )
        return 0
    except TrialError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        print(f"::error::{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
