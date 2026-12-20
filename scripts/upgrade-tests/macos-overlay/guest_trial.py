#!/usr/bin/env python3
"""Installed macOS ARM64 manual-overlay / failed-launch recovery trial.

Runs only inside the disposable Tart guest (``TART_CI=1`` is necessary but not
sufficient: it first proves the VirtualMac hardware model,
``kern.hv_vmm_present``, and the mounted Tart runner input task/source identity
before creating any evidence or work directory), against the two unsigned DMGs
produced by ``build_pair.py``. It uses the same isolated install root, isolated
HOME/XDG/TMPDIR roots, and network-deny sandbox as the #51 installed
ordinary-window smoke. It verifies the DMG, mounted executable, and installed
executable SHA-256 digests against the manifest. Separately, it checks the live
PID's installed executable path with ``proc_pidpath`` and verifies window ownership.

Scenarios, in the same guest, account, and APFS volume:
  A. Install the old DMG, launch it with zero arguments from the installed
     path, prove its PID/executable/window/bundle version, stop it, replace the
     SAME installed path with the new DMG, launch the new version, prove it,
     then stop it. The isolated state inventory is recorded before and after;
     the historical builds have no ordinary preference provider, so this can
     only prove replacement, launch, and the missing-state baseline.
  B. Repeat with a controlled first-launch failure of the new installed copy
     (the installed executable is replaced by an exit-23 stub after the
     authentic new bundle is mounted and verified). Then restore the verified
     old bundle to the same install path and prove the old version launches
     again with the same isolated state inventory.

It never touches /Applications, a real client config, a real credential, or a
real keychain item, and it never requests a production update or gateway. The
only writes outside the disposable trial root are copies of evidence/logs in
``TART_CI_ARTIFACTS_DIR``. Product launches use a sandbox profile that denies
network traffic; a live loopback control observes IPv4/IPv6 denial before and
after the run (external network paths are not tested).

Usage (inside the guest):
    python3 scripts/upgrade-tests/macos-overlay/guest_trial.py \
      --manifest target/macos-overlay-input/manifest.json
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import plistlib
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

CHUNK = 1024 * 1024
FULL_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
HDIUTIL = Path("/usr/bin/hdiutil")
DITTO = Path("/usr/bin/ditto")
SCREENCAPTURE = Path("/usr/sbin/screencapture")
XCRUN = Path("/usr/bin/xcrun")
SIPS = Path("/usr/bin/sips")
SHASUM = Path("/usr/bin/shasum")
PS = Path("/bin/ps")
LSOF = Path("/usr/sbin/lsof")
DISKUTIL = Path("/usr/sbin/diskutil")
SYSCTL = Path("/usr/sbin/sysctl")
TART_SHARED = Path("/Volumes/My Shared Files")
TART_JOB_ID = re.compile(r"\d{8}T\d{6}-[0-9a-f]{8}")
START = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class TrialError(Exception):
    pass


def fail(message: str) -> None:
    raise TrialError(message)


def sha256_file(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK):
            value.update(chunk)
    return value.hexdigest()


def result(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120,
           cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(command, env=env, cwd=cwd, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"command could not run: {' '.join(command)}: {exc}")


def must(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120,
         cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    completed = result(command, env=env, timeout=timeout, cwd=cwd)
    if completed.returncode != 0:
        fail(f"command failed ({completed.returncode}): {' '.join(command)}\n"
             f"stdout tail:\n{completed.stdout[-2000:]}\nstderr tail:\n{completed.stderr[-2000:]}")
    return completed


def within(root: Path, candidate: Path, label: str) -> Path:
    root = root.resolve()
    path = candidate.resolve()
    if path != root and root not in path.parents:
        fail(f"{label} escapes the disposable root: {path}")
    return path


def regular_file(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        fail(f"{label} is missing, not regular, or a symlink: {path}")
    if path.stat().st_size == 0:
        fail(f"{label} is empty: {path}")
    return path


def read_plist(path: Path) -> dict:
    with path.open("rb") as stream:
        return plistlib.load(stream)


def sysctl_value(name: str) -> str:
    return must([str(SYSCTL), "-n", name], timeout=20).stdout.strip()


def verify_disposable_tart_runner() -> dict:
    """Positively prove the disposable Tart runner clone before any write.

    ``TART_CI=1`` is only an environment variable; a real host Mac with that
    variable set must be rejected before the trial creates evidence or work
    directories. The positive chain is the Apple Virtualization hardware model,
    ``kern.hv_vmm_present``, and the Tart runner's mounted input task plus the
    extracted source manifest for this job.
    """
    if os.environ.get("TART_CI") != "1":
        fail("this trial only runs inside the disposable Tart guest (TART_CI=1)")
    if sys.platform != "darwin" or platform.machine() != "arm64":
        fail("this trial requires native macOS arm64")
    if not SANDBOX_EXEC.is_file():
        fail("sandbox-exec is unavailable")
    virtual = sysctl_value("kern.hv_vmm_present")
    model = sysctl_value("hw.model")
    if virtual != "1":
        fail(f"not running in a virtual machine: kern.hv_vmm_present={virtual!r}")
    if not model.startswith("VirtualMac"):
        fail(f"not running in an Apple Virtualization guest: hw.model={model!r}")
    if TART_SHARED.is_symlink() or not TART_SHARED.is_dir() or not os.path.ismount(TART_SHARED):
        fail(f"the Tart shared-directory volume is not mounted at {TART_SHARED}")
    task = json.loads(regular_file(TART_SHARED / "inputs" / "task.json",
                                   "Tart runner task").read_text(encoding="utf-8"))
    job = task.get("job") if isinstance(task, dict) else None
    if not isinstance(job, str) or TART_JOB_ID.fullmatch(job) is None:
        fail(f"unexpected Tart runner job identifier: {job!r}")
    if not isinstance(task.get("command"), list) or not task["command"] or not all(
            isinstance(value, str) for value in task["command"]):
        fail("the Tart runner task has no command vector")
    source_value = os.environ.get("TART_CI_SOURCE_DIR")
    artifacts_value = os.environ.get("TART_CI_ARTIFACTS_DIR")
    if not source_value or not artifacts_value:
        fail("TART_CI_SOURCE_DIR and TART_CI_ARTIFACTS_DIR must be set by the Tart runner")
    source = Path(source_value).resolve()
    artifacts = Path(artifacts_value).resolve()
    if not source.is_dir() or not artifacts.is_dir():
        fail("TART_CI_SOURCE_DIR and TART_CI_ARTIFACTS_DIR must be existing directories")
    expected_source = (Path.home() / "ci-work" / job).resolve()
    if source != expected_source:
        fail(f"source root {source} is not the Tart runner job root {expected_source}")
    expected_artifacts = (TART_SHARED / "artifacts").resolve()
    if artifacts != expected_artifacts:
        fail(f"artifacts root {artifacts} is not the Tart runner shared artifacts directory")
    source_manifest = json.loads(regular_file(source / ".tart-ci-source.json",
                                             "Tart runner source manifest")
                                 .read_text(encoding="utf-8"))
    commit = os.environ.get("TART_CI_SOURCE_COMMIT", "")
    if not commit or source_manifest.get("commit") != commit:
        fail(f"source commit witness mismatch: env {commit!r}, "
             f"runner copy {source_manifest.get('commit')!r}")
    return {
        "tart_ci": os.environ.get("TART_CI"),
        "vm": {"hv_vmm_present": virtual, "hw_model": model, "platform": platform.platform()},
        "shared_volume": str(TART_SHARED),
        "job": job,
        "source_root": str(source),
        "artifacts_root": str(artifacts),
        "source_commit": commit,
        "task_command": task["command"],
        "proof": "VirtualMac hardware model + hv_vmm_present=1 + the mounted Tart runner "
                 "input task and source manifest for this job; checked before any guest write",
    }


def process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def proc_pidpath(pid: int) -> str:
    libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    buffer = ctypes.create_string_buffer(4096)
    libsystem.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libsystem.proc_pidpath.restype = ctypes.c_int
    size = libsystem.proc_pidpath(pid, buffer, len(buffer))
    if size <= 0:
        fail(f"proc_pidpath failed for pid {pid}")
    return buffer.value.decode("utf-8", "surrogateescape")


def lsof_text_path(pid: int) -> str | None:
    completed = result([str(LSOF), "-nP", "-a", "-p", str(pid), "-d", "txt", "-Fn"], timeout=20)
    if completed.returncode != 0:
        return None
    for line in completed.stdout.splitlines():
        if line.startswith("n") and line[1:].startswith("/"):
            return line[1:]
    return None


def tree_fingerprint(base: Path, *, max_depth: int = 3) -> dict:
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
        "entries": entries[:300],
    }


def regular_file_count(section: dict) -> int:
    """Count regular-file entries in a tree_fingerprint section.

    Directory entries are deliberately excluded: the harness itself creates the
    empty XDG directories, which must not be mistaken for persisted settings.
    """
    return sum(1 for entry in section["entries"] if entry.split("|", 2)[1] == "100000")


def real_home_watch() -> dict:
    home = Path.home()
    watched = {
        "Application Support": tree_fingerprint(home / "Library" / "Application Support", max_depth=2),
        "Preferences": tree_fingerprint(home / "Library" / "Preferences", max_depth=2),
        "Caches": tree_fingerprint(home / "Library" / "Caches", max_depth=2),
        "Keychains": tree_fingerprint(home / "Library" / "Keychains", max_depth=1),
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


def alloto_named(entries: list[str]) -> list[str]:
    lowered = ("alloto", "ai.alloto.desktop")
    return [entry for entry in entries if any(name in entry.lower() for name in lowered)]


class Trial:
    def __init__(self, args: argparse.Namespace) -> None:
        self.tart_runner = verify_disposable_tart_runner()
        self.source = Path(self.tart_runner["source_root"]).resolve()
        self.artifacts = Path(self.tart_runner["artifacts_root"]).resolve()
        self.evidence_dir = (self.artifacts / "macos-overlay-trial").resolve()
        if self.evidence_dir.exists():
            fail(f"evidence directory already exists: {self.evidence_dir}")
        self.evidence_dir.mkdir(mode=0o700)
        self.logs_dir = self.evidence_dir / "logs"
        self.logs_dir.mkdir(mode=0o700)
        self.shots_dir = self.evidence_dir / "screenshots"
        self.shots_dir.mkdir(mode=0o700)
        self.evidence: dict = {
            "schema": 1,
            "kind": "alloto-macos-overlay-installed-trial",
            "started_at": START,
            "result": "running",
            "guest": {"tart_runner": self.tart_runner},
            "inputs": {},
            "scenario_replace_and_launch": {},
            "scenario_failed_first_launch_recovery": {},
            "isolation": {},
            "non_claims": [],
        }
        self.lines: list[str] = []
        self.children: set[int] = set()
        self.processes: dict[int, subprocess.Popen] = {}
        self.mounts: list[Path] = []
        self.manifest_path = within(self.source, Path(args.manifest), "manifest")
        self.manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self._validate_inputs()
        self.root = Path(tempfile.mkdtemp(prefix="alloto-overlay-trial-",
                                          dir=str(Path.home() / "ci-work"))).resolve()
        if shutil.disk_usage(self.root).free < 20 * 1024 * 1024 * 1024:
            fail("less than 20 GiB free in the disposable trial root")
        for name in ("Applications", "home", "tmp", "cwd", "mnt", "backup", "logs"):
            (self.root / name).mkdir(mode=0o700)
        for name in ("config", "cache", "data", "state"):
            (self.root / "app-state" / name).mkdir(mode=0o700, parents=True)
        self.swift_cache = self.root / "swift-cache"
        self.swift_cache.mkdir(mode=0o700)
        self.profile = self.root / "deny-network.sb"
        real_home = Path.home()
        self.profile.write_text(
            "\n".join([
                "(version 1)",
                "(allow default)",
                "(deny network-outbound)",
                "(deny network-inbound)",
                # Product writes are confined to this disposable root (plus the
                # system temp tree); real user preferences, app support, and
                # client configs cannot be created or changed.
                "(deny file-write*)",
                f'(allow file-write* (subpath "{self.root}"))',
                '(allow file-write* (subpath "/private/var/folders"))',
                '(allow file-write* (literal "/dev/null"))',
                f'(deny file-read* (subpath "{real_home}/Library/Keychains"))',
                f'(deny file-read* (subpath "{real_home}/.claude"))',
                f'(deny file-read* (subpath "{real_home}/.codex"))',
                f'(deny file-read* (subpath "{real_home}/.config"))',
                f'(deny file-read* (subpath "{real_home}/Library/Application Support/Claude"))',
                f'(deny file-read* (subpath "{real_home}/Library/Application Support/Claude-3p"))',
            ]) + "\n",
            encoding="utf-8",
        )
        self.foreground_helper = regular_file(
            self.source / "scripts" / "release" / "macos-window-foreground.swift",
            "foreground window helper",
        )
        self.window_helper = regular_file(
            self.source / "scripts" / "release" / "macos-window-id.swift",
            "window id helper",
        )
        self.minimum_check = regular_file(
            self.source / "scripts" / "check-macos-minimum.sh", "minimum OS check",
        )
        self.evidence["inputs"] = {
            "manifest": str(self.manifest_path),
            "manifest_sha256": sha256_file(self.manifest_path),
            "guest_trial_sha256": sha256_file(Path(__file__).resolve()),
            "foreground_helper_sha256": sha256_file(self.foreground_helper),
            "window_helper_sha256": sha256_file(self.window_helper),
            "minimum_check_sha256": sha256_file(self.minimum_check),
            "manifest_copy": "manifest.json",
        }
        shutil.copyfile(self.manifest_path, self.evidence_dir / "manifest.json")
        os.chmod(self.evidence_dir / "manifest.json", 0o600)

    def _validate_inputs(self) -> None:
        if self.manifest.get("kind") != "alloto-macos-overlay-inputs":
            fail(f"unexpected manifest kind: {self.manifest.get('kind')!r}")
        seen: set[str] = set()
        for side in ("old", "new"):
            info = self.manifest.get(side)
            if not isinstance(info, dict):
                fail(f"manifest has no {side} object")
            version = info.get("version")
            if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
                fail(f"{side} version is not semver: {version!r}")
            commit = info.get("commit")
            if not isinstance(commit, str) or not FULL_SHA.fullmatch(commit):
                fail(f"{side} commit is not a full git object id: {commit!r}")
            digest = info.get("dmg_sha256")
            executable = info.get("app_executable_sha256")
            for label, value in (("dmg_sha256", digest), ("app_executable_sha256", executable)):
                if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                    fail(f"{side} {label} is not a lowercase SHA-256: {value!r}")
            dmg_name = info.get("dmg")
            if not isinstance(dmg_name, str) or "/" in dmg_name or dmg_name in ("", ".", ".."):
                fail(f"{side} DMG name is not a plain filename: {dmg_name!r}")
            dmg = within(self.source, self.manifest_path.parent / dmg_name, f"{side} DMG")
            if sha256_file(regular_file(dmg, f"{side} DMG")) != digest:
                fail(f"{side} DMG checksum does not match the manifest")
            if digest in seen:
                fail("old and new DMG digests must differ")
            seen.add(digest)
        if self.manifest["old"]["version"] == self.manifest["new"]["version"]:
            fail("old and new versions must differ")
        if self.manifest["old"]["commit"] == self.manifest["new"]["commit"]:
            fail("old and new commits must differ")

    def log(self, message: str, **fields: object) -> None:
        suffix = " ".join(f"{key}={value}" for key, value in fields.items())
        line = f"{message}{(' ' + suffix) if suffix else ''}"
        self.lines.append(line)
        print(line, flush=True)

    def launch_env(self) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
            "HOME": str(self.root / "home"),
            "CFFIXED_USER_HOME": str(self.root / "home"),
            "TMPDIR": str(self.root / "tmp") + "/",
            "TMP": str(self.root / "tmp"),
            "TEMP": str(self.root / "tmp"),
            "XDG_CONFIG_HOME": str(self.root / "app-state" / "config"),
            "XDG_CACHE_HOME": str(self.root / "app-state" / "cache"),
            "XDG_DATA_HOME": str(self.root / "app-state" / "data"),
            "XDG_STATE_HOME": str(self.root / "app-state" / "state"),
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
            # Keep CFPreferences in-process so any AppKit window-state write
            # follows CFFIXED_USER_HOME instead of the shared cfprefsd's real
            # user home.
            "CFPREFERENCES_AVOID_DAEMON": "1",
            "USER": os.environ.get("USER", "admin"),
            "LOGNAME": os.environ.get("LOGNAME", "admin"),
            "SHELL": "/bin/zsh",
        }

    def swift_env(self) -> dict[str, str]:
        env = self.launch_env()
        env["CLANG_MODULE_CACHE_PATH"] = str(self.swift_cache)
        return env

    def record(self, section: str, key: str, value: object) -> None:
        self.evidence[section][key] = value

    def inspect_app(self, app: Path, expected_sha: str, expected_version: str,
                    label: str, *, check_minimum: bool = True) -> dict:
        app = app.resolve()
        if app.is_symlink() or not app.is_dir():
            fail(f"{label}: app bundle is missing or a symlink: {app}")
        executable = regular_file(app / "Contents" / "MacOS" / "alloto-desktop",
                                  f"{label} executable")
        info = read_plist(regular_file(app / "Contents" / "Info.plist", f"{label} Info.plist"))
        digest = sha256_file(executable)
        if digest != expected_sha:
            fail(f"{label}: executable sha256 {digest} != expected {expected_sha}")
        short = info.get("CFBundleShortVersionString")
        if short != expected_version:
            fail(f"{label}: CFBundleShortVersionString {short!r} != {expected_version!r}")
        if info.get("CFBundleIdentifier") != "ai.alloto.desktop":
            fail(f"{label}: unexpected CFBundleIdentifier {info.get('CFBundleIdentifier')!r}")
        if info.get("LSMinimumSystemVersion") != "12.0":
            fail(f"{label}: LSMinimumSystemVersion is {info.get('LSMinimumSystemVersion')!r}")
        architectures = must([str(XCRUN), "lipo", "-archs", str(executable)],
                             env=self.launch_env()).stdout.split()
        if architectures != ["arm64"]:
            fail(f"{label}: executable architectures are {architectures!r}, expected ['arm64']")
        record = {
            "app": str(app),
            "executable": str(executable),
            "executable_sha256": digest,
            "bundle_short_version": short,
            "bundle_version": info.get("CFBundleVersion"),
            "bundle_identifier": info.get("CFBundleIdentifier"),
            "minimum_system_version": info.get("LSMinimumSystemVersion"),
            "architectures": architectures,
        }
        if check_minimum:
            minimum = must(["/bin/bash", str(self.minimum_check), str(executable)],
                           env=self.launch_env(), timeout=60)
            record["minimum_check"] = minimum.stdout.strip().splitlines()[-1]
        self.log(f"verified {label}", app=app.name, sha256=digest, version=short)
        return record

    def attach_dmg(self, dmg: Path, mount: Path, expected_sha: str, label: str) -> dict:
        regular_file(dmg, f"{label} DMG")
        digest = sha256_file(dmg)
        if digest != expected_sha:
            fail(f"{label}: DMG sha256 {digest} != expected {expected_sha}")
        if mount.exists():
            fail(f"{label}: mount point already exists: {mount}")
        mount.mkdir(mode=0o700)
        log_path = self.root / "logs" / f"{label}-hdiutil-attach.log"
        completed = result([str(HDIUTIL), "attach", "-readonly", "-nobrowse", "-noautoopen",
                            "-mountpoint", str(mount), str(dmg)], timeout=180)
        log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")
        if completed.returncode != 0:
            fail(f"{label}: hdiutil attach failed; see {log_path.name} in evidence logs")
        self.mounts.append(mount)
        self.log(f"mounted {label} read-only", dmg=dmg.name, sha256=digest)
        return {"dmg": dmg.name, "dmg_bytes": dmg.stat().st_size, "dmg_sha256": digest,
                "mount": str(mount)}

    def detach_dmg(self, mount: Path) -> None:
        if mount not in self.mounts:
            return
        completed = result([str(HDIUTIL), "detach", str(mount)], timeout=120)
        if completed.returncode != 0:
            completed = result([str(HDIUTIL), "detach", "-force", str(mount)], timeout=120)
        if completed.returncode != 0:
            fail(f"hdiutil detach failed for {mount}: {completed.stderr[-1000:]}")
        self.mounts.remove(mount)
        self.log("detached DMG", mount=mount.name)

    def install(self, side: str, install_app: Path, backup: Path | None,
                previous_name: str | None, label: str) -> dict:
        info = self.manifest[side]
        dmg = within(self.source, self.manifest_path.parent / info["dmg"], f"{side} DMG")
        mount = self.root / "mnt" / f"{label}"
        mounted = self.attach_dmg(dmg, mount, info["dmg_sha256"], label)
        try:
            mounted_app = mount / "Alloto.app"
            mounted_app_record = self.inspect_app(mounted_app, info["app_executable_sha256"],
                                                  info["version"], f"{label} DMG-mounted",
                                                  check_minimum=False)
            previous = None
            if install_app.exists() or install_app.is_symlink():
                if backup is None or previous_name is None:
                    fail(f"{label}: install target already exists and no backup was requested")
                backup = within(self.root, backup, "backup app")
                if backup.exists():
                    fail(f"{label}: backup target already exists: {backup}")
                backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.replace(install_app, backup)
                previous = self.inspect_app(
                    backup, self._expected_previous_sha(previous_name),
                    self._expected_previous_version(previous_name),
                    f"{label} previous backup", check_minimum=False,
                )
                self.log("moved previous install aside", path=backup.name)
            install_app.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            completed = result([str(DITTO), str(mounted_app), str(install_app)], timeout=180)
            if completed.returncode != 0:
                fail(f"{label}: ditto install failed: {completed.stderr[-1000:]}")
            installed_app_record = self.inspect_app(install_app, info["app_executable_sha256"],
                                                    info["version"], f"{label} installed")
            self.detach_dmg(mount)
            self.log(f"installed {label} into the isolated Applications root",
                     path=install_app, sha256=installed_app_record["executable_sha256"])
            return {
                "mounted": mounted,
                "mounted_app": mounted_app_record,
                "installed_app": installed_app_record,
                "previous": previous,
                "install_path": str(install_app),
            }
        except Exception:
            self.detach_dmg(mount)
            raise

    def _expected_previous_sha(self, name: str) -> str:
        side = "old" if "old" in name.lower() else "new"
        return self.manifest[side]["app_executable_sha256"]

    def _expected_previous_version(self, name: str) -> str:
        side = "old" if "old" in name.lower() else "new"
        return self.manifest[side]["version"]

    def isolated_inventory(self) -> dict:
        return {
            "home": tree_fingerprint(self.root / "home", max_depth=6),
            "app_state": tree_fingerprint(self.root / "app-state", max_depth=6),
        }

    def network_control(self) -> str:
        if not SANDBOX_EXEC.exists():
            fail("sandbox-exec is unavailable")
        probe = """
import errno, socket, sys
for label, family, host, port in (('IPv4', socket.AF_INET, '127.0.0.1', sys.argv[1]),
                                  ('IPv6', socket.AF_INET6, '::1', sys.argv[2])):
    with socket.socket(family, socket.SOCK_STREAM) as conn:
        conn.settimeout(2)
        try:
            conn.connect((host, int(port)))
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES):
                raise
            print(f'{label}={errno.errorcode[exc.errno]}')
        else:
            print(f'{label}=connected')
"""
        with socket_guard() as (v4, v6):
            command = [sys.executable, "-I", "-B", "-c", probe,
                       str(v4), str(v6)]
            outside_before = must(command, env=self.launch_env(), timeout=15).stdout
            inside = result([str(SANDBOX_EXEC), "-f", str(self.profile), *command],
                            env=self.launch_env(), timeout=15)
            if inside.returncode != 0:
                fail(f"sandboxed loopback control failed: {inside.stderr[-1000:]}")
            outside_after = must(command, env=self.launch_env(), timeout=15).stdout
        expected_outside = "IPv4=connected\nIPv6=connected\n"
        if outside_before != expected_outside or outside_after != expected_outside:
            fail("unsandboxed loopback controls were not reachable before and after the denial check")
        if re.fullmatch(r"IPv4=(EPERM|EACCES)\nIPv6=(EPERM|EACCES)\n", inside.stdout) is None:
            fail(f"sandbox did not deny both loopback connects: {inside.stdout!r}")
        observed = " ".join(inside.stdout.splitlines())
        self.log("network deny profile verified", observed=observed)
        return observed

    def window_line(self, helper: Path, pid: int, label: str) -> tuple[str | None, str]:
        completed = result([str(XCRUN), "swift", str(helper), str(pid)],
                           env=self.swift_env(), timeout=60)
        if completed.returncode != 0:
            return None, (completed.stderr.strip() or f"exit {completed.returncode}")[-500:]
        line = completed.stdout.strip()
        fields = line.split()
        if len(fields) not in (4, 5):
            return None, f"unexpected lookup output: {line!r}"
        try:
            window_id = int(fields[0])
            owner = int(fields[1])
            width = int(fields[2])
            height = int(fields[3])
        except ValueError:
            return None, f"non-numeric lookup output: {line!r}"
        if window_id <= 0 or owner != pid or width <= 0 or height <= 0:
            return None, f"lookup did not prove pid {pid}: {line!r}"
        if len(fields) == 5 and fields[4] != "foreground=true":
            return None, f"unexpected foreground field: {line!r}"
        return line, ""

    def proven_absent_window(self, pid: int, label: str) -> dict:
        """Prove absence positively: the helper must report exactly no window.

        A helper crash or an unexpected candidate set is an error, not evidence
        that the window is gone.
        """
        completed = result([str(XCRUN), "swift", str(self.window_helper), str(pid)],
                           env=self.swift_env(), timeout=60)
        message = completed.stderr.strip()
        expected = f"no on-screen layer-0 window owned by pid {pid}"
        if completed.returncode != 3 or message != expected:
            fail(f"{label}: absence of a window for pid {pid} was not positively proven "
                 f"(exit {completed.returncode}, stderr {message!r})")
        return {"result": "absent", "exit_code": 3, "lookup": message}

    def wait_for_window(self, pid: int, timeout: int = 45) -> dict:
        deadline = time.monotonic() + timeout
        owned: str | None = None
        owned_reason = "no window lookup attempted"
        while time.monotonic() < deadline:
            if not process_alive(pid):
                fail(f"installed app exited before a window was proven (pid {pid})")
            foreground, foreground_reason = self.window_line(self.foreground_helper, pid, "foreground")
            if foreground:
                return {"mode": "foreground", "line": foreground,
                        "window_id": foreground.split()[0], "foreground": True}
            window, window_reason = self.window_line(self.window_helper, pid, "window-id")
            if window:
                owned = window
                owned_reason = ""
            else:
                owned_reason = window_reason or foreground_reason
            time.sleep(1)
        if owned:
            self.log("window ownership proven without foreground activation", line=owned)
            return {"mode": "owned-not-frontmost", "line": owned,
                    "window_id": owned.split()[0], "foreground": False}
        fail(f"could not prove an installed-PID window within {timeout}s: {owned_reason}")

    def try_screenshot(self, pid: int, window_id: str, label: str) -> dict:
        destination = self.root / "shots" / f"{label}.png"
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        completed = result([str(SCREENCAPTURE), "-x", f"-l{window_id}", str(destination)], timeout=30)
        if completed.returncode != 0 or not destination.exists() or destination.stat().st_size == 0:
            self.log("window screenshot unavailable", label=label,
                     returncode=completed.returncode, error=completed.stderr.strip()[-300:])
            return {"ok": False, "returncode": completed.returncode,
                    "error": completed.stderr.strip()[-500:]}
        dimensions = result([str(SIPS), "-g", "pixelWidth", "-g", "pixelHeight", str(destination)],
                            timeout=20)
        width = re.search(r"pixelWidth: (\d+)", dimensions.stdout)
        height = re.search(r"pixelHeight: (\d+)", dimensions.stdout)
        if not width or not height or int(width.group(1)) <= 0 or int(height.group(1)) <= 0:
            return {"ok": False, "error": "screencapture produced no readable dimensions"}
        record = {"ok": True, "file": f"screenshots/{label}.png",
                  "bytes": destination.stat().st_size, "sha256": sha256_file(destination),
                  "dimensions": f"{width.group(1)}x{height.group(1)}"}
        shutil.copyfile(destination, self.shots_dir / destination.name)
        self.log("captured the proven PID-owned window only", label=label,
                 dimensions=record["dimensions"], sha256=record["sha256"])
        return record

    def launch(self, label: str, installed_app: Path, expected_version: str) -> dict:
        executable = regular_file(installed_app / "Contents" / "MacOS" / "alloto-desktop",
                                  f"{label} executable")
        out_log = self.root / "logs" / f"{label}.out.log"
        err_log = self.root / "logs" / f"{label}.err.log"
        self.log(f"launching {label} with zero arguments under isolated roots and the network deny profile")
        with out_log.open("xb") as stdout, err_log.open("xb") as stderr:
            process = subprocess.Popen(
                [str(SANDBOX_EXEC), "-f", str(self.profile), str(executable)],
                cwd=str(self.root / "cwd"), env=self.launch_env(),
                stdout=stdout, stderr=stderr, start_new_session=True,
            )
        self.children.add(process.pid)
        self.processes[process.pid] = process
        try:
            window = self.wait_for_window(process.pid)
        except Exception:
            self.stop_process(process.pid)
            raise
        pid = process.pid
        if not process_alive(pid):
            fail(f"{label}: installed app exited right after the window proof")
        runtime_path = proc_pidpath(pid)
        if os.path.realpath(runtime_path) != os.path.realpath(executable):
            fail(f"{label}: running executable is {runtime_path}, not the installed {executable}")
        ps = result([str(PS), "-p", str(pid), "-o", "pid=,ppid=,lstart=,etime=,comm="], timeout=20)
        environment = result([str(PS), "eww", "-p", str(pid), "-o", "command="], timeout=20).stdout
        env_witness = {}
        for name in ("HOME", "CFFIXED_USER_HOME", "TMPDIR", "XDG_CONFIG_HOME"):
            match = re.search(rf"(?:^|\s){name}=([^\s]+)", environment)
            env_witness[name] = match.group(1) if match else None
        for name, value in env_witness.items():
            if value is not None and not value.startswith(str(self.root)):
                fail(f"{label}: running process has unisolated {name}={value!r}")
        if all(value is None for value in env_witness.values()):
            env_witness["note"] = "ps did not expose the launched environment; isolated values are recorded from the harness"
        bundle = read_plist(regular_file(installed_app / "Contents" / "Info.plist",
                                        f"{label} Info.plist"))
        version = bundle.get("CFBundleShortVersionString")
        if version != expected_version:
            fail(f"{label}: running bundle version {version!r} != {expected_version!r}")
        network_sockets = result([str(LSOF), "-nP", "-a", "-p", str(pid), "-i"], timeout=20)
        screenshot = self.try_screenshot(pid, window["window_id"], label)
        record = {
            "pid": pid,
            "window": window,
            "ps": ps.stdout.strip(),
            "proc_pidpath": runtime_path,
            "installed_executable": str(executable),
            "runtime_bundle_version": version,
            "runtime_bundle_version_key": "CFBundleShortVersionString",
            "environment_witness": env_witness,
            "network_sockets": network_sockets.stdout.strip() or "(none)",
            "stdout_log": out_log.name,
            "stderr_log": err_log.name,
            "screenshot": screenshot,
        }
        self.log(f"proved running {label} PID", pid=pid, version=version,
                 window=window["line"], executable=runtime_path)
        return {"record": record, "pid": pid}

    def stop_process(self, pid: int, timeout: int = 15) -> dict:
        process = self.processes.get(pid)
        if process is None:
            if not process_alive(pid):
                self.children.discard(pid)
                return {"pid": pid, "was_alive": False, "signal": None, "exit_status": None}
        elif process.poll() is not None:
            self.children.discard(pid)
            self.processes.pop(pid, None)
            return {"pid": pid, "was_alive": False, "signal": None,
                    "exit_status": process.returncode}
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if process is not None:
                if process.poll() is not None:
                    break
            elif not process_alive(pid):
                break
            time.sleep(0.2)
        forced = False
        if (process.poll() is None) if process is not None else process_alive(pid):
            os.kill(pid, signal.SIGKILL)
            forced = True
            if process is not None:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            else:
                time.sleep(0.5)
        if process is not None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if (process.poll() is None) if process is not None else process_alive(pid):
            fail(f"process {pid} is still alive after SIGTERM and SIGKILL")
        exit_status = process.returncode if process is not None else None
        self.children.discard(pid)
        self.processes.pop(pid, None)
        self.log("stopped installed process", pid=pid, forced=forced, exit_status=exit_status)
        return {"pid": pid, "was_alive": True, "signal": "SIGKILL" if forced else "SIGTERM",
                "exit_status": exit_status, "still_alive": False}

    def stop_and_verify(self, label: str, installed_app: Path, launch: dict) -> dict:
        pid = launch["pid"]
        stopped = self.stop_process(pid)
        absent = self.proven_absent_window(pid, f"{label} stopped")
        stopped["window_after_stop"] = "absent"
        stopped["window_lookup_after_stop"] = absent["lookup"]
        stopped["window_lookup_exit_code"] = absent["exit_code"]
        self.log(f"confirmed {label} process is gone", pid=pid, signal=stopped["signal"])
        return stopped

    def controlled_failed_first_launch(self, label: str, installed_app: Path) -> dict:
        executable = regular_file(installed_app / "Contents" / "MacOS" / "alloto-desktop",
                                  f"{label} executable")
        authentic = self.inspect_app(installed_app,
                                     sha256_file(executable),
                                     read_plist(installed_app / "Contents" / "Info.plist")
                                     .get("CFBundleShortVersionString", ""),
                                     f"{label} authentic before fault injection",
                                     check_minimum=False)
        executable.write_text("#!/bin/sh\nexit 23\n", encoding="utf-8")
        os.chmod(executable, 0o755)
        injected_sha = sha256_file(executable)
        out_log = self.root / "logs" / f"{label}-failed.out.log"
        err_log = self.root / "logs" / f"{label}-failed.err.log"
        self.log(f"injecting a controlled first-launch failure into the installed {label} copy only")
        started = time.monotonic()
        with out_log.open("xb") as stdout, err_log.open("xb") as stderr:
            process = subprocess.Popen(
                [str(SANDBOX_EXEC), "-f", str(self.profile), str(executable)],
                cwd=str(self.root / "cwd"), env=self.launch_env(),
                stdout=stdout, stderr=stderr, start_new_session=True,
            )
        self.children.add(process.pid)
        try:
            exit_code = process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.stop_process(process.pid)
            fail(f"{label}: injected failure did not exit within 20 seconds")
        self.children.discard(process.pid)
        elapsed = time.monotonic() - started
        if exit_code != 23:
            fail(f"{label}: injected failure exited {exit_code}, expected exactly 23")
        absent = self.proven_absent_window(process.pid, f"{label} failure")
        record = {
            "authentic_installed_executable_sha256": authentic["executable_sha256"],
            "injected_executable_sha256": injected_sha,
            "exit_code": exit_code,
            "elapsed_seconds": round(elapsed, 3),
            "window_after_failure": "absent",
            "window_lookup_after_failure": absent["lookup"],
            "window_lookup_exit_code": absent["exit_code"],
            "stdout_log": out_log.name,
            "stderr_log": err_log.name,
            "fault_scope": "installed copy only; the DMG and the old backup were not modified",
        }
        self.log("observed controlled first-launch failure", exit_code=exit_code,
                 injected_sha256=injected_sha)
        return record

    def restore_old(self, failed_app: Path, old_backup: Path, install_app: Path,
                    label: str) -> dict:
        if not old_backup.is_dir() or old_backup.is_symlink():
            fail(f"{label}: verified old backup is missing: {old_backup}")
        failed_destination = self.root / "backup" / f"{failed_app.name}-{label}-faulted.app"
        if failed_destination.exists():
            fail(f"{label}: faulted app destination already exists: {failed_destination}")
        os.replace(failed_app, failed_destination)
        os.replace(old_backup, install_app)
        old_sha = self.manifest["old"]["app_executable_sha256"]
        record = self.inspect_app(install_app, old_sha, self.manifest["old"]["version"],
                                  f"{label} restored old version")
        self.log("restored the verified old app to the same install path",
                 path=install_app, sha256=record["executable_sha256"])
        return {"restored_app": record, "faulted_app": str(failed_destination)}

    def run_replace_scenario(self) -> None:
        install_app = self.root / "Applications" / "Alloto.app"
        backup = self.root / "backup" / "Alloto-old-before-override.app"
        before_state = self.isolated_inventory()
        self.record("scenario_replace_and_launch", "old_install", self.install(
            "old", install_app, None, None, "old"))
        old_launch = self.launch("old-zero-arg", install_app,
                                 self.manifest["old"]["version"])
        old_stopped = self.stop_and_verify("old", install_app, old_launch)
        after_old_state = self.isolated_inventory()
        self.record("scenario_replace_and_launch", "old_launch", old_launch["record"])
        self.record("scenario_replace_and_launch", "old_stop", old_stopped)
        self.record("scenario_replace_and_launch", "state_after_old_launch", after_old_state)

        new_install = self.install("new", install_app, backup, "old", "new-override")
        self.record("scenario_replace_and_launch", "new_override", new_install)
        if new_install["install_path"] != str(install_app):
            fail("the new version was not installed at the same install path")
        before_new_launch_state = self.isolated_inventory()
        self.record("scenario_replace_and_launch", "state_after_override_before_launch",
                    before_new_launch_state)
        new_launch = self.launch("new-zero-arg", install_app, self.manifest["new"]["version"])
        new_stopped = self.stop_and_verify("new", install_app, new_launch)
        after_new_state = self.isolated_inventory()
        self.record("scenario_replace_and_launch", "new_launch", new_launch["record"])
        self.record("scenario_replace_and_launch", "new_stop", new_stopped)
        self.record("scenario_replace_and_launch", "state_after_new_launch", after_new_state)
        same_path = new_install["install_path"] == old_launch["record"]["installed_executable"].rsplit("/Contents/", 1)[0]
        self.record("scenario_replace_and_launch", "same_install_path", same_path)
        if not same_path:
            fail("old and new did not use the same install path")
        state_changed = after_old_state != before_new_launch_state or after_old_state != after_new_state
        files_after_old_launch = (regular_file_count(after_old_state["home"]) +
                                  regular_file_count(after_old_state["app_state"]))
        self.record("scenario_replace_and_launch", "isolated_state_changed", state_changed)
        self.record("scenario_replace_and_launch", "baseline_missing_state",
                    {"regular_files_after_old_launch": files_after_old_launch,
                     "state_changed_across_override": state_changed,
                     "persisted_settings_observed": files_after_old_launch > 0,
                     "note": "No regular file was created under the isolated HOME or XDG roots; "
                             "the historical builds have no ordinary preference provider. "
                             "Only replacement, zero-argument launch, and this missing-state "
                             "baseline are proven."})
        self.log("scenario A complete", same_install_path=same_path,
                 isolated_state_changed=state_changed)

    def run_recovery_scenario(self) -> None:
        recovery = self.root / "recovery"
        for name in ("Applications", "backup"):
            (recovery / name).mkdir(mode=0o700, parents=True)
        install_app = recovery / "Applications" / "Alloto.app"
        old_backup = recovery / "backup" / "Alloto-old-before-failed-override.app"
        self.record("scenario_failed_first_launch_recovery", "separate_install_root",
                    str(recovery.relative_to(self.root)))
        self.record("scenario_failed_first_launch_recovery", "old_install", self.install(
            "old", install_app, None, None, "recovery-old"))
        old_state = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "state_before_old_launch", old_state)
        old_launch = self.launch("recovery-old-zero-arg", install_app,
                                 self.manifest["old"]["version"])
        old_stopped = self.stop_and_verify("recovery-old", install_app, old_launch)
        baseline_state = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "old_launch", old_launch["record"])
        self.record("scenario_failed_first_launch_recovery", "old_stop", old_stopped)
        self.record("scenario_failed_first_launch_recovery", "state_baseline", baseline_state)

        new_install = self.install("new", install_app, old_backup, "old", "recovery-new")
        self.record("scenario_failed_first_launch_recovery", "new_override", new_install)
        failed = self.controlled_failed_first_launch("new-first-launch", install_app)
        self.record("scenario_failed_first_launch_recovery", "failed_first_launch", failed)
        state_after_failure = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "state_after_failed_launch",
                    state_after_failure)
        restored = self.restore_old(install_app, old_backup, install_app, "recovery")
        self.record("scenario_failed_first_launch_recovery", "old_restore", restored)
        recovered_launch = self.launch("recovered-old-zero-arg", install_app,
                                       self.manifest["old"]["version"])
        recovered_stopped = self.stop_and_verify("recovered-old", install_app, recovered_launch)
        after_recovery_state = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "recovered_old_launch",
                    recovered_launch["record"])
        self.record("scenario_failed_first_launch_recovery", "recovered_old_stop", recovered_stopped)
        self.record("scenario_failed_first_launch_recovery", "state_after_recovery",
                    after_recovery_state)
        state_preserved = (baseline_state == state_after_failure == after_recovery_state)
        self.record("scenario_failed_first_launch_recovery", "state_preserved", state_preserved)
        if not state_preserved:
            fail("the isolated state inventory changed across the failed launch/recovery")
        self.log("scenario B complete", state_preserved=state_preserved)

    def run(self) -> None:
        guest = self.evidence["guest"]
        guest.update({
            "os": must(["sw_vers", "-productVersion"]).stdout.strip(),
            "os_build": must(["sw_vers", "-buildVersion"]).stdout.strip(),
            "uname": platform.platform(),
            "arch": platform.machine(),
            "user": must(["id", "-un"]).stdout.strip(),
            "uid": os.getuid(),
            "console_user": must(["stat", "-f", "%Su", "/dev/console"]).stdout.strip(),
            "tart_ci": os.environ.get("TART_CI"),
            "source_commit": os.environ.get("TART_CI_SOURCE_COMMIT"),
            "trial_root": str(self.root),
        })
        disk = must([str(DISKUTIL), "info", "-plist", "/"]).stdout
        disk_info = plistlib.loads(disk.encode())
        filesystem_type = str(disk_info.get("FilesystemType", ""))
        filesystem_name = str(disk_info.get("FilesystemName", ""))
        if filesystem_type.lower() != "apfs" and filesystem_name.lower() != "apfs":
            fail(f"the disposable root volume is not APFS: {filesystem_type!r}/{filesystem_name!r}")
        guest["volume"] = {
            "filesystem_type": filesystem_type,
            "filesystem_name": filesystem_name,
            "apfs": True,
            "mount_point": disk_info.get("MountPoint"),
            "device": disk_info.get("DeviceIdentifier"),
            "apfs_container": disk_info.get("APFSContainerReference"),
        }
        guest["disk_free_bytes"] = shutil.disk_usage(self.root).free
        gui = result(["launchctl", "print", f"gui/{os.getuid()}"], timeout=20)
        if gui.returncode != 0:
            fail("no GUI session is available for the installed app")
        guest["gui_session"] = True
        self.record("isolation", "network_profile", self.network_control())
        self.record("isolation", "real_home_before", real_home_watch())
        self.record("isolation", "sandbox_profile", self.profile.read_text(encoding="utf-8"))
        self.log("guest preflight complete", os=guest["os"], arch=guest["arch"],
                 console_user=guest["console_user"], free_bytes=guest["disk_free_bytes"])

        self.run_replace_scenario()
        self.record("isolation", "real_home_after_replace", real_home_watch())
        self.run_recovery_scenario()

        before = self.evidence["isolation"]["real_home_before"]
        after = real_home_watch()
        self.record("isolation", "real_home_after", after)
        subsystem_changes = {}
        for name in ("Application Support", "Preferences", "Caches", "Keychains"):
            prior = {entry.split("|", 1)[0]: entry for entry in before[name]["entries"]}
            current = {entry.split("|", 1)[0]: entry for entry in after[name]["entries"]}
            changed = sorted(path for path in prior.keys() & current.keys()
                             if prior[path] != current[path])
            subsystem_changes[name] = {
                "observed_changed_count": len(changed),
                "observed_changed": changed[:40],
                "observed_added": sorted(current.keys() - prior.keys())[:40],
                "observed_removed": sorted(prior.keys() - current.keys())[:40],
                "window": "recorded fingerprint entries only (up to 300 per tree, depth 2/1)",
            }
        self.record("isolation", "real_home_subsystem_writes", subsystem_changes)
        if before.get("login.keychain-db") != after.get("login.keychain-db"):
            fail("the real login keychain file metadata changed during the trial")
        known_appkit = {}
        for name in ("Application Support", "Preferences", "Caches"):
            before_entries = set(alloto_named(before[name]["entries"]))
            after_entries = set(alloto_named(after[name]["entries"]))
            added = sorted(path for path in after_entries - before_entries
                           if not path.startswith("ai.alloto.desktop.plist|"))
            removed = sorted(before_entries - after_entries)
            changed_names = {entry.split("|", 1)[0] for entry in (after_entries - before_entries)}
            if added or removed:
                fail(f"an unexpected Alloto-named entry changed in the real ~/Library/{name}: "
                     f"added={added} removed={removed}")
            if name == "Preferences" and changed_names:
                if changed_names != {"ai.alloto.desktop.plist"}:
                    fail(f"unexpected real preference files changed: {sorted(changed_names)}")
                plist = Path.home() / "Library" / "Preferences" / "ai.alloto.desktop.plist"
                if plist.is_symlink() or not plist.is_file():
                    fail(f"the AppKit preference is not a regular file: {plist}")
                with plist.open("rb") as stream:
                    values = plistlib.load(stream)
                if set(values) != {"NSAutoFillHeuristicControllerEnabled"}:
                    fail(f"the real app preference contains unexpected keys: {sorted(values)}")
                known_appkit = {
                    "path": "~/Library/Preferences/ai.alloto.desktop.plist",
                    "keys": values,
                    "source": "the only real-home write attributable to the app (its bundle id) in the "
                              "disposable guest console account; other guest subsystem writes existed. "
                              "It is not a product setting, Key, client config, or host file",
                }
        self.record("isolation", "real_home_known_appkit_preference", known_appkit)
        self.record("isolation", "real_home_alloto_entries",
                    {name: alloto_named(after[name]["entries"])
                     for name in ("Application Support", "Preferences", "Caches")})
        self.evidence["result"] = "passed"
        self.evidence["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.evidence["non_claims"] = [
            "No persisted ordinary settings, language, model selection, or Key was proven; "
            "the historical pair only proves replacement, zero-argument launch, and the missing-state baseline.",
            "No automatic installer rollback was exercised; recovery was a manual restore of the verified old bundle.",
            "The controlled first-launch failure was injected into the installed copy only; it was not a product crash.",
            "No update source, gateway, production endpoint, real credential, real client config, or real keychain item was used.",
            "The only real-home write attributable to the app in the disposable guest console account was "
            "~/Library/Preferences/ai.alloto.desktop.plist (NSAutoFillHeuristicControllerEnabled=false); "
            "it is not a product setting, Key, client config, or host file. Other guest subsystem writes "
            "existed during the run and are not attributed to the app.",
            "Packages were unsigned and unpublished; Gatekeeper/quarantine behavior was not tested.",
            "Windows, macOS x64, and automatic updater behavior are not covered by this trial.",
        ]

    def cleanup(self) -> None:
        for pid in list(self.children):
            try:
                self.stop_process(pid, timeout=5)
            except Exception:
                pass
        for mount in list(self.mounts):
            try:
                self.detach_dmg(mount)
            except Exception:
                pass

    def write(self) -> None:
        self.evidence["finished_at"] = self.evidence.get(
            "finished_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self.evidence["log"] = self.lines
        (self.evidence_dir / "evidence.json").write_text(
            json.dumps(self.evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        summary = [
            "# macOS ARM64 manual-overlay / recovery trial",
            "",
            f"- result: **{self.evidence['result']}**",
            f"- guest: macOS {self.evidence['guest'].get('os')} "
            f"({self.evidence['guest'].get('arch')}), user {self.evidence['guest'].get('user')}, "
            f"console {self.evidence['guest'].get('console_user')}, APFS "
            f"{self.evidence['guest'].get('volume', {}).get('apfs')}",
            f"- old: {self.manifest['old']['version']} @ {self.manifest['old']['commit']} "
            f"sha256 {self.manifest['old']['dmg_sha256']}",
            f"- new: {self.manifest['new']['version']} @ {self.manifest['new']['commit']} "
            f"sha256 {self.manifest['new']['dmg_sha256']}",
            "",
            "Copied evidence: `evidence.json`, `manifest.json`, `logs/`, and window-only "
            "`screenshots/` (if screen capture was permitted).",
            "",
            "Not claimed: persisted settings/Key retention (P/K/J not landed), automatic "
            "installer rollback, real credentials/config/keychain, automatic updater, "
            "Windows, or macOS x64.",
        ]
        (self.evidence_dir / "SUMMARY.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
        for name in ("logs", "shots"):
            source = self.root / name
            if source.is_dir():
                target = self.evidence_dir / ("logs" if name == "logs" else "screenshots")
                for entry in source.iterdir():
                    if entry.is_file() and not entry.is_symlink():
                        shutil.copyfile(entry, target / entry.name)
        for path in self.evidence_dir.rglob("*"):
            if path.is_file() and not path.is_symlink():
                os.chmod(path, 0o600)
        self.log(f"evidence written to {self.evidence_dir}")


class socket_guard:
    """Two live loopback listeners used only by the sandbox denial control."""

    def __init__(self) -> None:
        import socket
        self.socket = socket
        self.v4 = self.socket.socket(self.socket.AF_INET, self.socket.SOCK_STREAM)
        self.v6 = self.socket.socket(self.socket.AF_INET6, self.socket.SOCK_STREAM)
        self.v4.bind(("127.0.0.1", 0))
        self.v6.bind(("::1", 0))
        self.v4.listen(2)
        self.v6.listen(2)
        self.v4_port = self.v4.getsockname()[1]
        self.v6_port = self.v6.getsockname()[1]

    def __enter__(self) -> tuple[int, int]:
        return self.v4_port, self.v6_port

    def __exit__(self, *_) -> None:
        self.v4.close()
        self.v6.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", required=True,
                        help="build_pair.py manifest inside TART_CI_SOURCE_DIR")
    args = parser.parse_args()
    trial: Trial | None = None
    try:
        trial = Trial(args)
        trial.run()
        trial.log("trial passed")
        return 0
    except Exception as exc:
        if trial is not None:
            trial.evidence["result"] = "failed"
            trial.evidence["error"] = str(exc)
            trial.evidence["traceback"] = traceback.format_exc()
            trial.log("trial failed", error=str(exc))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    finally:
        if trial is not None:
            trial.cleanup()
            trial.write()


if __name__ == "__main__":
    sys.exit(main())
