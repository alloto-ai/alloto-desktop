#!/usr/bin/env python3
"""Prepare one synthetic baseline and observe one in-place update case.

The harness never performs the update, the restore, or the new-version
readiness. It only:

* copies the verified old build into an isolated Applications root before the
  trigger and proves that installed old bundle once,
* serves one literal loopback fixture and launches the installed old app with
  zero arguments and the proposed case variables, which is the user-like
  trigger,
* observes the running product externally through ``proc_pidpath``, the
  installed bundle's Info.plist, the executable SHA-256, ``ps`` liveness, and
  the PID-owned layer-0 window,
* records old/new identity and timings, then stops the fixture and any process
  it launched; it never swaps, restores, rolls back, or launches the new build
  itself.

Cases:

* ``ready``: the new version must appear at the same installed path, be live,
  own one window, and replace the old process identity.
* ``no-ready``: the candidate must be installed, must never paint a ready
  window, and the old version must be externally proven at the same path again
  within the product helper's 30 s no-ready budget plus relaunch slack.
* ``tampered``: the exact signed catalog is served but the artifact body is
  altered by one byte; the installed old version must remain byte-identical,
  live, and windowed, with no new version or digest ever observed.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import plistlib
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fixture import FixtureServer  # noqa: E402

INSTALLED_APP = Path("Applications") / "Alloto.app"
EXECUTABLE = INSTALLED_APP / "Contents" / "MacOS" / "alloto-desktop"
INFO_PLIST = INSTALLED_APP / "Contents" / "Info.plist"
WINDOW_HELPER = Path("scripts") / "release" / "macos-window-id.swift"
MINIMUM_CHECK = Path("scripts") / "check-macos-minimum.sh"
CASE_ROOT_ENV = "ALLOTO_UPDATE_TEST_ROOT"
CASE_PORT_ENV = "ALLOTO_UPDATE_TEST_PORT"
CASE_VALUE_ENV = "ALLOTO_UPDATE_TEST_CASE"
CASE_VALUES = ("ready", "no-ready", "tampered")
MACHO_ARCH = "x86_64"
BUNDLE_IDENTIFIER = "ai.alloto.desktop"
MINIMUM_SYSTEM = "12.0"
SAMPLE_INTERVAL = 0.4
OLD_BASELINE_TIMEOUT = 30
READY_TIMEOUT = 150
NO_READY_HELPER_BUDGET = 30
NO_READY_RECOVERY_SLACK = 5
NO_READY_TIMEOUT = 180
TAMPER_ARTIFACT_DEADLINE = 30
TAMPER_HOLD = 25

_libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
_proc_pidpath = _libsystem.proc_pidpath
_proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
_proc_pidpath.restype = ctypes.c_int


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


def process_snapshot() -> list[dict]:
    completed = subprocess.run(
        ["/bin/ps", "-axo", "pid=,lstart=,stat="],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env=dict(os.environ, LC_ALL="C"),
    )
    if completed.returncode != 0:
        fail(f"ps failed: {completed.stderr[-500:]}")
    processes: list[dict] = []
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) != 7:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        start_text = " ".join(parts[1:6])
        try:
            started = time.mktime(time.strptime(start_text, "%a %b %d %H:%M:%S %Y"))
        except ValueError:
            continue
        processes.append(
            {
                "pid": pid,
                "started": started,
                "alive": not parts[6].startswith("Z"),
                "stat": parts[6],
            }
        )
    return processes


def pids_at(executable: Path) -> list[dict]:
    resolved = executable.resolve(strict=False)
    found: list[dict] = []
    for process in process_snapshot():
        runtime = proc_pidpath(process["pid"])
        if runtime is None:
            continue
        try:
            runtime_path = Path(runtime).resolve(strict=False)
        except OSError:
            continue
        if runtime_path == resolved:
            found.append(process)
    return found


def bundle_state(app: Path, digest_cache: dict) -> dict | None:
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    info_path = app / "Contents" / "Info.plist"
    try:
        if app.is_symlink() or not app.is_dir():
            return None
        if executable.is_symlink() or not executable.is_file():
            return None
        metadata = executable.stat()
        with info_path.open("rb") as stream:
            info = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException):
        return None
    cache_key = (metadata.st_ino, metadata.st_mtime_ns, metadata.st_size)
    digest = digest_cache.get(cache_key)
    if digest is None:
        digest = sha256_file(executable)
        digest_cache[cache_key] = digest
    return {
        "version": info.get("CFBundleShortVersionString"),
        "sha256": digest,
        "size": metadata.st_size,
        "mtime_ns": metadata.st_mtime_ns,
    }


def inspect_static(app: Path, expected_version: str, expected_sha: str, repo: Path) -> dict:
    if app.is_symlink() or not app.is_dir():
        fail(f"installed app bundle is missing or a symlink: {app}")
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    info_path = app / "Contents" / "Info.plist"
    if executable.is_symlink() or not executable.is_file():
        fail(f"installed executable is missing or not a regular file: {executable}")
    if info_path.is_symlink() or not info_path.is_file():
        fail(f"installed Info.plist is missing or not a regular file: {info_path}")
    with info_path.open("rb") as stream:
        info = plistlib.load(stream)
    digest = sha256_file(executable)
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
    )
    if architectures.returncode != 0 or architectures.stdout.split() != [MACHO_ARCH]:
        fail(f"installed executable is not only {MACHO_ARCH}: {architectures.stdout!r}")
    minimum = subprocess.run(
        ["/bin/bash", str(repo / MINIMUM_CHECK), str(executable)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if minimum.returncode != 0:
        fail(f"installed executable failed the macOS minimum check: {minimum.stderr[-1000:]}")
    return {
        "app": str(app),
        "executable": str(executable),
        "executable_sha256": digest,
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
    source = repo / WINDOW_HELPER
    if source.is_symlink() or not source.is_file():
        fail(f"window helper source is missing: {source}")
    completed = subprocess.run(
        ["/usr/bin/xcrun", "swiftc", "-O", "-o", str(destination), str(source)],
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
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
        env=dict(os.environ, LC_ALL="C"),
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


def launch_environment(case_root: Path) -> dict[str, str]:
    env = os.environ.copy()
    home = case_root / "home"
    tmp = case_root / "tmp"
    env["HOME"] = str(home)
    env["TMPDIR"] = str(tmp)
    env["TMP"] = str(tmp)
    env["TEMP"] = str(tmp)
    env["XDG_CONFIG_HOME"] = str(case_root / "config")
    env["XDG_CACHE_HOME"] = str(case_root / "cache")
    env["XDG_DATA_HOME"] = str(case_root / "data")
    env["XDG_STATE_HOME"] = str(case_root / "state")
    for name in (CASE_ROOT_ENV, CASE_PORT_ENV, CASE_VALUE_ENV):
        env.pop(name, None)
    return env


def launch_installed(installed_app: Path, case_root: Path, env: dict[str, str], label: str) -> int:
    executable = installed_app / "Contents" / "MacOS" / "alloto-desktop"
    if executable.is_symlink() or not executable.is_file():
        fail(f"installed executable is missing: {executable}")
    log_path = case_root / "logs" / f"{label}.log"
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
    return process.pid


def stop_pids_at(executable: Path, *, timeout: int = 10) -> list[dict]:
    stopped: list[dict] = []
    for process in pids_at(executable):
        if not process["alive"]:
            continue
        try:
            os.kill(process["pid"], signal.SIGTERM)
            stopped.append({"pid": process["pid"], "signal": "TERM"})
        except ProcessLookupError:
            continue
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = [process for process in pids_at(executable) if process["alive"]]
        if not remaining:
            break
        time.sleep(0.2)
    for process in pids_at(executable):
        if process["alive"]:
            try:
                os.kill(process["pid"], signal.SIGKILL)
                stopped.append({"pid": process["pid"], "signal": "KILL"})
            except ProcessLookupError:
                pass
    return stopped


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
    case_root = require_case_root(args.case_root)
    if (case_root / "Applications").exists() or (case_root / "Applications").is_symlink():
        fail("baseline requires an empty case root without Applications")
    prepare_case_directories(case_root)
    manifest = load_json(args.manifest)
    old = manifest.get("old", {})
    old_app = Path(old.get("app", ""))
    expected_version = old.get("version")
    expected_sha = old.get("bundle", {}).get("executable_sha256")
    if not old_app.is_dir() or old_app.is_symlink():
        fail(f"old app bundle from the build manifest is missing: {old_app}")
    if not isinstance(expected_version, str) or not isinstance(expected_sha, str):
        fail("build manifest old version or executable digest is missing")

    installed_app = case_root / INSTALLED_APP
    completed = subprocess.run(
        ["/usr/bin/ditto", "--rsrc", "--extattr", "--acl", str(old_app), str(installed_app)],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    if completed.returncode != 0:
        fail(f"copying the verified old baseline failed: {completed.stderr[-1000:]}")
    inspected = inspect_static(installed_app, expected_version, expected_sha, args.repo)

    env = launch_environment(case_root)
    helper = compile_window_helper(args.repo, case_root)
    executable = installed_app / "Contents" / "MacOS" / "alloto-desktop"
    pid = launch_installed(installed_app, case_root, env, "baseline")
    deadline = time.monotonic() + OLD_BASELINE_TIMEOUT
    proven: dict | None = None
    try:
        while time.monotonic() < deadline:
            processes = [process for process in pids_at(executable) if process["alive"]]
            for process in processes:
                window = window_for(helper, process["pid"])
                if window is not None:
                    proven = {
                        "pid": process["pid"],
                        "started": process["started"],
                        "stat": process["stat"],
                        "window": window,
                    }
                    break
            if proven is not None:
                break
            time.sleep(SAMPLE_INTERVAL)
        if proven is None:
            raise ObserveError("the installed old baseline never painted an attributable window")
        time.sleep(1.0)
        live = [process for process in pids_at(executable) if process["alive"]]
        if not any(process["pid"] == proven["pid"] for process in live):
            raise ObserveError("the installed old baseline did not stay live")
        if window_for(helper, proven["pid"]) is None:
            raise ObserveError("the installed old baseline window disappeared")
    finally:
        stopped = stop_pids_at(executable)
        if any(process["alive"] for process in pids_at(executable)):
            raise ObserveError("a baseline process is still live after cleanup")
    record = {
        "schema": "alloto-mac-inplace-intel-proof-baseline/v1",
        "commit": manifest.get("commit"),
        "case_root": str(case_root),
        "installed_app": str(installed_app),
        "installed": inspected,
        "launch_pid": pid,
        "proven": proven,
        "stopped": stopped,
        "prepared_at": time.time(),
    }
    path = case_root / "baseline.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    print(
        f"baseline=proven version={inspected['bundle_short_version']} "
        f"pid={proven['pid']} window={proven['window']['number']} "
        f"sha256={inspected['executable_sha256']}",
        flush=True,
    )
    return 0


def is_new_process(process: dict, old_pid: int | None, old_started: float | None) -> bool:
    if old_pid is None or old_started is None:
        return False
    return process["pid"] != old_pid or process["started"] > old_started + 1.0


def run_case(args: argparse.Namespace) -> int:
    case_root = require_case_root(args.case_root)
    baseline_record = load_json(case_root / "baseline.json")
    manifest = load_json(args.manifest)
    fixture_record = load_json(args.fixture_root / "fixture.json")
    new = manifest.get("new", {})
    new_version = new.get("version")
    new_sha = new.get("bundle", {}).get("executable_sha256")
    old_version = baseline_record["installed"]["bundle_short_version"]
    old_sha = baseline_record["installed"]["executable_sha256"]
    if not isinstance(new_version, str) or not isinstance(new_sha, str):
        fail("build manifest new version or executable digest is missing")
    if fixture_record.get("version") != new_version:
        fail("fixture version does not match the new build manifest")
    if fixture_record.get("archive", {}).get("sha256") != new.get("archive", {}).get("sha256"):
        fail("fixture archive digest does not match the new build manifest")
    if fixture_record.get("archive", {}).get("size") != new.get("archive", {}).get("size"):
        fail("fixture archive size does not match the new build manifest")

    installed_app = case_root / INSTALLED_APP
    executable = installed_app / "Contents" / "MacOS" / "alloto-desktop"
    before = inspect_static(installed_app, old_version, old_sha, args.repo)
    if any(process["alive"] for process in pids_at(executable)):
        fail("an app process is already live before the trigger")

    catalog_envelope = Path(fixture_record["catalog"]["envelope_path"]).read_bytes()
    artifact_path = Path(fixture_record["archive"]["path"])
    artifact = artifact_path.read_bytes()
    if sha256_file(artifact_path) != fixture_record["archive"]["sha256"]:
        fail("fixture archive bytes changed after signing")
    request_log = case_root / "logs" / "fixture-requests.jsonl"
    helper = compile_window_helper(args.repo, case_root)
    env = launch_environment(case_root)
    required_context = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "macOS",
        "RUNNER_ARCH": "X64",
        "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
    }
    for name, expected in required_context.items():
        if env.get(name) != expected:
            fail(f"the runner context is not positive: {name}={env.get(name)!r}, expected {expected!r}")

    server = FixtureServer(
        catalog_envelope=catalog_envelope,
        artifact=artifact,
        artifact_path=fixture_record["artifact_path"],
        case=args.case,
        request_log=request_log,
    )
    port = server.start()
    env[CASE_ROOT_ENV] = str(case_root)
    env[CASE_PORT_ENV] = str(port)
    env[CASE_VALUE_ENV] = args.case

    digest_cache: dict = {}
    verdict: dict = {
        "schema": "alloto-mac-inplace-intel-proof-verdict/v1",
        "case": args.case,
        "commit": manifest.get("commit"),
        "case_root": str(case_root),
        "fixture_port": port,
        "expected_old": {"version": old_version, "sha256": old_sha},
        "expected_new": {"version": new_version, "sha256": new_sha},
        "before": before,
        "checks": {},
        "samples": {},
        "timings": {},
        "passed": False,
        "reason": "not evaluated",
    }
    samples_path = case_root / "samples.jsonl"
    trigger_at = time.time()
    verdict["trigger_at"] = trigger_at
    trigger_pid = launch_installed(installed_app, case_root, env, f"trigger-{args.case}")
    verdict["trigger_pid"] = trigger_pid
    old_pid: int | None = trigger_pid
    old_started: float | None = trigger_at
    old_start_captured = False
    candidate_seen = False
    new_ready = False
    candidate_at: float | None = None
    new_state_at: float | None = None
    readiness_at: float | None = None
    recovery_at: float | None = None
    last_signature: tuple | None = None
    samples = 0
    stop_reason = "timeout"
    final_state: dict | None = None
    final_processes: list[dict] = []
    final_windows: list[dict] = []
    stopped: list[dict] = []

    try:
        with samples_path.open("w", encoding="utf-8") as sample_stream:
            deadline = time.monotonic() + {
                "ready": READY_TIMEOUT,
                "no-ready": NO_READY_TIMEOUT,
                "tampered": TAMPER_ARTIFACT_DEADLINE + TAMPER_HOLD,
            }[args.case]
            while time.monotonic() < deadline:
                now = time.time()
                state = bundle_state(installed_app, digest_cache)
                processes = pids_at(executable)
                if old_pid == trigger_pid and not old_start_captured:
                    for process in processes:
                        if process["pid"] == trigger_pid:
                            old_started = process["started"]
                            old_start_captured = True
                            break
                process_records = []
                for process in processes:
                    window = window_for(helper, process["pid"]) if process["alive"] else None
                    process_records.append(
                        {
                            "pid": process["pid"],
                            "started": process["started"],
                            "alive": process["alive"],
                            "stat": process["stat"],
                            "new": is_new_process(process, old_pid, old_started),
                            "window": window,
                        }
                    )
                signature = (
                    None if state is None else (state["version"], state["sha256"]),
                    tuple(
                        sorted(
                            (
                                record["pid"],
                                record["alive"],
                                record["new"],
                                None if record["window"] is None else record["window"]["number"],
                            )
                            for record in process_records
                        )
                    ),
                )
                if signature != last_signature:
                    sample_stream.write(
                        json.dumps(
                            {
                                "at": round(now - trigger_at, 3),
                                "bundle": state,
                                "processes": process_records,
                            },
                            separators=(",", ":"),
                        )
                        + "\n"
                    )
                    sample_stream.flush()
                    last_signature = signature
                samples += 1

                counts = server.snapshot_counts()
                artifact_at = server.first_artifact_at
                if artifact_at is not None and "artifact_request" not in verdict["timings"]:
                    verdict["timings"]["artifact_request"] = round(artifact_at - trigger_at, 3)

                state_is_new = bool(
                    state is not None
                    and state["sha256"] == new_sha
                    and state["version"] == new_version
                )
                if state_is_new:
                    if new_state_at is None:
                        new_state_at = now
                    if not candidate_seen:
                        candidate_seen = True
                        candidate_at = now
                        verdict["timings"]["candidate_seen"] = round(now - trigger_at, 3)
                else:
                    new_state_at = None

                if args.case == "tampered":
                    if state_is_new:
                        verdict["reason"] = (
                            "tampered bytes were installed: the new version or digest appeared"
                        )
                        stop_reason = "failed"
                        break
                    if artifact_at is None and now - trigger_at > TAMPER_ARTIFACT_DEADLINE:
                        verdict["reason"] = "the app never requested the tampered artifact"
                        stop_reason = "failed"
                        break
                    if artifact_at is not None and now - artifact_at >= TAMPER_HOLD:
                        stop_reason = "complete"
                        break
                elif args.case == "ready":
                    ready = []
                    if state_is_new and new_state_at is not None and now - new_state_at >= 1.0:
                        ready = [
                            record
                            for record in process_records
                            if record["alive"] and record["window"] is not None
                        ]
                    if ready:
                        if readiness_at is None:
                            readiness_at = now
                        elif now - readiness_at >= 1.0:
                            verdict["timings"]["new_ready"] = round(now - trigger_at, 3)
                            stop_reason = "complete"
                            break
                    else:
                        readiness_at = None
                elif args.case == "no-ready":
                    if state_is_new and any(
                        record["alive"]
                        and record["window"] is not None
                        and (record["new"] or record["pid"] != old_pid)
                        for record in process_records
                    ):
                        new_ready = True
                        verdict["reason"] = (
                            "the new version painted a ready window during the no-ready case"
                        )
                        stop_reason = "failed"
                        break
                    if (
                        candidate_seen
                        and state is not None
                        and state["sha256"] == old_sha
                        and state["version"] == old_version
                        and any(
                            record["alive"] and record["window"] is not None
                            for record in process_records
                        )
                    ):
                        recovery_at = now
                        verdict["timings"]["recovery"] = round(now - trigger_at, 3)
                        stop_reason = "complete"
                        break

                time.sleep(SAMPLE_INTERVAL)

            final_state = bundle_state(installed_app, digest_cache)
            final_processes = pids_at(executable)
            for process in final_processes:
                if process["alive"]:
                    window = window_for(helper, process["pid"])
                    if window is not None:
                        final_windows.append({"pid": process["pid"], "window": window})
    except Exception as error:
        verdict["reason"] = f"observation error: {error}"
        stop_reason = "failed"
    finally:
        server.stop()
        stopped = stop_pids_at(executable)
        verdict["cleanup"] = {
            "stopped": stopped,
            "remaining": [
                {"pid": process["pid"], "alive": process["alive"]}
                for process in pids_at(executable)
            ],
        }

    verdict["final_bundle"] = final_state
    verdict["final_processes"] = [
        {
            "pid": process["pid"],
            "started": process["started"],
            "alive": process["alive"],
            "new": is_new_process(process, old_pid, old_started),
        }
        for process in final_processes
    ]
    verdict["final_windows"] = final_windows
    verdict["samples"] = {"drawn": samples, "stop_reason": stop_reason}
    counts = server.snapshot_counts()
    verdict["requests"] = counts
    verdict["checks"]["old_baseline"] = before["executable_sha256"] == old_sha
    verdict["checks"]["catalog_requested"] = counts["catalog"] >= 1
    verdict["checks"]["artifact_requested"] = counts["artifact"] >= 1
    if old_pid is not None:
        verdict["old_identity"] = {"pid": old_pid, "started": old_started}
    verdict["candidate_seen"] = candidate_seen

    passed = False
    final_window_pids = {item["pid"] for item in final_windows}
    if args.case == "ready":
        new_windowed = any(
            process["alive"] and process["pid"] in final_window_pids
            for process in final_processes
        )
        old_visible = any(
            process["pid"] == old_pid and process["alive"] and not process["new"]
            for process in final_processes
        )
        passed = bool(
            stop_reason == "complete"
            and final_state is not None
            and final_state["sha256"] == new_sha
            and final_state["version"] == new_version
            and new_windowed
            and not old_visible
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the new version did not end up live and windowed at the same installed path "
                "with the old process gone"
            )
    elif args.case == "no-ready":
        within_budget = (
            recovery_at is not None
            and candidate_at is not None
            and recovery_at - candidate_at <= NO_READY_HELPER_BUDGET + NO_READY_RECOVERY_SLACK
        )
        if recovery_at is not None and candidate_at is not None:
            verdict["timings"]["recovery_after_candidate"] = round(recovery_at - candidate_at, 3)
        old_windowed = any(
            process["alive"] and process["pid"] in final_window_pids
            for process in final_processes
        )
        passed = bool(
            stop_reason == "complete"
            and candidate_seen
            and not new_ready
            and final_state is not None
            and final_state["sha256"] == old_sha
            and final_state["version"] == old_version
            and old_windowed
            and within_budget
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the old version was not externally proven again within the "
                f"{NO_READY_HELPER_BUDGET}s product no-ready budget plus "
                f"{NO_READY_RECOVERY_SLACK}s relaunch slack"
            )
        elif passed:
            verdict["timings"]["no_ready_helper_budget"] = NO_READY_HELPER_BUDGET
    elif args.case == "tampered":
        old_windowed = any(
            process["alive"] and process["pid"] in final_window_pids
            for process in final_processes
        )
        passed = bool(
            stop_reason == "complete"
            and final_state is not None
            and final_state["sha256"] == old_sha
            and final_state["version"] == old_version
            and old_windowed
            and counts["artifact"] >= 1
        )
        if not passed and verdict["reason"] == "not evaluated":
            verdict["reason"] = (
                "the installed old version did not remain byte-identical, live, and windowed "
                "after the altered artifact was served"
            )

    verdict["passed"] = passed
    verdict["completed_at"] = time.time()
    write_verdict(case_root, verdict)
    print(
        f"case={args.case} result={'PASS' if passed else 'FAIL'} "
        f"reason={verdict['reason']} catalog={counts['catalog']} artifact={counts['artifact']}",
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
        counts = verdict.get("requests", {})
        windows = verdict.get("final_windows", [])
        window_text = ", ".join(
            f"pid {item['pid']} window {item['window']['number']}" for item in windows
        ) or "none"
        actual = verdict.get("final_bundle") or {}
        old_identity = verdict.get("old_identity") or {}
        final_pids = [
            str(process.get("pid"))
            for process in verdict.get("final_processes", [])
            if process.get("alive")
        ]
        identity = (
            f"expected old {old.get('version')} `{old.get('sha256')}` "
            f"(trigger pid {old_identity.get('pid')}) → expected new {new.get('version')} "
            f"`{new.get('sha256')}`; final {actual.get('version')} `{actual.get('sha256')}` "
            f"at live pids {', '.join(final_pids) or 'none'}"
        )
        lines.append(
            f"- `{case}`: **{status}** — {identity}; catalog={counts.get('catalog', 0)} "
            f"artifact={counts.get('artifact', 0)}; final window: {window_text}; "
            f"reason: {verdict.get('reason')}"
        )
        timings = verdict.get("timings", {})
        if timings:
            lines.append(
                "  timings: "
                + ", ".join(f"{key}={value}s" for key, value in sorted(timings.items()))
            )
    print("\n".join(lines))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser("baseline", help="install and prove the old baseline")
    baseline_parser.add_argument("--repo", type=Path, required=True)
    baseline_parser.add_argument("--manifest", type=Path, required=True)
    baseline_parser.add_argument("--case-root", type=Path, required=True)
    baseline_parser.set_defaults(function=baseline)

    run_parser = subparsers.add_parser("run", help="trigger one case and observe it")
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
