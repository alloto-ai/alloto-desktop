#!/usr/bin/env python3
"""Run the Windows two-version overlay trial (Windows item 6). Windows only.

The trial installs a real old NSIS package, launches the installed executable as
the ordinary visible window (zero arguments, never the probe), seeds a clearly
synthetic settings file in the planned native data layout, terminates the old
process by exact PID, applies the new NSIS package over the same install path,
and launches the new ordinary visible window. It records raw observations; the
companion ``overlay_contract.py`` re-derives every expectation and decides.

Safety rules enforced before any write:

* only a native Windows process runs it (``os.name == "nt"``);
* only the approved disposable hosted lane runs it: ``GITHUB_ACTIONS=true``,
  ``RUNNER_ENVIRONMENT=github-hosted`` and a non-empty ``RUNNER_TEMP`` are
  required before any account state is looked up or any install runs;
* the observation output is confined to a fresh, empty directory below the
  runner temp root and created exclusively; a caller-supplied path can never
  overwrite an existing file or follow a symlink/reparse point;
* both installers and the manifest must stay below the runner temp root, and
  their digests/PE architecture must match the two-version manifest before any
  install;
* the explicit reviewed SHA must equal the runner ``GITHUB_SHA``, come from
  ``alloto-ai/alloto-desktop`` on trusted main or the approved parallel branch,
  and be the checked-out HEAD; a manifest's self-reported refs are never enough;
* refuse if ``AllotoData``, the default install root, either Alloto HKCU key, a
  native Start Menu destination, or a redirected component already exists. The
  NSIS template writes a Start Menu shortcut even with ``/NS``;
* refuse if any running process image is the packaged ``alloto-desktop.exe``, or
  the process list cannot be read, before the old install and again before the
  overlay. The NSIS template may terminate a matching image by executable name,
  so the harness observes and refuses; it never kills an arbitrary process;
* require the exact old launched PID to be confirmed stopped before the overlay
  runs, and refuse the overlay when that stop is uncertain;
* never set ``LOCALAPPDATA`` to fake isolation. The native known folder is read
  with ``SHGetKnownFolderPath(FOLDERID_LocalAppData)``;
* never pass ``/R`` or ``/D=`` to either installer; the overlay is a same-path
  normal install. The app is started only as the ordinary zero-argument process
  and stopped by exact PID;
* the synthetic settings file is the planned native data-layout file, not real
  user data. Neither build has an ordinary Windows preferences provider, so the
  trial reports file survival only, never app-level settings.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as contract  # noqa: E402
import overlay_contract as overlay  # noqa: E402
import run_native_trial as trial  # noqa: E402

REPO_ROOT = Path(__file__).absolute().parents[4]
SCHEMA = overlay.SCHEMA
TARGETS = trial.TARGETS
LAUNCH_TIMEOUT_SECONDS = overlay.LAUNCH_TIMEOUT_SECONDS


class TrialRefused(RuntimeError):
    """A precondition failed; nothing may be changed on this host."""


class WindowsOverlayBackend(trial.WindowsBackend):
    """Windows side effects for the overlay trial, on top of the shared backend."""

    def __init__(self, cargo_home: Path | None = None) -> None:
        super().__init__(cargo_home)
        self._processes: dict[int, subprocess.Popen[bytes]] = {}

    def create_settings(self, settings_path: str, payload: bytes) -> None:
        path = Path(settings_path)
        path.parent.mkdir(mode=0o700, parents=True)
        with path.open("xb") as stream:
            stream.write(payload)

    def snapshot_file(self, path: str) -> dict[str, Any]:
        candidate = Path(path)
        if not candidate.is_file():
            return {"exists": False, "sha256": None, "bytes": None}
        raw = candidate.read_bytes()
        return {
            "exists": True,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }

    def file_sha256(self, path: str) -> str | None:
        candidate = Path(path)
        return trial.sha256_file(candidate) if candidate.is_file() else None

    def snapshot_install_files(self, root: str) -> dict[str, Any]:
        snapshot = super().snapshot_install_files(root)
        app = Path(root) / "alloto-desktop.exe"
        snapshot["app_exe_pe_machine"] = overlay.pe_arch(app) if app.is_file() else None
        return snapshot

    def pe_arch(self, path: str) -> str | None:
        return overlay.pe_arch(Path(path))

    def start_ordinary(self, exe_path: str) -> dict[str, Any]:
        process = subprocess.Popen(
            [exe_path],
            cwd=str(Path(exe_path).parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._processes[process.pid] = process
        return {"pid": process.pid}

    def _visible_windows(self, pid: int) -> list[dict[str, Any]]:
        if os.name != "nt":  # pragma: no cover - main() refuses non-Windows first
            raise TrialRefused("visible-window enumeration requires native Windows")
        import ctypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        found: list[dict[str, Any]] = []
        callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def visit(hwnd: int, _lparam: int) -> bool:
            window_pid = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(window_pid))
            if window_pid.value != pid or not user32.IsWindowVisible(ctypes.c_void_p(hwnd)):
                return True
            length = user32.GetWindowTextLengthW(ctypes.c_void_p(hwnd))
            buffer = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(ctypes.c_void_p(hwnd), buffer, length + 1)
            found.append(
                {
                    "hwnd": int(hwnd),
                    "pid": int(window_pid.value),
                    "title": buffer.value,
                    "visible": True,
                }
            )
            return True

        user32.EnumWindows(callback_type(visit), 0)
        return found

    def wait_visible_window(self, pid: int, timeout_seconds: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            windows = self._visible_windows(pid)
            match = next(
                (
                    window
                    for window in windows
                    if window["title"] == overlay.ORDINARY_WINDOW_TITLE
                ),
                None,
            )
            if match is not None:
                return {"found": True, **match}
            self.sleep(0.25)
        return {"found": False, "hwnd": None, "pid": pid, "title": None, "visible": False}

    def stop_ordinary(self, pid: int) -> dict[str, Any]:
        process = self._processes.pop(pid, None)
        if process is None:
            return {"terminated": False, "exit_code": None}
        terminated = False
        exit_code = process.poll()
        if exit_code is None:
            process.terminate()
            try:
                exit_code = process.wait(timeout=30)
                terminated = True
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    exit_code = process.wait(timeout=30)
                    terminated = True
                except subprocess.TimeoutExpired:
                    terminated = False
        else:
            terminated = True
        return {"terminated": terminated, "exit_code": exit_code}

    def matching_processes(self) -> list[dict[str, Any]] | None:
        """Observe, never mutate: running images named like the packaged app.

        Returns ``None`` when the process list cannot be read, which the trial
        treats as an uncertain host and refuses, because the NSIS template may
        terminate a matching instance by executable name on its own.
        """
        if os.name != "nt":  # pragma: no cover - main() refuses non-Windows first
            raise TrialRefused("process enumeration requires native Windows")
        import ctypes
        from ctypes import wintypes

        ERROR_NO_MORE_FILES = 18

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snapshot or snapshot == wintypes.HANDLE(-1).value:
            return None
        matches: list[dict[str, Any]] = []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
                return None
            while True:
                image = entry.szExeFile
                if overlay.process_image_matches(image):
                    matches.append({"pid": int(entry.th32ProcessID), "image": image})
                ctypes.set_last_error(0)
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    return matches if ctypes.get_last_error() == ERROR_NO_MORE_FILES else None
        except OSError:
            return None
        finally:
            kernel32.CloseHandle(snapshot)


def _load_manifest(
    path: Path, target: str, temp_root: Path, reviewed_sha: str
) -> dict[str, Any]:
    trial.confined_scratch_path(path, temp_root)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TrialRefused(f"cannot read the two-version manifest {path}: {exc}") from exc
    errors = overlay.build_errors(manifest, target, reviewed_sha=reviewed_sha)
    if errors:
        raise TrialRefused("; ".join(errors))
    return manifest


def _verify_side_files(manifest: dict[str, Any], temp_root: Path) -> None:
    for label in ("old", "new"):
        side = manifest[label]
        installer = Path(side["installer"]["path"])
        staged = Path(side["staged_binary"]["path"])
        for path in (installer, staged):
            trial.confined_scratch_path(path, temp_root)
            if path.is_symlink() or not path.is_file():
                raise TrialRefused(f"{label}: expected a regular file at {path}")
        if trial.sha256_file(installer) != side["installer"]["sha256"]:
            raise TrialRefused(f"{label}: installer digest changed after the build manifest")
        if trial.sha256_file(staged) != side["staged_binary"]["sha256"]:
            raise TrialRefused(f"{label}: staged executable digest changed after the manifest")
        if overlay.pe_arch(staged) != manifest["arch"]:
            raise TrialRefused(
                f"{label}: staged executable PE architecture does not match {manifest['arch']!r}"
            )


def _launch(
    backend: Any,
    label: str,
    root: str,
    timeout_seconds: float,
) -> dict[str, Any]:
    exe_path = str(contract.join_windows(contract.parse_windows_path(root, label), "alloto-desktop.exe"))
    launch: dict[str, Any] = {
        "pid": None,
        "exe_path": exe_path,
        "exe_sha256": backend.file_sha256(exe_path),
        "exe_pe_machine": backend.pe_arch(exe_path),
        "ordinary": True,
        "probe": False,
    }
    handle = backend.start_ordinary(exe_path)
    launch["pid"] = handle.get("pid")
    launch["visible_window"] = backend.wait_visible_window(
        handle.get("pid"), timeout_seconds
    )
    launch["stop"] = backend.stop_ordinary(handle.get("pid"))
    return launch


def run_overlay(
    repo_root: Path,
    target: str,
    manifest_path: Path,
    observation_path: Path,
    backend: Any,
    *,
    reviewed_sha: str,
) -> tuple[dict[str, Any], list[str]]:
    if target not in TARGETS:
        raise TrialRefused(f"target must be one of {TARGETS}, got {target!r}")
    runner_errors = trial.hosted_runner_errors()
    if runner_errors:
        raise TrialRefused("; ".join(runner_errors))
    binding = overlay.dispatch_binding_errors(
        reviewed_sha, os.environ, head=overlay.git_head(repo_root)
    )
    if binding:
        raise TrialRefused("; ".join(binding))
    observation_path = trial.prepare_observation_path(Path(observation_path), create=False)
    temp_root = trial._observation_temp_root()

    config = trial.read_config(repo_root)
    known_raw = backend.resolve_known_folder()
    known = contract.parse_windows_path(known_raw, "native FOLDERID_LocalAppData")
    manifest = _load_manifest(Path(manifest_path), target, temp_root, reviewed_sha)
    _verify_side_files(manifest, temp_root)
    env_raw = backend.env_local_appdata()
    observation_path = trial.prepare_observation_path(Path(observation_path))

    default_root, data_root = contract.derive_roots(known, config["productName"])
    data_parent = data_root.parent
    settings_path = contract.join_windows(data_root, overlay.SETTINGS_FILE_NAME)
    if contract.paths_overlap(default_root, data_root):
        raise TrialRefused(
            f"default install root {default_root} overlaps data root {data_root}"
        )

    keys = backend.registry_keys()
    start_menu = backend.start_menu_destinations(config["productName"])
    redirected = backend.redirected_install_paths([str(data_parent), str(default_root)])
    running = backend.matching_processes()
    preconditions = {
        "data_parent_absent": not backend.path_lexists(str(data_parent)),
        "default_install_root_absent": not backend.path_lexists(str(default_root)),
        "alloto_location_key_absent": not keys.get("saved_location_key_exists", True),
        "alloto_uninstall_key_absent": not keys.get("uninstall_key_exists", True),
        "start_menu_destinations_absent": not start_menu,
        "install_paths_not_redirected": not redirected,
        "no_matching_alloto_process": running == [],
    }

    observation: dict[str, Any] = {
        "schema": SCHEMA,
        "synthetic": True,
        "runtime_app_launched": True,
        "target": target,
        "os": backend.os_info(),
        "build": manifest,
        "known_folder": {"folder_id": contract.FOLDERID_LOCAL_APPDATA, "path": known_raw},
        "env_local_appdata": env_raw,
        "data_root": {"path": str(data_root), "existed_before": False},
        "settings": {
            "path": str(settings_path),
            "synthetic": True,
            "nonce": None,
            "initial_sha256": None,
            "initial_bytes": None,
        },
        "preconditions": preconditions,
        "matching_processes": running,
        "redirected_paths": redirected,
        "steps": [],
    }

    if not all(preconditions.values()):
        observation["aborted"] = "precondition failed: " + ", ".join(
            name for name, passed in preconditions.items() if not passed
        )
        trial._write_observation(observation_path, observation)
        raise TrialRefused(
            "refusing to touch a host that already has an Alloto install, data, "
            "Start Menu entry or matching running process, or a redirected path: "
            + ", ".join(name for name, passed in preconditions.items() if not passed)
        )

    run_errors: list[str] = []
    nonce = secrets.token_hex(16)
    payload = overlay.settings_payload(nonce)
    initial_sha256 = hashlib.sha256(payload).hexdigest()
    try:
        backend.create_settings(str(settings_path), payload)
        initial = backend.snapshot_file(str(settings_path))
        if initial != {"exists": True, "sha256": initial_sha256, "bytes": len(payload)}:
            raise TrialRefused(f"synthetic settings read-back mismatch: {initial!r}")
        observation["settings"].update(
            {
                "nonce": nonce,
                "initial_sha256": initial_sha256,
                "initial_bytes": len(payload),
            }
        )

        sequence: list[tuple[str, str]] = [
            ("old_install", "old"),
            ("old_launch", "old"),
            ("new_overlay", "new"),
            ("new_launch", "new"),
        ]
        installed_root: dict[str, str] = {}
        for name, side_key in sequence:
            side = manifest[side_key]
            if name.endswith("_install") or name == "new_overlay":
                if name == "new_overlay":
                    # Re-observe immediately before the second silent installer:
                    # the NSIS template may terminate a matching image by name,
                    # so a surviving process must refuse the overlay instead.
                    leftover = backend.matching_processes()
                    if leftover is None:
                        run_errors.append(
                            "new_overlay: could not confirm that no Alloto executable "
                            "is running; refusing the silent overlay"
                        )
                        break
                    if leftover:
                        run_errors.append(
                            "new_overlay: refusing the silent overlay while a matching "
                            "Alloto process is running: "
                            + ", ".join(str(entry.get("pid")) for entry in leftover)
                        )
                        break
                started = backend.now()
                exit_code, error = backend.run_installer(
                    side["installer"]["path"], ["/S", "/NS"]
                )
                finished = backend.now()
                registry = backend.read_registry_views()
                root_raw, root_view = trial.choose_registry_root(registry)
                install_files = (
                    backend.snapshot_install_files(root_raw)
                    if root_raw is not None
                    else {
                        "root": None,
                        "root_exists": False,
                        "app_exe_exists": False,
                        "app_exe_sha256": None,
                        "app_exe_pe_machine": None,
                        "uninstaller_exists": False,
                        "uninstaller_sha256": None,
                        "uninstaller_modified_ns": None,
                    }
                )
                if root_raw is not None:
                    installed_root[side_key] = root_raw
                step = {
                    "name": name,
                    "args": ["/S", "/NS"],
                    "exit_code": exit_code,
                    "error": error,
                    "started_unix": started,
                    "finished_unix": finished,
                    "registry": registry,
                    "observed_install_root": root_raw,
                    "observed_registry_view": root_view,
                    "install_files": install_files,
                    "settings": backend.snapshot_file(str(settings_path)),
                }
                observation["steps"].append(step)
                if error is not None or exit_code != 0:
                    run_errors.append(
                        f"{name}: installer did not exit 0 (exit {exit_code!r}, error {error!r})"
                    )
                    break
            else:
                root = installed_root.get(side_key)
                if root is None:
                    run_errors.append(f"{name}: no installed root from the prior install")
                    break
                launch = _launch(backend, name, root, LAUNCH_TIMEOUT_SECONDS)
                step = {
                    "name": name,
                    "launch": launch,
                    "settings": backend.snapshot_file(str(settings_path)),
                }
                observation["steps"].append(step)
                if launch.get("visible_window", {}).get("found") is not True:
                    run_errors.append(f"{name}: no ordinary visible window was observed")
                if launch.get("stop", {}).get("terminated") is not True:
                    run_errors.append(f"{name}: the launched pid was not terminated")
                    break
    except TrialRefused:
        raise
    except Exception as exc:  # keep a diagnostic observation without hiding the failure
        observation["aborted"] = f"{type(exc).__name__}: {exc}"
        run_errors.append(f"trial aborted: {type(exc).__name__}: {exc}")
    finally:
        trial._write_observation(observation_path, observation)

    observed_names = [step.get("name") for step in observation["steps"]]
    if observed_names != list(overlay.STEP_ORDER):
        run_errors.append(
            f"trial completed steps {observed_names!r}, expected {list(overlay.STEP_ORDER)!r}"
        )
    return observation, run_errors


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run the bounded Windows two-version NSIS overlay trial. Windows and the "
            "disposable hosted lane only; installs, launches the ordinary visible window, "
            "and seeds a synthetic settings file."
        )
    )
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--observation", required=True, type=Path)
    parser.add_argument("--reviewed-sha", required=True)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if not trial.is_windows_host():
        print(
            "FAIL  this overlay trial performs native Windows installs and launches; "
            "refusing on this platform",
            file=sys.stderr,
        )
        return 1
    try:
        observation, run_errors = run_overlay(
            REPO_ROOT,
            args.target,
            args.manifest,
            args.observation,
            WindowsOverlayBackend(),
            reviewed_sha=args.reviewed_sha,
        )
    except (TrialRefused, trial.TrialRefused, contract.ContractError, OSError) as exc:
        print(f"REFUSED  {exc}", file=sys.stderr)
        return 1
    for step in observation["steps"]:
        if "launch" in step:
            launch = step["launch"]
            print(
                f"step  {step['name']}: pid {launch.get('pid')} window "
                f"{launch.get('visible_window', {}).get('title')!r} settings "
                f"{step['settings'].get('sha256')}"
            )
        else:
            print(
                f"step  {step['name']}: exit {step['exit_code']} root "
                f"{step['observed_install_root']} settings {step['settings'].get('sha256')}"
            )
    print(f"observation written: {args.observation}")
    for error in run_errors:
        print(f"FAIL  {error}", file=sys.stderr)
    if run_errors:
        return 1
    print(
        "ok    overlay observations recorded; run overlay_contract.py for the "
        "independent verdict"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
