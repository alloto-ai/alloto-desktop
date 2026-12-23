#!/usr/bin/env python3
"""Run the Windows two-version overlay trial (Windows item 6). Windows only.

Historical/default mode installs a real old NSIS package, launches the installed
executable as the ordinary visible window (zero arguments, never the probe),
seeds a clearly synthetic settings file in the planned native data layout,
terminates the old process by exact PID, applies the new NSIS package over the
same install path, and launches the new ordinary visible window. It records raw
observations; the companion ``overlay_contract.py`` re-derives every expectation
and decides.

Branch experiment mode (``--mode preferences-key-overlay``, only from the exact
isolated branch) seeds the actual UTF-8 flat v1 preferences record, runs the
runner-only ``windows_overlay_credential_probe`` lifecycle after the old install
(preflight missing, seed, read-old before and after the overlay, replace,
remove, cleanup), and captures exactly one live PID-owned HWND cropped PNG for
the new ordinary launch via the existing CopyFromScreen mechanism. That PNG and
sanitized evidence metadata stay under ``--evidence-dir``; language remains
pending human visual review and is never marked from launch/hash/digest alone.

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
import re
import secrets
import shutil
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


_HELPER_EXPECTED_OUTCOME = {
    "preflight": "missing",
    "seed": "seeded",
    "read-old": "match",
    "replace": "replaced",
    "remove": "removed",
    "cleanup": "clean",
}
_HELPER_OUTCOME_ALIASES = {
    "missing": {"missing", "absent", "not_found", "notfound", "none", "not_present"},
    "seeded": {"seeded", "stored", "created", "written", "present", "match", "matched", "found", "ok", "verified"},
    "match": {"match", "matched", "found", "present", "read_ok", "old_match", "same", "equal", "ok", "verified"},
    "replaced": {"replaced", "updated", "rotated", "match", "matched", "ok", "verified"},
    "removed": {"removed", "deleted", "missing", "absent", "not_found", "notfound", "ok", "verified"},
    "clean": {"clean", "cleaned", "absent", "missing", "removed", "not_found", "notfound", "ok", "verified"},
}


def _normalize_outcome(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")


def canonical_helper_outcome(command: str, output: str) -> str | None:
    """Map the helper's secret-free status output to one canonical outcome.

    The runner-only helper prints a status token or a small JSON object; it
    never prints A/B plaintext. Unknown or contradictory output is refused
    rather than guessed.
    """
    expected = _HELPER_EXPECTED_OUTCOME.get(command)
    if expected is None or not isinstance(output, str):
        return None
    allowed = _HELPER_OUTCOME_ALIASES[expected]
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    candidates = [output.strip(), *(lines[-1:])]
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except (TypeError, ValueError):
            continue
        if not isinstance(parsed, dict):
            continue
        if "command" in parsed and _normalize_outcome(parsed.get("command")) != _normalize_outcome(command):
            continue
        for key in ("outcome", "status", "state", "result"):
            if key in parsed and _normalize_outcome(parsed.get(key)) in allowed:
                return expected
        if parsed.get("ok") is True and command != "preflight":
            return expected
        if any(parsed.get(alias) is True for alias in allowed):
            return expected
    tokens: set[str] = set()
    for token in re.findall(r"[A-Za-z0-9_]+", output):
        normalized = _normalize_outcome(token)
        tokens.add(normalized)
        tokens.update(part for part in normalized.split("_") if part)
    if tokens & allowed:
        return expected
    if command != "preflight" and "ok" in tokens:
        return expected
    return None


def helper_provenance(
    repo_root: Path, helper_path: Path, target: str, reviewed_sha: str
) -> dict[str, Any]:
    """Bind the helper to the exact checked-out trial target/example path."""
    if target not in TARGETS:
        raise TrialRefused(f"target must be one of {TARGETS}, got {target!r}")
    rust_target = overlay.RUST_TARGETS[target]
    expected = (
        Path(repo_root)
        / "target"
        / rust_target
        / "debug"
        / "examples"
        / overlay.CREDENTIAL_HELPER_FILENAME
    )
    candidate = Path(helper_path)
    if os.path.normcase(os.path.abspath(str(candidate))) != os.path.normcase(
        os.path.abspath(str(expected))
    ):
        raise TrialRefused(
            f"credential helper must be built from the exact checked-out trial target at "
            f"{expected}, got {candidate}"
        )
    if candidate.is_symlink() or not candidate.is_file():
        raise TrialRefused(f"credential helper is not a regular file: {candidate}")
    if os.path.normcase(os.path.realpath(candidate)) != os.path.normcase(
        os.path.realpath(expected)
    ):
        raise TrialRefused(f"credential helper path is redirected: {candidate}")
    source_sha = overlay.git_head(Path(repo_root))
    if source_sha != reviewed_sha:
        raise TrialRefused(
            f"checked-out trial commit {source_sha!r} is not the reviewed commit {reviewed_sha!r}"
        )
    pe = overlay.pe_arch(candidate)
    arch = overlay.arch_for_target(target)
    if pe != arch:
        raise TrialRefused(
            f"credential helper PE architecture {pe!r} is not the native target {arch!r}"
        )
    return {
        "example": overlay.CREDENTIAL_HELPER_EXAMPLE,
        "filename": candidate.name,
        "path": str(expected),
        "sha256": trial.sha256_file(candidate),
        "pe_machine": pe,
        "source_sha": source_sha,
    }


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

    def capture_window(
        self, hwnd: int, pid: int, title: str, output_path: str
    ) -> dict[str, Any]:
        """Crop one PNG of the verified live PID-owned HWND via CopyFromScreen."""
        if os.name != "nt":  # pragma: no cover - main() refuses non-Windows first
            raise TrialRefused("window capture requires native Windows")
        if not isinstance(hwnd, int) or hwnd <= 0 or not isinstance(pid, int) or pid <= 0:
            raise TrialRefused("window capture requires a positive hwnd and pid")
        candidate = Path(output_path)
        if candidate.exists() or candidate.is_symlink():
            raise TrialRefused(f"window capture output already exists: {candidate}")
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if not shell:
            raise TrialRefused("PowerShell is required for the CopyFromScreen window capture")
        script = r'''
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class AllotoCaptureNative {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
}
"@
$hwnd = [IntPtr]([long]$env:ALLOTO_CAPTURE_HWND)
$expectedPid = [uint32]$env:ALLOTO_CAPTURE_PID
$expectedTitle = $env:ALLOTO_CAPTURE_TITLE
$output = $env:ALLOTO_CAPTURE_OUTPUT
function Assert-LiveWindow {
    if (-not [AllotoCaptureNative]::IsWindow($hwnd)) { throw "window is no longer live" }
    if (-not [AllotoCaptureNative]::IsWindowVisible($hwnd)) { throw "window is not visible" }
    if ([AllotoCaptureNative]::IsIconic($hwnd)) { throw "window is minimized" }
    [uint32]$actualPid = 0
    [void][AllotoCaptureNative]::GetWindowThreadProcessId($hwnd, [ref]$actualPid)
    if ($actualPid -ne $expectedPid) { throw "window pid mismatch" }
    $text = [System.Text.StringBuilder]::new(512)
    [void][AllotoCaptureNative]::GetWindowText($hwnd, $text, $text.Capacity)
    if ($text.ToString() -ne $expectedTitle) { throw "window title mismatch" }
}
Assert-LiveWindow
$rect = [AllotoCaptureNative+RECT]::new()
if (-not [AllotoCaptureNative]::GetWindowRect($hwnd, [ref]$rect)) { throw "GetWindowRect failed" }
$winLeft = [int]$rect.Left; $winTop = [int]$rect.Top
$winRight = [int]$rect.Right; $winBottom = [int]$rect.Bottom
if ($winRight -le $winLeft -or $winBottom -le $winTop) { throw "window rect is empty" }
$vs = [System.Windows.Forms.SystemInformation]::VirtualScreen
$cropLeft = [Math]::Max($winLeft, $vs.Left); $cropTop = [Math]::Max($winTop, $vs.Top)
$cropRight = [Math]::Min($winRight, $vs.Right); $cropBottom = [Math]::Min($winBottom, $vs.Bottom)
if ($cropRight -le $cropLeft -or $cropBottom -le $cropTop) { throw "window does not intersect the virtual screen" }
$full = [System.Drawing.Bitmap]::new([int]$vs.Width, [int]$vs.Height)
$graphics = [System.Drawing.Graphics]::FromImage($full)
try {
    $graphics.CopyFromScreen($vs.Left, $vs.Top, 0, 0, $full.Size)
} finally {
    $graphics.Dispose()
}
Assert-LiveWindow
$cropWidth = $cropRight - $cropLeft; $cropHeight = $cropBottom - $cropTop
$cropRect = [System.Drawing.Rectangle]::new(
    [int]($cropLeft - $vs.Left), [int]($cropTop - $vs.Top), [int]$cropWidth, [int]$cropHeight
)
$cropped = $full.Clone($cropRect, $full.PixelFormat)
try {
    $cropped.Save($output, [System.Drawing.Imaging.ImageFormat]::Png)
} finally {
    $cropped.Dispose(); $full.Dispose()
}
$result = [ordered]@{
    width = $cropWidth
    height = $cropHeight
    rect = [ordered]@{ left = $cropLeft; top = $cropTop; right = $cropRight; bottom = $cropBottom; width = $cropWidth; height = $cropHeight }
    window_rect = [ordered]@{ left = $winLeft; top = $winTop; right = $winRight; bottom = $winBottom; width = $winRight - $winLeft; height = $winBottom - $winTop }
    virtual_screen = [ordered]@{ left = $vs.Left; top = $vs.Top; right = $vs.Right; bottom = $vs.Bottom; width = $vs.Width; height = $vs.Height }
    fully_onscreen = (($winLeft -ge $vs.Left) -and ($winTop -ge $vs.Top) -and ($winRight -le $vs.Right) -and ($winBottom -le $vs.Bottom))
}
$result | ConvertTo-Json -Compress -Depth 5
'''
        env = os.environ.copy()
        env.update(
            {
                "ALLOTO_CAPTURE_HWND": str(hwnd),
                "ALLOTO_CAPTURE_PID": str(pid),
                "ALLOTO_CAPTURE_TITLE": title,
                "ALLOTO_CAPTURE_OUTPUT": str(candidate),
            }
        )
        try:
            result = subprocess.run(
                [shell, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=90,
                env=env,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TrialRefused(f"window capture could not run: {type(exc).__name__}") from exc
        if result.returncode != 0:
            detail = result.stderr.strip()[-1000:]
            raise TrialRefused(f"window capture failed (exit {result.returncode}): {detail}")
        metadata: dict[str, Any] | None = None
        for line in reversed(result.stdout.splitlines()):
            try:
                parsed = json.loads(line)
            except (TypeError, ValueError):
                continue
            if isinstance(parsed, dict):
                metadata = parsed
                break
        if metadata is None:
            raise TrialRefused("window capture produced no metadata")
        if candidate.is_symlink() or not candidate.is_file():
            raise TrialRefused(f"window capture did not write a regular PNG: {candidate}")
        raw = candidate.read_bytes()
        rect = metadata.get("rect")
        width, height = metadata.get("width"), metadata.get("height")
        if not isinstance(rect, dict) or not isinstance(width, int) or not isinstance(height, int):
            raise TrialRefused("window capture metadata is incomplete")
        if width <= 0 or height <= 0:
            raise TrialRefused("window capture produced an empty crop")
        return {
            "captured": True,
            "filename": candidate.name,
            "png_sha256": hashlib.sha256(raw).hexdigest(),
            "png_bytes": len(raw),
            "width": width,
            "height": height,
            "rect": rect,
            "window_rect": metadata.get("window_rect"),
            "virtual_screen": metadata.get("virtual_screen"),
            "fully_onscreen": metadata.get("fully_onscreen") is True,
            "hwnd": hwnd,
            "pid": pid,
            "title": title,
            "visible": True,
            "owned_by_pid": True,
            "live": True,
            "captured_before_stop": True,
            "mechanism": overlay.WINDOW_CAPTURE_MECHANISM,
            "cropped_to_hwnd": True,
            "human_visual_review": overlay.HUMAN_REVIEW_PENDING,
            "language_claim": overlay.LANGUAGE_CLAIM_PENDING,
        }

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
    path: Path,
    target: str,
    temp_root: Path,
    reviewed_sha: str,
    mode: str = overlay.MODE_HISTORICAL,
) -> dict[str, Any]:
    trial.confined_scratch_path(path, temp_root)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TrialRefused(f"cannot read the two-version manifest {path}: {exc}") from exc
    errors = overlay.build_errors(manifest, target, reviewed_sha=reviewed_sha, mode=mode)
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
    *,
    capture_path: str | None = None,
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
    pid = handle.get("pid")
    launch["pid"] = pid
    launch["visible_window"] = backend.wait_visible_window(pid, timeout_seconds)
    capture_error: str | None = None
    if capture_path is not None:
        window = launch["visible_window"]
        if (
            window.get("found") is True
            and window.get("visible") is True
            and window.get("pid") == pid
        ):
            try:
                launch["window_capture"] = backend.capture_window(
                    window.get("hwnd"), pid, window.get("title"), capture_path
                )
            except Exception as exc:  # stop the exact PID below before reporting
                capture_error = f"window capture failed: {type(exc).__name__}: {exc}"
        else:
            capture_error = "window capture refused: no verified PID-owned visible window"
    launch["stop"] = backend.stop_ordinary(pid)
    if capture_path is not None and "window_capture" in launch:
        post_stop_sha256 = backend.file_sha256(capture_path)
        launch["window_capture"]["post_stop_sha256"] = post_stop_sha256
        if post_stop_sha256 != launch["window_capture"].get("png_sha256"):
            capture_error = "window capture PNG digest changed after the exact-pid stop"
    if capture_error is not None:
        launch["capture_error"] = capture_error
    return launch


def _run_helper_command(helper_path: Path, command: str, *, timeout: float = 120) -> dict[str, Any]:
    started = time.time()
    try:
        result = subprocess.run(
            [str(helper_path), command],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=os.environ.copy(),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "command": command,
            "exit_code": None,
            "outcome": None,
            "started_unix": started,
            "finished_unix": time.time(),
            "error": type(exc).__name__,
        }
    outcome = canonical_helper_outcome(command, result.stdout) if result.returncode == 0 else None
    return {
        "command": command,
        "exit_code": result.returncode,
        "outcome": outcome,
        "started_unix": started,
        "finished_unix": time.time(),
    }


def _record_credential_command(
    credential: dict[str, Any],
    helper_path: Path,
    expected_name: str,
    run_errors: list[str],
) -> bool:
    expected = next(
        item for item in overlay.CREDENTIAL_COMMANDS if item["name"] == expected_name
    )
    record = _run_helper_command(helper_path, expected["command"])
    record["name"] = expected["name"]
    record["phase"] = expected["phase"]
    if expected_name == "cleanup":
        record["exact_fixture_only"] = (
            record.get("exit_code") == 0 and record.get("outcome") == expected["outcome"]
        )
    credential["commands"].append(record)
    if record.get("exit_code") != 0 or record.get("outcome") != expected["outcome"]:
        run_errors.append(
            f"credential {expected_name}: helper {expected['command']} did not verify "
            f"{expected['outcome']} (exit {record.get('exit_code')!r}, "
            f"outcome {record.get('outcome')!r})"
        )
        return False
    return True


def _write_evidence_metadata(path: Path, observation: dict[str, Any]) -> None:
    payload = (
        json.dumps(overlay.build_evidence_metadata(observation), indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)


def run_overlay(
    repo_root: Path,
    target: str,
    manifest_path: Path,
    observation_path: Path,
    backend: Any,
    *,
    reviewed_sha: str,
    mode: str = overlay.MODE_HISTORICAL,
    helper_path: Path | None = None,
    evidence_dir: Path | None = None,
) -> tuple[dict[str, Any], list[str]]:
    if target not in TARGETS:
        raise TrialRefused(f"target must be one of {TARGETS}, got {target!r}")
    if mode not in overlay.MODES:
        raise TrialRefused(f"mode must be one of {overlay.MODES}, got {mode!r}")
    runner_errors = trial.hosted_runner_errors()
    if runner_errors:
        raise TrialRefused("; ".join(runner_errors))
    binding = overlay.dispatch_binding_errors(
        reviewed_sha, os.environ, head=overlay.git_head(repo_root), mode=mode
    )
    if binding:
        raise TrialRefused("; ".join(binding))
    observation_path = trial.prepare_observation_path(Path(observation_path), create=False)
    temp_root = trial._observation_temp_root()

    config = trial.read_config(repo_root)
    known_raw = backend.resolve_known_folder()
    known = contract.parse_windows_path(known_raw, "native FOLDERID_LocalAppData")
    manifest = _load_manifest(Path(manifest_path), target, temp_root, reviewed_sha, mode)
    _verify_side_files(manifest, temp_root)
    helper_info: dict[str, Any] | None = None
    guard: dict[str, Any] | None = None
    evidence_png_path: Path | None = None
    if mode == overlay.MODE_PREFERENCES_KEY:
        if helper_path is None:
            raise TrialRefused(
                "the branch experiment requires --helper built from the exact checked-out "
                "trial target/example path"
            )
        helper_info = helper_provenance(repo_root, Path(helper_path), target, reviewed_sha)
        guard = overlay.helper_guard(os.environ)
        guard_errors = overlay.helper_guard_errors(guard, target, reviewed_sha)
        if guard_errors:
            raise TrialRefused("; ".join(guard_errors))
        if evidence_dir is None:
            raise TrialRefused(
                "the branch experiment requires --evidence-dir for its single cropped PNG "
                "and sanitized evidence metadata"
            )
        evidence_png_path = trial.prepare_observation_path(
            Path(evidence_dir) / overlay.WINDOW_CAPTURE_FILENAME, temp_root, create=False
        )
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
    if mode == overlay.MODE_PREFERENCES_KEY:
        observation["mode"] = overlay.MODE_PREFERENCES_KEY
        observation["settings"].update(
            {
                "payload_kind": overlay.ACTUAL_PREFERENCES_KIND,
                "existed_before": None,
                "final_sha256": None,
            }
        )
        observation["credential"] = {
            "fixture": "synthetic-windows-overlay",
            "target": overlay.CREDENTIAL_FIXED_TARGET,
            "preflight_before_mutation": False,
            "helper": helper_info,
            "guard": guard,
            "commands": [],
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

    if mode == overlay.MODE_PREFERENCES_KEY:
        assert evidence_dir is not None
        evidence_png_path = trial.prepare_observation_path(
            Path(evidence_dir) / overlay.WINDOW_CAPTURE_FILENAME, temp_root
        )

    run_errors: list[str] = []
    credential = observation.get("credential")
    helper = Path(helper_path) if helper_path is not None else None
    preflight_passed = False
    seed_attempted = False
    cleanup_done = False
    nonce = secrets.token_hex(16)
    payload = overlay.settings_payload(nonce, mode)
    initial_sha256 = hashlib.sha256(payload).hexdigest()
    try:
        if mode == overlay.MODE_PREFERENCES_KEY:
            existed = backend.path_lexists(str(settings_path))
            observation["settings"]["existed_before"] = existed
            if existed:
                observation["aborted"] = (
                    "actual preferences file already exists; refusing to overwrite it"
                )
                raise TrialRefused(
                    "actual preferences file already exists; refusing to overwrite it"
                )
        backend.create_settings(str(settings_path), payload)
        initial = backend.snapshot_file(str(settings_path))
        if initial != {"exists": True, "sha256": initial_sha256, "bytes": len(payload)}:
            raise TrialRefused(f"settings seed read-back mismatch: {initial!r}")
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
                if mode == overlay.MODE_PREFERENCES_KEY:
                    assert credential is not None and helper is not None
                    if name == "old_install":
                        if not _record_credential_command(
                            credential, helper, "preflight", run_errors
                        ):
                            break
                        credential["preflight_before_mutation"] = True
                        preflight_passed = True
                        seed_attempted = True
                        if not _record_credential_command(
                            credential, helper, "seed", run_errors
                        ):
                            break
                    elif name == "new_overlay":
                        if not _record_credential_command(
                            credential, helper, "read_old_after_overlay", run_errors
                        ):
                            break
            else:
                root = installed_root.get(side_key)
                if root is None:
                    run_errors.append(f"{name}: no installed root from the prior install")
                    break
                capture_path = (
                    str(evidence_png_path)
                    if mode == overlay.MODE_PREFERENCES_KEY
                    and name == "new_launch"
                    and evidence_png_path is not None
                    else None
                )
                launch = _launch(
                    backend, name, root, LAUNCH_TIMEOUT_SECONDS, capture_path=capture_path
                )
                step = {
                    "name": name,
                    "launch": launch,
                    "settings": backend.snapshot_file(str(settings_path)),
                }
                observation["steps"].append(step)
                if launch.get("capture_error"):
                    run_errors.append(f"{name}: {launch['capture_error']}")
                if launch.get("visible_window", {}).get("found") is not True:
                    run_errors.append(f"{name}: no ordinary visible window was observed")
                if launch.get("stop", {}).get("terminated") is not True:
                    run_errors.append(f"{name}: the launched pid was not terminated")
                    break
                if mode == overlay.MODE_PREFERENCES_KEY:
                    assert credential is not None and helper is not None
                    if name == "old_launch":
                        if not _record_credential_command(
                            credential, helper, "read_old_before_overlay", run_errors
                        ):
                            break
                    elif name == "new_launch":
                        capture = launch.get("window_capture")
                        if not isinstance(capture, dict) or capture.get("captured") is not True:
                            run_errors.append(
                                "new_launch: no verified live PID-owned window PNG was captured"
                            )
                            break
                        if not _record_credential_command(
                            credential, helper, "replace", run_errors
                        ):
                            break
                        if not _record_credential_command(
                            credential, helper, "remove", run_errors
                        ):
                            break
                        if not _record_credential_command(
                            credential, helper, "cleanup", run_errors
                        ):
                            break
                        cleanup_done = True
    except TrialRefused:
        raise
    except Exception as exc:  # keep a diagnostic observation without hiding the failure
        observation["aborted"] = f"{type(exc).__name__}: {exc}"
        run_errors.append(f"trial aborted: {type(exc).__name__}: {exc}")
    finally:
        if (
            mode == overlay.MODE_PREFERENCES_KEY
            and credential is not None
            and helper is not None
            and preflight_passed
            and seed_attempted
            and not cleanup_done
        ):
            _record_credential_command(credential, helper, "cleanup", run_errors)
            cleanup_done = True
        if mode == overlay.MODE_PREFERENCES_KEY:
            try:
                final_snapshot = backend.snapshot_file(str(settings_path))
                observation["settings"]["final_sha256"] = (
                    final_snapshot.get("sha256") if isinstance(final_snapshot, dict) else None
                )
            except Exception as exc:
                run_errors.append(
                    f"final preferences snapshot failed: {type(exc).__name__}"
                )
        observed_so_far = [
            step.get("name") for step in observation.get("steps", []) if isinstance(step, dict)
        ]
        if (
            mode == overlay.MODE_PREFERENCES_KEY
            and not run_errors
            and observation.get("aborted") is None
            and observed_so_far == list(overlay.STEP_ORDER)
            and evidence_png_path is not None
            and evidence_png_path.is_file()
        ):
            try:
                _write_evidence_metadata(
                    evidence_png_path.parent / overlay.EVIDENCE_FILENAME, observation
                )
            except Exception as exc:
                run_errors.append(
                    f"evidence metadata write failed: {type(exc).__name__}: {exc}"
                )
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
    parser.add_argument(
        "--mode",
        choices=overlay.MODES,
        default=overlay.MODE_HISTORICAL,
    )
    parser.add_argument(
        "--helper",
        type=Path,
        help="branch experiment only: native target example built from the exact trial commit",
    )
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        help="branch experiment only: fresh directory for the single PNG and evidence.json",
    )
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
            mode=args.mode,
            helper_path=args.helper,
            evidence_dir=args.evidence_dir,
        )
    except (TrialRefused, trial.TrialRefused, contract.ContractError, OSError) as exc:
        print(f"REFUSED  {exc}", file=sys.stderr)
        return 1
    for step in observation["steps"]:
        if "launch" in step:
            launch = step["launch"]
            capture = launch.get("window_capture") if isinstance(launch.get("window_capture"), dict) else {}
            print(
                f"step  {step['name']}: pid {launch.get('pid')} window "
                f"{launch.get('visible_window', {}).get('title')!r} settings "
                f"{step['settings'].get('sha256')} png "
                f"{capture.get('png_sha256')}"
            )
        else:
            print(
                f"step  {step['name']}: exit {step['exit_code']} root "
                f"{step['observed_install_root']} settings {step['settings'].get('sha256')}"
            )
    for command in (observation.get("credential") or {}).get("commands", []):
        print(
            f"credential {command.get('name')}: command {command.get('command')} "
            f"phase {command.get('phase')} outcome {command.get('outcome')} "
            f"exit {command.get('exit_code')}"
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
