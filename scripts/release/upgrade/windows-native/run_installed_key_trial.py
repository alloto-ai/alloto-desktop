#!/usr/bin/env python3
"""Run the Windows installed-key startup trial. Windows and hosted lane only.

The trial installs the exact product archive package with the proven guarded
silent installer path (``/S /NS``), seeds the actual LocalAppData preferences
record in the disposable profile, seeds synthetic key A at the actual product
Credential Manager entry through the fixture-only credentials helper, blocks
the installed executable's outbound egress temporarily, and launches the
installed product as ordinary zero-argument windows. For each launch, after the
existing readiness wait, it verifies the exact PID/HWND foreground unobstructed
app-client surface, saves exactly one cropped client PNG in the confined
evidence directory, and records capture provenance only. It never interprets
pixels or judges the Key state. It then deletes only synthetic A, removes the
firewall rule, removes the preferences record it created, and writes a raw
observation. The companion ``installed_key_contract.py`` checks the automated
setup, controls, and evidence provenance; a human inspects the PNGs.

Safety rules enforced before any write:

* native Windows only, on the exact GitHub-hosted lane with
  ``GITHUB_ACTIONS=true``, ``RUNNER_ENVIRONMENT=github-hosted`` and
  ``RUNNER_TEMP``; the dispatch must be the exact verification branch of the
  registered ``desktop-packaging-prototype`` workflow and the reviewed harness
  SHA must equal ``GITHUB_SHA`` and the clean checked-out HEAD;
* the exact product archive SHA is pinned and separate from the harness SHA;
  the installer, staged binary, and fixture helper must still match the build
  manifest digests and PE architecture before anything is installed;
* the same guarded preconditions as the proven native overlay trial: no
  existing ``AllotoData``, default install root, Alloto HKCU key, Start Menu
  destination, redirected path, or running ``alloto-desktop.exe`` process;
* never set ``LOCALAPPDATA``; the native known folder comes from
  ``SHGetKnownFolderPath(FOLDERID_LocalAppData)``;
* the firewall rule blocks outbound traffic for the exact installed
  ``alloto-desktop.exe`` path only; removal is attempted for the owned rule
  even after a failed or timed-out add, never touches another rule, and is
  withheld until every launched PID is confirmed stopped (or until runner
  teardown when that stop cannot be proven);
* the credential helper requires a missing product target before seed and
  deletes only when the stored value is exactly synthetic A;
* the product is launched only with zero arguments as the ordinary window and
  stopped by exact PID. The fixture helper is never the launched product;
* the evidence directory is fresh, empty and confined below the runner temp
  root; exactly one cropped app-client PNG per planned scenario is saved, and
  an unavailable desktop, occlusion, or privacy obstruction leaves that
  scenario unproven with no image invented.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import installed_key_contract as contract  # noqa: E402
import installed_key_visual as visual  # noqa: E402
import layout_contract as base  # noqa: E402
import overlay_contract as overlay  # noqa: E402
import run_native_trial as trial  # noqa: E402
import run_overlay_trial as overlay_runner  # noqa: E402

REPO_ROOT = Path(__file__).absolute().parents[4]
LAUNCH_TIMEOUT_SECONDS = 90.0
WITNESS_SETTLE_SECONDS = contract.READINESS_SETTLE_SECONDS
WITNESS_ATTEMPT_INTERVAL = contract.READINESS_ATTEMPT_INTERVAL
HELPER_TIMEOUT_SECONDS = 120
FIREWALL_TIMEOUT_SECONDS = 120
SRCCOPY = 0x00CC0020
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79
GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_SHARE_ALL = 0x1 | 0x2 | 0x4
ERROR_SHARING_VIOLATION = 32
GW_HWNDNEXT = 2
EGRESS_RULE_DESCRIPTION = "alloto-installed-key-startup-owned"
_EGRESS_RULE_SCRIPT_PREFIX = r'''
$ErrorActionPreference = "Stop"
$rule = $env:ALLOTO_EGRESS_RULE
$program = $env:ALLOTO_EGRESS_PROGRAM
if ([string]::IsNullOrWhiteSpace($rule) -or [string]::IsNullOrWhiteSpace($program)) { throw "missing rule input" }
# A provider error must not look like a successful enumeration with no matching rules.
$findNamedRules = {
  Get-NetFirewallRule -ErrorAction Stop | Where-Object {
    [string]::Equals([string]$_.DisplayName, $rule, [System.StringComparison]::OrdinalIgnoreCase)
  }
}
'''


class TrialRefused(RuntimeError):
    """A precondition failed; nothing may be changed on this host."""


class _Abort(RuntimeError):
    """The trial cannot continue; cleanup and the observation still run."""


def _unproven_witness(reason: str, pid: Any = None, hwnd: Any = None) -> dict[str, Any]:
    return {
        "captured": False,
        "captured_before_stop": False,
        "pid": pid,
        "hwnd": hwnd,
        "title": None,
        "mechanism": contract.WITNESS_MECHANISM,
        "attempts": 0,
        "attempt_results": [],
        "settle_seconds": WITNESS_SETTLE_SECONDS,
        "attempt_interval_seconds": WITNESS_ATTEMPT_INTERVAL,
        "foreground": False,
        "covered": None,
        "width": None,
        "height": None,
        "scale": None,
        "png_width": None,
        "png_height": None,
        "client": None,
        "visible_rect": None,
        "file": None,
        "bytes": None,
        "sha256": None,
        "reason": reason,
    }


class InstalledKeyBackend(overlay_runner.WindowsOverlayBackend):
    """Windows side effects for the installed-key startup trial."""

    def __init__(self) -> None:
        super().__init__()
        self._lock_handles: dict[int, Any] = {}

    # -- process launch -----------------------------------------------------

    def start_ordinary(self, exe_path: str) -> dict[str, Any]:
        """Launch the installed product with zero arguments and safe locale."""
        env = os.environ.copy()
        env["LANG"] = "en_US.UTF-8"
        env.pop("LC_ALL", None)
        env.pop("LC_MESSAGES", None)
        env.pop("ALLOTO_INSTALLED_KEY_FIXTURE", None)
        process = subprocess.Popen(
            [exe_path],
            cwd=str(Path(exe_path).parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        self._processes[process.pid] = process
        return {"pid": process.pid}

    # -- fixture-only credential helper ------------------------------------

    def run_helper(self, helper_path: Path, command: str) -> dict[str, Any]:
        env = os.environ.copy()
        env["ALLOTO_INSTALLED_KEY_FIXTURE"] = "1"
        try:
            result = subprocess.run(
                [str(helper_path), command],
                capture_output=True,
                text=True,
                timeout=HELPER_TIMEOUT_SECONDS,
                env=env,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "command": command,
                "exit_code": None,
                "outcome": None,
                "error": type(exc).__name__,
            }
        outcome = (
            contract.canonical_helper_outcome(command, result.stdout)
            if result.returncode == 0
            else None
        )
        record: dict[str, Any] = {
            "command": command,
            "exit_code": result.returncode,
            "outcome": outcome,
        }
        if result.returncode != 0:
            stderr = result.stderr.strip()
            typed = contract.helper_stderr_is_typed(stderr)
            record["stderr_typed"] = typed
            if typed:
                record["stderr"] = stderr[-240:]
        return record

    # -- actual LocalAppData preferences in the disposable profile ---------

    def ensure_preferences_root(self, data_root: base.WinPath) -> None:
        parent = data_root.parent
        for directory in (parent, data_root):
            text = str(directory)
            if os.path.lexists(text):
                raise TrialRefused(f"preferences directory already exists: {text}")
            if self.redirected_component(text) is not None:
                raise TrialRefused(f"preferences directory is redirected: {text}")
        os.mkdir(str(parent), 0o700)
        os.mkdir(str(data_root), 0o700)

    def write_preferences_file(self, prefs_path: base.WinPath, payload: bytes) -> dict[str, Any]:
        text = str(prefs_path)
        if self.redirected_component(text) is not None:
            raise TrialRefused(f"preferences path is redirected: {text}")
        if os.path.lexists(text):
            raise TrialRefused(f"preferences file already exists: {text}")
        with open(text, "xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        return self.snapshot_file(text)

    def remove_preferences_file(self, prefs_path: base.WinPath) -> None:
        text = str(prefs_path)
        if not os.path.lexists(text):
            return
        if self.redirected_component(text) is not None or os.path.islink(text):
            raise TrialRefused(f"preferences path is redirected: {text}")
        if not os.path.isfile(text):
            raise TrialRefused(f"preferences path is not a regular file: {text}")
        os.unlink(text)

    def remove_preferences_root(self, data_root: base.WinPath) -> dict[str, Any]:
        result = {"root_removed": False, "parent_removed": False}
        for key, directory in (("root_removed", data_root), ("parent_removed", data_root.parent)):
            text = str(directory)
            try:
                if os.path.lexists(text) and not self.redirected_component(text):
                    os.rmdir(text)
                    result[key] = True
            except OSError:
                pass
        return result

    def lock_preferences_exclusive(self, prefs_path: base.WinPath) -> dict[str, Any]:
        """Hold the preferences file with share mode 0 so the app's read fails."""
        if os.name != "nt":
            raise TrialRefused("exclusive preferences lock requires native Windows")
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        invalid = wintypes.HANDLE(-1).value
        handle = kernel32.CreateFileW(
            str(prefs_path),
            GENERIC_READ,
            0,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle is None or handle == invalid:
            raise TrialRefused("could not open the preferences file exclusively")
        ctypes.set_last_error(0)
        probe = kernel32.CreateFileW(
            str(prefs_path),
            GENERIC_READ,
            FILE_SHARE_ALL,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        exclusive = probe is None or probe == invalid
        if exclusive:
            error = ctypes.get_last_error()
            exclusive = error == ERROR_SHARING_VIOLATION
        else:
            kernel32.CloseHandle(probe)
        if not exclusive:
            kernel32.CloseHandle(handle)
            raise TrialRefused("the preferences exclusive lock did not refuse a normal reader")
        self._lock_handles[int(handle)] = kernel32
        return {"handle": int(handle), "exclusive_verified": True}

    def unlock_preferences(self, handle: int) -> None:
        kernel32 = self._lock_handles.pop(int(handle), None)
        if kernel32 is not None:
            kernel32.CloseHandle(handle)

    # -- exact-program temporary outbound firewall block -------------------

    def _pwsh_json(self, script: str, env_extra: dict[str, str], label: str) -> dict[str, Any]:
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if not shell:
            raise TrialRefused(f"{label} requires PowerShell")
        env = os.environ.copy()
        env.update(env_extra)
        try:
            result = subprocess.run(
                [shell, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=FIREWALL_TIMEOUT_SECONDS,
                env=env,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TrialRefused(f"{label} could not run: {type(exc).__name__}") from exc
        if result.returncode != 0:
            detail = result.stderr.strip()[-600:]
            raise TrialRefused(f"{label} failed (exit {result.returncode}): {detail}")
        for line in reversed(result.stdout.splitlines()):
            try:
                parsed = json.loads(line)
            except (TypeError, ValueError):
                continue
            if isinstance(parsed, dict):
                return parsed
        raise TrialRefused(f"{label} produced no typed result")

    def add_egress_block(self, program: str, rule_name: str) -> dict[str, Any]:
        script = _EGRESS_RULE_SCRIPT_PREFIX + r'''
$existing = @(& $findNamedRules)
if ($existing.Count -ne 0) { throw "rule already exists" }
New-NetFirewallRule -DisplayName $rule -Direction Outbound -Program $program -Action Block -Profile Any -Enabled True -Description "alloto-installed-key-startup-owned" -ErrorAction Stop | Out-Null
$rules = @(& $findNamedRules)
$filters = @($rules | Get-NetFirewallApplicationFilter -ErrorAction Stop)
$result = [ordered]@{
  rule_name = [string]$rule
  rule_count = $rules.Count
  direction = if ($rules.Count -gt 0) { [string]$rules[0].Direction } else { "" }
  action = if ($rules.Count -gt 0) { [string]$rules[0].Action } else { "" }
  enabled = if ($rules.Count -gt 0) { [string]$rules[0].Enabled } else { "" }
  description = if ($rules.Count -gt 0) { [string]$rules[0].Description } else { "" }
  program = if ($filters.Count -eq 1) { [string]$filters[0].Program } else { "" }
  filter_count = $filters.Count
}
$result | ConvertTo-Json -Compress
'''
        parsed = self._pwsh_json(
            script,
            {"ALLOTO_EGRESS_RULE": rule_name, "ALLOTO_EGRESS_PROGRAM": program},
            "egress block",
        )
        if (
            parsed.get("rule_name") != rule_name
            or parsed.get("rule_count") != 1
            or parsed.get("filter_count") != 1
            or parsed.get("direction") != "Outbound"
            or parsed.get("action") != "Block"
            or str(parsed.get("enabled")) not in ("True", "1")
            or parsed.get("description") != EGRESS_RULE_DESCRIPTION
            or os.path.normcase(str(parsed.get("program", "")))
            != os.path.normcase(program)
        ):
            raise TrialRefused(f"egress block verification failed: {parsed!r}")
        return {
            "rule_name": rule_name,
            "program": program,
            "direction": "Outbound",
            "action": "Block",
            "created_before_first_launch": True,
            "verified": True,
        }

    def remove_egress_block(self, rule_name: str, program: str) -> dict[str, Any]:
        script = _EGRESS_RULE_SCRIPT_PREFIX + r'''
$owned = {
  param($candidates)
  $matched = @()
  foreach ($candidate in $candidates) {
    $filters = @($candidate | Get-NetFirewallApplicationFilter -ErrorAction Stop)
    $candidateProgram = if ($filters.Count -eq 1) { [string]$filters[0].Program } else { "" }
    if ([string]$candidate.Direction -eq "Outbound" -and [string]$candidate.Action -eq "Block" -and [string]$candidate.Description -ceq "alloto-installed-key-startup-owned" -and [string]::Equals($candidateProgram, $program, [System.StringComparison]::OrdinalIgnoreCase)) {
      $matched += $candidate
    }
  }
  return $matched
}
$all = @(& $findNamedRules)
$before = @(& $owned $all)
if ($before.Count -ne 0) { $before | Remove-NetFirewallRule -ErrorAction Stop }
$remaining = @(& $findNamedRules)
$result = [ordered]@{
  rule_name = [string]$rule
  program = [string]$program
  owned_found = $before.Count
  removed = ($before.Count -gt 0 -and $remaining.Count -eq 0)
  verified_absent = ($remaining.Count -eq 0)
  foreign_rules_untouched = ($all.Count - $before.Count)
}
$result | ConvertTo-Json -Compress
'''
        parsed = self._pwsh_json(
            script,
            {"ALLOTO_EGRESS_RULE": rule_name, "ALLOTO_EGRESS_PROGRAM": program},
            "egress block removal",
        )
        if (
            parsed.get("rule_name") != rule_name
            or os.path.normcase(str(parsed.get("program", "")))
            != os.path.normcase(program)
            or parsed.get("verified_absent") is not True
            or parsed.get("foreign_rules_untouched") != 0
        ):
            raise TrialRefused(f"egress block removal could not be verified: {parsed!r}")
        return {
            "removed": True,
            "verified_absent": True,
            "foreign_rules_untouched": 0,
        }

    # -- passive in-memory client capture ----------------------------------

    def capture_client_pixels(self, pid: int, hwnd: int, title: str) -> dict[str, Any]:
        """Copy the live exact-PID client area into memory via GDI BitBlt."""
        if os.name != "nt":
            raise TrialRefused("in-memory capture requires native Windows")
        if not isinstance(hwnd, int) or hwnd <= 0 or not isinstance(pid, int) or pid <= 0:
            raise TrialRefused("capture requires a positive hwnd and pid")
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

        class RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        class POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [
                ("biSize", wintypes.DWORD),
                ("biWidth", ctypes.c_long),
                ("biHeight", ctypes.c_long),
                ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD),
                ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD),
                ("biXPelsPerMeter", ctypes.c_long),
                ("biYPelsPerMeter", ctypes.c_long),
                ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD),
            ]

        user32.IsWindow.argtypes = [wintypes.HWND]
        user32.IsWindow.restype = wintypes.BOOL
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.IsIconic.restype = wintypes.BOOL
        user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(wintypes.DWORD),
        ]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowTextW.restype = ctypes.c_int
        user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
        user32.GetClientRect.restype = wintypes.BOOL
        user32.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(POINT)]
        user32.ClientToScreen.restype = wintypes.BOOL
        user32.GetDC.argtypes = [wintypes.HWND]
        user32.GetDC.restype = wintypes.HDC
        user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        user32.ReleaseDC.restype = ctypes.c_int
        user32.GetSystemMetrics.argtypes = [ctypes.c_int]
        user32.GetSystemMetrics.restype = ctypes.c_int
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetTopWindow.argtypes = [wintypes.HWND]
        user32.GetTopWindow.restype = wintypes.HWND
        user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
        user32.GetWindow.restype = wintypes.HWND
        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
        user32.GetWindowRect.restype = wintypes.BOOL
        if hasattr(user32, "GetDpiForWindow"):
            user32.GetDpiForWindow.argtypes = [wintypes.HWND]
            user32.GetDpiForWindow.restype = wintypes.UINT
        gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
        gdi32.CreateCompatibleDC.restype = wintypes.HDC
        gdi32.CreateDIBSection.argtypes = [
            wintypes.HDC,
            ctypes.POINTER(BITMAPINFOHEADER),
            wintypes.UINT,
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        gdi32.CreateDIBSection.restype = wintypes.HANDLE
        gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        gdi32.SelectObject.restype = wintypes.HGDIOBJ
        gdi32.BitBlt.argtypes = [
            wintypes.HDC,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HDC,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.DWORD,
        ]
        gdi32.BitBlt.restype = wintypes.BOOL
        gdi32.GdiFlush.argtypes = []
        gdi32.GdiFlush.restype = wintypes.BOOL
        gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        gdi32.DeleteObject.restype = wintypes.BOOL
        gdi32.DeleteDC.argtypes = [wintypes.HDC]
        gdi32.DeleteDC.restype = wintypes.BOOL

        def assert_live() -> None:
            if not user32.IsWindow(hwnd):
                raise TrialRefused("window is no longer live")
            if not user32.IsWindowVisible(hwnd):
                raise TrialRefused("window is not visible")
            if user32.IsIconic(hwnd):
                raise TrialRefused("window is minimized")
            window_pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(window_pid))
            if window_pid.value != pid:
                raise TrialRefused("window pid mismatch")
            length = user32.GetWindowTextLengthW(hwnd)
            buffer = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buffer, length + 1)
            if buffer.value != title:
                raise TrialRefused("window title mismatch")

        def client_geometry() -> tuple[int, int, int, int]:
            client = RECT()
            if not user32.GetClientRect(hwnd, ctypes.byref(client)):
                raise TrialRefused("GetClientRect failed")
            origin = POINT(0, 0)
            if not user32.ClientToScreen(hwnd, ctypes.byref(origin)):
                raise TrialRefused("ClientToScreen failed")
            return origin.x, origin.y, client.right - client.left, client.bottom - client.top

        assert_live()
        geometry = client_geometry()
        client_left, client_top, client_width, client_height = geometry
        if client_width <= 0 or client_height <= 0:
            raise TrialRefused("client rect is empty")
        if hasattr(user32, "GetDpiForWindow"):
            dpi = int(user32.GetDpiForWindow(hwnd))
        else:  # pre-1607 fallback; the hosted image is 100% and has the API
            dpi = 96
        scale = dpi / 96.0 if dpi > 0 else 0.0
        if not (0.75 <= scale <= 3.0):
            raise TrialRefused(f"unsupported window dpi: {dpi}")

        vs_left = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
        vs_top = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
        vs_width = int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
        vs_height = int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
        left = max(client_left, vs_left)
        top = max(client_top, vs_top)
        right = min(client_left + client_width, vs_left + vs_width)
        bottom = min(client_top + client_height, vs_top + vs_height)
        if right <= left or bottom <= top:
            return {"captured": False, "reason": "window_offscreen"}
        width = right - left
        height = bottom - top

        def surface_reason() -> str | None:
            assert_live()
            if user32.GetForegroundWindow() != hwnd:
                return "window_not_foreground"
            if client_geometry() != geometry:
                return "window_client_geometry_changed"
            # Walk the top-level z-order; a missing target is not proof of clearance.
            first = candidate = user32.GetTopWindow(None)
            seen: set[int] = set()
            bounds = RECT()
            while candidate != hwnd:
                if not candidate or candidate in seen or not user32.IsWindow(candidate):
                    return "window_z_order_unproven"
                seen.add(candidate)
                if user32.IsWindowVisible(candidate) and not user32.IsIconic(candidate):
                    if not user32.GetWindowRect(candidate, ctypes.byref(bounds)):
                        return "window_bounds_unproven"
                    if bounds.left > bounds.right or bounds.top > bounds.bottom:
                        return "window_bounds_unproven"
                    # Count any intersection, including invisible borders or layered windows.
                    if (
                        max(left, bounds.left) < min(right, bounds.right)
                        and max(top, bounds.top) < min(bottom, bounds.bottom)
                    ):
                        return "window_occluded"
                if not user32.IsWindow(candidate):
                    return "window_z_order_unproven"
                candidate = user32.GetWindow(candidate, GW_HWNDNEXT)
            if user32.GetTopWindow(None) != first:
                return "window_z_order_unproven"
            if user32.GetForegroundWindow() != hwnd:
                return "window_not_foreground"
            return None

        screen_dc = user32.GetDC(None)
        if not screen_dc:
            raise TrialRefused("GetDC failed")
        mem_dc = gdi32.CreateCompatibleDC(screen_dc)
        if not mem_dc:
            user32.ReleaseDC(None, screen_dc)
            raise TrialRefused("CreateCompatibleDC failed")
        bitmap = None
        old_object = None
        try:
            header = BITMAPINFOHEADER()
            header.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            header.biWidth = width
            header.biHeight = -height
            header.biPlanes = 1
            header.biBitCount = 32
            header.biCompression = 0
            bits = ctypes.c_void_p()
            bitmap = gdi32.CreateDIBSection(
                mem_dc, ctypes.byref(header), 0, ctypes.byref(bits), None, 0
            )
            if not bitmap or bitmap == wintypes.HANDLE(-1).value or not bits.value:
                raise TrialRefused("CreateDIBSection failed")
            old_object = gdi32.SelectObject(mem_dc, bitmap)
            reason = surface_reason()
            if reason is not None:
                return {"captured": False, "reason": reason}
            if not gdi32.BitBlt(
                mem_dc, 0, 0, width, height, screen_dc, left, top, SRCCOPY
            ):
                raise TrialRefused("BitBlt failed")
            # Complete any batched draw before checking the surface again or reading pixels.
            if not gdi32.GdiFlush():
                raise TrialRefused("GdiFlush failed")
            reason = surface_reason()
            if reason is not None:
                return {"captured": False, "reason": reason}
            bgra = ctypes.string_at(bits, width * height * 4)
        finally:
            if old_object:
                gdi32.SelectObject(mem_dc, old_object)
            if bitmap:
                gdi32.DeleteObject(bitmap)
            gdi32.DeleteDC(mem_dc)
            user32.ReleaseDC(None, screen_dc)
        return {
            "captured": True,
            "width": width,
            "height": height,
            "bgra": bgra,
            "scale": scale,
            "logical_origin": (
                (left - client_left) / scale,
                (top - client_top) / scale,
            ),
            "client": {
                "left": client_left,
                "top": client_top,
                "width": client_width,
                "height": client_height,
            },
            "visible_rect": {
                "left": left,
                "top": top,
                "right": right,
                "bottom": bottom,
            },
            "logical_size": (client_width / scale, client_height / scale),
            "logical_client_size": (client_width / scale, client_height / scale),
            "foreground": True,
            "covered": False,
            "hwnd": hwnd,
            "pid": pid,
            "title": title,
        }

    def write_evidence_file(self, destination: Path, payload: bytes) -> dict[str, Any]:
        """Write one PNG exclusively inside the prepared confined evidence dir."""
        text = str(destination)
        if os.path.lexists(text):
            raise TrialRefused(f"evidence file already exists: {text}")
        if self.redirected_component(text) is not None:
            raise TrialRefused(f"evidence path is redirected: {text}")
        try:
            with open(text, "xb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            try:
                if os.path.lexists(text) and not os.path.islink(text):
                    os.unlink(text)
            except OSError:
                pass
            raise
        return self.snapshot_file(text)

    def capture_startup_evidence(
        self, pid: int, hwnd: int, title: str, destination: Path
    ) -> dict[str, Any]:
        """Save exactly one verified unobstructed app-client PNG after readiness wait."""
        attempt_results: list[str] = []
        last_reason = "capture_unavailable"
        for attempt in range(1, contract.CAPTURE_ATTEMPTS_MAX + 1):
            self.sleep(WITNESS_SETTLE_SECONDS if attempt == 1 else WITNESS_ATTEMPT_INTERVAL)
            try:
                bitmap = self.capture_client_pixels(pid, hwnd, title)
            except Exception as exc:  # an unavailable desktop is unproven, never a pass
                last_reason = f"capture_failed:{type(exc).__name__}"
                attempt_results.append(last_reason)
                continue
            if bitmap.get("captured") is not True:
                last_reason = str(bitmap.get("reason", "capture_unavailable"))
                attempt_results.append(last_reason)
                continue
            try:
                png = visual.encode_client_png(bitmap)
            except Exception as exc:
                last_reason = f"encode_failed:{type(exc).__name__}"
                attempt_results.append(last_reason)
                break
            if visual.png_dimensions(png) != (bitmap["width"], bitmap["height"]):
                last_reason = "dimension_mismatch"
                attempt_results.append(last_reason)
                break
            try:
                snapshot = self.write_evidence_file(destination, png)
            except Exception as exc:
                last_reason = f"evidence_write_failed:{type(exc).__name__}"
                attempt_results.append(last_reason)
                break
            if snapshot != {
                "exists": True,
                "sha256": hashlib.sha256(png).hexdigest(),
                "bytes": len(png),
            }:
                try:
                    if os.path.lexists(str(destination)) and not os.path.islink(str(destination)):
                        os.unlink(str(destination))
                except OSError:
                    pass
                last_reason = "evidence_readback_mismatch"
                attempt_results.append(last_reason)
                break
            attempt_results.append("captured")
            return {
                "captured": True,
                "captured_before_stop": True,
                "pid": pid,
                "hwnd": hwnd,
                "title": title,
                "mechanism": contract.WITNESS_MECHANISM,
                "attempts": attempt,
                "attempt_results": attempt_results,
                "settle_seconds": WITNESS_SETTLE_SECONDS,
                "attempt_interval_seconds": WITNESS_ATTEMPT_INTERVAL,
                "foreground": bitmap["foreground"],
                "covered": bitmap["covered"],
                "width": bitmap["width"],
                "height": bitmap["height"],
                "scale": round(bitmap["scale"], 4),
                "png_width": bitmap["width"],
                "png_height": bitmap["height"],
                "client": bitmap["client"],
                "visible_rect": bitmap["visible_rect"],
                "file": destination.name,
                "bytes": len(png),
                "sha256": hashlib.sha256(png).hexdigest(),
                "reason": "captured_verified_client",
            }
        return {
            **_unproven_witness(last_reason, pid, hwnd),
            "title": title,
            "attempts": len(attempt_results),
            "attempt_results": attempt_results,
        }


def _load_and_verify_manifest(
    repo_root: Path,
    manifest_path: Path,
    reviewed_sha: str,
    temp_root: Path,
    config: dict[str, Any],
) -> dict[str, Any]:
    trial.confined_scratch_path(manifest_path, temp_root)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TrialRefused(f"cannot read the build manifest {manifest_path}: {exc}") from exc
    errors = contract.build_errors(manifest, reviewed_sha=reviewed_sha, config=config)
    if errors:
        raise TrialRefused("; ".join(errors))
    product = manifest["product"]
    for label, path_text, digest in (
        ("installer", product["installer"]["path"], product["installer"]["sha256"]),
        ("staged binary", product["staged_binary"]["path"], product["staged_binary"]["sha256"]),
    ):
        path = Path(path_text)
        trial.confined_scratch_path(path, temp_root)
        if path.is_symlink() or not path.is_file():
            raise TrialRefused(f"{label} is not a regular file: {path}")
        if trial.sha256_file(path) != digest:
            raise TrialRefused(f"{label} digest changed after the build manifest: {path}")
    helper = manifest["helper"]
    helper_path = Path(helper["path"])
    expected_helper = (
        repo_root
        / "target"
        / contract.RUST_TARGET
        / "debug"
        / "examples"
        / contract.FIXTURE_EXE_NAME
    )
    if os.path.normcase(os.path.abspath(str(helper_path))) != os.path.normcase(
        os.path.abspath(str(expected_helper))
    ):
        raise TrialRefused(
            f"fixture helper must be the checked-out harness build at {expected_helper}, "
            f"got {helper_path}"
        )
    if helper_path.is_symlink() or not helper_path.is_file():
        raise TrialRefused(f"fixture helper is not a regular file: {helper_path}")
    if os.path.normcase(os.path.realpath(helper_path)) != os.path.normcase(
        os.path.realpath(expected_helper)
    ):
        raise TrialRefused(f"fixture helper path is redirected: {helper_path}")
    if trial.sha256_file(helper_path) != helper["sha256"]:
        raise TrialRefused("fixture helper digest changed after the build manifest")
    if overlay.pe_arch(helper_path) != contract.ARCH:
        raise TrialRefused("fixture helper PE architecture is not x64")
    if helper["source_sha"] != reviewed_sha or contract.git_head(repo_root) != reviewed_sha:
        raise TrialRefused("fixture helper source is not the reviewed harness commit")
    return manifest


def prepare_evidence_dir(evidence_dir: Path) -> Path:
    """Create or verify a fresh, empty evidence directory confined to RUNNER_TEMP."""
    temp_root = trial._observation_temp_root()
    try:
        _root, real_dir = trial.confined_scratch_path(Path(evidence_dir), temp_root)
    except trial.TrialRefused as exc:
        raise TrialRefused(str(exc)) from exc
    parent = real_dir.parent
    if not os.path.lexists(parent):
        try:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise TrialRefused(
                f"cannot create evidence parent directory {parent}: {exc}"
            ) from exc
    if os.path.lexists(real_dir):
        info = os.lstat(real_dir)
        if trial._is_redirected(info) or not stat.S_ISDIR(info.st_mode):
            raise TrialRefused(
                f"evidence directory must be a non-redirected directory: {real_dir}"
            )
        try:
            with os.scandir(real_dir) as entries:
                if any(True for _ in entries):
                    raise TrialRefused(
                        f"evidence directory must be fresh (empty): {real_dir}"
                    )
        except OSError as exc:
            raise TrialRefused(
                f"cannot read evidence directory {real_dir}: {exc}"
            ) from exc
        return real_dir
    try:
        os.mkdir(real_dir, 0o700)
    except OSError as exc:
        raise TrialRefused(
            f"cannot create evidence directory {real_dir}: {exc}"
        ) from exc
    return real_dir


def _install_summary_files(root: str | None) -> dict[str, Any]:
    if root is None:
        return {
            "root": None,
            "root_exists": False,
            "app_exe_exists": False,
            "app_exe_sha256": None,
            "app_exe_pe_machine": None,
            "uninstaller_exists": False,
            "uninstaller_sha256": None,
            "uninstaller_modified_ns": None,
        }
    return {}


def run_trial(
    repo_root: Path,
    reviewed_sha: str,
    manifest_path: Path,
    observation_path: Path,
    evidence_dir: Path,
    backend: Any,
) -> tuple[dict[str, Any], list[str]]:
    runner_errors = trial.hosted_runner_errors()
    if runner_errors:
        raise TrialRefused("; ".join(runner_errors))
    head = contract.git_head(repo_root)
    clean = contract.git_status_clean(repo_root)
    binding = contract.dispatch_binding_errors(
        reviewed_sha, dict(os.environ), head, clean_tree=clean
    )
    binding.extend(contract.product_archive_binding_errors(repo_root, reviewed_sha))
    if binding:
        raise TrialRefused("; ".join(binding))
    observation_path = trial.prepare_observation_path(Path(observation_path), create=False)
    temp_root = trial._observation_temp_root()
    config = trial.read_config(repo_root)
    manifest = _load_and_verify_manifest(
        repo_root, Path(manifest_path), reviewed_sha, temp_root, config
    )
    product_manifest = manifest["product"]
    helper_manifest = manifest["helper"]
    helper_path = Path(helper_manifest["path"])

    known_raw = backend.resolve_known_folder()
    known = base.parse_windows_path(known_raw, "native FOLDERID_LocalAppData")
    env_raw = backend.env_local_appdata()
    default_root, data_root = base.derive_roots(known, config["productName"])
    data_parent = data_root.parent
    preferences_path = base.join_windows(data_root, contract.PREFERENCES_FILE_NAME)
    if base.paths_overlap(default_root, data_root):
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
        "schema": contract.SCHEMA,
        "synthetic": True,
        "target": contract.TARGET,
        "runner": contract.RUNNER_OS,
        "os": backend.os_info(),
        "aborted": None,
        "harness": {
            "reviewed_sha": reviewed_sha,
            "head": head,
            "branch_ref": os.environ.get("GITHUB_REF"),
            "workflow_name": os.environ.get("GITHUB_WORKFLOW"),
            "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF"),
            "workflow_dispatch": os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch",
            "repository": os.environ.get("GITHUB_REPOSITORY"),
            "clean_tree": clean,
            "helper": helper_manifest,
        },
        "product": {
            "archive_sha": product_manifest["archive_sha"],
            "resolved_commit": product_manifest["resolved_commit"],
            "is_ancestor_of_harness": product_manifest["is_ancestor_of_harness"],
            "separate_from_harness": product_manifest["separate_from_harness"],
            "version": product_manifest["version"],
            "installer": product_manifest["installer"],
            "staged_binary": product_manifest["staged_binary"],
            "package_exit_code": product_manifest["package_exit_code"],
            "rebuild_exit_code": product_manifest["rebuild_exit_code"],
            "crate_archive_sha256": product_manifest["crate_archive_sha256"],
            "template_sha256": product_manifest["template_sha256"],
            "installed_exe_sha256": None,
            "installed_exe_pe_machine": None,
            "known_folder": known_raw,
            "env_local_appdata": env_raw,
            "default_install_root": str(default_root),
            "data_root": str(data_root),
            "data_parent": str(data_parent),
            "registry": {},
        },
        "preconditions": preconditions,
        "matching_processes": running,
        "redirected_paths": redirected,
        "start_menu": {"existing": start_menu},
        "install": {},
        "egress_block": {
            "rule_name": None,
            "program": None,
            "direction": None,
            "action": None,
            "created_before_first_launch": False,
            "verified": False,
            "active_during_all_launches": False,
            "creation_attempted": False,
            "removed_after": False,
            "removed_verified": False,
            "retained_for_unstopped_process": False,
            "safe_flags": dict(contract.SAFE_FLAGS),
        },
        "credential": {
            "target": contract.CREDENTIAL_TARGET,
            "helper": helper_manifest,
            "preflight_before_seed": {},
            "seed": {},
            "commands": [],
            "cleanup_delete_if_a": {},
            "final_preflight": {},
        },
        "preferences": {
            "path": str(preferences_path),
            "initial_root_absent": preconditions["data_parent_absent"],
            "root_created_by_trial": False,
            "cleanup_removed": False,
        },
        "evidence": {
            "directory": None,
            "files": list(contract.EVIDENCE_FILE_NAMES),
            "human_review": contract.HUMAN_KEY_STATE,
            "mechanism": contract.WITNESS_MECHANISM,
        },
        "scenarios": [],
        "cleanup": {
            "credential_deleted_only_if_a": False,
            "credential_target_missing_after": False,
            "preferences_removed": False,
            "egress_rule_removed": False,
        },
    }

    if not all(preconditions.values()):
        failed = ", ".join(name for name, ok in preconditions.items() if not ok)
        observation["aborted"] = f"precondition failed: {failed}"
        observation_path = trial.prepare_observation_path(Path(observation_path))
        trial._write_observation(observation_path, observation)
        raise TrialRefused(
            "refusing to touch a host that already has an Alloto install, data, Start "
            f"Menu entry or matching process, or a redirected path: {failed}"
        )

    observation_path = trial.prepare_observation_path(Path(observation_path))
    prepared_evidence_dir = prepare_evidence_dir(Path(evidence_dir))
    observation["evidence"]["directory"] = str(prepared_evidence_dir)
    run_errors: list[str] = []
    egress_rule = (
        f"alloto-installed-key-startup-{os.environ.get('GITHUB_RUN_ID', '0')}-"
        f"{os.environ.get('GITHUB_RUN_ATTEMPT', '1')}"
    )
    egress_attempted = False
    egress_installed = False
    egress_removed = False
    egress_program: str | None = None
    owned_pids: set[int] = set()
    lock_handle: int | None = None
    credential_commands: list[dict[str, Any]] = observation["credential"]["commands"]
    seeded = False
    credential_cleaned = False

    def stop_owned(pid: int) -> dict[str, Any]:
        try:
            result = backend.stop_ordinary(pid)
        except Exception as exc:
            return {
                "terminated": False,
                "exit_code": None,
                "error": type(exc).__name__,
            }
        if not isinstance(result, dict):
            return {
                "terminated": False,
                "exit_code": None,
                "error": "untyped stop result",
            }
        if result.get("terminated") is True:
            owned_pids.discard(pid)
        return result

    def record_command(phase: str, command: str, expected_outcome: str) -> dict[str, Any]:
        record = backend.run_helper(helper_path, command)
        record["phase"] = phase
        credential_commands.append(record)
        if record.get("outcome") != expected_outcome:
            run_errors.append(
                f"credential {phase}: {command} outcome {record.get('outcome')!r} "
                f"is not {expected_outcome!r}"
            )
        return record

    def cleanup_credential() -> None:
        nonlocal credential_cleaned
        if credential_cleaned or not seeded:
            return
        credential_cleaned = True
        delete = record_command(
            "cleanup_delete_if_a", "delete-if-a", "removed-and-missing"
        )
        observation["credential"]["cleanup_delete_if_a"] = delete
        final = record_command("final_preflight", "preflight", "missing")
        observation["credential"]["final_preflight"] = final
        observation["cleanup"]["credential_deleted_only_if_a"] = (
            delete.get("outcome") == "removed-and-missing"
        )
        observation["cleanup"]["credential_target_missing_after"] = (
            final.get("outcome") == "missing"
        )

    def cleanup_preferences() -> None:
        nonlocal lock_handle
        if lock_handle is not None:
            try:
                backend.unlock_preferences(lock_handle)
            finally:
                lock_handle = None
        try:
            backend.remove_preferences_file(preferences_path)
            backend.remove_preferences_root(data_root)
        except (TrialRefused, OSError) as exc:
            run_errors.append(f"preferences cleanup failed: {type(exc).__name__}")
        file_absent = not os.path.lexists(str(preferences_path))
        observation["preferences"]["cleanup_removed"] = file_absent
        observation["cleanup"]["preferences_removed"] = file_absent

    try:
        installer_path = product_manifest["installer"]["path"]
        exit_code, error = backend.run_installer(installer_path, ["/S", "/NS"])
        registry = backend.read_registry_views()
        root_raw, root_view = trial.choose_registry_root(registry)
        install_files = (
            backend.snapshot_install_files(root_raw)
            if root_raw is not None
            else _install_summary_files(None)
        )
        observation["install"] = {
            "args": ["/S", "/NS"],
            "exit_code": exit_code,
            "error": error,
            "registry": registry,
            "observed_install_root": root_raw,
            "observed_registry_view": root_view,
            "install_files": install_files,
        }
        display_version = (
            registry.get(root_view, {}).get("display_version")
            if root_view is not None and isinstance(registry.get(root_view), dict)
            else None
        )
        observation["product"]["registry"] = {
            "observed_install_root": root_raw,
            "observed_registry_view": root_view,
            "display_version": display_version,
            "display_name": (
                registry.get(root_view, {}).get("display_name")
                if root_view is not None and isinstance(registry.get(root_view), dict)
                else None
            ),
        }
        if error is not None or exit_code != 0:
            raise _Abort(f"installer did not exit 0 (exit {exit_code!r}, error {error!r})")
        if root_raw is None:
            raise _Abort("installer did not record an install location")
        try:
            parsed_root = base.parse_windows_path(
                root_raw, "observed install root"
            )
        except base.ContractError as exc:
            raise _Abort(str(exc)) from exc
        if not base.same_path(parsed_root, default_root):
            raise _Abort("installer did not install to the native default per-user root")
        if not install_files.get("app_exe_exists"):
            raise _Abort("installed alloto-desktop.exe is missing")
        if install_files.get("app_exe_sha256") != product_manifest["staged_binary"]["sha256"]:
            raise _Abort("installed executable digest does not match the staged product binary")
        installed_pe = install_files.get("app_exe_pe_machine")
        if installed_pe != contract.ARCH:
            raise _Abort(f"installed executable PE architecture {installed_pe!r} is not x64")
        observation["product"]["installed_exe_sha256"] = install_files.get("app_exe_sha256")
        observation["product"]["installed_exe_pe_machine"] = installed_pe
        exe_path = base.join_windows(parsed_root, contract.DESKTOP_EXECUTABLE_NAME)
        exe_text = str(exe_path)

        # Temporary exact-program outbound block before any product launch.
        # Ownership is recorded before the side-effecting call so cleanup still
        # targets the unique rule after a verification failure or timeout.
        egress_program = exe_text
        egress_attempted = True
        observation["egress_block"]["creation_attempted"] = True
        block = backend.add_egress_block(exe_text, egress_rule)
        egress_installed = True
        observation["egress_block"].update(block)

        preflight = record_command("preflight_before_seed", "preflight", "missing")
        observation["credential"]["preflight_before_seed"] = preflight
        if preflight.get("outcome") != "missing":
            raise _Abort("product credential target is not missing before seed")

        backend.ensure_preferences_root(data_root)
        observation["preferences"]["root_created_by_trial"] = True

        for scenario in contract.SCENARIOS:
            name = scenario["name"]
            if scenario["credential"] == "seeded_a" and not seeded:
                seed = record_command("seed", "seed", "stored-and-verified")
                observation["credential"]["seed"] = seed
                # Cleanup may now attempt delete-if-a, which deletes only exactly A.
                seeded = True
                if seed.get("outcome") != "stored-and-verified":
                    raise _Abort("fixture helper did not seed and verify synthetic A")
            backend.remove_preferences_file(preferences_path)
            payload = contract.preferences_payload(scenario["remember"])
            snapshot = backend.write_preferences_file(preferences_path, payload)
            expected_digest = contract.preferences_digest(scenario["remember"])
            if snapshot != {
                "exists": True,
                "sha256": expected_digest["sha256"],
                "bytes": expected_digest["bytes"],
            }:
                raise _Abort(f"{name}: preferences read-back mismatch")
            lock_info = {"exclusive_lock": False, "exclusive_lock_verified": False}
            if scenario["exclusive_lock"]:
                lock = backend.lock_preferences_exclusive(preferences_path)
                lock_handle = lock["handle"]
                lock_info = {
                    "exclusive_lock": True,
                    "exclusive_lock_verified": lock["exclusive_verified"] is True,
                }
            if scenario["credential"] == "missing":
                before = record_command(f"before:{name}", "preflight", "missing")
            else:
                before = record_command(f"before:{name}", "verify-a", "match")
            if before.get("outcome") != (
                "missing" if scenario["credential"] == "missing" else "match"
            ):
                raise _Abort(f"{name}: credential state is not the planned state before launch")

            handle = backend.start_ordinary(exe_text)
            pid = handle.get("pid")
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                raise _Abort(f"{name}: launch did not return a positive PID")
            owned_pids.add(pid)
            launch: dict[str, Any] = {
                "pid": pid,
                "exe_path": exe_text,
                "exe_sha256": backend.file_sha256(exe_text),
                "ordinary": True,
                "probe": False,
                "args": [],
                "env_flags": ["LANG=en_US.UTF-8"],
            }
            visible = backend.wait_visible_window(pid, LAUNCH_TIMEOUT_SECONDS)
            launch["visible_window"] = visible
            if visible.get("found") is True:
                witness = backend.capture_startup_evidence(
                    pid,
                    int(visible["hwnd"]),
                    str(visible["title"]),
                    prepared_evidence_dir / contract.evidence_file_name(name),
                )
            else:
                witness = _unproven_witness("no_visible_window", pid, None)
            if witness.get("captured") is not True:
                run_errors.append(
                    f"{name}: visible evidence is unproven ({witness.get('reason')!r})"
                )
            stop = stop_owned(pid)
            if lock_handle is not None:
                backend.unlock_preferences(lock_handle)
                lock_handle = None

            if scenario["credential"] == "missing":
                after = record_command(f"after:{name}", "preflight", "missing")
            else:
                after = record_command(f"after:{name}", "verify-a", "match")
            prefs_after = backend.snapshot_file(str(preferences_path))
            unchanged = prefs_after == snapshot
            entry = {
                "name": name,
                "expected": scenario["expect"],
                "preferences": {
                    "remember": scenario["remember"],
                    "safe_flags": dict(contract.SAFE_FLAGS),
                    "payload_sha256": expected_digest["sha256"],
                    "payload_bytes": expected_digest["bytes"],
                    **lock_info,
                    "before_sha256": snapshot["sha256"],
                    "after_sha256": prefs_after.get("sha256"),
                    "unchanged": unchanged,
                },
                "credential_before": before,
                "launch": launch,
                "witness": witness,
                "stop": stop,
                "credential_after": after,
                "post_preferences_unchanged": unchanged,
            }
            observation["scenarios"].append(entry)
            if visible.get("found") is not True:
                run_errors.append(f"{name}: no ordinary visible window was observed")
            if stop.get("terminated") is not True:
                run_errors.append(f"{name}: the launched PID was not terminated")
                raise _Abort(f"{name}: launched PID could not be confirmed stopped")
            if not unchanged:
                run_errors.append(f"{name}: preferences changed during launch")
            if after.get("outcome") != before.get("outcome"):
                raise _Abort(f"{name}: credential state changed during launch")

        observation["egress_block"]["active_during_all_launches"] = bool(
            egress_installed and observation["scenarios"]
        )
    except _Abort as exc:
        observation["aborted"] = str(exc)
        run_errors.append(f"trial aborted: {exc}")
    except TrialRefused as exc:
        observation["aborted"] = str(exc)
        run_errors.append(f"trial refused: {exc}")
    except Exception as exc:  # keep a diagnostic observation without hiding the failure
        observation["aborted"] = f"{type(exc).__name__}: {exc}"
        run_errors.append(f"trial aborted: {type(exc).__name__}: {exc}")
    finally:
        try:
            for owned_pid in sorted(owned_pids):
                late_stop = stop_owned(owned_pid)
                if late_stop.get("terminated") is not True:
                    run_errors.append(
                        f"launched PID {owned_pid} was not confirmed stopped: {late_stop!r}"
                    )
        finally:
            try:
                cleanup_credential()
            finally:
                try:
                    cleanup_preferences()
                finally:
                    if egress_attempted:
                        if owned_pids:
                            # Never allow egress again while an owned PID may still run.
                            observation["egress_block"][
                                "retained_for_unstopped_process"
                            ] = True
                            run_errors.append(
                                "egress block retained until runner teardown because a "
                                f"launched PID was not confirmed stopped: {sorted(owned_pids)}"
                            )
                        else:
                            try:
                                removed = backend.remove_egress_block(
                                    egress_rule, egress_program or ""
                                )
                                egress_removed = removed.get("verified_absent") is True
                                observation["egress_block"]["removed_after"] = True
                                observation["egress_block"]["removed_verified"] = egress_removed
                                observation["cleanup"]["egress_rule_removed"] = egress_removed
                            except Exception as exc:
                                run_errors.append(
                                    f"egress block removal failed: {type(exc).__name__}: {exc}"
                                )
                    trial._write_observation(observation_path, observation)

    if not egress_removed and egress_attempted:
        run_errors.append("the temporary egress block was not confirmed removed")
    return observation, run_errors


def _scenario_diagnostic(scenario: dict[str, Any]) -> str:
    """Render allowlisted capture provenance only; never interpret pixels."""
    witness = scenario.get("witness") or {}
    name = scenario.get("name")
    expected_label = next(
        (item["expect_label"] for item in contract.SCENARIOS if item["name"] == name),
        "unknown",
    )
    return (
        f"scenario  {name}: expected_for_human {expected_label} "
        f"captured {witness.get('captured')} reason {witness.get('reason')} "
        f"attempts {witness.get('attempts')} "
        f"file {witness.get('file')} bytes {witness.get('bytes')} "
        f"size {witness.get('width')}x{witness.get('height')}"
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reviewed-sha", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--observation", required=True, type=Path)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    contract._harden_console_streams()
    args = parse_args(argv)
    if not trial.is_windows_host():
        print(
            "FAIL  the installed-key startup trial performs native Windows installs and "
            "launches; refusing on this platform",
            file=sys.stderr,
        )
        return 1
    try:
        observation, run_errors = run_trial(
            REPO_ROOT,
            args.reviewed_sha,
            args.manifest,
            args.observation,
            args.evidence_dir,
            InstalledKeyBackend(),
        )
    except (TrialRefused, trial.TrialRefused, base.ContractError, OSError) as exc:
        print(f"REFUSED  {exc}", file=sys.stderr)
        return 1
    for scenario in observation.get("scenarios", []):
        print(_scenario_diagnostic(scenario))
    print(f"observation written: {args.observation}")
    for error in run_errors:
        print(f"FAIL  {error}", file=sys.stderr)
    if run_errors:
        return 1
    print(
        "ok    installed-key observations and evidence captured; run "
        "installed_key_contract.py for the automated setup/control verdict; "
        f"key_state={contract.KEY_STATE_MACHINE} "
        "(manual visual review pending; key state not judged)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
