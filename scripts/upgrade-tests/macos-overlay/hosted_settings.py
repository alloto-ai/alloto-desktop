#!/usr/bin/env python3
"""Manual hosted macos-15 acceptance: installed ordinary Settings retention.

This is the smallest durable first row for the ARM64 retention matrix. It runs
on a disposable GitHub-hosted macos-15 runner against the two unsigned DMGs
produced by the trusted ``build_pair.py`` inputs (old ``0a8c74b`` and the
reviewed merged main commit, no test-only Cargo feature). The runner, not a Tart
guest, is the isolation boundary.

It proves, in one ordinary Settings flow and nothing else:

* the old DMG is mounted read-only and its executable digest is verified, then
  the same bundle is installed and launched from the throwaway Applications
  root with a proven PID, path, and bundle version;
* the initial Settings text is read exactly, then a real language change is made
  through the installed window and the native preferences file changes;
* after a PID-scoped normal quit and reopen, the same visible value and the same
  preference digest are still present;
* the new DMG replaces the old bundle at the same path, and the same visible
  value and preference digest survive that overlay;
* a second explicit language change in the new build, then another PID-scoped
  quit and reopen, keeps the new visible value and digest.

Input is never trusted blindly. Before each PID-targeted event, the installed
PID must be frontmost/active (``foreground=true``), the captured window must
still be its only on-screen layer-0 window at the captured bounds, and a
front-to-back hit test must find that exact window at the event point first.
If Accessibility trust or that foreground/unobstructed proof cannot be
established, the job fails *pending* (``pending-input``) instead of claiming a
Settings result. No Dock or TCC setting is changed, no SecurityAgent dialog is
touched, and every quit/cleanup is scoped to the exact launched PID.

Key retention, the Key/Test/Save surface, any loopback or test endpoint, and any
signing or notarization are out of scope. They cannot influence this result.

Usage:
    python3 scripts/upgrade-tests/macos-overlay/hosted_settings.py \
      --manifest "$RUNNER_TEMP/alloto-hosted-settings-pair/manifest.json" \
      --evidence "$RUNNER_TEMP/alloto-hosted-settings-evidence"
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

import guest_trial as base  # noqa: E402

APPROVED_COMPONENTS = base.APPROVED_PREFERENCES_COMPONENTS
PREFERENCES_KEYS = {
    "version", "language", "sync_new_models", "auto_update", "remember_key",
    "selected_model", "target_scope",
}
FULL_SHA = base.FULL_SHA
SHA256 = re.compile(r"[0-9a-f]{64}")
SEMVER = re.compile(r"\d+\.\d+\.\d+")
PREFERENCES_PLAN_KIND = base.PREFERENCES_PLAN_KIND
LAYOUT_VERSION = base.LAYOUT_VERSION
RESULT_PASSED = "passed"
RESULT_PENDING_INPUT = "pending-input"
RESULT_FAILED = "failed"


class HostedError(Exception):
    pass


class PendingInput(HostedError):
    """A precondition that only the environment can satisfy is not met.

    The run must never be reported as a Settings result: it exits non-zero with
    ``result=pending-input`` so the workflow cannot show a green Settings pass.
    """


def fail(message: str) -> None:
    raise HostedError(message)


def digest_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def parse_preferences_payload(text: str) -> dict[str, object]:
    values: dict[str, object] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        key, separator, value = line.partition("=")
        if not separator:
            fail(f"native preferences line {number} has no '='")
        key = key.strip()
        value = value.strip()
        if key in values:
            fail(f"duplicate native preferences key {key!r}")
        if key == "version":
            if not value.isdigit():
                fail("native preferences version is not a positive integer")
            values[key] = int(value)
        elif key == "language":
            if value not in ("system", "english", "chinese"):
                fail(f"unexpected language value {value!r}")
            values[key] = value
        elif key in ("sync_new_models", "auto_update", "remember_key"):
            if value not in ("true", "false"):
                fail(f"{key} is not a boolean: {value!r}")
            values[key] = value == "true"
        elif key in ("selected_model", "target_scope"):
            values[key] = value
        else:
            fail(f"unexpected native preferences key {key!r}")
    if values.get("version") != 1:
        fail(f"native preferences version is {values.get('version')!r}, expected 1")
    missing = sorted(PREFERENCES_KEYS - set(values))
    if missing:
        fail(f"native preferences record is missing expected keys {missing!r}")
    return values


def read_preferences_file(path: Path, label: str) -> dict | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        fail(f"{label}: cannot open the native preferences record {path}: {exc}")
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            fail(f"{label}: the native preferences path is not a regular file")
        if info.st_uid != os.geteuid():
            fail(f"{label}: the native preferences file is not owned by this account")
        if stat.S_IMODE(info.st_mode) & 0o077:
            fail(f"{label}: the native preferences file is accessible to other users")
        if not 0 < info.st_size <= base.PREFERENCES_LIMIT:
            fail(f"{label}: the native preferences record has implausible size {info.st_size}")
        payload = stream.read(base.PREFERENCES_LIMIT + 1)
    if len(payload) != info.st_size:
        fail(f"{label}: the native preferences record changed size during read")
    text = payload.decode("utf-8")
    return {
        "path": str(path),
        "values": parse_preferences_payload(text),
        "raw": text,
        "sha256": digest_bytes(payload),
        "bytes": info.st_size,
        "mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "uid": info.st_uid,
    }


def network_deny_profile() -> str:
    """Deny every network destination; the launch does nothing but Settings."""
    return "(version 1)\n(allow default)\n(deny network*)\n"


def validate_manifest(manifest: dict) -> None:
    """Validate the trusted build_pair pair and its preferences plan offline."""
    if manifest.get("kind") != "alloto-macos-overlay-inputs":
        fail(f"unexpected manifest kind: {manifest.get('kind')!r}")
    if manifest.get("schema") != 1:
        fail("the DMG pair manifest schema must be 1")
    plan = manifest.get("preferences")
    if not isinstance(plan, dict):
        fail("the DMG pair manifest has no preferences plan")
    if plan.get("kind") != PREFERENCES_PLAN_KIND:
        fail(f"unexpected preferences plan kind: {plan.get('kind')!r}")
    if plan.get("schema") != LAYOUT_VERSION:
        fail(f"unexpected preferences plan schema: {plan.get('schema')!r}")
    support = plan.get("support")
    if not isinstance(support, str) or not support:
        fail("the preferences plan has no support identifier")
    plan_digest = manifest.get("preferences_plan_sha256")
    if not isinstance(plan_digest, str) or not SHA256.fullmatch(plan_digest):
        fail("the preferences plan digest is not a lowercase SHA-256")
    seen_dmg: set[str] = set()
    seen_executable: set[str] = set()
    for side in ("old", "new"):
        info = manifest.get(side)
        if not isinstance(info, dict):
            fail(f"manifest has no {side} object")
        commit = info.get("commit")
        if not isinstance(commit, str) or not FULL_SHA.fullmatch(commit):
            fail(f"{side} commit is not a full git object id: {commit!r}")
        version = info.get("version")
        if not isinstance(version, str) or not SEMVER.fullmatch(version):
            fail(f"{side} version is not semver: {version!r}")
        dmg_name = info.get("dmg")
        if not isinstance(dmg_name, str) or "/" in dmg_name or dmg_name in ("", ".", ".."):
            fail(f"{side} DMG name is not a plain filename: {dmg_name!r}")
        dmg_digest = info.get("dmg_sha256")
        if not isinstance(dmg_digest, str) or not SHA256.fullmatch(dmg_digest):
            fail(f"{side} DMG digest is not a lowercase SHA-256: {dmg_digest!r}")
        executable_digest = info.get("app_executable_sha256")
        if not isinstance(executable_digest, str) or not SHA256.fullmatch(executable_digest):
            fail(f"{side} executable digest is not a lowercase SHA-256: {executable_digest!r}")
        if info.get("preferences_support") != support:
            fail(f"the {side} package does not declare the plan's preferences support "
                 f"{support!r}")
        if dmg_digest in seen_dmg:
            fail("old and new DMG digests must differ")
        seen_dmg.add(dmg_digest)
        if executable_digest in seen_executable:
            fail("old and new executable digests must differ")
        seen_executable.add(executable_digest)
    if manifest["old"]["commit"] == manifest["new"]["commit"]:
        fail("old and new commits must differ")
    if manifest["old"]["version"] == manifest["new"]["version"]:
        fail("old and new versions must differ")


def format_summary(report: dict) -> list[str]:
    settings = report.get("settings_retention") or report.get("settings") or {}
    install = report.get("install", {})
    return [
        f"- result: {report.get('result')}",
        "- Old DMG mounted and installed executable verified: "
        f"{install.get('old', {}).get('verified')}",
        f"- New DMG installed at the same path: {install.get('new', {}).get('same_path')}",
        f"- Settings changed through the installed window: {settings.get('changed')}",
        f"- Settings visible value: {settings.get('visible_value')}",
        "- Settings digest after old quit/reopen unchanged: "
        f"{settings.get('old_reopen_digest_unchanged')}",
        "- Settings digest after same-path overlay unchanged: "
        f"{settings.get('overlay_digest_unchanged')}",
        "- Settings digest after new quit/reopen unchanged: "
        f"{settings.get('new_reopen_digest_unchanged')}",
        "- Key: not attempted (out of scope; unavailable Key or signing cannot "
        "affect this result)",
    ]


class HostedSettingsTrial(base.Trial):
    def __init__(self, manifest_path: Path, evidence: Path) -> None:
        self.manifest_path = manifest_path.resolve()
        if self.manifest_path.is_symlink() or not self.manifest_path.is_file():
            fail("manifest is missing, not regular, or a symlink")
        self.manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        # build_pair writes the DMGs next to its manifest; that directory is the
        # containment root for the trusted artifacts.
        self.source = self.manifest_path.parent.resolve()
        validate_manifest(self.manifest)
        self.preferences_plan = self.manifest["preferences"]
        self.evidence_dir = evidence.resolve()
        if self.evidence_dir.exists():
            fail(f"evidence directory already exists: {self.evidence_dir}")
        self.evidence_dir.mkdir(mode=0o700, parents=True)
        self.logs_dir = self.evidence_dir / "logs"
        self.logs_dir.mkdir(mode=0o700)
        self.shots_dir = self.evidence_dir / "screenshots"
        self.shots_dir.mkdir(mode=0o700)
        self.root = Path(tempfile.mkdtemp(prefix="alloto-hosted-settings-")).resolve()
        for name in ("Applications", "mnt", "logs", "cwd", "shots"):
            (self.root / name).mkdir(mode=0o700)
        self.swift_cache = self.root / "swift-cache"
        self.swift_cache.mkdir(mode=0o700)
        self.native_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        self.native_preferences = self.native_home.joinpath(*APPROVED_COMPONENTS)
        self.profile = self.root / "deny-network.sb"
        self.profile.write_text(network_deny_profile(), encoding="utf-8")
        self.prepared_windows: dict[int, dict] = {}
        self.expected_windows: dict[int, int] = {}
        self.input_captures: dict[int, dict] = {}
        self.title_crops: list[dict] = []
        self.phase_screenshots: dict[str, dict] = {}
        self.gui_environment: dict | None = None
        self.processes: dict[int, subprocess.Popen] = {}
        self.children: set[int] = set()
        self.mounts: list[Path] = []
        self.installed_app = self.root / "Applications" / "Alloto.app"
        self.bounds_helper = base.regular_file(HERE / "macos-window-bounds.swift",
                                               "window bounds helper")
        self.resize_helper = base.regular_file(HERE / "macos-window-resize.swift",
                                               "window resize helper")
        self.crop_helper = base.regular_file(HERE / "macos-image-crop.swift",
                                             "image crop helper")
        self.ocr_helper = base.regular_file(HERE / "macos-ocr-text.swift", "OCR helper")
        self.input_helper = base.regular_file(HERE / "macos-input.swift", "input helper")
        self.hosted_input_helper = base.regular_file(HERE / "macos-hosted-input.swift",
                                                     "hosted input helper")
        self.ax_helper = base.regular_file(HERE / "macos-ax-tree.swift", "AX helper")
        self.window_helper = base.regular_file(
            REPO_ROOT / "scripts" / "release" / "macos-window-id.swift",
            "window id helper")
        self.foreground_helper = base.regular_file(
            REPO_ROOT / "scripts" / "release" / "macos-window-foreground.swift",
            "foreground window helper")
        self.minimum_check = base.regular_file(
            REPO_ROOT / "scripts" / "check-macos-minimum.sh", "minimum OS check")
        self.lines: list[str] = []
        self.evidence: dict = {
            "schema": 1,
            "kind": "alloto-hosted-arm64-settings",
            "started_at": base.START,
            "result": "running",
            "runner": {},
            "manifest": {
                "path": str(self.manifest_path),
                "sha256": base.sha256_file(self.manifest_path),
            },
            "install": {},
            "launch": {},
            "input": {},
            "settings_retention": {
                "changed": False,
                "visible_value": None,
                "old_reopen_digest_unchanged": False,
                "overlay_digest_unchanged": False,
                "new_reopen_digest_unchanged": False,
            },
            "non_claims": [],
        }
        self._verify_manifest_files()
        self._validate_preferences_plan()

    # -- inherited GUI helpers use these environment seams -----------------

    def native_env(self) -> dict[str, str]:
        env = dict(os.environ)
        for name in ("CFFIXED_USER_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                     "XDG_DATA_HOME", "XDG_STATE_HOME", "CFPREFERENCES_AVOID_DAEMON"):
            env.pop(name, None)
        env["HOME"] = str(self.native_home)
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
        env["USER"] = pwd.getpwuid(os.geteuid()).pw_name
        env["LOGNAME"] = env["USER"]
        env["SHELL"] = env.get("SHELL") or "/bin/zsh"
        return env

    def launch_env(self) -> dict[str, str]:
        return self.native_env()

    def swift_env(self) -> dict[str, str]:
        env = self.native_env()
        env["CLANG_MODULE_CACHE_PATH"] = str(self.swift_cache)
        return env

    def gui_env(self) -> dict[str, str]:
        return self.swift_env()

    # -- hosted adaptations ------------------------------------------------

    def _verify_manifest_files(self) -> None:
        root = self.manifest_path.parent.resolve()
        for side in ("old", "new"):
            info = self.manifest[side]
            dmg = (root / info["dmg"]).resolve()
            if dmg.parent != root:
                fail(f"{side} DMG escapes the pair output directory")
            if dmg.is_symlink() or not dmg.is_file() or dmg.stat().st_size == 0:
                fail(f"{side} DMG is missing, empty, or a symlink: {dmg}")
            if base.sha256_file(dmg) != info["dmg_sha256"]:
                fail(f"{side} DMG checksum does not match the manifest")

    def gui_prepare_window(self, pid: int) -> dict:
        """Try the #72 resize, but never fail solely because AX is unavailable."""
        if pid in self.prepared_windows:
            return self.prepared_windows[pid]
        before, before_reason = self.gui_bounds(pid)
        if before is None:
            raise PendingInput(f"prepare window: no provable window for pid {pid}: {before_reason}")
        completed = self.gui_swift(self.resize_helper, str(pid), timeout=60)
        after, after_reason = self.gui_bounds(pid)
        record = {
            "before": before,
            "after": after,
            "resize_exit": completed.returncode,
            "resize_output": (completed.stdout + completed.stderr).strip()[-400:],
            "resize_applied": completed.returncode == 0 and after is not None,
            "reason": None if completed.returncode == 0 else
                      "Accessibility resize unavailable; placement is OCR-only "
                      "and no TCC change was attempted",
            "after_reason": after_reason,
        }
        self.prepared_windows[pid] = record
        self.log("prepared the hosted GUI window", pid=pid,
                 resize_applied=record["resize_applied"],
                 before=f"{before['width']}x{before['height']}",
                 after=None if after is None else f"{after['width']}x{after['height']}")
        return record

    def gui_input_trust(self) -> dict:
        completed = self.gui_swift(self.ax_helper, "trusted", timeout=90)
        observed = completed.stdout.strip()
        return {
            "observed": observed,
            "exit": completed.returncode,
            "trusted": completed.returncode == 0 and observed == "trusted=true",
            "note": "a false value records pending-input; no TCC change is attempted",
        }

    def activate(self, pid: int) -> dict:
        completed = self.gui_swift(self.input_helper, "activate", str(pid), timeout=60)
        return {"exit": completed.returncode,
                "stdout": completed.stdout.strip()[-200:],
                "stderr": completed.stderr.strip()[-200:]}

    def require_foreground(self, pid: int, label: str) -> dict:
        """Establish foreground at launch; the hosted input helper rechecks at post time."""
        self.activate(pid)
        time.sleep(0.2)
        line, reason = self.window_line(self.foreground_helper, pid, label)
        fields = line.split() if line else []
        if len(fields) != 5 or fields[0] != str(self.expected_windows.get(pid)):
            raise PendingInput(
                f"{label}: the exact installed PID {pid} window is not proven "
                f"frontmost/active: {reason or line!r}. "
                "No input event was posted and no TCC change was attempted.")
        return {"pid": pid, "window": line, "foreground": True}

    def gui_screenshot(self, pid: int, label: str) -> dict:
        try:
            screenshot = super().gui_screenshot(pid, label)
        except base.TrialError as exc:
            raise PendingInput(f"{label}: window capture could not be proven: {exc}") from exc
        self.input_captures[pid] = screenshot
        return screenshot

    def captured_input_bounds(self, pid: int | None, screenshot: dict, label: str) -> dict:
        bounds = screenshot.get("window_bounds", {})
        window = self.expected_windows.get(pid) if pid is not None else None
        if (window is None or bounds.get("pid") != pid or bounds.get("number") != window
                or screenshot.get("window_number") != window):
            raise PendingInput(f"{label}: the capture does not prove the launched window for PID {pid}")
        return bounds

    def post_hosted_input(self, action: str, bounds: dict, x: float, y: float,
                          label: str, *args: str) -> subprocess.CompletedProcess[str]:
        target = (bounds[key] for key in ("pid", "number", "x", "y", "width", "height"))
        try:
            completed = self.gui_swift(self.hosted_input_helper, action, *map(str, target),
                                       str(x), str(y), *args, timeout=60)
        except base.TrialError as exc:
            raise PendingInput(f"{label}: hosted input helper could not finish: {exc}") from exc
        if completed.returncode != 0:
            raise PendingInput(f"{label}: hosted input stopped (exit {completed.returncode}): "
                               f"{completed.stderr.strip()[-300:]}")
        return completed

    def gui_scroll(self, pid: int, lines: int) -> dict:
        screenshot = self.input_captures.get(pid) or self.gui_screenshot(pid, f"input-window-{pid}")
        bounds = self.captured_input_bounds(pid, screenshot, "scroll")
        x = bounds["x"] + bounds["width"] / 2
        y = bounds["y"] + bounds["height"] / 2
        self.post_hosted_input("scroll", bounds, x, y, "scroll", str(lines))
        return {"lines": lines, "point": [round(x, 1), round(y, 1)]}

    def gui_click(self, entry: dict, bounds: dict, screenshot: dict, label: str,
                  *, offset: float = 0.0) -> dict:
        pid = bounds.get("pid")
        if self.captured_input_bounds(pid, screenshot, label) != bounds:
            raise PendingInput(f"{label}: click bounds do not match the window capture")
        scale_x = bounds["width"] / screenshot["width"]
        scale_y = bounds["height"] / screenshot["height"]
        x = bounds["x"] + (entry["x"] + entry["width"] / 2 + offset) * scale_x
        y = bounds["y"] + (entry["y"] + entry["height"] / 2) * scale_y
        completed = self.post_hosted_input("click", bounds, x, y, label)
        point = [round(x, 1), round(y, 1)]
        self.log("posted a PID-targeted GUI click", label=label, text=entry.get("text"), screen=point)
        return {"label": label, "text": entry.get("text"), "screen": point, "exit": completed.returncode,
                "stdout": completed.stdout.strip()[-300:], "stderr": completed.stderr.strip()[-300:]}

    def gui_open_settings(self, pid: int, label: str) -> dict:
        """Open Settings and leave the language controls visible for the caller."""
        plan = self.preferences_plan
        self.activate(pid)
        geometry = self.gui_prepare_window(pid)
        if not geometry.get("resize_applied"):
            raise PendingInput(
                f"{label}: the installed window could not be proven extended below the menu "
                "bar, so the Settings rows are not proven unobstructed; no Settings result "
                "is claimed and no Dock or TCC change was made")
        self.gui_scroll(pid, 30)
        page = self.gui_capture(pid, f"{label}-settings-nav")
        nav = self.gui_nav_target(page["entries"], plan["ui"]["settings_nav_labels"])
        if nav is None:
            self.gui_scroll(pid, 30)
            page = self.gui_capture(pid, f"{label}-settings-nav-retry")
            nav = self.gui_nav_target(page["entries"], plan["ui"]["settings_nav_labels"])
        if nav is None:
            fail(f"{label}: Settings navigation is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        self.gui_click(nav, page["bounds"], page["screenshot"], f"{label}-settings-nav")
        time.sleep(1.2)
        last = page
        segments = [labels for labels in plan["language"]["segment_labels"].values()]
        for attempt in range(6):
            if attempt:
                self.gui_scroll(pid, -12)
            last = self.gui_capture(pid, f"{label}-settings-{attempt}")
            if (self.gui_find(last["entries"], plan["ui"]["language_page_labels"]) is not None
                    and any(self.gui_find(last["entries"], labels) is not None
                            for labels in segments)):
                return last
        return last

    def parse_native_preferences(self, label: str) -> dict | None:
        return read_preferences_file(self.native_preferences, label)

    def native_quit(self, pid: int, label: str, timeout: int = 15) -> dict:
        """Quit normally with a PID-scoped request only; never a global quit."""
        completed = self.gui_swift(self.input_helper, "terminate", str(pid), timeout=60)
        if completed.returncode != 0:
            fail(f"{label}: the PID-scoped normal quit request was not accepted "
                 f"(exit {completed.returncode}); no global quit was posted")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            process = self.processes.get(pid)
            if process is not None:
                if process.poll() is not None:
                    break
            elif not base.process_alive(pid):
                break
            time.sleep(0.2)
        process = self.processes.get(pid)
        still_alive = process.poll() is None if process is not None else base.process_alive(pid)
        if still_alive:
            fail(f"{label}: the app did not quit after the PID-scoped terminate request; "
                 "no global quit fallback is used")
        exit_status = process.returncode if process is not None else None
        absent = self.proven_absent_window(pid, f"{label} quit")
        record = {
            "method": "ns_running_application_terminate",
            "scope": "exact launched PID only; no global quit fallback",
            "exit_status": exit_status,
            "still_alive": False,
            "window_after_quit": "absent",
            "window_lookup_after_quit": absent["lookup"],
            "window_lookup_exit_code": absent["exit_code"],
        }
        self.log("quit the installed app with a PID-scoped normal request", label=label,
                 exit_status=exit_status)
        return record

    def write(self) -> None:
        self.evidence["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        (self.evidence_dir / "evidence.json").write_text(
            json.dumps(self.evidence, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        os.chmod(self.evidence_dir / "evidence.json", 0o600)
        (self.evidence_dir / "SUMMARY.md").write_text(self.summary(), encoding="utf-8")

    def summary(self) -> str:
        lines = [
            "# Hosted ARM64 Settings retention",
            "",
            *format_summary(self.evidence),
            "",
        ]
        for claim in self.evidence.get("non_claims", []):
            lines.append(f"- {claim}")
        return "\n".join(lines).rstrip() + "\n"

    def cleanup(self) -> None:
        for pid in list(self.children):
            try:
                self.stop_process(pid)
            except Exception:
                pass
        for mount in list(self.mounts):
            try:
                self.detach_dmg(mount)
            except Exception:
                pass


def require_hosted_runner() -> dict:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        fail("this acceptance only runs on a disposable GitHub-hosted runner")
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        fail("this acceptance refuses anything except RUNNER_ENVIRONMENT=github-hosted")
    if sys.platform != "darwin":
        fail("this acceptance requires macOS")
    machine = os.uname().machine
    if machine != "arm64":
        fail(f"this acceptance requires native arm64, observed {machine!r}")
    if not base.SANDBOX_EXEC.is_file():
        fail("sandbox-exec is unavailable")
    return {
        "github_actions": os.environ.get("GITHUB_ACTIONS"),
        "runner_environment": os.environ.get("RUNNER_ENVIRONMENT"),
        "platform": sys.platform,
        "machine": machine,
        "macos": subprocess.run(["/usr/bin/sw_vers", "-productVersion"],
                                capture_output=True, text=True, check=False).stdout.strip(),
        "sandbox_exec": str(base.SANDBOX_EXEC),
    }


def _launch(trial: HostedSettingsTrial, label: str, version: str) -> dict:
    launched = trial.launch(label, trial.installed_app, version,
                            env=trial.native_env(), profile=trial.profile,
                            environment_mode="native")
    pid = launched["pid"]
    trial.expected_windows[pid] = int(launched["record"]["window"]["window_id"])
    trial.input_captures.pop(pid, None)
    return launched


def _unchanged(before: dict, after: dict | None) -> bool:
    return after is not None and after.get("sha256") == before.get("sha256")


def run_settings_flow(trial: HostedSettingsTrial) -> None:
    plan = trial.preferences_plan
    old_info = trial.manifest["old"]
    new_info = trial.manifest["new"]
    language = plan["language"]["field"]
    selected = plan["language"]["selected_value"]
    second = plan["second_change"]

    initial = trial.parse_native_preferences("initial")
    trial.evidence["settings_retention"]["initial"] = initial
    if initial is not None:
        fail("the runner's native Alloto preferences already exist; refuse a dirty runner")

    trial.evidence["install"]["old"] = {
        "verified": True,
        "same_path": str(trial.installed_app),
        **trial.install("old", trial.installed_app, None, None, "settings-old"),
    }
    old_launch = _launch(trial, "settings-old-zero-arg", old_info["version"])
    trial.evidence["launch"]["old"] = old_launch["record"]
    old_pid = old_launch["pid"]

    trust = trial.gui_input_trust()
    trial.evidence["input"]["trust"] = trust
    if not trust["trusted"]:
        raise PendingInput(
            "the hosted runner does not report Accessibility trust for synthetic input; "
            "no Settings change was attempted and no TCC change was made")
    trial.require_foreground(old_pid, "old-launch")
    trial.evidence["input"]["old_foreground"] = True

    trial.evidence["settings_retention"]["initial_visible"] = trial.gui_verify_language(
        old_pid, plan["language"]["system_value"], "old-initial-language")
    trial.evidence["settings_retention"]["old_version_visible"] = trial.gui_verify_about_version(
        old_pid, old_info["version"], "old-about")
    if trial.native_preferences.exists() or trial.native_preferences.is_symlink():
        fail("reading the ordinary window created the preferences file without a user change")

    change = trial.gui_select_language(old_pid, selected, "old-language")
    after_change = change["after"]
    if after_change is None or after_change["values"].get(language) != selected:
        fail("the language change was not persisted")
    trial.evidence["settings_retention"]["change"] = {
        "segment": change["segment"],
        "transition": change["transition"],
        "digest": after_change["sha256"],
        "phase_screenshots": change["phase_screenshots"],
    }
    trial.evidence["settings_retention"]["changed"] = True
    trial.evidence["settings_retention"]["visible_value"] = selected

    trial.evidence["settings_retention"]["old_quit"] = trial.native_quit(old_pid, "old-quit")

    old_reopen = _launch(trial, "settings-old-reopen", old_info["version"])
    trial.evidence["launch"]["old_reopen"] = old_reopen["record"]
    trial.require_foreground(old_reopen["pid"], "old-reopen")
    trial.evidence["settings_retention"]["old_reopen_visible"] = trial.gui_verify_language(
        old_reopen["pid"], selected, "old-reopen-language")
    old_reopen_preferences = trial.parse_native_preferences("old-reopen")
    trial.evidence["settings_retention"]["old_reopen_digest_unchanged"] = _unchanged(
        after_change, old_reopen_preferences)
    if not trial.evidence["settings_retention"]["old_reopen_digest_unchanged"]:
        fail("reopening the old version changed the preferences file without a user change")
    trial.evidence["settings_retention"]["old_reopen_quit"] = trial.native_quit(
        old_reopen["pid"], "old-reopen-quit")

    backup = trial.root / "backup" / "Alloto-old-before-settings-overlay.app"
    new_install = trial.install("new", trial.installed_app, backup, "old", "settings-new")
    trial.evidence["install"]["new"] = {
        "verified": True,
        "same_path": new_install["install_path"] == str(trial.installed_app),
        **new_install,
    }
    if new_install["install_path"] != str(trial.installed_app):
        fail("the new version was not installed at the same install path")

    new_launch = _launch(trial, "settings-new-zero-arg", new_info["version"])
    trial.evidence["launch"]["new"] = new_launch["record"]
    new_pid = new_launch["pid"]
    trial.require_foreground(new_pid, "new-launch")
    trial.evidence["settings_retention"]["new_version_visible"] = trial.gui_verify_about_version(
        new_pid, new_info["version"], "new-about")
    trial.evidence["settings_retention"]["overlay_visible"] = trial.gui_verify_language(
        new_pid, selected, "new-overlay-language")
    overlay_preferences = trial.parse_native_preferences("overlay")
    trial.evidence["settings_retention"]["overlay_digest_unchanged"] = _unchanged(
        after_change, overlay_preferences)
    if not trial.evidence["settings_retention"]["overlay_digest_unchanged"]:
        fail("launching the new version changed the persisted preferences without a user change")

    second_change = trial.gui_select_language(
        new_pid, second["value"], "new-second-change",
        segment_labels=second["segment_labels"])
    after_second = second_change["after"]
    if after_second is None or after_second["values"].get(language) != second["value"]:
        fail("the second explicit language change was not persisted")
    trial.evidence["settings_retention"]["second_change"] = {
        "transition": second_change["transition"],
        "digest": after_second["sha256"],
        "phase_screenshots": second_change["phase_screenshots"],
    }
    trial.evidence["settings_retention"]["new_quit"] = trial.native_quit(new_pid, "new-quit")

    new_reopen = _launch(trial, "settings-new-reopen", new_info["version"])
    trial.evidence["launch"]["new_reopen"] = new_reopen["record"]
    trial.require_foreground(new_reopen["pid"], "new-reopen")
    trial.evidence["settings_retention"]["new_reopen_visible"] = trial.gui_verify_language(
        new_reopen["pid"], second["value"], "new-reopen-language")
    new_reopen_preferences = trial.parse_native_preferences("new-reopen")
    trial.evidence["settings_retention"]["new_reopen_digest_unchanged"] = _unchanged(
        after_second, new_reopen_preferences)
    if not trial.evidence["settings_retention"]["new_reopen_digest_unchanged"]:
        fail("reopening the new version changed the preferences file without a user change")
    trial.evidence["settings_retention"]["new_reopen_quit"] = trial.native_quit(
        new_reopen["pid"], "new-reopen-quit")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--summary", type=Path,
                        help="print the separate outcome lines for one evidence.json and exit")
    args = parser.parse_args()
    if args.summary is not None:
        report = json.loads(args.summary.read_text(encoding="utf-8"))
        print("\n".join(format_summary(report)))
        return 0
    if args.manifest is None or args.evidence is None:
        parser.error("--manifest and --evidence are required unless --summary is used")

    trial: HostedSettingsTrial | None = None
    try:
        runner = require_hosted_runner()
        trial = HostedSettingsTrial(args.manifest, args.evidence)
        trial.evidence["runner"] = runner
        trial.log("started the hosted Settings acceptance",
                  runner=runner["runner_environment"])
        run_settings_flow(trial)
        for name in ("changed", "old_reopen_digest_unchanged", "overlay_digest_unchanged",
                     "new_reopen_digest_unchanged"):
            if trial.evidence["settings_retention"].get(name) is not True:
                fail(f"the Settings retention result is incomplete: {name}")
        trial.evidence["result"] = RESULT_PASSED
        trial.evidence["non_claims"] = [
            "Only the disposable hosted runner's ordinary application preferences and "
            "synthetic GUI input were used; no real endpoint, credential, client config, "
            "release, or deployment was used.",
            "This job proves the ordinary Settings language choice and its preference "
            "digest only; it never opens or exercises the Key surface.",
            "No TCC setting was changed, no SecurityAgent dialog was automated, and no "
            "unrelated process was stopped.",
            "Quit and cleanup are scoped to the exact launched PIDs; no global quit was "
            "posted.",
            "Packages are unsigned and unpublished; signing and notarization are out of "
            "scope and cannot affect this result.",
        ]
        trial.write()
        trial.cleanup()
        print(json.dumps({"result": trial.evidence["result"],
                          "evidence": str(trial.evidence_dir)}, ensure_ascii=False))
        return 0
    except PendingInput as exc:
        if trial is not None:
            trial.evidence["result"] = RESULT_PENDING_INPUT
            trial.evidence["pending"] = str(exc)
            trial.evidence["non_claims"] = [
                "No Settings result is claimed: the exact installed foreground window, "
                "unobstructed event point, or Accessibility precondition was not proven.",
                "No TCC setting was changed and no SecurityAgent dialog was automated.",
            ]
            try:
                trial.write()
            except Exception:
                pass
            trial.cleanup()
        print(f"PENDING: {exc}", file=sys.stderr)
        return 1
    except (HostedError, base.TrialError) as exc:
        if trial is not None:
            trial.evidence["result"] = RESULT_FAILED
            trial.evidence["failure"] = str(exc)
            trial.evidence["non_claims"] = [
                "No retention claim is made from a failed run.",
                "No TCC setting was changed and no SecurityAgent dialog was automated.",
            ]
            try:
                trial.write()
            except Exception:
                pass
            trial.cleanup()
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - fail closed without echoing secrets
        if trial is not None:
            trial.evidence["result"] = RESULT_FAILED
            trial.evidence["failure"] = f"{type(exc).__name__}: {exc}"
            try:
                trial.write()
            except Exception:
                pass
            trial.cleanup()
        print(f"FAIL: unexpected {type(exc).__name__}", file=sys.stderr)
        traceback.print_exc(limit=2)
        return 1


if __name__ == "__main__":
    sys.exit(main())
