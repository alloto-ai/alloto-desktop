#!/usr/bin/env python3
"""Manual hosted macos-15 acceptance: installed GUI input, Settings, and Key.

This is the smallest durable first row for the ARM64 retention matrix. It runs
on a disposable GitHub-hosted macos-15 runner and consumes the two app bundles
produced by ``hosted_pair.py``. The runner, not a Tart guest, is the isolation
boundary.

The script drives the *installed* ordinary window through the same bounded
method proven for #72: window-only screenshots, Vision OCR, and synthetic
CoreGraphics clicks. It never uses AppleScript automation, never edits TCC,
never clicks a SecurityAgent dialog, and never kills unrelated processes. If
the runner needs an authorization step that only a human can complete, the
script records that choice and leaves the dialog alone.

Three outcomes are deliberately separate:

* ``gui_input`` proves a real installed-window input: the Settings remember-key
  choice is changed through the GUI and the native preferences file changes,
  then a synthetic API key is pasted into the Key field and the rendered draft
  guidance appears.
* ``settings_retention`` proves that the same approved native preferences file
  and its remember-key value survive the same-path overlay to the new build.
* ``key_retention`` reports ``silent``, ``missing``, and
  ``authorization-needed`` independently. A session-only credential result is
  never reported as persistence.

The Key Test request is sent only to the in-process synthetic loopback worker
from ``scripts/client-verification/loopback_server.py``. The pair is built with
``alloto-desktop/test-endpoint`` and the app is started with the stable
``ALLOTO_TEST_ENDPOINT_PORT=<nonzero bare decimal>`` contract. If the inspected
build does not yet consume that contract, no real endpoint is contacted; the
sandbox denies every network destination except that one loopback port. The
Key Test/Save result is then recorded as pending rather than inferred.

Usage:
    python3 scripts/upgrade-tests/macos-overlay/hosted_key_settings.py \
      --manifest "$RUNNER_TEMP/alloto-hosted-pair/manifest.json" \
      --evidence "$RUNNER_TEMP/alloto-hosted-acceptance"
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import plistlib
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
sys.path.insert(0, str(REPO_ROOT / "scripts" / "client-verification"))

import guest_trial as base  # noqa: E402
import loopback_server  # noqa: E402

APPROVED_COMPONENTS = base.APPROVED_PREFERENCES_COMPONENTS
ENDPOINT_PORT_ENV = "ALLOTO_TEST_ENDPOINT_PORT"
EXPECTED_FEATURES = {"test-endpoint", "alloto-desktop/test-endpoint"}
PREFERENCES_KEYS = {
    "version", "language", "sync_new_models", "auto_update", "remember_key",
    "selected_model", "target_scope",
}
FULL_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
KEYCHAIN_SERVICE = "ai.alloto.desktop"
KEYCHAIN_ACCOUNT = "api-key"
SECURITY = Path("/usr/bin/security")
PBCOPY = Path("/usr/bin/pbcopy")


class HostedError(Exception):
    pass


def fail(message: str) -> None:
    raise HostedError(message)


def digest_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def normalize_text(text: str) -> str:
    return " ".join(text.split()).casefold()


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


STARTUP_MARKERS = {
    "silent": (
        "the saved key was read from the system store",
        "已从系统凭据读取已保存的 key",
    ),
    "missing": (
        "no alloto key is stored",
        "系统凭据中没有 alloto 的 key",
    ),
    "authorization-needed": (
        "the system refused access",
        "reading the saved key needs one more step",
        "系统拒绝访问",
        "读取已保存的 key 还需要你在系统中完成一步操作",
    ),
}
DRAFT_MARKERS = (
    "test the current draft first",
    "输入后先测试当前 key",
)
VALIDATED_MARKERS = (
    "validated successfully",
    "验证成功",
)
TEST_FAILED_MARKERS = (
    "key test failed",
    "key 未能通过测试",
)
SAVED_MARKERS = (
    "saved to the system credential",
    "已保存到系统凭据",
)
SESSION_ONLY_MARKERS = (
    "moved into this run and the input draft was cleared",
    "已转为本次运行使用",
)
REMEMBER_ROW_LABELS = [
    "Remember API key on this device",
    "在此设备上记住 API Key",
]
SETTINGS_NAV_LABELS = ["Settings", "设置"]
KEY_NAV_LABELS = ["Connect", "连接"]
INPUT_PLACEHOLDER_LABELS = ["Not set", "未填写"]
PASTE_LABELS = ["Paste", "粘贴"]
TEST_LABELS = ["Test key", "测试 Key"]
SAVE_LABELS = ["Save key", "保存 Key"]


def phrase_in_texts(texts: list[str], markers: tuple[str, ...]) -> str | None:
    joined = normalize_text(" ".join(texts))
    for marker in markers:
        if normalize_text(marker) in joined:
            return marker
    return None


def classify_startup_status(texts: list[str]) -> dict:
    for classification in ("silent", "authorization-needed", "missing"):
        marker = phrase_in_texts(texts, STARTUP_MARKERS[classification])
        if marker is not None:
            return {"classification": classification, "matched": marker}
    return {"classification": "not-observed", "matched": None}


def classify_test_status(texts: list[str]) -> dict:
    marker = phrase_in_texts(texts, VALIDATED_MARKERS)
    if marker is not None:
        return {"classification": "validated", "matched": marker}
    marker = phrase_in_texts(texts, TEST_FAILED_MARKERS)
    if marker is not None:
        return {"classification": "failed", "matched": marker}
    return {"classification": "not-observed", "matched": None}


def classify_save_status(texts: list[str]) -> dict:
    marker = phrase_in_texts(texts, SAVED_MARKERS)
    if marker is not None:
        return {"classification": "saved", "matched": marker}
    marker = phrase_in_texts(texts, SESSION_ONLY_MARKERS)
    if marker is not None:
        return {"classification": "session-only", "matched": marker}
    return {"classification": "not-observed", "matched": None}


def remember_plan(plan: dict) -> dict:
    updated = copy.deepcopy(plan)
    updated["remember_choice"]["value"] = True
    return updated


def loopback_profile(port: int) -> str:
    if not 0 < port < 65536:
        fail(f"loopback port is invalid: {port!r}")
    return "\n".join([
        "(version 1)",
        "(allow default)",
        "(deny network*)",
        f'(allow network-outbound (remote ip "localhost:{port}"))',
    ]) + "\n"


def network_deny_profile() -> str:
    return "(version 1)\n(allow default)\n(deny network*)\n"


def format_summary(report: dict) -> list[str]:
    gui = report.get("gui_input", {})
    settings = report.get("settings_retention", {})
    key = report.get("key_retention", {})
    endpoint = report.get("test_endpoint", {})
    trust = gui.get("input_trust", {})
    paste = gui.get("paste", {})
    test = gui.get("test", {})
    save = gui.get("save", {})
    lines = [
        f"- result: {report.get('result')}",
        f"- GUI input: trusted={trust.get('trusted')} pasted={paste.get('draft_observed')}",
        f"- Settings write observed: {settings.get('write_observed')}",
        f"- Settings retained across overlay: {settings.get('overlay_observed')}",
    ]
    for outcome in ("same_build_reopen", "same_path_overlay"):
        record = key.get(outcome, {})
        lines.append(f"- Key {outcome}: {record.get('classification')}")
    lines.extend([
        f"- Key silent observed in: {key.get('silent')}",
        f"- Key missing observed in: {key.get('missing')}",
        f"- Key authorization-needed observed in: {key.get('authorization-needed')}",
        f"- Key saved: {key.get('key_saved')} "
        f"({key.get('save_pending', 'no pending note')})",
        f"- Explicit Test result: {test.get('result', {}).get('classification')}",
        f"- Explicit Save result: {save.get('result', {}).get('classification')}",
        f"- Loopback contract: {endpoint.get('contract')} port={endpoint.get('port')} "
        f"requests={len(endpoint.get('requests', []))}",
    ])
    return lines


class HostedTrial(base.Trial):
    def __init__(self, manifest_path: Path, evidence: Path) -> None:
        self.source = REPO_ROOT.resolve()
        self.manifest_path = manifest_path.resolve()
        if self.manifest_path.is_symlink() or not self.manifest_path.is_file():
            fail("manifest is missing, not regular, or a symlink")
        self.manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.evidence_dir = evidence.resolve()
        if self.evidence_dir.exists():
            fail(f"evidence directory already exists: {self.evidence_dir}")
        self.evidence_dir.mkdir(mode=0o700, parents=True)
        self.logs_dir = self.evidence_dir / "logs"
        self.logs_dir.mkdir(mode=0o700)
        self.shots_dir = self.evidence_dir / "screenshots"
        self.shots_dir.mkdir(mode=0o700)
        self.root = Path(tempfile.mkdtemp(prefix="alloto-hosted-acceptance-")).resolve()
        (self.root / "Applications").mkdir(mode=0o700)
        (self.root / "shots").mkdir(mode=0o700)
        (self.root / "logs").mkdir(mode=0o700)
        (self.root / "cwd").mkdir(mode=0o700)
        self.swift_cache = self.root / "swift-cache"
        self.swift_cache.mkdir(mode=0o700)
        self.native_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        self.native_preferences = self.native_home.joinpath(*APPROVED_COMPONENTS)
        plan = json.loads((HERE / "preferences-plan.json").read_text(encoding="utf-8"))
        self.preferences_plan = remember_plan(plan)
        self.preferences_plan_sha256 = digest_bytes(
            (HERE / "preferences-plan.json").read_bytes())
        self.prepared_windows: dict[int, dict] = {}
        self.title_crops: list[dict] = []
        self.phase_screenshots: dict[str, dict] = {}
        self.processes: dict[int, subprocess.Popen] = {}
        self.children: set[int] = set()
        self.endpoint_port: int | None = None
        self.server: loopback_server.LoopbackServer | None = None
        self.installed_app = self.root / "Applications" / "Alloto.app"
        self.profile = self.root / "loopback-only.sb"
        here = Path(__file__).resolve().parent
        self.bounds_helper = base.regular_file(here / "macos-window-bounds.swift",
                                               "window bounds helper")
        self.resize_helper = base.regular_file(here / "macos-window-resize.swift",
                                               "window resize helper")
        self.crop_helper = base.regular_file(here / "macos-image-crop.swift",
                                             "image crop helper")
        self.ocr_helper = base.regular_file(here / "macos-ocr-text.swift", "OCR helper")
        self.input_helper = base.regular_file(here / "macos-input.swift", "input helper")
        self.ax_helper = base.regular_file(here / "macos-ax-tree.swift", "AX helper")
        self.window_helper = base.regular_file(
            self.source / "scripts" / "release" / "macos-window-id.swift",
            "window id helper")
        self.foreground_helper = base.regular_file(
            self.source / "scripts" / "release" / "macos-window-foreground.swift",
            "foreground window helper")
        self.minimum_check = base.regular_file(
            self.source / "scripts" / "check-macos-minimum.sh", "minimum OS check")
        self.lines: list[str] = []
        self.evidence: dict = {
            "schema": 1,
            "kind": "alloto-hosted-arm64-acceptance",
            "started_at": base.START,
            "result": "running",
            "runner": {},
            "manifest": {
                "path": str(self.manifest_path),
                "sha256": base.sha256_file(self.manifest_path),
            },
            "gui_input": {},
            "settings_retention": {},
            "key_retention": {
                "same_build_reopen": {"classification": "not-attempted"},
                "same_path_overlay": {"classification": "not-attempted"},
                "silent": "not-observed",
                "missing": "not-observed",
                "authorization-needed": "not-observed",
            },
            "test_endpoint": {"contract": ENDPOINT_PORT_ENV, "requests": []},
            "non_claims": [],
        }
        self._verify_manifest()

    # -- inherited GUI helpers use these environment seams -----------------

    def native_env(self) -> dict[str, str]:
        env = dict(os.environ)
        for name in ("CFFIXED_USER_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                     "XDG_DATA_HOME", "XDG_STATE_HOME", "CFPREFERENCES_AVOID_DAEMON",
                     ENDPOINT_PORT_ENV):
            env.pop(name, None)
        env["HOME"] = str(self.native_home)
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
        env["USER"] = pwd.getpwuid(os.geteuid()).pw_name
        env["LOGNAME"] = env["USER"]
        env["SHELL"] = env.get("SHELL") or "/bin/zsh"
        if self.endpoint_port is not None:
            env[ENDPOINT_PORT_ENV] = str(self.endpoint_port)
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

    def _verify_manifest(self) -> None:
        if self.manifest.get("kind") != "alloto-macos-hosted-pair-inputs":
            fail(f"unexpected manifest kind: {self.manifest.get('kind')!r}")
        if self.manifest.get("schema") != 1:
            fail("the hosted pair manifest schema must be 1")
        features = self.manifest.get("features")
        if not isinstance(features, list):
            fail("the hosted pair manifest must record a features list")
        self.test_endpoint_feature = bool(set(features) & EXPECTED_FEATURES)
        seen: set[str] = set()
        for side in ("old", "new"):
            info = self.manifest.get(side)
            if not isinstance(info, dict):
                fail(f"manifest has no {side} object")
            commit = info.get("commit")
            if not isinstance(commit, str) or not FULL_SHA.fullmatch(commit):
                fail(f"{side} commit is not a full git object id: {commit!r}")
            version = info.get("version")
            if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
                fail(f"{side} version is not semver: {version!r}")
            app_name = info.get("app")
            if not isinstance(app_name, str) or "/" in app_name or app_name in ("", ".", ".."):
                fail(f"{side} app name is not a plain directory name: {app_name!r}")
            app = (self.manifest_path.parent / app_name).resolve()
            if app.parent != self.manifest_path.parent.resolve():
                fail(f"{side} app escapes the pair output directory")
            self.inspect_app(app, info.get("app_executable_sha256"), version,
                             f"{side} pair bundle", check_minimum=False)
            digest = info.get("app_executable_sha256")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                fail(f"{side} executable digest is not a lowercase SHA-256")
            if digest in seen:
                fail("old and new executable digests must differ")
            seen.add(digest)
        if self.manifest["old"]["commit"] == self.manifest["new"]["commit"]:
            fail("old and new commits must differ")
        if self.manifest["old"]["version"] == self.manifest["new"]["version"]:
            fail("old and new versions must differ")

    def gui_prepare_window(self, pid: int) -> dict:
        """Try the #72 resize, but never fail solely because AX is unavailable."""
        if pid in self.prepared_windows:
            return self.prepared_windows[pid]
        before, before_reason = self.gui_bounds(pid)
        if before is None:
            fail(f"prepare window: no provable window for pid {pid}: {before_reason}")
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
            "note": "a false value records authorization-needed; no TCC change is attempted",
        }

    def activate(self, pid: int) -> dict:
        completed = self.gui_swift(self.input_helper, "activate", str(pid), timeout=60)
        return {"exit": completed.returncode,
                "stdout": completed.stdout.strip()[-200:],
                "stderr": completed.stderr.strip()[-200:]}

    def gui_open_settings(self, pid: int, label: str) -> dict:
        self.activate(pid)
        page = self.gui_capture(pid, f"{label}-settings-nav")
        nav = self.gui_nav_target(page["entries"], SETTINGS_NAV_LABELS)
        if nav is None:
            self.gui_scroll(pid, 30)
            page = self.gui_capture(pid, f"{label}-settings-nav-scroll")
            nav = self.gui_nav_target(page["entries"], SETTINGS_NAV_LABELS)
        if nav is None:
            fail(f"{label}: Settings navigation is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        self.gui_click(nav, page["bounds"], page["screenshot"], f"{label}-settings-nav")
        time.sleep(1.2)
        last = page
        for attempt in range(4):
            last = self.gui_capture(pid, f"{label}-settings-{attempt}")
            if self.gui_row_anchor(last, REMEMBER_ROW_LABELS,
                                   f"{label}-remember-row-{attempt}") is not None:
                return last
            self.gui_scroll(pid, -30)
        return last

    def gui_open_key(self, pid: int, label: str) -> dict:
        self.activate(pid)
        page = self.gui_capture(pid, f"{label}-key-nav")
        nav = self.gui_nav_target(page["entries"], KEY_NAV_LABELS)
        if nav is None:
            self.gui_scroll(pid, 30)
            page = self.gui_capture(pid, f"{label}-key-nav-scroll")
            nav = self.gui_nav_target(page["entries"], KEY_NAV_LABELS)
        if nav is None:
            fail(f"{label}: Connect navigation is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        self.gui_click(nav, page["bounds"], page["screenshot"], f"{label}-key-nav")
        time.sleep(1.2)
        page = self.gui_capture(pid, f"{label}-key-page")
        if self.gui_find(page["entries"], INPUT_PLACEHOLDER_LABELS) is None:
            self.gui_scroll(pid, 30)
            page = self.gui_capture(pid, f"{label}-key-page-scroll")
        return page

    def parse_native_preferences(self, label: str) -> dict | None:
        return read_preferences_file(self.native_preferences, label)

    def change_remember(self, pid: int) -> dict:
        page = self.gui_open_settings(pid, "remember")
        anchor = self.gui_row_anchor(page, REMEMBER_ROW_LABELS, "remember-row-open")
        if anchor is None:
            fail("remember: the Settings row is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        before_page = self.phase_capture(pid, "remember-phase-before")
        anchor = self.gui_row_anchor(before_page, REMEMBER_ROW_LABELS, "remember-row-before")
        if anchor is None:
            fail("remember: the row disappeared before the click")
        before = self.parse_native_preferences("remember-before")
        change = self.preferences_plan["remember_choice"]
        attempts: list[dict] = []
        after = before
        for point in self.gui_row_control_points(before_page, change, anchor):
            for click_number in (1, 2):
                completed = self.gui_swift(self.input_helper, "click",
                                           f"{point['x']:.1f}", f"{point['y']:.1f}",
                                           timeout=60)
                attempts.append({"point": point, "click": click_number,
                                 "exit": completed.returncode,
                                 "stdout": completed.stdout.strip()[-200:],
                                 "stderr": completed.stderr.strip()[-200:]})
                self.log("clicked a candidate remember-key control", point=point,
                         click=click_number, exit=completed.returncode)
                if completed.returncode != 0:
                    continue
                time.sleep(0.9)
                after = self.parse_native_preferences("remember-after")
                if after is not None and after["values"].get("remember_key") is True:
                    break
            if after is not None and after["values"].get("remember_key") is True:
                break
        if after is None or after["values"].get("remember_key") is not True:
            fail("remember: the native preference did not become true; "
                 f"observed {None if after is None else after['values'].get('remember_key')!r}")
        self.assert_native_values("remember-after", after, {"remember_key": True})
        if before is not None:
            self.assert_only_changed("remember", before, after, {"remember_key": True})
        transition = base.preference_transition(before, after, "remember_key", True)
        after_page = self.phase_capture(pid, "remember-phase-after")
        before_shot, after_shot = before_page["screenshot"], after_page["screenshot"]
        if before_shot["sha256"] == after_shot["sha256"]:
            fail("remember: the before/after Settings screenshots are identical")
        record = {
            "row": anchor,
            "attempts": attempts,
            "before": before,
            "after": after,
            "transition": transition,
            "phase_screenshots": {
                "before": before_shot["file"], "after": after_shot["file"],
                "before_sha256": before_shot["sha256"],
                "after_sha256": after_shot["sha256"],
                "before_ocr": before_page["ocr"], "after_ocr": after_page["ocr"],
            },
        }
        self.log("changed the remember-key preference through the GUI",
                 stored=after["values"]["remember_key"])
        return record

    def paste_synthetic_key(self, pid: int, key: str) -> dict:
        page = self.gui_open_key(pid, "key")
        field = self.gui_find(page["entries"], INPUT_PLACEHOLDER_LABELS)
        if field is None:
            fail("key: the input placeholder is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        field_click = self.gui_click(field, page["bounds"], page["screenshot"], "key-field")
        clipboard = subprocess.run([str(PBCOPY)], input=key.encode("utf-8"),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    check=False, timeout=20)
        if clipboard.returncode != 0:
            fail(f"key: could not place the synthetic key on the runner clipboard "
                 f"(exit {clipboard.returncode})")
        paste = self.gui_find(page["entries"], PASTE_LABELS)
        if paste is None:
            self.gui_scroll(pid, -10)
            page = self.gui_capture(pid, "key-page-paste")
            paste = self.gui_find(page["entries"], PASTE_LABELS)
        if paste is None:
            fail("key: the explicit Paste control is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        paste_click = self.gui_click(paste, page["bounds"], page["screenshot"], "key-paste")
        time.sleep(0.8)
        after = self.gui_capture(pid, "key-draft")
        texts = [entry.get("text", "") for entry in after["entries"]]
        marker = phrase_in_texts(texts, DRAFT_MARKERS)
        if marker is None:
            self.gui_scroll(pid, -10)
            after = self.gui_capture(pid, "key-draft-scroll")
            texts = [entry.get("text", "") for entry in after["entries"]]
            marker = phrase_in_texts(texts, DRAFT_MARKERS)
        record = {
            "field_click": field_click,
            "paste_click": paste_click,
            "clipboard_set": True,
            "clipboard_bytes": len(key.encode("utf-8")),
            "draft_observed": marker is not None,
            "draft_marker": marker,
            "texts": texts,
            **self.gui_witness(after),
        }
        self.log("pasted a synthetic key through the installed GUI",
                 draft_observed=record["draft_observed"])
        return record

    def click_test_and_wait(self, pid: int) -> dict:
        page = self.gui_capture(pid, "key-test-before")
        test = self.gui_find(page["entries"], TEST_LABELS)
        if test is None:
            fail("test: the Test key control is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        click = self.gui_click(test, page["bounds"], page["screenshot"], "key-test")
        deadline = time.monotonic() + 30
        result = {"classification": "not-observed", "matched": None}
        last = page
        attempt = 0
        while time.monotonic() < deadline:
            time.sleep(1.0)
            attempt += 1
            last = self.gui_capture(pid, f"key-test-status-{attempt}")
            texts = [entry.get("text", "") for entry in last["entries"]]
            result = classify_test_status(texts)
            if result["classification"] != "not-observed":
                break
        requests = []
        if self.server is not None:
            requests = list(self.server.evidence)
        record = {
            "click": click,
            "result": result,
            "requests": requests,
            "request_count": len(requests),
            "texts": [entry.get("text", "") for entry in last["entries"]],
            **self.gui_witness(last),
        }
        self.log("observed the explicit Test result", result=result["classification"],
                 loopback_requests=len(requests))
        return record

    def click_save_and_wait(self, pid: int) -> dict:
        page = self.gui_capture(pid, "key-save-before")
        save = self.gui_find(page["entries"], SAVE_LABELS)
        if save is None:
            fail("save: the Save key control is not visible; observed "
                 f"{[entry.get('text') for entry in page['entries']][:80]}")
        click = self.gui_click(save, page["bounds"], page["screenshot"], "key-save")
        deadline = time.monotonic() + 30
        result = {"classification": "not-observed", "matched": None}
        last = page
        attempt = 0
        while time.monotonic() < deadline:
            time.sleep(1.0)
            attempt += 1
            last = self.gui_capture(pid, f"key-save-status-{attempt}")
            texts = [entry.get("text", "") for entry in last["entries"]]
            result = classify_save_status(texts)
            if result["classification"] != "not-observed":
                break
        record = {
            "click": click,
            "result": result,
            "keychain": self.keychain_status("key-save"),
            "texts": [entry.get("text", "") for entry in last["entries"]],
            **self.gui_witness(last),
        }
        self.log("observed the explicit Save result", result=result["classification"])
        return record

    def keychain_status(self, label: str) -> dict:
        try:
            completed = subprocess.run(
                [str(SECURITY), "find-generic-password", "-s", KEYCHAIN_SERVICE,
                 "-a", KEYCHAIN_ACCOUNT],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                check=False, timeout=20,
            )
        except subprocess.TimeoutExpired:
            return {"status": "authorization-needed",
                    "reason": "the metadata query did not finish; a human decision "
                              "may be required and no dialog was touched"}
        stderr = completed.stderr.strip()
        if completed.returncode == 0:
            return {"status": "present", "returncode": 0}
        if "could not be found" in stderr.lower() or completed.returncode == 44:
            return {"status": "missing", "returncode": completed.returncode}
        return {"status": "unknown", "returncode": completed.returncode,
                "reason": "the read-only metadata query did not report a missing item "
                          "and is not treated as retention evidence"}

    def poll_startup_status(self, pid: int, label: str) -> dict:
        deadline = time.monotonic() + 20
        last = None
        classification = {"classification": "not-observed", "matched": None}
        attempt = 0
        while time.monotonic() < deadline:
            time.sleep(1.0)
            attempt += 1
            last = self.gui_capture(pid, f"{label}-status-{attempt}")
            texts = [entry.get("text", "") for entry in last["entries"]]
            classification = classify_startup_status(texts)
            if classification["classification"] != "not-observed":
                break
        if last is None:
            fail(f"{label}: no startup screenshot was captured")
        keychain = self.keychain_status(label)
        record = {
            "classification": classification["classification"],
            "matched": classification["matched"],
            "keychain": keychain,
            "texts": [entry.get("text", "") for entry in last["entries"]],
            **self.gui_witness(last),
        }
        self.log("classified the startup credential read", label=label,
                 classification=record["classification"], keychain=keychain["status"])
        return record

    def quit_app(self, pid: int, label: str) -> dict:
        record = self.native_quit(pid, label)
        return record

    def install_side(self, side: str) -> dict:
        info = self.manifest[side]
        app = (self.manifest_path.parent / info["app"]).resolve()
        backup = None
        if self.installed_app.exists() or self.installed_app.is_symlink():
            backup = self.root / "Applications" / f"previous-{self.installed_app.name}"
            if backup.exists():
                fail(f"{side}: backup destination already exists: {backup}")
            os.replace(self.installed_app, backup)
        completed = subprocess.run([str(base.DITTO), str(app), str(self.installed_app)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, check=False, timeout=180)
        if completed.returncode != 0:
            fail(f"{side}: ditto install failed: {completed.stderr[-1000:]}")
        record = self.inspect_app(self.installed_app, info["app_executable_sha256"],
                                  info["version"], f"{side} installed")
        record["source"] = str(app)
        record["previous"] = None if backup is None else str(backup)
        self.log(f"installed the {side} bundle at the same path",
                 path=self.installed_app, sha256=record["executable_sha256"])
        return record

    def launch_installed(self, label: str) -> dict:
        version = self.manifest["old"]["version"]
        if self.installed_app.joinpath("Contents", "Info.plist").is_file():
            with self.installed_app.joinpath("Contents", "Info.plist").open("rb") as stream:
                version = plistlib.load(stream).get("CFBundleShortVersionString", version)
        return self.launch(label, self.installed_app, version,
                           environment_mode="native", profile=self.profile)

    def run_loopback_control(self) -> dict:
        if self.endpoint_port is None:
            fail("the loopback worker has no port")
        key = self.server.fixture_config()["api_key"]
        code = (
            "import json,sys,urllib.request\n"
            "request=urllib.request.Request(sys.argv[1]+'/v1/models',"
            "headers={'Authorization':'Bearer '+sys.argv[2]})\n"
            "with urllib.request.urlopen(request,timeout=5) as response:\n"
            " print(json.dumps({'status':response.status,"
            "'body':json.loads(response.read().decode())}))\n"
        )
        completed = subprocess.run(
            [str(base.SANDBOX_EXEC), "-f", str(self.profile),
             sys.executable, "-c", code, f"http://127.0.0.1:{self.endpoint_port}", key],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            check=False, timeout=30,
        )
        if completed.returncode != 0:
            fail(f"the loopback-only sandbox denied the live control: "
                 f"{completed.stderr.strip()[-1000:]}")
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            fail(f"the loopback control returned non-JSON: {completed.stdout[:400]!r}")
        if payload.get("status") != 200:
            fail(f"the loopback control did not authenticate: {payload!r}")
        self.server.evidence.clear()
        self.log("proved the loopback-only sandbox with a live synthetic request",
                 status=payload.get("status"))
        return {"status": payload.get("status"),
                "models": len(payload.get("body", {}).get("data", []))}

    def write(self) -> None:
        port = self.endpoint_port
        self.evidence["test_endpoint"]["port"] = port
        if self.server is not None:
            config = self.server.fixture_config()
            config.pop("api_key", None)
            self.evidence["test_endpoint"]["worker"] = config
            self.evidence["test_endpoint"]["requests"] = list(self.server.evidence)
        self.evidence["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        (self.evidence_dir / "evidence.json").write_text(
            json.dumps(self.evidence, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        os.chmod(self.evidence_dir / "evidence.json", 0o600)
        (self.evidence_dir / "SUMMARY.md").write_text(self.summary(), encoding="utf-8")

    def summary(self) -> str:
        lines = [
            "# Hosted ARM64 acceptance",
            "",
            *format_summary(self.evidence),
            "",
        ]
        for claim in self.evidence.get("non_claims", []):
            lines.append(f"- {claim}")
        return "\n".join(lines).rstrip() + "\n"

    def cleanup(self) -> None:
        for pid in list(self.processes):
            try:
                self.stop_process(pid)
            except Exception:
                pass
        if self.server is not None:
            self.server.stop()
            self.server = None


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

    trial: HostedTrial | None = None
    try:
        runner = require_hosted_runner()
        trial = HostedTrial(args.manifest, args.evidence)
        trial.evidence["runner"] = runner
        trial.log("started the hosted acceptance", runner=runner["runner_environment"])

        before = trial.parse_native_preferences("initial")
        trial.evidence["settings_retention"]["initial"] = before
        trial.evidence["key_retention"]["initial_keychain"] = trial.keychain_status("initial")
        if before is not None:
            fail("the runner's native Alloto preferences already exist; refuse a dirty runner")
        if trial.evidence["key_retention"]["initial_keychain"]["status"] == "present":
            fail("the runner's login keychain already contains the Alloto item; "
                 "refuse a dirty runner instead of misclassifying it as missing")

        trial.server = None
        trial.endpoint_port = None
        try:
            trial.server = loopback_server.LoopbackServer().start()
            trial.endpoint_port = trial.server.port
            trial.profile.write_text(loopback_profile(trial.endpoint_port), encoding="utf-8")
            trial.evidence["test_endpoint"]["control"] = trial.run_loopback_control()
        except Exception as exc:  # noqa: BLE001 - the native GUI lane stays runnable
            trial.evidence["test_endpoint"]["error"] = f"{type(exc).__name__}: {exc}"
            if not trial.profile.exists():
                trial.profile.write_text(network_deny_profile(), encoding="utf-8")
            trial.log("the loopback contract is unavailable; the native GUI lane "
                      "continues without it", error=trial.evidence["test_endpoint"]["error"])
        trial.evidence["test_endpoint"]["feature_present"] = trial.test_endpoint_feature

        trial.evidence["old_install"] = trial.install_side("old")
        old_launch = trial.launch_installed("old-launch")
        old_pid = old_launch["pid"]
        trial.evidence["gui_input"]["input_trust"] = trial.gui_input_trust()
        try:
            trial.evidence["gui_input"]["remember"] = trial.change_remember(old_pid)
            trial.evidence["settings_retention"]["write_observed"] = True
        except (HostedError, base.TrialError) as exc:
            trial.evidence["gui_input"]["remember_error"] = str(exc)
            trial.evidence["settings_retention"]["write_observed"] = False
            trial.evidence["settings_retention"]["write_error"] = str(exc)
            trial.log("the Settings lane did not prove a change; it stays separate "
                      "and the GUI input lane continues", error=str(exc))

        key = loopback_server.TEST_API_KEY
        try:
            trial.evidence["gui_input"]["paste"] = trial.paste_synthetic_key(old_pid, key)
        except (HostedError, base.TrialError) as exc:
            trial.evidence["gui_input"]["paste"] = {
                "draft_observed": False,
                "error": str(exc),
            }
            trial.log("the synthetic paste was not observed; Key Test/Save stays "
                      "pending", error=str(exc))
        if trial.evidence["gui_input"]["paste"]["draft_observed"]:
            trial.evidence["gui_input"]["test"] = trial.click_test_and_wait(old_pid)
            if trial.evidence["gui_input"]["test"]["result"]["classification"] == "validated":
                trial.evidence["gui_input"]["save"] = trial.click_save_and_wait(old_pid)
            else:
                trial.evidence["gui_input"]["save"] = {
                    "classification": "not-attempted",
                    "reason": "Save stays unavailable until the current draft has a "
                              "successful explicit Test",
                }
        else:
            trial.evidence["gui_input"]["test"] = {
                "result": {"classification": "not-attempted"},
                "reason": "the synthetic paste was not observed in the rendered window",
            }
            trial.evidence["gui_input"]["save"] = {
                "classification": "not-attempted",
                "reason": "no masked draft was observed",
            }

        trial.quit_app(old_pid, "old-quit")
        trial.evidence["settings_retention"]["after_write"] = trial.parse_native_preferences(
            "after-write")

        same = trial.launch_installed("old-reopen")
        try:
            trial.evidence["key_retention"]["same_build_reopen"] = trial.poll_startup_status(
                same["pid"], "same-build-reopen")
        except (HostedError, base.TrialError) as exc:
            trial.evidence["key_retention"]["same_build_reopen"] = {
                "classification": "not-observed",
                "error": str(exc),
            }
            trial.log("the same-build startup read was not observed; no Key "
                      "classification is inferred", error=str(exc))
        trial.quit_app(same["pid"], "old-reopen-quit")

        trial.evidence["new_install"] = trial.install_side("new")
        overlay = trial.launch_installed("new-overlay")
        try:
            trial.evidence["key_retention"]["same_path_overlay"] = trial.poll_startup_status(
                overlay["pid"], "same-path-overlay")
        except (HostedError, base.TrialError) as exc:
            trial.evidence["key_retention"]["same_path_overlay"] = {
                "classification": "not-observed",
                "error": str(exc),
            }
            trial.log("the overlay startup read was not observed; no Key "
                      "classification is inferred", error=str(exc))
        try:
            if trial.evidence["settings_retention"].get("write_observed") is not True:
                fail("no Settings change was observed, so overlay retention is not attempted")
            after_overlay = trial.parse_native_preferences("after-overlay")
            trial.evidence["settings_retention"]["after_overlay"] = after_overlay
            after_write = trial.evidence["settings_retention"].get("after_write")
            if after_overlay is None or after_write is None:
                fail("the native preferences file is missing across the overlay")
            if after_overlay["sha256"] != after_write["sha256"]:
                fail("the native preferences file changed across the overlay")
            settings_page = trial.gui_open_settings(overlay["pid"], "overlay-settings")
            if trial.gui_row_anchor(settings_page, REMEMBER_ROW_LABELS,
                                    "overlay-remember-row") is None:
                fail("the remember-key Settings row is not visible in the new build")
            trial.evidence["settings_retention"]["overlay_observed"] = True
            trial.evidence["settings_retention"]["overlay_evidence"] = trial.gui_witness(
                settings_page)
        except (HostedError, base.TrialError) as exc:
            trial.evidence["settings_retention"]["overlay_observed"] = False
            trial.evidence["settings_retention"]["overlay_error"] = str(exc)
            trial.log("Settings retention was not proven across the overlay; the "
                      "Key result stays separate", error=str(exc))
        trial.quit_app(overlay["pid"], "new-overlay-quit")

        for outcome in ("same_build_reopen", "same_path_overlay"):
            classification = trial.evidence["key_retention"][outcome]["classification"]
            if classification in ("silent", "missing", "authorization-needed"):
                observed = trial.evidence["key_retention"].get(classification)
                if not isinstance(observed, list):
                    observed = [] if observed == "not-observed" else [observed]
                if outcome not in observed:
                    observed.append(outcome)
                trial.evidence["key_retention"][classification] = observed
        save = trial.evidence["gui_input"].get("save", {})
        save_status = save.get("result", {}).get("classification") if isinstance(save, dict) else None
        if save_status == "saved":
            trial.evidence["key_retention"]["key_saved"] = True
        elif save_status == "session-only":
            trial.evidence["key_retention"]["key_saved"] = False
            trial.evidence["key_retention"]["session_only"] = (
                "reported as session-only, never as persistence")
        else:
            trial.evidence["key_retention"]["key_saved"] = False
            trial.evidence["key_retention"]["save_pending"] = (
                "the inspected build did not consume the stable "
                f"{ENDPOINT_PORT_ENV} loopback contract, so Test/Save is pending")
        classification = trial.evidence["key_retention"]["same_path_overlay"]["classification"]
        draft_observed = trial.evidence["gui_input"]["paste"].get("draft_observed") is True
        trust = trial.evidence["gui_input"].get("input_trust", {}).get("trusted")
        if not draft_observed:
            trial.evidence["result"] = (
                "pending-authorization" if trust is False else "pending-gui-input")
        elif trial.evidence["key_retention"]["key_saved"] and classification == "silent":
            trial.evidence["result"] = "completed"
        elif trial.evidence["key_retention"]["key_saved"] and classification == "authorization-needed":
            trial.evidence["result"] = "pending-authorization"
        else:
            trial.evidence["result"] = "pending-key-save"
        trial.evidence["non_claims"] = [
            "Only the disposable hosted runner's synthetic Alloto item and preferences "
            "were affected; no real endpoint, credential, release, or deployment was used.",
            "A Settings retention result is separate from every Key retention result.",
            "Session-only credential success is not persistence and is not claimed.",
            "No TCC setting was changed and no SecurityAgent dialog was automated.",
        ]
        trial.write()
        trial.cleanup()
        print(json.dumps({"result": trial.evidence["result"],
                          "evidence": str(trial.evidence_dir)}, ensure_ascii=False))
        return 0
    except (HostedError, base.TrialError) as exc:
        if trial is not None:
            trial.evidence["result"] = "failed"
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
            trial.evidence["result"] = "failed"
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
