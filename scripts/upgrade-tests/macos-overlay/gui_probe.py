#!/usr/bin/env python3
"""Probe how to observe and drive the installed Alloto window in the Tart guest.

This is a method probe, not a product acceptance trial. It installs the already
verified historical old DMG into a disposable Applications root, launches it
with zero arguments in the disposable Tart guest, and then tries the three
available ways to inspect and drive a GPUI window without taking over the host
desktop:

  1. window-only screenshots plus Vision OCR (observation),
  2. AppleScript/System Events clicks (synthetic input through the GUI session),
  3. Accessibility (AXUIElement) tree reads and AXPress (if trusted).

It records, with the actual screenshot text and exit statuses, which method
worked. It never prepopulates a preference file and never uses the host home.
Everything it writes outside the disposable trial root is copied to
``TART_CI_ARTIFACTS_DIR`` as evidence.

Usage (inside the guest):
    TART_CI=1 ... python3 scripts/upgrade-tests/macos-overlay/gui_probe.py \
      --manifest target/macos-overlay-input/manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import guest_trial as base  # noqa: E402

HDIUTIL = base.HDIUTIL
DITTO = base.DITTO
SCREENCAPTURE = base.SCREENCAPTURE
XCRUN = base.XCRUN
SIPS = base.SIPS
OSASCRIPT = Path("/usr/bin/osascript")
LAUNCHCTL = Path("/bin/launchctl")


def sha256_file(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            value.update(chunk)
    return value.hexdigest()


def run(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120,
        cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, env=env, cwd=cwd, capture_output=True, text=True,
                          timeout=timeout, check=False)


class Probe:
    def __init__(self, args: argparse.Namespace) -> None:
        self.runner = base.verify_disposable_tart_runner()
        self.source = Path(self.runner["source_root"]).resolve()
        self.artifacts = Path(self.runner["artifacts_root"]).resolve()
        self.evidence_dir = (self.artifacts / "gui-probe").resolve()
        if self.evidence_dir.exists():
            raise SystemExit(f"FAIL: evidence directory already exists: {self.evidence_dir}")
        self.evidence_dir.mkdir(mode=0o700)
        self.shots = self.evidence_dir / "screenshots"
        self.shots.mkdir(mode=0o700)
        self.manifest_path = (self.source / args.manifest).resolve()
        if self.source not in self.manifest_path.parents:
            raise SystemExit("FAIL: manifest escapes the Tart source root")
        self.manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.root = Path(tempfile.mkdtemp(prefix="alloto-gui-probe-",
                                          dir=str(Path.home() / "ci-work"))).resolve()
        for name in ("Applications", "cwd", "logs", "shots", "swift-cache", "mnt"):
            (self.root / name).mkdir(mode=0o700, parents=True)
        self.swift_env = dict(os.environ)
        self.swift_env["CLANG_MODULE_CACHE_PATH"] = str(self.root / "swift-cache")
        self.process: subprocess.Popen[bytes] | None = None
        self.profile = self.root / "network-only.sb"
        self.profile.write_text("\n".join([
            "(version 1)",
            "(allow default)",
            "(deny network-outbound)",
            "(deny network-inbound)",
            f'(deny file-read* (subpath "{Path.home()}/.claude"))',
            f'(deny file-read* (subpath "{Path.home()}/.codex"))',
            f'(deny file-read* (subpath "{Path.home()}/Library/Keychains"))',
        ]) + "\n", encoding="utf-8")
        self.helpers = {
            "window_bounds": HERE / "macos-window-bounds.swift",
            "ocr": HERE / "macos-ocr-text.swift",
            "ax": HERE / "macos-ax-tree.swift",
            "input": HERE / "macos-input.swift",
        }
        self.result: dict = {"runner": self.runner, "steps": {}, "ocr": {}, "attempts": []}

    def record(self, name: str, value: object) -> None:
        self.result["steps"][name] = value
        print(f"[probe] {name}: {json.dumps(value, ensure_ascii=False)[:1000]}", flush=True)

    def swift(self, helper: str, *arguments: str, timeout: int = 90) -> subprocess.CompletedProcess[str]:
        return run([str(XCRUN), "swift", str(self.helpers[helper]), *arguments],
                   env=self.swift_env, timeout=timeout, cwd=self.root)

    def window_bounds(self) -> dict | None:
        completed = self.swift("window_bounds", str(self.process.pid))
        if completed.returncode != 0:
            return None
        try:
            return json.loads(completed.stdout.strip())
        except json.JSONDecodeError:
            return None

    def wait_for_window(self, timeout: int = 45) -> dict:
        deadline = time.monotonic() + timeout
        last = ""
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise SystemExit("FAIL: app exited before a window was proven")
            bounds = self.window_bounds()
            if bounds:
                return bounds
            last = "window bounds helper did not find a window yet"
            time.sleep(1)
        raise SystemExit(f"FAIL: no window within {timeout}s: {last}")

    def screenshot(self, label: str, window_id: int) -> dict:
        path = self.root / "shots" / f"{label}.png"
        completed = run([str(SCREENCAPTURE), "-x", "-o", f"-l{window_id}", str(path)], timeout=30)
        if completed.returncode != 0 or not path.is_file() or path.stat().st_size == 0:
            return {"ok": False, "error": completed.stderr.strip()[-400:]}
        dimensions = run([str(SIPS), "-g", "pixelWidth", "-g", "pixelHeight", str(path)], timeout=20)
        width = re.search(r"pixelWidth: (\d+)", dimensions.stdout)
        height = re.search(r"pixelHeight: (\d+)", dimensions.stdout)
        shutil.copyfile(path, self.shots / path.name)
        return {"ok": True, "file": f"screenshots/{path.name}", "sha256": sha256_file(path),
                "width": int(width.group(1)) if width else None,
                "height": int(height.group(1)) if height else None,
                "bytes": path.stat().st_size}

    def ocr(self, label: str, screenshot: dict) -> list[dict]:
        if not screenshot.get("ok"):
            return []
        completed = self.swift("ocr", str(self.shots / Path(screenshot["file"]).name), timeout=120)
        if completed.returncode != 0:
            self.result["ocr"][label] = {"ok": False, "error": completed.stderr.strip()[-500:]}
            return []
        entries = json.loads(completed.stdout)
        self.result["ocr"][label] = entries
        print(f"[probe] OCR {label}: " +
              " | ".join(entry["text"] for entry in entries)[:1500], flush=True)
        return entries

    def find_text(self, entries: list[dict], candidates: list[str]) -> dict | None:
        lowered = [candidate.casefold() for candidate in candidates]
        for candidate in lowered:
            for entry in entries:
                if entry["text"].strip().casefold() == candidate:
                    return entry
        for candidate in lowered:
            for entry in entries:
                if candidate in entry["text"].casefold():
                    return entry
        return None

    def to_screen(self, entry: dict, bounds: dict, screenshot: dict) -> tuple[float, float]:
        scale_x = bounds["width"] / screenshot["width"]
        scale_y = bounds["height"] / screenshot["height"]
        x = bounds["x"] + (entry["x"] + entry["width"] / 2) * scale_x
        y = bounds["y"] + (entry["y"] + entry["height"] / 2) * scale_y
        return round(x, 1), round(y, 1)

    def osascript(self, script: str, *, asuser: bool = False, timeout: int = 30) -> dict:
        command = [str(OSASCRIPT), "-e", script]
        if asuser:
            command = [str(LAUNCHCTL), "asuser", str(os.getuid()), *command]
        completed = run(command, timeout=timeout, cwd=self.root)
        return {"exit": completed.returncode, "stdout": completed.stdout.strip()[-800:],
                "stderr": completed.stderr.strip()[-800:]}

    def click(self, x: float, y: float, method: str, bounds: dict, screenshot: dict) -> dict:
        if method == "system_events":
            return self.osascript(f'tell application "System Events" to click at {{{x}, {y}}}')
        if method == "cg_event":
            completed = self.swift("input", "click", str(x), str(y), timeout=60)
            return {"exit": completed.returncode, "stdout": completed.stdout.strip()[-400:],
                    "stderr": completed.stderr.strip()[-400:]}
        if method == "ax_press":
            completed = self.swift("ax", "press", str(self.process.pid), str(x), str(y), timeout=60)
            return {"exit": completed.returncode, "stdout": completed.stdout.strip()[-400:],
                    "stderr": completed.stderr.strip()[-400:]}
        raise ValueError(method)

    def try_click_text(self, label: str, candidates: list[str], method: str,
                       screenshot: dict, bounds: dict) -> dict:
        entries = self.ocr(label, screenshot)
        entry = self.find_text(entries, candidates)
        if entry is None:
            return {"found": False, "texts": [item["text"] for item in entries][:30]}
        x, y = self.to_screen(entry, bounds, screenshot)
        result = self.click(x, y, method, bounds, screenshot)
        record = {"found": True, "text": entry["text"], "screen": [x, y],
                  "method": method, "result": result}
        self.result["attempts"].append(record)
        print(f"[probe] clicked {entry['text']!r} via {method}: {result}", flush=True)
        return record

    def quit_via_input(self) -> dict:
        attempts = []
        completed = self.swift("input", "cmd-q")
        attempts.append({"method": "cg_event_cmd_q",
                         "result": {"exit": completed.returncode,
                                    "stdout": completed.stdout.strip()[-400:],
                                    "stderr": completed.stderr.strip()[-400:]}})
        if self.wait_exit(4):
            return {"quit": True, "method": "cg_event_cmd_q", "attempts": attempts}
        completed = self.swift("input", "terminate", str(self.process.pid))
        attempts.append({"method": "ns_running_application_terminate",
                         "result": {"exit": completed.returncode,
                                    "stdout": completed.stdout.strip()[-400:],
                                    "stderr": completed.stderr.strip()[-400:]}})
        if self.wait_exit(4):
            return {"quit": True, "method": "ns_running_application_terminate", "attempts": attempts}
        attempts.append({"method": "sigterm", "result": self.terminate()})
        return {"quit": self.process.poll() is not None, "method": "sigterm", "attempts": attempts}

    def wait_exit(self, timeout: int) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                return True
            time.sleep(0.25)
        return False

    def terminate(self) -> dict:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        return {"exit": self.process.returncode}

    def run(self) -> None:
        if self.manifest.get("kind") != "alloto-macos-overlay-inputs":
            raise SystemExit("FAIL: unexpected manifest kind")
        old = self.manifest["old"]
        dmg = (self.manifest_path.parent / old["dmg"]).resolve()
        if sha256_file(dmg) != old["dmg_sha256"]:
            raise SystemExit("FAIL: old DMG checksum mismatch")
        mount = self.root / "mnt" / "old"
        mount.mkdir(mode=0o700)
        attached = run([str(HDIUTIL), "attach", "-readonly", "-nobrowse", "-noautoopen",
                        "-mountpoint", str(mount), str(dmg)], timeout=180)
        if attached.returncode != 0:
            raise SystemExit(f"FAIL: hdiutil attach: {attached.stderr[-1000:]}")
        app = self.root / "Applications" / "Alloto.app"
        try:
            installed = run([str(DITTO), str(mount / "Alloto.app"), str(app)], timeout=180)
        finally:
            run([str(HDIUTIL), "detach", str(mount)], timeout=120)
        if installed.returncode != 0:
            raise SystemExit(f"FAIL: ditto install: {installed.stderr[-1000:]}")
        executable = app / "Contents" / "MacOS" / "alloto-desktop"
        info = plistlib.load((app / "Contents" / "Info.plist").open("rb"))
        self.record("guest", {
            "user": run(["id", "-un"]).stdout.strip(),
            "uid": os.getuid(),
            "console_user": run(["stat", "-f", "%Su", "/dev/console"]).stdout.strip(),
            "os": run(["sw_vers", "-productVersion"]).stdout.strip(),
            "lang": os.environ.get("LANG"),
            "lc_all": os.environ.get("LC_ALL"),
            "apple_languages": run(["/usr/bin/defaults", "read", "-g", "AppleLanguages"]).stdout.strip(),
            "ax_trusted": self.swift("ax", "trusted").stdout.strip(),
        })
        self.record("installed", {"app": str(app), "version": info.get("CFBundleShortVersionString"),
                                  "executable_sha256": sha256_file(executable)})
        environment = dict(os.environ)
        environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
        out_log = self.root / "logs" / "old.out.log"
        err_log = self.root / "logs" / "old.err.log"
        with out_log.open("xb") as stdout, err_log.open("xb") as stderr:
            self.process = subprocess.Popen(
                [str(base.SANDBOX_EXEC), "-f", str(self.profile), str(executable)],
                cwd=str(self.root / "cwd"), env=environment, stdout=stdout, stderr=stderr,
                start_new_session=True,
            )
        bounds = self.wait_for_window()
        self.record("window", bounds)
        screenshot = self.screenshot("01-initial", bounds["number"])
        self.record("screenshot_initial", screenshot)
        initial = self.ocr("initial", screenshot)

        # AppleScript/System Events automation is not usable here: the first
        # call made tart-guest-agent wait on an unattended Automation TCC prompt
        # ("wants access to control System Events") and timed out. Do not repeat
        # it in the disposable guest; use Accessibility (trusted) and synthetic
        # CGEvents instead.
        self.record("osascript", {
            "direct": "not repeated: gui-probe-1 observed an unattended Automation "
                      "TCC prompt for tart-guest-agent and a 30s timeout",
        })
        ax_tree = self.swift("ax", "tree", str(self.process.pid), "8")
        self.record("ax_tree", {
            "exit": ax_tree.returncode,
            "stderr": ax_tree.stderr.strip()[-600:],
            "nodes": (json.loads(ax_tree.stdout) if ax_tree.returncode == 0 else [])[:120],
        })

        settings_entry = self.find_text(initial, ["Settings", "设置"])
        self.record("settings_text", settings_entry)
        opened = None
        for method in ("ax_press_name", "cg_event"):
            if method == "ax_press_name":
                completed = self.swift("ax", "press-name", str(self.process.pid), "Settings", "exact")
                attempt = {"method": method, "exit": completed.returncode,
                           "stdout": completed.stdout.strip()[-1200:],
                           "stderr": completed.stderr.strip()[-600:]}
            else:
                attempt = self.try_click_text("settings-page", ["Settings", "设置"], "cg_event",
                                              screenshot, bounds)
            time.sleep(1.2)
            after = self.screenshot(f"02-after-{method}", bounds["number"])
            texts = [item["text"] for item in self.ocr("after-" + method, after)]
            opened = next((text for text in texts if text.strip() in ("Language", "语言", "About", "关于")),
                          None)
            self.result.setdefault("open_attempts", []).append(
                {"method": method, "attempt": attempt, "after_texts": texts[:40],
                 "language_visible": opened is not None})
            if opened is not None:
                break
        if opened is None:
            self.result["method"] = "none"
            return
        self.result["method"] = method
        settings_shot = self.screenshot("03-settings", bounds["number"])
        settings_entries = self.ocr("settings", settings_shot)
        settings_text = [item["text"] for item in settings_entries]
        self.result["settings_texts"] = settings_text
        anchor = self.find_text(settings_entries, ["English"]) or self.find_text(settings_entries, ["System"])
        target_entries = []
        if anchor is not None:
            row = [entry for entry in settings_entries
                   if abs(entry["y"] - anchor["y"]) <= 10 and entry["x"] > anchor["x"]]
            row.sort(key=lambda entry: entry["x"] + entry["width"])
            target_entries = row
        self.result["language_segments"] = {
            "anchor": anchor,
            "right_of_anchor": target_entries[-3:],
        }
        selected = None
        if target_entries:
            target_entry = target_entries[-1]
            x, y = self.to_screen(target_entry, bounds, settings_shot)
            result = self.click(x, y, "cg_event", bounds, settings_shot)
            attempt = {"found": True, "text": target_entry["text"], "screen": [x, y],
                       "method": "cg_event", "result": result}
            time.sleep(1.2)
            language_shot = self.screenshot("04-language-selected", bounds["number"])
            language_text = [item["text"] for item in self.ocr("language-selected", language_shot)]
            upscaled = self.root / "shots" / "04-language-upscaled.png"
            shutil.copyfile(self.shots / Path(language_shot["file"]).name, upscaled)
            run([str(SIPS), "-z", "2199", "3240", str(upscaled)], timeout=30)
            shutil.copyfile(upscaled, self.shots / upscaled.name)
            language_ocr = self.swift("ocr", str(upscaled), "zh-Hans", "en-US", timeout=120)
            upscaled_text = (json.loads(language_ocr.stdout) if language_ocr.returncode == 0 else [])
            cjk = sorted({character for entry in upscaled_text for character in entry["text"]
                          if "\u4e00" <= character <= "\u9fff"})
            selected = {"method": "cg_event", "target": target_entry["text"],
                        "attempt": attempt, "texts": language_text,
                        "upscaled_texts": [entry["text"] for entry in upscaled_text],
                        "cjk_characters_recognized": "".join(cjk),
                        "language_changed": bool(cjk)}
            self.result.setdefault("select_attempts", []).append(selected)
        self.result["selected"] = selected
        self.result["quit"] = self.quit_via_input()

    def write(self) -> None:
        (self.evidence_dir / "probe.json").write_text(
            json.dumps(self.result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        for path in self.evidence_dir.rglob("*"):
            if path.is_file() and not path.is_symlink():
                os.chmod(path, 0o600)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()
    probe: Probe | None = None
    try:
        probe = Probe(args)
        probe.run()
        probe.result["result"] = "completed"
        return 0
    except Exception as exc:
        if probe is not None:
            probe.result["result"] = "failed"
            probe.result["error"] = str(exc)
            probe.result["traceback"] = traceback.format_exc()
        print(f"FAIL: {exc}", file=sys.stderr, flush=True)
        return 1
    finally:
        if probe is not None:
            try:
                probe.terminate()
            except Exception:
                pass
            probe.write()


if __name__ == "__main__":
    sys.exit(main())
