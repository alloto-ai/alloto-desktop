#!/usr/bin/env python3
"""Disposable macOS Keychain credential lifecycle + explicit-reauthorization trial.

This is a trial harness, not a product entry point. It refuses to run outside a
GitHub-hosted macOS runner or an explicitly disposable Tart guest, and it uses
one throwaway file keychain whose password and synthetic API key are generated
by this script. It never reads or writes the caller's login keychain, a real
API key, the network, or a client configuration.

The native lifecycle is the product's fixed Alloto identity and the two
already-reviewed helper builds:

  * the current ``keychain_probe`` example, and
  * the pinned ``380a224`` reader, which is a different binary and must not be
    able to read the current build's item without an explicit authorization.

Steps:

``write`` -> same-build ``reopen`` -> old reader denied without a prompt ->
old reader asks for the real system authorization -> ``old_after_authorize`` ->
same-build read -> ``remove`` -> old reader and current status after removal.

The prompt is a real macOS SecurityAgent window. This harness observes it with
a screenshot and Vision OCR and, in full mode, tries synthetic input through
CoreGraphics. If the protected prompt cannot be driven safely, the result says
``blocked`` with the observed prompt text and the exact step; it does not
substitute an ACL edit, a copied password, or a direct keychain API shortcut.

Usage (inside the disposable guest):

    ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
    ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1 \
    ALLOTO_CREDENTIAL_PROBE_BIN=/path/keychain_probe \
    ALLOTO_CREDENTIAL_PINNED_READER_BIN=pinned-380a224-reader \
      python3 scripts/tests/credentials_native_reauth.py --observe-only

Without ``--observe-only`` the harness attempts the protected prompt. The
synthetic key and keychain password are never printed or written to evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
GUI_HELPERS = ROOT / "scripts" / "upgrade-tests" / "macos-overlay"
SCREENCAPTURE = Path("/usr/sbin/screencapture")
SIPS = Path("/usr/bin/sips")
XCRUN = Path("/usr/bin/xcrun")
SECURITY = Path("/usr/bin/security")

TEST_PASSWORD = "alloto-reauth-trial-keychain-only"
SYNTHETIC_KEY = "alloto-reauth-trial-key-not-a-real-secret"
SERVICE = "ai.alloto.desktop"
ACCOUNT = "api-key"


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def opted_in() -> None:
    if os.environ.get("ALLOTO_NATIVE_CREDENTIAL_TEST") != "1":
        fail("set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only in a disposable macOS environment")
    hosted = (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    )
    disposable_vm = os.environ.get("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM") == "1"
    if not (hosted or disposable_vm):
        fail("refusing to touch a keychain outside a GitHub-hosted runner or a disposable Tart VM")
    if sys.platform != "darwin":
        fail("this trial is macOS only")


def run(
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: int = 120,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        cwd=cwd,
    )


def must_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
    completed = run(command, **kwargs)
    if completed.returncode != 0:
        fail(
            f"{command[0]} exited {completed.returncode}: "
            f"{completed.stderr.strip()[-500:] or completed.stdout.strip()[-500:]}"
        )
    return completed


def parse_default_keychain() -> str:
    completed = must_run([str(SECURITY), "default-keychain"])
    value = completed.stdout.strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    if not value:
        fail("no user default keychain to preserve")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def select_prompt_window(records: object) -> dict[str, object] | None:
    """Pick the on-screen SecurityAgent dialog, never the terminal behind it."""
    if not isinstance(records, list):
        return None
    candidates = [
        record
        for record in records
        if isinstance(record, dict)
        and (
            "securityagent" in str(record.get("owner", "")).lower()
            or "securityagent" in str(record.get("name", "")).lower()
            or "wants to use" in str(record.get("name", "")).lower()
        )
    ]
    if not candidates:
        return None
    return max(
        candidates,
        key=lambda record: float(record.get("width", 0)) * float(record.get("height", 0)),
    )


def exact_text(entries: object, text: str) -> dict[str, object] | None:
    if not isinstance(entries, list):
        return None
    return next(
        (
            entry
            for entry in entries
            if isinstance(entry, dict) and entry.get("text") == text
        ),
        None,
    )


def map_prompt_point(
    entry: dict[str, object],
    window: dict[str, object],
    pixels: dict[str, object],
) -> tuple[float, float]:
    """Map an OCR pixel point in a window capture to global screen points."""
    width = float(pixels.get("width") or 0)
    height = float(pixels.get("height") or 0)
    scale_x = float(window.get("width") or width) / width if width > 0 else 1.0
    scale_y = float(window.get("height") or height) / height if height > 0 else 1.0
    return (
        round(
            float(window.get("x") or 0)
            + (float(entry["x"]) + float(entry["width"]) / 2) * scale_x,
            1,
        ),
        round(
            float(window.get("y") or 0)
            + (float(entry["y"]) + float(entry["height"]) / 2) * scale_y,
            1,
        ),
    )


class Trial:
    def __init__(self, observe_only: bool, evidence_dir: Path) -> None:
        self.observe_only = observe_only
        self.evidence_dir = evidence_dir
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="alloto-credential-reauth-"))
        os.chmod(self.work, 0o700)
        self.keychain = self.work / "reauth.keychain-db"
        self.previous_default = parse_default_keychain()
        self.current = os.environ.get("ALLOTO_CREDENTIAL_PROBE_BIN", "")
        self.old = os.environ.get("ALLOTO_CREDENTIAL_PINNED_READER_BIN", "")
        self.result: dict[str, object] = {
            "synthetic_only": True,
            "observe_only": observe_only,
            "steps": {},
            "prompt": {},
            "runner": {
                "hosted": os.environ.get("GITHUB_ACTIONS") == "true",
                "disposable_vm": os.environ.get("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM") == "1",
            },
        }
        self.helper_env = {
            "ALLOTO_CREDENTIAL_TEST_HELPER": "1",
            "ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM": "1",
        }
        self.swift_env = dict(os.environ)
        self.swift_env["CLANG_MODULE_CACHE_PATH"] = str(self.work / "swift-cache")

    def record(self, name: str, value: object) -> None:
        self.result["steps"][name] = value  # type: ignore[index]
        print(f"[trial] {name}: {json.dumps(value, ensure_ascii=False)[:1200]}", flush=True)

    def setup(self) -> None:
        if not self.current or not Path(self.current).is_file():
            fail("ALLOTO_CREDENTIAL_PROBE_BIN must name the current keychain_probe build")
        if not self.old or not Path(self.old).is_file():
            fail("ALLOTO_CREDENTIAL_PINNED_READER_BIN must name the pinned 380a224 reader build")
        for helper in ("macos-ocr-text.swift", "macos-window-bounds.swift"):
            if not (GUI_HELPERS / helper).is_file():
                fail(f"missing GUI helper: {GUI_HELPERS / helper}")
        must_run([str(SECURITY), "create-keychain", "-p", TEST_PASSWORD, str(self.keychain)])
        must_run([str(SECURITY), "unlock-keychain", "-p", TEST_PASSWORD, str(self.keychain)])
        must_run([str(SECURITY), "default-keychain", "-s", str(self.keychain)])
        self.record("keychain_created", {"path_is_private_tmp": True})

    def cleanup(self) -> None:
        run([str(SECURITY), "default-keychain", "-s", self.previous_default], timeout=30)
        run([str(SECURITY), "delete-keychain", str(self.keychain)], timeout=30)
        shutil.rmtree(self.work, ignore_errors=True)

    def current_command(self, command: str, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env.update(self.helper_env)
        return run([self.current, command], env=env, input_text=input_text, timeout=60)

    def old_command(self, command: str, *, allow_interaction: bool = False, expect_denied: bool = False) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env.update(self.helper_env)
        if allow_interaction:
            env["ALLOTO_ALLOW_INTERACTION"] = "1"
        if expect_denied:
            env["ALLOTO_EXPECT_DENIED"] = "1"
        return run([self.old], env=env, input_text=SYNTHETIC_KEY, timeout=60)

    def lifecycle(self) -> None:
        created = self.current_command("create", input_text=SYNTHETIC_KEY)
        self.record("write", {"exit": created.returncode, "output": created.stdout.strip().splitlines()})
        if created.returncode != 0 or "STORED" not in created.stdout or "MATCH" not in created.stdout:
            fail("the current build did not create and verify the synthetic item")

        reopened = self.current_command("read", input_text=SYNTHETIC_KEY)
        self.record("reopen_same_build", {"exit": reopened.returncode, "output": reopened.stdout.strip()})
        if reopened.stdout.strip() != "MATCH":
            fail("the current build could not reopen its own item")

        denied = self.old_command("read", expect_denied=True)
        self.record("old_probe_permission", {"exit": denied.returncode, "output": denied.stdout.strip().splitlines()})
        if denied.stdout.strip() != "DENIED":
            fail("the pinned old build was not denied without a prompt")

    def prompt_window(self) -> dict[str, object] | None:
        completed = run(
            [str(XCRUN), "swift", str(HERE / "credentials-prompt-window.swift")],
            env=self.swift_env,
            timeout=120,
        )
        if completed.returncode != 0:
            self.record("prompt_window_error", completed.stderr.strip()[-500:])
            return None
        try:
            records = json.loads(completed.stdout)
        except json.JSONDecodeError:
            self.record("prompt_window_error", "window list was not JSON")
            return None
        self.record(
            "onscreen_windows",
            [
                {"owner": record.get("owner"), "name": record.get("name")}
                for record in records
                if isinstance(record, dict)
            ],
        )
        return select_prompt_window(records)

    def prompt_observation(self) -> dict[str, object]:
        screenshot = self.evidence_dir / "keychain-prompt.png"
        window = self.prompt_window()
        observation: dict[str, object] = {"screenshot": screenshot.name}
        if window is None:
            # A full-screen capture would request Screen Recording. Do not
            # replace the window-only observation with that permission prompt.
            observation["error"] = "SecurityAgent prompt window not listed"
            self.result["prompt"] = observation  # type: ignore[index]
            return observation
        observation["window"] = window
        completed = run(
            [str(SCREENCAPTURE), "-x", "-o", f"-l{window['number']}", str(screenshot)],
            timeout=60,
        )
        observation["capture_exit"] = completed.returncode
        if completed.returncode != 0 or not screenshot.is_file() or screenshot.stat().st_size == 0:
            observation["error"] = completed.stderr.strip()[-500:]
            self.result["prompt"] = observation  # type: ignore[index]
            return observation
        observation["sha256"] = sha256_file(screenshot)
        dimensions = run([str(SIPS), "-g", "pixelWidth", "-g", "pixelHeight", str(screenshot)], timeout=30)
        width = re.search(r"pixelWidth: (\d+)", dimensions.stdout)
        height = re.search(r"pixelHeight: (\d+)", dimensions.stdout)
        observation["pixels"] = {
            "width": int(width.group(1)) if width else None,
            "height": int(height.group(1)) if height else None,
        }
        ocr = run(
            [str(XCRUN), "swift", str(GUI_HELPERS / "macos-ocr-text.swift"), str(screenshot)],
            env=self.swift_env,
            timeout=180,
        )
        observation["ocr_exit"] = ocr.returncode
        if ocr.returncode == 0:
            try:
                entries = json.loads(ocr.stdout)
                observation["texts"] = [entry["text"] for entry in entries]
                observation["ocr"] = entries
            except json.JSONDecodeError:
                observation["ocr_error"] = "Vision output was not JSON"
        else:
            observation["ocr_error"] = ocr.stderr.strip()[-500:]
        self.result["prompt"] = observation  # type: ignore[index]
        print(
            "[trial] prompt texts: "
            + " | ".join(observation.get("texts", [])[:40]),
            flush=True,
        )
        return observation

    def attempt_prompt(self, observation: dict[str, object]) -> dict[str, object]:
        """Try the real SecurityAgent prompt with synthetic CoreGraphics input.

        The throwaway keychain password is typed into the focused password
        field; then the exact "Allow" button is clicked. The prompt is a real
        system window. If secure input drops synthetic events, the process
        stays blocked and the evidence records that instead of claiming a
        reauthorization that did not happen.
        """
        prompt_input = HERE / "credentials-prompt-input.swift"
        attempts: list[dict[str, object]] = []

        def invoke(*arguments: str, timeout: int = 120) -> None:
            completed = run(
                [str(XCRUN), "swift", str(prompt_input), *arguments],
                env=self.swift_env,
                timeout=timeout,
            )
            attempts.append(
                {
                    "arguments": arguments[0],
                    "exit": completed.returncode,
                    "stdout": completed.stdout.strip()[-200:],
                    "stderr": completed.stderr.strip()[-300:],
                }
            )

        window = observation.get("window")
        pixels = observation.get("pixels")
        entries = observation.get("ocr", [])
        if (
            isinstance(window, dict)
            and isinstance(pixels, dict)
            and isinstance(entries, list)
        ):
            password = exact_text(entries, "Password:")
            if password is not None:
                # Click the field to the right of its label before typing.
                field_x = (
                    float(window.get("x") or 0)
                    + (
                        float(password["x"])
                        + float(password["width"])
                        + 130
                    )
                    * (float(window.get("width") or pixels.get("width") or 1) / float(pixels.get("width") or 1))
                )
                field_y = (
                    float(window.get("y") or 0)
                    + (float(password["y"]) + float(password["height"]) / 2)
                    * (float(window.get("height") or pixels.get("height") or 1) / float(pixels.get("height") or 1))
                )
                invoke("click", str(round(field_x, 1)), str(round(field_y, 1)), timeout=60)
        invoke("type", TEST_PASSWORD)
        if isinstance(window, dict) and isinstance(pixels, dict) and isinstance(entries, list):
            allow = exact_text(entries, "Allow")
            if allow is not None:
                x, y = map_prompt_point(allow, window, pixels)
                invoke("click", str(x), str(y), timeout=60)
        invoke("return", timeout=60)

        # Secure input may drop the synthetic keystrokes. The system prompt
        # still exposes its field and buttons through Accessibility; use that
        # path only after the real prompt appeared. A refusal is recorded.
        ax_input = HERE / "credentials-prompt-ax.swift"
        ax_result: dict[str, object] = {}
        if isinstance(window, dict) and window.get("pid"):
            pid = str(window["pid"])
            tree = run(
                [str(XCRUN), "swift", str(ax_input), "tree", pid],
                env=self.swift_env,
                timeout=120,
            )
            ax_result["tree_exit"] = tree.returncode
            if tree.returncode == 0:
                try:
                    ax_result["tree"] = json.loads(tree.stdout)
                except json.JSONDecodeError:
                    ax_result["tree_error"] = "AX output was not JSON"
            else:
                ax_result["tree_error"] = tree.stderr.strip()[-400:]
            filled = run(
                [str(XCRUN), "swift", str(ax_input), "fill", pid, TEST_PASSWORD],
                env=self.swift_env,
                timeout=120,
            )
            ax_result["fill"] = {
                "exit": filled.returncode,
                "output": filled.stdout.strip()[-400:],
                "stderr": filled.stderr.strip()[-400:],
            }
            pressed = run(
                [str(XCRUN), "swift", str(ax_input), "press", pid, "Allow"],
                env=self.swift_env,
                timeout=60,
            )
            ax_result["press"] = {
                "exit": pressed.returncode,
                "output": pressed.stdout.strip()[-400:],
                "stderr": pressed.stderr.strip()[-400:],
            }
        return {"attempts": attempts, "accessibility": ax_result}

    def explicit_reauth(self) -> int:
        env = dict(os.environ)
        env.update(self.helper_env)
        env["ALLOTO_ALLOW_INTERACTION"] = "1"
        stdout_path = self.work / "old-read.stdout"
        stderr_path = self.work / "old-read.stderr"
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            process = subprocess.Popen(
                [self.old],
                env=env,
                stdin=subprocess.PIPE,
                stdout=stdout,
                stderr=stderr,
            )
            assert process.stdin is not None
            process.stdin.write(SYNTHETIC_KEY.encode())
            process.stdin.close()
        self.record("reauthorization_started", {"pid": process.pid, "prompt_allowed": True})
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            time.sleep(1)
        observation = self.prompt_observation()
        prompt_result: dict[str, object] = {
            "process_running": process.poll() is None,
            "observe_only": self.observe_only,
            "prompt_window_observed": "window" in observation,
        }
        if process.poll() is None and not self.observe_only and "window" in observation:
            prompt_result["input"] = self.attempt_prompt(observation)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and process.poll() is None:
                time.sleep(1)
            if process.poll() is None:
                prompt_result["after_input"] = self.prompt_observation()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        stdout = stdout_path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        stderr = stderr_path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        prompt_result.update(
            {
                "exit": process.returncode,
                "stdout": stdout,
                "stderr": stderr[-12:],
                "prompt_texts": list(observation.get("texts", []))[:40],
            }
        )
        self.record("explicit_reauthorization", prompt_result)
        authorized = process.returncode == 0 and stdout == ["MATCH"]
        self.result["reauthorization"] = "passed" if authorized else "blocked"  # type: ignore[index]
        if authorized:
            self.record("old_after_authorize", {"exit": 0, "output": "MATCH"})
            reopened = self.current_command("read", input_text=SYNTHETIC_KEY)
            self.record(
                "current_after_authorize",
                {"exit": reopened.returncode, "output": reopened.stdout.strip()},
            )
            if reopened.stdout.strip() != "MATCH":
                fail("the current build could not read the item after the old build was authorized")
        return process.returncode or 0

    def remove_and_verify(self) -> None:
        removed = self.current_command("remove")
        self.record("remove", {"exit": removed.returncode, "output": removed.stdout.strip()})
        if removed.stdout.strip() != "REMOVED":
            fail("the current build did not remove the synthetic item")

        old_after = self.old_command("read", expect_denied=True)
        self.record("old_after_remove", {"exit": old_after.returncode, "output": old_after.stdout.strip()})
        old_interactive = self.old_command("read", allow_interaction=True)
        self.record(
            "old_after_remove_interactive",
            {"exit": old_interactive.returncode, "output": old_interactive.stdout.strip()},
        )
        status = self.current_command("status")
        self.record("current_status_after_remove", {"exit": status.returncode, "output": status.stdout.strip()})
        present = run(
            [str(SECURITY), "find-generic-password", "-s", SERVICE, "-a", ACCOUNT, str(self.keychain)],
            timeout=30,
        )
        self.record(
            "attributes_after_remove",
            {"exit": present.returncode, "absent": present.returncode != 0},
        )
        if old_after.stdout.strip() != "MISSING":
            fail("the old reader did not report the item missing after removal")
        if old_interactive.stdout.strip() != "MISSING":
            fail("the old reader recreated or found the item after removal")
        if old_interactive.returncode != 10:
            fail("the old interactive read after removal did not exit as missing")
        if status.stdout.strip() != "MISSING":
            fail("the current build still reports the item after removal")
        if present.returncode == 0:
            fail("the synthetic item still exists after removal")

    def run(self) -> None:
        try:
            self.setup()
            self.lifecycle()
            self.explicit_reauth()
            self.remove_and_verify()
        finally:
            self.cleanup()
        if self.observe_only:
            self.result["status"] = "observed"
        elif self.result.get("reauthorization") == "passed":
            self.result["status"] = "passed"
        else:
            self.result["status"] = "blocked"
        (self.evidence_dir / "trial.json").write_text(
            json.dumps(self.result, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        summary = {
            "status": self.result["status"],
            "reauthorization": self.result.get("reauthorization"),
            "steps": self.result["steps"],
        }
        print("[trial] result: " + json.dumps(summary, ensure_ascii=False), flush=True)
        if self.result["status"] == "blocked":
            print(
                "[trial] blocked: " + json.dumps(self.result["steps"].get("explicit_reauthorization"), ensure_ascii=False),
                flush=True,
            )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observe-only", action="store_true")
    parser.add_argument("--evidence-dir", type=Path, required=True)
    args = parser.parse_args()
    opted_in()
    Trial(args.observe_only, args.evidence_dir).run()


if __name__ == "__main__":
    main()
