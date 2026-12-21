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

The prompt is a real macOS SecurityAgent window. This harness observes only the
one exact SecurityAgent window that names the trial's fixed
``ai.alloto.desktop`` item, captures that window, and in full mode authorizes
it through Accessibility only: the single verified password field and the exact
``Allow`` button inside that dialog. It never posts session-wide keyboard or
mouse events. If the protected prompt cannot be verified and driven safely, the
result says ``blocked`` with the exact step; it does not substitute an ACL edit,
a copied password, or a direct keychain API shortcut.

``--observe-only`` never types or authorizes anything.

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
SCREENCAPTURE = Path("/usr/sbin/screencapture")
SIPS = Path("/usr/bin/sips")
XCRUN = Path("/usr/bin/xcrun")
SECURITY = Path("/usr/bin/security")
SYSCTL = Path("/usr/sbin/sysctl")

TEST_PASSWORD = "alloto-reauth-trial-keychain-only"
SYNTHETIC_KEY = "alloto-reauth-trial-key-not-a-real-secret"
SERVICE = "ai.alloto.desktop"
ACCOUNT = "api-key"
PROMPT_OWNER = "SecurityAgent"
PROMPT_BUNDLE = "com.apple.SecurityAgent"


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def sysctl_value(name: str) -> str:
    completed = run([str(SYSCTL), "-n", name], timeout=20)
    if completed.returncode != 0:
        fail(f"could not read {name} for the disposable guest proof")
    return completed.stdout.strip()


def disposable_proof() -> dict[str, str]:
    """Positively prove an Apple Virtualization guest before any input path.

    ``ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1`` alone is only an
    environment variable a host Mac can also set. The trial additionally
    requires the hypervisor flag and the virtualization hardware model that a
    disposable Tart guest or a hosted macOS runner VM reports.
    """
    virtual = sysctl_value("kern.hv_vmm_present")
    model = sysctl_value("hw.model")
    if virtual != "1":
        fail(f"refusing outside a virtual guest: kern.hv_vmm_present={virtual!r}")
    if not model.startswith("VirtualMac"):
        fail(f"refusing outside an Apple Virtualization guest: hw.model={model!r}")
    return {"hv_vmm_present": virtual, "hw_model": model}


def opted_in() -> dict[str, str]:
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
    return disposable_proof()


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
    """Pick exactly one trial-owned SecurityAgent dialog, or refuse.

    The owner must be exactly ``SecurityAgent``. A run owns one throwaway
    keychain, so two matching dialogs are ambiguous and are not guessed at.
    """
    if not isinstance(records, list):
        return None
    candidates = [
        record
        for record in records
        if isinstance(record, dict) and record.get("owner") == PROMPT_OWNER
    ]
    if len(candidates) != 1:
        return None
    return candidates[0]


def keychain_confirmed(default_output: str, keychain: Path, work: Path) -> bool:
    """Accept the user default only when it is the private trial keychain."""
    value = default_output.strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    if not value:
        return False
    try:
        if keychain.is_symlink() or not keychain.is_file():
            return False
        if keychain.resolve() != Path(value).resolve():
            return False
        if keychain.resolve().parent != work.resolve():
            return False
    except OSError:
        return False
    return True


def prompt_verdict(payload: object) -> bool:
    """Accept only a verified SecurityAgent secure field and exact Allow button."""
    if not isinstance(payload, dict):
        return False
    return (
        payload.get("status") == "ok"
        and payload.get("bundle") == PROMPT_BUNDLE
        and payload.get("item") == SERVICE
        and payload.get("secure_field") is True
        and payload.get("allow_button") is True
    )


def reauthorization_passed(
    *,
    observe_only: bool,
    prompt_verified: bool,
    authorization_performed: bool,
    exit_code: int | None,
    stdout: list[str],
) -> bool:
    """Pass only on the intended prompt, an explicit authorization, and a read."""
    return (
        not observe_only
        and prompt_verified is True
        and authorization_performed is True
        and exit_code == 0
        and stdout == ["MATCH"]
    )


class Trial:
    def __init__(self, observe_only: bool, evidence_dir: Path, proof: dict[str, str]) -> None:
        self.observe_only = observe_only
        self.evidence_dir = evidence_dir
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="alloto-credential-reauth-"))
        os.chmod(self.work, 0o700)
        self.keychain = self.work / "reauth.keychain-db"
        self.keychain_installed = False
        self.previous_default = parse_default_keychain()
        self.current = os.environ.get("ALLOTO_CREDENTIAL_PROBE_BIN", "")
        self.old = os.environ.get("ALLOTO_CREDENTIAL_PINNED_READER_BIN", "")
        self.result: dict[str, object] = {
            "synthetic_only": True,
            "observe_only": observe_only,
            "disposable_proof": proof,
            "steps": {},
            "prompt": {},
            "runner": {
                "hosted": os.environ.get("GITHUB_ACTIONS") == "true",
                "disposable_vm": os.environ.get("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM") == "1",
            },
        }
        self.helper_env = {
            "ALLOTO_CREDENTIAL_TEST_HELPER": "1",
        }
        self.swift_env = dict(os.environ)
        self.swift_env["CLANG_MODULE_CACHE_PATH"] = str(self.work / "swift-cache")

    def record(self, name: str, value: object) -> None:
        self.result["steps"][name] = value  # type: ignore[index]
        print(f"[trial] {name}: {json.dumps(value, ensure_ascii=False)[:1200]}", flush=True)

    def verify_trial_keychain(self) -> None:
        """Require the live user default to be the private trial keychain file."""
        completed = must_run([str(SECURITY), "default-keychain"])
        if not keychain_confirmed(completed.stdout, self.keychain, self.work):
            fail(
                "the user default keychain is not the pinned trial keychain; "
                "refusing any ai.alloto.desktop/api-key operation"
            )

    def require_guest(self) -> None:
        """Re-run the positive disposable guard before any input path."""
        self.result["disposable_proof"] = opted_in()

    def setup(self) -> None:
        # Re-prove the disposable guest on the path that creates the keychain,
        # so a direct constructor cannot skip the positive guard.
        self.result["disposable_proof"] = opted_in()
        if not self.current or not Path(self.current).is_file():
            fail("ALLOTO_CREDENTIAL_PROBE_BIN must name the current keychain_probe build")
        if not self.old or not Path(self.old).is_file():
            fail("ALLOTO_CREDENTIAL_PINNED_READER_BIN must name the pinned 380a224 reader build")
        for helper in ("credentials-prompt-window.swift", "credentials-prompt-ax.swift"):
            if not (HERE / helper).is_file():
                fail(f"missing trial GUI helper: {HERE / helper}")
        must_run([str(SECURITY), "create-keychain", "-p", TEST_PASSWORD, str(self.keychain)])
        os.chmod(self.keychain, 0o600)
        must_run([str(SECURITY), "unlock-keychain", "-p", TEST_PASSWORD, str(self.keychain)])
        must_run([str(SECURITY), "default-keychain", "-s", str(self.keychain)])
        self.keychain_installed = True
        self.verify_trial_keychain()
        self.record("keychain_created", {"path_is_private_tmp": True, "default_verified": True})

    def cleanup(self) -> None:
        if self.keychain_installed:
            run([str(SECURITY), "default-keychain", "-s", self.previous_default], timeout=30)
            run([str(SECURITY), "delete-keychain", str(self.keychain)], timeout=30)
        shutil.rmtree(self.work, ignore_errors=True)

    def current_command(self, command: str, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        self.require_guest()
        self.verify_trial_keychain()
        env = dict(os.environ)
        env.update(self.helper_env)
        return run([self.current, command], env=env, input_text=input_text, timeout=60)

    def old_command(self, command: str, *, allow_interaction: bool = False, expect_denied: bool = False) -> subprocess.CompletedProcess[str]:
        self.require_guest()
        self.verify_trial_keychain()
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
        window = select_prompt_window(records)
        self.record(
            "prompt_window_selected",
            window is not None,
        )
        return window

    def prompt_observation(self) -> dict[str, object]:
        screenshot = self.evidence_dir / "keychain-prompt.png"
        window = self.prompt_window()
        observation: dict[str, object] = {"screenshot": screenshot.name}
        if window is None:
            # A full-screen capture would request Screen Recording. Do not
            # replace the window-only observation with that permission prompt.
            observation["error"] = "one exact SecurityAgent prompt window was not listed"
            self.result["prompt"] = observation  # type: ignore[index]
            return observation
        observation["window"] = {
            "pid": window.get("pid"),
            "number": window.get("number"),
            "x": window.get("x"),
            "y": window.get("y"),
            "width": window.get("width"),
            "height": window.get("height"),
        }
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
        self.result["prompt"] = observation  # type: ignore[index]
        return observation

    def attempt_prompt(self, observation: dict[str, object]) -> dict[str, object]:
        """Authorize only the verified trial dialog through Accessibility.

        There is no session-wide keyboard or mouse input. The helper checks a
        positive disposable-guest guard, requires the exact SecurityAgent
        bundle, finds one window whose text names ``ai.alloto.desktop``, and
        touches only its secure field and its exact ``Allow`` button. If any of
        that cannot be verified, the result stays blocked.
        """
        ax_input = HERE / "credentials-prompt-ax.swift"
        window = observation.get("window")
        pid = window.get("pid") if isinstance(window, dict) else None
        result: dict[str, object] = {
            "prompt_verified": False,
            "authorization_performed": False,
        }
        if not isinstance(pid, int) or pid <= 0:
            result["error"] = "no SecurityAgent dialog pid"
            return result
        self.require_guest()

        inspect = run(
            [str(XCRUN), "swift", str(ax_input), "inspect", str(pid)],
            env=self.swift_env,
            timeout=120,
        )
        result["inspect_exit"] = inspect.returncode
        verdict: object = None
        if inspect.returncode == 0:
            try:
                verdict = json.loads(inspect.stdout)
            except json.JSONDecodeError:
                result["inspect_error"] = "AX verdict was not JSON"
        else:
            result["inspect_error"] = inspect.stderr.strip()[-300:]
        verified = prompt_verdict(verdict)
        result["prompt_verified"] = verified
        if isinstance(verdict, dict):
            result["dialog"] = {
                "bundle": verdict.get("bundle"),
                "item": verdict.get("item"),
                "secure_field": verdict.get("secure_field"),
                "allow_button": verdict.get("allow_button"),
            }
        if not verified:
            return result

        filled = run(
            [str(XCRUN), "swift", str(ax_input), "fill", str(pid)],
            env=self.swift_env,
            input_text=TEST_PASSWORD,
            timeout=120,
        )
        pressed = run(
            [str(XCRUN), "swift", str(ax_input), "press-allow", str(pid)],
            env=self.swift_env,
            timeout=60,
        )
        result["fill_exit"] = filled.returncode
        result["press_exit"] = pressed.returncode
        result["authorization_performed"] = (
            filled.returncode == 0 and pressed.returncode == 0
        )
        return result

    def explicit_reauth(self) -> int:
        env = dict(os.environ)
        env.update(self.helper_env)
        env["ALLOTO_ALLOW_INTERACTION"] = "1"
        stdout_path = self.work / "old-read.stdout"
        stderr_path = self.work / "old-read.stderr"
        self.require_guest()
        self.verify_trial_keychain()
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
            "prompt_verified": False,
            "authorization_performed": False,
        }
        if process.poll() is None and not self.observe_only and "window" in observation:
            attempt = self.attempt_prompt(observation)
            prompt_result["prompt_verification"] = attempt
            prompt_result["prompt_verified"] = attempt.get("prompt_verified") is True
            prompt_result["authorization_performed"] = (
                attempt.get("authorization_performed") is True
            )
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and process.poll() is None:
                time.sleep(1)
            prompt_result["still_running_after_authorization"] = process.poll() is None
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
            }
        )
        self.record("explicit_reauthorization", prompt_result)
        authorized = reauthorization_passed(
            observe_only=self.observe_only,
            prompt_verified=prompt_result["prompt_verified"] is True,
            authorization_performed=prompt_result["authorization_performed"] is True,
            exit_code=process.returncode,
            stdout=stdout,
        )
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
        self.verify_trial_keychain()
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
    proof = opted_in()
    Trial(args.observe_only, args.evidence_dir, proof).run()


if __name__ == "__main__":
    main()
