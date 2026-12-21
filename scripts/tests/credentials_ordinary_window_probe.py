#!/usr/bin/env python3
"""Observe the ordinary Alloto window in a disposable macOS guest.

This is a method probe, not a credential acceptance trial. It launches the
actual ``alloto-desktop`` binary with no arguments, waits for its real window,
captures that window only, and records the Vision OCR text. It never clicks
Test or Save, never types a key, and never contacts the model endpoint.

The native Keychain lifecycle is proven separately by
``credentials_native_reauth.py``. This probe exists so the ordinary-window GUI
capability is reported on its own: on the current main branch Save is gated on a
successful Test, and Test uses the production model endpoint, which this trial
does not allow. The probe therefore observes the window without pretending the
save/load capability passed.

Usage (inside the disposable guest):

    ALLOTO_NATIVE_CREDENTIAL_TEST=1 \
    ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1 \
    ALLOTO_DESKTOP_BIN=/path/alloto-desktop \
    python3 scripts/tests/credentials_ordinary_window_probe.py \
      --evidence-dir /path/evidence
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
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
SYSCTL = Path("/usr/sbin/sysctl")


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


def run(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def sysctl_value(name: str) -> str:
    completed = run([str(SYSCTL), "-n", name], timeout=20)
    if completed.returncode != 0:
        fail(f"could not read {name} for the disposable guest proof")
    return completed.stdout.strip()


def opted_in() -> dict[str, str]:
    if os.environ.get("ALLOTO_NATIVE_CREDENTIAL_TEST") != "1":
        fail("set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only in a disposable macOS environment")
    hosted = (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    )
    disposable_vm = os.environ.get("ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM") == "1"
    if not (hosted or disposable_vm):
        fail("refusing to run outside a GitHub-hosted runner or a disposable Tart VM")
    if sys.platform != "darwin":
        fail("this probe is macOS only")
    virtual = sysctl_value("kern.hv_vmm_present")
    model = sysctl_value("hw.model")
    if virtual != "1":
        fail(f"refusing outside a virtual guest: kern.hv_vmm_present={virtual!r}")
    if not model.startswith("VirtualMac"):
        fail(f"refusing outside an Apple Virtualization guest: hw.model={model!r}")
    return {"hv_vmm_present": virtual, "hw_model": model}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def window_bounds(pid: int, env: dict[str, str]) -> dict[str, object] | None:
    completed = run(
        [str(XCRUN), "swift", str(GUI_HELPERS / "macos-window-bounds.swift"), str(pid)],
        env=env,
        timeout=120,
    )
    if completed.returncode != 0:
        return None
    try:
        return json.loads(completed.stdout.strip())
    except json.JSONDecodeError:
        return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    args = parser.parse_args()
    proof = opted_in()

    binary = os.environ.get("ALLOTO_DESKTOP_BIN", "")
    if not binary or not Path(binary).is_file():
        fail("ALLOTO_DESKTOP_BIN must name the built alloto-desktop binary")
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="alloto-ordinary-probe-"))
    os.chmod(work, 0o700)
    swift_env = dict(os.environ)
    swift_env["CLANG_MODULE_CACHE_PATH"] = str(work / "swift-cache")
    result: dict[str, object] = {
        "method_probe_only": True,
        "binary_sha256": sha256_file(Path(binary)),
        "started_without_arguments": True,
        "clicked_test_or_save": False,
        "typed_a_key": False,
        "disposable_proof": proof,
    }
    app_stdout = (work / "app.stdout").open("wb")
    app_stderr = (work / "app.stderr").open("wb")
    process = subprocess.Popen(
        [binary],
        stdin=subprocess.DEVNULL,
        stdout=app_stdout,
        stderr=app_stderr,
    )
    app_stdout.close()
    app_stderr.close()
    bounds = None
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        bounds = window_bounds(process.pid, swift_env)
        if bounds:
            break
        time.sleep(1)
    texts: list[str] = []
    if bounds is None:
        stderr = (work / "app.stderr").read_text(encoding="utf-8", errors="replace")[-1000:]
        result.update(
            {
                "window_opened": False,
                "exit": process.poll(),
                "stderr": stderr,
            }
        )
    else:
        result["window_opened"] = True
        result["window"] = bounds
        screenshot = args.evidence_dir / "ordinary-window.png"
        completed = run(
            [str(SCREENCAPTURE), "-x", "-o", f"-l{bounds['number']}", str(screenshot)],
            timeout=60,
        )
        result["capture_exit"] = completed.returncode
        if completed.returncode == 0 and screenshot.is_file() and screenshot.stat().st_size > 0:
            result["screenshot"] = screenshot.name
            result["screenshot_sha256"] = sha256_file(screenshot)
            dimensions = run(
                [str(SIPS), "-g", "pixelWidth", "-g", "pixelHeight", str(screenshot)],
                timeout=30,
            )
            width = re.search(r"pixelWidth: (\d+)", dimensions.stdout)
            height = re.search(r"pixelHeight: (\d+)", dimensions.stdout)
            result["pixels"] = {
                "width": int(width.group(1)) if width else None,
                "height": int(height.group(1)) if height else None,
            }
            ocr = run(
                [str(XCRUN), "swift", str(GUI_HELPERS / "macos-ocr-text.swift"), str(screenshot)],
                env=swift_env,
                timeout=180,
            )
            result["ocr_exit"] = ocr.returncode
            if ocr.returncode == 0:
                try:
                    entries = json.loads(ocr.stdout)
                    texts = [str(entry["text"]) for entry in entries]
                except (json.JSONDecodeError, KeyError, TypeError):
                    result["ocr_error"] = "Vision output was not a list of text entries"
            else:
                result["ocr_error"] = ocr.stderr.strip()[-500:]
        else:
            result["capture_error"] = completed.stderr.strip()[-500:]

        if process.poll() is None:
            terminate = run(
                [
                    str(XCRUN),
                    "swift",
                    str(GUI_HELPERS / "macos-input.swift"),
                    "terminate",
                    str(process.pid),
                ],
                env=swift_env,
                timeout=60,
            )
            result["terminate_exit"] = terminate.returncode
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
    result["exit"] = process.returncode
    result["stderr_tail"] = (work / "app.stderr").read_text(encoding="utf-8", errors="replace")[-1000:]
    lowered = [text.casefold() for text in texts]
    result["shows_key_screen"] = any("key" in text for text in lowered)
    result["shows_test_action"] = any("test key" in text or "测试 key" in text for text in lowered)
    result["shows_save_action"] = any("save key" in text or "保存 key" in text for text in lowered)
    (args.evidence_dir / "ordinary-window.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    print("[probe] " + json.dumps(result, ensure_ascii=False)[:3000], flush=True)


if __name__ == "__main__":
    main()