#!/usr/bin/env python3
"""Fail-closed preflight for the trial macOS Intel in-place update proof.

This gate runs before any build, baseline preparation, signing, or app launch.
It only reads files and probes the disposable runner; it never builds an app,
launches the product, signs bytes, reads a credential, or touches a real user
root.

The proof depends on a product-owned, nondefault compile fixture that does not
exist in the reviewed prep commit yet. When that interface is absent or its
compiled confinement contract is unrecognized, this script names every missing
piece and exits non-zero before the proof starts.

Proposed interface (the product owner confirms the exact names):

* a nondefault Cargo feature, ``inplace-update-test`` by default, that enables
  the hosted ``update-test`` synthetic session and the compiled fixture route,
* the recognized compiled fixture confinement contract in the desktop source:
  every fixture launch, including the helper's product relaunch, must carry the
  fixture environment and stay on the synthetic, in-memory session with no
  ordinary preferences, Keychain, or network fallback; the fixture marker
  strings must also be compiled into the fixture executables, and the
  ``alloto-desktop-in-place-trial/v1`` record schema is bound from source and
  the observed durable record,
* an installed-app action driven only by
  ``ALLOTO_UPDATE_TEST_ROOT``, ``ALLOTO_UPDATE_TEST_PORT`` and
  ``ALLOTO_UPDATE_TEST_CASE=ready|no-ready|tampered|startup-recovery`` that
  emits the sanitized product markers and the durable
  ``<case_root>/updater/activation/<txn>/state.json`` record; the fourth case
  additionally uses the nondefault fixture-only
  ``ALLOTO_UPDATE_TEST_RENDEZVOUS`` private directory after the durable
  ``swapped`` record,
* a packager entry flag, ``--inplace-test`` by default, that compiles that
  feature and still emits the ordinary ``Alloto_<version>_x64.app.tar.gz``
  update payload from the real ``cargo-packager 0.11.8`` run.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import platform
import pwd
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from contract import (  # noqa: E402
    CASE_ENV_NAMES,
    DEFAULT_FEATURE,
    RENDEZVOUS_ENV,
    fixture_source_problems,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

# SHA-256 of the repository's published inert updater fixture public key,
# stored as standard base64 so a changed test key is always a visible,
# reviewable product change. The harness never accepts an arbitrary key.
PUBLISHED_TEST_PUBLIC_KEY_SHA256_B64 = "BcpNuPqXR1M0EqTR1QbB7Fw7oH6U1BA/0Pmn3jCP5BM="

CASE_LITERALS = ("no-ready", "tampered", "startup-recovery")
PACKAGER_VERSION = "cargo-packager 0.11.8"
REQUIRED_HOST = "alloto-ai/alloto-desktop"


class PreflightError(Exception):
    """The runner or source cannot support the proof."""


def result(checks: list[tuple[str, bool, str]], name: str, ok: bool, detail: str) -> None:
    checks.append((name, ok, detail))


def command(arguments: list[str], *, cwd: Path | None = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        arguments,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        env=dict(os.environ, LC_ALL="C"),
    )


def require_regular_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise PreflightError(f"{label} is missing or not a regular file: {path}")


def check_runner(checks: list[tuple[str, bool, str]]) -> None:
    machine = platform.machine()
    result(checks, "runner native architecture", machine == "x86_64", f"uname -m reports {machine!r}")
    result(
        checks,
        "runner architecture marker",
        os.environ.get("RUNNER_ARCH") == "X64",
        f"RUNNER_ARCH={os.environ.get('RUNNER_ARCH')!r}",
    )
    result(
        checks,
        "runner is GitHub-hosted macOS",
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("RUNNER_OS") == "macOS",
        "requires GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted, RUNNER_OS=macOS",
    )
    result(
        checks,
        "same repository",
        os.environ.get("GITHUB_REPOSITORY") == REQUIRED_HOST,
        f"GITHUB_REPOSITORY={os.environ.get('GITHUB_REPOSITORY')!r}",
    )

    probe = command(["/usr/sbin/sysctl", "-in", "hw.optional.arm64"])
    arm_value = probe.stdout.strip() if probe.returncode == 0 else ""
    result(
        checks,
        "no Apple-silicon translation",
        arm_value in ("", "0"),
        f"hw.optional.arm64={arm_value!r}",
    )

    version = command(["/usr/bin/sw_vers", "-productVersion"]).stdout.strip()
    try:
        major = int(version.split(".")[0])
    except (IndexError, ValueError):
        major = 0
    result(checks, "macOS floor", major >= 12, f"sw_vers -productVersion={version!r}")

    gui = command(["/bin/launchctl", "print", f"gui/{os.getuid()}"], timeout=30)
    result(checks, "GUI session", gui.returncode == 0, "launchctl print gui/<uid> must succeed")

    console = command(["/usr/bin/stat", "-f", "%Su", "/dev/console"])
    console_user = console.stdout.strip() if console.returncode == 0 else ""
    current_user = pwd.getpwuid(os.getuid()).pw_name
    result(
        checks,
        "GUI console owner",
        console_user == current_user,
        f"/dev/console owner={console_user!r}, current user={current_user!r}",
    )

    for tool in ("swift", "swiftc"):
        found = command(["/usr/bin/xcrun", "--find", tool])
        result(
            checks,
            f"{tool} toolchain",
            found.returncode == 0 and bool(found.stdout.strip()),
            f"xcrun --find {tool} failed or returned nothing",
        )

    lsof_path = Path("/usr/sbin/lsof")
    result(
        checks,
        "Darwin lsof",
        lsof_path.is_file() and os.access(lsof_path, os.X_OK),
        "the supported /usr/sbin/lsof tool must exist for executable image identity",
    )

    cargo = command(["/usr/bin/env", "cargo", "--version"])
    result(checks, "cargo", cargo.returncode == 0, "cargo --version must succeed")

    packager_path = shutil.which("cargo-packager")
    packager_ok = False
    packager_detail = "cargo-packager is not on PATH"
    if packager_path:
        probe = command([packager_path, "--version"])
        lines = probe.stdout.splitlines()
        packager_ok = probe.returncode == 0 and lines == [PACKAGER_VERSION]
        packager_detail = f"version probe returned {lines!r} (exit {probe.returncode})"
    result(checks, "exact cargo-packager", packager_ok, packager_detail)

    runner_temp_value = os.environ.get("RUNNER_TEMP")
    runner_temp: Path | None = None
    if runner_temp_value and Path(runner_temp_value).is_absolute():
        try:
            runner_temp = Path(runner_temp_value).resolve(strict=True)
        except OSError:
            runner_temp = None
    if runner_temp is not None:
        metadata = runner_temp.lstat()
        result(
            checks,
            "RUNNER_TEMP scratch parent",
            runner_temp.is_dir()
            and not stat.S_ISLNK(metadata.st_mode)
            and metadata.st_uid == os.geteuid(),
            f"RUNNER_TEMP must be an owned, non-symlink directory: {runner_temp}",
        )
    else:
        result(checks, "RUNNER_TEMP scratch parent", False, "RUNNER_TEMP is unset, relative, or missing")

    ambient = [name for name in (*CASE_ENV_NAMES, RENDEZVOUS_ENV) if name in os.environ]
    result(
        checks,
        "no ambient case variables",
        not ambient,
        f"unexpected inherited variables: {ambient}",
    )


def check_source(
    checks: list[tuple[str, bool, str]], repo: Path, feature: str, packager_flag: str
) -> None:
    desktop_manifest = repo / "crates" / "alloto-desktop" / "Cargo.toml"
    try:
        manifest = tomllib.loads(desktop_manifest.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        result(checks, "desktop manifest", False, f"cannot read {desktop_manifest}: {error}")
        manifest = {}

    features = manifest.get("features", {})
    feature_entries = features.get(feature)
    feature_ok = isinstance(feature_entries, list)
    detail = f"feature {feature!r} is absent from [features]"
    if feature_ok:
        default = features.get("default", [])
        enabled_by_default = feature in default or f"dep:{feature}" in default
        feature_ok = not enabled_by_default
        detail = (
            f"feature {feature!r} is enabled by default; the coverage fixture must be opt-in"
            if enabled_by_default
            else f"feature {feature!r} is present and nondefault"
        )
    result(checks, "nondefault compile fixture feature", feature_ok, detail)

    contract_problems = fixture_source_problems(repo, feature)
    result(
        checks,
        "recognized compiled fixture confinement contract",
        not contract_problems,
        "fixture source contract recognized: guarded case route, synthetic store-free "
        "session, feature-only backend, preserved relaunch environment, durable record, and sanitized markers"
        if not contract_problems
        else "missing fixture contract pieces: " + "; ".join(contract_problems),
    )

    sources = sorted((repo / "crates" / "alloto-desktop" / "src").rglob("*.rs"))
    text = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in sources)
    missing = [name for name in CASE_ENV_NAMES if name not in text]
    result(
        checks,
        "installed-app case variables",
        not missing,
        f"source does not reference: {missing}",
    )
    missing_literals = [literal for literal in CASE_LITERALS if literal not in text]
    result(
        checks,
        "installed-app case values",
        not missing_literals,
        f"source does not reference case values: {missing_literals}",
    )

    packager = repo / "scripts" / "release" / "package-macos.sh"
    help_output = ""
    help_ok = False
    if packager.is_file() and not packager.is_symlink():
        help_probe = command(["/bin/bash", str(packager), "--help"], cwd=repo, timeout=30)
        help_output = (help_probe.stdout + help_probe.stderr).strip()
        help_ok = help_probe.returncode == 0 and packager_flag in help_output
    result(
        checks,
        "real-packager fixture flag",
        help_ok,
        f"scripts/release/package-macos.sh --help must accept {packager_flag!r}; got {help_output[-300:]!r}",
    )

    key = repo / "crates" / "alloto-updater" / "fixtures" / "test-public-key.txt"
    key_ok = False
    key_detail = f"published inert fixture key is missing: {key}"
    if key.is_file() and not key.is_symlink():
        digest = base64.b64encode(hashlib.sha256(key.read_bytes()).digest()).decode()
        key_ok = digest == PUBLISHED_TEST_PUBLIC_KEY_SHA256_B64
        key_detail = f"published inert fixture key sha256(base64)={digest}"
    result(checks, "established test-only trust", key_ok, key_detail)

    for name, path in (
        (
            "test-signing helper source",
            repo / "crates" / "alloto-updater" / "src" / "bin" / "alloto-update-sign.rs",
        ),
        (
            "independent Ed25519 verifier",
            repo / "scripts" / "release" / "mac-inplace-intel-proof" / "ed25519_verify.swift",
        ),
        (
            "PID-owned window helper",
            repo / "scripts" / "release" / "macos-window-id.swift",
        ),
    ):
        present = path.is_file() and not path.is_symlink()
        result(checks, name, present, f"present: {path}" if present else f"missing: {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument("--feature", default=DEFAULT_FEATURE)
    parser.add_argument("--packager-flag", default="--inplace-test")
    arguments = parser.parse_args()

    checks: list[tuple[str, bool, str]] = []
    try:
        require_regular_file(Path("/usr/bin/sw_vers"), "sw_vers")
        check_runner(checks)
        check_source(checks, arguments.repo.resolve(), arguments.feature, arguments.packager_flag)
    except (PreflightError, OSError, subprocess.SubprocessError) as error:
        result(checks, "preflight execution", False, str(error))

    failures = 0
    for name, ok, detail in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
        failures += 0 if ok else 1
    if failures:
        print(
            "FAIL: the nondefault in-place update fixture, its recognized compiled "
            "confinement and event contract, or its exact case interface is "
            "unavailable in this commit; no build, baseline, install, update, "
            "relaunch, readiness, or recovery evidence was produced.",
            file=sys.stderr,
        )
        return 1
    print("preflight=passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
