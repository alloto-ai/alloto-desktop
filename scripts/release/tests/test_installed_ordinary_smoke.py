#!/usr/bin/env python3
"""Static contract tests for the installed ordinary-window smoke.

Nothing is built, mounted, or uploaded, and no desktop app is launched. The
guard runs with offline inputs and the network check uses only live loopback
sockets and the macOS sandbox.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-installed-ordinary-smoke.yml"
SMOKE = REPO_ROOT / "scripts" / "release" / "smoke-installed-macos.sh"
FOREGROUND = REPO_ROOT / "scripts" / "release" / "macos-window-foreground.swift"
PACKAGE = REPO_ROOT / "scripts" / "release" / "package-macos.sh"
CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"
ORDINARY = REPO_ROOT / "crates" / "alloto-desktop" / "src" / "ui" / "ordinary.rs"
APP = REPO_ROOT / "crates" / "alloto-desktop" / "src" / "ui" / "app.rs"
CARGO = REPO_ROOT / "crates" / "alloto-desktop" / "Cargo.toml"


def ordinary_function(text: str) -> str:
    return text.split("run_ordinary_window()", 1)[1].split("\n}", 1)[0]


class InstalledOrdinarySmokeContractTests(unittest.TestCase):
    def test_workflow_is_manual_read_only_and_never_uploads(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^on:\n  workflow_dispatch:\n")
        self.assertNotRegex(text, r"(?m)^  (pull_request|pull_request_target|push|schedule):")
        self.assertIn("runs-on: macos-15", text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertNotRegex(text, r"(?m)^\s*secrets:\s*$")
        self.assertNotIn("secrets.", text)
        self.assertNotIn("environment:", text)
        self.assertNotIn("actions/upload-artifact", text)
        for forbidden in ("gh release", "aws s3", "r2.cloudflarestorage", "package-windows.ps1"):
            self.assertNotIn(forbidden, text)

    def test_only_the_regular_variant_is_present(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("jobs:\n  regular:\n", text)
        self.assertNotIn("test-endpoint:", text)
        self.assertNotIn("--test-only-smoke", text)
        self.assertNotIn("--mode test-endpoint", text)
        self.assertNotIn("--fixture-port", text)
        self.assertIn("--mode ordinary", text)
        self.assertIn("cargo-packager --version =0.11.8", text)
        package_step = text.split("name: Build the guarded regular macOS package", 1)[1].split(
            "- name:", 1
        )[0]
        self.assertNotIn("--features", package_step)
        self.assertNotIn("--all-features", package_step)
        self.assertNotIn("--test-only-smoke", package_step)

    def test_guard_is_first_and_requires_exact_values_and_reviewed_sha(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        steps = text.split("    steps:\n", 1)[1]
        first_name = re.search(r"(?m)^\s*- name: (.+)$", steps)
        self.assertIsNotNone(first_name)
        self.assertEqual(
            first_name.group(1),
            "Guard exact workflow, repository, main dispatch, and reviewed SHA",
        )
        guard = text.index("- name: Guard exact workflow, repository, main dispatch, and reviewed SHA")
        checkout_index = text.index("- name: Checkout the reviewed commit")
        verify = text.index("- name: Verify checked-out HEAD is the reviewed commit")
        self.assertLess(guard, checkout_index)
        self.assertLess(checkout_index, verify)
        for exact in (
            '= "desktop-installed-ordinary-smoke"',
            '= "alloto-ai/alloto-desktop/.github/workflows/desktop-installed-ordinary-smoke.yml@refs/heads/main"',
            '= "alloto-ai/alloto-desktop"',
            '= "workflow_dispatch"',
            '= "refs/heads/main"',
        ):
            self.assertIn(exact, text)
        self.assertIn("reviewed_sha:", text)
        self.assertIn("required: true", text)
        self.assertIn("*[!0-9a-f]*", text)
        self.assertIn("ref: ${{ github.sha }}", text)
        self.assertIn("git rev-parse --verify 'HEAD^{commit}'", text)
        self.assertIn('git status --porcelain', text)

    def test_guard_accepts_only_the_exact_lowercase_sha256_from_dispatch(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        guard = text.split("id: guard\n", 1)[1].split("\n      - name:", 1)[0]
        script = textwrap.dedent(guard.split("run: |\n", 1)[1])
        reviewed = "a1" * 32
        env = dict(os.environ, LC_ALL="C", GITHUB_WORKFLOW="desktop-installed-ordinary-smoke",
                   GITHUB_REPOSITORY="alloto-ai/alloto-desktop", GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_REF="refs/heads/main",
                   GITHUB_WORKFLOW_REF="alloto-ai/alloto-desktop/.github/workflows/"
                                       "desktop-installed-ordinary-smoke.yml@refs/heads/main")
        for given, dispatched, valid in (
            (reviewed, reviewed, True),
            (reviewed, "b2" * 32, False),
            (reviewed, "", False),
            ("a1" * 20, "a1" * 20, False),
            (reviewed.upper(), reviewed.upper(), False),
            ("g1" * 32, "g1" * 32, False),
            (reviewed[:-1] + "\n", reviewed[:-1] + "\n", False),
        ):
            with self.subTest(reviewed=given, dispatched=dispatched):
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                        env=dict(env, REVIEWED_SHA=given, GITHUB_SHA=dispatched))
                self.assertEqual(result.returncode == 0, valid, result.stdout + result.stderr)

    @unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file(),
                         "needs the actual macOS sandbox; do not synthesize a denial")
    def test_live_loopback_requires_a_connect_errno_for_each_family(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            script = r'''
set -euo pipefail
. "$1"
profile="$2/network.sb"
if [ "$3" = deny ]; then
  write_network_sandbox "$profile"
else
  printf '(version 1)\n(allow default)\n' >"$profile"
fi
prove_sandbox_denies_all_loopback "$2" "$profile"
'''
            env = dict(os.environ, SANDBOX_EXEC="/usr/bin/sandbox-exec", PYTHON=sys.executable)
            denied = subprocess.run(["bash", "-c", script, "_", SMOKE, root, "deny"],
                                    capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(denied.returncode, 0, denied.stderr)
            self.assertIsNotNone(re.fullmatch(r"IPv4=(EPERM|EACCES) IPv6=(EPERM|EACCES)\n",
                                               denied.stdout), denied.stdout)
            allowed = subprocess.run(["bash", "-c", script, "_", SMOKE, root, "allow"],
                                     capture_output=True, text=True, env=env, timeout=30)
            self.assertNotEqual(allowed.returncode, 0)
            self.assertEqual(allowed.stdout, "")

    def test_always_summary_never_claims_from_failed_or_unrun_steps(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("steps.guard.outcome", text)
        self.assertIn("steps.verify.outcome", text)
        self.assertIn("steps.smoke.outcome", text)
        self.assertIn("Not attempted:", text)
        self.assertIn("Not proven:", text)
        self.assertIn("No installed launch, capture, or success is claimed", text)
        self.assertIn("interaction/rendered-model/OCR trial remains pending", text)

    def test_smoke_script_binds_both_window_only_captures(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("prove_sandbox_denies_all_loopback", text)
        self.assertIn("prove_foreground_window", text)
        self.assertIn("wait_for_foreground_window", text)
        function = ordinary_function(text)
        self.assertNotIn("--probe", function)
        self.assertNotIn("--endpoint", function)
        self.assertNotIn('cat "$out_log"', function)
        self.assertNotIn('cat "$err_log"', function)
        self.assertIn("require_png_dimensions", function)
        self.assertIn("screencapture", function)
        self.assertEqual(re.findall(r'(?m)^  (check_ordinary_capture_binding|"\$SCREENCAPTURE") ', function),
                         ["check_ordinary_capture_binding", '"$SCREENCAPTURE"', "check_ordinary_capture_binding"] * 2)

    def test_regular_summary_acknowledges_runner_local_queries(self) -> None:
        function = ordinary_function(SMOKE.read_text(encoding="utf-8"))
        # Execute only the summary block, never the launch or capture code.
        summary_block = function.split('  if [ -n "$summary" ]; then', 1)[1].split('\n  echo "ok ', 1)[0]
        with tempfile.TemporaryDirectory() as root:
            for variant in ("regular", "test-endpoint"):
                with self.subTest(variant=variant):
                    summary = Path(root) / variant
                    subprocess.run(
                        ["/bin/bash", "-c", 'if [ -n "$summary" ]; then' + summary_block],
                        env={"PATH": os.environ["PATH"], "summary": str(summary), "variant": variant},
                        check=True, timeout=10,
                    )
                    report = summary.read_text(encoding="utf-8")
                    self.assertNotIn("native keychain, or native clipboard is read", report)
                    if variant == "regular":
                        self.assertIn("no user personal configs or credentials are provisioned", report)
                        self.assertIn("may read runner-local preferences", report)
                        self.assertIn("noninteractively query the runner-local Keychain", report)
                    else:
                        self.assertIn("Neither route attaches durable preferences or a credential store", report)
                        self.assertNotIn("runner-local Keychain", report)

    def test_foreground_helper_is_metadata_only(self) -> None:
        text = FOREGROUND.read_text(encoding="utf-8")
        self.assertIn("frontmostApplication", text)
        self.assertIn("isActive", text)
        self.assertIn("optionOnScreenOnly", text)
        self.assertIn("excludeDesktopElements", text)
        self.assertIn("layer == 0", text)
        self.assertIn("foreground=true", text)
        self.assertNotIn("AXUIElement", text)
        self.assertNotIn("CGEvent", text)
        self.assertNotIn("screencapture", text)

    def test_no_dormant_interaction_variant_can_be_selected(self) -> None:
        for path in (WORKFLOW, PACKAGE, CHECKER, ORDINARY, APP, CARGO):
            with self.subTest(file=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"),
                                    r"--test-only-smoke|features installed-smoke|installed-smoke\s*=|"
                                    r'feature = "installed-smoke"|test_loopback_fixture\.py')
        for name in ("loopback_fixture.py", "test_loopback_fixture.py"):
            self.assertFalse((Path(__file__).parent / name).exists())

    def test_the_existing_d0_probe_workflow_is_untouched(self) -> None:
        probe = REPO_ROOT / ".github" / "workflows" / "desktop-installed-smoke.yml"
        text = probe.read_text(encoding="utf-8")
        self.assertIn("--validator", text)
        self.assertIn("--screenshot", text)
        self.assertIn("check-probe-screenshot", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
