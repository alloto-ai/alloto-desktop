#!/usr/bin/env python3
"""Static contract tests for the installed ordinary-window smoke.

Nothing is built, mounted, launched, or uploaded. These checks keep the manual
workflow and its scripts on the intended side of the settled boundaries: an
exact case-sensitive pre-checkout guard, a reviewed-SHA checkout and HEAD
and HEAD verification, regular-only zero-argument launch under a deny-all IP
sandbox, a frontmost/main-window proof around two captures, no upload, and a
fail-closed disabled interaction trial.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-installed-ordinary-smoke.yml"
SMOKE = REPO_ROOT / "scripts" / "release" / "smoke-installed-macos.sh"
FOREGROUND = REPO_ROOT / "scripts" / "release" / "macos-window-foreground.swift"
PACKAGE = REPO_ROOT / "scripts" / "release" / "package-macos.sh"
CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"
FIXTURE = REPO_ROOT / "scripts" / "release" / "tests" / "loopback_fixture.py"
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
        self.assertIn('"${#REVIEWED_SHA}" -eq 40', text)
        self.assertIn("ref: ${{ inputs.reviewed_sha }}", text)
        self.assertIn('git rev-parse --verify HEAD^{commit}', text)
        self.assertIn('git status --porcelain', text)

    def test_always_summary_never_claims_from_failed_or_unrun_steps(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("steps.guard.outcome", text)
        self.assertIn("steps.verify.outcome", text)
        self.assertIn("steps.smoke.outcome", text)
        self.assertIn("Not attempted:", text)
        self.assertIn("Attempted, not proven:", text)
        self.assertIn("No installed launch, capture, or success is claimed", text)
        self.assertIn("interaction/rendered-model/OCR trial is disabled", text)

    def test_smoke_script_regular_path_is_deny_all_and_disables_interaction(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("prove_sandbox_denies_all_loopback", text)
        self.assertIn("prove_foreground_window", text)
        self.assertIn("wait_for_foreground_window", text)
        self.assertIn("--mode test-endpoint is disabled", text)
        self.assertIn("exact IPv4-only loopback allow cannot be proven", text)
        # The disable check must happen before any mount/install path.
        self.assertLess(
            text.index("--mode test-endpoint is disabled"),
            text.index("local root attempt out app packaged_exe dmg"),
        )
        function = ordinary_function(text)
        self.assertNotIn("--probe", function)
        self.assertNotIn("--endpoint", function)
        self.assertNotIn('cat "$out_log"', function)
        self.assertNotIn('cat "$err_log"', function)
        self.assertIn("require_png_dimensions", function)
        self.assertIn("screencapture", function)
        # Two captures, each surrounded by a frontmost proof.
        self.assertGreaterEqual(function.count("SCREENCAPTURE"), 2)
        self.assertGreaterEqual(function.count("prove_foreground_window"), 3)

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

    def test_fixture_log_is_allowlisted_booleans_and_counts(self) -> None:
        text = FIXTURE.read_text(encoding="utf-8")
        for allowed in (
            'f"attempts={_attempts}"',
            'f"requests={_requests}"',
            "malformed=",
            "method_get=",
            "path_models=",
            "host_matches=",
            "authorization_matches=",
        ):
            self.assertIn(allowed, text)
        self.assertNotIn('f"host={', text)
        self.assertNotIn('f"path={', text)
        self.assertNotIn('f"method={', text)
        self.assertIn("def parse_request", text)

    def test_rust_loopback_port_and_evidence_format_remain_literal(self) -> None:
        rust = ORDINARY.read_text(encoding="utf-8")
        match = re.search(r"pub const INSTALLED_SMOKE_LOOPBACK_PORT: u16 = (\d+);", rust)
        self.assertIsNotNone(match)
        self.assertNotEqual(match.group(1), "0")
        app = APP.read_text(encoding="utf-8")
        self.assertIn('#[cfg(feature = "installed-smoke")]', app)
        self.assertIn("mode_installed_interaction=true", app)
        self.assertIn("failure_timeout=", app)
        self.assertIn("Window::on_next_frame", app)
        self.assertIn("fn installed_smoke_window_tick", app)

    def test_feature_implies_test_endpoint_and_driver_is_feature_gated(self) -> None:
        cargo = CARGO.read_text(encoding="utf-8")
        self.assertIn('installed-smoke = ["test-endpoint"]', cargo)
        app = APP.read_text(encoding="utf-8")
        self.assertIn("KEY_PASTE_SUPPORTED", app)
        self.assertIn('not(feature = "installed-smoke")', app)

    def test_the_existing_d0_probe_workflow_is_untouched(self) -> None:
        probe = REPO_ROOT / ".github" / "workflows" / "desktop-installed-smoke.yml"
        text = probe.read_text(encoding="utf-8")
        self.assertIn("--validator", text)
        self.assertIn("--screenshot", text)
        self.assertIn("check-probe-screenshot", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)