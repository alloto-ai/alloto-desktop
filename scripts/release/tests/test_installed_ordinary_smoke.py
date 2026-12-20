#!/usr/bin/env python3
"""Static contract tests for the installed ordinary/interaction smoke.

Nothing is built, mounted, launched, or uploaded. These checks keep the new
manual workflow and its scripts on the intended side of the settled boundaries:
zero-argument installed launches, an explicit test-only packaging switch (not a
generic feature override), no artifact/log/photo upload, no publication, and a
literal loopback port shared by the Rust build and the fixture.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-installed-ordinary-smoke.yml"
SMOKE = REPO_ROOT / "scripts" / "release" / "smoke-installed-macos.sh"
PACKAGE = REPO_ROOT / "scripts" / "release" / "package-macos.sh"
CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"
FIXTURE = REPO_ROOT / "scripts" / "release" / "tests" / "loopback_fixture.py"
ORDINARY = REPO_ROOT / "crates" / "alloto-desktop" / "src" / "ui" / "ordinary.rs"
APP = REPO_ROOT / "crates" / "alloto-desktop" / "src" / "ui" / "app.rs"
CARGO = REPO_ROOT / "crates" / "alloto-desktop" / "Cargo.toml"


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

    def test_workflow_uses_explicit_modes_and_no_generic_feature_override(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("--mode ordinary", text)
        self.assertIn("--mode test-endpoint", text)
        self.assertIn("--test-only-smoke", text)
        self.assertIn("--fixture-port", text)
        # The workflow must not smuggle a generic --features/--all-features
        # override past the guarded packaging entry point.
        self.assertNotIn("--features", text)
        self.assertNotIn("--all-features", text)
        self.assertIn("cargo-packager --version =0.11.8", text)

    def test_package_flag_is_narrow_and_test_only_mode_produces_no_archive(self) -> None:
        package = PACKAGE.read_text(encoding="utf-8")
        self.assertIn("--test-only-smoke", package)
        checker = CHECKER.read_text(encoding="utf-8")
        self.assertIn("--test-only-smoke", checker)
        self.assertIn('"alloto-desktop/installed-smoke"', checker)
        self.assertIn("no updater archive or release artifact", checker)

    def test_smoke_script_launches_zero_arguments_under_the_sandbox(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("write_network_sandbox", text)
        self.assertIn("prove_sandbox_denies_other_loopback", text)
        self.assertIn('"$SANDBOX_EXEC" -f "$profile" "$installed_path"', text)
        # The non-probe path must not pass a probe flag or any endpoint override.
        function = text.split("run_installed_window()", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("--probe", function)
        self.assertNotIn("--endpoint", function)
        self.assertIn("complete=true", text)
        self.assertIn("model_rendered_after=false", text)
        self.assertIn("authorization_matches=true", text)

    def test_rust_loopback_port_matches_the_workflow_constant(self) -> None:
        rust = ORDINARY.read_text(encoding="utf-8")
        match = re.search(r"pub const INSTALLED_SMOKE_LOOPBACK_PORT: u16 = (\d+);", rust)
        self.assertIsNotNone(match)
        port = match.group(1)
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(f'ALLOTO_INSTALLED_SMOKE_PORT: "{port}"', workflow)
        self.assertIn("/v1/models", FIXTURE.read_text(encoding="utf-8"))
        self.assertIn("fixture-alpha", APP.read_text(encoding="utf-8"))
        self.assertIn("fixture-alpha", FIXTURE.read_text(encoding="utf-8"))
        # The synthetic Key is a non-secret literal shared by the test-only
        # binary and the fixture. Guard against silent drift.
        shared_key = "alloto-installed-smoke-synthetic-key"
        self.assertIn(shared_key, APP.read_text(encoding="utf-8"))
        self.assertIn(shared_key, FIXTURE.read_text(encoding="utf-8"))

    def test_feature_implies_test_endpoint_and_driver_is_feature_gated(self) -> None:
        cargo = CARGO.read_text(encoding="utf-8")
        self.assertIn("installed-smoke = [\"test-endpoint\"]", cargo)
        app = APP.read_text(encoding="utf-8")
        self.assertIn('#[cfg(feature = "installed-smoke")]', app)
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
