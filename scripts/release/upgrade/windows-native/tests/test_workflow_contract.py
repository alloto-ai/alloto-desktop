#!/usr/bin/env python3
"""Static contract tests for the separate manual Windows-native workflow."""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
REPO_ROOT = NATIVE_DIR.parents[3]
WORKFLOW = (
    REPO_ROOT
    / ".github"
    / "workflows"
    / "desktop-windows-native-install-layout.yml"
)
PREFLIGHT_WORKFLOW = (
    REPO_ROOT
    / ".github"
    / "workflows"
    / "desktop-windows-native-preflight.yml"
)
RUNNER = NATIVE_DIR / "run_native_trial.py"
CONTRACT = NATIVE_DIR / "layout_contract.py"
PREFLIGHT = NATIVE_DIR / "preflight_windows.py"


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_manual_dispatch_only(self) -> None:
        self.assertRegex(self.text, r"(?m)^on:\n  workflow_dispatch:\n")
        for forbidden in ("pull_request:", "push:", "schedule:", "workflow_run:"):
            self.assertNotIn(forbidden, self.text)

    def test_read_only_standard_hosted_windows_runner(self) -> None:
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("runs-on: ${{ matrix.os }}", self.text)
        self.assertIn("os: windows-2022", self.text)
        runner_lines = [
            line.strip().removeprefix("- ")
            for line in self.text.splitlines()
            if line.strip().removeprefix("- ").startswith(("runs-on:", "os:"))
        ]
        self.assertEqual(sorted(runner_lines), ["os: windows-2022", "runs-on: ${{ matrix.os }}"])
        for forbidden in ("self-hosted", "xlarge"):
            self.assertNotIn(forbidden, " ".join(runner_lines))
        self.assertIn("persist-credentials: false", self.text)

    def test_no_secrets_environment_upload_or_publication(self) -> None:
        for forbidden in (
            "${{ secrets",
            "actions/upload-artifact",
            "environment:",
            "gh release",
            "r2 ",
            "upload-artifact",
        ):
            self.assertNotIn(forbidden, self.text)

    def test_actions_are_pinned_to_commit_shas(self) -> None:
        for line in self.text.splitlines():
            match = re.search(r"uses:\s+([^#\s]+)", line)
            if match:
                reference = match.group(1)
                self.assertRegex(
                    reference,
                    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$",
                    f"action is not pinned to a full commit SHA: {reference}",
                )

    def test_pins_and_runs_the_guarded_packaging_path(self) -> None:
        self.assertIn(
            "cargo install cargo-packager --version '=0.11.8' --locked", self.text
        )
        self.assertIn("pwsh -NoProfile -File scripts/release/package-windows.ps1", self.text)
        self.assertIn("scripts/release/upgrade/windows-native/run_native_trial.py", self.text)
        self.assertIn("scripts/release/upgrade/windows-native/layout_contract.py", self.text)
        self.assertIn("windows-native/tests", self.text)

    def test_never_sets_localappdata_or_reuses_other_slices(self) -> None:
        self.assertNotRegex(self.text, r"(?i)\$env:LOCALAPPDATA\s*=")
        self.assertNotRegex(self.text, r"(?i)\bLOCALAPPDATA\s*=")
        self.assertNotIn("check-install-layout.py", self.text)
        self.assertNotIn("rehearse-replace.py", self.text)
        self.assertNotIn("desktop-upgrade.yml", self.text)
        self.assertNotIn("scripts/upgrade-tests", self.text)

    def test_evaluation_step_runs_even_if_the_trial_fails(self) -> None:
        self.assertIn("name: Evaluate observed layout, pins and synthetic witness\n        id: verdict\n        if: always()", self.text)
        self.assertIn("if ($LASTEXITCODE -ne 0)", self.text)

    def test_hosted_acceptance_supersedes_the_nsis_provenance_gate(self) -> None:
        self.assertIn("Hosted acceptance policy (supersedes", self.text)
        self.assertIn("prefers the NSIS already on the", self.text)
        self.assertIn("pinned Chocolatey", self.text)
        self.assertIn("/NS does not", self.text)
        # The old hard gate must be gone, including from the package path.
        self.assertNotIn("Check native trial readiness before packaging", self.text)
        self.assertNotIn("must not package or run", self.text)
        # The policy still reports the exact residual blocker rather than faking a pin.
        self.assertIn("NSIS-ApplicationID.dll has no upstream digest", self.text)
        self.assertIn("supported minimal way", self.text)
        # The image/choco preference step still precedes packaging, and the
        # readiness report no longer refuses.
        provision = "Prefer image NSIS, else pinned Chocolatey NSIS"
        self.assertIn(provision, self.text)
        self.assertLess(self.text.index(provision), self.text.index("- name: Install pinned cargo-packager"))
        self.assertLess(self.text.index(provision), self.text.index("- name: Build the guarded Windows package"))
        result = subprocess.run(
            [sys.executable, "-B", str(CONTRACT), "--check-trial-readiness"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("superseded", result.stdout)
        self.assertIn("cargo-packager", result.stdout)

    def test_matrix_stays_windows_x64_only(self) -> None:
        self.assertIn("target: windows-x64", self.text)
        self.assertNotIn("target: windows-arm64", self.text)
        self.assertNotIn("os: windows-11-arm", self.text)

    def test_read_only_preflight_is_a_separate_input_free_lane(self) -> None:
        self.assertNotIn("preflight_windows.py", self.text)
        self.assertNotIn("PREFLIGHT_OBSERVATION", self.text)
        provision = "Prefer image NSIS, else pinned Chocolatey NSIS"
        package = "pwsh -NoProfile -File scripts/release/package-windows.ps1"
        self.assertLess(self.text.index(provision), self.text.index("- name: Install pinned cargo-packager"))
        self.assertLess(self.text.index(provision), self.text.index(package))

        preflight = PREFLIGHT_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scripts/release/upgrade/windows-native/preflight_windows.py", preflight)
        self.assertNotIn("--github-summary", preflight)
        self.assertIn("$env:GITHUB_STEP_SUMMARY", preflight)
        self.assertNotRegex(preflight, r"(?m)^  workflow_dispatch:\n    inputs:")
        for forbidden in (
            "rustup",
            "cargo install",
            "package-windows.ps1",
            "run_native_trial.py",
            "layout_contract.py --check-trial-readiness",
        ):
            self.assertNotIn(forbidden, preflight)

    def test_scripts_are_the_expected_mergeable_helpers(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        helper = CONTRACT.read_text(encoding="utf-8")
        preflight = PREFLIGHT.read_text(encoding="utf-8")
        self.assertIn("SHGetKnownFolderPath", runner)
        self.assertIn("FOLDERID_LocalAppData", helper)
        self.assertIn('"/S", "/NS"', runner)
        self.assertIn('f"/D={custom}"', runner)
        self.assertNotIn('"/R"', runner)
        self.assertIn("PINNED_CRATE_SHA256", helper)
        self.assertIn("PINNED_NSIS_TEMPLATE_SHA256", helper)
        self.assertIn("package_bytes_read", preflight)
        self.assertNotIn("packaging_inputs", preflight)
        self.assertNotIn("run_installer", preflight)


class PreflightWorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = PREFLIGHT_WORKFLOW.read_text(encoding="utf-8")

    def test_manual_dispatch_only_and_input_free(self) -> None:
        self.assertRegex(self.text, r"(?m)^on:\n  workflow_dispatch:\n")
        self.assertNotRegex(self.text, r"(?m)^\s+inputs:")
        for forbidden in ("pull_request:", "push:", "schedule:", "workflow_run:"):
            self.assertNotIn(forbidden, self.text)

    def test_read_only_standard_hosted_windows_runner(self) -> None:
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("runs-on: windows-2022", self.text)
        for forbidden in ("self-hosted", "xlarge"):
            self.assertNotIn(forbidden, self.text)
        self.assertIn("persist-credentials: false", self.text)

    def test_no_secrets_environment_upload_or_publication(self) -> None:
        for forbidden in (
            "${{ secrets",
            "actions/upload-artifact",
            "environment:",
            "gh release",
            "r2 ",
            "upload-artifact",
        ):
            self.assertNotIn(forbidden, self.text)

    def test_actions_are_pinned_to_commit_shas(self) -> None:
        for line in self.text.splitlines():
            match = re.search(r"uses:\s+([^#\s]+)", line)
            if match:
                reference = match.group(1)
                self.assertRegex(
                    reference,
                    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$",
                    f"action is not pinned to a full commit SHA: {reference}",
                )

    def test_emits_its_report_for_the_workflow_step_summary(self) -> None:
        self.assertIn("scripts/release/upgrade/windows-native/preflight_windows.py", self.text)
        self.assertIn("$report = python -B", self.text)
        self.assertIn("$report | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append", self.text)
        self.assertNotIn("--github-summary", self.text)

    def test_script_requires_the_hosted_environment_and_has_no_summary_path(self) -> None:
        source = PREFLIGHT.read_text(encoding="utf-8")
        self.assertIn('os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"', source)
        self.assertIn("GITHUB_ACTIONS", source)
        self.assertIn("RUNNER_TEMP", source)
        self.assertNotIn("github-summary", source)
        self.assertIn("render_summary", source)


if __name__ == "__main__":
    unittest.main()
