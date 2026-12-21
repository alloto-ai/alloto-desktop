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
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import layout_contract as contract  # noqa: E402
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
        self.assertIn("scripts/release/upgrade/windows-native/external_nsis.py", self.text)
        self.assertIn("windows-native/tests", self.text)
        # The external rebuild runs after packaging and before any install.
        package = "pwsh -NoProfile -File scripts/release/package-windows.ps1"
        rebuild = "scripts/release/upgrade/windows-native/external_nsis.py"
        trial = "scripts/release/upgrade/windows-native/run_native_trial.py"
        self.assertLess(self.text.index(package), self.text.index(rebuild))
        self.assertLess(self.text.index(rebuild), self.text.index(trial))

    def test_packages_rebuilds_and_installs_from_the_same_runner_temp_checkout(self) -> None:
        package, rebuild, trial = [
            step for step in self.text.split("      - name: ")
            if any(command in step for command in (
                "pwsh -NoProfile -File scripts/release/package-windows.ps1",
                "python -B scripts/release/upgrade/windows-native/external_nsis.py",
                "python -B scripts/release/upgrade/windows-native/run_native_trial.py",
            ))
        ]
        checkout = r"${{ runner.temp }}\alloto-windows-native-src"
        self.assertIn(f"TRIAL_CHECKOUT: {checkout}", package)
        self.assertIn('git worktree add --detach "$env:TRIAL_CHECKOUT" HEAD', package)
        self.assertLess(package.index('Set-Location -LiteralPath $env:TRIAL_CHECKOUT'),
                        package.index("pwsh -NoProfile -File"))
        self.assertIn(f"working-directory: {checkout}", rebuild)
        self.assertIn(f"working-directory: {checkout}", trial)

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
        # The policy reports the exact residual blocker rather than faking a pin.
        self.assertIn("NSIS-ApplicationID.dll has no upstream digest", self.text)
        # The provisioning is consumed by a witnessed trial-only rebuild, never
        # presented as cargo-packager's own supported toolchain.
        self.assertIn("re-invokes the selected image/Chocolatey makensis", self.text)
        self.assertIn("quarantines cargo-packager's own build", self.text)
        self.assertIn("never falls back to cargo-packager's", self.text)
        self.assertNotIn("supported minimal way", self.text)
        # The image/choco preference step still precedes packaging, and the
        # readiness report no longer refuses.
        provision = "Prefer image NSIS, else pinned Chocolatey NSIS"
        self.assertIn(provision, self.text)
        self.assertLess(self.text.index(provision), self.text.index("- name: Install pinned cargo-packager"))
        self.assertLess(self.text.index(provision), self.text.index("- name: Build the guarded Windows package"))
        self.assertLess(self.text.index(provision), self.text.index("scripts/release/upgrade/windows-native/external_nsis.py"))
        result = subprocess.run(
            [sys.executable, "-B", str(CONTRACT), "--check-trial-readiness"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("superseded", result.stdout)
        self.assertIn("cargo-packager", result.stdout)
        self.assertIn("!addplugindir", result.stdout)

    def test_selected_compiler_path_matches_the_contract_pin(self) -> None:
        match = re.search(r"(?m)^  MAKENSIS: '([^']+)'$", self.text)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), contract.NSIS_IMAGE_MAKENSIS)

    def test_provisions_exactly_one_compiler_and_fails_closed_without_it(self) -> None:
        self.assertEqual(
            self.text.count("choco install nsis --version=$env:CHOCO_NSIS_VERSION -y"), 1
        )
        self.assertIn("no selected makensis at $env:MAKENSIS", self.text)
        self.assertIn("& $env:MAKENSIS /VERSION", self.text)
        self.assertNotIn("cargo-packager-bundled", self.text)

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
        external = (NATIVE_DIR / "external_nsis.py").read_text(encoding="utf-8")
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
        self.assertIn("!addplugindir", external)
        self.assertIn("fallback_to_cargo_packager_toolchain", external)
        self.assertNotIn("run_installer", external)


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
        self.assertIn("trial.is_windows_host()", source)
        self.assertIn("trial.hosted_runner_errors()", source)
        self.assertIn(
            'os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"',
            RUNNER.read_text(encoding="utf-8"),
        )
        self.assertIn('os.environ.get("GITHUB_ACTIONS") != "true"', RUNNER.read_text(encoding="utf-8"))
        self.assertIn("RUNNER_TEMP", source)
        self.assertNotIn("github-summary", source)
        self.assertIn("render_summary", source)


if __name__ == "__main__":
    unittest.main()
