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
BUILDER = NATIVE_DIR / "build_overlay_pair.py"
RUNNER = NATIVE_DIR / "run_overlay_trial.py"
CONTRACT = NATIVE_DIR / "overlay_contract.py"
PREFLIGHT = NATIVE_DIR / "preflight_windows.py"


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_manual_dispatch_only(self) -> None:
        self.assertRegex(
            self.text,
            r"(?m)^on:\n  workflow_dispatch:\n    inputs:\n      reviewed_sha:\n"
            r"        description: .*\n        required: true\n        type: string\n",
        )
        for forbidden in ("pull_request:", "push:", "schedule:", "workflow_run:"):
            self.assertNotIn(forbidden, self.text)

    def test_binds_the_dispatch_to_the_reviewed_commit(self) -> None:
        self.assertEqual(self.text.count("--reviewed-sha"), 4)
        steps = self.text.split("\n    steps:\n", 1)[1]
        guard, checkout, python_setup, binding = steps.split("      - name: ")[1:5]
        for required in (
            "REVIEWED_SHA: ${{ inputs.reviewed_sha }}",
            '"${GITHUB_REPOSITORY:-}" = "alloto-ai/alloto-desktop"',
            '"${GITHUB_EVENT_NAME:-}" = "workflow_dispatch"',
            'case "${GITHUB_REF:-}" in',
            'refs/heads/main | refs/heads/desktop-retention/round6-windows-overlay',
            '"$REVIEWED_SHA" = "${GITHUB_SHA:-}"',
        ):
            self.assertIn(required, guard)
        self.assertNotIn("uses:", guard)
        self.assertIn("uses: actions/checkout@", checkout)
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertIn("uses: actions/setup-python@", python_setup)
        self.assertIn("--bind-dispatch", binding)
        self.assertIn("--github-summary \"$env:GITHUB_STEP_SUMMARY\"", self.text)
        self.assertIn("$($manifest.old.ref)", self.text)
        self.assertIn("$($manifest.new.ref)", self.text)

    def test_read_only_standard_hosted_windows_runners(self) -> None:
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("runs-on: ${{ matrix.os }}", self.text)
        self.assertIn("os: windows-2022", self.text)
        self.assertIn("os: windows-11-arm", self.text)
        runner_lines = [
            line.strip().removeprefix("- ")
            for line in self.text.splitlines()
            if line.strip().removeprefix("- ").startswith(("runs-on:", "os:"))
        ]
        self.assertEqual(
            sorted(runner_lines),
            ["os: windows-11-arm", "os: windows-2022", "runs-on: ${{ matrix.os }}"],
        )
        for forbidden in ("self-hosted", "xlarge"):
            self.assertNotIn(forbidden, " ".join(runner_lines))
        self.assertIn("persist-credentials: false", self.text)
        self.assertIn("fetch-depth: 0", self.text)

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

    def test_builds_runs_and_verdicts_the_overlay_in_order(self) -> None:
        self.assertIn(
            "cargo install cargo-packager --version '=0.11.8' --locked", self.text
        )
        self.assertIn("scripts/release/upgrade/windows-native/build_overlay_pair.py", self.text)
        self.assertIn("scripts/release/upgrade/windows-native/run_overlay_trial.py", self.text)
        self.assertIn("scripts/release/upgrade/windows-native/overlay_contract.py", self.text)
        self.assertIn("windows-native/tests", self.text)
        build = "scripts/release/upgrade/windows-native/build_overlay_pair.py"
        trial = "scripts/release/upgrade/windows-native/run_overlay_trial.py"
        verdict = "scripts/release/upgrade/windows-native/overlay_contract.py"
        build_index = self.text.index(build)
        trial_index = self.text.index(trial, build_index)
        verdict_index = self.text.index(verdict, trial_index)
        self.assertLess(build_index, trial_index)
        self.assertLess(trial_index, verdict_index)

    def test_build_and_trial_share_the_runner_temp_scratch(self) -> None:
        self.assertIn(
            "OVERLAY_WORK: ${{ runner.temp }}\\alloto-windows-overlay-build", self.text
        )
        self.assertIn(
            "OVERLAY_MANIFEST: ${{ runner.temp }}\\alloto-windows-overlay\\build\\manifest.json",
            self.text,
        )
        self.assertIn(
            "OBSERVATION: ${{ runner.temp }}\\alloto-windows-overlay\\observation\\observation.json",
            self.text,
        )

    def test_never_sets_localappdata_or_reuses_other_slices(self) -> None:
        self.assertNotRegex(self.text, r"(?i)\$env:LOCALAPPDATA\s*=")
        self.assertNotRegex(self.text, r"(?i)\bLOCALAPPDATA\s*=")
        self.assertNotIn("check-install-layout.py", self.text)
        self.assertNotIn("rehearse-replace.py", self.text)
        self.assertNotIn("desktop-upgrade.yml", self.text)
        self.assertNotIn("scripts/upgrade-tests", self.text)

    def test_evaluation_step_runs_even_if_the_trial_fails(self) -> None:
        self.assertIn(
            "name: Evaluate the observed overlay, digests and synthetic file\n"
            "        id: verdict\n"
            "        if: always() && steps.bind-dispatch.outcome == 'success'",
            self.text,
        )
        self.assertIn("if ($LASTEXITCODE -ne 0)", self.text)

    def test_hosted_acceptance_supersedes_the_nsis_provenance_gate(self) -> None:
        self.assertIn("Hosted acceptance policy keeps the earlier NSIS adaptation", self.text)
        self.assertIn("prefer the image", self.text)
        self.assertIn("pinned Chocolatey nsis 3.10.0", self.text)
        self.assertIn("observed plugin digests are logged and published", self.text)
        self.assertIn("no reviewed upstream SHA-256 pin is required", self.text)
        # The old hard gate must be gone, including from the package path.
        self.assertNotIn("Check native trial readiness before packaging", self.text)
        self.assertNotIn("must not package or run", self.text)
        # The adaptation is explicit and re-verified rather than presented as
        # cargo-packager's own supported toolchain.
        self.assertIn("external_nsis.py", self.text)
        self.assertIn("quarantines", self.text)
        self.assertNotIn("supported minimal way", self.text)
        result = subprocess.run(
            [sys.executable, "-B", str(NATIVE_DIR / "layout_contract.py"), "--check-trial-readiness"],
            capture_output=True,
            text=True,
            check=False,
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

    def test_matrix_selects_x64_and_arm64_independently(self) -> None:
        self.assertIn("target: windows-x64", self.text)
        self.assertIn("target: windows-arm64", self.text)
        self.assertIn("os: windows-2022", self.text)
        self.assertIn("os: windows-11-arm", self.text)

    def test_read_only_preflight_is_a_separate_input_free_lane(self) -> None:
        self.assertNotIn("preflight_windows.py", self.text)
        self.assertNotIn("PREFLIGHT_OBSERVATION", self.text)
        provision = "Prefer image NSIS, else pinned Chocolatey NSIS"
        build = "scripts/release/upgrade/windows-native/build_overlay_pair.py"
        self.assertLess(self.text.index(provision), self.text.index("- name: Install pinned cargo-packager"))
        self.assertLess(self.text.index(provision), self.text.index(build))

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
        builder = BUILDER.read_text(encoding="utf-8")
        runner = RUNNER.read_text(encoding="utf-8")
        helper = CONTRACT.read_text(encoding="utf-8")
        preflight = PREFLIGHT.read_text(encoding="utf-8")
        self.assertIn("scripts/release/package-windows.ps1", builder)
        self.assertIn("external_nsis.py", builder)
        self.assertIn("move_packager_cache_aside", builder)
        self.assertIn("EnumWindows", runner)
        self.assertIn("GetWindowThreadProcessId", runner)
        self.assertIn("IsWindowVisible", runner)
        self.assertIn('["/S", "/NS"]', runner)
        self.assertNotIn('"/R"', runner)
        self.assertNotIn('"/D=', runner)
        self.assertIn("SHGetKnownFolderPath", runner)
        self.assertIn("FOLDERID_LocalAppData", helper)
        self.assertIn("PE_MACHINE_ARCH", helper)
        self.assertIn("ordinary Windows preferences provider", helper)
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
        self.assertIn("trial.is_windows_host()", source)
        self.assertIn("trial.hosted_runner_errors()", source)
        self.assertIn(
            'os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"',
            (NATIVE_DIR / "run_native_trial.py").read_text(encoding="utf-8"),
        )
        self.assertIn(
            'os.environ.get("GITHUB_ACTIONS") != "true"',
            (NATIVE_DIR / "run_native_trial.py").read_text(encoding="utf-8"),
        )
        self.assertIn("RUNNER_TEMP", source)
        self.assertNotIn("github-summary", source)
        self.assertIn("render_summary", source)


if __name__ == "__main__":
    unittest.main()
