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
            'refs/heads/desktop-retention/windows-preferences-key-overlay',
            '"${GITHUB_WORKFLOW:-}" = "desktop-windows-native-install-layout"',
            'desktop-windows-native-install-layout.yml@refs/heads/desktop-retention/windows-preferences-key-overlay',
            '"${OVERLAY_MODE:-}" = "preferences-key-overlay"',
            '"$REVIEWED_SHA" = "${GITHUB_SHA:-}"',
        ):
            self.assertIn(required, guard)
        self.assertNotIn("uses:", guard)
        self.assertIn("uses: actions/checkout@", checkout)
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertIn("uses: actions/setup-python@", python_setup)
        self.assertIn("--bind-dispatch", binding)
        self.assertIn('--mode "$env:OVERLAY_MODE"', binding)
        self.assertIn("--github-summary \"$env:GITHUB_STEP_SUMMARY\"", self.text)
        self.assertIn("$($manifest.old.ref)", self.text)
        self.assertIn("$($manifest.new.ref)", self.text)
        self.assertIn("OVERLAY_MODE: ${{ github.ref == 'refs/heads/desktop-retention/windows-preferences-key-overlay' && 'preferences-key-overlay' || 'historical' }}", self.text)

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
        for forbidden in ("${{ secrets", "environment:", "gh release", "r2 ", "npm publish", "cargo publish"):
            self.assertNotIn(forbidden, self.text)
        upload_lines = [
            line.strip()
            for line in self.text.splitlines()
            if "uses: actions/upload-artifact@" in line
        ]
        self.assertEqual(len(upload_lines), 1, upload_lines)
        self.assertRegex(
            upload_lines[0],
            r"^uses: actions/upload-artifact@[0-9a-f]{40}( # v4\.6\.2)?$",
        )
        upload_step = self.text.split(
            "      - name: Upload the single new-window PNG", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn(
            "if: env.OVERLAY_MODE == 'preferences-key-overlay' && steps.verdict.outcome == 'success'",
            upload_step,
        )
        self.assertIn("new-window.png", upload_step)
        self.assertIn("evidence.json", upload_step)
        self.assertIn("if-no-files-found: error", upload_step)
        for forbidden_in_upload in ("observation.json", "manifest.json", ".log", "*.png"):
            self.assertNotIn(forbidden_in_upload, upload_step)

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

    def test_branch_experiment_is_isolated_to_the_exact_same_repo_branch(self) -> None:
        self.assertIn(
            "OVERLAY_MODE: ${{ github.ref == 'refs/heads/desktop-retention/windows-preferences-key-overlay' && 'preferences-key-overlay' || 'historical' }}",
            self.text,
        )
        self.assertIn(
            'refs/heads/main | refs/heads/desktop-retention/round6-windows-overlay) ;;',
            self.text,
        )
        self.assertIn(
            'refs/heads/desktop-retention/windows-preferences-key-overlay)\n'
            '              [ "${GITHUB_WORKFLOW:-}" = "desktop-windows-native-install-layout" ] ||\n'
            '                fail "the branch experiment must run the exact registered workflow"\n'
            '              [ "${GITHUB_WORKFLOW_REF:-}" = "alloto-ai/alloto-desktop/.github/workflows/desktop-windows-native-install-layout.yml@refs/heads/desktop-retention/windows-preferences-key-overlay" ] ||\n'
            '                fail "the branch experiment must run the exact same-repo branch workflow"\n'
            '              [ "${OVERLAY_MODE:-}" = "preferences-key-overlay" ] ||\n'
            '                fail "the isolated branch must select preferences-key-overlay mode"',
            self.text,
        )
        self.assertNotIn("workflow_call:", self.text)
        self.assertNotIn("pull_request:", self.text)

    def test_branch_helper_build_uses_exact_trial_checkout(self) -> None:
        command = (
            "cargo build --locked -p alloto-credentials --example "
            'windows_overlay_credential_probe --target "${{ matrix.rust_target }}"'
        )
        self.assertEqual(self.text.count(command), 1)
        self.assertIn("rust_target: x86_64-pc-windows-msvc", self.text)
        self.assertIn("rust_target: aarch64-pc-windows-msvc", self.text)
        helper_step = self.text.split(
            "      - name: Build the runner-only credential helper", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("if: env.OVERLAY_MODE == 'preferences-key-overlay'", helper_step)
        self.assertIn("--locked", helper_step)
        self.assertIn("--target", helper_step)
        self.assertIn("windows_overlay_credential_probe.exe", helper_step)
        build = "scripts/release/upgrade/windows-native/build_overlay_pair.py"
        trial = "scripts/release/upgrade/windows-native/run_overlay_trial.py"
        self.assertLess(self.text.index(build), self.text.index("      - name: Build the runner-only credential helper"))
        self.assertLess(self.text.index("      - name: Build the runner-only credential helper"), self.text.index(trial))
        self.assertIn("HELPER_EXE: ${{ github.workspace }}\\target\\${{ matrix.rust_target }}\\debug\\examples\\windows_overlay_credential_probe.exe", self.text)
        self.assertIn("EVIDENCE_DIR: ${{ runner.temp }}\\alloto-windows-overlay\\evidence\\${{ matrix.target }}", self.text)

    def test_branch_trial_and_verdict_pass_mode_helper_and_evidence(self) -> None:
        trial_step = self.text.split(
            "      - name: Run the native install/launch/overlay trial", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn('"--mode", "$env:OVERLAY_MODE"', trial_step)
        self.assertIn('"--helper", "$env:HELPER_EXE", "--evidence-dir", "$env:EVIDENCE_DIR"', trial_step)
        self.assertIn('if ($env:OVERLAY_MODE -eq "preferences-key-overlay")', trial_step)
        verdict_step = self.text.split(
            "      - name: Evaluate the observed overlay, digests and synthetic file", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn('"--mode", "$env:OVERLAY_MODE"', verdict_step)
        self.assertIn('"--evidence-dir", "$env:EVIDENCE_DIR"', verdict_step)
        self.assertIn("if: always() && steps.bind-dispatch.outcome == 'success'", verdict_step)

    def test_historical_mode_stays_unchanged_and_uploads_nothing(self) -> None:
        self.assertIn(
            'if [ "${GITHUB_REF:-}" != "refs/heads/desktop-retention/windows-preferences-key-overlay" ]; then',
            self.text,
        )
        self.assertIn(
            '[ "${OVERLAY_MODE:-}" = "historical" ] ||\n'
            '              fail "historical dispatch must keep historical mode"',
            self.text,
        )
        historical = self.text.split("          } else {\n            $lines = @(\"\", \"### Windows native two-version overlay capability record\"", 1)[1]
        for expected in (
            "Neither build has an ordinary Windows preferences provider.",
            "Only synthetic file survival is reported; app-level Windows settings retention is not claimed.",
            "uploads nothing",
        ):
            self.assertIn(expected, historical)
        upload_step = self.text.split(
            "      - name: Upload the single new-window PNG", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("env.OVERLAY_MODE == 'preferences-key-overlay'", upload_step)
        self.assertNotIn("always()", upload_step)

    def test_branch_capability_record_keeps_language_and_ui_key_claims_pending(self) -> None:
        branch = self.text.split(
            'if ($env:OVERLAY_MODE -eq "preferences-key-overlay") {\n            $lines = @("", "### Windows preferences/key overlay branch experiment capability record"',
            1,
        )[1].split("\n          } else {\n", 1)[0]
        for expected in (
            "5a3f4639fd841da91439c7899a88cc916418309f7dd3333cc04b96881436b408",
            "language is NOT marked from launch, file hash, or digest alone",
            "No OCR/Vision, click, Settings UI edit, or UI Key recovery/read/write is claimed",
            "The PNG is retained for later human visual review",
            "Only ${{ matrix.target }} is reported by this job",
            "never pushes or changes main",
        ):
            self.assertIn(expected, branch)
        self.assertIn("No Windows preferences/key overlay branch result is claimed for ${{ matrix.target }}", branch)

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
