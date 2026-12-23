#!/usr/bin/env python3
"""Static contract tests for the installed-key startup workflow and helpers."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
NATIVE_DIR = TESTS_DIR.parent
REPO_ROOT = NATIVE_DIR.parents[3]
if str(NATIVE_DIR) not in sys.path:
    sys.path.insert(0, str(NATIVE_DIR))

import installed_key_contract as contract  # noqa: E402

WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-packaging-prototype.yml"
BUILD = NATIVE_DIR / "build_installed_key.py"
RUNNER = NATIVE_DIR / "run_installed_key_trial.py"
VISUAL = NATIVE_DIR / "installed_key_visual.py"
JOB_HEADER = "  windows-installed-key-startup:\n"


def job_text() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    index = text.index(JOB_HEADER)
    return text[index:]


class InstalledKeyWorkflowTests(unittest.TestCase):
    def test_registered_workflow_keeps_manual_dispatch_and_read_only(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^on:\n  workflow_dispatch:\n")
        for forbidden in ("pull_request:", "push:", "schedule:", "workflow_run:"):
            self.assertNotIn(forbidden, text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertNotIn("${{ secrets.", text)
        self.assertNotIn("environment:", text)
        self.assertNotIn("gh release", text)
        self.assertNotRegex(text, r"(?m)^\s*runs-on:.*self-hosted")
        self.assertNotRegex(text, r"(?m)^\s*runs-on:.*xlarge")
        self.assertNotRegex(text, r"(?i)\$env:LOCALAPPDATA\s*=")
        self.assertNotRegex(text, r"(?i)\bLOCALAPPDATA\s*=")

    def test_new_job_is_gated_to_the_exact_verification_branch(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(JOB_HEADER, text)
        self.assertIn(
            "if: github.ref == 'refs/heads/desktop-verify/windows-installed-key-startup'",
            text,
        )
        self.assertIn(
            "if: github.ref != 'refs/heads/desktop-verify/windows-installed-key-startup'",
            text,
        )
        job = job_text()
        self.assertIn("runs-on: windows-2022", job)
        self.assertIn("timeout-minutes: 300", job)
        self.assertNotIn("matrix", job)

    def test_guard_is_first_and_binds_exact_workflow_branch_and_repository(self) -> None:
        job = job_text()
        steps = job.split("    steps:\n", 1)[1]
        guard = steps.split("      - name: ")[1]
        self.assertTrue(guard.startswith("Guard exact registered workflow"))
        self.assertIn('"${GITHUB_WORKFLOW:-}" = "desktop-packaging-prototype"', guard)
        self.assertIn(contract.WORKFLOW_REF, guard)
        self.assertIn('"${GITHUB_REPOSITORY:-}" = "alloto-ai/alloto-desktop"', guard)
        self.assertIn('"${GITHUB_EVENT_NAME:-}" = "workflow_dispatch"', guard)
        self.assertIn(contract.HARNESS_BRANCH_REF, guard)
        self.assertIn('"${#GITHUB_SHA}" -eq 64', guard)
        self.assertNotIn("uses:", guard)
        checkout_index = steps.index("      - name: Checkout\n")
        self.assertLess(steps.index("      - name: " + guard), checkout_index)

    def test_actions_are_pinned_in_the_new_job(self) -> None:
        job = job_text()
        references = re.findall(r"uses:\s+([^#\s]+)", job)
        self.assertGreaterEqual(len(references), 3)
        for reference in references:
            self.assertRegex(
                reference,
                r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$",
                f"action is not pinned to a full commit SHA: {reference}",
            )
        self.assertIn("ref: ${{ github.sha }}", job)
        self.assertIn("fetch-depth: 0", job)
        self.assertIn("persist-credentials: false", job)

    def test_steps_bind_reviewed_and_product_shas_and_run_in_order(self) -> None:
        job = job_text()
        ordered = [
            "Guard exact registered workflow",
            "Bind the reviewed harness SHA and the exact product archive SHA",
            "Run offline helper and contract tests",
            "Static packaging config contract",
            "Prefer image NSIS, else pinned Chocolatey NSIS",
            "Install pinned cargo-packager",
            "Build the exact product archive package and the fixture-only helper",
            "Run the installed-key startup evidence trial",
            "Validate automated setup, controls, and captured evidence",
            "Upload the five installed-key startup evidence PNGs",
            "Record capability limits and non-claims",
        ]
        positions = [job.index(name) for name in ordered]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("--bind-dispatch", job)
        self.assertIn('--reviewed-sha "$env:GITHUB_SHA"', job)
        self.assertIn('--github-summary "$env:GITHUB_STEP_SUMMARY"', job)
        self.assertIn(
            "INSTALLED_KEY_WORK: ${{ runner.temp }}\\alloto-installed-key-build", job
        )
        self.assertIn(
            "INSTALLED_KEY_MANIFEST: ${{ runner.temp }}\\alloto-installed-key\\build\\manifest.json",
            job,
        )
        self.assertIn(
            "INSTALLED_KEY_OBSERVATION: ${{ runner.temp }}\\alloto-installed-key\\observation\\observation.json",
            job,
        )
        self.assertIn(
            "INSTALLED_KEY_EVIDENCE: ${{ runner.temp }}\\alloto-installed-key\\evidence",
            job,
        )
        self.assertIn('--evidence-dir "$env:INSTALLED_KEY_EVIDENCE"', job)
        self.assertIn(
            "name: Validate automated setup, controls, and captured evidence\n"
            "        id: verdict\n"
            "        if: always() && steps.bind-dispatch.outcome == 'success'",
            job,
        )
        self.assertIn("name: Record capability limits and non-claims\n        if: always()", job)
        self.assertIn("cargo install cargo-packager --version '=0.11.8' --locked", job)
        self.assertIn(contract.PRODUCT_ARCHIVE_SHA, job)
        self.assertIn("unproven", job)
        self.assertIn("待人工目视，未判定 Key 状态", job)

    def test_upload_step_is_one_short_lived_pinned_artifact_of_exactly_five_pngs(self) -> None:
        job = job_text()
        self.assertEqual(
            job.count(
                "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2"
            ),
            1,
        )
        self.assertEqual(job.count("uses: actions/"), 3)  # checkout, python, upload
        upload = job.split("      - name: Upload the five installed-key startup evidence PNGs\n", 1)[1]
        upload = upload.split("      - name: Record capability limits", 1)[0]
        self.assertIn(
            "if: steps.build.outcome == 'success' && steps.trial.outcome == 'success' && steps.verdict.outcome == 'success'",
            upload,
        )
        self.assertIn(
            "name: alloto-windows-installed-key-startup-evidence-${{ github.run_id }}-${{ github.run_attempt }}",
            upload,
        )
        self.assertIn("if-no-files-found: error", upload)
        self.assertIn("retention-days: 1", upload)
        paths = re.findall(
            r"\$\{\{ runner\.temp \}\}/alloto-installed-key/evidence/([a-z_]+\.png)",
            upload,
        )
        self.assertEqual(
            paths,
            [
                "absent_entry.png",
                "remember_on.png",
                "remember_unset.png",
                "explicit_off.png",
                "locked_prefs.png",
            ],
        )
        self.assertEqual(upload.count(".png"), 5)
        self.assertNotIn("alloto-installed-key/evidence\n", upload)
        self.assertNotIn("evidence/*", upload)

    def test_only_final_successful_step_claims_upload_with_artifact_link(self) -> None:
        job = job_text()
        final = job.split("      - name: Record capability limits and non-claims\n", 1)[1]
        self.assertIn("if: always()", final)
        self.assertIn(
            'if ($env:BUILD_OUTCOME -eq "success" -and $env:TRIAL_OUTCOME -eq "success" '
            '-and $env:VERDICT_OUTCOME -eq "success" -and $env:UPLOAD_OUTCOME -eq "success" '
            '-and -not [string]::IsNullOrWhiteSpace($env:ARTIFACT_URL))',
            final,
        )
        self.assertIn(
            "ARTIFACT_URL: ${{ steps.evidence-upload.outputs.artifact-url }}", final
        )
        success_branch = final.split("} else {", 1)[0]
        self.assertIn("only those five PNGs were uploaded as one short-lived artifact", success_branch)
        self.assertIn("Evidence artifact: $env:ARTIFACT_URL", success_branch)
        failure_branch = final.split("} else {", 1)[1]
        self.assertNotIn("uploaded", failure_branch.lower())
        verdict_step = job.split(
            "      - name: Validate automated setup, controls, and captured evidence\n", 1
        )[1].split("      - name: Upload the five installed-key startup evidence PNGs", 1)[0]
        self.assertNotIn("uploaded", verdict_step.lower())
        self.assertNotIn("ARTIFACT_URL", verdict_step)

    def test_existing_packaging_prototype_contract_is_preserved(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        for label in ("macos-15", "macos-15-intel", "windows-2022", "windows-11-arm"):
            self.assertIn(label, text)
        self.assertIn("--version =0.11.8", text)
        self.assertIn("python scripts/release/check-packaging-config.py", text)
        self.assertIn("scripts/release/tests/test_package_windows_python.ps1", text)
        self.assertEqual(text.count('--verify-payload "${{ matrix.target }}"'), 2)
        self.assertNotIn("cargo packager", text)
        self.assertNotIn("Windows Defender", text)
        self.assertNotIn("Add-MpPreference", text)

    def test_contract_pins_the_exact_product_archive_and_harness_branch(self) -> None:
        self.assertEqual(
            contract.PRODUCT_ARCHIVE_SHA,
            "06e2ef2a7cd1471b9d6ea1e8247ae56325c0a6d08361bf062965cfa30b4c6447",
        )
        self.assertEqual(
            contract.HARNESS_BRANCH_REF,
            "refs/heads/desktop-verify/windows-installed-key-startup",
        )
        self.assertEqual(contract.WORKFLOW_NAME, "desktop-packaging-prototype")
        self.assertEqual(
            contract.WORKFLOW_REF,
            "alloto-ai/alloto-desktop/.github/workflows/desktop-packaging-prototype.yml"
            "@refs/heads/desktop-verify/windows-installed-key-startup",
        )
        self.assertEqual(contract.CREDENTIAL_TARGET, "ai.alloto.desktop/api-key")
        self.assertNotEqual(contract.PRODUCT_ARCHIVE_SHA, "0" * 64)


class InstalledKeyHelperStaticTests(unittest.TestCase):
    def test_build_script_uses_exact_archive_and_real_packager(self) -> None:
        text = BUILD.read_text(encoding="utf-8")
        self.assertIn("overlay_build.snapshot_source", text)
        self.assertIn("contract.PRODUCT_ARCHIVE_SHA", text)
        self.assertIn("package-windows.ps1", text)
        self.assertIn("external_nsis.py", text)
        self.assertIn("trial.WindowsBackend()", text)
        self.assertIn("contract.build_errors", text)
        self.assertIn("os.O_EXCL", text)
        self.assertNotIn("inject_version", text)
        self.assertNotIn("write_text", text)
        self.assertIn("contract.FIXTURE_FEATURE", text)
        self.assertIn("contract.FIXTURE_EXAMPLE", text)
        self.assertIn('"installed": False', text)
        self.assertIn('"launched": False', text)

    def test_trial_script_has_no_input_clicks_desktop_grabs_or_real_key(self) -> None:
        text = RUNNER.read_text(encoding="utf-8")
        for forbidden in (
            "SendInput",
            "mouse_event",
            "keybd_event",
            "SetCursorPos",
            "SetForegroundWindow",
            "PostMessage",
            "WM_LBUTTON",
            "ImageFormat",
            "Bitmap.Save",
            "WriteAllBytes",
            "PrintWindow",
            "GetDC(0)",
            '"/R"',
            "'/R'",
            '"/D=',
        ):
            self.assertNotIn(forbidden, text)
        self.assertNotIn("screenshot", text.lower())
        self.assertNotIn("classify_client", text)
        self.assertNotRegex(text, r"(?i)os\.environ\[.LOCALAPPDATA.\]")
        self.assertNotRegex(text, r"(?i)LOCALAPPDATA\s*=")

    def test_trial_script_reuses_pid_helpers_guarded_install_and_os_apis(self) -> None:
        text = RUNNER.read_text(encoding="utf-8")
        self.assertIn("overlay_runner.WindowsOverlayBackend", text)
        self.assertIn("backend.wait_visible_window", text)
        self.assertIn("backend.stop_ordinary", text)
        self.assertIn("backend.start_ordinary", text)
        self.assertIn("backend.matching_processes", text)
        self.assertIn("backend.run_installer(installer_path, [\"/S\", \"/NS\"])", text)
        self.assertIn("trial.choose_registry_root", text)
        self.assertIn("trial.prepare_observation_path", text)
        self.assertIn("trial._write_observation", text)
        self.assertIn("trial.confined_scratch_path", text)
        self.assertIn("subprocess.Popen", text)
        self.assertIn("[exe_path]", text)
        self.assertIn("New-NetFirewallRule", text)
        self.assertIn("Remove-NetFirewallRule", text)
        self.assertIn("Direction Outbound", text)
        self.assertIn("Action Block", text)
        self.assertIn("CreateFileW", text)
        self.assertIn("ERROR_SHARING_VIOLATION", text)
        self.assertIn("BitBlt", text)
        self.assertIn("CreateDIBSection", text)
        self.assertIn("installed_key_visual", text)
        self.assertIn("visual.encode_client_png", text)
        self.assertIn("visual.png_dimensions", text)
        self.assertNotIn("visual.classify_client", text)
        self.assertIn("capture_startup_evidence", text)
        self.assertIn("contract.evidence_file_name", text)
        self.assertIn("prepare_evidence_dir", text)
        for command in ("preflight", "seed", "verify-a", "delete-if-a"):
            self.assertIn(f'"{command}"', text)
        self.assertIn("contract.preferences_payload", text)
        self.assertIn("lock_preferences_exclusive", text)
        self.assertIn("WITNESS_SETTLE_SECONDS", text)
        self.assertIn("attempt_results", text)
        self.assertIn("captured_before_stop", text)

    def test_fixture_helper_is_nondefault_and_never_prints_the_key(self) -> None:
        examples = sorted(REPO_ROOT.glob("crates/*/examples/windows_installed_key_fixture.rs"))
        self.assertEqual(len(examples), 1, examples)
        example = examples[0]
        crate_manifest = (example.parents[1] / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("windows-installed-key-fixture = []", crate_manifest)
        self.assertIn('name = "windows_installed_key_fixture"', crate_manifest)
        self.assertIn('required-features = ["windows-installed-key-fixture"]', crate_manifest)
        source = example.read_text(encoding="utf-8")
        for required in (
            "CredentialStore::native()",
            "ALLOTO_INSTALLED_KEY_FIXTURE",
            "GITHUB_ACTIONS",
            "RUNNER_ENVIRONMENT",
            "desktop-verify/windows-installed-key-startup",
            "desktop-packaging-prototype",
            "seed=expected-missing",
            "seed=stored-and-verified",
            "verify-a=match",
            "delete-if-a=not-a",
            "delete-if-a=removed-and-missing",
        ):
            self.assertIn(required, source)
        for line in source.splitlines():
            if "println!" in line or "eprintln!" in line:
                self.assertNotIn("key_a", line)
                self.assertNotIn("expose", line)
        # Only the fixture helper parses the synthetic prefix; the product never
        # compiles this example into the installed binary.
        self.assertIn("SYNTHETIC_KEY_PREFIX", source)

    def test_visual_module_is_pure_python(self) -> None:
        text = VISUAL.read_text(encoding="utf-8")
        self.assertNotIn("import ctypes", text)
        self.assertNotIn("subprocess", text)
        self.assertNotIn("PIL", text)
        self.assertNotIn("cv2", text)
        self.assertNotIn("numpy", text)
        self.assertNotIn("classify_client", text)
        self.assertNotIn("THEMES", text)
        self.assertNotIn("HELPER_", text)
        self.assertIn("PNG_SIGNATURE", text)
        self.assertIn("encode_client_png", text)
        self.assertIn("png_dimensions", text)


if __name__ == "__main__":
    unittest.main()
