"""Offline contract and summary tests for the signed-archive acceptance lane.

These run in the workflow's single `signed_archive` job; the former Settings
clicking row and its `lane` dispatch choice are retired, so this is the only
job left in ``desktop-hosted-arm64-acceptance.yml``. Nothing here builds,
installs, launches, signs, or uploads anything; the summary script is executed
with temporary result documents and step outcomes.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-hosted-arm64-acceptance.yml"


class SignedArchiveLaneTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.job = self.text.split("\n  signed_archive:\n", 1)[1]

    def test_the_same_trusted_guard_and_checkout_run_first(self) -> None:
        first = re.search(r"(?m)^      - name: (.+)$", self.job)
        self.assertIsNotNone(first)
        self.assertEqual(
            first.group(1),
            "Guard exact workflow, repository, main dispatch, and reviewed SHA",
        )
        guard = self.job.index(
            "- name: Guard exact workflow, repository, main dispatch, and reviewed SHA")
        checkout = self.job.index(
            "- name: Checkout the reviewed commit and full tracked history")
        verify = self.job.index(
            "- name: Verify checked-out HEAD is the reviewed commit")
        self.assertLess(guard, checkout)
        self.assertLess(checkout, verify)
        # The guard text appears exactly once: the retired Settings job is gone.
        self.assertEqual(self.text.count(
            '= "alloto-ai/alloto-desktop/.github/workflows/'
            'desktop-hosted-arm64-acceptance.yml@refs/heads/main"'), 1)
        self.assertEqual(self.text.count(
            'fail "reviewed_sha must equal the main dispatch GITHUB_SHA"'), 1)
        self.assertIn("ref: ${{ github.sha }}", self.job)
        self.assertIn("fetch-depth: 0", self.job)
        self.assertIn("persist-credentials: false", self.job)

    def test_it_builds_the_old_dmg_and_the_actual_new_archive(self) -> None:
        self.assertIn("build_pair.py", self.job)
        self.assertIn("--old-commit 0a8c74b", self.job)
        self.assertIn("--old-version 0.1.0", self.job)
        self.assertIn('--new-commit "$REVIEWED_SHA"', self.job)
        self.assertIn("--new-version 0.1.1", self.job)
        self.assertIn("--retain-archive", self.job)
        self.assertIn("cargo install cargo-packager --version =0.11.8 --locked",
                      self.job)
        self.assertNotIn("--features", self.job)

    def test_the_input_facts_come_from_the_run_and_the_pair_manifest(self) -> None:
        self.assertIn("archive_input.py", self.job)
        self.assertIn('--manifest "$RUNNER_TEMP/alloto-hosted-archive-pair/manifest.json"',
                      self.job)
        self.assertIn('--output "$RUNNER_TEMP/hosted-archive-input.json"', self.job)

    def test_it_invokes_the_existing_archive_trial_unchanged(self) -> None:
        self.assertIn("scripts/release/upgrade/macos_hosted_archive_trial.py", self.job)
        self.assertIn('--input "$facts"', self.job)
        self.assertIn('--old-dmg "$pair/$old"', self.job)
        self.assertIn('--archive "$pair/$new"', self.job)
        self.assertIn('--new-dmg "$pair/$new_dmg"', self.job)
        for forbidden in ("--staged-archive", "--staged-dmg", "--phase",
                          "--scratch-parent", "--skip", "--no-verify"):
            self.assertNotIn(forbidden, self.job)

    def test_the_matrix_covers_arm64_and_intel_with_one_no_click_job(self) -> None:
        self.assertIn("strategy:", self.job)
        self.assertIn("fail-fast: false", self.job)
        self.assertIn("runner: macos-15", self.job)
        self.assertIn("runner: macos-15-intel", self.job)
        self.assertIn("arch: arm64", self.job)
        self.assertIn("arch: x86_64", self.job)
        self.assertIn("runner_arch: ARM64", self.job)
        self.assertIn("runner_arch: X64", self.job)
        self.assertIn("runs-on: ${{ matrix.runner }}", self.job)
        self.assertIn('EXPECTED_RUNNER_ARCH: ${{ matrix.runner_arch }}', self.job)
        self.assertEqual(self.text.count("\n  signed_archive:\n"), 1)
        self.assertNotRegex(self.text, r"runs-on:\s*self-hosted")
        self.assertNotRegex(self.text, r"runs-on:\s*\S*xlarge")

    def test_the_summary_reports_both_lanes_and_the_seeded_retention_rows(self) -> None:
        tail = self.job.split(
            "Record the separate signed apply and failure outcomes and non-claims", 1
        )[1]
        self.assertIn("Apply lane", tail)
        self.assertIn("Failure lane", tail)
        self.assertIn("exit-23", tail)
        self.assertIn("signed-loopback", tail)
        self.assertIn("transient test signing", tail)
        self.assertIn("Retained settings lane", tail)
        self.assertIn("success_old_bootstrap", tail)
        self.assertIn("failure_restored_old", tail)
        self.assertIn("Manual overlay lane", tail)
        self.assertIn("same_path=true artifact=dmg", tail)
        self.assertIn("archive staging or Developer ID", tail)
        self.assertIn("no Settings-edit", tail)
        self.assertIn("Key retention claim", tail)
        self.assertIn("missing screenshot or OCR", tail)
        self.assertIn("Not a live or production update", tail)
        self.assertIn("reported separately and is not native evidence", tail)
        self.assertIn("window_evidence_lines", tail)
        self.assertIn("not a language pass", tail)
        self.assertIn("Not attempted", tail)
        self.assertIn("not attempted", tail)
        self.assertIn("not proven", tail)
        self.assertIn("ARCH: ${{ matrix.arch }}", tail)

    def test_the_contract_step_runs_these_offline_tests(self) -> None:
        self.assertIn("-p 'test_hosted_arm64_signed_archive.py'", self.job)
        self.assertIn("scripts/release/upgrade/tests", self.job)
        self.assertIn("test_macos_hosted_archive_trial.py", self.job)
        self.assertIn("test_macos_hosted_signed_trial.py", self.job)
        self.assertIn("test_hosted_archive_input.py", self.job)
        self.assertNotIn("test_hosted_arm64_acceptance.py", self.job)

    def test_the_retired_settings_clicking_row_is_not_wired_anywhere(self) -> None:
        # Header prose may name the retired files; the job must not invoke them.
        self.assertNotIn("hosted_settings.py", self.job)
        self.assertNotIn("macos-hosted-input.swift", self.job)
        self.assertNotIn("test_hosted_arm64_acceptance.py", self.job)
        self.assertNotIn("settings_retention", self.text)
        self.assertNotIn("\n  acceptance:\n", self.text)
        self.assertNotIn("if: inputs.lane", self.text)

    def test_it_keeps_the_read_only_manual_contract(self) -> None:
        self.assertRegex(self.text, r"(?m)^on:\n  workflow_dispatch:\n")
        self.assertNotRegex(
            self.text, r"(?m)^  (pull_request|pull_request_target|push|schedule):")
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("runner: macos-15", self.text)
        self.assertIn("runner: macos-15-intel", self.text)
        self.assertIn("runs-on: ${{ matrix.runner }}", self.text)
        self.assertNotRegex(self.text, r"runs-on:\s*self-hosted")
        self.assertNotRegex(self.text, r"runs-on:\s*\S*xlarge")
        for forbidden in ("secrets.", "environment:",
                          "gh release", "aws s3", "notarize",
                          "loopback_server", "127.0.0.1", "test-endpoint",
                          "ALLOTO_TEST_ENDPOINT_PORT", "sudo"):
            self.assertNotIn(forbidden, self.job)

    def test_only_the_scoped_intel_window_evidence_artifact_is_uploaded(self) -> None:
        upload = (
            "actions/upload-artifact@"
            "ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2"
        )
        self.assertEqual(self.job.count(upload), 1)
        self.assertNotIn("actions/upload-artifact@v4", self.job)
        block = self.job.split(
            "- name: Upload the Intel PID-bound window evidence", 1
        )[1].split("- name:", 1)[0]
        self.assertIn(
            "if: matrix.arch == 'x86_64' && steps.trial.outcome == 'success'",
            block,
        )
        self.assertIn("retention-days: 7", block)
        self.assertIn("if-no-files-found: error", block)
        self.assertIn(
            "${{ runner.temp }}/alloto-hosted-intel-window-evidence/manifest.json",
            block,
        )
        for key in (
            "success_old_bootstrap", "success_new_apply",
            "failure_old_bootstrap", "failure_restored_old",
            "manual_overlay_old_bootstrap", "manual_overlay_new_apply",
        ):
            self.assertIn(
                "${{ runner.temp }}/alloto-hosted-intel-window-evidence/"
                f"screenshots/{key}.png",
                block,
            )
        self.assertNotIn("*", block.split("path: |", 1)[1].split(
            "if-no-files-found:", 1)[0])
        for forbidden in (
            "*.dmg", "*.app.tar.gz", "trial-state", "hosted-archive-pair",
            "screenshots/*.ocr.json", "*.log", "scratch",
        ):
            self.assertNotIn(forbidden, block)

    def test_the_intel_trial_opts_into_the_export_and_arm64_does_not(self) -> None:
        trial = self.job.split(
            "- name: Run the independent signed apply and exit-23 failure lanes", 1
        )[1].split("- name:", 1)[0]
        self.assertIn("ARCH: ${{ matrix.arch }}", trial)
        self.assertIn('if [ "${ARCH}" = "x86_64" ]; then', trial)
        self.assertEqual(trial.count("--window-evidence-dir"), 1)
        self.assertIn(
            "$RUNNER_TEMP/alloto-hosted-intel-window-evidence", trial
        )
        self.assertIn("run_trial | tee \"$result\"", trial)


class SignedArchiveSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.job = text.split("\n  signed_archive:\n", 1)[1]
        marker = "python3 - <<'PY'"
        after = self.job.split(marker, 1)[1].split("\n", 1)[1]
        self.script = textwrap.dedent(after.split("\n          PY\n", 1)[0])

    def render(self, result: dict | None, arch: str = "arm64",
               **outcomes: str) -> str:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "result.json"
            if result is not None:
                path.write_text(json.dumps(result), encoding="utf-8")
            env = dict(os.environ, RESULT_PATH=str(path), ARCH=arch)
            for name in ("guard", "verify", "contract", "packager", "pair",
                         "input", "trial"):
                env[f"{name.upper()}_OUTCOME"] = outcomes.get(name, "success")
            completed = subprocess.run(
                [sys.executable, "-"], input=self.script, text=True,
                capture_output=True, env=env, check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return completed.stdout

    def ready(self) -> dict:
        def window(version: str, pid: int, lifecycle: str) -> dict:
            seeded = lifecycle == "seeded"
            return {
                "status": "proven",
                "version": version,
                "pid": pid,
                "lifecycle": lifecycle,
                "file_unchanged": True,
                "retained_for_next_phase": seeded,
                "cleanup_absent": not seeded,
                "ocr": {
                    "verdict": "proven",
                    "chinese": ["连接你的 Alloto 账号", "继续"],
                    "english": [],
                    "reason": None,
                },
            }

        return {
            "status": "ready",
            "signed_evidence": True,
            "lanes": {
                "success": {"apply": {"status": "ready",
                                      "verified_version": "0.1.1",
                                      "executable_sha256": "e" * 64}},
                "failure": {"fail": {
                    "status": "restored",
                    "attempted_version": "0.1.1",
                    "restored": {"version": "0.1.0"},
                    "controlled_failure": {"exit_code": 23,
                                           "window_after_failure": "absent"},
                }},
                "manual_overlay": {
                    "lane": "manual-overlay",
                    "independent": True,
                    "archive_staging": False,
                    "developer_id": False,
                    "signed_evidence": False,
                    "same_path": True,
                    "bootstrap": {"status": "ready", "verified_version": "0.1.0",
                                  "artifact_kind": "dmg"},
                    "apply": {"status": "ready", "verified_version": "0.1.1",
                              "artifact_kind": "dmg",
                              "executable_sha256": "e" * 64},
                },
            },
            "manual_overlay_retention": {
                "status": "proven",
                "seed_sha256": "f" * 64,
                "seed_equal_across_phases": True,
                "file_sha_unchanged": True,
                "windows": {
                    "manual_overlay_old_bootstrap": window("0.1.0", 301, "seeded"),
                    "manual_overlay_new_apply": window("0.1.1", 302, "preserved"),
                },
            },
            "retention": {
                "status": "proven",
                "seed_sha256": "f" * 64,
                "seed_equal_across_phases": True,
                "file_sha_unchanged": True,
                "windows": {
                    "success_old_bootstrap": window("0.1.0", 101, "seeded"),
                    "success_new_apply": window("0.1.1", 102, "preserved"),
                    "failure_old_bootstrap": window("0.1.0", 201, "seeded"),
                    "failure_restored_old": window("0.1.0", 202, "preserved"),
                },
            },
        }

    def assert_lane_rows(self, summary: str, *, apply: bool, failure: bool) -> None:
        self.assertEqual("status=ready version=0.1.1" in summary, apply)
        self.assertEqual("status=restored attempted=0.1.1" in summary, failure)

    def test_a_ready_trial_reports_both_independent_lanes(self) -> None:
        summary = self.render(self.ready())
        self.assertIn("Apply lane", summary)
        self.assertIn("status=ready version=0.1.1 executable=", summary)
        self.assertIn("Failure lane", summary)
        self.assertIn("status=restored attempted=0.1.1 restored=0.1.0", summary)
        self.assertIn("exit=23 window_after_failure=absent", summary)
        self.assertIn("Retained settings lane", summary)
        self.assertIn("seed=" + "f" * 64, summary)
        self.assertIn("success_old_bootstrap: status=proven", summary)
        self.assertIn("success_new_apply: status=proven", summary)
        self.assertIn("failure_restored_old: status=proven", summary)
        self.assertIn("Manual overlay lane", summary)
        self.assertIn("same_path=true artifact=dmg", summary)
        self.assertIn("signed=false", summary)
        self.assertIn("ocr=proven", summary)
        self.assertIn("no Settings-edit", summary)
        self.assertIn("Not a live or production update", summary)

    def window_evidence(self) -> dict:
        phases = {
            "success_old_bootstrap": ("bootstrap", "old-bootstrap", "0.1.0", 101),
            "success_new_apply": ("apply", "new-apply", "0.1.1", 102),
            "failure_old_bootstrap": ("bootstrap", "old-bootstrap", "0.1.0", 201),
            "failure_restored_old": ("fail", "restored-old", "0.1.0", 202),
            "manual_overlay_old_bootstrap":
                ("bootstrap", "old-bootstrap", "0.1.0", 301),
            "manual_overlay_new_apply": ("apply", "new-apply", "0.1.1", 302),
        }
        return {
            "schema": "alloto-macos-window-evidence/v1",
            "arch": "x86_64",
            "mode": "transient-test-signing",
            "retention_mode": "seeded-native-preferences-no-click",
            "commit": "a" * 40,
            "windows": {
                key: {
                    "mode": "seeded-native-preferences-no-click",
                    "role": role,
                    "phase": phase,
                    "version": version,
                    "pid": pid,
                    "pid_bound": True,
                    "status": "exported",
                    "sha256": "b" * 64,
                    "file": f"screenshots/{key}.png",
                }
                for key, (phase, role, version, pid) in phases.items()
            },
        }

    def test_intel_window_evidence_is_not_a_language_pass(self) -> None:
        report = self.ready()
        report["window_evidence"] = self.window_evidence()
        summary = self.render(report, arch="x86_64")
        self.assertIn("exported=6/6", summary)
        self.assertIn("Artifact existence is not a language pass", summary)
        for key, record in report["window_evidence"]["windows"].items():
            self.assertIn(
                f"{key}: mode={record['mode']} role={record['role']} "
                f"phase={record['phase']} version={record['version']} "
                f"pid={record['pid']} exported sha256={record['sha256']}",
                summary,
            )
        self.assertIn("manual_overlay_old_bootstrap", summary)
        self.assertIn("manual_overlay_new_apply", summary)

        report["window_evidence"]["windows"]["failure_restored_old"] = {
            "phase": "fail",
            "status": "missing",
            "reason": "no PID-bound capture",
        }
        summary = self.render(report, arch="x86_64")
        self.assertIn("exported=5/6", summary)
        self.assertIn("failure_restored_old: missing", summary)

        report["window_evidence"]["windows"]["success_new_apply"]["mode"] = "wrong"
        summary = self.render(report, arch="x86_64")
        self.assertIn("success_new_apply: not proven: incomplete phase record",
                      summary)
        self.assertIn("exported=4/6", summary)

        report.pop("window_evidence")
        summary = self.render(report, arch="x86_64")
        self.assertIn("not proven: the six exported phase records", summary)

    def test_an_unproven_ocr_phase_is_reported_without_a_lane_pass(self) -> None:
        report = self.ready()
        report["retention"]["status"] = "unproven"
        record = report["retention"]["windows"]["failure_restored_old"]
        record["status"] = "unproven"
        record["ocr"] = {"verdict": "unproven",
                         "reason": "window screenshot unavailable",
                         "chinese": [], "english": []}
        summary = self.render(report)
        self.assertIn("failure_restored_old: status=unproven", summary)
        self.assertIn("reason=window screenshot unavailable", summary)
        self.assertIn("status='unproven'", summary)

    def test_manual_overlay_install_does_not_imply_a_settings_or_ocr_pass(self) -> None:
        report = self.ready()
        retention = report["manual_overlay_retention"]
        retention["status"] = "unproven"
        retention["windows"]["manual_overlay_new_apply"].update(
            status="unproven", ocr={"verdict": "unproven", "reason": "no screenshot"},
        )
        summary = self.render(report)
        overlay = next(line for line in summary.splitlines() if "Manual overlay lane" in line)
        self.assertIn("same_path=true artifact=dmg", overlay)
        self.assertIn("seeded_language_ocr=unproven", overlay)
        self.assertIn("Settings UI=unproven", overlay)

    def test_missing_or_inconsistent_retention_records_are_not_proven(self) -> None:
        mutations = (
            lambda report: report.pop("retention"),
            lambda report: report["retention"].pop("windows"),
            lambda report: report["retention"]["windows"].pop("success_new_apply"),
            lambda report: report["retention"].update(seed_equal_across_phases=False),
            lambda report: report["retention"].update(file_sha_unchanged=False),
            lambda report: report["retention"]["windows"]["success_old_bootstrap"].update(
                retained_for_next_phase=False),
            lambda report: report["retention"]["windows"]["success_new_apply"].update(
                cleanup_absent=False),
            lambda report: report["retention"]["windows"]["success_old_bootstrap"].update(
                lifecycle="preserved"),
            lambda report: report["retention"]["windows"]["success_old_bootstrap"].update(
                pid="not-a-pid"),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                report = self.ready()
                mutate(report)
                summary = self.render(report)
                self.assertIn("Retained settings lane", summary)
                self.assertIn("not proven", summary)
                self.assertIn("no Settings-edit", summary)

    def test_a_manual_overlay_mislabelled_as_staging_or_unsigned_is_not_proven(self) -> None:
        mutations = (
            lambda report: report["lanes"]["manual_overlay"].update(
                archive_staging=True),
            lambda report: report["lanes"]["manual_overlay"].update(
                developer_id=True),
            lambda report: report["lanes"]["manual_overlay"].update(
                independent=False),
            lambda report: report["lanes"]["manual_overlay"].update(
                same_path=False),
            lambda report: report["lanes"]["manual_overlay"]["apply"].update(
                artifact_kind="archive"),
            lambda report: report.pop("manual_overlay_retention"),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                report = self.ready()
                mutate(report)
                summary = self.render(report)
                self.assertIn("Manual overlay lane", summary)
                self.assertIn("not proven", summary)
                self.assertIn("no Settings-edit", summary)

    def test_a_failed_trial_claims_no_lane_result(self) -> None:
        failed = {"status": "failed", "error": "the hosted archive input is missing",
                  "signed_evidence": False}
        summary = self.render(failed, trial="failure")
        self.assertIn("Not proven", summary)
        self.assert_lane_rows(summary, apply=False, failure=False)
        self.assertIn("not proven", summary)
        self.assertIn("no Settings-edit", summary)

    def test_a_ready_document_from_a_failed_step_still_claims_no_lane(self) -> None:
        summary = self.render(self.ready(), trial="failure")
        self.assert_lane_rows(summary, apply=False, failure=False)
        self.assertIn("the trial step did not succeed", summary)

    def test_an_unreadable_or_absent_result_is_not_proven(self) -> None:
        for result in (None, {"status": "ready"}):
            with self.subTest(result=result):
                summary = self.render(result)
                self.assertIn("Not proven", summary)
                self.assert_lane_rows(summary, apply=False, failure=False)

    def test_a_refused_guard_or_incomplete_setup_marks_lanes_not_attempted(self) -> None:
        for outcomes in ({"guard": "failure"}, {"verify": "failure"},
                         {"contract": "failure"}, {"packager": "failure"},
                         {"pair": "failure"}, {"input": "skipped"}):
            with self.subTest(outcomes=outcomes):
                summary = self.render(self.ready(), **outcomes)
                self.assertIn("Not attempted", summary)
                self.assertNotIn("Not proven", summary)
                self.assert_lane_rows(summary, apply=False, failure=False)
                self.assertEqual(summary.count("not attempted"), 4)

    def test_a_skipped_trial_step_marks_lanes_not_attempted(self) -> None:
        summary = self.render(None, trial="skipped")
        self.assertIn("Not attempted", summary)
        self.assertNotIn("Not proven", summary)
        self.assert_lane_rows(summary, apply=False, failure=False)

    def test_a_rejected_or_missing_lane_never_renders_a_proof_row(self) -> None:
        rejected = self.ready()
        rejected["lanes"]["failure"]["fail"]["status"] = "rejected"
        summary = self.render(rejected)
        self.assert_lane_rows(summary, apply=True, failure=False)
        self.assertIn("status='rejected'", summary)

        partial = self.ready()
        del partial["lanes"]["success"]
        summary = self.render(partial)
        self.assert_lane_rows(summary, apply=False, failure=True)
        self.assertIn("no independent apply record", summary)

    def test_a_malformed_or_incomplete_lane_record_is_not_proven(self) -> None:
        mutations = {
            "apply": (
                lambda report: report["lanes"]["success"].__setitem__("apply", "ready"),
                lambda report: report["lanes"]["success"]["apply"].pop(
                    "executable_sha256"),
                lambda report: report["lanes"]["success"]["apply"].pop(
                    "verified_version"),
            ),
            "failure": (
                lambda report: report["lanes"]["failure"]["fail"].pop(
                    "controlled_failure"),
                lambda report: report["lanes"]["failure"]["fail"]["restored"].pop(
                    "version"),
                lambda report: report["lanes"]["failure"]["fail"][
                    "controlled_failure"].pop("exit_code"),
            ),
        }
        for lane, cases in mutations.items():
            for mutate in cases:
                with self.subTest(lane=lane):
                    report = self.ready()
                    mutate(report)
                    summary = self.render(report)
                    self.assertIn("not proven", summary)
                    self.assert_lane_rows(summary, apply=lane != "apply",
                                          failure=lane != "failure")

    def test_unsigned_evidence_is_reported_as_host_only(self) -> None:
        ready = self.ready()
        ready["signed_evidence"] = False
        summary = self.render(ready)
        self.assertIn("signed_evidence is not true", summary)
        self.assert_lane_rows(summary, apply=True, failure=True)


if __name__ == "__main__":
    unittest.main()
