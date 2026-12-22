"""Inert contract tests for the trial-branch unsigned Intel rehearsal.

The workflow is never dispatched or executed here. These assertions only read
the tracked YAML and pin the approved shape: a push-only trigger restricted to
one trial branch, a read-only secret-free job on ``macos-15-intel``, the existing
build-pair and archive-trial scripts invoked under ``/usr/bin/python3``, and the
same aggregate update/retention verdict. Nothing builds, installs, launches,
signs, uploads, releases, or deploys.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = (
    REPO_ROOT / ".github" / "workflows"
    / "desktop-retention-intel-unsigned-rehearsal.yml"
)
BRANCH = "desktop-retention/intel-unsigned-signing-rehearsal"


class IntelUnsignedRehearsalContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.on_block = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.job = self.text.split("\n  rehearsal:\n", 1)[1]

    def test_it_is_push_only_on_the_one_trial_branch(self) -> None:
        self.assertIn("on:\n  push:\n    branches:\n", self.text)
        self.assertIn(f"      - {BRANCH}", self.on_block)
        for forbidden in ("workflow_dispatch:", "pull_request:", "pull_request_target:",
                          "schedule:", "workflow_run:", "release:",
                          "repository_dispatch:", "workflow_call:", "tags:"):
            with self.subTest(trigger=forbidden):
                self.assertNotIn(forbidden, self.on_block)

    def test_the_job_is_read_only_secret_free_and_intel_hosted(self) -> None:
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("runs-on: macos-15-intel", self.job)
        for forbidden in ("environment:", "secrets.", "self-hosted", "xlarge",
                          "ubuntu-", "windows-"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.job)

    def test_the_guard_runs_first_and_pins_the_exact_branch(self) -> None:
        first = re.search(r"(?m)^      - name: (.+)$", self.job)
        self.assertIsNotNone(first)
        self.assertEqual(
            first.group(1),
            "Guard exact trial workflow, branch, repository, push event, "
            "architecture, and secret-free build",
        )
        guard = self.job.index("- name: Guard exact trial workflow")
        checkout = self.job.index(
            "- name: Checkout the pushed trial commit and full tracked history")
        self.assertLess(guard, checkout)
        self.assertIn(
            "alloto-ai/alloto-desktop/.github/workflows/"
            f"desktop-retention-intel-unsigned-rehearsal.yml@refs/heads/{BRANCH}",
            self.job,
        )
        self.assertIn('"${GITHUB_EVENT_NAME:-}" = "push"', self.job)
        self.assertIn(f'"${{GITHUB_REF:-}}" = "refs/heads/{BRANCH}"', self.job)
        self.assertIn('"${RUNNER_ARCH:-}" = "X64"', self.job)
        self.assertIn("ref: ${{ github.sha }}", self.job)
        self.assertIn("fetch-depth: 0", self.job)
        self.assertIn("persist-credentials: false", self.job)

    def test_it_invokes_the_existing_build_and_rehearsal_paths(self) -> None:
        for required in (
            "scripts/upgrade-tests/macos-overlay/build_pair.py",
            "--old-commit 0a8c74b",
            "--old-version 0.1.0",
            '--new-commit "$BASE_COMMIT"',
            "--new-version 0.1.1",
            "--retain-archive",
            "scripts/upgrade-tests/macos-overlay/archive_input.py",
            "scripts/release/upgrade/macos_hosted_archive_trial.py",
            '--input "$facts"',
            '--old-dmg "$pair/$old"',
            '--archive "$pair/$new"',
            '--new-dmg "$pair/$new_dmg"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, self.job)
        for forbidden in ("--sealed-manifest", "--sealed-sha256", "--sealed-root",
                          "--prebuilt-tools", "--staged-archive", "--phase",
                          "--skip", "--no-verify", "seal.py", "signing_contract.py",
                          "prepare-source.py", "check-packaging-config.py"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.job)

    def test_the_trial_and_verdict_use_system_python_and_the_same_aggregate(self) -> None:
        trial = self.job.split(
            "- name: Run the real unsigned apply, exit-23 failure, and "
            "manual-overlay rehearsal", 1)[1].split("- name:", 1)[0]
        self.assertIn("/usr/bin/python3 -B scripts/release/upgrade/"
                      "macos_hosted_archive_trial.py", trial)
        verdict = self.job.split(
            "- name: Apply the same aggregate update and retention verdict", 1
        )[1].split("- name:", 1)[0]
        self.assertIn("/usr/bin/python3 -B scripts/release/macos-signing/"
                      "acceptance_report.py", verdict)
        self.assertIn('--archive-retention "$RUNNER_TEMP/retention-archive-result.json"',
                      verdict)
        regressions = self.job.split(
            "- name: Run the pinned 3.9 digest and retention regressions", 1
        )[1].split("- name:", 1)[0]
        self.assertIn("/usr/bin/python3", regressions)
        self.assertIn("test_rehearse_replace.py", regressions)
        self.assertIn("test_acceptance_report.py", regressions)
        self.assertIn("test_intel_unsigned_rehearsal.py", regressions)

    def test_it_uploads_releases_or_deploys_nothing(self) -> None:
        for forbidden in ("actions/upload-artifact", "upload-artifact",
                          "gh release", "gh workflow run", "deploy:", "deployment:",
                          "release:", "notarize", "tags:"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.text)


if __name__ == "__main__":
    unittest.main()
