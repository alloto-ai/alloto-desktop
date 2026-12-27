"""Run the actual ci-gate shell with offline Actions job and check responses."""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from test_ci_required_lanes import CI, REPO_ROOT, job_block


ARM = "queue-macos-15"
INTEL = "screenshots-macos-15-intel"
TAHOE = "screenshots-macos-26-intel"
MACS = {
    ARM: ("macos-15", "queue (macos-15) / desktop checks + screenshot (macos-15)"),
    INTEL: (
        "macos-15-intel",
        "screenshots (macos-15-intel) / desktop checks + screenshot (macos-15-intel)",
    ),
    TAHOE: ("macos-26-intel", "screenshots (macos-26-intel) / desktop checks (macos-26-intel)"),
}
URL = "https://github.com/example/desktop/actions/runs/42/artifacts/1"
NO_RUNNER = {
    "path": ".github",
    "annotation_level": "failure",
    "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
}


class MacGateTests(unittest.TestCase):
    def setUp(self):
        self.needs = {
            key: {"result": "success", "outputs": {}}
            for key in (
                "changes",
                "actionlint",
                "readme-parity",
                *MACS,
                "screenshots-windows-2022",
                "screenshots-windows-2025",
                "screenshots-windows-11-arm",
            )
        }
        for key in MACS:
            self.needs[key]["outputs"] = {"ui-harness": "success", "hosted-writes": "success"}
            if key != TAHOE:
                self.needs[key]["outputs"]["artifact-url"] = URL
        self.jobs = []
        self.annotations = {}

    def unassigned(self, key):
        # Run 52181235575 had a started_at timestamp even without a machine.
        self.needs[key] = {"result": "cancelled", "outputs": {}}
        image, name = MACS[key]
        job_id = 101 + len(self.jobs)
        job = {
            "id": job_id,
            "check_run_url": f"https://api.github.com/repos/example/desktop/check-runs/{job_id}",
            "run_id": 42,
            "run_attempt": 2,
            "head_sha": "abc",
            "name": name,
            "labels": [image],
            "status": "completed",
            "conclusion": "cancelled",
            "started_at": "2026-12-27T22:29:11Z",
            "runner_id": 0,
            "runner_name": "",
            "steps": [],
        }
        self.jobs.append(job)
        self.annotations[job_id] = [NO_RUNNER]
        return job

    def gate(self, expected, event="push", product="true", count=None):
        # Keep the Linux gate's bash, jq, event routing and exit status intact.
        # The fake gh recognizes only this repository, run and attempt.
        block = job_block(CI.read_text(), "ci-gate")
        command = textwrap.dedent(block.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            root = path / "repos/example/desktop"
            attempt = root / "actions/runs/42/attempts/2"
            attempt.mkdir(parents=True)
            if self.jobs:
                (attempt / "jobs").write_text(
                    json.dumps(
                        {
                            "total_count": len(self.jobs) if count is None else count,
                            "jobs": self.jobs,
                        }
                    )
                )
            for job_id, annotations in self.annotations.items():
                checks = root / f"check-runs/{job_id}"
                checks.mkdir(parents=True)
                (checks / "annotations").write_text(json.dumps(annotations))
            gh = path / "gh"
            gh.write_text(
                '#!/bin/sh\n[ "$1" = api ] || exit 2\ncat "$FIXTURES/$(echo "$2" | cut -d"?" -f1)"\n'
            )
            gh.chmod(0o755)
            summary = path / "summary"
            proc = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", command],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                env={
                    "PATH": tmp + os.pathsep + os.environ["PATH"],
                    "FIXTURES": tmp,
                    "TMPDIR": tmp,
                    "GITHUB_REPOSITORY": "example/desktop",
                    "GITHUB_SHA": "abc",
                    "GITHUB_RUN_ID": "42",
                    "GITHUB_RUN_ATTEMPT": "2",
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "NEEDS": json.dumps(self.needs),
                    "EVENT_NAME": event,
                    "PRODUCT_SCOPE": product,
                    "README_SCOPE": "true",
                    "CHANGES_RESULT": "success",
                    "UI_HARNESS": "success",
                    "HOSTED_WRITES": "success",
                    "MACOS_15_INTEL_URL": URL,
                    "WINDOWS_2022_URL": URL,
                    "WINDOWS_2025_URL": URL,
                },
            )
            self.assertEqual(proc.returncode == 0, expected, proc.stdout + proc.stderr)
            return summary.read_text() if expected else proc.stdout + proc.stderr

    def test_all_pass_without_api(self):
        self.assertEqual(self.gate(True).count("31 config writes"), 3)

    def test_each_single_success_with_two_confirmed_unassigned(self):
        for winner in MACS:
            with self.subTest(winner=winner):
                self.setUp()
                for key in MACS:
                    if key != winner:
                        self.unassigned(key)
                self.assertEqual(self.gate(True).count("No hosted runner assigned"), 2)

    def test_missing_dependency_is_not_an_unassigned_runner(self):
        del self.needs[ARM]
        self.gate(False)

    def test_failed_wrapper_with_unassigned_child(self):
        self.unassigned(INTEL)
        self.needs[INTEL]["result"] = "failure"
        self.gate(True)

    def test_no_runner_is_not_a_pass(self):
        for key in MACS:
            self.unassigned(key)
        self.assertIn("At least one must pass", self.gate(False))

    def test_assigned_failure_cancel_and_timeout_block_even_without_steps(self):
        job = self.unassigned(TAHOE)
        # #206's second failure reported no steps, but had a real runner ID.
        job.update(runner_id=1000006891, runner_name="GitHub Actions 1000006891")
        for conclusion in ("failure", "cancelled", "timed_out"):
            with self.subTest(conclusion=conclusion):
                job["conclusion"] = conclusion
                self.needs[TAHOE]["result"] = "failure" if conclusion == "failure" else "cancelled"
                self.gate(False)

    def test_unknown_skipped_and_unfinished_cannot_pass(self):
        for result in ("skipped", "queued", "in_progress", "", "failure", "cancelled"):
            with self.subTest(result=result):
                self.needs[ARM]["result"] = result
                self.gate(False)

    def test_allocation_annotation_is_required(self):
        job = self.unassigned(INTEL)
        timeout = dict(
            NO_RUNNER, message="The job has exceeded the maximum execution time of 30m0s"
        )
        for annotations in ([], [timeout], [NO_RUNNER, timeout], [dict(NO_RUNNER, path="test")]):
            with self.subTest(annotations=annotations):
                self.annotations[job["id"]] = annotations
                self.gate(False)

    def test_stale_ambiguous_or_inconsistent_records_cannot_pass(self):
        job = self.unassigned(ARM)
        for field, value in (
            ("run_id", 41),
            ("run_attempt", 1),
            ("head_sha", "stale"),
            ("check_run_url", "wrong"),
            ("name", MACS[INTEL][1]),
            ("labels", ["macos-26-intel"]),
            ("runner_id", 99),
            ("runner_name", "runner"),
            ("steps", [{"name": "Set up job"}]),
            ("status", "queued"),
            ("conclusion", "failure"),
        ):
            with self.subTest(field=field):
                old, job[field] = job[field], value
                self.gate(False)
                job[field] = old
        self.gate(False, count=2)
        self.jobs.append(job)
        self.gate(False)

    def test_required_outputs_cannot_be_borrowed_from_another_runner(self):
        for key in MACS:
            outputs = self.needs[key]["outputs"]
            for name in list(outputs):
                with self.subTest(key=key, name=name):
                    value = outputs.pop(name)
                    self.gate(False)
                    outputs[name] = value

    def test_other_required_checks_still_block(self):
        self.unassigned(INTEL)
        for key in ("actionlint", "readme-parity", "screenshots-windows-2022"):
            with self.subTest(key=key):
                self.needs[key]["result"] = "failure"
                self.gate(False)
                self.needs[key]["result"] = "success"

    def test_daily_and_manual_still_require_both_intels(self):
        self.needs[ARM]["result"] = "skipped"
        for event in ("schedule", "workflow_dispatch"):
            self.gate(True, event)
        self.unassigned(INTEL)
        for event in ("schedule", "workflow_dispatch"):
            self.gate(False, event)

    def test_pr_and_explicit_exemption_keep_their_original_scope(self):
        for key in MACS:
            self.needs[key]["result"] = "skipped"
        self.gate(True, "pull_request")
        self.gate(False)
        for key in self.needs:
            if key.startswith("screenshots-windows"):
                self.needs[key]["result"] = "skipped"
        self.gate(True, product="false")
        self.gate(False, product="")
