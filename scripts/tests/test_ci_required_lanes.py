"""Verify the merge gate and independent scheduled desktop checks."""

from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"
PROBE = REPO_ROOT / ".github" / "workflows" / "desktop-probe.yml"
MERGE_SPAN = REPO_ROOT / ".github" / "mergespan.toml"


def job_block(text: str, name: str) -> str:
    start = text.find(f"\n  {name}:\n")
    if start < 0:
        raise AssertionError(f"job {name!r} is missing")
    following = re.search(r"\n  [A-Za-z0-9_-]+:\n", text[start + 3 :])
    end = start + 3 + following.start() if following else len(text)
    return text[start + 3 : end]


class RequiredLaneRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ci = CI.read_text(encoding="utf-8")
        cls.probe = PROBE.read_text(encoding="utf-8")

    def test_schedule_is_daily_on_main(self) -> None:
        self.assertIn('    - cron: "41 3 * * *"', self.ci)
        self.assertNotIn("41 3 * * 1", self.ci)

    def test_schedule_has_its_own_concurrency_group(self) -> None:
        block = re.search(r"(?ms)^concurrency:\n((?:^  .*\n)+)", self.ci)
        self.assertIsNotNone(block, "ci.yml must keep a top-level concurrency block")
        body = block.group(1)
        self.assertIn(
            "  group: ci-${{ github.ref }}-"
            "${{ github.event_name == 'schedule' && 'schedule' || github.event.created }}\n",
            body,
        )
        self.assertIn("  cancel-in-progress: true\n", body)

    def test_product_candidates_request_full_suites_on_three_macs(self) -> None:
        gate = job_block(self.ci, "ci-gate")
        for key, os, name in (
            ("queue-macos-15", "macos-15", "queue (macos-15)"),
            ("screenshots-macos-15-intel", "macos-15-intel", "screenshots (macos-15-intel)"),
            ("screenshots-macos-26-intel", "macos-26-intel", "screenshots (macos-26-intel)"),
        ):
            lane = job_block(self.ci, key)
            self.assertIn(f"      - {key}\n", gate)
            self.assertIn(f"    name: {name}\n", lane)
            self.assertIn("needs.changes.outputs.product == 'true'", lane)
            self.assertIn("uses: ./.github/workflows/desktop-probe.yml", lane)
            self.assertIn(f"      os: {os}\n", lane)
            self.assertIn("native_platform_tests: true", lane)
            if os == "macos-26-intel":
                self.assertIn("screenshot: false", lane)
                self.assertIn("macos_suites: ${{ github.event_name == 'push' }}", lane)
            else:
                self.assertNotIn("screenshot: false", lane)
                self.assertIn("macos_suites: true", lane)
            self.assertNotIn("continue-on-error", lane)
        self.assertIn("github.event_name == 'push'", job_block(self.ci, "queue-macos-15"))
        self.assertIn("always() &&", gate)
        self.assertIn("actions: read", gate)
        self.assertIn("checks: read", gate)
        self.assertNotIn(": write", gate)
        self.assertIn("scripts/ci_macos.py |", job_block(self.ci, "changes"))
        self.assertIn("test_ci_*.py", job_block(self.ci, "actionlint"))

    def test_strict_intel_checks_outside_queue(self) -> None:
        intel = job_block(self.ci, "screenshots-macos-15-intel")
        self.assertIn("os: macos-15-intel", intel)
        self.assertIn("macos_suites: true", intel)
        self.assertIn("github.event_name != 'pull_request'", intel)

    def test_daily_arm_jobs_do_not_feed_the_queue(self) -> None:
        gate = job_block(self.ci, "ci-gate")
        self.assertIn("      - screenshots-macos-15-intel\n", gate)
        self.assertNotIn("      - screenshots-macos-15\n", gate)
        self.assertNotIn("      - screenshots-xcode-27\n", gate)
        for name in ("screenshots-macos-15", "screenshots-xcode-27"):
            lane = job_block(self.ci, name)
            self.assertIn("github.event_name == 'schedule'", lane)
            self.assertIn("github.ref == 'refs/heads/main'", lane)
            self.assertNotIn("macos_suites: true", lane)
            self.assertNotIn("github.event_name != 'pull_request'", lane)

    def test_manual_and_scheduled_runs_still_require_intel_evidence(self) -> None:
        gate = job_block(self.ci, "ci-gate")
        for output in ("ui-harness", "hosted-writes", "artifact-url"):
            self.assertIn(f"needs.screenshots-macos-15-intel.outputs.{output}", gate)
        self.assertNotIn("needs.screenshots-macos-15.outputs", gate)
        self.assertNotIn("needs.screenshots-xcode-27.outputs", gate)
        self.assertIn('check_desktop macos-15-intel "$macos_expected" "$MACOS_15_INTEL_URL"', gate)
        self.assertNotIn("check_desktop macos-15 ", gate)
        self.assertNotIn("check_desktop xcode-27", gate)
        self.assertIn("actual_count", gate)
        self.assertIn("did not pass both the UI harness", gate)

    def test_merge_gate_names_and_queue_contract_unchanged(self) -> None:
        self.assertIn("  ci:\n    name: ci\n    needs: [ci-gate]", self.ci)
        full = job_block(self.ci, "ci-full")
        self.assertIn("name: ci-full", full)
        self.assertIn("needs: [ci-gate]", full)
        self.assertIn("startsWith(github.ref, 'refs/heads/mergespan/queue/')", full)
        required = tomllib.loads(MERGE_SPAN.read_text(encoding="utf-8"))["required_checks"]
        self.assertEqual(required, ["ci-full"])

    def test_native_window_follows_capture_on_queue_only(self) -> None:
        self.assertIn(
            "      - name: Type, paste and quit in the real macOS window\n"
            "        if: inputs.macos_suites && (inputs.screenshot || github.event_name != 'push')\n",
            self.probe,
        )
        self.assertIn(
            "      - name: Run the 31 config-write cases\n        if: inputs.macos_suites\n",
            self.probe,
        )

    def test_probe_keeps_suite_input_opt_in(self) -> None:
        self.assertIn("      macos_suites:\n", self.probe)
        self.assertIn("id: ui-harness\n        if: inputs.macos_suites", self.probe)
        self.assertIn("id: isolate-writes\n        if: inputs.macos_suites", self.probe)


if __name__ == "__main__":
    unittest.main()
