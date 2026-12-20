from __future__ import annotations

import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-upgrade.yml"


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_only_workflow_dispatch_trigger(self) -> None:
        on_block = self.text.split("on:", 1)[1].split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", on_block)
        for trigger in (
            "pull_request:",
            "pull_request_target:",
            "push:",
            "schedule:",
            "workflow_run:",
            "release:",
            "repository_dispatch:",
        ):
            self.assertNotIn(trigger, on_block)

    def test_no_secrets_environment_or_artifact_upload(self) -> None:
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("environment:", self.text)
        self.assertNotIn("actions/upload-artifact", self.text)
        self.assertNotIn("permissions: write", self.text)
        self.assertNotRegex(self.text, r"(?m)^\s*permissions:\s*\{\s*\}")

    def test_read_only_permissions_and_persisted_credentials_disabled(self) -> None:
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("persist-credentials: false", self.text)

    def test_only_hosted_runner_labels(self) -> None:
        allowed = {"ubuntu-24.04", "macos-15", "macos-15-intel", "windows-2022", "windows-11-arm"}
        labels = set(re.findall(r"(?m)^\s*(?:-\s*)?os:\s*([A-Za-z0-9._-]+)\s*$", self.text))
        labels.add("ubuntu-24.04")
        self.assertTrue(labels.issubset(allowed), labels - allowed)
        for label in ("macos-15", "macos-15-intel", "windows-2022", "windows-11-arm"):
            self.assertIn(f"os: {label}", self.text)
        self.assertNotIn("runs-on: self-hosted", self.text)
        self.assertNotRegex(self.text, r"runs-on:\s*\S*xlarge")

    def test_no_dispatch_supplied_ref_url_or_path(self) -> None:
        self.assertNotRegex(self.text, r"(?m)^\s*ref:\s*\S")
        self.assertNotIn("github.event.inputs", self.text)
        self.assertNotIn("head_ref", self.text)
        self.assertNotIn("pull_request.head", self.text)
        expressions = re.findall(r"inputs\.([A-Za-z0-9_]+)", self.text)
        self.assertTrue(expressions)
        self.assertEqual(set(expressions), {"build_two_versions"})

    def test_build_is_opt_in_and_does_not_publish(self) -> None:
        self.assertIn("build_two_versions:", self.text)
        self.assertIn("default: false", self.text)
        self.assertIn("if: ${{ inputs.build_two_versions }}", self.text)
        for forbidden in ("sudo", "dl.alloto.ai", "api.alloto", "actions/create-release", "notarize"):
            self.assertNotIn(forbidden, self.text)
        self.assertNotRegex(self.text, r"(?m)^\s*release:\s*$")
        self.assertIn("fetch-depth: 0", self.text)

    def test_run_roots_use_the_harness_prefix(self) -> None:
        self.assertNotIn("alloto-upgrade-build-", self.text)
        self.assertIn("alloto-upgrade-v-build-", self.text)
        self.assertIn("alloto-upgrade-v-", self.text)

    def test_harness_and_builder_commands_are_present(self) -> None:
        self.assertIn("python3 scripts/upgrade-tests/upgrade_matrix.py validate", self.text)
        self.assertIn("python3 -m unittest discover -s scripts/upgrade-tests/tests", self.text)
        self.assertIn("build_two_versions.py", self.text)
        self.assertIn("--github-summary", self.text)


if __name__ == "__main__":
    unittest.main()
