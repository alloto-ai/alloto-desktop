"""Inert contract tests for the dormant desktop-macos-signing workflow.

The workflow is never dispatched or executed here. These assertions only read
the tracked YAML and pin the approved shape: two jobs, exact main-only guards
before checkout, a full-history reviewed-SHA/main-ancestry proof, a
secret-free unsigned build/upload, and a protected hosted sign job whose only
secret references are the five sealing inputs.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-macos-signing.yml"

CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
DOWNLOAD = "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093"
UPLOAD = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
OLD_COMMIT = "0a8c74bd95e721a84d4cab3c0bef606118d9ece9a831fdbaebe3e32edaf67a5f"
SECRETS = (
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_API_KEY_P8",
    "APPLE_API_KEY_ID",
    "APPLE_API_ISSUER",
)


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.build, _, self.sign = self.text.partition("\n  sign:")

    def job_blocks(self) -> dict[str, str]:
        jobs = self.text.split("\njobs:\n", 1)[1]
        names = re.findall(r"(?m)^  ([a-z][a-z0-9-]*):\s*$", jobs)
        blocks = {}
        for index, name in enumerate(names):
            start = jobs.index(f"  {name}:")
            end = jobs.index(f"  {names[index + 1]}:") if index + 1 < len(names) else len(jobs)
            blocks[name] = jobs[start:end]
        return blocks

    def test_only_workflow_dispatch_and_exact_main_inputs(self) -> None:
        on_block = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertIn("workflow_dispatch:", on_block)
        for trigger in ("pull_request:", "pull_request_target:", "push:",
                        "schedule:", "workflow_run:", "release:",
                        "repository_dispatch:", "workflow_call:"):
            self.assertNotIn(trigger, on_block)
        self.assertIn("reviewed_sha:", on_block)
        self.assertIn("arch:", on_block)
        options = re.findall(r"(?m)^ {10}- (arm64|x86_64)$", on_block)
        self.assertEqual(options[:2], ["x86_64", "arm64"])
        self.assertIn("default: x86_64", on_block)

    def test_exactly_two_jobs(self) -> None:
        self.assertEqual(set(self.job_blocks()), {"build-source", "sign"})

    def test_each_job_guards_before_any_action(self) -> None:
        for name, block in self.job_blocks().items():
            with self.subTest(job=name):
                self.assertIn('"${GITHUB_WORKFLOW:-}" = "desktop-macos-signing"', block)
                self.assertIn(
                    "alloto-ai/alloto-desktop/.github/workflows/desktop-macos-signing.yml@refs/heads/main",
                    block,
                )
                self.assertIn("GITHUB_REPOSITORY", block)
                self.assertIn("GITHUB_EVENT_NAME", block)
                self.assertIn("GITHUB_REF", block)
                self.assertIn("REVIEWED_SHA", block)
                self.assertIn("RUNNER_ARCH", block)
                self.assertLess(block.index("Guard exact workflow"),
                                block.index("uses: " + CHECKOUT))
                self.assertIn("ref: ${{ github.sha }}", block)
                self.assertIn("persist-credentials: false", block)
                self.assertIn("origin/main", block)

    def test_each_job_proves_the_reviewed_sha_is_an_ancestor_of_main(self) -> None:
        self.assertNotIn("the reviewed commit is not origin/main", self.text)
        for name, block in self.job_blocks().items():
            with self.subTest(job=name):
                self.assertIn("fetch-depth: 0", block)
                self.assertIn('[ "$REVIEWED_SHA" = "${GITHUB_SHA:-}" ]', block)
                verify = block.split(
                    "- name: Verify reviewed HEAD and prove it is an ancestor of main",
                    1,
                )[1]
                verify = verify.split("\n      - name:", 1)[0]
                self.assertIn("scripts/release/macos-signing/main_ancestry.py", verify)
                self.assertIn('--reviewed-sha "$REVIEWED_SHA"', verify)
                self.assertNotIn("origin/main^{commit}", verify)

    def test_each_job_requires_a_successful_git_status_before_an_empty_one(self) -> None:
        for name, block in self.job_blocks().items():
            with self.subTest(job=name):
                verify = block.split(
                    "- name: Verify reviewed HEAD and prove it is an ancestor of main",
                    1,
                )[1]
                verify = verify.split("\n      - name:", 1)[0]
                self.assertIn('if ! status="$(git status --porcelain 2>&1)"; then', verify)
                self.assertIn("could not read the reviewed working tree status", verify)
                self.assertIn('[ -z "$status" ]', verify)
                self.assertNotIn('test -z "$(git status --porcelain)"', verify)

    def test_build_job_is_secret_free_and_uploads_only_a_mode_preserving_tar(self) -> None:
        self.assertNotIn("secrets.", self.build)
        self.assertNotIn("environment:", self.build)
        self.assertIn("source_artifact.py pack", self.build)
        self.assertIn("unittest discover -s scripts/release/macos-signing/tests",
                      self.build)
        self.assertIn("prepare-source.py", self.build)
        self.assertIn(f"--old-commit {OLD_COMMIT}", self.build)
        self.assertNotIn("--old-commit 0a8c74b ", self.build)
        self.assertIn("--arch", self.build)
        self.assertIn("--rust-test", self.build)
        self.assertIn("prebuilt_tools.py manifest", self.build)
        self.assertIn("--source-commit", self.build)
        self.assertIn("alloto-updater-lib-tests", self.build)
        self.assertIn("cargo-packager", self.build)
        self.assertIn("uses: " + UPLOAD, self.build)
        self.assertIn("retention-days: 1", self.build)
        self.assertIn("if-no-files-found: error", self.build)
        self.assertNotIn("verify.py", self.build)

    def test_sign_job_is_protected_and_only_the_seal_step_sees_the_five_secrets(self) -> None:
        self.assertIn("environment: macos-signing", self.sign)
        self.assertEqual(self.sign.count("secrets."), len(SECRETS))
        for name in SECRETS:
            self.assertIn(f"secrets.{name}", self.sign)
        seal = self.sign.split("- name: Seal the old and new apps and probes", 1)[1]
        seal = seal.split("\n      - name:", 1)[0]
        for name in SECRETS:
            self.assertIn(name, seal)
        guard = self.sign.split("- name: Guard exact workflow", 1)[1].split("- name:", 1)[0]
        self.assertNotIn("secrets.", guard)
        download = self.sign.split("- name: Download the unsigned source artifact", 1)[1]
        download = download.split("\n      - name:", 1)[0]
        self.assertNotIn("secrets.", download)
        self.assertIn("uses: " + DOWNLOAD, self.sign)

    def test_sign_job_uses_only_system_python_and_no_compilers(self) -> None:
        self.assertIn("/usr/bin/python3", self.sign)
        for forbidden in ("cargo", "swiftc", "xcrun", "rust-toolchain",
                          "setup-python", "cache",
                          "cargo-packager", "brew", "pip install",
                          "setup-python"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.sign)
        self.assertIn("source_artifact.py extract", self.sign)
        self.assertIn("source_artifact.py verify", self.sign)

    def test_same_job_sealed_manifest_and_prebuilt_manifest_are_reused(self) -> None:
        self.assertIn('--sealed-manifest "$SEALED/sealed-manifest.json"', self.sign)
        self.assertIn('--sealed-root "$SEALED"', self.sign)
        self.assertIn('--prebuilt-tools "$TOOLS/prebuilt-tools.json"', self.sign)
        self.assertIn("sealed_sha256", self.sign)
        self.assertIn("tools=$source_root/bin", self.sign)
        for forbidden in ("prebuilt_tools.py", "write_manifest", "manifest --arch",
                          "sealed-manifest.json.tmp"):
            self.assertNotIn(forbidden, self.sign)

    def test_sign_job_runs_independent_verification_acceptance_and_the_real_trial(self) -> None:
        self.assertEqual(self.sign.count("macos-signing/verify.py"), 2)
        self.assertIn("macos-signing/accept-key.py", self.sign)
        self.assertIn("macos_hosted_archive_trial.py", self.sign)
        self.assertIn("--sealed-sha256", self.sign)
        self.assertIn("--signing-scratch", self.sign)
        self.assertIn("acceptance_report.py", self.sign)

    def test_final_job_validates_the_redacted_acceptance_verdict(self) -> None:
        self.assertIn('--verdict "$RUNNER_TEMP/acceptance-verdict.json"', self.sign)
        final = self.sign.split("- name: Fail closed unless every independent proof passed", 1)[1]
        self.assertIn("--check-verdict", final)
        self.assertIn("acceptance-verdict.json", final)
        self.assertIn("fail ", final)

    def test_no_signed_upload_release_deployment_or_dispatch(self) -> None:
        for forbidden in ("uses: " + UPLOAD, "gh workflow run", "gh release",
                          "deploy", "release:", "pull_request_target"):
            self.assertNotIn(forbidden, self.sign)
        self.assertNotIn("environment:", self.build)
        self.assertNotIn("github.event.inputs", self.text)
        self.assertIn("github.sha", self.text)


if __name__ == "__main__":
    unittest.main()