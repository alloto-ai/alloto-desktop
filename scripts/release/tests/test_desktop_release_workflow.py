"""Static contract checks for the formal desktop release workflow.

These tests read the workflow text only. They do not dispatch a workflow, call
GitHub, sign, publish, upload, or touch a secret.
"""

from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-release.yml"


def section(text: str, name: str) -> str:
    marker = f"\n  {name}:\n"
    start = text.index(marker) + len(marker)
    candidates = [
        text.index(f"\n  {other}:\n", start)
        for other in ("preflight", "native", "macos-seal", "publish")
        if f"\n  {other}:\n" in text[start:] and text.index(f"\n  {other}:\n", start) > start
    ]
    end = min(candidates) if candidates else len(text)
    return text[start:end]


class DesktopReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def test_only_tag_push_and_manual_triggers(self):
        self.assertIn("\non:\n  push:\n    tags:\n      - \"v*\"\n  workflow_dispatch:\n", self.text)
        self.assertNotIn("pull_request:", self.text)
        self.assertNotIn("schedule:", self.text)
        self.assertNotIn("release:\n    types:", self.text)

    def test_serialized_queue_never_cancels(self):
        self.assertIn("concurrency:\n  group: desktop-release\n  cancel-in-progress: false\n  queue: max", self.text)

    def test_exactly_one_environment_of_each_kind(self):
        self.assertEqual(self.text.count("environment: release"), 1)
        self.assertEqual(self.text.count("environment: macos-signing"), 1)
        self.assertIn("environment: release", section(self.text, "publish"))
        self.assertNotIn("environment: release", section(self.text, "macos-seal"))

    def test_sealer_uses_the_single_version_contract_once(self):
        seal = section(self.text, "macos-seal")
        self.assertIn("seal.py \\\n            --single-version \"$VERSION\"", seal)
        self.assertIn("--source \"$SOURCE\"", seal)
        self.assertIn("--out \"$SEALED\"", seal)
        self.assertIn("--scratch \"$SCRATCH\"", seal)
        self.assertNotIn("mkdir -p \"$SEALED\"", seal)
        self.assertIn("trap cleanup EXIT", seal)

    def test_manual_rehearsal_uses_the_existing_generator_unchanged(self):
        seal = section(self.text, "macos-seal")
        self.assertIn("rehearse-release.py", seal)
        self.assertIn("--downloads-out", seal)
        self.assertIn("--downloads-check", seal)
        self.assertIn("if [ \"$IS_RELEASE\" != \"true\" ]; then", seal)

    def test_signed_upload_is_tag_only_and_short_lived(self):
        seal = section(self.text, "macos-seal")
        upload = seal[seal.index("Transfer only the verified signed installers"):]
        upload_only = upload.split("Remove every temporary signed file", 1)[0]
        self.assertIn("if: needs.preflight.outputs.is_release == 'true'", upload_only)
        self.assertIn("retention-days: 1", upload_only)
        self.assertNotIn("alloto-sealed", upload_only)

    def test_publish_uses_the_sibling_helper_and_all_four_stage(self):
        publish = section(self.text, "publish")
        self.assertIn("publish-desktop.py", publish)
        self.assertIn("--stage \"$STAGE\"", publish)
        self.assertIn("--tag \"$TAG\"", publish)
        self.assertIn("--commit \"$SHA\"", publish)
        self.assertIn("--signer \"$SIGNER\"", publish)
        self.assertIn("verify-stage", publish)
        self.assertIn("alloto-update-sign", publish)

    def test_publish_secrets_are_only_in_the_publish_job(self):
        jobs = {
            name: section(self.text, name)
            for name in ("preflight", "native", "macos-seal", "publish")
        }
        for name in ("preflight", "native", "macos-seal"):
            self.assertNotIn("secrets.R2_", jobs[name])
            self.assertNotIn("secrets.UPDATE_SIGNING_KEY", jobs[name])
        self.assertIn("secrets.R2_ACCESS_KEY_ID", jobs["publish"])
        self.assertIn("secrets.R2_SECRET_ACCESS_KEY", jobs["publish"])
        self.assertIn("secrets.UPDATE_SIGNING_KEY", jobs["publish"])
        self.assertIn("vars.R2_BUCKET", jobs["publish"])

    def test_apple_secrets_are_scoped_to_the_seal_step_only(self):
        seal = section(self.text, "macos-seal")
        before, after = seal.split("Seal both thin slices", 1)
        sealed_step, tail = after.split("Transfer only the verified signed installers", 1)
        self.assertNotIn("secrets.APPLE_", before)
        self.assertIn("secrets.APPLE_CERTIFICATE", sealed_step)
        self.assertNotIn("secrets.APPLE_", tail)

    def test_artifact_resolution_uses_the_api_and_highest_attempt(self):
        seal = section(self.text, "macos-seal")
        self.assertIn("desktop-release-inputs.py select", seal)
        self.assertIn("--prefix desktop-native", seal)
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", seal)
        publish = section(self.text, "publish")
        self.assertIn("--prefix desktop-release-stage", publish)

    def test_no_live_release_action_is_hidden_in_the_file(self):
        self.assertNotIn("gh release create", self.text)
        self.assertNotIn("git tag", self.text)
        self.assertNotIn("git push", self.text)
        self.assertNotIn("workflow_dispatch:", section(self.text, "publish"))

    def test_rehearsal_does_not_upload_signed_output(self):
        seal = section(self.text, "macos-seal")
        before_upload, upload = seal.split("Transfer only the verified signed installers", 1)
        cleanup = upload.split("Remove every temporary signed file", 1)[1]
        self.assertNotIn("actions/upload-artifact", before_upload)
        self.assertIn("rm -rf", cleanup)
        self.assertIn("always()", cleanup)

    def test_actionlint_config_is_file_scoped_to_the_stale_queue_syntax_only(self):
        config = (REPO_ROOT / ".github" / "actionlint.yaml").read_text(encoding="utf-8")
        self.assertIn("actionlint 1.7.12", config)
        self.assertIn("/actions/using-jobs/using-concurrency", config)
        self.assertIn("  .github/workflows/desktop-release.yml:\n", config)
        self.assertEqual(config.count("ignore:"), 1)
        self.assertNotIn("**", config)
        self.assertIn(r'unexpected key "queue" for "concurrency" section', config)

    def test_required_action_pins_match_repo_convention(self):
        # The repository masks the action owner names, so pin the exact SHAs.
        for pin in ("3d3c42e5aac5ba805825da76410c181273ba90b1",
                    "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
                    "6323deb102c322ba6fcbdcafc7e3dddab59af2b6",
                    "ea165f8d65b6e75b540449e92b4886f43607fa02",
                    "d3f86a106a0bac45b974a628896c90dbdf5c8093"):
            self.assertIn(pin, self.text)


if __name__ == "__main__":
    unittest.main()
