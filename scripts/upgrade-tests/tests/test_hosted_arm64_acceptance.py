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

HERE = Path(__file__).resolve().parent
OVERLAY = HERE.parent / "macos-overlay"
REPO_ROOT = HERE.parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-hosted-arm64-acceptance.yml"
sys.path.insert(0, str(OVERLAY))

import hosted_key_settings as keyed  # noqa: E402
import hosted_pair as pair  # noqa: E402


class FeatureParsingTests(unittest.TestCase):
    def test_package_feature_path_is_accepted(self) -> None:
        self.assertEqual(pair.parse_features("alloto-desktop/test-endpoint"),
                         ["alloto-desktop/test-endpoint"])
        self.assertEqual(pair.parse_features("a b,c"), ["a", "b", "c"])
        self.assertEqual(pair.parse_features(""), [])

    def test_duplicates_and_invalid_names_are_refused(self) -> None:
        for value in ("a a", "a;b", "a/", "/b", "a/b/c"):
            with self.subTest(value=value):
                with self.assertRaises(SystemExit):
                    pair.parse_features(value)


class BundleTests(unittest.TestCase):
    def test_info_plist_is_the_fixed_native_identity(self) -> None:
        info = pair.info_plist("0.1.1")
        self.assertEqual(info["CFBundleIdentifier"], "ai.alloto.desktop")
        self.assertEqual(info["CFBundleExecutable"], "alloto-desktop")
        self.assertEqual(info["CFBundleShortVersionString"], "0.1.1")
        self.assertEqual(info["CFBundleVersion"], "0.1.1")
        self.assertEqual(info["LSMinimumSystemVersion"], "12.0")
        self.assertEqual(info["CFBundlePackageType"], "APPL")

    def test_distinct_pair_validation(self) -> None:
        old = {"commit": "a" * 40, "version": "0.1.0", "app_executable_sha256": "1" * 64}
        new = {"commit": "b" * 40, "version": "0.1.1", "app_executable_sha256": "2" * 64}
        pair.validate_distinct(old, new)
        for changed in (
            {"commit": old["commit"]},
            {"version": old["version"]},
            {"app_executable_sha256": old["app_executable_sha256"]},
        ):
            with self.subTest(changed=changed), self.assertRaises(SystemExit):
                pair.validate_distinct(old, {**new, **changed})


class PreferencesTests(unittest.TestCase):
    def _payload(self) -> str:
        return "\n".join([
            "version = 1",
            "language = system",
            "sync_new_models = false",
            "auto_update = false",
            "remember_key = true",
            "selected_model =",
            "target_scope =",
            "",
        ])

    def test_payload_parses_only_the_approved_keys(self) -> None:
        values = keyed.parse_preferences_payload(self._payload())
        self.assertEqual(values["version"], 1)
        self.assertEqual(values["language"], "system")
        self.assertTrue(values["remember_key"])
        self.assertFalse(values["auto_update"])
        self.assertEqual(values["selected_model"], "")

    def test_payload_refuses_missing_and_unknown_keys(self) -> None:
        with self.assertRaises(keyed.HostedError):
            keyed.parse_preferences_payload(self._payload().replace("remember_key = true\n", ""))
        with self.assertRaises(keyed.HostedError):
            keyed.parse_preferences_payload(self._payload() + "unexpected = yes\n")
        with self.assertRaises(keyed.HostedError):
            keyed.parse_preferences_payload(self._payload().replace("false", "maybe"))

    def test_read_preferences_file_records_mode_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "preferences"
            path.write_text(self._payload(), encoding="utf-8")
            path.chmod(0o600)
            record = keyed.read_preferences_file(path, "unit")
            self.assertIsNotNone(record)
            self.assertEqual(record["mode"], "0600")
            self.assertEqual(record["values"]["version"], 1)
            self.assertTrue(record["values"]["remember_key"])
            self.assertEqual(len(record["sha256"]), 64)

    def test_read_preferences_file_refuses_other_access_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "preferences"
            path.write_text(self._payload(), encoding="utf-8")
            path.chmod(0o644)
            with self.assertRaises(keyed.HostedError):
                keyed.read_preferences_file(path, "unit")
            path.chmod(0o600)
            link = Path(root) / "link"
            link.symlink_to(path)
            with self.assertRaises(keyed.HostedError):
                keyed.read_preferences_file(link, "unit")

    def test_absent_file_is_not_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            self.assertIsNone(keyed.read_preferences_file(Path(root) / "missing", "unit"))


class ClassificationTests(unittest.TestCase):
    def test_startup_markers_are_separate(self) -> None:
        self.assertEqual(keyed.classify_startup_status(
            ["The saved key was read from the system store and is available for this run."]
        )["classification"], "silent")
        self.assertEqual(keyed.classify_startup_status(
            ["No Alloto key is stored. You can enter one and save it."]
        )["classification"], "missing")
        self.assertEqual(keyed.classify_startup_status(
            ["Reading the saved key needs one more step in the operating system. "
             "Choose Load saved key to retry, or enter the key again."]
        )["classification"], "authorization-needed")
        self.assertEqual(keyed.classify_startup_status(
            ["已从系统凭据读取已保存的 Key，本次运行可以使用。"]
        )["classification"], "silent")
        self.assertEqual(keyed.classify_startup_status(
            ["系统凭据中没有 Alloto 的 Key。输入后可以保存。"]
        )["classification"], "missing")
        self.assertEqual(keyed.classify_startup_status(
            ["读取已保存的 Key 还需要你在系统中完成一步操作。"]
        )["classification"], "authorization-needed")
        self.assertEqual(keyed.classify_startup_status(["Settings"])["classification"],
                         "not-observed")

    def test_test_and_save_progress_are_classified_without_claims(self) -> None:
        self.assertEqual(keyed.classify_test_status(
            ["Validated successfully; 1 models returned."])["classification"], "validated")
        self.assertEqual(keyed.classify_test_status(["Key test failed"])["classification"],
                         "failed")
        self.assertEqual(keyed.classify_test_status(["Settings"])["classification"],
                         "not-observed")
        self.assertEqual(keyed.classify_save_status(
            ["Saved to the system credential; the masked retry draft was cleared."]
        )["classification"], "saved")
        self.assertEqual(keyed.classify_save_status(
            ["Moved into this run and the input draft was cleared; after a restart you "
             "must re-enter it, and nothing was persisted."]
        )["classification"], "session-only")
        self.assertEqual(keyed.classify_save_status(["Settings"])["classification"],
                         "not-observed")

    def test_remember_plan_requests_true_without_mutating_the_committed_plan(self) -> None:
        committed = json.loads((OVERLAY / "preferences-plan.json").read_text(encoding="utf-8"))
        updated = keyed.remember_plan(committed)
        self.assertTrue(updated["remember_choice"]["value"])
        self.assertFalse(committed["remember_choice"]["value"])
        self.assertEqual(updated["remember_choice"]["row_labels"],
                         committed["remember_choice"]["row_labels"])

    def test_loopback_profile_allows_exactly_one_literal_port(self) -> None:
        profile = keyed.loopback_profile(43123)
        self.assertIn("(deny network*)", profile)
        self.assertIn('(allow network-outbound (remote ip "localhost:43123"))', profile)
        self.assertNotIn("localhost:*", profile)
        with self.assertRaises(keyed.HostedError):
            keyed.loopback_profile(0)


class NoAutomationTests(unittest.TestCase):
    def test_key_settings_never_edits_tcc_or_drives_a_dialog(self) -> None:
        text = (OVERLAY / "hosted_key_settings.py").read_text(encoding="utf-8")
        for forbidden in ("osascript", "tccutil", "System Settings",
                          "System Events", "killall", "delete-generic-password",
                          '"-w"'):
            self.assertNotIn(forbidden, text)
        self.assertIn("find-generic-password", text)
        self.assertIn("authorization-needed", text)
        self.assertIn('"settings_retention"', text)
        self.assertIn('"key_retention"', text)

    def test_pair_script_only_builds(self) -> None:
        text = (OVERLAY / "hosted_pair.py").read_text(encoding="utf-8")
        self.assertNotIn("hdiutil attach", text)
        self.assertNotIn("subprocess.Popen", text)
        self.assertNotIn("gh release", text)


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_manual_read_only_without_uploads_or_secrets(self) -> None:
        self.assertRegex(self.text, r"(?m)^on:\n  workflow_dispatch:\n")
        self.assertNotRegex(self.text, r"(?m)^  (pull_request|pull_request_target|push|schedule):")
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertIn("runs-on: macos-15", self.text)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("environment:", self.text)
        self.assertNotIn("actions/upload-artifact", self.text)
        self.assertNotRegex(self.text, r"runs-on:\s*self-hosted")
        self.assertNotRegex(self.text, r"runs-on:\s*\S*xlarge")
        for forbidden in ("gh release", "aws s3", "r2.cloudflarestorage", "notarize"):
            self.assertNotIn(forbidden, self.text)

    def test_guard_is_first_and_reviewed_sha_must_match_dispatch(self) -> None:
        steps = self.text.split("    steps:\n", 1)[1]
        first = re.search(r"(?m)^\s*- name: (.+)$", steps)
        self.assertIsNotNone(first)
        self.assertEqual(first.group(1),
                         "Guard exact workflow, repository, main dispatch, and reviewed SHA")
        guard = self.text.index(
            "- name: Guard exact workflow, repository, main dispatch, and reviewed SHA")
        checkout_index = self.text.index("- name: Checkout the reviewed commit and full tracked history")
        verify = self.text.index("- name: Verify checked-out HEAD is the reviewed commit")
        self.assertLess(guard, checkout_index)
        self.assertLess(checkout_index, verify)
        for exact in (
            '= "desktop-hosted-arm64-acceptance"',
            '= "alloto-ai/alloto-desktop/.github/workflows/'
            'desktop-hosted-arm64-acceptance.yml@refs/heads/main"',
            '= "alloto-ai/alloto-desktop"',
            '= "workflow_dispatch"',
            '= "refs/heads/main"',
        ):
            self.assertIn(exact, self.text)
        self.assertIn("reviewed_sha:", self.text)
        self.assertIn("required: true", self.text)
        self.assertIn("*[!0-9a-f]*", self.text)
        self.assertIn("ref: ${{ github.sha }}", self.text)
        self.assertIn("fetch-depth: 0", self.text)
        self.assertIn("git rev-parse --verify 'HEAD^{commit}'", self.text)
        self.assertIn("git status --porcelain", self.text)

    def test_guard_accepts_only_the_matching_lowercase_hex(self) -> None:
        guard = self.text.split("id: guard\n", 1)[1].split("\n      - name:", 1)[0]
        script = textwrap.dedent(guard.split("run: |\n", 1)[1])
        sha1 = "a1" * 20
        sha256 = "b2" * 32
        env = dict(os.environ, LC_ALL="C",
                   GITHUB_WORKFLOW="desktop-hosted-arm64-acceptance",
                   GITHUB_REPOSITORY="alloto-ai/alloto-desktop",
                   GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_REF="refs/heads/main",
                   GITHUB_WORKFLOW_REF="alloto-ai/alloto-desktop/.github/workflows/"
                                         "desktop-hosted-arm64-acceptance.yml@refs/heads/main")
        for reviewed, dispatched, valid in (
            (sha1, sha1, True),
            (sha256, sha256, True),
            (sha1, "c3" * 20, False),
            (sha1, "", False),
            ("a1" * 19, "a1" * 19, False),
            (sha1.upper(), sha1.upper(), False),
            ("g1" * 20, "g1" * 20, False),
            (sha1[:-1] + "\n", sha1[:-1] + "\n", False),
        ):
            with self.subTest(reviewed=reviewed, dispatched=dispatched):
                completed = subprocess.run(["bash", "-c", script], capture_output=True,
                                           text=True,
                                           env=dict(env, REVIEWED_SHA=reviewed,
                                                    GITHUB_SHA=dispatched))
                self.assertEqual(completed.returncode == 0, valid,
                                 completed.stdout + completed.stderr)

    def test_commands_and_separate_summary_sections_are_present(self) -> None:
        self.assertIn("hosted_pair.py", self.text)
        self.assertIn("hosted_key_settings.py", self.text)
        self.assertIn("hosted_key_settings.py --summary", self.text)
        self.assertIn("--features alloto-desktop/test-endpoint", self.text)
        self.assertIn("ALLOTO_TEST_ENDPOINT_PORT", self.text)
        report = {
            "result": "pending-key-save",
            "gui_input": {"input_trust": {"trusted": False},
                          "paste": {"draft_observed": True},
                          "test": {"result": {"classification": "failed"}},
                          "save": {"classification": "not-attempted"}},
            "settings_retention": {"write_observed": True, "overlay_observed": True},
            "key_retention": {
                "same_build_reopen": {"classification": "missing"},
                "same_path_overlay": {"classification": "missing"},
                "silent": "not-observed", "missing": ["same_build_reopen"],
                "authorization-needed": "not-observed", "key_saved": False,
            },
            "test_endpoint": {"contract": "ALLOTO_TEST_ENDPOINT_PORT",
                              "port": 1234, "requests": []},
        }
        summary = "\n".join(keyed.format_summary(report))
        for outcome in ("same_build_reopen", "same_path_overlay"):
            self.assertIn(outcome, summary)
        for classification in ("silent", "missing", "authorization-needed"):
            self.assertIn(classification, summary)
        self.assertIn("session-only", self.text)
        self.assertIn("session-only credential success is never reported as persistence",
                      self.text)


if __name__ == "__main__":
    unittest.main()
