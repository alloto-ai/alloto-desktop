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

import hosted_settings as settings  # noqa: E402

REAL_PLAN = json.loads((OVERLAY / "preferences-plan.json").read_text(encoding="utf-8"))


def sample_manifest() -> dict:
    return {
        "kind": "alloto-macos-overlay-inputs",
        "schema": 1,
        "preferences": REAL_PLAN,
        "preferences_plan_sha256": "a" * 64,
        "old": {
            "commit": "b" * 64,
            "version": "0.1.0",
            "dmg": "Alloto-old-0.1.0-bbbbbbbbbbbb-aarch64.dmg",
            "dmg_sha256": "1" * 64,
            "app_executable_sha256": "2" * 64,
            "preferences_support": REAL_PLAN["support"],
        },
        "new": {
            "commit": "c" * 64,
            "version": "0.1.1",
            "dmg": "Alloto-new-0.1.1-cccccccccccc-aarch64.dmg",
            "dmg_sha256": "3" * 64,
            "app_executable_sha256": "4" * 64,
            "preferences_support": REAL_PLAN["support"],
        },
    }


class ManifestValidationTests(unittest.TestCase):
    def test_a_valid_tracked_pair_is_accepted(self) -> None:
        settings.validate_manifest(sample_manifest())

    def test_kind_and_schema_are_enforced(self) -> None:
        bad = sample_manifest()
        bad["kind"] = "alloto-macos-hosted-pair-inputs"
        with self.assertRaises(settings.HostedError):
            settings.validate_manifest(bad)
        bad = sample_manifest()
        bad["schema"] = 2
        with self.assertRaises(settings.HostedError):
            settings.validate_manifest(bad)

    def test_the_pair_must_be_distinct(self) -> None:
        bad = sample_manifest()
        bad["new"]["commit"] = bad["old"]["commit"]
        with self.assertRaises(settings.HostedError):
            settings.validate_manifest(bad)
        bad = sample_manifest()
        bad["new"]["version"] = bad["old"]["version"]
        with self.assertRaises(settings.HostedError):
            settings.validate_manifest(bad)
        bad = sample_manifest()
        bad["new"]["dmg_sha256"] = bad["old"]["dmg_sha256"]
        with self.assertRaises(settings.HostedError):
            settings.validate_manifest(bad)

    def test_only_full_lowercase_digests_and_commits_are_accepted(self) -> None:
        for side, key, value in (
            ("old", "commit", "A" * 64),
            ("old", "commit", "b" * 39),
            ("old", "dmg_sha256", "1" * 63),
            ("new", "app_executable_sha256", "Z" * 64),
        ):
            with self.subTest(side=side, key=key):
                bad = sample_manifest()
                bad[side][key] = value
                with self.assertRaises(settings.HostedError):
                    settings.validate_manifest(bad)

    def test_the_dmg_name_must_be_a_plain_filename(self) -> None:
        for name in ("../Alloto.dmg", "/tmp/Alloto.dmg", "", "a/b.dmg"):
            with self.subTest(name=name):
                bad = sample_manifest()
                bad["old"]["dmg"] = name
                with self.assertRaises(settings.HostedError):
                    settings.validate_manifest(bad)

    def test_both_sides_must_declare_the_plans_preferences_support(self) -> None:
        bad = sample_manifest()
        bad["new"]["preferences_support"] = "some-other-contract"
        with self.assertRaises(settings.HostedError):
            settings.validate_manifest(bad)
        bad = sample_manifest()
        bad["preferences"] = None
        with self.assertRaises(settings.HostedError):
            settings.validate_manifest(bad)


class PreferencesTests(unittest.TestCase):
    def _payload(self, language: str = "system") -> str:
        return "\n".join([
            "version = 1",
            f"language = {language}",
            "sync_new_models = false",
            "auto_update = false",
            "remember_key = true",
            "selected_model =",
            "target_scope =",
            "",
        ])

    def test_payload_parses_only_the_approved_keys(self) -> None:
        values = settings.parse_preferences_payload(self._payload("chinese"))
        self.assertEqual(values["version"], 1)
        self.assertEqual(values["language"], "chinese")
        self.assertTrue(values["remember_key"])
        self.assertFalse(values["auto_update"])
        self.assertEqual(values["selected_model"], "")

    def test_payload_refuses_missing_unknown_and_bad_values(self) -> None:
        with self.assertRaises(settings.HostedError):
            settings.parse_preferences_payload(self._payload().replace("remember_key = true\n", ""))
        with self.assertRaises(settings.HostedError):
            settings.parse_preferences_payload(self._payload() + "unexpected = yes\n")
        with self.assertRaises(settings.HostedError):
            settings.parse_preferences_payload(self._payload().replace("false", "maybe"))
        with self.assertRaises(settings.HostedError):
            settings.parse_preferences_payload(self._payload("klingon"))

    def test_read_preferences_file_records_mode_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "preferences"
            path.write_text(self._payload("chinese"), encoding="utf-8")
            path.chmod(0o600)
            record = settings.read_preferences_file(path, "unit")
            self.assertIsNotNone(record)
            self.assertEqual(record["mode"], "0600")
            self.assertEqual(record["values"]["language"], "chinese")
            self.assertEqual(len(record["sha256"]), 64)

    def test_read_preferences_file_refuses_other_access_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "preferences"
            path.write_text(self._payload(), encoding="utf-8")
            path.chmod(0o644)
            with self.assertRaises(settings.HostedError):
                settings.read_preferences_file(path, "unit")
            path.chmod(0o600)
            link = Path(root) / "link"
            link.symlink_to(path)
            with self.assertRaises(settings.HostedError):
                settings.read_preferences_file(link, "unit")

    def test_absent_file_is_not_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            self.assertIsNone(settings.read_preferences_file(Path(root) / "missing", "unit"))


class ReportingTests(unittest.TestCase):
    def test_the_network_profile_denies_every_destination(self) -> None:
        profile = settings.network_deny_profile()
        self.assertIn("(deny network*)", profile)
        self.assertIn("(allow default)", profile)
        self.assertNotIn("allow network", profile)

    def test_the_summary_keeps_settings_and_key_separate(self) -> None:
        report = {
            "result": "pending-input",
            "install": {"old": {"verified": True}, "new": {"verified": True, "same_path": True}},
            "settings": {
                "changed": True,
                "visible_value": "chinese",
                "old_reopen_digest_unchanged": True,
                "overlay_digest_unchanged": True,
                "new_reopen_digest_unchanged": True,
            },
        }
        summary = "\n".join(settings.format_summary(report))
        self.assertIn("result: pending-input", summary)
        self.assertIn("installed executable verified: True", summary)
        self.assertIn("installed at the same path: True", summary)
        self.assertIn("visible value: chinese", summary)
        self.assertIn("after old quit/reopen unchanged: True", summary)
        self.assertIn("after same-path overlay unchanged: True", summary)
        self.assertIn("after new quit/reopen unchanged: True", summary)
        self.assertIn("Key: not attempted", summary)
        self.assertNotIn("key_saved", summary)


class HostedInputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.trial = settings.HostedSettingsTrial.__new__(settings.HostedSettingsTrial)
        self.bounds = {"pid": 123, "number": 42, "x": 10, "y": 20, "width": 800, "height": 600}
        self.screenshot = {"window_number": 42, "window_bounds": self.bounds,
                           "width": 1600, "height": 1200}
        self.entry = {"text": "Settings", "x": 100, "y": 60, "width": 40, "height": 20}
        self.trial.input_helper = OVERLAY / "macos-input.swift"
        self.trial.hosted_input_helper = OVERLAY / "macos-hosted-input.swift"
        self.trial.foreground_helper = OVERLAY / "macos-window-foreground.swift"
        self.trial.expected_windows = {123: 42}
        self.trial.input_captures = {}
        self.trial.gui_bounds = lambda pid: (self.bounds, "")
        self.trial.gui_screenshot = lambda pid, label: self.screenshot
        self.trial.log = lambda *args, **kwargs: None
        self.trial.gui_swift = self.inert_swift
        self.guarded_calls = []
        self.posts = []
        self.guarded_exit = 0

    def inert_swift(self, helper, *args, timeout):
        if helper == self.trial.hosted_input_helper:
            self.guarded_calls.append(args)
            if self.guarded_exit:
                return subprocess.CompletedProcess(args, self.guarded_exit, "", "proof unavailable")
            self.posts.append((helper.name, args[0]))
        elif args[0] in {"click", "scroll"}:
            self.posts.append((helper.name, args[0]))
        return subprocess.CompletedProcess(args, 0, "42 123 800 600 foreground=true", "")

    def test_click_refuses_capture_id_mismatch_before_calling_poster(self) -> None:
        self.screenshot["window_number"] = 43
        with self.assertRaises(settings.PendingInput):
            self.trial.gui_click(self.entry, self.bounds, self.screenshot, "nav")
        self.assertEqual(self.guarded_calls, [])
        self.assertEqual(self.posts, [])

    def test_click_refuses_replacement_window_even_with_matching_capture(self) -> None:
        self.bounds["number"] = self.screenshot["window_number"] = 43
        with self.assertRaises(settings.PendingInput):
            self.trial.gui_click(self.entry, self.bounds, self.screenshot, "nav")
        self.assertEqual(self.guarded_calls, [])
        self.assertEqual(self.posts, [])

    def test_first_scroll_uses_captured_window_without_a_focus_click(self) -> None:
        self.trial.gui_scroll(123, 30)
        self.assertEqual(self.posts, [("macos-hosted-input.swift", "scroll")])
        self.assertEqual(self.guarded_calls, [
            ("scroll", "123", "42", "10", "20", "800", "600", "410.0", "320.0", "30"),
        ])

    def test_failed_guard_is_pending_without_any_legacy_fallback(self) -> None:
        self.guarded_exit = 3
        for action in (
            lambda: self.trial.gui_click(self.entry, self.bounds, self.screenshot, "nav"),
            lambda: self.trial.gui_scroll(123, 30),
        ):
            with self.subTest(action=action), self.assertRaises(settings.PendingInput):
                action()
        self.assertEqual(self.posts, [])
        self.assertEqual(self.guarded_calls[0],
                         ("click", "123", "42", "10", "20", "800", "600", "70.0", "55.0"))
        self.assertEqual([call[0] for call in self.guarded_calls], ["click", "scroll"])

    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS Swift SDK")
    def test_native_guard_never_posts_without_an_exact_unobstructed_hit(self) -> None:
        helper = OVERLAY / "macos-hosted-input.swift"
        self.assertTrue(helper.is_file(), "hosted input has no in-process window guard")
        fixture = HERE / "hosted-input-fixtures.swift"
        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / "input-fixtures.swift"
            source.write_text(helper.read_text() + "\n" + fixture.read_text(), encoding="utf-8")
            completed = subprocess.run(
                ["/usr/bin/xcrun", "swift", "-D", "HOSTED_INPUT_FIXTURES", str(source)],
                capture_output=True, text=True, timeout=60,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("inert input fixtures passed", completed.stdout)


class NoForbiddenActionTests(unittest.TestCase):
    def test_the_settings_driver_has_no_key_loopback_or_global_actions(self) -> None:
        text = (OVERLAY / "hosted_settings.py").read_text(encoding="utf-8")
        for forbidden in (
            "osascript", "tccutil", "System Settings", "System Events", "killall",
            "delete-generic-password", "find-generic-password", "security",
            "loopback_server", "127.0.0.1", "test-endpoint", "ALLOTO_TEST_ENDPOINT_PORT",
            "pbcopy", "pbpaste", "cmd-q", "pkill", "kill(-1",
        ):
            self.assertNotIn(forbidden, text, forbidden)
        self.assertIn("foreground=true", text)
        self.assertIn("pending-input", text)
        self.assertIn("terminate", text)
        self.assertIn("PID-scoped", text)
        self.assertIn("settings_retention", text)

    def test_the_unsafe_key_and_bundle_paths_are_gone(self) -> None:
        self.assertFalse((OVERLAY / "hosted_pair.py").exists())
        self.assertFalse((OVERLAY / "hosted_key_settings.py").exists())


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
        for forbidden in ("gh release", "aws s3", "r2.cloudflarestorage", "notarize",
                          "loopback_server", "127.0.0.1", "test-endpoint",
                          "ALLOTO_TEST_ENDPOINT_PORT", "hosted_pair.py",
                          "hosted_key_settings.py"):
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

    def test_the_job_builds_real_dmgs_with_the_trusted_inputs(self) -> None:
        self.assertIn("build_pair.py", self.text)
        self.assertIn("--preferences-plan scripts/upgrade-tests/macos-overlay/preferences-plan.json",
                      self.text)
        self.assertIn("--old-commit 0a8c74b", self.text)
        self.assertIn("--old-version 0.1.0", self.text)
        self.assertIn('--new-commit "$REVIEWED_SHA"', self.text)
        self.assertIn("--new-version 0.1.1", self.text)
        self.assertIn("cargo install cargo-packager --version =0.11.8 --locked", self.text)
        self.assertIn("hosted_settings.py", self.text)
        self.assertIn("hosted_settings.py --summary", self.text)
        # No test-only Cargo feature may be compiled into the default pair.
        self.assertNotIn("--features", self.text)

    def test_the_always_summary_never_claims_from_a_failed_step(self) -> None:
        tail = self.text.split("Record the separate outcome", 1)[1]
        self.assertIn("Not attempted", tail)
        self.assertIn("No Settings retention result is claimed", tail)
        self.assertIn("Key is out of scope", tail)
        self.assertIn("No TCC setting was edited", tail)


class LaneSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_the_manual_lane_choice_defaults_to_the_settings_trial(self) -> None:
        inputs = self.text.split("    inputs:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertIn("      lane:\n", inputs)
        self.assertIn("        required: true\n        default: settings\n", inputs)
        self.assertIn("        type: choice\n", inputs)
        self.assertIn("          - settings\n", inputs)
        self.assertIn("          - signed-archive\n", inputs)

    def test_exactly_one_lane_job_can_run(self) -> None:
        self.assertIn("if: inputs.lane != 'signed-archive'", self.text)
        self.assertIn("if: inputs.lane == 'signed-archive'", self.text)
        self.assertEqual(self.text.count("runs-on: macos-15"), 2)
        jobs = self.text.split("\njobs:\n", 1)[1]
        first = re.search(r"(?m)^  ([a-z0-9_-]+):$", jobs)
        self.assertIsNotNone(first)
        self.assertEqual(first.group(1), "acceptance")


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
        # The same guard text appears once per independent job, byte for byte.
        self.assertEqual(self.text.count(
            '= "alloto-ai/alloto-desktop/.github/workflows/'
            'desktop-hosted-arm64-acceptance.yml@refs/heads/main"'), 2)
        self.assertEqual(self.text.count(
            'fail "reviewed_sha must equal the main dispatch GITHUB_SHA"'), 2)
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
        for forbidden in ("--staged-archive", "--staged-dmg", "--phase",
                          "--scratch-parent", "--skip", "--no-verify"):
            self.assertNotIn(forbidden, self.job)

    def test_the_summary_reports_both_lanes_without_retention_or_prod_claims(self) -> None:
        tail = self.job.split(
            "Record the separate signed apply and failure outcomes and non-claims", 1
        )[1]
        self.assertIn("Apply lane", tail)
        self.assertIn("Failure lane", tail)
        self.assertIn("exit-23", tail)
        self.assertIn("no Settings or Key retention claim", tail)
        self.assertIn("Not a live or production update", tail)
        self.assertIn("reported separately and is not native evidence", tail)
        self.assertIn("Not attempted", tail)
        self.assertIn("Not proven", tail)

    def test_it_keeps_the_read_only_manual_contract(self) -> None:
        for forbidden in ("secrets.", "environment:", "actions/upload",
                          "gh release", "aws s3", "notarize",
                          "loopback_server", "127.0.0.1", "test-endpoint",
                          "ALLOTO_TEST_ENDPOINT_PORT", "sudo"):
            self.assertNotIn(forbidden, self.job)


class SignedArchiveSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.job = text.split("\n  signed_archive:\n", 1)[1]
        marker = "python3 - <<'PY'"
        after = self.job.split(marker, 1)[1].split("\n", 1)[1]
        self.script = textwrap.dedent(after.split("\n          PY\n", 1)[0])

    def render(self, result: dict | None, **outcomes: str) -> str:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "result.json"
            if result is not None:
                path.write_text(json.dumps(result), encoding="utf-8")
            env = dict(os.environ, RESULT_PATH=str(path))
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
            },
        }

    def test_a_ready_trial_reports_both_independent_lanes(self) -> None:
        summary = self.render(self.ready())
        self.assertIn("Apply lane", summary)
        self.assertIn("status=ready version=0.1.1 executable=", summary)
        self.assertIn("Failure lane", summary)
        self.assertIn("status=restored attempted=0.1.1 restored=0.1.0", summary)
        self.assertIn("exit=23 window_after_failure=absent", summary)
        self.assertIn("no Settings or Key retention claim", summary)
        self.assertIn("Not a live or production update", summary)

    def test_a_failed_trial_claims_no_lane_result(self) -> None:
        failed = {"status": "failed", "error": "the hosted archive input is missing",
                  "signed_evidence": False}
        summary = self.render(failed, trial="failure")
        self.assertIn("Not proven", summary)
        self.assertNotIn("Apply lane", summary)
        self.assertNotIn("Failure lane", summary)
        self.assertIn("no Settings or Key retention claim", summary)

    def test_an_unreadable_or_absent_result_is_not_proven(self) -> None:
        for result in (None, {"status": "ready"}):
            with self.subTest(result=result):
                summary = self.render(result)
                self.assertIn("Not proven", summary)
                self.assertNotIn("Apply lane", summary)

    def test_a_failed_guard_or_setup_is_not_attempted(self) -> None:
        for outcomes in ({"guard": "failure"}, {"verify": "failure"},
                         {"pair": "failure"}, {"input": "skipped"}):
            with self.subTest(outcomes=outcomes):
                summary = self.render(self.ready(), **outcomes)
                self.assertIn("Not attempted", summary)
                self.assertNotIn("Apply lane", summary)

    def test_unsigned_evidence_is_reported_as_host_only(self) -> None:
        ready = self.ready()
        ready["signed_evidence"] = False
        summary = self.render(ready)
        self.assertIn("signed_evidence is not true", summary)


class CliTests(unittest.TestCase):
    def test_the_driver_help_is_offline_and_clean(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-B", str(OVERLAY / "hosted_settings.py"), "--help"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("--manifest", completed.stdout)
        self.assertIn("--evidence", completed.stdout)

    def test_the_module_compiles(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-B", "-m", "py_compile",
             str(OVERLAY / "hosted_settings.py")],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
