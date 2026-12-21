"""Inert unit tests for the retired hosted Settings clicking driver.

These tests never build, install, launch, click, screenshot, or OCR anything:
they exercise hostless parsing, manifest validation, summary formatting, and
fake-helper wiring for ``hosted_settings.py``. The driver's production
acceptance row and its ``lane`` dispatch choice were retired from
``desktop-hosted-arm64-acceptance.yml``; no workflow runs this file, and its
former workflow-contract and lane-selection tests are gone with that row.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
OVERLAY = HERE.parent / "macos-overlay"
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
