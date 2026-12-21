from __future__ import annotations

import copy
import json
import plistlib
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
OVERLAY = HERE.parent / "macos-overlay"
sys.path.insert(0, str(OVERLAY))

import guest_trial  # noqa: E402

PLAN_PATH = OVERLAY / "preferences-plan.json"


def load_plan() -> dict:
    return json.loads(PLAN_PATH.read_text(encoding="utf-8"))


def validator_for(plan: dict) -> guest_trial.Trial:
    trial = guest_trial.Trial.__new__(guest_trial.Trial)
    trial.preferences_plan = plan
    trial.manifest = {
        "old": {"preferences_support": plan["support"]},
        "new": {"preferences_support": plan["support"]},
    }
    return trial


class CommittedPlanTests(unittest.TestCase):
    def test_plan_is_an_explicit_english_second_edit_not_auto_update(self) -> None:
        plan = load_plan()
        second = plan["second_change"]
        self.assertEqual(second["field"], "language")
        self.assertEqual(second["value"], "english")
        self.assertNotEqual(second["field"], "auto_update")
        self.assertIsNot(second.get("value"), True)
        self.assertIn("English", second["segment_labels"])
        self.assertFalse(plan["remember_choice"]["value"])

    def test_plan_exact_language_markers_and_segments(self) -> None:
        plan = load_plan()
        language = plan["language"]
        self.assertEqual(language["selected_markers"],
                         ["设置", "语言", "当前使用：中文"])
        self.assertEqual(language["system_markers"],
                         ["Settings", "Language", "Currently using: English"])
        self.assertIn("English", language["segment_labels"]["english"])
        self.assertIn("中文", language["segment_labels"]["chinese"])
        self.assertTrue(set(language["selected_markers"]).isdisjoint(
            language["system_markers"]))

    def test_committed_plan_passes_validation(self) -> None:
        validator_for(load_plan())._validate_preferences_plan()

    def test_second_edit_must_be_a_distinct_language(self) -> None:
        plan = load_plan()
        plan["second_change"]["value"] = plan["language"]["selected_value"]
        with self.assertRaises(guest_trial.TrialError):
            validator_for(plan)._validate_preferences_plan()

    def test_second_edit_must_not_enable_auto_update(self) -> None:
        plan = load_plan()
        plan["second_change"] = {
            "field": "auto_update",
            "value": True,
            "screen": "settings",
            "row_labels": ["Updates", "更新"],
            "control_position": "rightmost",
        }
        with self.assertRaises(guest_trial.TrialError):
            validator_for(plan)._validate_preferences_plan()

    def test_remember_choice_must_not_be_language(self) -> None:
        plan = load_plan()
        plan["remember_choice"]["field"] = "language"
        with self.assertRaises(guest_trial.TrialError):
            validator_for(plan)._validate_preferences_plan()

    def test_missing_explicit_segment_labels_are_refused(self) -> None:
        plan = copy.deepcopy(load_plan())
        del plan["language"]["segment_labels"]["english"]
        with self.assertRaises(guest_trial.TrialError):
            validator_for(plan)._validate_preferences_plan()

    def test_overlapping_language_markers_are_refused(self) -> None:
        plan = copy.deepcopy(load_plan())
        plan["language"]["system_markers"].append(plan["language"]["selected_markers"][0])
        with self.assertRaises(guest_trial.TrialError):
            validator_for(plan)._validate_preferences_plan()

    def test_second_edit_segment_text_must_be_exact(self) -> None:
        plan = copy.deepcopy(load_plan())
        plan["second_change"]["segment_labels"] = ["not the English segment"]
        with self.assertRaises(guest_trial.TrialError):
            validator_for(plan)._validate_preferences_plan()

    def test_language_markers_follow_the_plan_values(self) -> None:
        trial = validator_for(load_plan())
        plan = load_plan()
        self.assertEqual(trial.language_markers("chinese"),
                         plan["language"]["selected_markers"])
        self.assertEqual(trial.language_markers("english"),
                         plan["language"]["system_markers"])


class ExactTextTests(unittest.TestCase):
    def test_find_exact_text_does_not_substring_match(self) -> None:
        entries = [{"text": "Language and region"}]
        self.assertIsNone(guest_trial.find_exact_text(entries, ["Language"]))
        self.assertEqual(
            guest_trial.find_exact_text(entries, ["Language and region"])["text"],
            "Language and region",
        )

    def test_missing_exact_markers_names_each_missing_marker(self) -> None:
        entries = [{"text": "设置"}, {"text": "语言"}, {"text": "English"}]
        self.assertEqual(
            guest_trial.missing_exact_markers(entries, ["设置", "语言", "当前使用：中文"]),
            ["当前使用：中文"],
        )
        self.assertEqual(guest_trial.missing_exact_markers(entries, ["设置", "语言"]), [])


class TransitionTests(unittest.TestCase):
    def test_first_edit_from_absent_is_proven(self) -> None:
        after = {"values": {"language": "chinese"}, "sha256": "a" * 64}
        record = guest_trial.preference_transition(None, after, "language", "chinese")
        self.assertEqual(record["from"], "absent")
        self.assertTrue(record["bytes_changed"])

    def test_no_change_is_refused(self) -> None:
        before = {"values": {"language": "chinese"}, "sha256": "a" * 64}
        after = {"values": {"language": "chinese"}, "sha256": "b" * 64}
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.preference_transition(before, after, "language", "chinese")

    def test_identical_file_bytes_are_refused(self) -> None:
        before = {"values": {"language": "chinese"}, "sha256": "a" * 64}
        after = {"values": {"language": "english"}, "sha256": "a" * 64}
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.preference_transition(before, after, "language", "english")


def volume_plist(mount: str, device: str, container: str, name: str) -> bytes:
    return plistlib.dumps({
        "MountPoint": mount,
        "FilesystemType": "apfs",
        "FilesystemName": "APFS",
        "DeviceNode": device,
        "APFSContainerReference": container,
        "VolumeName": name,
    })


class DataVolumeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path("/Users/guest")
        self.df = (
            "Filesystem 512-blocks Used Available Capacity Mounted on\n"
            "/dev/disk3s5 1 1 1 1% /System/Volumes/Data\n"
        )
        self.data = volume_plist("/System/Volumes/Data", "/dev/disk3s5", "disk3",
                                 "Macintosh HD - Data")
        self.root_volume = volume_plist("/", "/dev/disk3s1s1", "disk3", "Macintosh HD")

    def test_account_home_must_be_on_the_data_volume(self) -> None:
        record = guest_trial.account_data_volume_record(
            self.home, self.df, self.data, self.root_volume)
        self.assertEqual(record["mount_point"], "/System/Volumes/Data")
        self.assertEqual(record["device"], "/dev/disk3s5")
        self.assertTrue(record["apfs"])
        self.assertTrue(record["not_sealed_root"])

    def test_sealed_root_is_not_accepted_as_the_account_volume(self) -> None:
        sealed = (
            "Filesystem 512-blocks Used Available Capacity Mounted on\n"
            "/dev/disk3s1s1 1 1 1 1% /\n"
        )
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.account_data_volume_record(
                self.home, sealed, self.root_volume, self.root_volume)

    def test_data_and_root_must_be_different_devices(self) -> None:
        same_device = volume_plist("/System/Volumes/Data", "/dev/disk3s1s1", "disk3",
                                   "Macintosh HD - Data")
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.account_data_volume_record(
                self.home, self.df, same_device, self.root_volume)

    def test_non_apfs_volume_is_refused(self) -> None:
        not_apfs = plistlib.dumps({
            "MountPoint": "/System/Volumes/Data",
            "FilesystemType": "hfs",
            "FilesystemName": "HFS",
            "DeviceNode": "/dev/disk3s5",
            "APFSContainerReference": "disk3",
        })
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.account_data_volume_record(
                self.home, self.df, not_apfs, self.root_volume)


if __name__ == "__main__":
    unittest.main()
