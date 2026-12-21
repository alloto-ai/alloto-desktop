from __future__ import annotations

import copy
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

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
    trial.title_crops = []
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

    def test_second_edit_rejects_all_switches_even_when_disabling_them(self) -> None:
        for field in ("auto_update", "sync_new_models"):
            with self.subTest(field=field):
                plan = load_plan()
                plan["second_change"] = {
                    "field": field, "value": False, "screen": "settings",
                    "row_labels": ["Switch"], "control_position": "rightmost",
                }
                with self.assertRaises(guest_trial.TrialError):
                    validator_for(plan)._validate_preferences_plan()

    def test_remember_choice_cannot_be_retargeted_to_the_updater(self) -> None:
        plan = load_plan()
        plan["remember_choice"]["field"] = "auto_update"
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


class NativeApplicationSupportTests(unittest.TestCase):
    def test_only_the_approved_persistence_paths_are_expected(self) -> None:
        for relative in ("Alloto", "Alloto/desktop", "Alloto/desktop/preferences",
                         "Alloto/desktop/.preferences.lock"):
            with self.subTest(relative=relative):
                self.assertTrue(guest_trial.expected_native_app_support_entry(
                    f"{relative}|100000|600|10|1", True))
        self.assertFalse(guest_trial.expected_native_app_support_entry(
            "Alloto/desktop/other|100000|600|10|1", True))
        self.assertFalse(guest_trial.expected_native_app_support_entry(
            "Alloto/desktop/preferences|100000|600|10|1", False))

    def inventory_root(self) -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "Alloto"
        (root / "desktop").mkdir(parents=True)
        (root / "desktop" / "preferences").write_text("version=1\n")
        (root / "desktop" / ".preferences.lock").write_text("")
        return root

    def test_inventory_lists_every_allowed_path_without_pruning(self) -> None:
        root = self.inventory_root()
        record = guest_trial.native_alloto_inventory(
            root, allowed=guest_trial.EXPECTED_NATIVE_ALLOTO_ENTRIES, limit=64)
        self.assertTrue(record["enforced"])
        self.assertEqual(record["count"], 3)
        self.assertEqual({entry["path"] for entry in record["entries"]},
                         {"desktop", "desktop/preferences", "desktop/.preferences.lock"})

    def test_inventory_refuses_an_unexpected_nested_directory(self) -> None:
        root = self.inventory_root()
        (root / "desktop" / "unexpected" / "deeper").mkdir(parents=True)
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.native_alloto_inventory(
                root, allowed=guest_trial.EXPECTED_NATIVE_ALLOTO_ENTRIES, limit=64)

    def test_inventory_refuses_an_unexpected_file(self) -> None:
        root = self.inventory_root()
        (root / "desktop" / "other").write_text("")
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.native_alloto_inventory(
                root, allowed=guest_trial.EXPECTED_NATIVE_ALLOTO_ENTRIES, limit=64)

    def test_inventory_fails_closed_when_over_the_bound(self) -> None:
        root = self.inventory_root()
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.native_alloto_inventory(
                root, allowed=guest_trial.EXPECTED_NATIVE_ALLOTO_ENTRIES, limit=2)

    def test_inventory_refuses_a_symlink_inside_the_tree(self) -> None:
        root = self.inventory_root()
        (root / "desktop" / "linked").symlink_to(root / "desktop" / "preferences")
        with self.assertRaises(guest_trial.TrialError):
            guest_trial.native_alloto_inventory(
                root, allowed=guest_trial.EXPECTED_NATIVE_ALLOTO_ENTRIES, limit=64)

    def test_absent_root_is_not_an_error(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "Alloto"
        record = guest_trial.native_alloto_inventory(
            root, allowed=guest_trial.EXPECTED_NATIVE_ALLOTO_ENTRIES, limit=64)
        self.assertFalse(record["exists"])
        self.assertEqual(record["count"], 0)

    def baseline_trial(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        trial = validator_for(load_plan())
        trial.native_home = home
        trial.native_preferences = home.joinpath(*guest_trial.APPROVED_PREFERENCES_COMPONENTS)
        trial.account_volume = {"apfs": True, "st_dev": home.stat().st_dev}
        trial.evidence = {"isolation": {}}
        trial.log = lambda *args, **kwargs: None
        return trial

    def test_baseline_records_an_absent_root(self) -> None:
        trial = self.baseline_trial()
        trial.native_preferences_baseline()
        before = trial.evidence["isolation"]["native_preferences_before"]
        self.assertEqual(before["root"], str(trial.native_preferences.parent.parent))
        self.assertFalse(before["exists"])
        self.assertEqual(before["entries"], [])

    def test_baseline_records_existing_approved_entries_but_refuses_to_start(self) -> None:
        trial = self.baseline_trial()
        path = trial.native_preferences
        path.parent.mkdir(parents=True, mode=0o700)
        path.parent.parent.chmod(0o700)
        path.touch()
        path.with_name(".preferences.lock").touch()
        with self.assertRaisesRegex(guest_trial.TrialError, "already has Alloto state"):
            trial.native_preferences_baseline()
        before = trial.evidence["isolation"]["native_preferences_before"]
        self.assertEqual([entry["path"] for entry in before["entries"]],
                         ["desktop", "desktop/.preferences.lock", "desktop/preferences"])


class SandboxProfileTests(unittest.TestCase):
    home = Path("/Users/guest")
    root = Path("/private/var/tmp/alloto-trial")

    def test_both_profiles_deny_account_system_and_admin_keychain_paths(self) -> None:
        for make_profile in (guest_trial.native_sandbox_profile,
                             guest_trial.isolated_sandbox_profile):
            profile = make_profile(self.root, self.home)
            for keychains in ("/Users/guest/Library/Keychains", "/Library/Keychains",
                              "/System/Library/Keychains", "/private/var/db/Keychains",
                              "/private/var/root/Library/Keychains",
                              "/System/Volumes/Data/Library/Keychains"):
                with self.subTest(profile=make_profile.__name__, keychains=keychains):
                    for action in ("read", "write"):
                        self.assertIn(f'(deny file-{action}* (subpath "{keychains}"))', profile)
            for action in ("read", "write"):
                self.assertIn(f'(deny file-{action}* (literal "/private/var/db/SystemKey"))', profile)
            self.assertIn('(deny mach-lookup (global-name "com.apple.securityd"))', profile)

    @unittest.skipUnless(guest_trial.SANDBOX_EXEC.is_file(), "requires macOS sandbox-exec")
    def test_native_profile_allows_atomic_preference_write_but_not_other_guest_writes(self) -> None:
        fixture = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        scratch = fixture / "scratch"
        scratch.mkdir()
        home = fixture / "account.test"
        app_support = home / "Library/Application Support"
        app_support.mkdir(parents=True)
        keychain = home / "Library/Keychains/fixture.db"
        keychain.parent.mkdir()
        keychain.write_text("fixture only")
        profile = guest_trial.native_sandbox_profile(scratch, home)
        completed = subprocess.run([str(guest_trial.SANDBOX_EXEC), "-p", profile,
                                    sys.executable, "-IB", "-c", """
import os, sys
from pathlib import Path
scratch, home, support, keychain = map(Path, sys.argv[1:])
for operation in (keychain.read_bytes, lambda: os.close(os.open(keychain, os.O_WRONLY)),
                  lambda: (home / '.config').mkdir(),
                  lambda: (support / 'Unrelated').mkdir()):
    try:
        operation()
    except PermissionError:
        pass
    else:
        raise AssertionError('protected path was accessible')
(scratch / 'temp').touch()
desktop = support / 'Alloto/desktop'
desktop.mkdir(parents=True)
(desktop / '.preferences.lock').touch()
temporary = desktop / '.preferences.tmp-123-0'
temporary.write_text('fixture preferences')
temporary.replace(desktop / 'preferences')
try:
    (desktop / 'unexpected').touch()
except PermissionError:
    pass
else:
    raise AssertionError('unapproved native file was writable')
""", str(scratch), str(home), str(app_support), str(keychain)],
                                   capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual((app_support / "Alloto/desktop/preferences").read_text(),
                         "fixture preferences")

    def test_isolated_profile_denies_every_write_outside_its_root(self) -> None:
        root = Path("/private/var/tmp/alloto-trial")
        profile = guest_trial.isolated_sandbox_profile(root, self.home)
        self.assertIn("(deny file-write*)", profile)
        self.assertIn(f'(allow file-write* (subpath "{root}"))', profile)
        self.assertIn(f'(deny file-read* (subpath "{self.home}/Library/Keychains"))', profile)


class KeychainChurnTests(unittest.TestCase):
    def test_change_is_reported_as_background_churn_with_undetermined_attribution(self) -> None:
        record = guest_trial.keychain_churn_observation(
            {"size": 1}, {"size": 2})
        self.assertEqual(record["attribution"], "undetermined")
        self.assertIn("consistent with background guest churn", record["interpretation"])
        self.assertTrue(record["changed"])

    def test_unchanged_metadata_records_nothing(self) -> None:
        self.assertIsNone(guest_trial.keychain_churn_observation(
            {"size": 1}, {"size": 1}))


class ExactTextTests(unittest.TestCase):
    def test_find_exact_text_does_not_substring_match(self) -> None:
        entries = [{"text": "Language and region"}]
        self.assertIsNone(guest_trial.find_exact_text(entries, ["Language"]))
        self.assertEqual(
            guest_trial.find_exact_text(entries, ["Language and region"])["text"],
            "Language and region",
        )

    def test_gui_find_and_navigation_do_not_substring_match(self) -> None:
        partial = [{"text": "Settings and more", "x": 0, "y": 10},
                   {"text": "Language and region", "x": 0, "y": 700}]
        self.assertIsNone(guest_trial.Trial.gui_find(partial, ["Settings"]))
        self.assertIsNone(guest_trial.Trial.gui_nav_target(partial, ["Settings"]))
        self.assertIsNone(guest_trial.Trial.gui_find(partial, ["Language"]))
        self.assertIsNone(guest_trial.Trial.gui_nav_target(partial, ["Language"]))

    def test_navigation_prefers_the_lowest_whole_label_match(self) -> None:
        entries = [{"text": "Settings", "x": 0, "y": 10},
                   {"text": "Settings", "x": 0, "y": 700}]
        self.assertEqual(guest_trial.Trial.gui_nav_target(entries, ["Settings"])["y"], 700)
        self.assertEqual(guest_trial.Trial.gui_find(entries, ["Settings"])["y"], 10)

    def test_normalization_is_only_trim_and_casefold(self) -> None:
        self.assertEqual(guest_trial.normalize_label("  Settings\t"), "settings")
        self.assertEqual(guest_trial.normalize_label("Remember API key"), "remember api key")
        self.assertNotEqual(guest_trial.normalize_label("RememberAPIKey"), "remember api key")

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


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class RecoverySeedTests(unittest.TestCase):
    # These files exist only in the unit test's temporary fixture, not an account's Library.
    baseline = (b"version=1\nlanguage=chinese\nsync_new_models=false\nauto_update=false\n"
                b"remember_key=false\nselected_model=\ntarget_scope=all\n")

    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.trial = validator_for(load_plan())
        self.trial.root = root / "work"
        self.backup = self.trial.root / "backup"
        self.backup.mkdir(parents=True)
        self.trial.native_home = root / "account"
        self.path = self.trial.native_preferences = (self.trial.native_home /
            "Library/Application Support/Alloto/desktop/preferences")
        self.path.parent.mkdir(parents=True, mode=0o700)
        self.path.parent.parent.chmod(0o700)
        self.trial.account_volume = {"apfs": True, "st_dev": root.stat().st_dev,
                                     "device": "/dev/disk3s5", "mount_point": "/System/Volumes/Data"}
        self.trial.prove_account_data_volume = lambda: self.trial.account_volume
        self.trial.log = lambda *args, **kwargs: None
        self.trial.persist_upgrade_digest = digest(self.baseline.replace(b"chinese", b"english"))
        self.parent_mount = "/dev/disk3s5 1 1 1 1% /System/Volumes/Data"

    def seed(self) -> dict:
        def df(command, **kwargs):
            self.assertEqual(command, [str(guest_trial.DF), "-P", str(self.path.parent)])
            return subprocess.CompletedProcess(command, 0,
                f"Filesystem 512-blocks Used Available Capacity Mounted on\n{self.parent_mount}\n", "")

        with patch.object(guest_trial, "must", side_effect=df):
            return self.trial.seed_native_preferences({"sha256": digest(self.baseline)},
                                                      self.baseline, "seed")

    def test_ancestor_symlink_is_rejected_before_writing_an_absent_file(self) -> None:
        library = self.trial.native_home / "Library"
        redirected = library.with_name("redirected")
        library.rename(redirected)
        library.symlink_to(redirected, target_is_directory=True)
        with self.assertRaises(guest_trial.TrialError):
            self.seed()
        self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_account_home_symlink_is_also_rejected_before_any_write(self) -> None:
        home = self.trial.native_home
        redirected = home.with_name("redirected")
        home.rename(redirected)
        home.symlink_to(redirected, target_is_directory=True)
        with self.assertRaises(guest_trial.TrialError):
            self.seed()
        self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_cross_device_ancestor_is_rejected_before_writing_an_absent_file(self) -> None:
        fstat = os.fstat
        library = (self.trial.native_home / "Library").stat()

        def other_device(fd: int):
            info = fstat(fd)
            if info.st_ino == library.st_ino and info.st_dev == library.st_dev:
                return SimpleNamespace(st_dev=info.st_dev + 1, st_mode=info.st_mode,
                                       st_uid=info.st_uid)
            return info

        with patch.object(guest_trial.os, "fstat", side_effect=other_device):
            with self.assertRaises(guest_trial.TrialError):
                self.seed()
        self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_volume_proof_failure_leaves_the_absent_file_and_parent_untouched(self) -> None:
        with patch.object(self.trial, "prove_account_data_volume",
                          side_effect=guest_trial.TrialError("not local APFS")):
            with self.assertRaises(guest_trial.TrialError):
                self.seed()
        self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_parent_mount_must_match_data_volume_even_when_stat_devices_match(self) -> None:
        for mount in ("server:/share 1 1 1 1% /Volumes/share", "/dev/disk3s1s1 1 1 1 1% /"):
            with self.subTest(mount=mount):
                self.parent_mount = mount
                with self.assertRaises(guest_trial.TrialError):
                    self.seed()
                self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_existing_unrelated_record_is_not_replaced_or_backed_up(self) -> None:
        unrelated = self.baseline.replace(b"remember_key=false", b"remember_key=true")
        self.path.write_bytes(unrelated)
        self.path.chmod(0o600)
        with self.assertRaises(guest_trial.TrialError):
            self.seed()
        self.assertEqual(self.path.read_bytes(), unrelated)
        self.assertEqual(list(self.backup.iterdir()), [])

    def test_seed_into_valid_empty_parent_preserves_exact_bytes(self) -> None:
        self.assertTrue(self.seed()["byte_identical"])
        self.assertEqual(self.path.read_bytes(), self.baseline)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_seed_backs_up_only_the_known_upgrade_record(self) -> None:
        upgraded = self.baseline.replace(b"chinese", b"english")
        self.path.write_bytes(upgraded)
        self.path.chmod(0o600)
        seed = self.seed()
        self.assertEqual(self.path.read_bytes(), self.baseline)
        self.assertEqual(Path(seed["replaced_upgrade_record"]["backup"]).read_bytes(), upgraded)


class TitleRetryTests(unittest.TestCase):
    def crop_trial(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        trial = validator_for(load_plan())
        trial.root = root / "work"
        trial.evidence_dir = root / "evidence"
        trial.shots_dir = trial.evidence_dir / "screenshots"
        trial.shots_dir.mkdir(parents=True)
        (trial.root / "shots").mkdir(parents=True)
        for directory in (trial.shots_dir, trial.root / "shots"):
            (directory / "page.png").write_bytes(b"source screenshot fixture")
        trial.crop_helper = Path("crop.swift")
        trial.ocr_helper = Path("ocr.swift")
        trial.log = lambda *args, **kwargs: None
        screenshot = {"file": "screenshots/page.png", "width": 1200, "height": 800,
                      "sha256": digest(b"source screenshot fixture")}
        return trial, {"screenshot": screenshot}

    def test_title_crop_excludes_the_leading_icon_column(self) -> None:
        region = guest_trial.title_crop_region(1200, 800)
        self.assertEqual(region["y"], 0)
        self.assertEqual(region["height"], 800)
        self.assertGreater(region["x"], 0)
        self.assertLess(region["x"] + region["width"], 1200)

    def test_crop_entries_are_translated_back_to_source_pixels(self) -> None:
        entries = [{"text": "Settings", "x": 60, "y": 4800, "width": 300, "height": 84}]
        translated = guest_trial.crop_entries_to_source(
            entries, {"x": 40, "y": 0, "width": 260, "height": 790}, 6)
        self.assertEqual(translated[0]["text"], "Settings")
        self.assertEqual(translated[0]["x"], 50)
        self.assertEqual(translated[0]["y"], 800)

    def test_title_retry_matches_only_exact_text_and_keeps_its_crop_witness(self) -> None:
        trial, page = self.crop_trial()
        crop = {"source": "screenshots/page.png", "source_sha256": page["screenshot"]["sha256"],
                "region": {"x": 36, "y": 0, "width": 324, "height": 800}, "scale": 6,
                "exact_only": True}
        ocr = '[{"text":"Settinas","x":50,"y":780,"width":70,"height":14}]'

        def swift(helper, source, *args, **kwargs):
            if helper == trial.crop_helper:
                Path(args[0]).write_bytes(b"crop fixture")
                return subprocess.CompletedProcess([], 0, "", "")
            return subprocess.CompletedProcess([], 0, ocr, "")

        trial.gui_swift = swift
        match, witness = trial.gui_title_retry(page, ["Settings", "设置"], "page-title")
        self.assertIsNone(match)
        self.assertEqual(witness["observed"], ["Settinas"])
        self.assertEqual(len(trial.title_crops), 1)
        kept = trial.title_crops[0]
        self.assertEqual(kept["label"], "page-title")
        self.assertEqual(kept["crop"], crop)
        self.assertEqual(kept["input"]["sha256"], digest(b"crop fixture"))
        self.assertEqual(kept["output"]["sha256"], digest(ocr.encode()))

    def test_failed_trial_exports_crop_provenance_available_at_each_failure_stage(self) -> None:
        trial, page = self.crop_trial()
        trial.native_preferences = trial.root / "preferences"
        trial.manifest = {side: {"version": "0.1.0", "commit": "fixture", "dmg_sha256": "fixture"}
                          for side in ("old", "new")}
        trial.evidence = {"result": "failed", "guest": {}, "isolation": {}}
        trial.lines = []

        def swift(helper, source, *args, **kwargs):
            if helper == trial.crop_helper:
                destination = Path(args[0])
                destination.write_bytes(b"crop fixture")
                if destination.name.startswith("failed-crop"):
                    return subprocess.CompletedProcess([], 1, "", "synthetic crop failure")
                return subprocess.CompletedProcess([], 0, "", "")
            return subprocess.CompletedProcess([], 1, "partial OCR", "synthetic OCR failure")

        trial.gui_swift = swift
        for label in ("failed-crop", "failed-ocr"):
            with self.assertRaises(guest_trial.TrialError):
                trial.gui_title_retry(page, ["Settings"], label)
        trial.write()
        report = json.loads((trial.evidence_dir / "evidence.json").read_text())
        crop, ocr = report["isolation"]["title_crops"]
        self.assertIn("synthetic crop failure", crop["error"])
        self.assertNotIn("output", crop)
        self.assertIn("synthetic OCR failure", ocr["error"])
        for witness in (crop, ocr):
            self.assertEqual(witness["crop"]["source_sha256"], page["screenshot"]["sha256"])
            self.assertEqual(witness["crop"]["scale"], 6)
            image = witness["input"]
            self.assertEqual(digest((trial.evidence_dir / image["file"]).read_bytes()), image["sha256"])
        self.assertEqual(ocr["output"]["sha256"], digest(b"partial OCR"))
        self.assertEqual((trial.evidence_dir / ocr["output"]["file"]).read_bytes(), b"partial OCR")


class RowRetryTests(unittest.TestCase):
    def page(self, entries: list[dict]) -> dict:
        return {"entries": entries,
                "screenshot": {"width": 1000, "height": 800,
                               "file": "screenshots/row.png", "sha256": "a" * 64}}

    def test_row_crop_stays_inside_the_screenshot(self) -> None:
        region = guest_trial.row_crop_region(
            {"x": 5, "y": 2, "width": 80, "height": 12}, 200, 100)
        self.assertEqual(region["x"], 0)
        self.assertEqual(region["y"], 0)
        self.assertLessEqual(region["x"] + region["width"], 200)
        self.assertLessEqual(region["y"] + region["height"], 100)

    def test_loose_matcher_only_centers_a_crop(self) -> None:
        entries = [{"text": "a 在此设备上记住APIKey", "x": 500, "y": 280,
                    "width": 200, "height": 20}]
        found = guest_trial.Trial.gui_find_loose(entries, ["在此设备上记住 API Key"])
        self.assertEqual(found["text"], "a 在此设备上记住APIKey")
        self.assertIsNone(guest_trial.find_exact_text(
            entries, ["在此设备上记住 API Key"]))

    def test_loose_row_candidate_requires_a_whole_label_match_in_the_crop(self) -> None:
        trial = validator_for(load_plan())
        trial.log = lambda *args, **kwargs: None
        labels = ["在此设备上记住 API Key"]
        partial = [{"text": "a 在此设备上记住APIKey 以及更多", "x": 500, "y": 280,
                    "width": 200, "height": 20}]
        trial.gui_ocr_crop = lambda *args: (
            [{"text": "在此设备上记住 API Key 以及更多", "x": 20, "y": 1120,
              "width": 400, "height": 80}],
            {"input": {"file": "screenshots/r.png", "sha256": "b" * 64},
             "output": {"file": "screenshots/r.ocr.json", "sha256": "c" * 64}},
        )
        page = self.page(partial)
        self.assertIsNone(trial.gui_row_anchor(page, labels, "row"))
        self.assertIsNotNone(page["row_retry"])
        self.assertIsNone(page["row_retry"]["matched_text"])

        trial.gui_ocr_crop = lambda *args: (
            [{"text": "在此设备上记住 API Key", "x": 20, "y": 1120,
              "width": 360, "height": 80}],
            {"input": {"file": "screenshots/r.png", "sha256": "b" * 64},
             "output": {"file": "screenshots/r.ocr.json", "sha256": "c" * 64},
             "crop": {"source": "screenshots/row.png", "source_sha256": "a" * 64,
                      "region": {"x": 476, "y": 264, "width": 288, "height": 60},
                      "scale": 4, "exact_only": True}},
        )
        page = self.page(partial)
        anchor = trial.gui_row_anchor(page, labels, "row")
        self.assertIsNotNone(anchor)
        self.assertEqual(anchor["text"], "在此设备上记住 API Key")
        self.assertEqual(page["row_retry"]["matched_text"], "在此设备上记住 API Key")
        self.assertEqual(page["row_retry"]["crop"]["scale"], 4)


class SettingsWitnessTests(unittest.TestCase):
    def test_repeated_language_and_about_witnesses_retain_each_exact_ocr_pair(self) -> None:
        trial = validator_for(load_plan())
        trial.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        trial.shots_dir = trial.root / "screenshots"
        trial.shots_dir.mkdir()
        trial.ocr_helper = Path("ocr.swift")
        trial.resize_helper = Path("resize.swift")
        trial.crop_helper = Path("crop.swift")
        trial.prepared_windows = {}
        trial.gui_prepare_window = lambda pid: trial.prepared_windows.setdefault(
            pid, {"before": {}, "after": {}, "enlarged": False})
        trial.gui_title_retry = lambda *args: (None, {})
        trial.log = lambda *args, **kwargs: None
        trial.gui_scroll = lambda *args: None
        trial.gui_click = lambda *args: None
        trial.gui_bounds = lambda pid: ({"number": pid, "x": 0, "y": 0,
                                         "width": 200, "height": 100, "pid": pid}, "")

        def fake_capture(command, **kwargs):
            path = Path(command[-1])
            if command[0] == str(guest_trial.SCREENCAPTURE):
                path.write_bytes(path.stem.encode())
            return subprocess.CompletedProcess(command, 0, "pixelWidth: 200\npixelHeight: 100\n", "")

        def fake_ocr(helper, image, *args, **kwargs):
            phase = Path(image).read_text()
            texts = ["Settings", "Language", "Currently using: English"]
            texts.append("Version " + ("0.1.0" if phase.startswith("old-") else "0.1.1"))
            output = json.dumps([{"text": text, "x": 0, "y": 0} for text in texts])
            return subprocess.CompletedProcess([], 0, output, "")

        trial.gui_swift = fake_ocr
        with patch.object(guest_trial, "result", side_effect=fake_capture), \
                patch.object(guest_trial.time, "sleep"):
            records = [trial.gui_verify_language(1, "english", "old-language"),
                       trial.gui_verify_about_version(1, "0.1.0", "old-about"),
                       trial.gui_verify_language(2, "english", "new-language"),
                       trial.gui_verify_about_version(2, "0.1.1", "new-about")]
            with self.assertRaises(guest_trial.TrialError):
                trial.gui_verify_language(2, "english", "old-language")
        paths = set()
        for record in records:
            screenshot = trial.root / record["screenshot"]
            ocr_input = trial.root / record["ocr"]["input"]["file"]
            ocr_output = trial.root / record["ocr"]["output"]["file"]
            for path, sha in ((screenshot, record["screenshot_sha256"]),
                              (ocr_input, record["ocr"]["input"]["sha256"]),
                              (ocr_output, record["ocr"]["output"]["sha256"])):
                self.assertEqual(digest(path.read_bytes()), sha)
                paths.add(path)
            self.assertEqual(ocr_input.read_text(), screenshot.stem)
            self.assertEqual([entry["text"] for entry in json.loads(ocr_output.read_text())],
                             record["texts"])
        self.assertEqual(len(paths), 12)


if __name__ == "__main__":
    unittest.main()
