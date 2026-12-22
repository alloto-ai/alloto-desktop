"""Offline rehearsal tests for the tag-only desktop release order.

These tests never tag, release, publish, upload, sign, read a secret, or open a
socket. They drive the rehearsal state machine with standard test data and
assert that it accepts one complete ordered release and refuses the mistakes
that would make a live release unsafe.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
REHEARSAL = REPO_ROOT / "scripts" / "release" / "rehearse-release.py"
TARGETS = ("macos-aarch64", "macos-x86_64", "windows-x86_64", "windows-aarch64")
DOWNLOADS_FIXTURES = REPO_ROOT / "scripts" / "release" / "tests" / "fixtures" / "downloads-manifest"
DOWNLOADS_PLAN = DOWNLOADS_FIXTURES / "plan.json"
DOWNLOADS_FIXTURE = DOWNLOADS_FIXTURES / "downloads.json"
DOWNLOADS_ARTIFACTS = DOWNLOADS_FIXTURES / "artifacts"
DOWNLOADS_PATHS = {
    "macos-aarch64": "v0.1.0/macos/aarch64/Alloto-0.1.0-aarch64.dmg",
    "macos-x86_64": "v0.1.0/macos/x86_64/Alloto-0.1.0-x86_64.dmg",
    "windows-x86_64": "v0.1.0/windows/x86_64/Alloto-0.1.0-x86_64-setup.exe",
    "windows-aarch64": "v0.1.0/windows/aarch64/Alloto-0.1.0-aarch64-setup.exe",
}


def downloads_files() -> dict[str, tuple[str, Path]]:
    return {
        target: (relative, DOWNLOADS_ARTIFACTS / relative)
        for target, relative in DOWNLOADS_PATHS.items()
    }


def load_rehearsal():
    spec = importlib.util.spec_from_file_location("alloto_release_rehearsal", REHEARSAL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REHEARSAL_MODULE = load_rehearsal()


def artifact(target: str, version: str = "0.3.0") -> dict:
    os_name, arch = target.split("-", 1)
    return {
        "os": os_name,
        "arch": arch,
        "version": version,
        "path": f"v{version}/{os_name}/{arch}/file-{version}",
    }


def releases(*, version: str = "0.3.0", targets=TARGETS, run: str = "run-1", tag: str | None = None) -> list[dict]:
    tag = tag or f"v{version}"
    events = [
        {"kind": "run-start", "run": run, "trigger": "tag", "tag": tag, "version": version},
        {"kind": "approval", "run": run, "environment": "release", "approved": True},
    ]
    for target in targets:
        os_name, arch = target.split("-", 1)
        events.append(
            {
                "kind": "artifact-upload",
                "run": run,
                "target": target,
                "version": version,
                "path": f"v{version}/{os_name}/{arch}/file-{version}",
            }
        )
    events.append(
        {
            "kind": "publish-latest",
            "run": run,
            "version": version,
            "manifest": {"version": version, "artifacts": [artifact(t, version) for t in TARGETS]},
        }
    )
    events.append({"kind": "run-complete", "run": run})
    return events


def plan(*events: dict) -> dict:
    return {
        "mode": "rehearsal",
        "concurrency": {"group": "desktop-release", "cancel_in_progress": False},
        "events": list(events) if events else releases(),
    }


def code_for(candidate: dict) -> str:
    with unittest.TestCase().assertRaises(REHEARSAL_MODULE.RehearsalError) as caught:
        REHEARSAL_MODULE.rehearse(copy.deepcopy(candidate))
    return caught.exception.code


class CompleteReleaseTests(unittest.TestCase):
    def test_complete_tag_release_uploads_four_artifacts_before_latest(self):
        summary = REHEARSAL_MODULE.rehearse(plan())

        self.assertEqual(summary["mode"], "rehearsal")
        self.assertEqual([run["tag"] for run in summary["runs"]], ["v0.3.0"])
        self.assertEqual(sorted(summary["runs"][0]["artifacts"]), sorted(TARGETS))
        recorded = summary["runs"][0]["paths"]
        self.assertEqual(sorted(recorded), sorted(TARGETS))
        self.assertEqual(len(set(recorded.values())), len(TARGETS))
        self.assertTrue(all(path.startswith("v0.3.0/") for path in recorded.values()))
        self.assertEqual(summary["published"], ["0.3.0"])

    def test_two_serial_releases_are_accepted(self):
        first = releases(version="0.3.0", run="run-1")
        second = releases(version="0.4.0", run="run-2")
        summary = REHEARSAL_MODULE.rehearse(plan(*(first + second)))

        self.assertEqual(summary["published"], ["0.3.0", "0.4.0"])


class RehearsalOnlyTests(unittest.TestCase):
    def test_live_mode_is_refused(self):
        candidate = plan()
        candidate["mode"] = "live"
        self.assertEqual(code_for(candidate), "mode_not_rehearsal")

    def test_trigger_must_be_a_tag(self):
        candidate = plan()
        candidate["events"][0]["trigger"] = "workflow_dispatch"
        self.assertEqual(code_for(candidate), "trigger_not_tag")

    def test_tag_must_be_v_prefixed_stable_semver(self):
        for tag in ("0.3.0", "V0.3.0", "v0.3.0-rc.1", "v0.3", "release-v0.3.0", "vv0.3.0", "v٠.3.0", "v０.3.0"):
            with self.subTest(tag=tag):
                candidate = plan()
                candidate["events"][0]["tag"] = tag
                self.assertEqual(code_for(candidate), "tag_invalid")

    def test_semver_digits_must_be_ascii(self):
        candidate = plan()
        candidate["events"][0]["version"] = "٠.3.0"
        self.assertEqual(code_for(candidate), "version_mismatch")

    def test_same_tag_version_must_match_the_run_version(self):
        candidate = plan()
        candidate["events"][0]["version"] = "0.2.0"
        self.assertEqual(code_for(candidate), "version_mismatch")

    def test_every_artifact_must_carry_the_tag_version(self):
        candidate = plan()
        candidate["events"][2]["version"] = "0.2.0"
        self.assertEqual(code_for(candidate), "artifact_version_mismatch")

    def test_manifest_must_carry_the_tag_version(self):
        candidate = plan()
        candidate["events"][-2]["manifest"]["version"] = "0.2.0"
        self.assertEqual(code_for(candidate), "manifest_version_mismatch")


class ApprovalTests(unittest.TestCase):
    def test_upload_without_approval_is_refused(self):
        candidate = plan()
        candidate["events"].pop(1)
        self.assertEqual(code_for(candidate), "approval_missing")

    def test_denied_approval_is_refused(self):
        candidate = plan()
        candidate["events"][1]["approved"] = False
        self.assertEqual(code_for(candidate), "approval_denied")

    def test_approval_must_use_the_release_environment(self):
        candidate = plan()
        candidate["events"][1]["environment"] = "staging"
        self.assertEqual(code_for(candidate), "approval_environment")

    def test_approval_after_the_first_upload_is_refused(self):
        candidate = plan()
        approval = candidate["events"].pop(1)
        candidate["events"].insert(2, approval)
        self.assertEqual(code_for(candidate), "approval_missing")


class SerializedReleaseTests(unittest.TestCase):
    def test_concurrency_must_be_declared_and_must_not_cancel(self):
        candidate = plan()
        candidate["concurrency"]["cancel_in_progress"] = True
        self.assertEqual(code_for(candidate), "concurrency_invalid")

        candidate = plan()
        del candidate["concurrency"]
        self.assertEqual(code_for(candidate), "concurrency_invalid")

    def test_second_release_cannot_start_before_the_first_completes(self):
        candidate = plan()
        second = releases(version="0.4.0", run="run-2")[0]
        candidate["events"].insert(2, second)
        self.assertEqual(code_for(candidate), "release_overlap")

    def test_tag_arriving_during_an_active_run_queues_and_starts_after_completion(self):
        events = releases(version="0.3.0", run="run-1")
        events.insert(
            -1, {"kind": "tag-arrival", "run": "run-2", "trigger": "tag", "tag": "v0.4.0", "version": "0.4.0"}
        )
        events.extend(releases(version="0.4.0", run="run-2"))

        summary = REHEARSAL_MODULE.rehearse(plan(*events))

        self.assertEqual(summary["published"], ["0.3.0", "0.4.0"])
        self.assertEqual([run["id"] for run in summary["runs"]], ["run-1", "run-2"])

    def test_queued_tag_cannot_start_before_the_active_run_completes(self):
        events = releases(version="0.3.0", run="run-1")
        events.insert(
            -1, {"kind": "tag-arrival", "run": "run-2", "trigger": "tag", "tag": "v0.4.0", "version": "0.4.0"}
        )
        events.insert(-1, releases(version="0.4.0", run="run-2")[0])
        self.assertEqual(code_for(plan(*events)), "release_overlap")

    def test_yanked_queued_tag_cannot_start_later(self):
        events = releases(version="0.3.0", run="run-1")
        events.insert(
            -1, {"kind": "tag-arrival", "run": "run-2", "trigger": "tag", "tag": "v0.4.0", "version": "0.4.0"}
        )
        events.insert(-1, {"kind": "tag-yank", "run": "run-2"})
        events.extend(releases(version="0.4.0", run="run-2"))
        self.assertEqual(code_for(plan(*events)), "run_yanked")

    def test_a_different_run_cannot_jump_the_queued_tag(self):
        events = releases(version="0.3.0", run="run-1")
        events.insert(
            -1, {"kind": "tag-arrival", "run": "run-2", "trigger": "tag", "tag": "v0.4.0", "version": "0.4.0"}
        )
        events.extend(releases(version="0.5.0", run="run-3"))
        self.assertEqual(code_for(plan(*events)), "queue_order")

    def test_queued_tag_must_still_start_before_the_rehearsal_ends(self):
        events = releases(version="0.3.0", run="run-1")
        events.insert(
            -1, {"kind": "tag-arrival", "run": "run-2", "trigger": "tag", "tag": "v0.4.0", "version": "0.4.0"}
        )
        self.assertEqual(code_for(plan(*events)), "queue_pending")

    def test_obsolete_release_after_a_newer_publish_is_refused(self):
        events = releases(version="0.3.0", run="run-1")
        events.append(releases(version="0.2.0", run="run-2")[0])
        self.assertEqual(code_for(plan(*events)), "obsolete_release")

    def test_run_complete_before_latest_is_refused(self):
        events = releases()
        events.pop(-2)  # publish-latest
        self.assertEqual(code_for(plan(*events)), "run_incomplete")

    def test_truncated_rehearsal_is_refused(self):
        events = releases()
        events.pop()  # run-complete
        self.assertEqual(code_for(plan(*events)), "run_incomplete")


class ArtifactOrderTests(unittest.TestCase):
    def test_latest_before_all_four_artifacts_is_refused(self):
        candidate = plan()
        # Remove the last artifact upload, leaving three before latest.json.
        candidate["events"].pop(-3)
        self.assertEqual(code_for(candidate), "latest_before_artifacts")

    def test_duplicate_artifact_is_refused(self):
        candidate = plan()
        candidate["events"].insert(3, copy.deepcopy(candidate["events"][2]))
        self.assertEqual(code_for(candidate), "artifact_duplicate")

    def test_unknown_artifact_target_is_refused(self):
        candidate = plan()
        candidate["events"][2]["target"] = "linux-x86_64"
        self.assertEqual(code_for(candidate), "artifact_target")

    def test_artifact_upload_requires_a_versioned_path(self):
        candidate = plan()
        del candidate["events"][2]["path"]
        self.assertEqual(code_for(candidate), "artifact_path")

        candidate = plan()
        candidate["events"][2]["path"] = "v0.2.0/macos/aarch64/file-0.2.0"
        self.assertEqual(code_for(candidate), "artifact_path")

    def test_each_artifact_upload_path_must_be_distinct(self):
        candidate = plan()
        candidate["events"][3]["path"] = candidate["events"][2]["path"]
        self.assertEqual(code_for(candidate), "artifact_path_duplicate")

    def test_manifest_path_must_match_the_recorded_upload(self):
        candidate = plan()
        candidate["events"][-2]["manifest"]["artifacts"][0]["path"] = "v0.3.0/macos/aarch64/other"
        self.assertEqual(code_for(candidate), "manifest_path_mismatch")

    def test_manifest_path_must_be_present(self):
        candidate = plan()
        del candidate["events"][-2]["manifest"]["artifacts"][0]["path"]
        self.assertEqual(code_for(candidate), "manifest_path_mismatch")

    def test_manifest_paths_must_be_distinct(self):
        candidate = plan()
        first, second = candidate["events"][-2]["manifest"]["artifacts"][:2]
        second["path"] = first["path"]
        self.assertEqual(code_for(candidate), "manifest_path_mismatch")

    def test_artifact_after_latest_is_refused(self):
        candidate = plan()
        late = copy.deepcopy(candidate["events"][2])
        candidate["events"].insert(-1, late)
        self.assertEqual(code_for(candidate), "stage_after_latest")

    def test_second_latest_is_refused(self):
        candidate = plan()
        candidate["events"].insert(-1, copy.deepcopy(candidate["events"][-2]))
        self.assertEqual(code_for(candidate), "latest_duplicate")

    def test_incomplete_latest_manifest_is_refused(self):
        candidate = plan()
        candidate["events"][-2]["manifest"]["artifacts"].pop()
        self.assertEqual(code_for(candidate), "manifest_incomplete")

    def test_manifest_with_a_mismatched_artifact_version_is_refused(self):
        candidate = plan()
        candidate["events"][-2]["manifest"]["artifacts"][0]["version"] = "0.2.0"
        self.assertEqual(code_for(candidate), "manifest_incomplete")

    def test_empty_rehearsal_is_refused(self):
        candidate = plan()
        candidate["events"] = []
        self.assertEqual(code_for(candidate), "events_empty")


class DownloadsManifestTests(unittest.TestCase):
    def test_fixture_plan_generates_the_checked_in_downloads_fixture(self):
        manifest = REHEARSAL_MODULE.downloads_manifest(
            "0.1.0", "2026-12-28T03:00:00Z", downloads_files()
        )

        self.assertEqual(
            list(manifest),
            ["schema", "version", "published_at", "notes_url", "downloads"],
        )
        self.assertEqual(manifest["schema"], "alloto-desktop-downloads/v1")
        self.assertEqual(manifest["version"], "0.1.0")
        self.assertEqual(manifest["published_at"], "2026-12-28T03:00:00Z")
        self.assertEqual(
            manifest["notes_url"],
            "https://github.com/alloto-ai/alloto-desktop/releases/tag/v0.1.0",
        )
        rows = manifest["downloads"]
        self.assertEqual(
            [(row["os"], row["arch"]) for row in rows],
            [("macos", "aarch64"), ("macos", "x86_64"), ("windows", "x86_64"), ("windows", "aarch64")],
        )
        for row, target in zip(rows, TARGETS):
            self.assertEqual(list(row), ["os", "arch", "url", "size", "sha256"])
            relative, source = downloads_files()[target]
            self.assertEqual(
                row["url"], f"https://dl.alloto.ai/desktop/{relative}"
            )
            self.assertEqual(row["size"], source.stat().st_size)
            self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            REHEARSAL_MODULE.downloads_bytes(manifest),
            DOWNLOADS_FIXTURE.read_bytes(),
        )

    def test_offline_rehearsal_matches_the_checked_in_downloads_fixture(self):
        before = DOWNLOADS_FIXTURE.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "cwd"
            work.mkdir()
            result = subprocess.run(
                [
                    sys.executable,
                    str(REHEARSAL),
                    "--plan",
                    str(DOWNLOADS_PLAN),
                    "--downloads-check",
                    str(DOWNLOADS_FIXTURE),
                ],
                cwd=work,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("downloads.json matches", result.stdout)
            self.assertIn("alloto-desktop-downloads/v1", result.stdout)
            self.assertIn("0.1.0", result.stdout)
            self.assertEqual(sorted(p.name for p in work.iterdir()), [])
        self.assertEqual(DOWNLOADS_FIXTURE.read_bytes(), before)

    def test_explicit_regeneration_writes_the_same_fixture_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "downloads.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(REHEARSAL),
                    "--plan",
                    str(DOWNLOADS_PLAN),
                    "--downloads-out",
                    str(output),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(output.read_bytes(), DOWNLOADS_FIXTURE.read_bytes())


class DownloadsManifestRefusalTests(unittest.TestCase):
    def code(self, *, version: str = "0.1.0", published_at: str = "2026-12-28T03:00:00Z", files=None) -> str:
        with self.assertRaises(REHEARSAL_MODULE.RehearsalError) as caught:
            REHEARSAL_MODULE.downloads_manifest(
                version,
                published_at,
                downloads_files() if files is None else files,
            )
        return caught.exception.code

    def test_version_must_be_a_stable_semver(self):
        for version in ("0.1.0-rc.1", "v0.1.0", "01.0.0", "0.1", ""):
            with self.subTest(version=version):
                self.assertEqual(self.code(version=version), "downloads_version")

    def test_published_at_must_be_a_real_utc_second(self):
        for published_at in (
            "2026-12-28T03:00:00+00:00",
            "2026-12-28 03:00:00Z",
            "2026-02-30T03:00:00Z",
            "2026-12-28T03:00:00",
        ):
            with self.subTest(published_at=published_at):
                self.assertEqual(self.code(published_at=published_at), "downloads_published_at")

    def test_exactly_the_four_rows_are_required(self):
        for target in TARGETS:
            with self.subTest(missing=target):
                files = downloads_files()
                del files[target]
                self.assertEqual(self.code(files=files), "downloads_targets")
        files = downloads_files()
        files["linux-x86_64"] = files["macos-aarch64"]
        self.assertEqual(self.code(files=files), "downloads_targets")

    def test_each_upload_path_must_be_under_the_release_version(self):
        for relative in (
            "v0.2.0/macos/aarch64/Alloto-0.1.0-aarch64.dmg",
            "macos/aarch64/Alloto-0.1.0-aarch64.dmg",
            "/v0.1.0/macos/aarch64/Alloto-0.1.0-aarch64.dmg",
        ):
            with self.subTest(relative=relative):
                files = downloads_files()
                files["macos-aarch64"] = (relative, DOWNLOADS_ARTIFACTS / DOWNLOADS_PATHS["macos-aarch64"])
                self.assertEqual(self.code(files=files), "downloads_path")

    def test_each_missing_installer_file_is_refused(self):
        for target in TARGETS:
            with self.subTest(missing=target):
                files = downloads_files()
                relative, source = files[target]
                files[target] = (relative, source.with_name("missing-" + source.name))
                self.assertEqual(self.code(files=files), "downloads_file")


class CommandLineTests(unittest.TestCase):
    def test_cli_rehearses_without_writing_into_the_working_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan_path = root / "plan.json"
            plan_path.write_text(json.dumps(plan()), encoding="utf-8")
            work = root / "cwd"
            work.mkdir()
            before = sorted(p.name for p in work.iterdir())
            result = subprocess.run(
                [sys.executable, str(REHEARSAL), "--plan", str(plan_path)],
                cwd=work, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("REHEARSAL (offline simulation", result.stdout)
            self.assertIn("4 artifacts uploaded before latest.json", result.stdout)
            self.assertIn("nothing was tagged, released, published, or downloaded", result.stdout)
            self.assertEqual(sorted(p.name for p in work.iterdir()), before)

    def test_cli_reports_a_refused_stage_without_publishing(self):
        candidate = plan()
        candidate["events"].pop(-3)
        with tempfile.TemporaryDirectory() as tmp:
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_text(json.dumps(candidate), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(REHEARSAL), "--plan", str(plan_path)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("latest_before_artifacts", result.stdout + result.stderr)
            self.assertIn("nothing was tagged", result.stdout + result.stderr)


class InertToolTests(unittest.TestCase):
    def test_rehearsal_source_has_no_network_release_or_secret_path(self):
        text = REHEARSAL.read_text(encoding="utf-8").lower()
        for forbidden in (
            "urllib", "http.client", "requests", "socket", "subprocess", "os.system",
            "gh release", "git tag", "os.environ", "aws ", "r2.cloudflare", "sign",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()