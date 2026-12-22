"""Tests for the synthetic replacement/rollback rehearsal.

These tests only use generated payloads inside temporary directories. They do
not install the app, launch it, read the user profile, or use the network.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[4]
REHEARSAL = REPO_ROOT / "scripts" / "release" / "upgrade" / "rehearse-replace.py"

# Stated independently of the module so a wrong module-side expectation does
# not define the test's idea of a correct interruption.
EXPECTED_INTERRUPTION = {
    "before-swap": {"unit": "v1", "backup": "absent", "pending": "present"},
    "mid-swap": {"unit": "absent", "backup": "v1", "pending": "present"},
    "after-swap": {"unit": "v2", "backup": "v1", "pending": "absent"},
    "after-verify": {"unit": "v2", "backup": "v1", "pending": "absent"},
}
EXPECTED_AFTER_ROLLBACK = {"unit": "v1", "backup": "absent", "pending": "absent"}

RECORDING = {"on": False, "paths": []}


def _absolute(path: object) -> Path | None:
    """Keep absolute paths only; ``dir_fd``-relative names have no lexical base."""
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    if isinstance(path, (str, os.PathLike)):
        candidate = Path(path)
        return candidate if candidate.is_absolute() else None
    return None


def _record(event: str, args: tuple) -> None:
    if not RECORDING["on"]:
        return
    paths: list[object] = []
    if event == "open":
        path, mode, flags = args
        writing = (isinstance(mode, str) and any(char in mode for char in "wax+")) or (
            isinstance(flags, int)
            and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        )
        if not writing:
            return
        paths.append(path)
    elif event in {"os.chmod", "os.mkdir", "os.rmdir", "os.remove"}:
        paths.append(args[0])
    elif event in {"os.rename", "shutil.copyfile", "shutil.copytree"}:
        paths.extend(args[:2])
    else:
        return
    for path in paths:
        absolute = _absolute(path)
        if absolute is not None:
            RECORDING["paths"].append(absolute)


sys.addaudithook(_record)


def load_rehearsal():
    spec = importlib.util.spec_from_file_location("alloto_rehearse_replace", REHEARSAL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_rehearsal()


def private_stage(parent: Path) -> Path:
    stage = parent / "stage"
    stage.mkdir()
    os.chmod(stage, 0o700)
    return stage


def installed_version(stage: Path, layout: str) -> str:
    if layout == "windows-exe":
        data = (stage / "install" / "Alloto" / "alloto-desktop.exe").read_bytes()
        if data.startswith(b"alloto synthetic payload version=v2\n"):
            return "v2"
        if data.startswith(b"alloto synthetic payload version=v1\n"):
            return "v1"
        raise AssertionError("unexpected synthetic payload bytes")
    plist = (stage / "install" / "Alloto.app" / "Contents" / "Info.plist").read_text(
        encoding="utf-8"
    )
    for version in ("2", "1"):
        if f"<string>{version}</string>" in plist:
            return f"v{version}"
    raise AssertionError("unexpected synthetic bundle version")


class RehearsalMatrixTests(unittest.TestCase):
    def run_rehearsal(self, layout: str, fail_at: str):
        evidence, root = MODULE.rehearse(layout, fail_at)
        self.addCleanup(shutil.rmtree, root, True)
        return evidence, root

    def test_every_layout_and_interruption_keeps_data_and_restores_v1(self):
        for layout in MODULE.LAYOUTS:
            for fail_at in MODULE.FAIL_POINTS:
                with self.subTest(layout=layout, fail_at=fail_at):
                    evidence, stage = self.run_rehearsal(layout, fail_at)
                    self.assertEqual(evidence["result"], "pass")
                    self.assertEqual(evidence["host_semantics"], "posix-synthetic")
                    self.assertEqual(evidence["layout"], layout)
                    self.assertEqual(evidence["stage_root"], str(stage))
                    self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
                    expected = "v2" if fail_at == "none" else "v1"
                    self.assertEqual(evidence["final_installed"], expected)
                    self.assertEqual(installed_version(stage, layout), expected)
                    self.assertEqual(evidence["rollback_performed"], fail_at != "none")
                    if fail_at == "none":
                        self.assertIsNone(evidence["failure_witness"])
                        self.assertEqual(evidence["rollback_action"], "none")
                    else:
                        witness = evidence["failure_witness"]
                        self.assertEqual(witness["checkpoint"], fail_at)
                        self.assertEqual(
                            witness["observed_before_rollback"], EXPECTED_INTERRUPTION[fail_at]
                        )
                        self.assertEqual(
                            witness["observed_after_rollback"], EXPECTED_AFTER_ROLLBACK
                        )
                        action = (
                            "cleanup-pending"
                            if fail_at == "before-swap"
                            else "restored-backup"
                        )
                        self.assertEqual(witness["rollback_action"], action)
                        self.assertEqual(evidence["rollback_action"], action)
                        if fail_at == "after-verify":
                            self.assertRegex(witness["verified_unit_sha256"], r"^[0-9a-f]{64}$")
                        else:
                            self.assertIsNone(witness["verified_unit_sha256"])
                    for entry in evidence["data_files"]:
                        self.assertEqual(entry["mode"], "0600")
                        path = stage / "data" / entry["path"]
                        self.assertTrue(path.is_file())
                        self.assertEqual(
                            stat.S_IMODE(path.stat().st_mode), 0o600, path
                        )
                        self.assertEqual(MODULE.sha256_file(path), entry["sha256"], path)
                    leftovers = [
                        path
                        for path in stage.rglob("*")
                        if path.name.endswith(MODULE.BACKUP_SUFFIX)
                        or path.name.endswith(MODULE.NEW_SUFFIX)
                    ]
                    self.assertEqual(leftovers, [])
                    self.assertEqual(
                        [path for path in stage.rglob("*") if path.is_symlink()], []
                    )

    def test_after_verify_interruption_restores_previous_bytes(self):
        evidence, stage = self.run_rehearsal("windows-exe", "after-verify")
        staged = stage / "payload" / "windows-exe" / "alloto-desktop.exe"
        self.assertEqual(
            evidence["failure_witness"]["verified_unit_sha256"],
            hashlib.sha256(staged.read_bytes()).hexdigest(),
        )
        self.assertEqual(evidence["final_installed"], "v1")
        self.assertIn(
            "install unit state matches the expected outcome", evidence["checks"]
        )
        uninstaller = stage / "install" / "Alloto" / "uninstall.exe"
        self.assertEqual(uninstaller.read_bytes(), b"uninstaller v1 marker\n")

    def test_bad_installed_digest_does_not_reach_after_verify(self):
        stage = MODULE.prepare_stage()
        self.addCleanup(shutil.rmtree, stage, True)

        def copy_corrupt_payload(_source, destination):
            destination.write_bytes(b"corrupt synthetic payload")

        with (
            mock.patch.object(MODULE, "prepare_stage", return_value=stage),
            mock.patch.object(shutil, "copyfile", side_effect=copy_corrupt_payload),
        ):
            with self.assertRaisesRegex(MODULE.RehearsalError, "does not match the staged payload"):
                MODULE.rehearse("windows-exe", "after-verify")


class DigestTests(unittest.TestCase):
    def test_sha256_file_streams_across_chunks_with_the_standard_digest(self):
        payload = b"alloto-digest-chunk-" * 131072  # more than two 1 MiB chunks
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "payload"
            path.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()
            self.assertEqual(MODULE.sha256_file(path), expected)


class StageSafetyTests(unittest.TestCase):
    def test_fresh_stage_is_private_and_inside_the_trusted_temp_root(self):
        stage = MODULE.prepare_stage()
        self.addCleanup(shutil.rmtree, stage, True)
        self.assertEqual(stage.name.startswith(MODULE.PREFIX), True)
        self.assertEqual(stage.parent, Path("/tmp").resolve(strict=True))
        self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
        self.assertEqual(MODULE.validate_stage(stage), stage)

    def test_non_empty_stage_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            (stage / "occupied").write_text("x", encoding="utf-8")
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.validate_stage(stage)

    def test_shared_permissions_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            os.chmod(stage, 0o755)
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.validate_stage(stage)

    def test_symlinked_stage_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            os.chmod(real, 0o700)
            link = Path(tmp) / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.validate_stage(link)

    def test_stage_outside_the_temp_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            elsewhere = stage / "elsewhere"
            elsewhere.mkdir()
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.validate_stage(stage, elsewhere)

    def test_user_home_stage_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            with mock.patch.object(MODULE.Path, "home", staticmethod(lambda: stage)):
                with self.assertRaises(MODULE.RehearsalError):
                    MODULE.validate_stage(stage)

    def test_unknown_layout_and_failure_point_are_refused(self):
        with self.assertRaises(MODULE.RehearsalError):
            MODULE.rehearse("linux-deb", "none")
        with self.assertRaises(MODULE.RehearsalError):
            MODULE.rehearse("windows-exe", "panic")


class WriteIsolationTests(unittest.TestCase):
    """Positive isolation check: every write targets the private stage root."""

    def test_writes_stay_inside_the_stage_with_a_cold_tempdir_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            untrusted = Path(tmp).resolve()
            untrusted.chmod(0o777)
            self.assertEqual(stat.S_IMODE(untrusted.stat().st_mode), 0o777)
            env = dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(untrusted))
            for layout in MODULE.LAYOUTS:
                with (
                    self.subTest(layout=layout),
                    mock.patch.dict(os.environ, env),
                    mock.patch.object(tempfile, "tempdir", None),
                ):
                    RECORDING["paths"].clear()
                    RECORDING["on"] = True
                    try:
                        _, stage = MODULE.rehearse(layout, "after-swap")
                    except MODULE.RehearsalError as exc:
                        self.fail(f"rehearsal failed: {exc}; audited writes: {RECORDING['paths']}")
                    finally:
                        RECORDING["on"] = False
                    self.addCleanup(shutil.rmtree, stage, True)
                    self.assertTrue(RECORDING["paths"], "no writes were recorded")
                    for path in RECORDING["paths"]:
                        resolved = path.resolve(strict=False)
                        self.assertTrue(
                            resolved == stage or stage in resolved.parents,
                            f"{resolved} is outside the rehearsal stage {stage}",
                        )


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args: str, umask: int | None = None) -> subprocess.CompletedProcess:
        preexec = None
        if umask is not None:
            preexec = lambda: os.umask(umask)  # noqa: E731
        return subprocess.run(
            [sys.executable, str(REHEARSAL), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
            preexec_fn=preexec,
        )

    def test_success_path_reports_v2_and_cleans_up(self):
        completed = self.run_cli("--layout", "macos-app")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        evidence = json.loads(completed.stdout)
        self.assertEqual(evidence["final_installed"], "v2")
        self.assertFalse(Path(evidence["stage_root"]).exists())
        self.assertIn("removed the synthetic stage root", completed.stderr)
        self.assertIn("nothing was installed", completed.stderr)

    def test_interruption_witness_is_reported_on_stdout(self):
        completed = self.run_cli("--fail-at", "mid-swap")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        evidence = json.loads(completed.stdout)
        self.assertEqual(evidence["final_installed"], "v1")
        self.assertTrue(evidence["rollback_performed"])
        self.assertEqual(evidence["injected_failure"], "mid-swap")
        witness = evidence["failure_witness"]
        self.assertEqual(witness["checkpoint"], "mid-swap")
        self.assertEqual(
            witness["observed_before_rollback"], EXPECTED_INTERRUPTION["mid-swap"]
        )
        self.assertEqual(witness["rollback_action"], "restored-backup")
        self.assertEqual(witness["observed_after_rollback"], EXPECTED_AFTER_ROLLBACK)

    @unittest.skipIf(sys.platform == "win32", "umask lanes are POSIX-only")
    def test_data_modes_do_not_depend_on_the_process_umask(self):
        for umask in (0o077, 0o022):
            with self.subTest(umask=f"{umask:03o}"):
                completed = self.run_cli(umask=umask)
                self.assertEqual(
                    completed.returncode, 0, completed.stdout + completed.stderr
                )
                evidence = json.loads(completed.stdout)
                self.assertEqual(
                    {entry["mode"] for entry in evidence["data_files"]}, {"0600"}
                )

    def test_bad_failure_point_fails_closed(self):
        completed = self.run_cli("--fail-at", "panic")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("invalid choice", completed.stderr)

    def test_arbitrary_output_and_stage_paths_are_not_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "evidence.json"
            completed = self.run_cli("--json-out", str(out))
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("unrecognized arguments", completed.stderr)
            self.assertFalse(out.exists())
            completed = self.run_cli("--stage-root", str(Path(tmp) / "stage"))
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("unrecognized arguments", completed.stderr)

    def test_help_succeeds_and_lists_only_fresh_stage_controls(self):
        completed = self.run_cli("--help")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("--keep", completed.stdout)
        self.assertNotIn("--json-out", completed.stdout)
        self.assertNotIn("--stage-root", completed.stdout)

    def test_keep_leaves_a_private_fresh_stage(self):
        completed = self.run_cli("--keep")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        stage = Path(json.loads(completed.stdout)["stage_root"])
        self.assertEqual(stage.parent, Path("/tmp").resolve(strict=True))
        self.assertTrue(stage.name.startswith(MODULE.PREFIX))
        self.addCleanup(shutil.rmtree, stage, True)
        self.assertIn(f"kept the synthetic stage root {stage}", completed.stderr)
        self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
