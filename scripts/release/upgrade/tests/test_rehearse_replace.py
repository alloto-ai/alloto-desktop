"""Tests for the synthetic replacement/rollback rehearsal.

These tests only use generated payloads inside temporary directories. They do
not install the app, launch it, read the user profile, or use the network.
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
REHEARSAL = REPO_ROOT / "scripts" / "release" / "upgrade" / "rehearse-replace.py"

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
    elif event in {"os.mkdir", "os.rmdir", "os.remove"}:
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
    def test_every_layout_and_interruption_keeps_data_and_restores_v1(self):
        for layout in MODULE.LAYOUTS:
            for fail_at in MODULE.FAIL_POINTS:
                with self.subTest(layout=layout, fail_at=fail_at):
                    with tempfile.TemporaryDirectory() as tmp:
                        stage = private_stage(Path(tmp))
                        evidence, root, created = MODULE.rehearse(layout, stage, fail_at)
                        self.assertFalse(created)
                        self.assertEqual(root, stage.resolve())
                        self.assertEqual(evidence["result"], "pass")
                        self.assertEqual(evidence["layout"], layout)
                        self.assertEqual(evidence["injected_failure"], fail_at)
                        expected = "v2" if fail_at == "none" else "v1"
                        self.assertEqual(evidence["final_installed"], expected)
                        self.assertEqual(installed_version(stage, layout), expected)
                        self.assertEqual(evidence["rollback_performed"], fail_at != "none")
                        for entry in evidence["data_files"]:
                            self.assertEqual(entry["mode"], "0600")
                            path = stage / "data" / entry["path"]
                            self.assertTrue(path.is_file())
                            self.assertEqual(
                                stat.S_IMODE(path.stat().st_mode), 0o600, path
                            )
                            self.assertEqual(
                                MODULE.sha256_file(path), entry["sha256"], path
                            )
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
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            evidence, _, _ = MODULE.rehearse("windows-exe", stage, "after-verify")
            self.assertEqual(evidence["final_installed"], "v1")
            self.assertIn(
                "install unit state matches the expected outcome", evidence["checks"]
            )
            uninstaller = stage / "install" / "Alloto" / "uninstall.exe"
            self.assertEqual(uninstaller.read_bytes(), b"uninstaller v1 marker\n")


class StageSafetyTests(unittest.TestCase):
    def setUp(self):
        # Warm the temp-dir cache before any audit recording starts.
        tempfile.gettempdir()

    def test_non_empty_stage_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            (stage / "occupied").write_text("x", encoding="utf-8")
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.rehearse("windows-exe", stage, "none")

    def test_shared_permissions_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            os.chmod(stage, 0o755)
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.rehearse("windows-exe", stage, "none")

    def test_symlinked_stage_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.mkdir()
            link = Path(tmp) / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.rehearse("windows-exe", link, "none")

    def test_stage_outside_the_temp_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            elsewhere = stage / "elsewhere"
            elsewhere.mkdir()
            real_gettempdir = tempfile.gettempdir
            try:
                tempfile.gettempdir = lambda: str(elsewhere)
                with self.assertRaises(MODULE.RehearsalError):
                    MODULE.rehearse("windows-exe", stage, "none")
            finally:
                tempfile.gettempdir = real_gettempdir

    def test_unknown_layout_and_failure_point_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.rehearse("linux-deb", stage, "none")
            with self.assertRaises(MODULE.RehearsalError):
                MODULE.rehearse("windows-exe", stage, "panic")


class WriteIsolationTests(unittest.TestCase):
    """Positive isolation check: every write targets the private stage root."""

    def setUp(self):
        tempfile.gettempdir()
        RECORDING["paths"].clear()
        RECORDING["on"] = False

    def tearDown(self):
        RECORDING["on"] = False

    def test_writes_stay_inside_the_stage(self):
        for layout in MODULE.LAYOUTS:
            with self.subTest(layout=layout):
                with tempfile.TemporaryDirectory() as tmp:
                    stage = private_stage(Path(tmp))
                    RECORDING["paths"].clear()
                    RECORDING["on"] = True
                    try:
                        MODULE.rehearse(layout, stage, "after-swap")
                    finally:
                        RECORDING["on"] = False
                    root = stage.resolve()
                    self.assertTrue(RECORDING["paths"], "no writes were recorded")
                    for path in RECORDING["paths"]:
                        resolved = path.resolve(strict=False)
                        self.assertTrue(
                            resolved == root or root in resolved.parents,
                            f"{resolved} is outside the rehearsal stage {root}",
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
        self.assertIn('"final_installed": "v2"', completed.stdout)
        self.assertIn("removed the synthetic stage root", completed.stdout)
        self.assertIn("nothing was installed", completed.stdout)
        self.assertEqual(completed.stderr, "")

    def test_json_out_and_interruption_are_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = private_stage(Path(tmp))
            out = Path(tmp) / "evidence.json"
            completed = self.run_cli(
                "--fail-at", "mid-swap", "--stage-root", str(stage), "--json-out", str(out)
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            evidence = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(evidence["final_installed"], "v1")
            self.assertTrue(evidence["rollback_performed"])
            self.assertEqual(evidence["injected_failure"], "mid-swap")

    @unittest.skipIf(sys.platform == "win32", "umask lanes are POSIX-only")
    def test_data_modes_do_not_depend_on_the_process_umask(self):
        for umask in (0o077, 0o022):
            with self.subTest(umask=f"{umask:03o}"):
                with tempfile.TemporaryDirectory() as tmp:
                    stage = private_stage(Path(tmp))
                    out = Path(tmp) / "evidence.json"
                    completed = self.run_cli(
                        "--stage-root", str(stage), "--json-out", str(out), umask=umask
                    )
                    self.assertEqual(
                        completed.returncode, 0, completed.stdout + completed.stderr
                    )
                    evidence = json.loads(out.read_text(encoding="utf-8"))
                    self.assertEqual(
                        {entry["mode"] for entry in evidence["data_files"]}, {"0600"}
                    )

    def test_bad_failure_point_fails_closed(self):
        completed = self.run_cli("--fail-at", "panic")
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("invalid choice", completed.stderr)

    def test_stage_inside_repository_is_not_required(self):
        # The CLI's default stage is a fresh mkdtemp; it prints and removes it.
        completed = self.run_cli("--layout", "windows-exe")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn(str(Path(tempfile.gettempdir())), completed.stdout)


if __name__ == "__main__":
    unittest.main()