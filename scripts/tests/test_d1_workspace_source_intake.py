"""Synthetic tests for the read-only workspace build-input trial.

These tests never fetch, build, run Cargo, dispatch a workflow or modify the
repository.  The accept cases read the exact real files; every reject case
copies those bytes into a temporary tree and changes one fixed path, so the
fixtures are deterministic and the real tree stays untouched.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


intake = load_module(
    "d1_workspace_source_intake", HERE / "d1_workspace_source_intake.py"
)
dependency_inputs = load_module(
    "d1_dependency_inputs", HERE / "d1_dependency_inputs.py"
)

INPUT_IDS = [relative for relative, _ in intake.WORKSPACE_INPUTS]
EXPECTED_DIGESTS = dict(intake.WORKSPACE_INPUTS)


def snapshot(paths: list[Path]) -> dict[str, tuple]:
    result = {}
    for path in paths:
        info = os.lstat(path)
        result[str(path)] = (info.st_dev, info.st_ino, info.st_mtime_ns)
    return result


def copy_real_inputs(destination: Path) -> None:
    for relative in INPUT_IDS:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / relative, target)


class WorkspaceInputTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def assert_rejected(self, expected_id: str) -> None:
        with self.assertRaises(intake.WorkspaceInputRejected) as caught:
            intake.verify_workspace_inputs(self.root)
        self.assertIn(expected_id, str(caught.exception))

    def test_real_inputs_accept_and_stay_read_only(self):
        watched = [REPO_ROOT / relative for relative in INPUT_IDS]
        watched.append(REPO_ROOT / "crates")
        watched.extend(
            REPO_ROOT / manifest for _, _, manifest in intake.WORKSPACE_PACKAGES
        )
        before = snapshot(watched)

        report = intake.verify_workspace_inputs(intake.REPO_ROOT)

        self.assertEqual(report["status"], "ok")
        self.assertEqual([entry["id"] for entry in report["inputs"]], INPUT_IDS)
        self.assertEqual(
            {entry["id"]: entry["sha256"] for entry in report["inputs"]},
            EXPECTED_DIGESTS,
        )
        self.assertEqual(
            {
                (entry["name"], entry["version"])
                for entry in report["workspace_packages"]
            },
            {
                ("alloto-core", "0.1.0"),
                ("alloto-credentials", "0.1.0"),
                ("alloto-desktop", "0.1.0"),
            },
        )
        self.assertEqual(snapshot(watched), before)

    def test_lock_pin_reuses_the_reviewed_42_pin(self):
        self.assertEqual(
            intake.REVIEWED_LOCK_SHA256, dependency_inputs.REVIEWED_LOCK_SHA256
        )
        self.assertEqual(
            {entry[0] for entry in intake.WORKSPACE_PACKAGES},
            {name for name, _ in dependency_inputs.WORKSPACE_PACKAGES},
        )

    def test_fixed_identifiers_are_relative(self):
        for relative in INPUT_IDS:
            self.assertFalse(relative.startswith("/"))
            self.assertNotIn("..", relative.split("/"))

    def test_exact_copy_accepts(self):
        copy_real_inputs(self.root)
        report = intake.verify_workspace_inputs(self.root)
        self.assertEqual(
            {entry["id"]: entry["sha256"] for entry in report["inputs"]},
            EXPECTED_DIGESTS,
        )

    def test_changed_root_manifest_rejected(self):
        copy_real_inputs(self.root)
        manifest = self.root / "Cargo.toml"
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        self.assert_rejected("Cargo.toml")

    def test_changed_package_manifest_rejected(self):
        copy_real_inputs(self.root)
        manifest = self.root / "crates/alloto-core/Cargo.toml"
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        self.assert_rejected("crates/alloto-core/Cargo.toml")

    def test_changed_lock_rejected(self):
        copy_real_inputs(self.root)
        lock = self.root / "Cargo.lock"
        lock.write_bytes(lock.read_bytes() + b"\n")
        self.assert_rejected("Cargo.lock")

    def test_missing_manifest_rejected(self):
        copy_real_inputs(self.root)
        (self.root / "crates/alloto-credentials/Cargo.toml").unlink()
        self.assert_rejected("crates/alloto-credentials/Cargo.toml")

    def test_missing_directory_rejected(self):
        copy_real_inputs(self.root)
        shutil.rmtree(self.root / "crates/alloto-desktop")
        self.assert_rejected("crates/alloto-desktop")

    def test_symlinked_manifest_rejected(self):
        copy_real_inputs(self.root)
        target = self.root / "crates/alloto-desktop/Cargo.toml"
        target.unlink()
        os.symlink(REPO_ROOT / "crates/alloto-desktop/Cargo.toml", target)
        self.assert_rejected("crates/alloto-desktop/Cargo.toml")

    def test_symlinked_directory_rejected(self):
        copy_real_inputs(self.root)
        crate = self.root / "crates/alloto-core"
        moved = self.root / "alloto-core-real"
        shutil.copytree(crate, moved)
        shutil.rmtree(crate)
        os.symlink(moved, crate)
        self.assert_rejected("crates/alloto-core")

    def test_cli_accepts_with_fixed_identifiers_only(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = intake.main([])
        self.assertEqual(code, intake.EXIT_OK)
        text = output.getvalue()
        report = json.loads(text)
        self.assertEqual(report["status"], "ok")
        self.assertEqual([entry["id"] for entry in report["inputs"]], INPUT_IDS)
        self.assertNotIn(str(REPO_ROOT), text)

    def test_cli_rejects_arguments_before_reading(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = intake.main(["--accept"])
        self.assertEqual(code, intake.EXIT_FAILED)
        self.assertEqual(json.loads(output.getvalue())["status"], "failed")

    def test_cli_rejects_changed_tree_without_absolute_paths(self):
        copy_real_inputs(self.root)
        manifest = self.root / "Cargo.lock"
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        output = io.StringIO()
        with mock.patch.object(intake, "REPO_ROOT", self.root):
            with redirect_stdout(output):
                code = intake.main([])
        self.assertEqual(code, intake.EXIT_FAILED)
        text = output.getvalue()
        self.assertIn("Cargo.lock", text)
        self.assertNotIn(str(self.root), text)


if __name__ == "__main__":
    unittest.main()