"""Inert tests for the portable source-artifact handoff.

Nothing here builds, signs, mounts, launches, or reads a secret. The fixture is
the same inert manifest/bin layout the offline contract tests use, packed and
extracted through the mode-preserving artifact helper.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SIGNING_DIR = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import support  # noqa: E402
import signing_contract as contract  # noqa: E402

ARTIFACT = SIGNING_DIR / "source_artifact.py"


def load_artifact():
    spec = importlib.util.spec_from_file_location("alloto_source_artifact", ARTIFACT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ARTIFACT_MODULE = load_artifact()


def run_artifact(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(ARTIFACT), *args],
        capture_output=True, text=True, check=False,
        env=support.clean_env(),
    )


class PackExtractTests(unittest.TestCase):
    def test_round_trip_preserves_bytes_and_executable_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            archive = Path(tmp) / "source.tar"
            ARTIFACT_MODULE.pack(root, archive)
            destination = Path(tmp) / "relocated"
            ARTIFACT_MODULE.extract(archive, destination)
            for relative in (
                "manifest.json",
                "bin/prebuilt-tools.json",
                "old/Alloto.app/Contents/MacOS/alloto-desktop",
                "bin/alloto-updater-lib-tests",
                "bin/ocr-text",
            ):
                self.assertEqual(
                    (root / relative).read_bytes(),
                    (destination / relative).read_bytes(),
                    relative,
                )
            for name in contract.BIN_NAMES:
                mode = stat.S_IMODE((destination / "bin" / name).stat().st_mode)
                self.assertEqual(mode, 0o755, name)
            self.assertEqual(
                stat.S_IMODE((destination / "bin" / "prebuilt-tools.json").stat().st_mode),
                0o600,
            )

    def test_pack_requires_the_carried_original_v2_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root, write_prebuilt=False)
            archive = Path(tmp) / "source.tar"
            with self.assertRaises(contract.GuardError):
                ARTIFACT_MODULE.pack(root, archive)
            self.assertFalse(archive.exists())

    def test_pack_refuses_an_unexpected_top_level_entry_or_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            archive = Path(tmp) / "source.tar"
            (root / "unexpected.txt").write_text("no", encoding="utf-8")
            with self.assertRaises(contract.GuardError):
                ARTIFACT_MODULE.pack(root, archive)
            (root / "unexpected.txt").unlink()
            (root / "bin" / "linked").symlink_to(root / "manifest.json")
            with self.assertRaises(contract.GuardError):
                ARTIFACT_MODULE.pack(root, archive)
            self.assertFalse(archive.exists())

    def test_extract_refuses_traversal_links_and_special_members(self):
        cases = {
            "traversal": ("../escape", b"x"),
            "absolute": ("/tmp/escape", b"x"),
        }
        for label, (name, payload) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / "bad.tar"
                with tarfile.open(archive, "w") as tar:
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    tar.addfile(info, io.BytesIO(payload))
                with self.assertRaises(contract.GuardError):
                    ARTIFACT_MODULE.extract(archive, Path(tmp) / "out")
                self.assertFalse((Path(tmp) / "out").exists())

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "link.tar"
            with tarfile.open(archive, "w") as tar:
                info = tarfile.TarInfo("link")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            with self.assertRaises(contract.GuardError):
                ARTIFACT_MODULE.extract(archive, Path(tmp) / "out")

    def test_round_trip_accepts_zero_byte_regular_bundle_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            empty = root / "old" / "Alloto.app" / "Contents" / "Resources" / "empty"
            empty.parent.mkdir(parents=True)
            empty.write_bytes(b"")
            manifest_path = root / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["old"].update({
                key: value
                for key, value in support._side_record(
                    "old", root / "old" / "Alloto.app", "0.1.0",
                    support.OLD_COMMIT, contract.ARCH,
                ).items()
                if key.startswith("app_tree_")
            })
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            archive = Path(tmp) / "source.tar"
            ARTIFACT_MODULE.pack(root, archive)
            destination = Path(tmp) / "relocated"
            ARTIFACT_MODULE.extract(archive, destination)
            self.assertEqual(
                (destination / "old/Alloto.app/Contents/Resources/empty").read_bytes(),
                b"",
            )

    def test_extract_rejects_negative_sizes_during_metadata_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "source.tar"
            with tarfile.open(archive, "w"):
                pass
            destination = Path(tmp) / "out"
            for kind in (tarfile.REGTYPE, tarfile.DIRTYPE):
                with self.subTest(kind=kind):
                    member = tarfile.TarInfo("old/Alloto.app/Contents/Resources/asset")
                    member.type = kind
                    member.size = -1

                    def metadata():
                        yield member
                        self.fail("validation continued after a negative member size")

                    with patch.object(tarfile, "open", return_value=nullcontext(metadata())):
                        with self.assertRaisesRegex(contract.GuardError, "size is out of bounds"):
                            ARTIFACT_MODULE.extract(archive, destination)
                    self.assertFalse(destination.exists())

    def test_extract_keeps_manifest_and_executables_nonempty(self):
        cases = {
            "manifest": ("manifest.json", b""),
            "executable": ("old/Alloto.app/Contents/MacOS/alloto-desktop", b""),
            "bin helper": ("bin/window-id", b""),
        }
        for label, (name, payload) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / "bad.tar"
                with tarfile.open(archive, "w") as tar:
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    tar.addfile(info, io.BytesIO(payload))
                with self.assertRaises(contract.GuardError):
                    ARTIFACT_MODULE.extract(archive, Path(tmp) / "out")
                self.assertFalse((Path(tmp) / "out").exists())

    def test_extract_refuses_an_existing_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            archive = Path(tmp) / "source.tar"
            ARTIFACT_MODULE.pack(root, archive)
            destination = Path(tmp) / "relocated"
            destination.mkdir()
            with self.assertRaises(contract.GuardError):
                ARTIFACT_MODULE.extract(archive, destination)


class VerifyHandoffTests(unittest.TestCase):
    def verify(self, root: Path, **overrides):
        values = {
            "run_id": "1234567890",
            "run_attempt": "1",
            "new_commit": support.NEW_COMMIT,
            "arch": contract.ARCH,
        }
        values.update(overrides)
        return run_artifact(
            "verify", "--source", str(root),
            "--run-id", values["run_id"],
            "--run-attempt", values["run_attempt"],
            "--new-commit", values["new_commit"],
            "--arch", values["arch"],
        )

    def test_accepts_the_portable_manifest_at_a_relocated_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            archive = Path(tmp) / "source.tar"
            ARTIFACT_MODULE.pack(root, archive)
            relocated = Path(tmp) / "relocated"
            ARTIFACT_MODULE.extract(archive, relocated)
            result = self.verify(relocated)
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads(result.stdout)
            self.assertEqual(document["status"], "passed")
            self.assertEqual(document["arch"], contract.ARCH)
            self.assertEqual(
                {name: record["file_name"]
                 for name, record in document["prebuilt_tools"].items()},
                {
                    "rust_test": "alloto-updater-lib-tests",
                    "window_id": "window-id",
                    "window_foreground": "window-foreground",
                    "ocr_helper": "ocr-text",
                },
            )
            self.assertTrue(all(
                isinstance(record["mode"], int)
                for record in document["prebuilt_tools"].values()))

    def test_rejects_run_arch_or_commit_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            for label, overrides in {
                "run": {"run_id": "9999999999"},
                "attempt": {"run_attempt": "2"},
                "commit": {"new_commit": support.OLD_COMMIT},
                "arch": {"arch": "x86_64"},
            }.items():
                with self.subTest(label=label):
                    result = self.verify(root, **overrides)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("does not", result.stderr + result.stdout)

    def test_rejects_stale_absolute_paths_and_digest_or_mode_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            manifest_path = root / "bin" / "prebuilt-tools.json"
            original = json.loads(manifest_path.read_text(encoding="utf-8"))

            cases = {
                "absolute": lambda document: document["window_id"].update(
                    file_name="/Users/runner/work/window-id"),
                "dotdot": lambda document: document["window_id"].update(
                    file_name="../window-id"),
                "digest": lambda document: document["window_id"].update(
                    sha256="0" * 64),
                "mode": lambda document: document["window_id"].update(mode=0o644),
            }
            for label, mutate in cases.items():
                with self.subTest(label=label):
                    document = json.loads(json.dumps(original))
                    mutate(document)
                    manifest_path.write_text(
                        json.dumps(document, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8",
                    )
                    result = self.verify(root)
                    self.assertNotEqual(result.returncode, 0)
            manifest_path.write_text(
                json.dumps(original, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            tool = root / "bin" / "window-id"
            tool.chmod(0o644)
            result = self.verify(root)
            self.assertNotEqual(result.returncode, 0)

    def test_rejects_source_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_source(root)
            (root / "bin" / "ocr-text").write_bytes(b"tampered")
            result = self.verify(root)
            self.assertNotEqual(result.returncode, 0)


class SingleVersionTransferTests(unittest.TestCase):
    """The opt-in DIR/{arm64,x86_64}/ handoff packs and extracts mode-preserving."""

    def test_round_trip_preserves_both_targets_and_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            archive = Path(tmp) / "source.tar"
            ARTIFACT_MODULE.pack(root, archive)
            destination = Path(tmp) / "relocated"
            ARTIFACT_MODULE.extract(archive, destination)
            for arch in contract.SINGLE_TARGETS:
                for relative in (
                    "source-manifest.json",
                    "Alloto.app/Contents/Info.plist",
                    "Alloto.app/Contents/MacOS/alloto-desktop",
                ):
                    self.assertEqual(
                        (root / arch / relative).read_bytes(),
                        (destination / arch / relative).read_bytes(),
                        f"{arch}/{relative}",
                    )
                executable = destination / arch / "Alloto.app" / "Contents" / "MacOS" / \
                    contract.EXECUTABLE_NAME
                self.assertEqual(stat.S_IMODE(executable.stat().st_mode), 0o755)

    def test_pack_validates_both_target_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            manifest = root / "arm64" / contract.SINGLE_MANIFEST_NAME
            document = json.loads(manifest.read_text(encoding="utf-8"))
            document["version"] = "0.1.2"
            manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                                encoding="utf-8")
            archive = Path(tmp) / "source.tar"
            with self.assertRaises(contract.GuardError):
                ARTIFACT_MODULE.pack(root, archive)
            self.assertFalse(archive.exists())

    def test_round_trip_accepts_zero_byte_single_bundle_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            empty = root / "arm64" / "Alloto.app" / "Contents" / "Resources" / "empty"
            empty.parent.mkdir(parents=True)
            empty.write_bytes(b"")
            record = support.single_record(root / "arm64", "arm64", "0.1.1")
            (root / "arm64" / contract.SINGLE_MANIFEST_NAME).write_text(
                json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            archive = Path(tmp) / "source.tar"
            ARTIFACT_MODULE.pack(root, archive)
            destination = Path(tmp) / "relocated"
            ARTIFACT_MODULE.extract(archive, destination)
            self.assertEqual(
                (destination / "arm64" / "Alloto.app" / "Contents" / "Resources" /
                 "empty").read_bytes(),
                b"",
            )


if __name__ == "__main__":
    unittest.main()
