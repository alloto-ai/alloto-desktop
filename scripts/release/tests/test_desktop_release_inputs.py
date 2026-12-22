"""Offline tests for the non-signing desktop release staging/selection helper.

Every fixture here is inert test data. Nothing signs, notarizes, mounts,
installs, publishes, downloads, or reads a credential.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HELPER = REPO_ROOT / "scripts" / "release" / "desktop-release-inputs.py"
REHEARSAL = REPO_ROOT / "scripts" / "release" / "rehearse-release.py"


def load_helper():
    spec = importlib.util.spec_from_file_location("alloto_desktop_release_inputs", HELPER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HELPER_MODULE = load_helper()

VERSION = "0.1.0"
REF = "refs/tags/v0.1.0"
SHA = "a" * 40
RUN_ID = "424242"
ATTEMPT = "1"
TARGET_RUN = "999"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def macho(cpu: int) -> bytes:
    return struct.pack("<8I", 0xFEEDFACF, cpu, 0, 2, 1, 24, 0, 0)


MACHO = {"arm64": macho(0x0100000C), "x86_64": macho(0x01000007)}


def make_app(root: Path, arch: str, version: str = VERSION) -> Path:
    app = root / "Alloto.app"
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    executable.parent.mkdir(parents=True, exist_ok=True)
    executable.write_bytes(MACHO[arch])
    executable.chmod(0o755)
    info = {
        "CFBundleIdentifier": "ai.alloto.desktop",
        "CFBundleExecutable": "alloto-desktop",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSMinimumSystemVersion": "12.0",
    }
    with (app / "Contents" / "Info.plist").open("wb") as stream:
        plistlib.dump(info, stream)
    (app / "Contents" / "Resources").mkdir(parents=True, exist_ok=True)
    (app / "Contents" / "Resources" / "empty.txt").write_bytes(b"")
    return app


def source_manifest(app: Path, arch: str, *, run_id: str = RUN_ID,
                    attempt: str = ATTEMPT, ref: str = REF, sha: str = SHA,
                    version: str = VERSION, origin_main: str | None = None) -> dict:
    executable = app / "Contents" / "MacOS" / "alloto-desktop"
    tree = HELPER_MODULE.tree_digest(app)
    return {
        "schema": HELPER_MODULE.SINGLE_SCHEMA,
        "kind": HELPER_MODULE.SINGLE_KIND,
        "regular": True,
        "test_endpoint": False,
        "repository": HELPER_MODULE.REPOSITORY,
        "ref": ref,
        "sha": sha,
        "version": version,
        "arch": arch,
        "run": {"id": run_id, "attempt": attempt, "arch": arch},
        "producer": {"hosted": True, "native": True, "arch": arch},
        "build": {"secret_free": True, "origin_main": origin_main or sha},
        "app": {
            "bundle_identifier": "ai.alloto.desktop",
            "executable": "Alloto.app/Contents/MacOS/alloto-desktop",
            "architectures": arch,
            "executable_sha256": sha256(executable),
            "executable_bytes": executable.stat().st_size,
            "tree_sha256": tree["sha256"],
            "tree_bytes": tree["bytes"],
        },
    }


def make_slice(root: Path, arch: str, **kwargs) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    app = make_app(root, arch)
    manifest = source_manifest(app, arch, **kwargs)
    (root / "source-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return root


def make_pe(machine: int) -> bytes:
    pe_offset = 0x80
    header = bytearray(pe_offset + 24)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, pe_offset)
    header[pe_offset:pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<H", header, pe_offset + 4, machine)
    return bytes(header) + b"installer-body"


class SliceTests(unittest.TestCase):
    def test_pack_and_unpack_preserves_mode_and_manifest(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            slice_root = make_slice(root / "slice", "arm64")
            archive = root / "slice.tar"
            manifest = HELPER_MODULE.pack_slice(slice_root, archive)
            self.assertEqual(manifest["arch"], "arm64")
            destination = root / "out"
            HELPER_MODULE.unpack_slice(archive, destination)
            executable = destination / "Alloto.app" / "Contents" / "MacOS" / "alloto-desktop"
            self.assertTrue(os.access(executable, os.X_OK))
            self.assertEqual(sha256(executable), sha256(slice_root / "Alloto.app" / "Contents" / "MacOS" / "alloto-desktop"))

    def test_unpack_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            archive = root / "bad.tar"
            with tarfile.open(archive, "w") as tar:
                member = tarfile.TarInfo("../escape")
                member.size = 1
                import io

                tar.addfile(member, io.BytesIO(b"x"))
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.unpack_slice(archive, root / "out")

    def test_pack_slice_rejects_wrong_layout(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            make_slice(root / "slice", "arm64")
            (root / "slice" / "extra").write_bytes(b"x")
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.pack_slice(root / "slice", root / "slice.tar")


class WindowsTests(unittest.TestCase):
    def test_windows_input_records_exact_bytes(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            installer = root / "alloto-desktop_0.1.0_x64-setup.exe"
            installer.write_bytes(make_pe(0x8664))
            document = HELPER_MODULE.windows_input(
                installer, version=VERSION, ref=REF, sha=SHA,
                run_id=RUN_ID, run_attempt=ATTEMPT, arch="x86_64",
            )
            self.assertEqual(document["files"][0]["sha256"], sha256(installer))
            self.assertEqual(document["installer"]["pe_arch"], "x86_64")

    def test_windows_input_rejects_wrong_pe_arch(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            installer = root / "alloto-desktop_0.1.0_x64-setup.exe"
            installer.write_bytes(make_pe(0xAA64))
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.windows_input(
                    installer, version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, run_attempt=ATTEMPT, arch="x86_64",
                )


class FakeGitHub:
    """Inert same-run job/artifact proof for offline tests."""

    def prove_job(self, run_id: str, attempt: str, target: str) -> dict:
        return {"id": 1000 + int(attempt), "name": HELPER_MODULE.JOB_NAMES[target], "conclusion": "success"}

    def prove_artifact(self, run_id: str, name: str) -> dict:
        return {"id": 2000, "digest": "sha256:" + "c" * 64, "size_in_bytes": 123}


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def native_artifact(root: Path, target: str, attempt: str, *, run_id: str = RUN_ID,
                    ref: str = REF, tamper: bool = False) -> Path:
    directory = root / f"desktop-native-{target}-r{run_id}-a{attempt}"
    directory.mkdir(parents=True, exist_ok=True)
    platform, wire_arch = target.split("-", 1)
    if platform == "macos":
        signing_arch = "arm64" if wire_arch == "aarch64" else "x86_64"
        with tempfile.TemporaryDirectory() as raw:
            slice_root = make_slice(Path(raw) / "slice", signing_arch, attempt=attempt)
            archive = directory / "source-slice.tar"
            manifest = HELPER_MODULE.pack_slice(slice_root, archive)
            archive_bytes = archive.read_bytes()
            meta = HELPER_MODULE.slice_metadata(
                slice_root, manifest, archive, signing_arch=signing_arch,
            )
        if tamper:
            archive.write_bytes(archive_bytes[:-1])
        else:
            archive.write_bytes(archive_bytes)
        write_json(directory / "slice.json", meta)
    else:
        installer = directory / f"alloto-desktop_{VERSION}_{HELPER_MODULE.PACKAGE_ARCH[wire_arch]}-setup.exe"
        installer.write_bytes(make_pe(0x8664 if wire_arch == "x86_64" else 0xAA64))
        document = HELPER_MODULE.windows_input(
            installer, version=VERSION, ref=ref, sha=SHA,
            run_id=run_id, run_attempt=attempt, arch=wire_arch,
        )
        write_json(directory / "windows-input.json", document)
    return directory


class SelectionTests(unittest.TestCase):
    def test_select_uses_highest_producer_attempt_not_consumer_attempt(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for target in HELPER_MODULE.TARGETS:
                native_artifact(root, target, "1")
                native_artifact(root, target, "2")
            output = root / "selection.json"
            document = HELPER_MODULE.select(
                root, "desktop-native", version=VERSION, ref=REF, sha=SHA,
                run_id=RUN_ID, out=output, api=FakeGitHub(),
            )
            self.assertEqual(
                {target: entry["attempt"] for target, entry in document["targets"].items()},
                {target: "2" for target in HELPER_MODULE.TARGETS},
            )

    def test_select_fails_closed_when_a_target_is_missing(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for target in HELPER_MODULE.TARGETS[:-1]:
                native_artifact(root, target, "1")
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root, "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=FakeGitHub(),
                )

    def test_select_rejects_a_different_run(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for target in HELPER_MODULE.TARGETS:
                native_artifact(root, target, "1", run_id="123")
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root, "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=FakeGitHub(),
                )

    def test_select_rejects_tampered_slice(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for target in HELPER_MODULE.TARGETS:
                native_artifact(root, target, "1", tamper=(target == "macos-aarch64"))
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root, "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=FakeGitHub(),
                )


class GitHubProofTests(unittest.TestCase):
    def _client(self, responses):
        client = HELPER_MODULE.GitHubActionsClient("test-token")
        client._get = lambda path: responses(path)
        return client

    def test_job_and_artifact_identity_are_recorded(self):
        def responses(path):
            if "/attempts/2/jobs" in path:
                return {"jobs": [{
                    "id": 77, "name": "native (macos-aarch64)",
                    "status": "completed", "conclusion": "success",
                }]}
            if "/artifacts" in path:
                return {"artifacts": [{
                    "id": 88, "name": "desktop-native-macos-aarch64-r424242-a2",
                    "expired": False, "digest": "sha256:" + "d" * 64,
                    "size_in_bytes": 99, "workflow_run": {"id": int(RUN_ID)},
                }]}
            self.fail(path)

        client = self._client(responses)
        self.assertEqual(client.prove_job(RUN_ID, "2", "macos-aarch64")["id"], 77)
        self.assertEqual(
            client.prove_artifact(RUN_ID, "desktop-native-macos-aarch64-r424242-a2")["id"], 88
        )

    def test_failed_job_and_expired_artifact_fail_closed(self):
        def failed(path):
            if "/jobs" in path:
                return {"jobs": [{
                    "id": 77, "name": "native (macos-aarch64)",
                    "status": "completed", "conclusion": "failure",
                }]}
            return {"artifacts": [{
                "id": 88, "name": "desktop-native-macos-aarch64-r424242-a2",
                "expired": True, "digest": None, "size_in_bytes": 99,
                "workflow_run": {"id": int(RUN_ID)},
            }]}

        client = self._client(failed)
        with self.assertRaises(HELPER_MODULE.InputError):
            client.prove_job(RUN_ID, "2", "macos-aarch64")
        with self.assertRaises(HELPER_MODULE.InputError):
            client.prove_artifact(RUN_ID, "desktop-native-macos-aarch64-r424242-a2")

    def test_select_refuses_a_failed_producer_job(self):
        class FailedJob(FakeGitHub):
            def prove_job(self, run_id: str, attempt: str, target: str) -> dict:
                if target == "windows-aarch64":
                    raise HELPER_MODULE.InputError("job failed")
                return super().prove_job(run_id, attempt, target)

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for target in HELPER_MODULE.TARGETS:
                native_artifact(root, target, "1")
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root, "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=FailedJob(),
                )


class EndToEndTests(unittest.TestCase):
    def _selection(self, root: Path) -> Path:
        for target in HELPER_MODULE.TARGETS:
            native_artifact(root, target, "1")
        output = root / "selection.json"
        HELPER_MODULE.select(
            root, "desktop-native", version=VERSION, ref=REF, sha=SHA,
            run_id=RUN_ID, out=output, api=FakeGitHub(),
        )
        return output

    def test_materialize_build_stage_verify_and_rehearse(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            selection = self._selection(root)
            source = root / "source"
            windows = root / "windows"
            HELPER_MODULE.materialize(
                selection, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                origin_main=SHA, mac_out=source, windows_out=windows,
            )
            self.assertEqual({entry.name for entry in source.iterdir()}, {"arm64", "x86_64"})
            for arch in ("arm64", "x86_64"):
                self.assertEqual(
                    {entry.name for entry in (source / arch).iterdir()},
                    {"Alloto.app", "source-manifest.json"},
                )
            sealed = root / "sealed"
            for arch in ("arm64", "x86_64"):
                arch_root = sealed / arch
                arch_root.mkdir(parents=True)
                app_source = source / arch / "Alloto.app"
                shutil.copytree(app_source, arch_root / "Alloto.app")
                tag = "aarch64" if arch == "arm64" else "x64"
                dmg = arch_root / f"Alloto_{VERSION}_{tag}.dmg"
                dmg.write_bytes(b"dmg-" + arch.encode())
                archive = arch_root / f"Alloto_{VERSION}_{tag}.app.tar.gz"
                archive.write_bytes(b"archive-" + arch.encode())
                executable = arch_root / "Alloto.app" / "Contents" / "MacOS" / "alloto-desktop"
                write_json(arch_root / "sealed-manifest.json", {
                    "schema": HELPER_MODULE.SEALED_SCHEMA,
                    "kind": HELPER_MODULE.SEALED_KIND,
                    "version": VERSION,
                    "arch": arch,
                    "source_manifest_sha256": sha256(source / arch / "source-manifest.json"),
                    "app_notarized_and_stapled": True,
                    "app_executable_sha256": sha256(executable),
                    "dmg": dmg.name,
                    "dmg_bytes": dmg.stat().st_size,
                    "dmg_sha256": sha256(dmg),
                    "archive": archive.name,
                    "archive_bytes": archive.stat().st_size,
                    "archive_sha256": sha256(archive),
                })
            stage = root / "stage"
            records = root / "records"
            HELPER_MODULE.build_stage(
                sealed, windows, version=VERSION, ref=REF, sha=SHA,
                run_id=RUN_ID, source=source, selection=selection,
                out=stage, records_out=records,
            )
            artifact = root / "artifact"
            shutil.copytree(stage, artifact / "alloto-release-stage")
            shutil.copytree(records, artifact / "alloto-release-records")
            HELPER_MODULE.verify_stage(artifact, version=VERSION, sha=SHA, run_id=RUN_ID)
            plan = root / "plan.json"
            HELPER_MODULE.write_rehearsal_plan(
                stage, records / "stage-manifest.json", version=VERSION, ref=REF,
                sha=SHA, run_id=RUN_ID, published_at="2026-12-28T03:00:00Z", out=plan,
            )
            downloads = root / "downloads.json"
            subprocess.run(
                [sys.executable, "-B", str(REHEARSAL), "--plan", str(plan),
                 "--downloads-out", str(downloads)],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [sys.executable, "-B", str(REHEARSAL), "--plan", str(plan),
                 "--downloads-check", str(downloads)],
                check=True,
                capture_output=True,
                text=True,
            )
            manifest = json.loads(downloads.read_text())
            self.assertEqual(len(manifest["downloads"]), 4)
            self.assertEqual(manifest["version"], VERSION)

    def test_verify_stage_rejects_tampered_installer(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            selection = self._selection(root)
            source = root / "source"
            windows = root / "windows"
            HELPER_MODULE.materialize(
                selection, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                origin_main=SHA, mac_out=source, windows_out=windows,
            )
            sealed = root / "sealed"
            for arch in ("arm64", "x86_64"):
                arch_root = sealed / arch
                arch_root.mkdir(parents=True)
                shutil.copytree(source / arch / "Alloto.app", arch_root / "Alloto.app")
                tag = "aarch64" if arch == "arm64" else "x64"
                dmg = arch_root / f"Alloto_{VERSION}_{tag}.dmg"
                dmg.write_bytes(b"dmg-" + arch.encode())
                archive = arch_root / f"Alloto_{VERSION}_{tag}.app.tar.gz"
                archive.write_bytes(b"archive-" + arch.encode())
                executable = arch_root / "Alloto.app" / "Contents" / "MacOS" / "alloto-desktop"
                write_json(arch_root / "sealed-manifest.json", {
                    "schema": HELPER_MODULE.SEALED_SCHEMA,
                    "kind": HELPER_MODULE.SEALED_KIND,
                    "version": VERSION,
                    "arch": arch,
                    "source_manifest_sha256": sha256(source / arch / "source-manifest.json"),
                    "app_notarized_and_stapled": True,
                    "app_executable_sha256": sha256(executable),
                    "dmg": dmg.name,
                    "dmg_bytes": dmg.stat().st_size,
                    "dmg_sha256": sha256(dmg),
                    "archive": archive.name,
                    "archive_bytes": archive.stat().st_size,
                    "archive_sha256": sha256(archive),
                })
            stage = root / "stage"
            records = root / "records"
            HELPER_MODULE.build_stage(
                sealed, windows, version=VERSION, ref=REF, sha=SHA,
                run_id=RUN_ID, source=source, selection=selection,
                out=stage, records_out=records,
            )
            artifact = root / "artifact"
            shutil.copytree(stage, artifact / "alloto-release-stage")
            shutil.copytree(records, artifact / "alloto-release-records")
            victim = artifact / "alloto-release-stage" / "desktop" / f"v{VERSION}" / "windows" / "x86_64" / f"Alloto-{VERSION}-x86_64-setup.exe"
            victim.write_bytes(victim.read_bytes() + b"tamper")
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.verify_stage(artifact, version=VERSION, sha=SHA, run_id=RUN_ID)


if __name__ == "__main__":
    unittest.main()
