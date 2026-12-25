"""Offline tests for the non-signing desktop release staging/selection helper.

Every fixture here is inert test data. Nothing signs, notarizes, mounts,
installs, publishes, downloads, or reads a credential.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest.mock import patch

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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
                    version: str = VERSION, origin_main: str | None = None,
                    producer: dict | None = None) -> dict:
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
        "producer": producer or {"hosted": True, "native": True, "arch": arch},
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
    return bytes(header) + b"payload-body"


def write_fake_7z(path: Path, bundled: bytes, *, entries=None, symlink: bool = False,
                  solid: bool = True, extraction_status: int = 0, hang: bool = False) -> Path:
    if entries is None:
        entries = [(r"$INSTDIR\alloto-desktop.exe", len(bundled))]
    path.parent.mkdir(parents=True, exist_ok=True)
    script = (
        "#!/usr/bin/env python3\n"
        "import base64, sys, time\n"
        f"BUNDLED = base64.b64decode({base64.b64encode(bundled).decode()!r})\n"
        f"ENTRIES = {entries!r}\n"
        f"SYMLINK = {symlink!r}\n"
        f"SOLID = {('+' if solid else '-')!r}\n"
        f"STATUS = {extraction_status!r}\n"
        f"HANG = {hang!r}\n"
        "ARGS = sys.argv[1:]\n"
        "if ARGS and ARGS[0] == 'l':\n"
        "    print('7-Zip fake')\n"
        "    print('--')\n"
        "    print('Path = installer.exe')\n"
        "    print('Type = Nsis')\n"
        "    print('Solid = ' + SOLID)\n"
        "    print('----------')\n"
        "    for name, size in ENTRIES:\n"
        "        print('Path = ' + name)\n"
        "        print('Folder = -')\n"
        "        if size is not None:\n"
        "            print('Size = ' + str(size))\n"
        "        print('Solid = ' + SOLID)\n"
        "        if SYMLINK:\n"
        "            print('Symbolic Link = target.bin')\n"
        "        print('')\n"
        "    sys.exit(0)\n"
        "if ARGS and ARGS[0] == 'x':\n"
        "    matches = [name for name, _ in ENTRIES if '-i!' + name in ARGS]\n"
        "    if '-so' not in ARGS or '-spd' not in ARGS or len(matches) != 1:\n"
        "        sys.exit(2)\n"
        "    sys.stdout.buffer.write(BUNDLED if matches[0].lower().endswith('alloto-desktop.exe') else b'other')\n"
        "    sys.stdout.buffer.flush()\n"
        "    if HANG:\n"
        "        time.sleep(10)\n"
        "    sys.exit(STATUS)\n"
        "sys.exit(2)\n"
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def make_nsis_installer(path: Path) -> Path:
    path.write_bytes(make_pe(0x14C) + b"nsis-compressed-payload")
    return path


class SourceManifestTests(unittest.TestCase):
    def _validate(self, root: Path, arch: str, producer: dict) -> dict:
        app = make_app(root, arch)
        manifest = source_manifest(app, arch, producer=producer)
        return HELPER_MODULE.validate_source_manifest(
            manifest, app, version=VERSION, ref=REF, sha=SHA,
            signing_arch=arch, origin_main=SHA,
        )

    def test_native_default_and_the_one_arm_cross_producer_are_accepted(self):
        for arch, producer in (
            ("arm64", {"hosted": True, "native": True, "arch": "arm64"}),
            ("x86_64", {"hosted": True, "native": True, "arch": "x86_64"}),
            ("arm64", {"hosted": True, "native": False, "arch": "x86_64"}),
        ):
            with self.subTest(arch=arch, producer=producer), \
                    tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                document = self._validate(root, arch, producer)
                self.assertEqual(document["producer"], producer)
                self.assertEqual(document["arch"], arch)

    def test_forged_or_other_cross_producers_fail_closed(self):
        cases = {
            "arm native on intel": ("arm64", {"hosted": True, "native": True,
                                              "arch": "x86_64"}),
            "intel native on arm": ("x86_64", {"hosted": True, "native": True,
                                               "arch": "arm64"}),
            "arm cross on arm": ("arm64", {"hosted": True, "native": False,
                                           "arch": "arm64"}),
            "intel cross": ("x86_64", {"hosted": True, "native": False,
                                       "arch": "x86_64"}),
            "unhosted cross": ("arm64", {"hosted": False, "native": False,
                                         "arch": "x86_64"}),
            "non-boolean native": ("arm64", {"hosted": True, "native": "yes",
                                             "arch": "x86_64"}),
            "unknown producer arch": ("arm64", {"hosted": True, "native": False,
                                                "arch": "aarch64"}),
        }
        for label, (arch, producer) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as raw:
                with self.assertRaises(HELPER_MODULE.InputError):
                    self._validate(Path(raw), arch, producer)

    def test_slice_metadata_rejects_a_forged_producer(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            slice_root = make_slice(root / "slice", "arm64", producer={
                "hosted": True, "native": True, "arch": "x86_64",
            })
            archive = root / "source-slice.tar"
            HELPER_MODULE.pack_slice(slice_root, archive)
            meta = json.loads((slice_root / "source-manifest.json").read_text())
            document = HELPER_MODULE.slice_metadata(
                slice_root, meta, archive, signing_arch="arm64",
            )
            pack = root / "pack"
            pack.mkdir()
            shutil.copyfile(archive, pack / "source-slice.tar")
            write_json(pack / "slice.json", document)
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.verify_source_slice(
                    pack, version=VERSION, ref=REF, sha=SHA,
                    signing_arch="arm64", origin_main=SHA,
                )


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


class ZipExtractionTests(unittest.TestCase):
    def _zip(self, entries: list[tuple[str, bytes, int]]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
            for name, data, mode in entries:
                info = zipfile.ZipInfo(name)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (mode << 16)
                bundle.writestr(info, data)
        return buffer.getvalue()

    def test_safe_zip_extracts_nested_files(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            archive = root / "safe.zip"
            archive.write_bytes(self._zip([("nested/file.bin", b"data", stat.S_IFREG | 0o644)]))
            destination = root / "out"
            HELPER_MODULE.extract_verified_zip(archive, destination)
            self.assertEqual((destination / "nested" / "file.bin").read_bytes(), b"data")

    def test_zip_rejects_traversal_absolute_backslash_duplicates_and_links(self):
        bad_entries = [
            [("../escape", b"x", stat.S_IFREG | 0o644)],
            [("/absolute", b"x", stat.S_IFREG | 0o644)],
            [(r"windows\escape", b"x", stat.S_IFREG | 0o644)],
            [("same", b"x", stat.S_IFREG | 0o644), ("SAME", b"y", stat.S_IFREG | 0o644)],
            [("link", b"target", stat.S_IFLNK | 0o777)],
            [("file", b"x", stat.S_IFREG | 0o644), ("file/child", b"y", stat.S_IFREG | 0o644)],
        ]
        for entries in bad_entries:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                archive = root / "bad.zip"
                archive.write_bytes(self._zip(entries))
                destination = root / "out"
                with self.assertRaises(HELPER_MODULE.InputError):
                    HELPER_MODULE.extract_verified_zip(archive, destination)
                self.assertFalse(destination.exists())
                self.assertFalse((root / "escape").exists())


class WindowsTests(unittest.TestCase):
    def _document(self, root: Path, installer_name: str, arch: str, bundled_machine: int,
                  *, installer_machine: int = 0x14C):
        installer = root / installer_name
        installer.write_bytes(make_pe(installer_machine) + b"nsis-compressed-payload")
        bundled = make_pe(bundled_machine) + b"bundled-app"
        tool = write_fake_7z(root / "7z", bundled)
        document = HELPER_MODULE.windows_input(
            installer, version=VERSION, ref=REF, sha=SHA,
            run_id=RUN_ID, run_attempt=ATTEMPT, arch=arch, seven_zip=tool,
        )
        return installer, bundled, tool, document

    def test_windows_input_proves_i386_launcher_and_bundled_amd64_arm64(self):
        for arch, machine in (("x86_64", 0x8664), ("aarch64", 0xAA64)):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                suffix = HELPER_MODULE.PACKAGE_ARCH[arch]
                installer, bundled, tool, document = self._document(
                    root, f"alloto-desktop_{VERSION}_{suffix}-setup.exe", arch, machine
                )
                self.assertEqual(document["files"][0]["sha256"], sha256(installer))
                self.assertEqual(document["installer"]["sha256"], sha256(installer))
                self.assertEqual(document["installer"]["bytes"], installer.stat().st_size)
                self.assertEqual(document["installer"]["launcher_pe_arch"], "i386")
                self.assertEqual(document["installer"]["bundled"]["name"], "alloto-desktop.exe")
                self.assertEqual(document["installer"]["bundled"]["sha256"], sha256_bytes(bundled))
                self.assertEqual(document["installer"]["bundled"]["bytes"], len(bundled))
                self.assertEqual(document["installer"]["bundled"]["pe_arch"], arch)
                self.assertNotEqual(document["files"][0]["sha256"], document["installer"]["bundled"]["sha256"])
                HELPER_MODULE.verify_windows_input(
                    document, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                    attempt=ATTEMPT, arch=arch, installer_path=root, seven_zip=tool,
                )

    def test_windows_input_rejects_wrong_bundled_arch_even_with_valid_i386_stub(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            with self.assertRaises(HELPER_MODULE.InputError):
                self._document(root, f"alloto-desktop_{VERSION}_arm64-setup.exe", "aarch64", 0x8664)

    def test_windows_input_rejects_non_i386_launcher(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            with self.assertRaises(HELPER_MODULE.InputError):
                self._document(root, f"alloto-desktop_{VERSION}_x64-setup.exe", "x86_64",
                               0x8664, installer_machine=0x8664)

    def test_verify_windows_input_rejects_forged_bundled_record(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            installer, bundled, tool, document = self._document(
                root, f"alloto-desktop_{VERSION}_x64-setup.exe", "x86_64", 0x8664
            )
            forged = json.loads(json.dumps(document))
            forged["installer"]["bundled"]["pe_arch"] = "aarch64"
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.verify_windows_input(
                    forged, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                    attempt=ATTEMPT, arch="x86_64", installer_path=root,
                )
            wrong_payload = write_fake_7z(root / "7z-wrong", make_pe(0xAA64) + b"other")
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.verify_windows_input(
                    document, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                    attempt=ATTEMPT, arch="x86_64", installer_path=root,
                    seven_zip=wrong_payload,
                )

    def test_nsis_listing_rejects_unsafe_or_duplicate_members(self):
        bad_entries = [
            [(r"..\escape.exe", 10), (r"$INSTDIR\alloto-desktop.exe", 10)],
            [("/absolute.exe", 10), (r"$INSTDIR\alloto-desktop.exe", 10)],
            [("C:\\absolute.exe", 10), (r"$INSTDIR\alloto-desktop.exe", 10)],
            [(r"$INSTDIR\alloto-desktop.exe", 10), (r"$OTHER\alloto-desktop.exe", 10)],
            [(r"$INSTDIR\alloto-desktop.exe", 10), (r"$INSTDIR\Alloto-Desktop.exe", 10)],
        ]
        for entries in bad_entries:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                installer = make_nsis_installer(root / f"alloto-desktop_{VERSION}_x64-setup.exe")
                tool = write_fake_7z(root / "7z", make_pe(0x8664), entries=entries)
                with self.assertRaises(HELPER_MODULE.InputError):
                    HELPER_MODULE.windows_input(
                        installer, version=VERSION, ref=REF, sha=SHA,
                        run_id=RUN_ID, run_attempt=ATTEMPT, arch="x86_64", seven_zip=tool,
                    )

    def test_solid_nsis_inspects_exact_app_with_missing_or_blank_size(self):
        for size in (None, ""):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                installer = make_nsis_installer(root / "fixture.exe")
                bundled = make_pe(0xAA64)
                tool = write_fake_7z(root / "7z", bundled, entries=[
                    (r"$INSTDIR\other.bin", None), (r"$INSTDIR\alloto-desktop.exe", size),
                ])
                self.assertEqual(HELPER_MODULE.inspect_windows_installer(installer, tool)["bundled"], {
                    "name": "alloto-desktop.exe", "sha256": sha256_bytes(bundled),
                    "bytes": len(bundled), "pe_arch": "aarch64",
                })

    def test_solid_nsis_with_unknown_size_still_rejects_wrong_arch(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            installer = make_nsis_installer(root / f"alloto-desktop_{VERSION}_arm64-setup.exe")
            tool = write_fake_7z(root / "7z", make_pe(0x8664), entries=[("alloto-desktop.exe", None)])
            with self.assertRaisesRegex(HELPER_MODULE.InputError, "x86_64, expected aarch64"):
                HELPER_MODULE.windows_input(
                    installer, version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, run_attempt=ATTEMPT, arch="aarch64", seven_zip=tool,
                )

    def test_nsis_rejects_missing_size_on_non_solid_and_invalid_size_on_solid(self):
        for solid, size in ((False, None), (True, "invalid")):
            with self.subTest(solid=solid, size=size), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                installer = make_nsis_installer(root / "fixture.exe")
                tool = write_fake_7z(root / "7z", make_pe(0x8664),
                                     entries=[("alloto-desktop.exe", size)], solid=solid)
                with self.assertRaisesRegex(HELPER_MODULE.InputError, "no valid size"):
                    HELPER_MODULE.inspect_windows_installer(installer, tool)

    def test_nsis_rejects_unproven_byte_count_or_extraction(self):
        bundled = make_pe(0x8664)
        for body, size, status, expected in (
            (bundled * 2, None, 0, "exceeds the extraction bound"),
            (bundled, len(bundled) - 1, 0, "does not match the listed size"),
            (bundled, len(bundled) + 1, 0, "does not match the listed size"),
            (b"", None, 0, "empty"),
            (bundled, None, 1, "exit code 1"),
        ):
            with self.subTest(size=size, status=status, expected=expected), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                installer = make_nsis_installer(root / "fixture.exe")
                tool = write_fake_7z(root / "7z", body, entries=[("alloto-desktop.exe", size)],
                                     extraction_status=status)
                with patch.object(HELPER_MODULE, "MAX_NSIS_EXTRACT_BYTES", 256):
                    with self.assertRaisesRegex(HELPER_MODULE.InputError, expected):
                        HELPER_MODULE.inspect_windows_installer(installer, tool)

    def test_nsis_extraction_times_out_waiting_for_stdout(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            installer = make_nsis_installer(root / "fixture.exe")
            tool = write_fake_7z(root / "7z", make_pe(0x8664), hang=True)
            with patch.object(HELPER_MODULE, "NSIS_EXTRACT_TIMEOUT", 1, create=True):
                with self.assertRaisesRegex(HELPER_MODULE.InputError, "timed out"):
                    HELPER_MODULE.inspect_windows_installer(installer, tool)

    def test_nsis_listing_rejects_symlink_payload(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            installer = make_nsis_installer(root / f"alloto-desktop_{VERSION}_x64-setup.exe")
            tool = write_fake_7z(root / "7z", make_pe(0x8664), symlink=True)
            with self.assertRaisesRegex(HELPER_MODULE.InputError, "link"):
                HELPER_MODULE.windows_input(
                    installer, version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, run_attempt=ATTEMPT, arch="x86_64", seven_zip=tool,
                )


class FakeResponse:
    def __init__(self, data: bytes):
        self._data = data
        self._offset = 0
        self.status = 200
        self.headers = {"Content-Length": str(len(data))}

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunk = self._data[self._offset:]
            self._offset = len(self._data)
            return chunk
        chunk = self._data[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk

    def getcode(self) -> int:
        return self.status

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ScriptedGitHub(HELPER_MODULE.GitHubActionsClient):
    """Offline same-run job/artifact proof plus archive redirection."""

    def __init__(self, artifacts: list[dict], zips: dict[int, bytes], *,
                 failed_jobs: set[tuple[str, str]] | None = None,
                 redirect_host: str | None = None,
                 missing_zips: set[int] | None = None):
        super().__init__("test-token")
        self.artifacts = artifacts
        self.zips = zips
        self.failed_jobs = failed_jobs or set()
        self.redirect_host = redirect_host
        self.missing_zips = missing_zips or set()
        self.requests: list[object] = []
        self._redirected: set[int] = set()

    def _get(self, path: str) -> dict:
        if "/jobs" in path:
            attempt = path.split("/attempts/", 1)[1].split("/jobs", 1)[0]
            jobs = []
            for target, job_name in HELPER_MODULE.JOB_NAMES.items():
                prefix = "desktop-release-stage-" if target == "stage" else f"desktop-native-{target}-"
                if not any(row["name"].startswith(prefix) for row in self.artifacts):
                    continue
                conclusion = "failure" if (target, attempt) in self.failed_jobs else "success"
                jobs.append({
                    "id": 1000 + int(attempt), "name": job_name,
                    "status": "completed", "conclusion": conclusion,
                })
            return {"jobs": jobs}
        if "/artifacts" in path:
            return {"artifacts": self.artifacts}
        raise AssertionError(path)

    def _open_archive(self, request):
        self.requests.append(request)
        match = re.search(r"/actions/artifacts/(\d+)/zip$", request.full_url)
        if match is not None:
            artifact_id = int(match.group(1))
            if artifact_id in self.missing_zips:
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
            if self.redirect_host and artifact_id not in self._redirected:
                self._redirected.add(artifact_id)
                headers = {"Location": f"https://{self.redirect_host}/signed/{artifact_id}?sig=x"}
                raise urllib.error.HTTPError(request.full_url, 302, "Found", headers, None)
            return FakeResponse(self.zips[artifact_id])
        match = re.search(r"/signed/(\d+)\?", request.full_url)
        if match is None:
            raise AssertionError(request.full_url)
        return FakeResponse(self.zips[int(match.group(1))])


def artifact_row(name: str, artifact_id: int, data: bytes, *,
                 run_id: str = RUN_ID) -> dict:
    return {
        "id": artifact_id,
        "name": name,
        "expired": False,
        "digest": "sha256:" + sha256_bytes(data),
        "size_in_bytes": len(data),
        "workflow_run": {"id": int(run_id)},
    }


def make_zip_bytes(directory: Path) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(directory).as_posix()
            info = zipfile.ZipInfo(relative)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            bundle.writestr(info, path.read_bytes())
    return buffer.getvalue()


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def native_artifact(root: Path, target: str, attempt: str, *, run_id: str = RUN_ID,
                    ref: str = REF, tamper: bool = False,
                    producer: dict | None = None,
                    slice_producer: dict | None = None) -> Path:
    directory = root / f"desktop-native-{target}-r{run_id}-a{attempt}"
    directory.mkdir(parents=True, exist_ok=True)
    platform, wire_arch = target.split("-", 1)
    if platform == "macos":
        signing_arch = "arm64" if wire_arch == "aarch64" else "x86_64"
        with tempfile.TemporaryDirectory() as raw:
            slice_root = make_slice(Path(raw) / "slice", signing_arch, attempt=attempt,
                                    producer=producer)
            archive = directory / "source-slice.tar"
            manifest = HELPER_MODULE.pack_slice(slice_root, archive)
            archive_bytes = archive.read_bytes()
            meta = HELPER_MODULE.slice_metadata(
                slice_root, manifest, archive, signing_arch=signing_arch,
            )
        if slice_producer is not None:
            meta["producer"] = slice_producer
        if tamper:
            archive.write_bytes(archive_bytes[:-1])
        else:
            archive.write_bytes(archive_bytes)
        write_json(directory / "slice.json", meta)
    else:
        installer = directory / f"alloto-desktop_{VERSION}_{HELPER_MODULE.PACKAGE_ARCH[wire_arch]}-setup.exe"
        installer.write_bytes(make_pe(0x14C) + b"nsis-compressed-payload")
        machine = 0x8664 if wire_arch == "x86_64" else 0xAA64
        with tempfile.TemporaryDirectory() as raw:
            tool = write_fake_7z(Path(raw) / "7z", make_pe(machine) + b"bundled-app")
            document = HELPER_MODULE.windows_input(
                installer, version=VERSION, ref=ref, sha=SHA,
                run_id=run_id, run_attempt=attempt, arch=wire_arch, seven_zip=tool,
            )
        write_json(directory / "windows-input.json", document)
    return directory


def build_native_artifacts(root: Path, attempts: tuple[str, ...] = (ATTEMPT,),
                           *, targets=None, tamper_target: str | None = None,
                           producers: dict[str, dict] | None = None,
                           slice_producers: dict[str, dict] | None = None):
    targets = tuple(targets or HELPER_MODULE.TARGETS)
    rows: list[dict] = []
    zips: dict[int, bytes] = {}
    artifact_id = 2000
    for attempt in attempts:
        for target in targets:
            directory = native_artifact(
                root / attempt, target, attempt,
                tamper=(target == tamper_target),
                producer=(producers or {}).get(target),
                slice_producer=(slice_producers or {}).get(target),
            )
            data = make_zip_bytes(directory)
            row = artifact_row(directory.name, artifact_id, data)
            rows.append(row)
            zips[artifact_id] = data
            artifact_id += 1
    return rows, zips


MANUAL_REF = "refs/heads/main"
ARM_CROSS = {"hosted": True, "native": False, "arch": "x86_64"}


def arm_rehearsal_dirs(root: Path, attempt: str, *, version: str = VERSION,
                       ref: str = MANUAL_REF,
                       source_producer: dict | None = None,
                       companion_producer: dict | None = None,
                       tamper_dmg: bool = False,
                       app_tamper: str | None = None) -> tuple[Path, Path]:
    """Inert same-attempt ARM source slice plus unsigned DMG companion."""
    base = root / attempt
    source_dir = base / f"desktop-native-macos-aarch64-r{RUN_ID}-a{attempt}"
    companion_dir = base / f"desktop-rehearsal-dmg-macos-aarch64-r{RUN_ID}-a{attempt}"
    source_dir.mkdir(parents=True, exist_ok=True)
    companion_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as raw:
        slice_root = make_slice(
            Path(raw) / "slice", "arm64", attempt=attempt, ref=ref,
            producer=source_producer or ARM_CROSS,
        )
        archive = source_dir / "source-slice.tar"
        manifest = HELPER_MODULE.pack_slice(slice_root, archive)
        meta = HELPER_MODULE.slice_metadata(
            slice_root, manifest, archive, signing_arch="arm64",
        )
        write_json(source_dir / "slice.json", meta)
        dmg = companion_dir / f"Alloto_{version}_aarch64.dmg"
        dmg.write_bytes(f"unsigned-arm-dmg-fixture-{attempt}".encode())
        document = HELPER_MODULE.rehearsal_dmg(
            dmg, slice_root / HELPER_MODULE.APP_NAME, version=version, ref=ref,
            sha=SHA, run_id=RUN_ID, run_attempt=attempt,
            producer_arch=ARM_CROSS["arch"], native=ARM_CROSS["native"],
        )
        if companion_producer is not None:
            document["producer"] = companion_producer
        if app_tamper is not None:
            document["app"] = dict(document["app"], tree_sha256=app_tamper)
        write_json(companion_dir / "companion.json", document)
        if tamper_dmg:
            dmg.write_bytes(b"tampered-arm-dmg")
    return source_dir, companion_dir


def add_artifact(rows: list[dict], zips: dict[int, bytes], directory: Path,
                 artifact_id: int) -> None:
    data = make_zip_bytes(directory)
    rows.append(artifact_row(directory.name, artifact_id, data))
    zips[artifact_id] = data


class ArmRehearsalTests(unittest.TestCase):
    def stage(self, root: Path, rows: list[dict], zips: dict[int, bytes], *,
              failed_jobs: set[tuple[str, str]] | None = None):
        repo = root / "repo"
        repo.mkdir()
        api = ScriptedGitHub(rows, zips, failed_jobs=failed_jobs or set())
        record = HELPER_MODULE.stage_arm_rehearsal(
            repo, root / "downloads", version=VERSION, ref=MANUAL_REF, sha=SHA,
            run_id=RUN_ID, api=api,
        )
        return record, repo

    def test_build_rehearsal_dmg_stages_the_verified_app_with_udzo_srcfolder(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            slice_root = make_slice(root / "slice", "arm64")
            dmg = root / f"Alloto_{VERSION}_aarch64.dmg"
            commands = []

            def run(argv, **kwargs):
                commands.append(list(argv))
                if argv[0] == HELPER_MODULE.DITTO:
                    self.assertEqual(Path(argv[1]), slice_root / HELPER_MODULE.APP_NAME)
                    shutil.copytree(argv[1], argv[2])
                elif argv[0] == HELPER_MODULE.HDIUTIL:
                    source = Path(argv[argv.index("-srcfolder") + 1])
                    self.assertEqual({entry.name for entry in source.iterdir()},
                                     {HELPER_MODULE.APP_NAME, "Applications"})
                    self.assertEqual(os.readlink(source / "Applications"), "/Applications")
                    Path(argv[-1]).write_bytes(b"unsigned-arm-dmg")
                else:
                    self.fail(f"unexpected command: {argv}")

            with (patch.object(HELPER_MODULE.sys, "platform", "darwin"),
                  patch.object(HELPER_MODULE.subprocess, "run", side_effect=run)):
                built = HELPER_MODULE.build_rehearsal_dmg(
                    slice_root / HELPER_MODULE.APP_NAME, dmg, version=VERSION,
                )
            self.assertEqual(built, dmg)
            self.assertEqual(dmg.read_bytes(), b"unsigned-arm-dmg")
            self.assertEqual(len(commands), 2)
            ditto, hdiutil = commands
            stage = Path(hdiutil[hdiutil.index("-srcfolder") + 1])
            self.assertEqual(
                hdiutil,
                [HELPER_MODULE.HDIUTIL, "create", "-volname", "Alloto",
                 "-srcfolder", str(stage), "-ov", "-format", "UDZO", str(dmg)],
            )
            self.assertEqual(ditto[0], HELPER_MODULE.DITTO)
            self.assertEqual(ditto[1], str(slice_root / HELPER_MODULE.APP_NAME))
            self.assertEqual(Path(ditto[2]).name, HELPER_MODULE.APP_NAME)
            # The staging directory is private scratch and is removed again.
            self.assertFalse(stage.exists())

    def test_build_rehearsal_dmg_rejects_unsafe_inputs_without_running_tools(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            arm = make_slice(root / "arm", "arm64") / HELPER_MODULE.APP_NAME
            x64 = make_slice(root / "x64", "x86_64") / HELPER_MODULE.APP_NAME
            with patch.object(HELPER_MODULE.subprocess, "run",
                              side_effect=AssertionError("hdiutil/ditto must not run")):
                with patch.object(HELPER_MODULE.sys, "platform", "darwin"):
                    with self.assertRaisesRegex(
                        HELPER_MODULE.InputError, "expected arm64"
                    ):
                        HELPER_MODULE.build_rehearsal_dmg(
                            x64, root / f"Alloto_{VERSION}_aarch64.dmg", version=VERSION,
                        )
                    wrong_name = root / f"Alloto_{VERSION}_x86_64.dmg"
                    with self.assertRaisesRegex(
                        HELPER_MODULE.InputError, "must be named"
                    ):
                        HELPER_MODULE.build_rehearsal_dmg(
                            arm, wrong_name, version=VERSION,
                        )
                    existing = root / f"Alloto_{VERSION}_aarch64.dmg"
                    existing.write_bytes(b"already-here")
                    with self.assertRaisesRegex(
                        HELPER_MODULE.InputError, "must not exist"
                    ):
                        HELPER_MODULE.build_rehearsal_dmg(
                            arm, existing, version=VERSION,
                        )
                with patch.object(HELPER_MODULE.sys, "platform", "linux"):
                    with self.assertRaisesRegex(
                        HELPER_MODULE.InputError, "requires macOS"
                    ):
                        HELPER_MODULE.build_rehearsal_dmg(
                            arm, root / f"Alloto_{VERSION}_aarch64.dmg", version=VERSION,
                        )

    def test_build_rehearsal_dmg_cli_is_wired_without_executing(self):
        args = HELPER_MODULE.build_parser().parse_args(
            [
                "build-rehearsal-dmg",
                "--app", "app",
                "--dmg", "dmg",
                "--version", VERSION,
            ]
        )
        self.assertEqual(args.func, HELPER_MODULE.command_build_rehearsal_dmg)

    def test_record_dmg_rejects_native_arm_companion(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            slice_root = make_slice(root / "slice", "arm64")
            dmg = root / f"Alloto_{VERSION}_aarch64.dmg"
            dmg.write_bytes(b"unsigned-arm-dmg")
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "exact Intel-to-ARM cross producer"
            ):
                HELPER_MODULE.rehearsal_dmg(
                    dmg, slice_root / HELPER_MODULE.APP_NAME, version=VERSION,
                    ref=MANUAL_REF, sha=SHA, run_id=RUN_ID, run_attempt=ATTEMPT,
                    producer_arch="arm64", native=True,
                )

    def test_record_dmg_cli_writes_the_exact_unsigned_companion(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            slice_root = make_slice(root / "slice", "arm64", ref=MANUAL_REF)
            dmg = root / f"Alloto_{VERSION}_aarch64.dmg"
            dmg.write_bytes(b"unsigned-arm-dmg")
            out = root / "companion.json"
            result = subprocess.run(
                [
                    sys.executable, "-B", str(HELPER), "record-dmg",
                    "--dmg", str(dmg),
                    "--app", str(slice_root / HELPER_MODULE.APP_NAME),
                    "--version", VERSION,
                    "--ref", MANUAL_REF,
                    "--sha", SHA,
                    "--run-id", RUN_ID,
                    "--run-attempt", ATTEMPT,
                    "--producer-arch", "x86_64",
                    "--out", str(out),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(document["schema"], HELPER_MODULE.REHEARSAL_DMG_SCHEMA)
            self.assertEqual(document["producer"], ARM_CROSS)
            self.assertEqual(document["dmg"]["sha256"], sha256(dmg))
            self.assertEqual(document["dmg"]["bytes"], dmg.stat().st_size)

    def test_stage_uses_the_exact_authenticated_same_attempt_artifacts(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            source, companion = arm_rehearsal_dirs(root, ATTEMPT)
            add_artifact(rows, zips, source, 5001)
            add_artifact(rows, zips, companion, 5002)
            record, repo = self.stage(root, rows, zips)
            out = repo / "target" / "packager" / HELPER_MODULE.ARM_REHEARSAL_ATTEMPT / "out"
            self.assertEqual(
                {entry.name for entry in os.scandir(out)},
                {HELPER_MODULE.APP_NAME, HELPER_MODULE.MANIFEST_NAME,
                 f"Alloto_{VERSION}_aarch64.dmg"},
            )
            self.assertEqual(record["run"]["attempt"], ATTEMPT)
            self.assertEqual(record["source"]["artifact_id"], 5001)
            self.assertEqual(record["dmg"]["artifact_id"], 5002)
            self.assertEqual(record["source"]["zip_sha256"], sha256_bytes(zips[5001]))
            self.assertEqual(record["dmg"]["zip_sha256"], sha256_bytes(zips[5002]))
            dmg = out / f"Alloto_{VERSION}_aarch64.dmg"
            self.assertEqual(record["dmg"]["sha256"], sha256(dmg))
            self.assertEqual(record["dmg"]["bytes"], dmg.stat().st_size)
            self.assertEqual(stat.S_IMODE((out / HELPER_MODULE.MANIFEST_NAME).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(dmg.stat().st_mode), 0o600)
            executable = out / HELPER_MODULE.APP_NAME / "Contents" / "MacOS" / "alloto-desktop"
            self.assertTrue(os.access(executable, os.X_OK))
            staged_manifest = json.loads(
                (out / HELPER_MODULE.MANIFEST_NAME).read_text(encoding="utf-8")
            )
            companion_manifest = json.loads(
                (companion / "companion.json").read_text(encoding="utf-8")
            )
            self.assertEqual(staged_manifest["app"], companion_manifest["app"])

    def _source_with_manifest(self, root: Path):
        source, companion = arm_rehearsal_dirs(root, ATTEMPT)
        return source, companion, source / "slice.json"

    def test_stage_rejects_a_differently_named_archive_even_with_a_valid_digest(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source, companion, manifest_path = self._source_with_manifest(root)
            original = source / HELPER_MODULE.SLICE_ARCHIVE_NAME
            other = source / "payload.tar"
            shutil.copyfile(original, other)
            meta = json.loads(manifest_path.read_text(encoding="utf-8"))
            meta["archive"] = {
                "name": other.name,
                "sha256": sha256(other),
                "bytes": other.stat().st_size,
            }
            manifest_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            add_artifact(rows, zips, source, 6001)
            add_artifact(rows, zips, companion, 6002)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "literal 'source-slice.tar'"
            ):
                self.stage(root, rows, zips)

    def test_stage_rejects_metadata_for_a_different_archive_body(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source, companion, manifest_path = self._source_with_manifest(root)
            other = source / "payload.tar"
            other.write_bytes(b"not-the-referenced-source-slice")
            meta = json.loads(manifest_path.read_text(encoding="utf-8"))
            meta["archive"]["sha256"] = sha256(other)
            meta["archive"]["bytes"] = other.stat().st_size
            manifest_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            add_artifact(rows, zips, source, 6101)
            add_artifact(rows, zips, companion, 6102)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "source slice archive digest"
            ):
                self.stage(root, rows, zips)

    def test_stage_rejects_an_archive_path_escape(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source, companion, manifest_path = self._source_with_manifest(root)
            outside = source.parent / "payload.tar"
            shutil.copyfile(source / HELPER_MODULE.SLICE_ARCHIVE_NAME, outside)
            meta = json.loads(manifest_path.read_text(encoding="utf-8"))
            meta["archive"] = {
                "name": "../payload.tar",
                "sha256": sha256(outside),
                "bytes": outside.stat().st_size,
            }
            manifest_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            add_artifact(rows, zips, source, 6201)
            add_artifact(rows, zips, companion, 6202)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "literal 'source-slice.tar'"
            ):
                self.stage(root, rows, zips)

    def test_stage_reuses_the_highest_attempt_that_has_both_artifacts(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            source_one, companion_one = arm_rehearsal_dirs(root, "1")
            add_artifact(rows, zips, source_one, 5101)
            add_artifact(rows, zips, companion_one, 5102)
            source_two, _ = arm_rehearsal_dirs(root, "2")
            add_artifact(rows, zips, source_two, 5201)
            record, _ = self.stage(root, rows, zips)
            self.assertEqual(record["run"]["attempt"], "1")
            self.assertEqual(record["source"]["artifact_id"], 5101)

    def test_stage_reuses_a_lower_attempt_when_the_higher_job_failed(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            for attempt, first_id in (("1", 5301), ("2", 5401)):
                source, companion = arm_rehearsal_dirs(root, attempt)
                add_artifact(rows, zips, source, first_id)
                add_artifact(rows, zips, companion, first_id + 1)
            record, _ = self.stage(
                root, rows, zips, failed_jobs={("macos-aarch64", "2")}
            )
            self.assertEqual(record["run"]["attempt"], "1")

    def test_stage_fails_without_a_same_attempt_pair(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            source, _ = arm_rehearsal_dirs(root, "1")
            add_artifact(rows, zips, source, 5501)
            _, companion = arm_rehearsal_dirs(root, "2")
            add_artifact(rows, zips, companion, 5502)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "no same-attempt"
            ):
                self.stage(root, rows, zips)

    def test_stage_rejects_a_tampered_dmg_or_a_forged_app_record(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            source, companion = arm_rehearsal_dirs(root, ATTEMPT, tamper_dmg=True)
            add_artifact(rows, zips, source, 5601)
            add_artifact(rows, zips, companion, 5602)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "rehearsal DMG digest"
            ):
                self.stage(root, rows, zips)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            source, companion = arm_rehearsal_dirs(
                root, ATTEMPT, app_tamper="b" * 64
            )
            add_artifact(rows, zips, source, 5701)
            add_artifact(rows, zips, companion, 5702)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "app record does not match"
            ):
                self.stage(root, rows, zips)

    def test_stage_rejects_a_native_or_foreign_arm_producer(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            source, companion = arm_rehearsal_dirs(
                root, ATTEMPT,
                source_producer={"hosted": True, "native": True, "arch": "arm64"},
            )
            add_artifact(rows, zips, source, 5801)
            add_artifact(rows, zips, companion, 5802)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "exact Intel-to-ARM cross producer"
            ):
                self.stage(root, rows, zips)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows: list[dict] = []
            zips: dict[int, bytes] = {}
            source, companion = arm_rehearsal_dirs(
                root, ATTEMPT,
                companion_producer={"hosted": True, "native": True, "arch": "arm64"},
            )
            add_artifact(rows, zips, source, 5901)
            add_artifact(rows, zips, companion, 5902)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "exact Intel-to-ARM cross producer"
            ):
                self.stage(root, rows, zips)

    def test_stage_refuses_an_existing_macos_attempt_and_non_main_ref(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            repo = root / "repo"
            (repo / "target" / "packager" / "macos-other").mkdir(parents=True)
            api = ScriptedGitHub([], {})
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "would confuse the installed smoke"
            ):
                HELPER_MODULE.stage_arm_rehearsal(
                    repo, root / "downloads", version=VERSION, ref=MANUAL_REF,
                    sha=SHA, run_id=RUN_ID, api=api,
                )
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            with self.assertRaisesRegex(
                HELPER_MODULE.InputError, "manual-main only"
            ):
                HELPER_MODULE.stage_arm_rehearsal(
                    root / "repo", root / "downloads", version=VERSION, ref=REF,
                    sha=SHA, run_id=RUN_ID, api=ScriptedGitHub([], {}),
                )


class SelectionTests(unittest.TestCase):
    def test_select_uses_highest_successful_attempt_not_consumer_attempt(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(root / "src", ("1", "2"))
            api = ScriptedGitHub(rows, zips)
            output = root / "selection.json"
            document = HELPER_MODULE.select(
                root / "downloaded", "desktop-native", version=VERSION, ref=REF, sha=SHA,
                run_id=RUN_ID, out=output, api=api,
            )
            self.assertEqual(
                {target: entry["attempt"] for target, entry in document["targets"].items()},
                {target: "2" for target in HELPER_MODULE.TARGETS},
            )
            requested_ids = {
                int(re.search(r"/artifacts/(\d+)/zip$", request.full_url).group(1))
                for request in api.requests
            }
            expected_ids = {row["id"] for row in rows if row["name"].endswith("-a2")}
            self.assertEqual(requested_ids, expected_ids)
            for target, entry in document["targets"].items():
                self.assertTrue(Path(entry["dir"]).is_dir())
                self.assertTrue(entry["artifact_identity"]["sha256"])

    def test_select_reuses_lower_attempt_when_higher_job_failed(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(root / "src", ("1", "2"))
            failed = {("windows-aarch64", "2")}
            api = ScriptedGitHub(rows, zips, failed_jobs=failed)
            output = root / "selection.json"
            document = HELPER_MODULE.select(
                root / "downloaded", "desktop-native", version=VERSION, ref=REF, sha=SHA,
                run_id=RUN_ID, out=output, api=api,
            )
            attempts = {target: entry["attempt"] for target, entry in document["targets"].items()}
            self.assertEqual(attempts["windows-aarch64"], "1")
            for target in HELPER_MODULE.TARGETS:
                if target != "windows-aarch64":
                    self.assertEqual(attempts[target], "2")
            requested_ids = {
                int(re.search(r"/artifacts/(\d+)/zip$", request.full_url).group(1))
                for request in api.requests
            }
            failed_id = next(
                row["id"] for row in rows
                if row["name"] == f"desktop-native-windows-aarch64-r{RUN_ID}-a2"
            )
            self.assertNotIn(failed_id, requested_ids)

    def test_select_fails_closed_when_a_target_is_missing(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(
                root / "src", (ATTEMPT,), targets=HELPER_MODULE.TARGETS[:-1]
            )
            api = ScriptedGitHub(rows, zips)
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root / "downloaded", "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=api,
                )

    def test_select_rejects_forged_cross_provenance(self):
        forged = {"hosted": True, "native": False, "arch": "x86_64"}
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(
                root / "src", (ATTEMPT,), producers={"macos-x86_64": forged},
            )
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root / "downloaded", "desktop-native", version=VERSION, ref=REF,
                    sha=SHA, run_id=RUN_ID, out=root / "selection.json",
                    api=ScriptedGitHub(rows, zips),
                )

    def test_select_rejects_a_different_run(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(root / "src", (ATTEMPT,))
            for row in rows:
                row["name"] = row["name"].replace(f"-r{RUN_ID}-", "-r123-")
                row["workflow_run"]["id"] = 123
            api = ScriptedGitHub(rows, zips)
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root / "downloaded", "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=api,
                )

    def test_select_rejects_tampered_slice(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(
                root / "src", (ATTEMPT,), tamper_target="macos-aarch64"
            )
            api = ScriptedGitHub(rows, zips)
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root / "downloaded", "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=api,
                )

    def test_select_rejects_missing_digest_and_digest_mismatch(self):
        for mode in ("missing", "mismatch", "size"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                rows, zips = build_native_artifacts(root / "src", (ATTEMPT,))
                victim = next(row for row in rows if row["name"].startswith("desktop-native-windows-x86_64-"))
                if mode == "missing":
                    victim["digest"] = None
                elif mode == "mismatch":
                    victim["digest"] = "sha256:" + "0" * 64
                else:
                    victim["size_in_bytes"] = victim["size_in_bytes"] + 1
                api = ScriptedGitHub(rows, zips)
                destination = root / "downloaded"
                with self.assertRaises(HELPER_MODULE.InputError):
                    HELPER_MODULE.select(
                        destination, "desktop-native", version=VERSION, ref=REF, sha=SHA,
                        run_id=RUN_ID, out=root / "selection.json", api=api,
                    )
                self.assertFalse(destination.exists())

    def test_select_rejects_missing_archive_download(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(root / "src", (ATTEMPT,))
            missing_id = next(row["id"] for row in rows if row["name"].startswith("desktop-native-windows-"))
            api = ScriptedGitHub(rows, zips, missing_zips={missing_id})
            destination = root / "downloaded"
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    destination, "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=api,
                )
            self.assertFalse(destination.exists())


class ArtifactDownloadTests(unittest.TestCase):
    def test_download_redirect_does_not_forward_credentials_cross_host(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            data = b"exact-zip-bytes"
            api = ScriptedGitHub([], {2500: data}, redirect_host="objects.githubusercontent.com")
            destination = root / "archive.zip"
            api.download_artifact(2500, destination, size=len(data))
            self.assertEqual(destination.read_bytes(), data)
            self.assertEqual(len(api.requests), 2)
            first, second = api.requests
            self.assertEqual(
                first.full_url,
                "https://api.github.com/repos/alloto-ai/alloto-desktop/actions/artifacts/2500/zip",
            )
            self.assertEqual(first.get_header("Authorization"), "Bearer test-token")
            self.assertEqual(second.full_url, "https://objects.githubusercontent.com/signed/2500?sig=x")
            self.assertIsNone(second.get_header("Authorization"))
            self.assertIsNone(second.get_header("X-github-api-version"))
            self.assertEqual(second.get_header("User-agent"), HELPER_MODULE.USER_AGENT)

    def test_download_rejects_non_https_redirect_and_oversize_body(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            client = HELPER_MODULE.GitHubActionsClient("test-token")
            with self.assertRaises(HELPER_MODULE.InputError):
                client._archive_request_headers("http://objects.githubusercontent.com/archive")
            with self.assertRaises(HELPER_MODULE.InputError):
                client._archive_request_headers("https://user@objects.githubusercontent.com/archive")
            headers = client._archive_request_headers("https://objects.githubusercontent.com/archive")
            self.assertNotIn("Authorization", headers)

            class BadRedirect(ScriptedGitHub):
                def _open_archive(self, request):
                    self.requests.append(request)
                    raise urllib.error.HTTPError(
                        request.full_url, 302, "Found",
                        {"Location": "http://objects.githubusercontent.com/archive"}, None,
                    )

            api = BadRedirect([], {})
            with self.assertRaises(HELPER_MODULE.InputError):
                api.download_artifact(7, root / "a.zip", size=3)
            self.assertEqual(len(api.requests), 1)
            self.assertFalse((root / "a.zip").exists())

            api = ScriptedGitHub([], {8: b"too-long"})
            with self.assertRaises(HELPER_MODULE.InputError):
                api.download_artifact(8, root / "b.zip", size=3)
            self.assertFalse((root / "b.zip").exists())

    def test_digest_mismatch_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source = root / "source"
            source.mkdir()
            (source / "file.bin").write_bytes(b"payload")
            data = make_zip_bytes(source)
            archive = root / "download.zip"
            archive.write_bytes(data)

            class Stub:
                def download_artifact(self, artifact_id, destination, *, size):
                    destination.write_bytes(data)

            destination = root / "extracted"
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE._download_verified_zip(
                    Stub(),
                    {"id": 1, "sha256": "0" * 64, "size_in_bytes": len(data)},
                    archive,
                    destination,
                )
            self.assertFalse(destination.exists())
            HELPER_MODULE._download_verified_zip(
                Stub(),
                {"id": 1, "sha256": sha256_bytes(data), "size_in_bytes": len(data)},
                archive,
                root / "good",
            )
            self.assertEqual((root / "good" / "file.bin").read_bytes(), b"payload")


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
        identity = client.prove_artifact(RUN_ID, "desktop-native-macos-aarch64-r424242-a2")
        self.assertEqual(identity["id"], 88)
        self.assertEqual(identity["sha256"], "d" * 64)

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

    def test_missing_or_malformed_artifact_digest_fails_closed(self):
        for digest in (None, "sha256:nothex", "md5:" + "a" * 32):
            with self.subTest(digest=digest):
                def responses(path, digest=digest):
                    if "/artifacts" in path:
                        return {"artifacts": [{
                            "id": 88, "name": "desktop-native-macos-aarch64-r424242-a2",
                            "expired": False, "digest": digest, "size_in_bytes": 99,
                            "workflow_run": {"id": int(RUN_ID)},
                        }]}
                    self.fail(path)

                client = self._client(responses)
                with self.assertRaises(HELPER_MODULE.InputError):
                    client.prove_artifact(RUN_ID, "desktop-native-macos-aarch64-r424242-a2")

    def test_select_refuses_a_failed_producer_job(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(root / "src", (ATTEMPT,))
            failed = {(target, ATTEMPT) for target in ("windows-aarch64",)}
            api = ScriptedGitHub(rows, zips, failed_jobs=failed)
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.select(
                    root / "downloaded", "desktop-native", version=VERSION, ref=REF, sha=SHA,
                    run_id=RUN_ID, out=root / "selection.json", api=api,
                )


class EndToEndTests(unittest.TestCase):
    def _selection(self, root: Path) -> Path:
        rows, zips = build_native_artifacts(root / "src", (ATTEMPT,))
        output = root / "selection.json"
        HELPER_MODULE.select(
            root / "downloaded", "desktop-native", version=VERSION, ref=REF, sha=SHA,
            run_id=RUN_ID, out=output, api=ScriptedGitHub(rows, zips),
        )
        return output

    def _sealed(self, root: Path, source: Path) -> Path:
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
        return sealed

    def test_materialize_accepts_the_arm_cross_producer_and_keeps_the_arm_target(self):
        cross = {"hosted": True, "native": False, "arch": "x86_64"}
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            rows, zips = build_native_artifacts(
                root / "src", (ATTEMPT,), producers={"macos-aarch64": cross},
            )
            selection = root / "selection.json"
            HELPER_MODULE.select(
                root / "downloaded", "desktop-native", version=VERSION, ref=REF,
                sha=SHA, run_id=RUN_ID, out=selection,
                api=ScriptedGitHub(rows, zips),
            )
            source = root / "source"
            HELPER_MODULE.materialize(
                selection, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                origin_main=SHA, mac_out=source, windows_out=root / "windows",
            )
            manifest = json.loads(
                (source / "arm64" / "source-manifest.json").read_text())
            self.assertEqual(manifest["producer"], cross)
            self.assertEqual(manifest["arch"], "arm64")
            self.assertEqual(manifest["run"]["arch"], "arm64")
            self.assertEqual(manifest["app"]["architectures"], "arm64")

    def test_materialize_rejects_disagreeing_valid_producers(self):
        native = {"hosted": True, "native": True, "arch": "arm64"}
        cross = {"hosted": True, "native": False, "arch": "x86_64"}
        for label, manifest_producer, slice_producer in (
            ("slice native, manifest cross", cross, native),
            ("slice cross, manifest native", native, cross),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                rows, zips = build_native_artifacts(
                    root / "src", (ATTEMPT,),
                    producers={"macos-aarch64": manifest_producer},
                    slice_producers={"macos-aarch64": slice_producer},
                )
                selection = root / "selection.json"
                HELPER_MODULE.select(
                    root / "downloaded", "desktop-native", version=VERSION, ref=REF,
                    sha=SHA, run_id=RUN_ID, out=selection,
                    api=ScriptedGitHub(rows, zips),
                )
                with self.assertRaisesRegex(
                        HELPER_MODULE.InputError, "producers disagree"):
                    HELPER_MODULE.materialize(
                        selection, version=VERSION, ref=REF, sha=SHA,
                        run_id=RUN_ID, origin_main=SHA,
                        mac_out=root / "source", windows_out=root / "windows",
                    )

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
            sealed = self._sealed(root, source)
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
            document = HELPER_MODULE.verify_stage(artifact, version=VERSION, sha=SHA, run_id=RUN_ID)
            windows_entry = next(
                entry for entry in document["files"] if entry["target"] == "windows-x86_64"
            )
            staged_installer = (
                artifact / "alloto-release-stage" / "desktop" / windows_entry["path"]
            )
            self.assertEqual(windows_entry["sha256"], sha256(staged_installer))
            self.assertEqual(windows_entry["producer_attempt"], ATTEMPT)
            self.assertEqual(windows_entry["producer_run"], RUN_ID)
            self.assertEqual(windows_entry["launcher_pe_arch"], "i386")
            self.assertEqual(windows_entry["bundled_executable"]["pe_arch"], "x86_64")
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

    def test_stage_select_downloads_verified_zip_before_verify_stage(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            selection = self._selection(root)
            source = root / "source"
            windows = root / "windows"
            HELPER_MODULE.materialize(
                selection, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                origin_main=SHA, mac_out=source, windows_out=windows,
            )
            sealed = self._sealed(root, source)
            stage = root / "stage"
            records = root / "records"
            HELPER_MODULE.build_stage(
                sealed, windows, version=VERSION, ref=REF, sha=SHA,
                run_id=RUN_ID, source=source, selection=selection,
                out=stage, records_out=records,
            )
            artifact = root / "stage-artifact"
            shutil.copytree(stage, artifact / "alloto-release-stage")
            shutil.copytree(records, artifact / "alloto-release-records")
            data = make_zip_bytes(artifact)
            name = f"desktop-release-stage-r{RUN_ID}-a1"
            row = artifact_row(name, 9000, data)
            output = root / "stage-selection.json"
            document = HELPER_MODULE.select(
                root / "downloaded-stage", "desktop-release-stage", version=VERSION,
                ref=REF, sha=SHA, run_id=RUN_ID, out=output,
                api=ScriptedGitHub([row], {9000: data}),
            )
            chosen = Path(document["targets"]["stage"]["dir"])
            HELPER_MODULE.verify_stage(chosen, version=VERSION, sha=SHA, run_id=RUN_ID)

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
            sealed = self._sealed(root, source)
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

    def test_verify_stage_rejects_forged_windows_provenance(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            selection = self._selection(root)
            source = root / "source"
            windows = root / "windows"
            HELPER_MODULE.materialize(
                selection, version=VERSION, ref=REF, sha=SHA, run_id=RUN_ID,
                origin_main=SHA, mac_out=source, windows_out=windows,
            )
            sealed = self._sealed(root, source)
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
            manifest_path = artifact / "alloto-release-records" / "stage-manifest.json"
            manifest = json.loads(manifest_path.read_text())
            entry = next(item for item in manifest["files"] if item["target"] == "windows-aarch64")
            entry["bundled_executable"]["pe_arch"] = "x86_64"
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
            with self.assertRaises(HELPER_MODULE.InputError):
                HELPER_MODULE.verify_stage(artifact, version=VERSION, sha=SHA, run_id=RUN_ID)


if __name__ == "__main__":
    unittest.main()
