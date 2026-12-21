"""Tests for the trial-only macOS ``.app.tar.gz`` staging validator.

Everything is offline and uses temporary files and generated archives. No real
package is downloaded, installed, mounted, launched, replaced, or activated; no
user profile, install path, credential, keychain item, or network is touched.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[4]
MODULE_PATH = REPO_ROOT / "scripts" / "release" / "upgrade" / "macos_archive_stage.py"
REHEARSAL_PATH = REPO_ROOT / "scripts" / "release" / "upgrade" / "rehearse-replace.py"
PACKAGING_CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"

RECORDING = {"on": False, "writes": [], "network": [], "processes": []}


def load_module():
    spec = importlib.util.spec_from_file_location("alloto_macos_archive_stage", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_module()


def _absolute(value: object) -> Path | None:
    if isinstance(value, bytes):
        value = os.fsdecode(value)
    if isinstance(value, (str, os.PathLike)):
        candidate = Path(value)
        return candidate if candidate.is_absolute() else None
    return None


def _record(event: str, args: tuple) -> None:
    if not RECORDING["on"]:
        return
    if event.startswith(("socket.", "urllib.")):
        RECORDING["network"].append(event)
        return
    if event.startswith("subprocess.") or event in {"os.system", "os.exec"}:
        RECORDING["processes"].append(event)
        return
    paths: list[object] = []
    if event == "open":
        path, mode, flags = args
        writing = (
            (isinstance(mode, str) and any(char in mode for char in "wax+"))
            or (isinstance(flags, int)
                and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        )
        if not writing:
            return
        paths.append(path)
    elif event in {"os.chmod", "os.mkdir", "os.rmdir", "os.remove", "os.unlink"}:
        paths.append(args[0])
    elif event in {"os.rename", "os.replace", "shutil.copyfile", "shutil.copytree"}:
        paths.extend(args[:2])
    else:
        return
    for path in paths:
        absolute = _absolute(path)
        if absolute is not None:
            RECORDING["writes"].append(absolute)


sys.addaudithook(_record)


def make_workspace(case: unittest.TestCase) -> Path:
    workspace = Path(tempfile.mkdtemp(prefix="alloto-archive-stage-test-")).resolve()
    case.addCleanup(shutil.rmtree, workspace, True)
    return workspace


def bundle_info(version: str = "0.1.0") -> dict:
    return {
        "CFBundleIdentifier": MODULE.BUNDLE_IDENTIFIER,
        "CFBundleExecutable": MODULE.EXECUTABLE_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleName": "Alloto",
        "CFBundleShortVersionString": version,
        "LSMinimumSystemVersion": MODULE.MINIMUM_SYSTEM_VERSION,
    }


def executable_bytes(version: str = "0.1.0") -> bytes:
    return f"generated alloto-desktop {version}\n".encode()


def tarinfo(name: str, *, kind: bytes = tarfile.REGTYPE, size: int = 0,
            mode: int = 0o644, linkname: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = size
    info.mode = mode
    info.linkname = linkname
    info.mtime = 0
    info.uid = os.getuid()
    info.gid = os.getgid()
    return info


def app_entries(version: str = "0.1.0", *, extras: tuple = ()) -> list[tuple]:
    info = plistlib.dumps(bundle_info(version), fmt=plistlib.FMT_XML)
    executable = executable_bytes(version)
    entries = [
        (tarinfo("Alloto.app", kind=tarfile.DIRTYPE, mode=0o755), None),
        (tarinfo("Alloto.app/Contents", kind=tarfile.DIRTYPE, mode=0o755), None),
        (tarinfo("Alloto.app/Contents/MacOS", kind=tarfile.DIRTYPE, mode=0o755), None),
        (tarinfo("Alloto.app/Contents/Info.plist", size=len(info)), info),
        (tarinfo("Alloto.app/Contents/MacOS/alloto-desktop", size=len(executable),
                 mode=0o700), executable),
    ]
    entries.extend(extras)
    return entries


def pad_like_bsd_tar(path: Path, block: int = 10240) -> None:
    """BSD tar pads its compressed output to the blocking factor with zeros."""
    size = path.stat().st_size
    remainder = size % block
    if remainder:
        with path.open("ab") as stream:
            stream.write(b"\0" * (block - remainder))


def build_archive(case: unittest.TestCase, entries: list[tuple], *,
                  pad: bool = True, name: str = "payload.app.tar.gz",
                  format: int = tarfile.USTAR_FORMAT) -> Path:
    workspace = make_workspace(case)
    path = workspace / name
    path.write_bytes(gzip.compress(tar_bytes(entries, format=format)))
    if pad:
        pad_like_bsd_tar(path)
    return path


def tar_bytes(entries: list[tuple], *,
              format: int = tarfile.USTAR_FORMAT) -> bytes:
    """Return the uncompressed tar stream for these members."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=format) as archive:
        for info, data in entries:
            archive.addfile(info, io.BytesIO(data) if data is not None else None)
    return buffer.getvalue()


def member_end(data: bytes) -> int:
    """Byte offset just past the last member's data, before any terminator."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        members = list(archive)
    last = members[-1]
    block = MODULE.TAR_BLOCK_BYTES
    return last.offset_data + ((last.size + block - 1) // block) * block


def archive_from_decompressed(case: unittest.TestCase, data: bytes, *,
                              name: str = "payload.app.tar.gz") -> Path:
    workspace = make_workspace(case)
    path = workspace / name
    path.write_bytes(gzip.compress(data))
    return path


def valid_archive(case: unittest.TestCase, version: str = "0.1.0", *,
                  extras: tuple = (), pad: bool = True) -> Path:
    return build_archive(case, app_entries(version, extras=extras), pad=pad)


def archive_identity(path: Path) -> tuple[str, int]:
    return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_size


def stage(path: Path, *, version: str = "0.1.0", executable_sha256: str | None = None,
          expected_sha256: str | None = None, expected_size: int | None = None) -> dict:
    digest, size = archive_identity(path)
    return MODULE.stage_archive(
        str(path),
        expected_sha256 if expected_sha256 is not None else digest,
        expected_size if expected_size is not None else size,
        version,
        executable_sha256,
    )


class ValidArchiveTests(unittest.TestCase):
    def test_supported_shape_is_staged_and_cleaned_up(self):
        archive = valid_archive(self)
        expected_executable = hashlib.sha256(executable_bytes()).hexdigest()
        evidence = stage(archive, executable_sha256=expected_executable)
        self.assertEqual(evidence["status"], "ready")
        self.assertEqual(evidence["source"]["path"], str(archive))
        self.assertEqual(evidence["supported_shape"]["top_level"], "Alloto.app")
        self.assertEqual(evidence["supported_shape"]["file_count"], 2)
        self.assertEqual(evidence["supported_shape"]["directory_count"], 3)
        self.assertEqual(
            evidence["supported_shape"]["uncompressed_stream_bytes"],
            len(gzip.decompress(archive.read_bytes())),
        )
        self.assertEqual(
            [member["path"] for member in evidence["supported_shape"]["members"]],
            [
                "Alloto.app",
                "Alloto.app/Contents",
                "Alloto.app/Contents/MacOS",
                "Alloto.app/Contents/Info.plist",
                "Alloto.app/Contents/MacOS/alloto-desktop",
            ],
        )
        self.assertEqual(evidence["app"]["bundle_identifier"], MODULE.BUNDLE_IDENTIFIER)
        self.assertEqual(evidence["app"]["bundle_short_version"], "0.1.0")
        self.assertEqual(evidence["app"]["minimum_system_version"], "12.0")
        self.assertEqual(evidence["app"]["executable"]["sha256"], expected_executable)
        self.assertTrue(evidence["app"]["executable"]["owner_executable"])
        self.assertTrue(evidence["scratch"]["removed"])
        self.assertFalse(Path(evidence["scratch"]["path"]).exists())
        self.assertTrue(evidence["writes"]["confined_to_scratch"])
        self.assertFalse(evidence["writes"]["real_install_path"])
        self.assertFalse(evidence["network"]["used"])
        self.assertFalse(evidence["trust"]["changed"])

    def test_bsd_tar_zero_padding_is_accepted(self):
        padded = valid_archive(self, pad=True)
        unpadded = valid_archive(self, pad=False)
        for archive in (padded, unpadded):
            with self.subTest(archive=archive.name, size=archive.stat().st_size):
                evidence = stage(archive)
                self.assertEqual(evidence["status"], "ready")
                self.assertEqual(evidence["source"]["size"], archive.stat().st_size)

    def test_extra_regular_resources_inside_the_bundle_are_accepted(self):
        resource = b"future resource\n"
        extras = (
            (tarinfo("Alloto.app/Contents/Resources", kind=tarfile.DIRTYPE,
                     mode=0o755), None),
            (tarinfo("Alloto.app/Contents/Resources/asset.txt", size=len(resource)),
             resource),
        )
        archive = valid_archive(self, extras=extras)
        evidence = stage(archive)
        paths = {entry["path"] for entry in evidence["app"]["entries"]}
        self.assertIn("Contents/Resources/asset.txt", paths)
        self.assertEqual(evidence["supported_shape"]["file_count"], 3)

    def test_trusted_packaging_source_defines_the_supported_archive(self):
        text = PACKAGING_CHECKER.read_text(encoding="utf-8")
        self.assertIn('"/usr/bin/tar", "-czf", "-", "Alloto.app"', text)
        self.assertIn('COPYFILE_DISABLE="1"', text)
        self.assertIn('updater_payload_name("macos", version, arch)', text)
        self.assertEqual(
            MODULE.APP_NAME, "Alloto.app"
        )


class InputVerificationTests(unittest.TestCase):
    def test_archive_argument_is_passed_on_without_resolving_it(self):
        archive = valid_archive(self)
        with mock.patch.object(Path, "resolve", side_effect=AssertionError(
            "input validation must not resolve the source"
        )):
            self.assertEqual(MODULE.validate_archive(str(archive)), archive)

    def test_symlinked_parent_is_refused_before_opening_the_file(self):
        workspace = make_workspace(self)
        target = workspace / "empty"
        target.mkdir()
        alias = workspace / "alias"
        alias.symlink_to(target, target_is_directory=True)
        source = alias / "absent.app.tar.gz"
        real_open = os.open

        def refuse_unanchored_open(path, flags, *args, **kwargs):
            if path == source:
                raise AssertionError("must check parent components before opening the file")
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=refuse_unanchored_open):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "symlinks"):
                MODULE._open_regular(source)

    def test_wrong_digest_size_and_bounds_are_rejected_after_the_safe_open(self):
        archive = valid_archive(self)
        digest, size = archive_identity(archive)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "size"):
            stage(archive, expected_size=size + 1)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "sha256"):
            stage(archive, expected_sha256="f" * 64)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "absolute"):
            MODULE.validate_archive(archive.name)
        with mock.patch.object(MODULE, "MAX_ARCHIVE_BYTES", 10):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "out of bounds"):
                stage(archive)

    def test_symlink_directory_and_missing_archive_are_rejected(self):
        workspace = make_workspace(self)
        archive = valid_archive(self)
        link = workspace / "linked.app.tar.gz"
        link.symlink_to(archive)
        directory = workspace / "directory.app.tar.gz"
        directory.mkdir()
        missing = workspace / "missing.app.tar.gz"
        digest, size = archive_identity(archive)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "symlink"):
            MODULE.stage_archive(str(link), digest, size, "0.1.0")
        scratch = MODULE._prepare_scratch()
        self.addCleanup(MODULE._remove_scratch_quietly, scratch)
        destination = scratch / "snapshot.app.tar.gz"
        for candidate in (link, directory, missing):
            with self.subTest(candidate=candidate):
                with self.assertRaises(MODULE.ArchiveStageError):
                    MODULE._copy_verified(candidate, destination, 1, "0" * 64)
                self.assertFalse(destination.exists())

    def test_symlink_is_refused_at_the_single_safe_open(self):
        workspace = make_workspace(self)
        archive = valid_archive(self)
        link = workspace / "linked.app.tar.gz"
        link.symlink_to(archive)
        scratch = MODULE._prepare_scratch()
        self.addCleanup(MODULE._remove_scratch_quietly, scratch)
        destination = scratch / "snapshot.app.tar.gz"
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "symlink"):
            MODULE._copy_verified(link, destination, archive.stat().st_size, "0" * 64)
        self.assertFalse(destination.exists())

    def test_fifo_source_is_refused_without_blocking(self):
        workspace = make_workspace(self)
        fifo = workspace / "fifo.app.tar.gz"
        os.mkfifo(fifo)
        scratch = MODULE._prepare_scratch()
        self.addCleanup(MODULE._remove_scratch_quietly, scratch)
        destination = scratch / "snapshot.app.tar.gz"
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "not a regular file"):
            MODULE._copy_verified(fifo, destination, 1, "0" * 64)
        self.assertFalse(destination.exists())

    def test_source_is_not_hashed_before_the_bounded_snapshot_copy(self):
        archive = valid_archive(self)
        hashed: list[Path] = []
        real = MODULE._sha256_file

        def record(path):
            hashed.append(Path(path))
            return real(path)

        with mock.patch.object(MODULE, "_sha256_file", side_effect=record):
            evidence = stage(archive)
        self.assertEqual(evidence["status"], "ready")
        self.assertNotIn(archive.resolve(), [path.resolve() for path in hashed])
        self.assertEqual(
            evidence["verified_snapshot"]["sha256"],
            hashlib.sha256(archive.read_bytes()).hexdigest(),
        )

    def test_private_snapshot_reverifies_the_copied_bytes(self):
        archive = valid_archive(self)
        digest, size = archive_identity(archive)
        scratch = MODULE._prepare_scratch()
        self.addCleanup(MODULE._remove_scratch_quietly, scratch)
        destination = scratch / "payload.app.tar.gz"
        record = MODULE._copy_verified(archive, destination, size, digest)
        self.assertEqual(record["sha256"], digest)
        self.assertEqual(record["size"], size)
        self.assertEqual(destination.read_bytes(), archive.read_bytes())
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "does not match"):
            MODULE._copy_verified(archive, scratch / "other.gz", size, "0" * 64)
        self.assertFalse((scratch / "other.gz").exists())


class ExtractionRejectionTests(unittest.TestCase):
    def assert_rejected(self, archive: Path, pattern: str | None = None) -> None:
        with self.assertRaises(MODULE.ArchiveStageError) as caught:
            stage(archive)
        if pattern is not None:
            self.assertRegex(str(caught.exception), pattern)

    def test_path_traversal_absolute_and_extra_top_level_are_rejected(self):
        for name, pattern in (
            ("Alloto.app/../escaped", "normalized"),
            ("/Alloto.app/Contents/Info.plist", "absolute"),
            ("Other.app/Contents/Info.plist", "top-level"),
            ("Alloto.app/Contents/../escaped", "normalized"),
        ):
            with self.subTest(name=name):
                entries = app_entries()
                entries.append((tarinfo(name, size=1), b"x"))
                self.assert_rejected(build_archive(self, entries), pattern)

    def test_duplicate_and_file_as_parent_are_rejected(self):
        entries = app_entries()
        entries.append((tarinfo("Alloto.app/Contents/Info.plist", size=1), b"x"))
        self.assert_rejected(build_archive(self, entries), "repeats")
        duplicate_dir = app_entries()
        duplicate_dir.append((tarinfo("Alloto.app", kind=tarfile.DIRTYPE, mode=0o755), None))
        self.assert_rejected(build_archive(self, duplicate_dir), "repeat")
        file_parent = [
            (tarinfo("Alloto.app", kind=tarfile.DIRTYPE, mode=0o755), None),
            (tarinfo("Alloto.app/Contents", size=1), b"x"),
            (tarinfo("Alloto.app/Contents/Info.plist", size=1), b"x"),
        ]
        self.assert_rejected(build_archive(self, file_parent), "not a directory")

    def test_symlink_hardlink_and_fifo_members_are_rejected(self):
        for kind, label in (
            (tarfile.SYMTYPE, "symlink"),
            (tarfile.LNKTYPE, "hard link"),
            (tarfile.FIFOTYPE, "FIFO"),
        ):
            with self.subTest(kind=kind):
                entries = app_entries()
                entries.append((
                    tarinfo("Alloto.app/Contents/link", kind=kind, size=0,
                            mode=0o777, linkname="/tmp/escaped"),
                    None,
                ))
                self.assert_rejected(build_archive(self, entries), "unsupported member type")
                self.assertFalse(Path("/tmp/escaped").exists())

    def test_non_gzip_and_empty_inputs_are_rejected(self):
        workspace = make_workspace(self)
        archive = workspace / "not-gzip.app.tar.gz"
        archive.write_bytes(b"not a gzip stream\n")
        self.assert_rejected(archive, "not a supported")
        empty = workspace / "empty.app.tar.gz"
        empty.write_bytes(b"")
        digest, _ = archive_identity(empty)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "size"):
            MODULE.stage_archive(str(empty), digest, 0, "0.1.0")

    def test_top_level_file_named_like_the_app_is_rejected(self):
        entries = [(tarinfo("Alloto.app", size=1), b"x")]
        self.assert_rejected(build_archive(self, entries), "app bundle")


class BoundsTests(unittest.TestCase):
    def test_member_count_is_bounded(self):
        archive = valid_archive(self)
        with mock.patch.object(MODULE, "MAX_MEMBERS", 2):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "more than 2 members"):
                stage(archive)

    def test_per_file_size_is_bounded(self):
        archive = valid_archive(self)
        with mock.patch.object(MODULE, "MAX_FILE_BYTES", 8):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "file size is out of bounds"):
                stage(archive)

    def test_expanded_stream_is_bounded(self):
        archive = valid_archive(self)
        with mock.patch.object(MODULE, "MAX_EXPANDED_BYTES", 64):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "expands beyond"):
                stage(archive)

    def test_decompressed_bound_counts_metadata_before_tar_parse(self):
        archive = valid_archive(self)
        with mock.patch.object(MODULE, "MAX_EXPANDED_BYTES", 2048):
            with mock.patch.object(
                MODULE.tarfile, "open",
                side_effect=AssertionError("tar was parsed before the bound"),
            ):
                with self.assertRaisesRegex(MODULE.ArchiveStageError, "expands beyond"):
                    stage(archive)

    def test_path_depth_and_length_are_bounded(self):
        deep = app_entries()
        deep.append((
            tarinfo("Alloto.app/Contents/a/b/c/d/e/file", size=1), b"x"
        ))
        with mock.patch.object(MODULE, "MAX_DEPTH", 4):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "too deep"):
                stage(build_archive(self, deep))
        with mock.patch.object(MODULE, "MAX_PATH_BYTES", 4):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "too long"):
                stage(valid_archive(self))


class StreamIntegrityTests(unittest.TestCase):
    def assert_stream_rejected(self, archive: Path, pattern: str) -> None:
        with self.assertRaisesRegex(MODULE.ArchiveStageError, pattern):
            stage(archive)

    def test_truncated_gzip_is_rejected_even_with_a_valid_tar_prefix(self):
        archive = valid_archive(self, pad=False)
        raw = archive.read_bytes()
        workspace = make_workspace(self)
        for cut in (8, 4, 1):
            with self.subTest(cut=cut):
                truncated = workspace / f"truncated-{cut}.app.tar.gz"
                truncated.write_bytes(raw[:-cut])
                self.assert_stream_rejected(truncated, "supported")

    def test_corrupt_gzip_checksum_or_length_is_rejected(self):
        archive = valid_archive(self, pad=False)
        raw = archive.read_bytes()
        workspace = make_workspace(self)
        for offset, label in ((-8, "crc"), (-1, "length")):
            with self.subTest(offset=offset):
                corrupt = bytearray(raw)
                corrupt[offset] ^= 0xFF
                candidate = workspace / f"corrupt-{label}.app.tar.gz"
                candidate.write_bytes(bytes(corrupt))
                self.assert_stream_rejected(candidate, "supported")
        trailing = workspace / "trailing-garbage.app.tar.gz"
        trailing.write_bytes(raw + b"trailing garbage")
        pad_like_bsd_tar(trailing)
        self.assert_stream_rejected(trailing, "supported")

    def test_optional_gzip_header_crc_is_outside_the_supported_profile(self):
        archive = archive_from_decompressed(self, tar_bytes(app_entries()))
        raw = archive.read_bytes()
        # A valid optional header is still outside the producer's flagless profile.
        header = raw[:3] + b"\x02" + raw[4:10]
        checksum = (zlib.crc32(header) & 0xFFFF).to_bytes(2, "little")
        archive.write_bytes(header + checksum + raw[10:])
        self.assert_stream_rejected(archive, "gzip header")

    def test_additional_gzip_member_is_outside_the_supported_profile(self):
        archive = archive_from_decompressed(self, tar_bytes(app_entries()))
        with archive.open("ab") as stream:
            stream.write(gzip.compress(b""))
        self.assert_stream_rejected(archive, "gzip.*padding")

    def test_gzip_padding_must_end_at_the_producer_record_boundary(self):
        archive = archive_from_decompressed(self, tar_bytes(app_entries()))
        with archive.open("ab") as stream:
            stream.write(b"\0")
        self.assert_stream_rejected(archive, "gzip.*padding")

    def test_gzip_padding_cannot_include_an_extra_record(self):
        archive = valid_archive(self)
        with archive.open("ab") as stream:
            stream.write(bytes(10240))
        self.assert_stream_rejected(archive, "gzip.*padding")

    def test_nonzero_bytes_after_the_tar_terminator_are_rejected(self):
        data = tar_bytes(app_entries()) + b"trailing garbage"
        archive = archive_from_decompressed(self, data)
        self.assert_stream_rejected(archive, "nonzero bytes after the tar terminator")

    def test_single_zero_block_terminator_is_rejected(self):
        data = tar_bytes(app_entries())
        end = member_end(data)
        archive = archive_from_decompressed(self, data[:end + MODULE.TAR_BLOCK_BYTES])
        self.assert_stream_rejected(archive, "terminator")

    def test_missing_tar_terminator_is_rejected(self):
        data = tar_bytes(app_entries())
        end = member_end(data)
        archive = archive_from_decompressed(self, data[:end])
        self.assert_stream_rejected(archive, "truncated before the tar terminator")

    def test_oversized_zero_padding_is_rejected(self):
        data = tar_bytes(app_entries())
        end = member_end(data)
        padding = b"\0" * (MODULE.MAX_TAR_PADDING_BYTES + MODULE.TAR_BLOCK_BYTES)
        archive = archive_from_decompressed(self, data[:end] + padding)
        self.assert_stream_rejected(archive, "oversized zero padding")

    def test_pax_extended_metadata_is_rejected(self):
        long_name = "Alloto.app/Contents/" + "x" * 160
        entries = app_entries()
        entries.append((tarinfo(long_name, size=1), b"x"))
        archive = build_archive(self, entries, format=tarfile.PAX_FORMAT)
        self.assert_stream_rejected(archive, "extended metadata")

    def test_gnu_long_name_metadata_is_rejected(self):
        long_name = "Alloto.app/Contents/" + "x" * 160
        entries = app_entries()
        entries.append((tarinfo(long_name, size=1), b"x"))
        archive = build_archive(self, entries, format=tarfile.GNU_FORMAT)
        self.assert_stream_rejected(archive, "extended metadata")

    def test_gnu_sparse_header_is_rejected_before_tar_parser(self):
        header = tarinfo("Alloto.app/sparse", kind=tarfile.GNUTYPE_SPARSE)
        archive = archive_from_decompressed(
            self, tar_bytes([(header, None)], format=tarfile.GNU_FORMAT)
        )
        with mock.patch.object(tarfile.TarInfo, "frombuf", side_effect=AssertionError(
            "unsupported sparse header reached the tar parser"
        )):
            self.assert_stream_rejected(archive, "sparse member")

    def test_directory_with_a_body_is_rejected_before_tar_iteration(self):
        header = tarinfo("Alloto.app", kind=tarfile.DIRTYPE, size=1)
        archive = archive_from_decompressed(self, tar_bytes([(header, b"x")]))
        with mock.patch.object(tarfile, "open", side_effect=AssertionError(
            "tar iteration must not start with a different block layout"
        )):
            self.assert_stream_rejected(archive, "directory.*size")


class ExpectedAppTests(unittest.TestCase):
    def entries_without(self, path: str) -> list[tuple]:
        return [entry for entry in app_entries() if entry[0].name != path]

    def entries_with(self, path: str, data: bytes, *, mode: int = 0o644) -> list[tuple]:
        entries = self.entries_without(path)
        entries.append((tarinfo(path, size=len(data), mode=mode), data))
        return entries

    def test_missing_info_plist_or_executable_is_rejected(self):
        self._assert_rejected_without("Alloto.app/Contents/Info.plist", "Info.plist")
        self._assert_rejected_without("Alloto.app/Contents/MacOS/alloto-desktop", "executable")

    def _assert_rejected_without(self, path: str, pattern: str) -> None:
        archive = build_archive(self, self.entries_without(path))
        with self.assertRaisesRegex(MODULE.ArchiveStageError, pattern):
            stage(archive)

    def test_info_plist_values_must_match_the_expected_bundle(self):
        for key, value in (
            ("CFBundleIdentifier", "ai.example.other"),
            ("CFBundleExecutable", "other"),
            ("CFBundlePackageType", "APPLX"),
            ("CFBundleShortVersionString", "9.9.9"),
            ("LSMinimumSystemVersion", "13.0"),
        ):
            with self.subTest(key=key):
                values = bundle_info()
                values[key] = value
                data = plistlib.dumps(values, fmt=plistlib.FMT_XML)
                archive = build_archive(
                    self,
                    self.entries_with("Alloto.app/Contents/Info.plist", data),
                )
                with self.assertRaisesRegex(MODULE.ArchiveStageError, key):
                    stage(archive)

    def test_info_plist_must_be_a_plist_object(self):
        archive = build_archive(
            self,
            self.entries_with("Alloto.app/Contents/Info.plist", b"<not-a-plist>"),
        )
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "Info.plist"):
            stage(archive)
        array = plistlib.dumps([("not", "an object")], fmt=plistlib.FMT_XML)
        archive = build_archive(
            self,
            self.entries_with("Alloto.app/Contents/Info.plist", array),
        )
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "not an object"):
            stage(archive)

    def test_executable_must_be_owner_executable_and_match_the_expected_digest(self):
        empty = build_archive(
            self,
            self.entries_with("Alloto.app/Contents/MacOS/alloto-desktop", b"", mode=0o700),
        )
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "empty"):
            stage(empty)
        archive = build_archive(
            self,
            self.entries_with("Alloto.app/Contents/MacOS/alloto-desktop",
                              executable_bytes(), mode=0o600),
        )
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "owner-executable"):
            stage(archive)
        archive = valid_archive(self)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "executable sha256"):
            stage(archive, executable_sha256="f" * 64)


class IsolationTests(unittest.TestCase):
    def test_all_writes_stay_in_the_private_scratch_and_no_network_is_used(self):
        archive = valid_archive(self)
        RECORDING.update(on=False, writes=[], network=[], processes=[])
        RECORDING["on"] = True
        try:
            evidence = stage(archive)
        finally:
            RECORDING["on"] = False
        scratch = Path(evidence["scratch"]["path"]).resolve()
        self.assertTrue(RECORDING["writes"], "the audit hook recorded no writes")
        for path in RECORDING["writes"]:
            self.assertTrue(
                path == scratch or scratch in path.parents,
                f"write escaped the private scratch: {path} (scratch {scratch})",
            )
        self.assertFalse(
            any(path == Path("/Applications") or Path("/Applications") in path.parents
                for path in RECORDING["writes"])
        )
        self.assertEqual(RECORDING["network"], [])
        self.assertEqual(RECORDING["processes"], [])
        self.assertFalse(scratch.exists())

    def test_loading_rehearsal_helpers_writes_no_bytecode(self):
        workspace = make_workspace(self)
        helper = workspace / "rehearsal.py"
        shutil.copyfile(REHEARSAL_PATH, helper)
        before = sorted(path.name for path in workspace.iterdir())
        module = MODULE.load_rehearsal(helper)
        self.assertTrue(hasattr(module, "trusted_temp_root"))
        self.assertFalse((workspace / "__pycache__").exists())
        self.assertEqual(sorted(path.name for path in workspace.iterdir()), before)


class CandidateExtractionTests(unittest.TestCase):
    """Extraction into the #68 private same-volume apply candidate."""

    def workspace(self) -> Path:
        workspace = make_workspace(self)
        os.chmod(workspace, 0o700)
        return workspace

    def candidate(self, workspace: Path) -> Path:
        parent = workspace / "Applications"
        parent.mkdir(mode=0o700)
        return parent / "Alloto.app"

    def extract(self, archive: Path, workspace: Path, candidate: Path, *,
                version: str = "0.1.0", executable_sha256: str | None = None,
                expected_sha256: str | None = None,
                expected_size: int | None = None) -> dict:
        digest, size = archive_identity(archive)
        return MODULE.extract_archive_to_candidate(
            str(archive),
            expected_sha256 if expected_sha256 is not None else digest,
            expected_size if expected_size is not None else size,
            version,
            str(candidate),
            str(workspace),
            executable_sha256,
        )

    def assert_no_scratch(self, workspace: Path) -> None:
        leftovers = [
            path.name for path in workspace.iterdir()
            if path.name.startswith(MODULE.CANDIDATE_PREFIX)
        ]
        self.assertEqual(leftovers, [])

    def test_extracts_the_verified_bundle_to_a_same_volume_candidate(self):
        archive = valid_archive(self)
        workspace = self.workspace()
        candidate = self.candidate(workspace)
        expected_executable = hashlib.sha256(executable_bytes()).hexdigest()
        evidence = self.extract(archive, workspace, candidate,
                                executable_sha256=expected_executable)
        self.assertEqual(evidence["status"], "extracted")
        self.assertEqual(evidence["candidate"]["path"], str(candidate))
        self.assertEqual(evidence["candidate"]["workspace"], str(workspace.resolve()))
        self.assertTrue(evidence["candidate"]["same_volume"])
        self.assertTrue(evidence["candidate"]["published_by_rename"])
        self.assertEqual(evidence["app"]["bundle_short_version"], "0.1.0")
        self.assertTrue(candidate.is_dir())
        self.assertEqual(
            (candidate / "Contents" / "MacOS" / "alloto-desktop").read_bytes(),
            executable_bytes(),
        )
        self.assertTrue((candidate / "Contents" / "Info.plist").is_file())
        self.assertFalse(Path(evidence["scratch"]["path"]).exists())
        self.assertTrue(evidence["scratch"]["removed"])
        self.assertEqual(
            [path.name for path in workspace.iterdir()], ["Applications"]
        )
        self.assert_no_scratch(workspace)

    def test_wrong_digest_size_and_version_leave_no_candidate_or_scratch(self):
        archive = valid_archive(self)
        workspace = self.workspace()
        candidate = self.candidate(workspace)
        digest, size = archive_identity(archive)
        cases = (
            ("digest", {"expected_sha256": "f" * 64}),
            ("size", {"expected_size": size + 1}),
            ("version", {"version": "9.9.9"}),
            ("executable", {"executable_sha256": "f" * 64}),
        )
        for label, overrides in cases:
            with self.subTest(label=label):
                with self.assertRaises(MODULE.ArchiveStageError):
                    self.extract(archive, workspace, candidate, **overrides)
                self.assertFalse(candidate.exists())
                self.assertEqual(
                    [path.name for path in workspace.iterdir()], ["Applications"]
                )
                self.assert_no_scratch(workspace)

    def test_existing_candidate_is_never_replaced(self):
        archive = valid_archive(self)
        workspace = self.workspace()
        candidate = self.candidate(workspace)
        candidate.mkdir()
        marker = candidate / "keep.txt"
        marker.write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "must not exist"):
            self.extract(archive, workspace, candidate)
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_candidate_and_workspace_paths_are_contained_and_plain(self):
        archive = valid_archive(self)
        workspace = self.workspace()
        other = self.workspace()
        outside_parent = other / "Applications"
        outside_parent.mkdir(mode=0o700)
        with self.assertRaises(MODULE.ArchiveStageError):
            self.extract(archive, workspace, outside_parent / "Alloto.app")

        alias = workspace / "alias"
        alias.symlink_to(workspace, target_is_directory=True)
        with self.assertRaises(MODULE.ArchiveStageError):
            self.extract(archive, workspace, alias / "Alloto.app")

        link_workspace = self.workspace()
        real_workspace = self.workspace()
        link_workspace.rmdir()
        link_workspace.symlink_to(real_workspace, target_is_directory=True)
        with self.assertRaises(MODULE.ArchiveStageError):
            self.extract(archive, link_workspace, real_workspace / "Alloto.app")

    def test_symlinked_archive_is_refused_by_the_no_follow_snapshot(self):
        archive = valid_archive(self)
        workspace = self.workspace()
        candidate = self.candidate(workspace)
        link = workspace / "linked.app.tar.gz"
        link.symlink_to(archive)
        digest, size = archive_identity(archive)
        with self.assertRaisesRegex(MODULE.ArchiveStageError, "symlink"):
            MODULE.extract_archive_to_candidate(
                str(link), digest, size, "0.1.0", str(candidate), str(workspace)
            )
        self.assertFalse(candidate.exists())
        self.assert_no_scratch(workspace)

    def test_candidate_must_be_on_the_workspace_volume(self):
        archive = valid_archive(self)
        workspace = self.workspace()
        candidate = self.candidate(workspace)
        with mock.patch.object(MODULE, "_same_volume", return_value=False):
            with self.assertRaisesRegex(MODULE.ArchiveStageError, "same volume"):
                self.extract(archive, workspace, candidate)
        self.assertFalse(candidate.exists())
        self.assert_no_scratch(workspace)

    def test_all_writes_stay_in_the_workspace_and_no_network_is_used(self):
        archive = valid_archive(self)
        workspace = self.workspace()
        candidate = self.candidate(workspace)
        RECORDING.update(on=False, writes=[], network=[], processes=[])
        RECORDING["on"] = True
        try:
            evidence = self.extract(archive, workspace, candidate)
        finally:
            RECORDING["on"] = False
        resolved = workspace.resolve()
        self.assertTrue(RECORDING["writes"], "the audit hook recorded no writes")
        for path in RECORDING["writes"]:
            self.assertTrue(
                path == resolved or resolved in path.parents,
                f"write escaped the workspace: {path} (workspace {resolved})",
            )
        self.assertEqual(RECORDING["network"], [])
        self.assertEqual(RECORDING["processes"], [])
        self.assertFalse(Path(evidence["scratch"]["path"]).exists())


class CliContractTests(unittest.TestCase):
    def arguments(self, archive: Path, **overrides: object) -> list[str]:
        digest, size = archive_identity(archive)
        values = {
            "--archive": str(archive),
            "--archive-sha256": digest,
            "--archive-size": str(size),
            "--expected-version": "0.1.0",
        }
        values.update(overrides)
        argv: list[str] = []
        for key, value in values.items():
            if value is not None:
                argv.extend([key, str(value)])
        return argv

    def test_agreed_arguments_parse(self):
        archive = valid_archive(self)
        args = MODULE.parse_args(self.arguments(archive))
        self.assertEqual(args.archive, str(archive))
        self.assertEqual(args.expected_version, "0.1.0")
        self.assertEqual(args.archive_size, archive.stat().st_size)

    def test_invalid_digest_size_and_version_are_rejected(self):
        archive = valid_archive(self)
        for replacement in (
            {"--archive-sha256": "A" * 64},
            {"--archive-size": "0"},
            {"--archive-size": str(MODULE.MAX_ARCHIVE_BYTES + 1)},
            {"--expected-version": "0.1"},
        ):
            with self.subTest(replacement=replacement):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        MODULE.parse_args(self.arguments(archive, **replacement))

    def test_main_prints_ready_json_and_cleans_up(self):
        archive = valid_archive(self)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = MODULE.main(self.arguments(archive))
        self.assertEqual(code, 0, stderr.getvalue())
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["status"], "ready")
        self.assertFalse(Path(result["scratch"]["path"]).exists())

    def test_main_prints_failed_json_for_a_wrong_digest(self):
        archive = valid_archive(self)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = MODULE.main(self.arguments(archive, **{"--archive-sha256": "f" * 64}))
        self.assertEqual(code, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["status"], "failed")
        self.assertIn("sha256", result["error"])


if __name__ == "__main__":
    unittest.main()
