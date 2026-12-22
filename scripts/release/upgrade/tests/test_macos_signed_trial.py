"""Tests for the test-only macOS staged-install/startup/restore driver.

Everything here is offline and uses temporary files. The phase tests replace the
DMG mount, bundle inspection, launch, and restore operations with small fakes;
no DMG is mounted, no application is launched, and no user profile is read. The
one integration test that constructs the real driver only proves that a host
without the positive Tart markers is refused before writing.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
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
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[4]
DRIVER = REPO_ROOT / "scripts" / "release" / "upgrade" / "macos_signed_trial.py"


def load_driver():
    spec = importlib.util.spec_from_file_location("alloto_macos_signed_trial", DRIVER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_driver()


def sha_for(version: str) -> str:
    return hashlib.sha256(version.encode()).hexdigest()


def make_workspace(case: unittest.TestCase) -> Path:
    workspace = Path(tempfile.mkdtemp(prefix="alloto-signed-trial-"))
    case.addCleanup(shutil.rmtree, workspace, True)
    return workspace


def stage_file(workspace: Path, payload: bytes = b"fake staged dmg\n",
               name: str = "staged.dmg") -> Path:
    path = workspace / name
    path.write_bytes(payload)
    os.chmod(path, 0o600)
    return path


def write_bundle(app: Path, version: str) -> None:
    """Write the minimal synthetic bundle the candidate tests inspect."""
    (app / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
    (app / "Contents" / "MacOS" / "alloto-desktop").write_bytes(version.encode())
    (app / "version.txt").write_text(version, encoding="utf-8")


def volume_plist(container: str, filesystem: str = "apfs",
                 mount: str = "/", device: str = "disk3s1s1") -> str:
    return plistlib.dumps({
        "FilesystemType": filesystem if filesystem == "apfs" else "",
        "FilesystemName": filesystem,
        "APFSContainerReference": container,
        "MountPoint": mount,
        "DeviceIdentifier": device,
        "DeviceNode": f"/dev/{device}",
    }).decode()


def arguments(workspace: Path, staged: Path, *, phase: str = "bootstrap",
              version: str = "0.1.0",
              expected_executable_sha256: str | None = None) -> list[str]:
    argv = [
        "--phase", phase,
        "--staged-dmg", str(staged),
        "--staged-sha256", hashlib.sha256(staged.read_bytes()).hexdigest(),
        "--staged-size", str(staged.stat().st_size),
        "--workspace", str(workspace),
        "--expected-version", version,
    ]
    if expected_executable_sha256 is not None:
        argv.extend(["--expected-executable-sha256", expected_executable_sha256])
    return argv


class FakeTrial(MODULE.MacSignedTrial):
    """Phase logic without a guest, a DMG, or a real application bundle."""

    def __init__(self, args):
        super().__init__(args)
        self.calls: list[tuple] = []
        self.launch_breaks: set[str] = set()
        self.failure_exact = True
        self.restore_fails = False

    def log(self, message: str, **fields: object) -> None:
        self.lines.append(message)

    def verify_guest(self) -> None:
        self.guest = {"fake": True}

    def network_control(self) -> str:
        return "IPv4=EPERM IPv6=EPERM"

    def home_snapshot(self):
        return None

    def check_isolation(self, before, after, home=None) -> dict:
        return {}

    def install_staged(self, label: str, version: str, *, replacing: bool = False) -> dict:
        self.calls.append(("install", label, version))
        if replacing:
            os.replace(self.install_app, self.retained_app)
        elif self.install_app.exists():
            MODULE.fail(f"{label}: install target already exists")
        self.install_app.mkdir(parents=True, exist_ok=True)
        (self.install_app / "bundle.json").write_text(
            json.dumps({"version": version, "sha256": sha_for(version)}), encoding="utf-8"
        )
        return {
            "staged": {"path": str(self.staged), "sha256": self.args.staged_sha256,
                       "size": self.args.staged_size},
            "mounted": {},
            "mounted_app": {"executable_sha256": sha_for(version),
                            "bundle_short_version": version},
            "installed_app": {"executable_sha256": sha_for(version),
                              "bundle_short_version": version},
            "install_path": str(self.install_app),
        }

    def inspect_app(self, app, expected_sha, expected_version, label, *,
                    check_minimum=True) -> dict:
        data = json.loads((Path(app) / "bundle.json").read_text(encoding="utf-8"))
        if data["version"] != expected_version or data["sha256"] != expected_sha:
            MODULE.fail(f"{label}: bundle marker mismatch")
        return {"app": str(app), "executable_sha256": data["sha256"],
                "bundle_short_version": data["version"]}

    def stop_installed(self, app):
        self.calls.append(("stop",))
        return []

    def launch_prove(self, label: str, version: str) -> dict:
        self.calls.append(("launch", label, version))
        if version in self.launch_breaks:
            raise MODULE.DriverError(f"{label}: did not start")
        data = json.loads((self.install_app / "bundle.json").read_text(encoding="utf-8"))
        if data["version"] != version:
            MODULE.fail(f"{label}: running version mismatch")
        return {
            "pid": 4242,
            "runtime_bundle_version": version,
            "proc_pidpath": str(self.install_app / "Contents" / "MacOS" / "alloto-desktop"),
            "window": {"line": "7 4242 900 700 foreground=true",
                       "window_id": "7", "foreground": True},
            "stop": {"pid": 4242, "window_after_stop": "absent"},
        }

    def controlled_failure(self, label: str) -> dict:
        self.calls.append(("controlled_failure", label))
        if not self.failure_exact:
            raise MODULE.DriverError(f"{label}: exited 7")
        return {"exit_code": 23, "window_after_failure": "absent"}

    def restore_old(self, old, failed_version: str) -> dict:
        self.calls.append(("restore", old["version"]))
        if self.restore_fails:
            raise MODULE.DriverError("ditto failed")
        failed = self.root / "failed" / f"Alloto-failed-{failed_version}.app"
        failed.parent.mkdir(parents=True, exist_ok=True)
        if self.install_app.exists():
            os.replace(self.install_app, failed)
        shutil.copytree(self.retained_app, self.install_app)
        return {
            "retained": {"path": str(self.retained_app), "version": old["version"],
                         "executable_sha256": old["executable_sha256"]},
            "failed": {"path": str(failed), "version": failed_version},
            "restored": {"path": str(self.install_app), "version": old["version"],
                         "executable_sha256": old["executable_sha256"]},
        }


def seed_old(trial: MODULE.MacSignedTrial, version: str = "0.1.0") -> dict:
    trial.ensure_dirs()
    if isinstance(trial, FakeTrial):
        trial.install_app.mkdir(parents=True, exist_ok=True)
        (trial.install_app / "bundle.json").write_text(
            json.dumps({"version": version, "sha256": sha_for(version)}), encoding="utf-8"
        )
    else:
        write_bundle(trial.install_app, version)
    state = {
        "schema": MODULE.SCHEMA,
        "kind": MODULE.STATE_KIND,
        "workspace": str(trial.workspace),
        "created_at": "2026-12-21T00:00:00Z",
        "old": {
            "version": version,
            "executable_sha256": sha_for(version),
            "install_path": str(trial.install_app),
        },
    }
    trial.save_state(state)
    return state


def fake_trial(case: unittest.TestCase, *, phase: str = "apply",
               version: str = "0.1.1") -> FakeTrial:
    workspace = make_workspace(case)
    staged = stage_file(workspace)
    args = MODULE.parse_args(arguments(workspace, staged, phase=phase, version=version))
    return FakeTrial(args)


class CandidateTrial(MODULE.MacSignedTrial):
    """Exercise the real staging/restore logic with a synthetic DMG mount."""

    def __init__(self, args):
        super().__init__(args)
        self.corrupt_stage = False

    def verify_guest(self) -> None:
        self.guest = {"fake": True}

    def network_control(self) -> str:
        return "IPv4=EPERM IPv6=EPERM"

    def home_snapshot(self):
        return None

    def check_isolation(self, before, after, home=None) -> dict:
        return {}

    def attach_dmg(self, dmg, mount, expected_sha, label):
        if mount.exists():
            MODULE.fail(f"{label}: mount point already exists: {mount}")
        mount.mkdir(mode=0o700)
        write_bundle(mount / "Alloto.app", self.args.expected_version)
        self.mounts.append(mount)
        return {"dmg": Path(dmg).name, "mount": str(mount)}

    def inspect_app(self, app, expected_sha, expected_version, label, *,
                    check_minimum=True) -> dict:
        app = Path(app)
        version_path = app / "version.txt"
        if version_path.is_symlink() or not version_path.is_file():
            MODULE.fail(f"{label}: bundle marker is missing: {version_path}")
        version = version_path.read_text(encoding="utf-8").strip()
        executable = app / "Contents" / "MacOS" / "alloto-desktop"
        digest = MODULE.HELPERS.sha256_file(executable)
        if digest != expected_sha:
            MODULE.fail(f"{label}: executable digest mismatch")
        if version != expected_version:
            MODULE.fail(f"{label}: bundle version {version!r} != {expected_version!r}")
        return {"app": str(app), "executable_sha256": digest,
                "bundle_short_version": version}


def candidate_trial(case: unittest.TestCase, *,
                    version: str = "0.1.0") -> CandidateTrial:
    workspace = make_workspace(case)
    staged = stage_file(workspace)
    args = MODULE.parse_args(arguments(workspace, staged, version=version))
    return CandidateTrial(args)


def ditto_result(trial: CandidateTrial):
    """Emulate ``ditto`` for the candidate/restore paths without a real copy."""
    def result(command, **_kwargs):
        if Path(command[0]).name == "ditto":
            source, target = Path(command[1]), Path(command[2])
            shutil.copytree(source, target)
            if trial.corrupt_stage:
                (target / "version.txt").write_text("9.9.9", encoding="utf-8")
        return types.SimpleNamespace(returncode=0, stderr="")
    return result


def archive_executable(version: str) -> bytes:
    return f"alloto-desktop {version}\n".encode()


def archive_executable_sha(version: str) -> str:
    return hashlib.sha256(archive_executable(version)).hexdigest()


def archive_tarinfo(name: str, *, kind: bytes = tarfile.REGTYPE, size: int = 0,
                    mode: int = 0o644) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = size
    info.mode = mode
    info.mtime = 0
    info.uid = os.getuid()
    info.gid = os.getgid()
    return info


def build_app_archive(workspace: Path, version: str = "0.1.1") -> Path:
    """Build a supported synthetic ``.app.tar.gz`` inside the trial workspace."""
    values = {
        "CFBundleIdentifier": MODULE.ARCHIVE.BUNDLE_IDENTIFIER,
        "CFBundleExecutable": MODULE.ARCHIVE.EXECUTABLE_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "LSMinimumSystemVersion": MODULE.ARCHIVE.MINIMUM_SYSTEM_VERSION,
    }
    info = plistlib.dumps(values, fmt=plistlib.FMT_XML)
    executable = archive_executable(version)
    marker = version.encode()
    entries = [
        (archive_tarinfo("Alloto.app", kind=tarfile.DIRTYPE, mode=0o755), None),
        (archive_tarinfo("Alloto.app/Contents", kind=tarfile.DIRTYPE, mode=0o755), None),
        (archive_tarinfo("Alloto.app/Contents/MacOS", kind=tarfile.DIRTYPE, mode=0o755), None),
        (archive_tarinfo("Alloto.app/Contents/Info.plist", size=len(info)), info),
        (archive_tarinfo("Alloto.app/Contents/MacOS/alloto-desktop",
                         size=len(executable), mode=0o700), executable),
        (archive_tarinfo("Alloto.app/version.txt", size=len(marker), mode=0o644), marker),
    ]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for header, data in entries:
            archive.addfile(header, io.BytesIO(data) if data is not None else None)
    path = workspace / f"Alloto_{version}_aarch64.app.tar.gz"
    path.write_bytes(gzip.compress(buffer.getvalue()))
    os.chmod(path, 0o600)
    return path


def archive_arguments(workspace: Path, archive: Path, *, phase: str = "bootstrap",
                      version: str) -> list[str]:
    return [
        "--phase", phase,
        "--staged-archive", str(archive),
        "--staged-sha256", hashlib.sha256(archive.read_bytes()).hexdigest(),
        "--staged-size", str(archive.stat().st_size),
        "--expected-executable-sha256", archive_executable_sha(version),
        "--workspace", str(workspace),
        "--expected-version", version,
    ]


class ArchiveCandidateTrial(MODULE.MacSignedTrial):
    """Exercise the real archive extraction/swap/restore logic without a guest."""

    def __init__(self, args):
        super().__init__(args)
        self.corrupt_stage = False

    def verify_guest(self) -> None:
        self.guest = {"fake": True}

    def network_control(self) -> str:
        return "IPv4=EPERM IPv6=EPERM"

    def home_snapshot(self):
        return None

    def check_isolation(self, before, after, home=None) -> dict:
        return {}

    def inspect_app(self, app, expected_sha, expected_version, label, *,
                    check_minimum=True) -> dict:
        app = Path(app)
        marker = app / "version.txt"
        if marker.is_symlink() or not marker.is_file():
            MODULE.fail(f"{label}: bundle marker is missing: {marker}")
        version = marker.read_text(encoding="utf-8").strip()
        executable = app / "Contents" / "MacOS" / "alloto-desktop"
        digest = MODULE.HELPERS.sha256_file(executable)
        if digest != expected_sha:
            MODULE.fail(f"{label}: executable digest mismatch")
        if version != expected_version:
            MODULE.fail(f"{label}: bundle version {version!r} != {expected_version!r}")
        return {"app": str(app), "executable_sha256": digest,
                "bundle_short_version": version}

    def stop_installed(self, app):
        return []

    def launch_prove(self, label: str, version: str) -> dict:
        marker = (self.install_app / "version.txt").read_text(encoding="utf-8").strip()
        if marker != version:
            MODULE.fail(f"{label}: running version {marker!r} != {version!r}")
        return {
            "pid": 4242,
            "runtime_bundle_version": marker,
            "proc_pidpath": str(self.install_app / "Contents" / "MacOS" / "alloto-desktop"),
            "window": {"line": "7 4242 900 700 foreground=true",
                       "window_id": "7", "foreground": True},
            "stop": {"pid": 4242, "window_after_stop": "absent"},
        }

    def controlled_failure(self, label: str) -> dict:
        return {"exit_code": 23, "window_after_failure": "absent"}


def archive_candidate_trial(case: unittest.TestCase, *,
                            version: str = "0.1.1") -> ArchiveCandidateTrial:
    workspace = make_workspace(case)
    archive = build_app_archive(workspace, version)
    args = MODULE.parse_args(archive_arguments(
        workspace, archive, phase="apply", version=version
    ))
    return ArchiveCandidateTrial(args)


class HelperLoadTests(unittest.TestCase):
    def test_loading_helpers_writes_no_bytecode_before_the_guard(self):
        directory = make_workspace(self)
        helper = directory / "helper_module.py"
        helper.write_text("VALUE = 42\n", encoding="utf-8")
        before = sorted(entry.name for entry in directory.iterdir())
        module = MODULE.load_helpers(helper)
        self.assertEqual(module.VALUE, 42)
        self.assertFalse((directory / "__pycache__").exists())
        self.assertEqual(sorted(entry.name for entry in directory.iterdir()), before)


class FingerprintTests(unittest.TestCase):
    def test_complete_fingerprint_keeps_entries_past_the_first_300(self):
        base = make_workspace(self)
        for index in range(305):
            (base / f"file{index:03d}").write_text("x", encoding="utf-8")
        (base / "zzz-alloto-named").write_text("x", encoding="utf-8")
        record = MODULE.complete_tree_fingerprint(base, max_depth=2)
        self.assertEqual(record["count"], 306)
        self.assertEqual(len(record["entries"]), 306)
        named = MODULE.HELPERS.alloto_named(record["entries"])
        self.assertTrue(any(entry.startswith("zzz-alloto-named|") for entry in named))

    def test_content_fingerprint_detects_a_same_size_same_mtime_rewrite(self):
        base = make_workspace(self)
        target = base / "executable"
        target.write_bytes(b"aaaa")
        os.chmod(target, 0o700)
        info = target.stat()
        root_info = base.stat()
        metadata_before = MODULE.HELPERS.tree_fingerprint(base, max_depth=2)
        content_before = MODULE.HELPERS.tree_fingerprint(
            base, max_depth=2, content=True
        )
        target.write_bytes(b"bbbb")
        os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
        metadata_after = MODULE.HELPERS.tree_fingerprint(base, max_depth=2)
        content_after = MODULE.HELPERS.tree_fingerprint(
            base, max_depth=2, content=True
        )
        self.assertEqual(metadata_before["sha256"], metadata_after["sha256"])
        self.assertNotEqual(content_before["sha256"], content_after["sha256"])
        self.assertEqual(content_before["root"], content_after["root"])
        self.assertEqual(
            content_before["root"],
            {"device": root_info.st_dev, "inode": root_info.st_ino},
        )


class CliContractTests(unittest.TestCase):
    def test_agreed_arguments_parse(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        args = MODULE.parse_args(arguments(workspace, staged, phase="apply",
                                           version="0.1.1"))
        self.assertEqual(args.phase, "apply")
        self.assertEqual(args.expected_version, "0.1.1")
        self.assertEqual(args.staged_size, staged.stat().st_size)

    def test_invalid_phase_digest_size_and_version_are_rejected(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        good = arguments(workspace, staged, phase="apply")
        for needle, replacement in (
            ("apply", "install"),
            (hashlib.sha256(staged.read_bytes()).hexdigest(), "A" * 64),
            (str(staged.stat().st_size), "0"),
            ("0.1.0", "0.1"),
        ):
            argv = [replacement if value == needle else value for value in good]
            with self.subTest(replacement=replacement):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        MODULE.parse_args(argv)


    def test_archive_arguments_parse_and_exactly_one_input_is_required(self):
        workspace = make_workspace(self)
        archive = build_app_archive(workspace, "0.1.1")
        argv = archive_arguments(workspace, archive, phase="apply", version="0.1.1")
        args = MODULE.parse_args(argv)
        self.assertEqual(args.staged_archive, str(archive))
        self.assertIsNone(args.staged_dmg)
        self.assertEqual(args.expected_executable_sha256, archive_executable_sha("0.1.1"))
        trial = ArchiveCandidateTrial(args)
        self.assertEqual(trial.artifact_kind, "archive")

        with self.assertRaises(MODULE.DriverError):
            ArchiveCandidateTrial(MODULE.parse_args(argv + ["--staged-dmg", str(archive)]))
        without = list(argv)
        index = without.index("--staged-archive")
        del without[index:index + 2]
        with self.assertRaises(MODULE.DriverError):
            ArchiveCandidateTrial(MODULE.parse_args(without))

    def test_an_archive_argument_must_use_the_supported_suffix(self):
        workspace = make_workspace(self)
        archive = build_app_archive(workspace, "0.1.1")
        wrong = workspace / "Alloto-0.1.1.dmg"
        shutil.copyfile(archive, wrong)
        argv = archive_arguments(workspace, wrong, phase="apply", version="0.1.1")
        with self.assertRaises(MODULE.DriverError):
            ArchiveCandidateTrial(MODULE.parse_args(argv))


class StagedArtifactTests(unittest.TestCase):
    def test_exact_regular_file_inside_workspace_is_accepted(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        verified = MODULE.validate_staged(
            workspace, str(staged), hashlib.sha256(staged.read_bytes()).hexdigest(),
            staged.stat().st_size,
        )
        self.assertEqual(verified, staged.resolve())

    def test_wrong_size_digest_and_zero_size_are_rejected(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
        size = staged.stat().st_size
        for label, sha, expected_size in (
            ("size", digest, size + 1),
            ("digest", "f" * 64, size),
            ("zero", digest, 0),
        ):
            with self.subTest(label=label):
                with self.assertRaises(MODULE.DriverError):
                    MODULE.validate_staged(workspace, str(staged), sha, expected_size)

    def test_outside_symlink_and_directory_are_rejected(self):
        workspace = make_workspace(self)
        other = make_workspace(self)
        outside = stage_file(other, name="outside.dmg")
        symlink = workspace / "linked.dmg"
        symlink.symlink_to(outside)
        directory = workspace / "directory.dmg"
        directory.mkdir()
        digest = hashlib.sha256(outside.read_bytes()).hexdigest()
        size = outside.stat().st_size
        for label, path in (("outside", outside), ("symlink", symlink),
                            ("directory", directory)):
            with self.subTest(label=label):
                with self.assertRaises(MODULE.DriverError):
                    MODULE.validate_staged(workspace, str(path), digest, size)

    def test_missing_artifact_is_rejected_without_a_source_fallback(self):
        workspace = make_workspace(self)
        missing = workspace / "not-staged.dmg"
        with self.assertRaises(MODULE.DriverError):
            MODULE.validate_staged(workspace, str(missing), "a" * 64, 1)

    def test_archive_preflight_reads_no_payload_bytes(self):
        workspace = make_workspace(self)
        archive = build_app_archive(workspace, "0.1.1")
        argv = archive_arguments(workspace, archive, phase="apply", version="0.1.1")
        with mock.patch.object(
            MODULE.HELPERS, "sha256_file",
            side_effect=AssertionError("archive preflight must not hash"),
        ):
            trial = ArchiveCandidateTrial(MODULE.parse_args(argv))
        self.assertEqual(trial.artifact_kind, "archive")
        self.assertEqual(trial.staged, archive.resolve())

    def test_archive_preflight_uses_the_archive_bound_not_the_dmg_bound(self):
        workspace = make_workspace(self)
        archive = workspace / "Alloto_0.1.1_aarch64.app.tar.gz"
        with archive.open("wb") as stream:
            stream.truncate(MODULE.ARCHIVE.MAX_ARCHIVE_BYTES + 1)
        os.chmod(archive, 0o600)
        argv = [
            "--phase", "apply",
            "--staged-archive", str(archive),
            "--staged-sha256", "0" * 64,
            "--staged-size", str(MODULE.ARCHIVE.MAX_ARCHIVE_BYTES + 1),
            "--workspace", str(workspace),
            "--expected-version", "0.1.1",
        ]
        self.assertGreater(MODULE.ARCHIVE.MAX_ARCHIVE_BYTES, 0)
        self.assertLess(MODULE.ARCHIVE.MAX_ARCHIVE_BYTES, MODULE.MAX_STAGED_BYTES)
        with mock.patch.object(
            MODULE.HELPERS, "sha256_file",
            side_effect=AssertionError("archive preflight must not hash"),
        ):
            with self.assertRaisesRegex(MODULE.DriverError, "out of bounds"):
                ArchiveCandidateTrial(MODULE.parse_args(argv))


class WorkspaceTests(unittest.TestCase):
    def test_private_owned_directory_is_accepted(self):
        workspace = make_workspace(self)
        self.assertEqual(MODULE.validate_workspace(str(workspace)), workspace.resolve())

    def test_relative_file_symlink_and_forbidden_roots_are_rejected(self):
        workspace = make_workspace(self)
        file_path = workspace / "file"
        file_path.write_text("x", encoding="utf-8")
        link = make_workspace(self) / "workspace-link"
        link.symlink_to(workspace)
        for label, value in (
            ("relative", "workspace"),
            ("file", str(file_path)),
            ("symlink", str(link)),
            ("applications", "/Applications"),
            ("protected", str(Path.home() / "Library" / "Caches")),
        ):
            with self.subTest(label=label):
                with self.assertRaises(MODULE.DriverError):
                    MODULE.validate_workspace(value)

    def test_group_or_world_writable_workspace_is_rejected(self):
        workspace = Path(tempfile.mkdtemp(prefix="alloto-open-workspace-"))
        self.addCleanup(shutil.rmtree, workspace, True)
        os.chmod(workspace, 0o777)
        with self.assertRaises(MODULE.DriverError):
            MODULE.validate_workspace(str(workspace))

    def test_a_workspace_inside_the_tart_source_snapshot_is_refused(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        trial = MODULE.MacSignedTrial(
            MODULE.parse_args(arguments(workspace, staged))
        )
        runner = {"source_root": str(workspace)}
        with mock.patch.object(MODULE.HELPERS, "verify_disposable_tart_runner",
                               return_value=runner):
            with self.assertRaises(MODULE.DriverError) as raised:
                trial.verify_guest()
        self.assertIn("outside", str(raised.exception))
        self.assertFalse((workspace / "scratch").exists())


class VolumeTests(unittest.TestCase):
    mount = "/System/Volumes/Guest Data"

    def trial(self) -> MODULE.MacSignedTrial:
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        return MODULE.MacSignedTrial(MODULE.parse_args(arguments(workspace, staged)))

    def must_with(self, trial, root_plist, workspace_plist):
        def must(command, **_kwargs):
            if command == ["/bin/df", "-P", str(trial.workspace)]:
                return types.SimpleNamespace(stdout=(
                    "Filesystem 512-blocks Used Available Capacity Mounted on\n"
                    f"/dev/disk3s5 1000 700 300 70% {self.mount}\n"
                ))
            if command[:3] == [str(MODULE.HELPERS.DISKUTIL), "info", "-plist"]:
                return types.SimpleNamespace(stdout={
                    "/": root_plist, self.mount: workspace_plist,
                }[command[-1]])
            self.fail(f"unexpected command: {command}")
        return must

    def test_workspace_must_share_the_guest_local_apfs_container(self):
        trial = self.trial()
        must = self.must_with(trial, volume_plist("disk3"),
                              volume_plist("disk3", mount=self.mount, device="disk3s5"))
        with mock.patch.object(MODULE.HELPERS, "must", side_effect=must):
            proof = trial.prove_workspace_volume()
        self.assertEqual(proof["workspace"]["APFSContainerReference"], "disk3")
        self.assertEqual(proof["workspace"]["MountPoint"], self.mount)

    def test_workspace_mount_must_match_the_reported_apfs_device_and_container(self):
        trial = self.trial()
        cases = (
            ("foreign", volume_plist("disk9", mount=self.mount, device="disk3s5")),
            ("non-apfs", volume_plist("disk3", filesystem="virtiofs",
                                      mount=self.mount, device="disk3s5")),
            ("wrong mount", volume_plist("disk3", device="disk3s5")),
            ("wrong device", volume_plist("disk3", mount=self.mount, device="disk3s6")),
        )
        for label, workspace_plist in cases:
            with self.subTest(label=label):
                must = self.must_with(trial, volume_plist("disk3"), workspace_plist)
                with mock.patch.object(MODULE.HELPERS, "must", side_effect=must):
                    with self.assertRaises(MODULE.DriverError):
                        trial.prove_workspace_volume()

    def test_a_non_disk_workspace_mount_is_refused(self):
        trial = self.trial()
        stdout = ("Filesystem 512-blocks Used Available Capacity Mounted on\n"
                  "tart source 1000 700 300 70% /Volumes/share\n")
        with mock.patch.object(MODULE.HELPERS, "must", return_value=types.SimpleNamespace(
                stdout=stdout)):
            with self.assertRaisesRegex(MODULE.DriverError, "mount"):
                trial.prove_workspace_volume()

    def test_a_workspace_on_the_tart_share_is_refused_before_any_volume_query(self):
        trial = self.trial()
        runner = {
            "source_root": str(trial.workspace.parent / "elsewhere"),
            "artifacts_root": str(trial.workspace.parent / "artifacts"),
        }
        with mock.patch.object(MODULE.HELPERS, "verify_disposable_tart_runner",
                               return_value=runner):
            with mock.patch.object(MODULE.HELPERS, "TART_SHARED", trial.workspace.parent):
                with self.assertRaises(MODULE.DriverError) as raised:
                    trial.verify_guest()
        self.assertIn("Tart artifacts/share", str(raised.exception))


class StateTests(unittest.TestCase):
    def state_for(self, workspace: Path) -> dict:
        install_app = workspace / "scratch" / "Applications" / "Alloto.app"
        return {
            "schema": MODULE.SCHEMA,
            "kind": MODULE.STATE_KIND,
            "workspace": str(workspace),
            "created_at": "2026-12-21T00:00:00Z",
            "old": {
                "version": "0.1.0",
                "executable_sha256": sha_for("0.1.0"),
                "install_path": str(install_app),
            },
        }

    def test_round_trip_is_private_and_atomic(self):
        workspace = make_workspace(self)
        path = workspace / "trial-state.json"
        install_app = workspace / "scratch" / "Applications" / "Alloto.app"
        state = self.state_for(workspace)
        MODULE.write_state(path, workspace, state)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(MODULE.read_state(path, workspace, install_app), state)
        self.assertEqual([entry.name for entry in workspace.iterdir()], ["trial-state.json"])

    def test_corrupt_wrong_schema_and_mismatched_path_are_rejected(self):
        workspace = make_workspace(self)
        path = workspace / "trial-state.json"
        install_app = workspace / "scratch" / "Applications" / "Alloto.app"
        state = self.state_for(workspace)
        cases = []
        cases.append(("corrupt", "{not json"))
        wrong_schema = dict(state, schema=99)
        cases.append(("schema", json.dumps(wrong_schema)))
        wrong_path = json.loads(json.dumps(state))
        wrong_path["old"]["install_path"] = str(workspace / "other" / "Alloto.app")
        cases.append(("path", json.dumps(wrong_path)))
        for label, payload in cases:
            with self.subTest(label=label):
                path.write_text(payload, encoding="utf-8")
                os.chmod(path, 0o600)
                with self.assertRaises(MODULE.DriverError):
                    MODULE.read_state(path, workspace, install_app)

    def test_symlink_state_is_refused_for_read_and_write(self):
        workspace = make_workspace(self)
        target = workspace / "target.json"
        target.write_text("{}", encoding="utf-8")
        path = workspace / "trial-state.json"
        path.symlink_to(target)
        install_app = workspace / "scratch" / "Applications" / "Alloto.app"
        with self.assertRaises(MODULE.DriverError):
            MODULE.read_state(path, workspace, install_app)
        with self.assertRaises(MODULE.DriverError):
            MODULE.write_state(path, workspace, self.state_for(workspace))


class SnapshotsAndCandidatesTests(unittest.TestCase):
    def assert_version(self, app: Path, version: str) -> None:
        marker = app / "version.txt"
        self.assertTrue(marker.is_file(), f"no installed bundle at {app}")
        self.assertEqual(marker.read_text(encoding="utf-8"), version)

    @contextlib.contextmanager
    def keep_installed_during_stage(self, trial, version):
        copy = ditto_result(trial)
        inspect = trial.inspect_app
        replace = os.replace

        def check_copy(command, **kwargs):
            if Path(command[0]).name == "ditto":
                self.assert_version(trial.install_app, version)
            return copy(command, **kwargs)

        def check_inspect(app, sha, expected_version, label, **kwargs):
            if "staged candidate" in label:
                self.assert_version(trial.install_app, version)
            return inspect(app, sha, expected_version, label, **kwargs)

        def refuse_move_aside(source, destination):
            self.assertNotEqual(Path(source), trial.install_app, "installed path would disappear")
            return replace(source, destination)

        with mock.patch.object(MODULE.HELPERS, "result", side_effect=check_copy), \
                mock.patch.object(trial, "inspect_app", side_effect=check_inspect), \
                mock.patch.object(os, "replace", side_effect=refuse_move_aside):
            yield

    def test_install_mounts_a_private_verified_snapshot_then_renames_a_candidate(self):
        trial = candidate_trial(self)
        trial.ensure_dirs()
        with mock.patch.object(MODULE.HELPERS, "result", side_effect=ditto_result(trial)):
            record = trial.install_staged("bootstrap-old", "0.1.0")
        self.assertEqual(record["installed_app"]["bundle_short_version"], "0.1.0")
        self.assertTrue(record["snapshot"].endswith(".dmg"))
        self.assertTrue(Path(record["snapshot"]).is_file())
        self.assertNotEqual(Path(record["snapshot"]), trial.staged)
        self.assertEqual((trial.install_app / "version.txt").read_text().strip(), "0.1.0")
        leftovers = list(trial.install_app.parent.glob(".Alloto.app.candidate-*"))
        self.assertEqual(leftovers, [])

    def test_a_mounted_dmg_is_checked_against_the_expected_executable_before_copy(self):
        for label, expected, copies in (
            ("match", sha_for("0.1.0"), 1),
            ("mismatch", sha_for("9.9.9"), 0),
        ):
            with self.subTest(label=label):
                workspace = make_workspace(self)
                staged = stage_file(workspace)
                args = MODULE.parse_args(arguments(
                    workspace, staged, expected_executable_sha256=expected
                ))
                trial = CandidateTrial(args)
                trial.ensure_dirs()
                copied = []

                def copy(command, **kwargs):
                    if Path(command[0]).name == "ditto":
                        copied.append(command)
                    return ditto_result(trial)(command, **kwargs)

                with mock.patch.object(MODULE.HELPERS, "result", side_effect=copy):
                    if copies:
                        record = trial.install_staged("bootstrap-old", "0.1.0")
                        self.assertEqual(
                            record["mounted_app"]["executable_sha256"], expected
                        )
                    else:
                        with self.assertRaisesRegex(
                            MODULE.DriverError, "mounted executable"
                        ):
                            trial.install_staged("bootstrap-old", "0.1.0")
                self.assertEqual(len(copied), copies)
                if not copies:
                    self.assertFalse(trial.install_app.exists())

    def test_a_candidate_that_does_not_match_fails_closed_without_installing(self):
        trial = candidate_trial(self)
        trial.ensure_dirs()
        trial.corrupt_stage = True
        with mock.patch.object(MODULE.HELPERS, "result", side_effect=ditto_result(trial)):
            with self.assertRaises(MODULE.DriverError):
                trial.install_staged("apply-new", "0.1.0")
        self.assertFalse(trial.install_app.exists())
        self.assertEqual(list(trial.install_app.parent.glob(".Alloto.app.candidate-*")), [])

    def test_apply_keeps_installed_old_when_candidate_verification_fails(self):
        trial = candidate_trial(self, version="0.1.1")
        seed_old(trial)
        trial.corrupt_stage = True
        with mock.patch.object(trial, "stop_installed"), \
                mock.patch.object(MODULE.HELPERS, "result", side_effect=ditto_result(trial)):
            with self.assertRaisesRegex(MODULE.DriverError, "staged candidate.*bundle version"):
                trial.apply()
        self.assert_version(trial.install_app, "0.1.0")
        self.assertFalse(trial.retained_app.exists())

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS directory exchange")
    def test_apply_exchanges_the_verified_candidate_and_retains_the_previous_directory(self):
        trial = candidate_trial(self, version="0.1.1")
        seed_old(trial)
        original_inode = trial.install_app.stat().st_ino
        with mock.patch.object(trial, "stop_installed"), \
                mock.patch.object(trial, "launch_prove", return_value={"runtime_bundle_version": "0.1.1"}), \
                self.keep_installed_during_stage(trial, "0.1.0"):
            record = trial.apply()
        self.assertEqual(record["retained_old"]["version"], "0.1.0")
        self.assert_version(trial.install_app, "0.1.1")
        self.assert_version(trial.retained_app, "0.1.0")
        self.assertEqual(trial.retained_app.stat().st_ino, original_inode)

    @unittest.skipUnless(sys.platform == "darwin", "injects macOS directory exchange errors")
    def test_apply_and_restore_do_not_fall_back_if_atomic_swap_fails(self):
        def unsupported(*_args):
            ctypes.set_errno(errno.ENOTSUP)
            return -1

        for operation in ("apply", "restore"):
            with self.subTest(operation=operation):
                trial = candidate_trial(self, version="0.1.1")
                old = seed_old(trial)["old"]
                installed_version = "0.1.0"
                if operation == "restore":
                    installed_version = "0.1.1"
                    write_bundle(trial.install_app, installed_version)
                    write_bundle(trial.retained_app, "0.1.0")
                with mock.patch.object(trial, "stop_installed"), \
                        self.keep_installed_during_stage(trial, installed_version), \
                        mock.patch.object(ctypes, "CDLL", return_value=types.SimpleNamespace(
                            renamex_np=unsupported)):
                    with self.assertRaisesRegex(MODULE.DriverError, "atomic.*not supported"):
                        if operation == "apply":
                            trial.apply()
                        else:
                            trial.restore_old(old, "0.1.1")
                self.assert_version(trial.install_app, installed_version)
                if operation == "restore":
                    self.assert_version(trial.retained_app, "0.1.0")
                else:
                    self.assertFalse(trial.retained_app.exists())
                self.assertEqual(list((trial.root / "failed").iterdir()), [])
                self.assertEqual(list(trial.install_app.parent.iterdir()), [trial.install_app])

    def test_a_symlinked_bundle_or_internal_symlink_escape_is_refused(self):
        trial = candidate_trial(self)
        trial.ensure_dirs()
        outside = make_workspace(self)
        mount = trial.root / "mnt" / "escape"
        mount.mkdir(mode=0o700)
        (mount / "Alloto.app").symlink_to(outside)
        with self.assertRaises(MODULE.DriverError):
            trial._verified_mounted_app(mount, "symlink bundle")

        mount2 = trial.root / "mnt" / "internal"
        mount2.mkdir(mode=0o700)
        write_bundle(mount2 / "Alloto.app", "0.1.0")
        (mount2 / "Alloto.app" / "escape").symlink_to(outside)
        with self.assertRaises(MODULE.DriverError):
            trial._verified_mounted_app(mount2, "internal symlink")

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS directory exchange")
    def test_restore_stages_a_verified_candidate_and_keeps_the_old_backup(self):
        trial = candidate_trial(self)
        trial.ensure_dirs()
        trial.retained_app.parent.mkdir(parents=True, exist_ok=True)
        write_bundle(trial.retained_app, "0.1.0")
        trial.install_app.parent.mkdir(parents=True, exist_ok=True)
        write_bundle(trial.install_app, "0.1.1")
        old = {"version": "0.1.0", "executable_sha256": sha_for("0.1.0")}
        original_inode = trial.install_app.stat().st_ino
        retained_inode = trial.retained_app.stat().st_ino
        with self.keep_installed_during_stage(trial, "0.1.1"):
            record = trial.restore_old(old, "0.1.1")
        self.assertEqual(record["restored"]["version"], "0.1.0")
        self.assertEqual(record["staged_candidate"]["bundle_short_version"], "0.1.0")
        self.assertEqual((trial.install_app / "version.txt").read_text().strip(), "0.1.0")
        self.assertEqual((trial.retained_app / "version.txt").read_text().strip(), "0.1.0")
        failed = trial.root / "failed" / "Alloto-failed-0.1.1.app"
        self.assert_version(failed, "0.1.1")
        self.assertEqual(failed.stat().st_ino, original_inode)
        self.assertEqual(trial.retained_app.stat().st_ino, retained_inode)
        self.assertEqual(list(trial.install_app.parent.glob(".Alloto.app.candidate-*")), [])

    def test_restore_keeps_the_backup_and_failed_bundle_when_candidate_staging_fails(self):
        trial = candidate_trial(self)
        trial.ensure_dirs()
        trial.retained_app.parent.mkdir(parents=True, exist_ok=True)
        write_bundle(trial.retained_app, "0.1.0")
        trial.install_app.parent.mkdir(parents=True, exist_ok=True)
        write_bundle(trial.install_app, "0.1.1")
        trial.corrupt_stage = True
        old = {"version": "0.1.0", "executable_sha256": sha_for("0.1.0")}
        with mock.patch.object(MODULE.HELPERS, "result", side_effect=ditto_result(trial)):
            with self.assertRaises(MODULE.DriverError):
                trial.restore_old(old, "0.1.1")
        self.assertEqual((trial.retained_app / "version.txt").read_text().strip(), "0.1.0")
        self.assertEqual((trial.install_app / "version.txt").read_text().strip(), "0.1.1")
        self.assertEqual(list(trial.install_app.parent.glob(".Alloto.app.candidate-*")), [])


class ArchiveInstallTests(unittest.TestCase):
    def assert_no_candidate_leftovers(self, trial) -> None:
        self.assertEqual(
            list(trial.install_app.parent.glob(".Alloto.app.candidate-*")), []
        )

    def test_archive_install_extracts_and_publishes_the_verified_bundle(self):
        trial = archive_candidate_trial(self, version="0.1.1")
        trial.ensure_dirs()
        record = trial.install_staged("bootstrap-archive", "0.1.1")
        self.assertEqual(record["artifact"]["kind"], "app.tar.gz")
        self.assertEqual(record["staged"]["kind"], "app.tar.gz")
        self.assertEqual(record["extraction"]["status"], "extracted")
        self.assertEqual(record["installed_app"]["bundle_short_version"], "0.1.1")
        self.assertEqual(
            (trial.install_app / "version.txt").read_text(encoding="utf-8"), "0.1.1"
        )
        self.assert_no_candidate_leftovers(trial)
        leftovers = [
            path.name for path in trial.workspace.iterdir()
            if path.name.startswith(MODULE.ARCHIVE.CANDIDATE_PREFIX)
        ]
        self.assertEqual(leftovers, [])

    def test_archive_install_reverifies_the_staged_digest_before_extraction(self):
        trial = archive_candidate_trial(self, version="0.1.1")
        trial.ensure_dirs()
        tampered = bytearray(trial.staged.read_bytes())
        tampered[-1] ^= 0xFF
        trial.staged.write_bytes(bytes(tampered))
        with self.assertRaisesRegex(MODULE.DriverError, "sha256"):
            trial.install_staged("bootstrap-archive", "0.1.1")
        self.assertFalse(trial.install_app.exists())
        self.assert_no_candidate_leftovers(trial)

    def test_archive_install_fails_closed_on_a_version_mismatch(self):
        trial = archive_candidate_trial(self, version="0.1.1")
        trial.ensure_dirs()
        with self.assertRaisesRegex(MODULE.DriverError, "Info.plist"):
            trial.install_staged("bootstrap-archive", "0.1.2")
        self.assertFalse(trial.install_app.exists())
        self.assert_no_candidate_leftovers(trial)

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS directory exchange")
    def test_archive_success_lane_installs_the_new_version_and_retains_the_old(self):
        trial = archive_candidate_trial(self, version="0.1.1")
        seed_old(trial, "0.1.0")
        original_inode = trial.install_app.stat().st_ino
        with mock.patch.object(MODULE.HELPERS, "result", side_effect=ditto_result(trial)):
            record = trial.apply()
        self.assertEqual(record["status"], "ready")
        self.assertEqual(record["verified_version"], "0.1.1")
        self.assertEqual(record["artifact_kind"], "archive")
        self.assertEqual(record["retained_old"]["version"], "0.1.0")
        self.assertEqual(
            (trial.install_app / "version.txt").read_text(encoding="utf-8"), "0.1.1"
        )
        self.assertEqual(
            (trial.retained_app / "version.txt").read_text(encoding="utf-8"), "0.1.0"
        )
        self.assertEqual(trial.retained_app.stat().st_ino, original_inode)
        self.assert_no_candidate_leftovers(trial)

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS directory exchange")
    def test_archive_failure_lane_restores_the_old_version_after_exit_23(self):
        trial = archive_candidate_trial(self, version="0.1.1")
        seed_old(trial, "0.1.0")
        with mock.patch.object(MODULE.HELPERS, "result", side_effect=ditto_result(trial)):
            result = trial.fail()
        self.assertEqual(result["status"], "restored")
        self.assertEqual(result["verified_version"], "0.1.0")
        self.assertEqual(result["attempted_version"], "0.1.1")
        self.assertEqual(result["controlled_failure"]["exit_code"], 23)
        self.assertEqual(
            (trial.install_app / "version.txt").read_text(encoding="utf-8"), "0.1.0"
        )
        self.assertEqual(
            (trial.retained_app / "version.txt").read_text(encoding="utf-8"), "0.1.0"
        )
        failed = trial.root / "failed" / "Alloto-failed-0.1.1.app"
        self.assertEqual(
            (failed / "version.txt").read_text(encoding="utf-8"), "0.1.1"
        )
        self.assert_no_candidate_leftovers(trial)


class PhaseTests(unittest.TestCase):
    def test_bootstrap_reports_ready_with_version_path_and_pid_proof(self):
        trial = fake_trial(self, phase="bootstrap", version="0.1.0")
        result = trial.run()
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["phase"], "bootstrap")
        self.assertEqual(result["verified_version"], "0.1.0")
        self.assertEqual(result["installed_path"], str(trial.install_app))
        self.assertEqual(result["executable_sha256"], sha_for("0.1.0"))
        self.assertEqual(result["pid_proof"]["pid"], 4242)
        self.assertEqual(result["pid_proof"]["runtime_bundle_version"], "0.1.0")
        state = MODULE.read_state(trial.state_file, trial.workspace, trial.install_app)
        self.assertEqual(state["old"]["version"], "0.1.0")
        self.assertEqual(state["old"]["executable_sha256"], sha_for("0.1.0"))
        self.assertEqual(stat.S_IMODE(trial.state_file.stat().st_mode), 0o600)

    def test_bootstrap_requires_an_empty_workspace(self):
        trial = fake_trial(self, phase="bootstrap", version="0.1.0")
        trial.run()
        with self.assertRaises(MODULE.DriverError):
            trial.bootstrap()

    def test_bootstrap_checkpoints_only_after_the_final_isolation_check(self):
        trial = fake_trial(self, phase="bootstrap", version="0.1.0")
        with mock.patch.object(trial, "check_isolation",
                               side_effect=MODULE.DriverError("isolation failed")):
            with self.assertRaises(MODULE.DriverError):
                trial.run()
        self.assertFalse(trial.state_file.exists())
        self.assertIsNotNone(trial.pending_state)

    def test_apply_stops_replaces_retains_and_reports_ready(self):
        trial = fake_trial(self, phase="apply", version="0.1.1")
        seed_old(trial, "0.1.0")
        result = trial.apply()
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["verified_version"], "0.1.1")
        self.assertEqual(result["executable_sha256"], sha_for("0.1.1"))
        self.assertEqual(result["installed_path"], str(trial.install_app))
        self.assertEqual(result["old"]["version"], "0.1.0")
        self.assertEqual(result["retained_old"]["version"], "0.1.0")
        retained = json.loads((trial.retained_app / "bundle.json").read_text(encoding="utf-8"))
        installed = json.loads((trial.install_app / "bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(retained["version"], "0.1.0")
        self.assertEqual(installed["version"], "0.1.1")
        self.assertEqual([call[0] for call in trial.calls],
                         ["stop", "install", "launch"])
        self.assertEqual(result["pid_proof"]["pid"], 4242)

    def test_apply_refuses_a_version_that_is_not_newer(self):
        trial = fake_trial(self, phase="apply", version="0.1.1")
        seed_old(trial, "0.2.0")
        with self.assertRaises(MODULE.DriverError):
            trial.apply()
        self.assertEqual(trial.calls, [])

    def test_apply_refuses_an_installed_bundle_that_does_not_match_the_record(self):
        trial = fake_trial(self, phase="apply", version="0.1.1")
        state = seed_old(trial, "0.1.0")
        state["old"]["executable_sha256"] = "f" * 64
        trial.save_state(state)
        with self.assertRaises(MODULE.DriverError):
            trial.apply()
        self.assertEqual(trial.calls, [])

    def test_apply_launch_failure_keeps_the_verified_old_bundle(self):
        trial = fake_trial(self, phase="apply", version="0.1.1")
        seed_old(trial, "0.1.0")
        trial.launch_breaks.add("0.1.1")
        with self.assertRaises(MODULE.DriverError) as raised:
            trial.apply()
        self.assertIn("retained", str(raised.exception))
        retained = json.loads((trial.retained_app / "bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(retained["version"], "0.1.0")

    def test_fail_restores_the_old_version_after_the_exact_controlled_failure(self):
        trial = fake_trial(self, phase="fail", version="0.1.1")
        seed_old(trial, "0.1.0")
        result = trial.fail()
        self.assertEqual(result["status"], "restored")
        self.assertEqual(result["verified_version"], "0.1.0")
        self.assertEqual(result["attempted_version"], "0.1.1")
        self.assertEqual(result["executable_sha256"], sha_for("0.1.0"))
        self.assertEqual(result["controlled_failure"]["exit_code"], 23)
        self.assertEqual(result["pid_proof"]["runtime_bundle_version"], "0.1.0")
        restored = json.loads((trial.install_app / "bundle.json").read_text(encoding="utf-8"))
        retained = json.loads((trial.retained_app / "bundle.json").read_text(encoding="utf-8"))
        failed = json.loads((trial.root / "failed" / "Alloto-failed-0.1.1.app" / "bundle.json")
                            .read_text(encoding="utf-8"))
        self.assertEqual(restored["version"], "0.1.0")
        self.assertEqual(retained["version"], "0.1.0")
        self.assertEqual(failed["version"], "0.1.1")
        self.assertIn("controlled_failure", [call[0] for call in trial.calls])
        self.assertIn("restore", [call[0] for call in trial.calls])

    def test_fail_does_not_claim_restored_when_the_failure_is_not_exact(self):
        trial = fake_trial(self, phase="fail", version="0.1.1")
        seed_old(trial, "0.1.0")
        trial.failure_exact = False
        with self.assertRaises(MODULE.DriverError) as raised:
            trial.fail()
        self.assertIn("retained", str(raised.exception))
        self.assertNotIn("restore", [call[0] for call in trial.calls])
        retained = json.loads((trial.retained_app / "bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(retained["version"], "0.1.0")

    def test_fail_does_not_claim_restored_when_restore_fails(self):
        trial = fake_trial(self, phase="fail", version="0.1.1")
        seed_old(trial, "0.1.0")
        trial.restore_fails = True
        with self.assertRaises(MODULE.DriverError) as raised:
            trial.fail()
        self.assertIn("retained", str(raised.exception))
        retained = json.loads((trial.retained_app / "bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(retained["version"], "0.1.0")


class IsolationTests(unittest.TestCase):
    def setUp(self):
        self.trial = object.__new__(MODULE.MacSignedTrial)
        self.home = make_workspace(self)
        (self.home / "Library" / "Preferences").mkdir(parents=True)

    def fingerprints(self) -> dict:
        return {
            "Application Support": {"entries": []},
            "Preferences": {"entries": []},
            "Caches": {"entries": []},
            "Keychains": {"entries": []},
            "login.keychain-db": {"size": 1, "mtime_ns": 1, "mode": 0o600},
        }

    def write_preference(self, values: dict) -> None:
        path = self.home / "Library" / "Preferences" / "ai.alloto.desktop.plist"
        with path.open("wb") as stream:
            plistlib.dump(values, stream)

    def test_identical_fingerprints_pass_and_known_appkit_preference_is_allowed(self):
        before = self.fingerprints()
        after = self.fingerprints()
        self.write_preference({"NSAutoFillHeuristicControllerEnabled": False})
        after["Preferences"]["entries"] = [
            "ai.alloto.desktop.plist|100000|420|86|1"
        ]
        result = self.trial.check_isolation(before, after, self.home)
        self.assertEqual(result["known_appkit_preference"]["keys"],
                         {"NSAutoFillHeuristicControllerEnabled": False})

    def test_keychain_change_is_refused(self):
        before = self.fingerprints()
        after = self.fingerprints()
        after["login.keychain-db"]["size"] = 2
        with self.assertRaises(MODULE.DriverError):
            self.trial.check_isolation(before, after, self.home)

    def test_other_alloto_named_real_home_changes_are_refused(self):
        before = self.fingerprints()
        after = self.fingerprints()
        after["Application Support"]["entries"] = [
            "Alloto/desktop/preferences|100000|420|20|1"
        ]
        with self.assertRaises(MODULE.DriverError):
            self.trial.check_isolation(before, after, self.home)

    def test_an_unexpected_key_in_the_real_preference_is_refused(self):
        before = self.fingerprints()
        after = self.fingerprints()
        after["Preferences"]["entries"] = [
            "ai.alloto.desktop.plist|100000|420|86|1"
        ]
        self.write_preference({"NSAutoFillHeuristicControllerEnabled": False,
                               "unexpected": True})
        with self.assertRaises(MODULE.DriverError):
            self.trial.check_isolation(before, after, self.home)


class MainTests(unittest.TestCase):
    def test_host_without_positive_tart_markers_is_refused_before_any_write(self):
        workspace = make_workspace(self)
        staged = stage_file(workspace)
        argv = arguments(workspace, staged)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {"TART_CI": "0"}, clear=False):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = MODULE.main(argv)
        self.assertEqual(code, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["status"], "failed")
        self.assertIn("TART_CI", result["error"])
        self.assertFalse((workspace / "scratch").exists())
        self.assertFalse((workspace / "trial-state.json").exists())
        self.assertEqual(sorted(entry.name for entry in workspace.iterdir()), ["staged.dmg"])

    def test_success_prints_only_machine_json_and_exits_zero(self):
        class Stub:
            cleaned = False

            def __init__(self, args):
                self.args = args

            def run(self):
                return {"schema": MODULE.SCHEMA, "kind": MODULE.KIND,
                        "phase": "bootstrap", "status": "ready",
                        "verified_version": "0.1.0"}

            def cleanup(self):
                Stub.cleaned = True

        workspace = make_workspace(self)
        staged = stage_file(workspace)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(MODULE, "MacSignedTrial", Stub):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = MODULE.main(arguments(workspace, staged))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["status"], "ready")
        self.assertEqual(stderr.getvalue(), "")
        self.assertTrue(Stub.cleaned)

    def test_failure_prints_failed_json_and_exits_nonzero(self):
        class Stub:
            def __init__(self, args):
                pass

            def run(self):
                raise MODULE.DriverError("readiness was not proven")

            def cleanup(self):
                pass

        workspace = make_workspace(self)
        staged = stage_file(workspace)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(MODULE, "MacSignedTrial", Stub):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = MODULE.main(arguments(workspace, staged))
        self.assertEqual(code, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["status"], "failed")
        self.assertIn("readiness", result["error"])


if __name__ == "__main__":
    unittest.main()
