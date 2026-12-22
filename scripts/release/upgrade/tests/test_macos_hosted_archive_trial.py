"""Offline tests for the hosted archive-only acceptance CLI.

Nothing here runs on a GitHub runner, starts cargo, or launches an application.
Input and receipt checks use temporary files; the orchestration tests replace the
Rust staging call and the native driver call with fakes, and one test inspects
the exact cargo command without running it.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "upgrade-tests" / "tests"))
from macho_fixture import macho_bytes  # noqa: E402

MODULE_PATH = REPO_ROOT / "scripts" / "release" / "upgrade" / "macos_hosted_archive_trial.py"
EXAMPLE = (
    REPO_ROOT / "scripts" / "release" / "upgrade"
    / "macos_hosted_archive_input.example.json"
)
OLD_SHA = "3333333333333333333333333333333333333333333333333333333333333333"
OLD_EXECUTABLE = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def load_module():
    spec = importlib.util.spec_from_file_location(
        "alloto_macos_hosted_archive_trial", MODULE_PATH
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_module()


def make_directory(case: unittest.TestCase) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="alloto-hosted-archive-"))
    case.addCleanup(shutil.rmtree, directory, True)
    return directory


def hosted_environ(runner_temp: Path, source: Path, **overrides) -> dict:
    environ = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "macOS",
        "RUNNER_ARCH": "ARM64",
        "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
        "GITHUB_RUN_ID": "9876543210",
        "GITHUB_RUN_ATTEMPT": "2",
        "GITHUB_JOB": "hosted-arm64-archive",
        "GITHUB_WORKFLOW": "desktop-hosted-arm64-acceptance",
        "RUNNER_NAME": "GitHub Actions 7",
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_WORKSPACE": str(source),
    }
    for name, value in overrides.items():
        if value is None:
            environ.pop(name, None)
        else:
            environ[name] = value
    return environ


def file_facts(directory: Path, name: str, payload: bytes = b"archive bytes\n"):
    path = directory / name
    path.write_bytes(payload)
    os.chmod(path, 0o600)
    return path, hashlib.sha256(payload).hexdigest(), len(payload)


def manifest_for(
    *,
    old_sha: str = OLD_SHA,
    old_size: int = 4096,
    new_sha: str = "a" * 64,
    new_size: int = 6401259,
    new_dmg_sha: str = "d" * 64,
    new_dmg_size: int = 8192,
    executable: str = "c" * 64,
    old_version: str = "0.1.64",
    new_version: str = "0.1.72",
    old_commit: str = "1" * 40,
    new_commit: str = "2" * 40,
    run_id: str = "9876543210",
    attempt: str = "2",
    source: str = "reviewed-regular-build-pair",
    archive_name: str = "Alloto_0.1.72_aarch64.app.tar.gz",
) -> dict:
    return {
        "schema": "alloto-hosted-macos-archive-input/v1",
        "source": source,
        "run": {
            "repository": "alloto-ai/alloto-desktop",
            "workflow": "desktop-hosted-arm64-acceptance",
            "id": run_id,
            "attempt": attempt,
        },
        "old": {
            "version": old_version,
            "commit": old_commit,
            "dmg": {
                "file_name": f"Alloto_{old_version}_aarch64.dmg",
                "sha256": old_sha,
                "size": old_size,
            },
        },
        "new": {
            "version": new_version,
            "commit": new_commit,
            "dmg": {
                "file_name": f"Alloto-new-{new_version}-{new_commit[:12]}-aarch64.dmg",
                "sha256": new_dmg_sha,
                "size": new_dmg_size,
                "executable_sha256": executable,
                "artifact_arch": "aarch64",
            },
            "archive": {
                "file_name": archive_name,
                "sha256": new_sha,
                "size": new_size,
                "executable_sha256": executable,
            },
        },
    }


def write_manifest(directory: Path, manifest: dict) -> Path:
    path = directory / "hosted-archive-input.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def producer_retention(phase: str, version: str, workspace: Path) -> dict:
    """Build the native driver's retention witness for one seeded phase."""
    role = MODULE.RETENTION_ROLES[phase]
    expected = "0.1.64" if phase in ("bootstrap", "fail") else version
    seed_sha = hashlib.sha256(MODULE.HOSTED.RETENTION_SEED).hexdigest()
    seeded_here = phase == "bootstrap"
    checkpoint = str(
        Path(workspace).resolve() / MODULE.HOSTED.RETENTION_CHECKPOINT
    )
    ownership = {
        "account": {"home": "/Users/runner", "uid": 501,
                    "device": 16777234},
        "root": {"device": 16777234, "inode": 100,
                 "mode": "0700", "uid": 501},
        "desktop": {"device": 16777234, "inode": 101,
                    "mode": "0700", "uid": 501},
        "file_identity": {
            "device": 16777234, "inode": 102, "mode": "0600", "uid": 501,
            "size": len(MODULE.HOSTED.RETENTION_SEED),
        },
        "created": [] if not seeded_here else [
            {"path": "Alloto", "kind": "dir", "device": 16777234,
             "inode": 100, "mode": "0700", "uid": 501},
            {"path": "desktop", "kind": "dir", "device": 16777234,
             "inode": 101, "mode": "0700", "uid": 501},
            {"path": MODULE.HOSTED.PREFERENCES_FILE, "kind": "file",
             "device": 16777234, "inode": 102, "mode": "0600",
             "uid": 501, "size": len(MODULE.HOSTED.RETENTION_SEED)},
        ],
        "workspace": str(Path(workspace).resolve()),
        "checkpoint": checkpoint,
    }
    return {
        "schema": 1,
        "mode": MODULE.RETENTION_MODE,
        "enabled": True,
        "phase": phase,
        "role": role,
        "status": "proven",
        "lifecycle": "seeded" if seeded_here else "preserved",
        "account_home": "/Users/runner",
        "volume": {"filesystem": "apfs", "mount_point": "/System/Volumes/Data",
                   "device": "disk3s5", "apfs_container": "disk3"},
        "root_absent_before": seeded_here,
        "ownership": ownership,
        "checkpoint": checkpoint,
        "seed": {
            "path": "/Users/runner/Library/Application Support/Alloto/desktop/preferences",
            "sha256": seed_sha,
            "bytes": len(MODULE.HOSTED.RETENTION_SEED),
            "file_mode": "0600",
            "uid": 501,
            "values": MODULE.RETENTION_VALUES,
            "dir_chain": [],
        },
        "locale": {"LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8",
                   "LC_MESSAGES": None, "system_language": "english",
                   "selected_language": "chinese"},
        "window": {
            "role": role,
            "phase": phase,
            "version": expected,
            "pid": 4242,
            "environment_mode": "native",
            "environment_witness": {"HOME": "/Users/runner",
                                    "CFFIXED_USER_HOME": None},
            "window": {"line": "7 4242 900 700 foreground=true",
                       "window_id": "7", "foreground": True},
            "screenshot": {"ok": True, "sha256": "a" * 64,
                           "bytes": 1234, "dimensions": "900x700",
                           "file": "screenshots/retention.png"},
            "ocr": {
                "verdict": "proven",
                "reason": None,
                "chinese": [MODULE.HOSTED.CHINESE_TITLE],
                "english": [],
                "observed": [MODULE.HOSTED.CHINESE_TITLE],
            },
        },
        "file": {"sha256": seed_sha, "bytes": len(MODULE.HOSTED.RETENTION_SEED),
                 "mode": "0600", "uid": 501, "unchanged": True},
        "cleanup": {
            "performed": not seeded_here,
            "removed": [] if seeded_here else ["preferences", "desktop", "Alloto"],
            "paths_absent_after": not seeded_here,
            "retained_for_next_phase": seeded_here,
            "refused": False,
        },
    }


def producer_native(phase: str, path: Path, sha: str, size: int, version: str,
                    workspace: Path, kind: str | None = None) -> dict:
    """Build the native driver's phase reply and its real PID-bound PNG."""
    kind = kind or ("dmg" if phase == "bootstrap" else "archive")
    result = {
        "schema": MODULE.HOSTED.SIGNED.SCHEMA,
        "kind": MODULE.HOSTED.KIND,
        "phase": phase,
        "status": "restored" if phase == "fail" else "ready",
        "expected_version": version,
        "verified_version": "0.1.64" if phase == "fail" else version,
        "executable_sha256": "b" * 64 if phase == "fail" else "c" * 64,
        "installed_path": str(workspace / "scratch" / "Applications" / "Alloto.app"),
        "artifact_kind": kind,
        "pid_proof": {"pid": 4242, "window": {"window_id": "7"}},
        "staged": {
            "kind": kind,
            "path": str(path),
            "sha256": sha,
            "size": size,
        },
        "host": {
            "kind": "github-hosted",
            "run_id": "9876543210",
            "run_attempt": "2",
            "artifact_arch": "aarch64",
            "workspace": str(workspace),
        },
        "retention": producer_retention(phase, version, workspace),
    }
    label = {
        "bootstrap": "bootstrap-old-zero-arg",
        "apply": "apply-new-zero-arg",
        "fail": "fail-restored-old-zero-arg",
    }[phase]
    payload = (
        MODULE.PNG_SIGNATURE
        + f"{phase}:{workspace}:{version}\n".encode("utf-8")
    )
    relative = f"screenshots/{label}.png"
    capture = Path(workspace) / "scratch" / relative
    capture.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    capture.write_bytes(payload)
    os.chmod(capture, 0o600)
    result["retention"]["window"]["screenshot"].update(
        file=relative,
        sha256=hashlib.sha256(payload).hexdigest(),
        bytes=len(payload),
    )
    if phase in ("apply", "fail"):
        result["old"] = {"version": "0.1.64"}
        result["installation"] = {
            "installed_app": {"executable_sha256": "c" * 64}
        }
    if phase == "fail":
        result["attempted_version"] = version
        result["controlled_failure"] = {
            "exit_code": 23, "window_after_failure": "absent"
        }
        result["restore"] = {
            "restored": {
                "version": "0.1.64",
                "executable_sha256": "b" * 64,
            }
        }
    return result

SEALED_OLD_COMMIT = "1" * 40
SEALED_NEW_COMMIT = "2" * 40
SEALED_OLD_EXECUTABLE = "b" * 64
SEALED_NEW_EXECUTABLE = "c" * 64


def sealed_fixture(directory: Path, *, arch: str = "arm64",
                   runner_arch: str = "ARM64") -> tuple[Path, Path, str, dict]:
    """Create a fake post-signing output tree and sealed manifest."""
    artifact = "aarch64" if arch == "arm64" else "x64"
    root = directory / "sealed"
    root.mkdir()
    old_version, new_version = "0.1.64", "0.1.72"
    old_dmg = root / f"Alloto_{old_version}_{artifact}.dmg"
    old_archive = root / f"Alloto_{old_version}_{artifact}.app.tar.gz"
    new_dmg = root / f"Alloto_{new_version}_{artifact}.dmg"
    new_archive = root / f"Alloto_{new_version}_{artifact}.app.tar.gz"
    old_dmg.write_bytes(b"sealed old dmg\n")
    old_archive.write_bytes(b"sealed old archive\n")
    new_dmg.write_bytes(b"sealed new dmg\n")
    new_archive.write_bytes(b"sealed new archive\n")
    for path in (old_dmg, old_archive, new_dmg, new_archive):
        os.chmod(path, 0o600)

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    document = {
        "schema": "alloto-macos-signing-sealed/v1",
        "kind": "alloto-macos-signing-sealed",
        "source_manifest_sha256": "a" * 64,
        "run": {
            "repository": "alloto-ai/alloto-desktop",
            "arch": arch,
            "id": "9876543210",
            "attempt": "2",
        },
        "provenance": {
            "runner_environment": "github-hosted",
            "runner_arch": runner_arch,
            "native_arch": arch,
            "github_sha": SEALED_NEW_COMMIT,
            "github_ref": "refs/heads/main",
        },
        "identity_masked": True,
        "apps_notarized_and_stapled": True,
        "old": {
            "version": old_version,
            "commit": SEALED_OLD_COMMIT,
            "dmg": old_dmg.name,
            "dmg_bytes": old_dmg.stat().st_size,
            "dmg_sha256": digest(old_dmg),
            "archive": old_archive.name,
            "archive_bytes": old_archive.stat().st_size,
            "archive_sha256": digest(old_archive),
            "app_executable_sha256": SEALED_OLD_EXECUTABLE,
        },
        "new": {
            "version": new_version,
            "commit": SEALED_NEW_COMMIT,
            "dmg": new_dmg.name,
            "dmg_bytes": new_dmg.stat().st_size,
            "dmg_sha256": digest(new_dmg),
            "archive": new_archive.name,
            "archive_bytes": new_archive.stat().st_size,
            "archive_sha256": digest(new_archive),
            "app_executable_sha256": SEALED_NEW_EXECUTABLE,
        },
        "probes": {},
        "non_claims": [],
    }
    path = root / "sealed-manifest.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    os.chmod(path, 0o600)
    return root, path, hashlib.sha256(path.read_bytes()).hexdigest(), document


def tools_fixture(directory: Path, *, arch: str = "arm64",
                  source_commit: str = SEALED_NEW_COMMIT) -> Path:
    root = directory / "tools"
    root.mkdir()
    paths = {}
    for name, file_name in MODULE.PREBUILT.TOOL_FILE_NAMES.items():
        path = root / file_name
        path.write_bytes(macho_bytes(arch, tag=name.encode()))
        os.chmod(path, 0o755)
        paths[name] = path
    output = root / "prebuilt-tools.json"
    MODULE.PREBUILT.write_manifest(
        arch=arch,
        source_commit=source_commit,
        rust_test=paths["rust_test"],
        window_id=paths["window_id"],
        window_foreground=paths["window_foreground"],
        ocr_helper=paths["ocr_helper"],
        output=output,
    )
    return output


def sealed_environ(runner_temp: Path, source: Path, **overrides) -> dict:
    environ = hosted_environ(runner_temp, source, **overrides)
    environ["GITHUB_REF"] = "refs/heads/main"
    environ["GITHUB_SHA"] = SEALED_NEW_COMMIT
    return environ


class InputTests(unittest.TestCase):
    def test_the_example_manifest_is_a_complete_archive_only_caller_input(self):
        environ = hosted_environ(Path("/tmp/runner-temp"), Path("/tmp/source"))
        facts = MODULE.load_input(EXAMPLE, environ)
        self.assertEqual(facts["new"]["version"], "0.1.72")
        self.assertEqual(facts["old"]["version"], "0.1.64")
        self.assertEqual(
            facts["new"]["archive"]["executable_sha256"],
            "2b0b5f3db0c5b23506bfcb404a8946080231966ca8423d970c05e1b33e5d938d",
        )
        self.assertEqual(facts["new"]["archive"]["size"], 6401259)
        self.assertEqual(
            facts["new"]["dmg"]["executable_sha256"],
            facts["new"]["archive"]["executable_sha256"],
        )
        self.assertEqual(facts["new"]["dmg"]["artifact_arch"], "aarch64")
        self.assertNotEqual(facts["new"]["dmg"]["sha256"],
                            facts["new"]["archive"]["sha256"])
        self.assertNotEqual(facts["old"]["commit"], facts["new"]["commit"])
        self.assertNotEqual(
            facts["old"]["version"], facts["new"]["version"]
        )
        self.assertEqual(facts["run"]["id"], "9876543210")
        self.assertEqual(facts["run"]["attempt"], "2")

    def test_the_input_must_name_this_run_and_a_reviewed_regular_build_pair(self):
        directory = make_directory(self)
        environ = hosted_environ(Path("/tmp/runner-temp"), Path("/tmp/source"))
        for label, change in (
            ("run-id", {"run_id": "123"}),
            ("attempt", {"attempt": "3"}),
            ("source", {"source": "test-endpoint"}),
        ):
            with self.subTest(label=label):
                path = write_manifest(directory, manifest_for(**change))
                with self.assertRaises(MODULE.DriverError):
                    MODULE.load_input(path, environ)

    def test_the_input_requires_distinct_commits_versions_and_an_older_dmg(self):
        directory = make_directory(self)
        environ = hosted_environ(Path("/tmp/runner-temp"), Path("/tmp/source"))
        cases = (
            {"old_commit": "2" * 40},
            {"old_version": "0.1.72"},
            {"old_version": "0.2.0"},
        )
        for change in cases:
            with self.subTest(change=change):
                path = write_manifest(directory, manifest_for(**change))
                with self.assertRaises(MODULE.DriverError):
                    MODULE.load_input(path, environ)

    def test_the_input_requires_archive_digest_size_and_safe_file_names(self):
        directory = make_directory(self)
        environ = hosted_environ(Path("/tmp/runner-temp"), Path("/tmp/source"))
        cases = (
            {"new_sha": "A" * 64},
            {"new_size": 0},
            {"executable": "not-a-digest"},
            {"archive_name": "Alloto_0.1.72_aarch64.dmg"},
            {"archive_name": ".hidden.app.tar.gz"},
        )
        for change in cases:
            with self.subTest(change=change):
                path = write_manifest(directory, manifest_for(**change))
                with self.assertRaises(MODULE.DriverError):
                    MODULE.load_input(path, environ)

    def test_a_local_shell_without_hosted_markers_is_refused(self):
        directory = make_directory(self)
        path = write_manifest(directory, manifest_for())
        self.assertRaises(MODULE.DriverError, MODULE.load_input, path, {})


class SealedInputTests(unittest.TestCase):
    def setUp(self):
        self.base = make_directory(self)
        self.runner_temp = self.base / "work" / "_temp"
        self.source = self.base / "work" / "source"
        for path in (self.runner_temp, self.source):
            path.mkdir(parents=True)
        self.environ = sealed_environ(self.runner_temp, self.source)
        self.root, self.path, self.sha, self.document = sealed_fixture(self.base)

    def write(self, document: dict) -> tuple[Path, str]:
        path = self.root / "sealed-manifest.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        os.chmod(path, 0o600)
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_one_same_job_sealed_manifest_binds_the_post_signing_files(self):
        facts = MODULE.load_sealed_input(
            self.path, self.sha, self.root, self.environ
        )
        self.assertEqual(facts["source"], MODULE.SEALED_SOURCE)
        self.assertEqual(facts["run"]["arch"], "arm64")
        self.assertEqual(facts["sealed"]["manifest_sha256"], self.sha)
        self.assertEqual(facts["old"]["commit"], SEALED_OLD_COMMIT)
        self.assertEqual(facts["new"]["commit"], SEALED_NEW_COMMIT)
        self.assertEqual(facts["old"]["dmg"]["executable_sha256"],
                         SEALED_OLD_EXECUTABLE)
        self.assertEqual(facts["new"]["archive"]["executable_sha256"],
                         SEALED_NEW_EXECUTABLE)
        self.assertEqual(facts["new"]["dmg"]["artifact_arch"], "aarch64")

    def test_the_manifest_digest_must_come_from_the_actual_file(self):
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_sealed_input(self.path, "0" * 64, self.root, self.environ)

    def test_the_run_main_ref_sha_arch_and_commits_are_bound(self):
        cases = (
            lambda doc: doc["run"].update(id="123"),
            lambda doc: doc["run"].update(attempt="3"),
            lambda doc: doc["run"].update(arch="x86_64"),
            lambda doc: doc["provenance"].update(github_ref="refs/heads/dev"),
            lambda doc: doc["provenance"].update(github_sha="3" * 40),
            lambda doc: doc["new"].update(commit="3" * 40),
            lambda doc: doc.update(identity_masked=False),
            lambda doc: doc.update(apps_notarized_and_stapled=False),
        )
        for mutation in cases:
            with self.subTest(mutation=mutation):
                document = json.loads(json.dumps(self.document))
                mutation(document)
                path, sha = self.write(document)
                with self.assertRaises(MODULE.DriverError):
                    MODULE.load_sealed_input(path, sha, self.root, self.environ)

    def test_old_and_new_must_be_distinct_post_signing_outputs(self):
        cases = (
            lambda doc: doc["old"].update(version="0.1.72"),
            lambda doc: doc["old"].update(commit=SEALED_NEW_COMMIT),
            lambda doc: doc["new"].update(dmg_sha256=doc["old"]["dmg_sha256"]),
            lambda doc: doc["new"].update(
                app_executable_sha256=SEALED_OLD_EXECUTABLE),
            lambda doc: doc["new"].update(dmg="other.dmg"),
        )
        for mutation in cases:
            with self.subTest(mutation=mutation):
                document = json.loads(json.dumps(self.document))
                mutation(document)
                path, sha = self.write(document)
                with self.assertRaises(MODULE.DriverError):
                    MODULE.load_sealed_input(path, sha, self.root, self.environ)

    def test_the_sealed_root_must_be_a_real_directory(self):
        link = self.base / "sealed-link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_sealed_input(self.path, self.sha, link, self.environ)

    def test_the_sealed_manifest_must_sit_in_the_sealed_output_root(self):
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        copy = elsewhere / self.path.name
        shutil.copy2(self.path, copy)
        sha = hashlib.sha256(copy.read_bytes()).hexdigest()
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_sealed_input(copy, sha, self.root, self.environ)
        renamed = self.root / "manifest.json"
        shutil.copy2(self.path, renamed)
        sha = hashlib.sha256(renamed.read_bytes()).hexdigest()
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_sealed_input(renamed, sha, self.root, self.environ)

    def test_the_sealed_packages_are_byte_verified_before_any_lane(self):
        tampered = self.root / "Alloto_0.1.72_aarch64.dmg"
        payload = bytearray(tampered.read_bytes())
        payload[0] ^= 0xFF
        tampered.write_bytes(bytes(payload))
        os.chmod(tampered, 0o600)
        tools = tools_fixture(self.base)
        stdout = io.StringIO()
        stderr = io.StringIO()
        argv = [
            "--sealed-manifest", str(self.path),
            "--sealed-sha256", self.sha,
            "--sealed-root", str(self.root),
            "--prebuilt-tools", str(tools),
            "--scratch-parent", str(self.runner_temp),
        ]
        with mock.patch.dict(os.environ, self.environ, clear=True), \
                mock.patch.object(MODULE, "prepare_run",
                                  side_effect=AssertionError("lane setup ran")), \
                mock.patch.object(MODULE, "run_lane",
                                  side_effect=AssertionError("lane ran")), \
                mock.patch.object(MODULE, "run_overlay_lane",
                                  side_effect=AssertionError("overlay ran")), \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = MODULE.main(argv)
        self.assertEqual(code, 1)
        self.assertIn("sha256", json.loads(stdout.getvalue())["error"])

    def test_prebuilt_tools_must_come_from_the_dispatched_build_commit(self):
        tools = tools_fixture(self.base)
        host = MODULE.HOSTED.hosted_marker_proof(self.environ)
        loaded = MODULE.load_prebuilt_tools_manifest(
            tools, host, expected_commit=SEALED_NEW_COMMIT
        )
        self.assertEqual(loaded["source_commit"], SEALED_NEW_COMMIT)
        with self.assertRaises(MODULE.DriverError):
            MODULE.load_prebuilt_tools_manifest(
                tools, host, expected_commit="3" * 40
            )

    def test_a_script_or_wrong_arch_helper_is_refused_before_any_lane(self):
        for label, payload, arch in (
            ("script", b"#!/bin/sh\nexit 0\n", "arm64"),
            ("fat", macho_bytes(fat=True), "arm64"),
            ("wrong-arch", macho_bytes("x86_64"), "arm64"),
        ):
            with self.subTest(label=label):
                directory = make_directory(self)
                tools = tools_fixture(directory)
                document = json.loads(tools.read_text(encoding="utf-8"))
                target = tools.parent / document["window_id"]["file_name"]
                target.write_bytes(payload + b"window_id")
                os.chmod(target, 0o755)
                document["window_id"]["sha256"] = hashlib.sha256(
                    target.read_bytes()
                ).hexdigest()
                document["window_id"]["bytes"] = target.stat().st_size
                tools.write_text(json.dumps(document), encoding="utf-8")
                host = MODULE.HOSTED.hosted_marker_proof(self.environ)
                with self.assertRaises(MODULE.DriverError):
                    MODULE.load_prebuilt_tools_manifest(
                        tools, host, expected_commit=SEALED_NEW_COMMIT
                    )


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        base = make_directory(self)
        self.runner_temp = base / "work" / "_temp"
        self.source = base / "work" / "source"
        self.staging = self.runner_temp / "lane" / "staging"
        for path in (self.staging, self.source):
            path.mkdir(parents=True)
        self.environ = hosted_environ(self.runner_temp, self.source)
        self.payload = b"the staged archive bytes\n"
        self.facts = MODULE.load_input(
            write_manifest(base, manifest_for(
                new_sha=hashlib.sha256(self.payload).hexdigest(),
                new_size=len(self.payload),
            )),
            self.environ,
        )

    def write_receipt(self, *, child_name="alloto-signed-trial-1", **overrides):
        child = (self.staging / child_name).resolve()
        (child / "staged-trial" / "payloads" / "0.1.72").mkdir(parents=True)
        staged = (
            child / "staged-trial" / "payloads" / "0.1.72"
            / "Alloto_0.1.72_aarch64.app.tar.gz"
        )
        staged.write_bytes(self.payload)
        os.chmod(staged, 0o600)
        report = {
            "schema": "alloto-macos-signed-trial/v1",
            "kind": MODULE.RECEIPT_KIND,
            "status": "ready",
            "source": MODULE.RECEIPT_SOURCE,
            "artifact_kind": "app.tar.gz",
            "archive": "Alloto_0.1.72_aarch64.app.tar.gz",
            "version": "0.1.72",
            "expected_version": "0.1.72",
            "installed_version": "0.1.64",
            "generation": 2,
            "file_name": "Alloto_0.1.72_aarch64.app.tar.gz",
            "staged_archive": str(staged),
            "staged_sha256": hashlib.sha256(self.payload).hexdigest(),
            "staged_size": len(self.payload),
            "source_sha256": hashlib.sha256(self.payload).hexdigest(),
            "source_size": len(self.payload),
            "workspace": str(child),
            "workspace_parent": str(self.staging.resolve()),
            "trial_root": str(child / "staged-trial"),
            "production_key_absent": True,
            "user_data_written": False,
            "payload_reverified": True,
            "catalog_pending_rollback_is_synthetic": True,
            "installer_executed": False,
            "host_data_written": False,
            "trial_exit_required": 0,
        }
        report.update(overrides)
        path = child / MODULE.RECEIPT_FILE
        path.write_text(json.dumps(report), encoding="utf-8")
        os.chmod(path, 0o600)
        return child, path, staged

    def test_one_fresh_matching_receipt_yields_the_staged_path_size_and_hash(self):
        child, path, staged = self.write_receipt()
        receipt = MODULE.read_staged_receipt(self.staging, self.facts)
        self.assertEqual(receipt["workspace"], str(child))
        self.assertEqual(receipt["receipt"], str(path))
        self.assertEqual(receipt["archive"], str(staged))
        self.assertEqual(
            receipt["sha256"], hashlib.sha256(self.payload).hexdigest()
        )
        self.assertEqual(receipt["size"], len(self.payload))
        self.assertEqual(receipt["version"], "0.1.72")
        self.assertTrue(receipt["synthetic_catalog_rollback"])

    def test_a_receipt_with_the_wrong_size_hash_path_or_status_is_refused(self):
        for key, value in (
            ("staged_sha256", "0" * 64),
            ("staged_size", 1),
            ("source_sha256", "0" * 64),
            ("status", "failed"),
            ("kind", "not-a-staging-receipt"),
            ("workspace_parent", "/elsewhere"),
        ):
            with self.subTest(key=key):
                shutil.rmtree(self.staging)
                self.staging.mkdir()
                self.write_receipt(**{key: value})
                with self.assertRaises(MODULE.DriverError):
                    MODULE.read_staged_receipt(self.staging, self.facts)

    def test_a_missing_second_foreign_or_stale_receipt_is_refused(self):
        self.assertRaises(
            MODULE.DriverError, MODULE.read_staged_receipt, self.staging, self.facts
        )
        self.write_receipt()
        self.write_receipt(child_name="alloto-signed-trial-2")
        with self.assertRaises(MODULE.DriverError):
            MODULE.read_staged_receipt(self.staging, self.facts)


class OrchestrationTests(unittest.TestCase):
    def setUp(self):
        base = make_directory(self)
        self.runner_temp = base / "work" / "_temp"
        self.source = base / "work" / "alloto-desktop"
        self.runner_temp.mkdir(parents=True)
        self.source.mkdir(parents=True)
        self.inputs = base / "inputs"
        self.inputs.mkdir()
        self.environ = hosted_environ(self.runner_temp, self.source)
        self.home = self.make_account_home()
        self.old_dmg, old_sha, old_size = file_facts(
            self.inputs, "Alloto_0.1.64_aarch64.dmg", b"old dmg bytes\n"
        )
        self.archive, new_sha, new_size = file_facts(
            self.inputs, "Alloto_0.1.72_aarch64.app.tar.gz", b"new archive bytes\n"
        )
        self.new_dmg, new_dmg_sha, new_dmg_size = file_facts(
            self.inputs, "Alloto-new-0.1.72-222222222222-aarch64.dmg",
            b"reviewed new dmg bytes\n"
        )
        self.manifest = manifest_for(
            old_sha=old_sha,
            old_size=old_size,
            new_sha=new_sha,
            new_size=new_size,
            new_dmg_sha=new_dmg_sha,
            new_dmg_size=new_dmg_size,
        )
        self.input_path = write_manifest(self.inputs, self.manifest)
        self.new_sha = new_sha
        self.new_size = new_size
        self.new_dmg_sha = new_dmg_sha
        self.new_dmg_size = new_dmg_size
        self.old_sha = old_sha
        self.old_size = old_size
        self.calls: list[dict] = []

    def make_account_home(self) -> Path:
        home = make_directory(self).resolve()
        (home / "Library" / "Application Support").mkdir(parents=True)
        self.environ["HOME"] = str(home)
        return home

    def seed_bootstrap(self, lane, *, checkpoint=True, **updates) -> dict:
        seed = MODULE.HOSTED.seed_native_preferences(self.home)
        if checkpoint:
            record = MODULE.HOSTED.checkpoint_record(
                self.home, lane, "bootstrap", "old-bootstrap", seed
            )
            for key in ("uid", "home"):
                if key in updates:
                    record["account"][key] = updates.pop(key)
            record.update(updates)
            MODULE.HOSTED.write_retention_checkpoint(lane, record)
        return seed

    def fake_native(self, *, phase, workspace, artifact_kind, path, sha256, size,
                    version, executable_sha256=None, window_id=None,
                    window_foreground=None, ocr_helper=None,
                    external_failure=False):
        self.calls.append({
            "phase": phase, "workspace": workspace,
            "artifact_kind": artifact_kind, "path": path, "sha256": sha256,
            "size": size, "version": version,
            "executable_sha256": executable_sha256,
        })
        return producer_native(
            phase, path, sha256, size, version, workspace,
            kind=artifact_kind,
        )

    def fake_staging(self, lane, facts, staging, environ, rust_test=None):
        staging = lane / "staging"
        child = staging / "alloto-signed-trial-1"
        child.mkdir(parents=True)
        staged = (
            child / "staged-trial" / "payloads" / "0.1.72"
            / "Alloto_0.1.72_aarch64.app.tar.gz"
        )
        staged.parent.mkdir(parents=True)
        staged.write_bytes(b"staged\n")
        os.chmod(staged, 0o600)
        return {
            "workspace": str(child),
            "receipt": str(child / MODULE.RECEIPT_FILE),
            "archive": str(staged),
            "sha256": self.new_sha,
            "size": self.new_size,
            "version": "0.1.72",
            "synthetic_catalog_rollback": True,
        }

    def volume_probe(self, parent: Path, *, separate_volume: bool):
        parent = parent.resolve()
        before = sorted(parent.iterdir())
        mount = str(parent) if separate_volume else "/System/Volumes/Data"
        device, container = ("disk9s1", "disk9") if separate_volume else ("disk3s5", "disk3")
        diskutil = str(MODULE.HOSTED.SIGNED.HELPERS.DISKUTIL)

        def must(command, **_kwargs):
            if command == ["/bin/df", "-P", str(parent)]:
                self.assertEqual(sorted(parent.iterdir()), before, "scratch was written before preflight")
                return SimpleNamespace(stdout=(
                    "Filesystem 512-blocks Used Available Capacity Mounted on\n"
                    f"/dev/{device} 1000 700 300 70% {mount}\n"
                ))
            if command[:3] == [diskutil, "info", "-plist"]:
                path = command[3]
                found_device, found_container = {
                    "/": ("disk3s1s1", "disk3"), mount: (device, container),
                }[path]
                return SimpleNamespace(stdout=plistlib.dumps({
                    "FilesystemType": "apfs", "MountPoint": path,
                    "DeviceNode": f"/dev/{found_device}",
                    "APFSContainerReference": found_container,
                }).decode())
            self.fail(f"unexpected preflight command: {command}")

        return must

    def run_main(self, staging=None, native=None, *, scratch_parent=None,
                 separate_volume=False, window_evidence_dir=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        staging = staging or self.fake_staging
        native = native or self.fake_native
        parent = scratch_parent or Path(self.environ["RUNNER_TEMP"])
        probe = self.volume_probe(parent, separate_volume=separate_volume)
        argv = [
            "--input", str(self.input_path),
            "--old-dmg", str(self.old_dmg),
            "--archive", str(self.archive),
            "--new-dmg", str(self.new_dmg),
        ]
        if scratch_parent is not None:
            argv.extend(["--scratch-parent", str(scratch_parent)])
        if window_evidence_dir is not None:
            argv.extend(["--window-evidence-dir", str(window_evidence_dir)])
        with mock.patch.dict(os.environ, self.environ, clear=True), \
                mock.patch.object(MODULE.HOSTED.pwd, "getpwuid",
                                  return_value=SimpleNamespace(pw_dir=str(self.home))), \
                mock.patch.object(MODULE.HOSTED.SIGNED.HELPERS, "must", side_effect=probe), \
                mock.patch.object(MODULE, "stage_with_rust", side_effect=staging), \
                mock.patch.object(MODULE, "run_native_phase", side_effect=native), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = MODULE.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_the_run_root_must_be_runner_temp_scratch_and_is_not_written_on_refusal(self):
        outside = self.inputs / "elsewhere"
        outside.mkdir()
        with mock.patch.dict(os.environ, self.environ, clear=True):
            with self.assertRaises(MODULE.DriverError):
                MODULE.prepare_run(outside, self.environ)
        self.assertEqual([entry.name for entry in outside.iterdir()], [])

    def test_a_separate_apfs_mount_under_runner_temp_gets_no_writes(self):
        mounted = self.runner_temp / "mount"
        mounted.mkdir()
        code, output, _ = self.run_main(scratch_parent=mounted, separate_volume=True)
        self.assertEqual(list(mounted.iterdir()), [])
        self.assertEqual(code, 1)
        self.assertIn("APFS container", json.loads(output)["error"])
        self.assertEqual(self.calls, [])

    def test_a_symlink_runner_temp_leaf_is_refused_before_writes(self):
        alias = self.runner_temp.with_name("temp-alias")
        alias.symlink_to(self.runner_temp, target_is_directory=True)
        self.environ["RUNNER_TEMP"] = str(alias)
        code, output, _ = self.run_main(scratch_parent=self.runner_temp)
        self.assertEqual(list(self.runner_temp.iterdir()), [])
        self.assertEqual(code, 1)
        self.assertIn("RUNNER_TEMP must not be a symlink", json.loads(output)["error"])

    def test_two_independent_lanes_stage_then_install_from_the_fresh_receipt(self):
        # Like /var -> /private/var, an alias above RUNNER_TEMP is legitimate.
        alias = self.runner_temp.parent.with_name("work-alias")
        alias.symlink_to(self.runner_temp.parent, target_is_directory=True)
        self.environ["RUNNER_TEMP"] = str(alias / self.runner_temp.name)
        code, output, stderr = self.run_main()
        self.assertEqual(code, 0, stderr)
        result = json.loads(output)
        self.assertEqual(result["kind"], MODULE.KIND)
        self.assertEqual(result["status"], "ready")
        self.assertTrue(result["signed_evidence"])
        self.assertFalse(result["raw_archive_phases_counted_as_signed"])
        self.assertFalse(
            result["rust_synthetic_catalog_rollback"]["is_native_evidence"]
        )
        self.assertEqual(
            set(result["lanes"]), {"success", "failure", "manual_overlay"}
        )
        self.assertEqual(result["input"]["run"]["id"], "9876543210")
        self.assertEqual(result["input"]["run"]["attempt"], "2")
        self.assertEqual(result["input"]["old"]["commit"], "1" * 40)
        self.assertEqual(result["input"]["new"]["commit"], "2" * 40)
        self.assertEqual(result["input"]["old"]["dmg"]["sha256"], self.old_sha)
        self.assertEqual(
            result["input"]["new"]["archive"]["sha256"], self.new_sha
        )
        self.assertEqual(
            result["input"]["new"]["archive"]["size"], self.new_size
        )
        self.assertEqual(
            result["input"]["new"]["archive"]["executable_sha256"], "c" * 64
        )
        self.assertEqual(
            result["input"]["new"]["dmg"]["sha256"], self.new_dmg_sha
        )
        self.assertEqual(
            result["input"]["new"]["dmg"]["size"], self.new_dmg_size
        )
        self.assertEqual(
            result["input"]["new"]["dmg"]["executable_sha256"], "c" * 64
        )
        success = result["lanes"]["success"]
        failure = result["lanes"]["failure"]
        overlay = result["lanes"]["manual_overlay"]
        self.assertNotEqual(success["workspace"], failure["workspace"])
        self.assertNotEqual(overlay["workspace"], success["workspace"])
        self.assertNotEqual(overlay["workspace"], failure["workspace"])
        self.assertEqual(success["apply"]["status"], "ready")
        self.assertEqual(failure["fail"]["status"], "restored")
        self.assertEqual(failure["fail"]["attempted_version"], "0.1.72")
        self.assertEqual(result["native_evidence"]["failure"]["restored_version"], "0.1.64")
        self.assertEqual(overlay["bootstrap"]["artifact_kind"], "dmg")
        self.assertEqual(overlay["apply"]["artifact_kind"], "dmg")
        self.assertEqual(overlay["apply"]["verified_version"], "0.1.72")
        self.assertTrue(overlay["same_path"])
        self.assertTrue(overlay["independent"])
        self.assertFalse(overlay["archive_staging"])
        self.assertFalse(overlay["developer_id"])
        self.assertFalse(overlay["signed_evidence"])
        self.assertFalse(result["manual_overlay_evidence"]["signed_evidence"])
        self.assertEqual(
            set(result["manual_overlay_retention"]["windows"]),
            {"manual_overlay_old_bootstrap", "manual_overlay_new_apply"},
        )
        self.assertEqual(
            result["retention"]["status"], "proven"
        )
        self.assertEqual(
            set(result["retention"]["windows"]),
            {"success_old_bootstrap", "success_new_apply",
             "failure_old_bootstrap", "failure_restored_old"},
        )
        self.assertTrue(result["retention"]["seed_equal_across_phases"])
        self.assertTrue(result["retention"]["file_sha_unchanged"])
        self.assertTrue(result["retention"]["preserved_across_upgrade"])
        self.assertTrue(result["retention"]["lanes_independent"])
        self.assertEqual(
            result["retention"]["seed_sha256"],
            hashlib.sha256(MODULE.HOSTED.RETENTION_SEED).hexdigest(),
        )
        for lane in (success, failure):
            self.assertEqual(
                set(lane["retention"]), {"old-bootstrap", "new-apply"} if lane is success
                else {"old-bootstrap", "restored-old"},
            )
        self.assertEqual(
            set(overlay["retention"]), {"old-bootstrap", "new-apply"}
        )
        archive_calls = [
            call for call in self.calls
            if call["phase"] != "bootstrap" and call["artifact_kind"] == "archive"
        ]
        for call in archive_calls:
            lane = success if call["phase"] == "apply" else failure
            self.assertEqual(str(call["path"]), lane["staging"]["archive"])
            self.assertEqual(call["sha256"], self.new_sha)
            self.assertEqual(call["size"], self.new_size)
            self.assertEqual(call["executable_sha256"], "c" * 64)
        overlay_apply = [
            call for call in self.calls
            if call["phase"] == "apply" and call["artifact_kind"] == "dmg"
        ]
        self.assertEqual(len(overlay_apply), 1)
        self.assertEqual(str(overlay_apply[0]["path"]),
                         str(Path(overlay["workspace"]) /
                             "Alloto-new-0.1.72-222222222222-aarch64.dmg"))
        self.assertEqual(overlay_apply[0]["sha256"], self.new_dmg_sha)
        self.assertEqual(overlay_apply[0]["size"], self.new_dmg_size)
        self.assertEqual(overlay_apply[0]["executable_sha256"], "c" * 64)
        for call in self.calls:
            self.assertTrue(
                Path(call["workspace"]).is_dir(),
                "each native phase runs in its own existing workspace",
            )
        bootstraps = [call for call in self.calls if call["phase"] == "bootstrap"]
        self.assertEqual(len(bootstraps), 3)
        for call in bootstraps:
            self.assertEqual(call["sha256"], self.old_sha)
            self.assertEqual(call["size"], self.old_size)

    def test_window_evidence_is_opt_in_and_copies_only_the_six_window_pngs(self):
        code, output, stderr = self.run_main()
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("window_evidence", json.loads(output))

        evidence = self.runner_temp / "intel-window-evidence"
        code, output, stderr = self.run_main(window_evidence_dir=evidence)
        self.assertEqual(code, 0, stderr)
        result = json.loads(output)
        manifest = result["window_evidence"]
        self.assertEqual(manifest["schema"], MODULE.WINDOW_EVIDENCE_SCHEMA)
        self.assertEqual(manifest["kind"], MODULE.WINDOW_EVIDENCE_KIND)
        self.assertEqual(manifest["mode"], "transient-test-signing")
        self.assertEqual(manifest["retention_mode"], MODULE.RETENTION_MODE)
        self.assertEqual(manifest["commit"], "2" * 40)
        self.assertEqual(
            set(manifest["windows"]), set(MODULE.WINDOW_EVIDENCE_LANES)
        )
        self.assertEqual(len(manifest["windows"]), 6)
        self.assertFalse(manifest["language_verified"])
        self.assertTrue(manifest["human_visual_review_required"])
        files = sorted(
            str(path.relative_to(evidence))
            for path in evidence.rglob("*") if path.is_file()
        )
        self.assertEqual(files, sorted([
            MODULE.WINDOW_EVIDENCE_MANIFEST,
            *[f"{MODULE.WINDOW_EVIDENCE_SHOTS}/{key}.png"
              for key in MODULE.WINDOW_EVIDENCE_LANES],
        ]))
        expected = {
            "success_old_bootstrap": ("bootstrap", "old-bootstrap", "0.1.64"),
            "success_new_apply": ("apply", "new-apply", "0.1.72"),
            "failure_old_bootstrap": ("bootstrap", "old-bootstrap", "0.1.64"),
            "failure_restored_old": ("fail", "restored-old", "0.1.64"),
            "manual_overlay_old_bootstrap":
                ("bootstrap", "old-bootstrap", "0.1.64"),
            "manual_overlay_new_apply": ("apply", "new-apply", "0.1.72"),
        }
        for key, record in manifest["windows"].items():
            phase, role, version = expected[key]
            self.assertEqual(record["status"], "exported")
            self.assertEqual(record["mode"], MODULE.RETENTION_MODE)
            self.assertEqual(record["phase"], phase)
            self.assertEqual(record["role"], role)
            self.assertEqual(record["version"], version)
            self.assertEqual(record["pid"], 4242)
            self.assertTrue(record["pid_bound"])
            payload = (evidence / record["file"]).read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(),
                             record["sha256"])
            self.assertEqual(len(payload), record["bytes"])
            self.assertTrue(payload.startswith(MODULE.PNG_SIGNATURE))
        self.assertNotIn(str(self.runner_temp), json.dumps(manifest))

    def test_the_sealed_lane_uses_prebuilt_tools_and_an_external_fault(self):
        sealed_root, manifest, sha, _ = sealed_fixture(self.inputs)
        environ = dict(self.environ)
        environ.update({
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": SEALED_NEW_COMMIT,
        })
        facts = MODULE.load_sealed_input(manifest, sha, sealed_root, environ)
        tools_path = tools_fixture(self.inputs)
        host = MODULE.HOSTED.hosted_marker_proof(environ)
        tools = MODULE.load_prebuilt_tools_manifest(
            tools_path, host, expected_commit=SEALED_NEW_COMMIT
        )
        old_source = sealed_root / facts["old"]["dmg"]["file_name"]
        archive_source = sealed_root / facts["new"]["archive"]["file_name"]
        run_root = (self.runner_temp / "sealed-run").resolve()
        run_root.mkdir()
        calls: list[dict] = []

        def fake_stage(lane, lane_facts, staging, environment, rust_test=None):
            self.assertEqual(
                Path(rust_test).name,
                MODULE.PREBUILT.TOOL_FILE_NAMES["rust_test"],
            )
            self.assertTrue(Path(rust_test).is_file())
            child = staging / "alloto-signed-trial-1"
            staged = (
                child / "staged-trial" / "payloads" / facts["new"]["version"]
                / facts["new"]["archive"]["file_name"]
            )
            staged.parent.mkdir(parents=True)
            staged.write_bytes(b"staged\n")
            return {
                "workspace": str(child),
                "receipt": str(child / MODULE.RECEIPT_FILE),
                "archive": str(staged),
                "sha256": facts["new"]["archive"]["sha256"],
                "size": facts["new"]["archive"]["size"],
                "version": facts["new"]["version"],
                "synthetic_catalog_rollback": True,
            }

        def fake_native(**kwargs):
            calls.append(kwargs)
            phase = kwargs["phase"]
            result = producer_native(
                phase, kwargs["path"], kwargs["sha256"], kwargs["size"],
                kwargs["version"], kwargs["workspace"],
                kind=kwargs["artifact_kind"],
            )
            if phase == "bootstrap":
                result["executable_sha256"] = SEALED_OLD_EXECUTABLE
            elif phase == "apply":
                result["executable_sha256"] = SEALED_NEW_EXECUTABLE
            else:
                result["controlled_failure"] = {
                    "exit_code": 23,
                    "window_after_failure": "absent",
                    "fault_injection": "external-launcher-exit-23",
                    "external_launcher_fault": True,
                    "product_crash": False,
                    "signed_artifact_modified": False,
                    "signed_artifact_intact": True,
                }
                result["installation"]["installed_app"]["executable_sha256"] = (
                    SEALED_NEW_EXECUTABLE
                )
                result["restore"]["restored"]["executable_sha256"] = (
                    SEALED_OLD_EXECUTABLE
                )
            for name in ("window_id", "window_foreground", "ocr_helper"):
                self.assertTrue(Path(kwargs[name]).is_file())
            return result

        with mock.patch.object(MODULE, "stage_with_rust", side_effect=fake_stage), \
                mock.patch.object(MODULE, "run_native_phase", side_effect=fake_native), \
                mock.patch.object(MODULE.HOSTED, "resolve_account_home",
                                  return_value=self.home):
            lane = MODULE.run_lane(
                "failure", "fail", run_root, facts, old_source, archive_source,
                environ, tools=tools, sealed=True,
            )
        self.assertEqual(len(calls), 2)
        self.assertFalse(calls[0].get("external_failure", False))
        self.assertTrue(calls[1]["external_failure"])
        self.assertEqual(calls[0]["executable_sha256"], SEALED_OLD_EXECUTABLE)
        self.assertEqual(calls[1]["executable_sha256"], SEALED_NEW_EXECUTABLE)
        for call in calls:
            self.assertEqual(
                Path(call["window_id"]).parent,
                run_root / "lane-failure" / "tools",
            )
        record = lane["fail"]["controlled_failure"]
        self.assertEqual(record["fault_injection"], "external-launcher-exit-23")
        self.assertTrue(record["external_launcher_fault"])
        self.assertFalse(record["product_crash"])
        self.assertTrue(record["signed_artifact_intact"])
        self.assertTrue(
            (run_root / "lane-failure" / "tools"
             / MODULE.PREBUILT.TOOL_FILE_NAMES["rust_test"]).is_file()
        )
        for _name, file_name in MODULE.PREBUILT.TOOL_FILE_NAMES.items():
            staged = run_root / "lane-failure" / "tools" / file_name
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o755)

    def test_a_missing_or_stale_receipt_never_counts_a_raw_archive_as_signed(self):
        def missing(lane, facts, staging, environ):
            raise MODULE.DriverError("no fresh matching staged receipt")

        code, output, _ = self.run_main(staging=missing)
        self.assertEqual(code, 1)
        result = json.loads(output)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["signed_evidence"])
        self.assertFalse(result["raw_archive_phases_counted_as_signed"])
        self.assertEqual(self.calls, [])

    def test_native_evidence_must_name_the_receipt_path_size_and_hash(self):
        def wrong_native(**kwargs):
            result = producer_native(
                kwargs["phase"], kwargs["path"], kwargs["sha256"], kwargs["size"],
                kwargs["version"], kwargs["workspace"], kind=kwargs["artifact_kind"],
            )
            if kwargs["phase"] != "bootstrap":
                result["staged"]["path"] = str(self.archive)
            return result

        code, output, _ = self.run_main(native=wrong_native)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)["status"], "failed")
        self.assertFalse(json.loads(output)["signed_evidence"])

    def test_missing_final_retention_evidence_fails_and_recovers_the_seed(self) -> None:
        def without_retention(**kwargs):
            result = producer_native(
                kwargs["phase"], kwargs["path"], kwargs["sha256"], kwargs["size"],
                kwargs["version"], kwargs["workspace"], kind=kwargs["artifact_kind"],
            )
            if kwargs["phase"] == "bootstrap":
                self.seed_bootstrap(kwargs["workspace"])
            else:
                result.pop("retention")
            return result

        code, output, _ = self.run_main(native=without_retention)
        self.assertEqual(code, 1)
        result = json.loads(output)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["signed_evidence"])
        self.assertIn("retention", result["error"])
        self.assertFalse(MODULE.HOSTED.preferences_path(self.home).parent.parent.exists())

    def test_a_rejected_bootstrap_reply_does_not_supply_cleanup_ownership(self) -> None:
        def rejected(**kwargs):
            self.seed_bootstrap(kwargs["workspace"])
            result = self.fake_native(**kwargs)
            result.pop("retention")
            return result

        code, output, stderr = self.run_main(native=rejected)
        self.assertEqual(code, 1)
        self.assertIn("retention", json.loads(output)["error"])
        self.assertFalse(MODULE.HOSTED.preferences_path(self.home).parent.parent.exists())
        self.assertIn("absent_after=True", stderr)

    def test_a_failed_bootstrap_call_recovers_in_each_independent_lane(self) -> None:
        for lane in ("lane-success", "lane-failure", "lane-manual-overlay"):
            with self.subTest(lane=lane):
                self.home = self.make_account_home()

                def interrupted(**kwargs):
                    workspace = kwargs["workspace"]
                    if kwargs["phase"] == "bootstrap" and workspace.name == lane:
                        self.seed_bootstrap(workspace)
                        raise MODULE.DriverError("native bootstrap produced no reply")
                    return self.fake_native(**kwargs)

                code, output, _ = self.run_main(native=interrupted)
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(output)["error"], "native bootstrap produced no reply")
                self.assertFalse(MODULE.HOSTED.preferences_path(self.home).parent.parent.exists())

    def test_missing_or_invalid_checkpoint_cannot_authorize_deletion(self) -> None:
        for updates in (
            {"checkpoint": False},
            {"workspace": "/foreign-workspace"},
            {"home": "/foreign-account"},
            {"uid": os.geteuid() + 1},
            {"phase": "apply"},
            {"seed_sha256": "0" * 64},
        ):
            with self.subTest(updates=updates):
                self.home = self.make_account_home()

                def rejected(**kwargs):
                    seed = self.seed_bootstrap(kwargs["workspace"], **updates)
                    result = self.fake_native(**kwargs)
                    retention = result["retention"]
                    retention.update(status="rejected", account_home=str(self.home))
                    retention["ownership"].update(
                        account=seed["account"], root=seed["root"], desktop=seed["desktop"],
                        file_identity=seed["identity"],
                    )
                    return result

                code, output, _ = self.run_main(native=rejected)
                self.assertEqual(code, 1)
                self.assertIn("retention status", json.loads(output)["error"])
                path = MODULE.HOSTED.preferences_path(self.home)
                self.assertTrue(path.is_file(), "refused cleanup must leave the seed in place")
                self.assertEqual(path.read_bytes(), MODULE.HOSTED.RETENTION_SEED)

    def test_the_native_driver_is_invoked_with_the_retention_flag(self) -> None:
        workspace = self.runner_temp / "lane-success"
        workspace.mkdir(exist_ok=True)
        completed = mock.Mock(returncode=0, stdout='{"ok": true}', stderr="")
        with mock.patch.object(MODULE.subprocess, "run", return_value=completed) as run:
            MODULE.run_native_phase(
                phase="bootstrap", workspace=workspace, artifact_kind="dmg",
                path=self.old_dmg, sha256=self.old_sha, size=self.old_size,
                version="0.1.64",
            )
        command = run.call_args.args[0]
        self.assertIn("--retention-seed", command)
        self.assertTrue(
            command[2].endswith("scripts/release/upgrade/macos_hosted_signed_trial.py")
        )

    def test_the_cargo_staging_command_is_exact_and_must_exit_zero(self):
        lane = self.runner_temp / "lane-success"
        lane.mkdir()
        staging = lane / "staging"
        staging.mkdir()
        facts = MODULE.load_input(self.input_path, self.environ)
        command, environment = MODULE.rust_staging_command(
            self.archive, facts, staging, self.environ
        )
        self.assertEqual(command[0], "cargo")
        self.assertIn(MODULE.CARGO_TEST, command)
        self.assertIn("--ignored", command)
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_PATH"],
                         str(self.archive))
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_SHA256"],
                         self.new_sha)
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_SIZE"],
                         str(self.new_size))
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_WORKSPACE"],
                         str(staging))
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_VERSION"],
                         "0.1.72")
        self.assertEqual(
            environment["ALLOTO_SIGNED_ARCHIVE_FACTS_INSTALLED_VERSION"],
            "0.1.64",
        )

        completed = mock.Mock(returncode=1, stdout="", stderr="staging refused")
        with mock.patch.object(MODULE.subprocess, "run",
                               return_value=completed):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(MODULE.DriverError):
                    MODULE.stage_with_rust(lane, facts, staging, self.environ)


class WindowEvidenceTests(unittest.TestCase):
    """Inert tests for the opt-in Intel window PNG export and its manifest.

    The records are built through the real producer path (``producer_native`` ->
    ``_require_retention`` -> ``aggregate_*_retention``) so the export consumes
    the same compact phase shape the hosted run does.
    """

    SPECS = (
        ("success_old_bootstrap", "success", "bootstrap", "dmg"),
        ("success_new_apply", "success", "apply", "archive"),
        ("failure_old_bootstrap", "failure", "bootstrap", "dmg"),
        ("failure_restored_old", "failure", "fail", "archive"),
        ("manual_overlay_old_bootstrap", "manual_overlay", "bootstrap", "dmg"),
        ("manual_overlay_new_apply", "manual_overlay", "apply", "dmg"),
    )

    def setUp(self) -> None:
        base = make_directory(self)
        self.runner_temp = base / "work" / "_temp"
        self.source = base / "work" / "alloto-desktop"
        self.runner_temp.mkdir(parents=True)
        self.source.mkdir(parents=True)
        self.environ = hosted_environ(self.runner_temp, self.source)
        self.run_root = self.runner_temp / "run-root"
        self.run_root.mkdir()
        self.lanes = {}
        for lane in ("success", "failure", "manual_overlay"):
            workspace = self.run_root / f"lane-{lane}"
            workspace.mkdir()
            self.lanes[lane] = {"workspace": str(workspace)}
        self.facts = {
            "old": {"version": "0.1.64"},
            "new": {"version": "0.1.72", "commit": "2" * 40},
        }
        self.records = self.produce()
        self.windows = self.aggregate(self.records)
        self.host = {
            "repository": "alloto-ai/alloto-desktop",
            "workflow": "desktop-hosted-arm64-acceptance",
            "run_id": "9876543210",
            "run_attempt": "2",
            "job": "signed_archive",
            "native_arch": "x86_64",
            "runner_arch": "X64",
        }

    def produce(self, *, missing_key: str | None = None) -> dict:
        records = {lane: {} for lane in self.lanes}
        for key, lane, phase, kind in self.SPECS:
            workspace = Path(self.lanes[lane]["workspace"]).resolve()
            version = "0.1.64" if phase in ("bootstrap", "fail") else "0.1.72"
            native = producer_native(
                phase, workspace / "input", "a" * 64, 1, version, workspace,
                kind=kind,
            )
            if key == missing_key:
                native["retention"]["status"] = "unproven"
                native["retention"]["window"]["screenshot"] = {"ok": False}
                native["retention"]["window"]["ocr"] = {
                    "verdict": "unproven",
                    "reason": "window screenshot unavailable",
                    "chinese": [],
                    "english": [],
                    "observed": [],
                }
            records[lane][MODULE.RETENTION_ROLES[phase]] = \
                MODULE._require_retention(
                    native, phase=phase, facts=self.facts, workspace=workspace
                )
        return records

    def aggregate(self, records: dict) -> dict:
        archive = MODULE.aggregate_retention({
            "success": {"retention": records["success"]},
            "failure": {"retention": records["failure"]},
        })
        overlay = MODULE.aggregate_overlay_retention({
            "manual_overlay": {"retention": records["manual_overlay"]},
        })
        return {**archive["windows"], **overlay["windows"]}

    def export(self, destination: Path | None = None,
               windows: dict | None = None) -> dict:
        return MODULE.export_window_evidence(
            destination or (self.runner_temp / "window-evidence"),
            run_root=self.run_root,
            lanes=self.lanes,
            windows=self.windows if windows is None else windows,
            facts=self.facts,
            host=self.host,
            evidence_mode="transient-test-signing",
            environ=self.environ,
        )

    def expected(self, key: str) -> tuple[str, str, str]:
        for candidate, _lane, phase, _kind in self.SPECS:
            if candidate == key:
                version = "0.1.64" if phase in ("bootstrap", "fail") else "0.1.72"
                return phase, MODULE.RETENTION_ROLES[phase], version
        raise AssertionError(key)

    def test_it_exports_exactly_six_pinned_producer_pngs_and_a_manifest(self) -> None:
        lane = Path(self.lanes["success"]["workspace"])
        (lane / "scratch" / "logs").mkdir()
        (lane / "scratch" / "logs" / "run.log").write_text("not evidence\n")
        (lane / "scratch" / "screenshots" / "ocr.json").write_text("{}\n")
        (lane / "scratch" / "config.toml").write_text("secret = true\n")
        destination = self.runner_temp / "window-evidence"
        manifest = self.export(destination)
        self.assertEqual(manifest["arch"], "x86_64")
        self.assertEqual(manifest["runner_arch"], "X64")
        self.assertEqual(manifest["mode"], "transient-test-signing")
        self.assertEqual(manifest["retention_mode"], MODULE.RETENTION_MODE)
        self.assertEqual(manifest["commit"], "2" * 40)
        self.assertEqual(manifest["digest_algorithm"], "sha256")
        self.assertFalse(manifest["language_verified"])
        self.assertTrue(manifest["human_visual_review_required"])
        self.assertEqual(set(manifest["windows"]), set(MODULE.WINDOW_EVIDENCE_LANES))
        self.assertEqual(len(manifest["windows"]), 6)
        files = sorted(
            str(path.relative_to(destination))
            for path in destination.rglob("*") if path.is_file()
        )
        self.assertEqual(files, sorted([
            MODULE.WINDOW_EVIDENCE_MANIFEST,
            *[f"screenshots/{key}.png" for key in MODULE.WINDOW_EVIDENCE_LANES],
        ]))
        for key, record in manifest["windows"].items():
            phase, role, version = self.expected(key)
            self.assertEqual(record["status"], "exported")
            self.assertEqual(record["mode"], MODULE.RETENTION_MODE)
            self.assertEqual(record["phase"], phase)
            self.assertEqual(record["role"], role)
            self.assertEqual(record["version"], version)
            self.assertEqual(record["pid"], 4242)
            self.assertTrue(record["pid_bound"])
            self.assertEqual(
                record["sha256"], self.windows[key]["screenshot"]["sha256"]
            )
            self.assertEqual(record["bytes"], self.windows[key]["screenshot"]["bytes"])
            payload = (destination / record["file"]).read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), record["sha256"])
            self.assertEqual(len(payload), record["bytes"])
            self.assertTrue(payload.startswith(MODULE.PNG_SIGNATURE))
            self.assertEqual(stat.S_IMODE((destination / record["file"]).stat().st_mode),
                             0o600)
        self.assertNotIn(str(self.runner_temp), json.dumps(manifest))
        self.assertNotIn("run.log", json.dumps(manifest))

    def test_a_missing_capture_is_recorded_missing_not_invented(self) -> None:
        windows = self.aggregate(self.produce(missing_key="failure_restored_old"))
        destination = self.runner_temp / "window-evidence"
        manifest = self.export(destination, windows=windows)
        record = manifest["windows"]["failure_restored_old"]
        self.assertEqual(record["status"], "missing")
        self.assertEqual(record["mode"], MODULE.RETENTION_MODE)
        self.assertEqual(record["phase"], "fail")
        self.assertEqual(record["role"], "restored-old")
        self.assertIn("captured no PID-bound window screenshot", record["reason"])
        self.assertFalse((destination / "screenshots"
                          / "failure_restored_old.png").exists())
        exported = sorted(
            path.name for path in (destination / "screenshots").iterdir()
        )
        self.assertEqual(len(exported), 5)
        self.assertEqual(
            exported,
            ["failure_old_bootstrap.png", "manual_overlay_new_apply.png",
             "manual_overlay_old_bootstrap.png", "success_new_apply.png",
             "success_old_bootstrap.png"],
        )

    def test_exactly_the_six_archive_and_overlay_windows_are_required(self) -> None:
        incomplete = dict(self.windows)
        incomplete.pop("manual_overlay_new_apply")
        with self.assertRaises(MODULE.DriverError):
            self.export(self.runner_temp / "window-evidence-incomplete",
                        windows=incomplete)
        wrong_mode = {key: dict(value) for key, value in self.windows.items()}
        wrong_mode["manual_overlay_old_bootstrap"]["mode"] = "not-the-native-mode"
        with self.assertRaises(MODULE.DriverError):
            self.export(self.runner_temp / "window-evidence-mode",
                        windows=wrong_mode)

    def test_a_digest_or_size_mismatch_is_refused(self) -> None:
        self.windows["success_new_apply"]["screenshot"]["sha256"] = "0" * 64
        with self.assertRaises(MODULE.DriverError):
            self.export()
        self.windows["success_old_bootstrap"]["screenshot"]["bytes"] += 1
        with self.assertRaises(MODULE.DriverError):
            self.export(self.runner_temp / "window-evidence-size")

    def test_a_symlinked_or_unsafe_png_is_refused(self) -> None:
        capture = Path(self.lanes["success"]["workspace"]) / "scratch" \
            / "screenshots" / "bootstrap-old-zero-arg.png"
        capture.unlink()
        capture.symlink_to(capture.with_name("apply-new-zero-arg.png"))
        with self.assertRaises(MODULE.DriverError):
            self.export()
        self.windows["success_old_bootstrap"]["screenshot"]["file"] = "../evil.png"
        with self.assertRaises(MODULE.DriverError):
            self.export(self.runner_temp / "window-evidence-unsafe")

    def test_the_destination_must_be_fresh_runner_scratch(self) -> None:
        outside = self.source / "evidence"
        with self.assertRaises(MODULE.DriverError):
            self.export(outside)
        existing = self.runner_temp / "window-evidence-existing"
        existing.mkdir()
        with self.assertRaises(MODULE.DriverError):
            self.export(existing)


class RetentionOCRTests(unittest.TestCase):
    """OCR text stays descriptive; digest and the PID-bound window still gate."""

    def setUp(self) -> None:
        self.base = make_directory(self)
        self.workspace = (self.base / "lane").resolve()
        self.workspace.mkdir()
        self.facts = {
            "old": {"version": "0.1.64"},
            "new": {"version": "0.1.72"},
        }

    def produce(self, verdict: str = "contradicted") -> dict:
        result = producer_native(
            "apply", self.workspace / "input", "a" * 64, 1, "0.1.72",
            self.workspace, kind="archive",
        )
        result["retention"]["window"]["ocr"] = {
            "verdict": verdict,
            "reason": ("English action text was visible"
                       if verdict == "contradicted" else None),
            "chinese": [],
            "english": [MODULE.HOSTED.ENGLISH_TITLE],
            "observed": [MODULE.HOSTED.ENGLISH_TITLE],
        }
        return result

    def test_contradicted_or_english_ocr_is_descriptive_not_gating(self) -> None:
        for verdict in ("contradicted", "proven"):
            with self.subTest(verdict=verdict):
                required = MODULE._require_retention(
                    self.produce(verdict), phase="apply", facts=self.facts,
                    workspace=self.workspace,
                )
                self.assertEqual(required["ocr"]["verdict"], verdict)
                self.assertEqual(required["ocr"]["english"],
                                 [MODULE.HOSTED.ENGLISH_TITLE])
                self.assertEqual(required["pid"], 4242)
                self.assertTrue(required["file_unchanged"])

    def test_the_unchanged_digest_and_pid_owned_window_still_gate(self) -> None:
        mutations = {
            "changed file digest": lambda result: result["retention"]["file"].update(
                sha256="f" * 64),
            "window is not the proven pid": lambda result: result["retention"][
                "window"].update(pid=1),
            "screenshot digest malformed": lambda result: result["retention"][
                "window"]["screenshot"].update(sha256="not-a-digest"),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                result = self.produce("contradicted")
                mutate(result)
                with self.assertRaises(MODULE.DriverError):
                    MODULE._require_retention(
                        result, phase="apply", facts=self.facts,
                        workspace=self.workspace,
                    )


class PrebuiltCommandTests(unittest.TestCase):
    def test_the_prebuilt_rust_staging_command_keeps_the_same_environment(self):
        executable = Path("/tmp/prebuilt-rust-test")
        facts = {
            "old": {"version": "0.1.64"},
            "new": {
                "version": "0.1.72",
                "archive": {"sha256": "a" * 64, "size": 7},
            },
        }
        command, environment = MODULE.rust_staging_command(
            Path("/tmp/new.app.tar.gz"), facts, Path("/tmp/staging"),
            {"PATH": "/usr/bin"}, executable=executable,
        )
        self.assertEqual(
            command,
            [str(executable), "--ignored", "--nocapture", "--exact",
             MODULE.CARGO_TEST],
        )
        self.assertNotIn("cargo", command)
        self.assertNotIn("xcrun", command)
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_PATH"],
                         "/tmp/new.app.tar.gz")
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_SHA256"],
                         "a" * 64)
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_SIZE"], "7")
        self.assertEqual(environment["ALLOTO_SIGNED_ARCHIVE_FACTS_VERSION"],
                         "0.1.72")
        self.assertEqual(
            environment["ALLOTO_SIGNED_ARCHIVE_FACTS_INSTALLED_VERSION"],
            "0.1.64",
        )

    def test_the_native_phase_forwards_prebuilt_helpers_and_external_fault(self):
        workspace = Path("/tmp/lane")
        completed = mock.Mock(returncode=0, stdout="{}", stderr="")
        with mock.patch.object(MODULE.subprocess, "run",
                               return_value=completed) as run:
            MODULE.run_native_phase(
                phase="fail", workspace=workspace, artifact_kind="archive",
                path=Path("/tmp/new.archive"), sha256="a" * 64, size=7,
                version="0.1.72", executable_sha256="c" * 64,
                window_id=Path("/tmp/tools/window_id"),
                window_foreground=Path("/tmp/tools/window_foreground"),
                ocr_helper=Path("/tmp/tools/ocr_helper"),
                external_failure=True,
            )
        command = run.call_args.args[0]
        self.assertIn("--retention-seed", command)
        self.assertIn("--window-id", command)
        self.assertIn("/tmp/tools/window_id", command)
        self.assertIn("--window-foreground", command)
        self.assertIn("/tmp/tools/window_foreground", command)
        self.assertIn("--ocr-helper", command)
        self.assertIn("/tmp/tools/ocr_helper", command)
        self.assertIn("--external-launcher-failure", command)
        self.assertNotIn("cargo", command)
        self.assertNotIn("xcrun", command)

    def test_the_sealed_path_refuses_to_fall_back_without_prebuilt_tools(self):
        base = make_directory(self)
        runner_temp = base / "work" / "_temp"
        source = base / "work" / "source"
        for path in (runner_temp, source):
            path.mkdir(parents=True)
        environ = sealed_environ(runner_temp, source)
        root, manifest, sha, _ = sealed_fixture(base)
        stdout = io.StringIO()
        stderr = io.StringIO()
        argv = [
            "--sealed-manifest", str(manifest),
            "--sealed-sha256", sha,
            "--sealed-root", str(root),
        ]
        with mock.patch.dict(os.environ, environ, clear=True), \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = MODULE.main(argv)
        self.assertEqual(code, 1)
        self.assertIn("--prebuilt-tools", json.loads(stdout.getvalue())["error"])

    def test_the_sealed_path_refuses_mixed_build_pair_arguments(self):
        base = make_directory(self)
        runner_temp = base / "work" / "_temp"
        source = base / "work" / "source"
        for path in (runner_temp, source):
            path.mkdir(parents=True)
        environ = sealed_environ(runner_temp, source)
        root, manifest, sha, _ = sealed_fixture(base)
        stdout = io.StringIO()
        stderr = io.StringIO()
        argv = [
            "--sealed-manifest", str(manifest),
            "--sealed-sha256", sha,
            "--sealed-root", str(root),
            "--old-dmg", "/tmp/old.dmg",
        ]
        with mock.patch.dict(os.environ, environ, clear=True), \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = MODULE.main(argv)
        self.assertEqual(code, 1)
        self.assertIn("does not accept", json.loads(stdout.getvalue())["error"])


if __name__ == "__main__":
    unittest.main()
