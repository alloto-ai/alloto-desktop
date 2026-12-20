"""Synthetic tests for the Round 4 A first-slice toolchain preflight.

These tests do not download or install the Rust archive, do not run
`sandbox-exec`, do not create accounts, and do not execute candidate code.
They inspect the reviewed pins, synthetic archives, the example fixture and the
workflow contract only.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


preflight = load_module(
    "d1_toolchain_preflight", HERE / "d1_toolchain_preflight.py"
)


class PinTests(unittest.TestCase):
    def test_reviewed_pins_are_exact_and_carried_from_36(self):
        self.assertEqual(preflight.RUST_VERSION, "1.100.1")
        self.assertEqual(
            preflight.HOST_TRIPLE, "aarch64-apple-darwin"
        )
        self.assertEqual(
            preflight.RUSTC_COMMIT,
            "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf",
        )
        self.assertEqual(
            preflight.CARGO_COMMIT,
            "3acc79c0c841844675bc53a605922dbfc441e750",
        )
        self.assertIn("/dist/2026-11-27/rust-1.100.1-", preflight.RUST_ARCHIVE_URL)
        self.assertEqual(len(preflight.RUST_CHANNEL_SHA256), 64)
        self.assertEqual(len(preflight.RUST_ARCHIVE_SHA256), 64)
        self.assertEqual(
            preflight.REQUIRED_COMPONENTS,
            ("rustc", "rust-std-aarch64-apple-darwin", "cargo"),
        )

    def test_example_fixture_hashes_and_dependency_free_lock(self):
        fixture = HERE / "fixtures" / "toolchain-example"
        for relative, expected in preflight.EXAMPLE_FILES.items():
            self.assertEqual(preflight.sha256_file(fixture / relative), expected)
        self.assertNotIn(
            "[dependencies]",
            (fixture / "Cargo.toml").read_text(encoding="utf-8"),
        )
        lock = (fixture / "Cargo.lock").read_text(encoding="utf-8")
        self.assertEqual(lock.count("[[package]]"), 1)
        self.assertNotIn("dependencies =", lock)
        self.assertNotIn("source =", lock)
        self.assertNotIn("checksum =", lock)


class LaunchTests(unittest.TestCase):
    def environ(self, **overrides) -> dict[str, str]:
        document = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": (
                "alloto-ai/alloto-desktop/.github/workflows/"
                "d1-toolchain-preflight.yml@refs/heads/main"
            ),
            "GITHUB_SHA": "a" * 64,
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "macOS",
            "RUNNER_ARCH": "ARM64",
        }
        document.update(overrides)
        return document

    def validate(self, **overrides):
        return preflight.validate_launch(
            self.environ(**overrides),
            system="Darwin",
            machine="arm64",
            euid=501,
        )

    def test_exact_official_main_only_hosted_launch_is_accepted(self):
        provenance = self.validate()
        self.assertEqual(provenance["github_sha"], "a" * 64)
        self.assertEqual(provenance["workflow_ref"], preflight.WORKFLOW_REF)
        self.assertIsNone(provenance["candidate_sha"])
        self.assertFalse(provenance["candidate_code_executed"])

    def test_wrong_platform_arch_user_ref_repo_event_or_sha_is_refused(self):
        for overrides in (
            {"system": "Linux"},
            {"machine": "x86_64"},
            {"euid": 0},
        ):
            kwargs = {"system": "Darwin", "machine": "arm64", "euid": 501}
            kwargs.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(preflight.PreflightError):
                    preflight.validate_launch(self.environ(), **kwargs)
        for overrides in (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_REF": "refs/heads/feature"},
            {"GITHUB_REPOSITORY": "other/repo"},
            {"GITHUB_ACTIONS": "false"},
            {"GITHUB_WORKFLOW_REF": "other/repo/workflow.yml@refs/heads/main"},
            {"GITHUB_SHA": "a" * 40},
            {"GITHUB_SHA": "short"},
            {"RUNNER_ENVIRONMENT": "self-hosted"},
            {"RUNNER_OS": "Linux"},
            {"RUNNER_ARCH": "X64"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(preflight.PreflightError):
                    self.validate(**overrides)


class ChannelTests(unittest.TestCase):
    def manifest(self, *, version: str | None = None,
                 archive_hash: str | None = None) -> str:
        version = version or 'version = "1.100.1 (20ddd0171 2026-11-25)"'
        archive_hash = archive_hash or preflight.RUST_ARCHIVE_SHA256
        return (
            'manifest-version = "2"\n'
            "[pkg.rust]\n"
            f"{version}\n"
            f'git_commit_hash = "{preflight.RUSTC_COMMIT}"\n'
            "\n"
            f"[pkg.rust.target.{preflight.HOST_TRIPLE}]\n"
            "available = true\n"
            f'xz_url = "{preflight.RUST_ARCHIVE_URL}"\n'
            f'xz_hash = "{archive_hash}"\n'
            "\n"
            "[other]\n"
        )

    def test_reviewed_channel_metadata_is_accepted(self):
        info = preflight.verify_channel_metadata(self.manifest())
        self.assertEqual(info["version"], preflight.RUST_VERSION)
        self.assertEqual(info["archive_sha256"], preflight.RUST_ARCHIVE_SHA256)

    def test_wrong_version_or_archive_hash_is_refused(self):
        for text in (
            self.manifest(version='version = "1.100.0 (deadbeef 2026-01-01)"'),
            self.manifest(archive_hash="0" * 64),
        ):
            with self.subTest(text=text[:60]):
                with self.assertRaises(preflight.PreflightError):
                    preflight.verify_channel_metadata(text)


class ArchiveTests(unittest.TestCase):
    def make_archive(self, path: Path, *, unsafe: bool = False,
                     symlink: bool = False, drop: str | None = None) -> dict:
        top = f"rust-{preflight.RUST_VERSION}-{preflight.HOST_TRIPLE}"
        components = [
            "rustc",
            "rust-std-aarch64-apple-darwin",
            "cargo",
        ]
        payloads = {
            "install.sh": b"#!/usr/bin/env bash\necho installer\n",
            "components": ("\n".join(components) + "\n").encode(),
            "rust-installer-version": b"3\n",
            "rustc/bin/rustc": b"synthetic-rustc",
            "cargo/bin/cargo": b"synthetic-cargo",
        }
        for name in list(payloads):
            if drop == name:
                payloads.pop(name)
        with tarfile.open(path, "w:xz") as bundle:
            for relative, payload in payloads.items():
                info = tarfile.TarInfo(f"{top}/{relative}")
                info.size = len(payload)
                info.mode = 0o755 if relative.endswith("install.sh") else 0o644
                bundle.addfile(info, io.BytesIO(payload))
            if unsafe:
                info = tarfile.TarInfo(f"{top}/../escape")
                info.size = 0
                bundle.addfile(info, io.BytesIO(b""))
            if symlink:
                info = tarfile.TarInfo(f"{top}/rustc/bin/link")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                bundle.addfile(info)
        return payloads

    def test_archive_metadata_and_selected_extraction(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            archive = root / "rust.tar.xz"
            payloads = self.make_archive(archive)
            metadata = preflight.archive_metadata(archive)
            expected = {
                "rustc": hashlib.sha256(payloads["rustc/bin/rustc"]).hexdigest(),
                "cargo": hashlib.sha256(payloads["cargo/bin/cargo"]).hexdigest(),
            }
            self.assertEqual(metadata["binary_sha256"], expected)
            self.assertEqual(metadata["installer_version"], "3")
            self.assertIn("rustc", metadata["components"])
            destination = root / "dist"
            preflight.extract_selected(
                archive, destination=destination, metadata=metadata
            )
            top = destination / metadata["top"]
            self.assertTrue((top / "install.sh").is_file())
            self.assertEqual(
                (top / "rustc" / "bin" / "rustc").read_bytes(),
                payloads["rustc/bin/rustc"],
            )

    def test_unsafe_path_link_or_missing_component_is_refused(self):
        for kwargs in (
            {"unsafe": True},
            {"symlink": True},
            {"drop": "components"},
            {"drop": "rustc/bin/rustc"},
        ):
            with self.subTest(kwargs=kwargs):
                with tempfile.TemporaryDirectory() as raw:
                    archive = Path(raw) / "rust.tar.xz"
                    self.make_archive(archive, **kwargs)
                    with self.assertRaises(preflight.PreflightError):
                        preflight.archive_metadata(archive)


class ExampleTests(unittest.TestCase):
    def test_verify_example_accepts_fixture_and_rejects_dependencies(self):
        with tempfile.TemporaryDirectory() as raw:
            example = Path(raw)
            fixture = HERE / "fixtures" / "toolchain-example"
            shutil.copytree(fixture, example, dirs_exist_ok=True)
            hashes = preflight.verify_example(example)
            self.assertEqual(hashes, preflight.EXAMPLE_FILES)
            manifest = example / "Cargo.toml"
            manifest.write_text(
                manifest.read_text(encoding="utf-8") + "\n[dependencies]\n",
                encoding="utf-8",
            )
            with self.assertRaises(preflight.PreflightError):
                preflight.verify_example(example)


class ProfileTests(unittest.TestCase):
    def test_profile_denies_network_and_writes_outside_temp(self):
        with tempfile.TemporaryDirectory() as raw:
            temp = Path(raw).resolve()
            profile = preflight.sandbox_profile(temp)
            self.assertIn("(deny network*)", profile)
            self.assertIn("(deny file-write*)", profile)
            self.assertIn(f'(allow file-write* (subpath "{temp}"))', profile)
            self.assertIn('(deny file-read* (subpath "/Users"))', profile)
            self.assertNotIn('(allow file-write* (subpath "/"))', profile)
            self.assertLess(
                profile.index("(allow default)"), profile.index("(deny file-write*)")
            )
            self.assertLess(
                profile.index("(deny file-write*)"),
                profile.index(f'(allow file-write* (subpath "{temp}"))'),
            )


class ReportTests(unittest.TestCase):
    def test_report_names_check_and_workflow_and_keeps_limits(self):
        report = preflight.new_report()
        self.assertEqual(report["name"], "d1-toolchain-preflight")
        self.assertEqual(report["workflow"], "d1-toolchain-preflight.yml")
        self.assertEqual(report["check"], "toolchain-preflight")
        self.assertEqual(report["status"], "running")
        self.assertTrue(any("dependency closure" in item for item in report["limits"]))
        self.assertTrue(any("cancellation" in item for item in report["limits"]))
        out = io.StringIO()
        path = Path(tempfile.mkdtemp(prefix="toolchain-report-")) / "report.json"
        self.addCleanup(lambda: shutil.rmtree(path.parent, ignore_errors=True))
        with mock.patch("sys.stdout", out):
            preflight.finish(report, path)
        document = json.loads(out.getvalue())
        self.assertEqual(document["check"], "toolchain-preflight")
        self.assertTrue(path.is_file())


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / ".github" / "workflows" / "d1-toolchain-preflight.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_workflow_is_input_free_manual_main_only(self):
        self.assertIn("workflow_dispatch:", self.active)
        self.assertNotIn("inputs:", self.active)
        for forbidden in (
            "pull_request:", "pull_request_target:", "push:", "schedule:"
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("github.repository == 'alloto-ai/alloto-desktop'", self.active)
        self.assertIn("github.ref == 'refs/heads/main'", self.active)
        self.assertIn("github.event_name == 'workflow_dispatch'", self.active)

    def test_workflow_uses_pinned_read_only_runner_without_privilege(self):
        self.assertIn("runs-on: macos-15", self.active)
        self.assertNotIn("-latest", self.active)
        self.assertIn(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            self.active,
        )
        self.assertIn("permissions:", self.active)
        self.assertIn("contents: read", self.active)
        for forbidden in (
            "contents: write", "secrets.", "sudo", "sysadminctl",
            "actions/cache", "Swatinem/rust-cache",
            "if: always()", "continue-on-error", "candidate", "refs/pull/",
            "publish", "deploy", "git push", "gh release",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_runs_the_slice_script(self):
        self.assertIn("scripts/tests/d1_toolchain_preflight.py", self.active)
        self.assertIn("--report \"$report\"", self.active)
        self.assertIn("$GITHUB_STEP_SUMMARY", self.active)


class ScriptBoundaryTests(unittest.TestCase):
    def test_script_has_no_privilege_account_or_candidate_path(self):
        text = (HERE / "d1_toolchain_preflight.py").read_text(encoding="utf-8")
        for forbidden in (
            "sysadminctl", "HOSTED_EXECUTION_PROVED", "refs/pull/",
            "rustup-init", "RUSTUP_HOME", "--generate-lockfile",
            "git push", "gh release",
        ):
            self.assertNotIn(forbidden, text)
        for required in (
            "(deny network*)", "(deny file-write*)", "--offline",
            "--locked", "RUST_ARCHIVE_SHA256", "RUST_CHANNEL_SHA256",
            "sandbox-exec", "toolchain-preflight-example-ok",
        ):
            self.assertIn(required, text)


if __name__ == "__main__":
    unittest.main()