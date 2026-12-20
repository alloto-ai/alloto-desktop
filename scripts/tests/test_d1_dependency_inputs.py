"""Synthetic tests for the trusted dependency-input ledger and frozen fixture.

These tests never fetch, build, install, create accounts, dispatch a workflow,
or execute candidate code.  They use temporary synthetic paths, the reviewed
fixture bytes, and a local fixed Git input only.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import sys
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


dep = load_module("d1_dependency_inputs", HERE / "d1_dependency_inputs.py")

GPUI_SOURCE = (
    f"git+{dep.GIT_ORIGIN_URL}?rev={dep.GIT_ORIGIN_REV}#{dep.GIT_ORIGIN_REV}"
)
CFG_IF_SOURCE = dep.REGISTRY_ORIGIN
CFG_IF_CHECKSUM = (
    "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd"
)


def lock_text(packages: list[dict]) -> str:
    lines = ["version = 4", ""]
    for package in packages:
        lines.append("[[package]]")
        lines.append(f'name = "{package["name"]}"')
        lines.append(f'version = "{package["version"]}"')
        if "source" in package:
            lines.append(f'source = "{package["source"]}"')
        if "checksum" in package:
            lines.append(f'checksum = "{package["checksum"]}"')
        dependencies = package.get("dependencies")
        if dependencies:
            lines.append("dependencies = [")
            for dependency in dependencies:
                lines.append(f' "{dependency}",')
            lines.append("]")
        lines.append("")
    return "\n".join(lines)


def baseline_packages() -> list[dict]:
    return [
        {
            "name": "alloto-core",
            "version": "0.1.0",
            "dependencies": ["cfg-if", "gpui"],
        },
        {
            "name": "cfg-if",
            "version": "1.0.0",
            "source": CFG_IF_SOURCE,
            "checksum": CFG_IF_CHECKSUM,
        },
        {
            "name": "gpui",
            "version": "0.2.2",
            "source": GPUI_SOURCE,
        },
    ]


def derive_with_pin(text: str) -> dict:
    """Derive a synthetic document using its own SHA as the temporary pin."""
    with mock.patch.object(
        dep, "REVIEWED_LOCK_SHA256", dep.sha256_bytes(text.encode("utf-8"))
    ):
        return dep.derive_trusted_ledger(text.encode("utf-8"))


class TrustedLedgerTests(unittest.TestCase):
    def test_reviewed_lock_derives_the_pinned_ledger(self):
        ledger = dep.derive_reviewed_ledger()
        self.assertEqual(ledger["schema"], 1)
        self.assertEqual(ledger["lock_sha256"], dep.REVIEWED_LOCK_SHA256)
        self.assertEqual(ledger["counts"], dep.REVIEWED_COUNTS)
        self.assertEqual(ledger["ledger_sha256"], dep.REVIEWED_LEDGER_SHA256)
        self.assertEqual(dep.ledger_digest(ledger), dep.REVIEWED_LEDGER_SHA256)
        self.assertEqual(len(ledger["packages"]), 659)
        workspace = sorted(
            (entry["name"], entry["version"])
            for entry in ledger["packages"]
            if entry["kind"] == "workspace"
        )
        self.assertEqual(
            workspace,
            [("alloto-core", "0.1.0"), ("alloto-credentials", "0.1.0"), ("alloto-desktop", "0.1.0")],
        )
        self.assertEqual(
            ledger["origins"],
            {
                "registry": [dep.REGISTRY_ORIGIN],
                "git": [{"url": dep.GIT_ORIGIN_URL, "rev": dep.GIT_ORIGIN_REV}],
                "workspace": [
                    {"name": "alloto-core", "version": "0.1.0"},
                    {"name": "alloto-credentials", "version": "0.1.0"},
                    {"name": "alloto-desktop", "version": "0.1.0"},
                ],
            },
        )
        for entry in ledger["packages"]:
            if entry["kind"] == "registry":
                self.assertRegex(entry["checksum"], r"^[0-9a-f]{64}$")
            elif entry["kind"] == "git":
                self.assertEqual(entry["commit"], dep.GIT_ORIGIN_REV)
                self.assertEqual(entry["source"], GPUI_SOURCE)
                self.assertIsNone(entry["checksum"])

    def test_any_changed_lock_needs_a_separately_reviewed_ledger(self):
        original = dep.REVIEWED_LOCK_PATH.read_bytes()
        for changed in (original + b"\n", original[:-1], original.replace(b"cfg-if", b"cfg-ig", 1)):
            with self.subTest(length=len(changed)):
                with self.assertRaises(dep.LedgerRejected) as raised:
                    dep.derive_trusted_ledger(changed)
                self.assertIn("separately reviewed exact-SHA ledger", str(raised.exception))

    def test_ledger_entry_point_has_no_delta_or_input_parameter(self):
        signature = __import__("inspect").signature(dep.derive_trusted_ledger)
        self.assertEqual(list(signature.parameters), ["lock_bytes"])
        for forbidden in ("allow", "enable", "url", "path", "candidate"):
            self.assertNotIn(forbidden, " ".join(signature.parameters).lower())

    def test_unknown_registry_origin_is_rejected(self):
        packages = baseline_packages()
        packages[1]["source"] = "registry+https://example.invalid/index"
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))

    def test_registry_package_requires_a_reviewed_checksum(self):
        packages = baseline_packages()
        del packages[1]["checksum"]
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))
        packages = baseline_packages()
        packages[1]["checksum"] = "not-a-checksum"
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))

    def test_unknown_git_url_is_rejected(self):
        packages = baseline_packages()
        packages[2]["source"] = (
            f"git+https://example.invalid/gpui?rev={dep.GIT_ORIGIN_REV}#{dep.GIT_ORIGIN_REV}"
        )
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))

    def test_git_branch_or_tag_is_rejected(self):
        for query in ("branch=main", "tag=v1"):
            packages = baseline_packages()
            packages[2]["source"] = (
                f"git+{dep.GIT_ORIGIN_URL}?{query}#{dep.GIT_ORIGIN_REV}"
            )
            with self.subTest(query=query):
                with self.assertRaises(dep.LedgerRejected):
                    derive_with_pin(lock_text(packages))

    def test_git_revision_mismatch_is_rejected(self):
        other = "0" * 40
        packages = baseline_packages()
        packages[2]["source"] = (
            f"git+{dep.GIT_ORIGIN_URL}?rev={other}#{other}"
        )
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))
        packages = baseline_packages()
        packages[2]["source"] = (
            f"git+{dep.GIT_ORIGIN_URL}?rev={dep.GIT_ORIGIN_REV}#{other}"
        )
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))

    def test_git_package_checksum_is_rejected(self):
        packages = baseline_packages()
        packages[2]["checksum"] = CFG_IF_CHECKSUM
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))

    def test_unknown_path_package_is_rejected(self):
        packages = baseline_packages()
        packages[0]["name"] = "candidate-core"
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))

    def test_duplicate_package_identity_is_rejected(self):
        packages = baseline_packages()
        packages.append(dict(packages[1]))
        with self.assertRaises(dep.LedgerRejected):
            derive_with_pin(lock_text(packages))

    def test_unexpected_format_or_field_is_rejected(self):
        with self.assertRaises(dep.LedgerRejected):
            dep.parse_lock_document("version = 3\n")
        text = lock_text(baseline_packages()).replace(
            'name = "cfg-if"', 'name = "cfg-if"\nregistry = "https://example.invalid"'
        )
        with self.assertRaises(dep.LedgerRejected):
            dep.parse_lock_document(text)


class FrozenFixtureTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="alloto-dependency-inputs-"))
        self.addCleanup(self._cleanup, self.base)

    def _cleanup(self, root: Path) -> None:
        if not root.exists():
            return
        for dirpath, dirnames, filenames in os.walk(root, topdown=False):
            for name in filenames:
                path = Path(dirpath) / name
                if not path.is_symlink():
                    os.chmod(path, 0o644)
            for name in dirnames:
                path = Path(dirpath) / name
                if not path.is_symlink():
                    os.chmod(path, 0o755)
            os.chmod(dirpath, 0o755)
        shutil.rmtree(root, ignore_errors=True)

    def prepare(self, *, work_name: str = "work"):
        work = self.base / work_name
        prepared = dep.prepare_trusted_fixture(work=work)
        return prepared

    def _thaw_for_tamper(self, path: Path, mode: int = 0o755) -> None:
        os.chmod(path, mode)

    def test_prepare_freezes_inputs_and_splits_writable_roots(self):
        prepared = self.prepare()
        self.assertFalse(os.stat(prepared.source).st_mode & 0o222)
        self.assertFalse(os.stat(prepared.git_repo).st_mode & 0o222)
        for relative in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml", "src/main.rs"):
            info = (prepared.source / relative).lstat()
            self.assertFalse(info.st_mode & 0o222, relative)
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o444)
        self.assertFalse(os.stat(prepared.work / "fixture").st_mode & 0o222)
        self.assertFalse(os.stat(prepared.work).st_mode & 0o222)
        self.assertTrue(os.stat(prepared.cache).st_mode & 0o200)
        self.assertTrue(os.stat(prepared.target).st_mode & 0o200)
        self.assertEqual(list(prepared.cache.iterdir()), [])
        self.assertEqual(list(prepared.target.iterdir()), [])
        report = dep.verify_before_offline_build(prepared)
        self.assertTrue(report["separate_writable_roots"])
        self.assertEqual(report["git"]["commit"], dep.GIT_FIXTURE_COMMIT)
        self.assertEqual(report["git"]["tree"], dep.GIT_FIXTURE_TREE)
        self.assertEqual(report["lock"]["git_commit"], dep.GIT_FIXTURE_COMMIT)

    def test_prepare_refuses_a_non_cold_work_root(self):
        work = self.base / "already-there"
        work.mkdir()
        with self.assertRaises(dep.FixtureRejected):
            dep.prepare_trusted_fixture(work=work)

    def test_prepare_and_verify_run_no_cargo_or_network_command(self):
        calls: list[list[str]] = []
        real_run = dep.subprocess.run

        def record(argv, **kwargs):
            calls.append([str(item) for item in argv])
            return real_run(argv, **kwargs)

        with mock.patch.object(dep.subprocess, "run", side_effect=record):
            prepared = self.prepare()
            dep.verify_before_offline_build(prepared)
        self.assertTrue(calls)
        for argv in calls:
            self.assertEqual(Path(argv[0]).name, "git", argv)

    def test_dirty_cache_or_target_is_rejected_before_build(self):
        prepared = self.prepare()
        (prepared.target / "already-built").write_text("candidate\n", encoding="utf-8")
        with self.assertRaises(dep.FixtureRejected):
            dep.verify_before_offline_build(prepared)

    def test_changed_source_path_is_rejected(self):
        prepared = self.prepare()
        self._thaw_for_tamper(prepared.source / "src")
        (prepared.source / "src" / "extra.rs").write_text("// candidate\n", encoding="utf-8")
        os.chmod(prepared.source / "src", 0o555)
        with self.assertRaises(dep.FixtureRejected):
            dep.verify_before_offline_build(prepared)

    def test_changed_source_bytes_are_rejected(self):
        prepared = self.prepare()
        path = prepared.source / "src/main.rs"
        os.chmod(path, 0o644)
        path.write_bytes(path.read_bytes() + b"\n// changed\n")
        os.chmod(path, 0o444)
        with self.assertRaises(dep.FixtureRejected):
            dep.verify_before_offline_build(prepared)

    def test_changed_identity_is_rejected_even_when_bytes_match(self):
        prepared = self.prepare()
        entry = prepared.source_manifest["src/main.rs"]
        entry["inode"] = entry["inode"] + 1
        with self.assertRaises(dep.FixtureRejected) as raised:
            dep.verify_before_offline_build(prepared)
        self.assertIn("identity or bytes changed", str(raised.exception))

    def test_changed_config_is_rejected(self):
        prepared = self.prepare()
        path = prepared.source / ".cargo/config.toml"
        os.chmod(path, 0o644)
        path.write_bytes(path.read_bytes() + b"# changed\n")
        os.chmod(path, 0o444)
        with self.assertRaises(dep.FixtureRejected):
            dep.verify_before_offline_build(prepared)

    def test_changed_lock_bytes_are_rejected(self):
        prepared = self.prepare()
        path = prepared.source / "Cargo.lock"
        os.chmod(path, 0o644)
        path.write_bytes(path.read_bytes().replace(b"cfg-if", b"cfg-ig", 1))
        os.chmod(path, 0o444)
        with self.assertRaises(dep.FixtureRejected):
            dep.verify_before_offline_build(prepared)

    def test_changed_lock_semantics_are_rejected(self):
        lock = dep.render_lock_text(
            (dep.FIXTURE_ROOT / "Cargo.lock.in").read_text(encoding="utf-8"),
            "file:///reviewed/git-dep",
        )
        dep.verify_fixture_lock(lock, git_url="file:///reviewed/git-dep")
        for changed in (
            lock.replace(CFG_IF_CHECKSUM, "0" * 64),
            lock.replace(dep.GIT_FIXTURE_COMMIT, "0" * 40),
        ):
            with self.subTest():
                with self.assertRaises(dep.FixtureRejected):
                    dep.verify_fixture_lock(changed, git_url="file:///reviewed/git-dep")

    def test_changed_git_input_pin_is_rejected(self):
        source = self.base / "git-source"
        shutil.copytree(dep.FIXTURE_ROOT / "git-dep", source)
        path = source / "src/lib.rs"
        path.write_text(path.read_text(encoding="utf-8") + "\n// changed\n", encoding="utf-8")
        destination = self.base / "git-destination"
        git_bin = Path(shutil.which("git") or "/usr/bin/git")
        with self.assertRaises(dep.FixtureRejected) as raised:
            dep.initialize_git_fixture(
                source=source, destination=destination, git_bin=git_bin
            )
        self.assertIn("commit does not match its pin", str(raised.exception))

    def test_writable_frozen_entry_is_rejected(self):
        prepared = self.prepare()
        os.chmod(prepared.source / "src/main.rs", 0o644)
        with self.assertRaises(dep.FixtureRejected):
            dep.verify_before_offline_build(prepared)

    def test_writable_ancestor_is_rejected(self):
        prepared = self.prepare()
        os.chmod(prepared.work, 0o755)
        with self.assertRaises(dep.FixtureRejected):
            dep.verify_before_offline_build(prepared)

    def test_frozen_entry_owned_by_the_build_identity_is_rejected(self):
        root = self.base / "owned-tree"
        root.mkdir()
        (root / "file.txt").write_text("fixed\n", encoding="utf-8")
        dep.freeze_tree(root)
        dep.assert_frozen(root, trusted_uid=os.geteuid())
        with self.assertRaises(dep.FixtureRejected) as raised:
            dep.assert_frozen(
                root, trusted_uid=os.geteuid(), build_uid=os.geteuid()
            )
        self.assertIn("build identity", str(raised.exception))

    def test_equal_ancestor_boundary_is_a_no_op(self):
        root = self.base / "boundary"
        root.mkdir()
        dep.freeze_ancestors(root, root)
        self.assertEqual(
            dep.assert_ancestors_frozen(
                root, root, trusted_uid=os.geteuid()
            ),
            {},
        )

    def test_fixture_intake_accepts_only_the_reviewed_baseline(self):
        checked = dep.intake_reviewed_fixture()
        self.assertEqual(set(checked), set(dep.FIXTURE_SOURCE_FILES))
        copied = self.base / "fixture-copy"
        shutil.copytree(dep.FIXTURE_ROOT, copied)
        (copied / "Cargo.dev.toml").write_text("[package]\n", encoding="utf-8")
        with self.assertRaises(dep.FixtureRejected) as extra:
            dep.intake_reviewed_fixture(copied)
        self.assertIn("extra=", str(extra.exception))
        (copied / "Cargo.dev.toml").unlink()
        (copied / "Cargo.toml.in").write_text("[package]\n", encoding="utf-8")
        with self.assertRaises(dep.FixtureRejected):
            dep.intake_reviewed_fixture(copied)

    def test_fixture_symlink_is_rejected(self):
        copied = self.base / "fixture-link"
        shutil.copytree(dep.FIXTURE_ROOT, copied)
        (copied / "config.toml").unlink()
        (copied / "config.toml").symlink_to(dep.FIXTURE_ROOT / "config.toml")
        with self.assertRaises(dep.FixtureRejected):
            dep.intake_reviewed_fixture(copied)


class RefusalTests(unittest.TestCase):
    def test_cli_refuses_every_argument_without_side_effects(self):
        for argv in (
            [],
            ["--help"],
            ["--enable"],
            ["--candidate-lock", "/tmp/candidate.lock"],
            ["--registry-url", "https://example.invalid/index"],
            ["--report", "/tmp/report.json"],
        ):
            with (
                self.subTest(argv=argv),
                contextlib.redirect_stdout(io.StringIO()) as out,
                mock.patch.object(dep.subprocess, "run", side_effect=AssertionError("subprocess")),
                mock.patch("builtins.open", side_effect=AssertionError("file open")),
            ):
                self.assertEqual(dep.main(argv), 2)
            report = json.loads(out.getvalue())
            self.assertEqual(report["status"], "refused")
            self.assertEqual(report["stage"], "hosted-readiness")
            self.assertFalse(report["provenance"]["candidate_code_executed"])
            for field in ("hosted_fetch", "alloto_dependency_closure"):
                self.assertEqual(report[field]["status"], "unproved")
            self.assertIn("separately reviewed exact-SHA ledger", report["trusted_ledger"]["delta"])


if __name__ == "__main__":
    unittest.main()