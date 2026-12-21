"""Synthetic tests for the trusted dependency-input ledger.

These tests never fetch, build, install, freeze files, use a cache, dispatch a
workflow, or execute candidate code.  They exercise only the reviewed lock
parser and the inert CLI with the exact reviewed lock bytes and synthetic
in-memory documents.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REVIEWED_MODULE_SHA256 = (
    "99989af0d35ad862986a2c65dfa66308ea9258125f599c18cde5ec25bfc6dc7f"
)


def load_module(name: str, path: Path):
    data = path.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if actual != REVIEWED_MODULE_SHA256:
        raise AssertionError(f"pinned module bytes changed: {path.name}")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    code = compile(data, str(path), "exec")
    exec(code, module.__dict__)
    return module


dep = load_module("d1_dependency_inputs", HERE / "d1_dependency_inputs.py")


def load_successor_module():
    path = HERE / "d1_workspace_successor_inputs.py"
    data = path.read_bytes()
    module = types.ModuleType("d1_successor_for_42_tests")
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[module.__name__] = module
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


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
        # The working lock is now the reviewed successor.  The historical
        # ledger is reconstructed only through the explicit #83 successor
        # proof; the legacy historical reading still rejects the same lock.
        with self.assertRaises(dep.LedgerRejected):
            dep.derive_reviewed_ledger()
        ledger = load_successor_module().verified_historical_ledger()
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
            [
                ("alloto-core", "0.1.0"),
                ("alloto-credentials", "0.1.0"),
                ("alloto-desktop", "0.1.0"),
            ],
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
        for changed in (
            original + b"\n",
            original[:-1],
            original.replace(b"cfg-if", b"cfg-ig", 1),
        ):
            with self.subTest(length=len(changed)):
                with self.assertRaises(dep.LedgerRejected) as raised:
                    dep.derive_trusted_ledger(changed)
                self.assertIn(
                    "separately reviewed exact-SHA ledger", str(raised.exception)
                )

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
        packages[2]["source"] = f"git+{dep.GIT_ORIGIN_URL}?rev={other}#{other}"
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
                mock.patch.object(
                    dep, "derive_reviewed_ledger", side_effect=AssertionError("read")
                ),
                mock.patch("builtins.open", side_effect=AssertionError("file open")),
            ):
                self.assertEqual(dep.main(argv), 2)
            report = json.loads(out.getvalue())
            self.assertEqual(report["status"], "refused")
            self.assertEqual(report["stage"], "hosted-readiness")
            self.assertFalse(report["provenance"]["candidate_code_executed"])
            for field in ("hosted_fetch", "alloto_dependency_closure"):
                self.assertEqual(report[field]["status"], "unproved")
            self.assertEqual(
                report["fixture_preparation"]["status"], "not-implemented"
            )
            self.assertIn(
                "separately reviewed exact-SHA ledger",
                report["trusted_ledger"]["delta"],
            )


if __name__ == "__main__":
    unittest.main()