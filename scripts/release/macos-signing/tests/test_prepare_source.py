"""Inert tests for prepare-source.py.

No build, signing, notarization, Keychain, compiler, or network runs. The tool
is exercised only through its plan/verify paths and through pair-assembly with
prebuilt fixture helpers.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
SIGNING_DIR = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import support  # noqa: E402
import signing_contract as contract  # noqa: E402

PREPARE = SIGNING_DIR / "prepare-source.py"


def load_prepare():
    spec = importlib.util.spec_from_file_location("alloto_prepare_source", PREPARE)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PREPARE_MODULE = load_prepare()


def run_prepare(*args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(PREPARE), *args],
        capture_output=True, text=True, check=False,
        env=env if env is not None else support.clean_env(),
    )


class PlanAndVerifyTests(unittest.TestCase):
    def test_plan_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            result = run_prepare("--plan", "--output", str(output))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("PLAN prepare-source", result.stdout)
            self.assertIn("keychain-probe.swift", result.stdout)
            self.assertIn("ocr-text", result.stdout)
            self.assertIn("pending", result.stdout)
            self.assertFalse(output.exists())

    def test_verify_accepts_valid_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source)
            result = run_prepare("--verify-source", str(source))
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads(result.stdout)
            self.assertTrue(document["regular"])
            self.assertFalse(document["test_endpoint"])
            self.assertEqual(sorted(document["bins"]), sorted(contract.BIN_NAMES))

    def test_verify_rejects_test_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source, test_endpoint=True)
            result = run_prepare("--verify-source", str(source))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("test-endpoint", result.stderr)

    def test_verify_rejects_digest_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source)
            executable = source / "old" / "Alloto.app" / "Contents" / "MacOS" / "alloto-desktop"
            executable.write_bytes(b"tampered")
            result = run_prepare("--verify-source", str(source))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("digest", result.stderr)

    def test_verify_rejects_missing_bin(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source)
            (source / "bin" / "probe-old").unlink()
            result = run_prepare("--verify-source", str(source))
            self.assertNotEqual(result.returncode, 0)


class SecretFreeGuardTests(unittest.TestCase):
    def test_refuses_each_signing_secret(self):
        for name in contract.SECRET_ENV:
            with self.subTest(name=name):
                with self.assertRaises(contract.GuardError):
                    PREPARE_MODULE.assert_secret_free({name: "set"})

    def test_refuses_forbidden_build_env_and_test_endpoint(self):
        for name in contract.FORBIDDEN_BUILD_ENV:
            with self.subTest(name=name):
                with self.assertRaises(contract.GuardError):
                    PREPARE_MODULE.assert_secret_free({name: "set"})
        with self.assertRaises(contract.GuardError):
            PREPARE_MODULE.assert_secret_free({"ALLOTO_TEST_ENDPOINT": "1"})
        PREPARE_MODULE.assert_secret_free({})  # a clean context passes


def pending_args():
    return SimpleNamespace(
        bins_dir=None, probe_old=None, probe_new=None, keychain_probe_source=None,
        rust_test=None, archive_facts_test=None, window_id=None,
        window_foreground=None,
    )


class PendingHandoffTests(unittest.TestCase):
    def test_missing_probe_and_archive_inputs_are_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(PREPARE_MODULE, "DEFAULT_PROBE_SOURCE",
                                   Path(tmp) / "absent-probe.swift"):
                with self.assertRaises(contract.PendingHandoff) as caught:
                    PREPARE_MODULE.resolve_bin_inputs(pending_args())
            message = str(caught.exception)
            self.assertIn("keychain-probe.swift", message)
            self.assertIn("alloto-updater-lib-tests", message)

    def test_explicit_missing_probe_source_is_a_hard_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = pending_args()
            args.keychain_probe_source = Path(tmp) / "missing.swift"
            with self.assertRaises(contract.GuardError) as caught:
                PREPARE_MODULE.resolve_bin_inputs(args)
            self.assertNotIsInstance(caught.exception, contract.PendingHandoff)

    def test_main_maps_pending_to_exit_three(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            with mock.patch.object(PREPARE_MODULE, "resolve_bin_inputs",
                                   side_effect=contract.PendingHandoff("probe pending")), \
                    contextlib.redirect_stderr(io.StringIO()):
                code = PREPARE_MODULE.main(["--output", str(output),
                                            "--run-id", "1234567890",
                                            "--run-attempt", "1"])
            self.assertEqual(code, 3)
            self.assertFalse(output.exists())

    def test_secret_in_environment_blocks_before_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair)
            output = Path(tmp) / "out"
            env = support.clean_env()
            env["APPLE_CERTIFICATE"] = "x"
            result = run_prepare(
                "--pair", str(pair), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "1", env=env,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("secret-free", result.stderr)
            self.assertFalse(output.exists())


class PairAssemblyTests(unittest.TestCase):
    def test_assembles_contract_from_trusted_pair_and_prebuilt_bins(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair)
            bins = Path(tmp) / "bins"
            support.make_bins(bins)
            output = Path(tmp) / "source"
            result = run_prepare(
                "--pair", str(pair), "--bins-dir", str(bins), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "2",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(document["run"]["id"], "1234567890")
            self.assertEqual(document["run"]["attempt"], "2")
            self.assertEqual(document["old"]["version"], "0.1.0")
            self.assertEqual(document["new"]["version"], "0.1.1")
            self.assertTrue((output / "old" / "Alloto.app").is_dir())
            self.assertTrue((output / "new" / "Alloto.app").is_dir())
            verified = run_prepare("--verify-source", str(output))
            self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_requested_commit_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair)
            bins = Path(tmp) / "bins"
            support.make_bins(bins)
            output = Path(tmp) / "source"
            result = run_prepare(
                "--pair", str(pair), "--bins-dir", str(bins), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "1",
                "--old-commit", "9" * 40,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("does not match", result.stderr)
            self.assertFalse(output.exists())

    def test_test_endpoint_pair_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair, old_attempt_suffix="attempt-test-endpoint")
            bins = Path(tmp) / "bins"
            support.make_bins(bins)
            output = Path(tmp) / "source"
            result = run_prepare(
                "--pair", str(pair), "--bins-dir", str(bins), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "1",
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("test-endpoint", result.stderr)

    def test_assembly_uses_the_portable_fixed_bin_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair)
            bins = Path(tmp) / "bins"
            support.make_bins(bins)
            output = Path(tmp) / "source"
            result = run_prepare(
                "--pair", str(pair), "--bins-dir", str(bins), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "1",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(sorted(manifest["bins"]), sorted(contract.BIN_NAMES))
            self.assertTrue((output / "bin" / "alloto-updater-lib-tests").is_file())
            self.assertFalse((output / "bin" / "archive-facts-test").exists())

    def test_intel_pair_uses_the_same_scripts_and_records_x86_64(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair, arch="x86_64")
            bins = Path(tmp) / "bins"
            support.make_bins(bins, payload=support.MACHO_X86_64)
            output = Path(tmp) / "source"
            result = run_prepare(
                "--pair", str(pair), "--bins-dir", str(bins), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "1",
                "--arch", "x86_64",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            document = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(document["run"]["arch"], "x86_64")
            self.assertEqual(document["old"]["app_executable_architectures"], "x86_64")
            self.assertTrue((output / "bin" / "alloto-updater-lib-tests").is_file())

    def test_arch_argument_must_match_the_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair)
            bins = Path(tmp) / "bins"
            support.make_bins(bins)
            output = Path(tmp) / "source"
            result = run_prepare(
                "--pair", str(pair), "--bins-dir", str(bins), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "1",
                "--arch", "x86_64",
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("architecture", result.stderr)
            self.assertFalse(output.exists())

    def test_incomplete_bins_dir_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            support.make_pair(pair)
            bins = Path(tmp) / "bins"
            support.make_bins(bins)
            (bins / "window-id").unlink()
            output = Path(tmp) / "source"
            result = run_prepare(
                "--pair", str(pair), "--bins-dir", str(bins), "--output", str(output),
                "--run-id", "1234567890", "--run-attempt", "1",
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("exactly", result.stderr)


class ProbeCompileTests(unittest.TestCase):
    def test_probe_recipe_matches_sibling_contract(self):
        source = Path("/src/keychain-probe.swift")
        old = PREPARE_MODULE.probe_compile_command(source, Path("/bin/probe-old"), "old")
        new = PREPARE_MODULE.probe_compile_command(source, Path("/bin/probe-new"), "new")
        for command, role, destination in ((old, "PROBE_OLD", "/bin/probe-old"),
                                           (new, "PROBE_NEW", "/bin/probe-new")):
            self.assertEqual(command[:6], ["xcrun", "-sdk", "macosx", "swiftc", "-O",
                                           "-suppress-warnings"])
            self.assertIn("-target", command)
            self.assertEqual(command[command.index("-target") + 1], "arm64-apple-macos12.0")
            self.assertEqual(command[command.index("-D") + 1], role)
            self.assertIn(str(source), command)
            self.assertIn(destination, command)
        self.assertNotEqual(old, new)
        intel = PREPARE_MODULE.probe_compile_command(
            source, Path("/bin/probe-old"), "old", "x86_64")
        self.assertEqual(intel[intel.index("-target") + 1], "x86_64-apple-macos12.0")
        with self.assertRaises(contract.GuardError):
            PREPARE_MODULE.probe_compile_command(source, Path("/bin/x"), "unknown")
        with self.assertRaises(contract.GuardError):
            PREPARE_MODULE.probe_compile_command(
                source, Path("/bin/x"), "old", "powerpc")


class ManifestValidationTests(unittest.TestCase):
    def test_contract_rejects_identical_commits(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            manifest = support.make_source(source, new_commit=support.OLD_COMMIT)
            with self.assertRaises(contract.GuardError):
                contract.validate_source_manifest(manifest, source)

    def test_contract_rejects_unordered_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            manifest = support.make_source(source, old_version="0.2.0", new_version="0.1.0")
            with self.assertRaises(contract.GuardError):
                contract.validate_source_manifest(manifest, source)

    def test_contract_requires_secret_free_build_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            manifest = support.make_source(source)
            manifest["build"]["secret_free"] = False
            with self.assertRaises(contract.GuardError):
                contract.validate_source_manifest(manifest, source)


if __name__ == "__main__":
    unittest.main()
