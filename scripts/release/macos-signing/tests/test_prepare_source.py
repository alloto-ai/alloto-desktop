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


class SingleVersionProducerTests(unittest.TestCase):
    """The opt-in first-release producer; no pair, no build, no secret."""

    NATIVE = {"ARM64": "arm64", "X64": "x86_64"}[support.RUNNER_ARCH]
    LINKER = ("CodeDirectory v=20400 size=382 flags=0x20002(adhoc,linker-signed) "
              "hashes=9+0 location=embedded\nSignature=adhoc\nTeamIdentifier=not set\n")

    def env(self, *, arch: str | None = None, ref: str = "refs/heads/main",
            sha: str = support.NEW_COMMIT, run_id: str = "1234567890",
            attempt: str = "1") -> dict:
        arch = arch or self.NATIVE
        env = support.hosted_env(Path("<runner-temp>"))
        env.update({
            "RUNNER_ARCH": "ARM64" if arch == "arm64" else "X64",
            "GITHUB_REF": ref,
            "GITHUB_SHA": sha,
            "GITHUB_RUN_ID": run_id,
            "GITHUB_RUN_ATTEMPT": attempt,
        })
        return env

    def fake_native(self, arch: str, *, lipo: str | None = None,
                    signature: str = LINKER):
        sealer = PREPARE_MODULE.sealer

        def run(argv, **kwargs):
            if argv[1:3] == ["lipo", "-archs"]:
                return subprocess.CompletedProcess(
                    argv, 0, (lipo or f"{arch}\n").encode(), b"")
            if argv[0] == sealer.CODESIGN and argv[1] == "-d":
                return subprocess.CompletedProcess(argv, 0, b"", signature.encode())
            self.fail(f"unexpected native operation: {argv}")

        return run

    def main(self, app: Path, arch: str, out: Path, env: dict, *,
             version: str = "0.1.1", extra: tuple = (), native=None,
             machine: str | None = None):
        patches = [
            mock.patch.object(PREPARE_MODULE.sealer.platform, "system",
                              return_value="Darwin"),
            mock.patch.object(PREPARE_MODULE.sealer.platform, "machine",
                              return_value=machine or arch),
            mock.patch.object(PREPARE_MODULE.os, "environ", env),
        ]
        if native is not None:
            patches.append(mock.patch.object(PREPARE_MODULE.subprocess, "run",
                                             side_effect=native))
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                code = PREPARE_MODULE.main([
                    "--single-version", version, "--app", str(app),
                    "--arch", arch, "--out", str(out), *extra,
                ])
        return code, stderr.getvalue()

    def app(self, root: Path, arch: str, version: str = "0.1.1",
            payload: bytes | None = None) -> Path:
        payload = payload or (support.MACHO_X86_64 if arch == "x86_64"
                              else support.MACHO_ARM64)
        app = root / f"{arch}-app" / "Alloto.app"
        support.write_app(app, version, payload=payload)
        return app

    def test_stages_both_targets_the_sealer_contract_accepts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            combined = root / "source"
            combined.mkdir()
            for arch in contract.SINGLE_TARGETS:
                app = self.app(root, arch)
                out = combined / arch
                code, stderr = self.main(app, arch, out, self.env(arch=arch),
                                         native=self.fake_native(arch))
                self.assertEqual(code, 0, stderr)
                self.assertEqual({entry.name for entry in out.iterdir()},
                                 {contract.SINGLE_APP_NAME,
                                  contract.SINGLE_MANIFEST_NAME})
                manifest = json.loads(
                    (out / contract.SINGLE_MANIFEST_NAME).read_text(encoding="utf-8"))
                self.assertEqual(manifest["schema"], contract.SINGLE_SCHEMA)
                self.assertEqual(manifest["kind"], contract.SINGLE_KIND)
                self.assertEqual(manifest["version"], "0.1.1")
                self.assertEqual(manifest["arch"], arch)
                self.assertEqual(manifest["ref"], "refs/heads/main")
                self.assertEqual(manifest["sha"], support.NEW_COMMIT)
                self.assertEqual(manifest["run"],
                                 {"id": "1234567890", "attempt": "1", "arch": arch})
                self.assertEqual(manifest["producer"],
                                 {"hosted": True, "native": True, "arch": arch})
                self.assertEqual(manifest["build"],
                                 {"origin_main": support.NEW_COMMIT,
                                  "secret_free": True})
                self.assertNotIn("source_pair", json.dumps(manifest))
                self.assertNotIn("conclusion", json.dumps(manifest))
                self.assertEqual(manifest["app"]["architectures"], arch)
                staged = out / contract.SINGLE_APP_NAME
                executable = staged / "Contents" / "MacOS" / contract.EXECUTABLE_NAME
                self.assertEqual(manifest["app"]["executable_sha256"],
                                 contract.digest_file(executable))
                self.assertEqual(manifest["app"]["executable_bytes"],
                                 executable.stat().st_size)
                tree = contract.tree_digest(staged)
                self.assertEqual(manifest["app"]["tree_sha256"], tree["sha256"])
                self.assertEqual(manifest["app"]["tree_bytes"], tree["bytes"])
                self.assertEqual(
                    (out / contract.SINGLE_MANIFEST_NAME).stat().st_mode & 0o777, 0o600)
            # The sealer-side contract accepts the two staged targets together.
            source = contract.load_single_version(combined, "0.1.1")
            self.assertEqual(set(source["targets"]), set(contract.SINGLE_TARGETS))
            self.assertEqual(source["sha"], support.NEW_COMMIT)

    def test_accepts_a_tag_event_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            out = root / "out"
            code, stderr = self.main(
                app, self.NATIVE, out,
                self.env(ref="refs/tags/v0.1.1"),
                native=self.fake_native(self.NATIVE))
            self.assertEqual(code, 0, stderr)
            manifest = json.loads(
                (out / contract.SINGLE_MANIFEST_NAME).read_text(encoding="utf-8"))
            self.assertEqual(manifest["ref"], "refs/tags/v0.1.1")

    def test_refuses_a_non_hosted_or_mismatched_native_runner(self):
        mutations = {
            "no actions": lambda env: env.pop("GITHUB_ACTIONS"),
            "self hosted": lambda env: env.update(RUNNER_ENVIRONMENT="self-hosted"),
            "not macOS": lambda env: env.update(RUNNER_OS="Linux"),
            "other repo": lambda env: env.update(GITHUB_REPOSITORY="someone/else"),
            "unknown runner arch": lambda env: env.update(RUNNER_ARCH="SPARC"),
            "runner arch mismatch": lambda env: env.update(RUNNER_ARCH="X64"),
            "tart": lambda env: env.update(TART_CI="1"),
        }
        if self.NATIVE != "arm64":
            mutations["runner arch mismatch"] = lambda env: env.update(RUNNER_ARCH="ARM64")
        for label, mutate in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                app = self.app(root, self.NATIVE)
                out = root / "out"
                env = self.env()
                mutate(env)
                code, stderr = self.main(
                    app, self.NATIVE, out, env,
                    native=mock.Mock(side_effect=AssertionError("native tool ran")))
                self.assertEqual(code, 2)
                self.assertIn("FAIL:", stderr)
                self.assertFalse(out.exists())

    def test_accepts_the_intel_to_arm_cross_producer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, "arm64")
            out = root / "out"
            env = self.env(arch="arm64")
            env["RUNNER_ARCH"] = "X64"
            code, stderr = self.main(
                app, "arm64", out, env, native=self.fake_native("arm64"),
                machine="x86_64")
            self.assertEqual(code, 0, stderr)
            manifest = json.loads(
                (out / contract.SINGLE_MANIFEST_NAME).read_text(encoding="utf-8"))
            self.assertEqual(manifest["arch"], "arm64")
            self.assertEqual(manifest["run"],
                             {"id": "1234567890", "attempt": "1", "arch": "arm64"})
            self.assertEqual(manifest["producer"],
                             {"hosted": True, "native": False, "arch": "x86_64"})
            self.assertEqual(manifest["app"]["architectures"], "arm64")

    def test_refuses_any_other_cross_direction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, "x86_64")
            out = root / "out"
            env = self.env(arch="x86_64")
            env["RUNNER_ARCH"] = "ARM64"
            code, _ = self.main(
                app, "x86_64", out, env, machine="arm64",
                native=mock.Mock(side_effect=AssertionError("native tool ran")))
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())

    def test_refuses_a_native_machine_that_does_not_match_the_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            out = root / "out"
            foreign = "x86_64" if self.NATIVE == "arm64" else "arm64"
            code, _ = self.main(
                app, self.NATIVE, out, self.env(), machine=foreign,
                native=mock.Mock(side_effect=AssertionError("native tool ran")))
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())

    def test_refuses_missing_or_unsafe_event_provenance(self):
        cases = {
            "missing ref": lambda env: env.pop("GITHUB_REF"),
            "branch ref": lambda env: env.update(GITHUB_REF="refs/heads/feature"),
            "missing sha": lambda env: env.pop("GITHUB_SHA"),
            "short sha": lambda env: env.update(GITHUB_SHA="abc"),
            "missing run": lambda env: env.pop("GITHUB_RUN_ID"),
            "missing attempt": lambda env: env.pop("GITHUB_RUN_ATTEMPT"),
            "run override": None,
        }
        for label, mutate in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                app = self.app(root, self.NATIVE)
                out = root / "out"
                env = self.env()
                extra: tuple = ()
                if mutate is None:
                    extra = ("--run-id", "999")
                else:
                    mutate(env)
                code, _ = self.main(
                    app, self.NATIVE, out, env, extra=extra,
                    native=mock.Mock(side_effect=AssertionError("native tool ran")))
                self.assertEqual(code, 2)
                self.assertFalse(out.exists())

    def test_refuses_pair_options_plan_and_missing_required_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            out = root / "out"
            cases = {
                "plan": ("--plan",),
                "pair": ("--output", str(root / "pair")),
                "bins": ("--bins-dir", str(root / "bins")),
            }
            for label, extra in cases.items():
                with self.subTest(label=label):
                    code, _ = self.main(
                        app, self.NATIVE, out, self.env(), extra=extra,
                        native=mock.Mock(side_effect=AssertionError("native tool ran")))
                    self.assertEqual(code, 2)
                    self.assertFalse(out.exists())
            for label, argv in {
                "no app": ["--single-version", "0.1.1", "--arch", self.NATIVE,
                           "--out", str(out)],
                "no arch": ["--single-version", "0.1.1", "--app", str(app),
                            "--out", str(out)],
                "no out": ["--single-version", "0.1.1", "--app", str(app),
                           "--arch", self.NATIVE],
            }.items():
                with self.subTest(label=label), contextlib.redirect_stderr(io.StringIO()):
                    with mock.patch.object(PREPARE_MODULE.os, "environ", self.env()):
                        self.assertEqual(PREPARE_MODULE.main(argv), 2)
                self.assertFalse(out.exists())

    def test_out_and_app_require_single_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            with contextlib.redirect_stderr(io.StringIO()):
                code = PREPARE_MODULE.main(["--out", str(root / "out")])
            self.assertEqual(code, 2)
            with contextlib.redirect_stderr(io.StringIO()):
                code = PREPARE_MODULE.main(["--app", str(app),
                                            "--verify-source", str(root / "source")])
            self.assertEqual(code, 2)

    def test_refuses_wrong_version_before_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE, version="0.1.0")
            out = root / "out"
            code, stderr = self.main(
                app, self.NATIVE, out, self.env(), version="0.1.1",
                native=mock.Mock(side_effect=AssertionError("native tool ran")))
            self.assertEqual(code, 2)
            self.assertIn("CFBundleShortVersionString", stderr)
            self.assertFalse(out.exists())

    def test_refuses_a_thin_macho_mislabelled_for_the_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            foreign = support.MACHO_X86_64 if self.NATIVE == "arm64" else support.MACHO_ARM64
            app = self.app(root, self.NATIVE, payload=foreign)
            out = root / "out"
            code, _ = self.main(
                app, self.NATIVE, out, self.env(),
                native=self.fake_native(self.NATIVE))
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())

    def test_refuses_lipo_mismatch_developer_id_and_test_endpoint_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            out = root / "out"
            for label, native in {
                "lipo": self.fake_native(
                    self.NATIVE, lipo="x86_64\n" if self.NATIVE == "arm64" else "arm64\n"),
                "developer id": self.fake_native(
                    self.NATIVE,
                    signature="Authority=Developer ID Application: Secret (AB12CD34EF)\n"
                              "TeamIdentifier=AB12CD34EF\n"),
            }.items():
                with self.subTest(label=label):
                    code, _ = self.main(app, self.NATIVE, out, self.env(), native=native)
                    self.assertEqual(code, 2)
                    self.assertFalse(out.exists())
            test_endpoint = root / "marker-app" / "Alloto.app"
            support.write_app(test_endpoint, "0.1.1",
                              payload=(support.MACHO_X86_64 if self.NATIVE == "x86_64"
                                       else support.MACHO_ARM64) +
                              contract.TEST_ENDPOINT_MARKER)
            code, _ = self.main(test_endpoint, self.NATIVE, out, self.env(),
                                native=self.fake_native(self.NATIVE))
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())

    def test_refuses_an_existing_out_symlinked_app_or_secret_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            native = self.fake_native(self.NATIVE)
            out = root / "out"
            out.mkdir()
            (out / "keep").write_text("x", encoding="utf-8")
            code, _ = self.main(app, self.NATIVE, out, self.env(), native=native)
            self.assertEqual(code, 2)
            self.assertTrue((out / "keep").exists())

            linked = root / "linked-app" / "Alloto.app"
            support.write_app(linked, "0.1.1")
            (linked / "Contents" / "Resources").mkdir(parents=True, exist_ok=True)
            (linked / "Contents" / "Resources" / "alias").symlink_to(
                linked / "Contents" / "Info.plist")
            fresh = root / "linked-out"
            code, _ = self.main(linked, self.NATIVE, fresh, self.env(),
                                native=native)
            self.assertEqual(code, 2)
            self.assertFalse(fresh.exists())

            env = self.env()
            env["APPLE_CERTIFICATE"] = "x"
            secret_out = root / "secret-out"
            code, stderr = self.main(app, self.NATIVE, secret_out, env,
                                     native=mock.Mock(
                                         side_effect=AssertionError("native tool ran")))
            self.assertEqual(code, 2)
            self.assertIn("secret-free", stderr)
            self.assertFalse(secret_out.exists())

    def test_detects_a_copy_that_changes_the_staged_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            out = root / "out"
            original = PREPARE_MODULE.shutil.copytree

            def tamper(source, destination, *args, **kwargs):
                result = original(source, destination, *args, **kwargs)
                if Path(destination) == out / contract.SINGLE_APP_NAME:
                    resources = Path(destination) / "Contents" / "Resources"
                    resources.mkdir(parents=True, exist_ok=True)
                    (resources / "extra").write_bytes(b"x")
                return result

            with mock.patch.object(PREPARE_MODULE.shutil, "copytree",
                                   side_effect=tamper):
                code, _ = self.main(app, self.NATIVE, out, self.env(),
                                    native=self.fake_native(self.NATIVE))
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())

    def test_rejects_out_at_or_inside_app_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            alias = root / "alias"
            alias.symlink_to(app, target_is_directory=True)
            before = sorted(path.relative_to(app).as_posix() for path in app.rglob("*"))
            native = mock.Mock(side_effect=AssertionError("native tool ran"))
            for label, out in {
                "app itself": app,
                "contents": app / "Contents",
                "nested": app / "Contents" / "MacOS" / "out",
                "symlink alias": alias / "Contents" / "out",
            }.items():
                with self.subTest(label=label):
                    existed = out.exists()
                    code, _ = self.main(app, self.NATIVE, out, self.env(),
                                        native=native)
                    self.assertEqual(code, 2)
                    self.assertEqual(out.exists(), existed)
            after = sorted(path.relative_to(app).as_posix() for path in app.rglob("*"))
            self.assertEqual(before, after)
            native.assert_not_called()

    def test_rejects_deep_out_under_samefile_app_alias_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self.app(Path(tmp), self.NATIVE)
            alias = app.with_name(app.name.upper())
            if not alias.exists():
                self.skipTest("filesystem is case sensitive")
            self.assertTrue(app.samefile(alias))
            first_missing = alias / "Contents" / "new"
            code, stderr = self.main(
                app, self.NATIVE, first_missing / "deep" / "out", self.env(),
                native=mock.Mock(side_effect=AssertionError("native tool ran")))
            self.assertEqual(code, 2, stderr)
            self.assertIn("inside --app", stderr)
            self.assertFalse(first_missing.exists())

    def test_records_the_event_sha_as_origin_main_not_a_pair_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self.app(root, self.NATIVE)
            out = root / "out"
            sha = "4" * 40
            code, stderr = self.main(
                app, self.NATIVE, out, self.env(ref="refs/tags/v0.1.1", sha=sha),
                native=self.fake_native(self.NATIVE))
            self.assertEqual(code, 0, stderr)
            manifest = json.loads(
                (out / contract.SINGLE_MANIFEST_NAME).read_text(encoding="utf-8"))
            self.assertEqual(manifest["sha"], sha)
            self.assertEqual(manifest["build"]["origin_main"], sha)
            self.assertEqual(set(manifest["build"]), {"origin_main", "secret_free"})
            self.assertTrue(manifest["build"]["secret_free"])


if __name__ == "__main__":
    unittest.main()
