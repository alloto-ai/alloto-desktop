"""Inert tests for the opt-in single-version seal mode.

No signing, notarization, Keychain, network, compiler, execution, or secret is
touched. The fixture is the documented ``DIR/{arm64,x86_64}/`` handoff with inert
thin Mach-O files, so the pre-secret contract, the per-target architecture guard,
the masking order and the guarded cleanup paths run offline.
"""

from __future__ import annotations

import contextlib
import errno
import importlib.util
import io
import json
import os
import pwd
import shutil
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

SEAL = SIGNING_DIR / "seal.py"
LINKER_SIGNATURE = ("CodeDirectory v=20400 size=382 flags=0x20002(adhoc,linker-signed) "
                    "hashes=9+0 location=embedded\nSignature=adhoc\nTeamIdentifier=not set\n")
TEAM = "TEAM123456"
FULL_IDENTITY = f"Developer ID Application: Invented, Inc ({TEAM})"
SUBJECT = rf"subject=C=US,O=Invented\, Inc/Division,OU={TEAM},CN=Developer ID Application: Invented\, Inc ({TEAM})"
PEM = b"-----BEGIN CERTIFICATE-----\naW5lcnQ=\n-----END CERTIFICATE-----\n"


def load_seal():
    spec = importlib.util.spec_from_file_location("alloto_seal_single", SEAL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SEAL_MODULE = load_seal()


def run_seal(*args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(SEAL), *args],
        capture_output=True, text=True, check=False,
        env=env if env is not None else support.clean_env(),
    )


def rewrite(root: Path, arch: str, mutate) -> None:
    path = Path(root) / arch / SEAL_MODULE.contract.SINGLE_MANIFEST_NAME
    document = json.loads(path.read_text(encoding="utf-8"))
    mutate(document)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class SingleContractTests(unittest.TestCase):
    def load(self, root: Path, version: str | None = None) -> dict:
        return SEAL_MODULE.contract.load_single_version(root, version)

    def test_accepts_both_target_records_with_their_own_digests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            source = self.load(root, "0.1.1")
            self.assertEqual(source["version"], "0.1.1")
            self.assertEqual(source["ref"], "refs/tags/v0.1.1")
            self.assertEqual(source["sha"], support.NEW_COMMIT)
            self.assertEqual(set(source["targets"]),
                             set(SEAL_MODULE.contract.SINGLE_TARGETS))
            for arch, record in source["targets"].items():
                manifest = record["manifest"]
                self.assertEqual(manifest["arch"], arch)
                self.assertEqual(manifest["producer"]["arch"], arch)
                self.assertEqual(manifest["run"]["arch"], arch)
                executable = root / arch / "Alloto.app" / "Contents" / "MacOS" / \
                    SEAL_MODULE.contract.EXECUTABLE_NAME
                self.assertEqual(record["sha256"],
                                 SEAL_MODULE.contract.digest_file(
                                     root / arch / "source-manifest.json"))
                self.assertEqual(manifest["app"]["executable_sha256"],
                                 SEAL_MODULE.contract.digest_file(executable))

    def test_accepts_only_the_intel_to_arm_cross_producer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            rewrite(root, "arm64", lambda record: record["producer"].update(
                {"hosted": True, "native": False, "arch": "x86_64"}))
            source = self.load(root, "0.1.1")
            self.assertEqual(source["targets"]["arm64"]["manifest"]["producer"],
                             {"hosted": True, "native": False, "arch": "x86_64"})
            self.assertEqual(source["targets"]["arm64"]["manifest"]["run"]["arch"],
                             "arm64")
            self.assertEqual(source["targets"]["arm64"]["manifest"]["app"]["architectures"],
                             "arm64")

    def test_rejects_a_cross_producer_for_the_intel_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            rewrite(root, "x86_64", lambda record: record["producer"].update(
                {"hosted": True, "native": False, "arch": "x86_64"}))
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                self.load(root)

    def test_rejects_mismatched_or_unproven_cross_producers(self):
        cases = {
            "arm native on intel": ("arm64", {"hosted": True, "native": True,
                                              "arch": "x86_64"}),
            "arm cross on arm": ("arm64", {"hosted": True, "native": False,
                                           "arch": "arm64"}),
            "unhosted cross": ("arm64", {"hosted": False, "native": False,
                                         "arch": "x86_64"}),
            "non-boolean native": ("arm64", {"hosted": True, "native": "no",
                                             "arch": "x86_64"}),
            "unknown producer arch": ("arm64", {"hosted": True, "native": False,
                                                "arch": "aarch64"}),
        }
        for label, (arch, producer) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                support.make_single(root)
                rewrite(root, arch, lambda record, producer=producer:
                        record.update(producer=producer))
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    self.load(root)

    def test_requires_exactly_the_two_target_directories(self):
        for label in ("missing", "extra", "wrong"):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                support.make_single(root)
                if label == "missing":
                    shutil.rmtree(root / "x86_64")
                elif label == "extra":
                    (root / "bin").mkdir()
                else:
                    (root / "arm64").rename(root / "universal")
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    self.load(root)

    def test_each_target_directory_holds_only_the_app_and_its_manifest(self):
        for label in ("extra", "missing manifest", "unexpected app"):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                support.make_single(root)
                if label == "extra":
                    (root / "arm64" / "bin").mkdir()
                elif label == "missing manifest":
                    (root / "x86_64" / "source-manifest.json").unlink()
                else:
                    (root / "x86_64" / "Other.app").mkdir()
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    self.load(root)

    def test_rejects_tampered_record_fields(self):
        cases = {
            "schema": lambda record: record.update(schema="other/v1"),
            "kind": lambda record: record.update(kind="other"),
            "regular": lambda record: record.update(regular=False),
            "test_endpoint": lambda record: record.update(test_endpoint=True),
            "repository": lambda record: record.update(repository="someone/else"),
            "branch ref": lambda record: record.update(ref="refs/heads/feature"),
            "unsafe tag": lambda record: record.update(ref="refs/tags/v1 with space"),
            "sha": lambda record: record.update(sha="not-a-sha"),
            "version": lambda record: record.update(version="1.0"),
            "arch": lambda record: record.update(arch="ppc"),
            "run arch": lambda record: record["run"].update(arch="x86_64"),
            "run id": lambda record: record["run"].update(id="run-1"),
            "run attempt": lambda record: record["run"].update(attempt="0x1"),
            "producer keys": lambda record: record["producer"].pop("native"),
            "producer success claim": lambda record: record["producer"].update(
                conclusion="success"),
            "producer native": lambda record: record["producer"].update(native=False),
            "producer hosted": lambda record: record["producer"].update(hosted=False),
            "producer arch": lambda record: record["producer"].update(arch="x86_64"),
            "secret build": lambda record: record["build"].update(secret_free=False),
            "origin main": lambda record: record["build"].update(origin_main="main"),
            "pair digest": lambda record: record["build"].update(
                source_pair_manifest_sha256="0" * 64),
            "build keys": lambda record: record["build"].pop("secret_free"),
            "app keys": lambda record: record["app"].pop("tree_bytes"),
            "bundle id": lambda record: record["app"].update(bundle_identifier="x"),
            "executable path": lambda record: record["app"].update(executable="Alloto.app/x"),
            "app arch": lambda record: record["app"].update(architectures="x86_64"),
            "executable digest": lambda record: record["app"].update(executable_sha256="0" * 64),
            "executable size": lambda record: record["app"].update(executable_bytes=1),
            "tree digest": lambda record: record["app"].update(tree_sha256="0" * 64),
            "tree size": lambda record: record["app"].update(tree_bytes=1),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                support.make_single(root)
                rewrite(root, "arm64", mutate)
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    self.load(root)

    def test_requires_both_records_to_agree(self):
        def set_field(key, value):
            def mutate(record):
                if key == "origin_main":
                    record["build"][key] = value
                else:
                    record[key] = value
            return mutate

        for key, value in (("ref", "refs/heads/main"), ("sha", support.OLD_COMMIT),
                           ("version", "0.1.2"), ("origin_main", support.OLD_COMMIT)):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                support.make_single(root)
                rewrite(root, "x86_64", set_field(key, value))
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    self.load(root)

    def test_version_pin_and_well_formed_version_are_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            for version in ("0.1.2", "1.0", "v0.1.1", ""):
                with self.subTest(version=version), self.assertRaises(
                        SEAL_MODULE.contract.GuardError):
                    self.load(root, version)

    def test_rejects_tampered_or_empty_app_contents(self):
        mutations = {
            "executable bytes": lambda root: (
                root / "arm64" / "Alloto.app" / "Contents" / "MacOS" /
                SEAL_MODULE.contract.EXECUTABLE_NAME).write_bytes(b"tampered"),
            "empty executable": lambda root: (
                root / "arm64" / "Alloto.app" / "Contents" / "MacOS" /
                SEAL_MODULE.contract.EXECUTABLE_NAME).write_bytes(b""),
            "missing executable": lambda root: (
                root / "arm64" / "Alloto.app" / "Contents" / "MacOS" /
                SEAL_MODULE.contract.EXECUTABLE_NAME).unlink(),
            "wrong version": lambda root: support.write_app(
                root / "x86_64" / "Alloto.app", "9.9.9"),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                support.make_single(root)
                mutate(root)
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    self.load(root)


class FakeLipoRunner:
    """Inert runner returning a fixed signature and per-target lipo output."""

    def __init__(self, *, override: dict[str, str] | None = None,
                 signature: str | None = LINKER_SIGNATURE, returncode: int = 0):
        self.override = override or {}
        self.signature = signature
        self.returncode = returncode
        self.calls: list[list[str]] = []

    @staticmethod
    def target(path: str) -> str:
        parts = Path(path).parts
        return parts[parts.index("Alloto.app") - 1]

    def capture_stdout(self, argv, **kwargs):
        self.calls.append([str(item) for item in argv])
        arch = self.target(str(argv[-1]))
        return self.override.get(arch, f"{arch}\n")

    def run(self, argv, **kwargs):
        self.calls.append([str(item) for item in argv])
        if self.signature is None:
            text = f"{argv[-1]}: code object is not signed at all\n"
        else:
            text = self.signature
        return subprocess.CompletedProcess(argv, self.returncode, stdout=b"",
                                           stderr=text.encode())


class SinglePreflightTests(unittest.TestCase):
    def test_each_target_thin_macho_matches_its_own_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            runner = FakeLipoRunner()
            SEAL_MODULE.verify_single_source_executables(runner, root)
            lipo_paths = [call[-1] for call in runner.calls if call[1:3] == ["lipo", "-archs"]]
            self.assertEqual([FakeLipoRunner.target(path) for path in lipo_paths],
                             ["arm64", "x86_64"])

    def test_refuses_a_record_that_mislabels_the_thin_arch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root, payloads={
                "arm64": support.MACHO_X86_64,
                "x86_64": support.MACHO_ARM64,
            })
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.verify_single_source_executables(FakeLipoRunner(), root)

    def test_refuses_lipo_arch_mismatch_for_either_target(self):
        for override in ({"arm64": "x86_64\n"}, {"x86_64": "arm64\n"},
                         {"arm64": "arm64\nx86_64\n"}):
            with self.subTest(override=override), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                support.make_single(root)
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    SEAL_MODULE.verify_single_source_executables(
                        FakeLipoRunner(override=override), root)

    def test_refuses_a_test_endpoint_or_foreign_signature_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            support.make_single(root)
            executable = root / "x86_64" / "Alloto.app" / "Contents" / "MacOS" / \
                SEAL_MODULE.contract.EXECUTABLE_NAME
            executable.write_bytes(executable.read_bytes() +
                                   SEAL_MODULE.contract.TEST_ENDPOINT_MARKER)
            tree = SEAL_MODULE.contract.tree_digest(root / "x86_64" / "Alloto.app")

            def mark(record):
                record["app"].update(
                    executable_sha256=SEAL_MODULE.contract.digest_file(executable),
                    executable_bytes=executable.stat().st_size,
                    tree_sha256=tree["sha256"],
                    tree_bytes=tree["bytes"],
                )

            rewrite(root, "x86_64", mark)
            self.loads(root)
            with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "test-endpoint"):
                SEAL_MODULE.verify_single_source_executables(FakeLipoRunner(), root)
            signed = ("Authority=Developer ID Application: Secret Name (AB12CD34EF)\n"
                      "TeamIdentifier=AB12CD34EF\n")
            support.make_single(root)
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.verify_single_source_executables(
                    FakeLipoRunner(signature=signed), root)

    def loads(self, root: Path) -> None:
        SEAL_MODULE.contract.load_single_version(root, "0.1.1")

    def test_bind_accepts_a_tag_or_main_dispatch_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner_temp = Path(tmp) / "runner"
            runner_temp.mkdir()
            tag_source = Path(tmp) / "tag"
            support.make_single(tag_source, ref="refs/tags/v0.1.1")
            env = support.hosted_env(runner_temp)
            env["GITHUB_REF"] = "refs/tags/v0.1.1"
            source = SEAL_MODULE.contract.load_single_version(tag_source, "0.1.1")
            self.assertEqual(SEAL_MODULE.bind_single_version(env, source, "0.1.1"),
                             {"github_sha": support.NEW_COMMIT,
                              "github_ref": "refs/tags/v0.1.1",
                              "github_run_id": "1234567890",
                              "github_run_attempt": "1"})

            main_source = Path(tmp) / "main"
            support.make_single(main_source, ref="refs/heads/main")
            source = SEAL_MODULE.contract.load_single_version(main_source, "0.1.1")
            main_env = support.hosted_env(runner_temp)
            self.assertEqual(
                SEAL_MODULE.bind_single_version(main_env, source, "0.1.1"),
                {"github_sha": support.NEW_COMMIT,
                 "github_ref": "refs/heads/main",
                 "github_run_id": "1234567890",
                 "github_run_attempt": "1"})

            for label, bad_env, version in (
                ("version", dict(main_env), "0.1.2"),
                ("ref", dict(main_env, GITHUB_REF="refs/tags/v0.1.1"), "0.1.1"),
                ("sha", dict(main_env, GITHUB_SHA="4" * 40), "0.1.1"),
                ("malformed sha", dict(main_env, GITHUB_SHA="main"), "0.1.1"),
            ):
                with self.subTest(label=label), self.assertRaises(
                        SEAL_MODULE.contract.GuardError):
                    SEAL_MODULE.bind_single_version(bad_env, source, version)

    def test_bind_requires_the_exact_run_and_allows_earlier_attempts(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner_temp = Path(tmp) / "runner"
            runner_temp.mkdir()
            root = Path(tmp) / "source"
            support.make_single(root, ref="refs/heads/main")
            env = support.hosted_env(runner_temp)
            source = SEAL_MODULE.contract.load_single_version(root, "0.1.1")
            self.assertEqual(
                SEAL_MODULE.bind_single_version(env, source, "0.1.1")["github_run_id"],
                "1234567890")

            earlier = dict(env, GITHUB_RUN_ATTEMPT="2")
            self.assertEqual(
                SEAL_MODULE.bind_single_version(earlier, source, "0.1.1")
                ["github_run_attempt"], "2")

            bad = {
                "cross-run": dict(env, GITHUB_RUN_ID="9999999999"),
                "missing run": {k: v for k, v in env.items() if k != "GITHUB_RUN_ID"},
                "missing attempt": {k: v for k, v in env.items()
                                    if k != "GITHUB_RUN_ATTEMPT"},
                "non-numeric attempt": dict(env, GITHUB_RUN_ATTEMPT="one"),
            }
            for label, bad_env in bad.items():
                with self.subTest(label=label), self.assertRaises(
                        SEAL_MODULE.contract.GuardError):
                    SEAL_MODULE.bind_single_version(bad_env, source, "0.1.1")

            source["targets"]["x86_64"]["manifest"]["run"]["id"] = "9999999999"
            try:
                with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError,
                                            "cross-run"):
                    SEAL_MODULE.bind_single_version(env, source, "0.1.1")
            finally:
                source["targets"]["x86_64"]["manifest"]["run"]["id"] = "1234567890"

            source["targets"]["arm64"]["manifest"]["run"]["attempt"] = "2"
            try:
                with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError,
                                            "newer than"):
                    SEAL_MODULE.bind_single_version(env, source, "0.1.1")
            finally:
                source["targets"]["arm64"]["manifest"]["run"]["attempt"] = "1"


class SingleExecuteTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        runner_temp = root / "_temp"
        runner_temp.mkdir()
        workspace = root / "workspace"
        workspace.mkdir()
        self.root = root
        self.source = runner_temp / "source"
        self.out = runner_temp / "out"
        self.scratch = runner_temp / "scratch"
        support.make_single(self.source, ref="refs/heads/main")
        self.env = support.hosted_env(runner_temp, workspace=workspace)
        self.enterContext(mock.patch.object(SEAL_MODULE, "HOSTED_RUNNER_TEMP", runner_temp,
                                            create=True))
        self.enterContext(mock.patch.object(SEAL_MODULE, "HOSTED_RUNNER_HOME", root,
                                            create=True))
        self.enterContext(mock.patch.object(pwd, "getpwuid", return_value=SimpleNamespace(
            pw_name="runner", pw_dir=str(root))))
        self.enterContext(mock.patch.object(SEAL_MODULE.platform, "system", return_value="Darwin"))
        native_arch = {"ARM64": "arm64", "X64": "x86_64"}[support.RUNNER_ARCH]
        self.enterContext(mock.patch.object(SEAL_MODULE.platform, "machine",
                                            return_value=native_arch))
        self.native = self.enterContext(mock.patch.object(
            SEAL_MODULE.subprocess, "run",
            side_effect=AssertionError("no native tool may run in these tests")))

    def execute(self):
        with mock.patch.object(SEAL_MODULE.os, "environ", self.env):
            return SEAL_MODULE.execute_single("0.1.1", self.source, self.out, self.scratch)

    def test_refuses_linked_or_tampered_source_before_opening_a_secret(self):
        original = self.source / "arm64"
        moved = self.source.parent / "arm64-moved"
        original.rename(moved)
        original.symlink_to(moved, target_is_directory=True)
        try:
            with mock.patch.object(Path, "open",
                                   side_effect=AssertionError("source file opened")), \
                    self.assertRaises(SEAL_MODULE.contract.GuardError):
                self.execute()
        finally:
            original.unlink()
            moved.rename(original)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_bad_native_result_precedes_every_secret_read_and_directory_write(self):
        class GuardEnv:
            def get(self, name):
                if name.startswith("APPLE_"):
                    raise AssertionError("a secret was looked up before preflight finished")
                return env.get(name)

        env, self.env = self.env, GuardEnv()

        def native(argv, **kwargs):
            if argv[1:3] == ["lipo", "-archs"]:
                return subprocess.CompletedProcess(argv, 9, b"", b"inert failure")
            if argv[0] == SEAL_MODULE.CODESIGN and argv[1] == "-d":
                return subprocess.CompletedProcess(argv, 0, b"", LINKER_SIGNATURE.encode())
            self.fail("unexpected native operation")

        self.native.side_effect = native
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "exit 9"):
            self.execute()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_execute_without_secrets_fails_before_creating_scratch(self):
        with mock.patch.object(SEAL_MODULE, "verify_single_source_executables",
                               return_value=None), \
                self.assertRaisesRegex(SEAL_MODULE.contract.GuardError,
                                       "missing required signing secrets"):
            self.execute()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_refuses_a_version_pin_mismatch_before_reading_secrets(self):
        with mock.patch.object(SEAL_MODULE, "verify_single_source_executables",
                               return_value=None), \
                self.assertRaises(SEAL_MODULE.contract.GuardError):
            with mock.patch.object(SEAL_MODULE.os, "environ", self.env):
                SEAL_MODULE.execute_single("0.1.2", self.source, self.out, self.scratch)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def stub_sealing_tools(self, *, delete_exit=0):
        self.env.update(APPLE_CERTIFICATE="aW5lcnQ=",
                        APPLE_CERTIFICATE_PASSWORD="inert-password",
                        APPLE_API_KEY_P8="aW5lcnQ=",
                        APPLE_API_KEY_ID="inert-key-id",
                        APPLE_API_ISSUER="inert-issuer",
                        HOME="/inert/external/home",
                        TMPDIR="/inert/external/temp")
        self.stdout = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.search = ["/inert/login.keychain-db"]
        self.default_checks = 0
        self.signs = []
        self.out_seen = []
        self.staging_seen = []

        def native(argv, *, env, **kwargs):
            self.out_seen.append(self.out.exists())
            self.assertEqual(env["HOME"], str(self.scratch.parent.parent))
            self.assertEqual(env["TMPDIR"], str(self.scratch))
            self.assertFalse(any(key.startswith("APPLE_") for key in env))
            tool, verb = argv[:2]
            status, stdout, stderr = 0, b"", b""
            if tool == SEAL_MODULE.SECURITY:
                if verb == "list-keychains":
                    if "-s" in argv:
                        self.search = argv[5:]
                    else:
                        stdout = "".join(f'"{item}"\n' for item in self.search).encode()
                elif verb == "default-keychain":
                    self.default_checks += 1
                    stdout = b'"/inert/login.keychain-db"\n'
                elif verb == "create-keychain":
                    Path(argv[-1]).write_bytes(b"inert keychain file")
                elif verb == "delete-keychain":
                    status = delete_exit
                elif verb == "find-identity":
                    stdout = f'  1) {"0" * 40} "{FULL_IDENTITY}"\n'.encode()
                elif verb == "find-certificate":
                    stdout = PEM
                elif verb not in {"set-keychain-settings", "unlock-keychain", "import",
                                  "set-key-partition-list"}:
                    self.fail("unexpected security operation")
            elif tool == SEAL_MODULE.OPENSSL:
                stdout = SUBJECT.encode()
            elif tool == SEAL_MODULE.CODESIGN:
                if verb == "--force":
                    self.signs.append(self.stdout.getvalue())
                elif verb == "-d":
                    stderr = b"Identifier=ai.alloto.desktop\n"
            elif tool == SEAL_MODULE.DITTO and verb != "-c":
                staging = Path(argv[-1]).parent.parent
                if staging.parent == self.out.parent:
                    self.staging_seen.append(staging)
                shutil.copytree(argv[-2], argv[-1])
            elif tool == SEAL_MODULE.HDIUTIL:
                stage = Path(argv[argv.index("-srcfolder") + 1])
                self.assertEqual({entry.name for entry in stage.iterdir()},
                                 {"Alloto.app", "Applications"})
                self.assertEqual(os.readlink(stage / "Applications"), "/Applications")
                Path(argv[-1]).write_bytes(b"inert dmg")
            elif tool == SEAL_MODULE.TAR:
                Path(argv[2]).write_bytes(b"inert archive")
            elif tool == SEAL_MODULE.XCRUN and verb == "notarytool":
                stdout = b'{"status":"Accepted"}'
            return subprocess.CompletedProcess(argv, status, stdout, stderr)

        self.native.side_effect = native
        self.enterContext(mock.patch.object(SEAL_MODULE, "verify_single_source_executables",
                                            return_value=None))

    def assert_staging_gone(self):
        self.assertTrue(self.staging_seen)
        for path in self.staging_seen:
            self.assertFalse(path.exists())
            self.assertFalse(path.is_symlink())

    def test_cleanup_failure_discards_the_signed_staging_and_final_path(self):
        self.stub_sealing_tools(delete_exit=1)
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "could not delete"):
            self.execute()
        self.assertEqual(len(self.signs), 4)  # two apps + two DMGs, no probes
        self.assertEqual(self.search, ["/inert/login.keychain-db"])
        self.assertEqual(self.default_checks, 2)
        self.assertFalse(self.scratch.exists())
        self.assert_staging_gone()
        self.assertFalse(self.out.exists())

    def test_concurrent_staging_is_not_deleted_when_this_run_fails(self):
        self.stub_sealing_tools(delete_exit=1)
        other = self.out.with_suffix(".sealed")
        marker = other / "other-run"
        mkdir = Path.mkdir

        def concurrent_mkdir(path, *args, **kwargs):
            if path == self.scratch:
                mkdir(other, mode=0o700)
                marker.write_text("owned by another run", encoding="utf-8")
            return mkdir(path, *args, **kwargs)

        with mock.patch.object(Path, "mkdir", concurrent_mkdir):
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                self.execute()
        self.assertTrue(marker.is_file(), "another run's staging was removed")
        self.assert_staging_gone()
        self.assertFalse(self.out.exists())

    def test_partial_notarization_removes_the_signed_staging(self):
        self.stub_sealing_tools()
        real = SEAL_MODULE.notarize
        calls = {"count": 0}

        def fail_second(runner, artifact, key, key_id, issuer):
            calls["count"] += 1
            if calls["count"] == 2:
                raise SEAL_MODULE.contract.GuardError("notarization was not accepted")
            return real(runner, artifact, key, key_id, issuer)

        with mock.patch.object(SEAL_MODULE, "notarize", side_effect=fail_second):
            with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "notarization"):
                self.execute()
        self.assertEqual(calls["count"], 2)
        self.assert_staging_gone()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())
        self.assertEqual(list(self.root.rglob("sealed-manifest.json")), [])
        output = self.stdout.getvalue()
        self.assertNotIn("::add-mask::", output)
        for token in (SUBJECT, FULL_IDENTITY, "Invented, Inc", TEAM):
            self.assertNotIn(token, output)

    def test_second_manifest_failure_removes_the_signed_staging(self):
        self.stub_sealing_tools()
        real = SEAL_MODULE._write_sealed_manifest

        def fail_second(out_dir, document):
            if Path(out_dir).name == "x86_64":
                raise SEAL_MODULE.contract.GuardError("could not write the second manifest")
            return real(out_dir, document)

        with mock.patch.object(SEAL_MODULE, "_write_sealed_manifest",
                               side_effect=fail_second):
            with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "second manifest"):
                self.execute()
        self.assert_staging_gone()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())
        self.assertEqual(list(self.root.rglob("sealed-manifest.json")), [])

    def test_publish_failure_removes_the_signed_staging(self):
        self.stub_sealing_tools()
        real = SEAL_MODULE.os.replace

        def fail_publish(source, destination):
            if Path(destination) == self.out:
                raise OSError("inert")
            return real(source, destination)

        with mock.patch.object(SEAL_MODULE.os, "replace", side_effect=fail_publish):
            with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "publish"):
                self.execute()
        self.assert_staging_gone()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_success_seals_both_targets_with_separate_provenance(self):
        self.stub_sealing_tools()
        replace = SEAL_MODULE.os.replace

        def observe_publish(source, destination):
            if destination == self.out:
                self.assertFalse(self.out.exists())
                self.assertFalse(self.scratch.exists())
                for arch in ("arm64", "x86_64"):
                    self.assertTrue((source / arch / "sealed-manifest.json").is_file())
            return replace(source, destination)

        with mock.patch.object(SEAL_MODULE.os, "replace", side_effect=observe_publish):
            documents = self.execute()
        self.assertEqual(set(documents), set(SEAL_MODULE.contract.SINGLE_TARGETS))
        self.assertEqual(self.search, ["/inert/login.keychain-db"])
        self.assertFalse(self.scratch.exists())
        self.assert_staging_gone()
        # Nothing reached the final --out before the atomic publish.
        self.assertFalse(any(self.out_seen))
        self.assertEqual(len(set(self.staging_seen)), 1)
        self.assertEqual(self.staging_seen[0].parent, self.out.parent)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        self.assertEqual({entry.name for entry in self.out.iterdir()},
                         set(SEAL_MODULE.contract.SINGLE_TARGETS))

        # Identity is redacted purely in memory: no raw add-mask or values.
        output = self.stdout.getvalue()
        self.assertNotIn("::add-mask::", output)
        for token in (SUBJECT, r"O=Invented\, Inc/Division", "Invented, Inc/Division",
                      FULL_IDENTITY, "Invented, Inc", TEAM):
            self.assertNotIn(token, output)
            self.assertNotIn(token, self.signs[0])

        for arch in SEAL_MODULE.contract.SINGLE_TARGETS:
            with self.subTest(arch=arch):
                arch_out = self.out / arch
                document = documents[arch]
                self.assertEqual(document["schema"],
                                 SEAL_MODULE.contract.SINGLE_SEALED_SCHEMA)
                self.assertEqual(document["arch"], arch)
                self.assertEqual(document["version"], "0.1.1")
                self.assertTrue(document["identity_masked"])
                self.assertTrue(document["app_notarized_and_stapled"])
                self.assertEqual(document["source"]["ref"], "refs/heads/main")
                self.assertEqual(document["source"]["sha"], support.NEW_COMMIT)
                self.assertEqual(document["source"]["run"]["arch"], arch)
                self.assertEqual(document["source"]["producer"]["arch"], arch)
                self.assertEqual(document["provenance"]["github_ref"],
                                 "refs/heads/main")
                self.assertEqual(document["provenance"]["github_run_id"],
                                 "1234567890")
                self.assertEqual(document["provenance"]["github_run_attempt"], "1")
                self.assertEqual(document["provenance"]["native_arch"],
                                 SEAL_MODULE.hosted_platform(self.env)["arch"])
                self.assertEqual(
                    document["source_manifest_sha256"],
                    SEAL_MODULE.contract.digest_file(
                        self.source / arch / "source-manifest.json"))
                tag = SEAL_MODULE.contract.ARCH_TAG[arch]
                self.assertEqual(document["dmg"], f"Alloto_0.1.1_{tag}.dmg")
                self.assertEqual(document["archive"],
                                 f"Alloto_0.1.1_{tag}.app.tar.gz")
                dmg = arch_out / document["dmg"]
                archive = arch_out / document["archive"]
                self.assertEqual(document["dmg_sha256"],
                                 SEAL_MODULE.contract.digest_file(dmg))
                self.assertEqual(document["dmg_bytes"], dmg.stat().st_size)
                self.assertEqual(document["archive_sha256"],
                                 SEAL_MODULE.contract.digest_file(archive))
                self.assertEqual(document["archive_bytes"], archive.stat().st_size)
                executable = arch_out / "Alloto.app" / "Contents" / "MacOS" / \
                    SEAL_MODULE.contract.EXECUTABLE_NAME
                self.assertEqual(document["app_executable_sha256"],
                                 SEAL_MODULE.contract.digest_file(executable))
                sealed = json.loads((arch_out / "sealed-manifest.json").read_text())
                self.assertEqual(sealed, document)
                dumped = json.dumps(sealed)
                for secret in (SUBJECT, FULL_IDENTITY, "Invented, Inc", TEAM,
                               "inert-issuer", "inert-key-id"):
                    self.assertNotIn(secret, dumped)

    def test_success_binds_the_manifest_bytes_read_by_preflight(self):
        self.stub_sealing_tools()
        manifest = self.source / "arm64" / "source-manifest.json"
        digest = SEAL_MODULE.contract.digest_file(manifest)
        native = self.native.side_effect

        def mutate_after_preflight(argv, **kwargs):
            if argv[1] == "create-keychain":
                with manifest.open("ab") as stream:
                    stream.write(b"\n")
            return native(argv, **kwargs)

        self.native.side_effect = mutate_after_preflight
        documents = self.execute()
        self.assertEqual(documents["arm64"]["source_manifest_sha256"], digest)

    def run_cli(self) -> int:
        return SEAL_MODULE.main([
            "--single-version", "0.1.1", "--source", str(self.source),
            "--out", str(self.out), "--scratch", str(self.scratch), "--execute",
        ])

    def capture_cli(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(SEAL_MODULE.os, "environ", self.env), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = self.run_cli()
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_summary_never_emits_identity_or_add_mask(self):
        self.stub_sealing_tools()
        other = self.out.with_suffix(".sealed")
        other.mkdir()
        code, stdout, stderr = self.capture_cli()
        self.assertEqual(code, 0, stderr)
        self.assertTrue(other.is_dir())
        text = stdout + stderr
        self.assertNotIn("::add-mask::", text)
        for token in (SUBJECT, FULL_IDENTITY, "Invented, Inc", TEAM):
            self.assertNotIn(token, text)
        for arch in ("arm64", "x86_64"):
            self.assertTrue((self.out / arch / "sealed-manifest.json").is_file())

    def test_cli_failure_message_is_scrubbed_in_memory(self):
        self.stub_sealing_tools()

        def boom(runner, identity, keychain, app):
            raise SEAL_MODULE.contract.GuardError(
                f"injected {identity.full} {identity.name} {identity.team} {SUBJECT}")

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(SEAL_MODULE, "sign_app", side_effect=boom), \
                mock.patch.object(SEAL_MODULE.os, "environ", self.env), \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = self.run_cli()
        self.assertEqual(code, 2)
        text = stdout.getvalue() + stderr.getvalue()
        self.assertIn("<redacted>", text)
        self.assertNotIn("::add-mask::", text)
        for token in (SUBJECT, FULL_IDENTITY, "Invented, Inc", TEAM):
            self.assertNotIn(token, text)
        self.assertFalse(self.out.exists())
        self.assert_staging_gone()
        self.assertFalse(self.scratch.exists())

    def assert_private_cli_failure(self, code, stdout, stderr):
        self.assertEqual(code, 2)
        self.assertTrue(stderr.startswith("FAIL: "), stderr)
        self.assertEqual(len(stderr.splitlines()), 1)
        self.assertLess(len(stderr), 200)
        for token in ("Traceback", str(self.root), TEAM, FULL_IDENTITY):
            self.assertNotIn(token, stdout + stderr)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_cli_manifest_os_error_hides_raw_path_and_removes_staging(self):
        self.out = self.out.parent / TEAM / "out"
        self.out.parent.mkdir()
        self.stub_sealing_tools()
        write_text = Path.write_text

        def fail_second(path, *args, **kwargs):
            if path.parent.name == "x86_64" and path.name == "sealed-manifest.json.tmp":
                raise OSError(errno.EACCES, "inert write error", str(path))
            return write_text(path, *args, **kwargs)

        with mock.patch.object(Path, "write_text", fail_second):
            self.assert_private_cli_failure(*self.capture_cli())
        self.assert_staging_gone()

    def test_cli_unexpected_preflight_error_hides_raw_message(self):
        error = RuntimeError(f"inert: {self.root / TEAM}")
        with mock.patch.object(SEAL_MODULE.contract, "load_single_version", side_effect=error):
            self.assert_private_cli_failure(*self.capture_cli())

    def test_cli_reports_staging_left_behind_even_if_rmtree_returns(self):
        self.stub_sealing_tools(delete_exit=1)
        rmtree = shutil.rmtree

        def leave_staging(path, *args, **kwargs):
            if Path(path) not in self.staging_seen:
                return rmtree(path, *args, **kwargs)

        with mock.patch.object(shutil, "rmtree", side_effect=leave_staging):
            code, stdout, stderr = self.capture_cli()
        self.assert_private_cli_failure(code, stdout, stderr)
        self.assertIn("staging", stderr)
        self.assertTrue(self.staging_seen[0].is_dir())


class SingleCliTests(unittest.TestCase):
    def test_single_version_requires_execute_and_refuses_plan_or_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_single(source)
            for mode in ("--plan", "--verify-source"):
                with self.subTest(mode=mode):
                    result = run_seal("--single-version", "0.1.1",
                                      "--source", str(source), mode)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("--execute-only", result.stderr)
                    self.assertNotIn("FAIL: --execute-only", result.stdout)
            result = run_seal("--single-version", "0.1.1", "--source", str(source),
                              "--out", str(Path(tmp) / "out"),
                              "--scratch", str(Path(tmp) / "scratch"))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("required", result.stderr.lower())

    def test_legacy_pair_mode_still_needs_the_pair_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_single(source)
            for mode in (("--plan",), ("--verify-source",)):
                with self.subTest(mode=mode):
                    result = run_seal(*mode, "--source", str(source))
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("FAIL:", result.stderr)


if __name__ == "__main__":
    unittest.main()
