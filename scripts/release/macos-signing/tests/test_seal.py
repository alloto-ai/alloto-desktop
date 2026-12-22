"""Inert tests for seal.py.

No signing, notarization, Keychain, network, compiler, or secret is touched.
Only the pure identity/masking/validation logic, the masked plan, and the
guarded failure paths run here.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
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


def load_seal():
    spec = importlib.util.spec_from_file_location("alloto_seal", SEAL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SEAL_MODULE = load_seal()
NATIVE_ARCH = {"ARM64": "arm64", "X64": "x86_64"}[support.RUNNER_ARCH]
LINKER_SIGNATURE = ("CodeDirectory v=20400 size=382 flags=0x20002(adhoc,linker-signed) "
                    "hashes=9+0 location=embedded\nSignature=adhoc\nTeamIdentifier=not set\n")
TEAM = "TEAM123456"
FULL_IDENTITY = f"Developer ID Application: Invented, Inc ({TEAM})"
SUBJECT = rf"subject=C=US,O=Invented\, Inc/Division,OU={TEAM},CN=Developer ID Application: Invented\, Inc ({TEAM})"
PEM = b"-----BEGIN CERTIFICATE-----\naW5lcnQ=\n-----END CERTIFICATE-----\n"


def run_seal(*args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(SEAL), *args],
        capture_output=True, text=True, check=False,
        env=env if env is not None else support.clean_env(),
    )


class IdentityTests(unittest.TestCase):
    def test_parses_exactly_one_developer_id(self):
        text = (
            '  1) ABCD1234 "Developer ID Application: Alloto Corp (AB12CD34EF)"\n'
            '  2) 1111AAAA "Apple Development: Someone Else (ZZ99ZZ99ZZ)"\n'
            "     2 valid identities found\n"
        )
        identities = SEAL_MODULE.parse_identities(text)
        self.assertEqual(len(identities), 1)
        identity = identities[0]
        self.assertEqual(identity.name, "Alloto Corp")
        self.assertEqual(identity.team, "AB12CD34EF")
        self.assertEqual(identity.full, "Developer ID Application: Alloto Corp (AB12CD34EF)")

    def test_parses_two_developer_ids_for_ambiguity(self):
        text = (
            '"Developer ID Application: A (AAAAAAAAAA)"\n'
            '"Developer ID Application: B (BBBBBBBBBB)"\n'
        )
        self.assertEqual(len(SEAL_MODULE.parse_identities(text)), 2)

    def test_sensitive_tokens_order_is_subject_then_name_full_team(self):
        identity = SEAL_MODULE.DeveloperIdentity(
            full="Developer ID Application: Name (TEAM123456)",
            name="Name",
            team="TEAM123456",
        )
        tokens = SEAL_MODULE.sensitive_tokens(identity, "subject=CN=Name")
        self.assertEqual(tokens[0], "subject=CN=Name")
        # Subject components are masked too, then the parsed identity/team.
        self.assertEqual(tokens[1], "CN=Name")
        self.assertIn("Name", tokens)
        self.assertIn(identity.full, tokens)
        self.assertIn(identity.team, tokens)

    def test_subject_components_preserve_escaped_punctuation_and_split_rdns(self):
        values = SEAL_MODULE.subject_components(r"subject=O=A\, B/Dept+UID=A\+B,OU=TEAM123456")
        self.assertEqual(values, [("O", r"A\, B/Dept", "A, B/Dept"),
                                  ("UID", r"A\+B", "A+B"), ("OU", TEAM, TEAM)])

    def test_subject_extraction_refuses_failed_empty_ambiguous_or_wrong_results(self):
        identity = SEAL_MODULE.DeveloperIdentity(FULL_IDENTITY, "Invented, Inc", TEAM)
        for certificate, cert_code, subject, subject_code in (
            (PEM, 1, SUBJECT, 0), (b"", 0, SUBJECT, 0), (PEM * 2, 0, SUBJECT, 0),
            (PEM, 0, SUBJECT, 1), (PEM, 0, "", 0), (PEM, 0, "subject=", 0),
            (PEM, 0, SUBJECT.replace(f"OU={TEAM}", "OU=WRONG"), 0),
        ):
            with self.subTest(cert_code=cert_code, subject_code=subject_code, subject=subject):
                runner = mock.Mock()
                runner.run.side_effect = [
                    subprocess.CompletedProcess([], cert_code, certificate, b"private tool tail"),
                    subprocess.CompletedProcess([], subject_code, subject.encode(), b"private tool tail"),
                ]
                with self.assertRaises(SEAL_MODULE.contract.GuardError) as caught:
                    SEAL_MODULE.discover_subject(runner, Path("/inert/keychain"), identity)
                self.assertNotIn("Invented", str(caught.exception))
                self.assertNotIn("private tool tail", str(caught.exception))


class MaskingTests(unittest.TestCase):
    def test_masks_come_first_and_then_redact(self):
        stream = io.StringIO()
        logger = SEAL_MODULE.Logger(stream=stream)
        identity = SEAL_MODULE.DeveloperIdentity(
            full="Developer ID Application: Sensitive Name (TEAM123456)",
            name="Sensitive Name",
            team="TEAM123456",
        )
        tokens = SEAL_MODULE.sensitive_tokens(identity, "subject=CN=Sensitive Name")
        for token in tokens:
            logger.add_mask(token)
        logger.info(f"signing as {identity.full} for team {identity.team} "
                    f"name {identity.name} subject subject=CN=Sensitive Name")

        lines = stream.getvalue().splitlines()
        mask_lines = [line for line in lines if line.startswith("::add-mask::")]
        info_lines = [line for line in lines if not line.startswith("::add-mask::")]
        self.assertEqual(len(mask_lines), 5)  # subject + CN pair + name + full + team
        # Every mask precedes the first sensitive info line.
        first_info = next(index for index, line in enumerate(lines)
                          if not line.startswith("::add-mask::"))
        self.assertTrue(all(index < first_info for index, line in enumerate(lines)
                            if line.startswith("::add-mask::")))
        self.assertEqual(len(info_lines), 1)
        for secret in ("Sensitive Name", "TEAM123456", identity.full, "CN=Sensitive Name"):
            self.assertNotIn(secret, info_lines[0])
        self.assertIn("<redacted>", info_lines[0])


class EnvAndDecodeTests(unittest.TestCase):
    def _full_env(self):
        return {
            "APPLE_CERTIFICATE": "ZmFrZQ==",
            "APPLE_CERTIFICATE_PASSWORD": "pw",
            "APPLE_API_KEY_P8": "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----",
            "APPLE_API_KEY_ID": "KEYID",
            "APPLE_API_ISSUER": "issuer-uuid",
        }

    def test_validate_env_requires_each_secret(self):
        for name in SEAL_MODULE.contract.SECRET_ENV:
            with self.subTest(name=name):
                env = self._full_env()
                env.pop(name)
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    SEAL_MODULE.validate_env(env)

    def test_validate_env_accepts_exact_scope_and_refuses_build_env(self):
        self.assertEqual(set(SEAL_MODULE.validate_env(self._full_env())),
                         set(SEAL_MODULE.contract.SECRET_ENV))
        env = self._full_env()
        env["CARGO_BUILD_TARGET"] = "x86_64-apple-darwin"
        with self.assertRaises(SEAL_MODULE.contract.GuardError):
            SEAL_MODULE.validate_env(env)

    def test_forbidden_build_env_is_refused_without_inspecting_apple_env(self):
        def lookup(name):
            self.assertFalse(name.startswith("APPLE_"))
            return "inert" if name == "CARGO_BUILD_TARGET" else None

        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "CARGO_BUILD_TARGET"):
            SEAL_MODULE.validate_env(SimpleNamespace(get=lookup))

    def test_decode_helpers(self):
        self.assertEqual(SEAL_MODULE.decode_certificate("ZmFrZQ=="), b"fake")
        with self.assertRaises(SEAL_MODULE.contract.GuardError):
            SEAL_MODULE.decode_certificate("not base64!!")
        pem = "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"
        self.assertIn(b"BEGIN PRIVATE KEY", SEAL_MODULE.decode_private_key(pem))
        self.assertEqual(SEAL_MODULE.decode_private_key("ZmFrZQ=="), b"fake")

    def test_runner_refuses_untrusted_tool(self):
        runner = SEAL_MODULE.Runner(SEAL_MODULE.Logger(stream=io.StringIO()))
        with self.assertRaises(SEAL_MODULE.contract.GuardError):
            runner.run(["/bin/sh", "-c", "true"])


class PlanTests(unittest.TestCase):
    def test_verify_source_rejects_non_regular(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source, regular=False)
            result = run_seal("--verify-source", "--source", str(source))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular", result.stderr)

    def test_plan_puts_masks_first_and_uses_keychain_test_probe_identifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source)
            result = run_seal("--plan", "--source", str(source))
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()

            mask_indices = [index for index, line in enumerate(lines)
                            if line.startswith("::add-mask::")]
            self.assertEqual(len(mask_indices), 4)
            first_step = next(index for index, line in enumerate(lines)
                              if line.startswith("RUN "))
            self.assertTrue(all(index < first_step for index in mask_indices))

            for line in lines:
                if line.startswith("RUN /usr/bin/codesign --force"):
                    # codesign is verb-noun: --sign must precede --options/--timestamp.
                    for later in ("--options", "--timestamp"):
                        if later in line:
                            self.assertLess(line.index("--sign"), line.index(later), line)
                if "--identifier" in line:
                    self.assertIn("ai.alloto.desktop.keychain-test", line)
                    self.assertNotIn("--identifier ai.alloto.desktop ", line)
                    # The probe owner's recipe forbids hardening/entitlement extras.
                    for forbidden in ("--options", "--timestamp", "--deep", "--entitlements"):
                        self.assertNotIn(forbidden, line)
            joined = "\n".join(lines)
            self.assertIn("ai.alloto.desktop.keychain-test", joined)
            self.assertIn("notarytool submit", joined)
            self.assertGreaterEqual(joined.count("notarytool submit"), 4)  # 2 apps + 2 dmgs
            self.assertIn("delete-keychain", joined)

    def test_plan_has_no_forbidden_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source)
            result = run_seal("--plan", "--source", str(source))
            self.assertEqual(result.returncode, 0, result.stderr)
            for line in result.stdout.splitlines():
                if not line.startswith("RUN "):
                    continue
                for forbidden in ("spctl", "sudo", "default-keychain -s",
                                   "set-search-list", "swiftc", "cargo ", "xattr",
                                   "rm -rf", "curl", "xcodebuild"):
                    self.assertNotIn(forbidden, line)

    def test_plan_uses_the_sealed_runner_x64_suffix_and_keeps_x86_64_native(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            document = support.make_source(source, arch="x86_64")
            result = run_seal("--plan", "--source", str(source))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(document["run"]["arch"], "x86_64")
            self.assertIn("(x86_64)", result.stdout)
            self.assertIn("Alloto_0.1.1_x64.dmg", result.stdout)
            self.assertIn("Alloto_0.1.1_x64.app.tar.gz", result.stdout)
            self.assertNotIn("Alloto_0.1.1_x86_64", result.stdout)

    def test_plan_requires_a_regular_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source, test_endpoint=True)
            result = run_seal("--plan", "--source", str(source))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("test-endpoint", result.stderr)


class HostedGuardTests(unittest.TestCase):
    def test_build_child_env_strips_parent_secrets_and_fixes_path(self):
        child = SEAL_MODULE.build_child_env({
            "APPLE_CERTIFICATE": "secret",
            "APPLE_API_KEY_ID": "key",
            "GITHUB_TOKEN": "token",
            "CARGO_PACKAGER_SIGN_PRIVATE_KEY": "signing",
            "PATH": "/tmp/attacker",
            "HOME": "/Users/example",
            "TMPDIR": "/tmp/example",
        })
        for name in ("APPLE_CERTIFICATE", "APPLE_API_KEY_ID", "GITHUB_TOKEN",
                     "CARGO_PACKAGER_SIGN_PRIVATE_KEY"):
            self.assertNotIn(name, child)
        self.assertEqual(child["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin")
        self.assertEqual(child["HOME"], "/Users/example")
        self.assertEqual(child["TMPDIR"], "/tmp/example")

    def test_runner_never_emits_raw_tool_output(self):
        logger = SEAL_MODULE.Logger(stream=io.StringIO())
        runner = SEAL_MODULE.Runner(logger, SEAL_MODULE.build_child_env({}))
        completed = subprocess.CompletedProcess(
            ["/usr/bin/security"], 1,
            stdout=b"Developer ID Application: Secret Name (AB12CD34EF)",
            stderr=b"secret tail")
        with mock.patch.object(SEAL_MODULE.subprocess, "run", return_value=completed) as run:
            with self.assertRaises(SEAL_MODULE.contract.GuardError) as caught:
                runner.run([SEAL_MODULE.SECURITY, "find-identity"], label="find-identity")
        message = str(caught.exception)
        self.assertNotIn("Secret Name", message)
        self.assertNotIn("secret tail", message)
        self.assertNotIn("AB12CD34EF", message)
        # The child received the explicit minimal environment, not os.environ.
        passed_env = run.call_args.kwargs["env"]
        self.assertEqual(passed_env["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin")

    def test_hosted_platform_requires_every_positive_marker(self):
        arch = NATIVE_ARCH
        base = support.hosted_env(Path("/tmp"))
        with mock.patch.object(SEAL_MODULE.platform, "system", return_value="Darwin"), \
                mock.patch.object(SEAL_MODULE.platform, "machine", return_value=arch):
            self.assertEqual(SEAL_MODULE.hosted_platform(base)["arch"], arch)
        for name, replacement in (
            ("GITHUB_ACTIONS", None),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("RUNNER_OS", "Linux"),
            ("GITHUB_REPOSITORY", "someone/else"),
            ("RUNNER_ARCH", "SPARC"),
        ):
            with self.subTest(name=name):
                env = dict(base)
                if replacement is None:
                    env.pop(name, None)
                else:
                    env[name] = replacement
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    SEAL_MODULE.hosted_platform(env)

    def test_hosted_platform_refuses_a_tart_guest_marker(self):
        env = support.hosted_env(Path("/tmp"))
        env[SEAL_MODULE.TART_MARKER] = "1"
        with self.assertRaises(SEAL_MODULE.contract.GuardError) as caught:
            SEAL_MODULE.hosted_platform(env)
        self.assertIn("Tart", str(caught.exception))

    def test_bind_source_run_binds_repository_run_attempt_and_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner_temp = Path(tmp) / "runner"
            runner_temp.mkdir()
            source = runner_temp / "source"
            manifest = support.make_source(source, arch=NATIVE_ARCH)
            env = support.hosted_env(runner_temp)
            self.assertEqual(
                SEAL_MODULE.bind_source_run(env, manifest, NATIVE_ARCH),
                {"github_sha": support.NEW_COMMIT, "github_ref": "refs/heads/main"})
            for name, value in (("GITHUB_RUN_ID", "999"),
                                ("GITHUB_RUN_ATTEMPT", "2"),
                                ("GITHUB_SHA", "4" * 40),
                                ("GITHUB_REF", "refs/heads/other"),
                                ("GITHUB_REF", "")):
                with self.subTest(name=name):
                    bad = dict(env)
                    bad[name] = value
                    with self.assertRaises(SEAL_MODULE.contract.GuardError):
                        SEAL_MODULE.bind_source_run(bad, manifest, NATIVE_ARCH)

    def test_guard_hosted_path_confines_temp_and_rejects_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            runner_temp = root / "_temp"
            runner_temp.mkdir()
            workspace = root / "workspace"
            workspace.mkdir()
            self.enterContext(mock.patch.object(SEAL_MODULE, "HOSTED_RUNNER_TEMP", runner_temp,
                                                create=True))
            env = support.hosted_env(runner_temp, workspace=workspace)
            fresh = runner_temp / "scratch"
            self.assertEqual(
                SEAL_MODULE.guard_hosted_path(fresh, env, "--scratch",
                                              must_exist=False, must_not_exist=True),
                fresh.resolve())
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.guard_hosted_path(root / "outside", env, "--out",
                                              must_exist=False, must_not_exist=True)
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.guard_hosted_path(workspace / "inside", env, "--out",
                                              must_exist=False, must_not_exist=True)
            fresh.mkdir()
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.guard_hosted_path(fresh, env, "--scratch",
                                              must_exist=False, must_not_exist=True)
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            (runner_temp / "link").symlink_to(fresh, target_is_directory=True)
            for key, value in (("RUNNER_TEMP", str(workspace)),
                               ("RUNNER_TEMP", str(alias / "_temp")),
                               ("GITHUB_WORKSPACE", ""),
                               ("GITHUB_WORKSPACE", "relative"),
                               ("GITHUB_WORKSPACE", str(alias / "workspace")),
                               ("GITHUB_WORKSPACE", str(runner_temp))):
                with self.subTest(key=key, value=value):
                    bad = dict(env, **{key: value})
                    with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, key):
                        SEAL_MODULE.guard_hosted_path(
                            fresh, bad, "--out", must_exist=True, must_not_exist=False)
            with self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.guard_hosted_path(runner_temp / "link" / "out", env, "--out",
                                              must_exist=False, must_not_exist=True)


class FakeRunner:
    def __init__(self, *, lipo: str = "arm64\n",
                 signature: str | None = LINKER_SIGNATURE, returncode: int = 0):
        self.lipo = lipo
        self.signature = signature
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def capture_stdout(self, argv, **kwargs):
        self.calls.append([str(item) for item in argv])
        return self.lipo

    def run(self, argv, **kwargs):
        self.calls.append([str(item) for item in argv])
        text = self.signature if self.signature is not None else f"{argv[-1]}: code object is not signed at all\n"
        return subprocess.CompletedProcess(argv, self.returncode, stdout=b"", stderr=text.encode())


class RegularExecutableTests(unittest.TestCase):
    def _write(self, payload: bytes) -> Path:
        handle = tempfile.NamedTemporaryFile(delete=False)
        handle.write(payload)
        handle.close()
        self.addCleanup(lambda: Path(handle.name).unlink(missing_ok=True))
        return Path(handle.name)

    def test_accepts_unsigned_or_linker_adhoc_native_input(self):
        path = self._write(support.MACHO_ARM64)
        SEAL_MODULE.verify_regular_executable(
            FakeRunner(), path, "arm64", "app executable")
        SEAL_MODULE.verify_regular_executable(
            FakeRunner(signature=None, returncode=1),
            path, "arm64", "app executable")
        SEAL_MODULE.verify_regular_executable(
            FakeRunner(lipo="x86_64\n", signature=None, returncode=1),
            self._write(support.MACHO_X86_64), "x86_64", "app executable")

    def test_rejects_inconsistent_codesign_status_and_manual_adhoc(self):
        path = self._write(support.MACHO_ARM64)
        for code, text in ((2, None), (0, None), (1, LINKER_SIGNATURE),
                           (1, f"{path}: code object is not signed at all\nother failure\n"),
                           (0, LINKER_SIGNATURE.replace("0x20002(adhoc,linker-signed)", "0x2(adhoc)"))):
            with self.subTest(code=code, text=text), self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.verify_regular_executable(
                    FakeRunner(signature=text, returncode=code), path, "arm64", "app")

    def test_requires_thin_native_mh_execute_even_when_lipo_reports_one_matching_slice(self):
        header = support.MACHO_ARM64
        for payload in (b"not a Mach-O", b"\xca\xfe\xba\xbe" + header[4:],
                        support.MACHO_X86_64, header[:12] + b"\x06\0\0\0" + header[16:]):
            with self.subTest(payload=payload), self.assertRaises(SEAL_MODULE.contract.GuardError):
                SEAL_MODULE.verify_regular_executable(
                    FakeRunner(), self._write(payload), "arm64", "app")

    def test_refuses_exec_header_with_no_load_commands(self):
        header_only = support.MACHO_ARM64[:16] + b"\0" * 16
        with self.assertRaises(SEAL_MODULE.contract.GuardError):
            SEAL_MODULE.verify_regular_executable(
                FakeRunner(), self._write(header_only), "arm64", "app")

    def test_refuses_test_endpoint_marker(self):
        path = self._write(support.MACHO_ARM64 + b"ALLOTO_TEST_ENDPOINT_PORT")
        with self.assertRaises(SEAL_MODULE.contract.GuardError) as caught:
            SEAL_MODULE.verify_regular_executable(FakeRunner(), path, "arm64", "app")
        self.assertIn("test-endpoint", str(caught.exception))

    def test_refuses_non_native_or_universal_macho(self):
        path = self._write(support.MACHO_ARM64)
        for lipo in ("x86_64\n", "arm64\nx86_64\n", "unknown\n"):
            with self.subTest(lipo=lipo):
                with self.assertRaises(SEAL_MODULE.contract.GuardError):
                    SEAL_MODULE.verify_regular_executable(
                        FakeRunner(lipo=lipo), path, "arm64", "app")

    def test_refuses_already_developer_id_signed_input(self):
        path = self._write(support.MACHO_ARM64)
        signed = ("Executable=x\n"
                  "Authority=Developer ID Application: Secret Name (AB12CD34EF)\n"
                  "Authority=Developer ID Certification Authority\n"
                  "TeamIdentifier=AB12CD34EF\n"
                  "Signature=adhoc\n")
        with self.assertRaises(SEAL_MODULE.contract.GuardError) as caught:
            SEAL_MODULE.verify_regular_executable(
                FakeRunner(signature=signed), path, "arm64", "app")
        self.assertIn("non-ad-hoc", str(caught.exception))


class CleanupTests(unittest.TestCase):
    def test_keychain_cleanup_removes_tree_and_sidecars(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "keychain"
            directory.mkdir()
            path = directory / "signing.keychain-db"
            path.write_bytes(b"inert")
            (directory / "signing.keychain-db.sidecar").write_bytes(b"inert")
            prior = ["/Users/example/Library/Keychains/login.keychain-db"]

            class RunnerStub:
                def run(self, argv, **kwargs):
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

                def capture_stdout(self, argv, **kwargs):
                    return '"' + prior[0] + '"\n'

            keychain = SEAL_MODULE.SigningKeychain(
                directory=directory, path=path, password="pw", prior_search=prior)
            problems = keychain.cleanup(RunnerStub())
            self.assertEqual(problems, [])
            self.assertFalse(directory.exists())
            self.assertFalse(path.exists())

    def test_cleanup_still_removes_scratch_when_keychain_cleanup_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp) / "scratch"
            scratch.mkdir()
            (scratch / "certificate.p12").write_bytes(b"inert")
            (scratch / "notary-key.p8").write_bytes(b"inert")
            keychain = mock.Mock()
            keychain.cleanup.side_effect = RuntimeError("boom")

            class RunnerStub:
                def capture_stdout(self, argv, **kwargs):
                    return ""

            problems = SEAL_MODULE._cleanup_sealing(
                RunnerStub(), keychain, None, scratch)
            self.assertIn("could not clean the temporary signing keychain", problems)
            self.assertFalse(scratch.exists())


class GuardedExecuteTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        runner_temp = root / "_temp"
        runner_temp.mkdir()
        workspace = root / "workspace"
        workspace.mkdir()
        self.source, self.out, self.scratch = (runner_temp / part for part in ("source", "out", "scratch"))
        support.make_source(self.source, arch=NATIVE_ARCH)
        self.env = support.hosted_env(runner_temp, workspace=workspace)
        self.enterContext(mock.patch.object(SEAL_MODULE, "HOSTED_RUNNER_TEMP", runner_temp,
                                            create=True))
        self.enterContext(mock.patch.object(SEAL_MODULE, "HOSTED_RUNNER_HOME", root,
                                            create=True))
        self.enterContext(mock.patch.object(pwd, "getpwuid", return_value=SimpleNamespace(
            pw_name="runner", pw_dir=str(root))))
        self.enterContext(mock.patch.object(SEAL_MODULE.platform, "system", return_value="Darwin"))
        self.enterContext(mock.patch.object(SEAL_MODULE.platform, "machine", return_value=NATIVE_ARCH))
        self.native = self.enterContext(mock.patch.object(SEAL_MODULE.subprocess, "run",
            side_effect=AssertionError("no native tool may run in these tests")))

    def execute(self):
        with mock.patch.object(SEAL_MODULE.os, "environ", self.env):
            return SEAL_MODULE.execute(self.source, self.out, self.scratch)

    def test_refuses_linked_source_parents_before_opening_any_source_file(self):
        for name in ("old", "new", "bin"):
            with self.subTest(name=name):
                original = self.source / name
                moved = self.source.parent / name
                original.rename(moved)
                original.symlink_to(moved, target_is_directory=True)
                try:
                    with mock.patch.object(Path, "open", side_effect=AssertionError("source file opened")), \
                            self.assertRaises(SEAL_MODULE.contract.GuardError):
                        self.execute()
                finally:
                    original.unlink()
                    moved.rename(original)

    def test_bad_native_result_precedes_every_secret_read_and_directory_write(self):
        class GuardEnv:
            def __iter__(self):
                raise AssertionError("environment was enumerated")

            def get(self, name):
                if name.startswith("APPLE_"):
                    raise AssertionError("a secret was looked up before preflight finished")
                return env.get(name)

            def __getitem__(self, name):
                return self.get(name)

        env, self.env = self.env, GuardEnv()

        def native(argv, **kwargs):
            self.assertEqual(kwargs["env"]["HOME"], str(self.scratch.parent.parent))
            self.assertEqual(kwargs["env"]["TMPDIR"], str(self.scratch.parent))
            if argv[1:3] == ["lipo", "-archs"]:
                return subprocess.CompletedProcess(argv, 9, NATIVE_ARCH.encode(), b"inert failure")
            if argv[0] == SEAL_MODULE.CODESIGN and argv[1] == "-d":
                return subprocess.CompletedProcess(argv, 0, b"", LINKER_SIGNATURE.encode())
            self.fail("unexpected native operation")

        self.native.side_effect = native
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "exit 9"):
            self.execute()
        self.assertFalse(self.scratch.exists())
        self.assertFalse(self.out.exists())

    def test_execute_without_secrets_fails_before_creating_scratch(self):
        with mock.patch.object(SEAL_MODULE, "verify_source_executables", return_value=None), \
                self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "missing required signing secrets"):
            self.execute()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_execute_refuses_local_context_before_reading_secrets(self):
        self.env = support.clean_env()
        with mock.patch.object(Path, "open", side_effect=AssertionError("source file opened")), \
                self.assertRaises(SEAL_MODULE.contract.GuardError):
            self.execute()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_execute_refuses_non_runner_account_and_output_inside_source(self):
        with mock.patch.object(pwd, "getpwuid", return_value=SimpleNamespace(
                pw_name="not-runner", pw_dir=str(self.scratch.parent.parent))), \
                self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "runner account"):
            self.execute()
        self.out = self.source / "out"
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "inside --source"):
            self.execute()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_case_insensitive_alias_cannot_hide_source_or_workspace_overlap(self):
        runner_temp = self.source.parent
        source_alias = self.source.with_name("SOURCE")
        if not source_alias.exists():
            self.skipTest("filesystem is case sensitive")
        self.out = source_alias / "out"
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "inside --source"):
            self.execute()
        self.out = runner_temp / "out"
        self.env["GITHUB_WORKSPACE"] = str(runner_temp.with_name("_TEMP") / self.source.name)
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "GITHUB_WORKSPACE"):
            self.execute()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def stub_sealing_tools(self, *, delete_exit=0, subject_exit=0):
        self.env.update(APPLE_CERTIFICATE="aW5lcnQ=", APPLE_CERTIFICATE_PASSWORD="inert-password",
                        APPLE_API_KEY_P8="aW5lcnQ=", APPLE_API_KEY_ID="inert-key-id",
                        APPLE_API_ISSUER="inert-issuer", HOME="/inert/external/home",
                        TMPDIR="/inert/external/temp")
        self.stdout = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.search = ["/inert/login.keychain-db"]
        self.default_checks = 0
        self.signs = []

        def native(argv, *, env, **kwargs):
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
                    Path(argv[-1] + "-sidecar").write_bytes(b"inert sidecar")
                elif verb == "delete-keychain":
                    status = delete_exit
                elif verb == "find-identity":
                    stdout = f'  1) {"0" * 40} "{FULL_IDENTITY}"\n  1 valid identities found\n'.encode()
                elif verb == "find-certificate":
                    stdout = PEM
                elif verb not in {"set-keychain-settings", "unlock-keychain", "import", "set-key-partition-list"}:
                    self.fail("unexpected security operation")
            elif tool == SEAL_MODULE.OPENSSL:
                status, stdout = subject_exit, SUBJECT.encode()
            elif tool == SEAL_MODULE.CODESIGN:
                if verb == "--force":
                    self.signs.append(self.stdout.getvalue())
                elif verb == "-d":
                    identifier = ("ai.alloto.desktop" if argv[-1].endswith(".app")
                                  else "ai.alloto.desktop.keychain-test")
                    stderr = f"Identifier={identifier}\n".encode()
            elif tool == SEAL_MODULE.DITTO and verb != "-c":
                shutil.copytree(argv[-2], argv[-1])
            elif tool == SEAL_MODULE.HDIUTIL:
                Path(argv[-1]).write_bytes(b"inert dmg")
            elif tool == SEAL_MODULE.TAR:
                Path(argv[2]).write_bytes(b"inert archive")
            elif tool == SEAL_MODULE.XCRUN and verb == "notarytool":
                stdout = b'{"status":"Accepted"}'
            return subprocess.CompletedProcess(argv, status, stdout, stderr)

        self.native.side_effect = native
        self.enterContext(mock.patch.object(SEAL_MODULE, "verify_source_executables", return_value=None))

    def test_delete_failure_still_restores_and_cleans_without_success_manifest(self):
        self.stub_sealing_tools(delete_exit=1)
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "could not delete"):
            self.execute()
        self.assertEqual(len(self.signs), 6)
        self.assertEqual(self.search, ["/inert/login.keychain-db"])
        self.assertEqual(self.default_checks, 2)
        self.assertFalse(self.scratch.exists())
        self.assertEqual(list(self.out.glob("sealed-manifest.json*")), [])

    def test_subject_failure_stops_before_first_sign_or_identity_claim(self):
        self.stub_sealing_tools(subject_exit=1)
        with self.assertRaisesRegex(SEAL_MODULE.contract.GuardError, "subject"):
            self.execute()
        self.assertEqual(self.signs, [])
        self.assertEqual(self.stdout.getvalue(), "")
        self.assertFalse(self.out.exists())
        self.assertFalse(self.scratch.exists())

    def test_masks_complete_subject_components_and_identity_before_first_sign(self):
        self.stub_sealing_tools()
        self.execute()
        masks = [
            SUBJECT, r"O=Invented\, Inc/Division", "Invented, Inc/Division",
            FULL_IDENTITY, "Invented, Inc", TEAM,
        ]
        for token in masks:
            self.assertIn(f"::add-mask::{token}\n", self.signs[0])
        document = json.loads((self.out / "sealed-manifest.json").read_text())
        self.assertTrue(document["identity_masked"])
        self.assertEqual(document["provenance"]["github_ref"], "refs/heads/main")
        self.assertFalse(self.scratch.exists())

    def test_success_binds_the_manifest_bytes_read_by_preflight(self):
        self.stub_sealing_tools()
        manifest = self.source / "manifest.json"
        digest = SEAL_MODULE.contract.digest_file(manifest)
        native = self.native.side_effect

        def mutate_after_preflight(argv, **kwargs):
            if argv[1] == "create-keychain":
                with manifest.open("ab") as stream:
                    stream.write(b"\n")
            return native(argv, **kwargs)

        self.native.side_effect = mutate_after_preflight
        document = self.execute()
        self.assertEqual(document["source_manifest_sha256"], digest)


if __name__ == "__main__":
    unittest.main()
