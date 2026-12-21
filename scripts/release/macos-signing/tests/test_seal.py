"""Inert tests for seal.py.

No signing, notarization, Keychain, network, compiler, or secret is touched.
Only the pure identity/masking/validation logic, the masked plan, and the
guarded failure paths run here.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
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

    def test_subject_components_cover_both_openssl_forms(self):
        comma = SEAL_MODULE.subject_components(
            "subject=UID=ABC, CN=Alloto Corp, OU=AB12CD34EF, O=Alloto, C=US")
        slash = SEAL_MODULE.subject_components(
            "subject= /UID=ABC/CN=Alloto Corp/OU=AB12CD34EF/O=Alloto/C=US")
        for values in (comma, slash):
            self.assertIn("CN=Alloto Corp", values)
            self.assertIn("Alloto Corp", values)
            self.assertIn("OU=AB12CD34EF", values)
            self.assertIn("AB12CD34EF", values)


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
                {"github_sha": support.NEW_COMMIT})
            for name, value in (("GITHUB_RUN_ID", "999"),
                                ("GITHUB_RUN_ATTEMPT", "2"),
                                ("GITHUB_SHA", "4" * 40)):
                with self.subTest(name=name):
                    bad = dict(env)
                    bad[name] = value
                    with self.assertRaises(SEAL_MODULE.contract.GuardError):
                        SEAL_MODULE.bind_source_run(bad, manifest, NATIVE_ARCH)

    def test_guard_hosted_path_confines_temp_and_rejects_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_temp = root / "runner"
            runner_temp.mkdir()
            workspace = runner_temp / "workspace"
            workspace.mkdir()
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


class FakeRunner:
    def __init__(self, *, lipo: str = "arm64\n",
                 signature: str = "Signature=adhoc\nTeamIdentifier=not set\n"):
        self.lipo = lipo
        self.signature = signature
        self.calls: list[list[str]] = []

    def capture_stdout(self, argv, **kwargs):
        self.calls.append([str(item) for item in argv])
        return self.lipo

    def run(self, argv, **kwargs):
        self.calls.append([str(item) for item in argv])
        return subprocess.CompletedProcess(
            [str(item) for item in argv], 0,
            stdout=self.signature.encode(), stderr=b"")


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
            FakeRunner(signature="code object is not signed at all\n"),
            path, "arm64", "app executable")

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
    def test_execute_without_secrets_fails_before_creating_scratch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_temp = root / "runner"
            runner_temp.mkdir()
            source = runner_temp / "source"
            support.make_source(source, arch=NATIVE_ARCH)
            out = runner_temp / "out"
            scratch = runner_temp / "scratch"
            env = support.hosted_env(runner_temp, workspace=root / "workspace")
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(SEAL_MODULE, "verify_source_executables",
                                      return_value=None), \
                    contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = SEAL_MODULE.main(["--execute", "--source", str(source),
                                         "--out", str(out), "--scratch", str(scratch)])
            self.assertEqual(code, 2)
            self.assertIn("missing required signing secrets", stderr.getvalue())
            self.assertFalse(out.exists())
            self.assertFalse(scratch.exists())

    def test_execute_refuses_local_context_before_reading_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            support.make_source(source, arch=NATIVE_ARCH)
            out = root / "out"
            scratch = root / "scratch"
            env = support.clean_env()
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True), \
                    contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = SEAL_MODULE.main(["--execute", "--source", str(source),
                                         "--out", str(out), "--scratch", str(scratch)])
            self.assertEqual(code, 2)
            self.assertIn("GitHub-hosted", stderr.getvalue())
            self.assertFalse(out.exists())
            self.assertFalse(scratch.exists())

    def test_verify_source_rejects_non_regular(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source, regular=False)
            result = run_seal("--verify-source", "--source", str(source))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular", result.stderr)


if __name__ == "__main__":
    unittest.main()
