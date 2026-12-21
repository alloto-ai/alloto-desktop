"""Inert tests for seal.py.

No signing, notarization, Keychain, network, compiler, or secret is touched.
Only the pure identity/masking/validation logic, the masked plan, and the
guarded failure paths run here.
"""

from __future__ import annotations

import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        self.assertEqual(tokens[1:], ["Name", identity.full, "TEAM123456"])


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
        self.assertEqual(len(mask_lines), 4)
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


class GuardedExecuteTests(unittest.TestCase):
    def test_execute_without_secrets_fails_before_creating_scratch(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            support.make_source(source)
            out = Path(tmp) / "out"
            scratch = Path(tmp) / "scratch"
            result = run_seal("--execute", "--source", str(source),
                              "--out", str(out), "--scratch", str(scratch))
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("missing required signing secrets", result.stderr)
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
