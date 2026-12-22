"""Inert tests for the signed macOS Keychain probe fixture.

Nothing here creates or reads a keychain, signs a binary, or runs the probe.
The source is inspected for the safety properties this fixture promises and
both compile variants are typechecked only. A local run therefore proves
syntax, guards, and redaction, not Developer ID Keychain behavior.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SIGNING_DIR = REPO_ROOT / "scripts" / "release" / "macos-signing"
SOURCE = SIGNING_DIR / "keychain-probe.swift"
DOC = SIGNING_DIR / "README.md"
TEST_IDENTIFIER = "ai.alloto.desktop.keychain-test"


class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SOURCE.read_text(encoding="utf-8")
        # Safety assertions apply to executable code; comments may name the
        # forbidden APIs to explain why they are not used.
        cls.code = "\n".join(line.split("//", 1)[0] for line in cls.text.splitlines())

    def test_two_explicit_compile_variants_are_required(self):
        text = self.text
        self.assertIn("#if PROBE_OLD", text)
        self.assertIn("#elseif PROBE_NEW", text)
        self.assertIn("#error(", text)
        self.assertIn("let probeRole", text)

    def test_explicit_add_has_no_default_keychain_fallback(self):
        """SecKeychainAddGenericPassword falls back to the default keychain in
        Apple's source when the supplied keychain is absent. The writer must
        use the explicit no-default add path instead.
        """
        code = self.code
        self.assertIn('@_silgen_name("SecKeychainItemAddNoUI")', code)
        self.assertIn('@_silgen_name("SecKeychainItemCreateNew")', code)
        self.assertIn("secKeychainItemAddNoUI(", code)
        for forbidden in (
            "SecKeychainAddGenericPassword",
            "SecKeychainItemCreateFromContent",
            "SecItemAdd",
            "SecKeychainItemAdd(",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, code)

    def test_hosted_scratch_and_test_signature_guards_are_present(self):
        text = self.text
        for token in (
            '"GITHUB_ACTIONS"',
            '"RUNNER_ENVIRONMENT"',
            '"github-hosted"',
            '"RUNNER_OS"',
            '"macOS"',
            '"GITHUB_REPOSITORY"',
            '"alloto-ai/alloto-desktop"',
            '"GITHUB_RUN_ID"',
            '"GITHUB_RUN_ATTEMPT"',
            '"TART_CI"',
            '"RUNNER_TEMP"',
            '"GITHUB_WORKSPACE"',
            "uname(",
            "SecCodeCopySelf",
            "SecCodeCopySigningInformation",
            "kSecCodeInfoIdentifier",
            "kSecCodeInfoTeamIdentifier",
            TEST_IDENTIFIER,
            "SecKeychainSetUserInteractionAllowed(false)",
            "O_NOFOLLOW",
            "st_nlink",
            "S_IFLNK",
            "fstat(",
            "geteuid",
            "--scratch-keychain",
            "alloto-keychain-probe-",
        ):
            with self.subTest(token=token):
                self.assertIn(token, text)

    def test_identity_is_test_only_and_never_the_production_item(self):
        text = self.text
        self.assertIn(f'let service = "{TEST_IDENTIFIER}"', text)
        self.assertIn('let account = "probe-v1"', text)
        self.assertIn(f'let testSigningIdentifier = "{TEST_IDENTIFIER}"', text)
        self.assertNotIn('"ai.alloto.desktop"', text)
        self.assertNotIn("api-key", text)
        self.assertNotIn("CredentialStore", text)
        self.assertNotIn("alloto_credentials", text)

    def test_no_default_search_list_acl_or_ui_shortcut_is_used(self):
        code = self.code
        for forbidden in (
            "SecKeychainCopyDefault",
            "SecKeychainSetDefault",
            "SecKeychainCopySearchList",
            "SecKeychainSetSearchList",
            "SecKeychainCreate",
            "SecKeychainDelete",
            "SecAccessCreate",
            "SecACLCreate",
            "SecTrustedApplication",
            "kSecAttrAccess",
            "NSAlert",
            "NSApplication",
            "LAContext",
            "NSTask",
            "Process(",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, code)

    def test_write_bytes_come_only_from_stdin_and_are_never_printed(self):
        text = self.text
        self.assertIn("FileHandle.standardInput", text)
        self.assertIn("readDataToEndOfFile", text)
        self.assertIn("resetBytes", text)
        for line in text.splitlines():
            if "print(" not in line:
                continue
            lowered = line.lower()
            for secret_word in ("secret", "passworddata", "expected", "found"):
                with self.subTest(line=line, word=secret_word):
                    self.assertNotIn(secret_word, lowered)

    def test_old_explicitly_adds_and_new_reads_deletes_and_verifies_absence(self):
        code = self.code
        self.assertIn("secKeychainItemCreateNew(", code)
        self.assertIn("secKeychainItemAddNoUI(", code)
        self.assertIn("SecKeychainFindGenericPassword", code)
        self.assertIn("SecKeychainItemDelete", code)
        self.assertLess(
            code.index("secKeychainItemCreateNew("),
            code.index("secKeychainItemAddNoUI("),
        )
        self.assertLess(
            code.index("secKeychainItemAddNoUI("),
            code.index("SecKeychainFindGenericPassword"),
        )
        self.assertLess(
            code.index("SecKeychainFindGenericPassword"),
            code.index("SecKeychainItemDelete"),
        )

    def test_scratch_must_be_a_fresh_private_run_owned_keychain(self):
        text = self.text
        for token in (
            'hasSuffix(".keychain-db")',
            '"probe.keychain-db"',
            "0o077",
            "S_IFREG",
            "S_IFDIR",
            "S_IFLNK",
            "lstat(",
            "fstat(",
            "O_NOFOLLOW",
            "st_nlink",
            "alloto-keychain-probe-",
            "GITHUB_WORKSPACE",
        ):
            with self.subTest(token=token):
                self.assertIn(token, text)

    def test_every_writer_add_resamples_and_reports_the_installed_identity(self):
        add = self.code.split("private func addSyntheticItem", 1)[1].split("private func", 1)[0]
        self.assertRegex(
            add,
            r"secKeychainItemAddNoUI\(keychain, item\)\s+let installed = "
            r"try sampleScratch\(scratch, markers: markers, afterMutation: true\)",
        )
        old = self.code.split("private func run()", 1)[1].split("#elseif PROBE_NEW", 1)[0]
        self.assertRegex(
            old,
            r"(?s)let tested = try addSyntheticItem\(synthetic, account: account, in: scratch.*"
            r"\s+let installed = try addSyntheticItem\(synthetic, account: sentinelAccount, in: tested",
        )
        self.assertIn('emit("written", identity: installed.identity)', old)

    def test_reader_reports_the_identity_sampled_before_delete(self):
        consume = self.code.split("private func consumeItem", 1)[1].split("private func run", 1)[0]
        self.assertRegex(
            consume,
            r"let preDelete = try sampleScratch\(scratch, markers: markers\)\s+"
            r"let deleteStatus = SecKeychainItemDelete\(found.item\)",
        )
        self.assertIn("return preDelete", consume)
        self.assertIn('emit("consumed", identity: preDelete.identity)', self.code)

    def test_after_delete_the_same_ref_must_read_the_sentinel_before_checking_absence(self):
        consume = self.code.split("private func consumeItem", 1)[1].split("private func run", 1)[0]
        self.assertRegex(
            consume,
            r"(?s)SecKeychainItemDelete\(found.item\).*"
            r"sampleScratch\(preDelete, markers: markers, afterMutation: true\).*"
            r"requireSentinel\(in: verificationKeychain, .*expected: expected\).*"
            r"itemLookupStatus\(in: verificationKeychain\).*case errSecItemNotFound:.*return preDelete",
        )
        self.assertIn('let sentinelAccount = "probe-sentinel-v1"', self.code)
        sentinel = self.code.split("private func requireSentinel", 1)[1].split("private func", 1)[0]
        self.assertIn("findItem(in: keychain, account: sentinelAccount)", sentinel)
        self.assertRegex(sentinel, r"stored == expected.*ProbeFailure\.inconclusive")

    def test_both_role_variants_typecheck_and_no_role_fails(self):
        if sys.platform != "darwin":
            self.skipTest("swiftc typecheck is macOS-only")
        xcrun = shutil.which("xcrun")
        if xcrun is None:
            self.skipTest("xcrun is not installed")
        for define in ("PROBE_OLD", "PROBE_NEW"):
            with self.subTest(define=define):
                result = subprocess.run(
                    [xcrun, "swiftc", "-typecheck", "-suppress-warnings", f"-D{define}", str(SOURCE)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
        missing = subprocess.run(
            [xcrun, "swiftc", "-typecheck", "-suppress-warnings", str(SOURCE)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("PROBE_OLD", missing.stderr + missing.stdout)


class DocumentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = DOC.read_text(encoding="utf-8")

    def test_exact_build_sign_and_run_flags_are_documented(self):
        text = self.text
        for token in (
            "-D PROBE_OLD",
            "-D PROBE_NEW",
            "swiftc",
            "codesign",
            f"--identifier {TEST_IDENTIFIER}",
            "--scratch-keychain",
            "--verify",
            "create-keychain",
            "unlock-keychain",
        ):
            with self.subTest(token=token):
                self.assertIn(token, text)

    def test_doc_keeps_defaults_search_list_and_acl_out_of_scope(self):
        lowered = self.text.lower()
        for phrase in (
            "default keychain",
            "search list",
            "acl",
            "preauthor",
            "no ui",
            "developer id",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, lowered)

    def test_doc_never_sets_hosted_markers_manually(self):
        text = self.text
        lowered = text.lower()
        self.assertNotIn("env GITHUB_ACTIONS", text)
        self.assertNotIn("GITHUB_ACTIONS=true", text)
        self.assertNotIn("RUNNER_ENVIRONMENT=github-hosted", text)
        self.assertIn("hosted runner sets", lowered)
        self.assertIn("never set", lowered)
        self.assertIn("non-qualifying", lowered)

    def test_doc_teardown_is_scoped_and_avoids_delete_keychain(self):
        text = self.text
        self.assertNotIn("security delete-keychain", text)
        self.assertIn("rm -rf", text)
        self.assertIn("owned", text.lower())
        self.assertIn("RUNNER_TEMP", text)

    @unittest.skipUnless(sys.platform == "darwin", "hosted teardown uses macOS stat")
    def test_teardown_removes_only_the_directory_this_shell_created(self):
        setup = self.text.split("## Build exactly", 1)[1].split("```sh\n", 1)[1].split("```", 1)[0]
        # Substitute only the destination; do not set hosted markers or execute build commands.
        setup = 'work="$1"\n' + setup.split("\n", 1)[1]
        for scenario in ("fresh", "body-failed", "pre-existing", "replaced"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary) / "work"
                body = 'touch "$work/fixture"'
                if scenario == "pre-existing":
                    work.mkdir(mode=0o700)
                    (work / "keep").touch()
                elif scenario == "replaced":
                    body = 'mv "$work" "$work.original"; mkdir -m 700 "$work"; touch "$work/keep"'
                elif scenario == "body-failed":
                    body += "; exit 23"
                result = subprocess.run(
                    ["/bin/bash", "-c", setup + "\n" + body, "teardown-test", str(work)],
                    capture_output=True, text=True, timeout=10,
                )
                if scenario in ("fresh", "body-failed"):
                    self.assertEqual(result.returncode, 23 if scenario == "body-failed" else 0, result.stderr)
                    self.assertFalse(work.exists())
                else:
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertTrue((work / "keep").is_file())
                    self.assertFalse((work / "fixture").exists())

    def test_doc_has_signer_and_acceptance_requirements(self):
        lowered = self.text.lower()
        for phrase in (
            "signer",
            "acceptance",
            "run id",
            "teardown",
            "team",
            "directory",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, lowered)


if __name__ == "__main__":
    unittest.main()
