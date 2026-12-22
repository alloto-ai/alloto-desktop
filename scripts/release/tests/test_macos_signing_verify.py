"""Inert tests for the macOS Apple-seal verifier.

Nothing here signs, notarizes, staples, assesses, mounts, launches, or inspects
a real app, DMG, keychain, or credential. ``subprocess.run`` is always replaced
with a fake, so a local run proves the command contract, the fixed result
vocabulary, and redaction, not real Gatekeeper or Apple behavior.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = REPO_ROOT / "scripts" / "release" / "macos-signing" / "verify.py"

ALLOWED_DETAILS = {
    "assessments_enabled",
    "assessments_disabled",
    "unrecognized_status",
    "command_error",
    "timed_out",
    "verified",
    "signature_rejected",
    "ticket_valid",
    "ticket_missing_or_invalid",
    "notarized_developer_id",
    "assessment_rejected",
    "source_not_notarized_developer_id",
    "gatekeeper_disabled",
    "gatekeeper_indeterminate",
    "gatekeeper_unavailable",
}
CHECK_KEYS = {"signature", "staple", "assessment"}
DMG_CHECK_KEYS = {"signature", "staple"}


def load_module():
    spec = importlib.util.spec_from_file_location("alloto_macos_signing_verify", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_module()


def make_paths(case: unittest.TestCase) -> tuple[Path, Path]:
    root = Path(tempfile.mkdtemp(prefix="alloto-seal-verify-test-")).resolve()
    case.addCleanup(shutil.rmtree, root, True)
    app = root / "Alloto.app"
    app.mkdir()
    dmg = root / "Alloto.dmg"
    dmg.write_bytes(b"synthetic image bytes, never mounted")
    return app, dmg


class FakeRun:
    """Record argv/kwargs and return scripted native results."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        return self.handler(argv)


def completed(argv, returncode=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def invoke(args, fake):
    stdout = io.StringIO()
    with mock.patch.object(MODULE.subprocess, "run", new=fake):
        with contextlib.redirect_stdout(stdout):
            code = MODULE.main(args)
    return code, stdout.getvalue()


def key(argv: list[str]) -> tuple[str, ...]:
    return tuple(argv)


def default_handler(app: Path, dmg: Path):
    responses = {
        (MODULE.SPCTL, "--status"): completed(
            [MODULE.SPCTL, "--status"], 0, b"assessments enabled\n"
        ),
        (MODULE.CODESIGN, "--verify", "--strict", str(app)): completed(
            [MODULE.CODESIGN, "--verify", "--strict", str(app)]
        ),
        (MODULE.CODESIGN, "--verify", "--strict", str(dmg)): completed(
            [MODULE.CODESIGN, "--verify", "--strict", str(dmg)]
        ),
        (MODULE.XCRUN, "stapler", "validate", str(app)): completed(
            [MODULE.XCRUN, "stapler", "validate", str(app)]
        ),
        (MODULE.XCRUN, "stapler", "validate", str(dmg)): completed(
            [MODULE.XCRUN, "stapler", "validate", str(dmg)]
        ),
        (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)): completed(
            [MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)],
            0,
            b"",
            f"{app}: accepted\nsource=Notarized Developer ID\n".encode(),
        ),
    }

    def handler(argv):
        return responses[key(argv)]

    return handler


def assert_fixed_output(case: unittest.TestCase, payload: dict) -> None:
    case.assertIsInstance(payload.get("gatekeeper"), dict)
    case.assertIn(
        payload["gatekeeper"]["status"],
        {"enabled", "disabled", "indeterminate", "unavailable"},
    )
    case.assertIn(payload["gatekeeper"]["detail"], ALLOWED_DETAILS)
    for section, expected in (("app", CHECK_KEYS), ("dmg", DMG_CHECK_KEYS)):
        case.assertEqual(set(payload[section]), expected)
        for check in payload[section].values():
            case.assertEqual(set(check), {"status", "detail"})
            case.assertIn(check["status"], {"passed", "failed", "unavailable"})
            case.assertIn(check["detail"], ALLOWED_DETAILS)


class PassingTests(unittest.TestCase):
    def test_pass_needs_enabled_gatekeeper_notarized_source_and_both_seals(self):
        app, dmg = make_paths(self)
        fake = FakeRun(default_handler(app, dmg))
        code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)

        self.assertEqual(code, 0, stdout)
        payload = json.loads(stdout)
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["kind"], MODULE.KIND)
        self.assertEqual(payload["status"], "passed")
        self.assertEqual(payload["gatekeeper"],
                         {"status": "enabled", "detail": "assessments_enabled"})
        self.assertEqual(payload["app"]["signature"]["detail"], "verified")
        self.assertEqual(payload["app"]["staple"]["detail"], "ticket_valid")
        self.assertEqual(payload["app"]["assessment"]["detail"], "notarized_developer_id")
        self.assertEqual(payload["dmg"]["signature"]["detail"], "verified")
        self.assertEqual(payload["dmg"]["staple"]["detail"], "ticket_valid")
        assert_fixed_output(self, payload)

        self.assertEqual(
            {key(argv) for argv, _ in fake.calls},
            {
                (MODULE.SPCTL, "--status"),
                (MODULE.CODESIGN, "--verify", "--strict", str(app)),
                (MODULE.CODESIGN, "--verify", "--strict", str(dmg)),
                (MODULE.XCRUN, "stapler", "validate", str(app)),
                (MODULE.XCRUN, "stapler", "validate", str(dmg)),
                (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)),
            },
        )
        self.assertNotIn(
            (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(dmg)),
            {key(argv) for argv, _ in fake.calls},
        )
        for argv, kwargs in fake.calls:
            self.assertTrue(kwargs["capture_output"])
            self.assertEqual(kwargs["env"]["LC_ALL"], "C")
            self.assertIs(kwargs["shell"], False)
            self.assertIs(kwargs["check"], False)
            self.assertGreater(kwargs["timeout"], 0)

    def test_native_environment_is_fixed_and_ignores_toolchain_overrides(self):
        app, dmg = make_paths(self)
        fake = FakeRun(default_handler(app, dmg))
        with mock.patch.dict(
            os.environ,
            {
                "DEVELOPER_DIR": "/tmp/hostile-developer-dir",
                "TOOLCHAINS": "hostile",
                "CODESIGN_ALLOCATE": "/tmp/hostile-allocate",
                "DYLD_INSERT_LIBRARIES": "/tmp/hostile.dylib",
            },
        ):
            code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)
        self.assertEqual(code, 0, stdout)
        for argv, kwargs in fake.calls:
            env = kwargs["env"]
            self.assertEqual(env["LC_ALL"], "C")
            self.assertEqual(env["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin")
            for name in (
                "DEVELOPER_DIR",
                "TOOLCHAINS",
                "CODESIGN_ALLOCATE",
                "DYLD_INSERT_LIBRARIES",
            ):
                self.assertNotIn(name, env)

    def test_help_is_fixed_and_runs_no_native_tool(self):
        fake = FakeRun(lambda argv: self.fail(f"unexpected command {argv}"))
        code, stdout = invoke(["--help"], fake)
        self.assertEqual(code, 0)
        self.assertIn("--app", stdout)
        self.assertIn("--dmg", stdout)
        self.assertEqual(fake.calls, [])


class GatekeeperTests(unittest.TestCase):
    def test_disabled_gatekeeper_is_unavailable_and_never_assessed(self):
        app, dmg = make_paths(self)
        handler = default_handler(app, dmg)
        responses = {
            (MODULE.SPCTL, "--status"): completed(
                [MODULE.SPCTL, "--status"], 0, b"assessments disabled\n"
            ),
        }

        def with_disabled(argv):
            return responses.get(key(argv), handler(argv))

        fake = FakeRun(with_disabled)
        code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)

        self.assertEqual(code, 1)
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["gatekeeper"],
                         {"status": "disabled", "detail": "assessments_disabled"})
        self.assertEqual(payload["app"]["assessment"],
                         {"status": "unavailable", "detail": "gatekeeper_disabled"})
        self.assertEqual(payload["app"]["signature"]["status"], "passed")
        self.assertEqual(payload["dmg"]["staple"]["status"], "passed")
        self.assertNotIn(
            (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)),
            {key(argv) for argv, _ in fake.calls},
        )

    def test_indeterminate_status_is_never_counted_as_active(self):
        app, dmg = make_paths(self)
        for returncode, text in (
            (0, b"assessment state unknown\n"),
            (1, b"assessments enabled\n"),
        ):
            with self.subTest(returncode=returncode, text=text):
                handler = default_handler(app, dmg)
                responses = {
                    (MODULE.SPCTL, "--status"): completed(
                        [MODULE.SPCTL, "--status"], returncode, text
                    ),
                }

                def with_status(argv, responses=responses, handler=handler):
                    return responses.get(key(argv), handler(argv))

                fake = FakeRun(with_status)
                code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)
                payload = json.loads(stdout)
                self.assertEqual(code, 1)
                self.assertEqual(payload["status"], "failed")
                self.assertEqual(
                    payload["gatekeeper"],
                    {"status": "indeterminate", "detail": "unrecognized_status"},
                )
                self.assertEqual(
                    payload["app"]["assessment"],
                    {"status": "unavailable", "detail": "gatekeeper_indeterminate"},
                )
                self.assertNotIn(
                    (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)),
                    {key(argv) for argv, _ in fake.calls},
                )

    def test_status_command_error_and_timeout_are_unavailable(self):
        app, dmg = make_paths(self)
        for error, detail in (
            (OSError("synthetic spawn failure"), "command_error"),
            (subprocess.TimeoutExpired([MODULE.SPCTL, "--status"],
                                       MODULE.TIMEOUT_SECONDS), "timed_out"),
        ):
            with self.subTest(detail=detail):
                def failing(argv, error=error):
                    raise error

                fake = FakeRun(failing)
                code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)
                payload = json.loads(stdout)
                self.assertEqual(code, 1)
                self.assertEqual(
                    payload["gatekeeper"],
                    {"status": "unavailable", "detail": detail},
                )
                self.assertEqual(
                    payload["app"]["assessment"],
                    {"status": "unavailable", "detail": "gatekeeper_unavailable"},
                )
                self.assertNotIn(
                    (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)),
                    {key(argv) for argv, _ in fake.calls},
                )


class IndependentChecksTests(unittest.TestCase):
    def test_spawn_error_timeout_and_rejection_do_not_hide_other_results(self):
        app, dmg = make_paths(self)

        responses = {
            (MODULE.SPCTL, "--status"): completed(
                [MODULE.SPCTL, "--status"], 0, b"assessments enabled\n"
            ),
            (MODULE.CODESIGN, "--verify", "--strict", str(dmg)): completed(
                [MODULE.CODESIGN, "--verify", "--strict", str(dmg)],
                1,
                b"",
                b"certificate subject: synthetic\n",
            ),
            (MODULE.XCRUN, "stapler", "validate", str(dmg)): completed(
                [MODULE.XCRUN, "stapler", "validate", str(dmg)]
            ),
            (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)): completed(
                [MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)],
                0,
                b"",
                b"accepted\nsource=Notarized Developer ID\n",
            ),
        }

        def handler(argv):
            if argv == [MODULE.CODESIGN, "--verify", "--strict", str(app)]:
                raise OSError("synthetic spawn failure")
            if argv == [MODULE.XCRUN, "stapler", "validate", str(app)]:
                raise subprocess.TimeoutExpired(argv, MODULE.TIMEOUT_SECONDS)
            return responses[key(argv)]

        fake = FakeRun(handler)
        code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)
        payload = json.loads(stdout)

        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["app"]["signature"],
                         {"status": "unavailable", "detail": "command_error"})
        self.assertEqual(payload["app"]["staple"],
                         {"status": "unavailable", "detail": "timed_out"})
        self.assertEqual(payload["dmg"]["signature"],
                         {"status": "failed", "detail": "signature_rejected"})
        self.assertEqual(payload["dmg"]["staple"],
                         {"status": "passed", "detail": "ticket_valid"})
        self.assertEqual(payload["app"]["assessment"],
                         {"status": "passed", "detail": "notarized_developer_id"})
        self.assertEqual(len(fake.calls), 6)

    def test_staple_success_does_not_create_a_passing_assessment(self):
        app, dmg = make_paths(self)
        handler = default_handler(app, dmg)
        responses = {
            (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)): completed(
                [MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)],
                3,
                b"",
                b"rejected\nsource=Developer ID\n",
            ),
        }

        def with_rejected(argv):
            return responses.get(key(argv), handler(argv))

        fake = FakeRun(with_rejected)
        code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)
        payload = json.loads(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["app"]["staple"]["status"], "passed")
        self.assertEqual(payload["app"]["assessment"],
                         {"status": "failed", "detail": "assessment_rejected"})
        self.assertEqual(payload["status"], "failed")


class AssessmentSourceTests(unittest.TestCase):
    def test_only_an_exact_notarized_developer_id_source_line_passes(self):
        app, dmg = make_paths(self)
        cases = (
            (0, b"accepted\nsource=Notarized Developer ID\n", "passed"),
            (0, b"accepted\nsource=Developer ID\n", "failed"),
            (0, b"accepted\nsource=Notarized Developer ID (Team ABC123)\n", "failed"),
            (0, b"source=Notarized Developer ID\nsource=Developer ID\n", "failed"),
        )
        for returncode, stderr, expected in cases:
            with self.subTest(stderr=stderr):
                handler = default_handler(app, dmg)
                responses = {
                    (MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)): completed(
                        [MODULE.SPCTL, "--assess", "--verbose", "--type", "execute", str(app)],
                        returncode,
                        b"",
                        stderr,
                    ),
                }

                def with_assess(argv, responses=responses, handler=handler):
                    return responses.get(key(argv), handler(argv))

                fake = FakeRun(with_assess)
                code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)
                payload = json.loads(stdout)
                self.assertEqual(code, 0 if expected == "passed" else 1)
                self.assertEqual(payload["app"]["assessment"]["status"], expected)
                if expected == "failed":
                    self.assertEqual(
                        payload["app"]["assessment"]["detail"],
                        "source_not_notarized_developer_id",
                    )


class RedactionTests(unittest.TestCase):
    def test_subjects_teams_paths_and_raw_stderr_never_appear(self):
        app, dmg = make_paths(self)
        subject = "Developer ID Application: SENSITIVE SUBJECT (TEAM123456)"
        secret = b"CERTIFICATE SUBJECT " + subject.encode() + b"\n"

        def handler(argv):
            if argv == [MODULE.SPCTL, "--status"]:
                return completed(argv, 0, b"assessments enabled\n", secret)
            if argv[:2] == [MODULE.SPCTL, "--assess"]:
                return completed(argv, 3, b"", secret + b"source=Developer ID\n")
            return completed(argv, 1, b"", secret)

        fake = FakeRun(handler)
        code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)
        payload = json.loads(stdout)

        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        for leaked in (
            subject,
            "SENSITIVE",
            "TEAM123456",
            str(app),
            str(dmg),
            "CERTIFICATE SUBJECT",
            "raw_stderr",
        ):
            with self.subTest(leaked=leaked):
                self.assertNotIn(leaked, stdout)
        self.assertNotIn("stdout", payload)
        self.assertNotIn("stderr", payload)
        assert_fixed_output(self, payload)


class RefusalTests(unittest.TestCase):
    def test_invalid_invocation_and_paths_refuse_before_any_native_command(self):
        app, dmg = make_paths(self)
        fake_app = app.parent / "File.app"
        fake_app.write_bytes(b"not a bundle")
        fake_dmg = app.parent / "Directory.dmg"
        fake_dmg.mkdir()
        missing = app.parent / "Missing.dmg"
        app_link = app.parent / "Linked.app"
        os.symlink(app, app_link)
        dmg_link = app.parent / "Linked.dmg"
        os.symlink(dmg, dmg_link)

        cases = (
            ([], "invalid_arguments"),
            (["--app", str(app)], "invalid_arguments"),
            (["--app", str(app), "--dmg", str(dmg), "--extra"], "invalid_arguments"),
            (["--app", str(app), "--app", str(app), "--dmg", str(dmg)],
             "invalid_arguments"),
            (["--app", "Alloto.app", "--dmg", str(dmg)], "invalid_app_path"),
            (["--app", str(fake_app), "--dmg", str(dmg)], "invalid_app_path"),
            (["--app", str(app_link), "--dmg", str(dmg)], "invalid_app_path"),
            (["--app", str(app) + "/", "--dmg", str(dmg)], "invalid_app_path"),
            (["--app", str(app), "--dmg", str(fake_dmg)], "invalid_dmg_path"),
            (["--app", str(app), "--dmg", str(missing)], "invalid_dmg_path"),
            (["--app", str(app), "--dmg", str(dmg_link)], "invalid_dmg_path"),
        )
        for args, expected_error in cases:
            with self.subTest(args=args):
                fake = FakeRun(lambda argv: self.fail(f"unexpected command {argv}"))
                code, stdout = invoke(args, fake)
                payload = json.loads(stdout)
                self.assertEqual(code, 2)
                self.assertEqual(payload["status"], "failed")
                self.assertEqual(payload["error"], expected_error)
                self.assertEqual(set(payload), {"schema", "kind", "status", "error"})
                self.assertEqual(fake.calls, [])


class InternalFailureTests(unittest.TestCase):
    def test_unexpected_failure_prints_only_a_fixed_error_category(self):
        app, dmg = make_paths(self)
        fake = FakeRun(lambda argv: self.fail(f"unexpected command {argv}"))
        with mock.patch.object(
            MODULE, "verify", side_effect=RuntimeError("SENSITIVE internal detail")
        ):
            code, stdout = invoke(["--app", str(app), "--dmg", str(dmg)], fake)

        payload = json.loads(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(
            payload,
            {
                "schema": 1,
                "kind": MODULE.KIND,
                "status": "failed",
                "error": "internal_error",
            },
        )
        self.assertNotIn("SENSITIVE", stdout)
        self.assertEqual(fake.calls, [])


class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = MODULE_PATH.read_text(encoding="utf-8")

    def test_only_fixed_read_only_system_commands_are_used(self):
        text = self.text
        for token in (
            '"/usr/bin/codesign"',
            '"/usr/bin/xcrun"',
            '"/usr/sbin/spctl"',
            '"--verify", "--strict"',
            '"stapler", "validate"',
            '"--status"',
            '"--assess", "--verbose", "--type", "execute"',
            '"LC_ALL": "C"',
            "capture_output=True",
        ):
            with self.subTest(token=token):
                self.assertIn(token, text)

    def test_no_settings_execution_or_arbitrary_command_path_is_present(self):
        text = self.text
        for forbidden in (
            "shell=True",
            "os.system",
            "os.popen",
            "subprocess.Popen",
            "spctl --global-disable",
            "--global-enable",
            "--global-disable",
            "hdiutil",
            "launchctl",
            "/usr/bin/security",
            "security create-keychain",
            "test-endpoint",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
