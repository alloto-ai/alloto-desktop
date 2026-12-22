"""Inert tests for the bounded post-seal Keychain acceptance driver.

Nothing here creates a keychain, signs a binary, runs a probe, or inspects a
real certificate. ``subprocess.run`` is always replaced with a fake, and the
probe binaries/keychain files are ordinary synthetic files in a temporary
directory. A local run proves the ordering, guards, redaction, and receipt
vocabulary, not real Developer ID Keychain behavior.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = (
    REPO_ROOT / "scripts" / "release" / "macos-signing" / "accept-key.py"
)

REPOSITORY = "alloto-ai/alloto-desktop"
PROBE_IDENTIFIER = "ai.alloto.desktop.keychain-test"
APP_IDENTIFIER = "ai.alloto.desktop"
TEAM = "TEAM123456"
RUN_ID = "1234567890"
ATTEMPT = "1"
ARCH = "arm64"
SHA = "2" * 40
RESERVED = ("probe-old", "probe-new")
CHECK_KEYS = {
    "manifest",
    "signing_scratch",
    "probes",
    "apps",
    "signatures",
    "identity",
    "old",
    "new",
    "installed_identity",
    "teardown",
}


def load_module():
    spec = importlib.util.spec_from_file_location(
        "alloto_macos_signing_accept_key", MODULE_PATH
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = load_module()


def completed(argv, returncode=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class FakeRun:
    """Record argv/kwargs and answer the documented Apple/probe CLI contract."""

    def __init__(self, fixture):
        self.fixture = fixture
        self.calls = []
        self.requirements = {}
        self.app_executables = {
            app: app / "Contents/MacOS/alloto-desktop"
            for app in (fixture.old_app, fixture.new_app)
        }
        self.state = {
            "default_sequence": ['"/Users/runner/Library/Keychains/login.keychain-db"'],
            "search_sequence": ['"/Users/runner/Library/Keychains/login.keychain-db"'],
            "create_rc": 0,
            "unlock_rc": 0,
            "create_creates_file": True,
            "create_changes_state": False,
            "old_sig_rc": 0,
            "new_sig_rc": 0,
            "app_sig_rc": 0,
            "old_identifier": PROBE_IDENTIFIER,
            "new_identifier": PROBE_IDENTIFIER,
            "app_identifier": APP_IDENTIFIER,
            "old_team": TEAM,
            "new_team": TEAM,
            "app_team": TEAM,
            "old_result": "written",
            "new_result": "consumed",
            "old_identity": None,
            "new_identity": None,
            "old_rc": 0,
            "new_rc": 0,
            "old_stdout": None,
            "new_stdout": None,
            "create_raises": None,
            "verify_raises": None,
            "umask_at_create": None,
        }

    def _next(self, key):
        sequence = self.state[key]
        if len(sequence) > 1:
            return sequence.pop(0)
        return sequence[0]

    def __call__(self, argv, **kwargs):
        argv = [str(item) for item in argv]
        self.calls.append((argv, dict(kwargs)))
        if argv[0] == MODULE.SECURITY:
            return self._security(argv)
        if argv[0] == MODULE.CODESIGN:
            return self._codesign(argv)
        return self._probe(argv, kwargs)

    def _security(self, argv):
        if argv[1] == "default-keychain":
            return completed(argv, 0, (self._next("default_sequence") + "\n").encode())
        if argv[1] == "list-keychains":
            return completed(argv, 0, (self._next("search_sequence") + "\n").encode())
        if argv[1] == "create-keychain":
            previous = os.umask(0o077)
            self.state["umask_at_create"] = previous
            os.umask(previous)
            if self.state["create_raises"] is not None:
                raise self.state["create_raises"]
            if self.state["create_rc"] == 0 and self.state["create_creates_file"]:
                target = Path(argv[-1])
                target.write_bytes(b"inert keychain database")
                os.chmod(target, 0o600)
            if self.state["create_changes_state"]:
                self.state["default_sequence"] = ['"/changed/default.keychain-db"']
                self.state["search_sequence"] = ['"/changed/default.keychain-db"']
            return completed(argv, self.state["create_rc"])
        if argv[1] == "unlock-keychain":
            return completed(argv, self.state["unlock_rc"])
        raise AssertionError(f"unexpected security command {argv}")

    def _codesign(self, argv):
        if self.state["verify_raises"] is not None and argv[1] == "--verify":
            raise self.state["verify_raises"]
        path = Path(argv[-1])
        fixture = self.fixture
        if argv[1] == "--verify":
            requirement = next(
                (item[3:] for item in argv if item.startswith("-R=")), None
            )
            if requirement is None:
                return completed(argv, 1)
            self.requirements[path] = requirement
            if path == fixture.old:
                return completed(argv, self.state["old_sig_rc"])
            if path == fixture.new:
                return completed(argv, self.state["new_sig_rc"])
            return completed(argv, self.state["app_sig_rc"])
        if argv[1] == "-d":
            if path == fixture.old:
                identifier, team = self.state["old_identifier"], self.state["old_team"]
            elif path == fixture.new:
                identifier, team = self.state["new_identifier"], self.state["new_team"]
            else:
                identifier, team = self.state["app_identifier"], self.state["app_team"]
            text = f"Identifier={identifier}\nTeamIdentifier={team}\n"
            executable = self.app_executables.get(path)
            if executable is not None:
                text = f"Executable={executable}\n{text}"
            return completed(argv, 0, text.encode())
        raise AssertionError(f"unexpected codesign command {argv}")

    def _probe(self, argv, kwargs):
        fixture = self.fixture
        if argv[0] == str(fixture.old):
            identity = self.state["old_identity"]
            result = self.state["old_result"]
            rc = self.state["old_rc"]
            raw = self.state["old_stdout"]
        elif argv[0] == str(fixture.new):
            identity = self.state["new_identity"]
            result = self.state["new_result"]
            rc = self.state["new_rc"]
            raw = self.state["new_stdout"]
        else:
            raise AssertionError(f"unexpected executable {argv}")
        if raw is None:
            if identity is None:
                directory = os.lstat(self.fixture.run_dir)
                keychain = os.lstat(
                    self.fixture.run_dir / MODULE.PROBE_FILE_NAME
                )
                identity = [
                    directory.st_dev,
                    directory.st_ino,
                    keychain.st_dev,
                    keychain.st_ino,
                ]
            payload = {
                "probe": "old" if argv[0] == str(fixture.old) else "new",
                "result": result,
                "dir_dev": identity[0],
                "dir_ino": identity[1],
                "file_dev": identity[2],
                "file_ino": identity[3],
            }
            raw = (json.dumps(payload) + "\n").encode()
        return completed(argv, rc, raw, b"")


class AcceptanceCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="alloto-keychain-accept-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.home = self.root / "Users" / "runner"
        self.home.mkdir(parents=True, mode=0o700)
        self.runner_temp = self.home / "work" / "_temp"
        self.runner_temp.mkdir(parents=True, mode=0o700)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir(mode=0o700)
        self.out = self.runner_temp / "sealed"
        self.out.mkdir(mode=0o700)
        (self.out / "bin").mkdir(mode=0o700)
        self.old = self.out / "bin" / "probe-old"
        self.new = self.out / "bin" / "probe-new"
        self.old.write_bytes(b"old signed probe bytes")
        self.new.write_bytes(b"new signed probe bytes")
        os.chmod(self.old, 0o755)
        os.chmod(self.new, 0o755)
        self.old_app = self.out / "old" / "Alloto.app"
        self.new_app = self.out / "new" / "Alloto.app"
        for app, payload in (
            (self.old_app, b"old official app executable"),
            (self.new_app, b"new official app executable"),
        ):
            executable_dir = app / "Contents" / "MacOS"
            executable_dir.mkdir(parents=True, mode=0o700)
            executable = executable_dir / "alloto-desktop"
            executable.write_bytes(payload)
            os.chmod(executable, 0o755)
            self.write_app_plist(app)
        self.signing_scratch = self.runner_temp / "alloto-signing-secrets"
        self.manifest_path = self.out / "sealed-manifest.json"
        self.manifest = self.make_manifest()
        self.write_manifest()
        self.env = self.make_env()
        self.run_dir = self.runner_temp / f"alloto-keychain-probe-{RUN_ID}-{ATTEMPT}"

    def write_app_plist(self, app, **overrides):
        values = {
            "CFBundleIdentifier": APP_IDENTIFIER,
            "CFBundlePackageType": "APPL",
            "CFBundleExecutable": "alloto-desktop",
        }
        values.update(overrides)
        fmt = plistlib.FMT_XML if app == self.old_app else plistlib.FMT_BINARY
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps(values, fmt=fmt))

    def make_manifest(self):
        return {
            "schema": "alloto-macos-signing-sealed/v1",
            "kind": "alloto-macos-signing-sealed",
            "source_manifest_sha256": "0" * 64,
            "run": {
                "repository": REPOSITORY,
                "id": RUN_ID,
                "attempt": ATTEMPT,
                "arch": ARCH,
            },
            "provenance": {
                "runner_environment": "github-hosted",
                "runner_arch": "ARM64",
                "native_arch": ARCH,
                "github_ref": "refs/heads/main",
                "github_sha": SHA,
            },
            "identity_masked": True,
            "apps_notarized_and_stapled": True,
            "old": {
                "version": "0.1.0",
                "commit": "1" * 40,
                "app_executable_sha256": digest(
                    (self.old_app / "Contents" / "MacOS" / "alloto-desktop").read_bytes()
                ),
            },
            "new": {
                "version": "0.1.1",
                "commit": SHA,
                "app_executable_sha256": digest(
                    (self.new_app / "Contents" / "MacOS" / "alloto-desktop").read_bytes()
                ),
            },
            "probes": {
                "probe-old": {
                    "identifier": PROBE_IDENTIFIER,
                    "sha256": digest(self.old.read_bytes()),
                    "bytes": self.old.stat().st_size,
                },
                "probe-new": {
                    "identifier": PROBE_IDENTIFIER,
                    "sha256": digest(self.new.read_bytes()),
                    "bytes": self.new.stat().st_size,
                },
            },
            "non_claims": [],
        }

    def write_manifest(self):
        self.manifest_path.write_text(
            json.dumps(self.manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def make_env(self):
        return {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "macOS",
            "RUNNER_ARCH": "ARM64",
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_RUN_ID": RUN_ID,
            "GITHUB_RUN_ATTEMPT": ATTEMPT,
            "GITHUB_SHA": SHA,
            "GITHUB_REF": "refs/heads/main",
            "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_WORKSPACE": str(self.workspace),
            "HOME": str(self.home),
            "TMPDIR": str(self.runner_temp),
            "LANG": "C",
            "LC_ALL": "C",
        }

    def default_args(self):
        return [
            "--sealed",
            str(self.manifest_path),
            "--sealed-sha256",
            digest(self.manifest_path.read_bytes()),
            "--signing-scratch",
            str(self.signing_scratch),
        ]

    def invoke(self, args=None, fake=None, env=None):
        fake = fake or FakeRun(self)
        env = self.env if env is None else env
        stdout = io.StringIO()
        account = mock.Mock()
        account.pw_name = "runner"
        account.pw_dir = str(self.home)
        with mock.patch.object(MODULE.subprocess, "run", new=fake), mock.patch.object(
            MODULE.platform, "system", return_value="Darwin"
        ), mock.patch.object(
            MODULE.platform, "machine", return_value=ARCH
        ), mock.patch.object(
            MODULE, "HOSTED_RUNNER_HOME", self.home
        ), mock.patch.object(
            MODULE, "HOSTED_RUNNER_TEMP", self.runner_temp
        ), mock.patch.object(
            MODULE.pwd, "getpwuid", return_value=account
        ), mock.patch.object(
            MODULE.os, "environ", env
        ), contextlib.redirect_stdout(stdout):
            code = MODULE.main(self.default_args() if args is None else args)
        return code, stdout.getvalue(), fake

    def receipt(self, stdout):
        self.assertEqual(len(stdout.strip().splitlines()), 1, stdout)
        return json.loads(stdout)


class SuccessTests(AcceptanceCase):
    def test_full_flow_passes_and_removes_only_the_owned_scratch(self):
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)

        self.assertEqual(code, 0, stdout)
        self.assertEqual(payload["schema"], MODULE.SCHEMA)
        self.assertEqual(payload["kind"], MODULE.KIND)
        self.assertEqual(payload["status"], "passed")
        self.assertNotIn("error", payload)
        self.assertEqual(set(payload["checks"]), CHECK_KEYS)
        for check in payload["checks"].values():
            self.assertEqual(check["status"], "passed")
        self.assertEqual(payload["checks"]["old"]["result"], "written")
        self.assertEqual(payload["checks"]["new"]["result"], "consumed")
        self.assertFalse(self.run_dir.exists())
        self.assertTrue(self.old.is_file())
        self.assertTrue(self.new.is_file())

        old_probe_call = next(
            call for call in fake.calls if call[0][0] == str(self.old)
        )
        new_probe_call = next(
            call for call in fake.calls if call[0][0] == str(self.new)
        )
        payload_bytes = old_probe_call[1]["input"]
        self.assertTrue(payload_bytes)
        self.assertEqual(payload_bytes, new_probe_call[1]["input"])
        self.assertNotIn(payload_bytes.decode("latin-1"), " ".join(old_probe_call[0]))
        self.assertNotIn(payload_bytes.decode("latin-1"), stdout)
        self.assertEqual(
            old_probe_call[0][1:],
            ["--scratch-keychain", str(self.run_dir / "probe.keychain-db")],
        )

    def test_secret_and_build_environment_is_not_inherited_by_the_probe(self):
        self.env["CARGO_PACKAGER_SIGN_PRIVATE_KEY"] = "not-inherited"
        code, stdout, fake = self.invoke()
        self.assertEqual(code, 0, stdout)
        probe_call = next(call for call in fake.calls if call[0][0] == str(self.old))
        child_env = probe_call[1]["env"]
        self.assertNotIn("CARGO_PACKAGER_SIGN_PRIVATE_KEY", child_env)
        self.assertNotIn("GITHUB_TOKEN", child_env)
        self.assertNotIn("APPLE_CERTIFICATE", child_env)
        self.assertEqual(child_env["GITHUB_RUN_ID"], RUN_ID)


class RefusalTests(AcceptanceCase):
    def assert_refused(self, code, stdout, expected):
        payload = self.receipt(stdout)
        self.assertEqual(code, 2, stdout)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["error"], expected)
        self.assertEqual(set(payload), {"schema", "kind", "status", "error"})

    def test_non_hosted_environment_is_refused_before_any_tool(self):
        for name in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS",
                     "GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
                     "GITHUB_SHA", "GITHUB_REF", "RUNNER_ARCH"):
            with self.subTest(name=name):
                env = dict(self.env)
                env.pop(name)
                code, stdout, fake = self.invoke(env=env)
                self.assert_refused(code, stdout, "not_hosted")
                self.assertEqual(fake.calls, [])

    def test_tart_marker_is_refused(self):
        env = dict(self.env)
        env["TART_CI"] = "1"
        code, stdout, fake = self.invoke(env=env)
        self.assert_refused(code, stdout, "not_hosted")
        self.assertEqual(fake.calls, [])

    def test_five_signing_secrets_must_be_absent(self):
        for name in MODULE.SECRET_ENV:
            with self.subTest(name=name):
                env = dict(self.env)
                env[name] = "present"
                code, stdout, fake = self.invoke(env=env)
                self.assert_refused(code, stdout, "signing_secrets_present")
                self.assertEqual(fake.calls, [])

    def test_sealed_manifest_must_be_a_temp_descendant(self):
        outside = self.root / "sealed-manifest.json"
        outside.write_text(self.manifest_path.read_text())
        code, stdout, fake = self.invoke(
            args=[
                "--sealed", str(outside),
                "--sealed-sha256", digest(outside.read_bytes()),
                "--signing-scratch", str(self.signing_scratch),
            ]
        )
        self.assert_refused(code, stdout, "invalid_sealed_path")
        self.assertEqual(fake.calls, [])

    def test_invalid_arguments_print_one_fixed_error(self):
        code, stdout, fake = self.invoke(args=["--sealed", str(self.manifest_path)])
        self.assertEqual(code, 2)
        payload = self.receipt(stdout)
        self.assertEqual(payload["error"], "invalid_arguments")
        self.assertEqual(fake.calls, [])

    def test_sealed_sha256_argument_must_be_exact_lowercase_hex(self):
        for value in ("", "0" * 63, "0" * 65, "A" * 64, "g" * 64):
            with self.subTest(value=value):
                args = self.default_args()
                args[args.index("--sealed-sha256") + 1] = value
                code, stdout, fake = self.invoke(args=args)
                self.assertEqual(code, 2)
                self.assertEqual(self.receipt(stdout)["error"], "invalid_arguments")
                self.assertEqual(fake.calls, [])

    def test_standard_hosted_temp_and_disjoint_workspace_are_required(self):
        inside = self.runner_temp / "inside"
        inside.mkdir(mode=0o700)
        cases = (
            ("RUNNER_TEMP", str(self.runner_temp / "elsewhere")),
            ("GITHUB_WORKSPACE", str(inside)),
            ("GITHUB_WORKSPACE", "relative/workspace"),
        )
        for name, value in cases:
            with self.subTest(name=name, value=value):
                env = dict(self.env)
                env[name] = value
                code, stdout, fake = self.invoke(env=env)
                self.assert_refused(code, stdout, "not_hosted")
                self.assertEqual(fake.calls, [])

    def test_missing_workspace_is_refused(self):
        env = dict(self.env)
        env.pop("GITHUB_WORKSPACE")
        code, stdout, fake = self.invoke(env=env)
        self.assert_refused(code, stdout, "not_hosted")
        self.assertEqual(fake.calls, [])

    def test_runner_account_must_match_seals_hosted_account(self):
        account = mock.Mock()
        account.pw_name = "not-runner"
        account.pw_dir = str(self.home)
        stdout = io.StringIO()
        with mock.patch.object(MODULE, "HOSTED_RUNNER_HOME", self.home), mock.patch.object(
            MODULE, "HOSTED_RUNNER_TEMP", self.runner_temp
        ), mock.patch.object(
            MODULE.pwd, "getpwuid", return_value=account
        ), mock.patch.object(
            MODULE.os, "environ", self.env
        ), contextlib.redirect_stdout(stdout):
            code = MODULE.main(self.default_args())
        self.assert_refused(code, stdout.getvalue(), "not_hosted")

    def test_help_is_the_only_text_output(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = MODULE.main(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("accept-key.py", stdout.getvalue())


class PostSealProofTests(AcceptanceCase):
    def test_surviving_signing_scratch_fails_before_running_probes(self):
        self.signing_scratch.mkdir(mode=0o700)
        (self.signing_scratch / "certificate.p12").write_bytes(b"survivor")
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["error"], "signing_scratch_survives")
        self.assertEqual(payload["checks"]["signing_scratch"]["status"], "failed")
        self.assertFalse(any(call[0][0] == str(self.old) for call in fake.calls))
        self.assertFalse(self.run_dir.exists())

    def test_manifest_bytes_must_match_the_same_job_handoff_digest(self):
        args = self.default_args()
        args[args.index("--sealed-sha256") + 1] = "0" * 64
        code, stdout, fake = self.invoke(args=args)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "sealed_manifest_digest_mismatch")
        self.assertEqual(payload["checks"]["manifest"]["status"], "failed")
        self.assertEqual(fake.calls, [])

    def test_manifest_run_and_architecture_must_match_this_hosted_run(self):
        cases = (
            ("id", "999"),
            ("attempt", "9"),
            ("arch", "x86_64"),
        )
        for key, value in cases:
            with self.subTest(key=key):
                self.manifest["run"][key] = value
                self.write_manifest()
                code, stdout, fake = self.invoke()
                payload = self.receipt(stdout)
                self.assertEqual(code, 1)
                self.assertEqual(payload["error"], "run_mismatch")
                self.assertEqual(payload["checks"]["manifest"]["status"], "failed")
                self.assertEqual(fake.calls, [])
                self.manifest["run"][key] = {
                    "id": RUN_ID, "attempt": ATTEMPT, "arch": ARCH
                }[key]
                self.write_manifest()

    def test_new_commit_must_be_the_exact_dispatched_sha(self):
        self.manifest["new"]["commit"] = "3" * 40
        self.write_manifest()
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "run_mismatch")
        self.assertEqual(fake.calls, [])

    def test_provenance_must_match_the_run_ref_and_native_architecture(self):
        for key, value in (
            ("runner_environment", "self-hosted"),
            ("runner_arch", "X64"),
            ("native_arch", "x86_64"),
            ("github_ref", "refs/heads/dev"),
            ("github_sha", "3" * 40),
        ):
            with self.subTest(key=key):
                self.manifest["provenance"][key] = value
                self.write_manifest()
                code, stdout, fake = self.invoke()
                payload = self.receipt(stdout)
                self.assertEqual(code, 1)
                self.assertEqual(payload["error"], "run_mismatch")
                self.assertEqual(payload["checks"]["manifest"]["status"], "failed")
                self.assertEqual(fake.calls, [])
                self.manifest["provenance"][key] = {
                    "runner_environment": "github-hosted",
                    "runner_arch": "ARM64",
                    "native_arch": ARCH,
                    "github_ref": "refs/heads/main",
                    "github_sha": SHA,
                }[key]
                self.write_manifest()

    def test_probe_hashes_sizes_and_distinctness_are_enforced(self):
        self.manifest["probes"]["probe-old"]["sha256"] = "0" * 64
        self.write_manifest()
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "sealed_probe_hash_mismatch")
        self.assertEqual(payload["checks"]["probes"]["status"], "failed")
        self.assertEqual(fake.calls, [])

    def test_identical_probes_are_not_accepted(self):
        self.new.write_bytes(self.old.read_bytes())
        self.manifest["probes"]["probe-new"]["sha256"] = digest(self.new.read_bytes())
        self.manifest["probes"]["probe-new"]["bytes"] = self.new.stat().st_size
        self.write_manifest()
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "sealed_probes_not_distinct")

    def test_both_probes_must_carry_the_test_identifier_and_same_team(self):
        self.manifest["probes"]["probe-old"]["identifier"] = APP_IDENTIFIER
        self.write_manifest()
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "sealed_manifest_invalid")

        self.manifest = self.make_manifest()
        self.write_manifest()
        fake = FakeRun(self)
        fake.state["new_team"] = "OTHERTEAM1"
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "team_mismatch")

    def test_release_app_team_must_match_the_validated_probes(self):
        fake = FakeRun(self)
        fake.state["app_team"] = "OTHERTEAM1"
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "team_mismatch")

    def test_both_official_apps_are_mandatory_and_digest_bound(self):
        shutil.rmtree(self.new_app)
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "sealed_app_unavailable")
        self.assertEqual(payload["checks"]["apps"]["status"], "failed")
        self.assertEqual(fake.calls, [])

    def test_official_app_executable_digest_must_match_the_seal(self):
        executable = self.new_app / "Contents" / "MacOS" / "alloto-desktop"
        executable.write_bytes(b"replaced official executable")
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "sealed_app_hash_mismatch")
        self.assertEqual(fake.calls, [])

    def test_altered_plist_cannot_change_the_declared_main_executable(self):
        for app in (self.old_app, self.new_app):
            for declared in ("other", "../other", str(self.old)):
                with self.subTest(side=app.parent.name, declared=declared):
                    self.write_app_plist(app, CFBundleExecutable=declared)
                    code, stdout, fake = self.invoke()
                    self.assertEqual(code, 1, stdout)
                    self.assertEqual(self.receipt(stdout)["error"], "sealed_app_metadata_invalid")
                    self.assertEqual(fake.calls, [])
                self.write_app_plist(app)

    def test_plist_must_be_valid_release_bundle_metadata(self):
        plist = self.new_app / "Contents/Info.plist"
        cases = {
            "malformed": b"not a plist",
            "not a dictionary": plistlib.dumps([]),
            "missing keys": plistlib.dumps({}),
            "not an application": plistlib.dumps({
                "CFBundleExecutable": "alloto-desktop",
                "CFBundleIdentifier": APP_IDENTIFIER,
                "CFBundlePackageType": "BNDL",
            }),
        }
        for case, data in cases.items():
            with self.subTest(case=case):
                plist.write_bytes(data)
                code, stdout, fake = self.invoke()
                self.assertEqual(code, 1, stdout)
                self.assertEqual(self.receipt(stdout)["error"], "sealed_app_metadata_invalid")
                self.assertEqual(fake.calls, [])

    def test_neither_plist_nor_executable_path_may_traverse_symlinks(self):
        contents = self.new_app / "Contents"
        for member in (contents / "Info.plist", contents / "MacOS",
                       contents / "MacOS/alloto-desktop"):
            with self.subTest(member=member.name):
                foreign = self.root / member.name
                member.rename(foreign)
                member.symlink_to(foreign, target_is_directory=foreign.is_dir())
                try:
                    code, stdout, fake = self.invoke()
                    self.assertEqual(code, 1, stdout)
                    self.assertEqual(self.receipt(stdout)["error"], "sealed_app_unavailable")
                    self.assertEqual(fake.calls, [])
                finally:
                    member.unlink()
                    foreign.rename(member)

    def test_codesign_must_report_the_hashed_main_executable_for_each_bundle(self):
        for app in (self.old_app, self.new_app):
            for displayed in (None, app / "Contents/MacOS/other"):
                with self.subTest(side=app.parent.name, displayed=displayed):
                    fake = FakeRun(self)
                    fake.app_executables[app] = displayed
                    code, stdout, fake = self.invoke(fake=fake)
                    self.assertEqual(code, 1, stdout)
                    self.assertEqual(self.receipt(stdout)["error"], "sealed_app_executable_mismatch")
                    self.assertFalse(any(call[0][0] == MODULE.SECURITY for call in fake.calls))
                    self.assertNotIn(str(app), stdout)

    def test_official_app_identifier_must_be_the_release_identifier(self):
        fake = FakeRun(self)
        fake.state["app_identifier"] = PROBE_IDENTIFIER
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "identifier_mismatch")

    def test_every_requirement_uses_the_apple_anchor_class_and_shared_team(self):
        code, stdout, fake = self.invoke()
        self.assertEqual(code, 0, stdout)
        expected = (
            "anchor apple generic and "
            "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
            "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and "
            f'certificate leaf[subject.OU] = "{TEAM}"'
        )
        for path in (self.old, self.new, self.old_app, self.new_app):
            with self.subTest(path=path.name):
                self.assertEqual(fake.requirements[path], expected)
        verify_calls = [
            call for call in fake.calls if call[0][:2] == [MODULE.CODESIGN, "--verify"]
        ]
        self.assertEqual(len(verify_calls), 4)
        for call in verify_calls:
            self.assertIn("--strict", call[0])
            self.assertTrue(any(item.startswith("-R=") for item in call[0]))
            self.assertNotIn("--deep", call[0])

    def test_empty_or_malformed_team_is_never_accepted(self):
        for value, error in (("not set", "team_missing"), ("badteam", "identity_unreadable")):
            with self.subTest(value=value):
                self.manifest = self.make_manifest()
                self.write_manifest()
                fake = FakeRun(self)
                fake.state["old_team"] = value
                code, stdout, fake = self.invoke(fake=fake)
                payload = self.receipt(stdout)
                self.assertEqual(code, 1)
                self.assertEqual(payload["error"], error)
                self.assertFalse(
                    any(call[0][0] == MODULE.CODESIGN and call[0][1] == "--verify"
                        for call in fake.calls)
                )

    def test_probe_signature_rejection_is_a_failure(self):
        fake = FakeRun(self)
        fake.state["old_sig_rc"] = 1
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "signature_rejected")

    def test_unavailable_native_proof_is_pending(self):
        fake = FakeRun(self)
        fake.state["verify_raises"] = FileNotFoundError("codesign unavailable")
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 3)
        self.assertEqual(payload["status"], "pending")
        self.assertEqual(payload["error"], "native_proof_unavailable")
        self.assertFalse(self.run_dir.exists())


class KeychainRunTests(AcceptanceCase):
    def test_unverified_scratch_after_mkdir_is_left_untouched(self):
        original_mkdir = Path.mkdir
        sentinel = self.run_dir / "unowned-file"

        def replace_after_mkdir(path, *args, **kwargs):
            original_mkdir(path, *args, **kwargs)
            if path == self.run_dir:
                path.rename(path.with_suffix(".created"))
                original_mkdir(path)
                path.chmod(0o755)
                sentinel.write_bytes(b"leave untouched")

        with mock.patch.object(Path, "mkdir", replace_after_mkdir):
            code, stdout, fake = self.invoke()
        self.assertEqual(code, 3, stdout)
        self.assertEqual(self.receipt(stdout)["error"], "keychain_scratch_unavailable")
        self.assertTrue(sentinel.is_file())
        self.assertEqual(sentinel.read_bytes(), b"leave untouched")
        self.assertFalse(any(call[0][1] == "create-keychain" for call in fake.calls))

    def test_scratch_replaced_during_teardown_is_left_untouched(self):
        original_lstat = os.lstat
        fake = FakeRun(self)
        original_probe = fake._probe
        sentinel = self.run_dir / "unowned-file"
        consumed = False

        def track_probe(argv, kwargs):
            nonlocal consumed
            result = original_probe(argv, kwargs)
            consumed = argv[0] == str(self.new)
            return result

        def replace_after_teardown_check(path, *args, **kwargs):
            info = original_lstat(path, *args, **kwargs)
            if path == self.run_dir and consumed and not sentinel.exists():
                path.rename(path.with_suffix(".created"))
                path.mkdir(mode=0o700)
                sentinel.write_bytes(b"leave untouched")
            return info

        with mock.patch.object(fake, "_probe", track_probe), mock.patch.object(
            MODULE.os, "lstat", replace_after_teardown_check
        ):
            code, stdout, fake = self.invoke(fake=fake)
        self.assertEqual(code, 1, stdout)
        self.assertEqual(self.receipt(stdout)["checks"]["teardown"]["detail"], "scratch_replaced")
        self.assertTrue(sentinel.is_file())
        self.assertEqual(sentinel.read_bytes(), b"leave untouched")

    def test_scratch_creation_failure_is_pending_and_cleans_the_owned_directory(self):
        fake = FakeRun(self)
        fake.state["create_rc"] = 1
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 3)
        self.assertEqual(payload["status"], "pending")
        self.assertEqual(payload["error"], "keychain_scratch_unavailable")
        self.assertEqual(payload["checks"]["keychain_scratch"]["status"], "pending")
        self.assertEqual(payload["checks"]["teardown"]["status"], "passed")
        self.assertFalse(self.run_dir.exists())

    def test_scratch_must_not_already_exist(self):
        self.run_dir.mkdir(mode=0o700)
        code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "keychain_scratch_exists")
        self.assertEqual(payload["checks"]["keychain_scratch"]["status"], "failed")
        self.assertTrue(self.run_dir.is_dir())
        self.assertFalse(any(call[0][0] == MODULE.SECURITY for call in fake.calls))

    def test_old_must_report_written_and_new_consumed(self):
        for name, result in (("old_result", "denied"), ("new_result", "missing")):
            with self.subTest(result=result):
                fake = FakeRun(self)
                fake.state[name] = result
                code, stdout, fake = self.invoke(fake=fake)
                payload = self.receipt(stdout)
                self.assertEqual(code, 1)
                self.assertEqual(payload["error"], "probe_result")
                self.assertEqual(payload["checks"]["old"].get("result"), fake.state["old_result"])
                self.assertFalse(self.run_dir.exists())
                fake = None

    def test_old_failure_stops_before_new(self):
        fake = FakeRun(self)
        fake.state["old_result"] = "denied"
        code, stdout, fake = self.invoke(fake=fake)
        self.assertEqual(code, 1)
        self.assertFalse(any(call[0][0] == str(self.new) for call in fake.calls))

    def test_probe_output_must_be_one_fixed_json_line(self):
        fake = FakeRun(self)
        fake.state["old_stdout"] = b'{"probe":"old","result":"written"}\nEXTRA\n'
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "probe_output_invalid")
        self.assertFalse(self.run_dir.exists())

    def test_old_final_and_new_pre_delete_identity_must_match_the_owned_directory(self):
        fake = FakeRun(self)
        fake.state["new_identity"] = [7, 11, 7, 99]
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "installed_identity_mismatch")
        self.assertFalse(self.run_dir.exists())

        fake = FakeRun(self)
        fake.state["old_identity"] = [7, 99, 7, 12]
        fake.state["new_identity"] = [7, 99, 7, 12]
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "installed_identity_mismatch")

    def test_scratch_creation_uses_the_private_umask(self):
        code, stdout, fake = self.invoke()
        self.assertEqual(code, 0, stdout)
        self.assertEqual(fake.state["umask_at_create"], 0o077)

    def test_setup_and_final_default_keychain_or_search_list_drift_is_a_failure(self):
        fake = FakeRun(self)
        fake.state["create_changes_state"] = True
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["error"], "keychain_state_changed")
        self.assertEqual(payload["checks"]["keychain_scratch"]["status"], "pending")
        self.assertEqual(payload["checks"]["teardown"]["status"], "failed")
        self.assertFalse(self.run_dir.exists())

    def test_final_default_keychain_drift_fails_even_with_a_clean_setup(self):
        fake = FakeRun(self)
        fake.state["default_sequence"] = [
            '"/Users/runner/Library/Keychains/login.keychain-db"',
            '"/Users/runner/Library/Keychains/login.keychain-db"',
            '"/changed/default.keychain-db"',
        ]
        code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "keychain_state_changed")
        self.assertEqual(payload["checks"]["teardown"]["status"], "failed")
        self.assertFalse(self.run_dir.exists())

    def test_signing_scratch_must_stay_absent_after_teardown(self):
        original = os.rmdir

        def reappear(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            if Path(path) == self.run_dir:
                self.signing_scratch.mkdir(mode=0o700)
            return result

        with mock.patch.object(MODULE.os, "rmdir", side_effect=reappear):
            code, stdout, fake = self.invoke()
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "signing_scratch_survives")
        self.assertEqual(payload["checks"]["teardown"]["status"], "failed")

    def test_teardown_failure_prevents_success(self):
        fake = FakeRun(self)
        with mock.patch.object(
            MODULE.os, "rmdir", side_effect=OSError("locked")
        ):
            code, stdout, fake = self.invoke(fake=fake)
        payload = self.receipt(stdout)
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "scratch_cleanup_failed")
        self.assertEqual(payload["checks"]["teardown"]["status"], "failed")

    def test_no_secret_or_path_is_printed(self):
        code, stdout, fake = self.invoke()
        self.assertEqual(code, 0)
        for token in (
            "TEAM123456",
            "login.keychain-db",
            str(self.runner_temp),
            "old signed probe bytes",
        ):
            self.assertNotIn(token, stdout)


class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = MODULE_PATH.read_text(encoding="utf-8")

    def test_only_fixed_apple_tools_are_invoked(self):
        for token in (
            'SECURITY = "/usr/bin/security"',
            'CODESIGN = "/usr/bin/codesign"',
            '"create-keychain"',
            '"unlock-keychain"',
            '"default-keychain"',
            '"list-keychains"',
            '"--verify"',
            '"--strict"',
            'f"-R={developer_id_requirement(team)}"',
            '"--verbose=4"',
            '"--scratch-keychain"',
            "capture_output=True",
            "shell=False",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.text)

    def test_developer_id_requirement_names_the_apple_anchor_and_class(self):
        for token in (
            "anchor apple generic",
            "certificate 1[field.1.2.840.113635.100.6.2.6] exists",
            "certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
            'certificate leaf[subject.OU] = "{team}"',
            "TEAM_RE",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.text)

    def test_hosted_handoff_is_canonical_and_private(self):
        for token in (
            "HOSTED_RUNNER_TEMP",
            'HOSTED_REF = "refs/heads/main"',
            "pwd.getpwuid",
            "geteuid",
            "sealed_manifest_digest_mismatch",
            '"--sealed-sha256"',
            "app_executable_sha256",
            "os.umask(0o077)",
            "0o077",
            "contextlib.contextmanager",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.text)

    def test_cleanup_never_uses_the_search_list_rewriting_delete_recipe(self):
        for forbidden in (
            "delete-keychain",
            '"default-keychain", "-s"',
            '"list-keychains", "-d", "user", "-s"',
            '"list-keychains", "-s"',
            "set-search-list",
            '"-s"',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.text)

    def test_synthetic_bytes_never_enter_argv_or_output(self):
        text = self.text
        self.assertIn("secrets.token_bytes", text)
        self.assertIn("input=input_bytes", text)
        for forbidden in (
            "print(payload",
            "print(synthetic",
            "print(input_bytes",
            "print(document",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, text)
        self.assertIn("json.dumps", text)

    def test_scratch_is_exclusive_owned_and_identity_checked(self):
        for token in (
            "exist_ok=False",
            "os.lstat",
            "st_uid",
            "st_dev",
            "st_ino",
            "st_nlink",
            "os.listdir(self.descriptor)",
            "dir_fd=self.descriptor",
            "alloto-keychain-probe-",
            "probe.keychain-db",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.text)

    def test_no_alternate_execution_or_network_path(self):
        for forbidden in (
            "shell=True",
            "os.system",
            "os.popen",
            "subprocess.Popen",
            "requests",
            "urllib",
            "http",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.text)


if __name__ == "__main__":
    unittest.main()
