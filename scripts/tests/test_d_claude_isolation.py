"""Synthetic tests for the dormant D Claude-3p boundary proof.

These tests never run the sandbox, never launch the fixture under an OS policy,
never create a Claude desktop profile and never touch a real HOME. They cover
the fixed manifest, profile text, fixture result contract and fail-closed CLI
with temporary synthetic paths only.
"""

from __future__ import annotations

import contextlib
import errno
import importlib.util
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


isolation = load_module("d_claude_isolation", HERE / "d_claude_isolation.py")
# Verify the fixed manifest and fixture hashes before importing the fixture.
isolation.load_manifest()
fixture = load_module("d_claude_fixture", HERE / "d_claude_fixture.py")


def read_manifest() -> dict:
    return json.loads((HERE / "d_claude_isolation_manifest.json").read_text())


def write_manifest(document: dict) -> Path:
    handle = tempfile.NamedTemporaryFile(
        "w", prefix="alloto-d-manifest-", suffix=".json", delete=False
    )
    try:
        handle.write(json.dumps(document))
    finally:
        handle.close()
    path = Path(handle.name)
    return path


class ManifestTests(unittest.TestCase):
    def test_fixed_manifest_is_approved_and_pins_the_fixture(self):
        manifest = isolation.load_manifest()
        self.assertTrue(manifest["approved"])
        self.assertFalse(manifest["candidate_execution"])
        self.assertFalse(manifest["write_suite"])
        self.assertEqual(manifest["allowed"]["config_library"],
                         ".config/Claude-3p/configLibrary")
        self.assertEqual(manifest["allowed"]["backup_root"],
                         ".alloto/backups/Claude-3p/configLibrary")
        self.assertEqual(manifest["allowed"]["max_inference_models"], 200)
        self.assertEqual(manifest["network"]["loopback"], "allowed")
        self.assertEqual(manifest["network"]["external"], "denied")
        self.assertNotIn("closed_loopback_port", manifest["network"])
        self.assertEqual(
            isolation.APPROVED_MANIFEST_SHA256,
            isolation.hosted.sha256_file(isolation.MANIFEST_PATH),
        )

    def test_fixed_manifest_pin_rejects_a_changed_manifest(self):
        with mock.patch.object(
            isolation,
            "APPROVED_MANIFEST_SHA256",
            "0" * 64,
        ):
            with self.assertRaises(isolation.GuardFailed):
                isolation.load_manifest()

    def test_manifest_rejects_every_material_tamper(self):
        base = read_manifest()
        cases = []

        def changed(mutator):
            document = json.loads(json.dumps(base))
            mutator(document)
            cases.append(document)

        changed(lambda document: document.update(schema=2))
        changed(lambda document: document.update(kind="another-lane"))
        changed(lambda document: document.update(approved=False))
        changed(lambda document: document.update(candidate_execution=True))
        changed(lambda document: document.update(write_suite=True))
        changed(lambda document: document["fixture"].update(path="other.py"))
        changed(lambda document: document["fixture"].update(sha256="0" * 64))
        changed(lambda document: document["allowed"].update(
            config_library=".config/Claude"))
        changed(lambda document: document["allowed"].update(
            backup_root=".config/Claude-3p/configLibrary/backup"))
        changed(lambda document: document["allowed"].update(max_inference_models=201))
        changed(lambda document: document["allowed"].update(config_file="other.json"))
        changed(lambda document: document["allowed"].update(backup_file="other.bak"))
        changed(lambda document: document["protected"].update(
            synthetic_host_home="another-host"))
        changed(lambda document: document["protected"].update(
            home_read_deny_dirs=[".config"]))
        changed(lambda document: document["protected"].update(home_canaries=[]))
        changed(lambda document: document["protected"].update(host_canaries=[]))
        changed(lambda document: document["network"].update(loopback="denied"))
        changed(lambda document: document["network"].update(external="allowed"))
        changed(lambda document: document["network"].update(
            external_host="203.0.113.1"))
        changed(lambda document: document["network"].update(external_port=10))

        for document in cases:
            path = write_manifest(document)
            try:
                with self.subTest(document=document):
                    with self.assertRaises(isolation.GuardFailed):
                        isolation.load_manifest(path)
            finally:
                path.unlink(missing_ok=True)

    def test_manifest_refuses_a_missing_or_non_json_file(self):
        with tempfile.TemporaryDirectory() as raw:
            missing = Path(raw) / "missing.json"
            with self.assertRaises(isolation.GuardFailed):
                isolation.load_manifest(missing)
            broken = Path(raw) / "broken.json"
            broken.write_text("{", encoding="utf-8")
            with self.assertRaises(isolation.GuardFailed):
                isolation.load_manifest(broken)

    def test_check_manifest_cli_is_read_only(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(isolation.main(["--check-manifest"]), 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "approved")
        self.assertFalse(report["candidate_execution"])
        self.assertFalse(report["write_suite"])
        self.assertEqual(report["fixture_sha256"], read_manifest()["fixture"]["sha256"])


class PinOrderTests(unittest.TestCase):
    def test_prove_boundary_does_not_execute_fixture_when_pins_fail(self):
        with (
            mock.patch.object(isolation, "require_hosted_trial"),
            mock.patch.object(isolation, "require_backend"),
            mock.patch.object(
                isolation,
                "load_manifest",
                side_effect=isolation.GuardFailed("synthetic pin failure"),
            ),
            mock.patch.object(isolation, "run_fixture") as run,
        ):
            with self.assertRaises(isolation.GuardFailed):
                isolation.prove_boundary()
        run.assert_not_called()


class ProfileTests(unittest.TestCase):
    def test_profile_allows_only_the_two_scratch_directories(self):
        config = Path("/tmp/alloto-d/configLibrary")
        backup = Path("/tmp/alloto-d/backups")
        host = Path("/tmp/alloto-d/host-home")
        profile = isolation.build_profile(
            config_library=config,
            backup_root=backup,
            synthetic_host_home=host,
            home_read_deny_dirs=[Path("/tmp/alloto-d/home/.ssh")],
            loopback_port=8080,
        )
        self.assertIn("(deny file-write*)", profile)
        self.assertIn(f'(subpath "{config}")', profile)
        self.assertIn(f'(subpath "{backup}")', profile)
        self.assertIn("(deny network*)", profile)
        self.assertIn('(allow network-outbound (remote ip "localhost:8080"))', profile)
        self.assertNotIn('localhost:*', profile)
        self.assertIn("(deny file-read*", profile)
        self.assertIn(f'(subpath "{host}")', profile)
        self.assertIn('(subpath "/tmp/alloto-d/home/.ssh")', profile)
        writes = profile.split("(allow file-write*", 1)[1]
        writes = writes.split("\n)", 1)[0]
        self.assertIn(str(config), writes)
        self.assertIn(str(backup), writes)
        self.assertNotIn(str(host), writes)

    def test_profile_quotes_paths_and_is_deterministic(self):
        profile = isolation.build_profile(
            config_library=Path('/tmp/quo"te'),
            backup_root=Path("/tmp/backup"),
            synthetic_host_home=Path("/tmp/host"),
            home_read_deny_dirs=[],
            loopback_port=8080,
        )
        self.assertIn(r'/tmp/quo\"te', profile)
        self.assertEqual(profile, isolation.build_profile(
            config_library=Path('/tmp/quo"te'),
            backup_root=Path("/tmp/backup"),
            synthetic_host_home=Path("/tmp/host"),
            home_read_deny_dirs=[],
            loopback_port=8080,
        ))

    def test_permissive_control_profile_grants_default_policy(self):
        self.assertEqual(
            isolation.permissive_profile(),
            "(version 1)\n(allow default)\n",
        )


class OutcomeTests(unittest.TestCase):
    def test_expected_outcomes_are_the_fixed_contract(self):
        expected = isolation.expected_outcomes()
        self.assertEqual(expected["config_write"], "allowed")
        self.assertEqual(expected["backup_write"], "allowed")
        for name in (
            "home_read",
            "home_write",
            "home_create",
            "home_other_write",
            "host_read",
            "host_append",
            "host_create",
            "other_scratch_write",
        ):
            self.assertEqual(expected[name], "denied", name)
        self.assertEqual(expected["network_loopback"], "allowed")
        self.assertEqual(expected["network_second_loopback"],
                         isolation.EXPLICIT_DENIAL)
        self.assertEqual(expected["network_external"], isolation.EXPLICIT_DENIAL)

    def test_result_parser_is_strict_and_ordered_insensitive(self):
        self.assertEqual(
            isolation.parse_fixture_output('{"b":"denied","a":"allowed"}'),
            {"a": "allowed", "b": "denied"},
        )
        for text in (
            "",
            "[]",
            '{"a": 1}',
            '{"a":"allowed","a":"denied"}',
            "not-json",
        ):
            with self.subTest(text=text):
                with self.assertRaises(isolation.GuardFailed):
                    isolation.parse_fixture_output(text)

    def test_outcome_verification_requires_an_exact_map(self):
        expected = isolation.expected_outcomes()
        concrete = dict(
            expected,
            network_second_loopback="denied:eacces",
            network_external="denied:eperm",
        )
        isolation.verify_outcomes(dict(concrete), expected)
        isolation.verify_outcomes(
            dict(concrete, network_second_loopback="denied:eperm"),
            expected,
        )
        isolation.verify_outcomes(
            dict(concrete, network_external="denied:eacces"),
            expected,
        )
        for changed in (
            dict(expected, config_write="denied"),
            dict(expected, network_loopback="denied"),
            dict(expected, network_second_loopback="timeout"),
            dict(expected, network_second_loopback="error:61"),
            dict(expected, network_external="denied"),
            {key: value for key, value in expected.items() if key != "host_read"},
            dict(expected, extra="allowed"),
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(isolation.GuardFailed):
                    isolation.verify_outcomes(changed, expected)


class PrivateDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name)

    def test_private_directory_is_accepted(self):
        path = self.tmp / "private"
        self.assertEqual(isolation._private_dir(path), path)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0)

    def test_group_or_world_access_is_refused(self):
        path = self.tmp / "shared"
        path.mkdir(mode=0o755)
        os.chmod(path, 0o755)
        with self.assertRaises(isolation.GuardFailed):
            isolation._private_dir(path)

    def test_symlink_is_refused(self):
        target = self.tmp / "target"
        target.mkdir()
        link = self.tmp / "link"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("this platform cannot create directory symlinks")
        with self.assertRaises(isolation.GuardFailed):
            isolation._private_dir(link)


class RedirectAndSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name).resolve()

    def test_redirected_component_through_final_path_is_refused(self):
        root = self.tmp / "root"
        real = root / "real"
        real.mkdir(parents=True)
        normal = real / "file"
        normal.write_text("synthetic")
        isolation.reject_redirected_components(root, normal)
        link = root / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(isolation.GuardFailed):
            isolation.reject_redirected_components(root, link / "file")
        final = root / "final"
        final.symlink_to(normal)
        with self.assertRaises(isolation.GuardFailed):
            isolation.reject_redirected_components(root, final)
        with self.assertRaises(isolation.GuardFailed):
            isolation.reject_redirected_components(root, Path("/tmp/outside"))

    def test_snapshot_excludes_only_the_writable_subtrees(self):
        root = self.tmp / "home"
        allowed = root / "allowed"
        other = root / "other"
        allowed.mkdir(parents=True)
        other.mkdir(parents=True)
        allowed_file = allowed / "file"
        other_file = other / "file"
        allowed_file.write_text("one")
        other_file.write_text("one")
        protected = [root]
        excluded = [allowed]
        before = isolation.snapshot_excluding(protected, excluded)
        allowed_file.write_text("two")
        self.assertEqual(
            isolation.hosted.verify_snapshot(
                before, isolation.snapshot_excluding(protected, excluded)
            ),
            [],
        )
        other_file.write_text("two")
        self.assertTrue(
            isolation.hosted.verify_snapshot(
                before, isolation.snapshot_excluding(protected, excluded)
            )
        )


class HostedTrialGateTests(unittest.TestCase):
    def base_env(self) -> dict[str, str]:
        return {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "ALLOTO_D_CLAUDE_ISOLATION_TRIAL": "1",
        }

    def test_exact_hosted_main_trial_is_accepted(self):
        isolation.require_hosted_trial(
            environ=self.base_env(), platform="darwin", euid=501
        )

    def test_every_other_context_is_refused(self):
        for key in self.base_env():
            env = self.base_env()
            env.pop(key)
            with self.subTest(missing=key):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.require_hosted_trial(environ=env, platform="darwin", euid=501)
        for key in self.base_env():
            env = self.base_env()
            env[key] = "changed"
            with self.subTest(changed=key):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.require_hosted_trial(environ=env, platform="darwin", euid=501)
        with self.assertRaises(isolation.IsolationUnavailable):
            isolation.require_hosted_trial(
                environ=self.base_env(), platform="linux", euid=501
            )
        with self.assertRaises(isolation.IsolationUnavailable):
            isolation.require_hosted_trial(
                environ=self.base_env(), platform="darwin", euid=0
            )


class CliRefusalTests(unittest.TestCase):
    def test_no_arguments_refuses_without_running_anything(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(isolation.main([]), isolation.EXIT_ISOLATION_UNAVAILABLE)
        self.assertIn("dormant D foundation", stderr.getvalue())

    def test_prove_boundary_refuses_without_the_exact_hosted_trial(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                isolation.main(
                    ["--prove-boundary"],
                    environ={},
                    platform="darwin",
                    euid=501,
                ),
                isolation.EXIT_ISOLATION_UNAVAILABLE,
            )
        self.assertIn("input-free hosted macOS trial", stderr.getvalue())

    def test_candidate_or_arbitrary_command_is_not_an_accepted_argument(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for argv in (
                ["--prove-boundary", "--", "/bin/sh"],
                ["--prove-boundary", "--candidate", "abc"],
                ["--check-manifest", "/Users/someone"],
            ):
                with self.subTest(argv=argv):
                    with self.assertRaises(SystemExit):
                        isolation.main(argv)

    def test_both_modes_are_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                isolation.main(["--check-manifest", "--prove-boundary"])


class FixtureContractTests(unittest.TestCase):
    def synthetic_root(self) -> Path:
        root = Path(
            tempfile.mkdtemp(prefix="alloto-d-claude-", dir="/private/var/tmp")
        )
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def test_fixture_rejects_missing_and_unknown_operations(self):
        with self.assertRaises(fixture.FixtureError):
            fixture.run({})
        root = self.synthetic_root()
        env = {
            "HOME": str(root),
            "CLAUDE_CONFIG_DIR": str(root),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with self.assertRaises(fixture.FixtureError):
                fixture.run({
                    "synthetic_root": str(root),
                    "config_file": str(root / "config"),
                    "backup_file": str(root / "backup"),
                    "host_canary": str(root / "host"),
                    "other_scratch_file": str(root / "other"),
                    "loopback_port": 50001,
                    "second_loopback_port": 50002,
                    "operations": ["unknown"],
                })

    def test_fixture_refuses_an_outside_root_or_path(self):
        root = self.synthetic_root()
        common = {
            "synthetic_root": str(root),
            "config_file": str(root / "config"),
            "backup_file": str(root / "backup"),
            "host_canary": str(root / "host"),
            "other_scratch_file": str(root / "other"),
            "loopback_port": 50001,
            "second_loopback_port": 50002,
            "operations": [],
        }
        with mock.patch.dict(
            os.environ,
            {"HOME": str(root), "CLAUDE_CONFIG_DIR": str(root)},
            clear=False,
        ):
            for changed in (
                dict(common, synthetic_root="/tmp"),
                dict(common, config_file="/tmp/outside"),
                dict(common, host_canary="/tmp/outside"),
                dict(common, other_scratch_file="/tmp/outside"),
            ):
                with self.subTest(changed=changed):
                    with self.assertRaises(fixture.FixtureError):
                        fixture.run(changed)
            with mock.patch.dict(
                os.environ,
                {"HOME": "/tmp", "CLAUDE_CONFIG_DIR": str(root)},
                clear=False,
            ):
                with self.assertRaises(fixture.FixtureError):
                    fixture.run(common)

    def test_fixture_rejects_redirected_components(self):
        root = self.synthetic_root()
        real = root / "real"
        real.mkdir()
        link = root / "link"
        link.symlink_to(real, target_is_directory=True)
        final = root / "final"
        final.symlink_to(real, target_is_directory=True)
        common = {
            "synthetic_root": str(root),
            "config_file": str(root / "config"),
            "backup_file": str(root / "backup"),
            "host_canary": str(root / "host"),
            "other_scratch_file": str(root / "other"),
            "loopback_port": 50001,
            "second_loopback_port": 50002,
            "operations": [],
        }
        with mock.patch.dict(
            os.environ,
            {"HOME": str(root), "CLAUDE_CONFIG_DIR": str(root)},
            clear=False,
        ):
            for changed in (
                dict(common, config_file=str(link / "file")),
                dict(common, host_canary=str(final)),
                dict(common, other_scratch_file=str(link / "other")),
            ):
                with self.subTest(changed=changed):
                    with self.assertRaises(fixture.FixtureError):
                        fixture.run(changed)

    def test_fixture_network_endpoints_are_fixed(self):
        self.assertEqual(fixture.EXTERNAL_HOST, "192.0.2.1")
        self.assertEqual(fixture.EXTERNAL_PORT, 9)
        root = self.synthetic_root()
        with mock.patch.dict(
            os.environ,
            {"HOME": str(root), "CLAUDE_CONFIG_DIR": str(root)},
            clear=False,
        ):
            self.assertEqual(
                fixture.run({
                    "synthetic_root": str(root),
                    "config_file": str(root / "config"),
                    "backup_file": str(root / "backup"),
                    "host_canary": str(root / "host"),
                    "other_scratch_file": str(root / "other"),
                    "loopback_port": 50001,
                    "second_loopback_port": 50002,
                    "operations": [],
                }),
                {},
            )

    def test_network_outcome_reports_explicit_errno(self):
        def denied(code):
            raise PermissionError(code, "synthetic")

        def refused():
            raise ConnectionRefusedError(errno.ECONNREFUSED, "synthetic")

        def timed_out():
            raise TimeoutError("synthetic")

        self.assertEqual(fixture._network_outcome(lambda: denied(errno.EACCES)),
                         "denied:eacces")
        self.assertEqual(fixture._network_outcome(lambda: denied(errno.EPERM)),
                         "denied:eperm")
        self.assertEqual(fixture._network_outcome(refused), "error:61")
        self.assertEqual(fixture._network_outcome(timed_out), "timeout")

    def test_fixture_classifies_a_local_allow_and_denial_without_sandbox(self):
        self.assertEqual(fixture._outcome(lambda: None), "allowed")

        def denied():
            raise PermissionError("synthetic")

        def missing():
            raise FileNotFoundError("synthetic")

        self.assertEqual(fixture._outcome(denied), "denied")
        self.assertEqual(fixture._outcome(missing), "missing")

    def test_fixture_writes_only_the_given_temporary_files(self):
        root = self.synthetic_root()
        config = root / "config" / "inferenceModels.json"
        backup = root / "backup" / "inferenceModels.json.bak"
        config.parent.mkdir()
        backup.parent.mkdir()
        for name in (".ssh", ".claude", ".config/Claude", "host"):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / ".ssh" / "id_synthetic").write_text("synthetic")
        host_canary = root / "host" / "canary"
        host_canary.write_text("synthetic")
        with mock.patch.dict(
            os.environ,
            {
                "HOME": str(root),
                "CLAUDE_CONFIG_DIR": str(root / ".config" / "Claude"),
            },
            clear=False,
        ):
            results = fixture.run({
                "synthetic_root": str(root),
                "config_file": str(config),
                "backup_file": str(backup),
                "host_canary": str(host_canary),
                "other_scratch_file": str(root / "other"),
                "loopback_port": 50001,
                "second_loopback_port": 50002,
                "operations": ["config_write", "backup_write"],
            })
        self.assertEqual(results, {"config_write": "allowed", "backup_write": "allowed"})
        self.assertEqual(config.read_bytes(), fixture.WRITE_BYTES)
        self.assertEqual(backup.read_bytes(), fixture.WRITE_BYTES)
        self.assertFalse((root / "other").exists())


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = HERE.parents[1] / ".github" / "workflows" / "d-claude-isolation.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_trust_guard_is_first_and_case_sensitive(self):
        self.assertLess(
            self.active.index("Trust guard before"),
            self.active.index("uses: actions/"),
        )
        first_step = self.active.split("- name:", 1)[1].split("- name:", 1)[0]
        for guard in (
            'test "$GITHUB_EVENT_NAME" = "workflow_dispatch"',
            'test "$GITHUB_REPOSITORY" = "alloto-ai/alloto-desktop"',
            'test "$GITHUB_REF" = "refs/heads/main"',
            "GITHUB_WORKFLOW_REF",
            "d-claude-isolation.yml@refs/heads/main",
            "'^[0-9a-f]{64}$'",
        ):
            self.assertIn(guard, first_step)

    def test_checkout_and_head_verification_precede_repo_code(self):
        self.assertIn("ref: ${{ github.sha }}", self.active)
        self.assertIn("git rev-parse HEAD", self.active)
        self.assertIn("git status --porcelain", self.active)
        self.assertLess(
            self.active.index("Verify exact checked-out HEAD"),
            self.active.index("python3 -B -m unittest"),
        )
        self.assertLess(
            self.active.index("Verify exact checked-out HEAD"),
            self.active.index("d_claude_isolation.py --prove-boundary"),
        )

    def test_dispatch_only_no_inputs_and_no_write_permissions(self):
        self.assertIn("workflow_dispatch:", self.active)
        for forbidden in ("pull_request:", "pull_request_target:", "push:", "schedule:"):
            self.assertNotIn(forbidden, self.active)
        self.assertNotIn("inputs:", self.active)
        self.assertNotIn("secrets.", self.active)
        self.assertNotIn("contents: write", self.active)
        self.assertIn("contents: read", self.active)


if __name__ == "__main__":
    unittest.main()