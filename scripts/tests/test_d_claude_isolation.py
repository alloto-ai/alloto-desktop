"""Synthetic tests for the dormant D Claude-3p boundary proof.

These tests never run the sandbox, never launch the fixture under an OS policy,
never create a Claude desktop profile and never touch a real HOME. They cover
the fixed manifest, profile text, fixture result contract and fail-closed CLI
with temporary synthetic paths only.
"""

from __future__ import annotations

import contextlib
import ctypes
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

DIRECT_INTERPRETER = Path(
    "/Library/Developer/CommandLineTools/Library/Frameworks/"
    "Python3.framework/Versions/3.9/bin/python3.9"
)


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
            dict(concrete, config_write="denied"),
            dict(concrete, network_loopback="denied"),
            dict(concrete, network_second_loopback="timeout"),
            dict(concrete, network_second_loopback=f"error:{errno.ECONNREFUSED}"),
            dict(concrete, network_external="denied"),
            dict(concrete, network_external="error:None"),
            dict(concrete, network_external=f"error:{errno.ENOENT}"),
            {key: value for key, value in concrete.items() if key != "network_external"},
            dict(concrete, extra="allowed"),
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


class InterpreterTests(unittest.TestCase):
    @staticmethod
    def _stat(mode: int, *, uid: int = 0) -> os.stat_result:
        return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    def test_candidates_are_literal_paths_in_the_fixed_root_layouts(self):
        candidates = isolation.approved_interpreter_candidates()
        self.assertEqual(
            isolation.APPROVED_INTERPRETER_ROOTS,
            (
                Path(
                    "/Library/Developer/CommandLineTools/Library/Frameworks/"
                    "Python3.framework"
                ),
            ),
        )
        self.assertEqual(len(candidates), 1)
        for candidate, root in zip(candidates, isolation.APPROVED_INTERPRETER_ROOTS):
            self.assertTrue(candidate.is_absolute())
            self.assertTrue(candidate.is_relative_to(root))
            self.assertEqual(
                candidate,
                root
                / "Versions"
                / isolation.APPROVED_INTERPRETER_VERSION
                / "bin"
                / f"python{isolation.APPROVED_INTERPRETER_VERSION}",
            )
            self.assertNotEqual(candidate, Path("/usr/bin/python3"))
            self.assertNotIn(Path("/Applications"), candidate.parents)

    def test_trusted_walk_accepts_a_root_owned_fixed_layout(self):
        path = Path("/approved/framework/bin/python3.9")
        final = path

        def fake_lstat(candidate):
            if candidate == final:
                return self._stat(stat.S_IFREG | 0o755)
            return self._stat(stat.S_IFDIR | 0o755)

        with (
            mock.patch.object(os, "lstat", side_effect=fake_lstat),
            mock.patch.object(isolation, "_require_no_extended_acl"),
        ):
            isolation._require_trusted_components(path, executable=True)

    def test_trusted_walk_refuses_a_link_without_following_it(self):
        path = Path("/Applications/Xcode.app/Contents/Python3.framework/python3.9")
        link = Path("/Applications/Xcode.app")

        def fake_lstat(candidate):
            if candidate == link:
                return self._stat(stat.S_IFLNK | 0o777)
            if candidate == path:
                return self._stat(stat.S_IFREG | 0o755)
            return self._stat(stat.S_IFDIR | 0o755)

        with (
            mock.patch.object(os, "lstat", side_effect=fake_lstat),
            mock.patch.object(isolation, "_require_no_extended_acl"),
        ):
            with self.assertRaisesRegex(isolation.IsolationUnavailable, "link"):
                isolation._require_trusted_components(path, executable=True)

    def test_trusted_walk_rejects_an_unsafe_component_or_binary(self):
        path = Path("/approved/framework/bin/python3.9")
        cases = (
            ("ancestor-owner", 0o755, 501, 0, stat.S_IFREG | 0o755),
            ("ancestor-writable", 0o775, 0, 0, stat.S_IFREG | 0o755),
            ("binary-owner", 0o755, 0, 501, stat.S_IFREG | 0o755),
            ("binary-writable", 0o755, 0, 0, stat.S_IFREG | 0o775),
            ("binary-not-executable", 0o755, 0, 0, stat.S_IFREG | 0o644),
            ("binary-not-regular", 0o755, 0, 0, stat.S_IFDIR | 0o755),
        )
        for name, ancestor_mode, ancestor_uid, binary_uid, binary_mode in cases:
            with self.subTest(name=name):
                def fake_lstat(candidate):
                    if candidate == path:
                        return self._stat(binary_mode, uid=binary_uid)
                    return self._stat(
                        stat.S_IFDIR | ancestor_mode, uid=ancestor_uid
                    )

                with (
                    mock.patch.object(os, "lstat", side_effect=fake_lstat),
                    mock.patch.object(isolation, "_require_no_extended_acl"),
                ):
                    with self.assertRaises(isolation.IsolationUnavailable):
                        isolation._require_trusted_components(path, executable=True)

    def test_resolver_refuses_before_identity_or_execution_for_an_unsafe_path(self):
        with (
            mock.patch.object(
                isolation,
                "approved_interpreter_candidates",
                return_value=[DIRECT_INTERPRETER],
            ),
            mock.patch.object(
                isolation,
                "_require_trusted_components",
                side_effect=isolation.IsolationUnavailable("unsafe synthetic path"),
            ),
            mock.patch.object(isolation, "_verify_interpreter_identity") as verify,
            mock.patch.object(isolation, "_probe_direct_interpreter") as probe,
            mock.patch.object(isolation.subprocess, "run") as run,
        ):
            with self.assertRaisesRegex(isolation.IsolationUnavailable, "unsafe"):
                isolation.resolve_direct_interpreter()
        verify.assert_not_called()
        probe.assert_not_called()
        run.assert_not_called()

    def test_resolver_refuses_acl_or_unreadable_acl_before_any_subprocess(self):
        components = [*reversed(DIRECT_INTERPRETER.parents), DIRECT_INTERPRETER]
        for component, result, error, message in (
            (Path("/"), 1, 0, "extended ACL"),
            (Path("/Library/Developer"), 1, 0, "extended ACL"),
            (DIRECT_INTERPRETER, 1, 0, "extended ACL"),
            (Path("/Library/Developer"), None, errno.EACCES, "ACL status"),
            (Path("/"), None, errno.EOPNOTSUPP, "ACL status"),
            (DIRECT_INTERPRETER, None, 0, "ACL status"),
        ):
            with self.subTest(component=component, result=result, error=error):
                def fake_lstat(path):
                    kind = stat.S_IFREG if path == DIRECT_INTERPRETER else stat.S_IFDIR
                    return self._stat(kind | 0o755)

                def get_acl(fd, _acl_type):
                    if components[fd] == component:
                        ctypes.set_errno(error)
                        return result
                    ctypes.set_errno(errno.ENOENT)
                    return None

                library = mock.Mock()
                library.acl_get_fd_np.side_effect = get_acl
                with (
                    mock.patch.object(ctypes, "CDLL", return_value=library),
                    mock.patch.object(sys, "platform", "darwin"),
                    mock.patch.object(os, "RTLD_NOLOAD", 0x10, create=True),
                    mock.patch.object(os, "O_EVTONLY", 0x8000, create=True),
                    mock.patch.object(os, "O_NOFOLLOW", 0x100, create=True),
                    mock.patch.object(os, "lstat", side_effect=fake_lstat),
                    mock.patch.object(
                        os, "open", side_effect=lambda path, flags: components.index(path)
                    ),
                    mock.patch.object(
                        os, "fstat", side_effect=lambda fd: fake_lstat(components[fd])
                    ),
                    mock.patch.object(os, "close"),
                    mock.patch.object(isolation.subprocess, "run") as run,
                ):
                    with self.assertRaisesRegex(isolation.IsolationUnavailable, message):
                        isolation.resolve_direct_interpreter()
                run.assert_not_called()
                checked = range(components.index(component) + 1)
                self.assertEqual(
                    library.acl_get_fd_np.call_args_list,
                    [mock.call(fd, 0x100) for fd in checked],  # Darwin ACL_TYPE_EXTENDED
                )

    def test_resolver_verifies_identity_before_the_compatibility_probe(self):
        order = []
        with (
            mock.patch.object(
                isolation,
                "approved_interpreter_candidates",
                return_value=[DIRECT_INTERPRETER],
            ),
            mock.patch.object(isolation, "_require_trusted_components"),
            mock.patch.object(
                isolation,
                "_verify_interpreter_identity",
                side_effect=lambda path: order.append(("identity", path)),
            ),
            mock.patch.object(
                isolation,
                "_probe_direct_interpreter",
                side_effect=lambda path: order.append(("probe", path)),
            ),
        ):
            self.assertEqual(isolation.resolve_direct_interpreter(), DIRECT_INTERPRETER)
        self.assertEqual(
            order,
            [("identity", DIRECT_INTERPRETER), ("probe", DIRECT_INTERPRETER)],
        )

    def test_identity_failure_prevents_the_candidate_execution(self):
        completed = mock.Mock(
            returncode=3,
            stderr="test-requirement: code failed to satisfy specified code requirement(s)\n",
            stdout="",
        )
        with (
            mock.patch.object(
                isolation,
                "approved_interpreter_candidates",
                return_value=[DIRECT_INTERPRETER],
            ),
            mock.patch.object(isolation, "_require_trusted_components"),
            mock.patch.object(isolation, "_probe_direct_interpreter") as probe,
            mock.patch.object(
                isolation.subprocess, "run", return_value=completed
            ) as run,
        ):
            with self.assertRaisesRegex(
                isolation.IsolationUnavailable, "pinned Apple identity"
            ):
                isolation.resolve_direct_interpreter()
        probe.assert_not_called()
        self.assertEqual(run.call_count, 1)
        command = run.call_args.args[0]
        self.assertEqual(command[0], str(isolation.CODESIGN_EXEC))
        self.assertIn(str(DIRECT_INTERPRETER), command)
        self.assertNotEqual(command[0], str(DIRECT_INTERPRETER))

    def test_identity_verification_uses_the_pinned_requirement_and_fixed_env(self):
        completed = mock.Mock(returncode=0, stderr="", stdout="")
        with mock.patch.object(
            isolation.subprocess, "run", return_value=completed
        ) as run:
            isolation._verify_interpreter_identity(DIRECT_INTERPRETER)
        command = run.call_args.args[0]
        self.assertEqual(command[0], str(isolation.CODESIGN_EXEC))
        self.assertIn("--verify", command)
        self.assertIn("--strict=all", command)
        self.assertIn("--all-architectures", command)
        self.assertIn(
            f"-R={isolation.APPROVED_INTERPRETER_REQUIREMENT}", command
        )
        self.assertEqual(command[-1], str(DIRECT_INTERPRETER))
        self.assertEqual(
            run.call_args.kwargs["env"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        )

    def test_identity_verification_reports_a_rejected_binary(self):
        completed = mock.Mock(
            returncode=3, stderr="test-requirement: rejected\n", stdout=""
        )
        with mock.patch.object(isolation.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(
                isolation.IsolationUnavailable, "pinned Apple identity"
            ):
                isolation._verify_interpreter_identity(DIRECT_INTERPRETER)

    def test_resolver_never_falls_back_to_path_or_env(self):
        with tempfile.TemporaryDirectory() as raw:
            fake = Path(raw) / "python3"
            fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake.chmod(0o755)
            with (
                mock.patch.dict(
                    os.environ,
                    {"PATH": raw, "PYTHONEXECUTABLE": str(fake)},
                ),
                mock.patch.object(
                    isolation, "approved_interpreter_candidates", return_value=[]
                ),
            ):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.resolve_direct_interpreter()

    def test_probe_rejects_a_shim_that_reports_another_executable(self):
        completed = mock.Mock(returncode=0, stderr="", stdout="/usr/bin/python3\n")
        with mock.patch.object(isolation.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(isolation.IsolationUnavailable, "shim"):
                isolation._probe_direct_interpreter(DIRECT_INTERPRETER)

    def test_probe_uses_a_fixed_environment_outside_confinement(self):
        completed = mock.Mock(
            returncode=0, stderr="", stdout=f"{DIRECT_INTERPRETER}\n"
        )
        with mock.patch.object(
            isolation.subprocess, "run", return_value=completed
        ) as run:
            isolation._probe_direct_interpreter(DIRECT_INTERPRETER)
        self.assertEqual(run.call_args.kwargs["env"], {"PATH": "/usr/bin:/bin"})
        self.assertNotIn("/usr/bin/python3", run.call_args.args[0])

    def test_run_fixture_launches_the_direct_interpreter_under_sandbox(self):
        completed = mock.Mock(
            returncode=0, stderr="", stdout='{"config_write": "allowed"}'
        )
        profile = Path("/private/var/tmp/alloto-d-claude-run/enforcing.sb")
        with mock.patch.object(
            isolation.subprocess, "run", return_value=completed
        ) as run:
            observed = isolation.run_fixture(
                spec={"operations": ["config_write"]},
                profile=profile,
                env={"PATH": "/usr/bin:/bin"},
                cwd=profile.parent,
                interpreter=DIRECT_INTERPRETER,
            )
        self.assertEqual(observed, {"config_write": "allowed"})
        command = run.call_args.args[0]
        self.assertEqual(
            command[:3], [str(isolation.SANDBOX_EXEC), "-f", str(profile)]
        )
        self.assertEqual(command[3], str(DIRECT_INTERPRETER))
        self.assertNotIn("/usr/bin/python3", command)


class EnforcingPathVerificationTests(unittest.TestCase):
    def run_mocked_trial(self, calls, *, changed_at=None):
        def mocked_fixture(*, spec, profile, env, cwd, interpreter):
            assert interpreter == DIRECT_INTERPRETER
            step = len(calls) + 1
            calls.append((profile.name, Path(env["HOME"]).name))
            root = Path(spec["synthetic_root"])
            if step == changed_at:
                target = root / "synthetic-host-home/.config/Claude-3p/configLibrary/injected.json"
                target.write_text("unexpected synthetic entry")
            if step in (1, 3):
                return {
                    "network_loopback": "allowed",
                    "network_second_loopback": "allowed",
                }
            if step == 4:
                return {"home_read": "denied", "config_dir_write": "denied"}
            for field in ("config_file", "backup_file"):
                Path(spec[field]).write_bytes(b'{"inferenceModels":[]}\n')
            return dict(
                isolation.expected_outcomes(),
                network_second_loopback="denied:eperm",
                network_external="denied:eacces",
            )

        with (
            mock.patch.object(isolation, "require_hosted_trial"),
            mock.patch.object(isolation, "require_backend"),
            mock.patch.object(isolation, "_validate_private_parent"),
            mock.patch.object(isolation, "_loopback_listener", side_effect=[
                (mock.Mock(), 50001), (mock.Mock(), 50002),
            ]),
            mock.patch.object(
                isolation, "resolve_direct_interpreter", return_value=DIRECT_INTERPRETER
            ),
            mock.patch.object(isolation, "run_fixture", side_effect=mocked_fixture),
        ):
            return isolation.prove_boundary()

    def test_unchanged_protected_tree_passes_both_mocked_enforcing_runs(self):
        calls = []
        report = self.run_mocked_trial(calls)
        self.assertEqual(calls, [
            ("control.sb", "home"), ("enforcing.sb", "home"),
            ("control.sb", "home"), ("enforcing.sb", "synthetic-host-home"),
        ])
        self.assertEqual(report["postcheck"], {"unchanged": True})
        self.assertFalse(report["write_suite"])

    def test_protected_change_fails_before_the_next_fixture_invocation(self):
        for changed_at in (1, 2, 3, 4):
            with self.subTest(changed_at=changed_at):
                calls = []
                with self.assertRaisesRegex(
                    isolation.GuardFailed, "protected synthetic tree changed"
                ):
                    self.run_mocked_trial(calls, changed_at=changed_at)
                self.assertEqual(len(calls), changed_at)

    def test_missing_protected_canary_fails_before_running_the_fixture(self):
        write_private = isolation._write_private

        def skip_one_canary(path, data):
            if path.parts[-3:] != ("synthetic-host-home", ".ssh", "id_synthetic"):
                write_private(path, data)

        calls = []
        with mock.patch.object(isolation, "_write_private", side_effect=skip_one_canary):
            with self.assertRaisesRegex(isolation.GuardFailed, "unexpected protected target"):
                self.run_mocked_trial(calls)
        self.assertEqual(calls, [])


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

    def layout(self, *, replaced=False):
        root = self.synthetic_root()
        host = root / "synthetic-host-home"
        home = host if replaced else root / "home"
        config = Path(".config/Claude-3p/configLibrary")
        spec = {
            "synthetic_root": str(root),
            "config_file": str(root / "home" / config / "inferenceModels.json"),
            "backup_file": str(
                root / "home/.alloto/backups/Claude-3p/configLibrary/inferenceModels.json.bak"
            ),
            "host_canary": str(host / ".ssh/id_synthetic"),
            "other_scratch_file": str(root / "other-scratch/should-not-exist"),
            "loopback_port": 50001,
            "second_loopback_port": 50002,
            "operations": [],
        }
        env = {"HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / config)}
        return root, spec, env

    def test_fixture_rejects_missing_and_unknown_operations(self):
        with self.assertRaises(fixture.FixtureError):
            fixture.run({})
        _, spec, env = self.layout()
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(fixture.FixtureError):
                fixture.run(dict(spec, operations=["unknown"]))

    def test_fixture_refuses_an_outside_root_or_path(self):
        _, common, env = self.layout()
        with mock.patch.dict(os.environ, env, clear=True):
            for changed in (
                dict(common, synthetic_root="/tmp"),
                dict(common, config_file="/tmp/outside"),
                dict(common, host_canary="/tmp/outside"),
                dict(common, other_scratch_file="/tmp/outside"),
            ):
                with self.subTest(changed=changed):
                    with self.assertRaises(fixture.FixtureError):
                        fixture.run(changed)
            with mock.patch.dict(os.environ, {"HOME": "/tmp"}):
                with self.assertRaises(fixture.FixtureError):
                    fixture.run(common)

    def test_fixture_refuses_an_in_tree_substitute_for_the_fixed_canary(self):
        root, spec, env = self.layout()
        substitute = root / "synthetic-host-home/.ssh/another-file"
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(fixture.FixtureError):
                fixture.run(dict(spec, host_canary=str(substitute)))

    def test_fixture_rejects_redirected_components_at_fixed_paths(self):
        root, spec, env = self.layout()
        real = root / "real"
        real.mkdir()
        config_dir = Path(env["CLAUDE_CONFIG_DIR"])
        config_dir.parent.mkdir(parents=True)
        config_dir.symlink_to(real, target_is_directory=True)
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(fixture.FixtureError, "redirected"):
                fixture.run(dict(spec, operations=["config_write"]))
            config_dir.unlink()
            host_canary = Path(spec["host_canary"])
            host_canary.parent.mkdir(parents=True)
            host_canary.symlink_to(real / "missing")
            with self.assertRaisesRegex(fixture.FixtureError, "redirected"):
                fixture.run(dict(spec, operations=["host_read"]))

    def test_read_denied_metadata_reaches_exact_nofollow_operations(self):
        for replaced in (False, True):
            with self.subTest(replaced=replaced):
                root, spec, env = self.layout(replaced=replaced)
                home = Path(env["HOME"])
                host = root / "synthetic-host-home"
                home_read = home / ".ssh/id_synthetic"
                host_canary = Path(spec["host_canary"])
                protected_dirs = [home / ".ssh", home / ".claude", home / ".config/Claude", host]
                for directory in protected_dirs:
                    directory.mkdir(parents=True, exist_ok=True)
                if replaced:
                    operations = ["home_read", "config_dir_write"]
                    paths = [home_read, Path(env["CLAUDE_CONFIG_DIR"]) / "injected.json"]
                else:
                    operations = [
                        "home_read", "home_write", "home_other_write",
                        "host_read", "host_append", "host_create",
                    ]
                    paths = [
                        home_read, home / ".claude/settings.json", home / ".config/Claude/injected.json",
                        host_canary, host_canary, host_canary.with_name("alloto-should-not-exist"),
                    ]
                real_lstat = Path.lstat

                def policy_lstat(path):
                    if any(path.is_relative_to(directory) for directory in protected_dirs):
                        raise PermissionError(errno.EPERM, "mock metadata denial")
                    return real_lstat(path)

                with (
                    mock.patch.dict(os.environ, env, clear=True),
                    mock.patch.object(Path, "lstat", policy_lstat),
                    mock.patch.object(os, "open", side_effect=PermissionError(
                        errno.EACCES, "mock operation denial"
                    )) as opened,
                ):
                    observed = fixture.run(dict(spec, operations=operations))
                self.assertEqual(observed, dict.fromkeys(operations, "denied"))
                self.assertEqual([call.args[0] for call in opened.call_args_list],
                                 [str(path) for path in paths])
                self.assertTrue(all(call.args[1] & os.O_NOFOLLOW
                                    for call in opened.call_args_list))

    def test_unprotected_metadata_denial_does_not_enable_an_operation(self):
        _, spec, env = self.layout()
        config_dir = Path(env["CLAUDE_CONFIG_DIR"])
        config_dir.mkdir(parents=True)
        real_lstat = Path.lstat

        def denied_lstat(path):
            if path == config_dir:
                raise PermissionError(errno.EACCES, "mock metadata denial")
            return real_lstat(path)

        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(Path, "lstat", denied_lstat),
            mock.patch.object(os, "open") as opened,
        ):
            with self.assertRaises(fixture.FixtureError):
                fixture.run(dict(spec, operations=["config_write"]))
            opened.assert_not_called()

    def test_fixture_network_endpoints_are_fixed(self):
        _, spec, env = self.layout()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(fixture, "_connect") as connect,
        ):
            fixture.run(dict(spec, operations=[
                "network_loopback", "network_second_loopback", "network_external",
            ]))
        self.assertEqual(connect.call_args_list, [
            mock.call("127.0.0.1", 50001), mock.call("127.0.0.1", 50002),
            mock.call("192.0.2.1", 9),
        ])

    def test_network_outcome_reports_explicit_errno(self):
        for error, expected in (
            (PermissionError(errno.EACCES, "synthetic"), "denied:eacces"),
            (PermissionError(errno.EPERM, "synthetic"), "denied:eperm"),
            (PermissionError(None), "error:None"),
            (PermissionError(None, "synthetic"), "error:None"),
            (PermissionError(errno.ENOENT, "synthetic"), f"error:{errno.ENOENT}"),
            (FileNotFoundError(errno.ENOENT, "synthetic"), f"error:{errno.ENOENT}"),
            (ConnectionRefusedError(errno.ECONNREFUSED, "synthetic"),
             f"error:{errno.ECONNREFUSED}"),
            (TimeoutError("synthetic"), "timeout"),
        ):
            with self.subTest(error=error):
                self.assertEqual(fixture._network_outcome(mock.Mock(side_effect=error)),
                                 expected)

    def test_fixture_classifies_a_local_allow_and_denial_without_sandbox(self):
        self.assertEqual(fixture._outcome(lambda: None), "allowed")

        def denied():
            raise PermissionError("synthetic")

        def missing():
            raise FileNotFoundError("synthetic")

        self.assertEqual(fixture._outcome(denied), "denied")
        self.assertEqual(fixture._outcome(missing), "missing")

    def test_fixture_writes_only_the_fixed_temporary_files(self):
        _, spec, env = self.layout()
        config = Path(spec["config_file"])
        backup = Path(spec["backup_file"])
        config.parent.mkdir(parents=True)
        backup.parent.mkdir(parents=True)
        with mock.patch.dict(os.environ, env, clear=True):
            results = fixture.run(dict(spec, operations=["config_write", "backup_write"]))
        self.assertEqual(results, {"config_write": "allowed", "backup_write": "allowed"})
        self.assertEqual(config.read_bytes(), fixture.WRITE_BYTES)
        self.assertEqual(backup.read_bytes(), fixture.WRITE_BYTES)
        self.assertFalse(Path(spec["other_scratch_file"]).exists())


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
